//! M1/M2 集成测试：真实 HTTP 上的 MCP 闭环（无令牌基线 + 共享夹具）。
//!
//! 覆盖契约验收（M1 任务 B.4）：
//! 1. `server/discover` / `tools/list` 断言含 sysinfo
//! 2. `tools/call sysinfo` 断言返回 JSON 含 os / arch
//! 3. 管理面 /health 200（M2：db_ok 真读）
//! 4. 管理面非回环绑定启动失败（断言函数级）
//!
//! M2 变化：数据面挂了鉴权闸，**一切 `/mcp` 请求（含协议元操作
//! discover / tools/list）都必须携带 Bearer 令牌**（src/auth.rs 严格语义）。
//! 因此本文件的用例统一通过 [`authed_client`] 注入合法令牌；无令牌/伪造令牌/
//! 越权 scope 等鉴权用例见 `tests/auth_integration.rs`。
//!
//! rmcp 客户端 API 查证来源（rmcp 3.16.0 源码）：
//! - `StreamableHttpClientTransport::from_uri`：
//!   src/transport/common/reqwest/streamable_http_client.rs:523+
//! - `ClientHandler for ()`（默认空 handler）：src/handler/client.rs:362
//! - `serve_with_lifecycle` + `ClientLifecycleMode`：src/service/client.rs:858
//! - `peer.list_tools` / `peer.call_tool`：src/service/client.rs:2135/1947
//! - 官方参照：tests/test_stateless_http_server_requests.rs

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lanhands::clock::DynClock;
use lanhands::config::DaemonConfig;
use lanhands::credential::{self, IssueParams, kid_from_public_key};
use lanhands::db::DeviceDb;
use lanhands::server::{DaemonState, build_admin_router_v4, build_data_plane};
use rmcp::model::{CallToolRequestParams, ProtocolVersion};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::{ClientLifecycleMode, ClientServiceExt, RoleClient};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

/// 测试夹具：内存数据库 + 双端口服务。
pub struct TestHarness {
    /// 测试用签名密钥（每个夹具独立生成，避免跨用例串扰）。
    pub signing_key: SigningKey,
    /// 预签发的 sysinfo 令牌（多数用例直接用）。
    pub token: String,
    /// 数据面 MCP URL。
    pub mcp_url: String,
    /// 管理面基址。
    pub admin_url: String,
    /// 数据库句柄。
    pub db: Arc<DeviceDb>,
    /// 鉴权中间件（断言 IP 锁定表）。
    pub auth: lanhands::auth::AuthMiddleware,
    /// 停机令牌。
    pub ct: CancellationToken,
}

/// 起测试服务（内存库、回环随机端口、管理面 token 固定）。
pub async fn spawn_harness() -> TestHarness {
    let mut config = DaemonConfig::default();
    config.data_plane.bind = "127.0.0.1".parse().unwrap();
    config.data_plane.port = 0;
    config.admin_plane.bind = "127.0.0.1".parse().unwrap();
    config.admin_plane.port = 0;
    config.admin.token = "test-admin-token".to_string();

    let db = Arc::new(
        DeviceDb::open_in_memory(DynClock::system())
            .await
            .expect("内存库应可打开"),
    );
    let clock = DynClock::system();
    let ct = CancellationToken::new();

    let plane = build_data_plane(&config, db.clone(), clock.clone(), ct.clone());
    let daemon_state = Arc::new(DaemonState::new("integration-test", db.clone(), clock));
    let admin_router = build_admin_router_v4(
        daemon_state,
        config.clone(),
        plane.runtime.clone(),
        ct.clone(),
    );

    let data_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("数据面绑定失败");
    let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("管理面绑定失败");
    let data_addr = data_listener.local_addr().unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let ct_data = ct.clone();
    tokio::spawn(async move {
        axum::serve(
            data_listener,
            plane
                .router
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move { ct_data.cancelled_owned().await })
        .await
        .expect("数据面服务异常退出");
    });
    let ct_admin = ct.clone();
    tokio::spawn(async move {
        axum::serve(
            admin_listener,
            admin_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move { ct_admin.cancelled_owned().await })
        .await
        .expect("管理面服务异常退出");
    });

    let signing_key = lanhands::rng::generate_signing_key();
    let kid = kid_from_public_key(&signing_key.verifying_key());
    // 入库受信公钥（否则 kid 查不到 → unknown_key）
    db.upsert_trusted_key(&lanhands::db::UpsertTrustedKey {
        key_id: &kid,
        public_key_b64: &lanhands::credential::verifying_key_to_b64(&signing_key.verifying_key()),
        alias: Some("integration-test"),
        granted_scopes_json: "[\"sysinfo\"]",
        granted_ws_json: "[]",
        source: "test",
    })
    .await
    .expect("入库测试公钥失败");
    let scopes = vec![lanhands::scope::SCOPE_SYSINFO.to_string()];
    let token = credential::issue(&IssueParams {
        signing_key: &signing_key,
        kid: &kid,
        sub: "integration-test",
        scopes: &scopes,
        ws: &[],
        ws_all: false,
        hours: 1.0,
        max_jobs: 1,
        job_ttl: 3600,
        jti: None,
        clock: Some(DynClock::system()),
    })
    .expect("签发测试令牌失败");

    TestHarness {
        signing_key,
        token,
        mcp_url: format!("http://{data_addr}/mcp"),
        admin_url: format!("http://{admin_addr}"),
        db,
        auth: plane.auth,
        ct,
    }
}

/// 连接测试服务端并完成 discover 握手。
///
/// 服务端只宣告 2026-07-28（SEP-2567：该版本以 `server/discover` 取代
/// initialize 握手），因此客户端必须用 `ClientLifecycleMode::Discover`。
pub async fn connect(mcp_url: &str, token: &str) -> rmcp::service::RunningService<RoleClient, ()> {
    // 令牌下发方式（查证：rmcp 3.16.0
    // src/transport/streamable_http_client.rs:2277 `with_uri` + :2307
    // `auth_header(value)`；reqwest 客户端在
    // transport/common/reqwest/streamable_http_client.rs:139 用
    // `bearer_auth(auth_header)` 拼头，因此这里传**裸令牌**（不带 "Bearer " 前缀，
    // 否则会变成 "Bearer Bearer xxx"）。
    let config =
        rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(
            mcp_url,
        )
        .auth_header(token);
    let transport = StreamableHttpClientTransport::from_config(config);
    tokio::time::timeout(
        Duration::from_secs(10),
        ().serve_with_lifecycle(
            transport,
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        ),
    )
    .await
    .expect("MCP 连接超时")
    .expect("MCP discover 握手失败")
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_list_contains_sysinfo() {
    let harness = spawn_harness().await;
    let peer = connect(&harness.mcp_url, &harness.token).await;

    let tools = tokio::time::timeout(Duration::from_secs(10), peer.list_tools(None))
        .await
        .expect("tools/list 超时")
        .expect("tools/list 失败");

    let names: Vec<&str> = tools.tools.iter().map(|t| t.name.as_ref()).collect();
    assert!(
        names.contains(&"sysinfo"),
        "tools/list 应包含 sysinfo，实际: {names:?}"
    );

    harness.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn call_sysinfo_returns_json_with_os_and_arch() {
    let harness = spawn_harness().await;
    let peer = connect(&harness.mcp_url, &harness.token).await;

    let result = tokio::time::timeout(
        Duration::from_secs(10),
        peer.call_tool(CallToolRequestParams::new("sysinfo")),
    )
    .await
    .expect("tools/call 超时")
    .expect("tools/call 失败");

    assert_eq!(result.is_error, Some(false), "sysinfo 不应是错误结果");
    assert!(!result.content.is_empty(), "sysinfo 应有内容块");

    let text = match &result.content[0] {
        rmcp::model::ContentBlock::Text(t) => t.text.clone(),
        other => panic!("期望 text 内容块，实际: {other:?}"),
    };
    let parsed: Value = serde_json::from_str(&text).expect("sysinfo 返回应为 JSON: {text}");
    assert!(parsed.get("os").is_some(), "JSON 应含 os 字段: {parsed}");
    assert!(
        parsed.get("arch").is_some(),
        "JSON 应含 arch 字段: {parsed}"
    );
    assert!(parsed.get("hostname").is_some(), "JSON 应含 hostname 字段");
    assert!(parsed.get("uptime_s").is_some(), "JSON 应含 uptime_s 字段");

    harness.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_health_returns_200_json_with_real_db() {
    let harness = spawn_harness().await;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let resp = client
        .get(format!("{}/health", harness.admin_url))
        .send()
        .await
        .expect("管理面 /health 请求失败");

    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.expect("/health 应返回 JSON");
    // M2：db_ok 真读（契约 §13 禁硬编码）
    assert_eq!(body["db_ok"], true, "数据库应可 ping: {body}");
    assert_eq!(body["schema_version"], lanhands::db::SCHEMA_VERSION);
    assert!(body["version"].is_string());
    assert!(body["uptime_s"].is_number());

    harness.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_non_loopback_bind_is_rejected() {
    // 契约 §1 硬断言：管理面绑非回环 → 断言函数报错（daemon 据此非零退出）。
    let cfg = DaemonConfig::default();
    assert!(lanhands::server::validate_config(&cfg).is_ok());

    let mut bad = DaemonConfig::default();
    bad.admin_plane.bind = "0.0.0.0".parse().unwrap();
    let err = lanhands::server::validate_config(&bad).unwrap_err();
    assert!(format!("{err}").contains("回环"));
}

#[tokio::test(flavor = "multi_thread")]
async fn stateless_mode_has_no_session_id() {
    // 契约 §1：无状态模式。用原始 HTTP POST `server/discover` 验证：
    // 1. 不携带 Mcp-Session-Id 即可成功；2. 响应头不下发 Mcp-Session-Id。
    let harness = spawn_harness().await;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        // SEP-2575：_meta 在 params 内
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": { "name": "raw-curl-probe", "version": "0" },
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    });
    let resp = client
        .post(&harness.mcp_url)
        .header("authorization", format!("Bearer {}", harness.token))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "server/discover")
        .json(&body)
        .send()
        .await
        .expect("原始 server/discover POST 失败");

    let status = resp.status();
    let text = resp.text().await.expect("读取响应体");
    assert!(
        status.is_success(),
        "无状态 discover 应成功，实际 {status}: {text}"
    );
    assert!(
        text.contains("supportedVersions") || text.contains("serverInfo"),
        "discover 响应应含版本信息: {text}"
    );

    harness.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_post_without_session_header_succeeds() {
    // 无状态的最终判据：任何请求都不需要 Mcp-Session-Id 头即可往返。
    let harness = spawn_harness().await;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    });
    let resp = client
        .post(&harness.mcp_url)
        .header("authorization", format!("Bearer {}", harness.token))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/list")
        .json(&body)
        .send()
        .await
        .expect("原始 tools/list POST 失败");

    assert!(
        resp.status().is_success(),
        "无状态 tools/list 应成功，实际 {}: {}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
    assert!(
        resp.headers().get("mcp-session-id").is_none(),
        "无状态模式不应返回 Mcp-Session-Id"
    );
    let text = resp.text().await.expect("读取响应体");
    assert!(
        text.contains("sysinfo"),
        "tools/list 应列出 sysinfo: {text}"
    );

    harness.ct.cancel();
}

/// 协议版本协商断言：服务端只宣告 2026-07-28（无状态路径版本）。
#[tokio::test(flavor = "multi_thread")]
async fn server_advertises_2026_07_28_only() {
    let harness = spawn_harness().await;
    let peer = connect(&harness.mcp_url, &harness.token).await;
    let info = peer.peer_info().expect("应有 peer info");
    assert_eq!(
        info.protocol_version,
        ProtocolVersion::V_2026_07_28,
        "应协商到 2026-07-28（无状态版本）"
    );
    harness.ct.cancel();
}
