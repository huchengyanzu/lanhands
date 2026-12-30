//! M2 管理面配对端点集成测试（契约 §5 配对段 + §13 管理面）。
//!
//! 覆盖：
//! - `POST /admin/pair/preview`：回显 grantedBy / scopes / workspace / expiresAt，不落库
//! - `POST /admin/pair/confirm`：验签 + 落 trusted_keys + 标记码 used
//! - 过期码 / 已用码 / 篡改码分别被拒（409 busy / 400 bad_request）
//! - 管理令牌缺失或错误 → 401
//! - admin token 未配置 → 403（写端点关闭）

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lanhands::clock::{Clock, DynClock, ManualClock};
use lanhands::config::DaemonConfig;
use lanhands::credential::{self, kid_from_public_key, verifying_key_to_b64};
use lanhands::db::DeviceDb;
use lanhands::executor::{ExecutorConfig, TaskRuntime};
use lanhands::scope::SCOPE_PAIR;
use lanhands::server::{DaemonState, build_admin_router_v4};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

/// 测试夹具：内存库 + 管理面（可控时钟 + Argon2id 口令登录会话）。
struct AdminHarness {
    admin_url: String,
    db: Arc<DeviceDb>,
    clock: Arc<ManualClock>,
    key: SigningKey,
    kid: String,
    ct: CancellationToken,
    /// 管理口令（夹具固定值）。
    password: String,
    /// 登录得到的 Bearer 会话令牌（惰性获取）。
    token: Option<String>,
}

#[derive(Debug)]
struct ProxyClock(Arc<ManualClock>);
impl Clock for ProxyClock {
    fn now_unix(&self) -> i64 {
        self.0.now_unix()
    }
}

#[allow(dead_code)]
/// M2 遗留静态令牌（M4 已废弃：管理面改 Argon2id 口令 + Bearer 会话）。
const ADMIN_TOKEN: &str = "integration-admin-token";
/// 夹具管理口令（M4：Argon2id 登录用；满足 minLength=12 + 非纯数字）。
const ADMIN_PASSWORD: &str = "integration-admin-password";

impl AdminHarness {
    async fn new() -> Self {
        Self::with_base_time(1_800_000_000).await
    }

    async fn with_base_time(now: i64) -> Self {
        let clock = ManualClock::new(now);
        let db = Arc::new(
            DeviceDb::open_in_memory(DynClock::new(ProxyClock(clock.clone())))
                .await
                .expect("内存库应可打开"),
        );
        let config = DaemonConfig::default();
        let ct = CancellationToken::new();
        // M4：管理面改 Argon2id 口令——预置初始口令哈希（夹具固定口令）
        let password = ADMIN_PASSWORD.to_string();
        let phc = lanhands::admin::password::hash_password(&password).expect("口令哈希失败");
        db.set_admin_config(lanhands::admin::PASSWORD_HASH_KEY, &phc)
            .await
            .expect("预置口令哈希失败");
        let router = build_admin_router_v4(
            Arc::new(DaemonState::new(
                "admin-test",
                db.clone(),
                DynClock::new(ProxyClock(clock.clone())),
            )),
            config,
            TaskRuntime::new(
                db.clone(),
                DynClock::new(ProxyClock(clock.clone())),
                ExecutorConfig::default(),
            ),
            ct.clone(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("管理面绑定失败");
        let addr = listener.local_addr().unwrap();
        let ct_spawn = ct.clone();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move { ct_spawn.cancelled_owned().await })
            .await
            .expect("管理面服务异常退出");
        });
        let key = lanhands::rng::generate_signing_key();
        let kid = kid_from_public_key(&key.verifying_key());
        Self {
            admin_url: format!("http://{addr}"),
            db,
            clock,
            key,
            kid,
            ct,
            password,
            token: None,
        }
    }

    /// 登录取 Bearer 会话令牌（M4：POST /admin/login）。
    async fn login(&mut self) -> String {
        if let Some(t) = &self.token {
            return t.clone();
        }
        let resp = self
            .client()
            .post(format!("{}/admin/login", self.admin_url))
            .json(&serde_json::json!({ "password": self.password }))
            .send()
            .await
            .expect("登录请求失败");
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "登录应 200");
        let body: Value = resp.json().await.expect("登录响应 JSON");
        let token = body["token"].as_str().expect("应返回 token").to_string();
        self.token = Some(token.clone());
        token
    }

    /// 生成配对码。
    fn pair_code(&self, ttl: i64) -> String {
        lanhands::pairing::make_pair_code(&lanhands::pairing::PairCodeParams {
            signing_key: &self.key,
            kid: &self.kid,
            public_key: &self.key.verifying_key(),
            scopes: &[],
            ws: &["/tmp/admin-ws".to_string()],
            ws_all: false,
            ttl_secs: ttl,
            clock: &DynClock::new(ProxyClock(self.clock.clone())),
        })
        .expect("生成配对码失败")
    }

    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }
}

/// preview：回显正确字段且**不落库**。
#[tokio::test(flavor = "multi_thread")]
async fn preview_echoes_grant_without_persisting() {
    let mut h = AdminHarness::new().await;
    let code = h.pair_code(300);

    let resp = h
        .client()
        .post(format!("{}/admin/pair/preview", h.admin_url))
        .header("authorization", format!("Bearer {}", h.login().await))
        .header("x-lanctl-client", "lanctl-test")
        .json(&serde_json::json!({ "code": code }))
        .send()
        .await
        .expect("preview 请求失败");

    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.expect("应返回 JSON");
    assert_eq!(body["granted_by"], h.kid, "grantedBy 应回显 kid: {body}");
    assert_eq!(body["scopes"][0], SCOPE_PAIR);
    assert_eq!(body["effective_scopes"], serde_json::json!(["sysinfo"]));
    assert_eq!(body["workspace"][0], "/tmp/admin-ws");
    assert_eq!(body["ws_all"], false);
    assert!(body["expires_at"].is_number());
    assert!(body["remaining_secs"].as_i64().unwrap_or(0) > 0);
    assert!(
        body["notice"].as_str().unwrap_or("").contains("不落库"),
        "应提示不落库: {body}"
    );

    // preview 不落库：trusted_keys 仍为空
    assert_eq!(h.db.list_keys().await.unwrap().len(), 0);
    h.ct.cancel();
}

/// confirm：落库 trusted_keys + 标记码已用。
#[tokio::test(flavor = "multi_thread")]
async fn confirm_persists_key_and_burns_code() {
    let mut h = AdminHarness::new().await;
    let code = h.pair_code(300);

    let resp = h
        .client()
        .post(format!("{}/admin/pair/confirm", h.admin_url))
        .header("authorization", format!("Bearer {}", h.login().await))
        .header("x-lanctl-client", "lanctl-test")
        .json(&serde_json::json!({ "code": code, "alias": "笔记本" }))
        .send()
        .await
        .expect("confirm 请求失败");

    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.expect("应返回 JSON");
    assert_eq!(body["key_id"], h.kid);
    assert_eq!(
        body["public_key_b64"],
        verifying_key_to_b64(&h.key.verifying_key())
    );
    // 配对码只声明 pair → 落库为最小权限 sysinfo（保守默认，见 pairing.rs 注释）
    assert_eq!(body["scopes"][0], lanhands::scope::SCOPE_SYSINFO);

    // 落库断言
    let keys = h.db.list_keys().await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key_id, h.kid);
    assert_eq!(keys[0].alias.as_deref(), Some("笔记本"));
    assert_eq!(keys[0].status, "active");

    // 用后即焚：同码再 confirm → 409 busy
    let again = h
        .client()
        .post(format!("{}/admin/pair/confirm", h.admin_url))
        .header("authorization", format!("Bearer {}", h.login().await))
        .header("x-lanctl-client", "lanctl-test")
        .json(&serde_json::json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), reqwest::StatusCode::CONFLICT);
    let body: Value = again.json().await.unwrap();
    assert_eq!(body["error"]["code"], "busy");
    h.ct.cancel();
}

/// 过期码 → 409 busy。
#[tokio::test(flavor = "multi_thread")]
async fn expired_pair_code_is_conflict() {
    let mut h = AdminHarness::new().await;
    let code = h.pair_code(300);
    // 拨到过期之后
    h.clock.advance(301);

    let resp = h
        .client()
        .post(format!("{}/admin/pair/confirm", h.admin_url))
        .header("authorization", format!("Bearer {}", h.login().await))
        .header("x-lanctl-client", "lanctl-test")
        .json(&serde_json::json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "busy");
    // 过期码不落库
    assert_eq!(h.db.list_keys().await.unwrap().len(), 0);
    h.ct.cancel();
}

/// 篡改码 → 400 bad_request（公钥/有效期被改后语义异常）。
#[tokio::test(flavor = "multi_thread")]
async fn tampered_pair_code_is_rejected() {
    let mut h = AdminHarness::new().await;
    let code = h.pair_code(300);
    let mut parts: Vec<String> = code.split('.').map(str::to_string).collect();
    // 篡改 payload 段（改公钥声明）
    let payload_json: Value =
        serde_json::from_slice(&base64_decode(&parts[1])).expect("payload 应为 JSON");
    let mut tampered_payload = payload_json.clone();
    tampered_payload["pk"] =
        Value::String("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string());
    parts[1] = base64_encode(&serde_json::to_vec(&tampered_payload).unwrap());
    let tampered = parts.join(".");

    let resp = h
        .client()
        .post(format!("{}/admin/pair/confirm", h.admin_url))
        .header("authorization", format!("Bearer {}", h.login().await))
        .header("x-lanctl-client", "lanctl-test")
        .json(&serde_json::json!({ "code": tampered }))
        .send()
        .await
        .unwrap();
    // 篡改后的公钥非法 → 400
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "bad_request");
    assert_eq!(h.db.list_keys().await.unwrap().len(), 0);
    h.ct.cancel();
}

/// 管理令牌错误 → 401；未配置 token → 403。
#[tokio::test(flavor = "multi_thread")]
async fn admin_token_is_enforced() {
    let h = AdminHarness::new().await;
    let code = h.pair_code(300);

    // 无令牌
    let resp = h
        .client()
        .post(format!("{}/admin/pair/preview", h.admin_url))
        .json(&serde_json::json!({ "code": code.clone() }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 错令牌
    let resp = h
        .client()
        .post(format!("{}/admin/pair/preview", h.admin_url))
        .header("authorization", "Bearer wrong-token")
        .json(&serde_json::json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_write_endpoints_require_session() {
    // M4 语义：无口令哈希（首启未初始化）→ login 403；
    // 无 Bearer 会话访问受保护端点 → 401（避免默认无鉴权暴露）
    let clock = ManualClock::new(1_800_000_000);
    let db = Arc::new(
        DeviceDb::open_in_memory(DynClock::new(ProxyClock(clock.clone())))
            .await
            .unwrap(),
    );
    let config = DaemonConfig::default();
    let dyn_clock = DynClock::new(ProxyClock(clock.clone()));
    let router = build_admin_router_v4(
        Arc::new(DaemonState::new("no-token", db.clone(), dyn_clock.clone())),
        config,
        TaskRuntime::new(db, dyn_clock, ExecutorConfig::default()),
        CancellationToken::new(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 首启（无口令哈希）：login 应 403 bad_request（提示用一次性口令）
    let resp = client
        .post(format!("http://{addr}/admin/login"))
        .json(&serde_json::json!({ "password": "whatever" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "bad_request");

    // 无 Bearer 会话：受保护端点 401
    let resp = client
        .post(format!("http://{addr}/admin/pair/preview"))
        .json(&serde_json::json!({ "code": "x.y.z" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
}

/// base64url 解码（测试辅助）。
fn base64_decode(input: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .expect("base64url 解码失败")
}

/// base64url 编码（测试辅助）。
fn base64_encode(input: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(input)
}

/// 凭证模块与配对码的 kid 一致性（回归护栏）。
#[tokio::test(flavor = "multi_thread")]
async fn pair_code_kid_matches_derived_kid() {
    let h = AdminHarness::new().await;
    let code = h.pair_code(300);
    let (header, _) = credential::decode_unverified(&code).expect("应可解码");
    assert_eq!(header.kid, h.kid);
    assert_eq!(
        kid_from_public_key(&h.key.verifying_key()),
        h.kid,
        "kid 派生应稳定"
    );
    h.ct.cancel();
}
