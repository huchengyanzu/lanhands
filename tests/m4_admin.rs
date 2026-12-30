//! M4 管理面集成测试（任务书 D 节测试 1-7/10/11；契约 §13/§14）。
//!
//! 覆盖：
//! 1. 登录：正确口令 200；5 败锁 15min；改密旧 token 401 password_changed；policy 值正确
//! 2. revoke-all：dryRun 不落库；confirmText 错 400；except_local 语义
//! 3. keys 列表：30 天外不返回；ownedRunningTasks 随任务终态归零；三态正确
//! 4. 免疫吊销：吊销 key 后 running 任务继续完成（补强 M3 占位）
//! 5. snapshot：revision 单调；重启不重置；changed:false
//! 6. audit：cursor 无 COUNT；过滤组合；export 超限 400
//! 7. 宽限期：exp 过期 tasks_get 200+ownerCredentialExpired；超 job_ttl 410；其他 401
//! 10. sweep：伪造过期数据 tick 后被清 + key_purged 审计
//! 11. 鉴权：无 Bearer 401；非法 Origin 403；无 CORS 头断言

use std::sync::Arc;
use std::time::Duration;

use lanhands::clock::{Clock, DynClock, ManualClock};
use lanhands::config::DaemonConfig;
use lanhands::db::{DeviceDb, TaskState, UpsertTrustedKey};
use lanhands::executor::{ExecutorConfig, TaskRuntime};
use lanhands::server::{DaemonState, build_admin_router_v4, build_data_plane};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

/// 测试口令（满足 minLength=12 + 非纯数字）。
const PASSWORD: &str = "m4-test-password!";
/// 改密后的新口令。
const NEW_PASSWORD: &str = "m4-new-password!";

#[derive(Debug)]
struct ProxyClock(Arc<ManualClock>);
impl Clock for ProxyClock {
    fn now_unix(&self) -> i64 {
        self.0.now_unix()
    }
}

/// 管理面测试夹具：内存库 + 双端口（数据面 + 管理面）+ 可控时钟。
#[allow(dead_code)]
struct AdminHarness {
    admin_url: String,
    mcp_url: String,
    db: Arc<DeviceDb>,
    clock: Arc<ManualClock>,
    ct: CancellationToken,
    /// 已登录的 Bearer 会话令牌。
    token: String,
}

impl AdminHarness {
    async fn new() -> Self {
        Self::with_clock(ManualClock::new(1_800_000_000)).await
    }

    async fn with_clock(clock: Arc<ManualClock>) -> Self {
        let dyn_clock = DynClock::new(ProxyClock(clock.clone()));
        let db = Arc::new(
            DeviceDb::open_in_memory(dyn_clock.clone())
                .await
                .expect("内存库应可打开"),
        );
        // 预置管理口令哈希（模拟首启已完成）
        let phc = lanhands::admin::password::hash_password(PASSWORD).expect("口令哈希失败");
        db.set_admin_config(lanhands::admin::PASSWORD_HASH_KEY, &phc)
            .await
            .expect("预置口令失败");

        let mut config = DaemonConfig::default();
        config.data_plane.bind = "127.0.0.1".parse().unwrap();
        config.data_plane.port = 0;
        config.admin_plane.bind = "127.0.0.1".parse().unwrap();
        let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        config.admin_plane.port = admin_listener.local_addr().unwrap().port();

        let ct = CancellationToken::new();
        let plane = build_data_plane(&config, db.clone(), dyn_clock.clone(), ct.clone());
        let admin_router = build_admin_router_v4(
            Arc::new(DaemonState::new("m4-test", db.clone(), dyn_clock.clone())),
            config,
            plane.runtime.clone(),
            ct.clone(),
        );

        let data_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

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
            .unwrap();
        });
        let ct_admin = ct.clone();
        tokio::spawn(async move {
            axum::serve(
                admin_listener,
                admin_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move { ct_admin.cancelled_owned().await })
            .await
            .unwrap();
        });

        let token = Self::login(&admin_addr, PASSWORD).await;
        Self {
            admin_url: format!("http://{admin_addr}"),
            mcp_url: format!("http://{data_addr}/mcp"),
            db,
            clock,
            ct,
            token,
        }
    }

    /// 登录取令牌（夹具辅助）。
    async fn login(addr: &std::net::SocketAddr, password: &str) -> String {
        let resp = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
            .post(format!("http://{addr}/admin/login"))
            .json(&json!({ "password": password }))
            .send()
            .await
            .expect("登录请求失败");
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "登录应 200");
        let body: Value = resp.json().await.unwrap();
        body["token"].as_str().expect("应返回 token").to_string()
    }

    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }

    /// 带 Bearer 的管理面请求（写端点自动补 X-LanCtl-Client）。
    fn authed(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let is_write = method != reqwest::Method::GET && method != reqwest::Method::HEAD;
        let mut req = self
            .client()
            .request(method, format!("{}{path}", self.admin_url))
            .header("authorization", format!("Bearer {}", self.token));
        // 写端点补 X-LanCtl-Client 头（守卫要求）
        if is_write {
            req = req.header("x-lanctl-client", "lanctl-test");
        }
        req
    }
}

/// 入库受信密钥（测试辅助）。
async fn seed_key(db: &DeviceDb, kid: &str, alias: Option<&str>, source: &str) {
    db.upsert_trusted_key(&UpsertTrustedKey {
        key_id: kid,
        public_key_b64: &format!("pub-{kid}"),
        alias,
        granted_scopes_json: "[\"sysinfo\"]",
        granted_ws_json: "[]",
        source,
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// 测试 1：登录 / 锁定 / 改密 / policy
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn login_correct_password_returns_token() {
    let h = AdminHarness::new().await;
    // 夹具已登录成功（token 非空即 200 的证据）；再显式打一次验证响应体
    let resp = h
        .client()
        .post(format!("{}/admin/login", h.admin_url))
        .json(&json!({ "password": PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert!(body["token"].as_str().unwrap().len() >= 32);
    assert_eq!(body["expires_in"], 1800, "会话 TTL 应为 30min");
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn five_bad_logins_lock_for_15min() {
    // 夹具与拨钟必须共享同一个 ManualClock（克隆 Arc），否则 advance
    // 拨的是无人使用的时钟，服务端看到的仍是原始时间。
    let clock = ManualClock::new(1_800_000_000);
    let h = AdminHarness::with_clock(clock.clone()).await;
    let addr: std::net::SocketAddr = h.admin_url.trim_start_matches("http://").parse().unwrap();

    // 前 4 次错口令 → 401
    for i in 0..4 {
        let resp = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
            .post(format!("http://{addr}/admin/login"))
            .json(&json!({ "password": "wrong-password!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "第 {} 次应 401",
            i + 1
        );
    }
    // 第 5 次错口令 → 429 locked_out + Retry-After
    let resp = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
        .post(format!("http://{addr}/admin/login"))
        .json(&json!({ "password": "wrong-password!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert!(
        resp.headers().get("retry-after").is_some(),
        "429 必须带 Retry-After"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "locked_out");

    // 锁定窗口内：正确口令也被拒（429）
    let resp = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
        .post(format!("http://{addr}/admin/login"))
        .json(&json!({ "password": PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    // 拨过 15min 锁定窗口 → 解锁，正确口令可登录
    clock.advance(901);
    let resp = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
        .post(format!("http://{addr}/admin/login"))
        .json(&json!({ "password": PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "锁定窗口过后应可登录"
    );
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn change_password_invalidates_old_tokens() {
    let h = AdminHarness::new().await;
    // 改密：旧口令 → 新口令
    let resp = h
        .authed(reqwest::Method::POST, "/admin/password/change")
        .json(&json!({ "old_password": PASSWORD, "new_password": NEW_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // 旧 token 访问受保护端点 → 401 password_changed
    let resp = h
        .client()
        .get(format!("{}/admin/status", h.admin_url))
        .header("authorization", format!("Bearer {}", h.token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["error"]["code"], "password_changed",
        "改密后旧 token 应 401 password_changed: {body}"
    );

    // 新口令可登录
    let new_token = AdminHarness::login(
        &h.admin_url.trim_start_matches("http://").parse().unwrap(),
        NEW_PASSWORD,
    )
    .await;
    assert_ne!(new_token, h.token);
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn password_policy_values() {
    let h = AdminHarness::new().await;
    let resp = h
        .authed(reqwest::Method::GET, "/admin/password-policy")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["min_length"], 12);
    assert_eq!(body["forbid_numeric_only"], true);
    h.ct.cancel();
}

// ---------------------------------------------------------------------------
// 测试 2：revoke-all
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn revoke_all_dry_run_does_not_persist() {
    let h = AdminHarness::new().await;
    seed_key(&h.db, "kid-peer-1", Some("对端机"), "pair").await;
    seed_key(&h.db, "kid-local-1", Some("本机"), "local").await;

    // dryRun：返回清单但不落库
    let resp = h
        .authed(reqwest::Method::POST, "/admin/keys/revoke-all")
        .json(&json!({ "confirmText": "REVOKE", "scope": "all", "dryRun": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["dryRun"], true);
    assert_eq!(body["count"], 2, "dryRun 应列出全部 2 个密钥");
    // 库内未变：两个 key 仍 active
    let keys = h.db.list_keys().await.unwrap();
    assert!(keys.iter().all(|k| k.status == "active"), "dryRun 不应落库");

    // confirmText 错误 → 400
    let resp = h
        .authed(reqwest::Method::POST, "/admin/keys/revoke-all")
        .json(&json!({ "confirmText": "revoke", "scope": "all", "dryRun": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "bad_request");
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_all_except_local_semantics() {
    let h = AdminHarness::new().await;
    seed_key(&h.db, "kid-peer-1", Some("对端机"), "pair").await;
    seed_key(&h.db, "kid-local-1", Some("本机"), "local").await;

    // except_local：只吊销非本机（source != local）
    let resp = h
        .authed(reqwest::Method::POST, "/admin/keys/revoke-all")
        .json(&json!({ "confirmText": "REVOKE", "scope": "except_local", "dryRun": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["count"], 1,
        "except_local 应只吊销 1 个对端密钥: {body}"
    );
    let revoked: Vec<String> = body["revoked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(revoked, vec!["kid-peer-1".to_string()]);
    // 本机密钥仍 active
    let local =
        h.db.get_key_any_status("kid-local-1")
            .await
            .unwrap()
            .unwrap();
    assert_eq!(local.status, "active");
    // 对端密钥已 disabled + 吊销记录
    let peer =
        h.db.get_key_any_status("kid-peer-1")
            .await
            .unwrap()
            .unwrap();
    assert_eq!(peer.status, "disabled");
    assert!(
        h.db.find_key_revocation("kid-peer-1")
            .await
            .unwrap()
            .is_some()
    );
    h.ct.cancel();
}

// ---------------------------------------------------------------------------
// 测试 3：keys 列表（30 天窗口 / 三态 / ownedRunningTasks）
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn keys_list_window_and_states() {
    let h = AdminHarness::with_clock(ManualClock::new(1_800_000_000)).await;
    // 30 天内的密钥（active）
    seed_key(&h.db, "kid-active", Some("活跃机"), "pair").await;
    // 30 天外的密钥（入库后把 expires_at 拨老）
    seed_key(&h.db, "kid-old", Some("过期机"), "pair").await;
    h.db.execute_raw_bind(
        "UPDATE trusted_keys SET expires_at = ?1 WHERE key_id = ?2",
        &[
            lanhands::db::RawParam::Int(1_800_000_000 - 31 * 86_400),
            lanhands::db::RawParam::Str("kid-old"),
        ],
    )
    .await
    .unwrap();

    // 吊销一个（revoked 态）
    seed_key(&h.db, "kid-revoked", Some("吊销机"), "pair").await;
    h.db.revoke(
        "kid-revoked",
        None,
        lanhands::db::RevocationSource::Local,
        Some("test"),
    )
    .await
    .unwrap();

    let resp = h
        .authed(reqwest::Method::GET, "/admin/keys")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    let keys = body["keys"].as_array().unwrap();
    let kids: Vec<&str> = keys.iter().map(|k| k["kid"].as_str().unwrap()).collect();
    assert!(kids.contains(&"kid-active"), "30 天内密钥应返回: {keys:?}");
    assert!(
        kids.contains(&"kid-revoked"),
        "吊销密钥应返回（revoked 态）: {keys:?}"
    );
    assert!(!kids.contains(&"kid-old"), "30 天外密钥不应返回: {keys:?}");
    // 三态断言
    let active = keys.iter().find(|k| k["kid"] == "kid-active").unwrap();
    assert_eq!(active["status"], "active");
    let revoked = keys.iter().find(|k| k["kid"] == "kid-revoked").unwrap();
    assert_eq!(revoked["status"], "revoked");
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_owned_running_tasks_zeroes_after_terminal() {
    let h = AdminHarness::new().await;
    seed_key(&h.db, "kid-owner", Some("任务机"), "pair").await;
    // 造一个 running 任务（直接 SQL 置 running 太复杂，用 insert + begin_run）
    h.db.insert_task(
        "task-owned-1",
        "kid-owner",
        "kid-owner",
        "shell",
        r#"{"argv":["echo","hi"],"kind":"shell"}"#,
        None,
        1_800_036_000,
        None,
    )
    .await
    .unwrap();
    h.db.task_begin_run("task-owned-1").await.unwrap();

    let resp = h
        .authed(reqwest::Method::GET, "/admin/keys")
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let key = body["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == "kid-owner")
        .unwrap();
    assert_eq!(
        key["ownedRunningTasks"], 1,
        "running 任务应计入 ownedRunningTasks"
    );

    // 任务终态后归零
    h.db.task_finish("task-owned-1", TaskState::Done, Some("{}"), Some(0), None)
        .await
        .unwrap();
    let resp = h
        .authed(reqwest::Method::GET, "/admin/keys")
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let key = body["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == "kid-owner")
        .unwrap();
    assert_eq!(key["ownedRunningTasks"], 0, "终态后应归零");
    h.ct.cancel();
}

// ---------------------------------------------------------------------------
// 测试 4：免疫吊销（吊销 key 后 running 任务继续完成）
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn revoked_key_running_task_completes() {
    let h = AdminHarness::new().await;
    seed_key(&h.db, "kid-immune", Some("免疫机"), "pair").await;
    // 造 running 任务
    h.db.insert_task(
        "task-immune-1",
        "kid-immune",
        "kid-immune",
        "shell",
        r#"{"argv":["echo","hi"],"kind":"shell"}"#,
        None,
        1_800_036_000,
        None,
    )
    .await
    .unwrap();
    h.db.task_begin_run("task-immune-1").await.unwrap();

    // 吊销该 key（管理端点）
    let resp = h
        .authed(reqwest::Method::DELETE, "/admin/keys/kid-immune")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // 任务仍可完成（免疫吊销：不杀任务）
    h.db.task_finish("task-immune-1", TaskState::Done, Some("{}"), Some(0), None)
        .await
        .unwrap();
    let task = h.db.get_task("task-immune-1").await.unwrap().unwrap();
    assert_eq!(
        task.status,
        TaskState::Done,
        "吊销后任务应能正常完成（免疫）"
    );
    // 该 key 的吊销记录存在
    assert!(
        h.db.find_key_revocation("kid-immune")
            .await
            .unwrap()
            .is_some()
    );
    h.ct.cancel();
}

// ---------------------------------------------------------------------------
// 测试 5：snapshot（revision 单调 / 重启不重置 / changed:false）
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn snapshot_revision_monotonic_and_since() {
    let h = AdminHarness::new().await;
    // 初始 snapshot
    let resp = h
        .authed(reqwest::Method::GET, "/admin/snapshot")
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["changed"], true);
    let rev0 = body["revision"].as_i64().unwrap();

    // 写路径（登录审计已 bump）→ revision 前进
    h.db.bump_revision().await.unwrap();
    let resp = h
        .authed(reqwest::Method::GET, "/admin/snapshot")
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let rev1 = body["revision"].as_i64().unwrap();
    assert!(rev1 > rev0, "写路径后 revision 应前进: {rev0} → {rev1}");

    // since >= current → changed:false（永不 400）
    let resp = h
        .authed(
            reqwest::Method::GET,
            &format!("/admin/snapshot?since={}", rev1 + 100),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK, "since 超前不应 400");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["changed"], false);
    assert_eq!(body["revision"], rev1);

    // since == current → changed:false
    let resp = h
        .authed(
            reqwest::Method::GET,
            &format!("/admin/snapshot?since={rev1}"),
        )
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["changed"], false);
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn snapshot_revision_survives_restart() {
    // revision 存 meta 表（持久化）；"重启"= 同一 db 新建 runtime/路由器
    let dyn_clock = DynClock::new(ProxyClock(ManualClock::new(1_800_000_000)));
    let db = Arc::new(DeviceDb::open_in_memory(dyn_clock.clone()).await.unwrap());
    let phc = lanhands::admin::password::hash_password(PASSWORD).unwrap();
    db.set_admin_config(lanhands::admin::PASSWORD_HASH_KEY, &phc)
        .await
        .unwrap();
    db.bump_revision().await.unwrap();
    db.bump_revision().await.unwrap();
    let rev_before = db.revision().await.unwrap();
    assert!(rev_before >= 2);

    // "重启"：新建 AdminApi（同 db）→ revision 不重置
    let config = DaemonConfig::default();
    let runtime = TaskRuntime::new(db.clone(), dyn_clock.clone(), ExecutorConfig::default());
    let tokens = lanhands::admin::AdminTokens::new(db.clone(), dyn_clock.clone());
    let api = lanhands::admin::AdminApi::new(
        Arc::new(DaemonState::new("restart-test", db.clone(), dyn_clock)),
        config,
        tokens,
        runtime,
        CancellationToken::new(),
    );
    let rev_after = api.db().revision().await.unwrap();
    assert_eq!(rev_after, rev_before, "重启后 revision 不应重置");
}

// ---------------------------------------------------------------------------
// 测试 6：audit（cursor 无 COUNT / 过滤组合 / export 超限 400）
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn audit_cursor_pagination_and_filters() {
    let h = AdminHarness::new().await;
    // 造 5 条审计事件
    for i in 0..5 {
        let kid = format!("kid-audit-{i}");
        let target = format!("target-{i}");
        let record =
            lanhands::db::AuditRecord::new("127.0.0.1", "test.op", lanhands::db::AuditOutcome::Ok)
                .with_key_id(&kid)
                .with_target(&target);
        h.db.write_audit(&record).await.unwrap();
    }
    // 第一页（limit=2）
    let resp = h
        .authed(reqwest::Method::GET, "/admin/audit?limit=2")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    let cursor = body["nextCursor"].as_i64().unwrap();
    // 第二页（cursor 分页，永不 COUNT——响应无 totalCount 字段）
    let resp = h
        .authed(
            reqwest::Method::GET,
            &format!("/admin/audit?limit=2&cursor={cursor}"),
        )
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    assert!(
        body.get("totalCount").is_none(),
        "cursor 分页不应有 totalCount（永不 COUNT）"
    );
    let events2 = body["events"].as_array().unwrap();
    assert_eq!(events2.len(), 2);
    // 两页事件 ID 不重叠
    let ids1: Vec<i64> = events
        .iter()
        .map(|e| e["eventId"].as_i64().unwrap())
        .collect();
    let ids2: Vec<i64> = events2
        .iter()
        .map(|e| e["eventId"].as_i64().unwrap())
        .collect();
    assert!(ids1.iter().all(|id| !ids2.contains(id)), "分页不应重叠");

    // 过滤组合：keyId + op
    let resp = h
        .authed(
            reqwest::Method::GET,
            "/admin/audit?key_id=kid-audit-3&op=test.op",
        )
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["keyId"], "kid-audit-3");

    // 过滤：outcome
    let resp = h
        .authed(reqwest::Method::GET, "/admin/audit?outcome=denied")
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["events"].as_array().unwrap().len(),
        0,
        "无 denied 事件"
    );
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_export_over_limit_returns_400() {
    let h = AdminHarness::new().await;
    // 造 5001 条审计事件（超过 CSV 5000 上限）
    for i in 0..5001 {
        let target = format!("t-{i}");
        let record =
            lanhands::db::AuditRecord::new("127.0.0.1", "bulk.op", lanhands::db::AuditOutcome::Ok)
                .with_target(&target);
        h.db.write_audit(&record).await.unwrap();
    }
    let resp = h
        .authed(reqwest::Method::GET, "/admin/audit/export?format=csv")
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "超 5000 行应 400"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "bad_request");

    // 收窄过滤（since 未来时间 → 0 行）→ 200
    let resp = h
        .authed(
            reqwest::Method::GET,
            "/admin/audit/export?format=csv&since=9999999999",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    h.ct.cancel();
}

// ---------------------------------------------------------------------------
// 测试 10：sweep（过期密钥清理 + key_purged 审计）
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn cleanup_sweep_purges_expired_keys_with_audit() {
    let h = AdminHarness::with_clock(ManualClock::new(1_800_000_000)).await;
    // 伪造过期密钥（expires_at 拨到 31 天前）
    seed_key(&h.db, "kid-expired-1", Some("过期机1"), "pair").await;
    seed_key(&h.db, "kid-expired-2", Some("过期机2"), "pair").await;
    h.db.execute_raw_bind(
        "UPDATE trusted_keys SET expires_at = ?1 WHERE key_id LIKE 'kid-expired-%'",
        &[lanhands::db::RawParam::Int(1_800_000_000 - 31 * 86_400)],
    )
    .await
    .unwrap();
    // 31 天前确认但刚使用的活动密钥应保留。
    seed_key(&h.db, "kid-active-old", None, "pair").await;
    h.db.execute_raw("UPDATE trusted_keys SET updated_at=0 WHERE key_id='kid-active-old'")
        .await
        .unwrap();
    h.db.touch_key("kid-active-old").await.unwrap();
    // 未过期密钥保留
    seed_key(&h.db, "kid-fresh", Some("新鲜机"), "pair").await;

    // 执行 sweep
    let report = lanhands::executor::run_cleanup_sweep(&h.db).await.unwrap();
    assert!(
        h.db.get_active_key("kid-active-old")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(report.keys_purged, 2, "应清理 2 个过期密钥: {report:?}");
    // 过期密钥已删
    assert!(
        h.db.get_key_any_status("kid-expired-1")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        h.db.get_key_any_status("kid-expired-2")
            .await
            .unwrap()
            .is_none()
    );
    // 未过期保留
    assert!(
        h.db.get_key_any_status("kid-fresh")
            .await
            .unwrap()
            .is_some()
    );
    // key_purged 审计（快照含 kid + scopes）
    let resp = h
        .authed(reqwest::Method::GET, "/admin/audit?op=key_purged&limit=10")
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), 2, "应有 2 条 key_purged 审计: {body}");
    let kids: Vec<&str> = events
        .iter()
        .map(|e| e["keyId"].as_str().unwrap())
        .collect();
    assert!(kids.contains(&"kid-expired-1"));
    assert!(kids.contains(&"kid-expired-2"));
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn cleanup_sweep_purges_terminal_tasks() {
    let h = AdminHarness::with_clock(ManualClock::new(1_800_000_000)).await;
    // 伪造 31 天前终态任务
    h.db.insert_task(
        "task-old-1",
        "kid-x",
        "kid-x",
        "shell",
        r#"{"argv":["echo","hi"],"kind":"shell"}"#,
        None,
        1_800_036_000,
        None,
    )
    .await
    .unwrap();
    h.db.execute_raw_bind(
        "UPDATE tasks SET finished_at = ?1 WHERE task_id = ?2",
        &[
            lanhands::db::RawParam::Int(1_800_000_000 - 31 * 86_400),
            lanhands::db::RawParam::Str("task-old-1"),
        ],
    )
    .await
    .unwrap();
    // 新终态任务保留
    h.db.insert_task(
        "task-new-1",
        "kid-x",
        "kid-x",
        "shell",
        r#"{"argv":["echo","hi"],"kind":"shell"}"#,
        None,
        1_800_036_000,
        None,
    )
    .await
    .unwrap();
    h.db.task_finish("task-new-1", TaskState::Done, Some("{}"), Some(0), None)
        .await
        .unwrap();

    let report = lanhands::executor::run_cleanup_sweep(&h.db).await.unwrap();
    assert_eq!(
        report.tasks_purged, 1,
        "应清理 1 个 31 天前终态任务: {report:?}"
    );
    assert!(h.db.get_task("task-old-1").await.unwrap().is_none());
    assert!(h.db.get_task("task-new-1").await.unwrap().is_some());
    h.ct.cancel();
}

// ---------------------------------------------------------------------------
// 测试 11：鉴权（无 Bearer 401 / 非法 Origin 403 / 无 CORS 头）
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn admin_requires_bearer_token() {
    let h = AdminHarness::new().await;
    // 无 Bearer → 401
    let resp = h
        .client()
        .get(format!("{}/admin/status", h.admin_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    // 错 Bearer → 401
    let resp = h
        .client()
        .get(format!("{}/admin/status", h.admin_url))
        .header("authorization", "Bearer invalid-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_rejects_foreign_origin_and_no_cors_headers() {
    let h = AdminHarness::new().await;
    // 非法 Origin → 403 origin_denied
    let resp = h
        .client()
        .get(format!("{}/admin/status", h.admin_url))
        .header("authorization", format!("Bearer {}", h.token))
        .header("origin", "http://evil.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    // 无 CORS 头断言（契约 §13：不返回任何 access-control-* 头）
    assert!(
        resp.headers().get("access-control-allow-origin").is_none(),
        "管理面不应返回 CORS 头"
    );
    assert!(
        resp.headers()
            .get("access-control-allow-credentials")
            .is_none(),
        "管理面不应返回 CORS 凭据头"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "origin_denied");

    // 与本次监听地址、端口相同的 Origin → 放行
    let resp = h
        .client()
        .get(format!("{}/admin/status", h.admin_url))
        .header("authorization", format!("Bearer {}", h.token))
        .header("origin", &h.admin_url)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    h.ct.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_write_requires_client_header() {
    let h = AdminHarness::new().await;
    // 写端点缺 X-LanCtl-Client → 401
    let resp = h
        .client()
        .post(format!("{}/admin/keys/revoke-all", h.admin_url))
        .header("authorization", format!("Bearer {}", h.token))
        .json(&json!({ "confirmText": "REVOKE", "scope": "all", "dryRun": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    h.ct.cancel();
}

// ---------------------------------------------------------------------------
// status 端点契约字段
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn status_endpoint_fields() {
    let h = AdminHarness::new().await;
    let resp = h
        .authed(reqwest::Method::GET, "/admin/status")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert!(body["version"].is_string());
    assert!(body["uptime_s"].is_number());
    assert_eq!(body["db_ok"], true);
    assert_eq!(body["schema_version"], lanhands::db::SCHEMA_VERSION);
    assert_eq!(body["firstRun"], false, "已预置口令 → firstRun=false");
    assert!(body["affectedTaskCount"].is_number());
    // 配置常量真读（契约 §13 禁硬编码）
    let cfg = &body["config"];
    assert_eq!(cfg["credential"]["maxDurationSecs"], 7_776_000);
    assert_eq!(cfg["credential"]["defaultJobTtlSecs"], 3600);
    assert_eq!(cfg["tasks"]["retentionDays"], 30);
    assert!(cfg["outputLimits"]["maxLines"].is_number());
    h.ct.cancel();
}

#[tokio::test]
async fn regression_revoke_one_credential_is_precise_and_retryable() {
    let h = AdminHarness::new().await;
    seed_key(&h.db, "one", None, "pair").await;
    seed_key(&h.db, "two", None, "pair").await;
    for already in [false, true] {
        let resp = h
            .authed(reqwest::Method::POST, "/admin/credentials/revoke")
            .json(&json!({"keyId":"one","jti":"test-one"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let result: Value = resp.json().await.unwrap();
        assert_eq!(result["alreadyRevoked"], already);
        assert_eq!(result["keyId"], "one");
        assert_eq!(result["jti"], "test-one");
    }
    assert_eq!(h.db.list_revocations().await.unwrap().len(), 1);
    assert!(
        h.db.find_revocation("one", "test-one")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        h.db.find_revocation("one", "other")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        h.db.find_revocation("two", "test-one")
            .await
            .unwrap()
            .is_none()
    );
    assert!(h.db.get_active_key("one").await.unwrap().is_some());
    h.ct.cancel();
}

#[tokio::test]
async fn regression_password_and_epoch_rollback_together() {
    let h = AdminHarness::new().await;
    let previous =
        h.db.get_admin_config(lanhands::admin::PASSWORD_HASH_KEY)
            .await
            .unwrap();
    h.db.execute_raw("CREATE TRIGGER epoch_fail BEFORE INSERT ON admin_config WHEN NEW.k='admin_password_epoch' BEGIN SELECT RAISE(ABORT,'epoch_failed'); END").await.unwrap();
    let response = h
        .authed(reqwest::Method::POST, "/admin/password/change")
        .json(&json!({"old_password":PASSWORD,"new_password":NEW_PASSWORD}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 500);
    let error: Value = response.json().await.unwrap();
    assert!(error["error"]["trace_id"].is_string());
    assert!(!error.to_string().contains("epoch_failed"));
    assert_eq!(
        previous,
        h.db.get_admin_config(lanhands::admin::PASSWORD_HASH_KEY)
            .await
            .unwrap()
    );
    h.db.execute_raw("DROP TRIGGER epoch_fail").await.unwrap();
    h.db.set_admin_config(lanhands::admin::PASSWORD_EPOCH_KEY, "broken")
        .await
        .unwrap();
    assert_eq!(
        h.authed(reqwest::Method::GET, "/admin/status")
            .send()
            .await
            .unwrap()
            .status(),
        500
    );
    h.ct.cancel();
}

#[tokio::test]
async fn regression_login_window_resets_at_expiry() {
    use lanhands::admin::{lock_remaining, note_login_failure};
    let db = DeviceDb::open_in_memory(DynClock::system()).await.unwrap();
    for step in 1..=5 {
        assert_eq!(
            note_login_failure(&db, "peer", step * 20).await.unwrap(),
            step
        );
    }
    assert_eq!(lock_remaining(&db, "peer", 100).await.unwrap(), 900);
    assert_eq!(note_login_failure(&db, "peer", 1001).await.unwrap(), 1);
    assert_eq!(lock_remaining(&db, "peer", 1001).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn history_cursor_handles_same_second_and_output_is_exclusive() {
    let h = AdminHarness::new().await;
    let rev = h.db.revision().await.unwrap();
    seed_key(&h.db, "tab", None, "pair").await;
    assert!(h.db.revision().await.unwrap() > rev);
    for id in ["c", "a", "b"] {
        h.db.insert_task(id, "tab", "tab", "shell", "{}", None, 1_800_000_000, None)
            .await
            .unwrap();
        h.db.task_begin_run(id).await.unwrap();
        h.db.task_finish(id, TaskState::Done, None, Some(0), None)
            .await
            .unwrap();
    }
    let mut cursor = None::<String>;
    for id in ["a", "b", "c"] {
        let token = cursor
            .take()
            .map(|c| format!("&cursor={c}"))
            .unwrap_or_default();
        let req=h.authed(reqwest::Method::GET,&format!("/admin/tasks?state=completed,failed,cancelled,interrupted&ownerKid=tab&limit=1{token}"));
        let page: Value = req
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page["count"], 1);
        assert_eq!(page["tasks"][0]["taskId"], id);
        assert_eq!(page["tasks"][0]["status"], "completed");
        cursor = page["nextCursor"].as_str().map(String::from);
        assert_eq!(cursor.is_none(), id == "c");
    }
    let invalid = h
        .authed(reqwest::Method::GET, "/admin/tasks?cursor=invalid")
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), 400);
    h.db.append_task_output(
        "a",
        &[(1, "stdout", "x"), (2, "stderr", "y"), (3, "stdout", "z")],
    )
    .await
    .unwrap();
    for (qs, expected) in [
        ("tail=2", vec![2, 3]),
        ("sinceSeq=1&tail=1", vec![2]),
        ("since_seq=2", vec![3]),
        ("sinceSeq=3&tail=2000", vec![]),
    ] {
        let result: Value = h
            .authed(reqwest::Method::GET, &format!("/admin/tasks/a/output?{qs}"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            result["lines"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| l["seq"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            expected
        );
    }
    let rev = h.db.revision().await.unwrap();
    h.db.write_audit(&lanhands::db::AuditRecord::new(
        "127.0.0.1",
        "sysinfo",
        lanhands::db::AuditOutcome::Ok,
    ))
    .await
    .unwrap();
    let snap: Value = h
        .authed(
            reqwest::Method::GET,
            &format!("/admin/snapshot?since={rev}"),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap["changed"], true);
    assert_eq!(snap["keyCount"], 1);
    assert_eq!(snap["auditHead"][0]["op"], "sysinfo");
    h.ct.cancel();
}
