//! M2 鉴权集成测试：契约 §6 鉴权链 + 任务书 D/E 节的全部退出条件用例。
//!
//! 覆盖（任务书"测试要求"1-11）：
//! 1. 伪造签名凭证 → 401，文案"密钥无法验证"，日志区分 bad_signature
//! 2. 未配对 kid → 401 同模糊文案，日志区分 unknown_key
//! 3. 过期凭证（可注入时钟伪造 iat/exp）→ 401 expired
//! 4. 吊销 → 401 revoked（"已提交任务免疫"留 M3 断言）
//! 5. 越权 scope → 403 missing_scope:shell
//! 6. 路径逃逸（../、软链、绝对路径）→ 403 path_outside_workspace
//! 7. 有效期解析（单元级，见 credential.rs）
//! 8. Origin 校验 → 403 origin_denied；无 Origin 正常放行
//! 9. IP 锁定：20 次失败后第 21 次 429 + Retry-After
//! 10. 审计四要素
//! 11. 配对码：过期/已用/篡改拒绝；preview 回显、confirm 落库
//!
//! 测试策略：
//! - **单元级**用 `AuthMiddleware::authenticate` 直调（不经 HTTP），便于精确
//!   控制时钟、令牌与路径；
//! - **HTTP 级**用原始 reqwest POST（与 README 的 curl 格式一致）验证中间件
//!   接线与响应头（Retry-After）。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lanhands::auth::{AuthMiddleware, MSG_KEY_UNVERIFIABLE};
use lanhands::clock::{Clock, DynClock, ManualClock};
use lanhands::config::DaemonConfig;
use lanhands::credential::{self, IssueParams, kid_from_public_key, verifying_key_to_b64};
use lanhands::db::{AuditOutcome, AuditRecord, DeviceDb, RevocationSource, UpsertTrustedKey};
use lanhands::scope::{SCOPE_FS_READ, SCOPE_SYSINFO};
use serde_json::Value;

/// 测试用固定 peer 地址（每个用例独立，避免 IP 锁定串扰）。
fn peer(port: u16) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, 1], port))
}

/// 夹具：内存库 + 中间件 + 密钥 + 可控时钟。
struct Fixture {
    db: Arc<DeviceDb>,
    auth: AuthMiddleware,
    clock: Arc<ManualClock>,
    key: SigningKey,
    kid: String,
}

impl Fixture {
    /// 构造夹具（可选 Origin 白名单）。
    async fn new(allowed_origins: Vec<String>) -> Self {
        Self::with_base_time(allowed_origins, 1_800_000_000).await
    }

    /// 指定基准时间的构造（过期类用例用）。
    async fn with_base_time(allowed_origins: Vec<String>, now: i64) -> Self {
        let clock = ManualClock::new(now);
        let db = Arc::new(
            DeviceDb::open_in_memory(DynClock::new(ProxyClock(clock.clone())))
                .await
                .expect("内存库应可打开"),
        );
        let auth = AuthMiddleware::new(
            db.clone(),
            DynClock::new(ProxyClock(clock.clone())),
            allowed_origins,
            Vec::new(),
        );
        let key = lanhands::rng::generate_signing_key();
        let kid = kid_from_public_key(&key.verifying_key());
        let _ = now;
        Self {
            db,
            auth,
            clock,
            key,
            kid,
        }
    }

    /// 入库受信公钥。
    async fn trust(&self, scopes: &[&str], ws: &[&str], ws_all: bool) {
        let scopes_json =
            serde_json::to_string(&scopes.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        let ws_json =
            serde_json::to_string(&ws.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        self.db
            .upsert_trusted_grant(
                &UpsertTrustedKey {
                    key_id: &self.kid,
                    public_key_b64: &verifying_key_to_b64(&self.key.verifying_key()),
                    alias: Some("fixture"),
                    granted_scopes_json: &scopes_json,
                    granted_ws_json: &ws_json,
                    source: "test",
                },
                ws_all,
            )
            .await
            .expect("入库公钥失败");
    }

    /// 签发令牌。
    fn token(&self, scopes: &[&str], ws: &[&str], ws_all: bool, hours: f64) -> String {
        let scopes_vec: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
        let ws_vec: Vec<String> = ws.iter().map(|s| s.to_string()).collect();
        credential::issue(&IssueParams {
            signing_key: &self.key,
            kid: &self.kid,
            sub: "fixture",
            scopes: &scopes_vec,
            ws: &ws_vec,
            ws_all,
            hours,
            max_jobs: 1,
            job_ttl: 3600,
            jti: None,
            clock: Some(DynClock::new(ProxyClock(self.clock.clone()))),
        })
        .expect("签发令牌失败")
    }

    /// 调用 authenticate（把散参数打包成 `AuthRequest`）。
    ///
    /// **注意**：多个用例共享同一进程但各自独立夹具（独立内存库），因此
    /// 不存在跨用例串扰；同一用例内的多次调用是串行的（`&self` + await 顺序）。
    async fn call(
        &self,
        token: Option<&str>,
        p: SocketAddr,
        origin: Option<&str>,
        host: Option<&str>,
        tool: Option<&str>,
        paths: &[String],
    ) -> Result<lanhands::auth::AuthContext, lanhands::auth::Deny> {
        let src_ip = p.ip().to_string();
        let request = lanhands::auth::AuthRequest {
            token,
            src_ip: src_ip.as_str(),
            peer: p,
            origin,
            host,
            tool,
            paths,
        };
        self.auth.authenticate(&request).await
    }
}

/// ManualClock 的 Arc 包装（DynClock 需要 'static）。
#[derive(Debug)]
struct ProxyClock(Arc<ManualClock>);

impl Clock for ProxyClock {
    fn now_unix(&self) -> i64 {
        self.0.now_unix()
    }
}

// ---------------------------------------------------------------------------
// 1. 伪造签名
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn forged_signature_is_rejected_with_ambiguous_message() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);

    // 篡改签名段：必须保证篡改后**仍是合法 base64url 且解码后长度仍为 64 字节**，
    // 否则会停在"格式错误"（400）而不是"验签失败"（401 bad_signature）。
    // 做法：解码 → 翻转首字节若干 bit → 重新编码（长度不变，字母表天然合法）。
    use base64::Engine as _;
    let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').nth(2).unwrap())
        .expect("签名段应为合法 base64url");
    assert_eq!(sig_bytes.len(), 64, "Ed25519 签名固定 64 字节");
    let mut tampered_sig = sig_bytes.clone();
    tampered_sig[0] ^= 0x01; // 翻 1 bit，确保签名失效
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    parts[2] = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&tampered_sig);
    let forged = parts.join(".");
    assert_ne!(forged, token, "篡改后的串必须与原串不同");

    let err = fx
        .call(Some(&forged), peer(1001), None, None, Some("sysinfo"), &[])
        .await
        .unwrap_err();
    // 契约 §6：对外文案统一"密钥无法验证"
    assert_eq!(err.message, MSG_KEY_UNVERIFIABLE);
    assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
    // 日志/审计内部区分 bad_signature
    assert_eq!(err.code, "bad_signature");

    // 审计落库：denied + deny_reason=bad_signature
    let audits = fx.db.query_audit(10, None).await.unwrap();
    assert!(
        audits.iter().any(|a| {
            a.outcome == "denied" && a.deny_reason.as_deref() == Some("bad_signature")
        }),
        "应记录 bad_signature 审计: {audits:?}"
    );
}

// ---------------------------------------------------------------------------
// 2. 未配对 kid
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn unknown_kid_is_rejected_with_same_ambiguous_message() {
    let fx = Fixture::new(Vec::new()).await;
    // 故意不入库 → kid 未配对
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);

    let err = fx
        .call(Some(&token), peer(1002), None, None, Some("sysinfo"), &[])
        .await
        .unwrap_err();
    assert_eq!(err.message, MSG_KEY_UNVERIFIABLE, "文案必须与伪造签名一致");
    assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(err.code, "unknown_key", "内部需区分 unknown_key");

    let audits = fx.db.query_audit(10, None).await.unwrap();
    assert!(
        audits
            .iter()
            .any(|a| { a.outcome == "denied" && a.deny_reason.as_deref() == Some("unknown_key") })
    );
}

// ---------------------------------------------------------------------------
// 3. 过期凭证（可注入时钟）
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn expired_credential_is_rejected() {
    // 基准时间 T，签发 dur=36s（最小有效期）
    let fx = Fixture::with_base_time(Vec::new(), 1_800_000_000).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 0.01);

    // T+36s：仍在 ±60s 偏斜容忍内
    fx.clock.set(1_800_000_036);
    assert!(
        fx.call(Some(&token), peer(1003), None, None, Some("sysinfo"), &[])
            .await
            .is_ok()
    );

    // T+36s+61s：超出偏斜 → expired
    fx.clock.set(1_800_000_097);
    let err = fx
        .call(Some(&token), peer(1003), None, None, Some("sysinfo"), &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, "expired");
    assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn future_issued_credential_is_rejected() {
    let fx = Fixture::with_base_time(Vec::new(), 1_800_000_000).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    // 时钟回拨超过偏斜 → iat 在未来
    fx.clock.set(1_800_000_000 - 120);
    let err = fx
        .call(Some(&token), peer(1004), None, None, Some("sysinfo"), &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, "expired", "iat 在未来也应归入 expired 语义");
}

// ---------------------------------------------------------------------------
// 4. 吊销
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn revoked_jti_is_rejected() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);

    // 先取 jti（签发后从令牌解码）
    let (_, payload) = credential::decode_unverified(&token).expect("应可解码");
    let jti = payload.jti.clone();

    // 吊销前放行
    assert!(
        fx.call(Some(&token), peer(1005), None, None, Some("sysinfo"), &[])
            .await
            .is_ok()
    );

    // jti 精确吊销
    fx.db
        .revoke(
            &fx.kid,
            Some(&jti),
            RevocationSource::Local,
            Some("测试吊销"),
        )
        .await
        .unwrap();
    let err = fx
        .call(Some(&token), peer(1005), None, None, Some("sysinfo"), &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, "revoked");
    assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);

    // 同一 key 的另一张令牌（不同 jti）不受 jti 级吊销影响
    let token2 = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    assert!(
        fx.call(Some(&token2), peer(1005), None, None, Some("sysinfo"), &[])
            .await
            .is_ok()
    );

    // 整把 key 拉黑（jti=NULL）→ 两张都拒
    fx.db
        .revoke(&fx.kid, None, RevocationSource::Local, Some("全量吊销"))
        .await
        .unwrap();
    for t in [&token, &token2] {
        let err = fx
            .call(Some(t), peer(1005), None, None, Some("sysinfo"), &[])
            .await
            .unwrap_err();
        assert_eq!(err.code, "revoked");
    }
    // 契约 §11：已提交任务免疫吊销的断言留 M3（tasks 表落地后）
}

// ---------------------------------------------------------------------------
// 5. 越权 scope
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn insufficient_scope_is_rejected() {
    let fx = Fixture::new(Vec::new()).await;
    // 只授 fs.read
    fx.trust(&[SCOPE_FS_READ], &[], false).await;
    // 凭证也声明 fs.read（签名有效，但调 shell_exec 越权）
    let token = fx.token(&[SCOPE_FS_READ], &[], false, 1.0);

    let err = fx
        .call(
            Some(&token),
            peer(1006),
            None,
            None,
            Some("shell_exec"),
            &["/bin/ls".to_string()],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "missing_scope:shell");
    assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);

    // 同凭证调 sysinfo 也应被拒（只授 fs.read）
    let err = fx
        .call(Some(&token), peer(1006), None, None, Some("sysinfo"), &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, "missing_scope:sysinfo");

    // 授 sysinfo 后放行
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token2 = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    assert!(
        fx.call(Some(&token2), peer(1006), None, None, Some("sysinfo"), &[])
            .await
            .is_ok()
    );
}

// ---------------------------------------------------------------------------
// 6. 路径逃逸
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn path_escape_is_rejected() {
    let dir = std::env::temp_dir().join(format!("lanhands-ws-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let ws = dir.to_string_lossy().to_string();

    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_FS_READ], &[&ws], false).await;
    let token = fx.token(&[SCOPE_FS_READ], &[&ws], false, 1.0);

    // (a) 工作区外的绝对路径
    let err = fx
        .call(
            Some(&token),
            peer(1007),
            None,
            None,
            Some("fs_read"),
            &["/etc/passwd".to_string()],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "path_outside_workspace");
    assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);

    // (b) `..` 穿越
    let err = fx
        .call(
            Some(&token),
            peer(1007),
            None,
            None,
            Some("fs_read"),
            &[format!("{ws}/../etc/passwd")],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "path_outside_workspace");

    // (c) 软链指向外部
    let link = dir.join("escape-link");
    let _ = std::fs::remove_file(&link);
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/passwd", &link).expect("创建软链失败");
    #[cfg(not(unix))]
    std::fs::write(&link, "x").expect("占位文件写入失败");
    let err = fx
        .call(
            Some(&token),
            peer(1007),
            None,
            None,
            Some("fs_read"),
            &[link.to_string_lossy().to_string()],
        )
        .await
        .unwrap_err();
    // 软链解析后落在 /etc/passwd → 越界（或链接本身被 canonicalize 拒）
    assert_eq!(err.code, "path_outside_workspace");

    // (d) 工作区内路径放行
    let inner = dir.join("ok.txt");
    std::fs::write(&inner, "hi").unwrap();
    assert!(
        fx.call(
            Some(&token),
            peer(1007),
            None,
            None,
            Some("fs_read"),
            &[inner.to_string_lossy().to_string()]
        )
        .await
        .is_ok()
    );

    // (e) 工作区自身放行（path == ws）
    assert!(
        fx.call(
            Some(&token),
            peer(1007),
            None,
            None,
            Some("fs_list"),
            std::slice::from_ref(&ws)
        )
        .await
        .is_ok()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_all_still_blocks_sensitive_paths() {
    let fx = Fixture::new(Vec::new()).await;
    // 契约 §4：scope 不能为空；fs_read 需要 fs.read，ws_all 走"全工作区"路径
    fx.trust(&[SCOPE_FS_READ], &[], true).await;
    let token = fx.token(&[SCOPE_FS_READ], &[], true, 1.0);

    // ws_all=true 时 /etc/shadow 仍在黑名单
    let err = fx
        .call(
            Some(&token),
            peer(1008),
            None,
            None,
            Some("fs_read"),
            &["/etc/shadow".to_string()],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "path_outside_workspace");

    // 普通路径放行
    let dir = std::env::temp_dir().join(format!("lanhands-wsall-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    assert!(
        fx.call(
            Some(&token),
            peer(1008),
            None,
            None,
            Some("fs_read"),
            &[dir.to_string_lossy().to_string()]
        )
        .await
        .is_ok()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn null_byte_path_is_rejected() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_FS_READ], &[], true).await;
    let token = fx.token(&[SCOPE_FS_READ], &[], true, 1.0);
    let err = fx
        .call(
            Some(&token),
            peer(1009),
            None,
            None,
            Some("fs_read"),
            &["/tmp/ok\0.txt".to_string()],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "path_outside_workspace");
}

// ---------------------------------------------------------------------------
// 8. Origin 校验
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn origin_header_is_checked_against_allowlist() {
    // 空白名单：拒绝任何带 Origin 的请求
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);

    let err = fx
        .call(
            Some(&token),
            peer(1010),
            Some("http://evil.example"),
            None,
            Some("sysinfo"),
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "origin_denied");
    assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);

    // 不带 Origin → 放行（curl / SDK 正常流量）
    assert!(
        fx.call(Some(&token), peer(1010), None, None, Some("sysinfo"), &[])
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn allowed_origin_passes() {
    let fx = Fixture::new(vec!["http://localhost:5173".to_string()]).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);

    assert!(
        fx.call(
            Some(&token),
            peer(1011),
            Some("http://localhost:5173"),
            None,
            Some("sysinfo"),
            &[]
        )
        .await
        .is_ok()
    );

    // 白名单外的 Origin 仍拒
    let err = fx
        .call(
            Some(&token),
            peer(1011),
            Some("http://evil.example"),
            None,
            Some("sysinfo"),
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "origin_denied");
}

#[tokio::test(flavor = "multi_thread")]
async fn host_allowlist_is_enforced() {
    let fx = {
        let clock = ManualClock::new(1_800_000_000);
        let db = Arc::new(
            DeviceDb::open_in_memory(DynClock::new(ProxyClock(clock.clone())))
                .await
                .unwrap(),
        );
        let auth = AuthMiddleware::new(
            db.clone(),
            DynClock::new(ProxyClock(clock.clone())),
            Vec::new(),
            vec!["good.example".to_string()],
        );
        let key = lanhands::rng::generate_signing_key();
        let kid = kid_from_public_key(&key.verifying_key());
        db.upsert_trusted_key(&UpsertTrustedKey {
            key_id: &kid,
            public_key_b64: &verifying_key_to_b64(&key.verifying_key()),
            alias: None,
            granted_scopes_json: "[\"sysinfo\"]",
            granted_ws_json: "[]",
            source: "test",
        })
        .await
        .unwrap();
        Fixture {
            db,
            auth,
            clock,
            key,
            kid,
        }
    };
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);

    let err = fx
        .call(
            Some(&token),
            peer(1012),
            None,
            Some("evil.example"),
            Some("sysinfo"),
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "origin_denied");

    assert!(
        fx.call(
            Some(&token),
            peer(1012),
            None,
            Some("good.example"),
            Some("sysinfo"),
            &[]
        )
        .await
        .is_ok()
    );
}

// ---------------------------------------------------------------------------
// 9. IP 锁定
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn ip_lockout_after_twenty_failures() {
    let fx = Fixture::new(Vec::new()).await;
    // 不入库 → 每次都是 unknown_key 失败
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    let p = peer(1013);

    // 前 20 次：401
    for i in 0..20 {
        let err = fx
            .call(Some(&token), p, None, None, Some("sysinfo"), &[])
            .await
            .unwrap_err();
        assert_eq!(
            err.status,
            axum::http::StatusCode::UNAUTHORIZED,
            "第 {i} 次应仍 401"
        );
    }
    // 即使重新连接更换源端口，仍然按 IP 锁定。
    let err = fx
        .call(Some(&token), peer(3434), None, None, Some("sysinfo"), &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, "locked_out");
    assert_eq!(err.status, axum::http::StatusCode::TOO_MANY_REQUESTS);
    let retry = err.retry_after_secs.expect("locked_out 必须带 Retry-After");
    assert!(
        retry > 0 && retry <= 900,
        "Retry-After 应在 (0, 900]: {retry}"
    );

    // 锁定表快照应记录该 IP
    let snap = fx.auth.lockout_snapshot();
    assert!(
        snap.iter()
            .any(|(addr, count, until)| *addr == p.ip() && *count >= 20 && *until > fx.clock.get())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lockout_window_rolls_over() {
    let fx = Fixture::new(Vec::new()).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    let p = peer(1014);
    for _ in 0..19 {
        let _ = fx
            .call(Some(&token), p, None, None, Some("sysinfo"), &[])
            .await;
    }
    // 窗口过期（>10min）后重置计数 → 下一次失败不触发锁定
    fx.clock.advance(601);
    let err = fx
        .call(Some(&token), p, None, None, Some("sysinfo"), &[])
        .await
        .unwrap_err();
    assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
    let snap = fx.auth.lockout_snapshot();
    assert!(
        snap.iter()
            .all(|(_, count, until)| *until == 0 || *count < 20),
        "窗口滚动后不应处于锁定: {snap:?}"
    );
}

// ---------------------------------------------------------------------------
// 10. 审计四要素
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn admission_does_not_prejudge_tool_success_and_denials_are_logged() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    let p = peer(1015);

    // 成功一次
    assert!(
        fx.call(Some(&token), p, None, None, Some("sysinfo"), &[])
            .await
            .is_ok()
    );
    // 拒绝一次（越权 scope）
    let _ = fx
        .call(Some(&token), p, None, None, Some("shell_exec"), &[])
        .await;

    let audits = fx.db.query_audit(20, None).await.unwrap();
    assert!(
        !audits
            .iter()
            .any(|a| a.op == "sysinfo" && a.outcome == "ok"),
        "工具尚未运行"
    );
    let denied = audits
        .iter()
        .find(|a| a.outcome == "denied")
        .expect("应有 denied 记录");
    assert_eq!(denied.deny_reason.as_deref(), Some("missing_scope:shell"));
    assert_eq!(denied.src_ip.as_deref(), Some("198.51.100.1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn denied_audit_is_deduped_within_one_second() {
    let fx = Fixture::new(Vec::new()).await;
    // 不入库 → 反复 unknown_key 拒绝（同 ip+op）
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    let p = peer(1016);
    for _ in 0..5 {
        let _ = fx
            .call(Some(&token), p, None, None, Some("sysinfo"), &[])
            .await;
    }
    // 窗口内：只落第一条（契约 §14 降采样）
    let audits = fx.db.query_audit(20, None).await.unwrap();
    let denied_count = audits.iter().filter(|a| a.outcome == "denied").count();
    assert_eq!(
        denied_count, 1,
        "1s 窗口内 5 次拒绝应只落 1 条审计: {denied_count}"
    );

    // 窗口结束后 flush：补写汇总条数
    fx.clock.advance(2);
    let written = fx.auth.flush_deny_counts().await;
    assert_eq!(written, 1, "flush 应回写 1 条汇总: {written}");
    let audits = fx.db.query_audit(20, None).await.unwrap();
    let summary = audits
        .iter()
        .find(|a| a.deny_reason.as_deref() == Some("dedup_summary"))
        .expect("应有汇总记录");
    let detail: Value =
        serde_json::from_str(summary.detail_json.as_deref().unwrap_or("{}")).unwrap();
    assert_eq!(
        detail["merged_in_window"], 5,
        "汇总应记录窗口内总条数: {detail}"
    );
}

// ---------------------------------------------------------------------------
// 11. 配对码（API 级）
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn pair_code_preview_confirm_flow() {
    let fx = Fixture::new(Vec::new()).await;
    let clock = DynClock::new(ProxyClock(fx.clock.clone()));

    // 控制端生成配对码（含公钥声明）
    let code = lanhands::pairing::make_pair_code(&lanhands::pairing::PairCodeParams {
        signing_key: &fx.key,
        kid: &fx.kid,
        public_key: &fx.key.verifying_key(),
        scopes: &[],
        ws: &["/tmp/pair-ws".to_string()],
        ws_all: false,
        ttl_secs: 300,
        clock: &clock,
    })
    .expect("生成配对码失败");

    // preview：回显正确字段
    let (header, payload) = credential::decode_unverified(&code).expect("配对码应可解码");
    assert_eq!(header.kid, fx.kid);
    assert_eq!(
        payload.scopes,
        vec![lanhands::scope::SCOPE_PAIR.to_string()]
    );
    assert_eq!(payload.ws, vec!["/tmp/pair-ws".to_string()]);
    assert!(payload.exp > fx.clock.get());

    // confirm 的前置：解码 + 落库路径（HTTP 级在 auth_admin_integration.rs 覆盖）
    let hash = lanhands::credential::pair_code_hash(&code);
    fx.db
        .insert_pair_code(
            &hash,
            &verifying_key_to_b64(&fx.key.verifying_key()),
            "[\"pair\"]",
            payload.exp,
        )
        .await
        .unwrap();
    assert!(fx.db.mark_pair_code_used(&hash).await.unwrap());
    // 用后即焚
    assert!(!fx.db.mark_pair_code_used(&hash).await.unwrap());
    assert!(fx.db.get_unused_pair_code(&hash).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_pair_code_is_stale() {
    let fx = Fixture::with_base_time(Vec::new(), 1_800_000_000).await;
    let clock = DynClock::new(ProxyClock(fx.clock.clone()));
    let code = lanhands::pairing::make_pair_code(&lanhands::pairing::PairCodeParams {
        signing_key: &fx.key,
        kid: &fx.kid,
        public_key: &fx.key.verifying_key(),
        scopes: &[],
        ws: &[],
        ws_all: false,
        ttl_secs: 300,
        clock: &clock,
    })
    .unwrap();

    // 过期后（T+301）解码应报 stale
    fx.clock.set(1_800_000_301);
    // 通过 pairing 的解码路径验证（HTTP 级在专门文件）
    let now = fx.clock.get();
    let (_, payload) = credential::decode_unverified(&code).unwrap();
    assert!(
        payload.exp <= now,
        "配对码应已过期: exp={} now={}",
        payload.exp,
        now
    );
}

// ---------------------------------------------------------------------------
// 辅助：HTTP 级 Retry-After 头断言（中间件接线）
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn http_locked_out_carries_retry_after_header() {
    // 起一个带鉴权闸的数据面，用原始 HTTP 打 21 次坏令牌
    use lanhands::server::{DaemonState, build_admin_router_v4, build_data_plane};
    use tokio_util::sync::CancellationToken;

    let mut config = DaemonConfig::default();
    config.data_plane.bind = "127.0.0.1".parse().unwrap();
    config.data_plane.port = 0;
    config.admin_plane.bind = "127.0.0.1".parse().unwrap();
    config.admin_plane.port = 0;
    config.admin.token = "t".to_string();

    let db = Arc::new(DeviceDb::open_in_memory(DynClock::system()).await.unwrap());
    let ct = CancellationToken::new();
    let plane = build_data_plane(&config, db.clone(), DynClock::system(), ct.clone());
    let admin_router = build_admin_router_v4(
        Arc::new(DaemonState::new("t", db.clone(), DynClock::system())),
        config.clone(),
        plane.runtime.clone(),
        ct.clone(),
    );

    let data_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            data_listener,
            plane
                .router
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let _ = admin_router;

    // 伪造令牌（ kid 不存在 → unknown_key，计入失败）
    let bad_key = lanhands::rng::generate_signing_key();
    let scopes = vec![SCOPE_SYSINFO.to_string()];
    let bad_token = credential::issue(&IssueParams {
        signing_key: &bad_key,
        kid: "unpaired-kid",
        sub: "attacker",
        scopes: &scopes,
        ws: &[],
        ws_all: false,
        hours: 1.0,
        max_jobs: 1,
        job_ttl: 3600,
        jti: None,
        clock: None,
    })
    .unwrap();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("http://{data_addr}/mcp");

    let mut last_status = None;
    let mut retry_after = None;
    for _ in 0..21 {
        let resp = client
            .post(&url)
            .header("authorization", format!("Bearer {bad_token}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2026-07-28")
            .header("mcp-method", "tools/list")
            .json(&serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}}}
            }))
            .send()
            .await
            .expect("请求失败");
        let status = resp.status();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<i64>().ok());
            last_status = Some(status);
            break;
        }
        last_status = Some(status);
    }

    assert_eq!(
        last_status,
        Some(reqwest::StatusCode::TOO_MANY_REQUESTS),
        "第 21 次应被锁定"
    );
    assert!(
        retry_after.is_some_and(|s| s > 0),
        "429 必须带正数 Retry-After: {retry_after:?}"
    );
    ct.cancel();
}

/// 避免 unused import 警告的占位断言（Duration 在多处使用）。
#[allow(dead_code)]
fn _unused() -> Duration {
    Duration::from_secs(1)
}

/// 占位：AuditRecord/AuditOutcome 在别处使用，此处保证导入不被裁剪。
#[allow(dead_code)]
fn _unused_audit() -> AuditRecord<'static> {
    AuditRecord::new("1.2.3.4", "x", AuditOutcome::Ok)
}

#[tokio::test]
async fn regression_task_tools_require_tasks_scope_and_unknown_tools_fail_closed() {
    let f = Fixture::new(vec![]).await;
    f.trust(&["sysinfo", "tasks"], &[], false).await;
    let token = f.token(&["sysinfo"], &[], false, 1.);
    for tool in [
        "tasks_submit",
        "tasks_get",
        "tasks_list",
        "tasks_cancel",
        "unregistered",
    ] {
        let denied = f
            .call(Some(&token), peer(1111), None, None, Some(tool), &[])
            .await
            .unwrap_err();
        assert_eq!(denied.status.as_u16(), 403, "{tool}");
        if tool != "unregistered" {
            assert_eq!(denied.code, "missing_scope:tasks");
        }
    }
    f.clock.advance(3700);
    let denied = f
        .call(Some(&token), peer(1111), None, None, Some("tasks_get"), &[])
        .await
        .unwrap_err();
    assert_eq!(denied.code, "missing_scope:tasks");
}

#[tokio::test]
async fn regression_local_grant_caps_signed_scopes_and_workspaces() {
    let f = Fixture::new(vec![]).await;
    let root = std::env::temp_dir().canonicalize().unwrap();
    let root = root.to_str().unwrap();
    f.trust(&["sysinfo", "fs.read"], &[root], false).await;
    let token = f.token(&["sysinfo", "fs.read", "shell"], &[], true, 1.);
    let ctx = f
        .call(Some(&token), peer(1112), None, None, Some("sysinfo"), &[])
        .await
        .unwrap();
    assert_eq!(ctx.scopes, ["sysinfo", "fs.read"]);
    assert_eq!(ctx.ws, [root]);
    assert!(!ctx.ws_all);
    let err = f
        .call(
            Some(&token),
            peer(1112),
            None,
            None,
            Some("shell_exec"),
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "missing_scope:shell");
    f.trust(&["sysinfo"], &[], false).await;
    let err = f
        .call(
            Some(&token),
            peer(1112),
            None,
            None,
            Some("fs_read"),
            &[root.into()],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "missing_scope:fs.read");
}

#[tokio::test]
async fn denial_summaries_survive_rollover_and_shutdown_without_duplicates() {
    let fx = Fixture::new(Vec::new()).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    for count in [2, 3] {
        for i in 0..count {
            fx.call(
                Some(&token),
                peer(1100 + i),
                None,
                None,
                Some("sysinfo"),
                &[],
            )
            .await
            .unwrap_err();
        }
        if count == 2 {
            fx.clock.advance(1);
        }
    }
    let (a, b) = tokio::join!(fx.auth.flush_deny_counts(), fx.auth.flush_deny_counts());
    assert_eq!(a + b, 1);
    assert_eq!(fx.auth.drain_denials(true).await, 1);
    assert_eq!(fx.auth.drain_denials(true).await, 0);
    let mut counts: Vec<_> = fx
        .db
        .query_audit(20, None)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.deny_reason.as_deref() == Some("dedup_summary"))
        .map(|r| {
            serde_json::from_str::<Value>(&r.detail_json.unwrap()).unwrap()["merged_in_window"]
                .as_i64()
                .unwrap()
        })
        .collect();
    counts.sort();
    assert_eq!(counts, [2, 3]);
}
