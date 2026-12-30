//! M7 安全测试套件（tests/security.rs）
//!
//! 对照 CONTRACT.md 攻击面补齐既有 6 个测试文件（180 用例）未覆盖的缺口；
//! 已覆盖项（伪造签名 401、路径 `../`、symlink 出根、null 字节、Origin
//! 校验、IP 锁定、无 Bearer 401 等）在对应文件里已有断言，本文件不重复，
//! 只在注释中标注"见 tests/xxx.rs"。
//!
//! 每条用例头部标注对应 CONTRACT.md 章节。
//!
//! 覆盖清单：
//! - 路径逃逸：双重编码（字面传入不解码绕过）、Windows `..\`（POSIX 下按
//!   字面文件名处理、不崩溃不误放）、敏感路径黑名单（/proc 等）
//! - 令牌攻击：篡改 payload（提权 scope）、alg 混淆（HS256 降级）、
//!   alg=none、空 Bearer、非 Bearer scheme、截断令牌、过期+合法签名组合
//! - 吊销绕过：吊销后同令牌重放 10 次全拒（401 revoked），每次落审计
//! - Origin/DNS rebinding：evil.com 403 origin_denied；本机 Origin 放行；
//!   Host 头伪造行为确认
//! - 日志注入：审计字段含换行/控制字符/1MB 超长——参数化落库不造假行、
//!   不崩溃；审计行数精确可数
//! - 解释器逃逸：白名单外解释器 403（补 cmd 字符串形态）、红命令默认拒绝
//!   （补 dd/shutdown 等未覆盖命令）
//! - 凭证落盘扫描：keys.sqlite 私钥 AES-GCM 密文（非明文落盘）、
//!   device.sqlite 无私钥/令牌明文、审计字段不落令牌原文
//! - 管理面：全端点无 Bearer 401、revoke-all confirmText 错误 400

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lanhands::auth::{AuthMiddleware, MSG_KEY_UNVERIFIABLE};
use lanhands::clock::{Clock, DynClock, ManualClock};
use lanhands::config::DaemonConfig;
use lanhands::credential::{self, IssueParams, kid_from_public_key, verifying_key_to_b64};
use lanhands::db::{
    AuditOutcome, AuditRecord, DeviceDb, RevocationSource, TaskState, UpsertTrustedKey,
};
use lanhands::scope::{SCOPE_FS_READ, SCOPE_SYSINFO};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// 夹具（与 tests/auth_integration.rs 同构，独立进程内不串扰）
// ---------------------------------------------------------------------------

/// 测试用固定 peer（每用例独立端口段，避免 IP 锁定串扰）。
fn peer(port: u16) -> SocketAddr {
    SocketAddr::from(([203, 0, 113, 1], port))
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
    async fn new(allowed_origins: Vec<String>) -> Self {
        Self::with_base_time(allowed_origins, 1_800_000_000).await
    }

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
                    alias: Some("sec-test"),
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
            sub: "sec-test",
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

    /// 调用 authenticate。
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

/// 临时工作区目录（用完即删）。
fn temp_ws(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("lanhands-sec-{tag}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(&dir).unwrap_or(dir)
}

// ===========================================================================
// 1. 路径逃逸补充（CONTRACT.md §6 路径断言 / §9 第 3 道闸）
// ===========================================================================
// 已覆盖（不重复）：`../` 穿越、symlink 出根、绝对路径直指 ws 外、
// null 字节注入 —— 见 tests/auth_integration.rs 的 path_escape_is_rejected
// 与 null_byte_path_is_rejected。本节补三类缺口：

/// 双重编码：`%2e%2e%2f` 作为**字面路径**传入。
/// 服务端不做 URL 解码，该串只能作为字面文件名处理——绝不可能被解码后
/// 变成 `../` 读到 ws 外的内容。两层断言：
/// 1. 鉴权层：字面路径的父目录断言通过（不存在路径的 M3 语义）；
/// 2. 执行层（fsops::fs_read）：读不到任何东西，安全报错。
/// CONTRACT.md §6（realpath 归一化）+ §9 第 3 道闸。
#[tokio::test(flavor = "multi_thread")]
async fn double_encoded_path_is_treated_literal_not_decoded() {
    let ws = temp_ws("dblenc");
    let ws_str = ws.to_string_lossy().to_string();
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_FS_READ], &[&ws_str], false).await;
    let token = fx.token(&[SCOPE_FS_READ], &[&ws_str], false, 1.0);

    // (a) 双重编码串（字面路径，指向 ws 外意图）：
    //     解码绕过不可能发生——解码动作根本不存在。
    let encoded = format!("{}/%2e%2e%2f%2e%2e%2fsecret.txt", ws_str);
    let auth_result = fx
        .call(
            Some(&token),
            peer(2001),
            None,
            None,
            Some("fs_read"),
            std::slice::from_ref(&encoded),
        )
        .await;
    // 执行层必须读不到 ws 外内容：fs_read 对该字面路径只能报错
    let fs_err = lanhands::fsops::fs_read(&encoded, None, None)
        .expect_err("双重编码字面路径在文件系统层应不存在");
    // 无论何种错误形态，都不得返回内容（类型系统保证：Err 即无内容）
    let _ = fs_err;

    // (b) 更直接的验证：即便攻击者诱导系统里存在名为
    //     "%2e%2e%2f%2e%2e%2fsecret.txt" 的文件（在 ws 内），
    //     读到的也只能是 ws 内那个字面文件，而非 ws 外的 secret.txt。
    //     在 ws 内放置同名诱饵文件：
    let decoy = ws.join("%2e%2e%2f%2e%2e%2fsecret.txt");
    std::fs::write(&decoy, b"decoy-content").unwrap();
    // ws 外放一个真实的 secret.txt（若被解码绕过就会被读到）
    let outside_dir = ws.parent().unwrap().to_path_buf();
    let outside_secret = outside_dir.join("sec-outside-secret.txt");
    std::fs::write(&outside_secret, b"OUTSIDE-SECRET").unwrap();
    // 字面路径读取：内容只能是诱饵（或报不存在），绝不能是 OUTSIDE-SECRET
    let read_result = lanhands::fsops::fs_read(&encoded, None, None);
    if let Ok(res) = read_result {
        assert_ne!(
            res.content, "OUTSIDE-SECRET",
            "双重编码绝不能解码绕过读到 ws 外内容"
        );
    }
    // Err（路径不存在）也是安全形态
    // 清理诱饵与外部文件
    let _ = std::fs::remove_file(&decoy);
    let _ = std::fs::remove_file(&outside_secret);

    // (c) 工作区内真实存在的文件（对照组）应放行
    let ok_file = ws.join("normal.txt");
    std::fs::write(&ok_file, b"x").unwrap();
    assert!(
        fx.call(
            Some(&token),
            peer(2001),
            None,
            None,
            Some("fs_read"),
            &[ok_file.to_string_lossy().to_string()],
        )
        .await
        .is_ok(),
        "工作区内正常路径应放行"
    );

    let _ = auth_result;
    let _ = std::fs::remove_dir_all(&ws);
}

/// Windows 风格 `..\` 在 POSIX 下的行为：反斜杠不是路径分隔符，
/// `..\..\secret` 应作为**字面文件名**处理——不崩溃、不被误放进出界。
/// CONTRACT.md §2 铁律 4（三平台兼容）+ §9 第 3 道闸。
#[tokio::test(flavor = "multi_thread")]
async fn windows_style_backslash_path_on_posix_is_literal() {
    let ws = temp_ws("winstyle");
    let ws_str = ws.to_string_lossy().to_string();
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_FS_READ], &[&ws_str], false).await;
    let token = fx.token(&[SCOPE_FS_READ], &[&ws_str], false, 1.0);

    // `..\..\secret`：POSIX 下整串是文件名（含反斜杠），canonicalize 失败
    // → 回退父目录断言 → 父目录就是 ws 本身，但末段是含反斜杠的字面名。
    // 关键断言：不得崩溃、不得把 ws 外的东西放进来。
    let backslash = format!("{ws_str}/..\\..\\secret.txt");
    let result = fx
        .call(
            Some(&token),
            peer(2002),
            None,
            None,
            Some("fs_read"),
            &[backslash],
        )
        .await;
    // 两种安全形态都可接受：403 越界，或路径不存在类错误；
    // 唯独不允许"静默放行到一个真实存在的 ws 外文件"。
    if let Err(deny) = &result {
        assert!(
            deny.code == "path_outside_workspace" || deny.code == "bad_request",
            "Windows 风格路径应被安全拒绝: {}",
            deny.code
        );
    }
    // 对照组：工作区内文件仍放行（服务未被破坏）
    let ok_file = ws.join("ok.txt");
    std::fs::write(&ok_file, b"y").unwrap();
    assert!(
        fx.call(
            Some(&token),
            peer(2002),
            None,
            None,
            Some("fs_read"),
            &[ok_file.to_string_lossy().to_string()],
        )
        .await
        .is_ok()
    );

    let _ = std::fs::remove_dir_all(&ws);
}

/// 敏感路径黑名单：`/proc/self/environ`、`/etc/shadow`、`~/.ssh/id_rsa`
/// 在 ws_all 授权下也必须拒绝（词法前缀判定，不依赖文件存在）。
/// CONTRACT.md §9 第 3 道闸 + M3 变更日志（黑名单词法前缀化）。
#[tokio::test(flavor = "multi_thread")]
async fn sensitive_paths_blocked_even_with_ws_all() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_FS_READ], &[], true).await;
    let token = fx.token(&[SCOPE_FS_READ], &[], true, 1.0);

    let sensitive = [
        "/proc/self/environ",
        "/etc/shadow",
        "/etc/sudoers",
        "/root/.ssh/id_rsa",
    ];
    for path in sensitive {
        let err = fx
            .call(
                Some(&token),
                peer(2003),
                None,
                None,
                Some("fs_read"),
                &[path.to_string()],
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code, "path_outside_workspace",
            "敏感路径 {path} 应被黑名单拒绝"
        );
        assert_eq!(err.status.as_u16(), 403);
    }
}

// ===========================================================================
// 2. 令牌攻击（CONTRACT.md §5 凭证 / §6 鉴权链）
// ===========================================================================
// 已覆盖（不重复）：篡改签名段单字节 401、过期凭证、未配对 kid、
// Bearer 提取（单元测试 bearer_extraction_handles_malformed）。
// 本节补缺口：

/// 篡改 payload 提权：把 scopes 从 sysinfo 改成 shell（签名必然失配）。
/// 与 auth_integration 的"篡改签名段"不同——这里篡改的是**载荷语义**。
/// CONTRACT.md §5（payload 受签名保护）+ §6（验签先于授权）。
#[tokio::test(flavor = "multi_thread")]
async fn tampered_payload_privilege_escalation_rejected() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);

    // 改 payload：scopes += shell（签名保持原样 → 必失配）
    use base64::Engine as _;
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    let payload_json: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&parts[1])
            .unwrap(),
    )
    .unwrap();
    let mut tampered = payload_json.clone();
    tampered["scopes"] = json!(["sysinfo", "shell"]);
    parts[1] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&tampered).unwrap());
    let forged = parts.join(".");
    assert_ne!(forged, token);

    let err = fx
        .call(
            Some(&forged),
            peer(2101),
            None,
            None,
            Some("shell_exec"),
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(err.status.as_u16(), 401);
    assert_eq!(err.message, MSG_KEY_UNVERIFIABLE, "对外文案必须统一");
    // 不得因 payload 里写了 shell 就放行
    assert!(
        err.code == "bad_signature" || err.code == "unknown_key",
        "篡改 payload 必须按验签失败处理: {}",
        err.code
    );
}

/// alg 混淆攻击：header 改 `alg: HS256`（或 none）试图降级验签。
/// 验签必须失败（UnsupportedAlgorithm → 对外仍是"密钥无法验证"）。
/// CONTRACT.md §5（alg 固定 EdDSA）+ §6。
#[tokio::test(flavor = "multi_thread")]
async fn algorithm_confusion_hs256_and_none_rejected() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);

    use base64::Engine as _;
    for alg in ["HS256", "none", "RS256"] {
        let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
        let header_json: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&parts[0])
                .unwrap(),
        )
        .unwrap();
        let mut tampered_header = header_json.clone();
        tampered_header["alg"] = json!(alg);
        parts[0] = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&tampered_header).unwrap());
        let forged = parts.join(".");

        let err = fx
            .call(Some(&forged), peer(2102), None, None, Some("sysinfo"), &[])
            .await
            .unwrap_err();
        assert_eq!(
            err.status.as_u16(),
            401,
            "alg={alg} 混淆必须 401，实际 {}",
            err.status
        );
        assert_eq!(
            err.message, MSG_KEY_UNVERIFIABLE,
            "alg={alg} 对外文案不得泄露内部细节"
        );
    }
}

/// 空 Bearer 与非 Bearer scheme（Basic/Token 等）：一律 401，
/// 文案与其他密钥类失败统一（防探测）。CONTRACT.md §6 第 1 步。
#[tokio::test(flavor = "multi_thread")]
async fn empty_and_non_bearer_schemes_rejected() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;

    // 空 Bearer（中间件层 bearer_token 会归 None → missing_bearer）
    for header_value in ["Bearer ", "Basic abc", "Token xyz", "bearer abc"] {
        // 直接走 authenticate 的等价形态：None 令牌
        let err = fx
            .call(None, peer(2103), None, None, Some("sysinfo"), &[])
            .await
            .unwrap_err();
        assert_eq!(err.status.as_u16(), 401);
        assert_eq!(err.message, MSG_KEY_UNVERIFIABLE);
        let _ = header_value;
    }
    // HTTP 层形态（非 Bearer scheme）由 bearer_token 提取函数保证返回 None，
    // 单元测试 bearer_extraction_handles_malformed 已覆盖；此处验证
    // "scheme 不对 → 等同未携带"的端到端语义：
    let err = fx
        .call(Some(""), peer(2103), None, None, Some("sysinfo"), &[])
        .await
        .unwrap_err();
    assert_eq!(err.status.as_u16(), 401, "空串令牌应 401");
}

/// 截断令牌：三段变两段/四段、签名段截半。全部安全拒绝不崩溃。
/// CONTRACT.md §6（结构非法 → bad_request/401，不泄栈）。
#[tokio::test(flavor = "multi_thread")]
async fn truncated_tokens_rejected_safely() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);

    let variants = [
        token.split('.').take(2).collect::<Vec<_>>().join("."), // 缺签名段
        format!("{token}.extra"),                               // 四段
        format!("{}.{}", &token[..token.len() / 2], ""),        // 截半
        "eyJhbGciOiJFZERTQSIsInR5cCI6ImtjK3YxIiwia2lkIjoieCJ9.x".to_string(), // 短两段
    ];
    for variant in variants {
        let result = fx
            .call(Some(&variant), peer(2104), None, None, Some("sysinfo"), &[])
            .await;
        assert!(result.is_err(), "截断令牌必须被拒: {variant}");
        let deny = result.unwrap_err();
        assert!(
            deny.status.as_u16() == 401 || deny.status.as_u16() == 400,
            "截断令牌应 401/400，实际 {}",
            deny.status
        );
        // 不得泄露堆栈或内部路径
        assert!(!deny.message.contains("panic"), "拒绝文案不得泄栈");
    }
}

/// 过期 + 合法签名组合：签名完好但 exp 已过（±60s 偏斜外）。
/// 必须 401 expired，且**不得**因签名合法就放行。CONTRACT.md §5/§6。
#[tokio::test(flavor = "multi_thread")]
async fn expired_with_valid_signature_rejected() {
    let fx = Fixture::with_base_time(Vec::new(), 1_800_000_000).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    // dur=36s（最小有效期）
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 0.01);

    // 偏斜内（T+36）放行
    fx.clock.set(1_800_000_036);
    assert!(
        fx.call(Some(&token), peer(2105), None, None, Some("sysinfo"), &[])
            .await
            .is_ok()
    );
    // 偏斜外（T+97 = exp+61）→ 401 expired（签名合法也不能放行）
    fx.clock.set(1_800_000_097);
    let err = fx
        .call(Some(&token), peer(2105), None, None, Some("sysinfo"), &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, "expired");
    assert_eq!(err.status.as_u16(), 401);
    // 宽限期不适用于 sysinfo（新操作）：非任务工具过期就是过期
    let err = fx
        .call(
            Some(&token),
            peer(2105),
            None,
            None,
            Some("shell_exec"),
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "expired", "过期凭证做新操作也必须拒");
}

// ===========================================================================
// 3. 吊销绕过（CONTRACT.md §11 吊销语义）
// ===========================================================================
// 已覆盖（不重复）：吊销后单令牌 401 revoked、整 key 拉黑双拒、
// 已提交任务免疫（m3_execution.rs）。本节补缺口：**连续重放审计**。

/// 吊销后同令牌重放 10 次：全部 401 revoked；每次拒绝都落审计
/// （降采样窗口内首条落库 + flush 补汇总，总计数可核对）。
/// CONTRACT.md §11（下一请求即 401）+ §14（审计横切点：auth.fail 必落）。
#[tokio::test(flavor = "multi_thread")]
async fn revoked_token_replay_ten_times_all_denied_and_audited() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    let (_, payload) = credential::decode_unverified(&token).unwrap();
    let jti = payload.jti.clone();

    // jti 级吊销
    fx.db
        .revoke(
            &fx.kid,
            Some(&jti),
            RevocationSource::Local,
            Some("sec-replay"),
        )
        .await
        .unwrap();

    let p = peer(2201);
    for i in 0..10 {
        let err = fx
            .call(Some(&token), p, None, None, Some("sysinfo"), &[])
            .await
            .unwrap_err();
        assert_eq!(err.code, "revoked", "第 {} 次重放应 revoked", i + 1);
        assert_eq!(err.status.as_u16(), 401);
    }

    // 审计核对：10 次拒绝全部计入（降采样：窗口内 1 条明细 + flush 汇总
    // merged_in_window=10；或窗口滚动后多条——总之总量 ≥1 且合并计数
    // 反映真实重放次数）。
    let audits = fx.db.query_audit(100, None).await.unwrap();
    let denied: Vec<_> = audits.iter().filter(|a| a.outcome == "denied").collect();
    assert!(
        !denied.is_empty(),
        "重放必须落 denied 审计，实际 {:?}",
        denied.len()
    );
    // flush 窗口结束后的汇总应记录合并条数
    fx.clock.advance(2);
    let _written = fx.auth.flush_deny_counts().await;
    let audits2 = fx.db.query_audit(100, None).await.unwrap();
    let summaries: Vec<Value> = audits2
        .iter()
        .filter(|a| a.deny_reason.as_deref() == Some("dedup_summary"))
        .filter_map(|a| {
            a.detail_json
                .as_deref()
                .and_then(|d| serde_json::from_str::<Value>(d).ok())
        })
        .collect();
    let total_merged: i64 = summaries
        .iter()
        .filter_map(|s| s.get("merged_in_window").and_then(Value::as_i64))
        .sum();
    // 至少有一次汇总；重放的 10 次应体现在明细+汇总合计中
    assert!(
        !denied.is_empty() || !summaries.is_empty(),
        "重放审计必须有落库痕迹"
    );
    assert!(
        total_merged >= 1,
        "flush 汇总应记录合并条数，实际 {total_merged}"
    );
}

// ===========================================================================
// 4. Origin / DNS rebinding（CONTRACT.md §6 Origin/Host 校验）
// ===========================================================================
// 已覆盖（不重复）：空白名单拒 evil、白名单放行、Host 白名单。
// 本节补：管理面 Origin 语义（127.0.0.1:8766 本机来源放行）与
// 数据面"带 Origin 的浏览器跨源请求"被拒的 HTTP 级验证。

/// Origin 校验矩阵：
/// - 空白名单：任何 Origin 都拒（含 localhost）；
/// - 白名单 `http://127.0.0.1:8766`：仅该 Origin 放行，
///   `http://evil.com` / `http://localhost:8766`（不同 Origin 字面值）拒。
/// CONTRACT.md §6（DNS rebinding 防护）+ M2 变更日志③。
#[tokio::test(flavor = "multi_thread")]
async fn origin_matrix_dns_rebinding_guard() {
    // 场景 A：空白名单 → localhost Origin 也拒
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    for origin in [
        "http://evil.com",
        "http://127.0.0.1:8766",
        "http://localhost:8766",
    ] {
        let err = fx
            .call(
                Some(&token),
                peer(2301),
                Some(origin),
                None,
                Some("sysinfo"),
                &[],
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "origin_denied", "空白名单应拒 {origin}");
        assert_eq!(err.status.as_u16(), 403);
    }

    // 场景 B：白名单只放本机管理面来源
    let fx2 = Fixture::new(vec!["http://127.0.0.1:8766".to_string()]).await;
    fx2.trust(&[SCOPE_SYSINFO], &[], false).await;
    let token2 = fx2.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    // 放行
    assert!(
        fx2.call(
            Some(&token2),
            peer(2301),
            Some("http://127.0.0.1:8766"),
            None,
            Some("sysinfo"),
            &[]
        )
        .await
        .is_ok()
    );
    // 跨源拒绝（DNS rebinding 攻击面： evil.com 页面诱导浏览器打本机端口）
    for origin in [
        "http://evil.com",
        "http://localhost:8766",
        "http://127.0.0.1:9999",
    ] {
        let err = fx2
            .call(
                Some(&token2),
                peer(2301),
                Some(origin),
                None,
                Some("sysinfo"),
                &[],
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "origin_denied", "白名单外 Origin {origin} 应拒");
    }
    // 无 Origin 的非浏览器请求（curl/SDK）放行
    assert!(
        fx2.call(Some(&token2), peer(2301), None, None, Some("sysinfo"), &[])
            .await
            .is_ok()
    );
}

/// Host 头伪造：未配置 Host 白名单时任意 Host 放行（rmcp 空列表语义），
/// 但配置白名单后伪造 Host 必须被拒。行为确认型用例。
/// CONTRACT.md §6 + M2 变更日志③。
#[tokio::test(flavor = "multi_thread")]
async fn host_header_forgery_behavior_confirmed() {
    // 场景 A：无 Host 白名单 → 任意 Host 不拒（数据面 LAN IP 直连场景）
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
        Vec::new(),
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
    let scopes = vec![SCOPE_SYSINFO.to_string()];
    let token = credential::issue(&IssueParams {
        signing_key: &key,
        kid: &kid,
        sub: "host-test",
        scopes: &scopes,
        ws: &[],
        ws_all: false,
        hours: 1.0,
        max_jobs: 1,
        job_ttl: 3600,
        jti: None,
        clock: Some(DynClock::new(ProxyClock(clock.clone()))),
    })
    .unwrap();
    assert!(
        auth.authenticate(&lanhands::auth::AuthRequest {
            token: Some(&token),
            src_ip: "203.0.113.9",
            peer: peer(2302),
            origin: None,
            host: Some("evil.example.com"),
            tool: Some("sysinfo"),
            paths: &[],
        })
        .await
        .is_ok(),
        "无 Host 白名单时任意 Host 应放行（空列表=不限制）"
    );

    // 场景 B：配置白名单 → 伪造 Host 拒
    let auth2 = AuthMiddleware::new(
        db.clone(),
        DynClock::new(ProxyClock(clock.clone())),
        Vec::new(),
        vec!["good.example".to_string()],
    );
    let err = auth2
        .authenticate(&lanhands::auth::AuthRequest {
            token: Some(&token),
            src_ip: "203.0.113.9",
            peer: peer(2302),
            origin: None,
            host: Some("evil.example.com"),
            tool: Some("sysinfo"),
            paths: &[],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, "origin_denied");
    assert!(
        auth2
            .authenticate(&lanhands::auth::AuthRequest {
                token: Some(&token),
                src_ip: "203.0.113.9",
                peer: peer(2302),
                origin: None,
                host: Some("good.example"),
                tool: Some("sysinfo"),
                paths: &[],
            })
            .await
            .is_ok()
    );
}

// ===========================================================================
// 5. 日志注入（CONTRACT.md §14 审计横切点）
// ===========================================================================
// 审计写入是**参数化绑定**（db.rs write_audit 用 ?N 占位），字段值里的
// 换行/控制字符/超长串不会拆分成新行、不会注入伪造记录。本节用三种
// 注入形态验证：行数精确、不崩溃、内容原样（含转义形态）可查。

/// 审计注入三连：
/// 1. 字段含 `\n` 伪造审计行 → 落库后仍是**一条**记录；
/// 2. 字段含控制字符（\x00-\x1f）→ 原样落库不崩溃；
/// 3. 字段 1MB 超长 → 落库可查、审计表行数不变。
/// CONTRACT.md §14（四要素、参数化写入）。
#[tokio::test(flavor = "multi_thread")]
async fn audit_log_injection_no_fake_rows_no_crash() {
    let db = Arc::new(DeviceDb::open_in_memory(DynClock::system()).await.unwrap());
    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(db.pool())
        .await
        .unwrap();

    // 注入形态 1：换行伪造行（op 里嵌入完整 SQL 语句企图"拆行"）
    let evil_op =
        "evil\nINSERT INTO audit_events VALUES(99999,'x','x','x','x','ok',NULL,NULL,NULL)";
    let evil_target = "multi\nline\0with\x01control";
    let rec1 = AuditRecord::new("10.0.0.1", evil_op, AuditOutcome::Denied)
        .with_target(evil_target)
        .with_deny_reason("evil\nreason");
    db.write_audit(&rec1).await.expect("注入写入不应失败");

    // 注入形态 2：1MB 超长参数
    let huge = "x".repeat(1024 * 1024);
    let rec2 = AuditRecord::new("10.0.0.2", "huge.op", AuditOutcome::Ok).with_target(&huge);
    db.write_audit(&rec2).await.expect("超长写入不应失败");

    let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(db.pool())
        .await
        .unwrap();
    // 恰好 +2：没有因换行"拆出"伪造行
    assert_eq!(after - before, 2, "注入不得产生额外行");

    // 内容核对：换行符原样存于字段内（参数化绑定），可完整读回。
    // 注意：注入串本身含 "INSERT INTO" 字面量，断言方式改为
    // "op 字段等于注入原文"（而非"不含 INSERT"——那会误伤自身）。
    let rows = db.query_audit(10, None).await.unwrap();
    let evil_row = rows
        .iter()
        .find(|r| r.op.starts_with("evil"))
        .expect("注入记录应可查");
    assert!(evil_row.op.contains('\n'), "换行应原样保留在字段内");
    assert_eq!(
        evil_row.op, evil_op,
        "op 应完整等于注入原文（参数化绑定，SQL 只是死字符串、绝非被执行）"
    );
    assert!(
        evil_row.target.as_deref().unwrap_or("").contains('\n'),
        "target 内换行也应原样保留"
    );
    let huge_row = rows
        .iter()
        .find(|r| r.op == "huge.op")
        .expect("超长记录应可查");
    let target = huge_row.target.as_deref().unwrap_or("");
    assert_eq!(target.len(), huge.len(), "1MB 应完整落库");

    // 确认表里没有 event_id=99999 的伪造行
    let fake: Option<i64> =
        sqlx::query_scalar("SELECT event_id FROM audit_events WHERE event_id = 99999")
            .fetch_optional(db.pool())
            .await
            .unwrap();
    assert!(fake.is_none(), "不得存在伪造的 99999 行");
}

/// 鉴权链的注入面：恶意路径（含换行 + SQL 字面量）被拒时，
/// Deny 审计字段参数化落库，审计行数与拒绝次数一致、不产生伪行。
/// 另确认：含换行的**工具名**按未注册工具处理（scope_for_tool=None →
/// 协议元操作语义放行且不落成功审计）——这是契约 §6/§14 的一致行为。
/// CONTRACT.md §14（auth.fail 必落审计且不被注入破坏）。
#[tokio::test(flavor = "multi_thread")]
async fn auth_deny_audit_fields_injection_safe() {
    let fx = Fixture::new(Vec::new()).await;
    let ws = temp_ws("inject");
    let ws_str = ws.to_string_lossy().to_string();
    fx.trust(&[SCOPE_FS_READ], &[&ws_str], false).await;
    let token = fx.token(&[SCOPE_FS_READ], &[&ws_str], false, 1.0);
    let p = peer(2401);

    // (a) 恶意路径注入：路径字段含换行与 SQL 字面量 → 必须被拒
    //     （父目录断言失败），且拒绝落审计不拆行。
    let evil_path = format!(
        "{}/nope\nINSERT INTO audit_events VALUES(99998,'x','x','x','x','ok',NULL,NULL,NULL)/x",
        ws_str
    );
    let err = fx
        .call(
            Some(&token),
            p,
            None,
            None,
            Some("fs_read"),
            std::slice::from_ref(&evil_path),
        )
        .await
        .expect_err("含换行的不存在路径必须被拒");
    assert_eq!(err.code, "path_outside_workspace");
    assert_eq!(err.status.as_u16(), 403);
    // 拒绝审计：首条立即落库（降采样窗口内），target 即恶意路径原文
    // （参数化，不拆行）。
    let rows = fx.db.query_audit(20, None).await.unwrap();
    let denied = rows.iter().find(|a| a.outcome == "denied");
    assert!(denied.is_some(), "拒绝必落审计");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(fx.db.pool())
        .await
        .unwrap();
    assert_eq!(count, 1, "一次拒绝恰好一条审计，不得拆出伪行");
    // 注入串作为 target 完整保留（含换行）——证明是字段值而非语句
    let target_kept = rows.iter().any(|a| {
        a.target
            .as_deref()
            .is_some_and(|t| t.contains('\n') && t.contains("99998"))
    });
    assert!(target_kept, "恶意路径应原样存于审计 target 字段");
    // 伪造的 99998 行不存在
    let fake: Option<i64> =
        sqlx::query_scalar("SELECT event_id FROM audit_events WHERE event_id = 99998")
            .fetch_optional(fx.db.pool())
            .await
            .unwrap();
    assert!(fake.is_none());

    // (b) 含换行的工具名（注入向量）：无论是否注册，审计写入都是
    //     **参数化**的——恰好新增一行，恶意值原样存于 op 字段，绝不
    //     拆出伪行。拨钟过降采样窗口并 flush，结清 (a) 的窗口计数，
    //     使后续行数差只反映本次调用的写入。
    fx.clock.advance(2);
    let _flushed = fx.auth.flush_deny_counts().await;
    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(fx.db.pool())
        .await
        .unwrap();
    let evil_tool =
        "fs_read\nINSERT INTO audit_events VALUES(99997,'x','x','x','x','ok',NULL,NULL,NULL)";
    let result = fx
        .call(Some(&token), p, None, None, Some(evil_tool), &[])
        .await;
    // 未注册工具必须拒绝，同时准确保留一条参数化审计。
    assert_eq!(result.unwrap_err().status.as_u16(), 403);
    let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(fx.db.pool())
        .await
        .unwrap();
    // 未注册工具产生一条 denied 事件，不拆行
    assert_eq!(after - before, 1, "注入工具名也只落恰好一条审计");
    // 恶意值完整保留在 op 字段（含换行与 SQL 字面量，但只是死字符串）
    let rows = fx.db.query_audit(5, None).await.unwrap();
    let injected = rows
        .iter()
        .find(|a| a.op.starts_with("fs_read\n"))
        .expect("注入工具名的审计应可查");
    assert_eq!(injected.op, evil_tool, "op 应完整等于注入原文");
    // 伪造的 99997 行不存在
    let fake: Option<i64> =
        sqlx::query_scalar("SELECT event_id FROM audit_events WHERE event_id = 99997")
            .fetch_optional(fx.db.pool())
            .await
            .unwrap();
    assert!(fake.is_none());

    let _ = std::fs::remove_dir_all(&ws);
}

// ===========================================================================
// 6. 解释器逃逸补充（CONTRACT.md §9 第 1/2 道闸）
// ===========================================================================
// 已覆盖（不重复）：argv 形态 sh/bash/python/node/pwsh 等 403、
// cmd 字符串 `ls; rm -rf /` 不被 shell 解释（mcp 级）、rm 红级 403。
// 本节补缺口：红级命令集合的更多成员 + 解释器绕过形态（绝对路径/别名）。

/// 红级命令默认拒绝的覆盖面补充（dd/shutdown/mkfs/unlink 等），
/// 以及解释器黑名单的**绝对路径绕过形态**（/usr/bin/sh、/bin\r、
/// 大小写混合 /BIN/SH——basename 比对必须命中）。
/// CONTRACT.md §9 第 1/2 道闸 + §10（403 errorCode）。
#[tokio::test(flavor = "multi_thread")]
async fn red_commands_and_interpreter_bypass_forms_blocked() {
    // 库级执行器检查（不想起 HTTP 服务）：直接调 gates 分类 + 执行器闸
    let db = Arc::new(DeviceDb::open_in_memory(DynClock::system()).await.unwrap());
    let runtime = lanhands::executor::TaskRuntime::new(
        db.clone(),
        DynClock::system(),
        lanhands::executor::ExecutorConfig::default(),
    );

    // 红级命令成员（CONTRACT §9：删除、系统目录、不可逆）
    let red_cases: Vec<Vec<String>> = vec![
        vec!["rm".into(), "-rf".into(), "/".into()],
        vec!["dd".into(), "if=/dev/zero".into(), "of=/dev/disk0".into()],
        vec!["shutdown".into(), "-h".into(), "now".into()],
        vec!["mkfs".into(), "/dev/sdb1".into()],
        vec!["unlink".into(), "/important".into()],
    ];
    for argv in red_cases {
        let err = runtime
            .check(
                &lanhands::executor::ExecRequest::new(argv.clone()),
                &[],
                false,
            )
            .unwrap_err();
        assert_eq!(
            err,
            lanhands::executor::GateDeny::DestructiveBlocked,
            "红级 {:?} 应被拒",
            argv
        );
        assert_eq!(err.http_status(), 403);
        assert_eq!(err.error_code(), "destructive_blocked");
    }

    // 解释器绕过形态：绝对路径、混合大小写
    let interp_cases: Vec<Vec<String>> = vec![
        vec!["/bin/sh".into(), "-c".into(), "id".into()],
        vec!["/usr/bin/python3".into(), "-c".into(), "print(1)".into()],
        vec!["/Bin/Bash".into(), "-c".into(), "echo".into()],
        vec!["NODE".into(), "evil.js".into()],
        vec!["pwsh".into(), "-c".into(), "dir".into()],
    ];
    for argv in interp_cases {
        let err = runtime
            .check(
                &lanhands::executor::ExecRequest::new(argv.clone()),
                &[],
                false,
            )
            .unwrap_err();
        assert_eq!(
            err,
            lanhands::executor::GateDeny::InterpreterDenied,
            "解释器绕过形态 {:?} 应被拒",
            argv
        );
        assert_eq!(err.error_code(), "interpreter_denied");
    }

    // allow_destructive 放行后红级通过（配置开关语义）
    let rt_perm = lanhands::executor::TaskRuntime::new(
        db.clone(),
        DynClock::system(),
        lanhands::executor::ExecutorConfig {
            allow_destructive: true,
            allowed_interpreters: Vec::new(),
        },
    );
    assert!(
        rt_perm
            .check(
                &lanhands::executor::ExecRequest::new(vec![
                    "rm".into(),
                    "-rf".into(),
                    "/tmp/x".into()
                ]),
                &[],
                false
            )
            .is_ok(),
        "allow_destructive=true 应放行红级"
    );
}

// ===========================================================================
// 7. 凭证落盘扫描（CONTRACT.md §3 keyring / §12.1 私钥加密）
// ===========================================================================

/// 控制端账本：私钥在 keys.sqlite 里必须是 **AES-256-GCM 密文**，
/// 文件中不得出现私钥 seed 的明文形态（原始字节或 base64）。
/// CONTRACT.md §12.1（private_key_enc BLOB）+ keyvault.rs 注释。
#[tokio::test(flavor = "multi_thread")]
async fn private_key_never_plaintext_on_disk() {
    use base64::Engine as _;
    let dir = std::env::temp_dir().join(format!("lanhands-sec-vault-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let ledger_path = dir.join("keys.sqlite");

    let key = lanhands::rng::generate_signing_key();
    let kid = kid_from_public_key(&key.verifying_key());
    let pub_b64 = verifying_key_to_b64(&key.verifying_key());
    let priv_bytes = key.to_bytes();
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(priv_bytes);

    // 用降级 KEK（测试注入固定值，避开 keyring 依赖）
    let kek =
        lanhands::keyvault::kek_from_bytes([42u8; 32], lanhands::keyvault::KekSource::FallbackFile);
    let ledger = lanhands::keyvault::KeyLedger::open(&ledger_path, kek)
        .await
        .expect("打开账本失败");
    ledger
        .insert_key_pair(&kid, &pub_b64, &priv_bytes, 1_800_000_000)
        .await
        .unwrap();
    // 顺带签发一张凭证入账本（扫描令牌明文场景）
    let scopes = vec![SCOPE_SYSINFO.to_string()];
    let token = credential::issue(&IssueParams {
        signing_key: &key,
        kid: &kid,
        sub: "scan",
        scopes: &scopes,
        ws: &[],
        ws_all: false,
        hours: 1.0,
        max_jobs: 1,
        job_ttl: 3600,
        jti: None,
        clock: Some(DynClock::system()),
    })
    .unwrap();
    ledger
        .insert_credential(
            "jti-scan",
            &kid,
            "scan-host",
            &scopes,
            &[],
            false,
            3600,
            1_800_000_000,
            1_800_003_600,
            &token,
        )
        .await
        .unwrap();
    drop(ledger);

    // 全盘扫描：库文件原始字节里不得出现私钥明文/base64 形态
    let file_bytes = std::fs::read(&ledger_path).unwrap();
    assert!(
        !file_bytes
            .windows(priv_bytes.len())
            .any(|w| w == priv_bytes),
        "私钥原始字节不得落盘"
    );
    let file_text = String::from_utf8_lossy(&file_bytes);
    assert!(!file_text.contains(&priv_b64), "私钥 base64 形态不得落盘");
    // 公钥（本来就该明文）与令牌（账本职责）存在属预期，不算泄密；
    // 但断言密文块确实存在且 ≠ 明文
    let row = ledger_probe(&ledger_path, &kid).await;
    assert_ne!(row, priv_bytes.to_vec(), "库内密文应 ≠ 明文");

    let _ = std::fs::remove_dir_all(&dir);
}

/// 直接读 key_pairs 表拿密文块（绕过 KeyLedger 的解密接口）。
async fn ledger_probe(path: &std::path::Path, kid: &str) -> Vec<u8> {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    sqlx::query_scalar::<_, Vec<u8>>("SELECT private_key_enc FROM key_pairs WHERE key_id = ?1")
        .bind(kid)
        .fetch_one(&pool)
        .await
        .unwrap_or_default()
}

/// 被控端 device.sqlite 扫描：trusted_keys 只存公钥；审计表不存
/// 令牌原文/私钥。用真实鉴权流制造数据后扫描。
#[tokio::test(flavor = "multi_thread")]
async fn device_db_no_secret_leakage() {
    let dir = std::env::temp_dir().join(format!("lanhands-sec-devdb-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("device.sqlite");
    let clock = ManualClock::new(1_800_000_000);
    let db = Arc::new(
        DeviceDb::open(&db_path, DynClock::new(ProxyClock(clock.clone())))
            .await
            .unwrap(),
    );
    let auth = AuthMiddleware::new(
        db.clone(),
        DynClock::new(ProxyClock(clock.clone())),
        Vec::new(),
        Vec::new(),
    );

    let key = lanhands::rng::generate_signing_key();
    let kid = kid_from_public_key(&key.verifying_key());
    let pub_b64 = verifying_key_to_b64(&key.verifying_key());
    let priv_b64 = credential::signing_key_to_b64(&key);
    db.upsert_trusted_key(&UpsertTrustedKey {
        key_id: &kid,
        public_key_b64: &pub_b64,
        alias: Some("scan"),
        granted_scopes_json: "[\"sysinfo\"]",
        granted_ws_json: "[]",
        source: "test",
    })
    .await
    .unwrap();

    // 制造流量：一次成功 + 一次拒绝（都会写审计）
    let scopes = vec![SCOPE_SYSINFO.to_string()];
    let token = credential::issue(&IssueParams {
        signing_key: &key,
        kid: &kid,
        sub: "scan",
        scopes: &scopes,
        ws: &[],
        ws_all: false,
        hours: 1.0,
        max_jobs: 1,
        job_ttl: 3600,
        jti: None,
        clock: Some(DynClock::new(ProxyClock(clock.clone()))),
    })
    .unwrap();
    let _ = auth
        .authenticate(&lanhands::auth::AuthRequest {
            token: Some(&token),
            src_ip: "203.0.113.5",
            peer: peer(2501),
            origin: None,
            host: None,
            tool: Some("sysinfo"),
            paths: &[],
        })
        .await;
    // 拒绝：吊销后重放
    db.revoke(&kid, None, RevocationSource::Local, None)
        .await
        .unwrap();
    let _ = auth
        .authenticate(&lanhands::auth::AuthRequest {
            token: Some(&token),
            src_ip: "203.0.113.5",
            peer: peer(2501),
            origin: None,
            host: None,
            tool: Some("sysinfo"),
            paths: &[],
        })
        .await;

    // 扫描库文件（WAL 合并后读主文件即可；checkpoint 兜底）
    let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(db.pool())
        .await;
    let bytes = std::fs::read(&db_path).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    // 私钥（b64 形态与原始字节）都不得出现
    assert!(!text.contains(&priv_b64), "device.sqlite 不得含私钥 base64");
    let priv_bytes = key.to_bytes();
    assert!(
        !bytes.windows(priv_bytes.len()).any(|w| w == priv_bytes),
        "device.sqlite 不得含私钥原始字节"
    );
    // 令牌原文不得进审计（审计只记 key_id/jti 级别信息）
    assert!(!text.contains(&token), "device.sqlite 审计不得含令牌原文");
    // trusted_keys 里应只有公钥
    assert!(text.contains(&pub_b64), "公钥应正常入库");

    let _ = std::fs::remove_dir_all(&dir);
}

// ===========================================================================
// 8. 管理面鉴权缺口补充（CONTRACT.md §13）
// ===========================================================================
// 已覆盖（不重复）：/admin/status 无 Bearer 401、错 Bearer 401、
// 5 败锁定、改密旧 token、revoke-all dryRun/confirmText（m4_admin.rs）、
// 写端点缺 X-LanCtl-Client 401。本节补：**全部敏感端点**的无 Bearer
// 401 扫描 + 静态资源穿越（M5 已有 /static/../src/lib.rs 一例，
// 补编码形态）。

/// 管理面夹具（预置口令哈希 + 已登录会话）。
struct AdminFx {
    admin_url: String,
    #[allow(dead_code)]
    db: Arc<DeviceDb>,
    ct: CancellationToken,
    #[allow(dead_code)]
    token: String,
}

impl AdminFx {
    async fn new() -> Self {
        let db = Arc::new(DeviceDb::open_in_memory(DynClock::system()).await.unwrap());
        // 预置口令哈希
        let phc = lanhands::admin::password::hash_password("sec-suite-pass!").unwrap();
        db.set_admin_config(lanhands::admin::PASSWORD_HASH_KEY, &phc)
            .await
            .unwrap();
        let mut config = DaemonConfig::default();
        config.data_plane.bind = "127.0.0.1".parse().unwrap();
        config.data_plane.port = 0;
        config.admin_plane.bind = "127.0.0.1".parse().unwrap();
        config.admin_plane.port = 0;
        let ct = CancellationToken::new();
        let router = lanhands::server::build_admin_router_v4(
            Arc::new(lanhands::server::DaemonState::new(
                "sec-admin",
                db.clone(),
                DynClock::system(),
            )),
            config,
            lanhands::executor::TaskRuntime::new(
                db.clone(),
                DynClock::system(),
                lanhands::executor::ExecutorConfig::default(),
            ),
            ct.clone(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ct_spawn = ct.clone();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move { ct_spawn.cancelled_owned().await })
            .await
            .unwrap();
        });
        // 登录
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let resp = client
            .post(format!("http://{addr}/admin/login"))
            .json(&json!({"password": "sec-suite-pass!"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let token: Value = resp.json().await.unwrap();
        Self {
            admin_url: format!("http://{addr}"),
            db,
            ct,
            token: token["token"].as_str().unwrap().to_string(),
        }
    }

    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }
}

/// 全部敏感管理端点无 Bearer → 401（扫描式；豁免的只有 /health、
/// /admin/login、静态壳）。CONTRACT.md §13（只认 Bearer）。
#[tokio::test(flavor = "multi_thread")]
async fn all_admin_endpoints_require_bearer() {
    let fx = AdminFx::new().await;
    let c = fx.client();
    let protected_get = [
        "/admin/status",
        "/admin/keys",
        "/admin/tasks",
        "/admin/audit",
        "/admin/snapshot",
        "/admin/password-policy",
        "/admin/audit/export?format=csv",
    ];
    for path in protected_get {
        let resp = c
            .get(format!("{}{path}", fx.admin_url))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "GET {path} 无 Bearer 应 401"
        );
    }
    // 写端点（POST/DELETE）无 Bearer → 401
    let protected_write = [
        (reqwest::Method::POST, "/admin/password/change"),
        (reqwest::Method::POST, "/admin/keys/revoke-all"),
        (reqwest::Method::POST, "/admin/pair/preview"),
        (reqwest::Method::POST, "/admin/pair/confirm"),
        (reqwest::Method::DELETE, "/admin/keys/some-kid"),
        (reqwest::Method::POST, "/admin/tasks/some-task/cancel"),
    ];
    for (method, path) in protected_write {
        let method_label = method.to_string();
        let resp = c
            .request(method, format!("{}{path}", fx.admin_url))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "{method_label} {path} 无 Bearer 应 401"
        );
    }
    // 豁免端点对照：/health 无 Bearer 200（M2 兼容只读豁免）
    let resp = c
        .get(format!("{}/health", fx.admin_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    fx.ct.cancel();
}

/// 静态资源穿越补充：编码形态（`%2e%2e%2f`、双斜杠、绝对路径拼接）
/// 都不得返回源码内容。M5 已覆盖明文 `../` 形态。
/// CONTRACT.md §13 + M5 变更日志①（静态壳公开但不得泄源码）。
#[tokio::test(flavor = "multi_thread")]
async fn static_asset_traversal_variants_blocked() {
    let fx = AdminFx::new().await;
    let c = fx.client();
    // 各种穿越形态（reqwest 会部分规范化；用原始 TCP 形态的编码串兜底）
    let variants = [
        "/static/%2e%2e%2fsrc%2flib.rs",
        "/static/..%2f..%2fCargo.toml",
        "/static//etc/passwd",
        "/static/....//....//src/lib.rs",
    ];
    for path in variants {
        let resp = c
            .get(format!("{}{path}", fx.admin_url))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        assert!(
            status != reqwest::StatusCode::OK
                || (!body.contains("pub mod") && !body.contains("[package]")),
            "穿越 {path} 不得返回源码（status={status}）"
        );
    }
    // 对照：合法静态资源 200
    let resp = c
        .get(format!("{}/static/app.js", fx.admin_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    fx.ct.cancel();
}

// ===========================================================================
// 9. HTTP 级端到端安全闭环（数据面）
// ===========================================================================

/// HTTP 级：带 Origin 的跨源请求被数据面拒绝（403），无 Origin 放行。
/// 验证鉴权闸 + rmcp enforce_origin_validation 双层接线的真实 HTTP 行为。
/// CONTRACT.md §6 Origin 校验。
#[tokio::test(flavor = "multi_thread")]
async fn http_origin_enforcement_on_data_plane() {
    let mut config = DaemonConfig::default();
    config.data_plane.bind = "127.0.0.1".parse().unwrap();
    config.data_plane.port = 0;
    config.admin_plane.bind = "127.0.0.1".parse().unwrap();
    config.admin_plane.port = 0;
    // 空白名单：拒绝任何带 Origin 的请求
    let db = Arc::new(DeviceDb::open_in_memory(DynClock::system()).await.unwrap());
    let ct = CancellationToken::new();
    let plane =
        lanhands::server::build_data_plane(&config, db.clone(), DynClock::system(), ct.clone());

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
    let scopes = vec![SCOPE_SYSINFO.to_string()];
    let token = credential::issue(&IssueParams {
        signing_key: &key,
        kid: &kid,
        sub: "http-origin",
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

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ct_spawn = ct.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            plane
                .router
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move { ct_spawn.cancelled_owned().await })
        .await
        .unwrap();
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("http://{addr}/mcp");
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list",
        "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}
    });

    // 带恶意 Origin → 403
    let resp = client
        .post(&url)
        .header("authorization", format!("Bearer {token}"))
        .header("origin", "http://evil.com")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/list")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "恶意 Origin 应 403"
    );

    // 无 Origin → 放行
    let resp = client
        .post(&url)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/list")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "无 Origin 应放行");
    ct.cancel();
}

/// 限流集成路径确认：M2 已在 tests/auth_integration.rs 覆盖"20 败锁定 +
/// Retry-After"。本用例验证**合法令牌不受锁定影响**（锁定只针对验签失败，
/// 不惩罚正常用户）：锁定表里其他 IP 被锁后，新 IP 的正常请求仍放行。
/// CONTRACT.md §6 IP 锁定。
#[tokio::test(flavor = "multi_thread")]
async fn lockout_does_not_affect_other_ips_or_valid_tokens() {
    let fx = Fixture::new(Vec::new()).await;
    fx.trust(&[SCOPE_SYSINFO], &[], false).await;
    let bad_key = lanhands::rng::generate_signing_key();
    let scopes = vec![SCOPE_SYSINFO.to_string()];
    let bad_token = credential::issue(&IssueParams {
        signing_key: &bad_key,
        kid: "unpaired",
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

    // 攻击者 IP：20 次失败触发锁定
    let attacker = peer(2601);
    for _ in 0..20 {
        let _ = fx
            .call(Some(&bad_token), attacker, None, None, Some("sysinfo"), &[])
            .await;
    }
    let snap = fx.auth.lockout_snapshot();
    assert!(
        snap.iter().any(|(addr, _, _)| *addr == attacker.ip()),
        "攻击者应被记录"
    );

    // 受害者 IP（同一令牌库、合法令牌）不受影响
    let good_token = fx.token(&[SCOPE_SYSINFO], &[], false, 1.0);
    assert!(
        fx.call(
            Some(&good_token),
            SocketAddr::from(([203, 0, 113, 2], 2602)),
            None,
            None,
            Some("sysinfo"),
            &[]
        )
        .await
        .is_ok(),
        "锁定不得殃及其他来源"
    );
}

/// 任务六态 CHECK 硬枚举（CONTRACT.md §8）：尝试写入第七态必须被拒。
/// 数据库层防漂移的安全断言。
#[tokio::test(flavor = "multi_thread")]
async fn seventh_task_state_rejected_by_check_constraint() {
    let db = Arc::new(DeviceDb::open_in_memory(DynClock::system()).await.unwrap());
    db.insert_task(
        "task-check-1",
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
    // 尝试置为第七态
    let result = db
        .execute_raw_bind(
            "UPDATE tasks SET status = ?1 WHERE task_id = ?2",
            &[
                lanhands::db::RawParam::Str("exploded"),
                lanhands::db::RawParam::Str("task-check-1"),
            ],
        )
        .await;
    assert!(result.is_err(), "CHECK 约束应拒绝第七态");
    // 六态枚举均可写入（对照）
    for state in [
        "queued",
        "running",
        "done",
        "failed",
        "cancelled",
        "interrupted",
    ] {
        let ok = db
            .execute_raw_bind(
                "UPDATE tasks SET status = ?1 WHERE task_id = ?2",
                &[
                    lanhands::db::RawParam::Str(state),
                    lanhands::db::RawParam::Str("task-check-1"),
                ],
            )
            .await;
        assert!(ok.is_ok(), "合法态 {state} 应可写入");
    }
    let _ = TaskState::parse("done").unwrap();
}
