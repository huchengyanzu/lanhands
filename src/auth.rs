//! 鉴权中间件（契约 CONTRACT.md §6 鉴权链，每请求零窗口）。
//!
//! 链路顺序（固定，任一环节失败即拒绝）：
//! ```text
//! IP 锁定闸 → Bearer 提取 → kid → trusted_keys(active) → Ed25519 验签
//! → device_revocations(jti / key_id) → exp/iat ±60s → Origin/Host
//! → scope 断言 → 路径断言 → 注入 AuthContext + 写审计
//! ```
//!
//! rmcp 3.16 API 查证来源（本地 registry `rmcp-3.16.0/`）：
//! - `StreamableHttpService` 实现 `tower_service::Service<Request<RequestBody>>`，
//!   且 `type Response = BoxResponse = Response<BoxBody<Bytes, Infallible>>`、
//!   `type Error = Infallible`：
//!   src/transport/streamable_http_server/tower.rs:1535-1556、
//!   src/transport/common/server_side_http.rs:24
//!   → 因此本中间件可以直接以 `Service<Request<Body>>` 形态包装它，
//!   再由 axum `nest_service` 挂载（axum 0.8 `nest_service` 要求
//!   `T: Service<Request, Error = Infallible>` + `T::Response: IntoResponse`，
//!   axum src/routing/mod.rs:235-248）。
//! - 无状态路径把 `http::request::Parts` 注入 JSON-RPC 请求 extensions：
//!   tower.rs:1760 `request.request.extensions_mut().insert(parts)`，
//!   最终出现在 `RequestContext::extensions`（src/service.rs:2148-2162 swap）。
//!   → 中间件把 `AuthContext` 插到 `Parts::extensions`，工具实现即可取出。
//! - SEP-2243 标准头常量 `Mcp-Method` / `Mcp-Name`：
//!   src/transport/common/http_header.rs:8-9
//!
//! **对外文案统一、内部区分**（契约 §6）：`unknown_key` 与 `bad_signature`
//! 对外都返回"密钥无法验证"，日志与审计里分别记录真实原因。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::extract::connect_info::ConnectInfo;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, HOST, ORIGIN};
use axum::response::IntoResponse as _;
use ed25519_dalek::VerifyingKey;

use crate::clock::DynClock;
use crate::credential::{
    self, Credential, CredentialError, has_scope, is_ws_all, verifying_key_from_b64,
};
use crate::db::{AuditOutcome, AuditRecord, DeviceDb};
use crate::scope;

/// 鉴权失败的对外统一模糊文案（契约 §6：防 kid 枚举探测）。
pub const MSG_KEY_UNVERIFIABLE: &str = "密钥无法验证";

/// IP 锁定阈值：窗口内失败次数（契约 §6：≥20 次）。
pub const IP_LOCK_FAILURE_THRESHOLD: i64 = 20;
/// IP 锁定统计窗口（契约 §6：10 分钟）。
pub const IP_LOCK_WINDOW: Duration = Duration::from_secs(600);
/// IP 锁定时长（契约 §6：15 分钟）。
pub const IP_LOCK_DURATION: Duration = Duration::from_secs(900);
/// denied 审计降采样窗口（契约 §14：同 ip+op 1s 内只记第一条）。
pub const AUDIT_DENY_DEDUP_WINDOW_SECS: i64 = 1;

/// 系统敏感路径最小黑名单（`ws_all` 时仍拒绝）。
///
/// 契约 §9 第 3 道闸要求"拒 null 字节、拒设备文件"；敏感目录黑名单是 M2 的
/// 最小加固，完整命令/路径分级在 M3 执行器落地。
const SENSITIVE_PATH_PREFIXES: &[&str] = &[
    "/etc/shadow",
    "/private/etc/shadow",
    "/private/etc/sudoers",
    "/private/etc/master.passwd",
    "/etc/sudoers",
    "/etc/master.passwd",
    "/root/.ssh",
    "/dev/",
    "/proc/",
    "/sys/",
];

/// 家目录下的敏感项（相对 `$HOME` 解析；三平台通用，契约铁律 4）。
const SENSITIVE_HOME_SUFFIXES: &[&str] = &[
    ".ssh",
    ".lanlink",
    ".aws/credentials",
    ".gnupg",
    ".kube/config",
    ".config/gcloud",
];

/// 鉴权通过后注入请求扩展的上下文（契约 §6 第 9 步）。
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// 命中的 key_id。
    pub key_id: String,
    /// 凭证 jti（吊销粒度）。
    pub jti: String,
    /// 授权 scope。
    pub scopes: Vec<String>,
    /// 授权工作区绝对路径。
    pub ws: Vec<String>,
    /// 是否全部工作区授权。
    pub ws_all: bool,
    /// 来源 IP（字符串，审计四要素之一）。
    pub src_ip: String,
    /// 过期时间（Unix 秒）。
    pub exp: i64,
    /// 本次请求的工具名（协议元操作为 `None`）。
    ///
    /// 为什么放在上下文里而不是只靠中间件：rmcp 把 `http::request::Parts`
    /// 透传进 `RequestContext::extensions`，但**工具实现拿不到原始 HTTP 头**，
    /// 因此"成功审计的 op/target"必须由中间件预先算好随上下文带下去
    /// （契约 §14 要求全部 `tools/call` 落审计）。
    pub tool: Option<String>,
    /// 工具参数里的路径候选（成功审计的 target 用）。
    pub paths: Vec<String>,
    /// 凭证任务收尾 TTL 秒（契约 §5：exp 管准入、job_ttl 管收尾；M4 宽限判定用）。
    pub job_ttl: i64,
    /// 凭证 owner_kid（B 模型归因；M4：契约 §5 payload.owner_kid，
    /// 目前签发侧 owner_kid == kid，代理签发场景解析真实归属）。
    pub owner_kid: String,
    /// 宽限期放行标记（M4）：`true` = 凭证 exp 已过期但处于 job_ttl 宽限内、
    /// 且本次是任务收尾类工具（tasks_get/tasks_list/tasks_cancel）的放行。
    /// 工具层据此在响应 data 标 `ownerCredentialExpired: true`。
    pub grace: bool,
    pub max_jobs: u32,
}

/// [`AuthMiddleware::authenticate`] 的入参（替代 8 个散参数，clippy
/// `too_many_arguments` 的正规解法；也让调用点更易读）。
#[derive(Debug, Clone, Copy)]
pub struct AuthRequest<'a> {
    /// Bearer 令牌原文（`None` = 未携带）。
    pub token: Option<&'a str>,
    /// 来源 IP（审计四要素之一）。
    pub src_ip: &'a str,
    /// 来源 socket 地址（IP 锁定键）。
    pub peer: SocketAddr,
    /// `Origin` 头。
    pub origin: Option<&'a str>,
    /// `Host` 头。
    pub host: Option<&'a str>,
    /// 本次调用的工具名（`None` = 协议元操作）。
    pub tool: Option<&'a str>,
    /// 工具参数中的路径候选。
    pub paths: &'a [String],
}

/// 拒绝详情：内部原因 + 对外映射 + 审计要素。
#[derive(Debug, Clone)]
pub struct Deny {
    /// 内部原因码（契约 §10 errorCode；`missing_scope:<scope>` 形式带后缀）。
    pub code: String,
    /// 对外文案。
    pub message: String,
    /// HTTP 状态。
    pub status: StatusCode,
    /// 是否计入 IP 锁定（验签类失败）。
    pub signature_failure: bool,
    /// kid（若已解析）。
    pub key_id: Option<String>,
    /// jti（若已解析）。
    pub jti: Option<String>,
    /// 审计 op（工具名或 `auth.fail`）。
    pub op: String,
    /// 审计 target。
    pub target: Option<String>,
    /// `Retry-After` 秒（仅 `locked_out`）。
    pub retry_after_secs: Option<i64>,
}

/// Successful calls return the context directly. Only a denial allocates its error record.
pub type AuthResult = Result<AuthContext, Box<Deny>>;

impl Deny {
    /// 由凭证错误映射（含契约 §6 的文案统一规则）。
    fn from_credential_error(err: &CredentialError, op: String) -> Self {
        let (code, message, status, signature_failure) = match err {
            // 契约 §6：unknown_key / bad_signature 对外统一"密钥无法验证"
            CredentialError::UnknownKey(_) | CredentialError::BadSignature => (
                "unknown_key",
                MSG_KEY_UNVERIFIABLE,
                StatusCode::UNAUTHORIZED,
                true,
            ),
            CredentialError::UnsupportedAlgorithm(_) => (
                "bad_signature",
                MSG_KEY_UNVERIFIABLE,
                StatusCode::UNAUTHORIZED,
                true,
            ),
            CredentialError::Revoked => ("revoked", "凭证已吊销", StatusCode::UNAUTHORIZED, false),
            CredentialError::Expired { .. } | CredentialError::NotYetValid { .. } => {
                ("expired", "凭证已过期", StatusCode::UNAUTHORIZED, false)
            }
            CredentialError::MissingScope(_) => {
                ("missing_scope", "权限不足", StatusCode::FORBIDDEN, false)
            }
            CredentialError::PathOutsideWorkspace(_) => (
                "path_outside_workspace",
                "路径越出工作区",
                StatusCode::FORBIDDEN,
                false,
            ),
            _ => ("bad_request", "请求无效", StatusCode::BAD_REQUEST, false),
        };
        Self {
            code: if let CredentialError::MissingScope(s) = err {
                format!("missing_scope:{s}")
            } else {
                code.to_string()
            },
            message: message.to_string(),
            status,
            signature_failure,
            key_id: None,
            jti: None,
            op,
            target: None,
            retry_after_secs: None,
        }
    }

    /// IP 锁定拒绝（429 + Retry-After，契约 §10）。
    fn locked_out(retry_after_secs: i64) -> Self {
        Self {
            code: "locked_out".to_string(),
            message: "请求过于频繁，暂时锁定".to_string(),
            status: StatusCode::TOO_MANY_REQUESTS,
            signature_failure: false,
            key_id: None,
            jti: None,
            op: "auth.fail".to_string(),
            target: None,
            retry_after_secs: Some(retry_after_secs),
        }
    }

    /// Origin/Host 校验失败（403 origin_denied，契约 §10）。
    fn origin_denied(target: Option<String>) -> Self {
        Self {
            code: "origin_denied".to_string(),
            message: "来源不被允许".to_string(),
            status: StatusCode::FORBIDDEN,
            signature_failure: false,
            key_id: None,
            jti: None,
            op: "auth.fail".to_string(),
            target,
            retry_after_secs: None,
        }
    }

    /// 缺少 scope（403 missing_scope:<scope>，契约 §10）。
    fn missing_scope(required: &str, kid: String, jti: String, tool: String) -> Self {
        Self {
            code: format!("missing_scope:{required}"),
            message: "权限不足".to_string(),
            status: StatusCode::FORBIDDEN,
            signature_failure: false,
            key_id: Some(kid),
            jti: Some(jti),
            op: tool,
            target: None,
            retry_after_secs: None,
        }
    }

    /// 路径越界（403 path_outside_workspace，契约 §10）。
    fn path_outside(path: &str, kid: Option<String>, jti: Option<String>, op: String) -> Self {
        Self {
            code: "path_outside_workspace".to_string(),
            message: "路径越出工作区".to_string(),
            status: StatusCode::FORBIDDEN,
            signature_failure: false,
            key_id: kid,
            jti,
            op,
            target: Some(path.to_string()),
            retry_after_secs: None,
        }
    }

    /// 内部错误（500 internal，契约 §10：不泄栈）。
    fn internal(op: String) -> Self {
        Self {
            code: "internal".to_string(),
            message: "内部错误".to_string(),
            status: StatusCode::INTERNAL_SERVER_ERROR,
            signature_failure: false,
            key_id: None,
            jti: None,
            op,
            target: None,
            retry_after_secs: None,
        }
    }

    /// Bearer 缺失/格式错（按契约 §6 第 1 步归入 unknown_key 模糊文案）。
    fn missing_bearer(op: String) -> Self {
        Self {
            code: "unknown_key".to_string(),
            message: MSG_KEY_UNVERIFIABLE.to_string(),
            status: StatusCode::UNAUTHORIZED,
            signature_failure: true,
            key_id: None,
            jti: None,
            op,
            target: None,
            retry_after_secs: None,
        }
    }

    /// 未知 kid（契约 §6：日志区分 unknown_key，对外模糊）。
    fn unknown_key(kid: String, op: String) -> Self {
        Self {
            code: "unknown_key".to_string(),
            message: MSG_KEY_UNVERIFIABLE.to_string(),
            status: StatusCode::UNAUTHORIZED,
            signature_failure: true,
            key_id: Some(kid),
            jti: None,
            op,
            target: None,
            retry_after_secs: None,
        }
    }

    /// 验签失败（契约 §6：日志区分 bad_signature，对外模糊）。
    fn bad_signature(kid: String, op: String) -> Self {
        Self {
            code: "bad_signature".to_string(),
            message: MSG_KEY_UNVERIFIABLE.to_string(),
            status: StatusCode::UNAUTHORIZED,
            signature_failure: true,
            key_id: Some(kid),
            jti: None,
            op,
            target: None,
            retry_after_secs: None,
        }
    }

    /// 宽限期已过（M4，契约 §5：exp 过期且超过 job_ttl → 410 job_grace_expired）。
    fn job_grace_expired(kid: String, op: String) -> Self {
        Self {
            code: "job_grace_expired".to_string(),
            message: "任务收尾宽限期已过".to_string(),
            status: StatusCode::GONE,
            signature_failure: false,
            key_id: Some(kid),
            jti: None,
            op,
            target: None,
            retry_after_secs: None,
        }
    }
}

/// 任务收尾类工具（M4 宽限期双轨：exp 过期后仍放行的工具集合）。
///
/// 契约 §5：exp 管准入、job_ttl 管收尾——已受理任务的查询/取消在宽限内放行。
fn is_task_tool(tool: Option<&str>) -> bool {
    matches!(tool, Some("tasks_get" | "tasks_list" | "tasks_cancel"))
}

fn restrict_grant(
    credential: &mut Credential,
    key: &crate::db::TrustedKeyRow,
) -> Result<(), serde_json::Error> {
    let allowed: Vec<String> = serde_json::from_str(&key.granted_scopes_json)?;
    let granted: Vec<String> = serde_json::from_str(&key.granted_ws_json)?;
    let payload = &mut credential.payload;
    payload.scopes.retain(|s| allowed.contains(s));
    let all_local = key.granted_ws_all && granted.is_empty();
    // 用路径组件比较，取相交目录中更窄的一个。无法解析的根不会放大权限。
    let roots = |items: &[String], local: bool| {
        items
            .iter()
            .filter_map(|p| {
                let p = std::path::Path::new(p);
                if !p.is_absolute() {
                    return None;
                }
                p.canonicalize()
                    .ok()
                    .filter(|v| v.is_dir() && (!local || key.source != "pair" || v == p))
            })
            .collect::<Vec<_>>()
    };
    let local = roots(&granted, true);
    let requested = roots(&payload.ws, false);
    let mut effective = std::collections::BTreeSet::new();
    if all_local {
        effective.extend(requested);
    } else if payload.ws_all {
        effective.extend(local);
    } else {
        for a in &local {
            for b in &requested {
                if a.starts_with(b) {
                    effective.insert(a.clone());
                } else if b.starts_with(a) {
                    effective.insert(b.clone());
                }
            }
        }
    }
    payload.ws_all &= all_local;
    payload.ws = effective
        .into_iter()
        .filter_map(|p| p.into_os_string().into_string().ok())
        .collect();
    Ok(())
}

type DenyMemory = HashMap<(String, String, i64), i64>;

/// 进程内 IP 锁定表（契约 §6）。
#[derive(Debug, Default)]
pub struct IpLockoutTable {
    entries: HashMap<std::net::IpAddr, LockEntry>,
}

#[derive(Debug, Clone)]
struct LockEntry {
    /// 窗口起点（Unix 秒）。
    window_start: i64,
    /// 窗口内失败次数。
    fail_count: i64,
    /// 锁定截止（Unix 秒）；`None` = 未锁定。
    locked_until: Option<i64>,
}

/// 鉴权中间件持有的依赖。
#[derive(Clone)]
pub struct AuthMiddleware {
    db: Arc<DeviceDb>,
    clock: DynClock,
    /// Origin 白名单（空 = 拒绝任何带 Origin 的请求）。
    allowed_origins: Vec<String>,
    /// Host 白名单（空 = 不限制 Host，与 rmcp `host_is_allowed` 语义一致）。
    allowed_hosts: Vec<String>,
    /// 审计降采样的进程内记忆（避免每秒都打 DB）。
    deny_memory: Arc<Mutex<DenyMemory>>,
    lockout: Arc<Mutex<IpLockoutTable>>,
}

impl AuthMiddleware {
    /// 构造中间件。
    pub fn new(
        db: Arc<DeviceDb>,
        clock: DynClock,
        allowed_origins: Vec<String>,
        allowed_hosts: Vec<String>,
    ) -> Self {
        Self {
            db,
            clock,
            allowed_origins,
            allowed_hosts,
            deny_memory: Arc::new(Mutex::new(HashMap::new())),
            lockout: Arc::new(Mutex::new(IpLockoutTable::default())),
        }
    }

    /// 锁定表快照（测试断言用）：`(addr, fail_count, locked_until)`。
    #[must_use]
    pub fn lockout_snapshot(&self) -> Vec<(std::net::IpAddr, i64, i64)> {
        let table = self.lockout.lock().expect("锁定表中毒");
        table
            .entries
            .iter()
            .map(|(addr, e)| (*addr, e.fail_count, e.locked_until.unwrap_or(0)))
            .collect()
    }

    /// 清空锁定表（测试隔离用）。
    pub fn reset_lockouts(&self) {
        self.lockout.lock().expect("锁定表中毒").entries.clear();
    }

    /// 核心鉴权（不依赖 HTTP 类型，便于单元测试与集成测试直调）。
    pub async fn authenticate(&self, request: &AuthRequest<'_>) -> AuthResult {
        let started = std::time::Instant::now();
        let result = self.admit(request).await;
        if let Err(deny) = &result {
            self.record_deny(deny, request.peer, started.elapsed())
                .await;
        }
        result
    }

    async fn admit(&self, request: &AuthRequest<'_>) -> AuthResult {
        let tool = request.tool;
        let paths = request.paths;
        let op = tool
            .filter(|t| t.len() <= 128)
            .unwrap_or("auth.fail")
            .to_string();

        // --- 0. IP 锁定闸 ---
        if let Some(retry_after) = self.check_lockout(request.peer) {
            return Err(Box::new(Deny::locked_out(retry_after)));
        }

        // --- 1. Bearer 提取（契约 §6 第 1 步）---
        // 严格语义：数据面 `/mcp` 的一切请求都必须带 Bearer 令牌。
        // 协议元操作（server/discover / tools/list）也不例外——它们是 MCP
        // 端点的入口，暴露服务器能力信息；rmcp 客户端默认也不发这些头之外的
        // 凭据，因此令牌通过 `Authorization` 头统一携带即可（curl / SDK 均支持）。
        let token = match request.token.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) => t,
            None => {
                // 文案与其他密钥类失败统一（契约 §6：防 kid 枚举探测）
                let deny = Deny::missing_bearer(op.clone());
                return Err(Box::new(deny));
            }
        };

        // --- 2. 解 kid（不信任内容）---
        let kid = match credential::decode_header(token) {
            Ok(header) => header.kid,
            Err(err) => {
                tracing::debug!(error = %err, "凭证结构非法");
                return Err(Box::new(Deny::from_credential_error(&err, op.clone())));
            }
        };

        // --- 3. trusted_keys(active) ---
        let key_row = match self.db.get_active_key(&kid).await {
            Ok(Some(row)) => row,
            Ok(None) => {
                // 契约 §6：日志内部区分 unknown_key
                tracing::warn!(kid = %kid, src_ip = request.src_ip, "鉴权失败：kid 未配对或已停用");
                return Err(Box::new(Deny::unknown_key(kid.clone(), op.clone())));
            }
            Err(err) => {
                tracing::error!(error = %err, "查询 trusted_keys 失败");
                return Err(Box::new(Deny::internal(op.clone())));
            }
        };

        // --- 4. Ed25519 验签 + ±60s 时间窗 ---
        // 验签必须先于过期判断：否则未验签令牌可被用来探测 kid 是否存在。
        let public_key: VerifyingKey = match verifying_key_from_b64(&key_row.public_key_b64) {
            Ok(k) => k,
            Err(err) => {
                tracing::error!(kid = %kid, error = %err, "受信公钥无法解析");
                return Err(Box::new(Deny::bad_signature(kid.clone(), op.clone())));
            }
        };
        let verified: Result<Credential, CredentialError> =
            credential::verify_with_key(token, &public_key);
        // 时间窗校验（±60s 偏斜）单独走，便于宽限期分支拿到过期凭证对象
        let now = self.clock.now_unix();
        let mut grace = false;
        let mut credential: Credential = match verified {
            Ok(c)
                if c.payload
                    .exp
                    .saturating_add(crate::credential::CLOCK_SKEW_SECS)
                    >= now
                    && c.payload
                        .iat
                        .saturating_sub(crate::credential::CLOCK_SKEW_SECS)
                        <= now =>
            {
                c
            }
            Ok(c) => {
                // 结构/验签通过但时间窗越界 → 与 verify_with_key_and_clock 相同的错误语义
                let err = if c
                    .payload
                    .exp
                    .saturating_add(crate::credential::CLOCK_SKEW_SECS)
                    < now
                {
                    CredentialError::Expired {
                        exp: c.payload.exp,
                        now,
                    }
                } else {
                    CredentialError::NotYetValid {
                        iat: c.payload.iat,
                        now,
                    }
                };
                // 宽限仅改变准入时间，其他授权、来源与吊销检查完全共用。
                if let CredentialError::Expired { exp, .. } = &err
                    && is_task_tool(tool)
                {
                    if !crate::executor::within_job_grace(*exp, c.payload.job_ttl, now) {
                        return Err(Box::new(Deny::job_grace_expired(kid.clone(), op)));
                    }
                    grace = true;
                    c
                } else {
                    return Err(Box::new(Deny::from_credential_error(&err, op)));
                }
            }
            Err(CredentialError::BadSignature | CredentialError::UnsupportedAlgorithm(_)) => {
                tracing::warn!(kid = %kid, src_ip = request.src_ip, "鉴权失败：签名校验不通过");
                return Err(Box::new(Deny::bad_signature(kid.clone(), op.clone())));
            }
            Err(other) => {
                tracing::warn!(kid = %kid, error = %other, "鉴权失败：凭证异常");
                return Err(Box::new(Deny::from_credential_error(&other, op.clone())));
            }
        };
        let jti = credential.payload.jti.clone();

        // --- 5. 吊销（jti 精确 或 整 key 拉黑，契约 §6/§11）---
        match self.db.find_revocation(&kid, &jti).await {
            Ok(Some(row)) => {
                tracing::warn!(kid = %kid, jti = %jti, "鉴权失败：凭证已吊销");
                return Err(Box::new(Deny {
                    code: "revoked".to_string(),
                    message: "凭证已吊销".to_string(),
                    status: StatusCode::UNAUTHORIZED,
                    signature_failure: false,
                    key_id: Some(kid.clone()),
                    jti: Some(jti.clone()),
                    op,
                    target: row.reason,
                    retry_after_secs: None,
                }));
            }
            Ok(None) => {}
            Err(err) => {
                tracing::error!(error = %err, "查询 device_revocations 失败");
                return Err(Box::new(Deny::internal(op.clone())));
            }
        }

        // --- 6. Origin / Host（DNS rebinding 防护，契约 §6）---
        if let Some(origin_value) = request.origin
            && !self.origin_allowed(origin_value)
        {
            tracing::warn!(
                origin = origin_value,
                src_ip = request.src_ip,
                "鉴权失败：Origin 不在白名单"
            );
            return Err(Box::new(Deny::origin_denied(Some(
                origin_value.to_string(),
            ))));
        }
        if let Some(host_value) = request.host
            && !self.host_allowed(host_value)
        {
            tracing::warn!(
                host = host_value,
                src_ip = request.src_ip,
                "鉴权失败：Host 不在白名单"
            );
            return Err(Box::new(Deny::origin_denied(Some(host_value.to_string()))));
        }

        // 已验签的声明仅作为请求范围，最终权限不能高于本机确认的授权。
        if credential
            .payload
            .scopes
            .iter()
            .any(|s| s == scope::SCOPE_PAIR)
            || credential.payload.owner_kid != kid
        {
            return Err(Box::new(Deny::bad_signature(kid, op)));
        }
        if restrict_grant(&mut credential, &key_row).is_err() {
            return Err(Box::new(Deny::internal(op)));
        }
        if let Some(name) = tool {
            let required = scope::scope_for_tool(name);
            if !required.is_some_and(|required| has_scope(&credential, required)) {
                let mut deny = Deny::missing_scope(required.unwrap_or("unknown"), kid, jti, op);
                if required.is_none() {
                    deny.code = "binary_not_allowed".into();
                    deny.message = "工具没有注册权限".into();
                }
                return Err(Box::new(deny));
            }
        }

        // --- 8. 路径断言（契约 §6/§9 第 3 道闸）---
        // M3 语义调整：路径候选为空时**放行**（`shell_exec` 等工具的 cwd/路径
        // 参数可选，不带路径是合法调用）；执行器层第二道路径闸
        // （src/gates.rs `assert_path_in_workspace`）对 cwd 兜底。
        // "带了路径但越界"仍然 fail-closed 拒绝（下方逐条断言，M2 语义保留）。
        if tool.is_some_and(scope::is_path_scoped_tool) && !paths.is_empty() {
            let ws_all = is_ws_all(&credential);
            for raw in paths {
                if let Err(reason) = self.assert_path_within_workspace(raw, &credential, ws_all) {
                    tracing::warn!(
                        kid = %kid,
                        path = raw,
                        reason = %reason,
                        "鉴权失败：路径越出工作区"
                    );
                    return Err(Box::new(Deny::path_outside(
                        raw,
                        Some(kid.clone()),
                        Some(jti.clone()),
                        op.clone(),
                    )));
                }
            }
        }

        // --- 9. 放行：注入上下文 + last_seen_at + 成功审计 ---
        let context = AuthContext {
            key_id: kid.clone(),
            jti: jti.clone(),
            scopes: credential.payload.scopes.clone(),
            ws: credential.payload.ws.clone(),
            ws_all: credential.payload.ws_all,
            src_ip: request.src_ip.to_string(),
            exp: credential.payload.exp,
            tool: tool.map(str::to_string),
            paths: paths.to_vec(),
            job_ttl: credential.payload.job_ttl,
            owner_kid: credential.payload.owner_kid.clone(),
            grace,
            max_jobs: credential.payload.max_jobs,
        };
        // 准入成功还不能代表工具执行成功，最终事件由 MCP 分派器写入。
        if let Err(err) = self.db.touch_key(&context.key_id).await {
            // last_seen_at 是尽力而为字段，失败不阻断准入
            tracing::warn!(kid = %context.key_id, error = %err, "更新 last_seen_at 失败（不影响准入）");
        }
        // 契约 §14：全部 tools/call 必须落审计（outcome=ok）。协议元操作
        // （tool=None）不落审计，避免 discover/tools/list 噪声淹没审计表。
        Ok(context)
    }

    /// 路径断言（契约 §6：realpath 归一化后前缀匹配）。
    ///
    /// 返回 `Err(原因字符串)` 表示越界。
    fn assert_path_within_workspace(
        &self,
        raw: &str,
        credential: &Credential,
        ws_all: bool,
    ) -> Result<(), String> {
        crate::gates::resolve_authorized(raw, &credential.payload.ws, ws_all)
            .map(|_| ())
            .map_err(str::to_string)
    }

    /// Origin 白名单判定（空列表 = 拒绝任何带 Origin 的请求）。
    fn origin_allowed(&self, origin: &str) -> bool {
        if self.allowed_origins.is_empty() {
            return false;
        }
        self.allowed_origins
            .iter()
            .any(|a| origin_matches(origin, a))
    }

    /// Host 白名单判定（空列表 = 不限制；rmcp tower.rs:1103-1106 同语义）。
    fn host_allowed(&self, host: &str) -> bool {
        if self.allowed_hosts.is_empty() {
            return true;
        }
        let host_lower = host.to_ascii_lowercase();
        let host_no_port = strip_port(&host_lower);
        self.allowed_hosts.iter().any(|allowed| {
            allowed.eq_ignore_ascii_case(&host_lower) || allowed.eq_ignore_ascii_case(&host_no_port)
        })
    }

    /// 检查锁定状态；返回剩余锁定秒数。
    fn check_lockout(&self, peer: SocketAddr) -> Option<i64> {
        let now = self.clock.now_unix();
        let mut table = self.lockout.lock().expect("锁定表中毒");
        let entry = table.entries.get(&peer.ip().to_canonical())?;
        if let Some(until) = entry.locked_until
            && until > now
        {
            return Some(until - now);
        }
        if entry.locked_until.is_some() {
            // 锁定期已满 → 清计数重新开窗
            table.entries.remove(&peer.ip().to_canonical());
        }
        None
    }

    /// 记录一次失败；返回是否刚刚触发锁定。
    fn record_failure(&self, peer: SocketAddr) -> bool {
        let now = self.clock.now_unix();
        let mut table = self.lockout.lock().expect("锁定表中毒");
        let entry = table
            .entries
            .entry(peer.ip().to_canonical())
            .or_insert(LockEntry {
                window_start: now,
                fail_count: 0,
                locked_until: None,
            });
        if now - entry.window_start >= IP_LOCK_WINDOW.as_secs() as i64 {
            entry.window_start = now;
            entry.fail_count = 0;
            entry.locked_until = None;
        }
        entry.fail_count += 1;
        if entry.fail_count >= IP_LOCK_FAILURE_THRESHOLD {
            entry.locked_until = Some(now + IP_LOCK_DURATION.as_secs() as i64);
            tracing::warn!(
                %peer,
                fail_count = entry.fail_count,
                "IP 锁定：10 分钟内验签失败 ≥{IP_LOCK_FAILURE_THRESHOLD} 次，锁 {}s",
                IP_LOCK_DURATION.as_secs()
            );
            return true;
        }
        false
    }

    /// denied 降采样槽位更新（契约 §14：同 (ip, op, denied) 1s 内只落第一条）。
    ///
    /// 返回 `(是否本次应写库, 窗口起点, 当前累计条数)`：
    /// - 新窗口：`true`，累计从 1 开始；
    /// - 同窗口后续：`false`，只累加计数（首条已落库，最终条数由
    ///   [`AuthMiddleware::flush_deny_counts`] 在窗口结束后补写/更新）。
    fn denied_audit_slot(&self, ip: &str, op: &str) -> (bool, i64, i64) {
        let now = self.clock.now_unix();
        let mut memory = self.deny_memory.lock().expect("降采样表中毒");
        let start = now.div_euclid(AUDIT_DENY_DEDUP_WINDOW_SECS) * AUDIT_DENY_DEDUP_WINDOW_SECS;
        let count = memory
            .entry((ip.to_string(), op.to_string(), start))
            .or_default();
        *count += 1;
        (*count == 1, start, *count)
    }

    pub async fn flush_deny_counts(&self) -> usize {
        self.drain_denials(false).await
    }

    pub async fn drain_denials(&self, all: bool) -> usize {
        let now = self.clock.now_unix();
        self.lockout
            .lock()
            .expect("锁定表中毒")
            .entries
            .retain(|_, e| {
                e.locked_until.map_or_else(
                    || now - e.window_start < IP_LOCK_WINDOW.as_secs() as i64,
                    |t| t > now,
                )
            });
        // 在同一个锁内取出并移除，下一秒的首条不会覆盖待结算的计数。
        let mut due = Vec::new();
        self.deny_memory
            .lock()
            .expect("降采样表中毒")
            .retain(|(ip, op, start), count| {
                if !all && now - *start < AUDIT_DENY_DEDUP_WINDOW_SECS {
                    return true;
                }
                if *count > 1 {
                    due.push(((ip.clone(), op.clone()), *start, *count));
                }
                false
            });
        let mut written = 0usize;
        for ((ip, op), start, count) in due {
            // 用"合并计数"补一条汇总审计（outcome=denied，op 同原 op）
            let detail = serde_json::json!({
                "merged_in_window": count,
                "window_start": start,
                "flushed": true,
            })
            .to_string();
            let record = AuditRecord::new(&ip, &op, AuditOutcome::Denied)
                .with_deny_reason("dedup_summary")
                .with_detail(&detail);
            if self.db.record_audit(&record).await.is_ok() {
                written += 1;
            }
        }
        written
    }

    /// 统一拒绝出口：计 IP 失败 + 写 denied 审计（降采样）。
    async fn record_deny(&self, deny: &Deny, peer: SocketAddr, elapsed: Duration) {
        if deny.signature_failure {
            self.record_failure(peer);
        }
        let ip = peer.ip().to_canonical().to_string();
        let (should_write, _window_start, count) = self.denied_audit_slot(&ip, &deny.op);
        if should_write {
            // 首条立即落库；后续同窗口条数由 flush_deny_counts 汇总补写
            let detail = serde_json::json!({
                "socket": peer.to_string(),
                "merged_in_window": count,
            })
            .to_string();
            let record = AuditRecord::new(&ip, &deny.op, AuditOutcome::Denied)
                .with_key_id(deny.key_id.as_deref().unwrap_or(""))
                .with_target(deny.target.as_deref().unwrap_or(""))
                .with_deny_reason(&deny.code)
                .with_duration_ms(elapsed.as_millis() as i64)
                .with_detail(&detail);
            if let Err(err) = self.db.record_audit(&record).await {
                tracing::error!(error = %err, "写 denied 审计失败（不阻断拒绝响应）");
            }
        }
    }
}

/// 去掉 `host:port` 的端口部分（仅在端口是数字时剥离）。
fn strip_port(host: &str) -> String {
    host.rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
        .map_or_else(|| host.to_string(), |(h, _)| h.to_string())
}

/// 敏感路径判定（`pub` 供测试与 M3 执行器复用）。
pub fn is_sensitive_path(canonical: &str) -> bool {
    #[cfg(windows)]
    let normalized = canonical
        .trim_start_matches(r"\\?\")
        .replace('\\', "/")
        .to_lowercase();
    #[cfg(windows)]
    let canonical = normalized.as_str();
    if SENSITIVE_PATH_PREFIXES
        .iter()
        .any(|p| canonical.starts_with(p))
    {
        return true;
    }
    let home_key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    if let Ok(home) = std::env::var(home_key)
        && !home.is_empty()
    {
        let home_canon = std::fs::canonicalize(&home)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or(home);
        #[cfg(windows)]
        let home_canon = home_canon
            .trim_start_matches(r"\\?\")
            .replace('\\', "/")
            .to_lowercase();
        for suffix in SENSITIVE_HOME_SUFFIXES {
            if canonical.starts_with(&format!("{home_canon}/{suffix}")) {
                return true;
            }
        }
    }
    false
}

/// Origin 匹配（支持 `scheme://host:*` 端口通配；语义对齐 rmcp tower.rs:1213）。
fn origin_matches(origin: &str, allowed: &str) -> bool {
    if origin == allowed {
        return true;
    }
    allowed
        .strip_suffix(":*")
        .is_some_and(|prefix| origin.starts_with(&format!("{prefix}:")))
}

// ---------------------------------------------------------------------------
// JSON-RPC 请求解析（提取工具名与路径参数）
// ---------------------------------------------------------------------------

/// SEP-2243 头值的 base64 包裹前缀/后缀（rmcp
/// transport/common/http_header.rs:13-14）。
const BASE64_HEADER_PREFIX: &str = "=?base64?";
const BASE64_HEADER_SUFFIX: &str = "?=";

/// 解开 SEP-2243 头值：非 ASCII/含空格等字符会被客户端 base64 包裹
/// （rmcp mcp_headers.rs `requires_base64`），这里对称地解回来。
fn decode_header_value(value: &str) -> String {
    if let Some(inner) = value
        .strip_prefix(BASE64_HEADER_PREFIX)
        .and_then(|v| v.strip_suffix(BASE64_HEADER_SUFFIX))
    {
        use base64::Engine as _;
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(inner)
            && let Ok(text) = String::from_utf8(bytes)
        {
            return text;
        }
    }
    value.to_string()
}

/// 从 JSON-RPC 请求体与 SEP-2243 头推断本次调用的工具名与路径参数。
///
/// 契约 §6 第 7 步："从 Mcp-Name 头或 tools/call params 推断所需 scope"。
/// 优先级：`Mcp-Name` 头（SEP-2243，可能是 base64 包裹形态）> body `params.name`。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolHint {
    /// 工具名。
    pub tool: Option<String>,
    /// 路径类参数候选。
    pub paths: Vec<String>,
}

/// 解析 JSON-RPC body 提取工具提示。
#[must_use]
pub fn extract_tool_hint(body: &[u8], mcp_name_header: Option<&str>) -> ToolHint {
    let mut hint = ToolHint {
        tool: mcp_name_header
            .map(decode_header_value)
            .filter(|t| !t.is_empty()),
        paths: Vec::new(),
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return hint;
    };
    let is_tools_call = value.get("method").and_then(|m| m.as_str()) == Some("tools/call");
    if !is_tools_call {
        return hint;
    }
    if hint.tool.is_none()
        && let Some(name) = value
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
    {
        hint.tool = Some(name.to_string());
    }
    if let Some(args) = value.get("params").and_then(|p| p.get("arguments")) {
        collect_paths(args, &mut hint.paths);
    }
    hint
}

/// 常见路径参数键名。
const PATH_KEYS: &[&str] = &[
    "path", "file", "filename", "target", "cwd", "dir", "src", "dst",
];

/// 递归收集路径候选。
///
/// M3 修正：M2 的"任意以 `/` 开头的字符串都当路径"过于激进——
/// `shell_exec` 的 argv 参数（如 `/bin/ls`）与工作区无关，会被误判越界。
/// 现在只在**路径类键**（PATH_KEYS）下收集；裸字符串仅当位于路径类键的
/// 值位置时才收集（即上面的键匹配分支），不再无条件收集。
fn collect_paths(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, val) in map {
                if PATH_KEYS.contains(&key.as_str()) {
                    if let Some(s) = val.as_str() {
                        out.push(s.to_string());
                    }
                } else {
                    collect_paths(val, out);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_paths(item, out);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// axum 中间件层：包装 /mcp（契约 §1：nest_service("/mcp", svc)）
// ---------------------------------------------------------------------------

/// 鉴权拒绝的 axum 载体（可直接 `?` 到 handler 返回值）。
#[derive(Debug)]
pub struct AuthRejection(pub Deny);

impl axum::response::IntoResponse for AuthRejection {
    fn into_response(self) -> axum::response::Response {
        let deny = self.0;
        let mut builder = axum::response::Response::builder().status(deny.status);
        if let Some(secs) = deny.retry_after_secs {
            builder = builder.header("retry-after", secs.to_string());
        }
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {
                "code": -32000,
                "message": deny.message,
                "data": { "errorCode": deny.code }
            }
        });
        builder
            .body(axum::body::Body::from(body.to_string()))
            .expect("静态构造的响应不应失败")
    }
}

/// 中间件状态：鉴权器 + peer 地址来源。
#[derive(Clone)]
pub struct AuthMiddlewareState {
    /// 鉴权器（数据库 + 配置 + IP 锁定表）。
    pub auth: AuthMiddleware,
    /// 是否强制 Bearer（数据面 true）。
    pub require_auth: bool,
}

/// axum 中间件函数：数据面 `/mcp` 的鉴权闸。
///
/// 用法（server.rs）：
/// ```ignore
/// Router::new()
///     .nest_service("/mcp", mcp_service)
///     .layer(middleware::from_fn_with_state(state, auth_gate))
/// ```
///
/// 语义：
/// - 提取 `Authorization: Bearer <token>`、`Origin`、`Host`、`Mcp-Name`；
/// - 缓冲 body 解析 `tools/call` 的 `params.name` 与路径参数；
/// - 走完整鉴权链（contract §6）；
/// - 通过后把 [`AuthContext`] 插入请求扩展，rmcp 会把 `http::request::Parts`
///   透传到 `RequestContext::extensions`（tower.rs:1760 → service.rs:2148），
///   工具实现用 `ctx.extensions.get::<AuthContext>()` 取出。
pub async fn auth_gate(
    State(state): State<AuthMiddlewareState>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if !state.require_auth {
        return next.run(req).await;
    }
    let Some(&ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>() else {
        tracing::error!("数据面缺少 ConnectInfo");
        return AuthRejection(Deny::internal("auth.fail".into())).into_response();
    };

    // 取头（必须在消耗 body 之前）
    let started = std::time::Instant::now();
    let headers = std::mem::take(req.headers_mut());
    let token = bearer_token(&headers);
    // 工具名判定必须用 SEP-2243 的 `Mcp-Method` 头（rmcp 客户端在
    // transport/common/mcp_headers.rs:314 发送），而不是 body 解析：
    // body 解析在 SSE/分块场景下不可靠，且 rmcp 服务端本身就按该头做一致性校验
    // （tower.rs validate_standard_headers）。`Mcp-Name` 只在 tools/call 时携带。
    let mcp_method = header_str(&headers, "mcp-method").map(str::to_string);
    let mcp_name = header_str(&headers, "mcp-name").map(str::to_string);
    let origin = header_str(&headers, ORIGIN.as_str()).map(str::to_string);
    let host = header_str(&headers, HOST.as_str()).map(str::to_string);

    let (parts, body) = req.into_parts();
    let collected = match axum::body::to_bytes(body, crate::fsops::MCP_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::error!(error = %err, "读取请求体失败");
            let deny = Deny {
                code: "payload_too_large".to_string(),
                message: "请求体过大".to_string(),
                status: StatusCode::PAYLOAD_TOO_LARGE,
                signature_failure: false,
                key_id: None,
                jti: None,
                op: "auth.fail".to_string(),
                target: None,
                retry_after_secs: None,
            };
            state.auth.record_deny(&deny, peer, started.elapsed()).await;
            return AuthRejection(deny).into_response();
        }
    };

    let hint = extract_tool_hint(&collected, None);
    // 以实际请求体的工具名为准。带头时要求一致，最终分派处再核对一次。
    if mcp_name
        .as_deref()
        .is_some_and(|name| hint.tool.as_deref() != Some(decode_header_value(name).as_str()))
        || mcp_method
            .as_deref()
            .is_some_and(|m| (m == "tools/call") != hint.tool.is_some())
    {
        let mut deny = Deny::internal("auth.fail".to_owned());
        deny.code = "header_mismatch".to_owned();
        deny.status = StatusCode::BAD_REQUEST;
        state.auth.record_deny(&deny, peer, started.elapsed()).await;
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({
                "error":{"code":"header_mismatch","message":"MCP 头与请求体不一致"}
            })),
        )
            .into_response();
    }
    let src_ip = peer.ip().to_canonical().to_string();
    let auth_request = AuthRequest {
        token,
        src_ip: src_ip.as_str(),
        peer,
        origin: origin.as_deref(),
        host: host.as_deref(),
        tool: hint.tool.as_deref(),
        paths: &hint.paths,
    };
    match state.auth.authenticate(&auth_request).await {
        Ok(context) => {
            let mut parts = parts;
            parts.extensions.insert(context);
            parts.headers = headers;
            let reborn =
                axum::extract::Request::from_parts(parts, axum::body::Body::from(collected));
            next.run(reborn).await
        }
        Err(deny) => {
            tracing::debug!(code = %deny.code, status = %deny.status, "鉴权拒绝");
            AuthRejection(*deny).into_response()
        }
    }
}

/// 读 header 字符串值（非 UTF-8 视为缺失）。
fn header_str<'a>(headers: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// 提取 `Authorization: Bearer <token>`（缺失/非 Bearer/空令牌均返回 `None`）。
fn bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    header_str(headers, AUTHORIZATION.as_str())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    #[test]
    fn origin_matching_supports_exact_and_wildcard() {
        assert!(origin_matches("http://a.com:8080", "http://a.com:8080"));
        assert!(origin_matches("http://a.com:9999", "http://a.com:*"));
        assert!(!origin_matches("http://evil.com", "http://a.com:*"));
        assert!(!origin_matches("http://a.com", "http://a.com:8080"));
    }

    #[test]
    fn strip_port_only_removes_numeric_port() {
        assert_eq!(strip_port("127.0.0.1:8765"), "127.0.0.1");
        assert_eq!(strip_port("localhost"), "localhost");
        assert_eq!(strip_port("[::1]:8765"), "[::1]");
    }

    #[test]
    fn sensitive_paths_are_blocked() {
        assert!(is_sensitive_path("/etc/shadow"));
        assert!(is_sensitive_path("/dev/null"));
        assert!(is_sensitive_path("/proc/self/maps"));
        assert!(is_sensitive_path("/sys/kernel"));
        assert!(!is_sensitive_path("/tmp/some/ws/file.txt"));
    }

    #[test]
    fn tool_hint_prefers_header_then_body() {
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/tmp/a.txt"}}}"#;
        let hint = extract_tool_hint(body, None);
        assert_eq!(hint.tool.as_deref(), Some("fs_read"));
        assert!(hint.paths.contains(&"/tmp/a.txt".to_string()));

        // 头优先
        let hint2 = extract_tool_hint(body, Some("shell_exec"));
        assert_eq!(hint2.tool.as_deref(), Some("shell_exec"));

        // 非 tools/call 不提取路径
        let hint3 = extract_tool_hint(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"path":"/x"}}"#,
            None,
        );
        assert!(hint3.paths.is_empty());
    }

    #[test]
    fn nested_arguments_paths_are_collected() {
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_write","arguments":{"ops":[{"file":"/a"},{"cwd":"/b"}]}}}"#;
        let hint = extract_tool_hint(body, None);
        assert!(hint.paths.contains(&"/a".to_string()));
        assert!(hint.paths.contains(&"/b".to_string()));
    }

    #[test]
    fn lockout_constants_match_contract() {
        assert_eq!(IP_LOCK_FAILURE_THRESHOLD, 20);
        assert_eq!(IP_LOCK_WINDOW, Duration::from_secs(600));
        assert_eq!(IP_LOCK_DURATION, Duration::from_secs(900));
        assert_eq!(AUDIT_DENY_DEDUP_WINDOW_SECS, 1);
    }

    #[test]
    fn deny_code_mapping_is_contract_conform() {
        let err = CredentialError::MissingScope("shell".to_string());
        let deny = Deny::from_credential_error(&err, "shell_exec".to_string());
        assert_eq!(deny.code, "missing_scope:shell");
        assert_eq!(deny.status, StatusCode::FORBIDDEN);

        let err = CredentialError::PathOutsideWorkspace("/etc/passwd".to_string());
        let deny = Deny::from_credential_error(&err, "fs_read".to_string());
        assert_eq!(deny.code, "path_outside_workspace");

        // 契约 §6：两类验签失败对外文案一致
        let a = Deny::from_credential_error(&CredentialError::BadSignature, "x".into());
        let b = Deny::from_credential_error(&CredentialError::UnknownKey("k".into()), "x".into());
        assert_eq!(a.message, b.message);
        assert_eq!(a.message, MSG_KEY_UNVERIFIABLE);
    }

    #[test]
    fn bearer_extraction_handles_malformed() {
        let mut headers = HeaderMap::new();
        assert!(bearer_token(&headers).is_none());
        headers.insert(AUTHORIZATION, "Basic abc".parse().unwrap());
        assert!(bearer_token(&headers).is_none());
        headers.insert(AUTHORIZATION, "Bearer ".parse().unwrap());
        assert!(bearer_token(&headers).is_none());
        headers.insert(AUTHORIZATION, "Bearer  tok ".parse().unwrap());
        assert_eq!(bearer_token(&headers), Some("tok"));
    }
}
