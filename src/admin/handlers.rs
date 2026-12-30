//! 管理面端点实现（契约 §13/§14 + 任务书 M4 B 节）。
//!
//! 端点清单（对照冻结契约）：
//! - `POST /admin/login`：口令 → Bearer token（30min 滑动；5 败锁 15min）
//! - `POST /admin/password/change`：旧口令验证 → 新口令 → 旧 token 全失效
//! - `GET /admin/password-policy`：`{minLength:12, forbidNumericOnly:true}`
//! - `GET /admin/status`：version/uptime/device_name/db_ok/schema_version +
//!   全部配置常量真读 + firstRun + affectedTaskCount
//! - `GET /admin/keys`：30 天内密钥清单（三态 + ownedRunningTasks）
//! - `DELETE /admin/keys/{kid}`：单 key 吊销（幂等；已提交任务免疫）
//! - `POST /admin/keys/revoke-all`：单事务原子全量吊销（dryRun 预览）
//! - `GET /admin/tasks`：state/ownerKid 过滤 + cursor 分页
//! - `GET /admin/tasks/{id}/output`：增量输出（sinceSeq/tail）
//! - `POST /admin/tasks/{id}/cancel`：执行器取消（≤1s 检查点）
//! - `GET /admin/audit`：cursor 分页（永不 COUNT）+ 过滤组合
//! - `GET /admin/audit/export`：CSV/JSON 导出（CSV ≤5000 行）
//! - `GET /admin/snapshot`：聚合快照 + 单调 revision（since 语义）
//! - `POST /admin/pair/preview` / `POST /admin/pair/confirm`：配对（Bearer 升级版）
//!
//! 审计（契约 §14）：吊销/revoke-all/改密/配对等管理敏感操作逐条落
//! `audit_events`；系统清理动作 scope=`system`。

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::admin::{AdminApi, AdminCtx, TokenError};
use crate::config::DaemonConfig;
use crate::db::{AuditOutcome, AuditRecord, TaskState};
use crate::executor::CancelError;

/// 审计导出 CSV 行数上限（任务书 B 节：超出 400 提示收窄）。
pub const AUDIT_EXPORT_CSV_MAX_ROWS: i64 = 5000;
/// 审计分页每页上限（任务书 B 节：limit 默认 50 上限 200）。
pub const AUDIT_PAGE_MAX: i64 = 200;
/// 审计分页默认条数。
pub const AUDIT_PAGE_DEFAULT: i64 = 50;
/// `/admin/keys` 只回 30 天内（契约 §12.3）。
pub const KEYS_WINDOW_SECS: i64 = 30 * 86_400;
/// snapshot 聚合的 auditHead 条数（任务书 B 节：最近 10 条）。
pub const SNAPSHOT_AUDIT_HEAD: i64 = 10;

/// 统一错误响应（契约 §10 errorCode 闭集成员）。
#[derive(Debug)]
pub struct ApiError {
    /// HTTP 状态。
    pub status: StatusCode,
    /// errorCode。
    pub code: &'static str,
    /// 文案。
    pub message: String,
    /// `Retry-After` 秒（仅 429）。
    pub retry_after: Option<i64>,
}

impl ApiError {
    fn db(e: crate::db::DbError) -> Self {
        let trace = uuid::Uuid::new_v4();
        tracing::error!(%trace,error=%e,"管理数据库操作失败");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("数据库操作失败，跟踪号 {trace}"),
        )
    }

    /// 构造。
    #[must_use]
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            let trace_id = uuid::Uuid::new_v4().to_string();
            tracing::error!(trace_id,detail=%self.message,"管理请求失败");
            return (
                self.status,
                axum::Json(serde_json::json!({
                    "error":{"code":"internal","message":"内部错误","trace_id":trace_id}
                })),
            )
                .into_response();
        }
        let mut builder = axum::response::Response::builder().status(self.status);
        if let Some(secs) = self.retry_after {
            builder = builder.header("retry-after", secs.to_string());
        }
        let body = serde_json::json!({
            "error": { "code": self.code, "message": self.message }
        });
        builder
            .body(axum::body::Body::from(body.to_string()))
            .expect("静态构造响应不应失败")
    }
}

/// 从 TokenError 转 ApiError（守卫错误统一出口）。
impl From<TokenError> for ApiError {
    fn from(err: TokenError) -> Self {
        Self {
            status: err.status,
            code: err.code,
            message: err.message.to_string(),
            retry_after: err.retry_after,
        }
    }
}

/// 写审计（管理敏感操作；失败不阻断业务，契约 §14 同族精神）。
async fn audit(api: &AdminApi, ctx: &AdminCtx, op: &str, target: &str, detail: serde_json::Value) {
    let detail_str = detail.to_string();
    let record = AuditRecord::new(&ctx.src_ip, op, AuditOutcome::Ok)
        .with_target(target)
        .with_detail(&detail_str);
    if let Err(err) = api.db().record_audit(&record).await {
        tracing::error!(error = %err, op, "写管理审计失败（不阻断业务）");
    }
}

// ---------------------------------------------------------------------------
// 登录 / 口令
// ---------------------------------------------------------------------------

/// `POST /admin/login` 请求体。
#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    /// 管理口令。
    pub password: String,
}

/// `POST /admin/login` 响应体。
#[derive(Debug, Serialize)]
pub struct LoginResponse {
    /// Bearer token（30min 滑动过期）。
    pub token: String,
    /// 有效期秒。
    pub expires_in: i64,
}

/// `POST /admin/login`：口令 → Bearer token。
///
/// 5 败锁 15min（429 `locked_out` + Retry-After，契约 §13）。
/// 首启（无口令哈希）时返回 403 `bad_request` 提示用一次性口令登录。
pub async fn login(
    State(api): State<AdminApi>,
    ConnectInfo(remote): ConnectInfo<std::net::SocketAddr>,
    axum::Json(body): axum::Json<LoginRequest>,
) -> Result<axum::Json<LoginResponse>, ApiError> {
    // 来源 IP（登录锁定键）
    let peer = remote.ip().to_canonical().to_string();
    let now = api.clock().now_unix();
    // 锁定检查
    let remaining = super::lock_remaining(api.db(), &peer, now)
        .await
        .map_err(ApiError::db)?;
    if remaining > 0 {
        return Err(ApiError {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "locked_out",
            message: "登录失败次数过多，暂时锁定".to_string(),
            retry_after: Some(remaining),
        });
    }
    // 口令哈希存在性（首启判定）
    let (hash, verified_epoch) = super::password_state(api.db())
        .await
        .map_err(ApiError::db)?;
    let Some(hash) = hash else {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "bad_request",
            "管理口令尚未初始化（首启一次性口令见 daemon 启动输出）",
        ));
    };
    if !super::password::verify_password(&body.password, &hash) {
        let count = super::note_login_failure(api.db(), &peer, now)
            .await
            .map_err(ApiError::db)?;
        tracing::warn!(peer = %peer, count, "管理登录失败");
        let record = AuditRecord::new(&peer, "admin.login", AuditOutcome::Denied)
            .with_deny_reason("invalid_password");
        if let Err(e) = api.db().record_audit(&record).await {
            tracing::error!(error=%e,"登录审计失败");
        }
        if count >= super::LOGIN_FAIL_THRESHOLD {
            return Err(ApiError {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "locked_out",
                message: "登录失败次数过多，暂时锁定".to_string(),
                retry_after: Some(super::LOGIN_LOCK_SECS),
            });
        }
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unknown_key",
            "口令错误",
        ));
    }
    let token = api.tokens.issue_at(verified_epoch).await?;
    api.db()
        .set_admin_config(&format!("{}{peer}", super::LOGIN_FAILS_PREFIX), "0@0")
        .await
        .map_err(ApiError::db)?;
    audit(
        &api,
        &AdminCtx {
            token: token.clone(),
            src_ip: peer,
        },
        "admin.login",
        "",
        serde_json::json!({}),
    )
    .await;
    Ok(axum::Json(LoginResponse {
        token,
        expires_in: super::SESSION_TTL_SECS,
    }))
}

/// `GET /admin/password-policy` 响应体（契约值：minLength 12 + 禁纯数字）。
#[derive(Debug, Serialize)]
pub struct PasswordPolicy {
    /// 最小长度。
    pub min_length: usize,
    /// 是否禁止纯数字。
    pub forbid_numeric_only: bool,
}

/// `GET /admin/password-policy`：前端运行时拉取（不写死，任务书 A 节）。
pub async fn password_policy() -> axum::Json<PasswordPolicy> {
    axum::Json(PasswordPolicy {
        min_length: super::password::MIN_PASSWORD_LENGTH,
        forbid_numeric_only: true,
    })
}

/// `POST /admin/password/change` 请求体。
#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    /// 旧口令。
    pub old_password: String,
    /// 新口令。
    pub new_password: String,
}

/// `POST /admin/password/change`：旧口令验证 → 新口令 → 旧 token 全失效。
pub async fn change_password(
    State(api): State<AdminApi>,
    axum::extract::Extension(ctx): axum::extract::Extension<AdminCtx>,
    axum::Json(body): axum::Json<ChangePasswordRequest>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    // 旧口令验证
    let (hash, verified_epoch) = super::password_state(api.db())
        .await
        .map_err(ApiError::db)?;
    let Some(hash) = hash else {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "bad_request",
            "管理口令尚未初始化",
        ));
    };
    if !super::password::verify_password(&body.old_password, &hash) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unknown_key",
            "旧口令错误",
        ));
    }
    // 新口令策略校验
    super::password::password_policy_ok(&body.new_password)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "bad_request", e))?;
    let new_hash = super::password::hash_password(&body.new_password)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e))?;
    let epoch = super::replace_password(api.db(), &hash, verified_epoch, &new_hash)
        .await
        .map_err(ApiError::db)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "password_changed",
                "口令已变更，请重新登录",
            )
        })?;
    // 旧会话失效策略（契约 §13：改密后旧 token 必须返回专属 401
    // `password_changed`，前端据此提示"本机口令已变更，请重新验证"）：
    // 进程内会话表**不清空**，旧会话原地留证——它们的纪元天然 < 新纪元，
    // 守卫 validate 会先命中"纪元落后"分支返回 password_changed；
    // 留证残留由清理钩子 `purge_stale_sessions` 在休眠 2×TTL 后回收
    // （防会话表无限增长；回收后旧 token 落入 unknown_key，语义等价失效）。
    let stale_kept = api.tokens.stale_session_count(epoch).await;
    audit(
        &api,
        &ctx,
        "admin.password.change",
        "",
        serde_json::json!({ "epoch": epoch, "staleSessionsKept": stale_kept }),
    )
    .await;
    tracing::info!(stale_kept, "管理口令已修改；全部旧会话失效（留证待回收）");
    Ok(axum::Json(
        serde_json::json!({ "ok": true, "epoch": epoch }),
    ))
}

// ---------------------------------------------------------------------------
// status / health
// ---------------------------------------------------------------------------

/// `GET /admin/status`：全量配置常量真读（契约 §13 禁硬编码）。
pub async fn status(
    State(api): State<AdminApi>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    let db_ok = api.db().ping().await;
    let schema_version = api.db().schema_version().await.map_err(ApiError::db)?;
    let affected = api
        .db()
        .count_affected_tasks()
        .await
        .map_err(ApiError::db)?;
    // 首启判定：无口令哈希 → firstRun=true（任务书 B 节）
    let has_password = api
        .db()
        .get_admin_config(super::PASSWORD_HASH_KEY)
        .await
        .map_err(ApiError::db)?
        .is_some();
    let config_consts = config_constants(&api.config);
    Ok(axum::Json(serde_json::json!({
        "version": api.daemon.version,
        "uptime_s": api.daemon.started_at.elapsed().as_secs(),
        "device_name": api.daemon.device_name,
        "db_ok": db_ok,
        "schema_version": schema_version,
        "firstRun": !has_password,
        "affectedTaskCount": affected,
        "config": config_consts,
    })))
}

/// 配置常量摘要（真读配置；任务书 B 节：keyTtl 上限、jobTtl、retention、
/// taskTimeout、maxRequestBody、outputLimits、tls 占位等）。
fn config_constants(config: &DaemonConfig) -> serde_json::Value {
    serde_json::json!({
        "dataPort": config.data_plane.port,
        "adminPort": config.admin_plane.port,
        "adminBind": config.admin_plane.bind.to_string(),
        "allowedOrigins": config.security.allowed_origins,
        "allowDestructive": config.security.allow_destructive,
        "allowedInterpreters": config.security.allowed_interpreters,
        "allowedCommands":config.security.allowed_commands,
        "allowedHosts":config.security.allowed_hosts,
        // 凭证/任务/输出的策略常量（单一出处：契约与执行器常量）
        "credential": {
            "maxDurationSecs": crate::credential::MAX_DURATION_SECS,
            "minDurationSecs": crate::credential::MIN_DURATION_SECS,
            "defaultJobTtlSecs": crate::credential::DEFAULT_JOB_TTL_SECS,
            "clockSkewSecs": crate::credential::CLOCK_SKEW_SECS,
            "pairCodeTtlSecs": crate::credential::PAIR_CODE_TTL_SECS,
        },
        "tasks": {
            "shellConcurrency": crate::executor::SHELL_CONCURRENCY,
            "fsConcurrency": crate::executor::FS_CONCURRENCY,
            "defaultTimeoutMs": crate::executor::DEFAULT_TIMEOUT_MS,
            "syncShellLimitMs": crate::executor::SYNC_SHELL_LIMIT_MS,
            "retentionDays": crate::db::TASK_RETENTION_DAYS,
        },
        "outputLimits": {
            "maxLines": crate::executor::MAX_OUTPUT_LINES,
            "maxBytes": crate::executor::MAX_OUTPUT_BYTES,
        },
        "maxRequestBodyBytes": crate::fsops::MCP_BODY_LIMIT,
        "fileReadMaxBytes":crate::fsops::FS_READ_MAX_BYTES,
        "fileWriteMaxBytes":crate::fsops::FS_WRITE_MAX_BYTES,
        "tls": null,
    })
}

// ---------------------------------------------------------------------------
// keys
// ---------------------------------------------------------------------------

/// `/admin/keys` 列表项（任务书 B 节字段）。
#[derive(Debug, Serialize)]
pub struct KeyItem {
    /// 完整 kid（M4 集成契约字段：前端以完整 kid 匹配列表项并调
    /// `/admin/keys/{kid}` 等端点；截断会导致前端无法反查）。
    pub kid: String,
    /// 别名。
    pub alias: Option<String>,
    /// 授权 scope。
    pub scopes: Vec<String>,
    /// 工作区（`workspaceAll` 为 true 时为空数组）。
    pub workspace: Vec<String>,
    /// 是否全部工作区。
    pub workspace_all: bool,
    /// 授予方（本机|来自<对端>；trusted_keys.source=pair → 来自对端）。
    pub granted_by: String,
    /// 入库时间。
    pub issued_at: i64,
    /// 受信密钥的显式过期时间。
    pub expires_at: Option<i64>,
    /// 三态：active / revoked / expired。
    pub status: &'static str,
    /// 最后活跃。
    pub last_used_at: Option<i64>,
    /// 使用计数（以 last_seen 近似；无独立计数列，置 null）。
    pub use_count: Option<i64>,
    /// 该 key 名下未终态任务数（任务免疫吊销的可见性，契约 §11）。
    /// 序列化字段名按冻结契约 §11 用 camelCase `ownedRunningTasks`。
    #[serde(rename = "ownedRunningTasks")]
    pub owned_running_tasks: i64,
}

/// `GET /admin/keys`：30 天内密钥清单（消失即已清理，任务书 B 节）。
pub async fn list_keys(
    State(api): State<AdminApi>,
    axum::extract::Extension(ctx): axum::extract::Extension<AdminCtx>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    let now = api.clock().now_unix();
    let cutoff = now - KEYS_WINDOW_SECS;
    let keys =
        api.db().list_keys().await.map_err(|e| {
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
        })?;
    let mut items = Vec::new();
    for key in keys {
        // 30 天外不返回（契约 §12.3：/admin/keys 只回 30 天内）
        if (key.status == "disabled" && key.updated_at < cutoff)
            || (key.status == "active" && key.expires_at.is_some_and(|e| e < cutoff))
        {
            continue;
        }
        let scopes: Vec<String> =
            serde_json::from_str(&key.granted_scopes_json).unwrap_or_default();
        let ws: Vec<String> = serde_json::from_str(&key.granted_ws_json).unwrap_or_default();
        // 状态三态映射：trusted_keys.status(disabled) + 吊销记录 → revoked；
        // 信任到期但未超留存时间，仍可列出。
        let revoked = api
            .db()
            .find_key_revocation(&key.key_id)
            .await
            .map_err(ApiError::db)?
            .is_some();
        let status = if key.status == "disabled" || revoked {
            "revoked"
        } else if key.expires_at.is_some_and(|e| e <= now) {
            "expired"
        } else {
            "active"
        };
        let owned = api
            .db()
            .count_running_tasks_for_key(&key.key_id)
            .await
            .map_err(ApiError::db)?;
        let workspace_all = key.granted_ws_all;
        items.push(KeyItem {
            // 完整 kid（不截断）：M4 集成契约以完整 kid 定位/匹配列表项
            // （`/admin/keys/{kid}` 吊销、审计 keyId、ownedRunningTasks
            // 归因都用完整 kid；截断 8 位会让前端无法反查）。
            kid: key.key_id.clone(),
            alias: key.alias.clone(),
            scopes,
            workspace: ws,
            workspace_all,
            granted_by: if key.source == "pair" {
                format!("来自{}", key.alias.as_deref().unwrap_or("对端"))
            } else {
                "本机".to_string()
            },
            issued_at: key.created_at,
            expires_at: key.expires_at,
            status,
            last_used_at: key.last_seen_at,
            use_count: None,
            owned_running_tasks: owned,
        });
    }
    let _ = ctx;
    Ok(axum::Json(
        serde_json::json!({ "keys": items, "count": items.len() }),
    ))
}

/// `DELETE /admin/keys/{kid}`：单 key 吊销（幂等；任务免疫，契约 §11）。
pub async fn revoke_key(
    State(api): State<AdminApi>,
    axum::extract::Extension(ctx): axum::extract::Extension<AdminCtx>,
    Path(kid): Path<String>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    // 存在性判定（404 unknown_kid）
    let db = api.db();
    let db_err = |e: sqlx::Error| ApiError::db(e.into());
    let mut tx = db
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(db_err)?;
    let known: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM trusted_keys WHERE key_id=?1)")
            .bind(&kid)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
    if !known {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "unknown_kid",
            "密钥不存在",
        ));
    }
    let now = api.clock().now_unix();
    let result = sqlx::query(
        "INSERT INTO device_revocations(key_id,jti,source,reason,revoked_at)
        SELECT ?1,NULL,'local','admin_console',?2
        WHERE NOT EXISTS (SELECT 1 FROM device_revocations WHERE key_id=?1 AND jti IS NULL)",
    )
    .bind(&kid)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let already = result.rows_affected() == 0;
    sqlx::query("UPDATE trusted_keys SET status='disabled',updated_at=?2 WHERE key_id=?1 AND status!='disabled'")
        .bind(&kid).bind(now).execute(&mut *tx).await.map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    audit(
        &api,
        &ctx,
        "admin.keys.revoke",
        &kid,
        serde_json::json!({ "alreadyRevoked": already }),
    )
    .await;
    // 已提交任务免疫：不杀任务（契约 §11），ownedRunningTasks 自然反映
    Ok(axum::Json(serde_json::json!({ "alreadyRevoked": already })))
}

/// 仅接受单条凭证标识，不能通过本端点停用一把密钥。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokeCredentialRequest {
    key_id: String,
    jti: String,
}

pub async fn revoke_credential(
    State(api): State<AdminApi>,
    axum::extract::Extension(ctx): axum::extract::Extension<AdminCtx>,
    axum::Json(req): axum::Json<RevokeCredentialRequest>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    if [&req.key_id, &req.jti]
        .iter()
        .any(|s| s.trim().is_empty() || s.len() > 256)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "需要非空 keyId 和 jti",
        ));
    }
    let db = api.db();
    let err = |e: sqlx::Error| {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
    };
    let mut tx = db.pool().begin_with("BEGIN IMMEDIATE").await.map_err(err)?;
    let known: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM trusted_keys WHERE key_id=?1)")
            .bind(&req.key_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(err)?;
    if !known {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "unknown_kid",
            "密钥不存在",
        ));
    }
    let result = sqlx::query(
        "INSERT INTO device_revocations(key_id,jti,source,reason,revoked_at)
         SELECT ?1,?2,'push','single_credential',?3
         WHERE NOT EXISTS (SELECT 1 FROM device_revocations WHERE key_id=?1 AND jti=?2)",
    )
    .bind(&req.key_id)
    .bind(&req.jti)
    .bind(api.clock().now_unix())
    .execute(&mut *tx)
    .await
    .map_err(err)?;
    tx.commit().await.map_err(err)?;
    let reply = serde_json::json!({"keyId":req.key_id,"jti":req.jti,"alreadyRevoked":result.rows_affected()==0});
    audit(
        &api,
        &ctx,
        "admin.credentials.revoke",
        &req.key_id,
        reply.clone(),
    )
    .await;
    Ok(axum::Json(reply))
}

/// `POST /admin/keys/revoke-all` 请求体（任务书 B 节）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeAllRequest {
    /// 确认短语（必须为 `REVOKE`）。
    pub confirm_text: String,
    /// 范围：`except_local` / `all`。
    pub scope: String,
    /// 预览模式（不落库）。
    #[serde(default)]
    pub dry_run: bool,
}

/// `POST /admin/keys/revoke-all`：单事务原子全量吊销（契约 §11 CLI 同款语义）。
///
/// - `confirmText != "REVOKE"` → 400 `bad_request`；
/// - `dryRun=true` → 返回将被吊销清单，不落库；
/// - 执行：单事务逐条落 `device_revocations` + 审计（scope=system 由
///   `audit()` 内部记录）；`scope=except_local` 排除本机（source=local 且
///   alias 为本机的记录——**不排除本机授权**是任务书测试 2 的语义：
///   except_local 排除的是"本机签发"的密钥，而非本机管理面自身）。
pub async fn revoke_all(
    State(api): State<AdminApi>,
    axum::extract::Extension(ctx): axum::extract::Extension<AdminCtx>,
    axum::Json(body): axum::Json<RevokeAllRequest>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    if body.confirm_text != "REVOKE" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "confirmText 必须为 REVOKE",
        ));
    }
    if body.scope != "except_local" && body.scope != "all" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "scope 必须为 except_local 或 all",
        ));
    }
    let mut tx = api
        .db()
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ApiError::db(e.into()))?;
    let targets:Vec<String>=sqlx::query_scalar(
        "SELECT k.key_id FROM trusted_keys k WHERE (?1='all' OR k.source!='local')
          AND NOT EXISTS (SELECT 1 FROM device_revocations r WHERE r.key_id=k.key_id AND r.jti IS NULL)
          ORDER BY k.key_id")
        .bind(&body.scope).fetch_all(&mut *tx).await.map_err(|e|ApiError::db(e.into()))?;
    if body.dry_run {
        tx.rollback().await.map_err(|e| ApiError::db(e.into()))?;
        return Ok(axum::Json(
            serde_json::json!({"dryRun":true,"wouldRevoke":targets,"count":targets.len()}),
        ));
    }
    let now = api.clock().now_unix();
    for kid in &targets {
        sqlx::query(
            "INSERT INTO device_revocations(jti,key_id,source,reason,revoked_at)
                     VALUES(NULL,?1,'local','revoke_all',?2)",
        )
        .bind(kid)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| ApiError::db(e.into()))?;
        sqlx::query("UPDATE trusted_keys SET status='disabled',updated_at=?2 WHERE key_id=?1")
            .bind(kid)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiError::db(e.into()))?;
    }
    tx.commit().await.map_err(|e| ApiError::db(e.into()))?;
    let revoked = targets;
    audit(
        &api,
        &ctx,
        "admin.keys.revoke-all",
        "",
        serde_json::json!({ "scope": body.scope, "revoked": revoked.len() }),
    )
    .await;
    tracing::warn!(count = revoked.len(), scope = %body.scope, "紧急全量吊销完成");
    Ok(axum::Json(serde_json::json!({
        "revoked": revoked,
        "failed": [],
        "count": revoked.len(),
    })))
}

// ---------------------------------------------------------------------------
// tasks
// ---------------------------------------------------------------------------

/// `GET /admin/tasks` 查询参数（state/ownerKid 逗号多值 + cursor 分页）。
#[derive(Debug, Deserialize)]
pub struct TasksQuery {
    /// 状态过滤（逗号分隔多值；六态字面值）。
    #[serde(default)]
    pub state: Option<String>,
    /// ownerKid 过滤（逗号分隔多值）。
    #[serde(default, alias = "ownerKid")]
    pub owner_kid: Option<String>,
    /// 每页条数（默认 50，上限 200）。
    #[serde(default)]
    pub limit: Option<i64>,
    /// 上页返回的排他游标（兼容旧的时间戳）。
    #[serde(default)]
    pub cursor: Option<String>,
}

/// `GET /admin/tasks`：任务列表（过滤 + cursor 分页）。
pub async fn list_tasks(
    State(api): State<AdminApi>,
    axum::extract::Extension(ctx): axum::extract::Extension<AdminCtx>,
    Query(query): Query<TasksQuery>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    let limit = query
        .limit
        .unwrap_or(AUDIT_PAGE_DEFAULT)
        .clamp(1, AUDIT_PAGE_MAX);
    let mut states: Vec<String> = query
        .state
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let owners: Vec<String> = query
        .owner_kid
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    // 校验状态值合法性（六态封闭集合；非法值 400）
    for s in &mut states {
        *s = TaskState::parse_api(s)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    format!("非法任务状态: {s}"),
                )
            })?
            .as_str()
            .to_string();
    }
    let cursor = query
        .cursor
        .as_deref()
        .map(|raw| {
            crate::db::TaskCursor::parse(raw).ok_or_else(|| {
                ApiError::new(StatusCode::BAD_REQUEST, "bad_request", "任务游标无效")
            })
        })
        .transpose()?;
    let mut rows = api
        .db()
        .task_page(limit + 1, cursor.as_ref(), &states, &owners, None, None)
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()))?;
    let next_cursor = crate::db::TaskCursor::finish_page(&mut rows, limit);
    let tasks: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "taskId": row.task_id,
                "status": row.status.api_status(),
                "kind": row.kind,
                "ownerKid": row.owner_kid,
                "keyId": row.key_id,
                "finished": row.finished(),
                "createdAt": row.created_at,
                "startedAt": row.started_at,
                "finishedAt": row.finished_at,
                "exitCode": row.exit_code,
                "error": row.error,
                "interruptedReason": row.interrupted_reason,
            })
        })
        .collect();
    let _ = ctx;
    Ok(axum::Json(serde_json::json!({
        "tasks": tasks,
        "count": tasks.len(),
        "nextCursor": next_cursor,
    })))
}

/// `GET /admin/tasks/{id}/output` 查询参数（增量输出）。
#[derive(Debug, Deserialize)]
pub struct OutputQuery {
    /// 起始 seq（含；缺省 0 = 全量）。
    #[serde(default, alias = "sinceSeq")]
    pub since_seq: Option<i64>,
    /// 尾部条数（缺省 500，上限 5000）。
    #[serde(default)]
    pub tail: Option<i64>,
}

/// `GET /admin/tasks/{id}/output`：增量输出行（契约 §13）。
pub async fn task_output(
    State(api): State<AdminApi>,
    Path(task_id): Path<String>,
    Query(query): Query<OutputQuery>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    // 任务存在性（404）
    let row =
        api.db().get_task(&task_id).await.map_err(|e| {
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
        })?;
    if row.is_none() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "任务不存在",
        ));
    }
    let since = query.since_seq;
    let tail = query.tail.unwrap_or(500).clamp(1, 5000);
    let rows = api
        .db()
        .output_page(&task_id, since.map(|n| n.saturating_add(1)), tail)
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()))?;
    let last_seq = rows.last().map(|r| r.seq);
    Ok(axum::Json(serde_json::json!({
        "taskId": task_id,
        "sinceSeq": since,
        "lines": rows.iter().map(|r| serde_json::json!({
            "seq": r.seq,
            "stream": r.stream,
            "line": r.line,
        })).collect::<Vec<_>>(),
        "count": rows.len(),
        "lastSeq": last_seq,
    })))
}

/// `POST /admin/tasks/{id}/cancel`：执行器取消（≤1s 检查点；契约 §8）。
pub async fn cancel_task(
    State(api): State<AdminApi>,
    axum::extract::Extension(ctx): axum::extract::Extension<AdminCtx>,
    Path(task_id): Path<String>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    match api.runtime.cancel(&task_id).await {
        Ok(()) => {
            audit(
                &api,
                &ctx,
                "admin.tasks.cancel",
                &task_id,
                serde_json::json!({}),
            )
            .await;
            Ok(axum::Json(
                serde_json::json!({ "taskId": task_id, "cancelled": true }),
            ))
        }
        Err(CancelError::NotFound) => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "任务不存在",
        )),
        Err(CancelError::AlreadyTerminal) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "already_terminal",
            "任务已终态",
        )),
        Err(CancelError::Busy) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "busy",
            "暂时无法确认任务状态，请稍后重试",
        )),
    }
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

/// `GET /admin/audit` 查询参数（过滤组合 + cursor）。
#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    /// 起始时间（Unix 秒，含）。
    #[serde(default)]
    pub since: Option<i64>,
    /// 截止时间（Unix 秒，含）。
    #[serde(default)]
    pub until: Option<i64>,
    /// keyId 过滤。
    #[serde(default, alias = "keyId")]
    pub key_id: Option<String>,
    /// 来源 IP 过滤。
    #[serde(default, alias = "srcIp")]
    pub src_ip: Option<String>,
    /// op 过滤。
    #[serde(default)]
    pub op: Option<String>,
    /// outcome 过滤（ok/denied/error）。
    #[serde(default)]
    pub outcome: Option<String>,
    /// 每页条数（默认 50，上限 200）。
    #[serde(default)]
    pub limit: Option<i64>,
    /// 游标（event_id < 该值；cursor 分页永不 COUNT）。
    #[serde(default)]
    pub cursor: Option<i64>,
}

/// `GET /admin/audit`：审计查询（cursor 分页永不 COUNT，契约 §13）。
pub async fn audit_list(
    State(api): State<AdminApi>,
    axum::extract::Extension(ctx): axum::extract::Extension<AdminCtx>,
    Query(query): Query<AuditQuery>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    let limit = query
        .limit
        .unwrap_or(AUDIT_PAGE_DEFAULT)
        .clamp(1, AUDIT_PAGE_MAX);
    let mut rows = api
        .db()
        .query_audit_filtered(
            limit + 1,
            query.cursor,
            query.since,
            query.until,
            query.key_id.as_deref(),
            query.src_ip.as_deref(),
            query.op.as_deref(),
            query.outcome.as_deref(),
        )
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()))?;
    // audit.read 本身也要落审计（契约 §14）
    audit(
        &api,
        &ctx,
        "audit.read",
        "",
        serde_json::json!({ "limit": limit }),
    )
    .await;
    let next_cursor = if rows.len() > limit as usize {
        rows.truncate(limit as usize);
        rows.last().map(|r| r.event_id)
    } else {
        None
    };
    Ok(axum::Json(serde_json::json!({
        "events": rows.iter().map(|r| serde_json::json!({
            "eventId": r.event_id,
            "occurredAt": r.occurred_at,
            "keyId": r.key_id,
            "srcIp": r.src_ip,
            "op": r.op,
            "target": r.target,
            "outcome": r.outcome,
            "denyReason": r.deny_reason,
            "durationMs": r.duration_ms,
        })).collect::<Vec<_>>(),
        "count": rows.len(),
        "nextCursor": next_cursor,
    })))
}

/// `GET /admin/audit/export` 查询参数（同 audit_list 过滤；无分页）。
#[derive(Debug, Deserialize)]
pub struct AuditExportQuery {
    /// 起始时间（Unix 秒，含）。
    #[serde(default)]
    pub since: Option<i64>,
    /// 截止时间（Unix 秒，含）。
    #[serde(default)]
    pub until: Option<i64>,
    /// keyId 过滤。
    #[serde(default, alias = "keyId")]
    pub key_id: Option<String>,
    /// 来源 IP 过滤。
    #[serde(default, alias = "srcIp")]
    pub src_ip: Option<String>,
    /// op 过滤。
    #[serde(default)]
    pub op: Option<String>,
    /// outcome 过滤。
    #[serde(default)]
    pub outcome: Option<String>,
    /// 导出格式：csv（默认）/ json。
    #[serde(default)]
    pub format: Option<String>,
}

/// `GET /admin/audit/export`：CSV/JSON 导出（CSV 上限 5000 行，超出 400）。
pub async fn audit_export(
    State(api): State<AdminApi>,
    axum::extract::Extension(ctx): axum::extract::Extension<AdminCtx>,
    Query(query): Query<AuditExportQuery>,
) -> Result<Response, ApiError> {
    // 导出行数上限探查：limit+1 判断是否超限（永不 COUNT 的例外——
    // 导出必须知道是否超 5000 行，用 limit+1 哨兵代替 COUNT）
    let rows = api
        .db()
        .query_audit_filtered(
            AUDIT_EXPORT_CSV_MAX_ROWS + 1,
            None,
            query.since,
            query.until,
            query.key_id.as_deref(),
            query.src_ip.as_deref(),
            query.op.as_deref(),
            query.outcome.as_deref(),
        )
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()))?;
    if rows.len() as i64 > AUDIT_EXPORT_CSV_MAX_ROWS {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "导出行数超过 5000 行上限，请收窄过滤条件（since/until/keyId 等）",
        ));
    }
    let format = query.format.as_deref().unwrap_or("csv");
    if matches!(format, "csv" | "json") {
        audit(
            &api,
            &ctx,
            "audit.export",
            "",
            serde_json::json!({"format":format,"count":rows.len()}),
        )
        .await;
    }
    match format {
        "json" => {
            let body = serde_json::json!({
                "events": rows.iter().map(|r| serde_json::json!({
                    "eventId": r.event_id,
                    "occurredAt": r.occurred_at,
                    "keyId": r.key_id,
                    "srcIp": r.src_ip,
                    "op": r.op,
                    "target": r.target,
                    "outcome": r.outcome,
                    "denyReason": r.deny_reason,
                    "durationMs": r.duration_ms,
                })).collect::<Vec<_>>(),
            });
            Ok((
                StatusCode::OK,
                [("content-type", "application/json; charset=utf-8")],
                body.to_string(),
            )
                .into_response())
        }
        "csv" => {
            // CSV：表头 + 逐行（字段内逗号/引号/换行按 RFC 4180 转义）
            let mut out = String::from(
                "eventId,occurredAt,keyId,srcIp,op,target,outcome,denyReason,durationMs\n",
            );
            for r in &rows {
                out.push_str(&csv_row(&[
                    &r.event_id.to_string(),
                    &r.occurred_at.to_string(),
                    r.key_id.as_deref().unwrap_or(""),
                    r.src_ip.as_deref().unwrap_or(""),
                    &r.op,
                    r.target.as_deref().unwrap_or(""),
                    &r.outcome,
                    r.deny_reason.as_deref().unwrap_or(""),
                    &r.duration_ms.map_or_else(String::new, |v| v.to_string()),
                ]));
                out.push('\n');
            }
            Ok((
                StatusCode::OK,
                [("content-type", "text/csv; charset=utf-8")],
                out,
            )
                .into_response())
        }
        other => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("不支持的导出格式: {other}（合法值 csv/json）"),
        )),
    }
}

/// RFC 4180 CSV 行转义（含逗号/引号/换行的字段加引号，内部引号 doubling）。
fn csv_row(fields: &[&str]) -> String {
    fields
        .iter()
        .map(|f| {
            if f.contains([',', '"', '\n', '\r']) {
                format!("\"{}\"", f.replace('"', "\"\""))
            } else {
                (*f).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

// ---------------------------------------------------------------------------
// snapshot
// ---------------------------------------------------------------------------

/// `GET /admin/snapshot` 查询参数。
#[derive(Debug, Deserialize)]
pub struct SnapshotQuery {
    /// 客户端已见的 revision（≥ 当前值返回 `changed:false`；**永不 400**）。
    #[serde(default)]
    pub since: Option<i64>,
}

/// `GET /admin/snapshot`：聚合快照（status 摘要 + auditHead 最近 10 条 +
/// keys 数 + tasks 运行数；revision 单调，重启不重置——meta 表持久化）。
pub async fn snapshot(
    State(api): State<AdminApi>,
    Query(query): Query<SnapshotQuery>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    let current = api.db().revision().await.map_err(ApiError::db)?;
    if let Some(since) = query.since
        && since >= current
    {
        // since ≥ current：无变化（任务书 B 节：永不 400）
        return Ok(axum::Json(serde_json::json!({
            "changed": false,
            "revision": current,
        })));
    }
    // 聚合：status 摘要
    let db_ok = api.db().ping().await;
    let schema_version = api.db().schema_version().await.map_err(ApiError::db)?;
    let key_count = api.db().list_keys().await.map_err(ApiError::db)?.len();
    let running_tasks = api.db().count_running_tasks().await.map_err(ApiError::db)?;
    // auditHead：最近 10 条（cursor 分页复用 query_audit）
    let head = api
        .db()
        .query_audit(SNAPSHOT_AUDIT_HEAD, None)
        .await
        .map_err(ApiError::db)?;
    let audit_head: Vec<serde_json::Value> = head
        .iter()
        .map(|r| {
            serde_json::json!({
                "eventId": r.event_id,
                "occurredAt": r.occurred_at,
                "op": r.op,
                "outcome": r.outcome,
            })
        })
        .collect();
    Ok(axum::Json(serde_json::json!({
        "changed": true,
        "revision": current,
        "status": {
            "db_ok": db_ok,
            "schema_version": schema_version,
            "version": api.daemon.version,
            "uptime_s": api.daemon.started_at.elapsed().as_secs(),
        },
        "keyCount": key_count,
        "runningTasks": running_tasks,
        "auditHead": audit_head,
    })))
}
