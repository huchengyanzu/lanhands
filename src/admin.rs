//! 管理面模块（契约 CONTRACT.md §13/§14 + 任务书 M4 A/B 节）。
//!
//! 组成：
//! - [`password`]：Argon2id 口令哈希/验证 + 一次性口令生成；
//! - [`tokens`]：管理面 Bearer 会话（30min 滑动过期、5 败锁 15min、
//!   改密全失效——旧 token 命中已改密库返回 401 `password_changed`）；
//! - [`gate`]：`/admin/*` 统一守卫（Bearer + `X-LanCtl-Client` 头 + Origin
//!   校验；**不返回任何 CORS 头**）；
//! - [`handlers`]：全部管理端点（status/keys/revoke-all/tasks/output/cancel/
//!   audit/audit-export/snapshot/pair 升级）。
//!
//! 审计（契约 §14）：管理敏感操作（吊销/revoke-all/改密/配对）逐条落
//! `audit_events`；系统动作（key_purged）scope=`system`。

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use tokio_util::sync::CancellationToken;

use crate::clock::DynClock;
use crate::config::DaemonConfig;
use crate::db::DeviceDb;
use crate::executor::TaskRuntime;
use crate::server::DaemonState;

pub mod gate;
pub mod handlers;
pub mod password;
pub mod tokens;

pub use gate::admin_gate;
pub use tokens::AdminTokens;

/// 管理面口令哈希的存储键（`admin_config` 表）。
pub const PASSWORD_HASH_KEY: &str = "admin_password_hash";
/// 口令改密纪元（token 失效判定：`issued_epoch < 当前纪元` 的 token 全失效）。
pub const PASSWORD_EPOCH_KEY: &str = "admin_password_epoch";
/// 登录失败计数键前缀（`admin_config` 表；`login_fails_<peer>`）。
pub const LOGIN_FAILS_PREFIX: &str = "login_fails_";

/// 会话 TTL（契约 §13：30min 滑动过期）。
pub const SESSION_TTL_SECS: i64 = 1800;
/// 登录失败锁定阈值（契约 §13：5 次）。
pub const LOGIN_FAIL_THRESHOLD: i64 = 5;
/// 登录失败锁定时长（契约 §13：15min）。
pub const LOGIN_LOCK_SECS: i64 = 900;

/// 管理面令牌错误（HTTP 状态 + errorCode，契约 §10）。
#[derive(Debug)]
pub struct TokenError {
    /// 状态码。
    pub status: axum::http::StatusCode,
    /// errorCode。
    pub code: &'static str,
    /// 文案。
    pub message: &'static str,
    /// `Retry-After` 秒（仅 locked_out）。
    pub retry_after: Option<i64>,
}

impl IntoResponse for TokenError {
    fn into_response(self) -> Response {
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

/// 登录失败计数存储形态：`<count>@<first_fail_ts>`。
fn parse_fail_record(stored: Option<&String>) -> (i64, i64) {
    match stored {
        Some(v) => match v.split_once('@') {
            Some((c, t)) => (c.parse::<i64>().unwrap_or(0), t.parse::<i64>().unwrap_or(0)),
            None => (v.parse::<i64>().unwrap_or(0), 0),
        },
        None => (0, 0),
    }
}

/// 5 次失败触发锁定。记录时间在锁定前是窗口起点，触发后改为锁定起点。
pub async fn lock_remaining(
    db: &DeviceDb,
    peer: &str,
    now: i64,
) -> Result<i64, crate::db::DbError> {
    let key = format!("{LOGIN_FAILS_PREFIX}{peer}");
    let (count, start) = parse_fail_record(db.get_admin_config(&key).await?.as_ref());
    Ok(if count >= LOGIN_FAIL_THRESHOLD {
        start
            .saturating_add(LOGIN_LOCK_SECS)
            .saturating_sub(now)
            .max(0)
    } else {
        0
    })
}

pub async fn note_login_failure(
    db: &DeviceDb,
    peer: &str,
    now: i64,
) -> Result<i64, crate::db::DbError> {
    let key = format!("{LOGIN_FAILS_PREFIX}{peer}");
    let mut tx = db.pool().begin_with("BEGIN IMMEDIATE").await?;
    let previous: Option<String> = sqlx::query_scalar("SELECT v FROM admin_config WHERE k=?1")
        .bind(&key)
        .fetch_optional(&mut *tx)
        .await?;
    let (mut count, mut start) = parse_fail_record(previous.as_ref());
    if count <= 0 || now >= start.saturating_add(LOGIN_LOCK_SECS) {
        count = 0;
        start = now;
    }
    if count < LOGIN_FAIL_THRESHOLD {
        count += 1;
        if count == LOGIN_FAIL_THRESHOLD {
            start = now;
        }
        sqlx::query(
            "INSERT INTO admin_config(k,v,updated_at) VALUES(?1,?2,?3)
            ON CONFLICT(k) DO UPDATE SET v=excluded.v,updated_at=excluded.updated_at",
        )
        .bind(key)
        .bind(format!("{count}@{start}"))
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(count)
}

pub(crate) async fn password_state(
    db: &DeviceDb,
) -> Result<(Option<String>, i64), crate::db::DbError> {
    let (hash, version): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT (SELECT v FROM admin_config WHERE k=?1),(SELECT v FROM admin_config WHERE k=?2)",
    )
    .bind(PASSWORD_HASH_KEY)
    .bind(PASSWORD_EPOCH_KEY)
    .fetch_one(db.pool())
    .await?;
    let epoch = parse_epoch(version)?;
    Ok((hash, epoch))
}

fn parse_epoch(raw: Option<String>) -> Result<i64, crate::db::DbError> {
    match raw {
        None => Ok(0),
        Some(v) => v
            .parse::<i64>()
            .ok()
            .filter(|v| *v >= 0)
            .ok_or_else(|| crate::db::DbError::KeyError("管理会话版本无效".into())),
    }
}

/// 密码验证后使用原哈希和纪元做条件更新，竞争失败时不覆盖更新。
pub(crate) async fn replace_password(
    db: &DeviceDb,
    old: &str,
    epoch: i64,
    new: &str,
) -> Result<Option<i64>, crate::db::DbError> {
    let mut tx = db.pool().begin_with("BEGIN IMMEDIATE").await?;
    let result = sqlx::query(
        "UPDATE admin_config SET v=?1,updated_at=?2 WHERE k=?3 AND v=?4
        AND COALESCE((SELECT v FROM admin_config WHERE k=?5),'0')=?6",
    )
    .bind(new)
    .bind(db.clock().now_unix())
    .bind(PASSWORD_HASH_KEY)
    .bind(old)
    .bind(PASSWORD_EPOCH_KEY)
    .bind(epoch.to_string())
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Ok(None);
    }
    let next = epoch
        .checked_add(1)
        .ok_or_else(|| crate::db::DbError::KeyError("管理会话版本溢出".into()))?;
    sqlx::query(
        "INSERT INTO admin_config(k,v,updated_at) VALUES(?1,?2,?3)
        ON CONFLICT(k) DO UPDATE SET v=excluded.v,updated_at=excluded.updated_at",
    )
    .bind(PASSWORD_EPOCH_KEY)
    .bind(next.to_string())
    .bind(db.clock().now_unix())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(next))
}

/// 管理面共享状态（路由 State）。
#[derive(Clone)]
pub struct AdminApi {
    /// daemon 状态（version/uptime/db）。
    pub daemon: Arc<DaemonState>,
    /// 配置（真读：status 端点暴露全部常量）。
    pub config: DaemonConfig,
    /// 会话管理器。
    pub tokens: AdminTokens,
    /// 任务运行时（取消/任务列表用）。
    pub runtime: TaskRuntime,
    /// 停机令牌（清理钩子用；M4 不强制）。
    #[allow(dead_code)]
    pub shutdown: CancellationToken,
}

impl AdminApi {
    /// 构造。
    #[must_use]
    pub fn new(
        daemon: Arc<DaemonState>,
        config: DaemonConfig,
        tokens: AdminTokens,
        runtime: TaskRuntime,
        shutdown: CancellationToken,
    ) -> Self {
        Self {
            daemon,
            config,
            tokens,
            runtime,
            shutdown,
        }
    }

    /// 数据库句柄（快捷访问）。
    #[must_use]
    pub fn db(&self) -> &Arc<DeviceDb> {
        &self.daemon.db
    }

    /// 时钟句柄。
    #[must_use]
    pub fn clock(&self) -> &DynClock {
        &self.daemon.clock
    }
}

/// 守卫通过后的请求上下文（token + peer IP）。
#[derive(Debug, Clone)]
pub struct AdminCtx {
    /// Bearer token 原文。
    pub token: String,
    /// 来源 IP（审计用）。
    pub src_ip: String,
}
