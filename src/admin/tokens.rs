//! 管理面 Bearer 会话（契约 §13：30min 滑动过期；任务书 A 节）。
//!
//! 会话存储为进程内 HashMap（token → Session）；改密全失效由
//! `AdminTokens::revoke_all` + DB 改密纪元双保险（纪元前进后旧 token
//! 校验失败 → 401 `password_changed`）。
//!
//! 登录失败锁定（5 败 15min，契约 §13）持久化在 `admin_config` 表
//! （`login_fails_<peer>` = `<count>@<last_fail_ts>`），进程重启不清零。

use std::sync::Arc;

use crate::clock::DynClock;
use crate::db::DeviceDb;

use super::{PASSWORD_EPOCH_KEY, TokenError};

/// 一个管理面会话。
#[derive(Debug, Clone)]
pub(super) struct Session {
    /// 最近活动时刻（滑动过期判定）。
    pub last_seen_at: i64,
    /// 会话签发时的改密纪元（改密后纪元前进 → 旧会话失效）。
    pub epoch: i64,
    /// 会话签发时刻（Unix 秒；预留改密时间线扩展）。
    #[allow(dead_code)]
    pub issued_at: i64,
}

/// 管理面会话管理器。
#[derive(Clone)]
pub struct AdminTokens {
    inner: Arc<tokio::sync::Mutex<std::collections::HashMap<String, Session>>>,
    db: Arc<DeviceDb>,
    clock: DynClock,
}

impl AdminTokens {
    /// 构造。
    #[must_use]
    pub fn new(db: Arc<DeviceDb>, clock: DynClock) -> Self {
        Self {
            inner: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
            db,
            clock,
        }
    }

    /// 签发新 token（hex 串形态的 bearer；记录当前改密纪元）。
    pub(super) async fn issue_at(&self, epoch: i64) -> Result<String, TokenError> {
        if self.epoch().await? != epoch {
            return Err(TokenError {
                status: axum::http::StatusCode::UNAUTHORIZED,
                code: "password_changed",
                message: "管理口令已修改，请重新登录",
                retry_after: None,
            });
        }
        let raw = uuid::Uuid::new_v4().to_string();
        let token = hex_encode(raw.as_bytes());
        let now = self.clock.now_unix();
        let mut store = self.inner.lock().await;
        store.insert(
            token.clone(),
            Session {
                last_seen_at: now,
                epoch,
                issued_at: now,
            },
        );
        Ok(token)
    }

    /// 当前改密纪元（DB 权威；未设置时为 0）。
    async fn epoch(&self) -> Result<i64, TokenError> {
        self.db
            .get_admin_config(PASSWORD_EPOCH_KEY)
            .await
            .and_then(super::parse_epoch)
            .map_err(|e| {
                tracing::error!(error=%e,"无法读取管理会话版本");
                TokenError {
                    status: axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    code: "internal",
                    message: "管理会话校验失败",
                    retry_after: None,
                }
            })
    }

    /// 校验 token；返回会话纪元（通过）。
    ///
    /// 失败语义（分支顺序即契约语义，**改密分支必须先于未知分支**）：
    /// 1. 会话纪元 < 当前改密纪元（发生过改密）→ `password_changed` 401
    ///    （契约 §13：改密后旧 token 全失效；前端靠专属码提示"本机口令
    ///    已变更，请重新验证"，不得归入笼统 unknown_key）；
    /// 2. 滑动过期（距上次活动 > 30min）→ `unknown_key` 401（模糊文案，防枚举）；
    /// 3. 未知 token → `unknown_key` 401（同上）。
    pub async fn validate(&self, token: &str) -> Result<i64, TokenError> {
        let now = self.clock.now_unix();
        let session = {
            let store = self.inner.lock().await;
            store.get(token).cloned()
        };
        // 改密判定（DB 权威）：会话纪元落后于当前改密纪元 → 旧 token
        // 专属 `password_changed`。改密路径不清会话表（旧会话原地留证，
        // 见 handlers::change_password），保证"改密后立刻拿旧 token 打
        // 请求"一定命中本分支而非落入 unknown_key；留证残留由
        // `purge_stale_sessions` 周期回收。
        let current_epoch = self.epoch().await?;
        if let Some(session) = &session
            && session.epoch != current_epoch
        {
            return Err(TokenError {
                status: axum::http::StatusCode::UNAUTHORIZED,
                code: "password_changed",
                message: "管理口令已修改，请重新登录",
                retry_after: None,
            });
        }
        let session = match session {
            Some(s) => s,
            None => {
                return Err(TokenError {
                    status: axum::http::StatusCode::UNAUTHORIZED,
                    code: "unknown_key",
                    message: "管理会话无效或已过期",
                    retry_after: None,
                });
            }
        };
        // 滑动过期：距上次活动 > 30min → 失效
        if now - session.last_seen_at > super::SESSION_TTL_SECS {
            return Err(TokenError {
                status: axum::http::StatusCode::UNAUTHORIZED,
                code: "unknown_key",
                message: "管理会话无效或已过期",
                retry_after: None,
            });
        }
        Ok(session.epoch)
    }

    /// 记录一次活动（滑动过期续期）。
    pub async fn touch(&self, token: &str) {
        let now = self.clock.now_unix();
        let mut store = self.inner.lock().await;
        if let Some(session) = store.get_mut(token) {
            session.last_seen_at = now;
        }
    }

    /// 撤销全部会话（改密用；DB 纪元推进由调用方在改密落库时完成）。
    pub async fn revoke_all(&self) {
        self.inner.lock().await.clear();
    }

    /// 改密后仍留证的旧会话数（纪元 < 当前纪元；诊断与审计用）。
    pub async fn stale_session_count(&self, current_epoch: i64) -> usize {
        let store = self.inner.lock().await;
        store.values().filter(|s| s.epoch < current_epoch).count()
    }

    /// 回收改密留证窗口的残留会话（周期清理钩子调用）：把
    /// "纪元落后于当前纪元 且 最近活动超过 2×TTL"的会话移除。
    /// 留证窗口内旧 token 报 `password_changed`；窗口过后彻底消失
    /// （落入 unknown_key），防止会话表无限增长。
    pub async fn purge_stale_sessions(&self) {
        let now = self.clock.now_unix();
        let Ok(current_epoch) = self.epoch().await else {
            return;
        };
        let mut store = self.inner.lock().await;
        store.retain(|_, s| {
            let stale_epoch = s.epoch < current_epoch;
            now.saturating_sub(s.last_seen_at)
                <= (if stale_epoch { 2 } else { 1 }) * super::SESSION_TTL_SECS
        });
    }
}

/// hex 编码（token 形态；避免引入额外依赖）。
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(*b & 0x0f) as usize] as char);
    }
    out
}
