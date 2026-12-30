//! 被控端数据库层：`device.sqlite`（契约 CONTRACT.md §12.2）。
//!
//! 表：`pair_codes` / `trusted_keys` / `device_revocations` / `audit_events` /
//! `admin_config` / `meta` / **`tasks` / `task_output`（M3）**。
//! `meta.schema_version` 机制从 M2 起承载幂等迁移；M3 递增为 2。
//!
//! 连接形态：
//! - WAL journal mode（契约要求）
//! - `busy_timeout` 5s（多连接并发写时的重试窗口）
//! - `foreign_keys` 关闭：契约 §12.2 明确 `audit_events.key_id` **无外键**
//! - 单写多读：SQLite 连接池 `max_concurrency(1)` 串行化写事务，避免 SQLITE_BUSY

use std::path::{Path, PathBuf};
use std::time::Duration;

use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteTransaction,
};
use sqlx::{Executor, Row};

use crate::clock::DynClock;

/// 当前 schema 版本（权威值写在 `meta.schema_version`，契约 §12.3）。
///
/// M2 = 1：M2 全部表一次性建成。M3 = 2：新增 `tasks` / `task_output`
/// （任务六态与输出持久化，契约 §8/§12.2）。**M4 = 3**：任务表新增
/// `progress_token` 列（契约 §15 SSE 进度：tasks_submit 携带
/// `_meta.progressToken` 时持久化，任务生命周期内可查）。
/// v4 显式区分全部工作区和空集合，按控制端隔离任务幂等键。
pub const SCHEMA_VERSION: i64 = 4;

/// 幂等建表 DDL（契约 §12.2 + 任务书 B 节字段清单）。
///
/// 全部 `CREATE TABLE IF NOT EXISTS`，配合 `meta.schema_version` 实现
/// "幂等脚本"（契约 §12.3）。CHECK 约束做硬枚举（契约 §8 的六态约束在 M3）。
const SCHEMA_DDL: &str = r#"
-- 一次性配对码（契约 §5：只存 SHA-256 哈希，用后即焚）
CREATE TABLE IF NOT EXISTS pair_codes (
    code_hash       TEXT PRIMARY KEY,
    public_key_b64  TEXT NOT NULL,
    scopes_hint     TEXT NOT NULL DEFAULT '[]',
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    used_at         INTEGER
);
CREATE INDEX IF NOT EXISTS idx_pair_codes_expires ON pair_codes(expires_at);

-- 受信控制端公钥（契约 §12.2）
CREATE TABLE IF NOT EXISTS trusted_keys (
    key_id              TEXT PRIMARY KEY,
    public_key_b64      TEXT NOT NULL UNIQUE,
    alias               TEXT,
    granted_scopes_json TEXT NOT NULL,
    granted_ws_json     TEXT NOT NULL,
    granted_ws_all      INTEGER NOT NULL DEFAULT 0 CHECK(granted_ws_all IN (0,1)),
    source              TEXT NOT NULL DEFAULT 'pair',
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active', 'disabled')),
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    last_seen_at        INTEGER,
    expires_at          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_trusted_keys_status ON trusted_keys(status);

-- 吊销记录（契约 §11：jti 精确吊销；jti IS NULL = 整把 key 拉黑）
CREATE TABLE IF NOT EXISTS device_revocations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    jti         TEXT,
    key_id      TEXT NOT NULL,
    source      TEXT NOT NULL CHECK (source IN ('push', 'local', 'exp_cleanup')),
    reason      TEXT,
    revoked_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revocations_key ON device_revocations(key_id);
CREATE INDEX IF NOT EXISTS idx_revocations_jti ON device_revocations(jti);

-- 审计事件（契约 §12.2 / §14：四要素 + outcome + duration）
CREATE TABLE IF NOT EXISTS audit_events (
    event_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at  INTEGER NOT NULL,
    key_id       TEXT,
    src_ip       TEXT,
    op           TEXT NOT NULL,
    target       TEXT,
    outcome      TEXT NOT NULL CHECK (outcome IN ('ok', 'denied', 'error')),
    deny_reason  TEXT,
    duration_ms  INTEGER,
    detail_json  TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_occurred ON audit_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_audit_key_time ON audit_events(key_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_audit_src_time ON audit_events(src_ip, occurred_at);

-- 管理面配置（契约 §13；M2 只建表，M4 接 Argon2id 口令）
CREATE TABLE IF NOT EXISTS admin_config (
    k          TEXT PRIMARY KEY,
    v          TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- 元信息（schema_version 权威，契约 §12.3）
CREATE TABLE IF NOT EXISTS meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);

-- ============================================================================
-- M3（schema_version 2）：任务生命周期（契约 §8 六态 + §12.2 tasks/task_output）
-- ============================================================================

-- 任务（六态为 CHECK 硬枚举，契约 §8；禁止第七态）
CREATE TABLE IF NOT EXISTS tasks (
    task_id            TEXT PRIMARY KEY,
    key_id             TEXT NOT NULL,
    owner_kid          TEXT NOT NULL,
    kind               TEXT NOT NULL CHECK (kind IN ('shell', 'fs')),
    status             TEXT NOT NULL
                       CHECK (status IN ('queued', 'running', 'done', 'failed',
                                         'cancelled', 'interrupted')),
    payload_json       TEXT NOT NULL,
    result_json        TEXT,
    exit_code          INTEGER,
    error              TEXT,
    interrupted_reason TEXT,
    idem_key           TEXT,
    created_at         INTEGER NOT NULL,
    started_at         INTEGER,
    finished_at        INTEGER,
    ttl_cleanup_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_status_created ON tasks(status, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_key_created ON tasks(key_id, created_at DESC);
-- 幂等（契约 §8：idem_key 唯一部分索引；NULL 不参与唯一性，允许无幂等键的任务并存）
CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_owner_idem
    ON tasks(key_id, owner_kid, idem_key) WHERE idem_key IS NOT NULL;

-- 任务输出（契约 §12.2：seq, stream；10 万行/20MB 上限滚动淘汰在写入侧实现）
CREATE TABLE IF NOT EXISTS task_output (
    task_id TEXT NOT NULL,
    seq     INTEGER NOT NULL,
    stream  TEXT NOT NULL CHECK (stream IN ('stdout', 'stderr')),
    line    TEXT NOT NULL,
    PRIMARY KEY (task_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_task_output_task ON task_output(task_id, seq);
"#;

/// M4（schema_version 3）迁移说明：
/// 契约 §15——tasks_submit 请求携带 `_meta.progressToken` 时把 token 持久化
/// 到任务行，供任务生命周期内查询进度通道。
/// SQLite 的 `ADD COLUMN` 无 `IF NOT EXISTS` 语法（3.3x 前不支持），
/// 因此由 `ensure_column`（pragma table_info 存在性检查）保证幂等，
/// 与 `meta.schema_version` 共同构成"幂等脚本"（契约 §12.3）。
const MIGRATE_M4_ADD_COLUMN: (&str, &str, &str) = ("tasks", "progress_token", "TEXT");

/// 数据库句柄（连接池 + 时钟）。
#[derive(Debug, Clone)]
pub struct DeviceDb {
    pool: SqlitePool,
    pub(crate) audit_writer: Option<crate::audit::Writer>,
    clock: DynClock,
    path: PathBuf,
}

/// 数据库错误。
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// sqlx 底层错误。
    #[error("数据库错误: {0}")]
    Sql(#[from] sqlx::Error),
    /// 路径无法规范化。
    #[error("数据库路径无效: {0}")]
    Path(String),
    /// 信任库中未找到该 kid（内部原因，对外模糊文案由 auth 层负责）。
    #[error("trusted_keys 未命中: kid={0}")]
    KeyError(String),
    /// 非法任务状态值（契约 §8 六态封闭集合之外的漂移值）。
    #[error("非法任务状态: {0}")]
    TaskState(String),
    #[error("不支持的数据库版本 {0}，当前程序支持到 {SCHEMA_VERSION}")]
    Schema(String),
    #[error("同一密钥标识已绑定其他公钥")]
    KeyConflict,
    #[error("同一幂等键不能用于不同的任务请求")]
    IdempotencyConflict,
}

/// 任务状态六态（契约 §8：CHECK 硬枚举；数据库层禁止第七态）。
///
/// 字符串与 CHECK 约束逐字对应；`TaskStatus` 上的映射函数是唯一出处。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// 已提交未执行（重启后 TTL 内重拾、过期标 failed）。
    Queued,
    /// 执行中（重启扫描置 interrupted）。
    Running,
    /// 成功终态（API 层映射为 `completed`）。
    Done,
    /// 失败终态。
    Failed,
    /// 取消终态。
    Cancelled,
    /// 结果未知终态（daemon 重启产生；不计入错误率，契约 §8）。
    Interrupted,
}

impl TaskState {
    /// 契约字面值。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    /// 从字面值解析（未知值报错，防漂移）。
    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "done" => Ok(Self::Done),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            "interrupted" => Ok(Self::Interrupted),
            other => Err(DbError::TaskState(other.to_string())),
        }
    }

    /// 是否终态（与 `finished_at IS NOT NULL` 同步置位，契约 §8）。
    /// API 使用 completed，数据库沿用 done。
    pub fn parse_api(s: &str) -> Result<Self, DbError> {
        Self::parse(if s == "completed" { "done" } else { s })
    }

    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Done | Self::Failed | Self::Cancelled | Self::Interrupted
        )
    }

    /// API 层对外映射（契约 §8：对外 `done` ↔ `completed`）。
    #[must_use]
    pub fn api_status(self) -> &'static str {
        if self == Self::Done {
            "completed"
        } else {
            self.as_str()
        }
    }
}

/// 终态任务保留天数（契约 §12.3：终态任务 30 天清理）。
pub const TASK_RETENTION_DAYS: i64 = 30;

/// 排序键为 (created_at DESC, task_id ASC)。兼容旧的纯秒级排他游标。
#[derive(Debug, Clone)]
pub struct TaskCursor {
    created_at: i64,
    task_id: Option<String>,
}

impl TaskCursor {
    pub fn parse(raw: &str) -> Option<Self> {
        let (t, task_id) = match raw.split_once(':') {
            Some((t, id)) if !id.is_empty() && id.len() <= 256 => (t, Some(id.to_owned())),
            Some(_) => return None,
            None => (raw, None),
        };
        Some(Self {
            created_at: t.parse().ok()?,
            task_id,
        })
    }

    pub fn before(created_at: i64) -> Self {
        Self {
            created_at,
            task_id: None,
        }
    }

    /// 调用方多取一条，以便末页明确返回 null。
    pub fn finish_page(rows: &mut Vec<TaskRow>, limit: i64) -> Option<String> {
        let n = usize::try_from(limit).ok()?;
        if rows.len() <= n {
            return None;
        }
        rows.truncate(n);
        rows.last()
            .map(|row| format!("{}:{}", row.created_at, row.task_id))
    }
}

/// 清理 sweep 单批上限（M4：单事务 ≤5000 行，防长事务锁库，任务书 D 节）。
pub const PURGE_BATCH_LIMIT: i64 = 5000;

/// 一条任务记录（读取视图）。
#[derive(Debug, Clone)]
pub struct TaskRow {
    /// 任务 ID（UUIDv4 字符串）。
    pub task_id: String,
    /// 提交方 key_id（tasks 归属）。
    pub key_id: String,
    /// 凭证 owner_kid（B 模型归因）。
    pub owner_kid: String,
    /// 任务种类（shell / fs）。
    pub kind: String,
    /// 六态状态。
    pub status: TaskState,
    /// 载荷（JSON 文本）。
    pub payload_json: String,
    /// 结果（JSON 文本；`truncated` / `sse_metrics` 等挂在这里）。
    pub result_json: Option<String>,
    /// 退出码（shell 类）。
    pub exit_code: Option<i64>,
    /// 错误描述（failed / interrupted）。
    pub error: Option<String>,
    /// 中断原因（interrupted 专用；契约 §8：`by_restart`）。
    pub interrupted_reason: Option<String>,
    /// 幂等键（契约 §8：同 idem_key 重复提交返回既有 taskId）。
    pub idem_key: Option<String>,
    /// 创建时间（Unix 秒）。
    pub created_at: i64,
    /// 开始执行时间（Unix 秒）。
    pub started_at: Option<i64>,
    /// 终态时间（Unix 秒；与 finished_flag 同事务置位，契约 §8）。
    pub finished_at: Option<i64>,
    /// TTL 清理截止时间（Unix 秒）。
    pub ttl_cleanup_at: i64,
    /// 进度 token（契约 §15：tasks_submit 携带 `_meta.progressToken` 时持久化；M4）。
    pub progress_token: Option<String>,
}

impl TaskRow {
    /// finished_flag 语义（任务书 A 节）：`finished_at IS NOT NULL` 兼作
    /// finished_flag——与终态同事务置位，API 层暴露为 `finished: boolean`。
    #[must_use]
    pub fn finished(&self) -> bool {
        self.finished_at.is_some()
    }
}

fn task_row_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<TaskRow, DbError> {
    Ok(TaskRow {
        task_id: row.try_get("task_id").unwrap_or_default(),
        key_id: row.try_get("key_id").unwrap_or_default(),
        owner_kid: row.try_get("owner_kid").unwrap_or_default(),
        kind: row.try_get("kind").unwrap_or_default(),
        status: TaskState::parse(&row.try_get::<String, _>("status").unwrap_or_default())?,
        payload_json: row.try_get("payload_json").unwrap_or_default(),
        result_json: opt_str(row, "result_json"),
        exit_code: opt_i64(row, "exit_code"),
        error: opt_str(row, "error"),
        interrupted_reason: opt_str(row, "interrupted_reason"),
        idem_key: opt_str(row, "idem_key"),
        created_at: row.try_get("created_at").unwrap_or(0),
        started_at: opt_i64(row, "started_at"),
        finished_at: opt_i64(row, "finished_at"),
        ttl_cleanup_at: row.try_get("ttl_cleanup_at").unwrap_or(0),
        // M4 增列：仅在含 `progress_token` 列的查询（TASK_COLUMNS_WITH_PROGRESS）
        // 中存在；其余查询（TASK_COLUMNS）缺省为 None。
        progress_token: opt_str(row, "progress_token"),
    })
}

/// 审计过滤查询的绑定值（仅两种类型：时间戳/事件 ID 为整数，其余为字符串）。
enum BindVal<'a> {
    /// 整数绑定（since/until/event_id/limit）。
    Int(i64),
    /// 字符串绑定（keyId/srcIp/op/outcome）。
    Str(&'a str),
}

/// `execute_raw_bind` 的绑定参数（整数或文本二选一）。
pub enum RawParam<'a> {
    /// 整数绑定。
    Int(i64),
    /// 文本绑定。
    Str(&'a str),
}

/// 任务输出行（task_output 读取视图）。
#[derive(Debug, Clone)]
pub struct TaskOutputRow {
    /// 输出序号（单调递增）。
    pub seq: i64,
    /// 流：stdout / stderr。
    pub stream: String,
    /// 行内容。
    pub line: String,
}

/// 一条受信密钥记录。
#[derive(Debug, Clone)]
pub struct TrustedKeyRow {
    /// key_id（主键）。
    pub key_id: String,
    /// 公钥 base64url。
    pub public_key_b64: String,
    /// 别名（可空）。
    pub alias: Option<String>,
    /// 授权 scope（JSON 数组）。
    pub granted_scopes_json: String,
    /// 授权工作区（JSON 数组）。
    pub granted_ws_json: String,
    /// 只有显式勾选才能授权全部工作区。
    pub granted_ws_all: bool,
    /// 来源（pair / manual …）。
    pub source: String,
    /// 状态：active / disabled。
    pub status: String,
    /// 创建时间（Unix 秒）。
    pub created_at: i64,
    /// 更新时间。
    pub updated_at: i64,
    /// 最后活跃时间（可空）。
    pub last_seen_at: Option<i64>,
    /// 本机显式设定的信任期限，独立于每张凭证的有效期。
    pub expires_at: Option<i64>,
}

/// 入库受信密钥的参数。
#[derive(Debug, Clone)]
pub struct UpsertTrustedKey<'a> {
    /// key_id。
    pub key_id: &'a str,
    /// 公钥 b64。
    pub public_key_b64: &'a str,
    /// 别名。
    pub alias: Option<&'a str>,
    /// 授权 scope（JSON 文本）。
    pub granted_scopes_json: &'a str,
    /// 授权工作区（JSON 文本）。
    pub granted_ws_json: &'a str,
    /// 来源。
    pub source: &'a str,
}

/// 一条审计事件（写入用）。
#[derive(Debug, Clone)]
pub struct AuditRecord<'a> {
    /// 来源 IP。
    pub src_ip: &'a str,
    /// 操作名（工具名或 `auth.fail`）。
    pub op: &'a str,
    /// key_id（可空：未识别密钥时）。
    pub key_id: Option<&'a str>,
    /// 目标（工具参数摘要或路径）。
    pub target: Option<&'a str>,
    /// 结果。
    pub outcome: AuditOutcome,
    /// 拒绝原因（errorCode）。
    pub deny_reason: Option<&'a str>,
    /// 耗时毫秒。
    pub duration_ms: Option<i64>,
    /// 附加详情（JSON 文本）。
    pub detail_json: Option<&'a str>,
}

impl<'a> AuditRecord<'a> {
    /// 便捷构造。
    pub fn new(src_ip: &'a str, op: &'a str, outcome: AuditOutcome) -> Self {
        Self {
            src_ip,
            op,
            key_id: None,
            target: None,
            outcome,
            deny_reason: None,
            duration_ms: None,
            detail_json: None,
        }
    }

    /// 链式设置 key_id。
    #[must_use]
    pub fn with_key_id(mut self, key_id: &'a str) -> Self {
        self.key_id = Some(key_id);
        self
    }

    /// 链式设置 target。
    #[must_use]
    pub fn with_target(mut self, target: &'a str) -> Self {
        self.target = Some(target);
        self
    }

    /// 链式设置 deny_reason。
    #[must_use]
    pub fn with_deny_reason(mut self, reason: &'a str) -> Self {
        self.deny_reason = Some(reason);
        self
    }

    /// 链式设置 duration_ms。
    #[must_use]
    pub fn with_duration_ms(mut self, ms: i64) -> Self {
        self.duration_ms = Some(ms);
        self
    }

    /// 链式设置 detail_json。
    #[must_use]
    pub fn with_detail(mut self, detail: &'a str) -> Self {
        self.detail_json = Some(detail);
        self
    }
}

/// 审计结果三态（契约 §10/§14：ok / denied / error）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// 成功。
    Ok,
    /// 被拒（鉴权/授权失败）。
    Denied,
    /// 内部错误。
    Error,
}

impl AuditOutcome {
    /// 契约字面值。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

/// 吊销来源（契约 §12.2 CHECK 三值）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationSource {
    /// 控制端推送。
    Push,
    /// 本机管理页/CLI。
    Local,
    /// 过期清理。
    ExpCleanup,
}

impl RevocationSource {
    /// 契约字面值。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Local => "local",
            Self::ExpCleanup => "exp_cleanup",
        }
    }
}

/// 一条吊销记录。
#[derive(Debug, Clone)]
pub struct RevocationRow {
    /// 自增主键。
    pub id: i64,
    /// jti（NULL = 整 key 拉黑）。
    pub jti: Option<String>,
    /// key_id。
    pub key_id: String,
    /// 来源。
    pub source: String,
    /// 原因。
    pub reason: Option<String>,
    /// 吊销时间。
    pub revoked_at: i64,
}

impl DeviceDb {
    /// 用给定路径打开（或创建）数据库，并确保 schema 就位。
    pub async fn open(path: impl AsRef<Path>, clock: DynClock) -> Result<Self, DbError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| DbError::Path(format!("创建目录 {} 失败: {e}", parent.display())))?;
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            // 契约 §12.2：audit_events.key_id 无外键 → 不启用 FK 级联
            .foreign_keys(false)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        let db = Self {
            audit_writer: None,
            pool,
            clock,
            path: path.to_path_buf(),
        };
        db.migrate().await?;
        // WAL 会持久修改 SQLite 文件头。先校验版本并完成迁移，再切换日志模式。
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode=WAL")
            .fetch_one(&db.pool)
            .await?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(DbError::Path(format!(
                "数据库无法启用 WAL，当前模式为 {mode}"
            )));
        }
        Ok(db)
    }

    /// 内存数据库（测试用）：`:memory:` + 单连接（内存库跨连接不共享）。
    pub async fn open_in_memory(clock: DynClock) -> Result<Self, DbError> {
        let options = SqliteConnectOptions::new()
            .in_memory(true)
            .journal_mode(SqliteJournalMode::Memory)
            .foreign_keys(false)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        let db = Self {
            audit_writer: None,
            pool,
            clock,
            path: PathBuf::from(":memory:"),
        };
        db.migrate().await?;
        Ok(db)
    }

    /// 打开已存在路径的连接（不建目录）；测试与冒烟共用。
    pub async fn open_file(path: &Path, clock: DynClock) -> Result<Self, DbError> {
        Self::open(path, clock).await
    }

    /// 数据库文件路径。
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 时钟句柄。
    #[must_use]
    pub fn clock(&self) -> &DynClock {
        &self.clock
    }

    /// 底层连接池（高级用法/测试）。
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// 执行幂等迁移：建表 + 增列 + 写 `meta.schema_version`。
    pub async fn migrate(&self) -> Result<(), DbError> {
        let has_meta: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta')",
        )
        .fetch_one(&self.pool)
        .await?;
        let old = if has_meta {
            let raw = self
                .get_meta("schema_version")
                .await?
                .ok_or_else(|| DbError::Schema("缺少版本记录".into()))?;
            let version = raw
                .parse::<i64>()
                .map_err(|_| DbError::Schema(raw.clone()))?;
            if !(1..=SCHEMA_VERSION).contains(&version) {
                return Err(DbError::Schema(raw));
            }
            version
        } else {
            let nonempty: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%')"
            ).fetch_one(&self.pool).await?;
            if nonempty {
                return Err(DbError::Schema("缺少 meta 表".into()));
            }
            0
        };
        if old == SCHEMA_VERSION {
            return Ok(());
        }
        if old != 0 && self.path != Path::new(":memory:") {
            let mut name = self.path.as_os_str().to_owned();
            name.push(format!(".v{old}.{}.bak", uuid::Uuid::new_v4()));
            let backup = PathBuf::from(name);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&backup)
                .map_err(|e| DbError::Path(e.to_string()))?;
            let path = backup
                .to_str()
                .ok_or_else(|| DbError::Path("快照路径编码错误".into()))?;
            sqlx::query("VACUUM INTO ?1")
                .bind(path)
                .execute(&self.pool)
                .await?;
            tracing::info!(path, "数据库升级前已备份");
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        tx.execute(SCHEMA_DDL).await?;
        for (table, col, ty) in [
            MIGRATE_M4_ADD_COLUMN,
            ("trusted_keys", "expires_at", "INTEGER"),
            (
                "trusted_keys",
                "granted_ws_all",
                "INTEGER NOT NULL DEFAULT 0 CHECK(granted_ws_all IN (0,1))",
            ),
        ] {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
            )
            .bind(table)
            .bind(col)
            .fetch_one(&mut *tx)
            .await?;
            if !exists {
                tx.execute(format!("ALTER TABLE {table} ADD COLUMN {col} {ty}").as_str())
                    .await?;
            }
        }
        tx.execute("DROP INDEX IF EXISTS idx_tasks_idem_key")
            .await?;
        // 只有事务提交才推进快照版本，含直接 SQL 更新的管理路径。
        for table in [
            "trusted_keys",
            "tasks",
            "device_revocations",
            "audit_events",
        ] {
            for op in ["INSERT", "UPDATE", "DELETE"] {
                tx.execute(
                    format!(
                        "CREATE TRIGGER IF NOT EXISTS rev_{table}_{op} AFTER {op} ON {table}
                    BEGIN INSERT INTO meta(k,v) VALUES('revision','1')
                    ON CONFLICT(k) DO UPDATE SET v=CAST(v AS INTEGER)+1; END"
                    )
                    .as_str(),
                )
                .await?;
            }
        }
        sqlx::query(
            "INSERT INTO meta(k,v) VALUES('schema_version',?1)
            ON CONFLICT(k) DO UPDATE SET v=excluded.v",
        )
        .bind(SCHEMA_VERSION.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 读取当前 schema 版本（未设置时返回 0）。
    pub async fn schema_version(&self) -> Result<i64, DbError> {
        let row = sqlx::query("SELECT v FROM meta WHERE k = 'schema_version'")
            .fetch_optional(&self.pool)
            .await?;
        Ok(row
            .and_then(|r| r.try_get::<String, _>("v").ok())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    /// 数据库健康探针（`/health` 的 db_ok 真读，契约 §13 禁硬编码）。
    pub async fn ping(&self) -> bool {
        sqlx::query("SELECT 1").execute(&self.pool).await.is_ok()
    }

    // ---------------- trusted_keys ----------------

    /// 原有调用没有全部工作区标志，空列表按无工作区处理。
    pub async fn upsert_trusted_key(&self, params: &UpsertTrustedKey<'_>) -> Result<(), DbError> {
        self.upsert_trusted_grant(params, false).await
    }

    pub async fn upsert_trusted_grant(
        &self,
        params: &UpsertTrustedKey<'_>,
        ws_all: bool,
    ) -> Result<(), DbError> {
        let mut tx = self.begin().await?;
        self.write_grant(&mut tx, params, ws_all).await?;
        tx.commit().await?;
        Ok(())
    }

    /// 同一次提交内消费配对码和更新授权。仅配对码冲突返回 false。
    pub async fn confirm_pairing(
        &self,
        code_hash: &str,
        expires_at: i64,
        params: &UpsertTrustedKey<'_>,
        ws_all: bool,
    ) -> Result<bool, DbError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let now = self.clock.now_unix();
        if expires_at <= now {
            return Ok(false);
        }
        let res=sqlx::query("INSERT INTO pair_codes(code_hash,public_key_b64,scopes_hint,created_at,expires_at,used_at)
              VALUES(?1,?2,?3,?4,?5,?4) ON CONFLICT(code_hash) DO NOTHING")
            .bind(code_hash).bind(params.public_key_b64).bind(params.granted_scopes_json)
            .bind(now).bind(expires_at).execute(&mut *tx).await?;
        if res.rows_affected() == 0 {
            return Ok(false);
        }
        self.write_grant(&mut tx, params, ws_all).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn write_grant(
        &self,
        tx: &mut SqliteTransaction<'_>,
        params: &UpsertTrustedKey<'_>,
        ws_all: bool,
    ) -> Result<(), DbError> {
        let updated=sqlx::query(
            "INSERT INTO trusted_keys(key_id, public_key_b64, alias, granted_scopes_json,
                granted_ws_json, source, status, created_at, updated_at, granted_ws_all)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?7, ?8)
             ON CONFLICT(key_id) DO UPDATE SET
                alias=COALESCE(excluded.alias,trusted_keys.alias),
                granted_scopes_json=excluded.granted_scopes_json,
                granted_ws_json=excluded.granted_ws_json,
                granted_ws_all=excluded.granted_ws_all,
                updated_at=excluded.updated_at
             WHERE trusted_keys.public_key_b64=excluded.public_key_b64 AND trusted_keys.status='active'",
        )
        .bind(params.key_id).bind(params.public_key_b64).bind(params.alias)
        .bind(params.granted_scopes_json).bind(params.granted_ws_json).bind(params.source)
        .bind(self.clock.now_unix()).bind(ws_all).execute(&mut **tx).await;
        match updated {
            Ok(r) if r.rows_affected() == 0 => Err(DbError::KeyConflict),
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(DbError::KeyConflict),
            Err(err) => Err(err.into()),
            Ok(_) => Ok(()),
        }
    }

    /// 按 kid 取 active 密钥；未命中或 status≠active 返回 `None`。
    pub async fn get_active_key(&self, key_id: &str) -> Result<Option<TrustedKeyRow>, DbError> {
        let row = sqlx::query(
            "SELECT key_id, public_key_b64, alias, granted_scopes_json, granted_ws_json, granted_ws_all,
                    source, status, created_at, updated_at, last_seen_at, expires_at
             FROM trusted_keys WHERE key_id = ?1 AND status = 'active' AND (expires_at IS NULL OR expires_at>?2)",
        )
        .bind(key_id).bind(self.clock.now_unix())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| trusted_key_from_row(&row)))
    }

    /// 列出全部密钥（管理面 M4 用；此处供测试与 /admin/keys 雏形）。
    pub async fn list_keys(&self) -> Result<Vec<TrustedKeyRow>, DbError> {
        let rows = sqlx::query(
            "SELECT key_id, public_key_b64, alias, granted_scopes_json, granted_ws_json, granted_ws_all,
                    source, status, created_at, updated_at, last_seen_at, expires_at
             FROM trusted_keys ORDER BY created_at DESC, key_id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(trusted_key_from_row).collect())
    }

    /// 按 kid 读取任意状态（含已吊销/过期）的密钥记录（M4 管理面 `/admin/keys/{kid}`
    /// 吊销前的存在性判定用）。未命中返回 `None`。
    pub async fn get_key_any_status(&self, key_id: &str) -> Result<Option<TrustedKeyRow>, DbError> {
        let row = sqlx::query(
            "SELECT key_id, public_key_b64, alias, granted_scopes_json, granted_ws_json, granted_ws_all,
                    source, status, created_at, updated_at, last_seen_at, expires_at
             FROM trusted_keys WHERE key_id = ?1",
        )
        .bind(key_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| trusted_key_from_row(&row)))
    }

    /// 更新 last_seen_at（鉴权通过后调用，契约 §12.2）。
    pub async fn touch_key(&self, key_id: &str) -> Result<(), DbError> {
        let now = self.clock.now_unix();
        sqlx::query("UPDATE trusted_keys SET last_seen_at = ?1 WHERE key_id = ?2")
            .bind(now)
            .bind(key_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// 停用密钥（status → disabled；M4 管理面用）。
    pub async fn disable_key(&self, key_id: &str) -> Result<bool, DbError> {
        let now = self.clock.now_unix();
        let res = sqlx::query(
            "UPDATE trusted_keys SET status = 'disabled', updated_at = ?1 WHERE key_id = ?2",
        )
        .bind(now)
        .bind(key_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    // ---------------- pair_codes ----------------

    /// 记录一条配对码（只存哈希；M2 的管理端点用它做去重/已用标记）。
    pub async fn insert_pair_code(
        &self,
        code_hash: &str,
        public_key_b64: &str,
        scopes_hint: &str,
        expires_at: i64,
    ) -> Result<(), DbError> {
        let now = self.clock.now_unix();
        sqlx::query(
            "INSERT INTO pair_codes(code_hash, public_key_b64, scopes_hint, created_at, expires_at)
             VALUES(?1, ?2, ?3, ?4, ?5)",
        )
        .bind(code_hash)
        .bind(public_key_b64)
        .bind(scopes_hint)
        .bind(now)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 取配对码记录（used_at 未标记）。
    pub async fn get_unused_pair_code(
        &self,
        code_hash: &str,
    ) -> Result<Option<PairCodeRow>, DbError> {
        let row = sqlx::query(
            "SELECT code_hash, public_key_b64, scopes_hint, created_at, expires_at, used_at
             FROM pair_codes WHERE code_hash = ?1 AND used_at IS NULL",
        )
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| PairCodeRow {
            code_hash: r.try_get("code_hash").unwrap_or_default(),
            public_key_b64: r.try_get("public_key_b64").unwrap_or_default(),
            scopes_hint: r.try_get("scopes_hint").unwrap_or_default(),
            created_at: r.try_get("created_at").unwrap_or(0),
            expires_at: r.try_get("expires_at").unwrap_or(0),
            used_at: opt_i64(&r, "used_at"),
        }))
    }

    /// 标记配对码已用（用后即焚，契约 §5）。返回 false 表示已被别人用掉。
    pub async fn mark_pair_code_used(&self, code_hash: &str) -> Result<bool, DbError> {
        let now = self.clock.now_unix();
        let res = sqlx::query(
            "UPDATE pair_codes SET used_at = ?1 WHERE code_hash = ?2 AND used_at IS NULL",
        )
        .bind(now)
        .bind(code_hash)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    // ---------------- device_revocations ----------------

    /// 登记吊销（jti=None 表示整把 key 拉黑）。
    pub async fn revoke(
        &self,
        key_id: &str,
        jti: Option<&str>,
        source: RevocationSource,
        reason: Option<&str>,
    ) -> Result<i64, DbError> {
        let now = self.clock.now_unix();
        let res = sqlx::query(
            "INSERT INTO device_revocations(jti, key_id, source, reason, revoked_at)
             VALUES(?1, ?2, ?3, ?4, ?5)",
        )
        .bind(jti)
        .bind(key_id)
        .bind(source.as_str())
        .bind(reason)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.last_insert_rowid())
    }

    /// 查询吊销命中：jti 精确 或 (key_id 整把拉黑且 jti IS NULL)。
    ///
    /// 契约 §6 第 4 步 / §11。返回命中记录（取最新一条）。
    pub async fn find_revocation(
        &self,
        key_id: &str,
        jti: &str,
    ) -> Result<Option<RevocationRow>, DbError> {
        let row = sqlx::query(
            "SELECT id, jti, key_id, source, reason, revoked_at
             FROM device_revocations
             WHERE key_id = ?1 AND (jti = ?2 OR jti IS NULL)
             ORDER BY revoked_at DESC, id DESC LIMIT 1",
        )
        .bind(key_id)
        .bind(jti)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| RevocationRow {
            id: r.try_get("id").unwrap_or(0),
            jti: opt_str(&r, "jti"),
            key_id: r.try_get("key_id").unwrap_or_default(),
            source: r.try_get("source").unwrap_or_default(),
            reason: opt_str(&r, "reason"),
            revoked_at: r.try_get("revoked_at").unwrap_or(0),
        }))
    }

    /// 列出全部吊销记录（管理面/M4 与测试用）。
    pub async fn list_revocations(&self) -> Result<Vec<RevocationRow>, DbError> {
        let rows = sqlx::query(
            "SELECT id, jti, key_id, source, reason, revoked_at
             FROM device_revocations ORDER BY revoked_at DESC, id DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| RevocationRow {
                id: r.try_get("id").unwrap_or(0),
                jti: opt_str(r, "jti"),
                key_id: r.try_get("key_id").unwrap_or_default(),
                source: r.try_get("source").unwrap_or_default(),
                reason: opt_str(r, "reason"),
                revoked_at: r.try_get("revoked_at").unwrap_or(0),
            })
            .collect())
    }

    // ---------------- audit_events ----------------

    /// 写一条审计事件（契约 §14：异步批写在 M2 用同步单条写入实现，
    /// 因为审计量级小且必须"写失败不阻断业务"由调用方吞掉错误保证）。
    pub async fn write_audit(&self, record: &AuditRecord<'_>) -> Result<i64, DbError> {
        let now = self.clock.now_unix();
        let res = sqlx::query(
            "INSERT INTO audit_events(
                 occurred_at, key_id, src_ip, op, target, outcome, deny_reason,
                 duration_ms, detail_json
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(now)
        .bind(record.key_id)
        .bind(record.src_ip)
        .bind(record.op)
        .bind(record.target)
        .bind(record.outcome.as_str())
        .bind(record.deny_reason)
        .bind(record.duration_ms)
        .bind(record.detail_json)
        .execute(&self.pool)
        .await?;
        Ok(res.last_insert_rowid())
    }

    /// 审计四要素查询（测试与 /admin 审计雏形共用；cursor 分页，永不 COUNT，契约 §13）。
    pub async fn query_audit(
        &self,
        limit: i64,
        before_id: Option<i64>,
    ) -> Result<Vec<AuditRow>, DbError> {
        let rows = match before_id {
            None => {
                sqlx::query(
                    "SELECT event_id, occurred_at, key_id, src_ip, op, target, outcome,
                            deny_reason, duration_ms, detail_json
                     FROM audit_events ORDER BY event_id DESC LIMIT ?1",
                )
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
            Some(id) => {
                sqlx::query(
                    "SELECT event_id, occurred_at, key_id, src_ip, op, target, outcome,
                            deny_reason, duration_ms, detail_json
                     FROM audit_events WHERE event_id < ?2
                     ORDER BY event_id DESC LIMIT ?1",
                )
                .bind(limit)
                .bind(id)
                .fetch_all(&self.pool)
                .await?
            }
        };
        Ok(rows
            .iter()
            .map(|r| AuditRow {
                event_id: r.try_get("event_id").unwrap_or(0),
                occurred_at: r.try_get("occurred_at").unwrap_or(0),
                key_id: opt_str(r, "key_id"),
                src_ip: opt_str(r, "src_ip"),
                op: r.try_get("op").unwrap_or_default(),
                target: opt_str(r, "target"),
                outcome: r.try_get("outcome").unwrap_or_default(),
                deny_reason: opt_str(r, "deny_reason"),
                duration_ms: opt_i64(r, "duration_ms"),
                detail_json: opt_str(r, "detail_json"),
            })
            .collect())
    }

    /// 带过滤条件的审计查询（M4 管理面 `/admin/audit`：since/until/keyId/srcIp/
    /// op/outcome 任意组合；cursor=event_id 倒序分页，**永不 COUNT**，契约 §13）。
    ///
    /// `before_event_id` 为 None 时取最新一页；`export_limit` 为 None 不分页。
    #[allow(clippy::too_many_arguments)]
    pub async fn query_audit_filtered<'a>(
        &self,
        limit: i64,
        before_event_id: Option<i64>,
        since: Option<i64>,
        until: Option<i64>,
        key_id: Option<&'a str>,
        src_ip: Option<&'a str>,
        op: Option<&'a str>,
        outcome: Option<&'a str>,
    ) -> Result<Vec<AuditRow>, DbError> {
        let limit_idx_hint = 0i32;
        let _ = limit_idx_hint;
        // 绑定参数按出现顺序编号（?N），与 sqlx 的 ? 序号占位规则一致
        let mut conds: Vec<String> = Vec::new();
        let mut idx: i32 = 0;
        let mut bind_vals: Vec<BindVal> = Vec::new();
        if let Some(v) = since {
            idx += 1;
            conds.push(format!("occurred_at >= ?{idx}"));
            bind_vals.push(BindVal::Int(v));
        }
        if let Some(v) = until {
            idx += 1;
            conds.push(format!("occurred_at <= ?{idx}"));
            bind_vals.push(BindVal::Int(v));
        }
        if let Some(v) = key_id {
            idx += 1;
            conds.push(format!("key_id = ?{idx}"));
            bind_vals.push(BindVal::Str(v));
        }
        if let Some(v) = src_ip {
            idx += 1;
            conds.push(format!("src_ip = ?{idx}"));
            bind_vals.push(BindVal::Str(v));
        }
        if let Some(v) = op {
            idx += 1;
            conds.push(format!("op = ?{idx}"));
            bind_vals.push(BindVal::Str(v));
        }
        if let Some(v) = outcome {
            idx += 1;
            conds.push(format!("outcome = ?{idx}"));
            bind_vals.push(BindVal::Str(v));
        }
        if let Some(v) = before_event_id {
            idx += 1;
            conds.push(format!("event_id < ?{idx}"));
            bind_vals.push(BindVal::Int(v));
        }
        idx += 1;
        bind_vals.push(BindVal::Int(limit));
        let limit_idx = idx;
        let where_sql = if conds.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conds.join(" AND "))
        };
        let sql = format!(
            "SELECT event_id, occurred_at, key_id, src_ip, op, target, outcome,
                    deny_reason, duration_ms, detail_json
             FROM audit_events{where_sql}
             ORDER BY event_id DESC LIMIT ?{limit_idx}"
        );
        let mut query = sqlx::query(&sql);
        for value in bind_vals {
            query = match value {
                BindVal::Int(v) => query.bind(v),
                BindVal::Str(v) => query.bind(v.to_string()),
            };
        }
        let rows = query.fetch_all(&self.pool).await?;
        Ok(rows
            .iter()
            .map(|r| AuditRow {
                event_id: r.try_get("event_id").unwrap_or(0),
                occurred_at: r.try_get("occurred_at").unwrap_or(0),
                key_id: opt_str(r, "key_id"),
                src_ip: opt_str(r, "src_ip"),
                op: r.try_get("op").unwrap_or_default(),
                target: opt_str(r, "target"),
                outcome: r.try_get("outcome").unwrap_or_default(),
                deny_reason: opt_str(r, "deny_reason"),
                duration_ms: opt_i64(r, "duration_ms"),
                detail_json: opt_str(r, "detail_json"),
            })
            .collect())
    }

    /// 已失效密钥清理候选（M4 每小时清理钩子：过期 30 天的密钥，契约 §12.3）。
    ///
    /// 语义：`updated_at`（最后活跃/变更）距今超过 `expired_after_secs`
    /// （默认 30 天）的密钥——无论 active/disabled。返回
    /// `(key_id, granted_scopes_json, public_key_b64)` 列表（key_purged
    /// 审计快照用，契约 §12.3：快照含 kid + scopes）。
    pub async fn list_purgeable_keys(
        &self,
        expired_after_secs: i64,
    ) -> Result<Vec<(String, String, String)>, DbError> {
        let now = self.clock.now_unix();
        let cutoff = now - expired_after_secs;
        let rows = sqlx::query(
            "SELECT key_id, granted_scopes_json, public_key_b64 FROM trusted_keys
             WHERE (status='disabled' AND updated_at < ?1) OR (status='active' AND expires_at < ?1)",
        )
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                (
                    r.try_get("key_id").unwrap_or_default(),
                    r.try_get("granted_scopes_json").unwrap_or_default(),
                    r.try_get("public_key_b64").unwrap_or_default(),
                )
            })
            .collect())
    }

    /// 按 kid 删除密钥记录（清理钩子事务内执行；返回是否删到行）。
    ///
    /// 注意：**不删 tasks**——任务免疫吊销（契约 §11：已提交任务不因吊销被杀），
    /// 任务清理走 [`Self::purge_expired_tasks`] 的 30 天 TTL。
    ///
    /// `exec` 传入 `&mut *tx`（事务）或 `&pool`（无事务），二者均满足
    /// [`sqlx::Executor`]。
    pub async fn delete_key_record<'c, E>(&self, exec: E, key_id: &str) -> Result<bool, DbError>
    where
        E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
    {
        let res = sqlx::query(
            "DELETE FROM trusted_keys WHERE key_id=?1 AND
            ((status='disabled' AND updated_at < ?2) OR (status='active' AND expires_at < ?2))",
        )
        .bind(key_id)
        .bind(self.clock.now_unix() - TASK_RETENTION_DAYS * 86_400)
        .execute(exec)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// 某 kid 的最近整把吊销记录（jti IS NULL；M4 `/admin/keys` 三态判定用）。
    pub async fn find_key_revocation(
        &self,
        key_id: &str,
    ) -> Result<Option<RevocationRow>, DbError> {
        let row = sqlx::query(
            "SELECT id, jti, key_id, source, reason, revoked_at
             FROM device_revocations
             WHERE key_id = ?1 AND jti IS NULL
             ORDER BY revoked_at DESC, id DESC LIMIT 1",
        )
        .bind(key_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| RevocationRow {
            id: r.try_get("id").unwrap_or(0),
            jti: opt_str(&r, "jti"),
            key_id: r.try_get("key_id").unwrap_or_default(),
            source: r.try_get("source").unwrap_or_default(),
            reason: opt_str(&r, "reason"),
            revoked_at: r.try_get("revoked_at").unwrap_or(0),
        }))
    }

    /// 某 key 名下未终态（queued/running）任务数（M4 `ownedRunningTasks`；
    /// 契约 §11：任务免疫吊销，该字段承载"任务仍在跑"）。
    pub async fn count_running_tasks_for_key(&self, key_id: &str) -> Result<i64, DbError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS c FROM tasks
             WHERE key_id = ?1 AND status IN ('queued', 'running')",
        )
        .bind(key_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get::<i64, _>("c").unwrap_or(0))
    }

    /// 全部未终态任务数（M4 `/admin/snapshot` 聚合用）。
    pub async fn count_running_tasks(&self) -> Result<i64, DbError> {
        let row =
            sqlx::query("SELECT COUNT(*) AS c FROM tasks WHERE status IN ('queued', 'running')")
                .fetch_one(&self.pool)
                .await?;
        Ok(row.try_get::<i64, _>("c").unwrap_or(0))
    }

    /// 管理面可按 owner 过滤，MCP 必须传入本次认证得到的 key_id。
    pub async fn task_page(
        &self,
        limit: i64,
        cursor: Option<&TaskCursor>,
        states: &[String],
        owner_kids: &[String],
        key_id: Option<&str>,
        expired_jti: Option<&str>,
    ) -> Result<Vec<TaskRow>, DbError> {
        let mut q = sqlx::QueryBuilder::<sqlx::Sqlite>::new(TASK_COLUMNS_WITH_PROGRESS);
        q.push(" WHERE 1=1");
        if let Some(key) = key_id {
            q.push(" AND key_id = ").push_bind(key);
        }
        if let Some(jti) = expired_jti {
            q.push(" AND CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,'$.quota.jti') END = ").push_bind(jti);
        }
        for (column, values) in [("status", states), ("owner_kid", owner_kids)] {
            if values.is_empty() {
                continue;
            }
            q.push(" AND ").push(column).push(" IN (");
            let mut items = q.separated(", ");
            for value in values {
                items.push_bind(value);
            }
            q.push(")");
        }
        if let Some(c) = cursor {
            q.push(" AND (created_at < ").push_bind(c.created_at);
            if let Some(id) = &c.task_id {
                q.push(" OR (created_at = ")
                    .push_bind(c.created_at)
                    .push(" AND task_id > ")
                    .push_bind(id)
                    .push(")");
            }
            q.push(")");
        }
        q.push(" ORDER BY created_at DESC, task_id ASC LIMIT ")
            .push_bind(limit);
        let rows = q.build().fetch_all(&self.pool).await?;
        rows.iter().map(task_row_from_row).collect()
    }

    pub async fn list_tasks_filtered(
        &self,
        limit: i64,
        cursor: Option<i64>,
        states: &[String],
        owner_kids: &[String],
    ) -> Result<Vec<TaskRow>, DbError> {
        self.task_page(
            limit,
            cursor.map(TaskCursor::before).as_ref(),
            states,
            owner_kids,
            None,
            None,
        )
        .await
    }

    pub async fn count_recent_denials(
        &self,
        src_ip: &str,
        op: &str,
        window_secs: i64,
    ) -> Result<i64, DbError> {
        let now = self.clock.now_unix();
        let row = sqlx::query(
            "SELECT COUNT(*) AS c FROM audit_events
             WHERE src_ip = ?1 AND op = ?2 AND outcome = 'denied'
               AND occurred_at > ?3",
        )
        .bind(src_ip)
        .bind(op)
        .bind(now - window_secs)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get::<i64, _>("c").unwrap_or(0))
    }

    // ---------------- admin_config / meta ----------------

    /// 读管理面配置项。
    pub async fn get_admin_config(&self, k: &str) -> Result<Option<String>, DbError> {
        let row = sqlx::query("SELECT v FROM admin_config WHERE k = ?1")
            .bind(k)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.and_then(|r| r.try_get::<String, _>("v").ok()))
    }

    /// 写管理面配置项（UPSERT）。
    pub async fn set_admin_config(&self, k: &str, v: &str) -> Result<(), DbError> {
        let now = self.clock.now_unix();
        sqlx::query(
            "INSERT INTO admin_config(k, v, updated_at) VALUES(?1, ?2, ?3)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at",
        )
        .bind(k)
        .bind(v)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 写 meta 键值（UPSERT）。
    pub async fn set_meta(&self, k: &str, v: &str) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO meta(k, v) VALUES(?1, ?2)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        )
        .bind(k)
        .bind(v)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 读 meta 键值。
    pub async fn get_meta(&self, k: &str) -> Result<Option<String>, DbError> {
        let row = sqlx::query("SELECT v FROM meta WHERE k = ?1")
            .bind(k)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.and_then(|r| r.try_get::<String, _>("v").ok()))
    }

    /// 执行任意 SQL（测试与高级用法；支持 `?N` 绑定参数，
    /// 按顺序绑定，整数/文本二选一）。
    pub async fn execute_raw(&self, sql: &str) -> Result<(), DbError> {
        self.execute_raw_bind(sql, &[]).await
    }

    /// 带绑定参数的任意 SQL 执行（测试与高级用法）。
    pub async fn execute_raw_bind(
        &self,
        sql: &str,
        params: &[RawParam<'_>],
    ) -> Result<(), DbError> {
        let mut query = sqlx::query(sql);
        for param in params {
            query = match param {
                RawParam::Int(v) => query.bind(*v),
                RawParam::Str(v) => query.bind(*v),
            };
        }
        query.execute(&self.pool).await?;
        Ok(())
    }

    /// revision 计数器（`/admin/snapshot` 的单调版本号，契约 §13/任务书 B 节）。
    ///
    /// - 存于 `meta` 表（重启不重置）；
    /// - 聚合数据由同事务中的 SQLite 触发器自动推进；
    /// - 返回当前值（首次读取为 0）。
    pub async fn revision(&self) -> Result<i64, DbError> {
        Ok(self
            .get_meta(REVISION_META_KEY)
            .await?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    /// revision +1（写路径钩子；任务书 B 节："所有写路径 bump_revision"）。
    pub async fn bump_revision(&self) -> Result<i64, DbError> {
        Ok(sqlx::query_scalar(
            "INSERT INTO meta(k,v) VALUES('revision','1')
            ON CONFLICT(k) DO UPDATE SET v=CAST(v AS INTEGER)+1 RETURNING CAST(v AS INTEGER)",
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// 开启一个显式事务（M4 紧急全量吊销等多语句原子操作用）。
    ///
    /// 用法：
    /// ```ignore
    /// let mut tx = db.begin().await?;
    /// sqlx::query("...").execute(&mut *tx).await?;
    /// tx.commit().await?;
    /// ```
    pub async fn begin(&self) -> Result<SqliteTransaction<'_>, DbError> {
        Ok(self.pool.begin().await?)
    }

    // ---------------- tasks / task_output（M3，契约 §8/§12.2） ----------------

    /// 新建任务行（状态 `queued`，幂等键与进度 token 可空）。
    ///
    /// 同一归属和幂等键的冲突返回 false，其他数据库错误原样上报。
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_task(
        &self,
        task_id: &str,
        key_id: &str,
        owner_kid: &str,
        kind: &str,
        payload_json: &str,
        idem_key: Option<&str>,
        ttl_cleanup_at: i64,
        progress_token: Option<&str>,
    ) -> Result<bool, DbError> {
        let now = self.clock.now_unix();
        let result = sqlx::query(
            "INSERT INTO tasks(task_id, key_id, owner_kid, kind, status,
                 payload_json, idem_key, created_at, ttl_cleanup_at, progress_token)
             VALUES(?1, ?2, ?3, ?4, 'queued', ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(key_id, owner_kid, idem_key) WHERE idem_key IS NOT NULL DO NOTHING",
        )
        .bind(task_id)
        .bind(key_id)
        .bind(owner_kid)
        .bind(kind)
        .bind(payload_json)
        .bind(idem_key)
        .bind(now)
        .bind(ttl_cleanup_at)
        .bind(progress_token)
        .execute(&self.pool)
        .await?;
        let created = result.rows_affected() == 1;
        if created {
            self.record_task_state(task_id, key_id, TaskState::Queued, None)
                .await;
        }
        Ok(created)
    }

    /// 按幂等键查找既有任务（契约 §8：重复提交返回既有 taskId）。
    pub async fn find_task_by_idem_key(
        &self,
        key_id: &str,
        owner_kid: &str,
        idem_key: &str,
    ) -> Result<Option<TaskRow>, DbError> {
        let sql = format!("{TASK_COLUMNS} WHERE idem_key = ?1 AND key_id=?2 AND owner_kid=?3");
        let row = sqlx::query(&sql)
            .bind(idem_key)
            .bind(key_id)
            .bind(owner_kid)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| task_row_from_row(&r).expect("DDL 保证列齐全")))
    }

    /// 按 task_id 读取任务（含 M4 `progress_token` 列）。
    pub async fn get_task(&self, task_id: &str) -> Result<Option<TaskRow>, DbError> {
        let sql = format!("{TASK_COLUMNS_WITH_PROGRESS} WHERE task_id = ?1");
        let row = sqlx::query(&sql)
            .bind(task_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| task_row_from_row(&r).expect("DDL 保证列齐全")))
    }

    /// 按 (key_id, created_at DESC) 列出某 key 的任务（分页，cursor=created_at）。
    pub async fn list_tasks_by_key(
        &self,
        key_id: &str,
        limit: i64,
        before_created_at: Option<i64>,
    ) -> Result<Vec<TaskRow>, DbError> {
        self.task_page(
            limit,
            before_created_at.map(TaskCursor::before).as_ref(),
            &[],
            &[],
            Some(key_id),
            None,
        )
        .await
    }

    /// queued → running（原子；返回是否成功抢到，防双跑）。
    pub async fn task_begin_run(&self, task_id: &str) -> Result<bool, DbError> {
        let now = self.clock.now_unix();
        let res = sqlx::query_scalar::<_, String>(
            "UPDATE tasks SET status = 'running', started_at = ?1
             WHERE task_id = ?2 AND status = 'queued' RETURNING key_id",
        )
        .bind(now)
        .bind(task_id)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(kid) = res {
            self.record_task_state(task_id, &kid, TaskState::Running, None)
                .await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// running → 终态（**同事务置位 finished_at = finished_flag**，契约 §8）。
    ///
    /// `result_json` / `exit_code` / `error` 为 `None` 时不覆盖（幂等重入安全）。
    pub async fn task_finish(
        &self,
        task_id: &str,
        final_status: TaskState,
        result_json: Option<&str>,
        exit_code: Option<i64>,
        error: Option<&str>,
    ) -> Result<(), DbError> {
        let now = self.clock.now_unix();
        if !final_status.is_terminal() {
            return Err(DbError::TaskState(final_status.as_str().to_owned()));
        }
        let updated = sqlx::query_as::<_, (String, Option<i64>)>(
            "UPDATE tasks SET
                 status = ?1,
                 finished_at = ?2,
                 ttl_cleanup_at = ?7,
                 result_json = COALESCE(?3, result_json),
                 exit_code = COALESCE(?4, exit_code),
                 error = COALESCE(?5, error)
             WHERE task_id = ?6 AND status IN ('queued', 'running') RETURNING key_id,started_at",
        )
        .bind(final_status.as_str())
        .bind(now)
        .bind(result_json)
        .bind(exit_code)
        .bind(error)
        .bind(task_id)
        .bind(now + TASK_RETENTION_DAYS * 86400)
        .fetch_optional(&self.pool)
        .await?;
        if let Some((kid, start)) = updated {
            self.record_task_state(task_id, &kid, final_status, start)
                .await;
        }
        Ok(())
    }

    /// 请求取消（协作式）：终态任务不动（返回 false，调用方按 409 语义处理）；
    /// queued 直接 cancelled；running 标记取消意图，由执行器杀进程组后置 cancelled。
    ///
    /// 契约 §8：取消也是终态迁移，`finished_at` 同事务置位。
    pub async fn task_mark_cancel_requested(&self, task_id: &str) -> Result<bool, DbError> {
        let now = self.clock.now_unix();
        // queued：直接终态 cancelled（finished_at 同事务置位，契约 §8）
        let res = sqlx::query_scalar::<_, String>(
            "UPDATE tasks SET status = 'cancelled', finished_at = ?1, ttl_cleanup_at = ?3,
                 error = COALESCE(error, 'cancelled_by_owner')
             WHERE task_id = ?2 AND status = 'queued' RETURNING key_id",
        )
        .bind(now)
        .bind(task_id)
        .bind(now + TASK_RETENTION_DAYS * 86400)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(kid) = res {
            self.record_task_state(task_id, &kid, TaskState::Cancelled, None)
                .await;
            return Ok(true);
        }
        // running：只标取消意图（result_json.cancel_requested），worker 侧
        // 取消令牌触发 killpg 后落 cancelled 终态（协作取消，契约 §8）。
        // 注意：任务可能刚被 worker 落终态（竞态窗口）——此时影响行数为 0，
        // 调用方按"已终态"处理（409），不再重复标记。
        let res = sqlx::query(
            "UPDATE tasks SET
                 result_json = CASE
                     WHEN result_json IS NULL THEN '{\"cancel_requested\": true}'
                     ELSE result_json
                 END
             WHERE task_id = ?1 AND status = 'running'",
        )
        .bind(task_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// 任务是否已被请求取消（running 期间执行器轮询）。
    pub async fn task_cancel_requested(&self, task_id: &str) -> Result<bool, DbError> {
        let row = sqlx::query("SELECT result_json FROM tasks WHERE task_id = ?1")
            .bind(task_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row
            .and_then(|r| opt_str(&r, "result_json"))
            .is_some_and(|json| {
                serde_json::from_str::<serde_json::Value>(&json)
                    .map(|v| v.get("cancel_requested").and_then(|b| b.as_bool()) == Some(true))
                    .unwrap_or(false)
            }))
    }

    /// 重启恢复扫描（契约 §8：running → interrupted 不重放；queued 过 TTL → failed）。
    ///
    /// 返回 `(标 interrupted 数, 标 expired 数)`。扫描后由调用方写
    /// `task_interrupted_sweep` 审计（op=`task_interrupted_sweep`, scope=system）。
    pub async fn restart_sweep(&self) -> Result<(usize, usize), DbError> {
        let mut tx = self.begin().await?;
        let now = self.clock.now_unix();
        // running → interrupted（结果未知，不计入错误率，契约 §8）
        // 参数索引从 ?1 开始（sqlx 按 bind 顺序映射 ?1/?2/...）
        let interrupted = sqlx::query_as::<_, (String, String, Option<i64>)>(
            "UPDATE tasks SET status = 'interrupted', finished_at = ?1,ttl_cleanup_at=?2,
                 error = 'interrupted_by_restart', interrupted_reason = 'by_restart'
             WHERE status = 'running' RETURNING task_id,key_id,started_at",
        )
        .bind(now)
        .bind(now + TASK_RETENTION_DAYS * 86400)
        .fetch_all(&mut *tx)
        .await?;
        // queued 且已过 TTL → failed + expired_before_start（契约 §8）
        let expired = sqlx::query_as::<_, (String, String, Option<i64>)>(
            "UPDATE tasks SET status = 'failed', finished_at = ?1,ttl_cleanup_at=?2,
                 error = 'expired_before_start'
             WHERE status = 'queued' AND ttl_cleanup_at < ?1 RETURNING task_id,key_id,started_at",
        )
        .bind(now)
        .bind(now + TASK_RETENTION_DAYS * 86400)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        for (rows, state) in [
            (&interrupted, TaskState::Interrupted),
            (&expired, TaskState::Failed),
        ] {
            for (id, kid, start) in rows {
                self.record_task_state(id, kid, state, *start).await;
            }
        }
        let (interrupted, expired) = (interrupted.len(), expired.len());
        Ok((interrupted, expired))
    }

    /// 重拾候选：TTL 未到的 queued 任务（daemon 重启后执行器继续跑）。
    pub async fn reclaimable_queued_tasks(&self, limit: i64) -> Result<Vec<TaskRow>, DbError> {
        self.queued_page(limit, None).await
    }
    pub(crate) async fn queued_page(
        &self,
        limit: i64,
        cursor: Option<(i64, &str)>,
    ) -> Result<Vec<TaskRow>, DbError> {
        let sql = format!(
            "{TASK_COLUMNS_WITH_PROGRESS} WHERE status='queued' AND ttl_cleanup_at>=?1
            AND (?2 IS NULL OR (created_at,task_id)>(?2,?3))
            ORDER BY created_at ASC, task_id ASC LIMIT ?4"
        );
        let rows = sqlx::query(&sql)
            .bind(self.clock.now_unix())
            .bind(cursor.map(|c| c.0))
            .bind(cursor.map(|c| c.1))
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(task_row_from_row).collect()
    }

    /// 清理到期的终态任务及对应输出。
    pub async fn purge_expired_tasks(&self) -> Result<(usize, Vec<String>), DbError> {
        let now = self.clock.now_unix();
        let cutoff = now - TASK_RETENTION_DAYS * 86_400;
        // sweep 语义：单事务内先取一批 ID（LIMIT 上限，防长事务），
        // 再逐任务删 task_output + tasks（DELETE 条件与 SELECT 严格一致）。
        let mut tx = self.pool.begin().await?;
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT task_id FROM tasks
             WHERE finished_at IS NOT NULL AND finished_at < ?1
             ORDER BY finished_at ASC LIMIT ?2",
        )
        .bind(cutoff)
        .bind(PURGE_BATCH_LIMIT)
        .fetch_all(&mut *tx)
        .await?;
        for id in &ids {
            sqlx::query("DELETE FROM task_output WHERE task_id = ?1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        let deleted = if ids.is_empty() {
            0
        } else {
            // 按批内 ID 精确删除（与 SELECT 一致，避免误删批外行）
            let mut deleted = 0i64;
            for id in &ids {
                let res = sqlx::query("DELETE FROM tasks WHERE task_id = ?1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                deleted += res.rows_affected() as i64;
            }
            deleted
        };
        tx.commit().await?;
        Ok((deleted as usize, ids))
    }

    /// 受影响任务计数（契约 §13 `/admin/status` 的 `affectedTaskCount`：
    /// Σ 已失效密钥（disabled）名下的 running/queued 任务数，SQL 聚合）。
    pub async fn count_affected_tasks(&self) -> Result<i64, DbError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS c FROM tasks t
             JOIN trusted_keys k ON k.key_id = t.key_id
             WHERE k.status <> 'active' AND t.status IN ('queued', 'running')",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get::<i64, _>("c").unwrap_or(0))
    }

    /// 批量写入任务输出行（执行器 reader 协程用；单事务批量，失败不抛出而是计数）。
    pub async fn append_task_output(
        &self,
        task_id: &str,
        rows: &[(i64, &str, &str)],
    ) -> Result<(), DbError> {
        self.append_output_window(task_id, rows, None).await
    }

    /// 淘汰和追加在同一个事务中完成，读端只会看到完整窗口。
    pub(crate) async fn append_output_window(
        &self,
        task_id: &str,
        rows: &[(i64, &str, &str)],
        delete_through: Option<i64>,
    ) -> Result<(), DbError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        if let Some(cutoff) = delete_through {
            sqlx::query("DELETE FROM task_output WHERE task_id=?1 AND seq<=?2")
                .bind(task_id)
                .bind(cutoff)
                .execute(&mut *tx)
                .await?;
        }
        for (seq, stream, line) in rows {
            if delete_through.is_some_and(|c| *seq <= c) {
                continue;
            }
            sqlx::query(
                "INSERT OR REPLACE INTO task_output(task_id, seq, stream, line)
                 VALUES(?1, ?2, ?3, ?4)",
            )
            .bind(task_id)
            .bind(seq)
            .bind(*stream)
            .bind(*line)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// 自 seq 起增量读取任务输出（契约 §12.2 / 任务书测试 3：sinceSeq 增量读）。
    pub async fn read_task_output(
        &self,
        task_id: &str,
        since_seq: i64,
        limit: i64,
    ) -> Result<Vec<TaskOutputRow>, DbError> {
        self.output_page(task_id, Some(since_seq), limit).await
    }

    /// 首次打开取最后 N 行，后续从 first_seq 开始向前推进，不跳过积压输出。
    pub async fn output_page(
        &self,
        task_id: &str,
        first_seq: Option<i64>,
        limit: i64,
    ) -> Result<Vec<TaskOutputRow>, DbError> {
        let mut rows = sqlx::query(if first_seq.is_some() {
            "SELECT seq, stream, line FROM task_output WHERE task_id=?1 AND seq>=?2 ORDER BY seq ASC LIMIT ?3"
        } else {
            "SELECT seq, stream, line FROM task_output WHERE task_id=?1 AND seq>=?2 ORDER BY seq DESC LIMIT ?3"
        })
        .bind(task_id)
        .bind(first_seq.unwrap_or(0))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        if first_seq.is_none() {
            rows.reverse();
        }
        Ok(rows
            .iter()
            .map(|r| TaskOutputRow {
                seq: r.try_get("seq").unwrap_or(0),
                stream: r.try_get("stream").unwrap_or_default(),
                line: r.try_get("line").unwrap_or_default(),
            })
            .collect())
    }
}

/// meta 表中 revision 计数器的键（`/admin/snapshot` 单调版本号；M4）。
const REVISION_META_KEY: &str = "revision";

/// 任务全列 SELECT 前缀（避免星号，列序显式；WHERE 由调用方拼接）。
/// M4：`progress_token` 为 M4 增列（schema_version 3），**仅在 `get_task` /
/// `list_tasks_by_key` 使用的动态 SQL 中出现**；其余调用方（如
/// `find_task_by_idem_key`）共用本前缀，不选该列（`TaskRow::progress_token`
/// 缺省为 None，对这些调用方语义无影响）。
const TASK_COLUMNS: &str = "SELECT task_id, key_id, owner_kid, kind, status,
        payload_json, result_json, exit_code, error, interrupted_reason,
        idem_key, created_at, started_at, finished_at, ttl_cleanup_at
    FROM tasks";

/// `get_task` / 任务列表专用：含 M4 `progress_token` 列的全列 SELECT 前缀。
const TASK_COLUMNS_WITH_PROGRESS: &str = "SELECT task_id, key_id, owner_kid, kind, status,
        payload_json, result_json, exit_code, error, interrupted_reason,
        idem_key, created_at, started_at, finished_at, ttl_cleanup_at,
        progress_token
    FROM tasks";

/// 可空 TEXT 列解码（NULL → None，解码错误也归 None，保持"尽力而为"读取）。
fn opt_str(row: &sqlx::sqlite::SqliteRow, col: &str) -> Option<String> {
    row.try_get::<Option<String>, _>(col).ok().flatten()
}

/// 可空 INTEGER 列解码（NULL → None）。
fn opt_i64(row: &sqlx::sqlite::SqliteRow, col: &str) -> Option<i64> {
    row.try_get::<Option<i64>, _>(col).ok().flatten()
}

fn trusted_key_from_row(row: &sqlx::sqlite::SqliteRow) -> TrustedKeyRow {
    TrustedKeyRow {
        key_id: row.try_get("key_id").unwrap_or_default(),
        public_key_b64: row.try_get("public_key_b64").unwrap_or_default(),
        alias: opt_str(row, "alias"),
        granted_scopes_json: row.try_get("granted_scopes_json").unwrap_or_default(),
        granted_ws_json: row.try_get("granted_ws_json").unwrap_or_default(),
        granted_ws_all: row.try_get("granted_ws_all").unwrap_or(false),
        source: row.try_get("source").unwrap_or_default(),
        status: row.try_get("status").unwrap_or_default(),
        created_at: row.try_get("created_at").unwrap_or(0),
        updated_at: row.try_get("updated_at").unwrap_or(0),
        last_seen_at: opt_i64(row, "last_seen_at"),
        expires_at: opt_i64(row, "expires_at"),
    }
}

/// 配对码记录。
#[derive(Debug, Clone)]
pub struct PairCodeRow {
    /// SHA-256 哈希。
    pub code_hash: String,
    /// 控制端公钥 b64。
    pub public_key_b64: String,
    /// scope 提示（JSON 文本）。
    pub scopes_hint: String,
    /// 创建时间。
    pub created_at: i64,
    /// 过期时间。
    pub expires_at: i64,
    /// 使用时间（NULL = 未用）。
    pub used_at: Option<i64>,
}

/// 审计行。
#[derive(Debug, Clone)]
pub struct AuditRow {
    /// 自增事件 ID（cursor）。
    pub event_id: i64,
    /// 发生时间。
    pub occurred_at: i64,
    /// key_id（可空）。
    pub key_id: Option<String>,
    /// 来源 IP（可空）。
    pub src_ip: Option<String>,
    /// 操作。
    pub op: String,
    /// 目标。
    pub target: Option<String>,
    /// 结果。
    pub outcome: String,
    /// 拒绝原因。
    pub deny_reason: Option<String>,
    /// 耗时毫秒。
    pub duration_ms: Option<i64>,
    /// 详情 JSON。
    pub detail_json: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn mem_db() -> DeviceDb {
        DeviceDb::open_in_memory(DynClock::system())
            .await
            .expect("内存库应可打开")
    }

    #[tokio::test]
    async fn migrate_is_idempotent_and_sets_schema_version() {
        let db = mem_db().await;
        assert_eq!(db.schema_version().await.unwrap(), SCHEMA_VERSION);
        // 再次迁移不应报错（幂等）
        db.migrate().await.expect("二次迁移应幂等");
        assert_eq!(db.schema_version().await.unwrap(), SCHEMA_VERSION);
    }

    #[tokio::test]
    async fn all_contract_tables_exist() {
        let db = mem_db().await;
        let rows = sqlx::query("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .fetch_all(db.pool())
            .await
            .unwrap();
        let names: Vec<String> = rows
            .iter()
            .map(|r| r.try_get::<String, _>("name").unwrap())
            .collect();
        for expected in [
            "pair_codes",
            "trusted_keys",
            "device_revocations",
            "audit_events",
            "admin_config",
            "meta",
            // M3（schema_version 2）
            "tasks",
            "task_output",
        ] {
            assert!(
                names.contains(&expected.to_string()),
                "缺表 {expected}: {names:?}"
            );
        }
    }

    #[tokio::test]
    async fn trusted_key_upsert_and_fetch() {
        let db = mem_db().await;
        db.upsert_trusted_key(&UpsertTrustedKey {
            key_id: "k1",
            public_key_b64: "pub1",
            alias: Some("测试机"),
            granted_scopes_json: "[\"sysinfo\"]",
            granted_ws_json: "[]",
            source: "pair",
        })
        .await
        .unwrap();
        let row = db.get_active_key("k1").await.unwrap().expect("应命中");
        assert_eq!(row.alias.as_deref(), Some("测试机"));
        assert_eq!(row.status, "active");
        assert_eq!(row.last_seen_at, None);

        // 同 kid 再入库 → 更新授权而非重复插入
        db.upsert_trusted_key(&UpsertTrustedKey {
            key_id: "k1",
            public_key_b64: "pub1",
            alias: None,
            granted_scopes_json: "[\"shell\"]",
            granted_ws_json: "[]",
            source: "manual",
        })
        .await
        .unwrap();
        let row = db.get_active_key("k1").await.unwrap().expect("应命中");
        assert_eq!(row.granted_scopes_json, "[\"shell\"]");
        assert_eq!(db.list_keys().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn disabled_key_is_not_returned() {
        let db = mem_db().await;
        db.upsert_trusted_key(&UpsertTrustedKey {
            key_id: "k2",
            public_key_b64: "pub2",
            alias: None,
            granted_scopes_json: "[]",
            granted_ws_json: "[]",
            source: "pair",
        })
        .await
        .unwrap();
        assert!(db.disable_key("k2").await.unwrap());
        assert!(db.get_active_key("k2").await.unwrap().is_none());
        // 不存在的 key → false
        assert!(!db.disable_key("nonexistent").await.unwrap());
    }

    #[tokio::test]
    async fn revocation_matches_jti_and_whole_key() {
        let db = mem_db().await;
        // 整把拉黑
        db.revoke("k3", None, RevocationSource::Local, Some("测试"))
            .await
            .unwrap();
        assert!(db.find_revocation("k3", "any-jti").await.unwrap().is_some());
        assert!(db.find_revocation("k4", "any-jti").await.unwrap().is_none());

        // jti 精确
        db.revoke("k5", Some("jti-x"), RevocationSource::Push, None)
            .await
            .unwrap();
        assert!(db.find_revocation("k5", "jti-x").await.unwrap().is_some());
        assert!(
            db.find_revocation("k5", "jti-y").await.unwrap().is_none(),
            "jti 精确匹配不应命中别的 jti"
        );
    }

    #[tokio::test]
    async fn pair_code_one_shot_semantics() {
        let db = mem_db().await;
        let clock = db.clock().now_unix();
        db.insert_pair_code("hash1", "pubA", "[\"sysinfo\"]", clock + 300)
            .await
            .unwrap();
        assert!(db.get_unused_pair_code("hash1").await.unwrap().is_some());
        assert!(db.mark_pair_code_used("hash1").await.unwrap());
        // 用后即焚：第二次标记失败
        assert!(!db.mark_pair_code_used("hash1").await.unwrap());
        assert!(db.get_unused_pair_code("hash1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn audit_four_elements_roundtrip() {
        let db = mem_db().await;
        db.write_audit(
            &AuditRecord::new("10.0.0.5", "sysinfo", AuditOutcome::Ok)
                .with_key_id("k9")
                .with_target("/")
                .with_duration_ms(12),
        )
        .await
        .unwrap();
        let rows = db.query_audit(10, None).await.unwrap();
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        // 契约 §14 四要素
        assert_eq!(r.src_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(r.op, "sysinfo");
        assert_eq!(r.key_id.as_deref(), Some("k9"));
        assert!(r.occurred_at > 0);
        assert_eq!(r.outcome, "ok");
        assert_eq!(r.duration_ms, Some(12));
    }

    #[tokio::test]
    async fn audit_cursor_pagination_never_counts() {
        let db = mem_db().await;
        for i in 0..5 {
            db.write_audit(
                &AuditRecord::new("1.2.3.4", "sysinfo", AuditOutcome::Ok)
                    .with_detail(&i.to_string()),
            )
            .await
            .unwrap();
        }
        let page1 = db.query_audit(2, None).await.unwrap();
        assert_eq!(page1.len(), 2);
        let cursor = page1.last().unwrap().event_id;
        let page2 = db.query_audit(2, Some(cursor)).await.unwrap();
        assert_eq!(page2.len(), 2);
        assert!(page2.iter().all(|r| r.event_id < cursor));
    }

    #[tokio::test]
    async fn admin_config_and_meta_roundtrip() {
        let db = mem_db().await;
        db.set_admin_config("admin_token", "secret").await.unwrap();
        assert_eq!(
            db.get_admin_config("admin_token").await.unwrap().as_deref(),
            Some("secret")
        );
        db.set_meta("custom", "v1").await.unwrap();
        assert_eq!(db.get_meta("custom").await.unwrap().as_deref(), Some("v1"));
        // schema_version 不被自定义 meta 影响
        assert_eq!(db.schema_version().await.unwrap(), SCHEMA_VERSION);
    }

    #[tokio::test]
    async fn check_constraints_enumerate_outcomes_and_sources() {
        let db = mem_db().await;
        // 非法 outcome 必须被 CHECK 拒
        let err = sqlx::query(
            "INSERT INTO audit_events(occurred_at, src_ip, op, outcome) VALUES(1,'1.1.1.1','x','bogus')",
        )
        .execute(db.pool())
        .await
        .unwrap_err();
        assert!(format!("{err}").to_lowercase().contains("check"), "{err}");

        // 非法 status 必须被 CHECK 拒
        let err = sqlx::query(
            "INSERT INTO trusted_keys(key_id, public_key_b64, granted_scopes_json, granted_ws_json, source, status, created_at, updated_at)
             VALUES('k','p','[]','[]','pair','bogus',1,1)",
        )
        .execute(db.pool())
        .await
        .unwrap_err();
        assert!(format!("{err}").to_lowercase().contains("check"), "{err}");
    }

    #[tokio::test]
    async fn task_lifecycle_and_finished_flag_semantics() {
        let db = mem_db().await;
        db.insert_task(
            "t1",
            "k1",
            "owner1",
            "shell",
            "{\"argv\":[\"echo\"]}",
            Some("idem-1"),
            9_999_999_999,
            None,
        )
        .await
        .unwrap();
        // queued 初始
        let row = db.get_task("t1").await.unwrap().expect("应存在");
        assert_eq!(row.status, TaskState::Queued);
        assert!(!row.finished());
        // 幂等键唯一
        assert!(
            db.find_task_by_idem_key("k1", "owner1", "idem-1")
                .await
                .unwrap()
                .is_some()
        );
        // queued → running
        assert!(db.task_begin_run("t1").await.unwrap());
        // 重复 begin_run 失败（防双跑）
        assert!(!db.task_begin_run("t1").await.unwrap());
        // running → done 终态，finished_at 同事务置位（契约 §8）
        db.task_finish("t1", TaskState::Done, Some("{\"ok\":true}"), Some(0), None)
            .await
            .unwrap();
        let row = db.get_task("t1").await.unwrap().unwrap();
        assert_eq!(row.status, TaskState::Done);
        assert!(row.finished());
        assert_eq!(row.exit_code, Some(0));
        assert_eq!(row.status.api_status(), "completed");
    }

    #[test]
    fn task_state_check_constraint_enumerates_six_states() {
        // TaskState::parse 只接受六态（数据库 CHECK 约束同集合）
        for s in [
            "queued",
            "running",
            "done",
            "failed",
            "cancelled",
            "interrupted",
        ] {
            assert!(TaskState::parse(s).is_ok(), "{s} 应为合法态");
        }
        assert!(TaskState::parse("bogus").is_err());
        assert_eq!(TaskState::Done.as_str(), "done");
        assert!(TaskState::Interrupted.is_terminal());
        assert!(!TaskState::Running.is_terminal());
    }

    #[tokio::test]
    async fn restart_sweep_marks_running_interrupted_and_expired_queued_failed() {
        // 用系统时钟 + 相对 TTL 构造场景（避免手动时钟与 DDL 迁移写入的
        // schema_version 时间互相干扰；TTL 语义只依赖 ttl_cleanup_at < now）
        let db = mem_db().await;
        let now = db.clock().now_unix();
        // running 任务 → interrupted
        db.insert_task("run1", "k1", "o1", "shell", "{}", None, now + 86_400, None)
            .await
            .unwrap();
        db.task_begin_run("run1").await.unwrap();
        // queued 未过 TTL → 保持（重拾候选）
        db.insert_task("q1", "k1", "o1", "shell", "{}", None, now + 86_400, None)
            .await
            .unwrap();
        // queued 已过 TTL（ttl_cleanup_at < now）→ failed
        db.insert_task("q2", "k1", "o1", "shell", "{}", None, now - 1, None)
            .await
            .unwrap();

        let (interrupted, expired) = db.restart_sweep().await.unwrap();
        assert_eq!(interrupted, 1, "running 任务应被标 interrupted");
        assert_eq!(expired, 1, "过期 queued 应被标 failed: expired={expired}");

        let run1 = db.get_task("run1").await.unwrap().unwrap();
        assert_eq!(run1.status, TaskState::Interrupted);
        assert_eq!(run1.interrupted_reason.as_deref(), Some("by_restart"));
        assert_eq!(run1.error.as_deref(), Some("interrupted_by_restart"));
        assert!(run1.finished(), "interrupted 也须置 finished_at");

        let q2 = db.get_task("q2").await.unwrap().unwrap();
        assert_eq!(q2.status, TaskState::Failed);
        assert_eq!(q2.error.as_deref(), Some("expired_before_start"));

        // 重拾候选只剩未过 TTL 的 queued
        let candidates = db.reclaimable_queued_tasks(10).await.unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].task_id, "q1");
    }

    #[tokio::test]
    async fn task_output_incremental_read() {
        let db = mem_db().await;
        db.append_task_output(
            "t9",
            &[
                (0, "stdout", "line0"),
                (1, "stderr", "err0"),
                (2, "stdout", "line1"),
            ],
        )
        .await
        .unwrap();
        let all = db.read_task_output("t9", 0, 100).await.unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].stream, "stdout");
        // sinceSeq 增量读（契约：任务输出重启后仍可查）
        let incr = db.read_task_output("t9", 2, 100).await.unwrap();
        assert_eq!(incr.len(), 1);
        assert_eq!(incr[0].line, "line1");
        // 主键 (task_id, seq)：重写同 seq 覆盖
        db.append_task_output("t9", &[(1, "stderr", "err0-v2")])
            .await
            .unwrap();
        let all = db.read_task_output("t9", 0, 100).await.unwrap();
        assert_eq!(all.len(), 3);
    }

    #[tokio::test]
    async fn task_status_check_constraint_rejects_seventh_state() {
        let db = mem_db().await;
        db.insert_task("t7", "k", "o", "shell", "{}", None, 9_999_999_999, None)
            .await
            .unwrap();
        let err = sqlx::query("UPDATE tasks SET status = 'bogus' WHERE task_id = 't7'")
            .execute(db.pool())
            .await
            .unwrap_err();
        assert!(format!("{err}").to_lowercase().contains("check"), "{err}");
    }

    #[tokio::test]
    async fn file_backed_db_uses_wal_and_persists() {
        let dir = std::env::temp_dir().join(format!("lanhands-db-test-{}", uuid::Uuid::new_v4()));
        let path = dir.join("device.sqlite");
        {
            let db = DeviceDb::open(&path, DynClock::system()).await.unwrap();
            db.set_meta("persist", "yes").await.unwrap();
            assert!(db.ping().await);
            // WAL 模式断言（journal_mode 查询）
            let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
                .fetch_one(db.pool())
                .await
                .unwrap();
            assert_eq!(mode.to_lowercase(), "wal", "应为 WAL 模式");
        }
        // 重开应读到数据
        let db2 = DeviceDb::open(&path, DynClock::system()).await.unwrap();
        assert_eq!(
            db2.get_meta("persist").await.unwrap().as_deref(),
            Some("yes")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod upgrade_tests {
    use super::*;
    #[tokio::test]
    async fn opening_a_newer_schema_does_not_change_its_journal_or_contents() {
        let dir = std::env::temp_dir().join(format!("future-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("device.sqlite");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Delete),
            )
            .await
            .unwrap();
        pool.execute("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)")
            .await
            .unwrap();
        pool.execute("INSERT INTO meta(k, v) VALUES('schema_version', '999')")
            .await
            .unwrap();
        pool.close().await;
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(
            DeviceDb::open(&path, DynClock::system()).await,
            Err(DbError::Schema(_))
        ));
        let unchanged = before == std::fs::read(&path).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            unchanged,
            "opening an unsupported database changed its bytes"
        );
    }

    #[tokio::test]
    async fn schema_upgrade_saves_one_snapshot_and_rejects_future_databases() {
        let dir = std::env::temp_dir().join(format!("schema-{}", uuid::Uuid::new_v4()));
        let path = dir.join("device.sqlite");
        let db = DeviceDb::open(&path, DynClock::system()).await.unwrap();
        db.execute_raw(
            "ALTER TABLE trusted_keys DROP COLUMN granted_ws_all;
            DROP INDEX idx_tasks_owner_idem;
            CREATE UNIQUE INDEX idx_tasks_idem_key ON tasks(idem_key) WHERE idem_key IS NOT NULL;
            UPDATE meta SET v='3' WHERE k='schema_version'",
        )
        .await
        .unwrap();
        db.migrate().await.unwrap();
        db.migrate().await.unwrap();
        let backups: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|f| f.path().extension().is_some_and(|s| s == "bak"))
            .collect();
        assert_eq!(backups.len(), 1);
        let backup = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(backups[0].path())
                    .read_only(true),
            )
            .await
            .unwrap();
        let previous: String = sqlx::query_scalar("SELECT v FROM meta WHERE k='schema_version'")
            .fetch_one(&backup)
            .await
            .unwrap();
        assert_eq!(previous, "3");
        backup.close().await;
        db.set_meta("schema_version", "999").await.unwrap();
        assert!(matches!(db.migrate().await, Err(DbError::Schema(_))));
        assert_eq!(db.schema_version().await.unwrap(), 999);
        db.pool.close().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn failed_pairing_does_not_consume_code_or_replace_key() {
        let db = DeviceDb::open_in_memory(DynClock::system()).await.unwrap();
        let mut grant = UpsertTrustedKey {
            key_id: "one",
            public_key_b64: "first",
            alias: None,
            granted_scopes_json: "[\"sysinfo\"]",
            granted_ws_json: "[]",
            source: "pair",
        };
        let expiry = db.clock.now_unix() + 200;
        db.execute_raw("CREATE TRIGGER fail_grant BEFORE INSERT ON trusted_keys BEGIN SELECT RAISE(ABORT,'fixture'); END").await.unwrap();
        let rev = db.revision().await.unwrap();
        assert!(
            db.confirm_pairing("code", expiry, &grant, true)
                .await
                .is_err()
        );
        assert_eq!(db.revision().await.unwrap(), rev);
        db.execute_raw("DROP TRIGGER fail_grant").await.unwrap();
        assert!(
            db.confirm_pairing("code", expiry, &grant, true)
                .await
                .unwrap()
        );
        assert!(db.revision().await.unwrap() > rev);
        assert!(
            !db.confirm_pairing("code", expiry, &grant, true)
                .await
                .unwrap()
        );
        grant.public_key_b64 = "replacement";
        assert!(matches!(
            db.confirm_pairing("other", expiry, &grant, true).await,
            Err(DbError::KeyConflict)
        ));
        let row = db.get_active_key("one").await.unwrap().unwrap();
        assert_eq!(row.public_key_b64, "first");
        assert!(row.granted_ws_all);
    }
}
