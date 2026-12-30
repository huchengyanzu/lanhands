//! 执行内核：tokio::process 子进程管理 + 任务生命周期 + 输出持久化 + 并发闸门。
//!
//! 契约依据：CONTRACT.md §8（任务六态）、§9（三道闸，见 [`crate::gates`]）、
//! §10（errorCode）、§12.2（tasks/task_output）、§15（SSE 进度口径）。
//!
//! 设计要点（对照任务书 M3 B 节）：
//! - **并发闸门**：`shell=4 / fs=8` 信号量；满则任务排队（submit 不阻塞：
//!   提交只写库 + spawn worker，worker 在 `acquire` 处等待许可，任务停在
//!   `queued` 态直到拿到许可）。
//! - **三道闸**在 submit 前由工具层调用 [`TaskRuntime::check`]：红级默认拒绝
//!   403 `destructive_blocked`、解释器默认拒绝 403 `interpreter_denied`、
//!   cwd 第二道路径闸 403 `path_outside_workspace`。
//! - **子进程**：`Command::new(argv[0]).args(&argv[1:])`（**无 shell**，元字符
//!   只是普通字面字符）。Unix 创建独立进程组，取消时向组发送 SIGTERM，
//!   最多等待 2 秒后清理同组进程。Windows 终止并回收直接子进程。
//! - **输出捕获**：stdout/stderr 单 reader 协程 select! 双路按行读 →
//!   100ms 或 200 行（先到者）批量 INSERT `task_output`；单任务 10 万行/20MB
//!   超限滚动淘汰最旧 seq 并置 `result_json.truncated=true`（淘汰后继续接收，
//!   不停止）。
//! - **超时**：`timeout_ms`（默认 30min；shell_exec 同步模式 ≤30s 转任务）。
//! - **取消**：`tasks_cancel` 先确认状态，运行中的任务由 worker 终止，保留已有输出。
//! - **重启恢复**：[`TaskRuntime::restart_sweep`]（daemon 启动钩子）：
//!   running→interrupted 不重放；queued TTL 内由 [`TaskRuntime::resume_queued_tasks`]
//!   重拾、过期标 failed（契约 §8）。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::clock::DynClock;
use crate::db::{AuditOutcome, AuditRecord, DeviceDb, TaskState};
use crate::gates::{Grade, assert_path_in_workspace, classify_command, hits_interpreter_blocklist};

/// shell 类任务并发上限（任务书 B 节；信号量满则排队不拒绝）。
pub const SHELL_CONCURRENCY: usize = 4;
/// fs 类任务并发上限（任务书 B 节）。
pub const FS_CONCURRENCY: usize = 8;
/// 任务默认超时上限（任务书 B 节：30min）。
pub const DEFAULT_TIMEOUT_MS: u64 = 30 * 60 * 1_000;
/// shell_exec 同步模式时限（契约 §7：同步 ≤30s，超时转任务）。
pub const SYNC_SHELL_LIMIT_MS: u64 = 30_000;
/// 单任务输出行上限（契约 §12.2：10 万行滚动淘汰）。
pub const MAX_OUTPUT_LINES: i64 = 100_000;
/// 单任务输出字节上限（契约 §12.2：20MB 滚动淘汰）。
pub const MAX_OUTPUT_BYTES: i64 = 20 * 1024 * 1024;
/// 输出 flush 间隔（任务书 B 节：100ms 或 200 行先到者）。
pub const OUTPUT_FLUSH_INTERVAL: Duration = Duration::from_millis(100);
/// 输出 flush 行数阈值。
pub const OUTPUT_FLUSH_ROWS: i64 = 200;
/// 取消宽限：SIGTERM 后等待，超时 SIGKILL（任务书 B 节：2s）。
pub const CANCEL_GRACE: Duration = Duration::from_secs(2);
/// 重启扫描审计 op（契约 §14：系统动作，scope=system）。
pub const SWEEP_AUDIT_OP: &str = "task_interrupted_sweep";
/// 任务种类字面值（tasks.kind CHECK）。
pub const KIND_SHELL: &str = "shell";
/// 文件任务种类字面值。
pub const KIND_FS: &str = "fs";

/// 执行器安全配置（从 `[security]` 配置节摘取，任务书 B 节）。
#[derive(Debug, Clone, Default)]
pub struct ExecutorConfig {
    /// 是否放行红级（破坏性）命令。false（默认）→ 403 `destructive_blocked`。
    pub allow_destructive: bool,
    /// 显式放开的解释器名单（默认空 = 黑名单全拦）。放开时打 tracing warn。
    pub allowed_interpreters: Vec<String>,
}

/// 任务种类（决定并发闸门与 tasks.kind 字面值）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskKind {
    /// shell 命令（信号量 [`SHELL_CONCURRENCY`]）。
    Shell,
    /// 文件操作任务（信号量 [`FS_CONCURRENCY`]）。
    Fs,
}

impl TaskKind {
    /// 字面值（tasks.kind CHECK：'shell'/'fs'）。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shell => KIND_SHELL,
            Self::Fs => KIND_FS,
        }
    }

    /// 从字面值解析（未知按 shell）。
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            KIND_FS => Self::Fs,
            _ => Self::Shell,
        }
    }
}

/// 执行请求（submit_task 载荷）。
#[derive(Debug, Clone)]
pub struct ExecRequest {
    /// argv 数组（**禁 shell 字符串**：`argv[0]` 为程序、其余为参数；
    /// 元字符只是普通字面字符，见 [`crate::gates::split_command_words`]）。
    pub argv: Vec<String>,
    /// 工作目录（None = daemon 当前目录；Some 时过第二道路径闸）。
    pub cwd: Option<String>,
    /// 超时毫秒（None = [`DEFAULT_TIMEOUT_MS`]）。
    pub timeout_ms: Option<u64>,
    /// 任务种类（默认 shell）。
    pub kind: TaskKind,
    /// 幂等键（契约 §8：同 idem_key 重复提交返回既有 taskId，不重复执行）。
    pub idem_key: Option<String>,
    /// 进度 token（契约 §15：tasks_submit 请求携带 `_meta.progressToken` 时
    /// 由工具层填入，持久化到任务行 `tasks.progress_token`；M4）。
    pub progress_token: Option<String>,
    /// 可信鉴权上下文注入，随排队任务持久化以便重启恢复。
    pub quota: Option<CredentialQuota>,
    /// None 用于本地库调用，远程请求必须携带实际授权范围。
    pub unrestricted: Option<bool>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CredentialQuota {
    pub jti: String,
    pub max_jobs: u32,
}

impl ExecRequest {
    /// 最小构造（shell 类、无幂等键）。
    pub fn new(argv: Vec<String>) -> Self {
        Self {
            argv,
            cwd: None,
            timeout_ms: None,
            kind: TaskKind::Shell,
            idem_key: None,
            progress_token: None,
            quota: None,
            unrestricted: None,
        }
    }

    /// 设置工作目录。
    #[must_use]
    pub fn with_cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    /// 设置超时毫秒。
    #[must_use]
    pub fn with_timeout_ms(mut self, ms: u64) -> Self {
        self.timeout_ms = Some(ms);
        self
    }

    /// 设置幂等键。
    #[must_use]
    pub fn with_idem_key(mut self, key: impl Into<String>) -> Self {
        self.idem_key = Some(key.into());
        self
    }

    /// 设置任务种类。
    #[must_use]
    pub fn with_kind(mut self, kind: TaskKind) -> Self {
        self.kind = kind;
        self
    }

    /// 设置进度 token（契约 §15；M4）。
    #[must_use]
    pub fn with_progress_token(mut self, token: impl Into<String>) -> Self {
        self.progress_token = Some(token.into());
        self
    }
}

/// 提交回执（submit 语义：立即持久化返回 taskId，不等执行）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitReceipt {
    /// 新建任务（状态恒为 queued）。
    Created {
        /// 任务 ID（UUIDv4）。
        task_id: String,
    },
    /// 幂等命中：返回既有任务（契约 §8：不重复执行）。
    IdempotentHit {
        /// 既有任务 ID。
        task_id: String,
        /// 既有状态（六态字面值）。
        status: String,
    },
}

/// 三道闸拒绝（契约 §10 errorCode 闭集成员）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDeny {
    /// 红级命令未放行（403 destructive_blocked）。
    DestructiveBlocked,
    BinaryNotAllowed,
    /// 解释器命中黑名单（403 interpreter_denied）。
    InterpreterDenied,
    /// 路径越界（403 path_outside_workspace）。
    PathOutsideWorkspace,
    /// argv 为空（400 bad_request）。
    EmptyArgv,
}

impl GateDeny {
    /// 契约 §10 errorCode。
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::BinaryNotAllowed => "binary_not_allowed",
            Self::DestructiveBlocked => "destructive_blocked",
            Self::InterpreterDenied => "interpreter_denied",
            Self::PathOutsideWorkspace => "path_outside_workspace",
            Self::EmptyArgv => "bad_request",
        }
    }

    /// HTTP 状态（契约 §10：403 为主；空 argv 归 400）。
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self {
            Self::EmptyArgv => 400,
            _ => 403,
        }
    }

    /// 对外文案。
    #[must_use]
    pub fn message(&self) -> &'static str {
        match self {
            Self::DestructiveBlocked => {
                "破坏性命令已被安全策略拦截（需本机 allow_destructive=true 放行）"
            }
            Self::InterpreterDenied => "解释器命令默认禁止（allowed_interpreters 可显式放开）",
            Self::PathOutsideWorkspace => "路径越出工作区",
            Self::BinaryNotAllowed => "程序或参数不在本机允许范围内",
            Self::EmptyArgv => "命令参数为空",
        }
    }
}

/// 取消失败原因（契约 §10：409 busy / already_terminal、404 not_found）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelError {
    /// 任务不存在（404 not_found）。
    NotFound,
    /// 任务已终态（409 already_terminal）。
    AlreadyTerminal,
    /// 暂时无法读取或更新任务状态（409 busy）。
    Busy,
}

impl CancelError {
    /// 契约 §10 errorCode。
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::AlreadyTerminal => "already_terminal",
            Self::Busy => "busy",
        }
    }
}

/// 同步执行结果（shell_exec ≤30s 模式；超时转任务语义）。
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    /// 任务 ID。
    pub task_id: String,
    /// stdout 合并文本。
    pub stdout: String,
    /// stderr 合并文本。
    pub stderr: String,
    /// 退出码（未结束时 None）。
    pub exit_code: Option<i64>,
    /// 是否触发滚动淘汰（result_json.truncated）。
    pub truncated: bool,
    /// 是否超过同步时限（true = 已转任务，调用方按 taskId 语义返回）。
    pub converted_to_task: bool,
    /// 错误描述（spawn 失败等）。
    pub error: Option<String>,
}

/// 持久化输出是唯一结果源。完成信号可以先于等待方到达。
#[derive(Default)]
struct RuntimeEntry {
    cancel: CancellationToken,
    done: CancellationToken,
}

type QuotaTable = Arc<StdMutex<HashMap<(String, String), std::sync::Weak<Semaphore>>>>;

/// 任务执行运行时（daemon 级单例；Clone 共享内部状态）。
#[derive(Clone)]
pub struct TaskRuntime {
    db: Arc<DeviceDb>,
    clock: DynClock,
    config: Arc<ExecutorConfig>,
    shell_permits: Arc<Semaphore>,
    fs_permits: Arc<Semaphore>,
    inner: Arc<StdMutex<HashMap<String, Arc<RuntimeEntry>>>>,
    sweep_done: Arc<tokio::sync::Mutex<bool>>,
    quotas: QuotaTable,
    allowed_commands: Arc<Vec<String>>,
}

impl TaskRuntime {
    /// 构造运行时。
    pub fn new(db: Arc<DeviceDb>, clock: DynClock, config: ExecutorConfig) -> Self {
        Self {
            db,
            clock,
            config: Arc::new(config),
            shell_permits: Arc::new(Semaphore::new(SHELL_CONCURRENCY)),
            fs_permits: Arc::new(Semaphore::new(FS_CONCURRENCY)),
            inner: Arc::new(StdMutex::new(HashMap::new())),
            sweep_done: Arc::new(tokio::sync::Mutex::new(false)),
            quotas: Default::default(),
            allowed_commands: Default::default(),
        }
    }

    /// 数据库句柄（tasks_get 等查询路径共用）。
    #[must_use]
    pub fn db(&self) -> &Arc<DeviceDb> {
        &self.db
    }

    /// 时钟句柄。
    #[must_use]
    pub fn clock(&self) -> &DynClock {
        &self.clock
    }

    /// 执行器配置（只读）。
    #[must_use]
    pub fn config(&self) -> &ExecutorConfig {
        &self.config
    }

    // ------------------------------------------------------------------
    // 三道闸（契约 §9；执行器层第二道，不重复鉴权层的同一逻辑）
    // ------------------------------------------------------------------

    pub(crate) fn with_allowed_commands(mut self, paths: Vec<String>) -> Self {
        self.allowed_commands = Arc::new(paths);
        self
    }

    /// 远程任务在入队前绑定程序、工作目录及授权模式。
    pub(crate) fn prepare(
        &self,
        req: &mut ExecRequest,
        roots: &[String],
        all: bool,
    ) -> Result<(), GateDeny> {
        self.check(req, roots, all)?;
        if let Some(dir) = req.cwd.as_ref().or_else(|| roots.first()) {
            let path = crate::gates::resolve_authorized(dir, roots, all)
                .map_err(|_| GateDeny::PathOutsideWorkspace)?;
            if !path.is_dir() {
                return Err(GateDeny::PathOutsideWorkspace);
            }
            req.cwd = Some(
                path.into_os_string()
                    .into_string()
                    .map_err(|_| GateDeny::PathOutsideWorkspace)?,
            );
        } else if !all {
            return Err(GateDeny::PathOutsideWorkspace);
        }
        req.argv[0] = crate::gates::command_path(&req.argv, all, &self.allowed_commands)
            .ok_or(GateDeny::BinaryNotAllowed)?;
        // 自定义路径可能经符号链接解析到不同程序，对最终程序再做一次分级。
        self.check(req, roots, all)?;
        req.unrestricted = Some(all);
        Ok(())
    }

    /// 对执行请求过三道闸（工具层在 submit 前调用）。
    ///
    /// - 闸 1 命令分级：红级且未配置 `allow_destructive` →
    ///   [`GateDeny::DestructiveBlocked`]（403 destructive_blocked）；
    /// - 闸 2 解释器：命中默认黑名单且未在 `allowed_interpreters` →
    ///   [`GateDeny::InterpreterDenied`]（403 interpreter_denied）；
    ///   显式放开时打 tracing warn（契约 §9 第 2 道）；
    /// - 闸 3 路径第二道：cwd 存在时 canonicalize + ws 前缀校验
    ///   （[`GateDeny::PathOutsideWorkspace`]）。防御鉴权层遗漏的参数路径；
    ///   `ws`/`ws_all` 来自凭证。
    pub fn check(&self, req: &ExecRequest, ws: &[String], ws_all: bool) -> Result<(), GateDeny> {
        if req.argv.is_empty() {
            return Err(GateDeny::EmptyArgv);
        }
        // 闸 1：命令分级（绿/黄直通，红级需配置放行）
        if classify_command(&req.argv) == Grade::Red && !self.config.allow_destructive {
            tracing::warn!(argv0 = %req.argv[0], "红级命令被拦截: destructive_blocked");
            return Err(GateDeny::DestructiveBlocked);
        }
        // 闸 2：解释器白名单
        if hits_interpreter_blocklist(&req.argv) {
            let base = crate::gates::command_basename(&req.argv[0]);
            let allowed = self
                .config
                .allowed_interpreters
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&base));
            if !allowed {
                tracing::warn!(argv0 = %req.argv[0], "解释器被拦截: interpreter_denied");
                return Err(GateDeny::InterpreterDenied);
            }
            // 显式放开的解释器：契约 §9 要求打 warn
            tracing::warn!(argv0 = %req.argv[0], "解释器经 allowed_interpreters 配置放开执行");
        }
        // 闸 3：路径第二道（cwd；canonicalize 失败 = fail-closed）
        if let Some(cwd) = req.cwd.as_deref() {
            assert_path_in_workspace(cwd, ws, ws_all)
                .map_err(|_| GateDeny::PathOutsideWorkspace)?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // 提交（契约 §8：立即持久化返回 taskId，不等执行）
    // ------------------------------------------------------------------

    /// 提交任务：幂等检查 → 持久化 queued → 派发 worker（不等待执行）。
    ///
    /// 调用方须先过 [`Self::check`]（三道闸拒绝不应落任务）。
    pub async fn submit(
        &self,
        req: &ExecRequest,
        key_id: &str,
        owner_kid: &str,
    ) -> Result<SubmitReceipt, crate::db::DbError> {
        let task_id = Uuid::new_v4().to_string();
        let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        let payload = serde_json::json!({
            "argv": req.argv,
            "cwd": req.cwd,
            "timeout_ms": timeout_ms,
            "kind": req.kind.as_str(),
            "quota":req.quota,
            "unrestricted":req.unrestricted,
        });
        let now = self.clock.now_unix();
        // ttl_cleanup_at：终态后 30 天清理（契约 §12.3）；queued 阶段兼作
        // "重启后重拾窗口"的 TTL（契约 §8：queued 过 TTL → failed）。
        let ttl_cleanup_at = now + crate::db::TASK_RETENTION_DAYS * 86_400;
        let inserted = self
            .db
            .insert_task(
                &task_id,
                key_id,
                owner_kid,
                req.kind.as_str(),
                &payload.to_string(),
                req.idem_key.as_deref(),
                ttl_cleanup_at,
                req.progress_token.as_deref(),
            )
            .await?;
        if !inserted {
            let conflict = || crate::db::DbError::IdempotencyConflict;
            let idem = req.idem_key.as_deref().ok_or_else(conflict)?;
            let existing = self
                .db
                .find_task_by_idem_key(key_id, owner_kid, idem)
                .await?
                .ok_or_else(conflict)?;
            let stored: serde_json::Value =
                serde_json::from_str(&existing.payload_json).map_err(|_| conflict())?;
            if ["argv", "cwd", "kind", "timeout_ms"]
                .iter()
                .any(|&k| stored[k] != payload[k])
            {
                return Err(conflict());
            }
            return Ok(SubmitReceipt::IdempotentHit {
                task_id: existing.task_id,
                status: existing.status.api_status().to_string(),
            });
        }
        tracing::info!(task_id = %task_id, kind = req.kind.as_str(), "任务已提交（queued）");

        // 派发 worker（不阻塞提交方：并发满时 worker 在信号量处排队）
        self.spawn_worker(task_id.clone(), key_id, req.clone(), timeout_ms);
        Ok(SubmitReceipt::Created { task_id })
    }

    /// 同步文件工具与异步文件任务共用并发上限。
    pub(crate) async fn file_permit(&self) -> tokio::sync::OwnedSemaphorePermit {
        self.fs_permits
            .clone()
            .acquire_owned()
            .await
            .expect("文件信号量不会关闭")
    }

    fn spawn_worker(&self, task_id: String, key_id: &str, req: ExecRequest, timeout_ms: u64) {
        let quota = req.quota.as_ref().map(|q| {
            let mut quotas = self.quotas.lock().expect("配额表中毒");
            quotas.retain(|_, v| v.strong_count() > 0);
            let slot = quotas.entry((key_id.into(), q.jti.clone())).or_default();
            if let Some(existing) = slot.upgrade() {
                return existing;
            }
            let fresh = Arc::new(Semaphore::new(
                (q.max_jobs as usize).clamp(1, Semaphore::MAX_PERMITS),
            ));
            *slot = Arc::downgrade(&fresh);
            fresh
        });
        let db = self.db.clone();
        let permits = match req.kind {
            TaskKind::Shell => self.shell_permits.clone(),
            TaskKind::Fs => self.fs_permits.clone(),
        };
        let inner = self.inner.clone();
        let entry = Arc::new(RuntimeEntry::default());
        {
            let mut guard = inner.lock().expect("任务表中毒");
            if guard.contains_key(&task_id) {
                return;
            }
            guard.insert(task_id.clone(), entry.clone());
        }

        tokio::spawn(async move {
            // ---- 并发闸门：满则排队（任务停在 queued；任务书测试 12）----
            // 先取得单凭证配额，避免大量同一凭证的排队任务占住全局槽位。
            let acquire = async {
                let local = match quota {
                    Some(q) => Some(q.acquire_owned().await.expect("配额信号量不会关闭")),
                    None => None,
                };
                let global = permits.acquire_owned().await.expect("全局信号量不会关闭");
                (local, global)
            };
            let _permits = tokio::select! {
                result=acquire=>result,
                _=entry.cancel.cancelled()=>{
                    inner.lock().expect("任务表中毒").remove(&task_id); entry.done.cancel(); return;
                }
            };
            let claimed = db.task_begin_run(&task_id).await;
            if !matches!(claimed, Ok(true)) {
                if let Err(e) = claimed {
                    tracing::error!(task_id,error=%e,"领取任务失败");
                    let _ = db
                        .task_finish(&task_id, TaskState::Failed, None, None, Some("queue_error"))
                        .await;
                }
                inner.lock().expect("任务表中毒").remove(&task_id);
                entry.done.cancel();
                return;
            }
            tracing::info!(task_id = %task_id, "任务开始执行（running）");
            execute_and_finalize(db.clone(), inner.clone(), task_id, req, timeout_ms, entry).await;
        });
    }

    // ------------------------------------------------------------------
    // 同步执行（shell_exec ≤30s；超时转任务语义）
    // ------------------------------------------------------------------

    /// 同步执行：提交 → 等终态（至多 `limit` 毫秒）→ 汇总输出。
    ///
    /// 超过 `limit` 仍未终态：返回 `converted_to_task=true`（调用方按
    /// "返回 taskId"语义应答；任务继续在后台跑完并落库）。
    ///
    /// 前置：调用方已过 [`Self::check`]。
    pub async fn run_sync(
        &self,
        req: &ExecRequest,
        key_id: &str,
        owner_kid: &str,
        limit_ms: u64,
    ) -> Result<SyncOutcome, crate::db::DbError> {
        let task_id = match self.submit(req, key_id, owner_kid).await? {
            SubmitReceipt::Created { task_id } => {
                let entry = self
                    .inner
                    .lock()
                    .expect("任务表中毒")
                    .get(&task_id)
                    .cloned();
                if let Some(entry) = entry {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(limit_ms),
                        entry.done.cancelled(),
                    )
                    .await;
                }
                task_id
            }
            SubmitReceipt::IdempotentHit { task_id, .. } => task_id,
        };
        let row = self
            .db
            .get_task(&task_id)
            .await?
            .filter(|r| r.key_id == key_id && r.owner_kid == owner_kid)
            .ok_or(crate::db::DbError::IdempotencyConflict)?;
        let mut stdout = String::new();
        let mut stderr = String::new();
        for entry in self
            .db
            .read_task_output(&task_id, 0, MAX_OUTPUT_LINES)
            .await?
        {
            let stream = if entry.stream == "stdout" {
                &mut stdout
            } else {
                &mut stderr
            };
            stream.push_str(&entry.line);
            stream.push('\n');
        }
        Ok(SyncOutcome {
            task_id,
            stdout,
            stderr,
            exit_code: row.exit_code,
            truncated: result_flag(&row.result_json, "truncated"),
            converted_to_task: !row.status.is_terminal(),
            error: row.error,
        })
    }

    // ------------------------------------------------------------------
    // 取消（契约 §8：协作取消 + POSIX 进程组击杀）
    // ------------------------------------------------------------------

    /// 取消任务。
    ///
    /// - queued：DB 直接终态 cancelled（finished_at 同事务置位）；
    /// - running：置取消标记 → killpg(SIGTERM)，2s 后 SIGKILL（兜底线程）；
    ///   worker 观察到取消后落 cancelled 终态（**保留已产生输出**，任务书测试 4）；
    /// - 已终态：[`CancelError::AlreadyTerminal`]（409）；
    /// - 不存在：[`CancelError::NotFound`]（404）。
    ///
    /// Windows 对直接子进程执行终止并等待回收。
    pub async fn cancel(&self, task_id: &str) -> Result<(), CancelError> {
        // 先查状态：不存在 → 404；已终态 → 409
        let task = match self.db.get_task(task_id).await {
            Ok(Some(t)) => t,
            Ok(None) => return Err(CancelError::NotFound),
            Err(_) => return Err(CancelError::Busy),
        };
        if task.status.is_terminal() {
            return Err(CancelError::AlreadyTerminal);
        }

        // 进程内取消信号 + 进程组击杀（running 任务）
        let entry = {
            let guard = self.inner.lock().expect("任务表中毒");
            guard.get(task_id).cloned()
        };
        match self.db.task_mark_cancel_requested(task_id).await {
            Ok(true) => {
                if let Some(entry) = entry {
                    entry.cancel.cancel();
                }
                Ok(())
            }
            Ok(false) => {
                // 竞态：刚好在检查后进入终态
                Err(CancelError::AlreadyTerminal)
            }
            Err(_) => Err(CancelError::Busy),
        }
    }

    // ------------------------------------------------------------------
    // 重启恢复（契约 §8；daemon 启动钩子）
    // ------------------------------------------------------------------

    /// 重启扫描：running → interrupted（不重放）；queued 过 TTL → failed。
    ///
    /// 进程内幂等（只扫一次；测试可新建 runtime 再扫）。扫描后写
    /// `task_interrupted_sweep` 审计（契约 §14：系统动作，scope=system）。
    pub async fn restart_sweep(&self) -> Result<(usize, usize), crate::db::DbError> {
        let mut done = self.sweep_done.lock().await;
        if *done {
            return Ok((0, 0));
        }
        let (interrupted, expired) = self.db.restart_sweep().await?;
        *done = true;
        drop(done);
        if interrupted + expired > 0 {
            let detail = serde_json::json!({
                "interrupted": interrupted,
                "expired_before_start": expired,
                "scope": crate::scope::SCOPE_SYSTEM,
            })
            .to_string();
            let record =
                AuditRecord::new("system", SWEEP_AUDIT_OP, AuditOutcome::Ok).with_detail(&detail);
            if let Err(err) = self.db.record_audit(&record).await {
                tracing::error!(error = %err, "写重启扫描审计失败（不阻断启动）");
            }
        }
        tracing::info!(interrupted, expired, "重启扫描完成（契约 §8：不重放）");
        Ok((interrupted, expired))
    }

    /// 重拾 TTL 未到的 queued 任务（重启后继续跑；契约 §8）。
    ///
    /// 返回重拾的任务数，损坏的任务标为 failed 并保留原因。
    pub async fn resume_queued_tasks(&self) -> Result<usize, crate::db::DbError> {
        let mut cursor: Option<(i64, String)> = None;
        let mut resumed = 0;
        loop {
            let tasks = self
                .db
                .queued_page(256, cursor.as_ref().map(|(t, id)| (*t, id.as_str())))
                .await?;
            let count = tasks.len();
            for task in tasks {
                cursor = Some((task.created_at, task.task_id.clone()));
                #[derive(serde::Deserialize)]
                struct StoredRequest {
                    argv: Vec<String>,
                    cwd: Option<String>,
                    timeout_ms: Option<u64>,
                    kind: Option<String>,
                    quota: Option<CredentialQuota>,
                    unrestricted: Option<bool>,
                }
                let payload = serde_json::from_str::<StoredRequest>(&task.payload_json)
                    .ok()
                    .filter(|p| {
                        !p.argv.is_empty() && p.quota.as_ref().is_none_or(|q| q.max_jobs > 0)
                    });
                let Some(payload) = payload else {
                    self.db
                        .task_finish(
                            &task.task_id,
                            TaskState::Failed,
                            None,
                            None,
                            Some("invalid_payload"),
                        )
                        .await?;
                    continue;
                };
                let req = ExecRequest {
                    argv: payload.argv,
                    cwd: payload.cwd,
                    timeout_ms: payload.timeout_ms,
                    kind: TaskKind::parse(payload.kind.as_deref().unwrap_or(KIND_SHELL)),
                    quota: payload.quota,
                    unrestricted: payload.unrestricted,
                    idem_key: task.idem_key,
                    progress_token: task.progress_token,
                };
                // 旧排队记录缺失范围，只恢复可确认安全的命令。
                let all = req.unrestricted.unwrap_or(false);
                let resolved = crate::gates::command_path(&req.argv, all, &self.allowed_commands);
                let Some(program) = resolved.filter(|_| self.check(&req, &[], true).is_ok()) else {
                    self.db
                        .task_finish(
                            &task.task_id,
                            TaskState::Failed,
                            None,
                            None,
                            Some("binary_not_allowed"),
                        )
                        .await?;
                    continue;
                };
                let mut req = req;
                req.argv[0] = program;
                req.unrestricted = Some(all);
                let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
                self.spawn_worker(task.task_id, &task.key_id, req, timeout_ms);
                resumed += 1;
            }
            if count < 256 {
                break;
            }
        }
        Ok(resumed)
    }
}

/// 清理 sweep 报告（任务书 C5：过期密钥 + 终态任务清理计数）。
#[derive(Debug, Clone, Copy, Default)]
pub struct CleanupReport {
    /// 清理的过期密钥数（key_purged 审计逐条落）。
    pub keys_purged: usize,
    /// 清理的终态任务数。
    pub tasks_purged: usize,
}

/// 每小时清理 sweep（任务书 C5；lanctld 后台周期调用）。
///
/// 1. **过期密钥 30 天清理**：`list_purgeable_keys` 候选 → 单事务逐条
///    `delete_key_record` + `key_purged` 审计快照（含 kid + scopes，契约
///    §12.3/§14：系统动作 scope=system）；
/// 2. **终态任务 30 天清理**：`purge_expired_tasks`（内部已单事务 ≤5000 行）。
///
/// 全部失败即返回 Err（调用方记日志下个周期重试）。
pub async fn run_cleanup_sweep(
    db: &crate::db::DeviceDb,
) -> Result<CleanupReport, crate::db::DbError> {
    let mut report = CleanupReport::default();
    // 1. 过期密钥清理（30 天窗口；单事务批量）
    let keys = db
        .list_purgeable_keys(crate::db::TASK_RETENTION_DAYS * 86_400)
        .await?;
    if !keys.is_empty() {
        // key_purged 审计快照先行收集（契约 §12.3：含 kid + scopes；
        // scope=system）。审计必须走 `db.write_audit`——它从**连接池**
        // 取连接；若在删除事务持有连接期间调用，单连接池（内存库）会
        // 自锁等待到超时，多连接池也会与事务争用。故：先收集快照 →
        // 事务内只删密钥行 → 提交后再逐条写审计（写失败不阻断清理，
        // 契约 §14）。审计落库与删除非同一原子操作，key_purged 允许
        // 短暂滞后（下个周期不会重扫已删行，语义无损）。
        let mut tx = db.begin().await?;
        for (key_id, scopes, _) in &keys {
            if db.delete_key_record(&mut *tx, key_id).await? {
                let detail = serde_json::json!({"kid":key_id,"scopes":scopes,"scope":crate::scope::SCOPE_SYSTEM});
                sqlx::query(
                    "INSERT INTO audit_events(occurred_at,key_id,src_ip,op,outcome,detail_json)
                        VALUES(?1,?2,'system','key_purged','ok',?3)",
                )
                .bind(db.clock().now_unix())
                .bind(key_id)
                .bind(detail.to_string())
                .execute(&mut *tx)
                .await?;
                report.keys_purged += 1;
            }
        }
        tx.commit().await?;
    }
    // 2. 终态任务清理（30 天 TTL；db 层单事务 ≤5000 行）
    let (tasks_purged, _ids) = db.purge_expired_tasks().await?;
    report.tasks_purged = tasks_purged;
    Ok(report)
}

/// 宽限期判定（契约 §5：exp 管准入、job_ttl 管收尾）。
///
/// 凭证 exp 过期但任务未终态时：`now < exp + job_ttl` → 任务查询/取消仍允许
/// （响应标 `ownerCredentialExpired: true`）；超过 → 410 `job_grace_expired`。
/// 新操作（submit/其他工具）exp 过期 → 401 expired（鉴权中间件已覆盖）。
#[must_use]
pub fn within_job_grace(exp: i64, job_ttl_secs: i64, now: i64) -> bool {
    now < exp.saturating_add(job_ttl_secs)
}

/// result_json 里布尔标志的宽松读取。
fn result_flag(result_json: &Option<String>, key: &str) -> bool {
    result_json.as_deref().is_some_and(|json| {
        serde_json::from_str::<serde_json::Value>(json)
            .map(|v| v.get(key).and_then(|b| b.as_bool()) == Some(true))
            .unwrap_or(false)
    })
}

// ---------------------------------------------------------------------------
// POSIX 进程组击杀
// ---------------------------------------------------------------------------

/// 仅在持有子进程句柄期间进行终止，不延迟向已回收的 PID 发送信号。
async fn stop_child(
    child: &mut tokio::process::Child,
) -> std::io::Result<std::process::ExitStatus> {
    #[cfg(unix)]
    if let Some(id) = child
        .id()
        .and_then(|v| i32::try_from(v).ok())
        .filter(|v| *v > 0)
    {
        // SAFETY: 子进程使用 process_group(0) 创建，id 为其独立进程组。
        unsafe {
            libc::killpg(id, libc::SIGTERM);
        }
        let status = tokio::time::timeout(CANCEL_GRACE, child.wait()).await;
        // 同组后代可能忽略 TERM。父进程退出时立即清理仍存在的进程组。
        unsafe {
            libc::killpg(id, libc::SIGKILL);
        }
        if let Ok(status) = status {
            return status;
        }
    }
    child.start_kill()?;
    child.wait().await
}

// ---------------------------------------------------------------------------
// worker 主体：执行 + 输出捕获 + 终态落库
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn execute_and_finalize(
    db: Arc<DeviceDb>,
    inner: Arc<StdMutex<HashMap<String, Arc<RuntimeEntry>>>>,
    task_id: String,
    req: ExecRequest,
    timeout_ms: u64,
    entry: Arc<RuntimeEntry>,
) {
    let started = Instant::now();
    // ---- spawn（argv 数组直执，无 shell）----
    let mut command = tokio::process::Command::new(&req.argv[0]);
    command
        .args(req.argv[1..].iter())
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if req.unrestricted == Some(false) {
        command.env_clear();
        #[cfg(windows)]
        if let Some(path) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", path);
        }
    }
    if let Some(cwd) = req.cwd.as_deref() {
        if req.unrestricted.is_some() {
            let Ok(handle) = crate::fsops::directory(std::path::Path::new(cwd)) else {
                fail_task(
                    &db,
                    &inner,
                    &task_id,
                    &entry,
                    Some("path_outside_workspace".into()),
                    started,
                )
                .await;
                return;
            };
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                // SAFETY: 将打开的目录持有到 fork；子进程只执行异步信号安全的 fchdir。
                unsafe {
                    command.pre_exec(move || {
                        if libc::fchdir(handle.as_raw_fd()) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            #[cfg(windows)]
            {
                let _ = handle;
                command.current_dir(cwd);
            }
        } else {
            command.current_dir(cwd);
        }
    }
    #[cfg(unix)]
    {
        // 独立进程组：pgid = 子进程 pid（取消时 killpg 的前提，任务书 B 节）
        command.process_group(0);
    }

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(err) => {
            fail_task(
                &db,
                &inner,
                &task_id,
                &entry,
                Some(format!("spawn 失败: {err}")),
                started,
            )
            .await;
            return;
        }
    };
    let pid = child.id().map(|p| p as i32);
    // pid 旁路表登记（M4 ownedRunningTasks 展示与诊断用）
    if let Some(pid) = pid {
        register_pid(&task_id, pid);
    }

    // ---- 输出捕获：reader 协程按行读 → 100ms/200 行批量落库 ----
    let stdout = child.stdout.take().expect("stdout 应为 piped");
    let stderr = child.stderr.take().expect("stderr 应为 piped");
    let drain = CancellationToken::new();
    let mut reader = tokio::spawn(capture_output(
        db.clone(),
        task_id.clone(),
        drain.clone(),
        stdout,
        stderr,
    ));
    let mut timed_out = false;
    let status = tokio::select! {
        status=child.wait()=>status,
        _=tokio::time::sleep(Duration::from_millis(timeout_ms))=>{
            timed_out=true;
            stop_child(&mut child).await
        }
        _=entry.cancel.cancelled()=>stop_child(&mut child).await,
    };
    #[cfg(unix)]
    PID_TABLE.lock().expect("pid 表中毒").remove(&task_id);
    // 后代仍持有管道时，结束读取但保留已收到的尾行。落终态前等待最后一批提交。
    let truncated = match tokio::time::timeout(CANCEL_GRACE, &mut reader).await {
        Ok(r) => r.unwrap_or(true),
        Err(_) => {
            drain.cancel();
            let _ = reader.await;
            true
        }
    };
    let cancelled = entry.cancel.is_cancelled();
    let (exit_code, signal_exit) = match status {
        Ok(s) => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                (s.code().map(i64::from), s.signal().is_some())
            }
            #[cfg(not(unix))]
            {
                (s.code().map(i64::from), false)
            }
        }
        Err(err) => {
            fail_task(
                &db,
                &inner,
                &task_id,
                &entry,
                Some(format!("wait 失败: {err}")),
                started,
            )
            .await;
            return;
        }
    };

    // 回填同步等待方需要的状态
    let (final_status, error) = if cancelled {
        (TaskState::Cancelled, Some("cancelled_by_owner".to_string()))
    } else if timed_out {
        (TaskState::Failed, Some("task_timeout".to_string()))
    } else if signal_exit || exit_code != Some(0) {
        (
            TaskState::Failed,
            Some(match exit_code {
                Some(c) => format!("exit_code={c}"),
                None => "terminated_by_signal".to_string(),
            }),
        )
    } else {
        (TaskState::Done, None)
    };

    let mut result = serde_json::json!({
        "exit_code": exit_code,
        "timed_out": timed_out,
        "truncated": truncated,
    });
    // M4（契约 §15）：无状态模式下任务进度无法回发通知（查证见
    // src/mcp.rs `sse_metrics_poll_only` 注释），指标按 poll_only 记
    // （should_emit=0 + progress_channel:"poll_only"，单一出处复用）。
    result["sse_metrics"] = crate::mcp::sse_metrics_poll_only();
    if let Err(err) = db
        .task_finish(
            &task_id,
            final_status,
            Some(&result.to_string()),
            exit_code,
            error.as_deref(),
        )
        .await
    {
        tracing::error!(task_id = %task_id, error = %err, "任务终态落库失败");
    }
    inner.lock().expect("任务表中毒").remove(&task_id);
    entry.done.cancel();
    tracing::info!(
        task_id = %task_id,
        status = final_status.as_str(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "任务终态"
    );
}

/// 失败终态（spawn/wait 异常路径）：failed + 清运行条目 + 通知同步方。
async fn fail_task(
    db: &Arc<DeviceDb>,
    inner: &Arc<StdMutex<HashMap<String, Arc<RuntimeEntry>>>>,
    task_id: &str,
    entry: &Arc<RuntimeEntry>,
    error: Option<String>,
    _started: Instant,
) {
    let result = serde_json::json!({ "exit_code": null, "timed_out": false, "truncated": false });
    let _ = db
        .task_finish(
            task_id,
            TaskState::Failed,
            Some(&result.to_string()),
            None,
            error.as_deref(),
        )
        .await;
    inner.lock().expect("任务表中毒").remove(task_id);
    entry.done.cancel();
}

/// 旁路 pid 表（task_id → pgid==pid；M4 管理面 ownedRunningTasks 展示用）。
#[cfg(unix)]
static PID_TABLE: std::sync::LazyLock<StdMutex<HashMap<String, i32>>> =
    std::sync::LazyLock::new(|| StdMutex::new(HashMap::new()));

/// 查询某任务子进程 pid（POSIX；测试 pgrep 断言与 M4 展示用）。
#[cfg(unix)]
#[must_use]
pub fn child_pid(task_id: &str) -> Option<i32> {
    PID_TABLE.lock().expect("pid 表中毒").get(task_id).copied()
}

/// 登记子进程 pid（worker spawn 成功后调用）。
#[cfg(unix)]
fn register_pid(task_id: &str, pid: i32) {
    PID_TABLE
        .lock()
        .expect("pid 表中毒")
        .insert(task_id.to_string(), pid);
}

#[cfg(not(unix))]
fn register_pid(_task_id: &str, _pid: i32) {}

// ---------------------------------------------------------------------------
// 输出捕获与滚动淘汰
// ---------------------------------------------------------------------------

/// 每个流各自保留未完成行。read 是取消安全的，交错写入或定时刷新不会丢半行。
#[derive(Default)]
struct OutputWindow {
    seq: i64,
    batch: Vec<(i64, &'static str, String)>,
    batch_bytes: usize,
    retained: VecDeque<(i64, usize)>,
    retained_bytes: usize,
    delete_through: Option<i64>,
    truncated: bool,
}

impl OutputWindow {
    fn push(&mut self, stream: &'static str, mut text: String) {
        let cap = MAX_OUTPUT_BYTES as usize;
        if text.len() > cap {
            let mut start = text.len() - cap;
            while !text.is_char_boundary(start) {
                start += 1;
            }
            text.drain(..start);
            self.truncated = true;
        }
        self.seq += 1;
        self.batch_bytes += text.len();
        self.retained_bytes += text.len();
        self.retained.push_back((self.seq, text.len()));
        self.batch.push((self.seq, stream, text));
        while self.retained.len() > MAX_OUTPUT_LINES as usize || self.retained_bytes > cap {
            let (seq, bytes) = self.retained.pop_front().expect("超限窗口非空");
            self.retained_bytes -= bytes;
            self.delete_through = Some(seq);
            self.truncated = true;
        }
    }

    async fn flush(&mut self, db: &DeviceDb, task: &str) {
        if self.batch.is_empty() {
            return;
        }
        let rows: Vec<_> = self
            .batch
            .iter()
            .map(|(seq, stream, line)| (*seq, *stream, line.as_str()))
            .collect();
        if let Err(e) = db
            .append_output_window(task, &rows, self.delete_through)
            .await
        {
            self.truncated = true;
            tracing::error!(task,error=%e,"写入任务输出失败");
        } else {
            self.delete_through = None;
        }
        self.batch.clear();
        self.batch_bytes = 0;
    }

    fn finish_line(&mut self, stream: &'static str, pending: &mut VecDeque<u8>) {
        if pending.back() == Some(&b'\r') {
            pending.pop_back();
        }
        let line = String::from_utf8_lossy(pending.make_contiguous()).into_owned();
        self.push(stream, line);
        pending.clear();
    }

    async fn consume(
        &mut self,
        stream: &'static str,
        pending: &mut VecDeque<u8>,
        chunk: &[u8],
        db: &DeviceDb,
        task: &str,
    ) {
        for part in chunk.split_inclusive(|b| *b == b'\n') {
            let line = part.strip_suffix(b"\n");
            let bytes = line.unwrap_or(part);
            let excess = (pending.len() + bytes.len()).saturating_sub(MAX_OUTPUT_BYTES as usize);
            if excess > 0 {
                pending.drain(..excess);
                self.truncated = true;
            }
            pending.extend(bytes);
            if line.is_some() {
                self.finish_line(stream, pending);
                if self.batch.len() >= OUTPUT_FLUSH_ROWS as usize || self.batch_bytes >= 1024 * 1024
                {
                    self.flush(db, task).await;
                }
            }
        }
    }
}

async fn capture_output<R1: AsyncRead + Unpin, R2: AsyncRead + Unpin>(
    db: Arc<DeviceDb>,
    task: String,
    stop: CancellationToken,
    mut stdout: R1,
    mut stderr: R2,
) -> bool {
    let mut window = OutputWindow::default();
    let (mut out, mut err) = (vec![0; 16 * 1024], vec![0; 16 * 1024]);
    let mut pending = [VecDeque::new(), VecDeque::new()];
    let names = ["stdout", "stderr"];
    let mut eof = [false; 2];
    let mut timer = tokio::time::interval(OUTPUT_FLUSH_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    timer.tick().await;
    while !eof[0] || !eof[1] {
        let (i, res) = tokio::select! {
            r=stdout.read(&mut out),if !eof[0]=>(0,r),
            r=stderr.read(&mut err),if !eof[1]=>(1,r),
            _=timer.tick()=>{window.flush(&db,&task).await;continue;}
            _=stop.cancelled()=>{window.truncated=true;break;}
        };
        match res {
            Ok(n) if n > 0 => {
                let data = if i == 0 { &out[..n] } else { &err[..n] };
                window
                    .consume(names[i], &mut pending[i], data, &db, &task)
                    .await;
            }
            status => {
                eof[i] = true;
                if status.is_err() {
                    window.truncated = true;
                }
                if !pending[i].is_empty() {
                    window.finish_line(names[i], &mut pending[i]);
                }
            }
        }
    }
    for (name, buf) in names.into_iter().zip(pending.iter_mut()) {
        if !buf.is_empty() {
            window.finish_line(name, buf);
        }
    }
    window.flush(&db, &task).await;
    window.truncated
}

#[cfg(test)]
mod runtime_tests {
    use super::*;
    async fn database() -> Arc<DeviceDb> {
        Arc::new(DeviceDb::open_in_memory(DynClock::system()).await.unwrap())
    }

    #[tokio::test]
    async fn output_keeps_latest_rows_by_bytes_during_execution() {
        let db = database().await;
        let mut buf = OutputWindow::default();
        for n in 1..=21 {
            let mut line = format!("{n:02}");
            line.push_str(&"é".repeat((1024 * 1024 - 2) / 2));
            buf.push("stdout", line);
            buf.flush(&db, "job").await;
        }
        assert!(buf.truncated);
        let bounds:(i64,i64,i64)=sqlx::query_as("SELECT MIN(seq),MAX(seq),SUM(length(CAST(line AS BLOB))) FROM task_output WHERE task_id='job'")
            .fetch_one(db.pool()).await.unwrap();
        assert_eq!(bounds, (2, 21, MAX_OUTPUT_BYTES));
        for _ in 0..MAX_OUTPUT_LINES {
            buf.push("stderr", String::new());
        }
        assert_eq!(buf.retained.len(), MAX_OUTPUT_LINES as usize);
        assert_eq!(buf.retained_bytes, 0);
    }

    #[tokio::test]
    async fn interleaved_partial_lines_survive_timer_and_eof() {
        use tokio::io::AsyncWriteExt;
        let db = database().await;
        let (mut out, a) = tokio::io::duplex(64);
        let (mut err, b) = tokio::io::duplex(64);
        let reader = tokio::spawn(capture_output(
            db.clone(),
            "job".into(),
            CancellationToken::new(),
            a,
            b,
        ));
        out.write_all(b"prefix-").await.unwrap();
        tokio::task::yield_now().await;
        err.write_all(b"err\n").await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while db.read_task_output("job", 0, 1).await.unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        out.write_all(b"suffix\nlast").await.unwrap();
        drop((out, err));
        assert!(!reader.await.unwrap());
        let rows = db.read_task_output("job", 0, 10).await.unwrap();
        assert_eq!(
            rows.iter().map(|v| v.line.as_str()).collect::<Vec<_>>(),
            ["err", "prefix-suffix", "last"]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn one_per_credential_queues_other_jobs_without_blocking_another_identity() {
        let db = database().await;
        let runtime = TaskRuntime::new(db.clone(), DynClock::system(), ExecutorConfig::default());
        let mut req = ExecRequest::new(vec!["sleep".into(), "2".into()]);
        req.quota = Some(CredentialQuota {
            jti: "one".into(),
            max_jobs: 1,
        });
        let mut ids = vec![];
        for key in ["a", "a", "b"] {
            let SubmitReceipt::Created { task_id } = runtime.submit(&req, key, key).await.unwrap()
            else {
                panic!()
            };
            ids.push(task_id);
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while db.count_running_tasks().await.unwrap() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let rows:Vec<(String,i64)>=sqlx::query_as("SELECT key_id,COUNT(*) FROM tasks WHERE status='running' GROUP BY key_id ORDER BY key_id").fetch_all(db.pool()).await.unwrap();
        assert_eq!(rows, vec![("a".into(), 1), ("b".into(), 1)]);
        for id in &ids {
            let _ = runtime.cancel(id).await;
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while db.count_running_tasks().await.unwrap() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sweep_failure_can_retry_and_pages_equal_timestamps() {
        let db = database().await;
        let runtime = TaskRuntime::new(db.clone(), DynClock::system(), ExecutorConfig::default());
        db.execute_raw("ALTER TABLE tasks RENAME TO pending")
            .await
            .unwrap();
        assert!(runtime.restart_sweep().await.is_err());
        db.execute_raw("ALTER TABLE pending RENAME TO tasks")
            .await
            .unwrap();
        let now = db.clock().now_unix();
        db.insert_task("old", "a", "a", "shell", "{}", None, now - 1, None)
            .await
            .unwrap();
        assert_eq!(runtime.restart_sweep().await.unwrap(), (0, 1));
        assert_eq!(runtime.restart_sweep().await.unwrap(), (0, 0));
        for i in 0..257 {
            db.insert_task(
                &format!("test-{i:04}"),
                "a",
                "a",
                "shell",
                "{}",
                None,
                now + 3600,
                None,
            )
            .await
            .unwrap();
        }
        // 故意使用无效载荷。所有页都必须处理，无需启动 257 个子进程。
        runtime.resume_queued_tasks().await.unwrap();
        let failed: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE error='invalid_payload'")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(failed, 257);
    }
}
