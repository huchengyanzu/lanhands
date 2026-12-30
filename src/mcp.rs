//! MCP 服务端：rmcp `ServerHandler` + 全量工具（契约 §7 工具清单）。
//!
//! M3 工具集：
//! - `sysinfo`（M1/M2 保留）；
//! - `fs_read` / `fs_write` / `fs_list`（契约 §7：fs.read/fs.write scope）；
//! - `shell_exec`（契约 §7：同步 ≤30s，超时转任务；argv 数组直执，禁 shell）；
//! - `tasks/submit` / `tasks/get` / `tasks/list` / `tasks/cancel`
//!   （契约 §7 `tasks/*`：**rmcp 原生 Tasks 扩展**接入点，见下）；
//! - `audit_query`（契约 §7：audit.read scope；M3 提供最小实现，M4 完善游标语义）。
//!
//! # rmcp 3.16 原生 Tasks 查证结论（任务书 D 节要求"先查源码"）
//!
//! 查证位置：`~/.cargo/registry/src/*/rmcp-3.16.0/`：
//! - `src/task_manager.rs`：存在 `TaskManager`（SEP-2663 服务端运行时，
//!   spawn/get/update/cancel + TTL 清扫），但它是**进程内 HashMap 存储**
//!   （`TaskManagerInner { tasks: HashMap<String, TaskEntry> }`，
//!   src/task_manager.rs:245-248），**没有任何持久化 trait / TaskStore 抽象**
//!   可挂接 SQLite——"TaskManager 背后接 SQLite persist 实现"在 3.16 **不可行**；
//! - `src/handler/server.rs:742-770`：`ServerHandler` 的 `get_task`/`update_task`/
//!   `cancel_task` 默认实现一律返回 `method_not_found`（原生 tasks/* 方法需要
//!   服务端自行覆写接线，且协议侧 `TaskStatus` 只有 working/input_required/
//!   completed/failed/cancelled 五态，**没有契约 §8 的六态**——缺 `queued` 与
//!   `interrupted`，见 src/model/task.rs:21-34）；
//! - 结论：**降级为自研四工具** `tasks_submit` / `tasks_get` / `tasks_list` /
//!   `tasks_cancel`（语义对齐契约 §8 六态 + SQLite 持久化 + 重启恢复）。
//!   降级原因已登记 CONTRACT.md §0 变更日志。
//!   任务生命周期语义与原生扩展完全一致：submit 立即持久化返回 taskId 不等执行；
//!   queued→running→done/failed/cancelled；interrupted 仅由重启扫描产生。
//!
//! rmcp API 查证来源（rmcp 3.16.0 源码）：
//! - `ServerHandler` trait 默认实现：src/handler/server.rs（`server_handler_methods!` 宏）
//! - `#[tool_router]` / `#[tool]` 宏：rmcp-macros-3.16.0/src/lib.rs；
//!   带参工具用 `Parameters<T>`（src/handler/server/wrapper/parameters.rs）
//! - `ToolRouter::call(ctx)` / `list_all()`：src/handler/server/router/tool.rs:560/581
//! - `ToolCallContext`：src/handler/server/tool.rs:39
//! - `RequestContext::peer.notify_progress`：src/service/server.rs:1061

use std::sync::Arc;
use std::time::Instant;

use http::request::Parts as HttpRequestParts;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::ToolCallContext;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, NumberOrString, PaginatedRequestParams, ProtocolVersion, ServerCapabilities,
    ServerConfig,
};
use rmcp::schemars::JsonSchema;
use rmcp::{ErrorData, RoleServer, ServerHandler, service::RequestContext, tool, tool_router};
use serde::Deserialize;

use crate::auth::AuthContext;
use crate::db::{AuditOutcome, AuditRecord, DeviceDb};
use crate::executor::{ExecRequest, GateDeny, SyncOutcome, TaskKind, TaskRuntime};
use crate::fsops::{self, FsWriteParams, WriteMode};
use crate::gates::split_command_words;
use crate::{hostname::hostname, uptime};

/// 审计查询默认条数（契约 §13：cursor 分页，永不 COUNT）。
pub const AUDIT_QUERY_DEFAULT_LIMIT: i64 = 50;
/// 任务列表默认条数。
pub const TASK_LIST_DEFAULT_LIMIT: i64 = 20;
/// 任务列表最大条数。
pub const TASK_LIST_MAX_LIMIT: i64 = 100;

/// LanHands MCP 服务端（M3：全量工具 + 任务运行时）。
#[derive(Clone)]
pub struct LanHandsServer {
    /// 设备名（config.toml）。
    device_name: String,
    /// 数据库句柄。
    db: Arc<DeviceDb>,
    /// 任务执行运行时。
    runtime: TaskRuntime,
    tool_router: ToolRouter<Self>,
}

impl LanHandsServer {
    /// 构造服务端（daemon 装配用）。
    pub fn new(device_name: impl Into<String>, db: Arc<DeviceDb>, runtime: TaskRuntime) -> Self {
        Self {
            device_name: device_name.into(),
            db,
            runtime,
            tool_router: Self::tool_router(),
        }
    }

    /// 任务运行时句柄（lanctld 重启扫描/重拾用）。
    #[must_use]
    pub fn runtime(&self) -> &TaskRuntime {
        &self.runtime
    }
}

/// 从 `RequestContext` 提取鉴权上下文（中间件缺失时返回 None，内部直调用）。
fn extract_auth(context: &RequestContext<RoleServer>) -> Option<AuthContext> {
    let parts = context.extensions.get::<HttpRequestParts>()?;
    parts.extensions.get::<AuthContext>().cloned()
}

/// 提取请求级进度 token（契约 §15，M4）。
///
/// rmcp 3.16 语义：服务端收到 `tools/call` 时把 `params._meta` 移入
/// `RequestContext::meta`（service.rs 请求分发处的 `mem::swap`），同时
/// `CallToolRequestParams.meta` 保留同一来源副本。两条路径任一命中即可。
fn request_progress_token(context: &RequestContext<RoleServer>) -> Option<String> {
    context
        .meta
        .get_progress_token()
        .map(stringify_progress_token)
}

/// `ProgressToken` → 字符串（数字/字符串统一为可持久化的文本形态）。
fn stringify_progress_token(token: rmcp::model::ProgressToken) -> String {
    match token.0 {
        NumberOrString::Number(n) => n.to_string(),
        NumberOrString::String(s) => s.to_string(),
    }
}

/// 任务终态 `result_json.sse_metrics` 的 poll_only 形态（契约 §15 四计数）。
///
/// 无状态模式查证结论（rmcp 3.16，登记 CONTRACT.md §0 变更日志）：
/// 服务端对**已提交任务**无法回发 `notifications/progress`——无状态请求的
/// `Peer` 通道仅在请求处理期内有效（`OneshotTransport`：首个响应写出即
/// 终止会话；任务 worker 在响应返回后才执行）。因此任务进度走
/// `task_output` 轮询；`should_emit` 按 0 记并标 `progress_channel: "poll_only"`。
///
/// 执行器终态落库时写入（见 `src/executor.rs` 终态 result 组装处）。
pub fn sse_metrics_poll_only() -> serde_json::Value {
    serde_json::json!({
        "should_emit": 0,
        "sent": 0,
        "throttled_dropped": 0,
        "notify_failed": 0,
        "progress_channel": "poll_only",
    })
}

/// 工具错误的对外载体（isError=true + errorCode 结构化文本）。
fn tool_error(code: &str, message: &str) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(
        serde_json::json!({ "errorCode": code, "message": message }).to_string(),
    )])
}

/// 成功结果的 JSON 载体。
fn tool_json(value: serde_json::Value) -> CallToolResult {
    match ContentBlock::json(value) {
        Ok(block) => CallToolResult::success(vec![block]),
        Err(e) => CallToolResult::error(vec![ContentBlock::text(e.to_string())]),
    }
}

/// 任务状态行 → API JSON（契约 §8：对外 done ↔ completed；finished 布尔）。
///
/// `owner_credential_expired`（M4，契约 §5 宽限期双轨）：exp 已过期但任务
/// 未终态且仍在 job_ttl 宽限期内时置 true，随响应 data 返回给控制端。
fn task_api_json_with(
    row: &crate::db::TaskRow,
    owner_credential_expired: bool,
) -> serde_json::Value {
    let mut value = serde_json::json!({
        "taskId": row.task_id,
        "status": row.status.api_status(),
        "kind": row.kind,
        "finished": row.finished(),
        "createdAt": row.created_at,
        "startedAt": row.started_at,
        "finishedAt": row.finished_at,
        "exitCode": row.exit_code,
        "error": row.error,
        "interruptedReason": row.interrupted_reason,
    });
    if owner_credential_expired {
        value["ownerCredentialExpired"] = serde_json::Value::Bool(true);
    }
    if let Some(result) = row.result_json.as_deref()
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(result)
    {
        value["result"] = parsed;
    }
    value
}

// ---------------------------------------------------------------------------
// 工具参数结构体（#[tool] 宏 + Parameters<T> 需要 JsonSchema）
// ---------------------------------------------------------------------------

/// fs_read 参数（契约 §7）。
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FsReadArgs {
    /// 文件路径（工作区内）。
    pub path: String,
    /// 最大读取字节数（默认 8MiB；超出截断）。
    #[serde(default)]
    pub max_bytes: Option<u64>,
    /// 起始偏移（默认 0）。
    #[serde(default)]
    pub offset: Option<u64>,
}

/// fs_write 参数。
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FsWriteArgs {
    /// 目标路径（工作区内）。
    pub path: String,
    /// 文本内容（与 content_b64 二选一）。
    #[serde(default)]
    pub content: Option<String>,
    /// base64 内容（二进制写入；与 content 二选一）。
    #[serde(default)]
    pub content_b64: Option<String>,
    /// 写入模式：overwrite（默认）/ append。
    #[serde(default)]
    pub mode: Option<String>,
}

/// fs_list 参数。
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FsListArgs {
    /// 目录路径（工作区内）。
    pub path: String,
    /// 递归深度（默认 1，上限 8）。
    #[serde(default)]
    pub depth: Option<u32>,
    /// 简单 glob 过滤（`*` 通配；缺省不过滤）。
    #[serde(default)]
    pub pattern: Option<String>,
}

/// shell_exec 参数（契约 §7）。
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShellExecArgs {
    /// 命令字符串（**仅做词法拆分，绝不经 shell 解释**；元字符是普通字面字符）。
    #[serde(default)]
    pub cmd: Option<String>,
    /// argv 数组（**优先**；提供时忽略 cmd）。
    #[serde(default)]
    pub argv: Option<Vec<String>>,
    /// 工作目录（工作区内；越界 403）。
    #[serde(default)]
    pub cwd: Option<String>,
    /// 执行超时毫秒（默认 30 分钟），同步最多等待 30 秒，此后返回 taskId。
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// 幂等键（同 idem_key 重复提交返回同一任务）。
    #[serde(default)]
    pub idem_key: Option<String>,
}

/// tasks_submit 参数（异步任务提交）。
#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksSubmitArgs {
    /// argv 数组（禁 shell 字符串；元字符只是普通字面字符）。
    pub argv: Vec<String>,
    /// 工作目录（工作区内）。
    #[serde(default)]
    pub cwd: Option<String>,
    /// 超时毫秒（默认 30min）。
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// 幂等键（契约 §8：重复提交返回既有 taskId）。
    #[serde(default)]
    pub idem_key: Option<String>,
}

/// tasks_get 参数。
#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksGetArgs {
    /// 任务 ID。
    pub task_id: String,
}

/// tasks_list 参数。
#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksListArgs {
    /// 返回条数（默认 20，上限 100）。
    #[serde(default)]
    pub limit: Option<i64>,
    /// 游标：只返回 created_at 小于该值的任务（cursor 分页）。
    #[serde(default)]
    pub before: Option<i64>,
    #[serde(default)]
    pub cursor: Option<String>,
}

/// tasks_cancel 参数。
#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksCancelArgs {
    /// 任务 ID。
    pub task_id: String,
}

/// audit_query 参数（契约 §13：cursor 分页，永不 COUNT）。
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuditQueryArgs {
    /// 返回条数（默认 50）。
    #[serde(default)]
    pub limit: Option<i64>,
    /// 游标：只返回 event_id 小于该值的记录。
    #[serde(default)]
    pub before_id: Option<i64>,
}

// ---------------------------------------------------------------------------
// 工具实现
// ---------------------------------------------------------------------------

#[tool_router]
impl LanHandsServer {
    /// 返回本机系统信息：os / arch / hostname / uptime_s。
    #[tool(description = "返回本机系统信息：操作系统、架构、主机名与开机时长（秒）")]
    fn sysinfo(&self, context: RequestContext<RoleServer>) -> CallToolResult {
        let caller = extract_auth(&context).map(|a| a.key_id);
        match collect_sysinfo(&self.device_name) {
            Ok(info) => {
                let mut value = serde_json::to_value(&info).unwrap_or_default();
                if let Some(key_id) = caller {
                    value["key_id"] = serde_json::Value::String(key_id);
                }
                match ContentBlock::json(value) {
                    Ok(block) => CallToolResult::success(vec![block]),
                    Err(e) => CallToolResult::error(vec![ContentBlock::text(e.to_string())]),
                }
            }
            Err(e) => {
                CallToolResult::error(vec![ContentBlock::text(format!("sysinfo 采集失败: {e}"))])
            }
        }
    }

    /// 读取文件（契约 §7：fs.read；≤8MiB 截断、二进制 base64）。
    #[tool(description = "读取工作区内文件：超 8MiB 截断；含 null 字节按 base64 返回；返回 sha256")]
    async fn fs_read(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<FsReadArgs>,
    ) -> CallToolResult {
        let Some(auth) = extract_auth(&context) else {
            return tool_error("bad_request", "缺少鉴权上下文");
        };
        // 执行器层第二道路径断言（防御鉴权层遗漏；fail-closed）
        self.file_work(move || {
            match fsops::read_scoped(
                &args.path,
                args.max_bytes,
                args.offset,
                &auth.ws,
                auth.ws_all,
            ) {
                Ok(res) => tool_json(serde_json::to_value(res).unwrap_or_default()),
                Err(err) => tool_error(err.error_code(), &err.to_string()),
            }
        })
        .await
    }

    /// 写入文件（契约 §7：fs.write；≤32MiB，超出 403 size_exceeded）。
    #[tool(
        description = "写入工作区内文件：overwrite/append；超 32MiB 拒绝；返回 bytes_written 与 sha256"
    )]
    async fn fs_write(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<FsWriteArgs>,
    ) -> CallToolResult {
        let Some(auth) = extract_auth(&context) else {
            return tool_error("bad_request", "缺少鉴权上下文");
        };
        let mode = match args.mode.as_deref() {
            None | Some("overwrite") => WriteMode::Overwrite,
            Some("append") => WriteMode::Append,
            Some(other) => {
                return tool_error(
                    "bad_request",
                    &format!("非法 mode: {other}（合法值 overwrite/append）"),
                );
            }
        };
        self.file_work(move || {
            let params = FsWriteParams {
                path: &args.path,
                content: args.content.as_deref(),
                content_b64: args.content_b64.as_deref(),
                mode,
            };
            match fsops::write_scoped(&params, &auth.ws, auth.ws_all) {
                Ok(res) => tool_json(serde_json::to_value(res).unwrap_or_default()),
                Err(err) => tool_error(err.error_code(), &err.to_string()),
            }
        })
        .await
    }

    /// 列目录（契约 §7：fs.read；depth/pattern 可选）。
    #[tool(description = "列出工作区内目录条目：name/is_dir/size；支持递归深度与 glob 过滤")]
    async fn fs_list(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<FsListArgs>,
    ) -> CallToolResult {
        let Some(auth) = extract_auth(&context) else {
            return tool_error("bad_request", "缺少鉴权上下文");
        };
        self.file_work(move || {
            match fsops::list_scoped(
                &args.path,
                args.depth,
                args.pattern.as_deref(),
                &auth.ws,
                auth.ws_all,
            ) {
                Ok(entries) => tool_json(serde_json::json!({
                    "path": args.path,
                    "count": entries.len(),
                    "entries": entries,
                })),
                Err(err) => tool_error(err.error_code(), &err.to_string()),
            }
        })
        .await
    }

    /// 执行命令（契约 §7：shell scope；同步 ≤30s，超时转任务）。
    ///
    /// **防注入**：`cmd` 字符串只经 [`split_command_words`] 词法拆分
    /// （引号保词、元字符不解释），`argv` 数组优先；执行走
    /// `Command::new(argv[0]).args(...)`，**绝无 shell 参与**。
    #[tool(
        description = "执行命令：argv 优先或 cmd 词法拆分（不经 shell）；同步 ≤30s，超时自动转任务返回 taskId"
    )]
    async fn shell_exec(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<ShellExecArgs>,
    ) -> CallToolResult {
        let Some(auth) = extract_auth(&context) else {
            return tool_error("bad_request", "缺少鉴权上下文");
        };
        // argv 组装：argv 优先；否则 cmd 词法拆分
        let argv = match (args.argv, args.cmd) {
            (Some(argv), _) if !argv.is_empty() => argv,
            (_, Some(cmd)) => split_command_words(&cmd),
            _ => Vec::new(),
        };
        let mut req = ExecRequest {
            unrestricted: Some(auth.ws_all),
            argv,
            cwd: args.cwd.clone(),
            timeout_ms: args.timeout_ms,
            kind: TaskKind::Shell,
            quota: Some(crate::executor::CredentialQuota {
                jti: auth.jti.clone(),
                max_jobs: auth.max_jobs,
            }),
            idem_key: args.idem_key.clone(),
            progress_token: None,
        };
        // 三道闸（契约 §9；执行器层第二道）
        if let Err(deny) = self.runtime.prepare(&mut req, &auth.ws, auth.ws_all) {
            return gate_deny_result(&deny);
        }
        // 同步执行（≤30s；超时转任务语义）
        let outcome = self
            .runtime
            .run_sync(
                &req,
                &auth.key_id,
                &auth.owner_kid(),
                crate::executor::SYNC_SHELL_LIMIT_MS,
            )
            .await;
        match outcome {
            Ok(out) => tool_json(shell_outcome_json(&out)),
            Err(err) => submission_error(err),
        }
    }

    /// 提交异步任务（契约 §7 tasks/*；立即持久化返回 taskId，不等执行）。
    ///
    /// M4（契约 §15）：请求携带 `_meta.progressToken` 时把 token 持久化到
    /// 任务行 `tasks.progress_token`。进度通道说明：rmcp 3.16 无状态模式
    /// （`NeverSessionManager` + 协议 2026-07-28）下服务端**无法**向已提交的
    /// 任务回发 `notifications/progress`——无状态请求的 `Peer` 通道只在请求
    /// 处理期内有效（rmcp tower.rs `OneshotTransport`：响应发出即终止；
    /// 任务 worker 在请求返回后才执行）。因此进度以 `task_output` 轮询为准，
    /// token 仅持久化供控制端关联；`sse_metrics` 按 poll_only 记（见变更日志）。
    #[tool(
        description = "提交异步任务：argv 数组直执（禁 shell）；立即返回 taskId；同 idem_key 重复提交返回既有任务"
    )]
    async fn tasks_submit(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<TasksSubmitArgs>,
    ) -> CallToolResult {
        let Some(auth) = extract_auth(&context) else {
            return tool_error("bad_request", "缺少鉴权上下文");
        };
        // 契约 §15：请求级 `_meta.progressToken`（rmcp 已把 params._meta 移入
        // RequestContext::meta；CallToolRequestParams.meta 为同一来源的副本）
        let progress_token = request_progress_token(&context).or_else(|| {
            context
                .meta
                .get_progress_token()
                .map(stringify_progress_token)
        });
        let mut req = ExecRequest {
            unrestricted: Some(auth.ws_all),
            argv: args.argv.clone(),
            cwd: args.cwd.clone(),
            timeout_ms: args.timeout_ms,
            kind: TaskKind::Shell,
            quota: Some(crate::executor::CredentialQuota {
                jti: auth.jti.clone(),
                max_jobs: auth.max_jobs,
            }),
            idem_key: args.idem_key.clone(),
            progress_token,
        };
        // 三道闸
        if let Err(deny) = self.runtime.prepare(&mut req, &auth.ws, auth.ws_all) {
            return gate_deny_result(&deny);
        }
        match self
            .runtime
            .submit(&req, &auth.key_id, &auth.owner_kid())
            .await
        {
            Ok(receipt) => {
                let (task_id, status) = match &receipt {
                    crate::executor::SubmitReceipt::Created { task_id } => {
                        (task_id.clone(), "queued")
                    }
                    crate::executor::SubmitReceipt::IdempotentHit { task_id, status } => {
                        (task_id.clone(), status.as_str())
                    }
                };
                tool_json(serde_json::json!({
                    "taskId": task_id,
                    "status": status,
                    "idempotent": matches!(receipt, crate::executor::SubmitReceipt::IdempotentHit { .. }),
                }))
            }
            Err(err) => submission_error(err),
        }
    }

    /// 查询任务（契约 §8 六态；API 层 done ↔ completed 映射）。
    #[tool(
        description = "查询任务状态：六态（queued/running/completed/failed/cancelled/interrupted）+ finished 布尔 + 结果"
    )]
    async fn tasks_get(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<TasksGetArgs>,
    ) -> CallToolResult {
        let Some(auth) = extract_auth(&context) else {
            return tool_error("bad_request", "缺少鉴权上下文");
        };
        match self.db.get_task(&args.task_id).await {
            Ok(Some(row)) => {
                // 归属校验：只能查自己 key 的任务（防横向越权）
                if !auth.may_manage(&row) {
                    return tool_error("not_found", "任务不存在");
                }
                // M4 宽限期双轨（契约 §5）：鉴权层 grace=true 放行时，
                // 响应带 ownerCredentialExpired: true（任务收尾语义）
                tool_json(task_api_json_with(&row, auth.grace))
            }
            Ok(None) => tool_error("not_found", "任务不存在"),
            Err(err) => tool_error("internal", &format!("查询失败: {err}")),
        }
    }

    /// 列出本 key 的任务（cursor 分页，永不 COUNT，契约 §13 同族精神）。
    #[tool(
        description = "列出本凭证的任务：limit/cursor 分页（before 兼容旧时间戳）；按 created_at 倒序"
    )]
    async fn tasks_list(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<TasksListArgs>,
    ) -> CallToolResult {
        let Some(auth) = extract_auth(&context) else {
            return tool_error("bad_request", "缺少鉴权上下文");
        };
        let limit = args
            .limit
            .unwrap_or(TASK_LIST_DEFAULT_LIMIT)
            .clamp(1, TASK_LIST_MAX_LIMIT);
        use crate::db::TaskCursor;
        let cursor = match (args.cursor.as_deref(), args.before) {
            (Some(_), Some(_)) => {
                return tool_error("bad_request", "cursor 和 before 不能同时设置");
            }
            (Some(raw), None) => match TaskCursor::parse(raw) {
                Some(v) => Some(v),
                None => return tool_error("bad_request", "任务游标无效"),
            },
            (None, before) => before.map(TaskCursor::before),
        };
        match self
            .db
            .task_page(
                limit + 1,
                cursor.as_ref(),
                &[],
                std::slice::from_ref(&auth.key_id),
                Some(&auth.key_id),
                auth.grace.then_some(auth.jti.as_str()),
            )
            .await
        {
            Ok(mut rows) => {
                let next = TaskCursor::finish_page(&mut rows, limit);
                tool_json(serde_json::json!({
                    "tasks": rows.iter().map(|r| task_api_json_with(r, auth.grace)).collect::<Vec<_>>(),
                    "count": rows.len(),
                    "nextCursor":next,
                }))
            }
            Err(err) => tool_error("internal", &format!("查询失败: {err}")),
        }
    }

    /// 取消任务（契约 §8：queued 直接 cancelled；running 杀进程组）。
    #[tool(
        description = "取消任务：queued 立即取消；running 触发进程组终止（保留已产生输出）；已终态返回 already_terminal"
    )]
    async fn tasks_cancel(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<TasksCancelArgs>,
    ) -> CallToolResult {
        let Some(auth) = extract_auth(&context) else {
            return tool_error("bad_request", "缺少鉴权上下文");
        };
        // 归属校验
        match self.db.get_task(&args.task_id).await {
            Ok(Some(row)) if auth.may_manage(&row) => {}
            Ok(Some(_)) => return tool_error("not_found", "任务不存在"),
            Ok(None) => return tool_error("not_found", "任务不存在"),
            Err(err) => return tool_error("internal", &format!("查询失败: {err}")),
        }
        match self.runtime.cancel(&args.task_id).await {
            Ok(()) => {
                let mut out = serde_json::json!({
                    "taskId": args.task_id,
                    "cancelled": true,
                });
                // M4 宽限期双轨：grace 放行时标记
                if auth.grace {
                    out["ownerCredentialExpired"] = serde_json::Value::Bool(true);
                }
                tool_json(out)
            }
            Err(cancel_err) => tool_error(cancel_err.error_code(), "取消未完成"),
        }
    }

    /// 审计查询（契约 §7：audit.read；cursor 分页永不 COUNT）。
    #[tool(
        description = "查询审计事件：四要素（时间/来源 IP/操作/keyId）+ 结果 + 耗时；cursor 分页"
    )]
    async fn audit_query(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<AuditQueryArgs>,
    ) -> CallToolResult {
        let Some(auth) = extract_auth(&context) else {
            return tool_error("bad_request", "缺少鉴权上下文");
        };
        // scope 已由鉴权层断言（audit.read）；此处仅执行查询
        let limit = args
            .limit
            .unwrap_or(AUDIT_QUERY_DEFAULT_LIMIT)
            .clamp(1, 200);
        match self.db.query_audit(limit, args.before_id).await {
            Ok(rows) => tool_json(serde_json::json!({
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
                "callerKeyId": auth.key_id,
            })),
            Err(err) => tool_error("internal", &format!("查询失败: {err}")),
        }
    }
}

fn submission_error(err: crate::db::DbError) -> CallToolResult {
    match err {
        crate::db::DbError::IdempotencyConflict => {
            tool_error("bad_request", "幂等键已用于不同请求")
        }
        other => {
            tracing::error!(error=%other,"任务提交失败");
            tool_error("internal", "任务提交失败")
        }
    }
}

// 只提取审计需要的元数据，避免复制 stdout、文件内容及其他敏感数据。
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolSummary {
    task_id: Option<String>,
    error_code: Option<String>,
    exit_code: Option<i64>,
    error: Option<serde::de::IgnoredAny>,
}

fn summarize_call(
    name: &str,
    result: &Result<CallToolResponse, ErrorData>,
) -> (AuditOutcome, Option<String>, Option<String>) {
    let Ok(response) = result else {
        return (AuditOutcome::Error, Some("rpc_error".into()), None);
    };
    let CallToolResponse::Complete(call) = response else {
        return (AuditOutcome::Ok, None, None);
    };
    let failed = call.is_error.unwrap_or(false);
    if !failed && !matches!(name, "shell_exec" | "tasks_submit") {
        return (AuditOutcome::Ok, None, None);
    }
    let summary: ToolSummary = match call.content.first() {
        Some(ContentBlock::Text(t)) => serde_json::from_str(&t.text).unwrap_or_default(),
        _ => ToolSummary::default(),
    };
    let reason = if failed {
        Some(summary.error_code.unwrap_or_else(|| "tool_error".into()))
    } else if name == "shell_exec"
        && (summary.error.is_some() || summary.exit_code.is_some_and(|code| code != 0))
    {
        Some("command_failed".to_string())
    } else {
        None
    };
    let outcome = match reason.as_deref() {
        None => AuditOutcome::Ok,
        Some(
            "binary_not_allowed"
            | "destructive_blocked"
            | "interpreter_denied"
            | "path_outside_workspace"
            | "header_mismatch"
            | "size_exceeded",
        ) => AuditOutcome::Denied,
        Some(_) => AuditOutcome::Error,
    };
    (outcome, reason, summary.task_id)
}

impl AuthContext {
    // 生命周期内按控制端归属，过期后的收尾权限只及于此凭证已受理的任务。
    fn may_manage(&self, row: &crate::db::TaskRow) -> bool {
        if row.key_id != self.key_id || row.owner_kid != self.key_id {
            return false;
        }
        !self.grace
            || serde_json::from_str::<serde_json::Value>(&row.payload_json)
                .is_ok_and(|p| p.pointer("/quota/jti").and_then(|v| v.as_str()) == Some(&self.jti))
    }
    /// owner_kid 归因（B 模型：凭证 ownerKid；M2 契约 §5 字段 owner_kid）。
    ///
    /// 当前凭证的 owner_kid 即 kid 自身（单密钥模型）；M4 引入代理签发时
    /// 此处改为解析 payload.owner_kid。
    #[must_use]
    pub fn owner_kid(&self) -> String {
        self.key_id.clone()
    }
}

/// 第二道路径断言（执行器层；鉴权层已做一次，这里防御遗漏）。
impl LanHandsServer {
    async fn file_work<F>(&self, work: F) -> CallToolResult
    where
        F: FnOnce() -> CallToolResult + Send + 'static,
    {
        let permit = self.runtime.file_permit().await;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .unwrap_or_else(|_| tool_error("internal", "文件操作失败"))
    }
}

fn gate_deny_result(deny: &GateDeny) -> CallToolResult {
    tool_error(deny.error_code(), deny.message())
}

/// 同步执行结果 → API JSON（任务书 C 节：stdout/stderr/exit_code/truncated）。
fn shell_outcome_json(out: &SyncOutcome) -> serde_json::Value {
    serde_json::json!({
        "taskId": out.task_id,
        "stdout": out.stdout,
        "stderr": out.stderr,
        "exitCode": out.exit_code,
        "truncated": out.truncated,
        "convertedToTask": out.converted_to_task,
        "error": out.error,
    })
}

/// sysinfo 工具返回的 JSON 结构（M1 验收：必含 os / arch）。
#[derive(serde::Serialize)]
struct SysInfo {
    os: &'static str,
    arch: &'static str,
    hostname: String,
    device_name: String,
    uptime_s: u64,
}

fn collect_sysinfo(device_name: &str) -> Result<SysInfo, String> {
    Ok(SysInfo {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        hostname: hostname()?,
        device_name: device_name.to_string(),
        uptime_s: uptime::uptime_seconds(),
    })
}

impl ServerHandler for LanHandsServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(
                Implementation::new("lanctld", env!("CARGO_PKG_VERSION"))
                    .with_title("LanHands daemon"),
            )
            .with_instructions(
                "LanHands 局域网节点：fs/shell/sysinfo/tasks/audit 工具（契约 §7）。",
            )
    }

    fn supported_protocol_versions(&self) -> std::borrow::Cow<'static, [ProtocolVersion]> {
        // 只宣告 2026-07-28：该版本按 SEP-2567 永远走无状态路径（契约 §1：
        // 无状态模式，无 Session-Id）。
        std::borrow::Cow::Borrowed(&[ProtocolVersion::V_2026_07_28])
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.tool_router.list_all()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let Some(auth) = extract_auth(&context) else {
            return Ok(tool_error("bad_request", "缺少鉴权上下文").into());
        };
        let started = Instant::now();
        let name = request.name.to_string();
        let requested_id = request
            .arguments
            .as_ref()
            .and_then(|a| a.get("task_id"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let result = if auth.tool.as_deref() != Some(name.as_str())
            || !crate::scope::scope_for_tool(&name)
                .is_some_and(|s| auth.scopes.iter().any(|g| g == s))
            || (auth.grace && !matches!(name.as_str(), "tasks_get" | "tasks_list" | "tasks_cancel"))
        {
            Ok(tool_error("header_mismatch", "工具与授权上下文不匹配").into())
        } else {
            self.tool_router
                .call(ToolCallContext::new(self, request, context))
                .await
        };
        let elapsed = started.elapsed().as_millis() as i64;
        let (outcome, reason, task_id) = summarize_call(&name, &result);
        let detail =
            serde_json::json!({"jti":auth.jti,"grace":auth.grace,"phase":"exec"}).to_string();
        let target = task_id
            .as_ref()
            .or(requested_id.as_ref())
            .or(auth.paths.first());
        let mut record = AuditRecord::new(&auth.src_ip, &name, outcome)
            .with_key_id(&auth.key_id)
            .with_duration_ms(elapsed)
            .with_detail(&detail);
        if let Some(id) = target {
            record = record.with_target(id);
        }
        if let Some(code) = &reason {
            record = record.with_deny_reason(code);
        }
        if let Err(e) = self.db.record_audit(&record).await {
            tracing::error!(error=%e,op=%name,"工具审计未持久化");
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_registered_tools_have_permissions() {
        let tools = LanHandsServer::tool_router().list_all();
        assert!(!tools.is_empty());
        for tool in tools {
            assert!(
                crate::scope::scope_for_tool(&tool.name).is_some(),
                "{}",
                tool.name
            );
        }
    }

    #[test]
    fn sysinfo_contains_os_arch_hostname() {
        let info = collect_sysinfo("unit-test-node").expect("采集应成功");
        assert!(!info.os.is_empty());
        assert!(!info.arch.is_empty());
        assert!(!info.hostname.is_empty());
        assert_eq!(info.device_name, "unit-test-node");
    }

    #[test]
    fn tool_registration_via_router_static_check() {
        // router 注册表是运行期产物；端到端断言在 tests/mcp_integration.rs
        // （tools/list 应列出全部 M3 工具）。此处仅保证模块编译与拆分逻辑。
        assert!(!split_command_words("pwd").is_empty());
    }

    #[test]
    fn shell_cmd_splitting_is_injection_safe() {
        // 元字符不进 shell：拆分后 `;` 只是普通字面字符的一部分
        let words = split_command_words("ls; rm -rf /");
        assert_eq!(words, vec!["ls;", "rm", "-rf", "/"]);
        // 命令注入经典样例：`echo hi; cat /etc/shadow` 拆词后不会执行 cat
        let words = split_command_words("echo hi; cat /etc/shadow");
        assert_eq!(words[0], "echo");
        assert!(words.contains(&"hi;".to_string()));
    }

    #[test]
    fn task_api_maps_done_to_completed() {
        // 契约 §8：对外 done ↔ completed
        use crate::db::TaskState;
        assert_eq!(TaskState::Done.api_status(), "completed");
        assert_eq!(TaskState::Running.api_status(), "running");
        assert_eq!(TaskState::Interrupted.api_status(), "interrupted");
    }
}
