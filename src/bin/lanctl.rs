//! lanctl：LanHands 控制端 CLI（M4 完整版）。
//!
//! 子命令（契约 CONTRACT.md §5/§11/§12.1/§13 + 任务书 C4 节）：
//! - `init`：生成密钥对入账本（keys.sqlite，私钥 AES-GCM 加密）+ 登记本机主机；
//! - `keygen --alias`：生成 Ed25519 密钥对入账本（打印 kid/公钥，私钥不入 stdout）；
//! - `issue --host --scopes --ws --hours [--ws-all]`：签凭证落账本 + 打印令牌；
//! - `pair-code --key --scopes --ws [--ws-all] [--ttl]`：生成 5 分钟配对码；
//! - `list`：列 credentials（剩余有效期）；
//! - `revoke --jti | --all [--target-host --target-admin-token]`：本地标记 +
//!   可选推送被控端 POST /admin/credentials/revoke；
//! - `audit --host --token`：调被控端 /admin/audit 打表格；
//! - `emergency-revoke-all --host --token [--scope except_local] [--dry-run] [--yes]`：
//!   紧急全量吊销（交互确认 REVOKE，非交互需 --yes）；
//! - `probe`：探测 version/uptime/schema_version；
//! - `list-scopes` / `task-status`（M2/M3 保留）。
//!
//! CLI 规范（任务书 C4）：
//! - 等宽表格输出；✓/✗ 双编码（Unicode + ASCII 备选）；
//! - 错误打 stderr：`error: <code> — <message>`；
//! - `--json` 全局开关（机器可读输出）；
//! - 退出码：0 成功 / 1 通用错误 / 2 参数错误 / 3 连接失败 / 4 被拒（4xx）。

use std::io::IsTerminal as _;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use lanhands::clock::DynClock;
use lanhands::credential::{
    self, IssueParams, hours_to_seconds, kid_from_public_key, pair_code_hash,
    seconds_to_hours_label, signing_key_from_b64, verifying_key_to_b64,
};
use lanhands::keyvault::KeyLedger;
use lanhands::scope::SCOPES;

/// 退出码（任务书 C4 节）。
mod exit_code {
    /// 成功。
    pub const OK: i32 = 0;
    /// 通用错误。
    pub const GENERAL: i32 = 1;
    /// 参数错误。
    pub const USAGE: i32 = 2;
    /// 连接失败。
    pub const CONNECT: i32 = 3;
    /// 被拒（4xx）。
    pub const DENIED: i32 = 4;
}

#[derive(Parser)]
#[command(name = "lanctl", version, about = "LanHands 控制端 CLI")]
struct Cli {
    /// 输出 JSON（机器可读；默认人类可读表格）
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// 初始化本机：生成密钥对入账本（keys.sqlite）+ 登记本机主机
    Init {
        /// 本机别名（登记 hosts 表用）
        #[arg(long, default_value = "local")]
        alias: String,
    },
    /// 生成 Ed25519 密钥对入账本（私钥 AES-GCM 加密存储，不打印明文）
    Keygen {
        /// 可选别名（仅展示用；kid 由公钥派生）
        #[arg(long)]
        alias: Option<String>,
    },
    /// 签发凭证令牌（Bearer；落账本 + 打印令牌）
    Issue {
        /// 目标主机标识（用于本地登记，吊销时需另行指定管理地址）
        #[arg(long)]
        host: String,
        /// 签名私钥（base64url；缺省用账本默认密钥）
        #[arg(long)]
        key: Option<String>,
        /// kid（缺省用私钥对应公钥派生的 kid）
        #[arg(long)]
        kid: Option<String>,
        /// 访问权限（至少一项，逗号分隔，取值见 list-scopes，不能包含 pair）
        #[arg(long, value_delimiter = ',')]
        scopes: Vec<String>,
        /// 工作区绝对路径（逗号分隔；与 --ws-all 互斥）
        #[arg(long, value_delimiter = ',')]
        ws: Vec<String>,
        /// 授权全部工作区
        #[arg(long)]
        ws_all: bool,
        /// 有效期（小时，最多两位小数；上限 2160h=90 天，下限 0.01h=36s）
        #[arg(long, default_value_t = 1.0)]
        hours: f64,
        /// 最大并发任务数（M3 生效）
        #[arg(long, default_value_t = 1)]
        max_jobs: u32,
        /// 任务收尾 TTL 秒（契约 §5 默认 3600）
        #[arg(long, default_value_t = 3600)]
        job_ttl: i64,
    },
    /// 生成最长 5 分钟有效的一次性配对码（含控制端公钥）
    PairCode {
        /// 签名私钥（base64url；缺省用账本默认密钥）
        #[arg(long)]
        key: Option<String>,
        /// kid（缺省由公钥派生）
        #[arg(long)]
        kid: Option<String>,
        /// 申请的权限上限（逗号分隔，未指定时确认页默认 sysinfo）
        #[arg(long, value_delimiter = ',')]
        scopes: Vec<String>,
        /// 工作区绝对路径（逗号分隔）
        #[arg(long, value_delimiter = ',')]
        ws: Vec<String>,
        /// 授权全部工作区
        #[arg(long)]
        ws_all: bool,
        /// 配对码有效期（1 到 300 秒）
        #[arg(long, default_value_t = 300)]
        ttl: i64,
    },
    /// 列出凭证账本（credentials：剩余有效期/状态）
    List {
        /// 只显示指定 key_id 的凭证
        #[arg(long)]
        key: Option<String>,
    },
    /// 吊销凭证（本地标记；可选推送被控端）
    Revoke {
        /// 要吊销的凭证 jti
        #[arg(long, conflicts_with = "all")]
        jti: Option<String>,
        /// 吊销全部 active 凭证（本地）
        #[arg(long, conflicts_with = "jti")]
        all: bool,
        /// 推送目标主机（被控端；仅回环地址或本地管理隧道）
        #[arg(long, requires = "target_admin_token", conflicts_with = "all")]
        target_host: Option<String>,
        /// 目标管理端口或本机转发端口
        #[arg(long, default_value_t = 8766)]
        target_port: u16,
        /// 登录被控端管理页后取得的 Bearer 会话令牌
        #[arg(long, requires = "target_host", conflicts_with = "all")]
        target_admin_token: Option<String>,
    },
    /// 查询被控端审计（/admin/audit 表格输出）
    Audit {
        /// 被控端主机
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// 被控端管理端口
        #[arg(long, default_value_t = 8766)]
        port: u16,
        /// 被控端管理令牌（Bearer 会话）
        #[arg(long)]
        token: String,
        /// 每页条数（≤200）
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// 紧急全量吊销（契约 §11：CLI-only；--dry-run 预览、单事务原子、
    /// --scope except_local 默认防自伤、需手打确认短语 REVOKE）
    EmergencyRevokeAll {
        /// 被控端主机
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// 被控端管理端口
        #[arg(long, default_value_t = 8766)]
        port: u16,
        /// 被控端管理令牌（Bearer 会话）
        #[arg(long)]
        token: String,
        /// 范围：except_local（默认，防自伤）/ all
        #[arg(long, default_value = "except_local")]
        scope: String,
        /// 预览（不落库）
        #[arg(long)]
        dry_run: bool,
        /// 跳过 REVOKE 确认，非交互终端必须显式指定此参数
        #[arg(long)]
        yes: bool,
    },
    /// 探测目标机器（version/uptime/schema_version）
    Probe {
        /// 目标主机（IP 或主机名），默认 127.0.0.1
        #[arg(default_value = "127.0.0.1")]
        host: String,
        /// 数据面端口（契约默认 8765）
        #[arg(long, default_value_t = 8765)]
        port: u16,
        /// 管理面端口（契约默认 8766）
        #[arg(long, default_value_t = 8766)]
        admin_port: u16,
    },
    /// 列出合法 scope 集合（契约 §4 封闭集合）
    ListScopes,
    /// 安装开机自启服务（M6：macOS LaunchAgent / Linux systemd user / Windows 计划任务）
    InstallService {
        /// 覆盖可执行文件路径（默认取当前 lanctld 同级可执行文件；跨目录安装时用）
        #[arg(long)]
        exec: Option<String>,
        /// 覆盖配置目录（默认 ~/.lanlink）
        #[arg(long)]
        home: Option<String>,
    },
    /// 卸载开机自启服务（移除配置文件并注销 launchd 服务）
    UninstallService {
        /// 覆盖可执行文件路径（默认当前平台约定路径）
        #[arg(long)]
        exec: Option<String>,
        /// 覆盖配置目录（默认 ~/.lanlink）
        #[arg(long)]
        home: Option<String>,
    },
    /// 查询任务状态（M3：走 MCP tasks_get 工具，需数据面令牌）
    TaskStatus {
        /// 任务 ID（tasks_submit 返回的 taskId）。
        task_id: String,
        /// 目标主机（IP 或主机名），默认 127.0.0.1。
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// 数据面端口（契约默认 8765）。
        #[arg(long, default_value_t = 8765)]
        port: u16,
        /// Bearer 令牌（需 tasks scope；缺失时报错提示用 lanctl issue 签发）。
        #[arg(long)]
        token: String,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match run(cli).await {
        Ok(()) => exit_code::OK,
        Err(err) => {
            // 错误打 stderr：error: <code> — <message>
            eprintln!("error: {} — {err:#}", error_code_of(&err));
            exit_code_for(&err)
        }
    };
    std::process::exit(code);
}

/// 从 anyhow 错误提取 errorCode（契约 §10 闭集成员优先；无则 general）。
fn error_code_of(err: &anyhow::Error) -> &'static str {
    for c in err.chain() {
        let s = c.to_string();
        for code in [
            "unknown_key",
            "bad_signature",
            "revoked",
            "expired",
            "password_changed",
            "not_found",
            "unknown_kid",
            "bad_request",
            "header_mismatch",
            "job_grace_expired",
            "already_terminal",
            "busy",
            "locked_out",
            "rate_limited",
            "origin_denied",
            "internal",
        ] {
            if s.contains(code) {
                return code;
            }
        }
    }
    "general"
}

/// 错误 → 退出码（任务书 C4：0/1/2/3/4）。
fn exit_code_for(err: &anyhow::Error) -> i32 {
    let code = error_code_of(err);
    match code {
        // 参数/用法类 → 2
        "bad_request" | "header_mismatch" | "usage" => exit_code::USAGE,
        // 连接类 → 3
        _ if err.chain().any(|c| c.to_string().contains("连接")) => exit_code::CONNECT,
        // 被拒类（4xx 语义）→ 4
        "revoked" | "expired" | "unknown_key" | "bad_signature" | "password_changed"
        | "locked_out" | "rate_limited" | "origin_denied" | "not_found" | "unknown_kid"
        | "already_terminal" | "busy" | "job_grace_expired" => exit_code::DENIED,
        _ => exit_code::GENERAL,
    }
}

async fn open_ledger() -> Result<KeyLedger> {
    KeyLedger::open_default().await.context("账本打开失败")
}

/// 配对和签发共用同一路径，显式 kid 必须匹配真正用于签名的密钥。
async fn select_key(
    ledger: &KeyLedger,
    private: Option<&str>,
    kid: Option<&str>,
) -> Result<(String, ed25519_dalek::SigningKey)> {
    let key = if let Some(b64) = private {
        signing_key_from_b64(b64).context("私钥 base64url 解析失败")?
    } else {
        let id = match kid {
            Some(id) => id.to_string(),
            None => {
                ledger
                    .list_key_pairs()
                    .await?
                    .into_iter()
                    .next()
                    .context("账本无密钥，请先 lanctl init 或 keygen")?
                    .key_id
            }
        };
        let bytes: [u8; 32] = ledger
            .decrypt_private_key(&id)
            .await?
            .try_into()
            .map_err(|_| anyhow::anyhow!("账本私钥长度非法"))?;
        let key = ed25519_dalek::SigningKey::from_bytes(&bytes);
        if kid_from_public_key(&key.verifying_key()) != id {
            bail!("账本中的密钥与 kid 不匹配");
        }
        key
    };
    let derived = kid_from_public_key(&key.verifying_key());
    if kid.is_some_and(|id| id != derived) {
        bail!("bad_request: --kid 与签名密钥不匹配");
    }
    Ok((derived, key))
}

/// 人类可读/JSON 双模式输出。
fn emit(json: bool, value: &serde_json::Value) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
        );
    } else {
        println!("{}", humanize(value));
    }
}

/// 简单 JSON → 人类可读文本（键值对/数组缩进）。
fn humanize(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut out = String::new();
            for (k, v) in map {
                out.push_str(&format!("{k}: {}\n", humanize_inline(v)));
            }
            out
        }
        other => humanize_inline(other),
    }
}

/// 内联值渲染（数组展开为多行缩进）。
fn humanize_inline(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Array(items) if !items.is_empty() => {
            let mut out = String::new();
            for item in items {
                out.push_str(&format!("  - {}\n", humanize_inline(item)));
            }
            out.trim_end().to_string()
        }
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// ✓/✗ 双编码标记（任务书 C4：Unicode ✓/✗ + ASCII [OK]/[X] 备选）。
fn mark(ok: bool) -> &'static str {
    if ok { "✓" } else { "✗" }
}

/// 等宽表格行（列宽自适应）。
fn table_row(cells: &[&str]) -> String {
    cells
        .iter()
        .map(|c| format!("{c:<20}"))
        .collect::<Vec<_>>()
        .join("│")
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        None => {
            println!("lanctl {}", env!("CARGO_PKG_VERSION"));
            println!(
                "可用子命令: init / keygen / issue / pair-code / list / revoke / audit / emergency-revoke-all / probe / list-scopes / task-status / install-service / uninstall-service"
            );
            Ok(())
        }
        Some(Command::Init { alias }) => cmd_init(cli.json, &alias).await,
        Some(Command::Keygen { alias }) => cmd_keygen(cli.json, alias.as_deref()).await,
        Some(Command::Issue {
            host,
            key,
            kid,
            scopes,
            ws,
            ws_all,
            hours,
            max_jobs,
            job_ttl,
        }) => {
            cmd_issue(
                cli.json,
                &host,
                key.as_deref(),
                kid.as_deref(),
                &scopes,
                &ws,
                ws_all,
                hours,
                max_jobs,
                job_ttl,
            )
            .await
        }
        Some(Command::PairCode {
            key,
            kid,
            scopes,
            ws,
            ws_all,
            ttl,
        }) => {
            cmd_pair_code(
                cli.json,
                key.as_deref(),
                kid.as_deref(),
                &scopes,
                &ws,
                ws_all,
                ttl,
            )
            .await
        }
        Some(Command::List { key }) => cmd_list(cli.json, key.as_deref()).await,
        Some(Command::Revoke {
            jti,
            all,
            target_host,
            target_port,
            target_admin_token,
        }) => {
            cmd_revoke(
                cli.json,
                jti.as_deref(),
                all,
                target_host.as_deref(),
                target_port,
                target_admin_token.as_deref(),
            )
            .await
        }
        Some(Command::Audit {
            host,
            port,
            token,
            limit,
        }) => cmd_audit(cli.json, &host, port, &token, limit).await,
        Some(Command::EmergencyRevokeAll {
            host,
            port,
            token,
            scope,
            dry_run,
            yes,
        }) => cmd_emergency_revoke_all(cli.json, &host, port, &token, &scope, dry_run, yes).await,
        Some(Command::Probe {
            host,
            port,
            admin_port,
        }) => cmd_probe(cli.json, &host, port, admin_port).await,
        Some(Command::ListScopes) => cmd_list_scopes(cli.json),
        Some(Command::InstallService { exec, home }) => {
            cmd_install_service(cli.json, exec.as_deref(), home.as_deref())
        }
        Some(Command::UninstallService { exec, home }) => {
            cmd_uninstall_service(cli.json, exec.as_deref(), home.as_deref())
        }
        Some(Command::TaskStatus {
            task_id,
            host,
            port,
            token,
        }) => cmd_task_status(&task_id, &host, port, &token).await,
    }
}

/// init：生成密钥对入账本 + 登记本机主机。
async fn cmd_init(json: bool, alias: &str) -> Result<()> {
    let ledger = open_ledger().await?;
    let key = lanhands::rng::generate_signing_key();
    let kid = kid_from_public_key(&key.verifying_key());
    let pub_b64 = verifying_key_to_b64(&key.verifying_key());
    let now = DynClock::system().now_unix();
    // 私钥 seed 加密入库（绝不落明文）
    ledger
        .insert_key_pair(&kid, &pub_b64, key.to_bytes().as_slice(), now)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // 登记本机主机（IP 缺省回环；指纹 = 公钥 SHA-256 前 16 字节 hex）
    let fingerprint = lanhands::credential::pair_code_hash(&pub_b64);
    ledger
        .upsert_host(alias, "127.0.0.1", 8765, Some(&pub_b64), Some(&fingerprint))
        .await?;
    if json {
        emit(
            true,
            &serde_json::json!({
                "kid": kid,
                "public_key": pub_b64,
                "alias": alias,
                "kek_source": format!("{:?}", ledger.kek().source()),
            }),
        );
    } else {
        println!("{} 初始化完成", mark(true));
        println!("kid: {kid}");
        println!("公钥(base64url): {pub_b64}");
        println!("KEK 存储: {:?}", ledger.kek().source());
        println!("（私钥已 AES-GCM 加密入 keys.sqlite，不打印明文）");
    }
    Ok(())
}

/// keygen：生成密钥对入账本。
async fn cmd_keygen(json: bool, alias: Option<&str>) -> Result<()> {
    let ledger = open_ledger().await?;
    let key = lanhands::rng::generate_signing_key();
    let kid = kid_from_public_key(&key.verifying_key());
    let pub_b64 = verifying_key_to_b64(&key.verifying_key());
    let now = DynClock::system().now_unix();
    ledger
        .insert_key_pair(&kid, &pub_b64, key.to_bytes().as_slice(), now)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(a) = alias {
        // 别名登记到 hosts（展示用）
        ledger
            .upsert_host(a, "127.0.0.1", 8765, Some(&pub_b64), None)
            .await?;
    }
    if json {
        emit(
            true,
            &serde_json::json!({ "kid": kid, "public_key": pub_b64 }),
        );
    } else {
        println!("{} 密钥对已入账本（私钥加密存储）", mark(true));
        if let Some(a) = alias {
            println!("alias: {a}");
        }
        println!("kid: {kid}");
        println!("public_key(base64url): {pub_b64}");
    }
    Ok(())
}

/// issue：签发凭证（落账本 + 打印令牌）。
#[allow(clippy::too_many_arguments)]
async fn cmd_issue(
    json: bool,
    host: &str,
    key_b64: Option<&str>,
    kid: Option<&str>,
    scopes: &[String],
    ws: &[String],
    ws_all: bool,
    hours: f64,
    max_jobs: u32,
    job_ttl: i64,
) -> Result<()> {
    // scope 合法性预检（契约 §4 封闭集合）
    lanhands::scope::validate_all(scopes).map_err(|e| anyhow::anyhow!("非法 scope: {e}"))?;
    if ws_all && !ws.is_empty() {
        bail!("--ws-all 与具体 --ws 路径互斥（契约 §6）");
    }
    let ledger = open_ledger().await?;
    // 密钥解析：显式 --key 优先，否则账本默认密钥
    let (kid_effective, sign_key) = select_key(&ledger, key_b64, kid).await?;
    let secs = hours_to_seconds(hours).context("有效期非法")?;
    let sub = format!("lanctl@{host}");
    // 先解码 jti（issue 内部生成；这里用 decode_unverified 拿 jti 落账本）
    let token = credential::issue(&IssueParams {
        signing_key: &sign_key,
        kid: &kid_effective,
        sub: sub.as_str(),
        scopes,
        ws,
        ws_all,
        hours,
        max_jobs,
        job_ttl,
        jti: None,
        clock: Some(DynClock::system()),
    })
    .context("签发凭证失败")?;
    let (_, payload) = credential::decode_unverified(&token).context("令牌解析失败")?;
    // 落账本（签发即计时）
    ledger
        .insert_credential(
            &payload.jti,
            &kid_effective,
            host,
            scopes,
            ws,
            ws_all,
            secs,
            payload.iat,
            payload.exp,
            &token,
        )
        .await
        .map_err(|e| anyhow::anyhow!("账本落库失败: {e}"))?;
    // 在控制端记录主机标识
    ledger.upsert_host(host, host, 8765, None, None).await?;
    if json {
        emit(
            true,
            &serde_json::json!({
                "token": token,
                "jti": payload.jti,
                "kid": kid_effective,
                "host": host,
                "expires_at": payload.exp,
                "ttl_seconds": secs,
            }),
        );
    } else {
        println!("# lanctl issue");
        println!("# host: {host}");
        println!("# kid: {kid_effective}");
        println!(
            "# scopes: {}",
            if scopes.is_empty() {
                "(空)".to_string()
            } else {
                scopes.join(", ")
            }
        );
        println!(
            "# workspace: {}",
            if ws_all {
                "(全部工作区)".to_string()
            } else if ws.is_empty() {
                "(无)".to_string()
            } else {
                ws.join(", ")
            }
        );
        println!(
            "# 有效期: {hours}h = {secs}s（{}）",
            seconds_to_hours_label(secs)
        );
        println!("# jti: {}", payload.jti);
        println!("# 用法: curl -H 'Authorization: Bearer <下面的令牌>' ...");
        println!("{token}");
    }
    Ok(())
}

/// pair-code：生成 5 分钟配对码。
async fn cmd_pair_code(
    json: bool,
    key_b64: Option<&str>,
    kid: Option<&str>,
    scopes: &[String],
    ws: &[String],
    ws_all: bool,
    ttl: i64,
) -> Result<()> {
    let ledger = open_ledger().await?;
    let (kid_effective, sign_key) = select_key(&ledger, key_b64, kid).await?;
    let clock = DynClock::system();
    let code = lanhands::pairing::make_pair_code(&lanhands::pairing::PairCodeParams {
        signing_key: &sign_key,
        kid: &kid_effective,
        public_key: &sign_key.verifying_key(),
        scopes,
        ws,
        ws_all,
        ttl_secs: ttl,
        clock: &clock,
    })
    .context("生成配对码失败")?;
    if json {
        emit(
            true,
            &serde_json::json!({
                "code": code,
                "kid": kid_effective,
                "scopes": scopes,
                "ttl_secs": ttl,
                "sha256": pair_code_hash(&code),
            }),
        );
    } else {
        println!("# lanctl pair-code（确认后失效）");
        println!("# kid: {kid_effective}");
        println!(
            "# 声明 scope: {}",
            if scopes.is_empty() {
                "(确认页默认 sysinfo)".to_string()
            } else {
                scopes.join(", ")
            }
        );
        println!("# 有效期: {}s", ttl);
        println!("# 在被控端管理面提交: POST /admin/pair/preview 与 /admin/pair/confirm");
        println!("# SHA-256(码) = {}", pair_code_hash(&code));
        println!("{code}");
    }
    Ok(())
}

/// list：列 credentials（剩余有效期）。
async fn cmd_list(json: bool, key_filter: Option<&str>) -> Result<()> {
    let ledger = open_ledger().await?;
    let creds = ledger.list_credentials(key_filter).await?;
    let now = DynClock::system().now_unix();
    if json {
        let items: Vec<serde_json::Value> = creds
            .iter()
            .map(|c| {
                serde_json::json!({
                    "jti": c.jti,
                    "key_id": c.key_id,
                    "host": c.host_alias,
                    "scopes": serde_json::from_str::<Vec<String>>(&c.scopes_json).unwrap_or_default(),
                    "ws": serde_json::from_str::<Vec<String>>(&c.ws_json).unwrap_or_default(),
                    "ws_all": c.ws_all,
                    "ttl_seconds": c.ttl_seconds,
                    "created_at": c.created_at,
                    "expires_at": c.expires_at,
                    "remaining_secs": (c.expires_at - now).max(0),
                    "status": c.status,
                    "pushedToTarget": c.pushed_to_target,
                })
            })
            .collect();
        emit(
            true,
            &serde_json::json!({ "credentials": items, "count": items.len() }),
        );
        return Ok(());
    }
    println!(
        "{}",
        table_row(&["JTI", "HOST", "KID", "STATUS", "REMAINING"])
    );
    for c in &creds {
        let remaining = c.expires_at.saturating_sub(now);
        let status_icon = match c.status.as_str() {
            "active" => mark(true),
            "revoked" => "✗",
            _ => "⏰",
        };
        println!(
            "{}",
            table_row(&[
                &c.jti[..c.jti.len().min(8)],
                &c.host_alias,
                &c.key_id[..c.key_id.len().min(8)],
                &format!("{status_icon} {}", c.status),
                &format!("{remaining}s"),
            ])
        );
    }
    println!("共 {} 条凭证", creds.len());
    Ok(())
}

/// 管理令牌只允许发送到回环服务或已建立的本地隧道。
fn admin_address(host: &str, port: u16) -> Result<std::net::SocketAddr> {
    let ip = match host {
        "localhost" => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        _ => host
            .parse::<std::net::IpAddr>()
            .context("bad_request: 管理端仅支持回环地址或本地管理隧道")?,
    };
    if !ip.is_loopback() || port == 0 {
        bail!("bad_request: 管理端仅支持有效的回环地址和端口");
    }
    Ok(std::net::SocketAddr::new(ip, port))
}

fn http_client(secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(secs))
        .build()
        .context("构建 HTTP 客户端失败")
}

fn data_address(host: &str, port: u16) -> Result<String> {
    if port == 0 || host.is_empty() {
        bail!("bad_request: 数据端地址无效");
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, port).to_string());
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("bad_request: 请提供主机名或 IP 地址");
    }
    Ok(format!("{host}:{port}"))
}

async fn cmd_revoke(
    json: bool,
    jti: Option<&str>,
    all: bool,
    target_host: Option<&str>,
    target_port: u16,
    target_admin_token: Option<&str>,
) -> Result<()> {
    let target = match (target_host, target_admin_token) {
        (Some(host), Some(token)) if !all && !token.trim().is_empty() => {
            Some((admin_address(host, target_port)?, token))
        }
        (None, None) => None,
        _ => bail!("bad_request: 仅单条吊销可同时指定目标和管理会话令牌"),
    };
    let ledger = open_ledger().await?;
    if all {
        let n = ledger.expire_all_credentials().await?;
        emit(
            json,
            &serde_json::json!({"localExpired":n,"pushed":false,"message":"仅更新本地账本，未通知被控端"}),
        );
        return Ok(());
    }
    let jti = jti.context("bad_request: 需要 --jti 或 --all")?;
    let kid = ledger.queue_revocation(jti).await?;
    let mut pushed = false;
    if let Some((address, token)) = target {
        let response = http_client(10)?
            .post(format!("http://{address}/admin/credentials/revoke"))
            .bearer_auth(token)
            .header("x-lanctl-client", "lanctl")
            .json(&serde_json::json!({"keyId":kid,"jti":jti}))
            .send()
            .await
            .context("连接失败，吊销尚未确认，可使用同一 jti 重试")?;
        if !response.status().is_success() {
            bail!(
                "吊销尚未确认，HTTP {}，可使用同一 jti 重试",
                response.status()
            );
        }
        let ack: serde_json::Value = response.json().await.context("被控端未返回有效确认")?;
        if ack["keyId"] != kid || ack["jti"] != jti || !ack["alreadyRevoked"].is_boolean() {
            bail!("被控端确认与待吊销的凭证不一致，请重试");
        }
        ledger.acknowledge_revocation(jti, &kid).await?;
        pushed = true;
    }
    emit(
        json,
        &serde_json::json!({"localRevoked":jti,"keyId":kid,"pushed":pushed,
        "message":if pushed{"目标已确认单条吊销"}else{"仅本地标记，已签发凭证在被控端仍可能有效"}}),
    );
    Ok(())
}

/// audit：调被控端 /admin/audit 打表格。
async fn cmd_audit(json: bool, host: &str, port: u16, token: &str, limit: i64) -> Result<()> {
    let address = admin_address(host, port)?;
    let resp = http_client(10)?
        .get(format!("http://{address}/admin/audit?limit={limit}"))
        .header("x-lanctl-client", "lanctl")
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .with_context(|| format!("连接 {host}:{port} 失败"))?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.context("审计响应解析失败")?;
    if !status.is_success() {
        // 前缀由 main 统一加（error_code_of 会从响应体里提取契约 errorCode）
        bail!("审计查询失败 HTTP {status}: {body}");
    }
    if json {
        emit(true, &body);
        return Ok(());
    }
    let events = body["events"].as_array().cloned().unwrap_or_default();
    println!("{}", table_row(&["TIME", "OP", "KEY", "SRC_IP", "OUTCOME"]));
    for e in &events {
        let ts = e["occurredAt"].as_i64().unwrap_or(0);
        let time = chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0)
            .map(|d| d.format("%m-%d %H:%M:%S").to_string())
            .unwrap_or_else(|| ts.to_string());
        println!(
            "{}",
            table_row(&[
                &time,
                e["op"].as_str().unwrap_or("-"),
                e["keyId"].as_str().unwrap_or("-"),
                e["srcIp"].as_str().unwrap_or("-"),
                e["outcome"].as_str().unwrap_or("-"),
            ])
        );
    }
    println!("共 {} 条事件", events.len());
    Ok(())
}

/// emergency-revoke-all：紧急全量吊销（契约 §11）。
async fn cmd_emergency_revoke_all(
    json: bool,
    host: &str,
    port: u16,
    token: &str,
    scope: &str,
    dry_run: bool,
    yes: bool,
) -> Result<()> {
    if scope != "except_local" && scope != "all" {
        bail!("--scope 必须为 except_local 或 all");
    }
    // --yes 跳过确认；否则要求 tty + 手打确认短语 REVOKE
    if !yes {
        if !std::io::stdin().is_terminal() {
            bail!("非交互终端必须显式 --yes（防脚本误触发，契约 §11）");
        }
        eprint!("确认紧急全量吊销？输入短语 REVOKE 继续: ");
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if input.trim() != "REVOKE" {
            bail!("确认短语不正确，已取消");
        }
    }
    let address = admin_address(host, port)?;
    let resp = http_client(15)?
        .post(format!("http://{address}/admin/keys/revoke-all"))
        .header("authorization", format!("Bearer {token}"))
        .header("x-lanctl-client", "lanctl")
        .json(&serde_json::json!({
            "confirmText": "REVOKE",
            "scope": scope,
            "dryRun": dry_run,
        }))
        .send()
        .await
        .with_context(|| format!("连接 {host}:{port} 失败"))?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.context("响应解析失败")?;
    if !status.is_success() {
        // 前缀由 main 统一加（error_code_of 会从响应体里提取契约 errorCode）
        bail!("紧急吊销失败 HTTP {status}: {body}");
    }
    if json {
        emit(true, &body);
    } else {
        let mode = if dry_run {
            "预览（dryRun）"
        } else {
            "执行"
        };
        println!("{} 紧急全量吊销（{mode}，scope={scope}）", mark(true));
        if let Some(list) = body["wouldRevoke"].as_array() {
            println!("将被吊销 {} 个密钥:", list.len());
            for kid in list {
                println!("  - {kid}");
            }
        }
        if let Some(revoked) = body["revoked"].as_array() {
            println!("已吊销 {} 个密钥", revoked.len());
        }
    }
    Ok(())
}

/// probe：探测 version/uptime/schema_version。
async fn cmd_probe(json: bool, host: &str, port: u16, admin_port: u16) -> Result<()> {
    let client = http_client(3)?;
    let health_url = format!("http://{}/health", data_address(host, admin_port)?);
    let mut health: Option<serde_json::Value> = None;
    match client.get(&health_url).send().await {
        Ok(resp) => {
            let status = resp.status();
            if status.is_success() {
                health = resp.json().await.ok();
            }
        }
        Err(e) => {
            if !json {
                println!(
                    "  管理面 /health: 不可达（{e}）——管理面设计上仅本机回环可达，远端失败属预期"
                );
            }
        }
    }
    // 数据面 TCP 连通性
    let addr = data_address(host, port)?;
    let data_reachable = matches!(
        tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(&addr)
        )
        .await,
        Ok(Ok(_))
    );
    if json {
        emit(
            true,
            &serde_json::json!({
                "host": host,
                "data_port": port,
                "admin_port": admin_port,
                "data_reachable": data_reachable,
                "health": health,
            }),
        );
        if !data_reachable {
            bail!("连接数据面失败");
        }
        return Ok(());
    }
    println!("探测目标 {host}（数据面 :{port} / 管理面 :{admin_port}）");
    if let Some(h) = &health {
        println!(
            "  {} 管理面 /health: version={} uptime_s={} db_ok={} schema_version={}",
            mark(true),
            h["version"].as_str().unwrap_or("?"),
            h["uptime_s"].as_i64().unwrap_or(0),
            mark(h["db_ok"].as_bool().unwrap_or(false)),
            h["schema_version"].as_i64().unwrap_or(0),
        );
    }
    println!(
        "  {} 数据面 :{port}: {}",
        mark(data_reachable),
        if data_reachable {
            "TCP 可达"
        } else {
            "不可达"
        }
    );
    if !data_reachable {
        bail!("连接数据面失败");
    }
    Ok(())
}

/// list-scopes：打印契约 §4 封闭集合。
fn cmd_list_scopes(json: bool) -> Result<()> {
    if json {
        emit(true, &serde_json::json!({ "scopes": SCOPES }));
        return Ok(());
    }
    println!("合法 scope（契约 §4 封闭集合，共 {} 项）:", SCOPES.len());
    for s in SCOPES {
        println!("  - {s}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// M6：开机自启服务（install-service / uninstall-service）
// ---------------------------------------------------------------------------

/// 解析 lanctld 可执行文件路径：`--exec` 覆盖 > 当前可执行文件同目录的 lanctld。
fn resolve_lanctld_path(exec_override: Option<&str>) -> Result<String> {
    if let Some(p) = exec_override {
        let path = std::path::Path::new(p);
        if !path.exists() {
            bail!("指定的可执行文件不存在: {p}");
        }
        return Ok(path.display().to_string());
    }
    // current_exe 在部分平台（Linux 删除后重建）可能为空 → 回退 PATH 查找
    let current = std::env::current_exe().context("无法解析当前可执行文件路径")?;
    let sibling = current
        .parent()
        .map(|dir| {
            dir.join(if cfg!(windows) {
                "lanctld.exe"
            } else {
                "lanctld"
            })
        })
        .unwrap_or(current.clone());
    if sibling.exists() {
        return Ok(sibling.display().to_string());
    }
    // 回退：PATH 里找 lanctld
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(if cfg!(windows) {
                "lanctld.exe"
            } else {
                "lanctld"
            });
            if cand.exists() {
                return Ok(cand.display().to_string());
            }
        }
    }
    bail!("未找到 lanctld 可执行文件；请用 --exec <路径> 显式指定");
}

/// install-service：生成开机自启配置并按平台注册。
fn cmd_install_service(json: bool, exec: Option<&str>, home: Option<&str>) -> Result<()> {
    let exec_path = resolve_lanctld_path(exec)?;
    let home_dir = home
        .map(std::path::PathBuf::from)
        .unwrap_or_else(lanhands::service::default_home);
    std::fs::create_dir_all(&home_dir)
        .with_context(|| format!("创建配置目录 {} 失败", home_dir.display()))?;
    // logs/ 目录（macOS plist 的 StandardOutPath 指向这里；launchd 不会自建目录）
    std::fs::create_dir_all(home_dir.join("logs")).context("创建 logs/ 目录失败")?;

    #[cfg(target_os = "macos")]
    {
        let plist_path = match home {
            // --home 覆盖时写到家目录下约定位置（保留默认路径行为）
            Some(h) => std::path::Path::new(h)
                .join("Library/LaunchAgents")
                .join(format!("{}.plist", lanhands::service::SERVICE_LABEL)),
            None => lanhands::service::launch_agent_plist_path(),
        };
        write_macos_install(json, &exec_path, &home_dir, &plist_path)?;
    }
    #[cfg(target_os = "linux")]
    {
        let unit_path = match home {
            Some(h) => std::path::Path::new(h).join(".config/systemd/user/lanctld.service"),
            None => lanhands::service::systemd_unit_path(),
        };
        let content = lanhands::service::render_systemd_unit(&exec_path, &home_dir);
        let written = lanhands::service::write_service_file(&unit_path, &content)
            .with_context(|| format!("写入 {} 失败", unit_path.display()))?;
        if json {
            emit(
                true,
                &serde_json::json!({
                    "platform": "linux",
                    "unit_path": written.display().to_string(),
                    "commands": [
                        "systemctl --user daemon-reload",
                        "systemctl --user enable --now lanctld",
                        "loginctl enable-linger $USER",
                    ],
                    "note": "Linux 侧注册命令已打印，未代跑（请复制执行）",
                }),
            );
        } else {
            println!(
                "{} systemd user 单元已生成: {}",
                mark(true),
                written.display()
            );
            println!("请复制执行以下命令完成注册：");
            println!("  systemctl --user daemon-reload");
            println!("  systemctl --user enable --now lanctld");
            println!("  loginctl enable-linger $USER   # 允许注销后继续运行");
        }
    }
    #[cfg(target_os = "windows")]
    {
        let (xml, cmds) =
            lanhands::service::render_windows_schtasks_commands(&exec_path, &home_dir);
        let xml_path = home_dir.join(format!("{}.xml", lanhands::service::SERVICE_LABEL));
        std::fs::write(&xml_path, &xml).context("写入计划任务 XML 失败")?;
        if json {
            emit(
                true,
                &serde_json::json!({
                    "platform": "windows",
                    "xml_path": xml_path.display().to_string(),
                    "commands": cmds,
                    "note": "Windows 侧注册命令已打印，未代跑（请复制执行；schtasks 需管理员权限时请提权）",
                }),
            );
        } else {
            println!("{} 计划任务 XML 已生成: {}", mark(true), xml_path.display());
            println!("请在管理员 PowerShell 中执行：");
            for line in &cmds[2..] {
                println!("  {line}");
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        bail!("当前平台不支持 install-service");
    }
    Ok(())
}

/// macOS 安装流程（写 plist → bootstrap；--home 覆盖路径走同一函数）。
#[cfg(target_os = "macos")]
fn write_macos_install(
    json: bool,
    exec_path: &str,
    home_dir: &std::path::Path,
    plist_path: &std::path::Path,
) -> Result<()> {
    let content = lanhands::service::render_launch_agent_plist(exec_path, home_dir);
    let written = lanhands::service::write_service_file(plist_path, &content)
        .with_context(|| format!("写入 {} 失败", plist_path.display()))?;
    let (ok, cmd, output) = lanhands::service::launchctl_bootstrap(plist_path);
    if json {
        emit(
            true,
            &serde_json::json!({
                "platform": "macos",
                "plist_path": written.display().to_string(),
                "bootstrap": { "ok": ok, "command": cmd, "output": output },
            }),
        );
        if !ok {
            bail!("launchctl bootstrap 失败: {output}");
        }
        return Ok(());
    }
    println!("{} LaunchAgent 已生成: {}", mark(true), written.display());
    println!("执行: {cmd}");
    if ok {
        println!(
            "{} 服务已装载并启动（launchctl bootstrap 成功）",
            mark(true)
        );
        println!(
            "查看状态: launchctl print gui/$(id -u)/{}",
            lanhands::service::SERVICE_LABEL
        );
        println!("日志目录: {}", home_dir.join("logs").display());
    } else {
        // bootstrap 失败（常见：已在册/权限）不视为致命，打印补救命令
        println!(
            "{} bootstrap 未成功（{output}）；可手动重试或先 bootout",
            mark(false)
        );
        println!(
            "  launchctl bootout gui/$(id -u)/{} 2>/dev/null; {cmd}",
            lanhands::service::SERVICE_LABEL
        );
    }
    Ok(())
}

/// uninstall-service：按平台移除服务配置。
fn cmd_uninstall_service(json: bool, _exec: Option<&str>, home: Option<&str>) -> Result<()> {
    #[cfg(windows)]
    let _ = home;
    #[cfg(target_os = "macos")]
    {
        let plist_path = match home {
            Some(h) => std::path::Path::new(h)
                .join("Library/LaunchAgents")
                .join(format!("{}.plist", lanhands::service::SERVICE_LABEL)),
            None => lanhands::service::launch_agent_plist_path(),
        };
        // 先 bootout（服务可能在跑），再删文件；bootout 失败不阻断（可能未装载）
        let (ok, cmd, output) = lanhands::service::launchctl_bootout();
        let removed = lanhands::service::remove_service_file(&plist_path)
            .with_context(|| format!("删除 {} 失败", plist_path.display()))?;
        if json {
            emit(
                true,
                &serde_json::json!({
                    "platform": "macos",
                    "bootout": { "ok": ok, "command": cmd, "output": output },
                    "plist_removed": removed,
                    "plist_path": plist_path.display().to_string(),
                }),
            );
        } else {
            println!("{}", if ok { "✓" } else { "✗" });
            println!(
                "bootout: {cmd}（{}）",
                if ok {
                    "成功"
                } else {
                    "失败/未装载，继续删文件"
                }
            );
            println!(
                "{} plist {}: {}",
                mark(removed),
                plist_path.display(),
                if removed { "已删除" } else { "不存在" }
            );
        }
    }
    #[cfg(target_os = "linux")]
    {
        let unit_path = match home {
            Some(h) => std::path::Path::new(h).join(".config/systemd/user/lanctld.service"),
            None => lanhands::service::systemd_unit_path(),
        };
        let removed = lanhands::service::remove_service_file(&unit_path)
            .with_context(|| format!("删除 {} 失败", unit_path.display()))?;
        if json {
            emit(
                true,
                &serde_json::json!({
                    "platform": "linux",
                    "unit_removed": removed,
                    "unit_path": unit_path.display().to_string(),
                    "commands": ["systemctl --user disable --now lanctld", "systemctl --user daemon-reload"],
                }),
            );
        } else {
            println!(
                "{} unit {}: {}",
                mark(removed),
                unit_path.display(),
                if removed { "已删除" } else { "不存在" }
            );
            println!(
                "请复制执行: systemctl --user disable --now lanctld && systemctl --user daemon-reload"
            );
        }
    }
    #[cfg(target_os = "windows")]
    {
        let task_name = format!("\\{}", lanhands::service::SERVICE_LABEL.replace('.', "-"));
        if json {
            emit(
                true,
                &serde_json::json!({
                    "platform": "windows",
                    "commands": [format!("schtasks /Delete /TN \"{task_name}\" /F")],
                    "note": "Windows 侧删除命令已打印，未代跑",
                }),
            );
        } else {
            println!("请复制执行: schtasks /Delete /TN \"{task_name}\" /F");
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        bail!("当前平台不支持 uninstall-service");
    }
    Ok(())
}

/// task-status：经 MCP `tasks_get` 工具查询任务状态（M3 保留）。
async fn cmd_task_status(task_id: &str, host: &str, port: u16, token: &str) -> Result<()> {
    let url = format!("http://{}/mcp", data_address(host, port)?);
    let client = http_client(10)?;
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "tasks_get",
            "arguments": { "task_id": task_id },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    });
    let resp = client
        .post(&url)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/call")
        .header("mcp-name", "tasks_get")
        .json(&body)
        .send()
        .await
        .with_context(|| format!("连接 {url} 失败"))?;
    let status = resp.status();
    let text = resp.text().await.context("读取响应失败")?;
    if !status.is_success() {
        bail!("数据面返回 HTTP {status}: {text}");
    }
    // 响应可能是 SSE 帧（`data: {...}`）或纯 JSON；两种都兼容
    let parsed = parse_task_response(&text, task_id)?;
    println!("{}", serde_json::to_string_pretty(&parsed)?);
    Ok(())
}

fn parse_task_response(text: &str, task_id: &str) -> Result<serde_json::Value> {
    use serde_json::Value;
    let envelope: Value = serde_json::from_str(text)
        .ok()
        .or_else(|| {
            text.lines()
                .rev()
                .filter_map(|line| line.strip_prefix("data:"))
                .filter_map(|data| serde_json::from_str::<Value>(data.trim()).ok())
                .find(|event| event["id"] == 1)
        })
        .context("未收到此次请求的 JSON-RPC 响应")?;
    if let Some(err) = envelope.get("error").filter(|v| !v.is_null()) {
        bail!("JSON-RPC 错误: {err}");
    }
    if envelope["id"] != 1 || envelope["jsonrpc"] != "2.0" {
        bail!("响应中的 JSON-RPC 版本或请求 ID 无效");
    }
    let result = &envelope["result"];
    let payload = result
        .get("structuredContent")
        .filter(|v| v.is_object())
        .cloned()
        .or_else(|| {
            result
                .pointer("/content/0/text")
                .and_then(Value::as_str)
                .and_then(|s| serde_json::from_str(s).ok())
        });
    if result["isError"].as_bool() == Some(true) {
        let message = payload.map(|v| v.to_string()).or_else(|| {
            result
                .pointer("/content/0/text")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
        bail!(
            "任务查询失败: {}",
            message.as_deref().unwrap_or("tool_error")
        );
    }
    let payload = payload.context("任务响应缺少有效内容")?;
    if payload.get("errorCode").is_some_and(|e| !e.is_null()) {
        bail!("任务查询失败: {payload}");
    }
    if payload["taskId"] != task_id || !payload["status"].is_string() {
        bail!("任务查询返回了错误的标识或状态");
    }
    Ok(payload)
}
