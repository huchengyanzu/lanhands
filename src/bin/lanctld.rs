//! lanctld：LanHands daemon。
//!
//! 双端口同进程：
//! - 8765 数据面：rmcp StreamableHttpService（无状态）挂 /mcp + 鉴权闸（契约 §6）
//! - 8766 管理面：强制 127.0.0.1，`/health` + 配对端点（契约 §13）
//!
//! 契约依据：CONTRACT.md §1（双端口/无状态）、§2（硬断言）、§6（鉴权链）、
//! §12（device.sqlite）、§13（管理面）。
//! SIGTERM/SIGINT 优雅停机，5 秒窗口。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use lanhands::clock::DynClock;
use lanhands::config::DaemonConfig;
use lanhands::db::DeviceDb;
use lanhands::server::{DaemonState, build_admin_router_v4, build_data_plane, validate_config};
use tokio_util::sync::CancellationToken;
use tracing::info;

const GRACEFUL_SHUTDOWN_WINDOW: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,lanhands=debug".into()),
        )
        .init();

    let config_path = std::env::var("LANCTLD_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("config.toml"));

    let mut config = DaemonConfig::load_or_default(&config_path)
        .with_context(|| format!("加载配置 {}", config_path.display()))?;

    // 契约硬断言：管理面非回环绑定 → 启动即失败退出（非零退出码）
    validate_config(&config).map_err(|e| {
        eprintln!("[lanctld] 致命配置错误: {e}");
        e
    })?;

    // 数据库（契约 §12.2 device.sqlite，WAL 模式；schema 幂等迁移）
    let db_path = config.device_db_path();
    // 先验证两处端口，数据库锁覆盖迁移、恢复及整个服务生命周期。
    let data_addr = config.data_bind_addr();
    let admin_addr = config.admin_bind_addr();
    let data_listener = tokio::net::TcpListener::bind(data_addr)
        .await
        .with_context(|| format!("绑定数据面 {data_addr} 失败"))?;
    let admin_listener = tokio::net::TcpListener::bind(admin_addr)
        .await
        .with_context(|| format!("绑定管理面 {admin_addr} 失败"))?;

    let data_addr = data_listener.local_addr()?;
    let admin_addr = admin_listener.local_addr()?;
    config.data_plane.port = data_addr.port();
    config.admin_plane.port = admin_addr.port();
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut name = if db_path.try_exists()? {
        db_path.canonicalize()?
    } else {
        db_path.clone()
    }
    .into_os_string();
    name.push(".lock");
    let instance_lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(name)?;
    instance_lock
        .try_lock()
        .context("被控端数据库已由其他实例使用，无法取得独占锁")?;
    let clock = DynClock::system();
    let mut db = DeviceDb::open(&db_path, clock.clone())
        .await
        .with_context(|| format!("初始化数据库 {} 失败", db_path.display()))?;
    db.enable_audit_writer();
    let db = Arc::new(db);
    info!(
        path = %db_path.display(),
        schema_version = db.schema_version().await.unwrap_or(0),
        "device.sqlite 就绪"
    );

    let ct = CancellationToken::new();

    // 数据面：MCP 服务 + 鉴权闸
    let data_plane = build_data_plane(&config, db.clone(), clock.clone(), ct.clone());
    let daemon_state = Arc::new(DaemonState::new(
        config.device_name.clone(),
        db.clone(),
        clock.clone(),
    ));
    let data_router = data_plane.router;
    // M4 管理面：Argon2id 口令 + Bearer 会话守卫（build_admin_router_v4）
    let admin_router = build_admin_router_v4(
        daemon_state,
        config.clone(),
        data_plane.runtime.clone(),
        ct.clone(),
    );

    info!(
        device = %config.device_name,
        data = %data_addr,
        admin = %admin_addr,
        admin_auth = "argon2id",
        "lanctld 启动（M4 管理面 + 执行内核）"
    );

    // M4 首启一次性口令（契约 §13：首启生成一次性口令打印 stdout，
    // Argon2id 哈希落 admin_config；已有口令则跳过）
    let has_password = db
        .get_admin_config(lanhands::admin::PASSWORD_HASH_KEY)
        .await
        .context("读取管理口令配置失败")?
        .is_some();
    if !has_password {
        let one_time = lanhands::admin::password::generate_one_time_password();
        let phc = lanhands::admin::password::hash_password(&one_time)
            .map_err(|e| anyhow::anyhow!("生成一次性口令哈希失败: {e}"))?;
        db.set_admin_config(lanhands::admin::PASSWORD_HASH_KEY, &phc)
            .await
            .context("落库一次性口令哈希失败")?;
        // 一次性口令只打印一次（stdout），请立即保存
        println!("========================================");
        println!("LanHands 管理面一次性口令（仅显示一次，请立即保存）：");
        println!();
        println!("    {one_time}");
        println!();
        println!("登录：POST /admin/login {{\"password\": \"<口令>\"}}");
        println!("========================================");
        info!("首启：已生成一次性管理口令（仅打印一次）");
    } else {
        info!("管理口令已初始化（跳过一次性口令生成）");
    }

    // M3 重启恢复扫描（契约 §8：running→interrupted 不重放；queued TTL 内重拾）
    // + 审计（op=task_interrupted_sweep，scope=system，由 restart_sweep 内部写）
    let (interrupted, expired) = data_plane
        .runtime
        .restart_sweep()
        .await
        .context("重启扫描失败")?;
    if interrupted + expired > 0 {
        info!(
            interrupted,
            expired, "重启恢复扫描：标记 interrupted/failed 任务"
        );
    }
    let resumed = data_plane
        .runtime
        .resume_queued_tasks()
        .await
        .context("恢复排队任务失败")?;
    if resumed > 0 {
        info!(resumed, "重启恢复：重拾 TTL 内的 queued 任务");
    }

    // M4 清理 sweep：每小时 tick（过期密钥 30 天清理 + 终态任务 30 天清理；
    // 任务书 C5：单事务 ≤5000 行由 db 层保证）
    let audit_auth = data_plane.auth.clone();
    let audit_ct = ct.clone();
    let audit_tick = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _=audit_ct.cancelled()=>break,
                _=tick.tick()=>{audit_auth.flush_deny_counts().await;}
            }
        }
    });
    let sweep_db = db.clone();
    let sweep_ct = ct.clone();
    let cleanup_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tokio::select! {
                _ = sweep_ct.cancelled() => break,
                _ = interval.tick() => {
                    if let Err(e)=sweep_db.archive_expired_audits().await{
                        tracing::error!(error=%e,"审计归档失败，保留未归档记录");
                    }
                    match lanhands::executor::run_cleanup_sweep(&sweep_db).await {
                        Ok(report) => {
                            if report.keys_purged + report.tasks_purged > 0 {
                                info!(
                                    keys = report.keys_purged,
                                    tasks = report.tasks_purged,
                                    "清理 sweep：过期密钥/终态任务已清理"
                                );
                            }
                        }
                        Err(err) => tracing::error!(error = %err, "清理 sweep 失败（下个周期重试）"),
                    }
                }
            }
        }
    });

    let data_ct = ct.clone();
    let admin_ct = ct.clone();
    let mut data_task = tokio::spawn(async move {
        axum::serve(
            data_listener,
            data_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move { data_ct.cancelled_owned().await })
        .await
    });
    let mut admin_task = tokio::spawn(async move {
        axum::serve(
            admin_listener,
            admin_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move { admin_ct.cancelled_owned().await })
        .await
    });

    // 信号处理：SIGTERM/SIGINT → 取消 token → 双端口 5s 窗口优雅停机
    let sig = tokio::spawn(async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).context("注册 SIGTERM 处理器失败")?;
            tokio::select! {
                _ = sigterm.recv() => tracing::info!("收到 SIGTERM，开始优雅停机"),
                _ = tokio::signal::ctrl_c() => tracing::info!("收到 SIGINT，开始优雅停机"),
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c()
                .await
                .context("注册 Ctrl+C 处理器失败")?;
            tracing::info!("收到中断信号，开始优雅停机");
        }
        anyhow::Ok(())
    });

    tokio::select! {
        // 分支用 &mut join：信号分支里仍可 await 两个服务任务排空
        r = &mut data_task => r??,
        r = &mut admin_task => r??,
        r = sig => {
            r??;
            // 信号到达：触发停机并等待排空（最长 5s 窗口）
            ct.cancel();
            let _ = tokio::time::timeout(GRACEFUL_SHUTDOWN_WINDOW, async {
                let _ = tokio::try_join!(&mut data_task, &mut admin_task);
            })
            .await;
        }
    }

    // M3 优雅停机钩子：审计降采样记忆表补写（契约 §14 两段式的第二段）
    ct.cancel();
    let _ = audit_tick.await;
    let _ = tokio::time::timeout(GRACEFUL_SHUTDOWN_WINDOW, cleanup_task).await;
    let flushed = data_plane.auth.drain_denials(true).await;
    db.flush_audits().await.context("停机前刷新审计队列失败")?;
    if flushed > 0 {
        info!(flushed, "停机钩子：补写 denied 降采样汇总审计");
    }

    info!("lanctld 已停机");
    Ok(())
}
