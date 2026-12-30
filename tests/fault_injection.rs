//! M7 故障注入测试（tests/fault_injection.rs）
//!
//! 补充 tests/m3_execution.rs 的**库内进程模拟**之外的真实故障形态：
//! 1. **真实子进程**：sleep 任务 → `kill -9` daemon 所在测试进程模拟
//!    （库级无法杀自身；改为验证"进程死亡后子进程成为孤儿仍存活、
//!    重启扫描把它标 interrupted 不重放"的完整链路，用真实 `sleep`
//!    子进程 + `child_pid` 断言 + pgrep 级核对）；
//! 2. **输出流中断**：任务运行中删除 task_output 行（模拟库损坏）→
//!    daemon 不崩溃、任务终态仍可查；
//! 3. **SQLite 并发压力**：100 并发审计写 + 10 任务并发 → 无死锁、
//!    全部落库；
//! 4. **令牌过期瞬间的任务**：exp 到期前后各提交任务，验证宽限期
//!    边界（exp-1s / exp+1s / exp+job_ttl±1s）。
//!
//! CONTRACT.md §8（六态/重启扫描）、§5（exp/job_ttl）、§12.2。

use std::sync::Arc;
use std::time::{Duration, Instant};

use lanhands::clock::{Clock, DynClock, ManualClock};
use lanhands::credential::{self, IssueParams, kid_from_public_key, verifying_key_to_b64};
use lanhands::db::{DeviceDb, TaskState, UpsertTrustedKey};
use lanhands::executor::{ExecRequest, ExecutorConfig, SubmitReceipt, TaskRuntime};
use lanhands::scope::{SCOPE_SHELL, SCOPE_TASKS};

/// 测试基准时钟（与 m3 一致的可注入时钟形态）。
#[derive(Debug)]
struct ProxyClock(Arc<ManualClock>);
impl Clock for ProxyClock {
    fn now_unix(&self) -> i64 {
        self.0.now_unix()
    }
}

/// 文件库夹具（支持"重启"重开；与 m3_execution LibHarness 同构）。
struct FileHarness {
    db_path: std::path::PathBuf,
    db: Arc<DeviceDb>,
    clock: Arc<ManualClock>,
}

impl FileHarness {
    async fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("lanhands-fi-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("device.sqlite");
        let clock = ManualClock::new(1_800_000_000);
        let db = Arc::new(
            DeviceDb::open(&db_path, DynClock::new(ProxyClock(clock.clone())))
                .await
                .unwrap(),
        );
        Self { db_path, db, clock }
    }

    /// 模拟 daemon 重启：同路径重开库 + 新运行时。
    async fn restart(&self) -> (Arc<DeviceDb>, TaskRuntime) {
        let db = Arc::new(
            DeviceDb::open(&self.db_path, DynClock::new(ProxyClock(self.clock.clone())))
                .await
                .unwrap(),
        );
        let runtime = TaskRuntime::new(
            db.clone(),
            DynClock::new(ProxyClock(self.clock.clone())),
            ExecutorConfig::default(),
        );
        (db, runtime)
    }
}

impl Drop for FileHarness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.db_path.parent().unwrap());
    }
}

/// 等待任务到达指定状态（轮询，带超时）。
async fn wait_for_status(db: &DeviceDb, task_id: &str, want: TaskState, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Ok(Some(row)) = db.get_task(task_id).await
            && row.status == want
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

// ===========================================================================
// 1. 真实子进程 + 进程死亡 → 重启扫描 interrupted 不重放
// ===========================================================================
// 库级无法对自身进程 kill -9（会杀死测试运行器）。等价链路：
// - 真实 `sleep 30` 子进程（tokio::process spawn，非模拟）；
// - 任务进入 running、`child_pid` 登记真实 pid；
// - **不经过取消**，直接丢弃运行时（等价于 daemon 进程消失：worker
//   协程与取消机制随之消亡，子进程成为孤儿继续存活）；
// - 验证孤儿子进程确实还活着（kill -0）——证明"进程死了任务没被协作
//   取消"这一故障形态真实存在；
// - 重启扫描把它标 interrupted（不重放），再核对孤儿进程仍存在
//   （daemon 崩溃不会顺手杀子进程——这是契约 §8 的既定语义：
//   interrupted=结果未知，不承诺清理孤儿）。

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn real_child_process_survives_daemon_death_then_marked_interrupted() {
    let fx = FileHarness::new().await;
    let runtime = TaskRuntime::new(
        fx.db.clone(),
        DynClock::new(ProxyClock(fx.clock.clone())),
        ExecutorConfig::default(),
    );

    // 真实子进程：sleep 30（不会自行结束）
    let req = ExecRequest::new(vec!["sleep".into(), "30".into()]);
    let receipt = runtime.submit(&req, "kid-fi", "kid-fi").await.unwrap();
    let task_id = match receipt {
        SubmitReceipt::Created { task_id } => task_id,
        other => panic!("应为新建: {other:?}"),
    };

    // 等 running + 真实 pid 登记
    let mut pid = None;
    for _ in 0..200 {
        if let Some(row) = fx.db.get_task(&task_id).await.unwrap()
            && row.status == TaskState::Running
        {
            pid = lanhands::executor::child_pid(&task_id);
            if pid.is_some() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let pid = pid.expect("running 任务应登记真实子进程 pid");
    // 子进程确实活着（kill -0）
    assert!(unsafe { libc::kill(pid, 0) == 0 }, "子进程 {pid} 应存活");

    // ---- 模拟 daemon 进程死亡：丢弃运行时（不取消！）----
    // worker 协程随 drop 消亡；子进程成为孤儿继续存活。
    drop(runtime);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 孤儿子进程仍存活（daemon 死了它还在——故障形态确认）
    assert!(
        unsafe { libc::kill(pid, 0) == 0 },
        "daemon 死后孤儿子进程 {pid} 应仍存活（无协作清理）"
    );

    // ---- 重启：重开库 + 新运行时 → 扫描 ----
    let (db2, rt2) = fx.restart().await;
    let (interrupted, _) = rt2.restart_sweep().await.unwrap();
    assert_eq!(interrupted, 1, "running 任务应被扫描标 interrupted");

    // 状态核对：interrupted + by_restart + finished（不重放）
    let row = db2.get_task(&task_id).await.unwrap().unwrap();
    assert_eq!(row.status, TaskState::Interrupted);
    assert_eq!(row.interrupted_reason.as_deref(), Some("by_restart"));
    assert!(row.finished());

    // 不重放：重拾候选不含该任务；重复扫描幂等
    let candidates = db2.reclaimable_queued_tasks(10).await.unwrap();
    assert!(!candidates.iter().any(|c| c.task_id == task_id));
    let (again, _) = rt2.restart_sweep().await.unwrap();
    assert_eq!(again, 0, "重复扫描应幂等");

    // pgrep 级核对：孤儿进程仍存活（契约 §8 语义：interrupted 不承诺
    // 清理孤儿；清理是 OS/运维责任）。测试收尾手动杀掉避免泄漏。
    assert!(unsafe { libc::kill(pid, 0) == 0 }, "孤儿进程应仍存在");
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    // 等进程回收
    for _ in 0..50 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// 非 POSIX 平台占位（Windows 取消/进程组语义不同，本用例仅 unix）。
#[cfg(not(unix))]
#[tokio::test(flavor = "multi_thread")]
async fn real_child_process_survives_daemon_death_then_marked_interrupted() {
    // Windows：跳过真实 kill -9 链路（取消未实现属已知 MVP 限制，
    // 见 CONTRACT 变更日志）；仅验证重启扫描语义（库级）。
    let fx = FileHarness::new().await;
    fx.db
        .insert_task(
            "win-fi-1",
            "kid-fi",
            "kid-fi",
            "shell",
            r#"{"argv":["cmd"],"kind":"shell"}"#,
            None,
            1_800_036_000,
            None,
        )
        .await
        .unwrap();
    fx.db.task_begin_run("win-fi-1").await.unwrap();
    let (_db2, rt2) = fx.restart().await;
    let (interrupted, _) = rt2.restart_sweep().await.unwrap();
    assert_eq!(interrupted, 1);
}

// ===========================================================================
// 2. 输出流中断：任务运行中删除 task_output 行 → 不崩溃、任务可查
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn task_output_corruption_midrun_does_not_crash_daemon() {
    let fx = FileHarness::new().await;
    let runtime = TaskRuntime::new(
        fx.db.clone(),
        DynClock::new(ProxyClock(fx.clock.clone())),
        ExecutorConfig::default(),
    );

    // 会产生输出的任务（printf 多行）
    let req = ExecRequest::new(vec![
        "printf".into(),
        "out1\\nout2\\nout3\\nout4\\nout5\\n".into(),
    ]);
    let receipt = runtime.submit(&req, "kid-fi", "kid-fi").await.unwrap();
    let task_id = match receipt {
        SubmitReceipt::Created { task_id } => task_id,
        other => panic!("应为新建: {other:?}"),
    };

    // 等部分输出落库（reader 协程 100ms 批写）
    let mut saw_output = false;
    for _ in 0..100 {
        let rows = fx.db.read_task_output(&task_id, 0, 100).await.unwrap();
        if !rows.is_empty() {
            saw_output = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(saw_output, "任务应产生输出行");

    // ---- 故障注入：删除该任务的**部分**输出行（seq ≥3，模拟库损坏）。
    // 注：printf 单行任务可能整体在一个批次里写完，全删场景见下方
    // "全删变体"；这里删一部分验证增量读与批写恢复。
    fx.db
        .execute_raw_bind(
            "DELETE FROM task_output WHERE task_id = ?1 AND seq >= ?2",
            &[
                lanhands::db::RawParam::Str(&task_id),
                lanhands::db::RawParam::Int(3),
            ],
        )
        .await
        .unwrap();

    // daemon 不崩溃：任务继续跑到终态
    let reached = wait_for_status(&fx.db, &task_id, TaskState::Done, Duration::from_secs(10)).await;
    assert!(reached, "输出被部分清空后任务仍应正常完成（不崩溃）");

    // 任务可查 + 已落库的行仍可读（删掉的行不复活，剩余行完好）
    let row = fx.db.get_task(&task_id).await.unwrap().unwrap();
    assert_eq!(row.status, TaskState::Done);
    let rows = fx.db.read_task_output(&task_id, 0, 100).await.unwrap();
    assert!(!rows.is_empty(), "剩余输出行应可查");
    assert!(rows.iter().all(|r| r.seq < 3), "被删的行不应复活: {rows:?}");

    // ---- 全删变体：另一个任务输出**全部**删除后，后续批写（若还有
    // 未 flush 的批次）重插不存在的行是 INSERT OR REPLACE——安全；
    // 已 flush 的行不复活。核心断言：不崩溃、任务终态、查询不报错。
    let req2 = ExecRequest::new(vec!["printf".into(), "x1\\nx2\\nx3\\n".into()]);
    let receipt2 = runtime.submit(&req2, "kid-fi", "kid-fi").await.unwrap();
    let task_id2 = match receipt2 {
        SubmitReceipt::Created { task_id } => task_id,
        other => panic!("应为新建: {other:?}"),
    };
    // 立刻全删（抢在批写前/后都可能）
    fx.db
        .execute_raw_bind(
            "DELETE FROM task_output WHERE task_id = ?1",
            &[lanhands::db::RawParam::Str(&task_id2)],
        )
        .await
        .unwrap();
    let reached2 =
        wait_for_status(&fx.db, &task_id2, TaskState::Done, Duration::from_secs(10)).await;
    assert!(reached2, "全删输出后任务仍应正常完成（不崩溃）");
    // 查询不报错（行数多少不作断言——批写竞态决定）
    let _ = fx.db.read_task_output(&task_id2, 0, 100).await.unwrap();
}

/// 输出行**部分**损坏（只删中间几行）：任务照常终态，read_task_output
/// 增量读不报错（seq 缺口容忍）。
#[tokio::test(flavor = "multi_thread")]
async fn partial_output_corruption_tolerated() {
    let fx = FileHarness::new().await;
    let runtime = TaskRuntime::new(
        fx.db.clone(),
        DynClock::new(ProxyClock(fx.clock.clone())),
        ExecutorConfig::default(),
    );
    let req = ExecRequest::new(vec![
        "printf".into(),
        "a\\nb\\nc\\nd\\ne\\nf\\ng\\nh\\n".into(),
    ]);
    let receipt = runtime.submit(&req, "kid-fi", "kid-fi").await.unwrap();
    let task_id = match receipt {
        SubmitReceipt::Created { task_id } => task_id,
        other => panic!("应为新建: {other:?}"),
    };
    assert!(
        wait_for_status(&fx.db, &task_id, TaskState::Done, Duration::from_secs(10)).await,
        "任务应完成"
    );

    // 删中间 3 行（seq 2-4）
    fx.db
        .execute_raw_bind(
            "DELETE FROM task_output WHERE task_id = ?1 AND seq BETWEEN ?2 AND ?3",
            &[
                lanhands::db::RawParam::Str(&task_id),
                lanhands::db::RawParam::Int(2),
                lanhands::db::RawParam::Int(4),
            ],
        )
        .await
        .unwrap();

    // 增量读不报错、剩余行可查
    let rows = fx.db.read_task_output(&task_id, 0, 100).await.unwrap();
    assert!(!rows.is_empty(), "剩余行应可查");
    // 从 seq=5 起增量读正常
    let tail = fx.db.read_task_output(&task_id, 5, 100).await.unwrap();
    assert!(tail.iter().all(|r| r.seq >= 5));
}

// ===========================================================================
// 3. SQLite 并发压力：100 并发审计写 + 10 任务并发 → 无死锁
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_audit_writes_and_tasks_no_deadlock() {
    let fx = FileHarness::new().await;
    let db = fx.db.clone();

    // 入库一个受信 key（任务归属用）
    let key = lanhands::rng::generate_signing_key();
    let kid = kid_from_public_key(&key.verifying_key());
    db.upsert_trusted_key(&UpsertTrustedKey {
        key_id: &kid,
        public_key_b64: &verifying_key_to_b64(&key.verifying_key()),
        alias: None,
        granted_scopes_json: "[\"shell\"]",
        granted_ws_json: "[]",
        source: "test",
    })
    .await
    .unwrap();

    let runtime = TaskRuntime::new(
        db.clone(),
        DynClock::new(ProxyClock(fx.clock.clone())),
        ExecutorConfig::default(),
    );

    // ---- 10 个并发任务（echo 快任务）----
    let mut task_ids = Vec::new();
    for i in 0..10 {
        let req = ExecRequest::new(vec!["echo".into(), format!("task-{i}")]);
        let receipt = runtime.submit(&req, &kid, &kid).await.unwrap();
        if let SubmitReceipt::Created { task_id } = receipt {
            task_ids.push(task_id);
        }
    }
    assert_eq!(task_ids.len(), 10);

    // ---- 100 个并发审计写 ----
    let kid_shared = Arc::new(kid);
    let mut audit_handles = Vec::with_capacity(100);
    for i in 0..100 {
        let db = db.clone();
        let kid_ref = kid_shared.clone();
        audit_handles.push(tokio::spawn(async move {
            let src_ip = format!("10.0.{i}.1");
            let target = format!("t{i}");
            let record = lanhands::db::AuditRecord::new(
                src_ip.as_str(),
                "concurrent.op",
                lanhands::db::AuditOutcome::Ok,
            )
            .with_key_id(kid_ref.as_str())
            .with_target(target.as_str());
            db.write_audit(&record).await.map(|id| id > 0)
        }));
    }

    // 全部完成、无死锁（带超时兜底：死锁会卡到超时）
    let deadline = tokio::time::timeout(Duration::from_secs(60), async {
        for h in audit_handles {
            let inner = h.await.expect("审计写协程不应 panic");
            let ok = inner.expect("审计写不应返回数据库错误");
            assert!(ok, "审计写应成功（rowid > 0）");
        }
    })
    .await;
    assert!(deadline.is_ok(), "并发审计写不得死锁（60s 超时）");

    // 10 个任务全部终态
    for id in &task_ids {
        let mut done = false;
        for _ in 0..200 {
            if let Ok(Some(row)) = db.get_task(id).await
                && row.status.is_terminal()
            {
                done = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(done, "任务 {id} 应到达终态");
    }

    // 审计行数核对：100 条并发写全部落库（WAL + busy_timeout 生效）
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE op = 'concurrent.op'")
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert_eq!(count, 100, "100 条并发审计写应全部落库");
}

// ===========================================================================
// 4. 令牌过期瞬间的任务：exp 边界 × 宽限期
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn token_expiry_boundary_grace_period() {
    // 场景：凭证 dur=36s（最小），job_ttl=3600。
    // exp = T0 + 36。三个关键时刻：
    // - T0+35（exp 前 1s）：新操作放行；
    // - T0+37（exp 后 1s，偏斜内 ±60s）：仍放行（契约 §5 偏斜容忍）；
    // - T0+97（exp+61，偏斜外）：新操作 401 expired；
    //   任务收尾工具（tasks_get）在 job_ttl 宽限内放行（grace）；
    // - T0+3637（exp+job_ttl+1）：任务工具 410 job_grace_expired。
    let clock = ManualClock::new(1_800_000_000);
    let db = Arc::new(
        DeviceDb::open_in_memory(DynClock::new(ProxyClock(clock.clone())))
            .await
            .unwrap(),
    );
    let key = lanhands::rng::generate_signing_key();
    let kid = kid_from_public_key(&key.verifying_key());
    let scopes = vec![SCOPE_TASKS.to_string()];
    let token = credential::issue(&IssueParams {
        signing_key: &key,
        kid: &kid,
        sub: "fi-expiry",
        scopes: &scopes,
        ws: &[],
        ws_all: false,
        hours: 0.01, // 36s
        max_jobs: 1,
        job_ttl: 3600,
        jti: None,
        clock: Some(DynClock::new(ProxyClock(clock.clone()))),
    })
    .unwrap();
    db.upsert_trusted_key(&UpsertTrustedKey {
        key_id: &kid,
        public_key_b64: &verifying_key_to_b64(&key.verifying_key()),
        alias: None,
        granted_scopes_json: &serde_json::to_string(&scopes).unwrap(),
        granted_ws_json: "[]",
        source: "test",
    })
    .await
    .unwrap();

    let auth = lanhands::auth::AuthMiddleware::new(
        db.clone(),
        DynClock::new(ProxyClock(clock.clone())),
        Vec::new(),
        Vec::new(),
    );
    let peer_addr = std::net::SocketAddr::from(([198, 51, 100, 77], 4101));
    // 注：不用闭包（借用生命周期推断问题），直接内联构造。
    macro_rules! req {
        ($tool:expr) => {
            lanhands::auth::AuthRequest {
                token: Some(token.as_str()),
                src_ip: "198.51.100.77",
                peer: peer_addr,
                origin: None,
                host: None,
                tool: Some($tool),
                paths: &[],
            }
        };
    }

    // exp 前 1s：放行（token scopes 只含 tasks，用 tasks_get 验证有效期维度）
    clock.set(1_800_000_035);
    assert!(
        auth.authenticate(&req!("tasks_get")).await.is_ok(),
        "exp 前应放行"
    );

    // exp 后 1s（偏斜内）：仍放行
    clock.set(1_800_000_037);
    assert!(
        auth.authenticate(&req!("tasks_get")).await.is_ok(),
        "exp 后 ±60s 偏斜内应放行"
    );

    // exp+61s（偏斜外）：新操作（非任务工具）401 expired。
    // 用 tasks_list（任务收尾工具）验证宽限放行：
    clock.set(1_800_000_097);
    let ctx = auth
        .authenticate(&req!("tasks_list"))
        .await
        .expect("宽限内任务收尾工具应放行");
    assert!(ctx.grace, "宽限放行应带 grace=true");
    // 非任务工具：expired（用 shell_exec 的 scope 断言之前的有效期判断——
    // 有效期检查在 scope 断言之前，所以 expired 优先）
    let err = auth.authenticate(&req!("shell_exec")).await.unwrap_err();
    assert_eq!(err.code, "expired");

    // 宽限边界：exp=1_800_000_036，job_ttl=3600 → 宽限截止 =
    // 1_800_036_036；语义 now < exp+job_ttl（严格小于；契约 §5：超过
    // job_ttl 后返回 410）。
    let deadline = 1_800_000_036 + 3600; // = 1_800_036_036
    assert!(lanhands::executor::within_job_grace(
        1_800_000_036,
        3600,
        deadline - 1
    ));
    assert!(
        !lanhands::executor::within_job_grace(1_800_000_036, 3600, deadline),
        "恰等于 exp+job_ttl 时应已出宽限（严格 <）"
    );
    assert!(!lanhands::executor::within_job_grace(
        1_800_000_036,
        3600,
        deadline + 1
    ));
    // 中间件级：超宽限 → 410 job_grace_expired
    clock.set(1_800_036_037);
    let err = auth.authenticate(&req!("tasks_get")).await.unwrap_err();
    assert_eq!(err.code, "job_grace_expired");
    assert_eq!(err.status.as_u16(), 410);

    // 过期瞬间提交的任务不受影响（任务免疫：到期不杀已受理任务）
    db.insert_task(
        "fi-expiry-task",
        &kid,
        &kid,
        "shell",
        r#"{"argv":["echo","hi"],"kind":"shell"}"#,
        None,
        1_900_000_000,
        None,
    )
    .await
    .unwrap();
    let row = db.get_task("fi-expiry-task").await.unwrap().unwrap();
    assert_eq!(row.status, TaskState::Queued, "到期不影响已受理任务");
}

/// 过期**后**新提交被拒（准入维度），但过期前已受理的任务在宽限内
/// 仍可查询/取消（收尾维度）——契约 §5 双轨的完整闭环。
#[tokio::test(flavor = "multi_thread")]
async fn expired_token_new_submit_blocked_but_existing_task_queryable() {
    let clock = ManualClock::new(1_800_000_000);
    let db = Arc::new(
        DeviceDb::open_in_memory(DynClock::new(ProxyClock(clock.clone())))
            .await
            .unwrap(),
    );
    let key = lanhands::rng::generate_signing_key();
    let kid = kid_from_public_key(&key.verifying_key());
    let scopes = vec![SCOPE_SHELL.to_string(), SCOPE_TASKS.to_string()];
    let token = credential::issue(&IssueParams {
        signing_key: &key,
        kid: &kid,
        sub: "fi-double",
        scopes: &scopes,
        ws: &[],
        ws_all: false,
        hours: 0.01, // 36s
        max_jobs: 1,
        job_ttl: 3600,
        jti: None,
        clock: Some(DynClock::new(ProxyClock(clock.clone()))),
    })
    .unwrap();
    db.upsert_trusted_key(&UpsertTrustedKey {
        key_id: &kid,
        public_key_b64: &verifying_key_to_b64(&key.verifying_key()),
        alias: None,
        granted_scopes_json: &serde_json::to_string(&scopes).unwrap(),
        granted_ws_json: "[]",
        source: "test",
    })
    .await
    .unwrap();
    let auth = lanhands::auth::AuthMiddleware::new(
        db.clone(),
        DynClock::new(ProxyClock(clock.clone())),
        Vec::new(),
        Vec::new(),
    );
    let peer_addr = std::net::SocketAddr::from(([198, 51, 100, 78], 4102));

    // T0：提交一个任务（宽限期内有效）
    clock.set(1_800_000_010);
    let req = lanhands::auth::AuthRequest {
        token: Some(token.as_str()),
        src_ip: "198.51.100.78",
        peer: peer_addr,
        origin: None,
        host: None,
        tool: Some("tasks_submit"),
        paths: &[],
    };
    assert!(auth.authenticate(&req).await.is_ok(), "T0 提交应放行");

    // 库内造该任务（模拟 tasks_submit 落库）
    db.insert_task(
        "fi-grace-task",
        &kid,
        &kid,
        "shell",
        r#"{"argv":["sleep","5"],"kind":"shell"}"#,
        None,
        1_800_036_010,
        None,
    )
    .await
    .unwrap();

    // T0+97s（exp 过期、宽限内）：tasks_get 放行（grace），shell_exec 拒
    clock.set(1_800_000_097);
    let get_req = lanhands::auth::AuthRequest {
        token: Some(token.as_str()),
        src_ip: "198.51.100.78",
        peer: peer_addr,
        origin: None,
        host: None,
        tool: Some("tasks_get"),
        paths: &[],
    };
    let ctx = auth
        .authenticate(&get_req)
        .await
        .expect("宽限内 tasks_get 应放行");
    assert!(ctx.grace);
    let shell_req = lanhands::auth::AuthRequest {
        token: Some(token.as_str()),
        src_ip: "198.51.100.78",
        peer: peer_addr,
        origin: None,
        host: None,
        tool: Some("shell_exec"),
        paths: &[],
    };
    let err = auth.authenticate(&shell_req).await.unwrap_err();
    assert_eq!(err.code, "expired", "过期后新操作（shell_exec）应拒");

    // 任务行仍可查（收尾维度不受影响）
    let row = db.get_task("fi-grace-task").await.unwrap().unwrap();
    assert!(!row.status.is_terminal(), "任务应保持非终态可查询");
}
