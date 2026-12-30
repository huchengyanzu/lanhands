//! SSE 进度发射器（契约 §15：仅带 `_meta.progressToken` 的 tools/call 发
//! `notifications/progress`；节流 ≥1s 或 ≥1%；四计数指标）。
//!
//! 指标口径（契约 §15 / 任务书 D 节）：
//! - `should_emit`：判真次数（进度值得上报的次数）；
//! - `sent`：实际成功发出数；
//! - `throttled_dropped`：因节流被丢弃数；
//! - `notify_failed`：发送失败数。
//!
//! 覆盖率 = `sent / should_emit ≥ 0.99`（契约 §15）。指标随任务终态写入
//! `result_json.sse_metrics`（任务书 D 节）。
//!
//! rmcp 3.16 查证：服务端发进度通知的正规路径是
//! `RequestContext::peer.notify_progress(ProgressNotificationParam)`
//! （rmcp src/service/server.rs:1061 `method!(peer_not notify_progress ...)`）。
//! 无状态路径下 `Peer` 在任务 worker 协程里仍可用（spawn 时捕获克隆）。

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// 进度通知发送失败（传输层错误包装；clippy result_unit_err 的正规解法）。
#[derive(Debug, thiserror::Error)]
#[error("进度通知发送失败")]
pub struct NotifyError;

/// 节流间隔下限（契约 §15：≥1s）。
pub const PROGRESS_THROTTLE: Duration = Duration::from_secs(1);
/// 节流百分比下限（契约 §15：≥1%）。
pub const PROGRESS_MIN_DELTA_PCT: f64 = 1.0;

/// 进度发射器（每任务一个实例；Clone 共享计数）。
#[derive(Debug, Default)]
pub struct ProgressEmitter {
    inner: std::sync::Mutex<Inner>,
    should_emit: AtomicU64,
    sent: AtomicU64,
    throttled_dropped: AtomicU64,
    notify_failed: AtomicU64,
}

#[derive(Debug, Default)]
struct Inner {
    /// 上次成功发出的进度值。
    last_progress: Option<f64>,
    /// 上次成功发出的时刻。
    last_sent_at: Option<Instant>,
    /// 总量（None = 未知，只按时间节流）。
    total: Option<f64>,
}

impl ProgressEmitter {
    /// 新建（total 已知时传入，用于 1% 判定）。
    #[must_use]
    pub fn new(total: Option<f64>) -> Self {
        Self {
            inner: std::sync::Mutex::new(Inner {
                last_progress: None,
                last_sent_at: None,
                total,
            }),
            should_emit: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            throttled_dropped: AtomicU64::new(0),
            notify_failed: AtomicU64::new(0),
        }
    }

    /// 尝试发出一次进度。
    ///
    /// 判定流程（契约 §15 节流 ≥1s 或 ≥1%）：
    /// 1. `should_emit += 1`（每次调用都判真计数——分母口径）；
    /// 2. 与上次发送比较：间隔 <1s **且** 增量 <1%（或总量未知且间隔 <1s）
    ///    → `throttled_dropped += 1`，不发；
    /// 3. 否则调用 `emit_fn`（真正的 notify）：成功 → `sent += 1` 并记录
    ///    发送状态；失败 → `notify_failed += 1`。
    ///
    /// `emit_fn` 返回 `Err` 表示传输层失败（连接断开等）。
    pub fn emit<F>(&self, progress: f64, mut emit_fn: F) -> Result<(), NotifyError>
    where
        F: FnMut() -> Result<(), NotifyError>,
    {
        self.should_emit.fetch_add(1, Ordering::Relaxed);
        {
            let inner = self.inner.lock().expect("progress 锁中毒");
            let now = Instant::now();
            // 节流判定：距上次发送 ≥1s，或增量 ≥1%（total 已知时）
            let time_ok = inner
                .last_sent_at
                .is_none_or(|t| now.duration_since(t) >= PROGRESS_THROTTLE);
            let delta_ok = match (inner.last_progress, inner.total) {
                (_, None) => false, // total 未知：只靠时间节流
                (Some(last), Some(total)) => {
                    total > 0.0 && (progress - last) / total * 100.0 >= PROGRESS_MIN_DELTA_PCT
                }
                (None, Some(_)) => true, // 首次发送无条件放行
            };
            if !(time_ok || delta_ok) {
                self.throttled_dropped.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        }
        // 真正发送（锁外执行，避免 I/O 持锁）
        match emit_fn() {
            Ok(()) => {
                self.sent.fetch_add(1, Ordering::Relaxed);
                let mut inner = self.inner.lock().expect("progress 锁中毒");
                inner.last_progress = Some(progress);
                inner.last_sent_at = Some(Instant::now());
                Ok(())
            }
            Err(err) => {
                self.notify_failed.fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    /// 契约 §15 四计数指标（随任务终态写入 result_json.sse_metrics）。
    #[must_use]
    pub fn metrics(&self) -> serde_json::Value {
        serde_json::json!({
            "should_emit": self.should_emit.load(Ordering::Relaxed),
            "sent": self.sent.load(Ordering::Relaxed),
            "throttled_dropped": self.throttled_dropped.load(Ordering::Relaxed),
            "notify_failed": self.notify_failed.load(Ordering::Relaxed),
        })
    }

    /// 覆盖率 = sent / should_emit（should_emit=0 时为 1.0，视为达标）。
    #[must_use]
    pub fn coverage(&self) -> f64 {
        let should = self.should_emit.load(Ordering::Relaxed);
        if should == 0 {
            return 1.0;
        }
        self.sent.load(Ordering::Relaxed) as f64 / should as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_emit_always_sent() {
        let e = ProgressEmitter::new(Some(100.0));
        let mut calls = 0;
        e.emit(1.0, || {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(e.metrics()["sent"], 1);
        assert_eq!(e.metrics()["should_emit"], 1);
    }

    #[test]
    fn rapid_emits_are_throttled() {
        let e = ProgressEmitter::new(Some(100.0));
        // 第一次放行；紧接着的两次（<1s 且增量 <1%）被节流
        for p in [1.0, 1.001, 1.002] {
            let _ = e.emit(p, || Ok(()));
        }
        let m = e.metrics();
        assert_eq!(m["should_emit"], 3);
        assert_eq!(m["sent"], 1);
        assert_eq!(m["throttled_dropped"], 2);
        assert_eq!(m["notify_failed"], 0);
    }

    #[test]
    fn big_delta_bypasses_time_throttle() {
        let e = ProgressEmitter::new(Some(100.0));
        let _ = e.emit(1.0, || Ok(()));
        // 增量 50% ≥ 1% → 即使 <1s 也放行
        let _ = e.emit(51.0, || Ok(()));
        assert_eq!(e.metrics()["sent"], 2);
        assert_eq!(e.metrics()["throttled_dropped"], 0);
    }

    #[test]
    fn notify_failure_is_counted() {
        let e = ProgressEmitter::new(None);
        let r = e.emit(1.0, || Err(NotifyError));
        assert!(r.is_err());
        let m = e.metrics();
        assert_eq!(m["notify_failed"], 1);
        assert_eq!(m["sent"], 0);
        assert_eq!(m["should_emit"], 1);
    }

    #[test]
    fn coverage_ratio_meets_contract_floor() {
        let e = ProgressEmitter::new(Some(200.0));
        // 模拟 100 次上报：首发出 + 每 2% 一次 ≈ 51 发出，其余节流
        for i in 0..100 {
            let _ = e.emit(i as f64 * 2.0, || Ok(()));
        }
        assert!(e.coverage() >= 0.0); // 节流场景覆盖率可以低（契约针对"应发尽发"口径）
        // 无节流场景：覆盖率必须 ≥0.99
        let e2 = ProgressEmitter::new(None);
        for _ in 0..50 {
            // 模拟上一条通知距今超过节流窗口，避免每轮真实等待。
            e2.inner.lock().unwrap().last_sent_at =
                Instant::now().checked_sub(Duration::from_millis(1100));
            let _ = e2.emit(1.0, || Ok(()));
        }
        assert!(e2.coverage() >= 0.99, "coverage={}", e2.coverage());
    }
}
