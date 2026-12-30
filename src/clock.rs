//! 时钟抽象（契约 CONTRACT.md §5：凭证 exp/iat 校验、审计时间戳）。
//!
//! 为什么需要 trait：过期/未来签发类用例如果靠真实等待（最短有效期 36s）会让
//! 测试套件变得极慢；引入可注入时钟后，测试可以把 `now` 拨到过去/未来来伪造
//! `iat`/`exp`，不必 sleep。

use std::sync::Arc;

/// 可注入的系统时钟。实现必须是 `Send + Sync`（被鉴权中间件跨线程共享）。
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// 当前 Unix 时间戳（秒）。
    fn now_unix(&self) -> i64;
}

/// 真实系统时钟（生产默认）。
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        // chrono 纯 Rust 实现（不引 openssl），UTC epoch 秒。
        chrono::Utc::now().timestamp()
    }
}

/// 手动拨动时钟（测试与确定性场景）。可用 `advance` 前后移动。
#[derive(Debug)]
pub struct ManualClock {
    now: std::sync::Mutex<i64>,
}

impl ManualClock {
    /// 从给定 Unix 秒开始。
    #[must_use]
    pub fn new(start: i64) -> Arc<Self> {
        Arc::new(Self {
            now: std::sync::Mutex::new(start),
        })
    }

    /// 当前设定值。
    #[must_use]
    pub fn get(&self) -> i64 {
        *self.now.lock().expect("ManualClock 中毒")
    }

    /// 设置为绝对值。
    pub fn set(&self, unix: i64) {
        *self.now.lock().expect("ManualClock 中毒") = unix;
    }

    /// 相对推进（可为负数＝回拨）。
    pub fn advance(&self, delta_secs: i64) {
        let mut guard = self.now.lock().expect("ManualClock 中毒");
        *guard += delta_secs;
    }
}

impl Clock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.get()
    }
}

/// 动态选择的时钟：共享 trait 对象（生产用 [`SystemClock`]，测试用 [`ManualClock`]）。
#[derive(Debug, Clone)]
pub struct DynClock(Arc<dyn Clock>);

impl DynClock {
    /// 包装任意 [`Clock`]。
    pub fn new<C: Clock + 'static>(inner: C) -> Self {
        Self(Arc::new(inner))
    }

    /// 生产默认：真实系统时钟。
    #[must_use]
    pub fn system() -> Self {
        Self::new(SystemClock)
    }

    /// 当前 Unix 秒。
    pub fn now_unix(&self) -> i64 {
        self.0.now_unix()
    }
}

impl Default for DynClock {
    fn default() -> Self {
        Self::system()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_moves_both_directions() {
        let c = ManualClock::new(1000);
        assert_eq!(c.now_unix(), 1000);
        c.advance(500);
        assert_eq!(c.now_unix(), 1500);
        c.advance(-2000);
        assert_eq!(c.now_unix(), -500);
        c.set(0);
        assert_eq!(c.now_unix(), 0);
    }

    #[test]
    fn dyn_clock_tracks_wrapped_manual_clock() {
        let manual = ManualClock::new(42);
        let clock = DynClock::new(ManualClockProxy(manual.clone()));
        assert_eq!(clock.now_unix(), 42);
        manual.advance(8);
        assert_eq!(clock.now_unix(), 50);
    }

    /// 小适配：让 `Arc<ManualClock>` 也能作为 Clock 传入（测试便利性）。
    #[derive(Debug)]
    struct ManualClockProxy(Arc<ManualClock>);

    impl Clock for ManualClockProxy {
        fn now_unix(&self) -> i64 {
            self.0.now_unix()
        }
    }

    #[test]
    fn system_clock_is_close_to_unix_now() {
        let n = DynClock::system().now_unix();
        // 2024-01-01 之后即可（防止荒谬值），不做上界断言
        assert!(n > 1_700_000_000, "系统时钟异常: {n}");
    }
}
