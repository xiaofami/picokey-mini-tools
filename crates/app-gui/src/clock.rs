//! 可注入时钟：TOTP 倒计时/自动刷新的时间源。
//!
//! 从 [`crate::state`] 迁移而来；`state` 继续 re-export 这些类型，旧路径保持可用。
//! 生产使用 [`SystemClock`]，测试用 [`FixedClock`] 注入固定/可推进时间，
//! 从而对 TOTP 的“同一时间步不重复计算、跨步自动刷新”做确定性验证。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// 可注入时钟（Unix 秒）。
pub trait Clock {
    fn unix_now(&self) -> u64;
}

/// 系统时钟。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// 固定/可推进时钟（内部原子量，便于测试与 UI 共享）。
#[derive(Debug, Default, Clone)]
pub struct FixedClock(Arc<AtomicU64>);

impl FixedClock {
    pub fn new(unix_time: u64) -> Self {
        Self(Arc::new(AtomicU64::new(unix_time)))
    }

    pub fn set(&self, unix_time: u64) {
        self.0.store(unix_time, Ordering::Relaxed);
    }

    pub fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::Relaxed);
    }
}

impl Clock for FixedClock {
    fn unix_now(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// 当前 TOTP 时间步与剩余秒数（复用 `core-oath` 的 RFC 6238 实现）。
pub fn totp_window(clock: &dyn Clock, period: u32) -> (u64, u32) {
    let now = clock.unix_now();
    (
        core_oath::otp::totp_step(now, period),
        core_oath::otp::remaining_seconds(now, period),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_can_be_advanced() {
        let clock = FixedClock::new(59);
        assert_eq!(clock.unix_now(), 59);
        clock.advance(1);
        assert_eq!(clock.unix_now(), 60);
        clock.set(120);
        assert_eq!(clock.unix_now(), 120);
    }

    #[test]
    fn fixed_clock_is_shared_between_clones() {
        let clock = FixedClock::new(1_000);
        let clone = clock.clone();
        clock.advance(30);
        assert_eq!(clone.unix_now(), 1_030);
    }

    #[test]
    fn totp_window_tracks_step_boundary() {
        let clock = FixedClock::new(59);
        let (step, remaining) = totp_window(&clock, 30);
        assert_eq!(step, 1);
        assert_eq!(remaining, 1);

        clock.advance(1);
        let (step, remaining) = totp_window(&clock, 30);
        assert_eq!(step, 2);
        assert_eq!(remaining, 30);
    }

    #[test]
    fn system_clock_is_sane() {
        assert!(SystemClock.unix_now() > 1_600_000_000);
    }
}
