use std::time::{Duration, SystemTime};

use tokio::time::{Interval, MissedTickBehavior};

/// Detects system sleep/wake transitions by comparing periodic wall-clock readings against a threshold
pub(crate) struct WakeDetector {
    interval: Interval,
    last_wall: SystemTime,
    jump_threshold: Duration,
}

impl WakeDetector {
    /// Creates a wake detector polling every `poll_interval` and reporting jumps strictly exceeding `jump_threshold`
    pub(crate) fn new(poll_interval: Duration, jump_threshold: Duration) -> Self {
        let mut interval = tokio::time::interval(poll_interval);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        Self {
            interval,
            jump_threshold,
            last_wall: SystemTime::now(),
        }
    }

    /// Waits until a forward wall-clock jump exceeding `jump_threshold` is observed and returns the elapsed wall time
    pub(crate) async fn wait_wake(&mut self) -> Duration {
        loop {
            self.interval.tick().await;
            if let Some(elapsed) = self.check_now() {
                return elapsed;
            }
        }
    }

    /// Samples the current wall clock immediately, advancing the baseline and returning the jump duration if exceeded
    pub(crate) fn check_now(&mut self) -> Option<Duration> {
        self.check_at(SystemTime::now())
    }

    fn check_at(&mut self, now: SystemTime) -> Option<Duration> {
        let Ok(elapsed) = now.duration_since(self.last_wall) else {
            self.last_wall = now;
            return None;
        };

        self.last_wall = now;

        if elapsed > self.jump_threshold {
            return Some(elapsed);
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_wake_detector_reports_forward_jump_and_ignores_normal_or_backward_steps() {
        let mut detector = WakeDetector::new(Duration::from_secs(15), Duration::from_secs(25));
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        detector.last_wall = base;

        // Normal poll tick (15s <= 25s) does not trigger
        assert_eq!(detector.check_at(base + Duration::from_secs(15)), None);

        // Exact threshold boundary (25s <= 25s) does not trigger
        let after_normal = base + Duration::from_secs(15);
        assert_eq!(detector.check_at(after_normal + Duration::from_secs(25)), None);

        // Backward wall-clock adjustment (NTP step back) resets baseline without triggering
        let after_boundary = after_normal + Duration::from_secs(25);
        assert_eq!(detector.check_at(after_boundary - Duration::from_secs(120)), None);

        // Forward sleep jump (300s > 25s) triggers and advances baseline
        let after_back = after_boundary - Duration::from_secs(120);
        assert_eq!(detector.check_at(after_back + Duration::from_secs(300)), Some(Duration::from_secs(300)));

        // Subsequent immediate check does not re-trigger
        let after_wake = after_back + Duration::from_secs(300);
        assert_eq!(detector.check_at(after_wake + Duration::from_secs(1)), None);
    }
}
