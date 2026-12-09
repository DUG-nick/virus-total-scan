//! Time, cancellation and rate limiting.

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Returned when an operation was cancelled by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("cancelled")]
pub struct Cancelled;

/// A flag that tells running work to stop. Clones share the flag.
///
/// Waiting through [`CancelToken::sleep`] ends early when the token is
/// cancelled, so long pauses for the rate limit do not delay a cancel.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    inner: Arc<(Mutex<bool>, Condvar)>,
}

impl CancelToken {
    /// Creates a token that is not cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels all work observing this token.
    pub fn cancel(&self) {
        let (flag, condvar) = &*self.inner;
        *flag.lock().unwrap_or_else(PoisonError::into_inner) = true;
        condvar.notify_all();
    }

    /// Returns whether [`Self::cancel`] was called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.inner.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns [`Cancelled`] if the token is cancelled.
    ///
    /// # Errors
    ///
    /// Returns [`Cancelled`] if [`Self::cancel`] was called.
    pub fn check(&self) -> Result<(), Cancelled> {
        if self.is_cancelled() {
            Err(Cancelled)
        } else {
            Ok(())
        }
    }

    /// Sleeps for `duration` or until the token is cancelled.
    ///
    /// # Errors
    ///
    /// Returns [`Cancelled`] if the token is or becomes cancelled.
    pub fn sleep(&self, duration: Duration) -> Result<(), Cancelled> {
        let (flag, condvar) = &*self.inner;
        let guard = flag.lock().unwrap_or_else(PoisonError::into_inner);
        let (guard, _) = condvar
            .wait_timeout_while(guard, duration, |cancelled| !*cancelled)
            .unwrap_or_else(PoisonError::into_inner);
        if *guard { Err(Cancelled) } else { Ok(()) }
    }
}

/// Source of time, replaceable in tests.
pub trait Clock {
    /// Returns the current instant.
    fn now(&self) -> Instant;

    /// Waits for `duration` unless `cancel` is cancelled first.
    ///
    /// # Errors
    ///
    /// Returns [`Cancelled`] if `cancel` is or becomes cancelled.
    fn sleep(&self, duration: Duration, cancel: &CancelToken) -> Result<(), Cancelled>;
}

/// The real clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, duration: Duration, cancel: &CancelToken) -> Result<(), Cancelled> {
        cancel.sleep(duration)
    }
}

/// Sliding-window rate limiter: at most `limit` requests per `window`.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    limit: NonZeroUsize,
    window: Duration,
    history: VecDeque<Instant>,
}

impl RateLimiter {
    /// Requests per minute allowed for the public API.
    pub const PUBLIC_API_PER_MINUTE: NonZeroUsize = NonZeroUsize::MIN.saturating_add(3);

    /// Creates a limiter for `limit` requests per `window`.
    #[must_use]
    pub fn new(limit: NonZeroUsize, window: Duration) -> Self {
        Self {
            limit,
            window,
            history: VecDeque::with_capacity(limit.get()),
        }
    }

    /// Creates a limiter for `per_minute` requests per minute.
    #[must_use]
    pub fn per_minute(per_minute: NonZeroUsize) -> Self {
        Self::new(per_minute, Duration::from_secs(60))
    }

    /// Takes a slot at `now`, or returns how long to wait before trying again.
    ///
    /// # Errors
    ///
    /// Returns the remaining wait time if all slots of the window are taken.
    pub fn try_acquire(&mut self, now: Instant) -> Result<(), Duration> {
        while let Some(&oldest) = self.history.front() {
            if now.saturating_duration_since(oldest) < self.window {
                break;
            }
            self.history.pop_front();
        }
        match self.history.front() {
            Some(&oldest) if self.history.len() >= self.limit.get() => Err(self
                .window
                .saturating_sub(now.saturating_duration_since(oldest))),
            _ => {
                self.history.push_back(now);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::thread;

    /// A clock that only moves when someone sleeps on it.
    pub struct FakeClock {
        now: Cell<Instant>,
        pub sleeps: RefCell<Vec<Duration>>,
    }

    impl FakeClock {
        pub fn new() -> Self {
            Self {
                now: Cell::new(Instant::now()),
                sleeps: RefCell::new(Vec::new()),
            }
        }

        pub fn advance(&self, duration: Duration) {
            self.now.set(self.now.get() + duration);
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.now.get()
        }

        fn sleep(&self, duration: Duration, cancel: &CancelToken) -> Result<(), Cancelled> {
            // A zero wait would make a retry loop spin forever.
            assert!(!duration.is_zero(), "zero sleep");
            cancel.check()?;
            self.sleeps.borrow_mut().push(duration);
            self.advance(duration);
            Ok(())
        }
    }

    #[test]
    fn fake_clock_advances_on_sleep() {
        let clock = FakeClock::new();
        let start = clock.now();
        clock
            .sleep(Duration::from_secs(3), &CancelToken::new())
            .unwrap();
        assert_eq!(clock.now() - start, Duration::from_secs(3));
        assert_eq!(*clock.sleeps.borrow(), [Duration::from_secs(3)]);
    }

    #[test]
    fn fake_clock_respects_cancel() {
        let clock = FakeClock::new();
        let cancel = CancelToken::new();
        cancel.cancel();
        assert_eq!(clock.sleep(Duration::from_secs(1), &cancel), Err(Cancelled));
        assert!(clock.sleeps.borrow().is_empty());
    }

    /// Non-zero count for tests; `value` must be at least 1.
    const fn n(value: usize) -> NonZeroUsize {
        NonZeroUsize::MIN.saturating_add(value - 1)
    }

    #[test]
    fn token_starts_uncancelled_and_clones_share_state() {
        let token = CancelToken::new();
        assert!(!token.is_cancelled());
        assert_eq!(token.check(), Ok(()));
        let clone = token.clone();
        clone.cancel();
        assert!(token.is_cancelled());
        assert_eq!(token.check(), Err(Cancelled));
        assert_eq!(Cancelled.to_string(), "cancelled");
    }

    #[test]
    fn sleep_runs_out_when_not_cancelled() {
        let token = CancelToken::new();
        let start = Instant::now();
        assert_eq!(token.sleep(Duration::from_millis(20)), Ok(()));
        assert!(start.elapsed() >= Duration::from_millis(20));
    }

    #[test]
    fn sleep_returns_immediately_when_cancelled() {
        let token = CancelToken::new();
        token.cancel();
        let start = Instant::now();
        assert_eq!(
            SystemClock.sleep(Duration::from_secs(5), &token),
            Err(Cancelled)
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn cancel_wakes_a_sleeping_thread() {
        let token = CancelToken::new();
        let sleeper = {
            let token = token.clone();
            thread::spawn(move || token.sleep(Duration::from_secs(5)))
        };
        thread::sleep(Duration::from_millis(20));
        let start = Instant::now();
        token.cancel();
        assert_eq!(sleeper.join().unwrap(), Err(Cancelled));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn system_clock_moves_forward() {
        let before = SystemClock.now();
        SystemClock
            .sleep(Duration::from_millis(1), &CancelToken::new())
            .unwrap();
        assert!(SystemClock.now() > before);
    }

    #[test]
    fn public_limit_is_four_per_minute() {
        assert_eq!(RateLimiter::PUBLIC_API_PER_MINUTE.get(), 4);
    }

    #[test]
    fn limiter_allows_limit_then_waits() {
        let clock = FakeClock::new();
        let mut limiter = RateLimiter::per_minute(n(2));
        let start = clock.now();
        assert_eq!(limiter.try_acquire(start), Ok(()));
        clock.advance(Duration::from_secs(10));
        assert_eq!(limiter.try_acquire(clock.now()), Ok(()));
        clock.advance(Duration::from_secs(5));
        assert_eq!(
            limiter.try_acquire(clock.now()),
            Err(Duration::from_secs(45))
        );
        // Exactly one window after the first request, its slot is free again.
        assert_eq!(limiter.try_acquire(start + Duration::from_secs(60)), Ok(()));
        // Now the second and third requests occupy the window.
        assert_eq!(
            limiter.try_acquire(start + Duration::from_secs(61)),
            Err(Duration::from_secs(9))
        );
    }

    #[test]
    fn limiter_forgets_all_old_requests() {
        let clock = FakeClock::new();
        let mut limiter = RateLimiter::new(n(3), Duration::from_secs(1));
        for _ in 0..3 {
            assert_eq!(limiter.try_acquire(clock.now()), Ok(()));
        }
        assert!(limiter.try_acquire(clock.now()).is_err());
        clock.advance(Duration::from_secs(5));
        for _ in 0..3 {
            assert_eq!(limiter.try_acquire(clock.now()), Ok(()));
        }
        assert_eq!(
            limiter.try_acquire(clock.now()),
            Err(Duration::from_secs(1))
        );
    }

    #[test]
    fn limiter_tolerates_time_going_backwards() {
        let clock = FakeClock::new();
        let mut limiter = RateLimiter::new(n(1), Duration::from_secs(10));
        let earlier = clock.now();
        clock.advance(Duration::from_secs(5));
        assert_eq!(limiter.try_acquire(clock.now()), Ok(()));
        assert_eq!(limiter.try_acquire(earlier), Err(Duration::from_secs(10)));
    }
}
