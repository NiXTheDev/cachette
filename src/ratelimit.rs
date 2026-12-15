//! Per-client-IP request budget (v1.4).
//!
//! A fixed one-minute window per resolved IP. The map is bounded so a hostile
//! address stream cannot grow it without limit: once it fills, stale windows
//! are dropped first and the remainder is cleared as a last resort. Only the
//! `cachette` mode consults this; when the reverse proxy owns the limit,
//! cachetee still resolves the client IP for logs and metrics but admits all.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;

use crate::config::{Config, RateLimitMode};

const MAX_ENTRIES: usize = 4096;

/// Outcome of one admission check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow,
    /// Refuse with `429` and this many seconds before retrying.
    RetryAfter(u64),
}

struct Window {
    started: u64,
    count: u32,
}

/// Bounded fixed-window limiter. Cheap enough to sit on the request path:
/// two lock acquisitions per request and no allocation on the allow path.
pub struct RateLimiter {
    mode: RateLimitMode,
    per_minute: u32,
    windows: RwLock<HashMap<IpAddr, Window>>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("mode", &self.mode)
            .field("per_minute", &self.per_minute)
            .finish_non_exhaustive()
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(RateLimitMode::Proxy, 300)
    }
}

impl RateLimiter {
    #[must_use]
    pub fn new(mode: RateLimitMode, per_minute: u32) -> Self {
        Self {
            mode,
            per_minute: per_minute.max(1),
            windows: RwLock::new(HashMap::new()),
        }
    }

    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        Self::new(
            config.server.rate_limit_mode,
            config.server.rate_limit_per_minute,
        )
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        self.mode == RateLimitMode::Cachette
    }

    #[must_use]
    pub fn mode(&self) -> RateLimitMode {
        self.mode
    }

    /// Check and consume one request from `ip` at `now` (Unix seconds).
    pub fn check(&self, ip: IpAddr, now: u64) -> Decision {
        if !self.enabled() {
            return Decision::Allow;
        }
        let minute = now / 60;
        let mut windows = self
            .windows
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Drop windows from previous minutes first. This keeps the map bounded
        // without ever resetting an active bucket: an attacker flooding with
        // distinct IPs cannot wipe their own consumed budget.
        windows.retain(|_, window| window.started >= minute.saturating_sub(1));
        if windows.len() >= MAX_ENTRIES && !windows.contains_key(&ip) {
            // All 4096 slots are genuinely current; refuse new IPs for the
            // rest of the minute rather than evicting a live budget.
            return Decision::RetryAfter(60 - (now % 60));
        }
        match windows.get_mut(&ip) {
            Some(window) if window.started == minute => {
                if window.count >= self.per_minute {
                    Decision::RetryAfter(60 - (now % 60))
                } else {
                    window.count += 1;
                    Decision::Allow
                }
            }
            Some(window) => {
                window.started = minute;
                window.count = 1;
                Decision::Allow
            }
            None => {
                windows.insert(
                    ip,
                    Window {
                        started: minute,
                        count: 1,
                    },
                );
                Decision::Allow
            }
        }
    }

    /// Drop a client's window (used by config reload tests and future admin
    /// unblocking). Returns whether a window was present.
    pub fn forget(&self, ip: IpAddr) -> bool {
        self.windows
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&ip)
            .is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([127, 0, 0, last])
    }

    #[test]
    fn budget_is_per_ip_and_per_minute() {
        let limiter = RateLimiter::new(RateLimitMode::Cachette, 2);
        assert_eq!(limiter.check(ip(1), 0), Decision::Allow);
        assert_eq!(limiter.check(ip(1), 1), Decision::Allow);
        assert!(matches!(limiter.check(ip(1), 2), Decision::RetryAfter(_)));
        assert_eq!(
            limiter.check(ip(2), 2),
            Decision::Allow,
            "other IP unaffected"
        );
        assert_eq!(
            limiter.check(ip(1), 60),
            Decision::Allow,
            "new window resets"
        );
    }

    #[test]
    fn filling_the_map_never_resets_an_active_bucket() {
        let limiter = RateLimiter::new(RateLimitMode::Cachette, 1);
        assert_eq!(limiter.check(ip(1), 0), Decision::Allow);
        assert!(matches!(limiter.check(ip(1), 1), Decision::RetryAfter(_)));
        for n in 2..(MAX_ENTRIES + 10) {
            let first = u8::try_from(n / 256).unwrap_or(10);
            let second = (n % 256) as u8;
            let _ = limiter.check(IpAddr::from([first, second, 0, 1]), 1);
        }
        assert!(
            matches!(limiter.check(ip(1), 1), Decision::RetryAfter(_)),
            "attacker's bucket survived the map being flooded"
        );
    }

    #[test]
    fn a_flooded_map_admits_new_clients_after_time_advances() {
        let limiter = RateLimiter::new(RateLimitMode::Cachette, 1);
        assert_eq!(limiter.check(ip(1), 0), Decision::Allow);
        for n in 2..(MAX_ENTRIES + 10) {
            let _ = limiter.check(IpAddr::from([10, (n % 256) as u8, (n / 256) as u8, 1]), 0);
        }
        assert!(
            matches!(limiter.check(ip(200), 0), Decision::RetryAfter(_)),
            "genuinely full active map refuses new IPs"
        );
        // Two minutes later every old window is stale and must be pruned.
        assert_eq!(
            limiter.check(ip(200), 120),
            Decision::Allow,
            "new clients are admitted once old windows expire"
        );
        assert!(
            matches!(limiter.check(ip(1), 120), Decision::Allow),
            "the original client also gets a fresh window"
        );
    }

    #[test]
    fn proxy_and_off_modes_admit_everything() {
        for mode in [RateLimitMode::Off, RateLimitMode::Proxy] {
            let limiter = RateLimiter::new(mode, 1);
            assert!(!limiter.enabled());
            for _ in 0..5 {
                assert_eq!(limiter.check(ip(1), 0), Decision::Allow);
            }
        }
    }
}
