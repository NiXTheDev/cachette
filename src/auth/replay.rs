//! Bounded in-memory replay guard for signed HMAC headers.
//!
//! Forgejo's MAC covers the repo, run, timestamp and isolation key but not the
//! HTTP method or path, so a captured header tuple can be replayed against any
//! v1 route until its staleness window expires. This guard remembers the exact
//! signed tuple plus MAC for that window and rejects exact duplicates. It is
//! process-local: a restart clears it, which is fine because the stale-window
//! check still limits how long a captured header remains usable.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Cap on remembered MACs. Oldest-by-insertion entries are swept first when
/// the map exceeds this, so memory stays bounded even under attack.
const CAPACITY: usize = 4096;

#[derive(Clone, Default)]
pub struct ReplayGuard {
    seen: Arc<Mutex<HashMap<String, Instant>>>,
}

impl ReplayGuard {
    /// Accept and remember `key`, or reject it as a replay.
    #[must_use]
    pub fn accept(&self, key: String, ttl: Duration) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        seen.retain(|_, when| now.duration_since(*when) <= ttl);
        if seen.contains_key(&key) {
            return false;
        }
        if seen.len() >= CAPACITY {
            // Drop the oldest quarter; HashMap has no ordering, so use the
            // earliest recorded timestamp as the eviction threshold.
            let mut oldest: Vec<_> = seen.iter().map(|(k, when)| (k.clone(), *when)).collect();
            oldest.sort_by_key(|(_, when)| *when);
            for (k, _) in oldest.into_iter().take(CAPACITY / 4) {
                seen.remove(&k);
            }
        }
        seen.insert(key, now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicates_and_expires_old_entries() {
        let guard = ReplayGuard::default();
        let ttl = Duration::from_secs(60);
        assert!(guard.accept(String::from("mac"), ttl));
        assert!(!guard.accept(String::from("mac"), ttl));
        // Backdate the recorded instant rather than sleeping: a short real
        // timeout races the parallel test suite and made this test flaky.
        let mut seen = guard.seen.lock().expect("lock");
        let when = seen.get_mut("mac").expect("recorded mac");
        *when = Instant::now() - ttl - Duration::from_secs(1);
        drop(seen);
        assert!(guard.accept(String::from("mac"), ttl));
    }
}
