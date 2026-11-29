//! Cluster quota consensus (v1.3): rules and usage piggyback on heartbeats.
//!
//! Each server votes once per `(scope, target)` — abstention means no rule was
//! configured, not "no quota". The most-voted value is the cluster fallback
//! when the local server has no rule of its own. Usage reports are summed per
//! `(instance, namespace)`; stale reports are ignored with a warning.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

/// A rule vote as carried on the wire: `(scope, target, limit)`.
pub type RuleVote = (String, String, u64);
/// A usage report as carried on the wire: `(instance, namespace, bytes)`.
pub type UsageReport = (String, String, u64);

/// Reports older than this are ignored: gossip is eventually consistent, and
/// admitting against a stale byte count would under-count the cluster. The
/// default heartbeat is 5s, so this allows several missed beats.
pub const USAGE_FRESH_FOR: Duration = Duration::from_secs(30);
/// Conservative slack applied to summed usage to cover growth between beats.
pub const USAGE_MARGIN_PERCENT: u64 = 10;

#[derive(Clone, Debug, Default)]
pub struct ClusterQuota {
    /// node -> (scope, target, limit) votes from that node's last heartbeat.
    votes: HashMap<String, Vec<RuleVote>>,
    /// (instance, namespace) -> (node, bytes, when).
    usage: BTreeMap<(String, String), HashMap<String, (u64, Instant)>>,
}

impl ClusterQuota {
    /// Replace one peer's votes and usage. An empty vote list is an abstention
    /// on every target, not a vote against quotas.
    pub fn observe(&mut self, node: &str, votes: Vec<RuleVote>, usage: Vec<UsageReport>) {
        self.votes.insert(node.to_owned(), votes);
        // A namespace the node stopped reporting must not linger forever in
        // the usage map; drop this node's old reports before inserting fresh.
        for reports in self.usage.values_mut() {
            reports.remove(node);
        }
        let now = Instant::now();
        for (instance, namespace, bytes) in usage {
            self.usage
                .entry((instance, namespace))
                .or_default()
                .insert(node.to_owned(), (bytes, now));
        }
    }

    pub fn forget(&mut self, node: &str) {
        self.votes.remove(node);
        for reports in self.usage.values_mut() {
            reports.remove(node);
        }
    }

    /// Plurality value for a `(scope, target)` across all voting peers. Ties
    /// and a lone vote mean no consensus — one misconfigured peer must not be
    /// able to impose an eviction quota on the cluster. Abstentions are absent
    /// from the counts.
    #[must_use]
    pub fn consensus(&self, scope: &str, target: &str) -> Option<u64> {
        let mut counts: HashMap<u64, usize> = HashMap::new();
        for votes in self.votes.values() {
            for (v_scope, v_target, limit) in votes {
                if v_scope == scope && v_target == target {
                    *counts.entry(*limit).or_default() += 1;
                }
            }
        }
        let mut top = 0usize;
        let mut winner: Option<u64> = None;
        let mut tied = false;
        for (limit, count) in counts {
            if count > top {
                top = count;
                winner = Some(limit);
                tied = false;
            } else if count == top {
                tied = true;
            }
        }
        if tied || top < 2 { None } else { winner }
    }

    /// Summed, fresh usage for one instance across all peers and namespaces.
    /// Stale reports are ignored and a conservative margin is added so a
    /// heartbeat gap cannot make the cluster look emptier than it is. This is
    /// a soft admission signal, not a hard shared budget.
    #[must_use]
    pub fn usage_for(&self, instance: &str, max_age: Duration) -> u64 {
        let now = Instant::now();
        let mut total = 0_u64;
        for ((owned_instance, _namespace), reports) in &self.usage {
            if owned_instance != instance {
                continue;
            }
            for (bytes, when) in reports.values() {
                if now.duration_since(*when) <= max_age {
                    total = total.saturating_add(*bytes);
                }
            }
        }
        total
            .saturating_mul(100 + USAGE_MARGIN_PERCENT)
            .saturating_div(100)
    }

    /// Drop reports older than `max_age`. Called by the periodic sweep so
    /// stale entries cannot accumulate when a peer stops heartbeating without
    /// being forgotten (e.g. a paused node).
    pub fn prune_stale(&mut self, max_age: Duration) {
        let now = Instant::now();
        self.usage.retain(|_, reports| {
            reports.retain(|_, (_, when)| now.duration_since(*when) <= max_age);
            !reports.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plurality_with_abstentions_and_ties() {
        let mut quota = ClusterQuota::default();
        quota.observe(
            "a",
            vec![("namespace".into(), "team/*".into(), 100)],
            vec![],
        );
        quota.observe("b", vec![], vec![]); // abstains
        assert_eq!(quota.consensus("namespace", "team/*"), None); // one vote is not consensus

        quota.observe(
            "c",
            vec![("namespace".into(), "team/*".into(), 200)],
            vec![],
        );
        assert_eq!(quota.consensus("namespace", "team/*"), None); // tie

        quota.observe(
            "d",
            vec![("namespace".into(), "team/*".into(), 100)],
            vec![],
        );
        assert_eq!(quota.consensus("namespace", "team/*"), Some(100));
    }

    #[test]
    fn observe_and_forget_replace_a_peer_without_leaking_its_votes() {
        let mut quota = ClusterQuota::default();
        quota.observe(
            "a",
            vec![("namespace".into(), "team/*".into(), 100)],
            vec![],
        );
        quota.observe("b", vec![], vec![]);
        assert_eq!(quota.consensus("namespace", "team/*"), None);
        quota.forget("a");
        assert_eq!(quota.consensus("namespace", "team/*"), None);
    }

    #[test]
    fn usage_is_summed_across_peers_with_a_margin() {
        let mut quota = ClusterQuota::default();
        quota.observe(
            "a",
            vec![],
            vec![
                ("default".into(), "ns-a".into(), 100),
                ("archive".into(), "ns-a".into(), 500),
            ],
        );
        quota.observe("b", vec![], vec![("default".into(), "ns-b".into(), 200)]);
        assert_eq!(quota.usage_for("default", USAGE_FRESH_FOR), 330); // (100+200)*1.1
        assert_eq!(quota.usage_for("archive", USAGE_FRESH_FOR), 550);
        assert_eq!(quota.usage_for("missing", USAGE_FRESH_FOR), 0);
    }

    #[test]
    fn stale_reports_are_ignored_and_pruned() {
        let mut quota = ClusterQuota::default();
        quota.observe("a", vec![], vec![("default".into(), "ns".into(), 100)]);
        assert_eq!(quota.usage_for("default", Duration::ZERO), 0);
        quota.prune_stale(Duration::ZERO);
        assert!(quota.usage.is_empty());
        quota.observe("b", vec![], vec![("default".into(), "ns".into(), 200)]);
        assert_eq!(quota.usage_for("default", USAGE_FRESH_FOR), 220);
    }
}
