//! `[storage.retention]`: per-namespace retention rules (v1.4).
//!
//! Like quotas, the table needs a required `default` rule and accepts exact
//! namespaces, `<forge>|<tenant-glob>` patterns and tenant-only patterns as
//! overrides. Unlike quotas, a rule is a small set of independent triggers:
//! `max_age` (since the last read), `max_entries` and `min_hits`. An entry is
//! evicted when any configured trigger fires; a rule with no triggers does
//! nothing. Absent rules leave the namespace untouched.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::duration::parse as parse_duration;
use super::error::ConfigError;
use super::quotas::{Pattern, parse_pattern};

/// Key of the table's default rule (not a namespace or pattern).
pub const DEFAULT_KEY: &str = "default";

/// Authored rule: every field optional, so an override can change just one
/// trigger. `max_age` is a duration string (`30d`, `12h`) or bare seconds.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionRuleConfig {
    pub max_age: Option<String>,
    pub max_entries: Option<u64>,
    pub min_hits: Option<u64>,
}

/// Raw `[storage.retention]` table, keyed by namespace/pattern.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct RetentionConfig(pub BTreeMap<String, RetentionRuleConfig>);

impl RetentionConfig {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn parse(&self) -> Result<Retention, ConfigError> {
        Retention::from_config(self)
    }
}

/// One parsed rule. `None` triggers are not enforced.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RetentionRule {
    pub max_age_seconds: Option<u64>,
    pub max_entries: Option<u64>,
    pub min_hits: Option<u64>,
}

impl RetentionRule {
    fn from_config(key: &str, raw: &RetentionRuleConfig) -> Result<Self, ConfigError> {
        let max_age_seconds = match raw.max_age.as_deref() {
            Some(value) => {
                Some(
                    parse_duration(value).map_err(|msg| ConfigError::RetentionValue {
                        key: key.to_owned(),
                        msg,
                    })?,
                )
            }
            None => None,
        };
        if max_age_seconds == Some(0) || raw.max_entries == Some(0) || raw.min_hits == Some(0) {
            return Err(ConfigError::RetentionValue {
                key: key.to_owned(),
                msg: String::from("retention limits must be greater than zero"),
            });
        }
        Ok(Self {
            max_age_seconds,
            max_entries: raw.max_entries,
            min_hits: raw.min_hits,
        })
    }

    #[must_use]
    pub fn is_empty(self) -> bool {
        self.max_age_seconds.is_none() && self.max_entries.is_none() && self.min_hits.is_none()
    }
}

/// Parsed retention rules. `Default` means retention is off.
#[derive(Clone, Debug, Default)]
pub struct Retention {
    default: Option<RetentionRule>,
    rules: Vec<(String, Pattern, RetentionRule)>,
}

impl Retention {
    pub fn from_config(config: &RetentionConfig) -> Result<Self, ConfigError> {
        if config.0.is_empty() {
            return Ok(Self::default());
        }
        let raw_default = config
            .0
            .get(DEFAULT_KEY)
            .ok_or(ConfigError::RetentionDefaultMissing)?;
        let default = RetentionRule::from_config(DEFAULT_KEY, raw_default)?;
        let mut rules = Vec::with_capacity(config.0.len().saturating_sub(1));
        for (key, raw) in &config.0 {
            if key == DEFAULT_KEY {
                continue;
            }
            let pattern = parse_pattern(key).map_err(|err| ConfigError::RetentionValue {
                key: key.clone(),
                msg: err.to_string(),
            })?;
            rules.push((key.clone(), pattern, RetentionRule::from_config(key, raw)?));
        }
        Ok(Self {
            default: Some(default),
            rules,
        })
    }

    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.default.is_some() || !self.rules.is_empty()
    }

    /// The rule governing a resolved namespace: exact key first, then the
    /// longest matching pattern, then the default. Missing rules mean no
    /// retention for that namespace.
    #[must_use]
    pub fn rule_for(&self, namespace: &str) -> Option<RetentionRule> {
        if let Some((_, _, rule)) = self
            .rules
            .iter()
            .find(|(key, pattern, _)| pattern == &Pattern::Exact && key == namespace)
        {
            return Some(*rule);
        }
        let mut best: Option<&(String, Pattern, RetentionRule)> = None;
        for rule in &self.rules {
            if rule.1.matches(&rule.0, namespace)
                && best.is_none_or(|current| rule.0.len() > current.0.len())
            {
                best = Some(rule);
            }
        }
        best.map(|rule| rule.2).or(self.default)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_beats_pattern_beats_default() {
        let mut raw = RetentionConfig::default();
        raw.0.insert(
            String::from("default"),
            RetentionRuleConfig {
                max_age: Some(String::from("7d")),
                ..Default::default()
            },
        );
        raw.0.insert(
            String::from("ci|*"),
            RetentionRuleConfig {
                max_age: Some(String::from("1d")),
                ..Default::default()
            },
        );
        raw.0.insert(
            String::from("ci|repo"),
            RetentionRuleConfig {
                max_entries: Some(5),
                ..Default::default()
            },
        );
        let retention = raw.parse().expect("parse");
        let exact = retention.rule_for("ci|repo").expect("exact rule");
        assert_eq!(exact.max_entries, Some(5));
        assert_eq!(
            exact.max_age_seconds, None,
            "exact rule replaces, not merges"
        );
        let pattern = retention.rule_for("ci|other").expect("pattern rule");
        assert_eq!(pattern.max_age_seconds, Some(86400));
        let default = retention.rule_for("dev|repo").expect("default rule");
        assert_eq!(default.max_age_seconds, Some(7 * 86400));
    }

    #[test]
    fn a_default_rule_is_required() {
        let mut raw = RetentionConfig::default();
        raw.0.insert(
            String::from("ci|*"),
            RetentionRuleConfig {
                min_hits: Some(2),
                ..Default::default()
            },
        );
        assert!(matches!(
            raw.parse(),
            Err(ConfigError::RetentionDefaultMissing)
        ));
    }
}
