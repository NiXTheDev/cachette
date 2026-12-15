//! Reverse-proxy address allowlist (v1.4).
//!
//! Forwarded client-IP headers are only consulted when the immediate socket
//! peer is listed here. An entry is a plain IP (host route) or an IP/CIDR
//! pair; both IPv4 and IPv6 are supported. Matching is bit-prefix based and
//! dependency-free.

use std::net::IpAddr;

use crate::config::ConfigError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Range {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl Range {
    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, prefix }, IpAddr::V4(addr)) => {
                let bits = u32::from(addr);
                if prefix == 0 {
                    true
                } else {
                    bits >> (32 - prefix as u32) == network >> (32 - prefix as u32)
                }
            }
            (Self::V6 { network, prefix }, IpAddr::V6(addr)) => {
                let bits = u128::from(addr);
                if prefix == 0 {
                    true
                } else {
                    bits >> (128 - prefix as u32) == network >> (128 - prefix as u32)
                }
            }
            _ => false,
        }
    }
}

fn parse_one(raw: &str) -> Result<Range, ()> {
    let raw = raw.trim();
    let (address, prefix) = match raw.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.parse::<u8>().map_err(|_| ())?)),
        None => (raw, None),
    };
    match address.parse::<IpAddr>().map_err(|_| ())? {
        IpAddr::V4(addr) => {
            let prefix = prefix.unwrap_or(32);
            if prefix > 32 {
                return Err(());
            }
            let bits = u32::from(addr);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix as u32)
            };
            Ok(Range::V4 {
                network: bits & mask,
                prefix,
            })
        }
        IpAddr::V6(addr) => {
            let prefix = prefix.unwrap_or(128);
            if prefix > 128 {
                return Err(());
            }
            let bits = u128::from(addr);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix as u32)
            };
            Ok(Range::V6 {
                network: bits & mask,
                prefix,
            })
        }
    }
}

/// Parsed proxy allowlist. Empty means "trust no forwarded headers".
#[derive(Clone, Debug, Default)]
pub struct ProxyAllowlist(Vec<Range>);

impl ProxyAllowlist {
    pub fn parse_all(raw: &[String]) -> Result<Self, ConfigError> {
        let mut ranges = Vec::with_capacity(raw.len());
        for entry in raw {
            ranges.push(
                parse_one(entry).map_err(|()| ConfigError::InvalidTrustedProxy {
                    value: entry.clone(),
                })?,
            );
        }
        Ok(Self(ranges))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|range| range.contains(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_ipv4_and_ipv6_ranges() {
        let list = ProxyAllowlist::parse_all(&[
            String::from("127.0.0.1"),
            String::from("10.0.0.0/8"),
            String::from("2001:db8::/32"),
        ])
        .expect("parse");
        assert!(list.contains("127.0.0.1".parse().expect("ip")));
        assert!(list.contains("10.42.1.7".parse().expect("ip")));
        assert!(!list.contains("11.0.0.1".parse().expect("ip")));
        assert!(list.contains("2001:db8::1".parse().expect("ip")));
        assert!(!list.contains("2001:db9::1".parse().expect("ip")));
        assert!(!list.contains("127.0.0.2".parse().expect("ip")));
    }

    #[test]
    fn rejects_malformed_entries() {
        for bad in ["10.0.0.0/33", "nope", "10.0.0.1/-1", "2001:db8::/129"] {
            assert!(
                ProxyAllowlist::parse_all(&[String::from(bad)]).is_err(),
                "{bad} must be rejected"
            );
        }
    }
}
