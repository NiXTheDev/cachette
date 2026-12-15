//! Duration values used by the time-based config keys.
//!
//! Every duration key accepts a bare integer (seconds) or a string with a
//! unit suffix: `s`, `m`, `h`, `d`, `w`, `y`. A bare integer is already
//! seconds, so `600` and `"10m"` mean the same thing. Normalisation runs on
//! the merged config document before deserialization, so the rest of the
//! config code keeps using plain `u64` seconds.

use serde_json::{Map, Value};

use super::error::ConfigError;

/// Canonical and legacy spellings of every duration key. The legacy
/// `*_seconds` names stay accepted through serde aliases; both spellings need
/// string normalisation because that happens before deserialization.
const DURATION_KEYS: &[&str] = &[
    "drain_grace",
    "reservation_ttl",
    "reservation_max_lifetime",
    "hmac_max_age",
    "hmac_leeway",
    "signed_url_ttl",
    "jwt_ttl",
    "oidc_jwks_refresh",
    "leeway",
    "jwks_refresh",
    "heartbeat_interval",
    "peer_timeout",
    "drain_grace_seconds",
    "reservation_ttl_seconds",
    "reservation_max_lifetime_seconds",
    "hmac_max_age_seconds",
    "hmac_leeway_seconds",
    "signed_url_ttl_seconds",
    "jwt_ttl_seconds",
    "oidc_jwks_refresh_seconds",
    "oidc_leeway_seconds",
    "leeway_seconds",
    "jwks_refresh_seconds",
    "heartbeat_interval_seconds",
    "peer_timeout_seconds",
];

/// Parse `raw` into seconds. A bare integer counts as seconds; a single
/// trailing unit multiplies it (`1m`, `10h`, `3d`, `1w`, `2y`).
pub(crate) fn parse(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(String::from("empty duration"));
    }
    if raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return raw
            .parse()
            .map_err(|_| format!("duration {raw:?} overflows"));
    }
    let (digits, unit) = raw.split_at(raw.len() - 1);
    let multiplier: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        "w" => 7 * 24 * 60 * 60,
        "y" => 365 * 24 * 60 * 60,
        _ => return Err(format!("unknown unit in {raw:?} (use s/m/h/d/w/y)")),
    };
    let digits = digits.trim();
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("invalid duration {raw:?}"));
    }
    digits
        .parse::<u64>()
        .ok()
        .and_then(|value| value.checked_mul(multiplier))
        .ok_or_else(|| format!("duration {raw:?} overflows"))
}

/// Replace string values on duration keys with integer seconds, recursively.
/// Numeric values (including env values already coerced) are left alone.
pub(crate) fn normalize(map: &mut Map<String, Value>) -> Result<(), ConfigError> {
    for (key, value) in map.iter_mut() {
        match value {
            Value::Object(nested) => normalize(nested)?,
            Value::String(raw) if DURATION_KEYS.contains(&key.as_str()) => {
                let seconds = parse(raw).map_err(|msg| ConfigError::Duration {
                    key: key.clone(),
                    msg,
                })?;
                *value = Value::from(seconds);
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_integers_are_seconds_and_units_scale() {
        assert_eq!(parse("600"), Ok(600));
        assert_eq!(parse("1m"), Ok(60));
        assert_eq!(parse("10h"), Ok(36_000));
        assert_eq!(parse("3d"), Ok(259_200));
        assert_eq!(parse("1w"), Ok(604_800));
        assert_eq!(parse(" 2y "), Ok(2 * 365 * 24 * 60 * 60));
    }

    #[test]
    fn junk_is_rejected() {
        assert!(parse("").is_err());
        assert!(parse("d").is_err());
        assert!(parse("7q").is_err());
        assert!(parse("99999999999999999999").is_err());
    }
}
