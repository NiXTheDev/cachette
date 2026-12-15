//! Deterministic fuzz coverage for the hand-written parsers (v1.4).
//!
//! No new dependency: a small LCG feeds random strings/bytes into the public
//! parsing entry points. The property is always "never panics, never returns
//! a structurally impossible value"; where a round-trip exists it is checked
//! too. Seeded so a failure is reproducible from the printed case index.

use cachette::auth::jwt;
use cachette::auth::urls;
use cachette::cluster::parse_seeds;
use cachette::cluster::wire::{decode_heartbeat, encode_heartbeat};
use cachette::config::MinFree;
use cachette::storage::codec::Compression;
use std::collections::HashMap;

const CASES: usize = 500;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn string(&mut self, max_len: usize) -> String {
        const CHARS: &[u8] = b"abcXYZ019|:-/,%.=+_[]{}\\\"' \t\r\n?!*";
        let len = (self.next() as usize) % (max_len + 1);
        (0..len)
            .map(|_| CHARS[(self.next() as usize) % CHARS.len()] as char)
            .collect()
    }

    fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = (self.next() as usize) % (max_len + 1);
        (0..len).map(|_| self.next() as u8).collect()
    }
}

fn rng() -> Rng {
    Rng(0x5eed_1234_5678_9abc)
}

#[test]
fn min_free_never_panics_and_valid_values_stay_in_range() {
    let mut rng = rng();
    for case in 0..CASES {
        let raw = rng.string(24);
        match MinFree::parse_str(&raw) {
            Ok(MinFree::Fraction(value)) => assert!(
                (0.0..=1.0).contains(&value),
                "case {case}: fraction {value} out of range"
            ),
            Ok(MinFree::Percent(value)) => assert!(
                (0.0..=100.0).contains(&value),
                "case {case}: percent {value} out of range"
            ),
            Ok(MinFree::Bytes(_)) => {}
            Err(_) => {}
        }
    }
}

#[test]
fn compression_only_accepts_known_modes() {
    let mut rng = rng();
    for case in 0..CASES {
        let raw = rng.string(16);
        if let Some(mode) = Compression::parse(&raw) {
            assert!(
                matches!(
                    mode,
                    Compression::None | Compression::Zstd | Compression::Gzip
                ),
                "case {case}: unexpected mode"
            );
            assert_eq!(Compression::parse(mode.as_str()), Some(mode));
        }
    }
}

#[test]
fn seed_parsing_never_panics_and_returns_only_nonempty_addresses() {
    let mut rng = rng();
    for case in 0..CASES {
        let raw: Vec<String> = (0..4).map(|_| rng.string(32)).collect();
        for seed in parse_seeds(&raw, 8080) {
            assert!(
                !seed.addr().is_empty(),
                "case {case}: seed with empty dial address"
            );
        }
    }
}

#[test]
fn heartbeat_frames_never_panic_and_round_trip_when_accepted() {
    let mut rng = rng();
    for case in 0..CASES {
        // Half the cases carry the valid magic so fuzz actually reaches the
        // field decoder instead of stopping at the magic check.
        let mut bytes = rng.bytes(256);
        if case % 2 == 0 && bytes.len() >= 4 {
            bytes[..4].copy_from_slice(b"CHB1");
        }
        if let Ok(frame) = decode_heartbeat(&bytes) {
            let reencoded = encode_heartbeat(&frame).expect("accepted frame re-encodes");
            let redecoded = decode_heartbeat(&reencoded).expect("re-encoded frame decodes");
            assert_eq!(redecoded, frame, "case {case}: frame round-trip differs");
        }
    }
}

#[test]
fn signed_url_validation_never_panics_on_arbitrary_queries() {
    let mut rng = rng();
    let secret = "fuzz-secret-0123456789abcdef";
    for case in 0..CASES {
        let mut query = HashMap::new();
        for key in ["id", "exp", "mac", "ns"] {
            if !rng.next().is_multiple_of(4) {
                query.insert(String::from(key), rng.string(24));
            }
        }
        let path = format!("/_apis/artifactcache/artifacts/{}", rng.string(12));
        let _ = urls::validate(&query, &path, secret, 1_700_000_000);
        let _ = case;
    }
}

#[test]
fn jwt_validation_never_panics_on_arbitrary_tokens() {
    let mut rng = rng();
    for _ in 0..CASES {
        let token = rng.string(96);
        let _ = jwt::validate(&token, "fuzz-jwt-secret", 1_700_000_000);
    }
}
