//! Compact binary transport for peer heartbeats (v1.4).
//!
//! The peer listener still speaks HTTP/1.1 over mTLS; this module replaces the
//! JSON heartbeat body with a fixed little-endian frame and negotiates it with
//! [`TRANSPORT_HEADER`]. A peer that cannot encode/decode the frame falls back
//! to the existing JSON body, so a rolling upgrade never drains the cluster.
//!
//! Frame (`CHB1`):
//!   magic[4] | protocol u32 | node_id(u16 len + bytes; 0 = cert fingerprint)
//!   used u64 | total u64 | draining u8 | ts i64
//!   rule_count u32 | (scope, target, limit u64)*
//!   usage_count u32 | (instance, namespace, bytes u64)*
//! All lengths are u16 LE; a decoder refuses frames with trailing bytes.

use super::quota::{RuleVote, UsageReport};

/// Request/response header carrying the negotiated body format.
pub const TRANSPORT_HEADER: &str = "x-cachette-peer-transport";
/// Value for this binary frame. Absent means the legacy JSON body.
pub const BINARY_TRANSPORT: &str = "binary-v1";
const MAGIC: &[u8; 4] = b"CHB1";

/// Decoded heartbeat frame. Mirrors the JSON body 1:1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeartbeatWire {
    pub protocol_version: u32,
    pub node_id: Option<String>,
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub draining: bool,
    pub ts: i64,
    pub quota_rules: Vec<RuleVote>,
    pub usage: Vec<UsageReport>,
}

struct Encoder {
    out: Vec<u8>,
}

impl Encoder {
    fn new() -> Self {
        Self {
            out: MAGIC.to_vec(),
        }
    }

    fn u8(&mut self, value: u8) {
        self.out.push(value);
    }

    fn u16(&mut self, value: u16) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    fn i64(&mut self, value: i64) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    fn text(&mut self, value: &str) -> Result<(), String> {
        let bytes = value.as_bytes();
        let len = u16::try_from(bytes.len())
            .map_err(|_| format!("heartbeat label too long ({} bytes)", bytes.len()))?;
        self.u16(len);
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    fn triples(&mut self, values: &[(String, String, u64)]) -> Result<(), String> {
        self.u32(u32::try_from(values.len()).map_err(|_| "too many frame records")?);
        for (first, second, number) in values {
            self.text(first)?;
            self.text(second)?;
            self.u64(*number);
        }
        Ok(())
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Decoder<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(len).ok_or("frame length overflow")?;
        let slice = self.bytes.get(self.at..end).ok_or("truncated frame")?;
        self.at = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        let bytes: [u8; 2] = self.take(2)?.try_into().expect("two bytes");
        Ok(u16::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("four bytes");
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("eight bytes");
        Ok(u64::from_le_bytes(bytes))
    }

    fn i64(&mut self) -> Result<i64, String> {
        Ok(i64::from_le_bytes(self.u64()?.to_le_bytes()))
    }

    fn text(&mut self) -> Result<String, String> {
        let len = self.u16()? as usize;
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| String::from("invalid UTF-8 in frame"))
    }

    fn triples(&mut self) -> Result<Vec<(String, String, u64)>, String> {
        let count = self.u32()?;
        // A tiny count check bounds allocation from a hostile frame.
        if count > 4096 {
            return Err(String::from("too many frame records"));
        }
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            out.push((self.text()?, self.text()?, self.u64()?));
        }
        Ok(out)
    }
}

/// Encode a heartbeat frame.
pub fn encode_heartbeat(beat: &HeartbeatWire) -> Result<Vec<u8>, String> {
    let mut enc = Encoder::new();
    enc.u32(beat.protocol_version);
    match &beat.node_id {
        Some(id) => enc.text(id)?,
        None => enc.u16(0),
    }
    enc.u64(beat.used_bytes);
    enc.u64(beat.total_bytes);
    enc.u8(u8::from(beat.draining));
    enc.i64(beat.ts);
    enc.triples(&beat.quota_rules)?;
    enc.triples(&beat.usage)?;
    Ok(enc.out)
}

/// Decode a heartbeat frame, refusing trailing bytes and malformed labels.
pub fn decode_heartbeat(bytes: &[u8]) -> Result<HeartbeatWire, String> {
    let mut dec = Decoder { bytes, at: 0 };
    if dec.take(4)? != MAGIC {
        return Err(String::from("bad heartbeat frame magic"));
    }
    let protocol_version = dec.u32()?;
    let node_id = {
        let len = dec.u16()? as usize;
        if len == 0 {
            None
        } else {
            Some(String::from_utf8(dec.take(len)?.to_vec()).map_err(|_| "invalid node id")?)
        }
    };
    let used_bytes = dec.u64()?;
    let total_bytes = dec.u64()?;
    let draining = match dec.u8()? {
        0 => false,
        1 => true,
        _ => return Err(String::from("invalid draining flag")),
    };
    let ts = dec.i64()?;
    let quota_rules = dec.triples()?;
    let usage = dec.triples()?;
    if dec.at != bytes.len() {
        return Err(String::from("trailing bytes in heartbeat frame"));
    }
    Ok(HeartbeatWire {
        protocol_version,
        node_id,
        used_bytes,
        total_bytes,
        draining,
        ts,
        quota_rules,
        usage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> HeartbeatWire {
        HeartbeatWire {
            protocol_version: super::super::PEER_PROTOCOL_VERSION,
            node_id: Some(String::from("node-a")),
            used_bytes: 4096,
            total_bytes: 65536,
            draining: true,
            ts: 1_700_000_000,
            quota_rules: vec![(String::from("namespace"), String::from("ci|*"), 1024)],
            usage: vec![(String::from("default"), String::from("ci|repo"), 2048)],
        }
    }

    #[test]
    fn round_trips_a_heartbeat() {
        let beat = sample();
        let bytes = encode_heartbeat(&beat).expect("encode");
        assert_eq!(decode_heartbeat(&bytes).expect("decode"), beat);
    }

    #[test]
    fn refuses_malformed_frames() {
        let mut bytes = encode_heartbeat(&sample()).expect("encode");
        assert!(decode_heartbeat(&bytes[..3]).is_err(), "truncated magic");
        bytes[0] = b'X';
        assert!(decode_heartbeat(&bytes).is_err(), "bad magic");
        let mut bytes = encode_heartbeat(&sample()).expect("encode");
        bytes.push(0);
        assert!(decode_heartbeat(&bytes).is_err(), "trailing bytes");

        let mut overlong = sample();
        overlong.node_id = Some(String::from_utf8(vec![b'x'; 65536]).expect("ascii"));
        assert!(
            encode_heartbeat(&overlong).is_err(),
            "overlong labels are rejected, never silently truncated"
        );
    }
}
