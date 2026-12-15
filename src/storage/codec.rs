//! Per-instance payload compression (v1.4).
//!
//! Compression applies to `whole` blobs only: CDC chunks are already
//! content-addressed and deduplicated, so compressing them would break their
//! identity. A compressed blob is stored as `<id>.blob.<ext>`; reads inflate
//! it once into a local cache file, then ranged reads slice the plaintext
//! cache exactly as they do for an uncompressed or remote blob.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

/// Compression mode of an instance's whole payloads.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Compression {
    #[default]
    None,
    Zstd,
    Gzip,
}

impl Compression {
    /// Parse the authored config value. Unknown values are rejected so a
    /// typo cannot silently disable compression.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Some(Self::None),
            "zstd" => Some(Self::Zstd),
            "gzip" => Some(Self::Gzip),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
        }
    }

    #[must_use]
    pub fn is_none(self) -> bool {
        self == Self::None
    }

    /// Suffix of the on-disk blob file.
    #[must_use]
    pub fn extension(self) -> &'static str {
        match self {
            Self::None => "blob",
            Self::Zstd => "blob.zst",
            Self::Gzip => "blob.gz",
        }
    }

    /// Compress `source` into `dest`, replacing any existing destination.
    /// Both are filesystem paths so the whole pass is streaming and bounded.
    pub fn encode(self, source: &Path, dest: &Path) -> io::Result<u64> {
        let mut input = File::open(source)?;
        let mut output = File::create(dest)?;
        let written = match self {
            Self::None => io::copy(&mut input, &mut output)?,
            Self::Zstd => {
                let mut encoder = zstd::stream::Encoder::new(&mut output, 3)
                    .map_err(|err| io::Error::other(format!("zstd encoder: {err}")))?;
                let written = io::copy(&mut input, &mut encoder)?;
                encoder
                    .finish()
                    .map_err(|err| io::Error::other(format!("zstd finish: {err}")))?;
                written
            }
            Self::Gzip => {
                let mut encoder =
                    flate2::write::GzEncoder::new(&mut output, flate2::Compression::default());
                let written = io::copy(&mut input, &mut encoder)?;
                encoder.finish()?;
                written
            }
        };
        output.flush()?;
        Ok(written)
    }

    /// Decompress `source` into `dest`, replacing any existing destination.
    pub fn decode(self, source: &Path, dest: &Path) -> io::Result<u64> {
        let mut input = File::open(source)?;
        let mut output = File::create(dest)?;
        let written = match self {
            Self::None => io::copy(&mut input, &mut output)?,
            Self::Zstd => {
                let mut decoder = zstd::stream::Decoder::new(&mut input)
                    .map_err(|err| io::Error::other(format!("zstd decoder: {err}")))?;
                io::copy(&mut decoder, &mut output)?
            }
            Self::Gzip => {
                let mut decoder = flate2::read::GzDecoder::new(&mut input);
                io::copy(&mut decoder, &mut output)?
            }
        };
        output.flush()?;
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "cachette-codec-{}-{}-{name}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, bytes).expect("write fixture");
        path
    }

    #[test]
    fn round_trips_both_codecs() {
        let payload = b"the quick brown fox jumps over the lazy dog".repeat(64);
        for mode in [Compression::Zstd, Compression::Gzip] {
            let plain = temp_file("plain", &payload);
            let packed = temp_file("packed", b"");
            let restored = temp_file("restored", b"");
            assert_eq!(
                mode.encode(&plain, &packed).expect("encode"),
                payload.len() as u64
            );
            assert!(std::fs::metadata(&packed).expect("packed").len() < payload.len() as u64);
            assert_eq!(
                mode.decode(&packed, &restored).expect("decode"),
                payload.len() as u64
            );
            assert_eq!(std::fs::read(&restored).expect("read"), payload);
            let _ = std::fs::remove_file(plain);
            let _ = std::fs::remove_file(packed);
            let _ = std::fs::remove_file(restored);
        }
    }

    #[test]
    fn rejects_unknown_modes() {
        assert_eq!(Compression::parse("ZSTD"), Some(Compression::Zstd));
        assert_eq!(Compression::parse("none"), Some(Compression::None));
        assert_eq!(Compression::parse("brotli"), None);
    }
}
