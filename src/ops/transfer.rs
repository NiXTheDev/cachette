//! Cache export/import with a verified manifest (v1.4).
//!
//! An export is a directory: `manifest.json` plus one plaintext payload file
//! per entry. Every payload is hashed with BLAKE3 both when written and when
//! read back, so a truncated or swapped file fails the import instead of
//! poisoning the index. Export always writes whole plaintext bytes — ranged
//! reads already return them for both whole and chunked entries — so an
//! archive can be imported into an instance with any compression setting.

use std::error::Error;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

use crate::storage::digest::hash_file;
use crate::storage::fs::FsStorage;
use crate::storage::{ByteStream, StorageBackend};

const MANIFEST: &str = "manifest.json";
const PAYLOADS: &str = "payloads";
const FORMAT: u32 = 1;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Manifest {
    format: u32,
    entries: Vec<ArchivedEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ArchivedEntry {
    key: String,
    namespace: String,
    size: u64,
    created_at: u64,
    accessed_at: u64,
    hits: u64,
    /// Path relative to the export directory.
    payload: String,
    /// BLAKE3 of the plaintext payload.
    blake3: String,
}

fn payload_path(index: usize) -> String {
    format!("{PAYLOADS}/{index:08}.bin")
}

fn payload_file(root: &Path, rel: &str) -> io::Result<PathBuf> {
    let relative = Path::new(rel);
    // `Path::starts_with` is lexical and accepts `../`, so validate every
    // component first, then canonicalise and check containment. Symlinks that
    // resolve outside the root are rejected by the canonical comparison.
    if relative.is_absolute()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(io::Error::other(format!(
            "payload path escapes export root: {rel}"
        )));
    }
    let path = root.join(relative);
    let canonical_root = root.canonicalize()?;
    let canonical = path.canonicalize()?;
    if !canonical.starts_with(&canonical_root) {
        return Err(io::Error::other(format!(
            "payload path escapes export root: {rel}"
        )));
    }
    Ok(canonical)
}

/// Export every visible entry of `storage` into `root`, refusing to overwrite
/// an existing directory. Returns the number of entries archived.
pub async fn export(
    storage: &FsStorage,
    root: &Path,
    namespace: Option<&str>,
) -> Result<usize, Box<dyn Error>> {
    if root.exists() {
        return Err(format!("export target already exists: {}", root.display()).into());
    }
    std::fs::create_dir_all(root.join(PAYLOADS))?;
    let mut entries = Vec::new();
    let namespaces: Vec<String> = storage
        .instance_usage_by_namespace()
        .await?
        .into_iter()
        .map(|(namespace, _)| namespace)
        .filter(|candidate| namespace.is_none_or(|filter| filter == candidate))
        .collect();
    for namespace in namespaces {
        let view = storage.scoped(&namespace);
        for stat in view.list().await? {
            let index = entries.len();
            let rel = payload_path(index);
            let dst = root.join(&rel);
            let key = stat.key.clone();
            let mut stream = view.get_range(&key, 0..stat.size).await?;
            let mut out = File::create(&dst)?;
            let mut buf = vec![0_u8; 64 * 1024];
            loop {
                let read = stream.read(&mut buf).await?;
                if read == 0 {
                    break;
                }
                out.write_all(&buf[..read])?;
            }
            out.flush()?;
            drop(out);
            drop(stream);
            // Fail the export here rather than producing an unverifiable
            // archive that only fails at import time.
            let blake3 = hash_file(&dst)?;
            entries.push(ArchivedEntry {
                key,
                namespace: namespace.clone(),
                size: stat.size,
                created_at: stat.created_at,
                accessed_at: stat.accessed_at,
                hits: stat.hits,
                payload: rel,
                blake3,
            });
        }
    }
    let manifest = Manifest {
        format: FORMAT,
        entries,
    };
    let mut file = File::create(root.join(MANIFEST))?;
    serde_json::to_writer_pretty(&mut file, &manifest)?;
    file.flush()?;
    Ok(manifest.entries.len())
}

/// Import entries from `root`. `warm_up` skips entries already present with
/// the same key; otherwise an existing entry is replaced. Returns
/// `(imported, skipped)`.
pub async fn import(
    storage: &FsStorage,
    root: &Path,
    warm_up: bool,
    namespace: Option<&str>,
) -> Result<(usize, usize), Box<dyn Error>> {
    let text = std::fs::read_to_string(root.join(MANIFEST))?;
    let manifest: Manifest = serde_json::from_str(&text)?;
    if manifest.format != FORMAT {
        return Err(format!("unsupported manifest format {}", manifest.format).into());
    }
    let mut imported = 0usize;
    let mut skipped = 0usize;
    for entry in &manifest.entries {
        if namespace.is_some_and(|filter| filter != entry.namespace) {
            skipped += 1;
            continue;
        }
        let path = payload_file(root, &entry.payload)?;
        let actual = hash_file(&path)?;
        if actual != entry.blake3 {
            return Err(format!("payload verification failed for {}", entry.key).into());
        }
        let view = storage.scoped(&entry.namespace);
        if warm_up && view.stat(&entry.key).await?.is_some() {
            skipped += 1;
            continue;
        }
        // Stream from the verified file; a large archive must not pin its
        // payload in memory during import.
        let file = tokio::fs::File::open(&path).await?;
        if file.metadata().await?.len() != entry.size {
            return Err(format!("payload size mismatch for {}", entry.key).into());
        }
        let stream: ByteStream<'static> = Box::pin(file);
        view.put_stream(&entry.key, stream).await?;
        view.finalize(&entry.key).await?;
        view.restore_meta(&entry.key, entry.created_at, entry.accessed_at, entry.hits)?;
        imported += 1;
    }
    Ok((imported, skipped))
}
