//! Offline ops + CLI surface (plan task 46).
//!
//! The server and its operator commands ship in one binary. Every subcommand
//! here except [`Command::Cluster`] runs **without** a live server; the ones
//! that touch the data directory (`verify`, `cache`, `gc`) take an exclusive
//! [`DataDirLock`] and refuse with a clear message when a running server holds
//! it. `doctor` is read-only and `token` never touches the data dir, so neither
//! locks.
//!
//! The lock is a byte-range advisory lock (`fs2`) on `<data_dir>/.cachette.lock`
//! that `serve()` also holds for the process lifetime. It is deliberately not
//! the SQLite file: SQLite already serialises its own writers across processes,
//! but it cannot tell an operator "a server is running here"; the lock file can.

pub mod migrate;
pub mod transfer;

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fs2::FileExt;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::cli::{
    CacheCommand, ClusterCommand, Command, ConfigCommand, DoctorCommand, IdentityCommand, MintKind,
    Scope, StateCommand, TokenCommand,
};
use crate::config::{Config, split_host_port};
use crate::identity::Identity;
use crate::storage::StorageBackend;
use crate::storage::eviction::{Capacity, Reaper};
use crate::storage::fs::{EntryHealth, FsStorage};
use crate::table::{self, Cell, Row, SortKey, Table};

/// Lock file name inside the data directory.
const LOCK_FILE: &str = ".cachette.lock";

/// Exit code for a command that ran but found a problem (as opposed to `2`,
/// which `main` uses for a config/usage failure).
const FAILED: i32 = 1;

/// Failure acquiring or reading the data directory.
#[derive(Debug, Error)]
pub enum OpsError {
    /// The data directory is held by another cachette process (the server, or
    /// another ops command). `source` is the underlying lock error.
    #[error(
        "data directory {path} is in use by another cachette process \
         (stop the server or the other ops command first): {source}"
    )]
    Locked {
        /// The lock file path.
        path: PathBuf,
        /// The underlying OS lock error.
        source: io::Error,
    },

    /// Filesystem trouble creating or opening the lock file.
    #[error("i/o error at {path}: {source}")]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
}

/// Exclusive, process-lifetime lock over a cachette data directory.
///
/// Held by `serve()` while the server runs, and by the offline ops commands
/// (`verify`/`cache`/`gc`) for the duration of their run. Dropping the guard
/// closes the file and releases the lock.
#[derive(Debug)]
pub struct DataDirLock {
    file: std::fs::File,
}

impl DataDirLock {
    /// Acquire the lock under `dir`, creating the directory if needed.
    ///
    /// Returns [`OpsError::Locked`] when another process already holds it.
    pub fn acquire(dir: &Path) -> Result<Self, OpsError> {
        std::fs::create_dir_all(dir).map_err(|source| OpsError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = dir.join(LOCK_FILE);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|source| OpsError::Io {
                path: path.clone(),
                source,
            })?;
        file.try_lock_exclusive()
            .map_err(|source| OpsError::Locked {
                path: path.clone(),
                source,
            })?;
        Ok(Self { file })
    }
}

impl Drop for DataDirLock {
    fn drop(&mut self) {
        // Closing the file releases the advisory lock on every supported
        // platform; the explicit unlock just makes the intent clear.
        let _ = self.file.unlock();
    }
}

/// Dispatch one ops subcommand. Returns the process exit code.
///
/// # Errors
/// A hard failure that `main` maps to exit code 2 (bad config for the
/// command); a command that ran but found problems returns `Ok(1)` instead.
pub fn run(command: &Command, config: &Config) -> Result<i32, Box<dyn Error>> {
    match command {
        Command::Identity { action } => identity(action.as_ref(), config),
        Command::Verify {
            storage,
            namespace,
            json,
        } => block_on(verify(
            config,
            storage.as_deref(),
            namespace.as_deref(),
            *json,
        )),
        Command::Cache {
            action,
            storage,
            namespace,
        } => block_on(cache(
            action,
            config,
            storage.as_deref(),
            namespace.as_deref(),
        )),
        Command::Gc {
            storage,
            namespace,
            json,
        } => block_on(gc(config, storage.as_deref(), namespace.as_deref(), *json)),
        Command::Doctor { action, json } => match action {
            None => block_on(doctor(config, *json)),
            Some(DoctorCommand::Migrate {
                file,
                let_me_edit,
                ack_caution,
                confirm,
            }) => locked_migrate(config, || {
                block_on(migrate::full(
                    file,
                    *let_me_edit,
                    *ack_caution,
                    confirm,
                    config,
                ))
            }),
            Some(DoctorCommand::MigrateConfig {
                file,
                write,
                ack_caution,
            }) => block_on(migrate::config_only(file, *write, *ack_caution)),
        },
        Command::State { action } => match action {
            StateCommand::Migrate { from, to, confirm } => locked_migrate(config, || {
                block_on(migrate::state_copy(from, to, confirm.as_deref()))
            }),
            StateCommand::Restore { archive, to, force } => locked_migrate(config, || {
                block_on(migrate::state_restore(archive, to, *force))
            }),
            StateCommand::Layout { confirm } => locked_migrate(config, || {
                block_on(migrate::layout(config, confirm.as_deref()))
            }),
            StateCommand::Retag {
                retag,
                file,
                confirm,
            } => locked_migrate(config, || {
                block_on(migrate::retag(
                    config,
                    retag,
                    file.as_deref(),
                    confirm.as_deref(),
                ))
            }),
            StateCommand::DeleteSource { backup, confirm } => locked_migrate(config, || {
                block_on(migrate::delete_source(backup, confirm.as_deref()))
            }),
        },
        Command::Config { action } => match action {
            ConfigCommand::Example => {
                print!("{}", crate::config::example::render_example());
                Ok(0)
            }
            ConfigCommand::Table => {
                print!("{}", crate::config::example::render_config_table());
                Ok(0)
            }
        },
        Command::Token { action } => token(action, config),
        Command::Cluster { action } => block_on(cluster_command(action, config)),
    }
}

/// Open the named storage instance (default: `default`) against the one
/// control DB. All instances share the DB; only the payload root differs.
fn open_named_storage(
    config: &Config,
    name: Option<&str>,
    readonly: bool,
) -> io::Result<FsStorage> {
    let name = name.unwrap_or("default");
    let instance = config
        .storage
        .instances
        .iter()
        .find(|instance| instance.name == name)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown storage instance {name:?}"),
            )
        })?;
    let blob = crate::storage::blob::from_config(instance)?;
    let compression = instance
        .compression
        .as_deref()
        .and_then(crate::storage::codec::Compression::parse)
        .unwrap_or_default();
    if readonly {
        return Ok(FsStorage::open_readonly_instance_with_store(
            &instance.path,
            &config.data_path,
            blob,
            instance.name.clone(),
        )?
        .with_compression(compression));
    }
    Ok(FsStorage::open_instance_with_store(
        &instance.path,
        &config.data_path,
        None,
        blob,
        instance.name.clone(),
    )?
    .with_compression(compression))
}

/// Build a small current-thread runtime for the async ops bodies (the server's
/// multi-thread runtime is created only on the serve path).
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current-thread runtime")
        .block_on(future)
}

/// `cachette identity [rotate]` — print the fingerprint and cert path (plan
/// task 13); with `rotate`, first re-issue the certificate for the same key
/// (plan task 48). A missing/invalid identity is a hard error (exit code 2):
/// `rotate` never mints a new key, because a new key would change the pinned
/// fingerprint and partition the cluster.
fn identity(action: Option<&IdentityCommand>, config: &Config) -> Result<i32, Box<dyn Error>> {
    let dir = config.cert_path();
    let node_id = config.cluster.node_id.as_deref();
    let advertise_addr = config.cluster.advertise_addr.as_deref();
    let identity = match action {
        Some(IdentityCommand::Rotate) => Identity::renew(&dir, node_id, advertise_addr)?,
        // Bare `cachette identity` mints on first run, exactly as before.
        None => Identity::load_or_generate(&dir, node_id, advertise_addr)?,
    };
    println!("fingerprint: {}", identity.fingerprint());
    println!("cert_path: {}", identity.cert_path().display());
    if action.is_some() {
        println!("certificate renewed (same key; fingerprint unchanged)");
    }
    Ok(0)
}

/// Acquire the data-dir lock or return the exit code to use. The error is
/// printed here so every caller gets the same clear message.
/// Offline migration commands mutate or copy the live SQLite index. They must
/// hold the same exclusive data-dir lock as `verify`/`cache`/`gc`, otherwise a
/// running server can write mid-copy and leave torn accounting.
fn locked_migrate(
    config: &Config,
    action: impl FnOnce() -> Result<i32, Box<dyn Error>>,
) -> Result<i32, Box<dyn Error>> {
    let _lock = match acquire(&config.state_dir()) {
        Ok(lock) => lock,
        Err(code) => return Ok(code),
    };
    action()
}

fn acquire(dir: &Path) -> Result<DataDirLock, i32> {
    DataDirLock::acquire(dir).map_err(|err| {
        eprintln!("cachette: {err}");
        FAILED
    })
}

/// `cachette verify` — recompute every published entry's digest (plan task 50)
/// and report the ones that no longer match. Non-zero exit on any finding.
async fn verify(
    config: &Config,
    storage_name: Option<&str>,
    namespace: Option<&str>,
    json: bool,
) -> Result<i32, Box<dyn Error>> {
    // Read-only: WAL readers can inspect the live index while the server runs.
    let storage = open_named_storage(config, storage_name, true)?;
    let storage = namespace.map(|ns| storage.scoped(ns)).unwrap_or(storage);
    let reports = storage.verify_all()?;
    let bad = reports.iter().filter(|report| !report.is_ok()).count();
    if json {
        let entries: Vec<VerifyEntryJson<'_>> = reports
            .iter()
            .map(|report| VerifyEntryJson {
                key: &report.key,
                size: report.size,
                health: health_label(&report.health),
                ok: report.is_ok(),
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&VerifyJson {
                namespace,
                total: reports.len(),
                bad,
                entries,
            })?
        );
        return Ok(if bad == 0 { 0 } else { FAILED });
    }
    for report in &reports {
        if report.is_ok() {
            continue;
        }
        println!(
            "{}: {} (size={})",
            report.key,
            health_label(&report.health),
            report.size
        );
    }
    println!(
        "verified {} entr{}; {} need attention",
        reports.len(),
        if reports.len() == 1 { "y" } else { "ies" },
        bad
    );
    Ok(if bad == 0 { 0 } else { FAILED })
}

/// Serializable shape of `verify --json`.
#[derive(serde::Serialize)]
struct VerifyJson<'a> {
    namespace: Option<&'a str>,
    total: usize,
    bad: usize,
    entries: Vec<VerifyEntryJson<'a>>,
}

#[derive(serde::Serialize)]
struct VerifyEntryJson<'a> {
    key: &'a str,
    size: u64,
    health: String,
    ok: bool,
}

/// Human label for an [`EntryHealth`] verdict.
fn health_label(health: &EntryHealth) -> String {
    match health {
        EntryHealth::Ok => String::from("ok"),
        EntryHealth::MissingBlob => String::from("missing-blob"),
        EntryHealth::MissingChunk { missing, total } => {
            format!("missing-chunk ({missing} of {total} chunk files gone)")
        }
        EntryHealth::MissingDigest => String::from("missing-digest (pre-task-50 row)"),
        EntryHealth::SizeMismatch { expected, actual } => {
            format!("size-mismatch (expected {expected}, actual {actual})")
        }
        EntryHealth::DigestMismatch { expected, actual } => {
            format!("digest-mismatch (expected {expected}, actual {actual})")
        }
    }
}

/// `cachette cache list|prune` — inspect or selectively evict entries through
/// the same storage path the server uses (plan task 46).
async fn cache(
    action: &CacheCommand,
    config: &Config,
    storage_name: Option<&str>,
    namespace: Option<&str>,
) -> Result<i32, Box<dyn Error>> {
    // Listing and dry-run pruning only read the WAL snapshot, so they work
    // while the server is running. Real pruning still needs the data-dir lock.
    let readonly = matches!(action, CacheCommand::List { .. })
        || matches!(action, CacheCommand::Prune { dry_run: true, .. })
        || matches!(action, CacheCommand::Retention { .. });
    let _lock = if readonly {
        None
    } else {
        match acquire(&config.state_dir()) {
            Ok(lock) => Some(lock),
            Err(code) => return Ok(code),
        }
    };
    let storage = open_named_storage(config, storage_name, readonly)?;
    let storage = namespace.map(|ns| storage.scoped(ns)).unwrap_or(storage);
    match action {
        CacheCommand::List {
            json,
            offset,
            limit,
        } => {
            let entries = storage.list().await?;
            let total = entries.len();
            let selected: Vec<_> = entries
                .iter()
                .skip(offset.unwrap_or(0))
                .take(limit.unwrap_or(usize::MAX))
                .collect();
            if *json {
                let rows: Vec<EntryJson<'_>> = selected
                    .iter()
                    .map(|entry| EntryJson {
                        namespace,
                        key: entry.key.as_str(),
                        size: entry.size,
                        created_at: entry.created_at,
                        accessed_at: entry.accessed_at,
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                println!(
                    "{:<48} {:>12} {:>12} {:>12}",
                    "key", "size", "created", "accessed"
                );
                for entry in &selected {
                    println!(
                        "{:<48} {:>12} {:>12} {:>12}",
                        entry.key, entry.size, entry.created_at, entry.accessed_at
                    );
                }
                if selected.len() == total {
                    println!("{} entr{}", total, plural(total));
                } else {
                    println!("{} of {} entr{}", selected.len(), total, plural(total));
                }
            }
            Ok(0)
        }
        CacheCommand::Prune {
            older_than,
            dry_run,
        } => {
            let window = parse_duration(older_than).map_err(invalid_input)?;
            let now = u64::try_from(crate::auth::now_secs()).unwrap_or(0);
            let cutoff = now.saturating_sub(window);
            let entries = storage.list().await?;
            let mut count = 0usize;
            let mut freed = 0u64;
            for entry in entries {
                // LRU window: an entry is pruneable when it has not been read
                // within `older_than` (accessed_at is the LRU input).
                if entry.accessed_at >= cutoff {
                    continue;
                }
                if *dry_run {
                    println!(
                        "would delete {} ({} bytes, last read {})",
                        entry.key, entry.size, entry.accessed_at
                    );
                } else {
                    storage.delete(&entry.key).await?;
                    println!("deleted {} ({} bytes)", entry.key, entry.size);
                }
                count += 1;
                freed += entry.size;
            }
            println!(
                "{} {} entr{}, {} bytes",
                if *dry_run { "would prune" } else { "pruned" },
                count,
                plural(count),
                freed
            );
            Ok(0)
        }
        CacheCommand::Export { path } => {
            let count = crate::ops::transfer::export(&storage, path, namespace).await?;
            println!("exported {count} entries to {}", path.display());
            Ok(0)
        }
        CacheCommand::Import { path, warm_up } => {
            let (imported, skipped) =
                crate::ops::transfer::import(&storage, path, *warm_up, namespace).await?;
            println!("imported {imported} entries, skipped {skipped}");
            Ok(0)
        }
        CacheCommand::Retention { json } => {
            let retention = crate::config::runtime_retention(config)?;
            let mut candidates =
                crate::storage::eviction::retention_candidates(&storage, &retention).await?;
            // Preview the same policy the periodic sweep applies: `none`
            // never deletes, and `-n` restricts the preview to one tenant.
            if config.cache.eviction == crate::config::Eviction::None {
                candidates.clear();
            }
            if let Some(filter) = namespace {
                candidates.retain(|(candidate, _, _)| candidate == filter);
            }
            if *json {
                let rows: Vec<RetentionJson<'_>> = candidates
                    .iter()
                    .map(|(namespace, key, size)| RetentionJson {
                        namespace,
                        key,
                        size: *size,
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                for (namespace, key, size) in &candidates {
                    println!("{namespace}: {key} ({size} bytes)");
                }
                println!(
                    "{} retention candidate{}",
                    candidates.len(),
                    if candidates.len() == 1 { "" } else { "s" }
                );
            }
            Ok(0)
        }
    }
}

/// Serializable row for `cache retention --json`.
#[derive(serde::Serialize)]
struct RetentionJson<'a> {
    namespace: &'a str,
    key: &'a str,
    size: u64,
}

/// Serializable entry row for `cache --json`.
#[derive(serde::Serialize)]
struct EntryJson<'a> {
    namespace: Option<&'a str>,
    key: &'a str,
    size: u64,
    created_at: u64,
    accessed_at: u64,
}

/// `cachette gc` — one reservation-reaper + orphan-sweep pass (plan task 34's
/// [`Reaper`]) then exit.
async fn gc(
    config: &Config,
    storage_name: Option<&str>,
    namespace: Option<&str>,
    json: bool,
) -> Result<i32, Box<dyn Error>> {
    let _lock = match acquire(&config.state_dir()) {
        Ok(lock) => lock,
        Err(code) => return Ok(code),
    };
    let storage = open_named_storage(config, storage_name, false)?;
    let storage = namespace.map(|ns| storage.scoped(ns)).unwrap_or(storage);
    let reaper = Reaper::new(Duration::from_secs(config.cache.reservation_ttl_seconds));
    let report = reaper.sweep_once(&storage).await?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&GcJson {
                namespace,
                reservations_reaped: report.reservations_reaped,
                orphan_blobs_swept: report.orphan_blobs_swept,
                orphan_chunks_swept: report.orphan_chunks_swept,
                chunk_temps_swept: report.chunk_temps_swept,
                zero_ref_chunk_rows_purged: report.zero_ref_chunk_rows_purged,
                chunk_locks_swept: report.chunk_locks_swept,
                blob_locks_swept: report.blob_locks_swept,
            })?
        );
    } else {
        println!("reservations_reaped: {}", report.reservations_reaped);
        println!("orphan_blobs_swept: {}", report.orphan_blobs_swept);
        println!("chunk_locks_swept: {}", report.chunk_locks_swept);
    }
    Ok(0)
}

/// Serializable shape of `gc --json`.
#[derive(serde::Serialize)]
struct GcJson<'a> {
    namespace: Option<&'a str>,
    reservations_reaped: u64,
    orphan_blobs_swept: u64,
    orphan_chunks_swept: u64,
    chunk_temps_swept: u64,
    zero_ref_chunk_rows_purged: u64,
    chunk_locks_swept: u64,
    blob_locks_swept: u64,
}

/// `cachette doctor` — read-only health check of config, storage, SQLite,
/// identity, seeds, and disk headroom (plan task 46). Non-zero exit if any
/// check fails; the config itself was already parsed + validated by
/// [`crate::config::load`] before this runs.
async fn doctor(config: &Config, json: bool) -> Result<i32, Box<dyn Error>> {
    let mut checks: Vec<DoctorCheck> = Vec::new();
    let mut failures = 0usize;
    let mut add = |name: String, status: &'static str, detail: String| {
        if status == "fail" {
            failures += 1;
        }
        checks.push(DoctorCheck {
            name,
            status,
            detail,
        });
    };

    let path = &config.storage.fs.path;
    add(String::from("config"), "ok", String::from("ok"));

    // Probe the control directory and every payload root without creating or
    // writing anything: doctor is safe to run against a live server's tree.
    // A missing directory is the normal pre-first-boot state, not a failure.
    let state_dir = config.state_dir();
    match probe_path(&state_dir) {
        Ok(()) => add(
            String::from("data dir"),
            "ok",
            format!("writable ({})", state_dir.display()),
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => add(
            String::from("data dir"),
            "info",
            format!("not created yet ({})", state_dir.display()),
        ),
        Err(err) => add(
            String::from("data dir"),
            "fail",
            format!("NOT writable ({}): {err}", state_dir.display()),
        ),
    }
    for instance in &config.storage.instances {
        let name = format!("payload root {}", instance.name);
        match probe_path(&instance.path) {
            Ok(()) => add(
                name,
                "ok",
                format!("writable ({})", instance.path.display()),
            ),
            Err(err) if err.kind() == io::ErrorKind::NotFound => add(
                name,
                "info",
                format!("not created yet ({})", instance.path.display()),
            ),
            Err(err) => add(
                name,
                "fail",
                format!("NOT writable ({}): {err}", instance.path.display()),
            ),
        }
    }

    // SQLite: `PRAGMA integrity_check` + accounted bytes (read-only queries).
    let db = config.data_path.clone();
    match sqlite_report(&db) {
        Ok((true, used, true)) => add(
            String::from("sqlite"),
            "ok",
            format!("ok ({used} bytes accounted)"),
        ),
        Ok((_, _, false)) => add(
            String::from("sqlite"),
            "info",
            String::from("not initialized (created on first boot)"),
        ),
        Ok((false, _, true)) => add(
            String::from("sqlite"),
            "fail",
            String::from("integrity_check FAILED"),
        ),
        Err(err) => add(String::from("sqlite"), "fail", format!("unreadable: {err}")),
    }

    // Identity: read only. A pair is generated on first boot, so its absence
    // is normal and never a failure; a partial or inconsistent pair is.
    match Identity::load_existing(&config.cert_path()) {
        Ok(Some(identity)) => add(
            String::from("identity"),
            "ok",
            format!(
                "ok (fingerprint {}, {})",
                identity.fingerprint(),
                identity.cert_path().display()
            ),
        ),
        Ok(None) => add(
            String::from("identity"),
            "info",
            format!(
                "not generated yet (created on first boot) ({})",
                config.cert_path().display()
            ),
        ),
        Err(err) => add(String::from("identity"), "fail", format!("FAILED: {err}")),
    }

    // Seed reachability (only meaningful in cluster mode).
    if config.cluster.enabled {
        if config.cluster.seeds.is_empty() {
            add(
                String::from("seeds"),
                "info",
                String::from("none configured"),
            );
        }
        for seed in &config.cluster.seeds {
            let status = if seed_reachable(seed).await {
                "ok"
            } else {
                "fail"
            };
            let detail = if status == "ok" {
                "reachable"
            } else {
                "unreachable"
            };
            add(format!("seed {seed}"), status, String::from(detail));
        }
    } else {
        add(
            String::from("seeds"),
            "info",
            String::from("skipped (cluster disabled)"),
        );
    }

    // Disk free vs the configured floor. Sitting below `min_free` is a normal
    // operating condition (it is exactly what triggers eviction), so it is only
    // reported; doctor fails when the volume is so full that writes will fail.
    const CRITICAL_FREE: u64 = 64 * 1024 * 1024;
    let used = sqlite_report(&db).map(|(_, used, _)| used).unwrap_or(0);
    match Capacity::from_disk(
        config.storage.fs.min_free,
        config.cache.max_size,
        path,
        used,
    ) {
        Ok(capacity) => {
            let avail = fs2::available_space(path).unwrap_or(0);
            if avail < CRITICAL_FREE {
                add(
                    String::from("disk"),
                    "fail",
                    format!(
                        "CRITICALLY LOW ({avail} free, floor {}, < 64MiB headroom)",
                        capacity.min_free
                    ),
                );
            } else if avail < capacity.min_free {
                add(
                    String::from("disk"),
                    "warn",
                    format!(
                        "below eviction floor ({avail} free, floor {}) - eviction will run",
                        capacity.min_free
                    ),
                );
            } else {
                add(
                    String::from("disk"),
                    "ok",
                    format!(
                        "ok ({avail} free, floor {}, quota {})",
                        capacity.min_free,
                        if config.cache.max_size == 0 {
                            String::from("unlimited")
                        } else {
                            config.cache.max_size.to_string()
                        }
                    ),
                );
            }
        }
        Err(err) => add(
            String::from("disk"),
            "fail",
            format!("cannot stat {}: {err}", path.display()),
        ),
    }

    for instance in &config.storage.instances {
        let name = format!("instance {}", instance.name);
        if !config.data_path.exists() {
            add(
                name,
                "info",
                String::from("not initialized (created on first boot)"),
            );
            continue;
        }
        match open_named_storage(config, Some(&instance.name), true) {
            Ok(storage) => {
                let used = storage.instance_used_bytes().await.unwrap_or(0);
                let (logical, unique, saved) = storage.dedup_stats();
                add(
                    name,
                    "ok",
                    format!(
                        "{} used, CDC {} logical / {} unique / {} saved",
                        human_bytes(used),
                        human_bytes(logical),
                        human_bytes(unique),
                        human_bytes(saved)
                    ),
                );
            }
            Err(err) => add(name, "fail", format!("cannot open index: {err}")),
        }
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&DoctorJson {
                ok: failures == 0,
                checks,
            })?
        );
    } else {
        for check in checks {
            println!("{}: {}", check.name, check.detail);
        }
    }
    Ok(if failures == 0 { 0 } else { FAILED })
}

/// One row of `doctor --json`; `status` is `ok`, `info`, `warn` or `fail`.
#[derive(serde::Serialize)]
struct DoctorCheck {
    name: String,
    status: &'static str,
    detail: String,
}

#[derive(serde::Serialize)]
struct DoctorJson {
    ok: bool,
    checks: Vec<DoctorCheck>,
}

/// Read-only stand-in for the old write-a-probe check: confirm `dir` exists,
/// is a directory, and is not marked read-only. Never creates or writes a file
/// (the test used to leave a `.cachette-doctor-*` probe behind).
fn probe_path(dir: &Path) -> io::Result<()> {
    let metadata = std::fs::metadata(dir)?;
    if !metadata.is_dir() {
        return Err(io::Error::other("not a directory"));
    }
    if metadata.permissions().readonly() {
        return Err(io::Error::other("read-only"));
    }
    Ok(())
}

/// `(integrity_ok, accounted_bytes, db_exists)` for the SQLite index at `db`.
/// Opens read-only so a doctor run cannot create a DB, journal, or WAL file.
fn sqlite_report(db: &Path) -> io::Result<(bool, u64, bool)> {
    let conn =
        match rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        {
            Ok(conn) => conn,
            Err(_) if !db.is_file() => return Ok((true, 0, false)),
            Err(err) => {
                return Err(io::Error::other(format!("open {}: {err}", db.display())));
            }
        };
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|err| io::Error::other(format!("integrity_check: {err}")))?;
    let used: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(size), 0) FROM entries WHERE complete = 1",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    Ok((integrity == "ok", u64::try_from(used).unwrap_or(0), true))
}

/// TCP-connect a seed within a short timeout (reachability only).
async fn seed_reachable(seed: &str) -> bool {
    let Some((host, port)) = split_host_port(seed) else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
        .to_owned();
    tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .is_ok_and(|connected| connected.is_ok())
}

/// `cachette token <kind>` — mint tokens for the configured secret (plan
/// task 46); kind `buildx-jwt` mints the buildx `type=gha` bearer JWT.
fn token(action: &TokenCommand, config: &Config) -> Result<i32, Box<dyn Error>> {
    match action {
        TokenCommand::List => {
            let body = block_on(admin_request(config, "GET", "/_internal/tokens", None))?;
            println!("{body}");
            return Ok(0);
        }
        TokenCommand::Revoke { token, all } => {
            let payload = serde_json::json!({ "token": token, "all": all }).to_string();
            let body = block_on(admin_request(
                config,
                "POST",
                "/_internal/revoke",
                Some(payload),
            ))?;
            println!("{body}");
            return Ok(0);
        }
        TokenCommand::Mint {
            scope,
            repo,
            run,
            kind,
        } => {
            let secret = config
                .auth
                .secret
                .as_deref()
                .ok_or("auth.secret is not set; nothing to mint with")?;
            match kind.as_ref() {
                Some(MintKind::BuildxJwt { exp }) => {
                    let ttl = parse_duration(exp).map_err(invalid_input)?;
                    let now = crate::auth::now_secs();
                    let jwt = mint_buildx_jwt(secret, ttl, now)?;
                    println!("{jwt}");
                    eprintln!(
                        "# HS256 bearer for buildx type=gha / @actions/cache: ac=\"[]\", exp=now+{ttl}s, nbf=now-5s"
                    );
                    eprintln!(
                        "# export it as the forge secret / ACTIONS_RUNTIME_TOKEN; the server verifies"
                    );
                    eprintln!(
                        "# its signature against [auth].secret, so no [auth] tokens entry is needed"
                    );
                    eprintln!(
                        "# (auth.mode = \"bearer\" or \"merge\"; hmac mode never looks at bearer tokens)"
                    );
                }
                Some(MintKind::Hmac { scope, repo, run }) => print_hmac(secret, scope, repo, *run),
                None => print_hmac(secret, scope, repo, *run),
            }
        }
    }
    Ok(0)
}

/// Print the `Forgejo-Cache-*` header values for one HMAC token.
fn print_hmac(secret: &str, scope: &Scope, repo: &str, run: u64) {
    let timestamp = crate::auth::now_secs();
    // The artifactcache HMAC carries no server-side scope; the only
    // scope-like field is the verbatim write-isolation key. `write`
    // mints a non-empty key, `read` leaves it empty.
    let isolation = match scope {
        Scope::Read => "",
        Scope::Write => repo,
    };
    let mac = crate::auth::hmac::mint(secret, repo, run, timestamp, isolation);
    println!("{}: {repo}", crate::auth::hmac::HEADER_REPO);
    println!("{}: {run}", crate::auth::hmac::HEADER_RUN);
    println!("{}: {timestamp}", crate::auth::hmac::HEADER_TS);
    if !isolation.is_empty() {
        println!("{}: {isolation}", crate::auth::hmac::HEADER_WRITE_ISOLATION);
    }
    println!("{}: {mac}", crate::auth::hmac::HEADER_MAC);
}

/// Mint the HS256 bearer JWT that buildx `type=gha` (go-actions-cache) and
/// the @actions/cache toolkit accept: `ac="[]"`, `exp`/`nbf` from now, three
/// dot-separated base64url segments. The server verifies the HS256 signature
/// against `[auth].secret` — the key it was minted with — so in `bearer`/
/// `merge` modes it authorizes v1 and Twirp requests with no `[auth] tokens`
/// listing (`hmac` mode never looks at bearer tokens). The client enforces
/// `exp` locally (`cache token expired at ...`), which is why the caller
/// controls the TTL instead of hard-coding a short one. Self-checked against
/// our own validator before printing.
fn mint_buildx_jwt(secret: &str, ttl_seconds: u64, now_unix: i64) -> Result<String, io::Error> {
    let token = crate::auth::jwt::mint(secret, "[]", ttl_seconds, now_unix);
    if let Err(err) = crate::auth::jwt::validate(&token, secret, now_unix) {
        return Err(invalid_input(format!(
            "internal: minted JWT fails self-check: {err}"
        )));
    }
    Ok(token)
}

/// `cachette cluster status [--watch]` — fetch the live member table from the
/// running server's loopback admin endpoint (plan task 46). This is the one
/// subcommand that requires a live server.
async fn cluster_command(action: &ClusterCommand, config: &Config) -> Result<i32, Box<dyn Error>> {
    match action {
        ClusterCommand::Status { sort, theme } => match fetch_cluster(config).await {
            Ok(body) => {
                print_status_table(
                    &body,
                    &table::Options {
                        theme: theme.clone(),
                        sort: sort.clone(),
                    },
                );
                Ok(0)
            }
            Err(err) => {
                eprintln!("cachette: {err}");
                Ok(FAILED)
            }
        },
        ClusterCommand::Peer { action } => cluster_peer(action, config).await,
    }
}

async fn cluster_peer(
    action: &crate::cli::PeerCommand,
    config: &Config,
) -> Result<i32, Box<dyn Error>> {
    use crate::cli::PeerCommand;
    let (path, body) = match action {
        PeerCommand::List { watch } => {
            let interval = match watch {
                None => None,
                Some(raw) => Some(Duration::from_secs(
                    parse_duration(raw).map_err(invalid_input)?.max(1),
                )),
            };
            loop {
                match fetch_cluster(config).await {
                    Ok(body) => print_member_table(&body),
                    Err(err) => {
                        eprintln!("cachette: {err}");
                        return Ok(FAILED);
                    }
                }
                let Some(interval) = interval else {
                    return Ok(0);
                };
                tokio::time::sleep(interval).await;
            }
        }
        PeerCommand::Add { addr, node_id, fingerprint } => (
            "/_internal/cluster/peers/add",
            serde_json::json!({ "addr": addr, "node_id": node_id, "fingerprint": fingerprint }).to_string(),
        ),
        PeerCommand::Remove { peer } => (
            "/_internal/cluster/peers/remove",
            serde_json::json!({ "peer": peer }).to_string(),
        ),
        PeerCommand::Edit { peer, addr, node_id, fingerprint } => (
            "/_internal/cluster/peers/edit",
            serde_json::json!({ "peer": peer, "addr": addr, "node_id": node_id, "fingerprint": fingerprint }).to_string(),
        ),
    };
    match admin_request(config, "POST", path, Some(body)).await {
        Ok(body) => {
            println!("{body}");
            Ok(0)
        }
        Err(err) => {
            eprintln!("cachette: {err}");
            Ok(FAILED)
        }
    }
}

fn json_u64(value: &serde_json::Value, key: &str) -> u64 {
    value
        .get(key)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

fn share_percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64 * 100.0
    }
}

fn print_status_table(body: &str, opts: &table::Options) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        println!("{body}");
        return;
    };

    // Spend the terminal budget on identity first, then on the usage bar:
    // 33 chars of fixed peer columns + 22 of borders/separators + 9 around
    // the bar. This keeps the table inside COLUMNS while showing as much of
    // the fingerprint as fits (16..32) and a readable bar (10..20 cells).
    let width = table::terminal_width();
    let id_chars = width.saturating_sub(76).clamp(8, 32);
    let bar_width = width.saturating_sub(64 + id_chars).min(20);
    // Decimals are a luxury: only spend columns on them on wide terminals.
    let decimals = if width >= 140 {
        2
    } else if width >= 110 {
        1
    } else {
        0
    };
    // Size style: `463.7GiB` -> `463.7GB` -> `469G`, in that order as the
    // terminal narrows. The value always uses 1024-based steps.
    let (size_style, size_decimals) = if width >= 110 {
        (SizeStyle::Full, usize::from(width >= 140) + 1)
    } else if width >= 80 {
        (SizeStyle::Short, 1)
    } else {
        (SizeStyle::Terse, 0)
    };
    let size = |bytes: u64| human_bytes_style(bytes, size_decimals, size_style);
    // Shortest prefix that still distinguishes a node from the others, so
    // `nexus`/`march` become `n`/`m` until a `monarch` forces `ne`/`ma`/`mo`.
    let peer_names: Vec<String> = value
        .get("peers")
        .and_then(|v| v.as_array())
        .map(|peers| {
            peers
                .iter()
                .map(|peer| {
                    peer.get("name")
                        .and_then(|v| v.as_str())
                        .or_else(|| peer.get("node_id").and_then(|v| v.as_str()))
                        .unwrap_or_default()
                        .to_owned()
                })
                .collect()
        })
        .unwrap_or_default();
    let disambiguate = |name: &str| -> String {
        let chars: Vec<char> = name.chars().collect();
        let mut len = 1;
        while len < chars.len()
            && peer_names.iter().any(|other| {
                other != name && other.chars().take(len).eq(chars.iter().copied().take(len))
            })
        {
            len += 1;
        }
        chars.into_iter().take(len.min(8)).collect()
    };
    let size_cell = |bytes: u64, color: Option<table::Color>| {
        Cell::adaptive(
            size(bytes),
            vec![
                human_bytes_style(bytes, 1, SizeStyle::Short),
                human_bytes_style(bytes, 0, SizeStyle::Terse),
            ],
            color,
        )
    };

    let peers = value
        .get("peers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut peer_rows = Vec::new();
    for peer in &peers {
        let total = json_u64(peer, "total_bytes");
        let used = json_u64(peer, "used_bytes");
        let avail = total.saturating_sub(used);
        let use_percent = share_percent(used, total);
        let name = peer
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| peer.get("node_id").and_then(|v| v.as_str()).unwrap_or(""));
        let fingerprint = peer
            .get("fingerprint")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let short_id: String = fingerprint.chars().take(id_chars).collect();
        let source = peer.get("source").and_then(|v| v.as_str()).unwrap_or("?");
        // For self, show physical bytes with the logical count in brackets.
        let stored = if source == "self" {
            value
                .get("dedup")
                .and_then(|d| d.get("unique"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(used)
        } else {
            used
        };
        let used_text = if stored == used {
            size(used)
        } else {
            format!("{}({})", size(stored), size(used))
        };
        let type_short = match source {
            "self" => "sf",
            "seed" => "sd",
            "mdns" => "md",
            "direct" => "dr",
            _ => {
                if source.len() >= 2 {
                    &source[..2]
                } else {
                    source
                }
            }
        };
        peer_rows.push(Row::new(
            vec![
                Cell::adaptive(
                    name.to_owned(),
                    vec![name.chars().take(8).collect(), disambiguate(name)],
                    None,
                ),
                Cell::adaptive(
                    short_id.clone(),
                    vec![
                        fingerprint.chars().take(8).collect(),
                        fingerprint.chars().take(4).collect(),
                    ],
                    None,
                ),
                Cell::adaptive(source.to_owned(), vec![type_short.to_owned()], None),
                size_cell(total, None),
                Cell::plain(used_text),
                size_cell(avail, Some(table::Theme::avail_color(avail))),
                Cell::adaptive(
                    table::usage_bar(use_percent, bar_width, decimals),
                    vec![
                        table::usage_bar(use_percent, 3, 0),
                        table::percent_text(use_percent, 0),
                    ],
                    Some(table::Theme::usage_color(use_percent)),
                ),
            ],
            vec![
                SortKey::Text(name.to_ascii_lowercase()),
                SortKey::Text(short_id),
                SortKey::Text(source.to_owned()),
                SortKey::Num(total as f64),
                SortKey::Num(used as f64),
                SortKey::Num(avail as f64),
                SortKey::Num(use_percent),
            ],
        ));
    }
    table::print_table(
        Table {
            title: format!("{} cluster peers", peer_rows.len()),
            headers: vec!["NODE", "ID", "TYPE", "SIZE", "USED", "AVAIL", "USE%"]
                .into_iter()
                .map(String::from)
                .collect(),
            ids: vec!["node", "id", "type", "size", "used", "avail", "use%"]
                .into_iter()
                .map(String::from)
                .collect(),
            rows: peer_rows,
            right: vec![false, false, false, true, true, true, false],
            min_widths: vec![4, 4, 2, 2, 2, 2, 2],
            shrink_order: vec![1, 6, 0, 3, 4, 5],
            expand: vec![0, 1],
        },
        opts,
    );

    let instances = value
        .get("instances")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut storage_rows = Vec::new();
    for instance in &instances {
        let used = json_u64(instance, "used");
        let logical = json_u64(instance, "logical");
        let unique = json_u64(instance, "unique");
        let saved = json_u64(instance, "saved");
        let dedup_percent = share_percent(saved, logical);
        let name = instance.get("name").and_then(|v| v.as_str()).unwrap_or("");
        storage_rows.push(Row::new(
            vec![
                Cell::adaptive(name.to_owned(), vec![name.chars().take(8).collect()], None),
                size_cell(used, None),
                size_cell(logical, None),
                size_cell(unique, None),
                size_cell(saved, None),
                Cell::adaptive(
                    table::usage_bar(dedup_percent, bar_width, decimals),
                    vec![
                        table::usage_bar(dedup_percent, 3, 0),
                        table::percent_text(dedup_percent, 0),
                    ],
                    Some(table::Color::Green),
                ),
            ],
            vec![
                SortKey::Text(name.to_ascii_lowercase()),
                SortKey::Num(used as f64),
                SortKey::Num(logical as f64),
                SortKey::Num(unique as f64),
                SortKey::Num(saved as f64),
                SortKey::Num(dedup_percent),
            ],
        ));
    }
    table::print_table(
        Table {
            title: format!("{} storage instances", storage_rows.len()),
            headers: vec!["INSTANCE", "USED", "LOGICAL", "UNIQUE", "SAVED", "DEDUP%"]
                .into_iter()
                .map(String::from)
                .collect(),
            ids: vec!["instance", "used", "logical", "unique", "saved", "dedup%"]
                .into_iter()
                .map(String::from)
                .collect(),
            rows: storage_rows,
            right: vec![false, true, true, true, true, false],
            min_widths: vec![4, 2, 2, 2, 2, 2],
            shrink_order: vec![5, 0, 1, 2, 3, 4],
            expand: vec![0],
        },
        opts,
    );
}

/// Dial the local server over mTLS (pinning the node's own SPKI fingerprint)
/// and `GET /_internal/cluster`, returning the JSON body.
async fn admin_request(
    config: &Config,
    method: &str,
    path: &str,
    body: Option<String>,
) -> Result<String, Box<dyn Error>> {
    let secret = config
        .auth
        .secret
        .as_deref()
        .ok_or("auth.secret is not set; cannot authenticate to the admin endpoint")?;
    let identity = Identity::load_or_generate(
        &config.cert_path(),
        config.cluster.node_id.as_deref(),
        config.cluster.advertise_addr.as_deref(),
    )?;
    // Trust decision: the server presents its own identity certificate; we pin
    // exactly that SPKI fingerprint (the same model peers use), never a CA.
    let mut seed = BTreeMap::new();
    seed.insert(String::from("self"), identity.fingerprint().to_owned());
    let pins = Arc::new(crate::tls::PeerPins::new(&seed, false));
    let client =
        crate::cluster::tls_client::client_config(identity.cert_pem(), identity.key_pem(), pins)
            .map_err(|err| io::Error::other(format!("build TLS client: {err}")))?;

    let addr = connect_addr(config);
    let (host, port) = split_host_port(&addr).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("bad address: {addr}"))
    })?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
        .to_owned();
    let server_name = rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("bad host: {host}")))?;

    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|err| io::Error::other(format!("connect {addr}: {err}")))?;
    let mut stream = TlsConnector::from(client)
        .connect(server_name, tcp)
        .await
        .map_err(|err| io::Error::other(format!("TLS handshake failed: {err}")))?;
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n"
    );
    if let Some(body) = &body {
        let _ = write!(
            request,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    if let Some(body) = &body {
        stream.write_all(body.as_bytes()).await?;
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    parse_http(&raw)
}

async fn fetch_cluster(config: &Config) -> Result<String, Box<dyn Error>> {
    admin_request(config, "GET", "/_internal/cluster", None).await
}

/// The address to dial the local server: the advertise address (which defaults
/// to `[cluster] listen`), with wildcard hosts folded to loopback.
fn connect_addr(config: &Config) -> String {
    let raw = config
        .cluster
        .advertise_addr
        .clone()
        .unwrap_or_else(|| config.cluster.listen.clone());
    match split_host_port(&raw) {
        Some((host, port)) => {
            let host = match host {
                "0.0.0.0" => "127.0.0.1",
                "::" | "[::]" => "::1",
                other => other,
            };
            format!("{host}:{port}")
        }
        None => raw,
    }
}

/// Minimal HTTP/1.1 response parser for the `Connection: close` GET above:
/// split head/body, require a 2xx status, return the body.
fn parse_http(raw: &[u8]) -> Result<String, Box<dyn Error>> {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("malformed HTTP response (no header terminator)")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or("malformed HTTP status line")?;
    if !(200..300).contains(&status) {
        return Err(format!("admin endpoint returned HTTP {status}: {body}").into());
    }
    Ok(body)
}

/// Render the member table from the JSON body.
fn print_member_table(body: &str) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        println!("{body}");
        return;
    };
    let node_id = value.get("node_id").and_then(|v| v.as_str()).unwrap_or("");
    println!("node: {node_id}");
    let peers = value
        .get("peers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    println!(
        "{:<24} {:<28} {:<7} {:>8} {:>10} {:>10}",
        "node_id", "addr", "source", "health", "age(s)", "used"
    );
    let now = u64::try_from(crate::auth::now_secs()).unwrap_or(0);
    for peer in &peers {
        let id = peer.get("node_id").and_then(|v| v.as_str()).unwrap_or("");
        let addr = peer.get("addr").and_then(|v| v.as_str()).unwrap_or("");
        let healthy = peer
            .get("healthy")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let last_hello = peer
            .get("last_hello")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let used = peer
            .get("used_bytes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let source = peer
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or("seed");
        let age = if last_hello == 0 {
            String::from("-")
        } else {
            now.saturating_sub(last_hello).to_string()
        };
        println!(
            "{id:<24} {addr:<28} {source:<7} {:>8} {age:>10} {used:>10}",
            if healthy { "ok" } else { "unhealthy" }
        );
    }
    println!(
        "{} peer{}",
        peers.len(),
        if peers.len() == 1 { "" } else { "s" }
    );
}

/// Parse a `--older-than` window like `7d`, `12h`, `90s` into seconds. A bare
/// integer is rejected so the unit is never ambiguous.
fn parse_duration(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    // A bare integer counts as seconds (e.g. `3600` for one hour).
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        return raw.parse().map_err(|_| format!("invalid duration {raw:?}"));
    }
    let (digits, unit) = raw.split_at(raw.len().checked_sub(1).ok_or("empty duration")?);
    let multiplier: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        "w" => 7 * 24 * 60 * 60,
        "y" => 365 * 24 * 60 * 60,
        _ => return Err(format!("unknown unit in {raw:?} (use s/m/h/d/w/y)")),
    };
    let value: u64 = digits
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration {raw:?}"))?;
    value
        .checked_mul(multiplier)
        .ok_or_else(|| format!("duration {raw:?} overflows"))
}

/// How much room a size column has. `GiB` is the correct 1024-based label;
/// `GB` and finally `G` are increasingly terse fallbacks for narrow tables,
/// but the value always uses 1024-based steps.
#[derive(Clone, Copy)]
enum SizeStyle {
    Full,
    Short,
    Terse,
}

/// Human-readable byte count with correct 1024-based units (`GiB`, `MiB`).
fn human_bytes(bytes: u64) -> String {
    human_bytes_style(bytes, 1, SizeStyle::Full)
}

/// Table variant: decimals and unit width follow the available columns.
fn human_bytes_style(bytes: u64, decimals: usize, style: SizeStyle) -> String {
    const FULL: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    const SHORT: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    const TERSE: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < FULL.len() {
        value /= 1024.0;
        unit += 1;
    }
    let units = match style {
        SizeStyle::Full => FULL,
        SizeStyle::Short => SHORT,
        SizeStyle::Terse => TERSE,
    };
    format!("{value:.*}{}", decimals, units[unit])
}

/// Pluralization helper for the `entry`/`entries` summary lines.
fn plural(count: usize) -> &'static str {
    if count == 1 { "y" } else { "ies" }
}

/// Wrap a message as an [`io::Error`] for the `?`-friendly ops signatures.
fn invalid_input(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_accepts_units_and_rejects_junk() {
        assert_eq!(parse_duration("90s"), Ok(90));
        assert_eq!(parse_duration("12h"), Ok(43_200));
        assert_eq!(parse_duration("7d"), Ok(604_800));
        assert_eq!(parse_duration("1w"), Ok(604_800));
        assert_eq!(parse_duration("10y"), Ok(10 * 365 * 24 * 60 * 60));
        assert_eq!(
            parse_duration("3600"),
            Ok(3600),
            "bare integers are seconds"
        );
        assert!(
            parse_duration("99999999999999999999").is_err(),
            "bare overflow"
        );
        assert!(parse_duration("d").is_err());
        assert!(parse_duration("").is_err());
        assert!(parse_duration("7q").is_err());
    }

    #[test]
    fn buildx_jwt_mint_shape_claims_and_selfcheck() {
        const SECRET: &str = "mint-test-secret-0123456789abcdef";
        const NOW: i64 = 1_700_000_000;
        let token = mint_buildx_jwt(SECRET, 7 * 24 * 60 * 60, NOW).expect("mints and self-checks");
        assert_eq!(token.matches('.').count(), 2, "three segments: {token}");
        let claims = crate::auth::jwt::validate(&token, SECRET, NOW).expect("self-validates");
        assert_eq!(
            claims.ac, "[]",
            "the scope string the vendored client parses into an empty scope list"
        );
        assert_eq!(claims.exp, NOW + 7 * 86_400);
        assert_eq!(claims.nbf, NOW - 5);
    }

    #[test]
    fn data_dir_lock_is_exclusive_within_a_process() {
        let dir = std::env::temp_dir().join(format!("cachette-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = DataDirLock::acquire(&dir).expect("first lock");
        // A second handle in the SAME process still conflicts: fs2 takes an
        // exclusive OS lock, not a per-handle one.
        let second = DataDirLock::acquire(&dir);
        assert!(matches!(second, Err(OpsError::Locked { .. })), "{second:?}");
        drop(first);
        DataDirLock::acquire(&dir).expect("lock released on drop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connect_addr_folds_wildcards_to_loopback() {
        let mut config = Config::default();
        config.cluster.listen = String::from("0.0.0.0:8081");
        config.cluster.advertise_addr = None;
        // No advertise override: the cluster listener address folds to loopback.
        assert_eq!(connect_addr(&config), "127.0.0.1:8081");

        config.cluster.advertise_addr = Some(String::from("cache-a:9000"));
        assert_eq!(connect_addr(&config), "cache-a:9000");
    }
}
