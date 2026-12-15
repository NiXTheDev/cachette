//! Plan task 46 acceptance: the offline ops surface + `cluster status`.
//!
//! Every subcommand is driven as a real process (`cachette <subcommand>`) over
//! a fixture data directory, so the tests cover argument parsing, the
//! data-dir lock, output, and exit codes end to end:
//!
//! * `verify` exits non-zero and names a corrupted entry.
//! * `cache list --json` / `cache prune [--dry-run]` inspect and evict.
//! * `gc` runs one reaper pass and sweeps an old orphan blob.
//! * `doctor` exits 0 on a good fixture and non-zero on a bad config.
//! * `token mint` prints the `Forgejo-Cache-*` header values.
//! * `cluster status` reads the live member table from a running server.
//! * the offline commands refuse while a live server holds the data-dir lock.

use std::io::Cursor;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use cachette::storage::ByteStream;
use cachette::storage::StorageBackend;
use cachette::storage::fs::FsStorage;

const BIN: &str = env!("CARGO_BIN_EXE_cachette");
const SECRET: &str = "test-secret-0123456789abcdef";

/// Self-cleaning unique temp directory.
struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cachette-ops-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Build a small current-thread runtime for fixture seeding (the ops commands
/// themselves build their own; nothing here runs inside another runtime).
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

/// Write a serve/ops config into `dir` and return its path.
fn write_config(dir: &Path, listen: &str, cluster: bool) -> PathBuf {
    write_config_body(dir, &base_config(dir, listen, cluster))
}

/// Write an arbitrary config body into `dir/cachette.toml`.
fn write_config_body(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("cachette.toml");
    std::fs::write(&path, body).expect("write config");
    path
}

/// A minimal config with `storage.fs.path = <dir>/data`.
fn base_config(dir: &Path, listen: &str, cluster: bool) -> String {
    let data = dir.join("data");
    let cluster = if cluster {
        "\n[cluster]\nenabled = true\nmdns = false\n"
    } else {
        ""
    };
    format!(
        "[server]\nlisten = \"{listen}\"\ndata_path = '{data}'\n\n[storage.fs]\npath = '{data}'\nmin_free = \"1MiB\"\n\n[auth]\nsecret = \"{SECRET}\"\n{cluster}",
        data = data.display()
    )
}

fn data_dir(dir: &Path) -> PathBuf {
    dir.join("data")
}

/// Seed one finalized entry with `bytes` directly through the FS backend.
fn seed_entry(data: &Path, key: &str, bytes: &[u8]) {
    block_on(async {
        let storage = FsStorage::open_cdc_with_db(data, data.join("cachette.db"), None)
            .expect("open storage");
        let stream: ByteStream<'static> = Box::pin(Cursor::new(bytes.to_vec()));
        storage.put_stream(key, stream).await.expect("put");
        storage.finalize(key).await.expect("finalize");
    });
}

/// Run `cachette <args> --config <cfg>` and return (exit code, stdout+stderr).
fn run_cli(config: &Path, args: &[&str]) -> (i32, String) {
    let output = Command::new(BIN)
        .args(args)
        .arg("--config")
        .arg(config)
        .env("RUST_LOG", "warn")
        .output()
        .expect("spawn cachette");
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.code().unwrap_or(-1), combined)
}

/// Parse the first JSON document in a combined stdout+stderr capture.
fn json_output(out: &str) -> serde_json::Value {
    let start = out
        .find(['{', '['])
        .unwrap_or_else(|| panic!("no JSON document in output: {out}"));
    serde_json::from_str(&out[start..]).unwrap_or_else(|err| panic!("bad JSON: {err}\n{out}"))
}

/// A free loopback port (bind, read, drop — a tiny race that CI tolerates).
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local addr").port()
}

/// A running server child process, killed on drop.
struct Server {
    child: Child,
}

impl Server {
    /// Spawn the real binary against `config` and wait for its listener.
    fn start(config: &Path, port: u16) -> Self {
        let mut child = Command::new(BIN)
            .arg("--config")
            .arg(config)
            .env("RUST_LOG", "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn server");
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Self { child };
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // Reap the process before failing so no zombie is left behind.
        let _ = child.kill();
        let _ = child.wait();
        panic!("server did not start listening on {port}");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The single blob file under `<data>/blobs`.
fn sole_blob(data: &Path) -> PathBuf {
    let dir = data.join("blobs");
    let mut blobs: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("read blobs")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "blob"))
        .collect();
    assert_eq!(blobs.len(), 1, "expected one blob, got {blobs:?}");
    blobs.pop().expect("one blob")
}

#[test]
fn verify_exits_zero_then_names_a_corrupted_entry() {
    let dir = TestDir::new("verify");
    let data = data_dir(dir.path());
    seed_entry(&data, "artifact-key", b"the original bytes");
    let config = write_config(dir.path(), "127.0.0.1:0", false);

    let (code, out) = run_cli(&config, &["verify"]);
    assert_eq!(code, 0, "intact entry verifies: {out}");
    assert!(out.contains("0 need attention"), "{out}");

    let (code, out) = run_cli(&config, &["verify", "--json"]);
    assert_eq!(code, 0, "verify --json intact: {out}");
    let report = json_output(&out);
    assert_eq!(report["total"], 1, "{out}");
    assert_eq!(report["bad"], 0, "{out}");
    assert_eq!(report["entries"][0]["ok"], true, "{out}");

    // Flip one byte in the only blob: same size, different content.
    let blob = sole_blob(&data);
    let mut bytes = std::fs::read(&blob).expect("read blob");
    bytes[0] ^= 0xff;
    std::fs::write(&blob, &bytes).expect("corrupt blob");

    let (code, out) = run_cli(&config, &["verify"]);
    assert_eq!(code, 1, "corrupt entry fails verify: {out}");
    assert!(out.contains("artifact-key"), "names the entry: {out}");
    assert!(out.contains("digest-mismatch"), "{out}");

    let (code, out) = run_cli(&config, &["verify", "--json"]);
    assert_eq!(code, 1, "verify --json corrupt: {out}");
    let report = json_output(&out);
    assert_eq!(report["bad"], 1, "{out}");
    assert_eq!(report["entries"][0]["ok"], false, "{out}");
    assert!(
        report["entries"][0]["health"]
            .as_str()
            .expect("health string")
            .contains("digest-mismatch"),
        "{out}"
    );
}

#[test]
fn cache_list_json_then_prune_dry_run_and_delete() {
    let dir = TestDir::new("cache");
    let data = data_dir(dir.path());
    seed_entry(&data, "keep-me", b"fresh");
    seed_entry(&data, "prune-me", b"stale");
    // Age only `prune-me` (entry_id order is key-hashed, so age by key).
    let conn = rusqlite::Connection::open(data.join("cachette.db")).expect("open db");
    conn.execute(
        "UPDATE entries SET accessed_at = 1 WHERE key = 'prune-me'",
        [],
    )
    .expect("age one");

    let config = write_config(dir.path(), "127.0.0.1:0", false);

    let (code, out) = run_cli(&config, &["cache", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    let rows: serde_json::Value = serde_json::from_str(&out).expect("json list");
    let keys: Vec<String> = rows
        .as_array()
        .expect("array")
        .iter()
        .map(|row| row["key"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(keys.contains(&String::from("keep-me")), "{out}");
    assert!(keys.contains(&String::from("prune-me")), "{out}");

    // Dry run reports without deleting.
    let (code, out) = run_cli(
        &config,
        &["cache", "prune", "--older-than", "1h", "--dry-run"],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("would prune 1 entry"), "{out}");
    assert!(out.contains("prune-me"), "{out}");

    // Real prune deletes the stale entry and keeps the fresh one.
    let (code, out) = run_cli(&config, &["cache", "prune", "--older-than", "1h"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("pruned 1 entry"), "{out}");

    let (_, out) = run_cli(&config, &["cache", "list", "--json"]);
    let rows: serde_json::Value = serde_json::from_str(&out).expect("json list");
    let keys: Vec<String> = rows
        .as_array()
        .expect("array")
        .iter()
        .map(|row| row["key"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(keys, vec![String::from("keep-me")], "{out}");
}

#[test]
fn gc_sweeps_an_old_orphan_blob() {
    let dir = TestDir::new("gc");
    let data = data_dir(dir.path());
    // An empty data dir initializes storage, then we plant a rowless blob.
    block_on(async {
        let _ = FsStorage::open_cdc_with_db(&data, data.join("cachette.db"), None)
            .expect("open storage");
    });
    let blobs = data.join("blobs");
    let orphan = blobs.join(format!("{}.blob", "a".repeat(64)));
    std::fs::write(&orphan, b"orphan").expect("plant orphan");
    let old = SystemTime::now() - Duration::from_secs(7200);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&orphan)
        .expect("open orphan")
        .set_modified(old)
        .expect("age orphan");

    let config = write_config(dir.path(), "127.0.0.1:0", false);
    let (code, out) = run_cli(&config, &["gc"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("orphan_blobs_swept: 1"), "{out}");
    assert!(!orphan.exists(), "orphan swept");
}

#[test]
fn cache_export_import_round_trip_and_warm_up() {
    let src = TestDir::new("export-src");
    let src_data = data_dir(src.path());
    seed_entry(&src_data, "default-key", b"first payload");
    block_on(async {
        let storage = FsStorage::open_cdc_with_db(&src_data, src_data.join("cachette.db"), None)
            .expect("open");
        let tenant = storage.scoped("ci|repo");
        let stream: ByteStream<'static> = Box::pin(Cursor::new(b"tenant payload".to_vec()));
        tenant.put_stream("tenant-key", stream).await.expect("put");
        tenant.finalize("tenant-key").await.expect("finalize");
    });
    let src_config = write_config(src.path(), "127.0.0.1:0", false);
    let archive = src.path().join("archive");
    let (code, out) = run_cli(
        &src_config,
        &["cache", "export", archive.to_str().expect("path")],
    );
    assert_eq!(code, 0, "export: {out}");
    assert!(out.contains("exported 2 entries"), "{out}");
    assert!(archive.join("manifest.json").is_file());

    let dst = TestDir::new("import-dst");
    let dst_data = data_dir(dst.path());
    block_on(async {
        let _ = FsStorage::open_cdc_with_db(&dst_data, dst_data.join("cachette.db"), None)
            .expect("open");
    });
    let dst_config = write_config(dst.path(), "127.0.0.1:0", false);
    let archive_arg = archive.to_str().expect("path");
    let (code, out) = run_cli(&dst_config, &["cache", "import", archive_arg]);
    assert_eq!(code, 0, "import: {out}");
    assert!(out.contains("imported 2 entries"), "{out}");

    let (code, out) = run_cli(&dst_config, &["cache", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(json_output(&out).to_string().contains("default-key"));
    let (code, out) = run_cli(&dst_config, &["cache", "-n", "ci|repo", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(json_output(&out).to_string().contains("tenant-key"));

    let (code, out) = run_cli(&dst_config, &["cache", "import", archive_arg, "--warm-up"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("skipped 2"), "{out}");

    // A tampered payload is refused instead of being imported.
    let first_payload = std::fs::read_dir(archive.join("payloads"))
        .expect("payloads")
        .next()
        .expect("one payload")
        .expect("entry")
        .path();
    std::fs::write(&first_payload, b"tampered").expect("tamper");
    let (code, out) = run_cli(&dst_config, &["cache", "import", archive_arg]);
    assert_ne!(code, 0, "tampered archive must fail: {out}");
    assert!(out.contains("verification failed"), "{out}");
}

#[test]
fn import_rejects_path_traversal_in_a_manifest() {
    let dir = TestDir::new("traversal");
    let data = data_dir(dir.path());
    block_on(async {
        let _ = FsStorage::open_cdc_with_db(&data, data.join("cachette.db"), None)
            .expect("open storage");
    });
    let archive = dir.path().join("evil-archive");
    std::fs::create_dir_all(&archive).expect("archive");
    std::fs::write(
        archive.join("manifest.json"),
        r#"{"format":1,"entries":[{"key":"evil","namespace":"","size":4,
            "created_at":1,"accessed_at":1,"hits":0,
            "payload":"payloads/../../secret.txt","blake3":"deadbeef"}]}"#,
    )
    .expect("manifest");
    let config = write_config(dir.path(), "127.0.0.1:0", false);
    let (code, out) = run_cli(
        &config,
        &["cache", "import", archive.to_str().expect("path")],
    );
    assert_ne!(code, 0, "traversal must be rejected: {out}");
    assert!(out.contains("escapes export root"), "{out}");
}

#[test]
fn maintenance_commands_filter_by_namespace() {
    let dir = TestDir::new("ns-filter");
    let data = data_dir(dir.path());
    block_on(async {
        let storage =
            FsStorage::open_cdc_with_db(&data, data.join("cachette.db"), None).expect("open");
        let stream: ByteStream<'static> = Box::pin(Cursor::new(b"default".to_vec()));
        storage.put_stream("shared-key", stream).await.expect("put");
        storage.finalize("shared-key").await.expect("finalize");
        let tenant = storage.scoped("ci|repo");
        let stream: ByteStream<'static> = Box::pin(Cursor::new(b"tenant".to_vec()));
        tenant
            .put_stream("tenant-key", stream)
            .await
            .expect("tenant put");
        tenant
            .finalize("tenant-key")
            .await
            .expect("tenant finalize");
    });
    let config = write_config(dir.path(), "127.0.0.1:0", false);

    let (code, out) = run_cli(&config, &["cache", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    let all = json_output(&out);
    let all = all.as_array().expect("array");
    assert_eq!(all.len(), 1, "{out}");
    assert_eq!(
        all[0]["key"], "shared-key",
        "default view is the legacy namespace"
    );

    let (code, out) = run_cli(&config, &["cache", "-n", "ci|repo", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    let rows = json_output(&out);
    let rows = rows.as_array().expect("array");
    assert_eq!(rows.len(), 1, "{out}");
    assert_eq!(rows[0]["key"], "tenant-key", "{out}");
    assert_eq!(rows[0]["namespace"], "ci|repo", "{out}");

    let (code, out) = run_cli(&config, &["cache", "-n", "ci|repo", "list"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("tenant-key"), "{out}");
    assert!(!out.contains("shared-key"), "{out}");

    let (code, out) = run_cli(&config, &["verify", "--json", "-n", "ci|repo"]);
    assert_eq!(code, 0, "{out}");
    let report = json_output(&out);
    assert_eq!(report["namespace"], "ci|repo", "{out}");
    assert_eq!(report["total"], 1, "{out}");
    assert_eq!(report["entries"][0]["key"], "tenant-key", "{out}");
}

#[test]
fn cache_list_limit_and_offset_page_the_entries() {
    let dir = TestDir::new("list-page");
    let data = data_dir(dir.path());
    for key in ["a-key", "b-key", "c-key"] {
        seed_entry(&data, key, b"v");
    }
    let config = write_config(dir.path(), "127.0.0.1:0", false);

    let (code, out) = run_cli(
        &config,
        &["cache", "list", "--json", "--offset", "1", "--limit", "1"],
    );
    assert_eq!(code, 0, "{out}");
    let rows = json_output(&out);
    let rows = rows.as_array().expect("array");
    assert_eq!(rows.len(), 1, "{out}");
    assert_eq!(rows[0]["key"], "b-key", "{out}");

    let (code, out) = run_cli(&config, &["cache", "list", "--offset", "1", "--limit", "1"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 of 3 entries"), "{out}");
    assert!(!out.contains("a-key"), "{out}");
    assert!(!out.contains("c-key"), "{out}");
}

#[test]
fn cache_retention_preview_lists_candidates_without_deleting() {
    let dir = TestDir::new("retention");
    let data = data_dir(dir.path());
    seed_entry(&data, "cold-key", b"v");
    let mut body = base_config(dir.path(), "127.0.0.1:0", false);
    body.push_str("\n[storage.retention.default]\nmin_hits = 1\n");
    let config = write_config_body(dir.path(), &body);

    let (code, out) = run_cli(&config, &["cache", "retention"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("cold-key"), "{out}");
    assert!(out.contains("1 retention candidate"), "{out}");

    let (code, out) = run_cli(&config, &["cache", "retention", "--json"]);
    assert_eq!(code, 0, "{out}");
    let rows = json_output(&out);
    let rows = rows.as_array().expect("array");
    assert_eq!(rows.len(), 1, "{out}");
    assert_eq!(rows[0]["key"], "cold-key", "{out}");

    let (code, out) = run_cli(&config, &["cache", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(json_output(&out).to_string().contains("cold-key"));
}

#[test]
fn gc_json_reports_the_full_reap_report() {
    let dir = TestDir::new("gc-json");
    let data = data_dir(dir.path());
    block_on(async {
        let _ = FsStorage::open_cdc_with_db(&data, data.join("cachette.db"), None)
            .expect("open storage");
    });
    let orphan = data.join("blobs").join(format!("{}.blob", "b".repeat(64)));
    std::fs::write(&orphan, b"orphan").expect("plant orphan");
    let old = SystemTime::now() - Duration::from_secs(7200);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&orphan)
        .expect("open orphan")
        .set_modified(old)
        .expect("age orphan");

    let config = write_config(dir.path(), "127.0.0.1:0", false);
    let (code, out) = run_cli(&config, &["gc", "--json"]);
    assert_eq!(code, 0, "{out}");
    let report = json_output(&out);
    assert_eq!(report["orphan_blobs_swept"], 1, "{out}");
    for field in [
        "reservations_reaped",
        "orphan_chunks_swept",
        "chunk_temps_swept",
        "zero_ref_chunk_rows_purged",
        "chunk_locks_swept",
        "blob_locks_swept",
    ] {
        assert!(report.get(field).is_some(), "{field} missing: {out}");
    }
}

#[test]
fn doctor_is_read_only_and_nonzero_on_bad_config() {
    let dir = TestDir::new("doctor");
    let data = data_dir(dir.path());
    seed_entry(&data, "k", b"v");
    let config = write_config(dir.path(), "127.0.0.1:0", false);

    // No identity yet: doctor reports it without generating one, and never
    // creates identity files, probe files, journals or WAL files of its own.
    let (code, out) = run_cli(&config, &["doctor"]);
    assert_eq!(code, 0, "doctor ok: {out}");
    assert!(out.contains("config: ok"), "{out}");
    assert!(out.contains("data dir: writable"), "{out}");
    assert!(out.contains("sqlite: ok"), "{out}");
    assert!(out.contains("identity: not generated yet"), "{out}");

    let (code, out) = run_cli(&config, &["doctor", "--json"]);
    assert_eq!(code, 0, "doctor --json: {out}");
    let report = json_output(&out);
    assert_eq!(report["ok"], true, "{out}");
    let checks = report["checks"].as_array().expect("checks array");
    let identity = checks
        .iter()
        .find(|check| check["name"] == "identity")
        .expect("identity check");
    assert_eq!(identity["status"], "info", "{out}");
    assert!(
        identity["detail"]
            .as_str()
            .expect("detail")
            .contains("not generated yet"),
        "{out}"
    );

    let identity_dir = data.join("identity");
    let identity_files_exist =
        || identity_dir.join("key.pem").is_file() || identity_dir.join("cert.pem").is_file();
    assert!(
        !identity_files_exist(),
        "doctor must not generate identity: {out}"
    );
    assert!(
        !std::fs::read_dir(&data)
            .expect("read fixture")
            .any(|entry| entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .contains("cachette-doctor")),
        "doctor must not write probe files: {out}"
    );

    // Once the identity exists (minted by the explicit `identity` command),
    // doctor reports its fingerprint and still exits zero.
    let (code, out) = run_cli(&config, &["identity"]);
    assert_eq!(code, 0, "mint identity: {out}");
    let (code, out) = run_cli(&config, &["doctor"]);
    assert_eq!(code, 0, "doctor with identity: {out}");
    assert!(out.contains("identity: ok (fingerprint"), "{out}");

    let (code, out) = run_cli(&config, &["doctor", "--json"]);
    assert_eq!(code, 0, "doctor --json with identity: {out}");
    let report = json_output(&out);
    let identity = report["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|check| check["name"] == "identity")
        .expect("identity check");
    assert_eq!(identity["status"], "ok", "{out}");

    // A bad config never reaches the doctor body: `config::load` fails first.
    let bad = TestDir::new("doctor-bad");
    let bad_config = write_config_body(bad.path(), "[server]\nlisten = \"nonsense\"\n");
    let (code, out) = run_cli(&bad_config, &["doctor"]);
    assert_ne!(code, 0, "bad config exits non-zero: {out}");
}

#[test]
fn identity_rotate_keeps_the_fingerprint_and_rewrites_only_the_certificate() {
    let dir = TestDir::new("rotate");
    let config = write_config(dir.path(), "127.0.0.1:0", false);

    // Bare `identity` mints the pair and prints fingerprint + cert path.
    let (code, out) = run_cli(&config, &["identity"]);
    assert_eq!(code, 0, "{out}");
    let fingerprint = header_value(&out, "fingerprint").expect("fingerprint line");
    let cert_path = PathBuf::from(header_value(&out, "cert_path").expect("cert_path line"));
    let key_path = cert_path.join("key.pem");
    let cert_before = std::fs::read(cert_path.join("cert.pem")).expect("cert bytes");
    let key_before = std::fs::read(&key_path).expect("key bytes");

    let (code, out) = run_cli(&config, &["identity", "rotate"]);
    assert_eq!(code, 0, "rotate ok: {out}");
    assert!(
        out.contains(&format!("fingerprint: {fingerprint}")),
        "fingerprint unchanged: {out}"
    );
    assert!(out.contains("certificate renewed"), "{out}");
    assert_eq!(
        std::fs::read(&key_path).expect("key bytes"),
        key_before,
        "key file untouched"
    );
    assert_ne!(
        std::fs::read(cert_path.join("cert.pem")).expect("cert bytes"),
        cert_before,
        "certificate rewritten"
    );

    // A missing identity is a hard error (exit 2) and is NOT minted: a fresh
    // key would change the pinned fingerprint.
    let fresh = TestDir::new("rotate-missing");
    let fresh_config = write_config(fresh.path(), "127.0.0.1:0", false);
    let (code, out) = run_cli(&fresh_config, &["identity", "rotate"]);
    assert_eq!(code, 2, "missing identity exits 2: {out}");
    assert!(out.contains("is missing"), "{out}");
    assert!(
        !fresh.path().join("data").join("identity").exists(),
        "no identity minted: {out}"
    );
}

#[test]
fn token_mint_prints_headers() {
    let dir = TestDir::new("token");
    let config = write_config(dir.path(), "127.0.0.1:0", false);

    let (code, out) = run_cli(
        &config,
        &["token", "mint", "--scope", "read", "--repo", "o/r"],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("forgejo-cache-repo: o/r"), "{out}");
    assert!(out.contains("forgejo-cache-runnumber: 0"), "{out}");
    assert!(out.contains("forgejo-cache-timestamp: "), "{out}");
    assert!(
        !out.contains("forgejo-cache-writeisolationkey"),
        "read scope: {out}"
    );
    let mac = header_value(&out, "forgejo-cache-mac").expect("mac present");
    assert_eq!(mac.len(), 64, "hex sha256 mac: {mac}");
    assert!(mac.chars().all(|c| c.is_ascii_hexdigit()), "{mac}");

    // `write` scope adds a non-empty write-isolation key.
    let (code, out) = run_cli(
        &config,
        &["token", "mint", "--scope", "write", "--repo", "o/r"],
    );
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("forgejo-cache-writeisolationkey: o/r"),
        "write scope: {out}"
    );
}

fn header_value(output: &str, name: &str) -> Option<String> {
    output
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}: ")))
        .map(str::to_owned)
}

#[test]
fn cluster_status_reads_the_running_server() {
    let dir = TestDir::new("cluster");
    let data = data_dir(dir.path());
    // Pre-create the identity so we can assert on its fingerprint.
    block_on(async {
        let _ = FsStorage::open_cdc_with_db(&data, data.join("cachette.db"), None)
            .expect("open storage");
    });
    let port = free_port();
    let config = write_config(dir.path(), &format!("127.0.0.1:{port}"), true);
    let server = Server::start(&config, port);

    let (code, out) = run_cli(&config, &["cluster", "status"]);
    assert_eq!(code, 0, "cluster status ok: {out}");
    // The rich status renders a duf-style peer table plus a storage table.
    assert!(out.contains("cluster peers"), "{out}");
    assert!(out.contains("storage instances"), "{out}");
    // Sorting and themes are CLI options on the same render path.
    let (code, out) = run_cli(
        &config,
        &[
            "cluster",
            "status",
            "--sort",
            "used,-node",
            "--theme",
            "light",
        ],
    );
    assert_eq!(code, 0, "sorted cluster status ok: {out}");
    assert!(out.contains("\x1b[38;2;"), "light theme colours: {out}");
    drop(server);
}

#[test]
fn offline_commands_refuse_while_the_server_holds_the_lock() {
    let dir = TestDir::new("locked");
    let data = data_dir(dir.path());
    seed_entry(&data, "k", b"v");
    let port = free_port();
    let config = write_config(dir.path(), &format!("127.0.0.1:{port}"), false);
    let server = Server::start(&config, port);

    // Read-only inspection works against the server's WAL snapshot.
    let (code, out) = run_cli(&config, &["verify"]);
    assert_eq!(code, 0, "verify runs alongside the server: {out}");
    let (code, out) = run_cli(&config, &["cache", "list"]);
    assert_eq!(code, 0, "cache list runs alongside the server: {out}");

    // Mutating GC still requires the exclusive data-dir lock.
    let (code, out) = run_cli(&config, &["gc"]);
    assert_eq!(code, 1, "gc refused: {out}");
    assert!(
        out.contains("in use by another cachette process"),
        "clear refusal message: {out}"
    );
    drop(server);
}
