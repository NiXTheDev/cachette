//! Outbound heartbeat sender + peer health maintenance (plan task 29 / M15).
//!
//! Every `heartbeat_interval_seconds` this node POSTs
//! `/_internal/peers/heartbeat {node_id, used_bytes, total_bytes, draining, ts}`
//! to each
//! discovered peer's `addr` over mTLS: the client presents this node's
//! identity certificate, and the server certificate is accepted only when its
//! SPKI fingerprint passes [`PeerPins`] (seeded or TOFU) — the mirror image of
//! the inbound pin gate in [`crate::routes`]. The same tick keeps the node's
//! own peer-table record alive with live B3 capacity values (the own node is
//! always included in placement) and sweeps peers that stop heartbeating
//! after `[cluster] peer_timeout_seconds`.
//!
//! The HTTP exchange is a hand-rolled HTTP/1.1 POST over the TLS stream: no
//! HTTP-client dependency is allowed, and the payload is one small JSON body.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustls::ClientConfig as RustlsClientConfig;
use rustls::Error as RustlsError;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use tokio_rustls::TlsConnector;

use crate::auth;
use crate::cluster::PeerTable;
use crate::cluster::quota::{ClusterQuota, RuleVote, UsageReport};
use crate::cluster::wire::{BINARY_TRANSPORT, HeartbeatWire, TRANSPORT_HEADER, encode_heartbeat};
use crate::cluster::{PEER_PROTOCOL_HEADER, PEER_PROTOCOL_VERSION};
use crate::config::{MinFree, split_host_port};
use crate::storage::StorageBackend;
use crate::storage::eviction::Capacity;
use crate::tls::PeerPins;

/// Path of the heartbeat route on the receiving peer.
const HEARTBEAT_PATH: &str = "/_internal/peers/heartbeat";

/// Per-dial budget: one unreachable peer must never stall the tick (and with
/// it the timeout sweep) longer than this, well under the sample defaults of
/// a 5s interval and a 15s peer timeout.
const DIAL_BUDGET: Duration = Duration::from_secs(2);

/// Everything the periodic heartbeat task needs (plan task 29 wiring from
/// `main.rs::serve`). Grouped into one struct because the task spans the peer
/// table, the pin store, the node identity, live storage, and `[cluster]`
/// timing.
pub struct HeartbeatConfig {
    /// This node's identity (`state.node_id`): the Ed25519 fingerprint at
    /// serve time; doubles as the self record's `node_id`/`fingerprint` and
    /// as the `node_id` sent in outbound heartbeat bodies.
    pub node_id: String,
    /// This node's identity certificate PEM (mTLS client credential).
    pub cert_pem: String,
    /// This node's identity private-key PEM (mTLS client credential).
    pub key_pem: String,
    /// Dial target advertised for this node (`cluster.advertise_addr`, else
    /// the listen address) — the self record's `addr`.
    pub advertise_addr: String,
    /// Shared peer table: self record, sweep, and send targets.
    pub peer_table: Arc<PeerTable>,
    /// Pin store: outbound server-certificate trust (seeded + TOFU).
    pub pins: Arc<PeerPins>,
    /// Storage accounting for the self record's live `used_bytes`.
    pub storage: Arc<dyn StorageBackend>,
    /// Storage root: the B3 disk-total fallback when `max_size` is unset.
    pub storage_path: PathBuf,
    /// `[storage.fs] min_free` — part of the B3 capacity model.
    pub min_free: MinFree,
    /// `[cache] max_size`; 0 = unlimited (the disk total caps `total`).
    pub max_size: u64,
    /// `[cluster] heartbeat_interval_seconds` (clamped to >= 1s).
    pub interval: Duration,
    /// `[cluster] peer_timeout_seconds`.
    pub timeout: Duration,
    /// Graceful-drain flag (plan task 47): when true the outbound heartbeat
    /// advertises `draining` so peers stop selecting this node for NEW
    /// placements; the self record carries it too.
    pub draining: Arc<AtomicBool>,
    /// v1.3: live quota consensus state (votes + usage from peers).
    pub quota_state: Arc<RwLock<ClusterQuota>>,
    /// Live quota rules, snapshotted per heartbeat so SIGHUP reloads apply.
    pub quotas: Arc<RwLock<Arc<crate::config::Quotas>>>,
    /// Named storage instances: every instance reports its own accounted
    /// bytes so peers can sum cluster usage per instance (v1.3).
    pub instances: Arc<RwLock<crate::state::InstanceRegistry>>,
}

/// Handle to the spawned heartbeat task (plan task 47). Wraps the task's
/// [`JoinHandle`](tokio::task::JoinHandle) plus the [`Notify`](tokio::sync::Notify)
/// used to request an immediate send — `announce()` lets shutdown push a
/// draining heartbeat to peers without waiting a full interval.
pub struct HeartbeatHandle {
    task: tokio::task::JoinHandle<()>,
    notify: Arc<tokio::sync::Notify>,
}

impl HeartbeatHandle {
    /// Ask the task to send one heartbeat immediately (called when draining
    /// starts so peers learn within one round trip rather than one interval).
    pub fn announce(&self) {
        self.notify.notify_one();
    }

    /// Stop the heartbeat task.
    pub fn abort(&self) {
        self.task.abort();
    }
}

/// Spawn the periodic heartbeat + health-sweep task (mirrors the task-34
/// sweep task: `tokio::spawn` + `interval`; the first tick runs immediately,
/// and self is registered synchronously before the task is even queued so the
/// table always contains a healthy own node). Returns a [`HeartbeatHandle`] so
/// `serve()` can announce the drain and abort it during shutdown.
pub fn spawn(config: HeartbeatConfig) -> HeartbeatHandle {
    let id = config.node_id.as_str();
    config
        .peer_table
        .hello(id, id, &config.advertise_addr, auth::now_secs() as u64);
    let notify = Arc::new(tokio::sync::Notify::new());
    let task = tokio::spawn(run(config, notify.clone()));
    HeartbeatHandle { task, notify }
}

/// The tick loop: refresh self with live B3 values, sweep peer timeouts, then
/// send a heartbeat to every other peer. A [`Notify`](tokio::sync::Notify)
/// announced via [`HeartbeatHandle::announce`] short-circuits the interval so a
/// draining node reaches peers immediately (plan task 47).
async fn run(config: HeartbeatConfig, notify: Arc<tokio::sync::Notify>) {
    let client = match client_config(&config) {
        Ok(client) => Some(client),
        Err(err) => {
            // Practically unreachable: `serve()` already built the server
            // TLS config from the same PEMs. Keep sweeping/self-refreshing.
            tracing::warn!(error = %err, "heartbeat: outbound sender disabled (identity unusable)");
            None
        }
    };
    let mut ticker = tokio::time::interval(config.interval.max(Duration::from_secs(1)));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let id = config.node_id.as_str();
    let mut last_storage_warn: Option<Instant> = None;
    loop {
        // First iteration fires immediately via the interval's first tick; a
        // drain `announce()` wakes the loop ahead of the next tick.
        tokio::select! {
            _ = ticker.tick() => {}
            () = notify.notified() => {}
        }
        let now = auth::now_secs();
        let stats = live_capacity(&config, &mut last_storage_warn).await;
        if let Some((used, total)) = stats {
            config.peer_table.heartbeat(
                id,
                id,
                used,
                total,
                now as u64,
                config.draining.load(Ordering::Relaxed),
            );
        }
        let marked = config
            .peer_table
            .sweep_timeouts(now as u64, config.timeout.as_secs());
        if !marked.is_empty() {
            tracing::info!(
                marked = marked.len(),
                timeout_s = config.timeout.as_secs(),
                "peer heartbeat timed out; marked unhealthy"
            );
            let mut quota = config
                .quota_state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for node in &marked {
                quota.forget(node);
            }
        }
        // Record this node's own votes and per-instance usage as well. The
        // outbound sender skips self, so without this the local node's budget
        // and consensus never include its own contribution.
        {
            let votes = config
                .quotas
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .votes();
            config
                .quota_state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .observe(id, votes, local_usage(&config));
        }
        if let (Some(client), Some((used, total))) = (&client, stats) {
            send_all(client, &config, now, used, total).await;
        }
    }
}

/// This node's live B3 numbers: `used` from storage accounting, `total` from
/// the B3 model (`[cache] max_size`, else the storage disk total). `None`
/// (with a warning) when either query fails — the tick then skips the self
/// refresh and the send rather than publishing zeros.
async fn live_capacity(
    config: &HeartbeatConfig,
    last_warn: &mut Option<Instant>,
) -> Option<(u64, u64)> {
    let used = match config.storage.used_bytes().await {
        Ok(used) => used,
        Err(err) => {
            warn_throttled(last_warn, "heartbeat: used_bytes unavailable", &err);
            return None;
        }
    };
    match Capacity::from_disk(config.min_free, config.max_size, &config.storage_path, used) {
        Ok(capacity) => {
            *last_warn = None;
            Some((used, capacity.total))
        }
        Err(err) => {
            warn_throttled(last_warn, "heartbeat: storage capacity unavailable", &err);
            None
        }
    }
}

/// A persistently broken backend must not emit a WARN every tick. Log on
/// transition and then at most once a minute; callers reset on success.
fn warn_throttled<E: std::fmt::Display>(last: &mut Option<Instant>, message: &str, err: &E) {
    let now = Instant::now();
    if last.is_none_or(|when| now.duration_since(when) >= Duration::from_secs(60)) {
        tracing::warn!(error = %err, "{message}");
        *last = Some(now);
    }
}

/// Accounted bytes of every configured instance, reported under the public
/// `*` namespace. Used both for the outbound heartbeat and for the local
/// node's own entry in the quota state.
fn local_usage(config: &HeartbeatConfig) -> Vec<UsageReport> {
    let registry = config
        .instances
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    registry
        .names()
        .into_iter()
        .filter_map(|name| {
            registry
                .get(&name)
                .map(|backend| (name, String::from("*"), backend.used_bytes_sync()))
        })
        .collect()
}

/// POST one heartbeat to every peer with a dial address, skipping this node's
/// own record.
async fn send_all(
    client: &Arc<RustlsClientConfig>,
    config: &HeartbeatConfig,
    now: i64,
    used: u64,
    total: u64,
) {
    // v1.3: quota votes and every instance's usage piggyback on the heartbeat.
    // One report per instance, under the public "*" namespace: peers sum them
    // for soft admission with a staleness margin.
    let usage: Vec<UsageReport> = local_usage(config);
    let quota_rules: Vec<RuleVote> = config
        .quotas
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .votes();
    // v1.4: heartbeat prefers the compact binary transport. A peer that only
    // understands JSON rejects the frame with 400; retry the same heartbeat as
    // JSON so a rolling upgrade never splits the cluster.
    let json_body = serde_json::to_string(&serde_json::json!({
        "node_id": config.node_id,
        "used_bytes": used,
        "total_bytes": total,
        "draining": config.draining.load(Ordering::Relaxed),
        "protocol_version": PEER_PROTOCOL_VERSION,
        "quota_rules": quota_rules,
        "usage": usage,
        "ts": now,
    }))
    .expect("heartbeat JSON is a fixed shape");
    let frame = HeartbeatWire {
        protocol_version: PEER_PROTOCOL_VERSION,
        node_id: Some(config.node_id.clone()),
        used_bytes: used,
        total_bytes: total,
        draining: config.draining.load(Ordering::Relaxed),
        ts: now,
        quota_rules,
        usage,
    };
    // An overlong config label cannot be framed; fall back to JSON for this
    // tick instead of truncating an identity silently.
    let body = match encode_heartbeat(&frame) {
        Ok(bytes) => Some(bytes),
        Err(err) => {
            tracing::warn!(error = %err, "heartbeat binary frame unavailable; using JSON");
            None
        }
    };
    let peers: Vec<_> = config
        .peer_table
        .snapshot()
        .into_iter()
        .filter(|peer| {
            !peer.addr.is_empty()
                && peer.fingerprint != config.node_id
                && peer.node_id != config.node_id
        })
        .collect();
    // One dial budget for the whole tick, not per peer: a dead peer must not
    // push the next heartbeat past its interval (`MissedTickBehavior::Delay`).
    // This mirrors the bounded JoinSet fan-out used by the relay's `find`.
    let mut set = JoinSet::new();
    for peer in peers {
        let client = Arc::clone(client);
        let body = body.clone();
        let json_body = json_body.clone();
        set.spawn(async move {
            let attempt = match body {
                Some(ref bytes) => {
                    tokio::time::timeout(DIAL_BUDGET, exchange(&client, &peer.addr, bytes, true))
                        .await
                }
                None => Ok(Ok(400_u16)),
            };
            // 400 here means "I do not understand binary-v1", not bad data
            // (the frame was produced locally). One JSON retry keeps old
            // peers healthy; any other status is reported as before.
            let attempt = match attempt {
                Ok(Ok(400)) => {
                    tokio::time::timeout(
                        DIAL_BUDGET,
                        exchange(&client, &peer.addr, json_body.as_bytes(), false),
                    )
                    .await
                }
                other => other,
            };
            (peer, attempt)
        });
    }
    while let Some(joined) = set.join_next().await {
        let Ok((peer, attempt)) = joined else {
            continue;
        };
        match attempt {
            Ok(Ok(200)) => {
                tracing::debug!(node = %peer.node_id, addr = %peer.addr, "heartbeat sent");
            }
            Ok(Ok(status)) => {
                tracing::debug!(node = %peer.node_id, addr = %peer.addr, status, "heartbeat refused");
            }
            Ok(Err(err)) => {
                tracing::debug!(node = %peer.node_id, addr = %peer.addr, %err, "heartbeat failed");
            }
            Err(_) => {
                tracing::debug!(node = %peer.node_id, addr = %peer.addr, "heartbeat dial timed out");
            }
        }
    }
}

/// Hand-rolled HTTP/1.1 POST over a fresh TLS connection (`Connection: close`
/// + read-to-end, like the TLS integration tests); returns the status code.
async fn exchange(
    client: &Arc<RustlsClientConfig>,
    addr: &str,
    body: &[u8],
    binary: bool,
) -> std::io::Result<u16> {
    let (host, port) = split_host_port(addr).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("bad peer addr: {addr}"),
        )
    })?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let server_name = ServerName::try_from(host.to_owned()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("bad peer host: {host}"),
        )
    })?;
    let tcp = TcpStream::connect((host, port)).await?;
    let mut stream = TlsConnector::from(client.clone())
        .connect(server_name, tcp)
        .await
        .map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                format!("TLS handshake failed: {err}"),
            )
        })?;
    // The binary frame is not UTF-8, so the header and the body are written
    // separately instead of formatting them into one String.
    let transport = if binary {
        format!("{TRANSPORT_HEADER}: {BINARY_TRANSPORT}\r\n")
    } else {
        String::new()
    };
    let content_type = if binary {
        "application/octet-stream"
    } else {
        "application/json"
    };
    let head = format!(
        "POST {HEARTBEAT_PATH} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\
         {PEER_PROTOCOL_HEADER}: {PEER_PROTOCOL_VERSION}\r\n\
         {transport}\
         Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw);
    text.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "no HTTP status in heartbeat response",
            )
        })
}

/// Assemble the outbound mTLS client: this node's identity certificate as the
/// client credential, [`PinnedServerCert`](crate::cluster::tls_client) as the
/// trust decision. Delegates to the shared peer-client builder (task 31 reuses
/// the exact same config for the relay's outbound calls).
fn client_config(config: &HeartbeatConfig) -> Result<Arc<RustlsClientConfig>, RustlsError> {
    crate::cluster::tls_client::client_config(
        &config.cert_pem,
        &config.key_pem,
        config.pins.clone(),
    )
}
