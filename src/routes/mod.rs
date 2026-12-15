//! HTTP route table (plan task 3 skeleton: `/health` + JSON 404 fallback).
//!
//! `/_internal/peers/*` (plan task 14) is the first pin-gated route group:
//! every request there must carry a peer certificate whose SPKI fingerprint is
//! pinned. Plan task 31 adds the relay endpoints to that group
//! (`reserve`/`upload`/`commit`, handled by [`peer_relay`]), which receive a v1
//! upload forwarded from the entry node. `/_internal/register` + `/_internal/revoke` (plan task 15) are the
//! admin token routes: `Authorization: Bearer <auth.secret>`, or loopback-only
//! when `[cluster] enabled` is false. The `/_apis/artifactcache/*` group is
//! auth-gated by a path-scoped layer (plan task 15) and served by the v1
//! handlers in [`v1`] (plan task 18). The Twirp v2 group (`/twirp/...`, plan
//! task 23) is served by [`twirp`], which enforces its own bearer/JWT policy.
//! Public routes and the 404/405 fallbacks never require a client cert.

mod body_io;
mod health;
mod peer_relay;
mod twirp;
mod v1;
mod v2_download;
mod v2_upload;

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use axum::Json;
use axum::Router;
use axum::body::{HttpBody, to_bytes};
use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header, request::Parts};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use bytes::Buf;
use http_body::{Frame, SizeHint};

use crate::auth;
use crate::cluster::{PEER_PROTOCOL_HEADER, PEER_PROTOCOL_VERSION};
use crate::error::ApiError;
use crate::metrics::Metrics;
use crate::ratelimit::Decision;
use crate::state::AppState;
use crate::tls::{PeerCert, PeerPins};

/// Build the application router: `GET /health`, the pin-gated peer group, the
/// admin token routes, the auth-gated v1 artifactcache routes, and JSON
/// 404/405 fallbacks.
pub fn router(state: AppState) -> Router {
    let peer_routes = Router::new()
        .route("/_internal/peers/hello", post(peer_hello))
        .route("/_internal/peers/heartbeat", post(peer_heartbeat))
        .route("/_internal/peers", get(peer_list))
        .route("/_internal/peers/reserve", post(peer_relay::reserve))
        .route("/_internal/peers/upload/{cacheId}", put(peer_relay::upload))
        .route(
            "/_internal/peers/commit/{cacheId}",
            post(peer_relay::commit),
        )
        .route("/_internal/peers/find", get(peer_relay::find))
        .route("/_internal/peers/v2/reserve", post(peer_relay::v2_reserve))
        .route(
            "/_internal/peers/v2/finalize",
            post(peer_relay::v2_finalize),
        )
        .route(
            "/_internal/peers/v2/supersede",
            post(peer_relay::v2_supersede),
        )
        // Version check INSIDE the pin gate: pin first, then version, so an
        // unpinned caller still gets 403 and never learns the wire version.
        .route_layer(middleware::from_fn(require_peer_protocol))
        .route_layer(middleware::from_fn_with_state(
            state.peers.clone(),
            require_pinned_peer,
        ));
    let admin_routes = Router::new()
        .route("/_internal/register", post(register_token))
        .route("/_internal/revoke", post(revoke_token))
        .route("/_internal/tokens", get(list_tokens))
        .route("/_internal/cluster", get(cluster_status))
        .route("/_internal/cluster/peers/add", post(peer_add))
        .route("/_internal/cluster/peers/remove", post(peer_remove))
        .route("/_internal/cluster/peers/edit", post(peer_edit))
        .route("/_internal/urls/revoke", post(revoke_url));
    let v1_routes = Router::new()
        .route("/_apis/artifactcache/cache", get(v1::find))
        .route("/_apis/artifactcache/caches", post(v1::reserve))
        .route("/_apis/artifactcache/caches/clean", post(v1::clean))
        .route(
            "/_apis/artifactcache/caches/{cacheId}",
            patch(v1::patch_chunk).post(v1::commit),
        )
        .route(
            "/_apis/artifactcache/artifacts/{cacheId}",
            get(v1::download),
        );
    let twirp_routes = Router::new().route(
        "/twirp/github.actions.results.api.v1.CacheService/{method}",
        post(twirp::dispatch),
    );
    let v2_routes = Router::new()
        .route("/v2/upload/{entryId}", put(v2_upload::upload))
        .route("/v2/artifacts/{entryId}", get(v2_download::download));
    let mut api = Router::new()
        .route("/health", get(health::health))
        .route("/healthz", get(health::health))
        .route("/readyz", get(health::readyz))
        .route("/metrics", get(metrics));
    if state.strict_twirp {
        // Strict mode serves only Twirp (plus the ops endpoints above); v1,
        // admin and peer routes are gone, so a stock actions/cache client
        // cannot accidentally talk to a strict listener.
        api = api.merge(twirp_routes);
    } else {
        api = api
            .merge(peer_routes)
            .merge(admin_routes)
            .merge(v1_routes)
            .merge(twirp_routes)
            .merge(v2_routes);
    }
    api.with_state(state.clone())
        .fallback(mode_fallback)
        .method_not_allowed_fallback(mode_fallback_405)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            refuse_uploads_while_draining,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ))
        // Rate limiting is INSIDE the metrics layer so 429s are counted; it
        // still runs before auth, which has no work to do for rejected calls.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_request,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            record_metrics,
        ))
        // Erase the handler state so the router keeps its `Router<()>` type,
        // as it did before the fallbacks started reading state themselves.
        .with_state(state)
}

/// Reserve part of the global relayed-upload buffer before a handler copies a
/// whole chunk into memory. A timeout turns sustained pressure into a 503 with
/// `Retry-After` instead of an unbounded queue of buffered chunks.
async fn acquire_upload_budget(
    state: &AppState,
    bytes: u64,
) -> Result<tokio::sync::OwnedSemaphorePermit, Box<Response>> {
    let wanted = usize::try_from(bytes).unwrap_or(usize::MAX);
    match state.acquire_upload_bytes(wanted).await {
        Some(permit) => Ok(permit),
        None => {
            let mut response =
                ApiError::Unavailable(String::from("relayed upload buffer busy")).into_response();
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
            Err(Box::new(response))
        }
    }
}

/// Resolve the client IP used for rate limiting. Forwarded headers are read
/// only when the immediate socket peer is in `[server] trusted_proxies`.
/// `X-Forwarded-For` is read right-to-left: nginx's default
/// `$proxy_add_x_forwarded_for` appends the observed peer to a
/// client-controlled prefix, so the leftmost value is spoofable. `X-Real-IP`
/// is only a fallback for proxies that do not send XFF. `None` means no
/// socket information at all (library embedders), which must not collapse
/// every caller into one bucket.
fn client_ip(request: &Request, state: &AppState) -> Option<IpAddr> {
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<PeerCert>>()
        .map(|peer| peer.remote.ip());
    if let Some(peer) = peer_ip
        && state.trusted_proxies.contains(peer)
    {
        if let Some(value) = request
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            && let Some(ip) = value
                .split(',')
                .rev()
                .find_map(|part| part.trim().parse::<IpAddr>().ok())
        {
            return Some(ip);
        }
        if let Some(value) = request
            .headers()
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            && let Ok(ip) = value.trim().parse::<IpAddr>()
        {
            return Some(ip);
        }
    }
    peer_ip
}

/// Reject requests over the configured per-IP budget with `429` and
/// `Retry-After`. In `proxy`/`off` modes this is a single relaxed-read no-op.
async fn rate_limit_request(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let limiter = state
        .rate_limit
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if !limiter.enabled() {
        return next.run(request).await;
    }
    let Some(ip) = client_ip(&request, &state) else {
        // No socket peer (embedded/unit-test router): rate limiting is not
        // meaningful without an identity, so admit the request.
        return next.run(request).await;
    };
    let now = crate::auth::now_secs().max(0) as u64;
    match limiter.check(ip, now) {
        Decision::Allow => next.run(request).await,
        Decision::RetryAfter(seconds) => {
            let mut response =
                ApiError::TooManyRequests(String::from("rate limit exceeded")).into_response();
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_str(&seconds.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("60")),
            );
            response
        }
    }
}

/// `GET /metrics` — Prometheus text exposition of the hand-counted counters and
/// gauges (plan task 35, extended by task 49). Always on; values are read
/// straight off atomics, except the gauge snapshots (drain state, peer counts)
/// which are refreshed from the live `AppState` on each scrape.
async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    state
        .metrics
        .set_draining(state.draining.load(Ordering::Relaxed));
    let peers = state.peer_table.snapshot();
    let healthy = peers.iter().filter(|peer| peer.healthy).count() as u64;
    let known = peers.len() as u64;
    let direct = peers
        .iter()
        .filter(|peer| !peer.fingerprint.is_empty())
        .count() as u64;
    state.metrics.set_peers(healthy, known, direct);
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        state.metrics.render_prometheus(),
    )
}

/// Which direction a [`CountingBody`] measures.
#[derive(Clone, Copy)]
enum Direction {
    In,
    Out,
}

/// Wraps a request or response body and adds each frame's bytes to the metric
/// as they stream past. Unlike a `Content-Length` read, this counts the bytes
/// that actually travel, including chunked uploads and relayed downloads.
struct CountingBody {
    inner: axum::body::Body,
    metrics: Arc<Metrics>,
    direction: Direction,
}

impl HttpBody for CountingBody {
    type Data = axum::body::Bytes;
    type Error = <axum::body::Body as HttpBody>::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let bytes = data.remaining() as u64;
                    match this.direction {
                        Direction::In => this.metrics.add_bytes_in(bytes),
                        Direction::Out => this.metrics.add_bytes_out(bytes),
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

/// Count one request into `requests_total{route,code}` and wrap both bodies so
/// `bytes_in`/`bytes_out` accumulate the bytes actually sent over the wire.
async fn record_metrics(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_owned();
    let incoming = std::mem::replace(request.body_mut(), axum::body::Body::empty());
    *request.body_mut() = axum::body::Body::new(CountingBody {
        inner: incoming,
        metrics: state.metrics.clone(),
        direction: Direction::In,
    });
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    let code = response.status().as_u16();
    state.metrics.record_request(&path, code);
    // Observe at header time: hyper does not always poll a body to EOF (empty
    // and Full bodies end without another poll), so body-completion timing
    // missed most requests. This records every response, including 204/errors.
    state.metrics.observe_request_latency(started.elapsed());
    match code {
        401 => state
            .metrics
            .inc_auth_failure(crate::metrics::AuthFailure::Unauthorized),
        403 => state
            .metrics
            .inc_auth_failure(crate::metrics::AuthFailure::Forbidden),
        500..=599 => state.metrics.inc_backend_error(),
        _ => {}
    }
    let (parts, outgoing) = response.into_parts();
    let counted = axum::body::Body::new(CountingBody {
        inner: outgoing,
        metrics: state.metrics.clone(),
        direction: Direction::Out,
    });
    (parts, counted).into_response()
}

/// Refuse NEW uploads with `503 + Retry-After` while the node is draining
/// (plan task 47). In-flight work must complete: only the two "start a new
/// upload" requests are refused —
///
/// * `POST /_apis/artifactcache/caches` (v1 reserve), and
/// * `POST /twirp/.../<method>` where `<method>` ends with `CreateCacheEntry`
///   (v2 create).
///
/// PATCH chunk uploads, commit/finalize, downloads, find, and the v2
/// `/v2/upload/{entryId}` PUT all pass through untouched, so a reservation that
/// started before the drain still finishes.
async fn refuse_uploads_while_draining(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if state.draining.load(Ordering::Relaxed) && starts_new_upload(&request) {
        let mut response = ApiError::Unavailable(String::from("draining")).into_response();
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
        return response;
    }
    next.run(request).await
}

/// Whether this request starts a NEW upload (see [`refuse_uploads_while_draining`]).
fn starts_new_upload(request: &Request) -> bool {
    if request.method() != Method::POST {
        return false;
    }
    let path = request.uri().path();
    if path == "/_apis/artifactcache/caches" {
        return true;
    }
    match path.strip_prefix("/twirp/") {
        Some(rest) => rest
            .rsplit('/')
            .next()
            .is_some_and(|method| method.ends_with("CreateCacheEntry")),
        None => false,
    }
}

/// Body of `POST /_internal/urls/revoke` — the exact triple a capability
/// URL was minted over. Admin-gated like the other registration routes.
#[derive(serde::Deserialize)]
struct RevokeUrlBody {
    path: String,
    id: String,
    exp: i64,
    /// Namespace bound into the URL's MAC; absent means the legacy namespace.
    #[serde(default)]
    namespace: String,
}

/// Surgically revoke one outstanding capability URL without rotating the
/// secret (which would invalidate every other URL). Admin-gated like every
/// other `/_internal/*` handler; bounded and idempotent.
async fn revoke_url(State(state): State<AppState>, request: Request) -> Response {
    if !admin_authorized(&state, &request) {
        return ApiError::Unauthorized(String::from("authentication required")).into_response();
    }
    let (_, body) = request.into_parts();
    let bytes = match to_bytes(body, 4096).await {
        Ok(bytes) => bytes,
        Err(_) => return ApiError::BadRequest(String::from("body too large")).into_response(),
    };
    let body: RevokeUrlBody = match serde_json::from_slice(&bytes) {
        Ok(body) => body,
        Err(err) => {
            return ApiError::BadRequest(format!("invalid revoke body: {err}")).into_response();
        }
    };
    let added = match state
        .url_revocations
        .revoke(&body.path, &body.id, body.exp, &body.namespace)
    {
        Ok(added) => added,
        Err(err) => return ApiError::Unavailable(err.to_string()).into_response(),
    };
    Json(serde_json::json!({ "revoked": added })).into_response()
}

/// HMAC secret for v2 capability URLs (task 24 mints, tasks 25/26 validate).
/// Both sides MUST agree, so the fallback for a secretless boot lives here:
/// when `[auth] secret` is unset the fixed placeholder is used (tests /
/// `--print-config` boots); production always serves with a real secret.
pub(crate) const FALLBACK_SIGNING_SECRET: &str = "cachette-v2-route";

/// Resolve the signing secret for a v2 capability URL from a live auth policy
/// snapshot (plan task 49: callers bind `let policy = state.auth();` so a
/// reloaded secret is picked up per request).
pub(crate) fn signing_secret(auth: &crate::auth::AuthPolicy) -> &str {
    auth.secret.as_deref().unwrap_or(FALLBACK_SIGNING_SECRET)
}

/// Runner-visible base URL of a remote owner B (plan task 32 / M12): B's
/// configured `[server] external_url` when it reported one, else its dial
/// address (`advertise_addr`) under the same `http://` scheme the config
/// resolver uses for `external_url`. Trailing slashes are trimmed so
/// `base + path` is exact. A's capability URLs must host B, never A — the
/// runner talks to the owner directly.
pub(crate) fn owner_base_url(external_url: Option<&str>, addr: &str) -> String {
    match external_url.map(str::trim).filter(|url| !url.is_empty()) {
        Some(url) => url.trim_end_matches('/').to_owned(),
        None => format!("http://{addr}"),
    }
}

fn client_fingerprint(parts: &Parts) -> Option<String> {
    parts
        .extensions
        .get::<ConnectInfo<PeerCert>>()
        .and_then(|info| info.0.fingerprint.clone())
}

/// `POST /_internal/peers/hello` — cluster hello (plan task 28 / M5).
///
/// The caller (a pinned peer) reports its identity; the responder refreshes
/// the peer's `last_hello`, folds the identity into any pre-existing seed or
/// mDNS record, and answers with its own `{node_id, fingerprint}` so the
/// caller can learn it in turn. The body is optional: a pinned peer that sends
/// no body still identifies itself through its client-certificate fingerprint.
async fn peer_hello(State(state): State<AppState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let cert_fingerprint = client_fingerprint(&parts);
    let bytes = match axum::body::to_bytes(body, 4096).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return ApiError::BadRequest(String::from("hello body too large")).into_response();
        }
    };
    let hello: Option<HelloBody> = if bytes.is_empty() {
        None
    } else {
        match serde_json::from_slice(&bytes) {
            Ok(hello) => Some(hello),
            Err(_) => {
                return ApiError::BadRequest(String::from("invalid hello body")).into_response();
            }
        }
    };
    // Defense in depth on top of the header gate: a body that echoes a
    // different wire version is refused even if the header claimed ours.
    if let Some(version) = hello.as_ref().and_then(|hello| hello.protocol_version)
        && version != PEER_PROTOCOL_VERSION
    {
        return protocol_mismatch_response();
    }
    let fingerprint = hello
        .as_ref()
        .and_then(|hello| hello.fingerprint.clone())
        .or(cert_fingerprint);
    if let Some(fingerprint) = fingerprint {
        let node_id = hello
            .as_ref()
            .and_then(|hello| hello.node_id.clone())
            .unwrap_or_else(|| fingerprint.clone());
        let addr = hello
            .as_ref()
            .and_then(|hello| hello.addr.clone())
            .unwrap_or_default();
        state
            .peer_table
            .hello(&node_id, &fingerprint, &addr, auth::now_secs() as u64);
    }
    // The responder's own identity (M5/M13: hello returns {node_id,
    // fingerprint}); `state.node_id` is the Ed25519 fingerprint at serve time.
    Json(serde_json::json!({
        "accepted": true,
        "node_id": state.node_id,
        "fingerprint": state.node_id,
    }))
    .into_response()
}

/// Allowed clock skew for an inbound heartbeat timestamp (plan task 29: a
/// heartbeat outside ±10s must not count into freshness).
const HEARTBEAT_SKEW_SECS: u64 = 10;

/// `POST /_internal/peers/heartbeat` — freshness + capacity refresh (plan
/// task 29 / M15).
///
/// A pinned peer posts its live B3 stats every `heartbeat_interval_seconds`.
/// The body's `ts` must sit within ±[`HEARTBEAT_SKEW_SECS`] of this node's
/// clock: a stale (or future) timestamp is ignored — it must not refresh
/// `last_hello` — and the response reports `accepted: false`. The identity
/// falls back to the client-certificate fingerprint, exactly like hello.
async fn peer_heartbeat(State(state): State<AppState>, request: Request) -> Response {
    use crate::cluster::wire::{BINARY_TRANSPORT, TRANSPORT_HEADER, decode_heartbeat};

    let (parts, body) = request.into_parts();
    let binary = parts
        .headers
        .get(TRANSPORT_HEADER)
        .and_then(|value| value.to_str().ok())
        == Some(BINARY_TRANSPORT);
    let fingerprint = client_fingerprint(&parts).unwrap_or_default();
    // Heartbeats carry every quota vote and per-instance usage row. The wire
    // decoder caps record count at 4096, so a 1 MiB ceiling is generous while
    // still bounded; `hello` stays at 4 KiB (it has no variable arrays).
    let bytes = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => return ApiError::BadRequest(String::from("body too large")).into_response(),
    };
    let beat: HeartbeatBody = if binary {
        match decode_heartbeat(&bytes) {
            Ok(wire) => HeartbeatBody {
                node_id: wire.node_id,
                used_bytes: wire.used_bytes,
                total_bytes: wire.total_bytes,
                draining: wire.draining,
                protocol_version: Some(wire.protocol_version),
                quota_rules: wire.quota_rules,
                usage: wire.usage,
                ts: wire.ts,
            },
            Err(err) => {
                return ApiError::BadRequest(format!("invalid binary heartbeat: {err}"))
                    .into_response();
            }
        }
    } else {
        match serde_json::from_slice(&bytes) {
            Ok(beat) => beat,
            Err(_) => {
                return ApiError::BadRequest(String::from("invalid heartbeat body"))
                    .into_response();
            }
        }
    };
    // Defense in depth on top of the header gate (see `peer_hello`).
    if let Some(version) = beat.protocol_version
        && version != PEER_PROTOCOL_VERSION
    {
        return protocol_mismatch_response();
    }
    let now = auth::now_secs();
    let node_id = beat.node_id.unwrap_or_else(|| fingerprint.clone());
    // Wrapping arithmetic so a pathological `ts` (i64::MIN/MAX) cannot
    // overflow-panic the skew check; only the magnitude matters.
    if now.wrapping_sub(beat.ts).unsigned_abs() > HEARTBEAT_SKEW_SECS {
        tracing::debug!(node_id = %node_id, ts = beat.ts, now, "stale heartbeat ts ignored");
        let mut response = Json(serde_json::json!({ "accepted": false })).into_response();
        if binary {
            response.headers_mut().insert(
                TRANSPORT_HEADER,
                axum::http::HeaderValue::from_static(BINARY_TRANSPORT),
            );
        }
        return response;
    }
    let table = &state.peer_table;
    table.heartbeat(
        &node_id,
        &fingerprint,
        beat.used_bytes,
        beat.total_bytes,
        now as u64,
        beat.draining,
    );
    state.observe_quota(&node_id, beat.quota_rules, beat.usage);
    let mut response = Json(serde_json::json!({ "accepted": true })).into_response();
    if binary {
        response.headers_mut().insert(
            TRANSPORT_HEADER,
            axum::http::HeaderValue::from_static(BINARY_TRANSPORT),
        );
    }
    response
}

/// `GET /_internal/peers` — debug peer list (plan task 28, criterion 7).
///
/// Every peer record with its identity, address, capacity stats, and health.
async fn peer_list(State(state): State<AppState>) -> Json<serde_json::Value> {
    let peers: Vec<serde_json::Value> = state
        .peer_table
        .snapshot()
        .iter()
        .map(|peer| {
            serde_json::json!({
                "node_id": peer.node_id,
                "name": if peer.node_id.is_empty() {
                    peer.fingerprint.clone()
                } else {
                    peer.node_id.clone()
                },
                "fingerprint": peer.fingerprint,
                "addr": peer.addr,
                "used_bytes": peer.used_bytes,
                "total_bytes": peer.total_bytes,
                "healthy": peer.healthy,
                "draining": peer.draining,
                "last_hello": peer.last_hello,
            })
        })
        .collect();
    Json(serde_json::json!({ "peers": peers }))
}

/// Optional hello body: the caller's identity (and, when known, its dial
/// address). The certificate fingerprint is the fallback identity.
#[derive(serde::Deserialize)]
struct HelloBody {
    node_id: Option<String>,
    fingerprint: Option<String>,
    addr: Option<String>,
    /// Wire version echo (`docs/shared-cache.md` §8); the header is
    /// authoritative, this is defense in depth.
    #[serde(default)]
    protocol_version: Option<u32>,
}

/// Heartbeat body: the sender's identity plus its live B3 stats and a Unix
/// seconds timestamp checked against this node's clock (±10s). `draining`
/// (plan task 47) advertises the sender's graceful-drain state and defaults to
/// `false` for older/standalone peers.
#[derive(serde::Deserialize)]
struct HeartbeatBody {
    node_id: Option<String>,
    used_bytes: u64,
    total_bytes: u64,
    #[serde(default)]
    draining: bool,
    /// Wire version echo (`docs/shared-cache.md` §8); the header is
    /// authoritative, this is defense in depth.
    #[serde(default)]
    protocol_version: Option<u32>,
    /// v1.3 quota votes `(scope, target, limit)`; absent = abstain.
    #[serde(default)]
    quota_rules: Vec<crate::cluster::quota::RuleVote>,
    /// v1.3 usage reports `(instance, namespace, bytes)`.
    #[serde(default)]
    usage: Vec<crate::cluster::quota::UsageReport>,
    ts: i64,
}

/// Query parameter for the admin token routes. Kept for compatibility; new
/// callers should use a body or the `X-Cachette-Token` header so the secret
/// never lands in proxy access logs.
#[derive(serde::Deserialize)]
struct TokenParams {
    token: Option<String>,
}

/// JSON body for the admin token routes.
#[derive(serde::Deserialize, Default)]
struct TokenBody {
    token: Option<String>,
    expires_in_seconds: Option<i64>,
    scope: Option<String>,
    tenant: Option<String>,
    all: bool,
}

const TOKEN_HEADER: &str = "x-cachette-token";

/// Parse the optional JSON body of a token admin route. An empty body means
/// no body fields, so the query/header forms keep working.
async fn token_body(request: Request) -> TokenBody {
    let (_, body) = request.into_parts();
    let bytes = to_bytes(body, 1 << 20).await.unwrap_or_default();
    if bytes.is_empty() {
        TokenBody::default()
    } else {
        serde_json::from_slice(&bytes).unwrap_or_default()
    }
}

fn warn_query_token(params: &TokenParams) {
    if params.token.is_some() {
        tracing::warn!(
            "token passed in the query string; use a JSON body or X-Cachette-Token instead"
        );
    }
}

/// `POST /_internal/register?token=<token>` — mint a dynamic bearer token.
/// Idempotent: re-registering an existing token is a no-op.
async fn register_token(
    State(state): State<AppState>,
    Query(params): Query<TokenParams>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    if !admin_authorized(&state, &request) {
        return ApiError::Unauthorized(String::from("authentication required")).into_response();
    }
    warn_query_token(&params);
    let body = token_body(request).await;
    let token = params
        .token
        .or_else(|| {
            headers
                .get(TOKEN_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        })
        .or(body.token.clone())
        .filter(|token| !token.is_empty());
    let Some(token) = token else {
        return ApiError::BadRequest(String::from(
            "token is required in the body, X-Cachette-Token, or ?token=",
        ))
        .into_response();
    };
    let opts = crate::auth::tokens::RegisterOptions {
        expires_at: body
            .expires_in_seconds
            .filter(|ttl| *ttl > 0)
            .map(|ttl| auth::now_secs() + ttl),
        scope: body.scope,
        tenant: body.tenant,
    };
    match state.tokens.register(&token, opts).await {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "token register failed");
            ApiError::Internal.into_response()
        }
    }
}

/// `POST /_internal/revoke?token=<token>` — revoke a dynamic bearer token.
/// Revoking an unknown token is a no-op.
async fn revoke_token(
    State(state): State<AppState>,
    Query(params): Query<TokenParams>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    if !admin_authorized(&state, &request) {
        return ApiError::Unauthorized(String::from("authentication required")).into_response();
    }
    warn_query_token(&params);
    let body = token_body(request).await;
    if body.all {
        return match state.tokens.revoke_all().await {
            Ok(()) => Json(serde_json::json!({"ok": true, "all": true})).into_response(),
            Err(err) => {
                tracing::error!(error = %err, "token revoke-all failed");
                ApiError::Internal.into_response()
            }
        };
    }
    let token = params
        .token
        .or_else(|| {
            headers
                .get(TOKEN_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        })
        .or(body.token.clone())
        .filter(|token| !token.is_empty());
    let Some(token) = token else {
        return ApiError::BadRequest(String::from(
            "token is required in the body, X-Cachette-Token, or ?token=; set all=true to revoke everything",
        ))
        .into_response();
    };
    match state.tokens.revoke(&token).await {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "token revoke failed");
            ApiError::Internal.into_response()
        }
    }
}

/// `GET /_internal/tokens` — list registered tokens with digests masked.
async fn list_tokens(State(state): State<AppState>, request: Request) -> Response {
    if !admin_authorized(&state, &request) {
        return ApiError::Unauthorized(String::from("authentication required")).into_response();
    }
    match state.tokens.list().await {
        Ok(tokens) => Json(serde_json::json!({ "tokens": tokens })).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "token list failed");
            ApiError::Internal.into_response()
        }
    }
}

/// `GET /_internal/cluster` — the live member table behind `cachette cluster
/// status` (plan task 46). Admin-gated exactly like the token routes (Bearer
/// `auth.secret`, or loopback-only when `[cluster] enabled` is false). It reads
/// the in-memory peer table, so it never touches the (locked) data directory.
fn admin_bearer(state: &AppState, headers: &HeaderMap) -> bool {
    let policy = state.auth();
    match (policy.secret.as_deref(), auth::bearer_token(headers)) {
        (Some(secret), Some(token)) => auth::constant_time_eq(token.as_bytes(), secret.as_bytes()),
        _ => false,
    }
}

fn json_string(value: &serde_json::Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .filter(|value| !value.is_empty())
}

async fn peer_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !admin_bearer(&state, &headers) {
        return ApiError::Unauthorized(String::from("authentication required")).into_response();
    }
    let Some(addr) = json_string(&body, "addr") else {
        return ApiError::BadRequest(String::from("addr is required")).into_response();
    };
    let node_id = json_string(&body, "node_id").unwrap_or_default();
    let fingerprint = json_string(&body, "fingerprint").unwrap_or_default();
    let now = u64::try_from(crate::auth::now_secs()).unwrap_or(0);
    if node_id.is_empty() || fingerprint.is_empty() {
        state.peer_table.observe_addr(&addr);
    } else {
        state
            .peer_table
            .observe_discovered(&node_id, &fingerprint, &addr, now);
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn peer_remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !admin_bearer(&state, &headers) {
        return ApiError::Unauthorized(String::from("authentication required")).into_response();
    }
    let Some(key) = json_string(&body, "peer") else {
        return ApiError::BadRequest(String::from("peer is required")).into_response();
    };
    let removed = state.peer_table.remove(&key);
    Json(serde_json::json!({ "ok": removed })).into_response()
}

async fn peer_edit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !admin_bearer(&state, &headers) {
        return ApiError::Unauthorized(String::from("authentication required")).into_response();
    }
    let Some(key) = json_string(&body, "peer") else {
        return ApiError::BadRequest(String::from("peer is required")).into_response();
    };
    let ok = state.peer_table.edit(
        &key,
        json_string(&body, "addr"),
        json_string(&body, "node_id"),
        json_string(&body, "fingerprint"),
    );
    Json(serde_json::json!({ "ok": ok })).into_response()
}

async fn cluster_status(State(state): State<AppState>, request: Request) -> Response {
    if !admin_authorized(&state, &request) {
        return ApiError::Unauthorized(String::from("authentication required")).into_response();
    }
    let peers: Vec<serde_json::Value> = state
        .peer_table
        .snapshot()
        .into_iter()
        .map(|peer| {
            // `state.node_id` is this node's SPKI fingerprint (set at boot), so
            // the fingerprint is the authoritative self check. Node labels are
            // client-supplied and can collide; never let one claim `self`.
            let is_self = !peer.fingerprint.is_empty() && peer.fingerprint == state.node_id;
            let source = if is_self {
                "self"
            } else {
                peer.source.as_str()
            };
            serde_json::json!({
                "node_id": peer.node_id,
                "name": if is_self {
                    state.node_name.clone()
                } else if peer.node_id.is_empty() {
                    peer.fingerprint.clone()
                } else {
                    peer.node_id.clone()
                },
                "fingerprint": peer.fingerprint,
                "addr": peer.addr,
                "healthy": peer.healthy,
                "last_hello": peer.last_hello,
                "used_bytes": peer.used_bytes,
                "total_bytes": peer.total_bytes,
                "draining": peer.draining,
                "source": source,
            })
        })
        .collect();
    // Aggregate the cluster-wide dedup figures from the per-instance rows.
    // Taking them from `state.storage` (the default instance) made the top-level
    // numbers disagree with the table and silently ignore named instances.
    let (mut logical, mut unique, mut saved) = (0u64, 0u64, 0u64);
    let instances = {
        let registry = state
            .instances
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut rows = Vec::new();
        for name in registry.names() {
            let backend = registry.get(&name);
            let used = backend.as_ref().map_or(0, |b| b.used_bytes_sync());
            let (instance_logical, instance_unique, instance_saved) =
                backend.as_ref().map_or((0, 0, 0), |b| b.dedup_stats());
            logical = logical.saturating_add(instance_logical);
            unique = unique.saturating_add(instance_unique);
            saved = saved.saturating_add(instance_saved);
            rows.push(serde_json::json!({
                "name": name,
                "used": used,
                "logical": instance_logical,
                "unique": instance_unique,
                "saved": instance_saved,
            }));
        }
        rows
    };
    let cluster_enabled = state.auth().cluster_enabled;
    Json(serde_json::json!({
        "node_id": state.node_id,
        "dedup": { "logical": logical, "unique": unique, "saved": saved },
        "instances": instances,
        "cluster_enabled": cluster_enabled,
        "peers": peers,
    }))
    .into_response()
}

/// Admin gate for the token routes: `Authorization: Bearer <auth.secret>`, or
/// loopback-only when `[cluster] enabled` is false (standalone node).
fn admin_authorized(state: &AppState, request: &Request) -> bool {
    let policy = state.auth();
    let secret_ok = match (
        policy.secret.as_deref(),
        auth::bearer_token(request.headers()),
    ) {
        (Some(secret), Some(token)) => auth::constant_time_eq(token.as_bytes(), secret.as_bytes()),
        _ => false,
    };
    if secret_ok {
        return true;
    }
    match request.extensions().get::<ConnectInfo<PeerCert>>() {
        Some(ConnectInfo(peer)) => !policy.cluster_enabled && peer.remote.ip().is_loopback(),
        None => false,
    }
}

/// Pin gate for `/_internal/peers/*`.
///
/// Accepts only when the connection presented a client certificate whose SPKI
/// fingerprint is pinned (`[cluster] seed_fingerprints`) or TOFU-learned while
/// `[cluster] enabled`. A missing certificate — or an unpinned one — is
/// rejected with `403 {"error":"peer auth required"}`.
async fn require_pinned_peer(
    State(pins): State<Arc<PeerPins>>,
    request: Request,
    next: Next,
) -> Response {
    let fingerprint = request
        .extensions()
        .get::<ConnectInfo<PeerCert>>()
        .and_then(|info| info.0.fingerprint.clone());
    match fingerprint {
        Some(fingerprint) if pins.authorize(&fingerprint) => next.run(request).await,
        _ => ApiError::Forbidden(String::from("peer auth required")).into_response(),
    }
}

/// Peer wire version gate for `/_internal/peers/*` (`docs/shared-cache.md` §8),
/// layered INSIDE [`require_pinned_peer`] so pinning is decided first.
///
/// Every peer request must declare `x-cachette-peer-protocol: 2`. A missing or
/// different version is refused with `426 Upgrade Required` before the handler
/// runs — hello/heartbeat included, so a mixed-version cluster drains to "no
/// healthy peer" instead of silently merging one tenant's rows with another's.
async fn require_peer_protocol(request: Request, next: Next) -> Response {
    let version = request
        .headers()
        .get(PEER_PROTOCOL_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u32>().ok());
    if version != Some(PEER_PROTOCOL_VERSION) {
        return protocol_mismatch_response();
    }
    next.run(request).await
}

/// The one `426 Upgrade Required` body both the version gate and the
/// hello/heartbeat body checks return.
fn protocol_mismatch_response() -> Response {
    (
        StatusCode::UPGRADE_REQUIRED,
        Json(serde_json::json!({"error": "peer protocol version mismatch"})),
    )
        .into_response()
}

/// 404 fallback: `{"error":"not found"}` on plain/v1 paths, Twirp envelope
/// `{"code":"not_found","msg":"not found"}` on `/twirp/*` paths.
async fn fallback_404(uri: Uri) -> Response {
    let err = ApiError::not_found();
    if uri.path().starts_with("/twirp/") {
        err.into_twirp_response()
    } else {
        err.into_response()
    }
}

/// 405 fallback: `{"error":"method not allowed"}` when a registered path is
/// hit with an unsupported method (axum's default 405 has an empty body).
async fn fallback_405() -> Response {
    ApiError::MethodNotAllowed.into_response()
}

/// Strict-mode fallbacks keep the error shape Twirp clients expect, even on
/// paths that are not Twirp at all (they are `bad_route` there by definition).
async fn strict_fallback_404() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"code":"bad_route","msg":"not found"})),
    )
        .into_response()
}

async fn strict_fallback_405() -> Response {
    ApiError::MethodNotAllowed.into_twirp_response()
}

/// One handler for both modes so axum sees a single concrete handler type.
async fn mode_fallback(State(state): State<AppState>, uri: Uri) -> Response {
    if state.strict_twirp {
        strict_fallback_404().await
    } else {
        fallback_404(uri).await
    }
}

async fn mode_fallback_405(State(state): State<AppState>) -> Response {
    if state.strict_twirp {
        strict_fallback_405().await
    } else {
        fallback_405().await
    }
}
