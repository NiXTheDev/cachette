//! Pin-gated peer endpoints that receive a forwarded v1 upload (plan task 31).
//!
//! The entry node A ([`crate::cluster::relay`]) forwards a cluster-mode
//! artifactcache reservation, its PATCH chunks, and its commit to the owner B
//! over mTLS. These handlers run on B, behind the `require_pinned_peer` layer
//! (only a certificate whose SPKI fingerprint is pinned may call them), and
//! drive B's local [`StorageBackend`](crate::storage::StorageBackend):
//!
//! * `POST /_internal/peers/reserve` — M10 duplicate check, then a fresh
//!   **live** B3 admission re-check (M15): below the free-space floor the
//!   owner refuses with `503 {"error":"insufficient capacity"}` (never 429 —
//!   M1) so A can retry the next healthy peer. On accept B issues its own
//!   numeric `cacheId`.
//! * `PUT /_internal/peers/upload/{cacheId}?offset=<start>` — one chunk body,
//!   written to B's local parts directory. B reconstructs the inclusive range
//!   from `offset` + the body length.
//! * `POST /_internal/peers/commit/{cacheId}` `{size, key?}` — verify + publish
//!   the entry. Idempotent: a repeat whose reservation B already published (the
//!   finalize deleted the reservation) succeeds when a size-matched finalized
//!   entry for `key` exists.
//!
//! v1.2 (§8): every key-bearing body/query carries the resolved namespace;
//! handlers address `state.storage_scoped(&namespace)`, so B stores exactly
//! what A sends. The pin gate runs first, then the peer protocol-version
//! gate (`x-cachette-peer-protocol: 2`, else `426 Upgrade Required`).

use std::io::Cursor;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::error::ApiError;
use crate::state::AppState;
use crate::storage::eviction::Capacity;
use crate::storage::{Chunk, ChunkRange, normalize_key};

/// `POST /_internal/peers/reserve` request body.
#[derive(serde::Deserialize)]
pub(crate) struct ReserveBody {
    key: String,
    version: String,
    /// Resolved storage namespace A applied (`docs/shared-cache.md` §8);
    /// absent means the legacy `""` namespace.
    #[serde(default)]
    namespace: String,
    /// Declared size when known; v1 reserve omits it, so admission falls back
    /// to the `min_free` floor.
    #[serde(default)]
    size: Option<u64>,
}

/// `POST /_internal/peers/reserve` — accept a forwarded reservation.
///
/// 200 `{"cacheId":<n>,"cacheSize":<n>}` on accept; 409 with the GitHub
/// duplicate body when B already holds `(key, version)`; 503
/// `{"error":"insufficient capacity"}` when B is below its free-space floor.
pub(crate) async fn reserve(
    State(state): State<AppState>,
    Json(body): Json<ReserveBody>,
) -> Response {
    let Some(storage) = state.storage_scoped(&body.namespace) else {
        return ApiError::Unavailable(String::from("storage backend not configured"))
            .into_response();
    };
    let limits = state.cache_limits();
    let key = normalize_key(&body.key, limits.key_case);
    match storage.stat(&key).await {
        Ok(Some(_)) => return super::v1::duplicate_response(&body.key),
        Ok(None) => {}
        Err(err) => {
            tracing::error!(error = %err, "peer reserve: duplicate check failed");
            return ApiError::Internal.into_response();
        }
    }
    let used = match storage.used_bytes().await {
        Ok(used) => used,
        Err(err) => {
            tracing::error!(error = %err, "peer reserve: usage accounting failed");
            return ApiError::Internal.into_response();
        }
    };
    // M15: the owner re-checks its OWN live admission at accept time — a stale
    // placement estimate must never let an over-floor reservation through.
    let capacity = Capacity::resolve(limits.min_free, limits.max_size, state.capacity_total, used);
    if !capacity.admits(body.size) {
        tracing::debug!(
            free = capacity.free(),
            min_free = capacity.min_free,
            "peer reserve: refusing (below free-space floor)"
        );
        return ApiError::Unavailable(String::from("insufficient capacity")).into_response();
    }
    // v1.3: the instance-scoped soft cluster budget uses summed peer usage
    // with a staleness margin. Refuse before staging when it is exhausted —
    // the same 503 path as local capacity, so A can retry another owner.
    if let Some(left) = state.cluster_budget_left(&body.namespace) {
        let needed = body.size.unwrap_or(1);
        if left < needed {
            tracing::debug!(
                left,
                needed,
                "peer reserve: cluster instance budget exhausted"
            );
            return ApiError::Unavailable(String::from("insufficient capacity")).into_response();
        }
    }
    // v1.2 workstream F (`docs/shared-cache.md` §5/§8): the peer mirror of the
    // v1 reserve clamp — a tenant sees its namespace quota remaining, never
    // widened past the global `max_size` window.
    let cache_size = match state.quota_for(&body.namespace) {
        Some(quota) => {
            let ns_used = match storage.namespace_bytes().await {
                Ok(used) => used,
                Err(err) => {
                    tracing::error!(error = %err, "peer reserve: namespace accounting failed");
                    return ApiError::Internal.into_response();
                }
            };
            let quota_left = quota.saturating_sub(ns_used);
            if limits.max_size > 0 {
                limits.max_size.saturating_sub(used).min(quota_left)
            } else {
                quota_left
            }
        }
        None => limits.max_size.saturating_sub(used),
    };
    let cache_size = match state.cluster_budget_left(&body.namespace) {
        Some(left) => cache_size.min(left),
        None => cache_size,
    };
    // A forwarded re-reserve resumes the owner's staged chunks instead of
    // staging a fresh empty part under a new cache id.
    let now_unix = u64::try_from(crate::auth::now_secs()).unwrap_or(0);
    let existing = match storage
        .open_reservation(&key, &body.version, now_unix)
        .await
    {
        Ok(existing) => existing,
        Err(err) => {
            tracing::warn!(error = %err, "peer reserve: open-reservation lookup failed");
            None
        }
    };
    if let Some(existing) = existing.and_then(|id| id.parse::<u64>().ok()) {
        return Json(json!({"cacheId": existing, "cacheSize": cache_size})).into_response();
    }
    let cache_id = super::v1::generate_cache_id(&key, &body.version);
    let cache_id_key = cache_id.to_string();
    let expires_at = now_unix.saturating_add(limits.reservation_ttl_seconds);
    if let Err(err) = storage
        .reserve(&cache_id_key, &key, &body.version, expires_at)
        .await
    {
        tracing::error!(error = %err, "peer reserve: staging reservation failed");
        return ApiError::Internal.into_response();
    }
    state.metrics.add_reservations(1);
    Json(json!({"cacheId": cache_id, "cacheSize": cache_size})).into_response()
}

/// `PUT /_internal/peers/upload/{cacheId}?offset=<start>` query parameters.
#[derive(serde::Deserialize)]
pub(crate) struct UploadParams {
    offset: u64,
    /// Resolved storage namespace A applied (`docs/shared-cache.md` §8);
    /// absent means the legacy `""` namespace.
    #[serde(default)]
    namespace: String,
}

/// `PUT /_internal/peers/upload/{cacheId}?offset=<start>` — stage one forwarded
/// chunk. 204 on success; the same status contract as the v1 PATCH path
/// (404/409/400/500) for the owner-local reservation state.
pub(crate) async fn upload(
    State(state): State<AppState>,
    Path(cache_id): Path<String>,
    Query(params): Query<UploadParams>,
    body: Body,
) -> Response {
    let Some(storage) = state.storage_scoped(&params.namespace) else {
        return ApiError::Unavailable(String::from("storage backend not configured"))
            .into_response();
    };
    let max_chunk = state.cache_limits().max_chunk_bytes;
    // Reserve the worst-case chunk size before buffering: the whole body is
    // held in memory until write_chunk finishes, and a flood of concurrent
    // relays must not pin N x max_chunk_bytes.
    let _permit = match super::acquire_upload_budget(&state, max_chunk).await {
        Ok(permit) => permit,
        Err(response) => return *response,
    };
    let limit = usize::try_from(max_chunk).unwrap_or(usize::MAX);
    let bytes = match to_bytes(body, limit).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return ApiError::BadRequest(String::from("chunk body could not be read"))
                .into_response();
        }
    };
    if bytes.is_empty() {
        return ApiError::BadRequest(String::from("chunk body was empty")).into_response();
    }
    // Reconstruct the inclusive range from the byte offset + body length: the
    // v1 PATCH contract always sends contiguous bytes for one range.
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let range = ChunkRange {
        start: params.offset,
        end: params.offset.saturating_add(len).saturating_sub(1),
    };
    let chunk = Chunk {
        range,
        body: Box::pin(Cursor::new(bytes)),
    };
    match storage.write_chunk(&cache_id, chunk).await {
        Ok(_) => {
            // Each accepted chunk slides the owner-side lease, capped by the
            // reservation's absolute lifetime.
            let limits = state.cache_limits();
            let now = u64::try_from(crate::auth::now_secs()).unwrap_or(0);
            let expires_at = now.saturating_add(limits.reservation_ttl_seconds);
            if let Err(err) = storage
                .refresh_reservation(
                    &cache_id,
                    expires_at,
                    limits.reservation_max_lifetime_seconds,
                )
                .await
            {
                tracing::debug!(error = %err, "peer upload: lease refresh skipped");
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => super::v1::chunk_error(err),
    }
}

/// `POST /_internal/peers/commit/{cacheId}` request body.
#[derive(serde::Deserialize)]
pub(crate) struct CommitBody {
    size: u64,
    /// Artifact key, so a repeat commit can recognise the already-published
    /// entry after the reservation row was removed by the first commit.
    #[serde(default)]
    key: Option<String>,
    /// Resolved storage namespace A applied (`docs/shared-cache.md` §8);
    /// absent means the legacy `""` namespace.
    #[serde(default)]
    namespace: String,
}

/// `POST /_internal/peers/commit/{cacheId}` — verify + publish a forwarded
/// upload. 204 when B publishes (or already published) the entry; 404/400/409
/// mirror the v1 commit contract.
pub(crate) async fn commit(
    State(state): State<AppState>,
    Path(cache_id): Path<String>,
    Json(body): Json<CommitBody>,
) -> Response {
    let Some(storage) = state.storage_scoped(&body.namespace) else {
        return ApiError::Unavailable(String::from("storage backend not configured"))
            .into_response();
    };
    match storage.commit_chunks(&cache_id, body.size).await {
        Ok(()) => {
            state.metrics.add_reservations(-1);
            if let Ok(used) = storage.used_bytes().await {
                state.metrics.set_storage_used(used);
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Idempotency: a repeat forward after B already published the entry
            // finds no reservation but a size-matched finalized entry under the
            // artifact key — treat it as success (commit is idempotent by
            // cacheId).
            if let Some(raw_key) = body.key.as_deref() {
                let key = normalize_key(raw_key, state.cache_limits().key_case);
                if let Ok(Some(stat)) = storage.stat(&key).await
                    && stat.size == body.size
                {
                    return StatusCode::NO_CONTENT.into_response();
                }
            }
            ApiError::not_found().into_response()
        }
        Err(err) => super::v1::commit_error(err),
    }
}

/// `GET /_internal/peers/find` query parameters (plan task 32).
#[derive(serde::Deserialize)]
pub(crate) struct FindParams {
    /// Comma-joined cache keys (`keys` is GitHub's v1 spelling; accept both).
    #[serde(default)]
    key: Option<String>,
    #[serde(default, alias = "keys")]
    keys: Option<String>,
    #[serde(default)]
    version: Option<String>,
    /// Resolved storage namespace A applied (`docs/shared-cache.md` §8);
    /// absent means the legacy `""` namespace.
    #[serde(default)]
    namespace: String,
}

/// `GET /_internal/peers/find?key=<csv>&version=<v>` — owner lookup for a
/// finalized entry (plan task 32). 200
/// `{"hit":true,"cacheId":...,"key":...,"size":...,"createdAt":...,"externalUrl":...}`
/// when B holds a match, else 204. B reports its runner-visible `externalUrl`
/// so the entry node A can mint capability URLs against B's host (M12).
pub(crate) async fn find(
    State(state): State<AppState>,
    Query(params): Query<FindParams>,
) -> Response {
    let Some(storage) = state.storage_scoped(&params.namespace) else {
        return StatusCode::NO_CONTENT.into_response();
    };
    let raw = params
        .key
        .as_deref()
        .or(params.keys.as_deref())
        .unwrap_or("");
    let keys: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(str::to_owned)
        .collect();
    if keys.is_empty() {
        return StatusCode::NO_CONTENT.into_response();
    }
    let version = params.version.as_deref().unwrap_or("");
    match super::v1::lookup_local(
        storage.as_ref(),
        &keys,
        version,
        state.cache_limits().key_case,
    )
    .await
    {
        Ok(Some(entry)) => Json(json!({
            "hit": true,
            "cacheId": entry.key,
            "key": entry.key,
            "size": entry.size,
            "createdAt": entry.created_at,
            "externalUrl": state.external_url,
        }))
        .into_response(),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => {
            tracing::error!(error = %err, "peer find: lookup failed");
            StatusCode::NO_CONTENT.into_response()
        }
    }
}

/// `POST /_internal/peers/v2/reserve` request body.
#[derive(serde::Deserialize)]
pub(crate) struct V2ReserveBody {
    cache_id: String,
    key: String,
    version: String,
    /// Resolved storage namespace A applied (`docs/shared-cache.md` §8);
    /// absent means the legacy `""` namespace.
    #[serde(default)]
    namespace: String,
    /// Declared size when known; omitted on the v2 create path, so admission
    /// falls back to the `min_free` floor.
    #[serde(default)]
    size: Option<u64>,
}

/// `POST /_internal/peers/v2/reserve` — stage a v2 reservation under the entry
/// `cache_id` A minted, so the runner's direct upload to B finds B's local
/// reservation (plan task 32). 200 `{"ok":true,"externalUrl":...}` on accept;
/// 409 duplicate; 503 below the free-space floor; 500 on error.
pub(crate) async fn v2_reserve(
    State(state): State<AppState>,
    Json(body): Json<V2ReserveBody>,
) -> Response {
    let Some(storage) = state.storage_scoped(&body.namespace) else {
        return ApiError::Unavailable(String::from("storage backend not configured"))
            .into_response();
    };
    let limits = state.cache_limits();
    let key = normalize_key(&body.key, limits.key_case);
    match storage.stat(&key).await {
        Ok(Some(_)) => return StatusCode::CONFLICT.into_response(),
        Ok(None) => {}
        Err(err) => {
            tracing::error!(error = %err, "peer v2 reserve: duplicate check failed");
            return ApiError::Internal.into_response();
        }
    }
    let now_unix = u64::try_from(crate::auth::now_secs()).unwrap_or(0);
    match storage.reservation_exists(&key, now_unix).await {
        Ok(true) => return StatusCode::CONFLICT.into_response(),
        Ok(false) => {}
        Err(err) => {
            tracing::error!(error = %err, "peer v2 reserve: reservation check failed");
            return ApiError::Internal.into_response();
        }
    }
    let used = match storage.used_bytes().await {
        Ok(used) => used,
        Err(err) => {
            tracing::error!(error = %err, "peer v2 reserve: usage accounting failed");
            return ApiError::Internal.into_response();
        }
    };
    // M15: the owner re-checks its OWN live admission at accept time.
    let capacity = Capacity::resolve(limits.min_free, limits.max_size, state.capacity_total, used);
    if !capacity.admits(body.size) {
        return ApiError::Unavailable(String::from("insufficient capacity")).into_response();
    }
    if let Some(left) = state.cluster_budget_left(&body.namespace) {
        let needed = body.size.unwrap_or(1);
        if left < needed {
            tracing::debug!(
                left,
                needed,
                "peer v2 reserve: cluster instance budget exhausted"
            );
            return ApiError::Unavailable(String::from("insufficient capacity")).into_response();
        }
    }
    let expires_at = now_unix.saturating_add(limits.reservation_ttl_seconds);
    if let Err(err) = storage
        .reserve(&body.cache_id, &key, &body.version, expires_at)
        .await
    {
        tracing::error!(error = %err, "peer v2 reserve: staging reservation failed");
        return ApiError::Internal.into_response();
    }
    state.metrics.add_reservations(1);
    Json(json!({
        "ok": true,
        "externalUrl": state.external_url,
    }))
    .into_response()
}

/// `POST /_internal/peers/v2/finalize` request body.
#[derive(serde::Deserialize)]
pub(crate) struct V2FinalizeBody {
    key: String,
    #[serde(default, alias = "sizeBytes")]
    size_bytes: Option<u64>,
    #[serde(default, alias = "cacheId")]
    cache_id: Option<String>,
    /// Resolved storage namespace A applied (`docs/shared-cache.md` §8);
    /// absent means the legacy `""` namespace.
    #[serde(default)]
    namespace: String,
}

/// `POST /_internal/peers/v2/finalize` — verify a v2 entry the runner uploaded
/// to B (plan task 32). 200 when B holds a size-matched entry, 409 on size
/// mismatch, 404 when absent, 500 on error.
pub(crate) async fn v2_finalize(
    State(state): State<AppState>,
    Json(body): Json<V2FinalizeBody>,
) -> Response {
    let Some(storage) = state.storage_scoped(&body.namespace) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "message": "storage backend not configured"})),
        )
            .into_response();
    };
    let key = normalize_key(&body.key, state.cache_limits().key_case);
    match super::twirp::stat_key_or_id(storage.as_ref(), &key, body.cache_id.as_deref()).await {
        Ok(Some(stat)) => {
            if let Some(size) = body.size_bytes
                && size != stat.size
            {
                return (StatusCode::CONFLICT, Json(json!({"ok": false}))).into_response();
            }
            Json(json!({"ok": true})).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({"ok": false}))).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "peer v2 finalize: stat failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"ok": false})),
            )
                .into_response()
        }
    }
}

/// `POST /_internal/peers/v2/supersede` request body.
#[derive(serde::Deserialize)]
pub(crate) struct V2SupersedeBody {
    key: String,
    /// Resolved storage namespace A applied (`docs/shared-cache.md` §8);
    /// absent means the legacy `""` namespace.
    #[serde(default)]
    namespace: String,
}

/// `POST /_internal/peers/v2/supersede` — delete B's entry by key (idempotent).
pub(crate) async fn v2_supersede(
    State(state): State<AppState>,
    Json(body): Json<V2SupersedeBody>,
) -> Response {
    let Some(storage) = state.storage_scoped(&body.namespace) else {
        return Json(json!({"ok": true})).into_response();
    };
    let key = normalize_key(&body.key, state.cache_limits().key_case);
    if let Err(err) = storage.delete(&key).await {
        tracing::error!(error = %err, "peer v2 supersede: delete failed");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false})),
        )
            .into_response();
    }
    Json(json!({"ok": true})).into_response()
}
