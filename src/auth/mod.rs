//! Per-request authentication (plan task 15): Forgejo HMAC, bearer tokens, or
//! both (`merge`), plus the sqlite-backed dynamic token store behind the
//! admin register/revoke routes.
//!
//! Mode resolution happens per request in [`require_auth`]:
//! - `hmac`    — `Forgejo-Cache-*` headers only; missing/invalid → 401.
//! - `bearer`  — `Authorization: Bearer <token>` only; missing/invalid → 401.
//! - `merge`   — either; missing/invalid → 401.
//!
//! Authentication never falls through to anonymous.

pub mod bearer;
pub mod hmac;
pub mod jwks;
pub mod jwks_cache;
pub mod jwt;
pub mod oidc;
pub mod replay;
pub mod runtime;
pub mod tokens;
pub mod urls;

use axum::Extension;
use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::config::{AuthMode, Config};
use crate::error::ApiError;
use crate::state::AppState;

pub use jwt::{JwtClaims, JwtError};
pub use tokens::TokenStore;
pub use urls::{SignedUrl, UrlError};

/// Path prefix guarded by [`require_auth`]; plan task 18 owns the handlers.
pub const ARTIFACTCACHE_PREFIX: &str = "/_apis/artifactcache";

/// The namespace a request's credential resolved to (v1.2 workstream F,
/// `docs/shared-cache.md` §1/§3).
///
/// [`require_auth`] resolves the credential to `(forge, tenant)` and inserts
/// the namespace into the request extensions; handlers scope storage through
/// [`crate::state::AppState::storage_scoped`] so a view only ever touches its
/// own namespace's rows. The composite identity is plane-specific: Plane A
/// (OIDC) yields `"<issuer>|<tenant>"` from the issuer block's `tenant_claim`,
/// Plane B (runtime tokens) the configured forge id and the tenant claim,
/// Plane C (HMAC) is single-tenant by definition. Static bearer tokens and
/// cachette's own minted JWTs carry no tenant and stay on the legacy
/// namespace — byte-identical behavior (§Rollout: default off).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Namespace(pub String);

impl Namespace {
    /// The legacy single-tenant namespace: the schema v3 `''` default every
    /// pre-namespaces row carries. What an absent extension (an ungated path)
    /// and — for now — every gated credential resolve to.
    #[must_use]
    pub fn legacy() -> Self {
        Self(String::new())
    }

    /// The namespace of an optional `Extension` extraction, defaulting to the
    /// legacy namespace when the gate did not insert one (ungated paths).
    #[must_use]
    pub fn from_extension(ext: Option<Extension<Self>>) -> Self {
        ext.map(|Extension(ns)| ns).unwrap_or_else(Self::legacy)
    }
}

/// Artifact **downloads** are authorized by their signed URL alone: the GitHub
/// contract calls `archiveLocation` "already authenticated", and both real
/// clients (`@actions/cache`, `go-actions-cache`) follow it with **no**
/// `Authorization` header. They are therefore exempt from the HMAC/bearer gate
/// here; `routes::v1::download` still enforces `?id&exp&mac` whenever signed
/// URLs are required (bearer/merge modes, or any cluster) and permits a bare
/// GET only in pure single-node HMAC (the Forgejo proxy pattern, task 21
/// M2/M3). See plan task 22.
pub const ARTIFACT_DOWNLOAD_PREFIX: &str = "/_apis/artifactcache/artifacts/";

/// Auth policy snapshot: mode, admin secret, HMAC staleness window, static
/// bearer tokens, and whether cluster mode is on (loopback admin bypass).
#[derive(Clone, Debug)]
pub struct AuthPolicy {
    pub mode: AuthMode,
    pub secret: Option<String>,
    pub hmac_max_age_seconds: u64,
    /// Future clock-skew tolerance for HMAC timestamps.
    pub hmac_leeway_seconds: u64,
    pub static_tokens: Vec<String>,
    pub cluster_enabled: bool,
    /// v1.3 `(forge, hmac_secret)` pairs from `[auth.<forge>]` blocks. A
    /// matching MAC yields that forge and the signed repo as tenant.
    pub forge_hmac_secrets: Vec<(String, String)>,
}

impl AuthPolicy {
    /// Snapshot the resolved `[auth]` + `[cluster]` settings.
    pub fn from_config(config: &Config) -> Self {
        Self {
            mode: config.auth.mode,
            secret: config.auth.secret.clone(),
            hmac_max_age_seconds: config.auth.hmac_max_age_seconds,
            hmac_leeway_seconds: config.auth.hmac_leeway_seconds,
            static_tokens: config.auth.tokens.clone(),
            cluster_enabled: config.cluster.enabled,
            forge_hmac_secrets: config
                .auth
                .forge
                .iter()
                .filter_map(|(forge, block)| {
                    block
                        .hmac_secret
                        .clone()
                        .map(|secret| (forge.clone(), secret))
                })
                .collect(),
        }
    }
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self {
            mode: AuthMode::Merge,
            secret: None,
            hmac_max_age_seconds: 600,
            hmac_leeway_seconds: 5,
            static_tokens: Vec::new(),
            cluster_enabled: false,
            forge_hmac_secrets: Vec::new(),
        }
    }
}

/// Authentication gate for the v1 artifactcache routes.
///
/// The `/_apis/artifactcache/*` group has no handlers until plan task 18, and
/// axum's `route_layer` panics on an empty router, so the gate is applied as
/// a path-scoped layer instead: requests outside the prefix pass through
/// untouched, everything under it must authenticate.
pub async fn require_auth(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    // In strict Twirp mode this gate has nothing to protect: Twirp handlers
    // authenticate themselves and non-Twirp paths must reach the fallback so
    // they get a `bad_route` envelope rather than a v1-shaped 401.
    if state.strict_twirp
        || !path.starts_with(ARTIFACTCACHE_PREFIX)
        || path.starts_with(ARTIFACT_DOWNLOAD_PREFIX)
    {
        return next.run(request).await;
    }
    let policy = state.auth();
    // The OIDC verifier (v1.1) is a server-level capability installed at
    // boot; a token that fails the static/store/signature checks is
    // attempted as an RS256 JWT when one is installed (docs/oidc.md). The
    // v1.2 runtime verifier (docs/shared-cache.md §3) sits ahead of it, so a
    // forge HS256 token never reaches the RS256 gate.
    let oidc = state.oidc();
    let runtime = state.runtime();
    // v1.2 workstream F (docs/shared-cache.md §1/§3): resolve the credential
    // to a namespace the handlers scope storage through. Plane A (OIDC)
    // yields "<issuer>|<tenant>", Plane B (runtime) "<forge>|<tenant>"; HMAC
    // and the tenant-less bearer paths are single-tenant and resolve to the
    // legacy namespace. HMAC in a multi-tenant boot is refused before this
    // layer is ever reached.
    // v1.3: HMAC wins when it is allowed and a forge secret matches; the
    // signed repo becomes the tenant. Legacy single-secret HMAC stays
    // single-tenant. Bearer is consulted only when HMAC did not authorize.
    let hmac_identity = matches!(policy.mode, AuthMode::Hmac | AuthMode::Merge)
        .then(|| hmac::verify_tenant(&policy, request.headers(), &state.replay))
        .flatten();
    let legacy_hmac = hmac_identity.is_none()
        && matches!(policy.mode, AuthMode::Hmac | AuthMode::Merge)
        && hmac::verify(&policy, request.headers(), &state.replay);
    let namespace = if let Some((forge, tenant)) = hmac_identity {
        Some(Namespace(format!("{forge}|{tenant}")))
    } else if legacy_hmac {
        Some(Namespace::legacy())
    } else {
        match policy.mode {
            AuthMode::Hmac => None,
            AuthMode::Bearer | AuthMode::Merge => {
                bearer::verify(
                    &policy,
                    &state.tokens,
                    runtime.as_deref(),
                    oidc.as_ref(),
                    request.headers(),
                )
                .await
            }
        }
    };
    match namespace {
        Some(namespace) => {
            // The admin may map this identity into a shared namespace
            // (docs/shared-cache.md §7); handlers only see the resolved one.
            let namespace = state.resolve_namespace(namespace);
            request.extensions_mut().insert(namespace);
            next.run(request).await
        }
        None => ApiError::Unauthorized(String::from("authentication required")).into_response(),
    }
}

/// Extract the token from an `Authorization: Bearer <token>` header.
/// The scheme is case-insensitive; empty tokens are rejected.
pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() { None } else { Some(token) }
}

/// Constant-time byte comparison (no early exit on the first mismatch).
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Current Unix time in seconds.
pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs() as i64
}

/// The auth module is exercised end-to-end by `tests/auth.rs`; keep the
/// policy snapshot honest here with a tiny unit check.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_matches_and_mismatches() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn bearer_token_parses_case_insensitively() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer abc-123".parse().unwrap(),
        );
        assert_eq!(bearer_token(&headers), Some("abc-123"));
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "bearer abc-123".parse().unwrap(),
        );
        assert_eq!(bearer_token(&headers), Some("abc-123"));
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer   ".parse().unwrap(),
        );
        assert_eq!(bearer_token(&headers), None);
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Basic abc".parse().unwrap(),
        );
        assert_eq!(bearer_token(&headers), None);
    }
}
