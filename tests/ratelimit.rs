//! Request rate limiting and trusted-proxy client-IP resolution (v1.4).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use cachette::config::RateLimitMode;
use cachette::ratelimit::RateLimiter;
use cachette::routes;
use cachette::state::AppState;
use cachette::tls::PeerCert;
use tower::ServiceExt;

fn state(mode: RateLimitMode, per_minute: u32, trusted_proxies: &[&str]) -> AppState {
    let mut state = AppState::new();
    state.trusted_proxies = Arc::new(
        cachette::proxy::ProxyAllowlist::parse_all(
            &trusted_proxies
                .iter()
                .map(|s| String::from(*s))
                .collect::<Vec<_>>(),
        )
        .expect("proxy allowlist"),
    );
    if let Ok(mut slot) = state.rate_limit.write() {
        *slot = Arc::new(RateLimiter::new(mode, per_minute));
    }
    state
}

fn request(ip: &str, forwarded: Option<&str>, real: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri("/health");
    if let Some(value) = forwarded {
        builder = builder.header("x-forwarded-for", value);
    }
    if let Some(value) = real {
        builder = builder.header("x-real-ip", value);
    }
    let mut request = builder.body(Body::empty()).expect("request");
    let remote: SocketAddr = format!("{ip}:12345").parse().expect("socket addr");
    request.extensions_mut().insert(ConnectInfo(PeerCert {
        remote,
        fingerprint: None,
    }));
    request
}

async fn status(app: &axum::Router, req: Request<Body>) -> (StatusCode, Option<String>) {
    let response = app.clone().oneshot(req).await.expect("router responds");
    let retry = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    (response.status(), retry)
}

#[tokio::test]
async fn cachette_mode_limits_per_socket_ip() {
    let app = routes::router(state(RateLimitMode::Cachette, 2, &[]));
    assert_eq!(
        status(&app, request("10.0.0.1", None, None)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, request("10.0.0.1", None, None)).await.0,
        StatusCode::OK
    );
    let (code, retry) = status(&app, request("10.0.0.1", None, None)).await;
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
    assert!(retry.is_some(), "429 carries Retry-After");
    assert_eq!(
        status(&app, request("10.0.0.2", None, None)).await.0,
        StatusCode::OK,
        "other IPs have their own budget"
    );
}

#[tokio::test]
async fn proxy_mode_never_limits() {
    let app = routes::router(state(RateLimitMode::Proxy, 1, &["10.0.0.1"]));
    for _ in 0..5 {
        assert_eq!(
            status(&app, request("10.0.0.1", None, None)).await.0,
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn trusted_proxy_uses_forwarded_headers() {
    let app = routes::router(state(RateLimitMode::Cachette, 1, &["10.0.0.1"]));
    assert_eq!(
        status(
            &app,
            request("10.0.0.1", Some("203.0.113.7, 10.0.0.1"), None)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        status(
            &app,
            request("10.0.0.1", Some("198.51.100.9, 10.0.0.1"), None)
        )
        .await
        .0,
        StatusCode::TOO_MANY_REQUESTS,
        "same rightmost (proxy-appended) IP shares the budget"
    );
    assert_eq!(
        status(&app, request("10.0.0.1", None, Some("198.51.100.9")))
            .await
            .0,
        StatusCode::OK,
        "X-Real-IP is the fallback when no XFF is present"
    );
}

#[tokio::test]
async fn a_non_allowlisted_proxy_cannot_set_the_client_ip() {
    // Only 10.0.0.1 is trusted; this request arrives from 10.0.0.2, so its
    // XFF header must be ignored and both requests share the 10.0.0.2 budget.
    let app = routes::router(state(RateLimitMode::Cachette, 1, &["10.0.0.1"]));
    assert_eq!(
        status(&app, request("10.0.0.2", Some("203.0.113.7"), None))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, request("10.0.0.2", Some("198.51.100.9"), None))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn an_append_spoofed_xff_cannot_choose_the_bucket() {
    // nginx's $proxy_add_x_forwarded_for appends the observed peer to a
    // client-controlled prefix; the rightmost element is the trustworthy one.
    let app = routes::router(state(RateLimitMode::Cachette, 1, &["10.0.0.1"]));
    assert_eq!(
        status(
            &app,
            request("10.0.0.1", Some("203.0.113.7, 198.51.100.9"), None)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        status(
            &app,
            request("10.0.0.1", Some("192.0.2.99, 198.51.100.9"), None)
        )
        .await
        .0,
        StatusCode::TOO_MANY_REQUESTS,
        "changing only the leftmost spoofed value stayed in the same bucket"
    );
}

#[tokio::test]
async fn untrusted_forwarded_headers_are_ignored() {
    let app = routes::router(state(RateLimitMode::Cachette, 1, &[]));
    assert_eq!(
        status(&app, request("10.0.0.1", Some("203.0.113.7"), None))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, request("10.0.0.1", Some("198.51.100.9"), None))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS,
        "headers cannot escape the socket-IP budget when untrusted"
    );
}
