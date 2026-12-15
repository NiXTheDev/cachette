//! Pure-Rust v1 client round-trip (v1.4).
//!
//! Drives the real router over a loopback TCP listener with a hand-rolled
//! HTTP/1.1 client — no Node, npm or Go toolchain. Proves the same
//! reserve → PATCH → commit → find → download contract the toolkit and
//! go-actions-cache fixtures exercise, including a byte-identical payload.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode};
use cachette::auth::AuthPolicy;
use cachette::config::AuthMode;
use cachette::routes;
use cachette::state::AppState;
use cachette::storage::MemoryStorage;

const SECRET: &str = "pure-rust-secret-0123456789";
const TOKEN: &str = "pure-rust-token";

fn state() -> AppState {
    let mut state = AppState::new();
    state.storage = Some(Arc::new(MemoryStorage::new()));
    state.set_auth(AuthPolicy {
        forge_hmac_secrets: Vec::new(),
        mode: AuthMode::Bearer,
        secret: Some(SECRET.to_owned()),
        hmac_max_age_seconds: 600,
        hmac_leeway_seconds: 5,
        static_tokens: vec![TOKEN.to_owned()],
        cluster_enabled: false,
    });
    state
}

struct Client {
    base: String,
}

impl Client {
    async fn call(
        &self,
        method: &str,
        target: &str,
        bearer: bool,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let url = if target.starts_with("http://") || target.starts_with("https://") {
            target.to_owned()
        } else {
            format!("{}{}", self.base, target)
        };
        let parsed = url::Url::parse(&url).expect("absolute request URL");
        let host = parsed.host_str().expect("host");
        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut stream = tokio::net::TcpStream::connect((host, port))
            .await
            .expect("connect to test server");
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut target = parsed.path().to_owned();
        if let Some(query) = parsed.query() {
            target.push('?');
            target.push_str(query);
        }
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n",
            method, target, host, port
        );
        if bearer {
            head.push_str(&format!("Authorization: Bearer {TOKEN}\r\n"));
        }
        for (name, value) in extra {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        stream.write_all(head.as_bytes()).await.expect("write head");
        stream.write_all(body).await.expect("write body");

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read response");
        let split = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("head separator");
        let head_text = String::from_utf8_lossy(&raw[..split]);
        let mut lines = head_text.lines();
        let status_line = lines.next().expect("status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("numeric status");
        let mut headers = HeaderMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(
                    axum::http::HeaderName::from_bytes(name.trim().as_bytes())
                        .expect("header name"),
                    axum::http::HeaderValue::from_str(value.trim()).expect("header value"),
                );
            }
        }
        (
            StatusCode::from_u16(status).expect("valid status"),
            headers,
            raw[split + 4..].to_vec(),
        )
    }
}

/// Spawn the router on an ephemeral loopback port and return its base URL.
async fn spawn() -> Client {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let mut app_state = state();
    app_state.external_url = Some(format!("http://{addr}"));
    app_state.storage = Some(Arc::new(MemoryStorage::new()));
    let app = routes::router(app_state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    Client {
        base: format!("http://{addr}"),
    }
}

async fn save(client: &Client, key: &str, payload: &[u8]) -> u64 {
    let (status, _, body) = client
        .call(
            "POST",
            "/_apis/artifactcache/caches",
            true,
            &[("content-type", "application/json")],
            format!("{{\"key\":\"{key}\",\"version\":\"v1\"}}").as_bytes(),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "reserve: {}",
        String::from_utf8_lossy(&body)
    );
    let value: serde_json::Value = serde_json::from_slice(&body).expect("reserve JSON");
    let cache_id = value["cacheId"].as_u64().expect("numeric cacheId");

    let end = payload.len() - 1;
    let (status, _, body) = client
        .call(
            "PATCH",
            &format!("/_apis/artifactcache/caches/{cache_id}"),
            true,
            &[("content-range", &format!("bytes 0-{end}/*"))],
            payload,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "patch: {}",
        String::from_utf8_lossy(&body)
    );

    let (status, _, body) = client
        .call(
            "POST",
            &format!("/_apis/artifactcache/caches/{cache_id}"),
            true,
            &[("content-type", "application/json")],
            format!("{{\"size\":{}}}", payload.len()).as_bytes(),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "commit: {}",
        String::from_utf8_lossy(&body)
    );
    cache_id
}

async fn find(client: &Client, key: &str) -> Option<String> {
    let (status, _, body) = client
        .call(
            "GET",
            &format!("/_apis/artifactcache/cache?keys={key}&version=v1"),
            true,
            &[],
            &[],
        )
        .await;
    assert!(
        status == StatusCode::OK || status == StatusCode::NO_CONTENT,
        "find status {status}"
    );
    if status == StatusCode::NO_CONTENT {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&body).expect("find JSON");
    Some(
        value["archiveLocation"]
            .as_str()
            .expect("absolute URL")
            .to_owned(),
    )
}

#[tokio::test]
async fn pure_rust_v1_round_trip_is_byte_identical() {
    let client = spawn().await;
    let key = "pure-rust-key";
    assert_eq!(find(&client, key).await, None, "clean miss before save");

    let payload = b"pure rust client payload".repeat(1024);
    save(&client, key, &payload).await;

    let location = find(&client, key).await.expect("find hit after commit");
    assert!(
        location.starts_with("http://"),
        "absolute archiveLocation: {location}"
    );
    let (status, _, downloaded) = client.call("GET", &location, false, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(downloaded, payload, "downloaded bytes match uploaded bytes");
}

#[tokio::test]
async fn pure_rust_reserve_is_idempotent_for_an_open_reservation() {
    let client = spawn().await;
    async fn reserve(client: &Client, key: &str) -> u64 {
        let (status, _, body) = client
            .call(
                "POST",
                "/_apis/artifactcache/caches",
                true,
                &[("content-type", "application/json")],
                format!("{{\"key\":\"{key}\",\"version\":\"v1\"}}").as_bytes(),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let value: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        value["cacheId"].as_u64().expect("cacheId")
    }
    let first = reserve(&client, "resume-key").await;
    let second = reserve(&client, "resume-key").await;
    assert_eq!(first, second, "a re-reserve keeps the same cache id");
}

#[tokio::test]
async fn pure_rust_headers_and_query_are_bound_into_the_signed_url() {
    let client = spawn().await;
    let key = "tamper-key";
    save(&client, key, b"payload").await;
    let location = find(&client, key).await.expect("hit");
    let mut parsed = url::Url::parse(&location).expect("url");
    let mut query: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    query.insert("id".to_owned(), "other-id".to_owned());
    parsed.set_query(Some(
        &query
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&"),
    ));
    let (status, _, _) = client.call("GET", parsed.as_str(), false, &[], &[]).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "tampered signed URL is refused"
    );
}
