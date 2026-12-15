//! Small HTTP/1.1 client shared by the remote blob backends.
//!
//! The project already pulls in `hyper` through axum, but a direct dependency
//! would need a registry fetch, so this is a deliberately narrow client over
//! `tokio::net` + `tokio-rustls`: a bounded per-endpoint connection pool with
//! bounded retries and a circuit breaker. Blob operations are a handful of
//! large requests per artifact; that trade is worth avoiding a new crate.

use std::collections::HashMap;
use std::io::{self, Seek, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpStream;
use url::Url;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig as RustlsClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Request body. `FileRange` streams from disk without buffering the payload.
/// Copy so an idempotent request can be replayed after a transient failure.
#[derive(Clone, Copy)]
pub enum Body<'a> {
    Empty,
    Bytes(&'a [u8]),
    FileRange {
        path: &'a Path,
        offset: u64,
        len: u64,
    },
}

/// Request headers as `(name, value)` pairs.
pub type Headers<'a> = Vec<(&'a str, String)>;

/// Whole-request budget (connect + TLS + headers + body). Large blob uploads
/// are streamed, so five minutes is generous without being unbounded.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Idempotent methods may be replayed after a transient failure. POST is not
/// (copyparty's handshake uses it), so it keeps the original one-shot path.
const MAX_ATTEMPTS: usize = 3;
const RETRY_BASE: std::time::Duration = std::time::Duration::from_millis(50);
const RETRY_CAP: std::time::Duration = std::time::Duration::from_secs(2);

fn retryable_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "PUT" | "DELETE")
}

fn retryable_status(status: u16) -> bool {
    status == 429 || (500..600).contains(&status)
}

fn retryable_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::UnexpectedEof
    )
}

fn backoff(attempt: usize) -> std::time::Duration {
    RETRY_BASE
        .saturating_mul(1u32 << attempt.min(5))
        .min(RETRY_CAP)
}

/// Parsed response head. `body` is a short prefix kept for error messages and
/// JSON replies; large bodies go straight to a [`BodyWriter`].
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// Case-insensitive header lookup.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Response body as UTF-8, replacing invalid sequences.
    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Whether the response succeeded.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Destination for a response body.
pub trait BodyWriter {
    /// Called once with the response head, before any body bytes arrive.
    fn set_head(&mut self, status: u16, headers: &[(String, String)]) -> io::Result<()> {
        let _ = (status, headers);
        Ok(())
    }

    /// Consume one decoded chunk of the body.
    fn write(&mut self, bytes: &[u8]) -> io::Result<()>;
}

impl BodyWriter for Vec<u8> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

/// Writes the body into a sparse local file at `offset`, skipping `skip`
/// leading bytes (a server that ignores `Range` returns the whole object).
pub struct FileWriter {
    file: std::fs::File,
    offset: u64,
    skip: u64,
    remaining: Option<u64>,
    written: u64,
}

impl FileWriter {
    /// Open (creating if needed) `path` for a body landing at `offset`.
    pub fn new(path: &Path, offset: u64, skip: u64, take: Option<u64>) -> io::Result<Self> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)?;
        file.seek(io::SeekFrom::Start(offset))?;
        Ok(Self {
            file,
            offset,
            skip,
            remaining: take,
            written: 0,
        })
    }

    /// Bytes actually written into the cache file. A server that returns a
    /// short body must be reported, not silently padded with sparse zeros.
    #[must_use]
    pub const fn written(&self) -> u64 {
        self.written
    }
}

impl BodyWriter for FileWriter {
    fn set_head(&mut self, status: u16, headers: &[(String, String)]) -> io::Result<()> {
        // A server that ignores `Range` answers 200 with the whole object;
        // skip the bytes before our window. A proper 206 is already sliced.
        if status == 200
            && !headers
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case("content-range"))
        {
            self.skip = self.offset;
        }
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut bytes = bytes;
        if self.skip > 0 {
            let skipped = self.skip.min(bytes.len() as u64) as usize;
            self.skip -= skipped as u64;
            bytes = &bytes[skipped..];
        }
        if let Some(remaining) = &mut self.remaining {
            let limited = (*remaining).min(bytes.len() as u64) as usize;
            bytes = &bytes[..limited];
            *remaining -= limited as u64;
        }
        self.file.write_all(bytes)?;
        self.written += bytes.len() as u64;
        Ok(())
    }
}

/// Wraps the caller's writer so retry logic can tell whether any body bytes
/// already landed. Once they have, replaying would duplicate bytes, so the
/// last error is returned as-is instead.
struct TrackedWriter<'a> {
    inner: &'a mut (dyn BodyWriter + Send),
    wrote: bool,
}

impl BodyWriter for TrackedWriter<'_> {
    fn set_head(&mut self, status: u16, headers: &[(String, String)]) -> io::Result<()> {
        self.inner.set_head(status, headers)
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.wrote = true;
        self.inner.write(bytes)
    }
}

/// Consecutive failures before an endpoint is opened.
const BREAKER_THRESHOLD: u32 = 5;
/// How long an open endpoint is skipped before one probe is allowed.
const BREAKER_COOLDOWN: Duration = Duration::from_secs(30);
/// Upper bound on remembered endpoints; stale closed states are dropped first.
const BREAKER_MAX_ENDPOINTS: usize = 1024;

#[derive(Clone, Copy, Debug, Default)]
struct BreakerState {
    failures: u32,
    open_until: Option<Instant>,
    /// True while the single post-cooldown probe is in flight.
    probing: bool,
}

/// Per-endpoint circuit breaker. A dead remote store is short-circuited with
/// an immediate error instead of spending the whole retry/timeout budget on
/// every subsequent request; one probe after the cooldown closes it on success.
#[derive(Debug)]
struct CircuitBreaker {
    states: RwLock<HashMap<String, BreakerState>>,
    cooldown: Duration,
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self {
            states: RwLock::new(HashMap::new()),
            cooldown: BREAKER_COOLDOWN,
        }
    }
}

impl CircuitBreaker {
    fn key(url: &str) -> Option<String> {
        let parsed = Url::parse(url).ok()?;
        let host = parsed.host_str()?;
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        Some(format!("{}://{}:{}", parsed.scheme(), host, port))
    }

    fn before(&self, key: &str) -> io::Result<()> {
        let mut states = self
            .states
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = states.get_mut(key)
            && let Some(until) = state.open_until
        {
            if Instant::now() < until {
                return Err(io::Error::other(format!(
                    "storage endpoint {key} is circuit-open; retry after {:?}",
                    until.saturating_duration_since(Instant::now())
                )));
            }
            // Half-open: allow exactly one probe through; concurrent callers
            // stay short-circuited until that probe reports its result.
            if state.probing {
                return Err(io::Error::other(format!(
                    "storage endpoint {key} has a probe in flight"
                )));
            }
            state.open_until = None;
            state.probing = true;
        }
        Ok(())
    }

    fn record(&self, key: &str, succeeded: bool) {
        let mut states = self
            .states
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if states.len() >= BREAKER_MAX_ENDPOINTS && !states.contains_key(key) {
            // Drop closed/healthy entries only; never un-break a dead store.
            let stale = states
                .iter()
                .find(|(_, state)| state.open_until.is_none() && !state.probing)
                .map(|(name, _)| name.clone());
            if let Some(stale) = stale {
                states.remove(&stale);
            } else {
                tracing::warn!(
                    key,
                    "breaker table saturated with open endpoints; result dropped"
                );
                return;
            }
        }
        let state = states.entry(key.to_owned()).or_default();
        state.probing = false;
        if succeeded {
            state.failures = 0;
            state.open_until = None;
        } else {
            state.failures = state.failures.saturating_add(1);
            if state.failures >= BREAKER_THRESHOLD {
                state.open_until = Some(Instant::now() + self.cooldown);
            }
        }
    }

    fn succeeded_result(result: &io::Result<Response>) -> bool {
        match result {
            Ok(response) => {
                !retryable_status(response.status)
                    && response.status != StatusCode::UNAUTHORIZED
                    && response.status != StatusCode::FORBIDDEN
            }
            Err(_) => false,
        }
    }
}

/// One live connection kept for reuse. Plain and TLS streams share the same
/// read/write trait object so the pool needs one type.
trait PoolStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> PoolStream for T {}
type PooledStream = Box<dyn PoolStream>;

/// Idle connections are kept this long at most before being dialed anew.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-endpoint idle cap; a deployment with many artifacts never keeps more
/// than this many sockets warm per remote store.
const POOL_MAX_IDLE: usize = 4;

#[derive(Default)]
struct ConnectionPool {
    // Mutex (not RwLock): a stream is Send but not Sync, and Mutex<T> is Sync
    // whenever T is Send. The pool is only held briefly on take/put.
    idle: Mutex<HashMap<String, Vec<(PooledStream, Instant)>>>,
}

impl ConnectionPool {
    fn take(&self, key: &str) -> Option<PooledStream> {
        let mut idle = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = idle.get_mut(key)?;
        while let Some((stream, since)) = entry.pop() {
            if since.elapsed() < POOL_IDLE_TIMEOUT {
                return Some(stream);
            }
        }
        None
    }

    fn put(&self, key: &str, stream: PooledStream) {
        let mut idle = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = idle.entry(key.to_owned()).or_default();
        entry.retain(|(_, since)| since.elapsed() < POOL_IDLE_TIMEOUT);
        if entry.len() < POOL_MAX_IDLE {
            entry.push((stream, Instant::now()));
        }
    }
}

/// TLS configuration for https endpoints. A CA bundle is required: the same
/// posture as OIDC's `jwks_ca_pem`, so an untuned install never trusts the
/// ambient system store by accident.
#[derive(Clone)]
pub struct HttpClient {
    tls: Option<Arc<RustlsClientConfig>>,
    breaker: Arc<CircuitBreaker>,
    pool: Arc<ConnectionPool>,
}

impl std::fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpClient")
            .field("tls", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

impl HttpClient {
    /// Build a client from an optional PEM CA bundle. Plain http endpoints
    /// work without it; https endpoints require one.
    pub fn new(ca_pem: Option<&Path>) -> io::Result<Self> {
        let Some(path) = ca_pem else {
            return Ok(Self {
                tls: None,
                breaker: Arc::new(CircuitBreaker::default()),
                pool: Arc::new(ConnectionPool::default()),
            });
        };
        let pem = std::fs::read_to_string(path)?;
        let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        let mut roots = RootCertStore::empty();
        for cert in certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err(io::Error::other(format!(
                "CA bundle {} has no certificates",
                path.display()
            )));
        }
        let config = RustlsClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: Some(Arc::new(config)),
            breaker: Arc::new(CircuitBreaker::default()),
            pool: Arc::new(ConnectionPool::default()),
        })
    }

    /// Send one request, collecting a bounded response body. For large
    /// downloads use [`Self::send_to`]. The endpoint circuit is checked before
    /// any network work and the final outcome updates it.
    pub async fn send(
        &self,
        method: &'static str,
        url: &str,
        headers: Headers<'_>,
        body: Body<'_>,
    ) -> io::Result<Response> {
        let key = CircuitBreaker::key(url);
        if let Some(key) = key.as_deref() {
            self.breaker.before(key)?;
        }
        let result = self.send_retry(method, url, headers, body).await;
        if let Some(key) = key.as_deref() {
            self.breaker
                .record(key, CircuitBreaker::succeeded_result(&result));
        }
        result
    }

    async fn send_retry(
        &self,
        method: &'static str,
        url: &str,
        headers: Headers<'_>,
        body: Body<'_>,
    ) -> io::Result<Response> {
        let replayable = retryable_method(method);
        for attempt in 0..MAX_ATTEMPTS {
            let mut out = Vec::new();
            let attempt_headers: Headers<'_> = headers
                .iter()
                .map(|(key, value)| (*key, value.clone()))
                .collect();
            let result = self
                .attempt(method, url, attempt_headers, body, &mut out)
                .await;
            let should_retry = replayable
                && attempt + 1 < MAX_ATTEMPTS
                && match &result {
                    Ok(response) => retryable_status(response.status),
                    Err(err) => retryable_error(err),
                };
            if !should_retry {
                return result;
            }
            tracing::debug!(attempt = attempt + 1, %method, %url, "retrying storage request");
            tokio::time::sleep(backoff(attempt)).await;
        }
        unreachable!("the loop returns on its final attempt")
    }

    /// Send one request, streaming the response into `writer`. Every phase —
    /// connect, TLS handshake, headers and body — shares one wall-clock
    /// budget, so a dead storage server cannot wedge a request handler.
    /// Idempotent methods get up to [`MAX_ATTEMPTS`] tries with exponential
    /// backoff. A retry is only allowed before any body bytes reached
    /// `writer`, so a partial stream can never be duplicated.
    pub async fn send_to(
        &self,
        method: &'static str,
        url: &str,
        headers: Headers<'_>,
        body: Body<'_>,
        writer: &mut (dyn BodyWriter + Send),
    ) -> io::Result<Response> {
        let key = CircuitBreaker::key(url);
        if let Some(key) = key.as_deref() {
            self.breaker.before(key)?;
        }
        let result = self.send_to_retry(method, url, headers, body, writer).await;
        if let Some(key) = key.as_deref() {
            self.breaker
                .record(key, CircuitBreaker::succeeded_result(&result));
        }
        result
    }

    async fn send_to_retry(
        &self,
        method: &'static str,
        url: &str,
        headers: Headers<'_>,
        body: Body<'_>,
        writer: &mut (dyn BodyWriter + Send),
    ) -> io::Result<Response> {
        let replayable = retryable_method(method);
        for attempt in 0..MAX_ATTEMPTS {
            let mut tracked = TrackedWriter {
                inner: writer,
                wrote: false,
            };
            let attempt_headers: Headers<'_> = headers
                .iter()
                .map(|(key, value)| (*key, value.clone()))
                .collect();
            let result = self
                .attempt(method, url, attempt_headers, body, &mut tracked)
                .await;
            let should_retry = replayable
                && !tracked.wrote
                && attempt + 1 < MAX_ATTEMPTS
                && match &result {
                    Ok(response) => retryable_status(response.status),
                    Err(err) => retryable_error(err),
                };
            if !should_retry {
                return result;
            }
            tracing::debug!(
                attempt = attempt + 1,
                %method,
                %url,
                "retrying idempotent storage request"
            );
            tokio::time::sleep(backoff(attempt)).await;
        }
        unreachable!("the loop returns on its final attempt")
    }

    /// One timed attempt. Every phase shares the whole-request budget.
    async fn attempt(
        &self,
        method: &'static str,
        url: &str,
        headers: Headers<'_>,
        body: Body<'_>,
        writer: &mut (dyn BodyWriter + Send),
    ) -> io::Result<Response> {
        tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.send_inner(method, url, headers, body, writer),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("storage HTTP request timed out after {:?}", REQUEST_TIMEOUT),
            )
        })?
    }

    async fn send_inner(
        &self,
        method: &'static str,
        url: &str,
        headers: Headers<'_>,
        body: Body<'_>,
        writer: &mut (dyn BodyWriter + Send),
    ) -> io::Result<Response> {
        let url = Url::parse(url)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        let scheme = url.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported URL scheme {scheme:?}; expected http or https"),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URL has no host"))?;
        let port = url
            .port_or_known_default()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let tls = if scheme == "https" {
            Some(self.tls.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "https storage endpoints require ca_pem",
                )
            })?)
        } else {
            None
        };
        let key = format!("{host}:{port}");
        let mut stream: PooledStream = if let Some(idle) = self.pool.take(&key) {
            idle
        } else {
            let tcp = TcpStream::connect((host, port)).await?;
            tcp.set_nodelay(true)?;
            if scheme == "https" {
                let tls = tls.expect("checked above");
                let name = ServerName::try_from(host.to_owned()).map_err(|err| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("bad TLS host: {err}"))
                })?;
                let tls = TlsConnector::from(tls).connect(name, tcp).await?;
                Box::new(tls) as PooledStream
            } else {
                Box::new(tcp) as PooledStream
            }
        };

        let mut target = url.path().to_owned();
        if let Some(query) = url.query() {
            target.push('?');
            target.push_str(query);
        }
        // Keep-alive by default: the response's framing tells us whether the
        // socket can go back into the idle pool.
        let mut head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\n",
            url.authority()
        );
        for (key, value) in &headers {
            validate_header(key, value)?;
            head.push_str(key);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        let content_length = match &body {
            Body::Empty => None,
            Body::Bytes(bytes) => Some(bytes.len() as u64),
            Body::FileRange { len, .. } => Some(*len),
        };
        if let Some(len) = content_length {
            head.push_str(&format!("Content-Length: {len}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await?;
        match &body {
            Body::Empty => {}
            Body::Bytes(bytes) => stream.write_all(bytes).await?,
            Body::FileRange { path, offset, len } => {
                let mut file = tokio::fs::File::open(path).await?;
                file.seek(std::io::SeekFrom::Start(*offset)).await?;
                let copied = tokio::io::copy(&mut file.take(*len), &mut stream).await?;
                if copied != *len {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("short body read from {}", path.display()),
                    ));
                }
            }
        }
        stream.flush().await?;

        let mut reader = BufReader::new(&mut stream);
        let (status, response_headers) = read_head(&mut reader).await?;
        writer.set_head(status, &response_headers)?;
        let mut short = Vec::new();
        read_body(&mut reader, &response_headers, writer, &mut short).await?;
        drop(reader);

        // Reuse only when the response was fully framed and the server did
        // not ask us to close. A framed response leaves the socket at a clean
        // message boundary; the read-to-end fallback cannot.
        let framed = response_headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            || response_headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("transfer-encoding")
                    && value.to_ascii_lowercase().contains("chunked")
            });
        let close = response_headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("connection") && value.to_ascii_lowercase().contains("close")
        });
        if framed && !close {
            self.pool.put(&key, stream);
        }
        Ok(Response {
            status,
            headers: response_headers,
            body: short,
        })
    }
}

fn validate_header(key: &str, value: &str) -> io::Result<()> {
    let clean = |bytes: &[u8]| bytes.iter().all(|byte| *byte >= 0x20 && *byte != 0x7f);
    if key.is_empty() || !clean(key.as_bytes()) || !clean(value.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "header contains a control character",
        ));
    }
    Ok(())
}

async fn read_head<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> io::Result<(u16, Vec<(String, String)>)> {
    // Read line by line on the BufReader: a bulk `read` could swallow body
    // bytes along with the head and they would be lost when the head is
    // parsed.
    let mut lines = Vec::new();
    loop {
        let mut line = Vec::new();
        let read = reader.read_until(b'\n', &mut line).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "server closed before response headers",
            ));
        }
        lines.push(line);
        if lines.iter().map(Vec::len).sum::<usize>() > 64 * 1024 {
            return Err(io::Error::other("response headers too large"));
        }
        if lines.last().is_some_and(|line| line.as_slice() == b"\r\n") {
            break;
        }
    }
    let mut parsed = lines.iter();
    let status_line = String::from_utf8_lossy(parsed.next().map(Vec::as_slice).unwrap_or_default());
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| io::Error::other("malformed HTTP status line"))?;
    let mut headers = Vec::new();
    for line in parsed {
        let line = String::from_utf8_lossy(line).trim().to_owned();
        if let Some((key, value)) = line.split_once(':') {
            headers.push((key.trim().to_owned(), value.trim().to_owned()));
        }
    }
    Ok((status, headers))
}

async fn read_body<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    headers: &[(String, String)],
    writer: &mut (dyn BodyWriter + Send),
    short: &mut Vec<u8>,
) -> io::Result<()> {
    let chunked = headers.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    let mut push = |bytes: &[u8]| -> io::Result<()> {
        if short.len() < 8192 {
            let take = (8192 - short.len()).min(bytes.len());
            short.extend_from_slice(&bytes[..take]);
        }
        writer.write(bytes)
    };
    if chunked {
        loop {
            let mut size_line = Vec::new();
            reader.read_until(b'\n', &mut size_line).await?;
            let line = String::from_utf8_lossy(&size_line);
            let hex = line.trim().split(';').next().unwrap_or_default().trim();
            let size = usize::from_str_radix(hex, 16)
                .map_err(|_| io::Error::other("malformed HTTP chunk size"))?;
            if size == 0 {
                // Drain every trailer field plus the terminating empty line;
                // leaving bytes behind would poison the next pooled request.
                loop {
                    let mut trailer = Vec::new();
                    if reader.read_until(b'\n', &mut trailer).await? == 0
                        || trailer.as_slice() == b"\r\n"
                        || trailer.as_slice() == b"\n"
                    {
                        break;
                    }
                }
                break;
            }
            let mut chunk = vec![0_u8; size];
            reader.read_exact(&mut chunk).await?;
            let mut crlf = [0_u8; 2];
            reader.read_exact(&mut crlf).await?;
            push(&chunk)?;
        }
        return Ok(());
    }
    if let Some(len) = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<u64>().ok())
    {
        let mut remaining = len;
        let mut buf = [0_u8; 64 * 1024];
        while remaining > 0 {
            let want = buf.len().min(remaining as usize);
            let read = reader.read(&mut buf[..want]).await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short HTTP response body",
                ));
            }
            push(&buf[..read])?;
            remaining -= read as u64;
        }
        return Ok(());
    }
    let mut limited = reader.take(64 * 1024 * 1024 + 1);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).await?;
    if buf.len() > 64 * 1024 * 1024 {
        return Err(io::Error::other("HTTP response body too large"));
    }
    push(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    /// One connection per reply, so each retry sees a fresh request.
    async fn mock(statuses: Vec<u16>) -> (String, tokio::task::JoinHandle<usize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let handle = tokio::spawn(async move {
            let mut seen = 0;
            for status in statuses {
                let (socket, _) = listener.accept().await.expect("accept");
                let mut stream = BufReader::new(socket);
                let mut line = String::new();
                loop {
                    line.clear();
                    if stream.read_line(&mut line).await.expect("head") == 0 {
                        break;
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                seen += 1;
                let reply = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                stream
                    .get_mut()
                    .write_all(reply.as_bytes())
                    .await
                    .expect("reply");
            }
            seen
        });
        (url, handle)
    }

    #[tokio::test]
    async fn idempotent_requests_retry_server_errors() {
        let (url, server) = mock(vec![503, 200]).await;
        let client = HttpClient::new(None).expect("client");
        let response = client
            .send("GET", &url, vec![], Body::Empty)
            .await
            .expect("send");
        assert_eq!(response.status, 200);
        assert_eq!(server.await.expect("server"), 2, "the 503 was retried once");
    }

    /// A peer that accepts TCP then closes without answering is a transient
    /// fault: the client must retry and succeed on the next connection.
    #[tokio::test]
    async fn retries_a_connection_closed_before_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("first accept");
            drop(socket); // fault: no response at all
            let (socket, _) = listener.accept().await.expect("second accept");
            let mut stream = BufReader::new(socket);
            let mut line = String::new();
            loop {
                line.clear();
                if stream.read_line(&mut line).await.expect("head") == 0 || line == "\r\n" {
                    break;
                }
            }
            let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            stream
                .get_mut()
                .write_all(reply.as_bytes())
                .await
                .expect("reply");
        });
        let client = HttpClient::new(None).expect("client");
        let response = client
            .send("GET", &url, vec![], Body::Empty)
            .await
            .expect("send survives the injected fault");
        assert_eq!(response.status, 200, "second attempt succeeded");
        server.await.expect("server");
    }

    /// Chunked responses with extra trailer fields must drain to the empty
    /// line before the socket goes back into the pool.
    #[tokio::test]
    async fn chunked_trailers_do_not_poison_the_pooled_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("one connection");
            let mut stream = BufReader::new(socket);
            for _ in 0..2 {
                let mut line = String::new();
                loop {
                    line.clear();
                    if stream.read_line(&mut line).await.expect("head") == 0 || line == "\r\n" {
                        break;
                    }
                }
                let reply = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n\
                             2\r\nok\r\n0\r\nX-End: yes\r\nX-More: trailers\r\n\r\n";
                stream
                    .get_mut()
                    .write_all(reply.as_bytes())
                    .await
                    .expect("reply");
            }
        });
        let client = HttpClient::new(None).expect("client");
        for _ in 0..2 {
            let response = client
                .send("GET", &url, vec![], Body::Empty)
                .await
                .expect("chunked response");
            assert_eq!(response.status, 200);
        }
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server finished")
            .expect("server task");
    }

    /// Two sequential requests must ride one TCP connection when the server
    /// keeps alive and frames its responses.
    #[tokio::test]
    async fn reuses_an_idle_connection_for_a_second_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("first connection");
            let mut stream = BufReader::new(socket);
            let mut seen = 0_u32;
            for _ in 0..2 {
                let mut line = String::new();
                loop {
                    line.clear();
                    if stream.read_line(&mut line).await.expect("head") == 0 || line == "\r\n" {
                        break;
                    }
                }
                seen += 1;
                let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                stream
                    .get_mut()
                    .write_all(reply.as_bytes())
                    .await
                    .expect("reply");
            }
            seen
        });
        let client = HttpClient::new(None).expect("client");
        assert_eq!(
            client
                .send("GET", &url, vec![], Body::Empty)
                .await
                .expect("first")
                .status,
            200
        );
        assert_eq!(
            client
                .send("GET", &url, vec![], Body::Empty)
                .await
                .expect("second")
                .status,
            200
        );
        let seen = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server finished")
            .expect("server task");
        assert_eq!(seen, 2, "both requests on one connection");
    }

    #[test]
    fn breaker_opens_after_consecutive_failures_and_closes_on_success() {
        let breaker = CircuitBreaker {
            cooldown: Duration::from_millis(10),
            ..Default::default()
        };
        for _ in 0..BREAKER_THRESHOLD {
            breaker.record("example:80", false);
        }
        assert!(
            breaker.before("example:80").is_err(),
            "open endpoint is short-circuited"
        );
        breaker.record("example:80", true);
        // A success after the probe closes it even before the cooldown ends.
        assert!(breaker.before("example:80").is_ok());
    }

    #[tokio::test]
    async fn an_open_endpoint_is_not_contacted_again() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            // MAX_ATTEMPTS attempts per call, BREAKER_THRESHOLD calls.
            for _ in 0..(MAX_ATTEMPTS * BREAKER_THRESHOLD as usize) {
                let (socket, _) = listener.accept().await.expect("accept");
                let mut stream = BufReader::new(socket);
                let mut line = String::new();
                loop {
                    line.clear();
                    if stream.read_line(&mut line).await.expect("head") == 0 || line == "\r\n" {
                        break;
                    }
                }
                let reply =
                    "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                stream
                    .get_mut()
                    .write_all(reply.as_bytes())
                    .await
                    .expect("reply");
            }
        });
        let client = HttpClient::new(None).expect("client");
        for _ in 0..BREAKER_THRESHOLD {
            let result = client.send("GET", &url, vec![], Body::Empty).await;
            assert!(result.is_ok_and(|response| response.status == 503));
        }
        let blocked = client.send("GET", &url, vec![], Body::Empty).await;
        let err = blocked.expect_err("circuit is open");
        assert!(
            err.to_string().contains("circuit-open"),
            "short-circuit, not a network call: {err}"
        );
        server
            .await
            .expect("server handled exactly the attempted calls");
    }

    /// A body that ends early is a corrupt response, not a transport retry
    /// candidate; streaming must surface the error rather than replay.
    #[tokio::test]
    async fn truncated_streamed_body_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut stream = BufReader::new(socket);
            let mut line = String::new();
            loop {
                line.clear();
                if stream.read_line(&mut line).await.expect("head") == 0 || line == "\r\n" {
                    break;
                }
            }
            let reply = "HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\nshort";
            stream
                .get_mut()
                .write_all(reply.as_bytes())
                .await
                .expect("reply");
        });
        let client = HttpClient::new(None).expect("client");
        let mut out = Vec::new();
        let result = client
            .send_to("GET", &url, vec![], Body::Empty, &mut out)
            .await;
        assert!(result.is_err(), "truncated body must fail: {result:?}");
        server.await.expect("server");
    }

    #[tokio::test]
    async fn post_and_client_errors_are_not_retried() {
        let (url, server) = mock(vec![503]).await;
        let client = HttpClient::new(None).expect("client");
        let response = client
            .send("POST", &url, vec![], Body::Empty)
            .await
            .expect("send");
        assert_eq!(response.status, 503);
        assert_eq!(server.await.expect("server"), 1, "POST is not idempotent");

        let (url, server) = mock(vec![404]).await;
        let response = client
            .send("GET", &url, vec![], Body::Empty)
            .await
            .expect("send");
        assert_eq!(response.status, 404);
        assert_eq!(server.await.expect("server"), 1, "404 is not transient");
    }

    #[tokio::test]
    async fn streaming_does_not_replay_after_a_body_has_landed() {
        let (url, server) = mock(vec![503]).await;
        let client = HttpClient::new(None).expect("client");
        let mut out = Vec::new();
        let response = client
            .send_to("GET", &url, vec![], Body::Empty, &mut out)
            .await
            .expect("send_to");
        assert_eq!(response.status, 503);
        assert_eq!(
            server.await.expect("server"),
            1,
            "a partial stream is never replayed"
        );
    }
}
