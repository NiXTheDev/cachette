# Changelog

All notable changes to cachette are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow semantic versioning with the major digit reserved for truly breaking silently-incompatible changes. Design contracts live in `docs/`. Dates are the release commits' dates (Hangar publish timestamps can differ by a day). Planned work lives in the `[Unreleased]` section at the top.

## [Unreleased]

## [1.4.0] - 2026-12-15

*Squash it, stash it, ship it to Madagascar!*

Selected from `docs/` and the review notes:

- **Tenant-scoped payload layout.** `cachette state layout --confirm migrate-layout` moves blobs and staged parts into `<root>/tenants/<hash>-<label>/`, keeping chunks global for cross-tenant dedup. It writes a compressed, BLAKE3-verified snapshot of the old tree, verifies each copy, then flips the `meta.payload_layout` marker; a missing `tenants/` directory under that marker refuses boot.
- **Credential hardening.** Dynamic bearer tokens move out of URLs into a JSON body or `X-Cachette-Token` header (the query form is deprecated); the store keeps BLAKE3 digests, expiry, scope, tenant and `last_used_at`, migrating old plaintext rows on open. `token list` shows masked digests and `token revoke --all` clears them. HMAC adds a bounded, in-memory replay guard and `auth.hmac_leeway_seconds` for configurable clock skew. Auth secrets already support `_file` paths; hot JWT rotation is still planned.
- **Read-only `doctor`.** It probes payload roots and the control directory without writing, reports an identity that has not been generated yet instead of creating one, and opens the SQLite index read-only.
- **Duration config.** Every time-based key accepts a bare integer (seconds) or a string with a unit (`1m`, `10h`, `3d`, `1w`, `2y`); the canonical names drop the `_seconds` suffix, with the old spellings kept as aliases.
- **Peer trust (planned, not in 1.4).** Persistent TOFU pins under `server.data_path`, `cluster trust list|forget`, `cluster.tofu = false`, zero-peer readiness and cache-URI gossip are recorded as decisions in `temp/v14-candidates.md`; the current build keeps in-memory pins and requires one healthy peer in cluster mode.
- **Performance.** `find` now runs exact/prefix matching in indexed SQL (`namespace, key, version, created_at`) instead of loading the whole entry index; other backends keep the in-memory oracle. Reservations use a sliding lease on every accepted chunk, capped by `cache.reservation_max_lifetime`, and a re-reserve resumes the same cache id with its staged chunks. Remote backends retry idempotent requests with bounded backoff and open a per-endpoint circuit after five consecutive failures (30 s cooldown, one probe to close), so a dead store is short-circuited instead of consuming the full retry budget each time. `bytes_in`/`bytes_out` count the bytes actually streamed through request and response bodies instead of relying on declared sizes. Remote HTTP connections are kept alive and reused per endpoint (bounded idle pool, 60 s idle cap); only fully framed responses are pooled. `[server] max_concurrent_upload_bytes` caps the bytes buffered at once across relayed v1 PATCH and peer uploads; over-budget requests wait five seconds and then get `503` + `Retry-After` instead of pinning unbounded memory.
- **Observability.** `--json` now works for `doctor`/`verify`/`gc` alongside `cache list --json`; `doctor` reports named checks with `ok`/`info`/`warn`/`fail` status, and `cache`/`verify`/`gc` accept `-n`/`--namespace` to scope maintenance to one tenant (the filter appears in JSON output). Opt-in `cache.verify_digest_on_read` hashes full downloads against the recorded digest and returns 500 on corruption. `/metrics` adds a request-duration histogram, 401/403 auth-failure counters, a 5xx backend-error counter, `build_info` and per-instance used bytes. Per-namespace `[storage.retention]` rules (`max_age`, `max_entries`, `min_hits`) now reclaim stale rows in the periodic sweep; `cache retention` previews the same candidates. Opt-in per-instance `compression` (`zstd`/`gzip`) stores whole blobs packed and inflates once into a plaintext cache so ranged reads and digest verification still see the original bytes; remote backends and CDC chunked entries are excluded. `cache export <dir>` and `cache import <dir> [--warm-up]` move caches through a BLAKE3-verified manifest of plaintext payloads, restoring LRU metadata on import. Tooling adds fault-injection coverage for the remote HTTP client (closed connections, 5xx, truncated bodies), dependency-free deterministic fuzz tests for the hand-written parsers, `scripts/container-smoke.sh` to boot the image and check `/health`, `/readyz` and `/metrics`, a generated README config table (`cachette config table`) gated against the schema, and a pure-Rust v1 round-trip test that proves the byte-identical contract without Node or Go toolchains. `cache list` pages large indexes with `--limit`/`--offset`. Peer heartbeats use a negotiated `binary-v1` frame (`x-cachette-peer-transport`) with JSON fallback, so mixed-version peers keep exchanging health. `POST /_internal/urls/revoke` surgically revokes one capability URL by its `(path, id, exp)` triple without rotating the secret; revocation is bounded and process-local, with URL expiry as the backstop. `[server] trusted_proxies` allowlists proxy IPs/CIDRs whose `X-Real-IP`/`X-Forwarded-For` headers resolve the real client IP, and `[server] rate_limit_mode = off|proxy|cachette` chooses who enforces the per-IP budget (`rate_limit_per_minute`, 429 + `Retry-After` in cachette mode). Off-by-default `[server] strict_twirp` serves only the Twirp v2 API (plus health/metrics) with exact JSON content-type enforcement and `bad_route` envelopes for other paths. Security review follow-ups: capability revocation is admin-gated and namespace-scoped (never resurrecting entries on a full store), forwarded IPs are read right-to-left behind an allowlisted proxy, the rate-limit and circuit-breaker maps never clear active state, and migrated hit counters no longer overflow on first read. Still planned: structured admin audit events.
- **Features.** Compression, retention and import/export landed above (in the observability bullet); PROXY protocol and a visualization sidecar were evaluated and not selected. No further feature work is planned for this release.
- **Tooling.** Container smoke test, remote fault-injection tests, parser fuzz tests, the pure-Rust v1 round trip, the generated README config table and a version-drift CI gate (Cargo.toml/README/Dockerfile) are in.

On the bench (no design committed yet): a multi-arch digest-stitch publisher for the day arm64-in-QEMU compile cost outweighs an atomic `buildx --push`, and distro packages (apt/.deb plus AUR) from the release binary matrix. Replication, topology-aware placement and OTLP export are explicitly deferred until a deployment need justifies them.

## [1.3.0] - 2026-11-23

*Stick it to the ceiling for all I care! It's storage-a-nanza baby!*

**Release name: Storage-a-nanza**

v1.3 turns one cache into a storage plane. Several named instances sit behind one control database, namespaces route to them, and the backends advertise what they can do instead of pretending every store is a local disk.

### Added

- **Multiple storage instances.** `[[storage.instances]]` declares named `fs` roots, network mounts or remote stores. `[storage.routes]` maps resolved namespaces by exact match, longest glob, `"*"` and then `default`; routes and `[[quota]]` rules reload on SIGHUP while the instance set is boot-only. One server owns one SQLite control database at `server.data_path`.
- **Storage backends with capabilities.** `fs` (including OS-mounted SMB/NFS/WebDAV) supports CDC and ranged reads. Native S3, Azure Blob, direct WebDAV, FTP, SFTP and copyparty up2k backends store whole blobs with a sparse local read-through cache; `StorageBackend::capabilities()` drives validation, so CDC is refused for stores that cannot hold chunk manifests. S3 and Azure sign requests in-process with credentials from the usual AWS/Azure environment variables. copyparty hashes with up2k's SHA-512 chunk scheme and uploads only the chunks the server is missing, benefiting from its hardlink dedup. FTP uses passive mode with `REST` for ranges; SFTP prefers the native russh client with a readable OpenSSH key and falls back to the system `sftp` client, and can pin the server host key with `known_hosts_file`.
- **Per-forge authentication.** `[auth.forge.<label>]` carries HMAC, runtime-token and OIDC settings together. A signed runner-repo header yields that forge and repository as the tenant, so `auth.mode = "merge"` is valid next to the OIDC and runtime planes; HMAC wins when both HMAC headers and a Bearer token are present. Auth secrets can live in files (`auth.secret_file`, `auth.jwt_secret_file`, per-forge `hmac_secret_file`); each pair is exclusive and setting both is a hard error. Legacy tables keep working with a boot-time deprecation warning.
- **Offline migration tooling.** `doctor --migrate` and `doctor --migrate-config [--write]` plan or write a v1.3 config and move state with verified BLAKE3-manifest snapshots. `state restore/retag/delete-source` are separate explicit commands with NOTICE/CAUTION/DANGER/IRREVERSIBLE tiers and typed confirmations. The payload-layout conversion is hidden from help until 1.4.
- **Cluster protocol 3.** Quota rules and per-namespace usage ride on heartbeats; local rules win, otherwise a plurality vote per target supplies the fallback (at least two agreeing peers), abstentions are ignored and stale reports are discarded. An instance-scoped rule with consensus becomes a soft cluster budget: summed usage from all peers (including this node), a freshness window and growth margin clamp the tenant window and can refuse owner-side reserves. v2 peers get `426 Upgrade Required`.
- **Generated configuration example.** `cachette config example` and the checked-in example come from one declarative schema and renderer, so every knob and default is present. Secrets are masked in `--print-config`.
- **Rich cluster status.** `cachette cluster status` renders boxed peer and per-instance tables with themes (`--theme`) and multi-column sort (`--sort`). The layout adapts to terminal width with short forms for fingerprints, node names, types, sizes and usage bars, using display-column widths. Table style in `cachette cluster status` was inspired by [muesli/duf](https://github.com/muesli/duf) (MIT).
- **Informational idle report.** `scripts/idle-report.ps1` samples minimal and all-features configurations over a longer window; the idle tests always pass and print CPU/RSS statistics rather than gating CI.

### Changed

- **State moved under `server.data_path`.** A `.db` final component is the database file verbatim; otherwise the database is `<dir>/cachette.db`. The control database, token store, identity and lock no longer live in a payload root.
- **Release metadata.** Release bodies are generated from this changelog and a shared template at publish time; CI uses current buildx/actions pins and cross-builds the arm64 Windows legs on amd64 hosts. The README and configuration reference now match the generated v1.3 schema, and the compose sample mounts the default config writable so migrations can write beside it.

### Upgrading

A legacy config still boots with one `default` instance, the old payload path, the old state path and the legacy namespace. Use `cachette doctor --migrate-config` to review the generated v1.3 config, then `doctor --migrate` for the state move; both are offline and explicitly confirmed. Payload-layout conversion stays a follow-up: the hashed `blobs/parts/chunks` layout is unchanged in v1.3 and `state layout` is hidden until 1.4. Each secret can be set inline or via its `_file` path, never both. See `docs/multi-storage.md` for instances, routes and backends, `docs/cluster.md` for the soft budget, and `docs/hmac-tenancy.md` for per-forge credentials.

## [1.2.0] - 2026-11-21

*One cache, many forges: credentials choose namespaces, quotas bound them, and peers without protocol v2 get 426.*

v1.2 makes the namespace the unit of identity. One cachette, one cluster, many forges - and the tenant comes from the CREDENTIAL, never from the request. The v1 key scope is client-controlled, and the HMAC payload's `<repo>><run>` is client-asserted, so neither can carry an identity the server can trust. Now they do not have to.

### Added

- **Namespaced storage.** Schema v3 adds a `namespace` to each row; the same key in two namespaces is two isolated entries with two payloads, and the legacy namespace keeps the v1.1 id derivation verbatim so existing rows and blob files stay reachable. A verified migration backfills pre-v1.2 rows; a newer index is refused at boot.
- **Per-request namespace resolution.** Credentials resolve to a namespace in the auth gate and every client-facing handler addresses storage through a `scoped()` view. Admin mappings in `[storage.namespaces]` can fold identities into a shared namespace. Capability URLs MAC-bind the resolved namespace (a stripped or swapped `ns` is a mismatch; pre-namespace URLs stay valid).
- **Per-namespace quotas.** `[storage.quotas]` sets a `default` plus exact or tenant-side wildcard rules, most-specific wins. An over-quota namespace is evicted first (worst excess first, LRU within it), before the global `min_free` floor reclaims anything; `eviction = "none"` leaves quotas advisory. v1 `cacheSize` reports the tenant's quota window narrowed by the global budget, and a periodic sweep enforces quotas continuously.
- **Forge runtime tokens (Plane B).** `[auth.runtime."<forge>"]` verifies HS256 tokens signed by a forge's general token secret (read from a file at boot, empty/unreadable is fatal), with a configurable tenant claim, scope allow-list and claim pins. Runtime tokens are tried before OIDC, so an HS256 token never reaches the RS256 verifier.
- **Namespace-aware cluster wire.** Every key-bearing peer request carries the resolved namespace and `x-cachette-peer-protocol: 2`. A missing or different version is refused with `426 Upgrade Required` (hello and heartbeat included), so a mixed cluster drains to "no healthy peer" instead of merging tenants' rows. Multi-tenant + cluster is now supported.
- **CDC completion (B-3).** The zero-ref purge consults the referring entry's layout and namespaces (a complete `chunked` manifest is a referrer even if `refs` drifted; referrers from any namespace count). Crash bounds for whole-to-chunked conversion converge under boot + sweep with `used_bytes` on the at-rest invariant.

### Changed

- **OIDC is per issuer.** `[auth.oidc."<issuer>"]` carries its own audiences, tenant claim, claim pins, trust roots and clock skew; the v1.1 flat table is rejected with a precise error naming the new form. `nbf` is optional as RFC 7519 requires; a present but non-numeric `nbf` is still a structural failure.
- **Boot guard.** A tenant-yielding plane (OIDC or runtime) requires `auth.mode = "bearer"`; HMAC stays single-tenant and is refused in a multi-tenant boot. Cluster mode is allowed with the namespace-bearing wire.
- **Build and CI.** Rust 1.100 and Zig 0.17.1; every external `uses:` still resolves to hangar mirrors. The rustup mirror ladder now probes the pinned channel manifest instead of `stable`, so a mirror that lacks 1.100 cannot win the race and 404 the toolchain install.

### Upgrading

with no tenant-yielding plane configured, every credential still resolves to the legacy namespace and single-tenant deployments are byte-identical. Existing OIDC configs must move to the per-issuer block shape (the boot error names the new form), and a tenant-yielding plane requires `auth.mode = "bearer"` - HMAC stays single-tenant and is refused in a multi-tenant boot rather than degraded. See `docs/shared-cache.md` for the tenancy model and migration notes.

## [1.1.0] - 2026-11-15

### Added

- **OIDC bearer auth.** RS256-only verification against your IdP's JWKS, kid routing, a cache that survives rotation via prefetch + lazy singleflight, and fail-closed gates. Enabled through the flat `[auth.oidc]` table (`issuers`, `audiences`, `jwks_urls`, `require`).
- **Self-minted HS256 bearer JWTs** verified by signature in the v1 gate, in addition to static and dynamically registered tokens (`cachette token mint`).
- **Content-defined chunking (CDC).** The `gear-fastcdc-v1` splitter, `[storage.cdc]` chunk storage alongside the whole-blob layout, refs-counted accounting, a GC sweeper, a paced whole-to-chunked backfill walker, and a layout-aware read path — all opt-in.
- **Versioned schema migrations.** The index records a schema version, applies verified migrations at boot, and refuses an index newer than the binary.
- **Eight-target release matrix** with pinned cross toolchains and a registry-published multi-arch image; all external actions mirrored.

## [1.0.0] - 2026-10-25

Initial release (`cc76396`).

### Added

- One static binary serving the legacy v1 `artifactcache` REST API and the v2 Twirp `CacheService` API (plus the Azure block-blob upload emulation) on a runner-facing port, with a dedicated mTLS peer port for clustering.
- Filesystem storage with a SQLite index, chunked resumable v1 uploads, reservation TTL reaping, and capacity-based eviction (`lru`, `oldest`, `none`, with fraction/percent/bytesize `min_free`).
- Signed capability URLs (`?id&exp&mac`) for downloads and v2 block uploads.
- HMAC and static/dynamic bearer authentication, admin token register/revoke, and hot config reload on `SIGHUP`.
- Peer-to-peer clustering: static seeds, mDNS discovery, fingerprint pinning with TOFU, capacity-aware placement, heartbeats, graceful drain, and owner-side relayed uploads.
- Self-signed Ed25519 node identity that survives restarts and storage wipes, plus `cachette doctor`, `gc`, `verify`, `cache`, and `identity` CLI commands.
- TLS recipes and a Docker image; CI dogfoods a live cachette for its `docker buildx` layer cache.

[1.3.0]: https://hangar.nixthedev.ru/NiXTheDev/cachette/pulls/18 [1.2.0]: https://hangar.nixthedev.ru/NiXTheDev/cachette/pulls/13 [1.1.0]: https://hangar.nixthedev.ru/NiXTheDev/cachette/releases/tag/v1.1.0 [1.0.0]: https://hangar.nixthedev.ru/NiXTheDev/cachette/releases/tag/v1.0.0
