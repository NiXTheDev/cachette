# cachette

A small, self-contained GitHub Actions **cache server**: one static binary that serves both the legacy `artifactcache` v1 REST API (what Forgejo `act_runner` speaks) and the v2 Twirp `CacheService` API (what the GitHub Actions toolkit and `docker buildx --cache-to type=gha` speak) over just two ports: one serves the runner-facing endpoints, the other serves the clustering needs (see [Clustering](./docs/cluster.md)).

- One or more named storage instances hold blobs: local `fs` roots, OS-mounted SMB/NFS/WebDAV, or native S3, Azure Blob, WebDAV, FTP, SFTP and copyparty backends. Namespaces route to instances; metadata and usage accounting live in one SQLite control database per server - schema-versioned, with verified migrations and a refuse-newer-than-binary check on upgrade.
- Auth comes from the CREDENTIAL, not the request: Forgejo HMAC headers, bearer tokens, optional OIDC bearer JWTs and forge runtime tokens. Opt in to multi-tenancy and one cachette serves many forges, each tenant isolated in its own storage namespace with its own quota.
- Optional peer-to-peer clustering discovers nodes, tracks capacity, and places a cache write on the least-loaded healthy owner. The peer wire carries the tenant namespace and refuses a mixed protocol version.

> **Dogfooded.** cachette serves cachette: this project's own CI uses a live
> deployment as the `docker buildx` layer cache and the `actions/cache`
> backend for every build (see [CI & releases](#ci--releases)).

## Features

- **Dual protocol on the cache port.** v1 `/_apis/artifactcache/*` and v2 `/twirp/github.actions.results.api.v1.CacheService/*` (plus the v2 Azure block-blob upload emulation) are served by the same binary.
- **Chunked, resumable uploads.** v1 `PATCH` chunks are staged and committed; abandoned reservations are reaped on a timer.
- **Capacity model with eviction.** `lru`, `oldest`, or `none`, driven by a `min_free` free-space floor that accepts a fraction, a percent, or a byte size.
- **Signed capability URLs.** Downloads are authorized by a short-lived `?id&exp&mac` HMAC token; there is no anonymous read path.
- **Cluster placement.** Seed peers by address and pin their certificate fingerprints; the entry node streams a v1 upload to the least-loaded healthy owner over pinned mTLS (the blob bytes never touch the entry node).
- **Self-signed node identity.** First boot mints an Ed25519 keypair and certificate; the fingerprint is stable across restarts and storage wipes.
- **Content-defined chunk dedup (opt-in).** `[storage.cdc]` splits uploads with a FastCDC-style Gear splitter (algo pinned `gear-fastcdc-v1`, default 128 KiB average chunk) so overlapping cache entries share chunk storage. Off by default and byte-identical to the v1.0 layout when off; a background backfill walker converges existing whole-blob entries when you flip it on.
- **OIDC bearer auth.** `[auth.oidc]` verifies RS256 bearer JWTs against your IdP's JWKS: kid routing, periodic prefetch + lazy singleflight on unknown kids, per-issuer HTTPS, structural rejections fail closed. Each issuer is its own block (`[auth.oidc."<issuer>"]`) with its own audiences, claim pins, trust roots and clock skew - one deployment can trust many IdPs.
- **Multi-tenant namespaces (opt-in).** An accepted OIDC or forge-runtime token's tenant selects a storage namespace; the same key in two namespaces is two isolated entries. Admin mappings in `[storage.namespaces]` can fold several identities into one shared namespace. Capability URLs MAC-bind the namespace, so a URL minted for one tenant cannot be replayed into another. Single-tenant deployments are byte-identical: every credential resolves to the legacy namespace until a tenant-yielding plane is enabled.
- **Per-namespace quotas.** `[storage.quotas]` limits each namespace independently, with exact or tenant-side wildcard rules and a required `default`. An over-quota namespace is evicted first (worst excess first, LRU within it), before the global `min_free` floor reclaims anything.
- **Forge runtime tokens.** `[auth.runtime."<forge>"]` verifies HS256 tokens signed by a forge's general token secret (a file path, read at boot), with an optional scope allow-list and claim pins. Runtime tokens are tried before OIDC; a tenant-yielding plane requires `auth.mode = "bearer"`.
- **Namespace-aware cluster wire.** Every key-bearing peer request carries the resolved namespace and `x-cachette-peer-protocol: 3`; a missing or different version is refused with `426 Upgrade Required` before hello/heartbeat can refresh health. Multi-tenant clusters are supported; a mixed cluster drains to "no healthy peer" rather than merging tenants' rows.
- **Multiple storage instances.** `[[storage.instances]]` declares named roots; `[storage.routes]` maps namespaces by exact match, longest glob, `*` and then `default`. Routes and `[[quota]]` rules reload on SIGHUP; the instance set is boot-only. One server owns one control database; instances are isolated by namespace and accounting keys.
- **Backend capabilities.** `StorageBackend::capabilities()` drives validation instead of switching on `type`. CDC stays on `fs`/mount instances; remote whole-blob stores use a sparse local read-through cache. S3 and Azure sign requests in-process, copyparty speaks native up2k, and SFTP can pin its host key with `known_hosts_file`. HTTPS endpoints require an explicit `ca_pem`.
- **Per-forge auth.** `[auth.forge."<label>"]` carries HMAC, runtime-token and OIDC settings together, so `auth.mode = "merge"` stays valid next to the tenant-yielding planes. Legacy auth tables keep working with a boot-time deprecation warning.
- **Cluster quota consensus.** Quota rules and per-instance usage ride on heartbeats; local rules win, otherwise a plurality vote per target supplies the fallback (at least two agreeing peers). An instance-scoped rule with consensus becomes a soft cluster budget: summed peer usage, with a freshness window and growth margin, clamps the window a tenant sees and can refuse owner-side reserves. Local namespace quotas stay authoritative; gossip lag can still allow a small overshoot.
- **Offline migration.** `doctor --migrate-config` plans or writes a v1.3 config and `doctor --migrate` moves state with verified BLAKE3 snapshots. `state restore/retag/delete-source` are separate explicit commands with typed confirmations. `state layout` converts the hashed payload tree to tenant-scoped blob/part directories with a compressed, BLAKE3-verified snapshot. A legacy config still boots unchanged.
- **Rich cluster status.** `cachette cluster status` renders duf-style tables for peers and per-instance usage with themes (`--theme`), multi-column sort (`--sort`) and per-instance dedup figures.

## Quickstart

1. Build (or download) the `cachette` binary. The only runtime requirement is the binary itself; the filesystem storage backend and SQLite index are built in.

2. Write a config file. At minimum, set a storage path and an auth secret of at least 16 characters:

   ```toml
   [server]
   listen = "0.0.0.0:8080"
   # Set this to your public URL when a proxy terminates TLS for you, so the
   # archive/capability URLs handed to clients are absolute and correct:
   external_url = "https://cache.example.com"

   [storage.fs]
   path = "/var/lib/cachette"

   [auth]
   mode = "merge"
   secret = "change-me-to-16-plus-chars"
   ```

3. Start it:

   ```bash
   ./cachette --config /etc/cachette/cachette.toml
   ```

   On the first boot the server mints a node identity under the storage path (or `cluster.cert_path`), then prints a readiness line:

   ```text
   cachette listening on http://0.0.0.0:8080
   ```

   With `[cluster] enabled`, the boot log adds a second readiness line for the peer port - `cachette cluster listening on https://0.0.0.0:8081` - which peers dial; runners never see it.

4. Check liveness. The main listener is plain HTTP unless a `[server] tls_cert`/`tls_key` pair is configured:

   ```bash
   curl http://127.0.0.1:8080/health
   # {"version":"1.4.0","node_id":"<64-hex fingerprint>"}
   ```

   `GET /metrics` on the same listener returns the Prometheus text-format counters (`requests_total{route,code}`, `bytes_in`, `bytes_out`, `evictions_total`, `reservations_active`, `storage_used_bytes`):

   ```bash
   curl http://127.0.0.1:8080/metrics
   ```

   If TLS is enabled on the listener, probe it with `curl -k https://...` (supply a CA-trusted certificate through `server.tls_cert`/`server.tls_key` for real clients); see [docs/tls.md](docs/tls.md).

5. Point your runner at it. See [docs/forgejo.md](docs/forgejo.md) for Forgejo `act_runner`, [docs/clients.md](docs/clients.md) for the GitHub toolkit and `docker buildx --cache-to type=gha`, and [compose.yaml](compose.yaml) for a container sample.

## Configuration

Configuration is a single TOML file. Every key is denied if unknown: a typo or a key from a newer release is a hard startup error, not a silent default.

### Default config locations

When `--config` is not passed, cachette looks for `cachette.toml` in a platform-specific directory. An explicit `--config <path>` always overrides the default (and a missing explicit path is an error rather than a silent fallback).

| Platform | Directory | File |
|---|---|---|
| Linux / BSD / macOS | `/etc/cachette` | `/etc/cachette/cachette.toml` |
| Windows | `%APPDATA%\cachette` | `%APPDATA%\cachette\cachette.toml` |
| Docker image | `/config` | `/config/cachette.toml` |

If no default file is present, cachette starts on the built-in defaults (and still refuses to serve until `auth.secret` is set). A ready-to-edit file with every key and its default is [cachette.example.toml](cachette.example.toml).

### Configuration reference

Compact view; [docs/configuration.md](docs/configuration.md) has the full reference, valid-value notes, and examples.

<!-- config-table:start -->
| Section | Key | Notes | Default |
|---|---|---|---|
| `server` | `data_path` | directory -> <dir>/cachette.db, or a .db file path | `"/etc/cachette"` |
| `server` | `listen` | runner-facing listener (host:port) | `"0.0.0.0:8080"` |
| `server` | `external_url` | runner-visible base URL | `"http://127.0.0.1:8080"` |
| `server` | `trusted_proxies` | proxy IPs / CIDRs whose forwarded headers are trusted | `[]` |
| `server` | `strict_twirp` | serve only Twirp routes; require exact JSON content type | `false` |
| `server` | `rate_limit_mode` | off \| proxy \| cachette | `"proxy"` |
| `server` | `rate_limit_per_minute` | per-IP budget when mode = cachette | `300` |
| `server` | `max_concurrent_upload_bytes` | whole chunks buffered at once across relay uploads; 0 = unlimited | `268435456` |
| `server` | `max_size` | 0 = use disk total; accepts bytesizes like "32GiB" | `0` |
| `server` | `eviction` | lru \| oldest \| none | `"lru"` |
| `server` | `key_case` | preserve \| lower | `"preserve"` |
| `server` | `reservation_ttl` | reservation lease (slides on each chunk) | `3600` |
| `server` | `reservation_max_lifetime` | absolute reservation lease cap | `86400` |
| `server` | `verify_digest_on_read` | verify full downloads against the stored digest | `false` |
| `server` | `max_chunk_bytes` | largest single upload chunk | `67108864` |
| `server` | `drain_grace` | graceful-shutdown window | `30` |
| `server` | `tls_cert` | TLS cert (must be set with tls_key) | `"/etc/cachette/tls.crt"` |
| `server` | `tls_key` | TLS key | `"/etc/cachette/tls.key"` |
| `server` | `level` | log level | `"info"` |
| `server` | `format` | text \| json | `"text"` |
| `auth` | `mode` | hmac \| bearer \| merge | `"merge"` |
| `auth` | `secret` | HMAC key (minimum 16 characters); exclusive with secret_file | `"CHANGE_ME_MIN_16_CHARS"` |
| `auth` | `secret_file` | read HMAC key from a file instead of secret (xor) | `"/etc/cachette/hmac.secret"` |
| `auth` | `tokens` | static bearer tokens | `[]` |
| `auth` | `hmac_max_age` | 0 disables the staleness check | `600` |
| `auth` | `hmac_leeway` | future clock-skew tolerance for HMAC timestamps | `5` |
| `auth` | `signed_url_ttl` | v1/v2 capability URL lifetime | `900` |
| `auth` | `jwt_secret` | falls back to [auth] secret; exclusive with jwt_secret_file | `"CHANGE_ME_MIN_16_CHARS"` |
| `auth` | `jwt_secret_file` | read Twirp JWT key from a file instead of jwt_secret (xor) | `"/etc/cachette/jwt.secret"` |
| `auth` | `jwt_ttl` | Twirp v2 JWT lifetime | `300` |
| `auth` | `oidc_jwks_refresh` | JWKS prefetch interval | `1800` |
| `auth` | `oidc_jwks_max_keys` | cached-key cap | `32` |
| `auth` | `oidc_jwks_ca_pem` | default JWKS trust roots | `"/etc/ssl/certs/ca-certificates.crt"` |
| `auth.forge."<forge>"` | `hmac_secret` | runner cache.secret; yields forge + signed repo tenant; exclusive with hmac_secret_file | `"CHANGE_ME_MIN_16_CHARS"` |
| `auth.forge."<forge>"` | `hmac_secret_file` | read this forge's HMAC key from a file instead of hmac_secret (xor) | `"/etc/cachette/forge-hmac.secret"` |
| `auth.forge."<forge>"` | `runtime_secret` | file holding the forge's token signing secret | `"/etc/cachette/forge-token.secret"` |
| `auth.forge."<forge>"` | `runtime_tenant_claim` | where the runtime token carries the tenant | `"oidc_extra.repository"` |
| `auth.forge."<forge>"` | `oidc_issuer` | exact iss claim for this forge | `"https://idp.example.org/realms/ci"` |
| `auth.forge."<forge>"` | `oidc_audiences` | accepted aud values | `["cachette"]` |
| `auth.forge."<forge>"` | `oidc_jwks_url` | explicit JWKS endpoint | `"https://idp.example.org/realms/ci/protocol/openid-connect/certs"` |
| `auth.forge."<forge>"` | `oidc_tenant_claim` | claim whose value becomes the tenant | `"repository"` |
| `auth.forge."<forge>"` | `oidc_require` | claim pins | `{ "groups" = "ci" }` |
| `auth.forge."<forge>"` | `oidc_leeway` | clock skew | `30` |
| `storage.fs` | `path` | legacy local root; also the default control-DB directory | `"/var/lib/cachette"` |
| `storage.fs` | `min_free` | default free-space floor for all instances | `0.2` |
| `storage` | `routes` | resolved namespace -> instance; see [storage.routes] | `{}` |
| `storage.cdc` | `enabled` | content-defined chunking | `false` |
| `storage.cdc` | `avg_chunk_bytes` | target mean chunk size | `131072` |
| `storage.cdc` | `backfill` | convert existing whole entries | `true` |
| `storage.cdc` | `backfill_delay_ms` | pace between conversions | `100` |
| `storage.retention.default` | `max_age` | evict when last read is older than this | `"7d"` |
| `storage.retention.default` | `max_entries` | keep only the newest N entries per namespace | `1000` |
| `storage.retention.default` | `min_hits` | evict entries with fewer reads | `1` |
| `storage.instances` | `name` | routing target; repeat this block for more instances | `"default"` |
| `storage.instances` | `type` | fs \| s3 \| webdav \| copyparty \| azure \| ftp \| sftp | `"fs"` |
| `storage.instances` | `path` | local root (also the mount point for mounted SMB/NFS/WebDAV) | `"/var/lib/cachette"` |
| `storage.instances` | `mount_url` | documentation only: what is mounted at path | `"//nas.example.org/cache"` |
| `storage.instances` | `compression` | none \| zstd \| gzip for local fs whole blobs | `"none"` |
| `storage.instances` | `bucket` | required for type = "s3" | `"cachette"` |
| `storage.instances` | `region` | S3 region | `"us-east-1"` |
| `storage.instances` | `endpoint` | custom S3 endpoint (path-style addressing) | `"https://minio.example.org:9000"` |
| `storage.instances` | `url` | endpoint for webdav/copyparty/ftp/sftp instances | `"https://copyparty.example.org/cachette/"` |
| `storage.instances` | `prefix` | key prefix inside the remote store | `"blobs"` |
| `storage.instances` | `username` | remote username / basic auth | `"cachette"` |
| `storage.instances` | `password_file` | file holding the remote password or copyparty PW header | `"/etc/cachette/remote.password"` |
| `storage.instances` | `ca_pem` | trust roots; required whenever the endpoint is https | `"/etc/ssl/certs/ca-certificates.crt"` |
| `storage.instances` | `access_key` | S3 access key fallback (AWS_ACCESS_KEY_ID wins) | `"CHANGE_ME"` |
| `storage.instances` | `secret_key` | S3 secret key fallback (AWS_SECRET_ACCESS_KEY wins) | `"CHANGE_ME"` |
| `storage.instances` | `wsalt` | copyparty file-ID salt (must match server --wsalt) | `"hunter2"` |
| `storage.instances` | `account` | Azure storage account (env AZURE_STORAGE_ACCOUNT wins) | `"cachetteaccount"` |
| `storage.instances` | `container` | Azure blob container | `"cachette"` |
| `storage.instances` | `private_key_file` | SSH key for type = "sftp" (agent/key auth only) | `"/etc/cachette/id_sftp"` |
| `storage.instances` | `known_hosts_file` | pin the SFTP host key; native client trusts any key without it | `"/etc/cachette/sftp_known_hosts"` |
| `storage.instances` | `cdc` | override the global [storage.cdc] enabled for this instance | `true` |
| `storage.instances` | `avg_chunk_bytes` | per-instance CDC target chunk size | `131072` |
| `quota` | `scope` | namespace \| instance | `"namespace"` |
| `quota` | `target` | exact name or glob | `"*"` |
| `quota` | `limit` | positive bytesize | `"20GiB"` |
| `cluster` | `enabled` | peer-to-peer clustering | `false` |
| `cluster` | `listen` | always-mTLS peer listener | `"0.0.0.0:8081"` |
| `cluster` | `advertise_addr` | peer-facing address | `"0.0.0.0:8081"` |
| `cluster` | `node_id` | override the fingerprint node id | `"node-a"` |
| `cluster` | `mdns` | mDNS discovery | `true` |
| `cluster` | `seeds` | static peer addresses | `[]` |
| `cluster` | `seed_fingerprints` | static peer pin map | `{}` |
| `cluster` | `tiebreak` | placement tie-break | `"random"` |
| `cluster` | `heartbeat_interval` | heartbeat cadence | `5` |
| `cluster` | `peer_timeout` | peer staleness window | `15` |
| `cluster` | `cert_path` | identity key/cert directory | `"/etc/cachette/identity"` |
| `log` | `file` | log file (stdout when unset) | `"/var/log/cachette.log"` |
<!-- config-table:end -->
### Environment overrides

Every key can be set or overridden by an environment variable; environment values win over the file. The convention is `CACHETTE__SECTION__KEY` (double underscore between segments), and names are case-insensitive:

```bash
export CACHETTE__SERVER__LISTEN="0.0.0.0:8080"
export CACHETTE__AUTH__MODE="merge"
export CACHETTE__AUTH__SECRET="change-me-to-16-plus-chars"
./cachette --print-config
```

- **Scalars** are written as text (`CACHETTE__CACHE__MAX_SIZE="1024"`). Booleans are `true`/`false`; unsigned integers must parse as an unsigned integer.
- **Lists** are comma-separated, with surrounding spaces trimmed and empty items dropped: `CACHETTE__AUTH__TOKENS="token-one, token-two"` and `CACHETTE__CLUSTER__SEEDS="cache-a:8080,cache-b:8080"`.
- **Maps** are a JSON object of string values: `CACHETTE__CLUSTER__SEED_FINGERPRINTS='{"cache-a":"AA11","cache-b":"BB22"}'`.
- **Bare keys** without a section prefix-match a unique field name, e.g. `CACHETTE__LISTEN` and `CACHETTE__ENABLED`.
- A `CACHETTE__*` variable that maps to no known key is a hard error that names the offending variable; non-`CACHETTE` variables are ignored.

### Live reload

`cachette serve` re-reads the config file on `SIGHUP` (Unix) without dropping connections. Reloadable: the `[auth]` policy and forge blocks, the `[server]` admission knobs (`max_size`, `eviction`, `key_case`, `reservation_ttl`, `reservation_max_lifetime`, `max_chunk_bytes`, `drain_grace`), `[storage.routes]`, `[[quota]]` rules, and `[log] level`. Boot-only: the listener, data directory and instance set, cluster wiring, and the boot-installed OIDC and runtime verifiers (a changed verifier section warns until restart). A malformed file is rejected and the previous config stays in effect. See [docs/configuration.md](docs/configuration.md#live-reload).

## CLI usage

```text
cachette [OPTIONS] [COMMAND]

Commands:
  identity            Print the node fingerprint and identity certificate path
  identity rotate     Renew the certificate for the same key (fingerprint unchanged)
  verify              Recompute every published entry's digest and report mismatches
  cache list          List finalized cache entries (--json for machine output)
  cache prune         Delete entries not accessed within --older-than <dur>
  gc                  Run the reservation reaper + orphan-blob sweep once, then exit
  doctor              Check config, storage, SQLite, identity, seeds, and disk
  token mint
    hmac              Print a Forgejo artifactcache HMAC token for the secret
    buildx-jwt        Print a JWT to use with buildx cache exports
  token list          List dynamic bearer tokens (digests masked)
  token revoke        Revoke one token, or --all
  cluster status      Print duf-style peer + per-instance tables from a running server
  cluster peer list   Inspect the live peer table (--watch[=INTERVAL])
  cluster peer add/remove/edit
                      Mutate the live peer table through the admin endpoint
  state migrate/restore/retag/delete-source
  state layout      Convert the hashed payload tree to tenant-scoped directories
                      Offline state migration with typed confirmations
  config example      Print the generated example config (secrets masked)

Options:
  --config <path>   Path to a TOML config file (overrides the platform default)
  --print-config    Print the resolved configuration (secrets masked) and exit
  -h, --help        Print help
  -V, --version     Print version
```

- `cachette --print-config` resolves the file plus environment, then prints the effective configuration as JSON with every secret field masked as `***`. It succeeds even when `auth.secret` is unset.
- `cachette identity` prints the node fingerprint and the identity certificate path, minting the identity on first run. Use it to collect `cluster.seed_fingerprints` values.
- `cachette identity rotate` re-issues the identity certificate for the *same* key with a refreshed validity window, then prints the (unchanged) fingerprint and cert path. Because a pin is the key's SPKI fingerprint — not the certificate, whose validity window peers ignore — every existing `cluster.seed_fingerprints` entry stays valid: no re-seed, no cluster coordination. It exits non-zero when the identity is missing; it never mints a new key, which would change the fingerprint.
- `cachette verify` re-hashes every published blob against the digest recorded at publish time (plan task 50) and exits non-zero, naming each corrupt / missing / size-mismatched entry.
- `cachette cache list [--json]` and `cachette cache prune --older-than 7d` inspect and selectively evict entries through the same storage path the server uses. `--dry-run` reports without deleting.
- `cachette gc` runs one TTL-reaper + orphan-blob sweep (the same pass the server runs periodically) and exits.
- `cachette doctor` is a read-only health check: config, writable data dir, SQLite `PRAGMA integrity_check`, identity fingerprint, seed reachability, and disk headroom. It exits non-zero when any check fails.
- `cachette token mint --scope read|write [--repo owner/repo] [--run N]` prints the `Forgejo-Cache-*` header values for the configured `auth.secret`, so an operator never hand-rolls the HMAC.
- `cachette cluster status [--sort <keys>] [--theme <name>]` reads the live member table from a running server over a loopback admin endpoint. It renders duf-style peer and per-instance tables; `--sort node,-used` orders one or more columns and `--theme auto|none|dark|light|ansi` picks the palette (`auto` follows the terminal and `NO_COLOR`). The `cluster peer` and `cluster status` subcommands are the ones that need a live server.
- `verify`, `cache`, and `gc` take an exclusive lock on the data directory and refuse with a clear message while a server (or another ops command) holds it. `doctor` and `token mint` never touch the data directory and do not lock.
- `cachette --version` prints `cachette 1.4.0`.
- A configuration error exits with status `2`.

## Authentication

Requests never fall through to anonymous access: a missing or invalid credential is `401 {"error":"authentication required"}`.

### Auth modes

| `auth.mode` | v1 `/_apis/artifactcache/*` | v2 Twirp `CacheService` | Capability URLs (`/v2/upload`, `/v2/artifacts`) |
|---|---|---|---|
| `hmac` | `Forgejo-Cache-*` HMAC headers only | static/dynamic bearer tokens; self-minted JWT rejected | signed `?id&exp&mac` |
| `bearer` | `Authorization: Bearer <token>` — static, dynamic, or a self-minted JWT verified by signature | static/dynamic bearer token, or a self-minted HS256 JWT | signed `?id&exp&mac` |
| `merge` | HMAC headers **or** bearer token — static, dynamic, or a self-minted JWT verified by signature | static/dynamic bearer token, or a self-minted HS256 JWT | signed `?id&exp&mac` |

Notes:

- A **static** token is any string in `[auth] tokens`; a **dynamic** token is registered at runtime through `POST /_internal/register?token=<token>` and revoked with `POST /_internal/revoke?token=<token>`. A **self-minted** JWT is what `cachette token mint buildx-jwt` prints (HS256 keyed to `auth.secret`): the bearer gate verifies the signature, so it needs no listing. Those admin routes accept `Authorization: Bearer <auth.secret>`, or are loopback-only while cluster mode is disabled.
- **OIDC** (when `[auth.oidc]` is set): a bearer JWT from a configured issuer is accepted after RS256 verification against that issuer's JWKS, with audience overlap required; `alg`/`kid`/issuer mismatches fail closed. The v1 gate's chain is static -> dynamic -> self-minted JWT -> runtime token -> OIDC. See [docs/oidc.md](docs/oidc.md).
- **Forge runtime tokens** (when `[auth.runtime."<forge>"]` is enabled) are HS256 tokens signed by that forge's general token secret. They are verified before OIDC so an HS256 token never reaches the RS256 verifier; a missing tenant claim is a structural rejection, never a default tenant. See [docs/shared-cache.md](docs/shared-cache.md).
- **Multi-tenant boots** require `auth.mode = "bearer"` when OIDC or a runtime plane is enabled: HMAC's repo/run fields are client-asserted and cannot express a tenant. Cluster mode is allowed — peers carry the namespace (see [docs/shared-cache.md](docs/shared-cache.md#8-the-cluster-wire)).
- The v2 capability URLs (`/v2/upload/{id}`, `/v2/artifacts/{id}`) are authorized **only** by their signed URL, never by a bearer token.
- Artifact **downloads** on v1 are likewise authorized by the signed `archiveLocation`; both real clients fetch it with no `Authorization` header.

### Capability URL security

A signed URL carries `?id=<id>&exp=<unix>&mac=<hex>`, where `mac = HMAC-SHA256(auth.secret, "{path}|{id}|{exp}")` (with `|{ns}` appended when a tenant namespace is bound). The resource path is bound into the MAC, so any change to the path, id, or expiry fails with `403 {"error":"invalid or expired url"}`. The optional `ns` parameter is MAC-bound too: stripping or swapping it is a mismatch, while URLs minted before namespaces (no `ns`) still resolve to the legacy namespace.

- Two TTL knobs govern validity: `v1.signed_url_ttl` (default `900`) covers both the v1 `archiveLocation` and the v2 capability URLs; `v2.jwt_ttl` (default `300`) covers the Twirp JWT.
- Expiry is checked when the request starts; a transfer already in progress runs to completion.
- `POST /_internal/urls/revoke` (admin auth) revokes one URL by its `{"path","id","exp","namespace"}` triple without rotating the secret; the set is bounded and process-local, with each URL's TTL as the backstop.
- To revoke outstanding URLs and JWTs wholesale, rotate `auth.secret` (and `v2.jwt_secret` if you set one separately). Static bearer tokens in `[auth] tokens` are unaffected unless you also change the list.

Keep the TTL short and rotate the secret if a URL leaks.

## TLS in one minute

The main listener is plaintext HTTP unless a `[server] tls_cert`/`tls_key` pair is configured: no implicit TLS to fight with, and a reverse proxy that terminates the public TLS can forward to plain HTTP. When the pair is set, the listener serves that certificate and clients need it CA-trusted (or a trust override). Peers have their own dedicated listener — `[cluster] listen` (default `0.0.0.0:8081`, bound only when `[cluster] enabled`), which always terminates TLS with the self-signed node identity certificate; peer trust is a fingerprint pin, not a CA chain. Recipes for nginx, Traefik, `ssh -L/-R`, WireGuard, and proxy-level rate limiting are in [docs/tls.md](docs/tls.md).

## Cluster

Set `[cluster] enabled = true`, list peers in `seeds`, and pin their fingerprints in `seed_fingerprints`. Nodes discover each other, heartbeat their capacity, and place each v1 cache write on the least-loaded healthy owner, which streams the blob straight to that owner over pinned mTLS. Peers connect on the dedicated `[cluster] listen` port (default `0.0.0.0:8081`), which always serves the self-signed identity certificate — it is never the runner-facing port. `cluster.mdns` advertises on the local link by default (disable it on a VPS with no usable multicast interface). See [docs/cluster.md](docs/cluster.md).

## Documentation

- [CONTRIBUTING.md](CONTRIBUTING.md) - contribution flow, attribution and workflow validation.
- [docs/configuration.md](docs/configuration.md) - full configuration reference, environment overrides, validation, and logging.
- [docs/forgejo.md](docs/forgejo.md) - wiring a Forgejo `act_runner` cache proxy (v1 + HMAC).
- [docs/clients.md](docs/clients.md) - the GitHub Actions toolkit, `docker buildx --cache-to type=gha`, and GitHub/Gitea bearer auth.
- [docs/cluster.md](docs/cluster.md) - enable clustering, seeds, mDNS, pinning and trust-on-first-use, and placement.
- [docs/tls.md](docs/tls.md) - TLS edge recipes (nginx, Traefik, SSH tunnel, WireGuard) and rate limiting at the proxy.
- [docs/encrypted-storage.md](docs/encrypted-storage.md) - encrypting the storage volume with LUKS, ZFS, or BitLocker.
- [docs/cdc.md](docs/cdc.md) - content-defined chunking: layouts, dedup, backfill migration, GC, and rollout.
- [docs/oidc.md](docs/oidc.md) - OIDC bearer auth: issuers, audiences, JWKS wiring, and the acceptance chain.
- [docs/shared-cache.md](docs/shared-cache.md) - multi-tenant design: credential planes, namespaces, quotas/eviction, admin mappings and the peer wire.
- [docs/multi-storage.md](docs/multi-storage.md) - multiple storage instances, routing, quotas, the state directory and migration.
- [docs/hmac-tenancy.md](docs/hmac-tenancy.md) - per-forge auth blocks and tenant-yielding HMAC.
- [docs/image-stitching.md](docs/image-stitching.md) - assembling multi-arch images with the cache in the loop.

### CI & releases

Three Forgejo workflows (`.forgejo/workflows/`) take a commit from lint to published artifact. `push-checks.yml` (every branch push) and `pr-checks.yml` (pull requests to `release`) run the same gates: rustfmt/clippy, the workspace tests including the v1 + v2 real-client round-trips (`node`/`npm`/`go` must be present or the job fails), the example-config/compose lint, and the multi-node cluster suites - followed by the docker job: a registry-published multi-arch image (`linux/amd64` + `linux/arm64`) on EVERY branch push - `release` carries the bare-semver tags `1.4.0`/`1.4`/`1` + `latest` + `release` read from `Cargo.toml`, other branches carry the regexY-style dev scheme (`dev`/`latest`/`<version>-dev` + truncations, with `latest` tracking dev between releases), and PR runs publish a flyweight `pr-<number>` tag. Both legs share a buildkit layer cache served by cachette itself (docker buildx `type=gha` against the `acc.nixthedev.ru` cache; an unset `CACHETTE_BUILDX_JWT` only means cache misses, never failures). The `actions/cache@v6` steps (rustup toolchains, the cargo registry/target cache, the xwin SDK) ride a cachette-served cache endpoint as well. `release.yml` runs on `v*` tags and on pushes to the `release` branch: it cross-compiles the eight targets (linux gnu+musl, windows gnu/msvc/gnullvm; amd64+arm64), writes `SHA256SUMS`, and attaches the binaries + checksums to a release tagged `v<version>` - the pushed tag on a tag build, or `Cargo.toml`'s package version on a `release`-branch build. Merging a `feat/*` pull request into `release` therefore fires both pipelines at once: the image publish and the release cut.

## Not in this release

These are intentionally out of scope for this version; cachette does not advertise or require them:

- Server-side (on-the-fly) compression of blob contents.
- Application-level encryption of blobs (transport is TLS, not the Noise protocol). Encrypt the storage volume instead (see [docs/encrypted-storage.md](docs/encrypted-storage.md)).
- Tenant-scoped payload directory layout and its offline conversion; the hashed `blobs/parts/chunks` layout is unchanged on upgrade.
- An enforced cluster-wide storage budget: quota rules are consensus across peers, not a summed admission control.
- Replication of cache entries between nodes: each entry lives on the single node that owns it.

## License

cachette is MIT licensed - the full text is in [LICENSE](LICENSE). </content> </invoke>
