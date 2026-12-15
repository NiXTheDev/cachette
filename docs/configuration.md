# Configuration

cachette is configured by a single TOML file plus optional environment overrides. The generated [cachette.example.toml](../cachette.example.toml) carries every key with its default; `cachette config example` regenerates it from the same schema. This page explains the groups and the rules that apply to them.

## Load order

1. `--config <path>` if given. An explicit path that does not exist is a hard error (no silent fallback).
2. Otherwise the platform default file, if it exists: `/etc/cachette/cachette.toml` (*nix), `%APPDATA%\cachette\cachette.toml` (Windows), or `/config/cachette.toml` (Docker image).
3. If neither exists, the built-in defaults are used.
4. `CACHETTE__*` environment variables are applied last and win over the file.

Unknown keys, unknown `CACHETTE__*` variables, wrong types, and values outside their allowed set are all hard errors that name the offending key or variable. A typo fails the boot instead of silently keeping a default.

## Reference

### `[server]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `listen` | string | `"0.0.0.0:8080"` | Runner-facing `host:port`; IPv6 literals bracketed, e.g. `[::1]:8080`. |
| `data_path` | path | config file's parent | Directory -> `<dir>/cachette.db`, or a `.db` file path. The control DB, token store and identity live here. |
| `external_url` | string | derived | Absolute base URL for capability URLs. Unset derives from `listen`, mapping wildcard hosts to loopback. Set it explicitly behind a reverse proxy. |
| `trusted_proxies` | array of IPs / CIDRs | `[]` | Socket peers whose forwarded headers are trusted for **cachette-side** rate limiting (mode `cachette` only). `X-Forwarded-For` is read right-to-left because a leftmost value is client-controlled behind nginx. Empty means no header is trusted. Boot-only. |
| `strict_twirp` | bool | `false` | Serve only `/twirp/*` (plus `/health`, `/readyz`, `/metrics`) and require exactly `Content-Type: application/json`. Non-Twirp paths get a `bad_route` envelope; stock v1 clients will not work. Boot-only. |
| `rate_limit_mode` | `off` / `proxy` / `cachette` | `proxy` | Who enforces per-IP rate limits. `proxy` (default) leaves it to nginx; `cachette` applies `rate_limit_per_minute` and returns 429 + `Retry-After`; `off` disables it. Reloadable on SIGHUP. |
| `rate_limit_per_minute` | integer | `300` | Per-client-IP budget per minute when mode is `cachette`. |
| `max_concurrent_upload_bytes` | integer | `268435456` | Global cap on bytes buffered at once across relayed chunk uploads (v1 PATCH and peer upload). Requests that would exceed it wait up to five seconds, then get `503` + `Retry-After`. `0` = unlimited. Reloadable on SIGHUP. |
| `max_size` | bytesize / integer | `0` | Capacity ceiling for admission; `0` uses the filesystem total. A named instance may override it. |
| `eviction` | `lru` / `oldest` / `none` | `lru` | `none` refuses new reservations below the free-space floor instead of reclaiming. |
| `key_case` | `lower` / `preserve` | `preserve` | Key normalization before exact and prefix matching. |
| `reservation_ttl` | duration | `3600` | Reservation lease, extended on every accepted chunk; must be greater than `0`. |
| `reservation_max_lifetime` | duration | `86400` | Absolute cap from first reserve, however many chunks arrive; must be greater than `0`. |
| `verify_digest_on_read` | bool | `false` | Hash each full-body download and return 500 when the bytes no longer match the stored digest. Ranged reads are checked by the offline `verify` scrub. |
| `max_chunk_bytes` | integer | `67108864` | Largest v1 upload chunk. Must be at least as large as the client's chunk size. |
| `drain_grace` | duration | `30` | Graceful-shutdown window: advertise `draining`, refuse new uploads, finish in-flight work. |
| `tls_cert` / `tls_key` | path | unset | Main-listener TLS pair; both set together or neither. The peer listener always uses the node identity. |
| `level` / `format` | enum | `info` / `text` | Log level and format; also available under `[log]` for compatibility. |

Every duration key accepts a bare integer (seconds) or a string with a unit
suffix: `s`, `m`, `h`, `d`, `w`, `y` — for example `10m`, `3d`, `1w`. The old
`*_seconds` key names and `CACHETTE__*__*_SECONDS` variables are still
accepted as aliases.

### `[auth]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `mode` | `hmac` / `bearer` / `merge` | `merge` | Which credential planes are accepted. |
| `secret` | string | unset | HMAC key and JWT fallback. **Required to serve**, minimum 16 characters; only `--print-config` tolerates an unset value. Mutually exclusive with `secret_file`. |
| `secret_file` | path | unset | Read the HMAC key from this file instead of `secret`; relative paths resolve against the config file's directory. Trailing CR/LF is stripped. XOR with `secret`: setting both is a hard error. |
| `tokens` | list of strings | `[]` | Static bearer tokens. |
| `hmac_max_age` | duration | `600` | HMAC staleness window; `0` disables the check. |
| `hmac_leeway` | duration | `5` | Future clock-skew tolerance for HMAC timestamps. |
| `secret_file` / `jwt_secret_file` | path | unset | Read the HMAC/Twirp key from a file; exclusive with the inline key. |
| `signed_url_ttl` | duration | `900` | TTL for v1 `archiveLocation` and v2 capability URLs. |
| `jwt_secret` | string | `auth.secret` | HS256 secret for the Twirp JWT. Mutually exclusive with `jwt_secret_file`. |
| `jwt_secret_file` | path | unset | Read the Twirp JWT key from this file instead of `jwt_secret`; same XOR rule and path resolution as `secret_file`. |
| `jwt_ttl` | duration | `300` | Self-minted Twirp JWT lifetime. |
| `oidc_jwks_refresh` / `oidc_jwks_max_keys` / `oidc_jwks_ca_pem` | duration / integer / path | `1800` / `32` / platform roots | JWKS cache tuning. |

`[auth.forge."<label>"]` groups a forge's planes in one block: `hmac_secret` (or `hmac_secret_file`, mutually exclusive with it), `runtime_secret`, `runtime_tenant_claim`, and `oidc_issuer` / `oidc_audiences` / `oidc_jwks_url` / `oidc_tenant_claim` / `oidc_require` / `oidc_leeway`. Secret files keep credentials out of the config file; only one of each secret pair may be set. A forge block makes `auth.mode = "merge"` valid alongside tenant-yielding planes. See [hmac-tenancy.md](hmac-tenancy.md), [oidc.md](oidc.md) and [shared-cache.md](shared-cache.md#3-forge-runtime-tokens-plane-b). Legacy flat auth tables still boot with a deprecation warning.

### `[storage.fs]`, `[[storage.instances]]`, `[storage.routes]`, `[[quota]]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `storage.fs.path` | path | `"/var/lib/cachette"` | Legacy local root; also the default control-DB directory. |
| `storage.fs.min_free` | fraction / percent / bytesize | `0.2` | Free-space reserve shared by all instances. Accepts `0.2`, `"20%"`, or `"2GiB"` (1024-based). |
| `storage.routes` | map namespace -> instance name | `{}` | Exact match, longest glob, `"*"`, then `default`. Reloadable on SIGHUP. |
| `[[storage.instances]]` | array of tables | one `default` instance | Named roots; `name` and `type` (`fs`, `s3`, `webdav`, `copyparty`, `azure`, `ftp`, `sftp`) required in practice. `compression` is `none` (default), `zstd` or `gzip` for local `fs` whole blobs. |
| `[[quota]]` | array of tables | unset | `scope` (`namespace` / `instance`), `target` (exact name or glob), `limit` (bytesize). Reloadable on SIGHUP. |
| `[storage.cdc]` | table | disabled | `enabled`, `avg_chunk_bytes`, `backfill`, `backfill_delay_ms`. Per-instance `cdc` / `avg_chunk_bytes` override the global values. |

One server owns one SQLite control database; instances are isolated by derived ids and accounting keys. Capabilities drive validation: CDC is refused on backends that cannot hold chunk manifests, and compression is refused on remote backends (their sparse cache holds plaintext ranges). Compressed whole blobs are stored as `.blob.zst`/`.blob.gz` and inflated once into a local plaintext cache, so ranged reads still slice the right bytes; CDC chunked entries are never compressed. Remote backends store whole blobs with a sparse local read-through cache. `https` endpoints require `ca_pem`; SFTP can pin its host key with `known_hosts_file`. See [multi-storage.md](multi-storage.md).

### `[cluster]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | boolean | `false` | Off means a standalone node. |
| `listen` | `host:port` | `"0.0.0.0:8081"` | Dedicated mTLS peer listener, bound only when enabled. |
| `node_id` | string | unset | Human label; the node's identity is the SPKI fingerprint of its Ed25519 key. |
| `advertise_addr` | `host:port` | `cluster.listen` | Address peers dial for this node. |
| `mdns` | boolean | `true` | Advertise and browse `_cachette._tcp.local.` on the local link. |
| `seeds` | list of `host[:port]` | `[]` | Peers to contact directly; missing ports default to `cluster.listen`. |
| `seed_fingerprints` | map name -> hex | `{}` | Pinned peer fingerprints; other peers are TOFU-admitted when clustering is on. |
| `tiebreak` | `random` / `roundrobin` / `progressive` | `random` | Placement tie-break between equally loaded peers. |
| `cert_path` | path | `<storage.fs.path>/identity` | Identity directory; must not equal the storage root. |
| `heartbeat_interval` / `peer_timeout` | duration | `5` / `15` | Heartbeat cadence and peer staleness window. |

The peer wire is protocol **3**; v2 peers receive `426 Upgrade Required`. Quota rules and per-instance usage ride on heartbeats as rule consensus, not an enforced shared budget. See [cluster.md](cluster.md).

### `[log]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `level` | `trace` / `debug` / `info` / `warn` / `error` | `info` | Default tracing filter; an explicit `RUST_LOG` wins. |
| `format` | `text` / `json` | `text` | `json` emits one JSON object per line. |
| `file` | path | unset | Write the log here instead of stderr; parents are created and the file appended to. |

## Environment overrides

Names use `CACHETTE__SECTION__KEY` with a double underscore between segments and are case-insensitive. Nested sections keep their double underscores, e.g. `CACHETTE__STORAGE__FS__PATH`.

| Shape | How to write it | Example |
|---|---|---|
| Scalar | the raw text | `CACHETTE__SERVER__MAX_SIZE="1024"` |
| Boolean | `true` or `false` | `CACHETTE__CLUSTER__ENABLED="true"` |
| Integer | an unsigned integer | `CACHETTE__AUTH__JWT_TTL_SECONDS="300"` |
| List | comma-separated; spaces trimmed; empty items dropped | `CACHETTE__AUTH__TOKENS="token-one, token-two"` |
| `min_free` | a number or a string form | `CACHETTE__STORAGE__FS__MIN_FREE="20%"` |
| Map | a JSON object of string values | `CACHETTE__CLUSTER__SEED_FINGERPRINTS='{"cache-a":"AA11"}'` |

A bare unique key matches across sections, e.g. `CACHETTE__LISTEN`. An unknown `CACHETTE__*` variable is a hard error naming it; non-`CACHETTE` variables are ignored.

```bash
export CACHETTE__SERVER__LISTEN="0.0.0.0:8080"
export CACHETTE__SERVER__EXTERNAL_URL="https://cache.example.com"
export CACHETTE__SERVER__DATA_PATH="/var/lib/cachette/state"
export CACHETTE__STORAGE__FS__PATH="/var/lib/cachette"
export CACHETTE__STORAGE__FS__MIN_FREE="2GiB"
export CACHETTE__SERVER__MAX_SIZE="0"
export CACHETTE__AUTH__MODE="merge"
export CACHETTE__AUTH__SECRET="change-me-to-16-plus-chars"
export CACHETTE__LOG__LEVEL="info"
./cachette --print-config
```

## Validation rules

- `auth.secret` must be set (inline or via `secret_file`) and at least 16 characters to serve; `--print-config` bypasses the check.
- Each secret pair (`secret`/`secret_file`, `jwt_secret`/`jwt_secret_file`, forge `hmac_secret`/`hmac_secret_file`) is exclusive: setting both is a hard error naming the key.
- `server.listen` and `cluster.listen` must parse as `host:port` with bracketed IPv6 literals.
- `server.tls_cert` and `server.tls_key` are set together or not at all.
- `storage.fs.path` must not be empty; `cluster.cert_path` must not equal the storage root.
- Duplicate instance names, unknown route targets and malformed quota rules are rejected with the offending name.
- CDC requires a positive `avg_chunk_bytes`; `backfill_delay_ms`, `reservation_ttl` and `reservation_max_lifetime` must be greater than zero. `compression` must be `none`/`zstd`/`gzip`, and non-`none` is refused on remote instance types.

## Inspecting the resolved configuration

`--print-config` resolves the file and environment, applies derived defaults and prints JSON with every secret masked as `***`:

```bash
./cachette --config /etc/cachette/cachette.toml --print-config
```

## Live reload

`cachette serve` re-reads its config file on `SIGHUP` (Unix) without dropping connections. Reloadable in place:

- `[auth]` policy and forge blocks, including secrets and tokens.
- `[server]` admission knobs: `max_size`, `eviction`, `key_case`, `reservation_ttl`, `reservation_max_lifetime`, `max_chunk_bytes`, `max_concurrent_upload_bytes`, `drain_grace`, `rate_limit_mode` and `rate_limit_per_minute`.
- `[storage.routes]` and `[[quota]]` rules.
- `[log] level` — the active tracing filter is swapped in place.

Boot-only (restart to change): the listener, `data_path`, `trusted_proxies`, `strict_twirp`, the instance set, cluster wiring, and the boot-installed OIDC and runtime verifiers. A reloaded verifier section that differs from the boot one warns until restart. A malformed or invalid file is rejected and the previous config stays in effect.

## A fuller example

```toml
[server]
listen = "0.0.0.0:8080"
external_url = "https://cache.example.com"
data_path = "/var/lib/cachette/state"
max_size = 0
eviction = "lru"
reservation_ttl = 3600
reservation_max_lifetime = 86400

[auth]
mode = "merge"
secret = "change-me-to-16-plus-chars"

[auth.forge."ci"]
hmac_secret = "forge-secret-16-plus-chars"

[storage.fs]
path = "/var/lib/cachette"
min_free = "2GiB"

[storage.routes]
"ci|*" = "archive"

[storage.cdc]
enabled = true

[[storage.instances]]
name = "default"
type = "fs"
path = "/var/lib/cachette"

[[storage.instances]]
name = "archive"
type = "fs"
path = "/mnt/archive/cachette"

[[quota]]
scope = "namespace"
target = "*"
limit = "20GiB"

[cluster]
enabled = false
listen = "0.0.0.0:8081"

[log]
level = "info"
format = "text"
```
