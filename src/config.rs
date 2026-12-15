//! Configuration: TOML file + `CACHETTE__*` env overrides + validation
//! (plan task 5).
//!
//! Load order: `--config <path>` (default [`default_config_file`] if present),
//! then environment variables (env wins). Unknown TOML keys and unknown
//! `CACHETTE__*` variables are hard errors. `auth.secret` is only required
//! to serve: `--print-config` succeeds without it (secrets render as `***`).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use crate::config::env::apply as apply_env;
pub(crate) use crate::config::validate::split_host_port;

mod duration;
mod env;
mod error;
pub mod example;
mod min_free;
mod quotas;
mod retention;
mod sections;
mod v13;
mod validate;

pub use error::ConfigError;
pub use min_free::MinFree;
pub(crate) use quotas::glob_matches;
pub use quotas::{Quotas, QuotasConfig};
pub use retention::{Retention, RetentionConfig, RetentionRule, RetentionRuleConfig};
pub use sections::*;
pub(crate) use v13::normalize;
pub use v13::{ForgeAuthConfig, QuotaRuleConfig, QuotaScope, StorageInstanceConfig, StorageKind};

/// Name of the config file looked for inside [`default_config_dir`].
pub const CONFIG_FILE_NAME: &str = "cachette.toml";

/// Platform default directory searched for `cachette.toml` when `--config`
/// is not passed:
///
/// * `*nix` (Linux/BSD/macOS): `/etc/cachette`
/// * Windows: `%APPDATA%\cachette` (falls back to
///   [`std::env::temp_dir`]`/cachette` when `APPDATA` is unset, e.g. on
///   service accounts)
/// * Docker: `/config` — the image's `CMD` passes `--config
///   /config/cachette.toml` explicitly, so no runtime Docker detection is
///   needed here.
#[must_use]
pub fn default_config_dir() -> PathBuf {
    default_config_dir_from(std::env::var_os("APPDATA").as_deref())
}

/// Pure core of [`default_config_dir`]: takes the (possibly absent) `%APPDATA%`
/// value so tests can exercise both branches without mutating process-global
/// environment.
fn default_config_dir_from(appdata: Option<&OsStr>) -> PathBuf {
    if cfg!(target_os = "windows") {
        let base = appdata.map_or_else(std::env::temp_dir, PathBuf::from);
        base.join("cachette")
    } else {
        PathBuf::from("/etc/cachette")
    }
}

/// Platform default config file: [`default_config_dir`]`/cachette.toml`.
#[must_use]
pub fn default_config_file() -> PathBuf {
    default_config_dir().join(CONFIG_FILE_NAME)
}

/// Fully resolved configuration: file, env, and derived defaults applied.
#[derive(Debug, Default, Serialize)]
pub struct Config {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub cache: CacheConfig,
    pub auth: AuthConfig,
    pub v1: V1Config,
    pub v2: V2Config,
    pub cluster: ClusterConfig,
    pub log: LogConfig,
    /// v1.3 top-level `[[quota]]` rules. Legacy `[storage.quotas]` is copied
    /// here at load time; runtime still reads the legacy table for now.
    pub quota: Vec<QuotaRuleConfig>,
    /// Resolved control-plane database file. Derived once at load time from
    /// `server.data_path` and the config file location.
    pub data_path: PathBuf,
}

impl Config {
    /// Serve-time gate: `auth.secret` must be set and at least 16 chars.
    /// `--print-config` deliberately skips this check.
    pub fn require_auth_secret(&self) -> Result<(), ConfigError> {
        match self.auth.secret.as_deref() {
            None => Err(ConfigError::MissingSecret),
            Some(secret) if secret.len() < 16 => {
                Err(ConfigError::ShortSecret { len: secret.len() })
            }
            Some(_) => Ok(()),
        }
    }

    /// Identity directory: resolved `cluster.cert_path`, defaulting to
    /// `<storage.fs.path>/identity` when unset (M6; also covers
    /// `Config::default`, which bypasses `resolve`).
    #[must_use]
    pub fn cert_path(&self) -> PathBuf {
        self.cluster.cert_path.clone().unwrap_or_else(|| {
            if self.data_path.as_os_str().is_empty() {
                self.storage.fs.path.join("identity")
            } else {
                self.state_dir().join("identity")
            }
        })
    }

    /// Directory holding the database and the other control-plane files.
    #[must_use]
    pub fn state_dir(&self) -> PathBuf {
        if self.data_path.as_os_str().is_empty() {
            self.storage.fs.path.clone()
        } else {
            self.data_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_path_buf()
        }
    }

    /// Resolve the configured `data_path` against a config file location. A
    /// final component ending in `.db` is used verbatim; anything else is a
    /// directory and gets `cachette.db` appended. With no configured path the
    /// config file's directory is used (or the platform default).
    #[must_use]
    pub fn data_path(&self, config_file: Option<&Path>) -> PathBuf {
        resolve_data_path(self.server.data_path.as_ref(), config_file)
    }

    /// Recompute the resolved database path after the config file location is
    /// known (only `load` needs this; `from_sources` has no path).
    pub(crate) fn set_config_path(&mut self, config_file: &Path) {
        let old_cert = self.state_dir().join("identity");
        self.data_path = self.data_path(Some(config_file));
        // A default cert path derived by `resolve` must follow the state dir;
        // an operator-supplied `cluster.cert_path` is left alone.
        if self.cluster.cert_path.as_deref() == Some(old_cert.as_path()) {
            self.cluster.cert_path = Some(self.state_dir().join("identity"));
        }
    }
}

fn resolve_data_path(raw: Option<&PathBuf>, config_file: Option<&Path>) -> PathBuf {
    let raw = raw
        .cloned()
        .unwrap_or_else(|| match config_file.and_then(Path::parent) {
            Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
            _ => default_config_dir(),
        });
    if raw
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.ends_with(".db"))
    {
        raw
    } else {
        raw.join("cachette.db")
    }
}

/// Load the config file (`--config <path>`, else [`default_config_file`] if
/// present) and overlay `CACHETTE__*` environment variables. An explicit
/// `--config` path always wins, even when the file does not exist (that is a
/// hard error rather than a fallback to the platform default).
pub fn load(cli_config: Option<PathBuf>) -> Result<Config, ConfigError> {
    let explicit = cli_config.is_some();
    let path = cli_config.unwrap_or_else(default_config_file);
    let raw = if explicit || path.exists() {
        Some(
            std::fs::read_to_string(&path).map_err(|err| ConfigError::ReadFile {
                path: path.display().to_string(),
                msg: err.to_string(),
            })?,
        )
    } else {
        None
    };
    let vars: Vec<(String, String)> = std::env::vars().collect();
    let env: Vec<(&str, &str)> = vars
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let mut config = from_sources(raw.as_deref(), &env)?;
    resolve_secret_files(&mut config, Some(&path))?;
    config.set_config_path(&path);
    Ok(config)
}

/// Fold the `*_file` secret variants into their inline counterparts. Kept
/// out of `from_sources` so the pure loader stays filesystem-free; `load()`
/// is the only path that can resolve a relative path against the config file.
fn resolve_secret_files(
    config: &mut Config,
    config_file: Option<&Path>,
) -> Result<(), ConfigError> {
    let base = config_file
        .and_then(Path::parent)
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let read = |path: &Path| {
        let full = if path.is_absolute() {
            path.to_path_buf()
        } else {
            base.join(path)
        };
        std::fs::read_to_string(&full)
            .map(|text| text.trim_end_matches(['\r', '\n']).to_owned())
            .map_err(|err| ConfigError::SecretFile {
                path: full.display().to_string(),
                msg: err.to_string(),
            })
    };
    match (config.auth.secret.take(), config.auth.secret_file.take()) {
        (Some(_), Some(_)) => {
            return Err(ConfigError::SecretXor {
                key: String::from("auth.secret"),
            });
        }
        (Some(secret), None) => config.auth.secret = Some(secret),
        (None, Some(path)) => config.auth.secret = Some(read(&path)?),
        (None, None) => {}
    }
    match (
        config.auth.jwt_secret.take(),
        config.auth.jwt_secret_file.take(),
    ) {
        (Some(_), Some(_)) => {
            return Err(ConfigError::SecretXor {
                key: String::from("auth.jwt_secret"),
            });
        }
        (Some(secret), None) => config.auth.jwt_secret = Some(secret),
        (None, Some(path)) => config.auth.jwt_secret = Some(read(&path)?),
        (None, None) => {}
    }
    for (forge, block) in &mut config.auth.forge {
        match (block.hmac_secret.take(), block.hmac_secret_file.take()) {
            (Some(_), Some(_)) => {
                return Err(ConfigError::SecretXor {
                    key: format!("auth.forge.{forge}.hmac_secret"),
                });
            }
            (Some(secret), None) => block.hmac_secret = Some(secret),
            (None, Some(path)) => block.hmac_secret = Some(read(&path)?),
            (None, None) => {}
        }
    }
    Ok(())
}

/// Runtime quota rules: the legacy table plus the v1.3 `[[quota]]` rules.
/// Both forms are validated at load time, so this only merges them.
pub fn runtime_quotas(config: &Config) -> Result<Quotas, ConfigError> {
    let mut quotas = config.storage.quotas.parse()?;
    quotas.apply_v13(&config.quota)?;
    Ok(quotas)
}

/// Parse `[storage.retention]` for the runtime; validation uses the same
/// routine so a validated config always parses here.
pub fn runtime_retention(config: &Config) -> Result<retention::Retention, ConfigError> {
    config.storage.retention.parse()
}

/// Pure loader core: TOML text + env pairs in, resolved `Config` out.
/// Injecting env pairs (instead of reading the process environment) keeps
/// the unit tests race-free. This deliberately does **not** read `*_file`
/// secrets; only [`load`] does that, so callers using this function directly
/// (tests, tooling) must not use the result to serve requests.
pub(crate) fn from_sources(
    file: Option<&str>,
    env: &[(&str, &str)],
) -> Result<Config, ConfigError> {
    let mut doc = match file {
        None => Value::Object(serde_json::Map::new()),
        Some(text) => {
            let table: toml::Table =
                toml::from_str(text).map_err(|err| ConfigError::Toml(err.to_string()))?;
            serde_json::to_value(&table).map_err(|err| ConfigError::Toml(err.to_string()))?
        }
    };
    apply_env(&mut doc, env)?;
    let object = doc
        .as_object_mut()
        .ok_or_else(|| ConfigError::Toml(String::from("top level must be a table")))?;
    v13::normalize(object);
    duration::normalize(object)?;
    let config = Config {
        server: take(object, "server")?,
        storage: take(object, "storage")?,
        cache: take(object, "cache")?,
        auth: take(object, "auth")?,
        v1: take(object, "v1")?,
        v2: take(object, "v2")?,
        cluster: take(object, "cluster")?,
        log: take(object, "log")?,
        quota: take(object, "quota")?,
        data_path: PathBuf::new(),
    };
    let mut config = config;
    // The pure loader has no config file location, so keep the legacy state
    // location. `load` overrides this once the real config path is known.
    config.data_path = match &config.server.data_path {
        Some(raw) => resolve_data_path(Some(raw), None),
        None => config.storage.fs.path.join("cachette.db"),
    };
    if let Some(key) = object.keys().next() {
        return Err(ConfigError::UnknownKey(key.clone()));
    }
    validate::validate(&config)?;
    Ok(resolve(config))
}

/// Deserialize one section out of the merged document; a missing section is
/// `T::default()`, and serde errors are prefixed with the section name.
fn take<T>(
    doc: &mut serde_json::Map<String, Value>,
    section: &'static str,
) -> Result<T, ConfigError>
where
    T: Default + serde::de::DeserializeOwned,
{
    match doc.remove(section) {
        Some(value) => serde_json::from_value::<T>(value).map_err(|err| ConfigError::InSection {
            section: section.to_owned(),
            msg: err.to_string(),
        }),
        None => Ok(T::default()),
    }
}

/// Derive spec defaults that depend on other fields (m5/M6 + v2 fallback).
fn resolve(mut config: Config) -> Config {
    if config.server.external_url.is_none() {
        config.server.external_url = default_external_url(&config.server.listen);
    }
    if config.cluster.advertise_addr.is_none() {
        config.cluster.advertise_addr = Some(config.cluster.listen.clone());
    }
    if config.cluster.cert_path.is_none() {
        // Identity follows the control-plane state directory (v1.3) or the
        // legacy storage root when no data path was resolved.
        config.cluster.cert_path = Some(config.cert_path());
    }
    if config.v2.jwt_secret.is_none() {
        config.v2.jwt_secret = config.auth.secret.clone();
    }
    config
}

/// `listen` -> runner-visible URL: wildcard hosts become loopback.
fn default_external_url(listen: &str) -> Option<String> {
    let (host, port) = split_host_port(listen)?;
    let host = match host {
        "0.0.0.0" => "127.0.0.1",
        "::" => "[::1]",
        other => other,
    };
    Some(format!("http://{host}:{port}"))
}

/// Render the resolved config as pretty JSON with secrets masked (`***`),
/// in deterministic key order (`serde_json` maps are `BTreeMap`s).
pub fn render_masked(config: &Config) -> Result<String, ConfigError> {
    let mut value =
        serde_json::to_value(config).map_err(|err| ConfigError::Internal(err.to_string()))?;
    if let Some(object) = value.as_object_mut() {
        if let Some(auth) = object.get_mut("auth").and_then(Value::as_object_mut) {
            if let Some(secret) = auth.get_mut("secret") {
                mask_string(secret);
            }
            if let Some(tokens) = auth.get_mut("tokens").and_then(Value::as_array_mut) {
                for token in tokens {
                    mask_string(token);
                }
            }
            if let Some(jwt_secret) = auth.get_mut("jwt_secret") {
                mask_string(jwt_secret);
            }
            if let Some(forges) = auth.get_mut("forge").and_then(Value::as_object_mut) {
                for block in forges.values_mut().filter_map(Value::as_object_mut) {
                    if let Some(secret) = block.get_mut("hmac_secret") {
                        mask_string(secret);
                    }
                }
            }
        }
        if let Some(instances) = object
            .get_mut("storage")
            .and_then(Value::as_object_mut)
            .and_then(|storage| storage.get_mut("instances"))
            .and_then(Value::as_array_mut)
        {
            for instance in instances.iter_mut().filter_map(Value::as_object_mut) {
                for key in ["access_key", "secret_key"] {
                    if let Some(secret) = instance.get_mut(key) {
                        mask_string(secret);
                    }
                }
            }
        }
        if let Some(v2) = object.get_mut("v2").and_then(Value::as_object_mut)
            && let Some(jwt_secret) = v2.get_mut("jwt_secret")
        {
            mask_string(jwt_secret);
        }
    }
    serde_json::to_string_pretty(&value).map_err(|err| ConfigError::Internal(err.to_string()))
}

fn mask_string(value: &mut Value) {
    if let Value::String(text) = value
        && !text.is_empty()
    {
        text.clear();
        text.push_str("***");
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SECRET: &str = "0123456789abcdef";

    #[test]
    fn smoke_env_overrides_defaults_and_secrets_are_masked() {
        let file = format!("[auth]\nsecret = \"{SECRET}\"\n[cache]\nmax_size = 100\n");
        let env = [
            ("CACHETTE__SERVER__LISTEN", "127.0.0.1:9999"),
            ("CACHETTE__AUTH__TOKENS", "a, b"),
            ("CACHETTE__CLUSTER__SEED_FINGERPRINTS", "{\"p1\":\"aa\"}"),
        ];
        let config = from_sources(Some(&file), &env).expect("config resolves");
        assert_eq!(config.server.listen, "127.0.0.1:9999");
        assert_eq!(
            config.server.external_url.as_deref(),
            Some("http://127.0.0.1:9999")
        );
        assert_eq!(config.cache.max_size, 100);
        assert_eq!(config.cache.eviction, Eviction::Lru);
        assert_eq!(config.storage.fs.min_free, MinFree::Fraction(0.2));
        assert_eq!(config.storage.fs.path, PathBuf::from("/var/lib/cachette"));
        assert_eq!(
            config.cluster.listen, "0.0.0.0:8081",
            "cluster listener keeps its own default; server.listen does not bleed over"
        );
        assert_eq!(
            config.cluster.advertise_addr.as_deref(),
            Some("0.0.0.0:8081"),
            "advertise defaults to the cluster listener address"
        );
        assert_eq!(
            config.cluster.cert_path.as_deref(),
            Some(std::path::Path::new("/var/lib/cachette/identity"))
        );
        assert_eq!(config.auth.tokens, vec!["a".to_owned(), "b".to_owned()]);
        assert_eq!(
            config
                .cluster
                .seed_fingerprints
                .get("p1")
                .map(String::as_str),
            Some("aa")
        );
        assert_eq!(config.v2.jwt_secret.as_deref(), Some(SECRET));
        config.require_auth_secret().expect("secret serves");
        let rendered = render_masked(&config).expect("renders");
        assert!(!rendered.contains(SECRET));
        assert!(rendered.contains("\"secret\": \"***\""));
        assert!(rendered.contains("\"jwt_secret\": \"***\""));
        assert!(rendered.contains("\"***\""));
    }

    #[test]
    fn smoke_rejects_unknown_key_names_it_and_short_secret_fails_serving() {
        let unknown =
            from_sources(Some("[server]\nlisten2 = \"x:1\"\n"), &[]).expect_err("unknown key");
        assert!(unknown.to_string().contains("listen2"));
        let unknown_env =
            from_sources(None, &[("CACHETTE__NOPE__X", "1")]).expect_err("unknown env");
        assert!(unknown_env.to_string().contains("CACHETTE__NOPE__X"));
        let short = from_sources(Some("[auth]\nsecret = \"short\"\n"), &[]).expect("parses");
        assert!(short.require_auth_secret().is_err());
    }

    #[test]
    fn smoke_min_free_forms_are_1024_based_and_resolved() {
        assert_eq!(
            MinFree::parse_str("2GiB").ok(),
            Some(MinFree::Bytes(2 * 1024 * 1024 * 1024))
        );
        assert_eq!(
            MinFree::parse_str("2GB").ok(),
            Some(MinFree::Bytes(2 * 1024 * 1024 * 1024))
        );
        assert_eq!(
            MinFree::parse_str("20%").unwrap().resolve(1_000_000),
            200_000
        );
        let bare = MinFree::parse_str("abc")
            .expect_err("rejects bare word")
            .to_string();
        assert!(bare.contains("min_free"));
        assert!(bare.contains("abc"));
    }

    #[test]
    fn print_config_masks_every_secret_field_but_keeps_structure() {
        let jwt_secret = "jwt-secret-value";
        let tokens = ["token-one", "token-two"];
        let mut config = Config::default();
        config.auth.secret = Some(SECRET.to_owned());
        config.auth.tokens = tokens.iter().map(|token| (*token).to_owned()).collect();
        config.v2.jwt_secret = Some(jwt_secret.to_owned());
        config.server.listen = String::from("127.0.0.1:9000");

        let rendered = render_masked(&config).expect("renders");
        assert!(!rendered.contains(SECRET), "auth.secret leaked: {rendered}");
        for token in tokens {
            assert!(!rendered.contains(token), "{token} leaked: {rendered}");
        }
        assert!(
            !rendered.contains(jwt_secret),
            "v2.jwt_secret leaked: {rendered}"
        );

        let parsed: Value = serde_json::from_str(&rendered).expect("valid JSON");
        assert_eq!(parsed["auth"]["secret"], "***");
        assert_eq!(parsed["auth"]["tokens"], json!(["***", "***"]));
        assert_eq!(parsed["v2"]["jwt_secret"], "***");
        assert_eq!(parsed["server"]["listen"], "127.0.0.1:9000");
    }

    /// `docs/shared-cache.md` §7: the mapping is `[storage.namespaces]`,
    /// identity -> namespace name, and its keys are validated.
    #[test]
    fn storage_namespace_mappings_parse_and_validate() {
        let config = from_sources(
            Some("[storage.namespaces]\n\"https://forge|owner/repo\" = \"shared\"\n"),
            &[],
        )
        .expect("mapping parses");
        assert_eq!(
            config
                .storage
                .namespaces
                .get("https://forge|owner/repo")
                .map(String::as_str),
            Some("shared")
        );

        let bad = from_sources(
            Some("[storage.namespaces]\n\"owner/repo\" = \"shared\"\n"),
            &[],
        )
        .expect_err("malformed key");
        assert!(
            matches!(&bad, ConfigError::NamespaceMappingKey { .. }),
            "unexpected error: {bad:?}"
        );
    }

    #[test]
    fn unknown_keys_in_sections_and_unknown_sections_are_rejected() {
        let in_section =
            from_sources(Some("[auth]\nunknown = 1\n"), &[]).expect_err("deny_unknown_fields");
        let message = in_section.to_string();
        assert!(message.contains("auth"), "{message}");
        assert!(message.contains("unknown"), "{message}");

        let top_level = from_sources(Some("[nope]\nx = 1\n"), &[]).expect_err("unknown section");
        assert!(
            matches!(&top_level, ConfigError::UnknownKey(key) if key == "nope"),
            "unexpected error: {top_level:?}"
        );
    }

    #[test]
    fn min_free_accepts_every_spec_form_from_toml_and_rejects_bad_ones() {
        let percent =
            from_sources(Some("[storage.fs]\nmin_free = \"20%\"\n"), &[]).expect("percent form");
        assert_eq!(percent.storage.fs.min_free, MinFree::Percent(20.0));

        let bytes =
            from_sources(Some("[storage.fs]\nmin_free = \"2GB\"\n"), &[]).expect("bytesize form");
        assert_eq!(
            bytes.storage.fs.min_free,
            MinFree::Bytes(2 * 1024 * 1024 * 1024)
        );

        let out_of_range = from_sources(Some("[storage.fs]\nmin_free = 1.5\n"), &[])
            .expect_err("fraction out of range");
        let message = out_of_range.to_string();
        assert!(message.contains("storage"), "{message}");
        assert!(message.contains("min_free"), "{message}");
    }

    #[test]
    fn cert_path_defaults_to_storage_identity_and_honours_override() {
        let mut config = Config::default();
        assert_eq!(
            config.cert_path(),
            PathBuf::from("/var/lib/cachette/identity")
        );
        config.cluster.cert_path = Some(PathBuf::from("/srv/ident"));
        assert_eq!(config.cert_path(), PathBuf::from("/srv/ident"));
    }

    #[test]
    fn secret_files_resolve_and_are_exclusive_with_inline_secrets() {
        let dir =
            std::env::temp_dir().join(format!("cachette-secret-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("hmac"), "file-secret-0123456789\n").expect("hmac file");
        std::fs::write(dir.join("jwt"), "jwt-secret-0123456789\r\n").expect("jwt file");

        let text = "[auth]\nsecret_file = \"hmac\"\njwt_secret_file = \"jwt\"\n\
                    [auth.forge.\"ci\"]\nhmac_secret_file = \"hmac\"\n";
        let mut config = from_sources(Some(text), &[]).expect("parses");
        resolve_secret_files(&mut config, Some(&dir.join("cachette.toml"))).expect("resolves");
        assert_eq!(
            config.auth.secret.as_deref(),
            Some("file-secret-0123456789")
        );
        assert_eq!(
            config.auth.jwt_secret.as_deref(),
            Some("jwt-secret-0123456789")
        );
        assert_eq!(
            config.auth.forge["ci"].hmac_secret.as_deref(),
            Some("file-secret-0123456789")
        );

        let mut both = from_sources(
            Some("[auth]\nsecret = \"inline\"\nsecret_file = \"hmac\"\n"),
            &[],
        )
        .expect("parses");
        assert!(matches!(
            resolve_secret_files(&mut both, Some(&dir.join("cachette.toml"))),
            Err(ConfigError::SecretXor { .. })
        ));
        let mut missing =
            from_sources(Some("[auth]\nsecret_file = \"nope\"\n"), &[]).expect("parses");
        assert!(matches!(
            resolve_secret_files(&mut missing, Some(&dir.join("cachette.toml"))),
            Err(ConfigError::SecretFile { .. })
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn example_fixture_parses_cleanly_and_matches_defaults() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("cachette.example.toml");
        let text = std::fs::read_to_string(&path).expect("cachette.example.toml exists");
        let config = from_sources(Some(&text), &[]).expect("example parses cleanly");
        assert_eq!(config.server.listen, "0.0.0.0:8080");
        assert_eq!(config.storage.fs.min_free, MinFree::Fraction(0.2));
        assert_eq!(
            config.auth.secret.as_deref(),
            Some("CHANGE_ME_MIN_16_CHARS")
        );
        assert_eq!(
            config.v2.jwt_secret.as_deref(),
            Some("CHANGE_ME_MIN_16_CHARS")
        );
        assert_eq!(config.cache.reservation_ttl_seconds, 3600);
        assert_eq!(config.server.max_chunk_bytes, 64 * 1024 * 1024);
        config.require_auth_secret().expect("fixture secret serves");
        let rendered = render_masked(&config).expect("example renders masked");
        assert!(!rendered.contains("CHANGE_ME_MIN_16_CHARS"));
    }

    #[test]
    fn duration_strings_and_legacy_key_spellings_are_accepted() {
        let text = r#"
[server]
listen = "127.0.0.1:8080"
drain_grace = "45s"

[cache]
reservation_ttl = "2h"
reservation_max_lifetime = "1d"

[auth]
secret = "CHANGE_ME_MIN_16_CHARS"
hmac_max_age = "10m"
hmac_leeway = 5
"#;
        let config = from_sources(Some(text), &[]).expect("duration strings parse");
        assert_eq!(config.server.drain_grace_seconds, 45);
        assert_eq!(config.cache.reservation_ttl_seconds, 2 * 3600);
        assert_eq!(config.cache.reservation_max_lifetime_seconds, 86400);
        assert_eq!(config.auth.hmac_max_age_seconds, 600);
        assert_eq!(config.auth.hmac_leeway_seconds, 5);

        // The old `*_seconds` spellings remain accepted aliases.
        let legacy = r#"
[cache]
reservation_ttl_seconds = "3m"
reservation_max_lifetime_seconds = "1w"
"#;
        let config = from_sources(Some(legacy), &[]).expect("legacy keys parse");
        assert_eq!(config.cache.reservation_ttl_seconds, 180);
        assert_eq!(config.cache.reservation_max_lifetime_seconds, 604800);

        let bad = "[cache]\nreservation_ttl = \"7q\"\n";
        assert!(
            from_sources(Some(bad), &[]).is_err(),
            "junk unit is rejected"
        );
    }

    #[test]
    fn default_config_file_ends_with_cachette_toml() {
        let file = default_config_file();
        assert_eq!(file.file_name(), Some(OsStr::new(CONFIG_FILE_NAME)));
        assert_eq!(file, default_config_dir().join(CONFIG_FILE_NAME));
    }

    #[cfg(windows)]
    #[test]
    fn windows_default_config_dir_uses_appdata() {
        let dir = default_config_dir_from(Some(OsStr::new(r"C:\Users\x\AppData\Roaming")));
        assert_eq!(
            dir,
            PathBuf::from(r"C:\Users\x\AppData\Roaming").join("cachette")
        );
        assert!(dir.ends_with("cachette"));

        // `APPDATA` unset → temp-dir fallback, still a `.../cachette` dir.
        let fallback = default_config_dir_from(None);
        assert!(fallback.ends_with("cachette"));
        assert!(fallback.starts_with(std::env::temp_dir()));
    }

    #[cfg(windows)]
    #[test]
    fn windows_default_config_file_is_under_appdata() {
        let appdata = r"C:\Users\x\AppData\Roaming";
        assert_eq!(
            default_config_dir_from(Some(OsStr::new(appdata))).join(CONFIG_FILE_NAME),
            PathBuf::from(appdata)
                .join("cachette")
                .join("cachette.toml")
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_default_config_dir_is_etc_cachette() {
        // The `appdata` argument is ignored on *nix; both forms resolve to the
        // fixed system path.
        assert_eq!(
            default_config_dir_from(None),
            PathBuf::from("/etc/cachette")
        );
        assert_eq!(
            default_config_dir_from(Some(OsStr::new("/ignored"))),
            PathBuf::from("/etc/cachette")
        );
        assert_eq!(
            default_config_file(),
            PathBuf::from("/etc/cachette/cachette.toml")
        );
    }

    #[test]
    fn explicit_config_path_overrides_the_default() {
        let dir = std::env::temp_dir().join(format!(
            "cachette-config-test-explicit-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("custom.toml");
        std::fs::write(&path, "[cache]\nmax_size = 4242\n").expect("write custom config");

        let config = load(Some(path.clone())).expect("explicit config loads");
        assert_eq!(config.cache.max_size, 4242);

        // An explicit but missing path must be an error, NOT a silent fallback
        // to the platform default file.
        load(Some(dir.join("missing.toml"))).expect_err("explicit missing path is an error");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn v13_state_paths_follow_the_config_file_or_explicit_db() {
        let dir = std::env::temp_dir().join(format!("cachette-state-paths-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let config_file = dir.join("cachette.toml");
        // A v1.3 config (explicit instances) so the legacy data_path derivation
        // does not apply and the config-file default can be observed.
        let base = "[server]\nlisten = \"127.0.0.1:0\"\n\n[[storage.instances]]\nname = 'default'\ntype = 'fs'\npath = '/tmp/cache-payload'\n\n[auth]\nsecret = \"0123456789abcdef\"\n";
        std::fs::write(&config_file, base).expect("write config");

        let config = load(Some(config_file.clone())).expect("load config");
        assert_eq!(config.data_path, dir.join("cachette.db"));
        assert_eq!(config.state_dir(), dir);
        assert_eq!(config.cert_path(), dir.join("identity"));

        let explicit_db = dir.join("custom.db");
        let with_db = format!(
            "[server]\ndata_path = '{}'\n{}",
            explicit_db.display(),
            base.trim_start_matches("[server]\n")
        );
        std::fs::write(&config_file, with_db).expect("write config");
        let config = load(Some(config_file.clone())).expect("load config");
        assert_eq!(config.data_path, explicit_db);
        assert_eq!(config.state_dir(), dir);

        std::fs::remove_dir_all(&dir).ok();
    }
}
