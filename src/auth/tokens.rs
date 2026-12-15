//! Dynamic bearer-token store: SQLite-backed register/revoke/list.
//!
//! Lives in the same database file as the storage backend
//! (`server.data_path`) so tokens survive restarts. Every operation runs on
//! `spawn_blocking` — rusqlite is synchronous — and the connection is WAL-mode
//! with a busy timeout so the storage backend and the token store can share
//! the file.
//!
//! Only a BLAKE3 digest of a token is stored: a leaked index cannot be used to
//! authenticate. Legacy plaintext rows are hashed in place on open, so tokens
//! issued before this change keep working without re-registration.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use crate::auth::now_secs;

/// Failure modes for token-store operations.
#[derive(Debug, thiserror::Error)]
pub enum TokenStoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("token store task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}

/// Optional metadata attached at registration.
#[derive(Clone, Debug, Default)]
pub struct RegisterOptions {
    /// Unix second after which the token stops authenticating.
    pub expires_at: Option<i64>,
    pub scope: Option<String>,
    pub tenant: Option<String>,
}

/// One token row with its digest masked for display.
#[derive(Clone, Debug, Serialize)]
pub struct TokenInfo {
    /// First 12 hex characters of the digest, enough to tell rows apart.
    pub digest_prefix: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub scope: Option<String>,
    pub tenant: Option<String>,
    pub last_used_at: Option<i64>,
}

const NEW_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS tokens (\
     token_digest TEXT PRIMARY KEY, \
     created_at INTEGER NOT NULL, \
     expires_at INTEGER, \
     scope TEXT, \
     tenant TEXT, \
     last_used_at INTEGER);";

fn digest(token: &str) -> String {
    blake3::hash(token.as_bytes()).to_hex().to_string()
}

/// Sqlite-backed dynamic bearer tokens.
#[derive(Clone)]
pub struct TokenStore {
    conn: Arc<Mutex<Connection>>,
}

impl TokenStore {
    /// Open (creating if needed) the token table in `path`.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Self::init(Connection::open(path)?)
    }

    /// In-memory store for tests and `AppState::new()` defaults.
    pub fn open_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> rusqlite::Result<Self> {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(NEW_SCHEMA)?;
        // A v1.3 store has `token TEXT PRIMARY KEY, created_at`. Hash its rows
        // into the new columns and drop the plaintext table in one transaction.
        let legacy: Option<String> = conn
            .query_row(
                "SELECT name FROM pragma_table_info('tokens') WHERE name = 'token'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if legacy.is_some() {
            let old: Vec<(String, i64)> = {
                let mut stmt = conn.prepare("SELECT token, created_at FROM tokens")?;
                stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?
            };
            let tx = conn.transaction()?;
            tx.execute("DROP TABLE tokens", [])?;
            tx.execute_batch(NEW_SCHEMA)?;
            for (token, created_at) in old {
                tx.execute(
                    "INSERT OR IGNORE INTO tokens (token_digest, created_at) VALUES (?1, ?2)",
                    params![digest(&token), created_at],
                )?;
            }
            tx.commit()?;
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Register a token; re-registering an existing digest updates its
    /// metadata rather than extending creation time.
    pub async fn register(
        &self,
        token: &str,
        opts: RegisterOptions,
    ) -> Result<(), TokenStoreError> {
        let conn = self.conn.clone();
        let key = digest(token);
        tokio::task::spawn_blocking(move || -> rusqlite::Result<()> {
            let conn = conn.lock().expect("token store mutex poisoned");
            conn.execute(
                "INSERT INTO tokens (token_digest, created_at, expires_at, scope, tenant) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(token_digest) DO UPDATE SET \
                   expires_at = excluded.expires_at, scope = excluded.scope, tenant = excluded.tenant",
                params![key, now_secs(), opts.expires_at, opts.scope, opts.tenant],
            )?;
            Ok(())
        })
        .await??;
        Ok(())
    }

    /// Delete one token; revoking an unknown token is a no-op.
    pub async fn revoke(&self, token: &str) -> Result<(), TokenStoreError> {
        let conn = self.conn.clone();
        let key = digest(token);
        tokio::task::spawn_blocking(move || -> rusqlite::Result<()> {
            let conn = conn.lock().expect("token store mutex poisoned");
            conn.execute("DELETE FROM tokens WHERE token_digest = ?1", params![key])?;
            Ok(())
        })
        .await??;
        Ok(())
    }

    /// Delete every token.
    pub async fn revoke_all(&self) -> Result<(), TokenStoreError> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || -> rusqlite::Result<()> {
            let conn = conn.lock().expect("token store mutex poisoned");
            conn.execute("DELETE FROM tokens", [])?;
            Ok(())
        })
        .await??;
        Ok(())
    }

    /// List tokens with only a digest prefix exposed.
    pub async fn list(&self) -> Result<Vec<TokenInfo>, TokenStoreError> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || -> rusqlite::Result<Vec<TokenInfo>> {
            let conn = conn.lock().expect("token store mutex poisoned");
            let mut stmt = conn.prepare(
                "SELECT token_digest, created_at, expires_at, scope, tenant, last_used_at \
                 FROM tokens ORDER BY created_at, token_digest",
            )?;
            let rows = stmt.query_map([], |row| {
                let full: String = row.get(0)?;
                Ok(TokenInfo {
                    digest_prefix: full.chars().take(12).collect(),
                    created_at: row.get(1)?,
                    expires_at: row.get(2)?,
                    scope: row.get(3)?,
                    tenant: row.get(4)?,
                    last_used_at: row.get(5)?,
                })
            })?;
            rows.collect()
        })
        .await?
        .map_err(Into::into)
    }

    /// Whether `token` is currently registered and unexpired. Updates
    /// `last_used_at` on success. Fails closed on a database error.
    pub async fn is_valid(&self, token: &str) -> Result<bool, TokenStoreError> {
        let conn = self.conn.clone();
        let key = digest(token);
        tokio::task::spawn_blocking(move || -> rusqlite::Result<bool> {
            let conn = conn.lock().expect("token store mutex poisoned");
            let now = now_secs();
            let row: Option<(Option<i64>,)> = conn
                .query_row(
                    "SELECT expires_at FROM tokens WHERE token_digest = ?1",
                    params![key],
                    |row| Ok((row.get(0)?,)),
                )
                .optional()?;
            let valid = match row {
                None => false,
                Some((None,)) => true,
                Some((Some(at),)) => at <= 0 || now < at,
            };
            if valid {
                conn.execute(
                    "UPDATE tokens SET last_used_at = ?1 WHERE token_digest = ?2",
                    params![now, key],
                )?;
            }
            Ok(valid)
        })
        .await?
        .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tokens_are_stored_as_digests_and_expire() {
        let store = TokenStore::open_memory().expect("memory store");
        store
            .register("secret-token", Default::default())
            .await
            .expect("register");
        assert!(store.is_valid("secret-token").await.expect("valid"));
        assert!(!store.is_valid("wrong-token").await.expect("invalid"));
        {
            let conn = store.conn.lock().expect("lock");
            let raw: String = conn
                .query_row("SELECT token_digest FROM tokens", [], |row| row.get(0))
                .expect("digest row");
            assert_eq!(raw.len(), 64);
            assert_ne!(raw, "secret-token");
        }

        store
            .register(
                "short-lived",
                RegisterOptions {
                    expires_at: Some(now_secs() - 1),
                    ..Default::default()
                },
            )
            .await
            .expect("register expiring");
        assert!(!store.is_valid("short-lived").await.expect("expired"));

        let listed = store.list().await.expect("list");
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().all(|row| row.digest_prefix.len() == 12));
        store.revoke_all().await.expect("revoke all");
        assert!(store.list().await.expect("list").is_empty());
    }

    #[test]
    fn legacy_plaintext_tokens_are_hashed_on_open() {
        let dir = std::env::temp_dir().join(format!("cachette-tokens-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("tokens.db");
        {
            let conn = Connection::open(&path).expect("open legacy db");
            conn.execute_batch(
                "CREATE TABLE tokens (token TEXT PRIMARY KEY, created_at INTEGER NOT NULL); \
                 INSERT INTO tokens VALUES ('legacy-token', 123);",
            )
            .expect("legacy schema");
        }
        let store = TokenStore::open(&path).expect("open migrated store");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        assert!(
            runtime
                .block_on(store.is_valid("legacy-token"))
                .expect("valid")
        );
        let conn = store.conn.lock().expect("lock");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('tokens') WHERE name = 'token'",
                [],
                |row| row.get(0),
            )
            .expect("column check");
        assert_eq!(count, 0, "plaintext column dropped");
        drop(conn);
        std::fs::remove_dir_all(&dir).ok();
    }
}
