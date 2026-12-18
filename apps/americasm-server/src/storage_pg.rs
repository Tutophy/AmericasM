//! Optional PostgreSQL storage configuration, redacted DSN parser, key-value store trait,
//! and Postgres-compatible DDL schema parity matching SQLite WAL v7 tables.
//!
//! Zero-config default: when `ServerConfig::database_url` is `None`, the server uses its
//! built-in off-tick SQLite WAL database (`americasm.db`) with zero external setup.
//! Operators scaling to multi-node clusters can supply `postgres://...` or `postgresql://...`
//! in `server.toml` (`database_url`).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::CURRENT_SCHEMA_VERSION;

/// Default TCP port for PostgreSQL connections.
pub const DEFAULT_POSTGRES_PORT: u16 = 5432;

/// Default MySQL / MariaDB TCP port.
pub const DEFAULT_MYSQL_PORT: u16 = 3306;

/// Canonical set of core tables guaranteed by the PostgreSQL v7 parity schema.
pub const POSTGRES_REQUIRED_TABLES: &[&str] = &[
    "schema_migrations",
    "players",
    "characters",
    "economy_accounts",
    "ace_principals",
    "ace_rules",
    "bans",
    "whitelist",
    "world_vehicles",
    "world_props",
    "resource_kv",
];

/// Supported persistence backend flavors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageBackendKind {
    Sqlite,
    Postgres,
    MySql,
}

impl fmt::Display for StorageBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite => f.write_str("sqlite"),
            Self::Postgres => f.write_str("postgres"),
            Self::MySql => f.write_str("mysql"),
        }
    }
}

/// Errors returned when parsing or validating a [`StorageDsn`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageDsnError {
    Empty,
    ControlCharacters,
    UnsupportedScheme(String),
    MissingHost,
    InvalidHost(String),
    InvalidPort(String),
    MissingDatabase,
    InvalidDatabase(String),
    InvalidSqlitePath(String),
}

impl fmt::Display for StorageDsnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("database_url must not be empty"),
            Self::ControlCharacters => {
                f.write_str("database_url must not contain CRLF or ASCII control characters")
            }
            Self::UnsupportedScheme(s) => {
                write!(
                    f,
                    "unsupported database_url scheme '{s}' (expected sqlite://, postgres://, postgresql://, mysql:// or mariadb://)"
                )
            }
            Self::MissingHost => f.write_str("database_url is missing a host"),
            Self::InvalidHost(h) => write!(f, "invalid database host '{h}'"),
            Self::InvalidPort(p) => write!(f, "invalid database port '{p}' (expected 1..=65535)"),
            Self::MissingDatabase => f.write_str("database_url is missing /<database>"),
            Self::InvalidDatabase(d) => write!(f, "invalid database name '{d}'"),
            Self::InvalidSqlitePath(p) => write!(f, "invalid sqlite path '{p}'"),
        }
    }
}

impl std::error::Error for StorageDsnError {}

impl StorageDsnError {
    /// Drops any text copied from the DSN (audit info-01). Used when the DSN carries userinfo,
    /// because a malformed password can shift into the host, port or database part.
    fn without_dsn_text(self) -> Self {
        const REDACTED: &str = "<redacted>";
        match self {
            Self::InvalidHost(_) => Self::InvalidHost(REDACTED.to_owned()),
            Self::InvalidPort(_) => Self::InvalidPort(REDACTED.to_owned()),
            Self::InvalidDatabase(_) => Self::InvalidDatabase(REDACTED.to_owned()),
            other => other,
        }
    }
}

/// Parsed and validated storage connection DSN.
///
/// Both [`fmt::Display`] and [`fmt::Debug`] **always** redact any PostgreSQL password as `***`
/// so credentials can never leak into server logs, crash reports, or admin panel diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub enum StorageDsn {
    Sqlite {
        path: PathBuf,
        in_memory: bool,
    },
    Postgres {
        host: String,
        port: u16,
        database: String,
        username: Option<String>,
        password: Option<String>,
        ssl_mode: Option<String>,
        params: BTreeMap<String, String>,
    },
    /// `mysql://` or `mariadb://` (the same protocol; told apart once connected).
    MySql {
        host: String,
        port: u16,
        database: String,
        username: Option<String>,
        password: Option<String>,
        /// `ssl-mode` (or `sslmode`) from the query string.
        ssl_mode: Option<String>,
        params: BTreeMap<String, String>,
        /// Written as `mariadb://`.
        mariadb: bool,
    },
}

impl StorageDsn {
    /// Parses and strictly validates a `sqlite://`, `postgres://`, `postgresql://`, `mysql://` or
    /// `mariadb://` DSN.
    pub fn parse(raw: &str) -> Result<Self, StorageDsnError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(StorageDsnError::Empty);
        }
        if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(StorageDsnError::ControlCharacters);
        }

        // Handle SQLite shorthand `sqlite::memory:` as well as `sqlite://...`.
        if trimmed.eq_ignore_ascii_case("sqlite::memory:")
            || trimmed.eq_ignore_ascii_case("sqlite://:memory:")
        {
            return Ok(Self::Sqlite {
                path: PathBuf::from(":memory:"),
                in_memory: true,
            });
        }

        let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
            return Err(StorageDsnError::UnsupportedScheme(
                "<missing-scheme-redacted>".to_owned(),
            ));
        };
        let scheme = scheme_raw.to_ascii_lowercase();

        match scheme.as_str() {
            "sqlite" => Self::parse_sqlite(rest),
            "postgres" | "postgresql" => {
                Self::parse_postgres(rest, DEFAULT_POSTGRES_PORT).map_err(|err| {
                    if rest.contains('@') {
                        err.without_dsn_text()
                    } else {
                        err
                    }
                })
            }
            "mysql" | "mariadb" => match Self::parse_postgres(rest, DEFAULT_MYSQL_PORT) {
                Ok(Self::Postgres {
                    host,
                    port,
                    database,
                    username,
                    password,
                    params,
                    ..
                }) => Ok(Self::MySql {
                    ssl_mode: params
                        .iter()
                        .find(|(k, _)| {
                            k.eq_ignore_ascii_case("ssl-mode") || k.eq_ignore_ascii_case("sslmode")
                        })
                        .map(|(_, v)| v.clone()),
                    host,
                    port,
                    database,
                    username,
                    password,
                    params,
                    mariadb: scheme == "mariadb",
                }),
                Ok(_) => Err(StorageDsnError::MissingHost),
                Err(err) if rest.contains('@') => Err(err.without_dsn_text()),
                Err(err) => Err(err),
            },
            other => Err(StorageDsnError::UnsupportedScheme(other.to_owned())),
        }
    }

    fn parse_sqlite(rest: &str) -> Result<Self, StorageDsnError> {
        let path_part = rest.split('?').next().unwrap_or("");
        if path_part.is_empty() {
            return Err(StorageDsnError::InvalidSqlitePath(
                "missing file path".to_owned(),
            ));
        }
        if path_part.eq_ignore_ascii_case(":memory:") {
            return Ok(Self::Sqlite {
                path: PathBuf::from(":memory:"),
                in_memory: true,
            });
        }
        if path_part.contains('\0') {
            return Err(StorageDsnError::ControlCharacters);
        }
        let pb = PathBuf::from(path_part);
        if pb.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(StorageDsnError::InvalidSqlitePath(
                "parent directory traversal ('..') is not allowed".to_owned(),
            ));
        }
        Ok(Self::Sqlite {
            path: pb,
            in_memory: false,
        })
    }

    fn parse_postgres(rest: &str, default_port: u16) -> Result<Self, StorageDsnError> {
        let (authority_and_path, query_opt) = match rest.split_once('?') {
            Some((before, query)) => (before, Some(query)),
            None => (rest, None),
        };
        let (authority, path_raw) = match authority_and_path.split_once('/') {
            Some((auth, path)) => (auth, path),
            None => return Err(StorageDsnError::MissingDatabase),
        };
        if path_raw.contains('#') || query_opt.is_some_and(|q| q.contains('#')) {
            return Err(StorageDsnError::InvalidDatabase(
                "URL fragments ('#') are not permitted in database_url".to_owned(),
            ));
        }

        // Parse optional userinfo (`user` or `user:pass`) using rsplit_once('@') so a password
        // containing '@' still separates cleanly from host[:port].
        let (username, password, host_port) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                if userinfo.is_empty() {
                    (None, None, hp)
                } else if let Some((u, p)) = userinfo.split_once(':') {
                    let user = if u.is_empty() {
                        None
                    } else {
                        Some(u.to_owned())
                    };
                    let pass = Some(p.to_owned());
                    (user, pass, hp)
                } else {
                    (Some(userinfo.to_owned()), None, hp)
                }
            }
            None => (None, None, authority),
        };

        let (host, port) = parse_pg_host_port(host_port, default_port)?;

        let database = path_raw.trim();
        if database.is_empty() {
            return Err(StorageDsnError::MissingDatabase);
        }
        if database.contains('/')
            || database.contains('\\')
            || database.bytes().any(|b| b.is_ascii_whitespace())
        {
            return Err(StorageDsnError::InvalidDatabase(database.to_owned()));
        }

        let mut params = BTreeMap::new();
        let mut ssl_mode = None;
        if let Some(q) = query_opt {
            for pair in q.split('&').filter(|s| !s.is_empty()) {
                if let Some((k, v)) = pair.split_once('=') {
                    let key = k.trim().to_owned();
                    let val = v.trim().to_owned();
                    if key.eq_ignore_ascii_case("sslmode") && !val.is_empty() {
                        ssl_mode = Some(val.clone());
                    }
                    if !key.is_empty() {
                        params.insert(key, val);
                    }
                }
            }
        }

        Ok(Self::Postgres {
            host,
            port,
            database: database.to_owned(),
            username,
            password,
            ssl_mode,
            params,
        })
    }

    /// Returns the backend kind (`Sqlite` or `Postgres`).
    pub const fn backend_kind(&self) -> StorageBackendKind {
        match self {
            Self::Sqlite { .. } => StorageBackendKind::Sqlite,
            Self::Postgres { .. } => StorageBackendKind::Postgres,
            Self::MySql { .. } => StorageBackendKind::MySql,
        }
    }

    /// Returns a log-safe string representation with any password redacted as `***`.
    pub fn redacted_url(&self) -> String {
        match self {
            Self::Sqlite { path, in_memory } => {
                if *in_memory {
                    "sqlite://:memory:".to_owned()
                } else {
                    format!("sqlite://{}", path.display())
                }
            }
            Self::Postgres {
                host,
                port,
                database,
                username,
                password,
                params,
                ..
            }
            | Self::MySql {
                host,
                port,
                database,
                username,
                password,
                params,
                ..
            } => {
                let mut out = String::from(match self {
                    Self::MySql { mariadb: true, .. } => "mariadb://",
                    Self::MySql { .. } => "mysql://",
                    _ => "postgres://",
                });
                if let Some(user) = username {
                    out.push_str(user);
                    if password.is_some() {
                        out.push_str(":***");
                    }
                    out.push('@');
                } else if password.is_some() {
                    out.push_str(":***@");
                }
                if host.contains(':') {
                    out.push('[');
                    out.push_str(host);
                    out.push(']');
                } else {
                    out.push_str(host);
                }
                out.push(':');
                out.push_str(&port.to_string());
                out.push('/');
                out.push_str(database);
                if !params.is_empty() {
                    out.push('?');
                    for (idx, (k, v)) in params.iter().enumerate() {
                        if idx > 0 {
                            out.push('&');
                        }
                        out.push_str(k);
                        out.push('=');
                        // Only values known to be harmless are printed (audit info-01).
                        if matches!(
                            k.to_ascii_lowercase().as_str(),
                            "sslmode"
                                | "ssl-mode"
                                | "connect_timeout"
                                | "application_name"
                                | "target_session_attrs"
                        ) {
                            out.push_str(v);
                        } else {
                            out.push_str("***");
                        }
                    }
                }
                out
            }
        }
    }

    /// Builds a log-safe [`StorageBackendInfo`] summary for startup cards and diagnostics.
    pub fn backend_info(&self, zero_config_default: bool) -> StorageBackendInfo {
        StorageBackendInfo {
            kind: self.backend_kind(),
            redacted_target: self.redacted_url(),
            schema_version: CURRENT_SCHEMA_VERSION,
            zero_config_default,
        }
    }
}

impl fmt::Display for StorageDsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted_url())
    }
}

impl fmt::Debug for StorageDsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite { path, in_memory } => f
                .debug_struct("StorageDsn::Sqlite")
                .field("path", path)
                .field("in_memory", in_memory)
                .finish(),
            Self::Postgres {
                host,
                port,
                database,
                username,
                password,
                ssl_mode,
                params,
            } => f
                .debug_struct("StorageDsn::Postgres")
                .field("host", host)
                .field("port", port)
                .field("database", database)
                .field("username", username)
                .field("password", &password.as_ref().map(|_| "***"))
                .field("ssl_mode", ssl_mode)
                .field("params_count", &params.len())
                .finish(),
            Self::MySql {
                host,
                port,
                database,
                username,
                password,
                ssl_mode,
                params,
                mariadb,
            } => f
                .debug_struct("StorageDsn::MySql")
                .field("host", host)
                .field("port", port)
                .field("database", database)
                .field("username", username)
                .field("password", &password.as_ref().map(|_| "***"))
                .field("ssl_mode", ssl_mode)
                .field("params_count", &params.len())
                .field("mariadb", mariadb)
                .finish(),
        }
    }
}

fn parse_pg_host_port(
    host_port: &str,
    default_port: u16,
) -> Result<(String, u16), StorageDsnError> {
    if host_port.is_empty() {
        return Err(StorageDsnError::MissingHost);
    }

    if let Some(after_bracket) = host_port.strip_prefix('[') {
        let Some((ipv6, rest)) = after_bracket.split_once(']') else {
            return Err(StorageDsnError::InvalidHost(host_port.to_owned()));
        };
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(StorageDsnError::InvalidHost(ipv6.to_owned()));
        }
        let port = if rest.is_empty() {
            default_port
        } else if let Some(p_str) = rest.strip_prefix(':') {
            parse_valid_port(p_str)?
        } else {
            return Err(StorageDsnError::InvalidPort(rest.to_owned()));
        };
        return Ok((ipv6.to_owned(), port));
    }

    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p_str)) => (h, parse_valid_port(p_str)?),
        None => (host_port, default_port),
    };

    if host.is_empty() {
        return Err(StorageDsnError::MissingHost);
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(StorageDsnError::InvalidHost(host.to_owned()));
    }
    Ok((host.to_owned(), port))
}

fn parse_valid_port(s: &str) -> Result<u16, StorageDsnError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StorageDsnError::InvalidPort(s.to_owned()));
    }
    let port = s
        .parse::<u16>()
        .map_err(|_| StorageDsnError::InvalidPort(s.to_owned()))?;
    if port == 0 {
        return Err(StorageDsnError::InvalidPort(s.to_owned()));
    }
    Ok(port)
}

/// Safe, redacted metadata describing the active storage backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageBackendInfo {
    pub kind: StorageBackendKind,
    pub redacted_target: String,
    pub schema_version: i64,
    pub zero_config_default: bool,
}

/// Resolves `database_url` (or falls back to the zero-config SQLite path) into a validated
/// [`StorageDsn`] and [`StorageBackendInfo`].
pub fn resolve_storage_backend(
    database_url: Option<&str>,
    fallback_sqlite_path: &std::path::Path,
) -> Result<(StorageDsn, StorageBackendInfo), StorageDsnError> {
    match database_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(url) => {
            let dsn = StorageDsn::parse(url)?;
            let info = dsn.backend_info(false);
            Ok((dsn, info))
        }
        None => {
            let dsn = StorageDsn::Sqlite {
                path: fallback_sqlite_path.to_path_buf(),
                in_memory: false,
            };
            let info = dsn.backend_info(true);
            Ok((dsn, info))
        }
    }
}

/// Errors produced by [`KeyValueStore`] backends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageError {
    InvalidNamespace(String),
    InvalidKey(String),
    Backend(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNamespace(ns) => write!(f, "invalid KV namespace '{ns}'"),
            Self::InvalidKey(k) => write!(f, "invalid KV key '{k}'"),
            Self::Backend(msg) => write!(f, "storage backend error: {msg}"),
        }
    }
}

impl std::error::Error for StorageError {}

fn validate_kv_ident(val: &str, is_namespace: bool) -> Result<(), StorageError> {
    if val.is_empty() || val.len() > 256 || val.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(if is_namespace {
            StorageError::InvalidNamespace(val.to_owned())
        } else {
            StorageError::InvalidKey(val.to_owned())
        });
    }
    Ok(())
}

/// Backend-agnostic persistent key-value store abstraction for resource state (`resource_kv`),
/// backed by SQLite WAL by default or PostgreSQL when configured.
pub trait KeyValueStore: Send + Sync {
    fn backend_info(&self) -> StorageBackendInfo;
    fn get(&self, namespace: &str, key: &str) -> Result<Option<String>, StorageError>;
    fn set(&self, namespace: &str, key: &str, value: &str) -> Result<(), StorageError>;
    fn delete(&self, namespace: &str, key: &str) -> Result<bool, StorageError>;
    fn list_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> Result<Vec<(String, String)>, StorageError>;
}

/// Zero-dependency SQLite-backed implementation of [`KeyValueStore`] over the `resource_kv` table.
pub struct SqliteKeyValueStore {
    conn: Mutex<Connection>,
    info: StorageBackendInfo,
}

impl SqliteKeyValueStore {
    /// Opens an in-memory SQLite KV store (ideal for unit tests and ephemeral servers).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| StorageError::Backend(format!("sqlite open_in_memory failed: {e}")))?;
        let dsn = StorageDsn::Sqlite {
            path: PathBuf::from(":memory:"),
            in_memory: true,
        };
        Self::init(conn, dsn.backend_info(true))
    }

    /// Opens a file-backed SQLite WAL KV store at `path`.
    pub fn open_file(path: &std::path::Path) -> Result<Self, StorageError> {
        crate::config::precreate_private_db_file(path);
        let conn = Connection::open(path)
            .map_err(|e| StorageError::Backend(format!("sqlite open failed: {e}")))?;
        let _ = conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
        let dsn = StorageDsn::Sqlite {
            path: path.to_path_buf(),
            in_memory: false,
        };
        Self::init(conn, dsn.backend_info(true))
    }

    fn init(conn: Connection, info: StorageBackendInfo) -> Result<Self, StorageError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS resource_kv (
                 namespace TEXT NOT NULL,
                 kv_key TEXT NOT NULL,
                 kv_value TEXT NOT NULL,
                 updated_unix_secs INTEGER NOT NULL,
                 PRIMARY KEY (namespace, kv_key)
             );",
        )
        .map_err(|e| StorageError::Backend(format!("resource_kv init failed: {e}")))?;
        Ok(Self {
            conn: Mutex::new(conn),
            info,
        })
    }
}

impl KeyValueStore for SqliteKeyValueStore {
    fn backend_info(&self) -> StorageBackendInfo {
        self.info.clone()
    }

    fn get(&self, namespace: &str, key: &str) -> Result<Option<String>, StorageError> {
        validate_kv_ident(namespace, true)?;
        validate_kv_ident(key, false)?;
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Backend("sqlite mutex poisoned".to_owned()))?;
        guard
            .query_row(
                "SELECT kv_value FROM resource_kv WHERE namespace = ?1 AND kv_key = ?2",
                params![namespace, key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StorageError::Backend(format!("kv get failed: {e}")))
    }

    fn set(&self, namespace: &str, key: &str, value: &str) -> Result<(), StorageError> {
        validate_kv_ident(namespace, true)?;
        validate_kv_ident(key, false)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Backend("sqlite mutex poisoned".to_owned()))?;
        guard
            .execute(
                "INSERT INTO resource_kv (namespace, kv_key, kv_value, updated_unix_secs)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(namespace, kv_key) DO UPDATE SET
                     kv_value = excluded.kv_value,
                     updated_unix_secs = excluded.updated_unix_secs",
                params![namespace, key, value, now],
            )
            .map_err(|e| StorageError::Backend(format!("kv set failed: {e}")))?;
        Ok(())
    }

    fn delete(&self, namespace: &str, key: &str) -> Result<bool, StorageError> {
        validate_kv_ident(namespace, true)?;
        validate_kv_ident(key, false)?;
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Backend("sqlite mutex poisoned".to_owned()))?;
        let rows = guard
            .execute(
                "DELETE FROM resource_kv WHERE namespace = ?1 AND kv_key = ?2",
                params![namespace, key],
            )
            .map_err(|e| StorageError::Backend(format!("kv delete failed: {e}")))?;
        Ok(rows > 0)
    }

    fn list_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> Result<Vec<(String, String)>, StorageError> {
        validate_kv_ident(namespace, true)?;
        if prefix.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(StorageError::InvalidKey(prefix.to_owned()));
        }
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Backend("sqlite mutex poisoned".to_owned()))?;
        let mut stmt = guard
            .prepare(
                "SELECT kv_key, kv_value FROM resource_kv
                 WHERE namespace = ?1
                 ORDER BY kv_key ASC",
            )
            .map_err(|e| StorageError::Backend(format!("kv list prepare failed: {e}")))?;
        let rows = stmt
            .query_map(params![namespace], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| StorageError::Backend(format!("kv list query failed: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            let (k, v) = item.map_err(|e| StorageError::Backend(format!("kv list row: {e}")))?;
            if k.starts_with(prefix) {
                out.push((k, v));
            }
        }
        Ok(out)
    }
}

/// A single PostgreSQL schema migration step matching SQLite WAL v7 parity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostgresMigration {
    pub version: i64,
    pub name: &'static str,
    pub ddl: &'static str,
}

/// Ordered PostgreSQL-compatible DDL migrations with full parity against SQLite WAL v7 tables
/// (`schema_migrations`, `players`, `characters`, `economy_accounts`, `ace_principals`,
/// `ace_rules`, `bans`, `whitelist`, `world_vehicles`, `world_props`, `resource_kv`).
pub const POSTGRES_MIGRATIONS_V7: &[PostgresMigration] = &[
    PostgresMigration {
        version: 1,
        name: "001_initial_core_tables",
        ddl: "\
CREATE TABLE IF NOT EXISTS schema_migrations (
    version BIGINT PRIMARY KEY,
    name TEXT NOT NULL,
    applied_unix_secs BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS players (
    cta_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    first_seen_unix_secs BIGINT NOT NULL,
    last_seen_unix_secs BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS characters (
    cta_id TEXT PRIMARY KEY,
    locked BOOLEAN NOT NULL DEFAULT FALSE,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    ped_model BIGINT NOT NULL,
    hair_style INTEGER NOT NULL,
    hair_color INTEGER NOT NULL,
    beard_style INTEGER NOT NULL,
    top_drawable INTEGER NOT NULL,
    top_texture INTEGER NOT NULL,
    pants_drawable INTEGER NOT NULL,
    pants_texture INTEGER NOT NULL,
    shoes_drawable INTEGER NOT NULL,
    shoes_texture INTEGER NOT NULL,
    accessories_drawable INTEGER NOT NULL,
    accessories_texture INTEGER NOT NULL,
    updated_unix_secs BIGINT NOT NULL,
    hat INTEGER NOT NULL DEFAULT 0,
    glasses INTEGER NOT NULL DEFAULT 0,
    undershirt INTEGER NOT NULL DEFAULT 0,
    outfit BIGINT NOT NULL DEFAULT 0,
    settings TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS economy_accounts (
    cta_id TEXT PRIMARY KEY,
    cash BIGINT NOT NULL,
    bank BIGINT NOT NULL,
    max_weight DOUBLE PRECISION NOT NULL,
    weapons_csv TEXT NOT NULL,
    items_csv TEXT NOT NULL,
    custom_accounts_csv TEXT NOT NULL DEFAULT '',
    updated_unix_secs BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS bans (
    id BIGSERIAL PRIMARY KEY,
    identity_id TEXT,
    ip TEXT,
    reason TEXT NOT NULL,
    created_unix_secs BIGINT NOT NULL,
    expires_unix_secs BIGINT
);",
    },
    PostgresMigration {
        version: 3,
        name: "003_whitelist_table",
        ddl: "\
CREATE TABLE IF NOT EXISTS whitelist (
    cta_id TEXT PRIMARY KEY,
    added_unix_secs BIGINT NOT NULL
);",
    },
    PostgresMigration {
        version: 4,
        name: "004_world_vehicles_table",
        ddl: "\
CREATE TABLE IF NOT EXISTS world_vehicles (
    net_id BIGINT PRIMARY KEY,
    model BIGINT NOT NULL,
    pos_x DOUBLE PRECISION NOT NULL,
    pos_y DOUBLE PRECISION NOT NULL,
    pos_z DOUBLE PRECISION NOT NULL,
    qx DOUBLE PRECISION NOT NULL,
    qy DOUBLE PRECISION NOT NULL,
    qz DOUBLE PRECISION NOT NULL,
    qw DOUBLE PRECISION NOT NULL,
    routing_bucket INTEGER NOT NULL DEFAULT 0,
    plate TEXT NOT NULL DEFAULT '',
    color_primary INTEGER NOT NULL DEFAULT 0,
    color_secondary INTEGER NOT NULL DEFAULT 0,
    body_health DOUBLE PRECISION NOT NULL DEFAULT 1000.0,
    engine_health DOUBLE PRECISION NOT NULL DEFAULT 1000.0,
    locked BOOLEAN NOT NULL DEFAULT FALSE,
    owner_identity TEXT NOT NULL DEFAULT '',
    updated_unix_secs BIGINT NOT NULL
);",
    },
    PostgresMigration {
        version: 5,
        name: "005_ace_tables",
        ddl: "\
CREATE TABLE IF NOT EXISTS ace_principals (
    child_principal TEXT NOT NULL,
    parent_principal TEXT NOT NULL,
    created_unix_secs BIGINT NOT NULL,
    PRIMARY KEY (child_principal, parent_principal)
);

CREATE TABLE IF NOT EXISTS ace_rules (
    principal TEXT NOT NULL,
    object TEXT NOT NULL,
    allow BOOLEAN NOT NULL,
    created_unix_secs BIGINT NOT NULL,
    PRIMARY KEY (principal, object)
);",
    },
    PostgresMigration {
        version: 7,
        name: "007_world_props_and_resource_kv",
        ddl: "\
CREATE TABLE IF NOT EXISTS world_props (
    net_id BIGINT PRIMARY KEY,
    model BIGINT NOT NULL,
    pos_x DOUBLE PRECISION NOT NULL,
    pos_y DOUBLE PRECISION NOT NULL,
    pos_z DOUBLE PRECISION NOT NULL,
    qx DOUBLE PRECISION NOT NULL,
    qy DOUBLE PRECISION NOT NULL,
    qz DOUBLE PRECISION NOT NULL,
    qw DOUBLE PRECISION NOT NULL,
    routing_bucket INTEGER NOT NULL DEFAULT 0,
    frozen BOOLEAN NOT NULL DEFAULT TRUE,
    owner_resource TEXT NOT NULL DEFAULT '',
    meta_json TEXT NOT NULL DEFAULT '',
    updated_unix_secs BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS resource_kv (
    namespace TEXT NOT NULL,
    kv_key TEXT NOT NULL,
    kv_value TEXT NOT NULL,
    updated_unix_secs BIGINT NOT NULL,
    PRIMARY KEY (namespace, kv_key)
);",
    },
];

/// Renders the complete, idempotent PostgreSQL v7 parity DDL script ready to execute inside a
/// transaction against PostgreSQL 14+.
pub fn render_postgres_schema_v7_ddl() -> String {
    let mut out = format!(
        "-- AmericasM Dedicated Server PostgreSQL Schema Parity (SQLite WAL v{CURRENT_SCHEMA_VERSION})\nBEGIN;\n\n"
    );
    for mig in POSTGRES_MIGRATIONS_V7 {
        out.push_str(&format!("-- Migration v{}: {}\n", mig.version, mig.name));
        out.push_str(mig.ddl);
        out.push_str("\n\n");
    }
    out.push_str(&format!(
        "INSERT INTO schema_migrations (version, name, applied_unix_secs)\n\
         VALUES ({CURRENT_SCHEMA_VERSION}, '007_postgres_v7_parity', EXTRACT(EPOCH FROM NOW())::BIGINT)\n\
         ON CONFLICT (version) DO NOTHING;\n\nCOMMIT;\n"
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_postgres_and_sqlite_dsns_and_redacts_passwords_everywhere() {
        let secret = "S3cr3t!Pass@2026";
        let url = format!(
            "postgresql://americasm_app:{secret}@db.cluster.internal:5433/americasm_prod?sslmode=require&application_name=node1"
        );
        let dsn = StorageDsn::parse(&url).expect("valid postgres DSN");
        assert_eq!(dsn.backend_kind(), StorageBackendKind::Postgres);

        let displayed = dsn.to_string();
        let debugged = format!("{dsn:?}");
        assert!(
            !displayed.contains(secret),
            "Display leaked password: {displayed}"
        );
        assert!(
            !debugged.contains(secret),
            "Debug leaked password: {debugged}"
        );
        assert!(displayed.contains("americasm_app:***@db.cluster.internal:5433/americasm_prod"));
        assert!(displayed.contains("sslmode=require"));

        // Default port 5432 when omitted.
        let pg_default_port =
            StorageDsn::parse("postgres://user:pw@localhost/larp").expect("default port");
        assert_eq!(
            pg_default_port.to_string(),
            "postgres://user:***@localhost:5432/larp"
        );

        // IPv6 host support.
        let pg_v6 = StorageDsn::parse("postgres://u:secret@[::1]:5432/larp").expect("ipv6 host");
        assert!(!pg_v6.to_string().contains("secret"));
        assert_eq!(pg_v6.to_string(), "postgres://u:***@[::1]:5432/larp");

        // SQLite file & memory support.
        let sq = StorageDsn::parse("sqlite://americasm.db").expect("sqlite file");
        assert_eq!(sq.backend_kind(), StorageBackendKind::Sqlite);
        assert_eq!(sq.to_string(), "sqlite://americasm.db");

        let sq_mem = StorageDsn::parse("sqlite://:memory:").expect("sqlite memory");
        assert_eq!(sq_mem.to_string(), "sqlite://:memory:");
    }

    #[test]
    fn rejects_malformed_or_unsafe_dsns() {
        assert_eq!(StorageDsn::parse(""), Err(StorageDsnError::Empty));
        assert_eq!(
            StorageDsn::parse("postgres://u:p@localhost/db\r\nX-Injected: 1"),
            Err(StorageDsnError::ControlCharacters)
        );
        assert!(matches!(
            StorageDsn::parse("oracle://u:p@localhost/db"),
            Err(StorageDsnError::UnsupportedScheme(_))
        ));
        assert!(matches!(
            StorageDsn::parse("postgres://u:p@localhost:0/db"),
            Err(StorageDsnError::InvalidPort(_))
        ));
        assert!(matches!(
            StorageDsn::parse("postgres://u:p@localhost:99999/db"),
            Err(StorageDsnError::InvalidPort(_))
        ));
        assert_eq!(
            StorageDsn::parse("postgres://u:p@localhost/"),
            Err(StorageDsnError::MissingDatabase)
        );
        assert!(matches!(
            StorageDsn::parse("sqlite://../escape.db"),
            Err(StorageDsnError::InvalidSqlitePath(_))
        ));
    }

    #[test]
    fn postgres_ddl_parity_covers_all_v7_tables_without_sqlite_only_syntax() {
        let ddl = render_postgres_schema_v7_ddl();
        for table in POSTGRES_REQUIRED_TABLES {
            let needle = format!("CREATE TABLE IF NOT EXISTS {table}");
            assert!(
                ddl.contains(&needle),
                "Postgres DDL missing required table '{table}'"
            );
        }
        assert!(
            !ddl.contains("AUTOINCREMENT"),
            "Postgres DDL must use BIGSERIAL, not SQLite AUTOINCREMENT"
        );
        assert!(ddl.contains("BIGSERIAL PRIMARY KEY"));
    }

    #[test]
    fn sqlite_kv_store_crud_and_prefix_listing() {
        let kv = SqliteKeyValueStore::open_in_memory().expect("open in-memory kv");
        assert_eq!(kv.backend_info().kind, StorageBackendKind::Sqlite);
        assert_eq!(kv.get("shop", "item:1").unwrap(), None);

        kv.set("shop", "item:1", r#"{"price":50}"#).unwrap();
        kv.set("shop", "item:2", r#"{"price":90}"#).unwrap();
        kv.set("shop", "config:tax", "0.08").unwrap();
        assert_eq!(
            kv.get("shop", "item:1").unwrap().as_deref(),
            Some(r#"{"price":50}"#)
        );

        let items = kv.list_prefix("shop", "item:").unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].0, "item:1");
        assert_eq!(items[1].0, "item:2");

        assert!(kv.delete("shop", "item:1").unwrap());
        assert!(!kv.delete("shop", "item:1").unwrap());
        assert_eq!(kv.get("shop", "item:1").unwrap(), None);
    }

    #[test]
    fn parses_mysql_and_mariadb_urls_without_showing_the_password() {
        let dsn = StorageDsn::parse(
            "mysql://game:S3cret%40x@db.lan/city?ssl-mode=REQUIRED&charset=utf8mb4",
        )
        .unwrap();
        assert_eq!(dsn.backend_kind(), StorageBackendKind::MySql);
        let StorageDsn::MySql {
            port,
            ssl_mode,
            mariadb,
            ..
        } = &dsn
        else {
            panic!("{dsn:?}")
        };
        assert_eq!((*port, ssl_mode.as_deref(), *mariadb), (3306, Some("REQUIRED"), false));
        let shown = format!("{dsn} | {dsn:?}");
        assert!(!shown.contains("S3cret"), "{shown}");
        assert_eq!(
            dsn.to_string(),
            "mysql://game:***@db.lan:3306/city?charset=***&ssl-mode=REQUIRED"
        );
        let maria = StorageDsn::parse("MariaDB://root@127.0.0.1:3307/city").unwrap();
        assert_eq!(maria.to_string(), "mariadb://root@127.0.0.1:3307/city");
        let err = StorageDsn::parse("mysql://app:abc/TOPSECRET@db/city").unwrap_err();
        assert!(!format!("{err} {err:?}").contains("TOPSECRET"));
        assert_eq!(
            StorageDsn::parse("mariadb://u:p@db/"),
            Err(StorageDsnError::MissingDatabase)
        );
    }

    #[test]
    fn malformed_dsn_missing_scheme_redacts_password() {
        let err = StorageDsn::parse("postgres:admin:SUPER_SECRET_PW@db.example/prod").unwrap_err();
        let msg = format!("{err} | {err:?}");
        assert!(
            !msg.contains("SUPER_SECRET_PW"),
            "malformed DSN error leaked raw password: {msg}"
        );
    }

    #[test]
    fn dsn_parse_errors_and_query_params_never_echo_secrets() {
        // A raw '/' in the password splits the authority early (audit info-01).
        for dsn in [
            "postgres://app:abc/def+gh==@db:5432/americasm",
            "postgres://app:4242/TOPSECRET@db:5432/americasm",
        ] {
            let err = StorageDsn::parse(dsn).unwrap_err();
            let msg = format!("{err} | {err:?}");
            for fragment in ["abc", "def+gh", "TOPSECRET"] {
                assert!(
                    !msg.contains(fragment),
                    "DSN error leaked '{fragment}': {msg}"
                );
            }
        }
        let dsn = StorageDsn::parse(
            "postgres://app:pw@db:5432/americasm?sslmode=require&sslpassword=KEYPASS&options=-c%20secret",
        )
        .unwrap();
        let shown = dsn.to_string();
        assert!(shown.contains("sslmode=require"), "{shown}");
        assert!(!shown.contains("KEYPASS"), "{shown}");
        assert!(!shown.contains("secret"), "{shown}");
    }
}
