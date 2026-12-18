//! Dedicated pure-Rust AmericasM Admin Control Web Panel binary (`americasm-webpanel`).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use americasm_webpanel::{
    DEFAULT_API_URL, DEFAULT_WEBPANEL_BIND, WebPanelConfig, WebPanelServer, read_token_file,
};
use anyhow::{Context, Result, bail};
use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "americasm-webpanel",
    about = "Pure-Rust AmericasM Admin Control Web Panel for dedicated multiplayer servers"
)]
struct Cli {
    /// Loopback-default TCP bind address (`ip:port`).
    #[arg(long, default_value = DEFAULT_WEBPANEL_BIND)]
    bind: String,

    /// Upstream `americasm-server` Admin REST API base URL.
    #[arg(long, default_value = DEFAULT_API_URL)]
    api_url: String,

    /// Bearer token for `americasm-server`'s Admin REST API (prefer `--api-token-file` or env `CTA_ADMIN_API_TOKEN`).
    #[arg(long)]
    api_token: Option<String>,

    /// Path to a file containing the Bearer token for `americasm-server`'s Admin REST API.
    #[arg(long)]
    api_token_file: Option<PathBuf>,

    /// Optional separate login token for the web panel (prefer `--panel-token-file` or env `CTA_WEBPANEL_TOKEN`).
    #[arg(long)]
    panel_token: Option<String>,

    /// Path to a file containing the optional separate web panel login token.
    #[arg(long)]
    panel_token_file: Option<PathBuf>,

    /// Optional shared secret authenticating delegated `X-AmericasM-*` operator headers to
    /// `americasm-server` for multi-admin F18 approvals (prefer `--delegation-token-file` or
    /// env `AMERICASM_WEBPANEL_DELEGATION_TOKEN`).
    #[arg(long)]
    delegation_token: Option<String>,

    /// Path to a file containing the optional shared WebPanel delegation secret.
    #[arg(long)]
    delegation_token_file: Option<PathBuf>,

    /// Private file for named panel accounts. Without this option named accounts last until exit.
    #[arg(long)]
    accounts_file: Option<PathBuf>,

    /// Optional `americasm-masterlist` URL for Server Browser status & link.
    #[arg(long)]
    masterlist_url: Option<String>,

    /// Path to `americasm-server`'s append-only `admin_audit.jsonl` receipt log.
    #[arg(long, default_value = "admin_audit.jsonl")]
    audit_log: PathBuf,
}

const MISSING_API_TOKEN: &str = "missing admin API token: pass --api-token-file <PATH> or set CTA_ADMIN_API_TOKEN. Example: openssl rand -hex 32 > admin_token.txt && chmod 600 admin_token.txt && ./americasm-webpanel --api-token-file admin_token.txt";

fn main() -> Result<()> {
    let filter = EnvFilter::try_from_env("AMERICASM_LOG")
        .or_else(|_| EnvFilter::try_from_env("LARP_LOG"))
        .or_else(|_| EnvFilter::try_from_env("RUST_LOG"))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let cli = Cli::parse();
    if cli.api_token.is_some() {
        tracing::warn!(
            "passing --api-token on the CLI exposes secrets in OS process listings; prefer --api-token-file or CTA_ADMIN_API_TOKEN"
        );
    }
    if cli.panel_token.is_some() {
        tracing::warn!(
            "passing --panel-token on the CLI exposes secrets in OS process listings; prefer --panel-token-file or CTA_WEBPANEL_TOKEN"
        );
    }
    if cli.delegation_token.is_some() {
        tracing::warn!(
            "passing --delegation-token on the CLI exposes secrets in OS process listings; prefer --delegation-token-file or AMERICASM_WEBPANEL_DELEGATION_TOKEN"
        );
    }

    let api_token = if let Some(path) = cli.api_token_file.as_deref() {
        read_token_file(path)
            .with_context(|| format!("failed to read --api-token-file {}", path.display()))?
    } else {
        cli.api_token
            .or_else(|| std::env::var("AMERICASM_ADMIN_API_TOKEN").ok())
            .or_else(|| std::env::var("CTA_ADMIN_API_TOKEN").ok())
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };

    if api_token.is_empty() {
        bail!(MISSING_API_TOKEN);
    }

    let panel_token = if let Some(path) = cli.panel_token_file.as_deref() {
        read_token_file(path)
            .with_context(|| format!("failed to read --panel-token-file {}", path.display()))?
    } else {
        cli.panel_token
            .or_else(|| std::env::var("AMERICASM_WEBPANEL_TOKEN").ok())
            .or_else(|| std::env::var("CTA_WEBPANEL_TOKEN").ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| api_token.clone())
    };

    let delegation_token = if let Some(path) = cli.delegation_token_file.as_deref() {
        Some(
            read_token_file(path)
                .with_context(|| format!("failed to read --delegation-token-file {}", path.display()))?,
        )
    } else if let Some(tok) = cli
        .delegation_token
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        Some(tok)
    } else if let Ok(path) = std::env::var("AMERICASM_WEBPANEL_DELEGATION_TOKEN_FILE")
        && !path.trim().is_empty()
    {
        Some(
            read_token_file(std::path::Path::new(path.trim())).with_context(|| {
                format!(
                    "failed to read AMERICASM_WEBPANEL_DELEGATION_TOKEN_FILE {}",
                    path.trim()
                )
            })?,
        )
    } else {
        std::env::var("AMERICASM_WEBPANEL_DELEGATION_TOKEN")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };

    let mut cfg = WebPanelConfig::new(cli.api_url, api_token);
    cfg.bind = cli.bind;
    cfg.panel_token = panel_token;
    cfg.delegation_token = delegation_token;
    cfg.accounts_file = cli.accounts_file;
    cfg.masterlist_url = cli.masterlist_url;
    cfg.audit_log_path = Some(cli.audit_log);

    let mut server = WebPanelServer::bind(cfg).context("failed to bind americasm-webpanel")?;
    tracing::info!(
        addr = %server.local_addr(),
        api_url = %server.config().api_url,
        masterlist = ?server.config().masterlist_url,
        "americasm-webpanel listening (AmericasM Admin Control at http://{}/)",
        server.local_addr()
    );

    loop {
        server.poll(Instant::now());
        thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::MISSING_API_TOKEN;

    #[test]
    fn missing_api_token_error_shows_a_working_example() {
        assert!(MISSING_API_TOKEN.contains("--api-token-file <PATH>"));
        assert!(MISSING_API_TOKEN.contains("CTA_ADMIN_API_TOKEN"));
        assert!(MISSING_API_TOKEN.contains("openssl rand -hex 32 > admin_token.txt"));
        assert!(MISSING_API_TOKEN.contains("chmod 600 admin_token.txt"));
        assert!(MISSING_API_TOKEN.contains("--api-token-file admin_token.txt"));
    }
}
