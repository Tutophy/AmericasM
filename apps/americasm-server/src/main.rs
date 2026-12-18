//! Dedicated headless N-player UDP server binary (`americasm-server.exe`).

mod supervisor;

use std::io::{self, BufRead, IsTerminal, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use americasm_proto::{BotMode, ServerProfile};
use americasm_resources::ResourceCatalog;
use americasm_server::config::write_config_atomically;
use americasm_server::server_cfg::{
    is_cfg_path, patch_server_cfg_keys, render_server_cfg, setup_wizard_updates,
};
use americasm_server::{
    DEFAULT_ADMIN_TOKEN_FILE, LogRingLayer, OneSyncPopulationMode, Server, ServerCommand,
    ServerConfig, ServerVisibility, SetupWizardConfig, StorageDsn, WorldPreset,
    derive_asset_http_bind, ensure_admin_token_file, format_port_forwarding_hint,
    format_startup_summary_card_with_asset_port, global_log_buffer, parse_bind_port,
    render_server_toml, resolve_default_db_path,
};
use anyhow::{Context, Result};
use clap::Parser;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Parser)]
#[command(
    version,
    name = "americasm-server",
    about = "Dedicated headless N-player UDP multiplayer server for LARP"
)]
struct Cli {
    /// Run under a parent process for scheduled restarts and optional crash recovery.
    #[arg(long, conflicts_with = "init")]
    supervise: bool,

    #[arg(long, hide = true, requires = "supervise")]
    worker_crash_count: Option<u32>,

    #[arg(
        long,
        hide = true,
        requires = "worker_crash_count",
        default_value_t = 0
    )]
    worker_last_crash: u64,

    /// Config file: `server.cfg` (one command per line) or `server.toml`. Without it the server
    /// reads `server.toml` when there is one, else `server.cfg`, created on first launch.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Validate the config file, print "config OK" and exit without starting the server.
    #[arg(long)]
    check_config: bool,

    /// UDP bind address (`ip:port`), overrides `server.toml`.
    #[arg(long)]
    bind: Option<String>,

    /// Capacity tier profile (`standard` = 32 default, `high` = 64 default), overrides `server.toml`.
    #[arg(long)]
    profile: Option<ServerProfile>,

    /// Maximum concurrent players (1..=1024), overrides profile default and `server.toml`.
    #[arg(long)]
    max_players: Option<u16>,

    /// Server display name, overrides `server.toml`.
    #[arg(long)]
    name: Option<String>,

    /// Snapshot broadcast tick rate in Hz (5..=120), overrides `server.toml`.
    #[arg(long)]
    tick_rate: Option<u16>,

    /// Resource packages directory (resource-based `resources/`), overrides `server.toml`.
    #[arg(long)]
    resources_dir: Option<PathBuf>,

    /// Optional simulated remote player ("ghost bot") mode for solo testing (`mirror`, `orbit`, `crowd`).
    #[arg(long)]
    bot: Option<BotMode>,

    /// Optional RCON password (prefer `--rcon-password-file` or `LARP_RCON_PASSWORD` env var).
    #[arg(long)]
    rcon_password: Option<String>,

    /// Path to a file containing the RCON password.
    #[arg(long)]
    rcon_password_file: Option<PathBuf>,

    /// Optional TCP bind address for RCON (default `127.0.0.1:30121`).
    #[arg(long)]
    rcon_bind: Option<String>,

    /// Optional TCP bind address for HTTP/1.1 BLAKE3 asset delivery (e.g. `0.0.0.0:30122`).
    #[arg(long)]
    asset_http_bind: Option<String>,

    /// Optional bearer token enabling the loopback-default Admin REST API
    /// (prefer `--admin-api-token-file` or `LARP_ADMIN_API_TOKEN` env var).
    #[arg(long)]
    admin_api_token: Option<String>,

    /// Path to a file containing the Admin REST API bearer token.
    #[arg(long)]
    admin_api_token_file: Option<PathBuf>,

    /// Optional TCP bind address for the Admin REST API (default `127.0.0.1:30123`).
    #[arg(long)]
    admin_api_bind: Option<String>,

    /// Optional TCP bind address for the built-in localhost Web Admin Panel + `/setup` wizard
    /// (default `127.0.0.1:40120`; pass `""` or `"off"` to disable).
    #[arg(long)]
    web_panel_bind: Option<String>,

    /// Run guided first-run server setup (`server.cfg` + `admin_token.txt`) and exit cleanly.
    #[arg(long, default_value_t = false)]
    init: bool,

    /// Select a starter for a new config (rp-starter, freeroam, blank-sandbox or custom).
    #[arg(long, requires = "init")]
    preset: Option<WorldPreset>,

    /// Never prompt on stdin (generate safe default `server.cfg` + `admin_token.txt` automatically).
    #[arg(long, default_value_t = false)]
    non_interactive: bool,

    /// Optional resource-based master server list URL (e.g. `http://127.0.0.1:30130`).
    #[arg(long)]
    masterlist_url: Option<String>,

    /// Local development opt-in: grant automatic admin privileges to loopback UDP clients.
    #[arg(long, default_value_t = false)]
    dev_loopback_admin: bool,

    /// Development mode: restart a resource automatically when one of its files is saved.
    #[arg(long, default_value_t = false)]
    dev: bool,
}

fn main() -> ExitCode {
    init_logging();
    install_ctrlc_handler();

    match run_server() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "{msg}");
            ExitCode::FAILURE
        }
    }
}

/// The config file without `--config`: `server.toml` when there is one (installs from before
/// server.cfg was the default keep working), else `server.cfg`.
fn default_config_path() -> PathBuf {
    if Path::new("server.toml").exists() {
        PathBuf::from("server.toml")
    } else {
        PathBuf::from("server.cfg")
    }
}

fn run_server() -> std::result::Result<(), String> {
    let cli = Cli::parse();
    let config_path = cli.config.clone().unwrap_or_else(default_config_path);
    if cli.supervise && cli.worker_crash_count.is_none() {
        return supervisor::run(&config_path).map_err(|e| format!("Supervisor error: {e}"));
    }

    if cli.check_config {
        if !config_path.exists() {
            return Err(format!("config file not found: {}", config_path.display()));
        }
        ServerConfig::load_checked(&config_path).map_err(|e| e.to_string())?;
        println!("config OK");
        return Ok(());
    }

    if cli.init {
        return run_init_setup(&cli, &config_path).map_err(|e| format!("Setup error: {e}"));
    }

    let is_cfg_file = is_cfg_path(&config_path);
    let config_label = config_path.display().to_string();
    // A missing server.cfg or server.toml is created with the defaults; any other name must exist.
    let default_name = config_path
        .file_name()
        .is_some_and(|n| n == "server.cfg" || n == "server.toml");
    let mut cfg = if config_path.exists() {
        if cli.config.is_none() && is_cfg_file {
            tracing::info!(config = %config_label, "using server.cfg");
        } else if cli.config.is_none() && Path::new("server.cfg").exists() {
            tracing::warn!(
                "both server.toml and server.cfg are here; using server.toml and ignoring server.cfg (remove one, or pick one with --config)"
            );
        } else {
            tracing::info!(config = %config_label, "using config file");
        }
        ServerConfig::load_checked(&config_path).map_err(|e| e.to_string())?
    } else if default_name {
        let res_dir_hint = cli
            .resources_dir
            .as_deref()
            .unwrap_or_else(|| Path::new("resources"));
        let written = if is_cfg_file {
            americasm_server::server_cfg::write_first_run_server_cfg(
                &config_path,
                Some(res_dir_hint),
            )
        } else {
            americasm_server::config::write_first_run_server_toml(&config_path, Some(res_dir_hint))
        };
        match written {
            Ok(true) => {
                let abs = std::env::current_dir()
                    .map(|d| d.join(&config_path))
                    .unwrap_or_else(|_| config_path.clone());
                tracing::info!(
                    path = %abs.display(),
                    "generated default config on first launch (edit it to change the name, visibility, world and resources)"
                );
            }
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(
                    path = %config_path.display(),
                    %err,
                    "could not create the default config; using built-in defaults"
                );
            }
        }
        if config_path.exists() {
            ServerConfig::load_checked(&config_path).map_err(|e| e.to_string())?
        } else {
            ServerConfig::default()
        }
    } else {
        return Err(format!(
            "Startup error: config file '{}' was not found.\n  Fix: Check the --config path, or run without --config to create a default server.cfg.",
            config_path.display()
        ));
    };

    if let Some(bind) = cli.bind {
        let old_derived = derive_asset_http_bind(&cfg.bind);
        let was_default_asset = cfg
            .asset_http_bind
            .as_deref()
            .is_some_and(|a| a == old_derived || a == "0.0.0.0:30122");
        cfg.bind = bind;
        if cli.asset_http_bind.is_none() && was_default_asset {
            cfg.asset_http_bind = Some(derive_asset_http_bind(&cfg.bind));
        }
    }
    if let Some(profile) = cli.profile {
        cfg.profile = profile;
        if cli.max_players.is_none() {
            cfg.max_players = profile.default_max_players();
        }
    }
    if let Some(max_players) = cli.max_players {
        cfg.max_players = max_players;
    }
    if let Some(name) = cli.name {
        cfg.name = name;
    }
    if let Some(tick_rate) = cli.tick_rate {
        cfg.tick_rate_hz = tick_rate;
    }
    if let Some(resources_dir) = cli.resources_dir {
        cfg.resources_dir = resources_dir;
    }
    if let Some(bot) = cli.bot {
        cfg.initial_bot_mode = Some(bot);
    }
    if let Some(ref path) = cli.rcon_password_file {
        cfg.rcon_password = Some(read_secret_file(path).map_err(|err| {
            format!(
                "Startup error: could not read --rcon-password-file '{}': {err}.\n  Fix: Check that the file exists, is readable UTF-8, and is not empty.",
                path.display()
            )
        })?);
    } else if let Some(pw) = cli.rcon_password {
        tracing::warn!(
            "passing --rcon-password on the CLI exposes secrets in process listings; prefer --rcon-password-file, server.cfg, or LARP_RCON_PASSWORD"
        );
        cfg.rcon_password = Some(pw);
    } else if cfg.rcon_password.is_none()
        && let Ok(env_pw) = std::env::var("AMERICASM_RCON_PASSWORD")
            .or_else(|_| std::env::var("LARP_RCON_PASSWORD"))
        && !env_pw.trim().is_empty()
    {
        cfg.rcon_password = Some(env_pw.trim().to_owned());
    }
    if let Some(rcon_bind) = cli.rcon_bind {
        cfg.rcon_bind = rcon_bind;
    }
    if let Some(asset_bind) = cli.asset_http_bind {
        let trimmed = asset_bind.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("disabled")
        {
            cfg.asset_http_bind = None;
        } else {
            cfg.asset_http_bind = Some(trimmed.to_owned());
        }
    }
    if let Some(ref path) = cli.admin_api_token_file {
        cfg.admin_api_token = Some(read_secret_file(path).map_err(|err| {
            format!(
                "Startup error: could not read --admin-api-token-file '{}': {err}.\n  Fix: Check that the file exists, is readable UTF-8, and is not empty.",
                path.display()
            )
        })?);
    } else if let Some(tok) = cli.admin_api_token {
        tracing::warn!(
            "passing --admin-api-token on the CLI exposes secrets in process listings; prefer --admin-api-token-file, server.cfg, or LARP_ADMIN_API_TOKEN"
        );
        cfg.admin_api_token = Some(tok);
    } else if cfg.admin_api_token.is_none()
        && let Ok(env_tok) = std::env::var("AMERICASM_ADMIN_API_TOKEN")
            .or_else(|_| std::env::var("LARP_ADMIN_API_TOKEN"))
            .or_else(|_| std::env::var("CTA_ADMIN_API_TOKEN"))
        && !env_tok.trim().is_empty()
    {
        cfg.admin_api_token = Some(env_tok.trim().to_owned());
    }
    if let Some(api_bind) = cli.admin_api_bind {
        cfg.admin_api_bind = api_bind;
    }
    if let Some(panel_bind) = cli.web_panel_bind {
        let trimmed = panel_bind.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("disabled")
        {
            cfg.web_panel_bind = None;
        } else {
            cfg.web_panel_bind = Some(trimmed.to_owned());
        }
    }
    let mut token_file_used: Option<PathBuf> = cli.admin_api_token_file.clone();
    if cfg.web_panel_bind.is_some() && cfg.admin_api_token.is_none() {
        let default_tok_path = PathBuf::from(DEFAULT_ADMIN_TOKEN_FILE);
        match ensure_admin_token_file(&default_tok_path) {
            Ok((tok, created)) => {
                if created {
                    tracing::info!(
                        path = %default_tok_path.display(),
                        "generated strong random admin token for built-in localhost Web Admin Panel"
                    );
                }
                cfg.admin_api_token = Some(tok);
                token_file_used = Some(default_tok_path);
            }
            Err(err) => {
                tracing::warn!(
                    path = %default_tok_path.display(),
                    %err,
                    "could not create admin_token.txt; disabling built-in localhost Web Admin Panel"
                );
                cfg.web_panel_bind = None;
            }
        }
    }
    if let Some(url) = cli.masterlist_url {
        cfg.masterlist_url = Some(url);
    }
    if cli.dev_loopback_admin {
        cfg.allow_loopback_admin = true;
    }
    if cli.dev {
        cfg.hot_reload = true;
    }
    // The setup wizard saves into the file that was read.
    cfg.config_path = Some(config_path.clone());
    if cfg.db_path.is_none() {
        cfg.db_path = Some(resolve_default_db_path(Path::new(".")));
    }
    if cfg.bans_path.is_none() {
        cfg.bans_path = Some(PathBuf::from("bans.json"));
    }
    if cfg.characters_path.is_none() {
        cfg.characters_path = Some(PathBuf::from("characters.json"));
    }
    if cfg.economy_path.is_none() {
        cfg.economy_path = Some(PathBuf::from("economy.json"));
    }
    if cfg.admin_audit_path.is_none() {
        cfg.admin_audit_path = Some(PathBuf::from("admin_audit.jsonl"));
    }
    if cfg.server_key_path.is_none() {
        cfg.server_key_path = Some(PathBuf::from("server_identity.key"));
    }
    let configured_db_url = cfg.database_url.clone().or_else(|| {
        std::env::var("AMERICASM_DATABASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    cfg.sanitize();
    if let Some(raw) = configured_db_url.as_deref()
        && cfg.database_url.is_none()
    {
        // sanitize() drops an unparsable URL; never fall back to SQLite silently.
        let reason = StorageDsn::parse(raw)
            .err()
            .map_or_else(|| "invalid".to_owned(), |e| e.to_string());
        return Err(format!(
            "Startup error: database_url is not valid ({reason}).\n  Fix: Check 'database_url' under [server] in {config_label} (or the AMERICASM_DATABASE_URL environment variable), or remove it to use the local SQLite database."
        ));
    }

    if !cfg.privacy
        && matches!(
            cfg.visibility,
            ServerVisibility::Public | ServerVisibility::PublicWhitelisted
        )
    {
        tracing::warn!("server IP is public in the server list; set sv_privacy = true to hide it");
    }
    validate_startup_resources(&cfg, &config_label, is_cfg_file)?;

    let bind_snapshot = StartupBindSnapshot::from_config(&cfg);
    let mut server = Server::bind(cfg)
        .map_err(|err| format_bind_startup_error(&err, &bind_snapshot, &config_label))?;

    let server_version = env!("CARGO_PKG_VERSION");
    if americasm_proto::compat::is_prerelease_version(server_version) {
        tracing::warn!(
            version = server_version,
            "This server is running a prerelease build; it may be unstable and is not intended for production."
        );
    }
    server.attach_log_buffer(global_log_buffer());
    let supervised = cli.worker_crash_count.is_some();
    if let Some(count) = cli.worker_crash_count {
        server
            .supervise(&config_path, count, cli.worker_last_crash)
            .map_err(|err| format!("Startup error: supervisor setup failed ({err})."))?;
    }

    let panel_url = server.web_panel_addr().map(|addr| format!("http://{addr}"));
    let asset_port = server.asset_http_addr().map(|a| a.port());
    let local_addr = server.local_addr();
    let join_hint = if local_addr.ip().is_unspecified() {
        format!("127.0.0.1:{}", local_addr.port())
    } else {
        local_addr.to_string()
    };
    let summary_card = format_startup_summary_card_with_asset_port(
        &server.config().name,
        &local_addr.to_string(),
        asset_port,
        panel_url.as_deref(),
        token_file_used.as_deref(),
        server.config().db_path.as_deref(),
        server.resource_manager().catalog().running().len(),
        server.config().max_players,
        server.config().profile,
        server.config().onesync_population_mode,
    );
    let _ = writeln!(io::stdout(), "\n{summary_card}\n");
    let _ = writeln!(
        io::stdout(),
        "Server listening on UDP {} (port {}) -- join locally at {}\n",
        local_addr,
        local_addr.port(),
        join_hint,
    );

    tracing::info!(
        name = %server.config().name,
        addr = %server.local_addr(),
        server_id = %server.server_identity_id(),
        profile = %server.config().profile,
        max_players = server.config().max_players,
        tick_rate_hz = server.config().tick_rate_hz,
        bots = server.bot_count(),
        bans = server.ban_list().entries().len(),
        "americasm-server listening over LMP2 AEAD (type 'help' for console commands, Ctrl-C to stop)"
    );

    let (cmd_tx, cmd_rx) = mpsc::channel::<String>();
    thread::Builder::new()
        .name("americasm-server-stdin".to_owned())
        .spawn(move || {
            let stdin = io::stdin();
            let mut lock = stdin.lock();
            let mut line = String::new();
            loop {
                line.clear();
                match lock.read_line(&mut line) {
                    Ok(0) => break, // EOF
                    Ok(_) => {
                        if cmd_tx.send(line.clone()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if supervised {
                SHUTDOWN.store(true, Ordering::Relaxed);
            }
        })
        .map_err(|err| format!("Startup error: could not start console input reader ({err})."))?;

    // Hybrid coarse-sleep + fine yield/spin pacer: sleep in 1 ms steps, spin only for the last
    // stretch before a tick so 25–30 Hz broadcast ticks keep sub-millisecond cadence.
    let sleep_margin = measured_sleep_margin();
    tracing::info!(
        sleep_margin_ms = sleep_margin.as_millis() as u64,
        "tick pacer ready"
    );
    let mut scheduled = false;
    while !SHUTDOWN.load(Ordering::Relaxed) {
        let now = Instant::now();
        server.step(now);
        if server.quit_requested() {
            SHUTDOWN.store(true, Ordering::Relaxed);
            break;
        }

        while let Ok(line) = cmd_rx.try_recv() {
            match ServerCommand::parse(&line) {
                Ok(Some(cmd)) => {
                    let (output, quit) = server.execute_command(cmd);
                    if !output.is_empty() {
                        let _ = writeln!(io::stdout(), "{output}");
                    }
                    if quit {
                        SHUTDOWN.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                Ok(None) => {}
                Err(unknown) => match server.dispatch_console_script_command(&line) {
                    Ok(true) => {}
                    Ok(false) => {
                        let _ = writeln!(io::stdout(), "Error: {unknown}");
                    }
                    Err(err) => {
                        let _ = writeln!(io::stdout(), "Error: {err}");
                    }
                },
            }
        }

        if supervised && !SHUTDOWN.load(Ordering::Relaxed) && server.restart_due(now) {
            scheduled = true;
            break;
        }

        // Pace to the server's own broadcast deadline. Far from it, sleep 1 ms and step again
        // (that step receives input). In the last `sleep_margin` before it, wait without
        // stepping: a step per spin iteration re-ran the whole server loop (eviction scans,
        // retransmit scans, HTTP and admin polls) thousands of times per tick while idle.
        let deadline = server.next_broadcast_at();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            continue;
        }
        if remaining > sleep_margin {
            thread::sleep(Duration::from_millis(1));
        } else {
            while Instant::now() < deadline && !SHUTDOWN.load(Ordering::Relaxed) {
                thread::yield_now();
                std::hint::spin_loop();
            }
        }
    }

    tracing::info!("shutting down americasm-server...");
    server.shutdown();
    if scheduled && !SHUTDOWN.load(Ordering::Relaxed) {
        drop(server);
        std::process::exit(americasm_server::server::maintenance::RESTART_EXIT);
    }
    Ok(())
}

struct StartupBindSnapshot {
    bind: String,
    asset_http_bind: Option<String>,
    admin_api_bind: String,
    has_admin_token: bool,
    web_panel_bind: Option<String>,
    rcon_bind: String,
    has_rcon_password: bool,
    database_url: Option<String>,
    db_path: Option<PathBuf>,
}

impl StartupBindSnapshot {
    fn from_config(cfg: &ServerConfig) -> Self {
        Self {
            bind: cfg.bind.clone(),
            asset_http_bind: cfg.asset_http_bind.clone(),
            admin_api_bind: cfg.admin_api_bind.clone(),
            has_admin_token: cfg
                .admin_api_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty()),
            web_panel_bind: cfg.web_panel_bind.clone(),
            rcon_bind: cfg.rcon_bind.clone(),
            has_rcon_password: cfg.rcon_password.as_deref().is_some_and(|p| !p.is_empty()),
            database_url: cfg.database_url.clone(),
            db_path: cfg.db_path.clone(),
        }
    }
}

fn validate_startup_resources(
    cfg: &ServerConfig,
    config_label: &str,
    is_cfg_file: bool,
) -> std::result::Result<(), String> {
    if cfg.enabled_resources_explicit && cfg.enabled_resources.is_empty() {
        return Ok(());
    }
    if !cfg.resources_dir.is_dir() {
        return Err(format!(
            "Startup error: resources folder '{}' was not found.\n  Fix: Copy the bundled 'resources/' folder next to americasm-server.exe, or set 'resources_dir' under [resources] in {config_label}.",
            cfg.resources_dir.display()
        ));
    }
    if !cfg.enabled_resources_explicit && !is_cfg_file {
        return Ok(());
    }
    let mut catalog = ResourceCatalog::new(&cfg.resources_dir);
    catalog.set_import_fxmanifest(false);
    let (_count, discover_errs) = catalog.refresh();
    let remove_hint = |res_name: &str| {
        if is_cfg_file {
            format!("remove the 'ensure {res_name}' line from {config_label}")
        } else {
            format!("remove \"{res_name}\" from 'enabled_resources' in {config_label}")
        }
    };
    for res_name in &cfg.ensured_resources {
        // `ensure [folder]` starts whatever is in the folder; it is resolved when the server starts.
        if cfg.disabled_resources.contains(res_name)
            || americasm_resources::is_category_dir_name(res_name)
        {
            continue;
        }
        if catalog.discovered().contains_key(res_name) {
            continue;
        }
        if let Some((dir, err)) = discover_errs.iter().find(|(d, _)| {
            Path::new(d)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == res_name)
        }) {
            return Err(format!(
                "Startup error: resource '{res_name}' in '{}' failed to load ({err}).\n  Fix: Fix the manifest in '{}/{}' or {}.",
                cfg.resources_dir.display(),
                cfg.resources_dir.display(),
                dir,
                remove_hint(res_name)
            ));
        }
        return Err(format!(
            "Startup error: resource '{res_name}' listed in {config_label} was not found in '{}'.\n  Fix: Copy the '{res_name}' folder into '{}', or {}.",
            cfg.resources_dir.display(),
            cfg.resources_dir.display(),
            remove_hint(res_name)
        ));
    }
    Ok(())
}

fn detect_busy_socket(
    snap: &StartupBindSnapshot,
) -> (&'static str, String, u16, &'static str, &'static str) {
    if UdpSocket::bind(&snap.bind)
        .err()
        .is_some_and(|e| e.kind() == io::ErrorKind::AddrInUse)
    {
        let port = parse_bind_port(&snap.bind, americasm_proto::DEFAULT_PORT);
        return ("UDP", snap.bind.clone(), port, "bind", "[server]");
    }
    if let Some(asset_bind) = snap
        .asset_http_bind
        .as_deref()
        .filter(|b| !b.trim().is_empty())
        && TcpListener::bind(asset_bind)
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::AddrInUse)
    {
        let port = parse_bind_port(asset_bind, 30122);
        return (
            "TCP",
            asset_bind.to_owned(),
            port,
            "asset_http_bind",
            "[server]",
        );
    }
    if snap.has_admin_token
        && TcpListener::bind(&snap.admin_api_bind)
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::AddrInUse)
    {
        let port = parse_bind_port(&snap.admin_api_bind, 30123);
        return (
            "TCP",
            snap.admin_api_bind.clone(),
            port,
            "admin_api_bind",
            "[admin]",
        );
    }
    if snap.has_admin_token
        && let Some(panel_bind) = snap
            .web_panel_bind
            .as_deref()
            .filter(|b| !b.trim().is_empty())
        && TcpListener::bind(panel_bind)
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::AddrInUse)
    {
        let port = parse_bind_port(panel_bind, 40120);
        return (
            "TCP",
            panel_bind.to_owned(),
            port,
            "web_panel_bind",
            "[admin]",
        );
    }
    if snap.has_rcon_password
        && TcpListener::bind(&snap.rcon_bind)
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::AddrInUse)
    {
        let port = parse_bind_port(&snap.rcon_bind, 30121);
        return ("TCP", snap.rcon_bind.clone(), port, "rcon_bind", "[admin]");
    }
    let port = parse_bind_port(&snap.bind, americasm_proto::DEFAULT_PORT);
    ("UDP", snap.bind.clone(), port, "bind", "[server]")
}

fn format_bind_startup_error(
    err: &io::Error,
    snap: &StartupBindSnapshot,
    config_label: &str,
) -> String {
    if err.kind() == io::ErrorKind::AddrInUse {
        let (proto, addr, port, setting, section) = detect_busy_socket(snap);
        let alt_port = if port < 65000 { port + 10 } else { port - 10 };
        let host = addr.rsplit_once(':').map_or("0.0.0.0", |(h, _)| h);
        return format!(
            "Startup error: {proto} port {port} ({addr}) is already in use by another program.\n  Fix: Stop the other program using {proto} port {port}, or change '{setting}' under {section} in {config_label} (for example: {setting} = \"{host}:{alt_port}\")."
        );
    }
    if matches!(
        err.kind(),
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::PermissionDenied
    ) {
        let port = parse_bind_port(&snap.bind, americasm_proto::DEFAULT_PORT);
        return format!(
            "Startup error: cannot bind UDP address '{}' (port {port}): {err}.\n  Fix: Check 'bind' under [server] in {config_label} (use \"0.0.0.0:{port}\" to listen on all interfaces).",
            snap.bind
        );
    }
    let msg = err.to_string();
    let msg_lc = msg.to_ascii_lowercase();
    if let Some(raw_url) = snap.database_url.as_deref()
        && (msg_lc.contains("postgres")
            || msg_lc.contains("mysql")
            || msg_lc.contains("mariadb")
            || msg_lc.contains("database")
            || msg_lc.contains("connect")
            || msg_lc.contains("refused")
            || msg_lc.contains("timed out"))
    {
        let target = StorageDsn::parse(raw_url)
            .map(|dsn| dsn.redacted_url())
            .unwrap_or_else(|_| "<configured database_url>".to_owned());
        return format!(
            "Startup error: cannot reach the configured database ({target}).\n  Detail: {msg}\n  Fix: Make sure the database server is running and reachable, check 'database_url' under [server] in {config_label} (or the AMERICASM_DATABASE_URL environment variable), or remove 'database_url' to use the local SQLite database."
        );
    }
    if msg_lc.contains("sqlite") || msg_lc.contains("unable to open database") {
        let db_display = snap
            .db_path
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "americasm.db".to_owned());
        return format!(
            "Startup error: could not open the local database '{db_display}' ({msg}).\n  Fix: Check folder write permissions and the 'db_path' setting in {config_label}."
        );
    }
    format!(
        "Startup error: {msg}.\n  Fix: Check {config_label} or run 'americasm-cli doctor .' to inspect your server folder."
    )
}

/// How long before a tick the main loop stops sleeping and spins. With the high-resolution
/// timer (Windows 10 1803 and later, and every other OS) a 1 ms sleep takes about 1 ms; an older
/// Windows timer rounds it up to 15.6 ms and needs the long margin. A fixed 16 ms margin spun for
/// half of every 33 ms tick: 40% of a CPU core with one player (measured 2026-12-11).
fn measured_sleep_margin() -> Duration {
    let mut samples = [Duration::ZERO; 5];
    for sample in &mut samples {
        let started = Instant::now();
        thread::sleep(Duration::from_millis(1));
        *sample = started.elapsed();
    }
    sleep_margin_for(&mut samples)
}

/// The spin margin for these measured 1 ms sleeps (their median decides).
fn sleep_margin_for(samples: &mut [Duration]) -> Duration {
    samples.sort_unstable();
    let median = samples
        .get(samples.len() / 2)
        .copied()
        .unwrap_or(Duration::MAX);
    if median <= Duration::from_millis(4) {
        Duration::from_millis(2)
    } else {
        Duration::from_millis(16)
    }
}

fn read_secret_file(path: &Path) -> io::Result<String> {
    use std::io::Read;
    const MAX_SECRET_FILE_BYTES: usize = 4096;
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take((MAX_SECRET_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SECRET_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "secret file exceeds 4096 bytes",
        ));
    }
    let text = std::str::from_utf8(&buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "secret file is not UTF-8"))?;
    let trimmed = text.trim().to_owned();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "secret file is empty",
        ));
    }
    Ok(trimmed)
}

fn run_init_setup(cli: &Cli, config_path: &Path) -> Result<()> {
    let interactive = !cli.non_interactive && io::stdin().is_terminal();
    let mut setup = SetupWizardConfig::default();
    if let Some(preset) = cli.preset {
        setup.preset = preset;
    }
    if let Some(ref name) = cli.name {
        setup.name = name.clone();
    }
    if let Some(mp) = cli.max_players {
        setup.max_players = mp;
    }
    if let Some(ref bind) = cli.bind {
        setup.bind = bind.clone();
    }
    if let Some(ref panel) = cli.web_panel_bind {
        setup.web_panel_bind = panel.clone();
    }

    if interactive {
        let mut stdout = io::stdout();
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        let _ = writeln!(stdout, "\n=== AmericasM Guided Server Setup (--init) ===");

        let ask = |lock: &mut io::StdinLock<'_>,
                   stdout: &mut io::Stdout,
                   label: &str,
                   default: &str|
         -> String {
            let _ = write!(stdout, "{label} [{default}]: ");
            let _ = stdout.flush();
            let mut buf = String::new();
            if lock.read_line(&mut buf).is_ok() {
                let trimmed = buf.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_owned();
                }
            }
            default.to_owned()
        };

        setup.name = ask(&mut lock, &mut stdout, "Server Name", &setup.name);
        let preset_in = ask(
            &mut lock,
            &mut stdout,
            "Preset (rp-starter / freeroam / blank-sandbox)",
            &setup.preset.to_string(),
        );
        if let Ok(p) = preset_in.parse::<WorldPreset>() {
            setup.preset = p;
        }
        let mp_in = ask(
            &mut lock,
            &mut stdout,
            "Max Players (1..1024)",
            &setup.max_players.to_string(),
        );
        if let Ok(n) = mp_in.parse::<u16>() {
            setup.max_players = n.clamp(1, 1024);
        }
        let vis_in = ask(
            &mut lock,
            &mut stdout,
            "Visibility (private / public / public-whitelisted)",
            &setup.visibility.to_string(),
        );
        if let Ok(v) = vis_in.parse::<ServerVisibility>() {
            setup.visibility = v;
        }
        setup.bind = ask(&mut lock, &mut stdout, "UDP Bind Address", &setup.bind);
        let os_in = ask(
            &mut lock,
            &mut stdout,
            "OneSync Population Mode (vehicles / full / off)",
            &setup.onesync_population_mode.to_string(),
        );
        if let Ok(m) = os_in.parse::<OneSyncPopulationMode>() {
            setup.onesync_population_mode = m;
        }
    }

    let is_cfg = is_cfg_path(config_path);
    let text = if !is_cfg {
        render_server_toml(&setup)
    } else if cli.preset.is_none() && config_path.exists() {
        // An existing server.cfg keeps its comments, order and other lines.
        let existing = std::fs::read_to_string(config_path)
            .with_context(|| format!("failed to read {}", config_path.display()))?;
        patch_server_cfg_keys(&existing, &setup_wizard_updates(&setup))
    } else {
        render_server_cfg(&setup)
    };
    if cli.preset.is_some() {
        let mut file = americasm_server::config::private_file_options()
            .create_new(true)
            .open(config_path)
            .with_context(|| {
                format!(
                    "--preset needs a new config path: {}",
                    config_path.display()
                )
            })?;
        file.write_all(text.as_bytes())
            .with_context(|| format!("failed to write {}", config_path.display()))?;
    } else {
        write_config_atomically(config_path, &text)
            .with_context(|| format!("failed to write {}", config_path.display()))?;
    }
    let token_path = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(DEFAULT_ADMIN_TOKEN_FILE))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_ADMIN_TOKEN_FILE));
    let (_token, created) = ensure_admin_token_file(&token_path)
        .with_context(|| format!("failed to write {}", token_path.display()))?;

    let udp_port = parse_bind_port(&setup.bind, americasm_proto::DEFAULT_PORT);
    let asset_port = cli
        .asset_http_bind
        .as_deref()
        .map(|b| parse_bind_port(b, udp_port.saturating_add(2)))
        .unwrap_or_else(|| udp_port.saturating_add(2));
    let port_hint = format_port_forwarding_hint(udp_port, asset_port);

    let _ = writeln!(
        io::stdout(),
        "AmericasM setup complete:\n  Config : {}\n  Token  : {} ({})\n  Panel  : http://{}\n  {}\nRun `americasm-server` to start.",
        config_path.display(),
        token_path.display(),
        if created { "generated" } else { "existing" },
        if setup.web_panel_bind.is_empty() {
            "disabled"
        } else {
            &setup.web_panel_bind
        },
        port_hint,
    );
    Ok(())
}

fn init_logging() {
    let filter = EnvFilter::try_from_env("AMERICASM_LOG")
        .or_else(|_| EnvFilter::try_from_env("LARP_LOG"))
        .or_else(|_| EnvFilter::try_from_env("RUST_LOG"))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .with(LogRingLayer::new(global_log_buffer()))
        .try_init();
}

#[cfg(windows)]
fn install_ctrlc_handler() {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

    unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
        SHUTDOWN.store(true, Ordering::Relaxed);
        1
    }

    // SAFETY: `handler` is a valid `PHANDLER_ROUTINE` touching only an `AtomicBool`.
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(handler), 1);
    }
}

#[cfg(not(windows))]
fn install_ctrlc_handler() {
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;

    type SigHandler = extern "C" fn(i32);

    unsafe extern "C" {
        fn signal(sig: i32, handler: SigHandler) -> usize;
    }

    extern "C" fn handler(_sig: i32) {
        SHUTDOWN.store(true, Ordering::Relaxed);
    }

    // SAFETY: `handler` is async-signal-safe (only performs an atomic store to `SHUTDOWN`).
    unsafe {
        let _ = signal(SIGINT, handler);
        let _ = signal(SIGTERM, handler);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_spins_long_only_on_a_coarse_timer() {
        let ms = Duration::from_millis;
        // High-resolution timer: 1 ms sleeps take about 1 ms, one late outlier is ignored.
        let mut fine = [ms(1), ms(1), ms(2), ms(1), ms(15)];
        assert_eq!(sleep_margin_for(&mut fine), ms(2));
        // Old 15.6 ms timer quantum: keep the long spin so ticks stay on time.
        let mut coarse = [ms(15), ms(16), ms(15), ms(1), ms(16)];
        assert_eq!(sleep_margin_for(&mut coarse), ms(16));
        assert_eq!(sleep_margin_for(&mut []), ms(16));
    }
}
