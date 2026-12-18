//! `server.toml` configuration and resource directory discovery for `americasm-server`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use americasm_proto::{
    BotMode, DEFAULT_GAME_BUILD_HASH, DEFAULT_PORT, MAX_ALLOWED_PLAYERS, MAX_RESOURCES_IN_WELCOME,
    MAX_SERVER_IMAGE_URL_LEN, MAX_SERVER_WEBSITE_URL_LEN, ServerLocale, ServerMetadata,
    ServerPrivacy, ServerProfile, parse_server_locale, sanitize_discord_invite_url,
    sanitize_https_public_url, sanitize_server_description,
};
use americasm_scripting::{parse_ace_principal_spec, parse_ace_rule_spec};

use crate::admin_http::{DEFAULT_ADMIN_API_BIND, VALID_WORLD_WEATHERS};
use crate::anticheat::{AntiCheatAction, AntiCheatPolicy};
use crate::asset_http::{AssetCdnUrlError, validate_asset_cdn_url};
use crate::rcon::DEFAULT_RCON_BIND;
use crate::security::RateLimitPolicy;
use crate::storage_pg::{StorageDsn, StorageDsnError};

/// Default public masterlist URL used when `visibility` is `"public"` or `"public-whitelisted"`.
pub const DEFAULT_PUBLIC_MASTERLIST_URL: &str = "https://americasm.tech";

/// Default loopback bind address for the built-in localhost Web Admin Panel & `/setup` wizard.
pub const DEFAULT_WEB_PANEL_BIND: &str = "127.0.0.1:40120";

/// Default bind address for the TCP Resource Asset HTTP server (`udp_port + 2`).
pub const DEFAULT_ASSET_HTTP_BIND: &str = "0.0.0.0:30122";

/// Default filename storing the auto-generated Bearer admin token for localhost Web Admin Panel.
pub const DEFAULT_ADMIN_TOKEN_FILE: &str = "admin_token.txt";

/// Bundled modular Lua 5.4 server/client resources in startup order.
pub const ALL_BUNDLED_RESOURCES: &[&str] = &[
    "americasm-lib",
    "americasm-permissions",
    "americasm-core-ui",
    "americasm-loadingscreen",
    "americasm-freeroam-template",
    "americasm-spawnmanager",
    "americasm-chat",
    "americasm-admin",
    "americasm-admin-menu",
    "americasm-shops",
    "americasm-vehicles",
    "americasm-economy",
    "americasm-character-creator",
    "americasm-voice-ui",
    "americasm-inventory",
    "americasm-jobs-starter",
    "americasm-garage",
    "americasm-death-respawn",
    "americasm-resmon",
    "americasm-queue",
    "americasm-emotes",
    "americasm-weaponwheel",
    "americasm-welcome",
];

/// Declarative directory visibility preset for `server.toml`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServerVisibility {
    /// Unlisted private server (`masterlist_url = None`).
    #[default]
    Private,
    /// Publicly listed on `https://americasm.tech` with open join (`whitelist_only = false`).
    Public,
    /// Publicly listed on `https://americasm.tech` with whitelist enforced (`whitelist_only = true`).
    PublicWhitelisted,
}

impl fmt::Display for ServerVisibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Private => f.write_str("private"),
            Self::Public => f.write_str("public"),
            Self::PublicWhitelisted => f.write_str("public-whitelisted"),
        }
    }
}

impl FromStr for ServerVisibility {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "private" | "unlisted" => Ok(Self::Private),
            "public" => Ok(Self::Public),
            "public-whitelisted" | "public_whitelisted" | "whitelisted" => {
                Ok(Self::PublicWhitelisted)
            }
            _ => Err("expected 'private', 'public', or 'public-whitelisted'"),
        }
    }
}

/// High-level gameplay preset declared in `server.toml`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WorldPreset {
    RpStarter,
    #[default]
    Freeroam,
    BlankSandbox,
    Custom,
}

impl WorldPreset {
    /// Explicit starter choices only. Never infer a resource list from the preset label on load.
    pub fn starter_resources(self) -> Vec<&'static str> {
        ALL_BUNDLED_RESOURCES
            .iter()
            .copied()
            .filter(|&name| match self {
                Self::BlankSandbox => false,
                Self::Custom => true,
                Self::RpStarter => name != "americasm-freeroam-template",
                Self::Freeroam => !matches!(
                    name,
                    "americasm-character-creator"
                        | "americasm-economy"
                        | "americasm-shops"
                        | "americasm-inventory"
                        | "americasm-jobs-starter"
                        | "americasm-garage"
                        | "americasm-death-respawn"
                ),
            })
            .collect()
    }
}

/// Write only a stock starter plan. A hand-edited load order, custom scripts or explicit
/// exclusions require the operator to edit the file directly. Live state is untouched.
pub(crate) fn stage_starter(path: Option<&Path>, preset: WorldPreset) -> (u16, String) {
    let is_cfg = path.is_some_and(crate::server_cfg::is_cfg_path);
    let Some(path) = path.filter(|p| {
        is_cfg
            || p.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
    }) else {
        return (
            409,
            r#"{"error":"Select a server.cfg or server.toml configuration first"}"#.into(),
        );
    };
    let Ok(existing) = fs::read_to_string(path) else {
        return (
            409,
            r#"{"error":"Cannot read the existing config file"}"#.into(),
        );
    };
    let cfg = parse_config_text(path, &existing);
    // server.cfg lists its startup resources as `ensure` lines.
    let current = if is_cfg {
        &cfg.ensured_resources
    } else {
        &cfg.enabled_resources
    };
    let stock = [
        WorldPreset::RpStarter,
        WorldPreset::Freeroam,
        WorldPreset::BlankSandbox,
        WorldPreset::Custom,
    ]
    .iter()
    .any(|mode| *current == mode.starter_resources());
    // Parsing the last value is fine on startup, but rewriting duplicates would erase
    // earlier choices. A replicated override could also keep Lua on the previous mode.
    let mut seen_list = false;
    let ambiguous = if is_cfg {
        crate::server_cfg::cfg_resource_list_is_custom(&existing)
    } else {
        collect_toml_kv_lines(&existing)
            .iter()
            .any(|(section, key, value)| {
                if section == "replicated_convars"
                    && unquote(key).eq_ignore_ascii_case("world_preset")
                {
                    return true;
                }
                if !key.eq_ignore_ascii_case("enabled_resources")
                    || SETUP_PATCH_SKIP_SECTIONS.contains(&section.as_str())
                {
                    return false;
                }
                let duplicate = std::mem::replace(&mut seen_list, true);
                duplicate
                    || !value.starts_with('[')
                    || !value.ends_with(']')
                    || value[1..value.len() - 1].contains(['[', ']', '='])
            })
    };
    if ambiguous
        || !stock
        || !cfg.disabled_resources.is_empty()
        || cfg.preset == WorldPreset::Custom
    {
        return (
            409,
            r#"{"error":"Custom startup settings detected. Edit the config file directly."}"#
                .into(),
        );
    }
    let resources = preset
        .starter_resources()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let economy = preset == WorldPreset::RpStarter;
    let mut updates: Vec<(&str, &[&str], String)> = vec![
        (
            "world",
            &["preset", "world_preset"],
            format!("\"{preset}\""),
        ),
        ("world", &["enable_economy"], economy.to_string()),
        ("world", &["disable_sp_economy"], "true".into()),
        (
            "resources",
            &["enabled_resources"],
            format_toml_string_list(&resources),
        ),
    ];
    // Keep custom discovery tags. Only the exact wizard default follows the starter.
    if cfg.tags == [cfg.preset.to_string(), "cross-play".to_owned()] {
        updates.push((
            "server",
            &["tags", "sv_tags"],
            format!(r#"["{preset}", "cross-play"]"#),
        ));
    }
    let next = patch_config_text(path, &existing, &updates);
    let check = parse_config_text(path, &next);
    if (!is_cfg && !check.enabled_resources_explicit)
        || check.ensured_resources != resources
        || check.preset != preset
        || check.enable_economy != economy
        || !check.disable_sp_economy
    {
        return (
            409,
            r#"{"error":"Could not verify the startup configuration"}"#.into(),
        );
    }
    if write_config_atomically(path, &next).is_err() {
        return (500, r#"{"error":"Could not save the config file"}"#.into());
    }
    (
        200,
        format!(
            r#"{{"ok":true,"restart_required":true,"starter":"{preset}","resource_count":{}}}"#,
            resources.len()
        ),
    )
}

impl fmt::Display for WorldPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RpStarter => f.write_str("rp-starter"),
            Self::Freeroam => f.write_str("freeroam"),
            Self::BlankSandbox => f.write_str("blank-sandbox"),
            Self::Custom => f.write_str("custom"),
        }
    }
}

impl FromStr for WorldPreset {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rp-starter" | "rp_starter" | "rp" => Ok(Self::RpStarter),
            "freeroam" => Ok(Self::Freeroam),
            "blank-sandbox" | "blank_sandbox" | "sandbox" | "blank" => Ok(Self::BlankSandbox),
            "custom" => Ok(Self::Custom),
            _ => Err("expected 'rp-starter', 'freeroam', 'blank-sandbox', or 'custom'"),
        }
    }
}

/// OneSync ambient population sync mode declared in `[world] onesync_population_mode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OneSyncPopulationMode {
    /// Disable OneSync ambient population promotion (server-spawned entities only).
    Off,
    /// Proven V1 baseline: sync ambient street vehicles only (default).
    #[default]
    Vehicles,
    /// Opt-in V2.4 full OneSync: sync both ambient street vehicles and ambient NPC pedestrians.
    Full,
    /// V3.1 OneSync Infinity: 80m hierarchical spatial grid, 4-tier LOD, hard entity caps,
    /// and 160m lowest-RTT population-zone owner election.
    Infinity,
}

impl fmt::Display for OneSyncPopulationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("off"),
            Self::Vehicles => f.write_str("vehicles"),
            Self::Full => f.write_str("full"),
            Self::Infinity => f.write_str("infinity"),
        }
    }
}

impl FromStr for OneSyncPopulationMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(Self::Off),
            "vehicles" | "vehicle" => Ok(Self::Vehicles),
            "full" | "all" | "npcs" => Ok(Self::Full),
            "infinity" | "onesync_infinity" | "onesync-infinity" => Ok(Self::Infinity),
            _ => Err("expected 'off', 'vehicles', 'full', or 'infinity'"),
        }
    }
}

/// Distant player visibility & map-blip mode declared in `blip_mode = "scoped" | "global" | "off"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BlipMode {
    /// Only replicate players inside the observer's spatial scope (hardcore RP, zero metagaming).
    #[default]
    Scoped,
    /// Replicate scoped players at full LOD plus 1 Hz blip-only records for out-of-scope players (Freeroam/DM).
    Global,
    /// Disable distant blips completely (identical server-side egress to `Scoped`).
    Off,
}

impl fmt::Display for BlipMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scoped => f.write_str("scoped"),
            Self::Global => f.write_str("global"),
            Self::Off => f.write_str("off"),
        }
    }
}

impl FromStr for BlipMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "scoped" | "local" | "scope" => Ok(Self::Scoped),
            "global" | "all" => Ok(Self::Global),
            "off" | "none" | "disabled" => Ok(Self::Off),
            _ => Err("expected 'scoped', 'global', or 'off'"),
        }
    }
}

/// Cleanly commented default `server.toml` generated on first launch (identical to `server.example.toml`).
pub const DEFAULT_SERVER_TOML: &str = r#"# ==============================================================================
# AmericasM Dedicated Server Configuration (server.toml)
# ==============================================================================
# Edit this file to customize your server visibility, world simulation / AI
# rules, and which modular Lua 5.4 scripts run on your server.
# Restart americasm-server after editing to apply changes.

[server]
# Display name shown in the server browser and welcome banner.
name = "AmericasM Dedicated Server"

# UDP socket address to bind on (0.0.0.0:30120 listens on all interfaces).
bind = "0.0.0.0:30120"

# TCP Resource Asset HTTP bind address (serves client Lua/NUI manifests; set "" or "off" to disable).
asset_http_bind = "0.0.0.0:30122"

# Web page with a Connect button for people who open http://<your server>:30120 in a browser
# (TCP on the game port; also on the asset port above).
connect_page = true

# Public JSON for server lists and status bots on the same two ports: /info.json, /players.json
# and /dynamic.json. Set any of them to false to turn it off. /players.json shows only the
# player count unless a request sends webapi_players_token (16 characters or more) in its
# X-Players-Token header.
webapi_info = true
webapi_players = true
webapi_dynamic = true
# webapi_players_token = "a-long-random-string"
# PNG (64 KiB at most, 96x96 works best) sent in /info.json as Base64.
# server_icon = "icon.png"

# Hardware tier profile: "high" (64 default slots) or "standard" (32 default slots).
profile = "high"

# Maximum concurrent players allowed (1..=1024).
max_players = 64

# Authoritative snapshot broadcast tick rate in Hz (5..=120; 25-30 recommended).
tick_rate_hz = 25

# Discovery tags shown in the server browser.
tags = ["freeroam", "rp", "cross-play"]

[visibility]
# Server directory visibility:
#   "private"            -> Unlisted (Direct Connect / LAN only)
#   "public"             -> Listed on https://americasm.tech (open join)
#   "public-whitelisted" -> Listed on https://americasm.tech (whitelist required)
visibility = "public"

# Optional custom masterlist URL override (uncomment to override visibility default):
# masterlist_url = "https://americasm.tech"

# Optional explicit public ip:port advertised to the masterlist:
# public_endpoint = "203.0.113.10:30120"

# Server list page (all optional; links must be public https:// addresses, icon and banner
# links at most 256 characters, or the masterlist drops them and the server logs a warning).
# sv_icon_url = "https://cdn.example.com/myserver/icon.png"      # square, 256x256 PNG/JPG/WebP
# sv_banner_url = "https://cdn.example.com/myserver/banner.jpg"  # wide, 1600x400 JPG/WebP
# sv_description = "Serious RP, custom jobs and cars."           # plain text, up to 500 characters
# sv_website = "https://example.com"
# sv_discord = "https://discord.gg/example"

# Privacy on the public server list. sv_privacy hides this server's IP address and port and
# publishes a join link instead (printed in the console). Player names stay on this server: the
# list only gets "Player" once per connected player. Set sv_privacy_player = false to publish the
# real names. Raise sv_privacy_join_epoch to get a new join link; the old one stops working.
# The list of resources is always public.
sv_privacy = true
# sv_privacy_player = false
sv_privacy_join_epoch = 0

# The server's language on the server list: ONE BCP 47 tag such as pt-BR, en or pl-PL, set as
# locale = "pt-BR" under [server_info_convars] (in server.cfg: sets locale "pt-BR"). Left out, or
# not a single tag (a list such as "pt-BR,en-US"), the server is listed as International.

# Restrict joins to Ed25519 cta: identities listed in whitelist_ids / SQLite whitelist.
# true: only whitelisted identities may join, and the server is marked "Whitelist" on
# https://americasm.tech. Change it while the server runs with `sv_whitelist true|false` in the
# server console, RCON or the admin console; the new value is written back to this key.
# In server.cfg the same switch is `sv_whitelist true` (or `sv_whitelist_only true`).
whitelist_enabled = false
whitelist_ids = []

[world]
# Gameplay preset: "rp-starter", "freeroam", "blank-sandbox", or "custom".
preset = "freeroam"

# Enable or suppress AI police response and wanted levels.
enable_police = true

# Opt-in wanted/police replication (`false` by default in ServerConfig for RP servers;
# set `true` here for freeroam/sandbox servers that want local SP police active).
enable_wanted_police = true

# Police scanner and dispatch chatter for players. Off unless you turn it on
# (server.cfg: `setr police_chatter true`).
police_chatter = false

# Car radio sync for players. On by default; set `false` to turn it off
# (server.cfg: `setr vehicle_radio false`).
vehicle_radio = true

# Enable or suppress ambient story/world NPC encounters.
enable_npc_encounters = true

# Ambient vehicle traffic density (0.0 = empty streets, 1.0 = full traffic).
traffic_density = 1.0

# Ambient pedestrian population density (0.0 = empty sidewalks, 1.0 = full crowd).
ped_density = 1.0

# OneSync ambient population mode: "off", "vehicles" (default), or "full" (vehicles + NPCs).
onesync_population_mode = "vehicles"

# Allow player-vs-player damage / friendly fire.
enable_pvp = true

# Hide single-player story HUD prompts so multiplayer HUD elements stay clean.
purge_story_hud = true

# Authoritative world weather:
# EXTRASUNNY, CLEAR, CLOUDS, SMOG, FOGGY, OVERCAST, RAIN, THUNDER, CLEARING, SNOWLIGHT
weather = "CLEAR"

# Authoritative world clock (hour: 0..=23, minute: 0..=59) and freeze toggle.
time_hour = 12
time_minute = 0
freeze_clock = false

# Enable server-authoritative economy ledger and 48 kHz proximity/radio voice.
enable_economy = true
enable_voice = true

[story]
# Story and singleplayer features, the same for every player on this server.
# true hides the feature, false brings the game's own version back.
# Highlight mode: press both sticks and loot and doors glow.
disable_highlight_mode = false
# Red glow on alarmed doors while highlight mode is on.
disable_alarm_highlight = false
# Focus mode. It never slows time in multiplayer.
disable_focus_mode = false
# The game's own weapon wheel, car radio panel (stations, lights, trunk, locks) and phone
# work by default. Set one to true to hide it and use your own scripted version; scripts read
# these with GetStorySwitch("disable_native_weapon_wheel").
disable_native_weapon_wheel = false
disable_native_radio_panel = false
disable_native_phone = false
# Story-locked interiors and doors (motel rooms and the like) are open by default.
# Set to true to keep them locked, for example when a script handles doors itself.
disable_open_interiors = false
# Every other switch from the admin panel's world policy can go here too, for example:
# disable_cutscenes = true
# disable_character_switch = true

[resources]
# Directory containing modular Lua 5.4 resource packages.
resources_dir = "resources"

# Toggle any of the bundled Lua 5.4 scripts by adding/removing names below
# (or list scripts to skip inside disabled_resources).
enabled_resources = [
    "americasm-lib",
    "americasm-permissions",
    "americasm-core-ui",
    "americasm-loadingscreen",
    "americasm-freeroam-template",
    "americasm-spawnmanager",
    "americasm-chat",
    "americasm-admin",
    "americasm-admin-menu",
    "americasm-shops",
    "americasm-vehicles",
    "americasm-economy",
    "americasm-character-creator",
    "americasm-voice-ui",
    "americasm-inventory",
    "americasm-jobs-starter",
    "americasm-garage",
    "americasm-death-respawn",
    "americasm-resmon",
    "americasm-queue",
    "americasm-emotes",
    "americasm-weaponwheel",
    "americasm-welcome",
]

# Resources listed here are skipped even if present in resources_dir or enabled_resources.
disabled_resources = []

# Restart a running resource by itself shortly after one of its files is saved. Handy while
# writing scripts; also switchable in the web panel. `--dev` turns it on for one run.
hot_reload = false

[admin]
# Enable server-authoritative movement & combat anticheat checks.
enable_anticheat = true
# Anti-Cheat v2 (log | warn | snapback | kick | ban): impossible speed and teleports are put
# back (snapback); a player is kicked only after ignoring 3 snapbacks in a row.
ac_movement_speed = "snapback"
ac_teleport = "snapback"

# Grant automatic admin privileges to local loopback UDP clients (keep false in production).
allow_loopback_admin = false

# Permanent Ed25519 cta: identities granted admin privileges from any IP.
admin_identities = []

# Admin REST API, RCON & built-in localhost Web Admin Panel bind addresses.
# Set web_panel_bind = "" to disable the built-in localhost Web Admin Panel / /setup wizard.
admin_api_bind = "127.0.0.1:30123"
rcon_bind = "127.0.0.1:30121"
web_panel_bind = "127.0.0.1:40120"

# Optional shared secret authenticating delegated X-AmericasM-* operator headers from
# americasm-webpanel (required for multi-admin F18 dual-approval across distinct WebPanel
# accounts; may also be set via AMERICASM_WEBPANEL_DELEGATION_TOKEN or --delegation-token-file).
# webpanel_delegation_token = "replace-with-random-32-byte-secret"

[ace]
# Persistent ACE principal inheritance links ("child -> parent" or "child parent"):
# Example: ["identifier.cta:<hex> -> group.admin", "group.admin -> group.mod"]
principals = []

# Persistent ACE rules ("principal object allow|deny"):
# Example: ["group.mod command.kick allow", "group.vip admin.* deny"]
rules = []

[capabilities]
# Resources (any api_version) permitted to make outbound PerformHttpRequest calls (in addition to webhook_allowed_hosts).
allow_http_resources = []

# Resources (any api_version) permitted to mutate runtime ACE rules via AddAce / AddPrincipal.
allow_ace_mutate_resources = ["americasm-permissions"]

# Resources allowed to run C# (compiled .dll server scripts). .NET code is not sandboxed: it can
# do anything the server process can, so list only resources you trust. Needs .NET 8.
allow_csharp_resources = []

# Resources allowed to run their JavaScript server scripts with Node.js (22 or newer) and npm
# packages. WARNING: Node is not sandboxed. A listed resource can read and write any file, reach
# any address and start programs as the server's user. List only resources you trust. Resources
# not listed keep using the built-in sandboxed JavaScript.
allow_node_resources = []
# The node binary; empty = "node" on the PATH.
node_path = ""

# Game characters: in the Creator a player can be any of the game's 2,000+ tested characters
# (story characters, police, gangs, locals, workers) as well as the four player bodies.
# false = the four player bodies only.
[characters]
game_characters = true
# Groups only some players may pick: player, story, police, gangs, men, women, workers, other.
# A locked group needs the permission character.group.<name>, for example with the [ace] rule
# "group.police character.group.police allow". Empty = every group is open.
locked_groups = []

# Clothing stores and barbers: the only places a locked character can change clothes, hair or
# beard. One line per shop: id = "clothing|barber | Name | x, y, z | radius". Both spots below
# were stood on in-game near Harbor Plaza.
[shop_zones]
harbor_clothing_1 = "clothing | Harbor Outfitters | -5284.2, 3466.2, 65.9 | 8"
harbor_barber_1 = "barber | Back Alley Barber | -5364.0, 3456.1, 66.8 | 8"
"#;

/// Guided first-run setup configuration produced by `americasm-server --init` or `POST /v1/setup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupWizardConfig {
    pub name: String,
    pub preset: WorldPreset,
    pub max_players: u16,
    pub visibility: ServerVisibility,
    pub bind: String,
    pub onesync_population_mode: OneSyncPopulationMode,
    pub web_panel_bind: String,
}

impl Default for SetupWizardConfig {
    fn default() -> Self {
        Self {
            name: "AmericasM Dedicated Server".to_owned(),
            preset: WorldPreset::Freeroam,
            max_players: 64,
            visibility: ServerVisibility::Public,
            bind: format!("0.0.0.0:{DEFAULT_PORT}"),
            onesync_population_mode: OneSyncPopulationMode::Vehicles,
            web_panel_bind: DEFAULT_WEB_PANEL_BIND.to_owned(),
        }
    }
}

/// Derives the default TCP Resource Asset HTTP bind address (`<host>:<udp_port + 2>`)
/// from a UDP `bind` address string (falling back to [`DEFAULT_ASSET_HTTP_BIND`]).
pub fn derive_asset_http_bind(udp_bind: &str) -> String {
    let trimmed = udp_bind.trim();
    if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        let port = if addr.port() == 0 {
            0
        } else {
            addr.port().saturating_add(2)
        };
        return std::net::SocketAddr::new(addr.ip(), port).to_string();
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
        && !host.is_empty()
    {
        let next_port = if port == 0 { 0 } else { port.saturating_add(2) };
        return format!("{host}:{next_port}");
    }
    DEFAULT_ASSET_HTTP_BIND.to_owned()
}

/// Renders a clean, valid `server.toml` from a [`SetupWizardConfig`].
pub fn render_server_toml(setup: &SetupWizardConfig) -> String {
    let clean_name = setup
        .name
        .replace(['"', '\\', '\r', '\n'], "")
        .trim()
        .to_owned();
    let name = if clean_name.is_empty() {
        "AmericasM Dedicated Server"
    } else {
        clean_name.as_str()
    };
    let max_players = setup.max_players.clamp(1, MAX_ALLOWED_PLAYERS);
    let profile = if max_players <= 32 {
        "standard"
    } else {
        "high"
    };
    let enabled_resources = setup.preset.starter_resources();
    let economy = matches!(setup.preset, WorldPreset::RpStarter | WorldPreset::Custom);
    let whitelist_enabled = setup.visibility == ServerVisibility::PublicWhitelisted;
    let res_list = if enabled_resources.is_empty() {
        "[]".to_owned()
    } else {
        let items: Vec<String> = enabled_resources
            .iter()
            .map(|r| format!("    \"{r}\","))
            .collect();
        format!("[\n{}\n]", items.join("\n"))
    };
    let wanted_police = matches!(setup.preset, WorldPreset::Freeroam);
    let clean_bind = setup.bind.replace(['"', '\\', '\r', '\n'], "");
    let asset_http_bind = derive_asset_http_bind(&clean_bind);
    let clean_panel = setup.web_panel_bind.replace(['"', '\\', '\r', '\n'], "");
    format!(
        r#"# ==============================================================================
# AmericasM Dedicated Server Configuration (server.toml)
# Generated by AmericasM First-Run Setup Wizard
# ==============================================================================

[server]
name = "{name}"
bind = "{clean_bind}"
asset_http_bind = "{asset_http_bind}"
profile = "{profile}"
max_players = {max_players}
tick_rate_hz = 25
tags = ["{preset}", "cross-play"]

[visibility]
visibility = "{visibility}"
whitelist_enabled = {whitelist_enabled}
whitelist_ids = []

[world]
preset = "{preset}"
enable_police = true
enable_wanted_police = {wanted_police}
enable_npc_encounters = true
traffic_density = 1.0
ped_density = 1.0
onesync_population_mode = "{onesync}"
enable_pvp = true
purge_story_hud = true
weather = "CLEAR"
time_hour = 12
time_minute = 0
freeze_clock = false
enable_economy = {economy}
# Keep server ownership checks independent of the optional roleplay scripts.
disable_sp_economy = true
enable_voice = true

[resources]
resources_dir = "resources"
enabled_resources = {res_list}
disabled_resources = []

[admin]
enable_anticheat = true
# Anti-Cheat v2 (log | warn | snapback | kick | ban): impossible speed and teleports are put
# back (snapback); a player is kicked only after ignoring 3 snapbacks in a row.
ac_movement_speed = "snapback"
ac_teleport = "snapback"
allow_loopback_admin = false
admin_identities = []
admin_api_bind = "{admin_api}"
rcon_bind = "{rcon}"
web_panel_bind = "{clean_panel}"

[ace]
principals = []
rules = []

[capabilities]
allow_http_resources = []
allow_ace_mutate_resources = ["americasm-permissions"]
allow_csharp_resources = []
allow_node_resources = []
node_path = ""

# Clothing stores and barbers: the only places a locked character can change clothes, hair or
# beard. One line per shop: id = "clothing|barber | Name | x, y, z | radius". Both spots below
# were stood on in-game near Harbor Plaza.
[shop_zones]
harbor_clothing_1 = "clothing | Harbor Outfitters | -5284.2, 3466.2, 65.9 | 8"
harbor_barber_1 = "barber | Back Alley Barber | -5364.0, 3456.1, 66.8 | 8"
"#,
        preset = setup.preset,
        visibility = setup.visibility,
        onesync = setup.onesync_population_mode,
        admin_api = DEFAULT_ADMIN_API_BIND,
        rcon = DEFAULT_RCON_BIND,
    )
}

fn escape_toml_str(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\r', '\n'], "")
}

fn format_toml_string_list(items: &[String]) -> String {
    if items.is_empty() {
        return "[]".to_owned();
    }
    let rendered: Vec<String> = items
        .iter()
        .map(|s| format!("    \"{}\",", escape_toml_str(s)))
        .collect();
    format!("[\n{}\n]", rendered.join("\n"))
}

/// Renders a `server.toml` from the subset of [`ServerConfig`] fields in its template. Lossy: keys
/// outside the template (resource signing, client-build allowlist, RCON password, anticheat, ...)
/// are not written, so never write the result over an operator's file. `POST /v1/setup` uses
/// [`patch_server_toml_keys`] instead.
pub fn render_server_toml_from_config(cfg: &ServerConfig) -> String {
    let name = escape_toml_str(if cfg.name.trim().is_empty() {
        "AmericasM Dedicated Server"
    } else {
        cfg.name.trim()
    });
    let bind = escape_toml_str(&cfg.bind);
    let asset_http_bind = cfg
        .asset_http_bind
        .as_deref()
        .map(escape_toml_str)
        .unwrap_or_default();
    let tags = format_toml_string_list(&cfg.tags);
    let whitelist_ids = format_toml_string_list(&cfg.whitelist_ids);
    let resources_dir = escape_toml_str(&cfg.resources_dir.to_string_lossy());
    let enabled_resources = format_toml_string_list(&cfg.enabled_resources);
    let disabled_resources = format_toml_string_list(&cfg.disabled_resources);
    let admin_identities = format_toml_string_list(&cfg.admin_identities);
    let admin_api_bind = escape_toml_str(&cfg.admin_api_bind);
    let rcon_bind = escape_toml_str(&cfg.rcon_bind);
    let web_panel_bind = cfg
        .web_panel_bind
        .as_deref()
        .map(escape_toml_str)
        .unwrap_or_default();
    let ace_principals_vec: Vec<String> = cfg
        .ace_principals
        .iter()
        .map(|(child, parent)| format!("{child} -> {parent}"))
        .collect();
    let ace_principals = format_toml_string_list(&ace_principals_vec);
    let ace_rules_vec: Vec<String> = cfg
        .ace_rules
        .iter()
        .map(|(principal, object, allow)| {
            format!(
                "{principal} {object} {}",
                if *allow { "allow" } else { "deny" }
            )
        })
        .collect();
    let ace_rules = format_toml_string_list(&ace_rules_vec);
    let allow_http_resources = format_toml_string_list(&cfg.allow_http_resources);
    let allow_ace_mutate_resources = format_toml_string_list(&cfg.allow_ace_mutate_resources);
    let allow_csharp_resources = format_toml_string_list(&cfg.allow_csharp_resources);
    let allow_node_resources = format_toml_string_list(&cfg.allow_node_resources);
    let node_path = escape_toml_str(&cfg.node_path);
    let shop_zones = if cfg.shop_zones.is_empty() {
        String::new()
    } else {
        let lines: Vec<String> = cfg
            .shop_zones
            .iter()
            .map(|z| {
                format!(
                    "{} = \"{} | {} | {}, {}, {} | {}\"",
                    z.id,
                    z.kind.as_str(),
                    escape_toml_str(&z.name).replace('|', "/"),
                    z.pos[0],
                    z.pos[1],
                    z.pos[2],
                    z.radius
                )
            })
            .collect();
        format!("\n[shop_zones]\n{}\n", lines.join("\n"))
    };
    let locked_groups: Vec<String> = cfg
        .locked_character_groups
        .iter()
        .map(|g| g.slug().to_owned())
        .collect();
    let characters = format!(
        "\n[characters]\ngame_characters = {}\nlocked_groups = {}\n",
        cfg.game_characters,
        format_toml_string_list(&locked_groups)
    );
    let weather = escape_toml_str(&cfg.weather);

    let mut server_extras = String::new();
    if let Some(cdn) = &cfg.asset_cdn_url {
        server_extras.push_str(&format!("asset_cdn_url = \"{}\"\n", escape_toml_str(cdn)));
    }
    if let Some(db_url) = &cfg.database_url {
        server_extras.push_str(&format!("database_url = \"{}\"\n", escape_toml_str(db_url)));
    }

    let mut visibility_extras = String::new();
    if let Some(url) = &cfg.masterlist_url {
        visibility_extras.push_str(&format!("masterlist_url = \"{}\"\n", escape_toml_str(url)));
    }
    if let Some(ep) = &cfg.public_endpoint {
        visibility_extras.push_str(&format!("public_endpoint = \"{}\"\n", escape_toml_str(ep)));
    }

    format!(
        r#"# ==============================================================================
# AmericasM Dedicated Server Configuration (server.toml)
# Saved by AmericasM Setup Wizard (non-destructive)
# ==============================================================================

[server]
name = "{name}"
bind = "{bind}"
asset_http_bind = "{asset_http_bind}"
{server_extras}profile = "{profile}"
max_players = {max_players}
tick_rate_hz = {tick_rate_hz}
tags = {tags}

[visibility]
visibility = "{visibility}"
{visibility_extras}whitelist_enabled = {whitelist_enabled}
whitelist_ids = {whitelist_ids}

[world]
preset = "{preset}"
enable_police = {enable_police}
enable_wanted_police = {enable_wanted_police}
enable_npc_encounters = {enable_npc_encounters}
traffic_density = {traffic_density}
ped_density = {ped_density}
onesync_population_mode = "{onesync}"
enable_pvp = {enable_pvp}
purge_story_hud = {purge_story_hud}
weather = "{weather}"
time_hour = {time_hour}
time_minute = {time_minute}
freeze_clock = {freeze_clock}
enable_economy = {enable_economy}
enable_voice = {enable_voice}

[resources]
resources_dir = "{resources_dir}"
enabled_resources = {enabled_resources}
disabled_resources = {disabled_resources}

[admin]
enable_anticheat = {enable_anticheat}
# Anti-Cheat v2 (log | warn | snapback | kick | ban): impossible speed and teleports are put
# back (snapback); a player is kicked only after ignoring 3 snapbacks in a row.
ac_movement_speed = "snapback"
ac_teleport = "snapback"
allow_loopback_admin = {allow_loopback_admin}
admin_identities = {admin_identities}
admin_api_bind = "{admin_api_bind}"
rcon_bind = "{rcon_bind}"
web_panel_bind = "{web_panel_bind}"

[ace]
principals = {ace_principals}
rules = {ace_rules}

[capabilities]
allow_http_resources = {allow_http_resources}
allow_ace_mutate_resources = {allow_ace_mutate_resources}
allow_csharp_resources = {allow_csharp_resources}
allow_node_resources = {allow_node_resources}
node_path = "{node_path}"
{characters}{shop_zones}"#,
        profile = cfg.profile,
        max_players = cfg.max_players.clamp(1, MAX_ALLOWED_PLAYERS),
        tick_rate_hz = cfg.tick_rate_hz,
        visibility = cfg.visibility,
        whitelist_enabled = cfg.whitelist_only,
        preset = cfg.preset,
        enable_police = cfg.enable_police,
        enable_wanted_police = cfg.enable_wanted_police,
        enable_npc_encounters = cfg.enable_npc_encounters,
        traffic_density = cfg.traffic_density,
        ped_density = cfg.ped_density,
        onesync = cfg.onesync_population_mode,
        enable_pvp = cfg.enable_pvp,
        purge_story_hud = cfg.purge_story_hud,
        time_hour = cfg.time_hour,
        time_minute = cfg.time_minute,
        freeze_clock = cfg.freeze_clock,
        enable_economy = cfg.enable_economy,
        enable_voice = cfg.enable_voice,
        enable_anticheat = cfg.enable_anticheat,
        allow_loopback_admin = cfg.allow_loopback_admin,
    )
}

/// Config sections whose keys are free-form convars or section-scoped settings.
const SETUP_PATCH_SKIP_SECTIONS: [&str; 4] = [
    "convars",
    "replicated_convars",
    "server_info_convars",
    "loading_screen",
];

/// Returns true when `value` can sit inside a double-quoted `server.toml` string and be read back
/// unchanged. The config parser does not unescape, so quotes, backslashes and control characters
/// are refused rather than escaped (audit setup-01).
pub fn is_setup_toml_string_safe(value: &str) -> bool {
    !value
        .chars()
        .any(|c| c == '"' || c == '\\' || c.is_control())
}

/// Rewrites only the given keys of an existing `server.toml` and keeps every other line as it is
/// (audit setup-01). Each update is `(section, keys, value)`: `keys[0]` is the name written, the
/// rest are aliases the parser also accepts, and `value` must already be valid TOML. The parser
/// ignores sections for these keys, so every matching line outside the convar sections and
/// outside multi-line arrays is replaced. A missing key is inserted after the first `[section]`
/// header, or in a new `[section]` block at the end.
pub fn patch_server_toml_keys(existing: &str, updates: &[(&str, &[&str], String)]) -> String {
    let mut lines: Vec<String> = existing
        .trim_start_matches('\u{FEFF}')
        .lines()
        .map(str::to_owned)
        .collect();
    for (section, keys, value) in updates {
        let Some(canonical) = keys.first() else {
            continue;
        };
        let new_line = format!("{canonical} = {value}");
        let section_scoped = *section == "loading_screen";
        let mut current_section = String::new();
        let mut in_array = false;
        let mut drop_array_tail = false;
        let mut header_idx: Option<usize> = None;
        let mut replaced = false;
        let mut next_lines: Vec<String> = Vec::with_capacity(lines.len() + 2);
        for line in lines.drain(..) {
            let cleaned = strip_comment(line.as_str()).trim().to_owned();
            if in_array {
                let ends_array = has_unquoted_close_bracket(&cleaned);
                if !drop_array_tail {
                    next_lines.push(line);
                }
                if ends_array {
                    in_array = false;
                    drop_array_tail = false;
                }
                continue;
            }
            if cleaned.is_empty() || cleaned.starts_with(';') {
                next_lines.push(line);
                continue;
            }
            if let Some(rest) = cleaned.strip_prefix('[') {
                if let Some(header) = rest.strip_suffix(']') {
                    current_section = header.trim().to_ascii_lowercase();
                    if header_idx.is_none() && current_section == *section {
                        header_idx = Some(next_lines.len());
                    }
                }
                next_lines.push(line);
                continue;
            }
            let Some((key, val)) = cleaned.split_once('=') else {
                next_lines.push(line);
                continue;
            };
            let val = val.trim();
            let starts_multiline_array = val.starts_with('[') && !has_unquoted_close_bracket(val);
            let skip = if section_scoped {
                current_section != *section
            } else {
                SETUP_PATCH_SKIP_SECTIONS.contains(&current_section.as_str())
            };
            if skip {
                in_array = starts_multiline_array;
                drop_array_tail = false;
                next_lines.push(line);
                continue;
            }
            let key = key.trim().to_ascii_lowercase();
            if keys.iter().any(|k| *k == key) {
                next_lines.push(new_line.clone());
                replaced = true;
                in_array = starts_multiline_array;
                drop_array_tail = starts_multiline_array;
            } else {
                in_array = starts_multiline_array;
                drop_array_tail = false;
                next_lines.push(line);
            }
        }
        lines = next_lines;
        if !replaced {
            match header_idx {
                Some(idx) => lines.insert(idx + 1, new_line),
                None => {
                    if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                        lines.push(String::new());
                    }
                    lines.push(format!("[{section}]"));
                    lines.push(new_line);
                }
            }
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Options for creating a file that can hold passwords or tokens: on Unix it is created readable
/// and writable by its owner only (Windows keeps the folder's permissions).
pub fn private_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Writes `bytes` to `path`, replacing it, as an owner-only file on Unix (a new file; an existing
/// one keeps its mode). For copies of config files, which can hold passwords or tokens.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = private_file_options().truncate(true).open(path)?;
    file.write_all(bytes)?;
    file.flush()
}

/// Creates an empty owner-only file at `path` before SQLite opens it, so a new database (and the
/// WAL and journal files SQLite gives the same mode) is not readable by other users of a shared
/// Linux host. Does nothing for an existing file, an in-memory path, or on Windows.
pub fn precreate_private_db_file(path: &Path) {
    #[cfg(unix)]
    {
        if crate::webhook_queue::is_in_memory_sqlite_path(path)
            || path.to_string_lossy().trim_start().starts_with("file:")
        {
            return;
        }
        let _ = private_file_options().create_new(true).open(path);
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Saves `updates` (as for [`patch_server_toml_keys`]) into the config file at `path`, in place
/// and atomically: a `server.cfg` keeps its comments, order and other lines
/// ([`crate::server_cfg::patch_server_cfg_keys`]), a `server.toml` its other keys. A missing
/// file is created.
pub fn save_config_updates(path: &Path, updates: &[(&str, &[&str], String)]) -> io::Result<()> {
    let existing = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err),
    };
    write_config_atomically(path, &patch_config_text(path, &existing, updates))
}

/// Reads config text the way the file at `path` is read: as server.cfg or as server.toml.
pub(crate) fn parse_config_text(path: &Path, text: &str) -> ServerConfig {
    if crate::server_cfg::is_cfg_path(path) {
        ServerConfig::parse_cfg(text)
    } else {
        ServerConfig::parse_toml(text)
    }
}

/// Applies `updates` to the text of the config file at `path` with the patcher for its kind,
/// keeping a byte order mark and CRLF line endings.
pub(crate) fn patch_config_text(
    path: &Path,
    existing: &str,
    updates: &[(&str, &[&str], String)],
) -> String {
    if crate::server_cfg::is_cfg_path(path) {
        return crate::server_cfg::patch_server_cfg_keys(existing, updates);
    }
    let mut next = patch_server_toml_keys(existing, updates);
    if existing.starts_with('\u{feff}') {
        next.insert(0, '\u{feff}');
    }
    if existing.contains("\r\n") {
        next = next.replace('\n', "\r\n");
    }
    next
}

/// Writes `text` to a temporary file next to `path` and renames it into place, so an
/// interrupted save never leaves a truncated config (audit setup-01).
pub fn write_config_atomically(path: &Path, text: &str) -> io::Result<()> {
    let mut tmp_name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    tmp_name.push(".tmp");
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut file = private_file_options().truncate(true).open(&tmp_path)?;
        // The config can hold passwords and tokens: a new one is readable by its owner only, and
        // a save keeps whatever the host's admin set on the existing file.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path).map_or(0o600, |m| m.permissions().mode() & 0o777);
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.write_all(text.as_bytes())?;
        file.flush()?;
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Generates a cryptographically strong 64-char lowercase hex Bearer token (256 bits OS CSPRNG).
pub fn generate_admin_token() -> String {
    let mut hasher = blake3::Hasher::new();
    if let Ok((sk, pk)) = americasm_proto::generate_x25519_keypair() {
        hasher.update(&sk);
        hasher.update(&pk);
    }
    if let Ok(r8) = americasm_proto::generate_random_8() {
        hasher.update(&r8);
    }
    hasher.update(&std::process::id().to_le_bytes());
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(&now_ns.to_le_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Loads an existing non-empty token from `path`, or atomically generates and writes a new
/// strong random token to `path`. Returns `(token, was_created)`.
pub fn ensure_admin_token_file(path: &Path) -> io::Result<(String, bool)> {
    if path.exists() {
        let raw = fs::read_to_string(path)?;
        let trimmed = raw.trim().to_owned();
        if !trimmed.is_empty() {
            return Ok((trimmed, false));
        }
    }
    let token = generate_admin_token();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    writeln!(file, "{token}")?;
    file.flush()?;
    Ok((token, true))
}

/// Parses the numeric port from a `host:port` / `[::]:port` bind string, returning `fallback` on failure.
pub fn parse_bind_port(bind: &str, fallback: u16) -> u16 {
    let trimmed = bind.trim();
    if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        return addr.port();
    }
    trimmed
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(fallback)
}

/// Formats the clear public-hosting port-forwarding hint shown on startup, `--init`, and `/setup`.
pub fn format_port_forwarding_hint(udp_port: u16, asset_port: u16) -> String {
    format!("Public Hosting: Open UDP {udp_port} (gameplay) + TCP {asset_port} (resource assets)")
}

/// Formats a crisp Flat Industrial startup summary card printed cleanly when the server boots.
#[allow(clippy::too_many_arguments)]
pub fn format_startup_summary_card(
    server_name: &str,
    join_addr: &str,
    web_panel_url: Option<&str>,
    token_path: Option<&Path>,
    db_path: Option<&Path>,
    resources_loaded: usize,
    max_players: u16,
    profile: ServerProfile,
    onesync_mode: OneSyncPopulationMode,
) -> String {
    let udp_port = parse_bind_port(join_addr, DEFAULT_PORT);
    format_startup_summary_card_with_asset_port(
        server_name,
        join_addr,
        Some(udp_port.saturating_add(2)),
        web_panel_url,
        token_path,
        db_path,
        resources_loaded,
        max_players,
        profile,
        onesync_mode,
    )
}

/// Formats the startup summary card with an optional bound TCP resource asset port.
#[allow(clippy::too_many_arguments)]
fn format_startup_summary_card_with_version(
    server_name: &str,
    join_addr: &str,
    asset_port: Option<u16>,
    web_panel_url: Option<&str>,
    token_path: Option<&Path>,
    db_path: Option<&Path>,
    resources_loaded: usize,
    max_players: u16,
    profile: ServerProfile,
    onesync_mode: OneSyncPopulationMode,
    version: &str,
) -> String {
    let udp_port = parse_bind_port(join_addr, DEFAULT_PORT);
    let hosting_lines = match asset_port {
        Some(port) => {
            format!("|  Public Hosting   : Open UDP {udp_port} + TCP {port} (resource assets)")
        }
        None => format!(
            "|  Asset HTTP       : disabled\n|  Public Hosting   : Open UDP {udp_port} (gameplay)"
        ),
    };
    let panel_line = match web_panel_url {
        Some(url) => format!("{url}  (Setup Wizard: {url}/setup)"),
        None => "disabled (set web_panel_bind = \"127.0.0.1:40120\")".to_owned(),
    };
    let token_line = token_path
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "not configured".to_owned());
    let db_line = db_path
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "in-memory".to_owned());

    let prerelease_warning = if americasm_proto::compat::is_prerelease_version(version) {
        format!("|  WARNING           : PRERELEASE BUILD ({version})\n")
    } else {
        String::new()
    };

    format!(
        "\
+----------------------------------------------------------------------+
|  AMERICASM DEDICATED SERVER (LMP2 AEAD)                              |
+----------------------------------------------------------------------+
|  Server Name      : {server_name}
|  Join Address     : {join_addr} (UDP)
{hosting_lines}
|  Web Admin Panel  : {panel_line}
|  Admin Token File : {token_line}
|  Database         : {db_line}
{prerelease_warning}|  Resources Loaded : {resources_loaded} running
|  Capacity / Mode  : {max_players} max players ({profile}, OneSync: {onesync_mode})
|  Quick Commands   : status | players | resources | restart <res> | quit
+----------------------------------------------------------------------+"
    )
}

/// Formats the startup summary card with an optional bound TCP resource asset port.
/// Only advertises `+ TCP <port> (resource assets)` when `asset_port` is `Some(...)`.
#[allow(clippy::too_many_arguments)]
pub fn format_startup_summary_card_with_asset_port(
    server_name: &str,
    join_addr: &str,
    asset_port: Option<u16>,
    web_panel_url: Option<&str>,
    token_path: Option<&Path>,
    db_path: Option<&Path>,
    resources_loaded: usize,
    max_players: u16,
    profile: ServerProfile,
    onesync_mode: OneSyncPopulationMode,
) -> String {
    format_startup_summary_card_with_version(
        server_name,
        join_addr,
        asset_port,
        web_panel_url,
        token_path,
        db_path,
        resources_loaded,
        max_players,
        profile,
        onesync_mode,
        env!("CARGO_PKG_VERSION"),
    )
}
/// Atomically creates a default `server.toml` at `path` if it does not already exist.
/// Returns `Ok(true)` if a new file was written, or `Ok(false)` if it already existed.
pub fn write_default_server_toml(path: &Path) -> io::Result<bool> {
    match private_file_options().create_new(true).open(path) {
        Ok(mut file) => {
            file.write_all(DEFAULT_SERVER_TOML.as_bytes())?;
            file.flush()?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err),
    }
}

/// Default server display name written into first-run `server.toml` files (no personal names).
pub const FIRST_RUN_SERVER_NAME: &str = "AmericasM 3.0 Official Server";

/// Additional bundled resource included in first-run default configs (from T-001 map markers).
pub const FIRST_RUN_MAP_MARKERS_RESOURCE: &str = "americasm-map-markers";

/// Full list of default resources for a first-run `server.toml` (bundled resources plus map markers).
pub fn first_run_default_resources() -> Vec<&'static str> {
    let mut list = Vec::with_capacity(ALL_BUNDLED_RESOURCES.len() + 1);
    list.extend_from_slice(ALL_BUNDLED_RESOURCES);
    if !list.contains(&FIRST_RUN_MAP_MARKERS_RESOURCE) {
        list.push(FIRST_RUN_MAP_MARKERS_RESOURCE);
    }
    list
}

/// Renders a clean, commented first-run `server.toml` with safe defaults, server name
/// [`FIRST_RUN_SERVER_NAME`], and default resources including `americasm-map-markers`.
///
/// When `resources_dir` is `Some(dir)` and `dir` already exists on disk without
/// `americasm-map-markers`, that entry is emitted as a commented line so first launch still starts
/// cleanly on older resource bundles while enabling it automatically once installed.
pub fn render_first_run_server_toml(resources_dir: Option<&Path>) -> String {
    let markers_present_or_unknown = match resources_dir {
        Some(dir) if dir.is_dir() => dir.join(FIRST_RUN_MAP_MARKERS_RESOURCE).is_dir(),
        _ => true,
    };
    let mut rendered = DEFAULT_SERVER_TOML.replace(
        "name = \"AmericasM Dedicated Server\"",
        &format!("name = \"{FIRST_RUN_SERVER_NAME}\""),
    );
    let marker_line = if markers_present_or_unknown {
        format!("    \"americasm-welcome\",\n    \"{FIRST_RUN_MAP_MARKERS_RESOURCE}\",")
    } else {
        format!(
            "    \"americasm-welcome\",\n    # \"{FIRST_RUN_MAP_MARKERS_RESOURCE}\",  # uncomment once americasm-map-markers is in resources/"
        )
    };
    rendered = rendered.replacen("    \"americasm-welcome\",", &marker_line, 1);
    rendered
}

/// Atomically creates a commented first-run `server.toml` at `path` if it does not already exist.
/// Returns `Ok(true)` if a new file was written, or `Ok(false)` if it already existed.
pub fn write_first_run_server_toml(path: &Path, resources_dir: Option<&Path>) -> io::Result<bool> {
    match private_file_options().create_new(true).open(path) {
        Ok(mut file) => {
            let content = render_first_run_server_toml(resources_dir);
            file.write_all(content.as_bytes())?;
            file.flush()?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err),
    }
}

/// Plain-English configuration error with exact file, 1-based line/column, offending key, and fix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub key: Option<String>,
    pub message: String,
    pub fix: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(
                f,
                "Config error in {} (line {}, column {}): {}.",
                self.file, self.line, self.column, self.message
            )?;
        } else {
            write!(f, "Config error in {}: {}.", self.file, self.message)?;
        }
        if !self.fix.is_empty() {
            write!(f, "\n  Fix: {}", self.fix)?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

/// Minimum allowed `[scripting] watchdog_hard_us` value in `server.toml` (2 ms).
pub const MIN_WATCHDOG_HARD_US: u64 = americasm_script_lua::sandbox::DEFAULT_HARD_BUDGET_US;

/// Maximum allowed `[scripting] watchdog_hard_us` value in `server.toml` (20 ms).
pub const MAX_WATCHDOG_HARD_US: u64 = 20_000;

pub(crate) const KNOWN_CHARACTERS_KEYS: &[&str] = &["game_characters", "locked_groups"];

pub(crate) const KNOWN_SCRIPTING_KEYS: &[&str] = &["watchdog_hard_us"];

pub(crate) const KNOWN_LOADING_SCREEN_KEYS: &[&str] = &[
    "enabled",
    "title",
    "subtitle",
    "accent_hex",
    "bg_hex",
    "discord_url",
    "website_url",
    "tips",
    "rules",
];

pub(crate) const KNOWN_SERVER_TOML_KEYS: &[&str] = &[
    "name",
    "bind",
    "asset_http_bind",
    "sv_asset_http_bind",
    "connect_page",
    "sv_connect_page",
    "webapi_info",
    "sv_webapi_info",
    "webapi_players",
    "sv_webapi_players",
    "webapi_dynamic",
    "sv_webapi_dynamic",
    "webapi_players_token",
    "server_icon",
    "asset_cdn_url",
    "sv_asset_cdn_url",
    "profile",
    "server_profile",
    "max_players",
    "tick_rate_hz",
    "tick_rate",
    "client_timeout_ms",
    "resources_dir",
    "bot",
    "bot_mode",
    "admin_identities",
    "allow_loopback_admin",
    "enable_wan_discovery",
    "db_path",
    "db_file",
    "database_url",
    "sv_database_url",
    "bans_path",
    "bans_file",
    "characters_path",
    "characters_file",
    "economy_path",
    "economy_file",
    "admin_audit_path",
    "admin_audit_file",
    "disable_sp_economy",
    "drop_weapon_on_death",
    "weapon_drop_expiry_secs",
    "isolate_character_creator_bucket",
    "builtin_character_creator",
    "max_egress_bytes_per_sec",
    "allowed_client_builds",
    "webhook_allowed_hosts",
    "websocket_allowed_hosts",
    "private_backend_hosts",
    "max_connecting_queue",
    "connecting_timeout_ms",
    "visibility",
    "whitelist_enabled",
    "whitelist_only",
    "whitelisted",
    "whitelist_ids",
    "whitelist",
    "admin_api_token",
    "webpanel_delegation_token",
    "admin_api_bind",
    "web_panel_bind",
    "server_key_path",
    "server_key_file",
    "enable_anticheat",
    "anticheat",
    "rcon_password",
    "rcon_bind",
    "rcon_allow_remote",
    "masterlist_url",
    "sv_masterlist",
    "public_endpoint",
    "sv_endpoint",
    "tags",
    "sv_tags",
    "icon_url",
    "sv_icon_url",
    "banner_url",
    "sv_banner_url",
    "description",
    "sv_description",
    "website",
    "sv_website",
    "discord",
    "sv_discord",
    "privacy",
    "sv_privacy",
    "privacy_player",
    "sv_privacy_player",
    "privacy_join_epoch",
    "sv_privacy_join_epoch",
    "preset",
    "world_preset",
    "enable_police",
    "enable_wanted_police",
    "police_chatter",
    "vehicle_radio",
    "enable_npc_encounters",
    "traffic_density",
    "ped_density",
    "onesync_population_mode",
    "blip_mode",
    "sv_blip_mode",
    "enable_pvp",
    "purge_story_hud",
    "weather",
    "time_hour",
    "time_minute",
    "freeze_clock",
    "enable_economy",
    "enable_voice",
    "enabled_resources",
    "disabled_resources",
    "hot_reload",
    "principals",
    "rules",
    "allow_http_resources",
    "allow_ace_mutate_resources",
    "allow_csharp_resources",
    "allow_node_resources",
    "node_path",
    "anticheat_enabled",
    "ac_enabled",
    "ac_movement_speed",
    "movement_speed_action",
    "ac_movement_acceleration",
    "movement_acceleration_action",
    "ac_teleport",
    "teleport_action",
    "ac_fire_rate",
    "fire_rate_action",
    "ac_weapon_range",
    "weapon_range_action",
    "ac_godmode",
    "godmode_action",
    "ac_entity_spam",
    "entity_spam_action",
    "max_entity_spawns_per_window",
    "godmode_damage_threshold",
    "require_signed_resources",
    "resource_signing_pubkeys",
    "script_player_ips",
    "masterlist_v2_enabled",
    "masterlist_v2",
    "masterlist_region",
    "region",
    "masterlist_language",
    "language",
    "masterlist_tags",
    "pcap_dir",
    "backup_dir",
];

pub(crate) fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let n = a.len();
    let m = b.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in dp.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    dp[n][m]
}

/// Suggests the closest valid `server.toml` key to `unknown`, if one is within edit distance 3.
pub fn suggest_closest_key(unknown: &str, candidates: &[&'static str]) -> Option<&'static str> {
    let needle = unknown.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    let max_dist = 3usize.min(needle.len().saturating_sub(1).max(1));
    let mut best: Option<(&'static str, usize)> = None;
    for &cand in candidates {
        let dist = damerau_levenshtein(&needle, cand);
        if dist <= max_dist && best.is_none_or(|(_, d)| dist < d) {
            best = Some((cand, dist));
        }
    }
    best.map(|(cand, _)| cand)
}

fn find_unterminated_quote_col(s: &str) -> Option<(usize, char)> {
    let mut open: Option<(usize, char)> = None;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (open, ch) {
            (Some((_, '"')), '\\') => escaped = true,
            (Some((_, q)), c) if c == q => open = None,
            (None, '"' | '\'') => open = Some((idx, ch)),
            _ => {}
        }
    }
    open
}

pub(crate) fn validate_typed_toml_value(
    file: &str,
    section: &str,
    key: &str,
    val: &str,
    line_no: usize,
    val_col: usize,
) -> Result<(), ConfigError> {
    let unq = unquote(val);
    let err = |expected: &str, fix: String| ConfigError {
        file: file.to_owned(),
        line: line_no,
        column: val_col,
        key: Some(key.to_owned()),
        message: format!("invalid value for '{key}' (expected {expected})"),
        fix,
    };

    if section == "characters" {
        if key == "game_characters" && parse_bool(unq).is_none() {
            return Err(err(
                "true or false",
                format!("Set '{key} = true' or '{key} = false'."),
            ));
        }
        return Ok(());
    }
    if section == "loading_screen" {
        if key == "enabled" && parse_bool(unq).is_none() {
            return Err(err(
                "true or false",
                "Set 'enabled = true' or 'enabled = false' under [loading_screen].".to_owned(),
            ));
        }
        return Ok(());
    }
    if section == "scripting" {
        if key == "watchdog_hard_us" {
            match unq.parse::<u64>() {
                Ok(v) if (MIN_WATCHDOG_HARD_US..=MAX_WATCHDOG_HARD_US).contains(&v) => {}
                Ok(v) => {
                    return Err(ConfigError {
                        file: file.to_owned(),
                        line: line_no,
                        column: val_col,
                        key: Some(key.to_owned()),
                        message: format!(
                            "invalid value '{v}' for '[scripting] watchdog_hard_us' (must be between {MIN_WATCHDOG_HARD_US} and {MAX_WATCHDOG_HARD_US} microseconds)"
                        ),
                        fix: format!(
                            "Set 'watchdog_hard_us' under [scripting] to a whole number between {MIN_WATCHDOG_HARD_US} and {MAX_WATCHDOG_HARD_US} (for example: watchdog_hard_us = {MIN_WATCHDOG_HARD_US})."
                        ),
                    });
                }
                Err(_) => {
                    return Err(err(
                        "a whole number between 2000 and 20000 microseconds",
                        format!(
                            "Set 'watchdog_hard_us' under [scripting] to a whole number between {MIN_WATCHDOG_HARD_US} and {MAX_WATCHDOG_HARD_US} (for example: watchdog_hard_us = {MIN_WATCHDOG_HARD_US})."
                        ),
                    ));
                }
            }
        }
        return Ok(());
    }

    match key {
        "max_players" | "tick_rate" | "tick_rate_hz" => {
            if unq.parse::<u16>().is_err() {
                return Err(err(
                    "a whole number",
                    format!("Set '{key}' to a whole number (for example: {key} = 64)."),
                ));
            }
        }
        "client_timeout_ms" | "connecting_timeout_ms" => {
            if unq.parse::<u64>().is_err() {
                return Err(err(
                    "a whole number in milliseconds",
                    format!("Set '{key}' to a positive number of milliseconds."),
                ));
            }
        }
        "weapon_drop_expiry_secs" => {
            if !unq
                .parse::<u64>()
                .is_ok_and(|s| s >= americasm_proto::MIN_WEAPON_DROP_EXPIRY_SECS)
            {
                return Err(err(
                    "a whole number of seconds (>= 5)",
                    format!(
                        "Set '{key}' to at least {} seconds (for example: {key} = {}).",
                        americasm_proto::MIN_WEAPON_DROP_EXPIRY_SECS,
                        americasm_proto::DEFAULT_WEAPON_DROP_EXPIRY_SECS
                    ),
                ));
            }
        }
        "max_egress_bytes_per_sec"
        | "godmode_damage_threshold"
        | "privacy_join_epoch"
        | "sv_privacy_join_epoch" => {
            if unq.parse::<u32>().is_err() {
                return Err(err(
                    "a non-negative whole number",
                    format!("Set '{key}' to a non-negative integer."),
                ));
            }
        }
        "max_connecting_queue" | "max_entity_spawns_per_window" => {
            if unq.parse::<usize>().is_err() {
                return Err(err(
                    "a positive whole number",
                    format!("Set '{key}' to a positive integer."),
                ));
            }
        }
        "time_hour" => {
            if !matches!(unq.parse::<u8>(), Ok(0..=23)) {
                return Err(err(
                    "an hour between 0 and 23",
                    "Set 'time_hour' to an integer from 0 to 23 (for example: time_hour = 12)."
                        .to_owned(),
                ));
            }
        }
        "time_minute" => {
            if !matches!(unq.parse::<u8>(), Ok(0..=59)) {
                return Err(err(
                    "a minute between 0 and 59",
                    "Set 'time_minute' to an integer from 0 to 59 (for example: time_minute = 0)."
                        .to_owned(),
                ));
            }
        }
        "traffic_density" | "ped_density" => {
            if !unq.parse::<f32>().is_ok_and(f32::is_finite) {
                return Err(err(
                    "a number between 0.0 and 1.0",
                    format!(
                        "Set '{key}' to a decimal between 0.0 and 1.0 (for example: {key} = 1.0)."
                    ),
                ));
            }
        }
        "allow_loopback_admin"
        | "enable_wan_discovery"
        | "disable_sp_economy"
        | "drop_weapon_on_death"
        | "isolate_character_creator_bucket"
        | "builtin_character_creator"
        | "whitelist_only"
        | "whitelisted"
        | "whitelist_enabled"
        | "enable_anticheat"
        | "anticheat"
        | "rcon_allow_remote"
        | "enable_police"
        | "enable_wanted_police"
        | "police_chatter"
        | "vehicle_radio"
        | "enable_npc_encounters"
        | "enable_pvp"
        | "purge_story_hud"
        | "freeze_clock"
        | "enable_economy"
        | "enable_voice"
        | "anticheat_enabled"
        | "ac_enabled"
        | "require_signed_resources"
        | "script_player_ips"
        | "connect_page"
        | "sv_connect_page"
        | "webapi_info"
        | "sv_webapi_info"
        | "webapi_players"
        | "sv_webapi_players"
        | "webapi_dynamic"
        | "sv_webapi_dynamic"
        | "masterlist_v2_enabled"
        | "masterlist_v2"
        | "privacy"
        | "sv_privacy"
        | "privacy_player"
        | "sv_privacy_player" => {
            if parse_bool(unq).is_none() {
                return Err(err(
                    "true or false",
                    format!("Set '{key} = true' or '{key} = false'."),
                ));
            }
        }
        "profile" | "server_profile" if !unq.is_empty() => {
            if unq.parse::<ServerProfile>().is_err() {
                return Err(err(
                    "\"standard\" or \"high\"",
                    format!("Set '{key} = \"high\"' or '{key} = \"standard\"'."),
                ));
            }
        }
        "visibility" if !unq.is_empty() => {
            if unq.parse::<ServerVisibility>().is_err() {
                return Err(err(
                    "\"private\", \"public\", or \"public-whitelisted\"",
                    "Set 'visibility' to \"private\", \"public\", or \"public-whitelisted\"."
                        .to_owned(),
                ));
            }
        }
        "preset" | "world_preset" if !unq.is_empty() => {
            if unq.parse::<WorldPreset>().is_err() {
                return Err(err(
                    "\"freeroam\", \"rp-starter\", \"blank-sandbox\", or \"custom\"",
                    "Set 'preset' to \"freeroam\", \"rp-starter\", \"blank-sandbox\", or \"custom\"."
                        .to_owned(),
                ));
            }
        }
        "onesync_population_mode" if !unq.is_empty() => {
            if unq.parse::<OneSyncPopulationMode>().is_err() {
                return Err(err(
                    "\"off\", \"vehicles\", \"full\", or \"infinity\"",
                    "Set 'onesync_population_mode' to \"off\", \"vehicles\", \"full\", or \"infinity\"."
                        .to_owned(),
                ));
            }
        }
        "blip_mode" | "sv_blip_mode" if !unq.is_empty() => {
            if unq.parse::<BlipMode>().is_err() {
                return Err(err(
                    "\"scoped\", \"global\", or \"off\"",
                    "Set 'blip_mode' to \"scoped\", \"global\", or \"off\".".to_owned(),
                ));
            }
        }
        "weather" if !unq.is_empty() => {
            let upper = unq.trim().to_ascii_uppercase();
            if !VALID_WORLD_WEATHERS.contains(&upper.as_str()) {
                return Err(err(
                    "a supported weather name",
                    format!(
                        "Set 'weather' to one of: {}.",
                        VALID_WORLD_WEATHERS.join(", ")
                    ),
                ));
            }
        }
        "movement_speed_action"
        | "ac_movement_speed"
        | "movement_acceleration_action"
        | "ac_movement_acceleration"
        | "teleport_action"
        | "ac_teleport"
        | "fire_rate_action"
        | "ac_fire_rate"
        | "weapon_range_action"
        | "ac_weapon_range"
        | "godmode_action"
        | "ac_godmode"
        | "entity_spam_action"
        | "ac_entity_spam" => {
            if parse_anticheat_action(unq).is_none() {
                return Err(err(
                    "\"log\", \"warn\", \"snapback\", \"kick\", or \"ban\"",
                    format!(
                        "Set '{key}' to one of: \"log\", \"warn\", \"snapback\", \"kick\", \"ban\"."
                    ),
                ));
            }
        }
        "database_url" | "sv_database_url" => {
            let trimmed = unq.trim();
            if !trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("off")
                && !trimmed.eq_ignore_ascii_case("disabled")
                && let Err(reason) = StorageDsn::parse(trimmed)
            {
                return Err(ConfigError {
                    file: file.to_owned(),
                    line: line_no,
                    column: val_col,
                    key: Some(key.to_owned()),
                    message: format!("invalid '{key}' ({reason})"),
                    fix: format!(
                        "Fix '{key}' (for example: postgres://user:pass@host:5432/db or mysql://user:pass@host:3306/db) or remove it to use the local SQLite database."
                    ),
                });
            }
        }
        _ => {}
    }
    Ok(())
}

/// Validates a `server.toml` document for syntax errors, unknown keys (with closest-key
/// suggestions), and invalid typed values, returning the parsed [`ServerConfig`] when valid.
/// Does not alter any existing [`ServerConfig::parse_toml`] key semantics.
pub fn validate_server_toml(file_label: &str, text: &str) -> Result<ServerConfig, ConfigError> {
    let mut current_section = String::new();
    let mut pending_array: Option<(usize, usize, String)> = None;

    for (idx, raw_line) in text.trim_start_matches('\u{FEFF}').lines().enumerate() {
        let line_no = idx + 1;
        let stripped = strip_comment(raw_line);
        let leading_ws = stripped.len() - stripped.trim_start().len();
        let cleaned = stripped.trim();

        if let Some((open_line, open_col, open_key)) = pending_array.take() {
            if let Some((q_idx, q)) = find_unterminated_quote_col(cleaned) {
                return Err(ConfigError {
                    file: file_label.to_owned(),
                    line: line_no,
                    column: leading_ws + q_idx + 1,
                    key: Some(open_key.clone()),
                    message: format!("unterminated string in '{open_key}' list"),
                    fix: format!("Close the string on line {line_no} with a matching {q} quote."),
                });
            }
            if !has_unquoted_close_bracket(cleaned) {
                pending_array = Some((open_line, open_col, open_key));
            }
            continue;
        }

        if cleaned.is_empty() || cleaned.starts_with(';') {
            continue;
        }

        if let Some(rest) = cleaned.strip_prefix('[') {
            if let Some(header) = rest.strip_suffix(']') {
                let sec = header.trim().to_ascii_lowercase();
                if sec.is_empty() {
                    return Err(ConfigError {
                        file: file_label.to_owned(),
                        line: line_no,
                        column: leading_ws + 1,
                        key: None,
                        message: "empty section header '[]'".to_owned(),
                        fix: "Use a valid section name such as [server], [world], or [resources]."
                            .to_owned(),
                    });
                }
                current_section = sec;
                continue;
            }
            return Err(ConfigError {
                file: file_label.to_owned(),
                line: line_no,
                column: leading_ws + 1,
                key: None,
                message: format!("malformed section header '{cleaned}' (missing closing ']')"),
                fix: format!("Add a closing ']' to the section header on line {line_no}."),
            });
        }

        let Some((raw_key, raw_val)) = cleaned.split_once('=') else {
            let token = cleaned.split_whitespace().next().unwrap_or(cleaned);
            return Err(ConfigError {
                file: file_label.to_owned(),
                line: line_no,
                column: leading_ws + 1,
                key: Some(token.to_owned()),
                message: format!("invalid TOML line near '{token}' (expected 'key = value')"),
                fix: format!(
                    "Use 'key = value' syntax on line {line_no}, or prefix comments with '#'."
                ),
            });
        };

        let key_trimmed = raw_key.trim();
        let key_col = leading_ws + 1;
        if key_trimmed.is_empty() {
            return Err(ConfigError {
                file: file_label.to_owned(),
                line: line_no,
                column: key_col,
                key: None,
                message: "missing setting name before '='".to_owned(),
                fix: format!("Add a valid setting name before '=' on line {line_no}."),
            });
        }

        let eq_pos = stripped.find('=').unwrap_or(leading_ws);
        let after_eq = &stripped[eq_pos + 1..];
        let val_ws = after_eq.len() - after_eq.trim_start().len();
        let val_col = eq_pos + 2 + val_ws;
        let val = raw_val.trim();

        if val.is_empty() {
            return Err(ConfigError {
                file: file_label.to_owned(),
                line: line_no,
                column: val_col,
                key: Some(key_trimmed.to_owned()),
                message: format!("missing value for setting '{key_trimmed}'"),
                fix: format!("Provide a value after '=' for '{key_trimmed}' on line {line_no}."),
            });
        }

        if let Some((q_idx, q)) = find_unterminated_quote_col(val) {
            return Err(ConfigError {
                file: file_label.to_owned(),
                line: line_no,
                column: val_col + q_idx,
                key: Some(key_trimmed.to_owned()),
                message: format!("unterminated string for setting '{key_trimmed}'"),
                fix: format!("Add a closing {q} quote to '{key_trimmed}' on line {line_no}."),
            });
        }

        if val.starts_with('[') && !has_unquoted_close_bracket(val) {
            pending_array = Some((line_no, val_col, key_trimmed.to_owned()));
        }

        // Free-form sections accept arbitrary keys.
        if matches!(
            current_section.as_str(),
            "convars" | "replicated_convars" | "server_info_convars" | "shop_zones"
        ) {
            continue;
        }

        let key_lc = key_trimmed.to_ascii_lowercase();
        let valid_keys = match current_section.as_str() {
            "characters" => KNOWN_CHARACTERS_KEYS,
            "loading_screen" => KNOWN_LOADING_SCREEN_KEYS,
            "scripting" => KNOWN_SCRIPTING_KEYS,
            "story" => americasm_proto::SpDisableSwitches::NAMES,
            _ => KNOWN_SERVER_TOML_KEYS,
        };

        if !valid_keys.contains(&key_lc.as_str()) {
            let fix = match suggest_closest_key(&key_lc, valid_keys) {
                Some(suggestion) => format!(
                    "Did you mean '{suggestion}'? Replace '{key_trimmed}' with '{suggestion}' in {file_label}."
                ),
                None => format!(
                    "Remove unknown setting '{key_trimmed}' from {file_label} or check spelling against server.example.toml."
                ),
            };
            return Err(ConfigError {
                file: file_label.to_owned(),
                line: line_no,
                column: key_col,
                key: Some(key_trimmed.to_owned()),
                message: format!("unknown setting '{key_trimmed}'"),
                fix,
            });
        }

        if current_section == "story" && !matches!(unquote(val), "true" | "false") {
            return Err(ConfigError {
                file: file_label.to_owned(),
                line: line_no,
                column: val_col,
                key: Some(key_trimmed.to_owned()),
                message: format!("'{key_trimmed}' must be true or false"),
                fix: format!("Set '{key_trimmed}' to true or false in {file_label}."),
            });
        }

        if !val.starts_with('[') || current_section == "scripting" {
            validate_typed_toml_value(
                file_label,
                &current_section,
                &key_lc,
                val,
                line_no,
                val_col,
            )?;
        }
    }

    if let Some((open_line, open_col, open_key)) = pending_array {
        return Err(ConfigError {
            file: file_label.to_owned(),
            line: open_line,
            column: open_col,
            key: Some(open_key.clone()),
            message: format!("unterminated list '[' for setting '{open_key}'"),
            fix: format!("Add a closing ']' to finish the '{open_key}' list."),
        });
    }

    Ok(ServerConfig::parse_toml(text))
}

/// Default broadcast snapshot tick rate in Hz.
pub const DEFAULT_TICK_RATE_HZ: u16 = 25;

/// Default client inactivity timeout in milliseconds (15 s tolerates pauses/load screens/100+ bot bursts).
pub const DEFAULT_CLIENT_TIMEOUT_MS: u64 = 15_000;

/// Maximum entries accepted in `ServerConfig::allowed_client_builds` (DoS cap on `ClientAuth`).
pub const MAX_ALLOWED_CLIENT_BUILDS: usize = 32;

/// Longest server name in bytes: the v1 heartbeat verifier refuses more than 128 (the Welcome
/// message could carry 256, but a name between the two would drop the server off the list).
pub const MAX_SERVER_NAME_BYTES: usize = 128;

/// Control characters and bidi embedding, override and isolate characters, which can make a
/// name read differently from what it is. Joiners and direction marks that some scripts need
/// (U+200C, U+200D, U+200E, U+200F) are kept.
fn is_hidden_name_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Returns `raw` without control and bidi override characters and cut to
/// [`MAX_SERVER_NAME_BYTES`] at a character boundary. A name that needs no change is returned
/// as is.
pub fn clean_server_name(raw: &str) -> String {
    let mut name: String = raw.chars().filter(|c| !is_hidden_name_char(*c)).collect();
    if name.len() > MAX_SERVER_NAME_BYTES {
        let mut end = MAX_SERVER_NAME_BYTES;
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name.truncate(end);
    }
    name
}

/// Deterministically resolves a build identifier string from `allowed_client_builds` into a
/// 32-byte `game_build_hash` bound into the LMP2 handshake transcript:
/// - `"default"` -> [`DEFAULT_GAME_BUILD_HASH`] (`[0u8; 32]`)
/// - 64-char hex string -> decoded 32-byte digest
/// - any other non-empty build/fork tag (e.g. `"high-v1"`) -> `BLAKE3(tag)`
pub fn resolve_client_build_hash(spec: &str) -> [u8; 32] {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        return DEFAULT_GAME_BUILD_HASH;
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        let bytes = trimmed.as_bytes();
        let mut ok = true;
        for (i, slot) in out.iter_mut().enumerate() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i * 2..i * 2 + 2])
                && let Ok(val) = u8::from_str_radix(hex, 16)
            {
                *slot = val;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            return out;
        }
    }
    *blake3::hash(trimmed.as_bytes()).as_bytes()
}

/// Default per-client outbound snapshot bandwidth cap in bytes/sec (`128 KiB/s` = ~1 Mbps).
/// Prevents 200-player crowds from saturating client links while the priority accumulator
/// guarantees zero entity starvation. Set to `0` for unlimited egress.
pub const DEFAULT_MAX_EGRESS_BYTES_PER_SEC: u32 = 131_072;

/// Configurable `[anticheat]` section for Anti-Cheat v2.
///
/// Defaults to enabled in safe `Warn`/`Log` mode so legitimate players and existing tests
/// suffer zero false positives while recording structured violations for admins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntiCheatConfig {
    pub enabled: bool,
    pub policy: AntiCheatPolicy,
}

impl Default for AntiCheatConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            policy: AntiCheatPolicy::default(),
        }
    }
}

/// Parses an [`AntiCheatAction`] string (`"log" | "warn" | "snapback" | "kick" | "ban"`).
pub fn parse_anticheat_action(raw: &str) -> Option<AntiCheatAction> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "log" => Some(AntiCheatAction::Log),
        "warn" => Some(AntiCheatAction::Warn),
        "snapback" | "snap" => Some(AntiCheatAction::Snapback),
        "kick" => Some(AntiCheatAction::Kick),
        "ban" => Some(AntiCheatAction::Ban),
        _ => None,
    }
}

/// GlobalState bag key carrying the server's customizable loading screen branding JSON.
pub const LOADING_SCREEN_STATE_BAG_KEY: &str = "americasm:loading_screen";

/// Default Flat Industrial loading screen accent color (`#5B8E1C`).
pub const DEFAULT_LOADING_ACCENT_HEX: &str = "#5B8E1C";

/// Default Flat Industrial loading screen background color (`#171A21`).
pub const DEFAULT_LOADING_BG_HEX: &str = "#171A21";

pub const MAX_LOADING_TITLE_LEN: usize = 64;
pub const MAX_LOADING_SUBTITLE_LEN: usize = 96;
pub const MAX_LOADING_URL_LEN: usize = 96;
pub const MAX_LOADING_TIPS: usize = 8;
pub const MAX_LOADING_RULES: usize = 8;
pub const MAX_LOADING_ITEM_LEN: usize = 120;

/// Customizable `[loading_screen]` branding & tips/rules configuration in `server.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadingScreenConfig {
    pub enabled: bool,
    pub title: String,
    pub subtitle: String,
    pub accent_hex: String,
    pub bg_hex: String,
    pub discord_url: String,
    pub website_url: String,
    pub tips: Vec<String>,
    pub rules: Vec<String>,
}

impl Default for LoadingScreenConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            title: String::new(),
            subtitle: "AmericasM multiplayer".to_owned(),
            accent_hex: DEFAULT_LOADING_ACCENT_HEX.to_owned(),
            bg_hex: DEFAULT_LOADING_BG_HEX.to_owned(),
            discord_url: String::new(),
            website_url: "https://americasm.tech".to_owned(),
            tips: vec![
                "Press F8 to open the console.".to_owned(),
                "Press T to chat. Hold N to talk to nearby players.".to_owned(),
                "Hold Z to see who is online.".to_owned(),
            ],
            rules: vec![
                "Treat other players and staff with respect.".to_owned(),
                "Don’t cheat, exploit bugs or use unauthorized automation.".to_owned(),
                "Follow the rules for this game mode.".to_owned(),
            ],
        }
    }
}

/// Sanitizes a loading-screen text string by stripping control characters and bounding its length.
pub fn sanitize_loading_text(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Sanitizes a `#RRGGBB` hex color string, returning uppercase `#RRGGBB` or `fallback`.
pub fn sanitize_hex_color(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("#{}", hex.to_ascii_uppercase())
    } else {
        fallback.to_owned()
    }
}

/// Sanitizes an optional Discord/website URL (rejects `javascript:`/`data:` schemes and control chars).
pub fn sanitize_loading_url(raw: &str, max_chars: usize) -> String {
    let clean = sanitize_loading_text(raw, max_chars);
    if clean.is_empty() {
        return String::new();
    }
    let lc = clean.to_ascii_lowercase();
    if lc.starts_with("https://")
        || lc.starts_with("http://")
        || lc.starts_with("discord.gg/")
        || lc.starts_with("www.")
    {
        clean
    } else {
        String::new()
    }
}

fn escape_loading_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn truncate_str_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

impl LoadingScreenConfig {
    /// Returns a sanitized, bounded copy of this loading screen configuration.
    pub fn sanitized(&self) -> Self {
        let tips = self
            .tips
            .iter()
            .map(|s| sanitize_loading_text(s, MAX_LOADING_ITEM_LEN))
            .filter(|s| !s.is_empty())
            .take(MAX_LOADING_TIPS)
            .collect();
        let rules = self
            .rules
            .iter()
            .map(|s| sanitize_loading_text(s, MAX_LOADING_ITEM_LEN))
            .filter(|s| !s.is_empty())
            .take(MAX_LOADING_RULES)
            .collect();
        Self {
            enabled: self.enabled,
            title: sanitize_loading_text(&self.title, MAX_LOADING_TITLE_LEN),
            subtitle: sanitize_loading_text(&self.subtitle, MAX_LOADING_SUBTITLE_LEN),
            accent_hex: sanitize_hex_color(&self.accent_hex, DEFAULT_LOADING_ACCENT_HEX),
            bg_hex: sanitize_hex_color(&self.bg_hex, DEFAULT_LOADING_BG_HEX),
            discord_url: sanitize_loading_url(&self.discord_url, MAX_LOADING_URL_LEN),
            website_url: sanitize_loading_url(&self.website_url, MAX_LOADING_URL_LEN),
            tips,
            rules,
        }
    }

    /// Serializes the full sanitized configuration as JSON for `GET /v1/loading-screen`.
    pub fn to_full_json(&self, fallback_title: &str) -> String {
        let clean = self.sanitized();
        let title = if clean.title.is_empty() {
            sanitize_loading_text(fallback_title, MAX_LOADING_TITLE_LEN)
        } else {
            clean.title
        };
        let tips_json: Vec<String> = clean
            .tips
            .iter()
            .map(|t| format!("\"{}\"", escape_loading_json(t)))
            .collect();
        let rules_json: Vec<String> = clean
            .rules
            .iter()
            .map(|r| format!("\"{}\"", escape_loading_json(r)))
            .collect();
        format!(
            r#"{{"enabled":{},"title":"{}","subtitle":"{}","accent_hex":"{}","bg_hex":"{}","discord_url":"{}","website_url":"{}","tips":[{}],"rules":[{}]}}"#,
            clean.enabled,
            escape_loading_json(&title),
            escape_loading_json(&clean.subtitle),
            escape_loading_json(&clean.accent_hex),
            escape_loading_json(&clean.bg_hex),
            escape_loading_json(&clean.discord_url),
            escape_loading_json(&clean.website_url),
            tips_json.join(","),
            rules_json.join(","),
        )
    }

    /// Encodes this configuration into replicated `GlobalState` key/value pairs where EVERY
    /// `Some(value)` is strictly `<= americasm_proto::MAX_BAG_STR_LEN` (256 bytes) so LMP2
    /// wire encoding never fails.
    ///
    /// - Always sets `americasm:loading_screen` to valid JSON (`<= 256` bytes).
    /// - If the full JSON fits in `<= 256` bytes, stores it directly in `americasm:loading_screen`
    ///   and clears companion keys.
    /// - Otherwise stores core branding in `americasm:loading_screen` and replicates links/tips/rules
    ///   in bounded companion keys (`americasm:loading_screen:links`, `:tip:0..7`, `:rule:0..7`).
    pub fn to_state_bag_entries(&self, fallback_title: &str) -> Vec<(String, Option<String>)> {
        let max_len = americasm_proto::MAX_BAG_STR_LEN;
        let clean = self.sanitized();
        let full = clean.to_full_json(fallback_title);
        let mut out = Vec::with_capacity(2 + MAX_LOADING_TIPS + MAX_LOADING_RULES);
        if full.len() <= max_len {
            out.push((LOADING_SCREEN_STATE_BAG_KEY.to_owned(), Some(full)));
            out.push((format!("{LOADING_SCREEN_STATE_BAG_KEY}:links"), None));
            for i in 0..MAX_LOADING_TIPS {
                out.push((format!("{LOADING_SCREEN_STATE_BAG_KEY}:tip:{i}"), None));
            }
            for i in 0..MAX_LOADING_RULES {
                out.push((format!("{LOADING_SCREEN_STATE_BAG_KEY}:rule:{i}"), None));
            }
            return out;
        }

        let mut title = if clean.title.is_empty() {
            sanitize_loading_text(fallback_title, MAX_LOADING_TITLE_LEN)
        } else {
            clean.title.clone()
        };
        let mut subtitle = clean.subtitle.clone();
        let build_core = |t: &str, s: &str| {
            format!(
                r#"{{"enabled":{},"title":"{}","subtitle":"{}","accent_hex":"{}","bg_hex":"{}"}}"#,
                clean.enabled,
                escape_loading_json(t),
                escape_loading_json(s),
                escape_loading_json(&clean.accent_hex),
                escape_loading_json(&clean.bg_hex),
            )
        };
        let mut core = build_core(&title, &subtitle);
        while core.len() > max_len && !subtitle.is_empty() {
            let next_chars = subtitle.chars().count().saturating_sub(4);
            subtitle = truncate_str_chars(&subtitle, next_chars);
            core = build_core(&title, &subtitle);
        }
        while core.len() > max_len && !title.is_empty() {
            let next_chars = title.chars().count().saturating_sub(4);
            title = truncate_str_chars(&title, next_chars);
            core = build_core(&title, &subtitle);
        }
        out.push((LOADING_SCREEN_STATE_BAG_KEY.to_owned(), Some(core)));

        if clean.discord_url.is_empty() && clean.website_url.is_empty() {
            out.push((format!("{LOADING_SCREEN_STATE_BAG_KEY}:links"), None));
        } else {
            let links_json = format!(
                r#"{{"discord_url":"{}","website_url":"{}"}}"#,
                escape_loading_json(&clean.discord_url),
                escape_loading_json(&clean.website_url),
            );
            let links_val = if links_json.len() <= max_len {
                Some(links_json)
            } else {
                Some(format!(
                    r#"{{"discord_url":"{}","website_url":"{}"}}"#,
                    escape_loading_json(&truncate_str_chars(&clean.discord_url, 64)),
                    escape_loading_json(&truncate_str_chars(&clean.website_url, 64)),
                ))
            };
            out.push((format!("{LOADING_SCREEN_STATE_BAG_KEY}:links"), links_val));
        }

        for i in 0..MAX_LOADING_TIPS {
            let val = clean.tips.get(i).cloned().map(|mut s| {
                while s.len() > max_len {
                    let n = s.chars().count().saturating_sub(4);
                    s = truncate_str_chars(&s, n);
                }
                s
            });
            out.push((format!("{LOADING_SCREEN_STATE_BAG_KEY}:tip:{i}"), val));
        }
        for i in 0..MAX_LOADING_RULES {
            let val = clean.rules.get(i).cloned().map(|mut s| {
                while s.len() > max_len {
                    let n = s.chars().count().saturating_sub(4);
                    s = truncate_str_chars(&s, n);
                }
                s
            });
            out.push((format!("{LOADING_SCREEN_STATE_BAG_KEY}:rule:{i}"), val));
        }
        out
    }

    /// Formats a TOML single-line array of strings safe for `patch_server_toml_keys`.
    pub fn to_toml_updates(&self) -> Vec<(&'static str, &'static [&'static str], String)> {
        let clean = self.sanitized();
        let safe = |s: &str| {
            s.replace(['"', '\\'], "'")
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
        };
        let fmt_list = |items: &[String]| {
            let parts: Vec<String> = items.iter().map(|s| format!("\"{}\"", safe(s))).collect();
            format!("[{}]", parts.join(", "))
        };
        vec![
            (
                "loading_screen",
                &["enabled"][..],
                clean.enabled.to_string(),
            ),
            (
                "loading_screen",
                &["title"][..],
                format!("\"{}\"", safe(&clean.title)),
            ),
            (
                "loading_screen",
                &["subtitle"][..],
                format!("\"{}\"", safe(&clean.subtitle)),
            ),
            (
                "loading_screen",
                &["accent_hex"][..],
                format!("\"{}\"", safe(&clean.accent_hex)),
            ),
            (
                "loading_screen",
                &["bg_hex"][..],
                format!("\"{}\"", safe(&clean.bg_hex)),
            ),
            (
                "loading_screen",
                &["discord_url"][..],
                format!("\"{}\"", safe(&clean.discord_url)),
            ),
            (
                "loading_screen",
                &["website_url"][..],
                format!("\"{}\"", safe(&clean.website_url)),
            ),
            ("loading_screen", &["tips"][..], fmt_list(&clean.tips)),
            ("loading_screen", &["rules"][..], fmt_list(&clean.rules)),
        ]
    }
}

/// Runtime configuration for [`crate::Server`].
#[derive(Clone)]
pub struct ServerConfig {
    pub bind: String,
    pub profile: ServerProfile,
    pub max_players: u16,
    pub name: String,
    pub tick_rate_hz: u16,
    pub client_timeout_ms: u64,
    pub resources_dir: PathBuf,
    pub initial_bot_mode: Option<BotMode>,
    /// Verified Ed25519 `cta:...` identities allowed to invoke `admin:*` events from any IP.
    pub admin_identities: Vec<String>,
    /// Allow loopback clients (`127.0.0.1` / `::1`) to invoke `admin:*` events without listing
    /// their key in `admin_identities` (default `true` for solo local testing; non-loopback
    /// clients ALWAYS require `admin_identities`).
    pub allow_loopback_admin: bool,
    /// Optional path to crash-safe off-tick SQLite WAL database (default `Some("cta_server.db")`
    /// in CLI binary; auto-imports legacy `characters.json`/`economy.json`/`bans.json` on first boot).
    pub db_path: Option<PathBuf>,
    /// Optional database DSN (`sqlite://...`, `postgres://...` / `postgresql://...`, `mysql://...`
    /// or `mariadb://...`).
    /// Defaults to `None` -> zero-config SQLite WAL (`americasm.db`).
    pub database_url: Option<String>,
    /// Optional path to persistent `bans.json` (default `Some("bans.json")` in CLI binary).
    pub bans_path: Option<PathBuf>,
    /// Optional path to persistent RP `characters.json` (default `Some("characters.json")` in CLI binary).
    pub characters_path: Option<PathBuf>,
    /// Optional path to persistent server-authoritative `economy.json`.
    pub economy_path: Option<PathBuf>,
    /// Optional path to append-only `admin_audit.jsonl`.
    pub admin_audit_path: Option<PathBuf>,
    /// When `true`, server owns economy & weapon loadouts (rejects firing unowned weapons!).
    pub disable_sp_economy: bool,
    /// When `true`, a player dying while holding a weapon drops it on the ground for others to
    /// pick up. Defaults to `false` so servers with `disable_sp_economy = true` never permanently
    /// revoke owned weapons on death unless the server owner explicitly opts in.
    pub drop_weapon_on_death: bool,
    /// Lifetime in seconds before an unclaimed ground weapon drop despawns automatically.
    pub weapon_drop_expiry_secs: u64,
    /// When `true`, players without a persisted character start in a private Creator routing bucket
    /// (`10_000 + player_id`) and automatically return to bucket `0` once `CharacterCreate` succeeds.
    pub isolate_character_creator_bucket: bool,
    /// When `false`, players without a persisted character are told their character is handled
    /// by the server's scripts (a roleplay framework's own character screens), so the client
    /// never opens the built-in Character Creator over them. Default `true`.
    pub builtin_character_creator: bool,
    /// Optional 32-byte game executable build hash bound into the LMP2 handshake/AEAD transcript.
    pub expected_game_build_hash: Option<[u8; 32]>,
    /// Optional allowlist of accepted client build tags or 64-char hex BLAKE3 hashes for `ClientAuth`.
    /// Default empty = accept any compatible emulator fork/build matching `PROTOCOL_VERSION`.
    /// Non-empty = enforce allowlist so High/S and approved cross-fork clients join seamlessly.
    pub allowed_client_builds: Vec<String>,
    /// Allowlist of hostnames permitted for server-side `PerformHttpRequest` webhooks.
    /// Default empty = outbound webhooks strictly DISABLED.
    pub webhook_allowed_hosts: Vec<String>,
    /// Allowlist of backend hosts that server resources may open WebSocket client connections
    /// to (`WebSocketConnect`). `host` allows ports 80/443, `host:port` allows that port.
    /// Default empty = outbound WebSockets strictly DISABLED.
    pub websocket_allowed_hosts: Vec<String>,
    /// Exact `host:port` backends on a private network or this machine (e.g. `127.0.0.1:3000`)
    /// that the callback form of `PerformHttpRequest` and `WebSocketConnect` may reach.
    /// Cloud metadata and link-local addresses stay blocked. Default empty = none.
    pub private_backend_hosts: Vec<String>,
    /// Maximum pending clients held simultaneously in `playerConnecting` deferrals (default `128`).
    pub max_connecting_queue: usize,
    /// Maximum milliseconds a `playerConnecting` deferral may stay pending before timeout (default `30_000`).
    pub connecting_timeout_ms: u64,
    /// When `true`, only Ed25519 `cta:` identities listed in the server whitelist may connect.
    pub whitelist_only: bool,
    /// Initial seed list of whitelisted Ed25519 `cta:` identities (merged with SQLite WAL `whitelist` table).
    pub whitelist_ids: Vec<String>,
    /// Per-client outbound snapshot bandwidth budget in bytes/sec (`0` = unlimited).
    pub max_egress_bytes_per_sec: u32,
    /// Explicit allowlist of non-admin client-relayed `NetEvent` names (`EventTarget::Broadcast` /
    /// `EventTarget::Player`). Entries ending with `*` act as prefix wildcards.
    pub client_relay_event_allowlist: Vec<String>,
    /// Optional path to persistent server Ed25519 identity key.
    pub server_key_path: Option<PathBuf>,
    /// Enable server-authoritative anticheat sanity checks on `PlayerState` (code default `false`;
    /// the generated `server.toml` turns it on).
    pub enable_anticheat: bool,
    /// Allow unauthenticated LMP2 `Discover` responses to WAN (non-loopback, non-private LAN) IPs.
    /// Loopback and private RFC 1918 LAN discovery are always allowed (rate-limited).
    pub enable_wan_discovery: bool,
    /// Per-IP and per-client rate limiting & strike escalation policy.
    pub rate_limit: RateLimitPolicy,
    /// Optional RCON password. RCON TCP listener is DISABLED unless set!
    pub rcon_password: Option<String>,
    /// TCP bind address for RCON when `rcon_password` is configured.
    pub rcon_bind: String,
    /// Allows a non-loopback `rcon_bind` (audit rcon-01). RCON is not encrypted and its password
    /// can be attacked offline from a captured session, so by default RCON refuses to start on
    /// anything but loopback.
    pub rcon_allow_remote: bool,
    /// Optional TCP bind address for HTTP/1.1 BLAKE3 client asset server (disabled unless set).
    pub asset_http_bind: Option<String>,
    /// Serve a web page with the server's card and a Connect button on the asset port and on TCP
    /// at the game port (default `true`; needs `asset_http_bind`).
    pub connect_page: bool,
    /// Serve `/info.json` on the connect page's ports (default `true`; needs `asset_http_bind`).
    pub webapi_info: bool,
    /// Serve `/players.json` (default `true`; ids, names and pings only with the players token).
    pub webapi_players: bool,
    /// Serve `/dynamic.json` (default `true`).
    pub webapi_dynamic: bool,
    /// Secret a `/players.json` request sends in `X-Players-Token` to see ids, names and pings.
    pub webapi_players_token: Option<String>,
    /// PNG file sent as Base64 in `/info.json` (relative paths resolve next to the config file).
    pub server_icon: Option<PathBuf>,
    /// Optional external CDN base URL (`https://...` or `http://127.0.0.1[:port]` for local tests)
    /// advertised in `/manifest` and used for `302 Found` stream asset redirects while preserving
    /// authoritative BLAKE3 hashes on `/manifest`.
    pub asset_cdn_url: Option<String>,
    /// Optional bearer token enabling the loopback-default Admin REST API (disabled unless set).
    pub admin_api_token: Option<String>,
    /// Optional shared delegation secret authenticating `X-AmericasM-*` operator identity headers
    /// forwarded by `americasm-webpanel` (`X-AmericasM-Delegation-Token`) for multi-admin F18
    /// dual-approval workflows. May also be supplied via `AMERICASM_WEBPANEL_DELEGATION_TOKEN`.
    pub webpanel_delegation_token: Option<String>,
    /// TCP bind address for the Admin REST API when `admin_api_token` is configured.
    pub admin_api_bind: String,
    /// Optional TCP bind address for the built-in localhost Web Admin Panel + `/setup` wizard
    /// (default `None` in `ServerConfig::default()` so tests never collide; `"127.0.0.1:40120"` in `server.toml`).
    pub web_panel_bind: Option<String>,
    /// Optional path to the active `server.toml` file (allows `/setup` wizard to save updates).
    pub config_path: Option<PathBuf>,
    /// Optional HTTP masterlist base URL (e.g. `"http://127.0.0.1:30130"`).
    pub masterlist_url: Option<String>,
    /// Public `host:port` endpoint advertised to masterlist (defaults to `bind`).
    pub public_endpoint: Option<String>,
    /// Server discovery tags (e.g. `["freeroam", "high"]`).
    pub tags: Vec<String>,
    /// Optional public `https://` server icon URL (`<= 256` chars) advertised in masterlist heartbeats.
    pub icon_url: Option<String>,
    /// Optional public `https://` server banner URL (`<= 256` chars) advertised in masterlist heartbeats.
    pub banner_url: Option<String>,
    /// Optional plain-text server description (`<= 500` chars) advertised in masterlist heartbeats.
    pub description: Option<String>,
    /// Optional public `https://` website URL (`<= 200` chars) advertised in masterlist heartbeats.
    pub website: Option<String>,
    /// Optional Discord invite URL (`https://discord.gg/...` or `https://discord.com/invite/...`).
    pub discord: Option<String>,
    /// `sv_privacy`: ask the masterlist to keep this server's `ip:port` off public pages and
    /// publish a join link instead.
    pub privacy: bool,
    /// `sv_privacy_player`: player names leave this server only when the owner set it to
    /// `false`. Unset or `true` reports every player as `"Player"`.
    pub privacy_player: Option<bool>,
    /// `sv_privacy_join_epoch`: raising it makes the masterlist issue a new join link.
    pub privacy_join_epoch: u32,
    /// Explicit resources listed via `ensure <name>` in `server.cfg`.
    pub ensured_resources: Vec<String>,
    /// Server-only (non-replicated) ConVars loaded from `server.toml` `[convars]` or `server.cfg` `set <key> <val>`.
    pub convars: BTreeMap<String, String>,
    /// Replicated global convars loaded from `server.toml` `[replicated_convars]` or `server.cfg` `setr <key> <val>`.
    pub replicated_convars: BTreeMap<String, String>,
    /// Server-info metadata convars loaded from `server.toml` `[server_info_convars]` or `server.cfg` `sets <key> <val>`.
    pub server_info_convars: BTreeMap<String, String>,
    /// `server.toml` `[story]`: story and singleplayer switches (`SpDisableSwitches` names),
    /// sent to every player.
    pub story_switches: BTreeMap<String, bool>,
    /// Server directory visibility mode (`private` | `public` | `public-whitelisted`).
    pub visibility: ServerVisibility,
    /// World gameplay preset (`rp-starter` | `freeroam` | `blank-sandbox` | `custom`).
    pub preset: WorldPreset,
    /// Enable AI police response and wanted levels (`true` by default).
    pub enable_police: bool,
    /// Opt-in local SP wanted/police toggle replicated via `WorldEnvState` & Global `"world:wanted_police"`
    /// (`false` by default in `ServerConfig` so RP servers suppress local SP police unless opted in).
    pub enable_wanted_police: bool,
    /// Enable ambient story/world NPC encounters (`true` by default).
    pub enable_npc_encounters: bool,
    /// Ambient vehicle traffic density (`0.0..=1.0`, default `1.0`).
    pub traffic_density: f32,
    /// Ambient pedestrian population density (`0.0..=1.0`, default `1.0`).
    pub ped_density: f32,
    /// OneSync ambient population mode (`"off" | "vehicles" | "full"`, default `"vehicles"`).
    pub onesync_population_mode: OneSyncPopulationMode,
    /// Distant player visibility & map-blip mode (`"scoped" | "global" | "off"`, default `"scoped"`).
    pub blip_mode: BlipMode,
    /// Allow player-vs-player damage (`true` by default).
    pub enable_pvp: bool,
    /// Hide single-player story HUD prompts (`true` by default).
    pub purge_story_hud: bool,
    /// Authoritative world weather name (e.g. `"CLEAR"`, `"EXTRASUNNY"`, `"RAIN"`).
    pub weather: String,
    /// Authoritative world clock hour (`0..=23`, default `12`).
    pub time_hour: u8,
    /// Authoritative world clock minute (`0..=59`, default `0`).
    pub time_minute: u8,
    /// Freeze authoritative world clock (`false` by default).
    pub freeze_clock: bool,
    /// Enable server-authoritative economy (`true` by default).
    pub enable_economy: bool,
    /// Enable 48 kHz proximity/radio voice routing (`true` by default).
    pub enable_voice: bool,
    /// Explicit list of enabled Lua 5.4 resources from `server.toml` (empty = auto-discover all,
    /// unless [`Self::enabled_resources_explicit`] says the empty list was written on purpose).
    pub enabled_resources: Vec<String>,
    /// `true` when `server.toml` set `enabled_resources` itself. An explicit `enabled_resources = []`
    /// (the `blank-sandbox` preset) means "no resources", not "every folder in resources_dir".
    pub enabled_resources_explicit: bool,
    /// List of Lua 5.4 resources explicitly disabled in `server.toml`.
    pub disabled_resources: Vec<String>,
    /// Restart a running resource shortly after one of its files changes (`hot_reload`,
    /// off by default; `--dev` turns it on).
    pub hot_reload: bool,
    /// Persistent ACE principal inheritance links (`(child, parent)`) from `[ace].principals` / `add_principal`.
    pub ace_principals: Vec<(String, String)>,
    /// Persistent ACE rules (`(principal, object, allow)`) from `[ace].rules` / `add_ace`.
    pub ace_rules: Vec<(String, String, bool)>,
    /// Server-level allowlist of resources (any `api_version`) permitted to call `PerformHttpRequest`.
    pub allow_http_resources: Vec<String>,
    /// Server-level allowlist of resources (any `api_version`) permitted to call `AddAce` / `AddPrincipal`.
    pub allow_ace_mutate_resources: Vec<String>,
    /// Resources allowed to run C# (compiled `.dll` server scripts, unsandboxed .NET); empty
    /// (the default) runs none.
    pub allow_csharp_resources: Vec<String>,
    /// Resources whose JavaScript server scripts run with Node.js (unsandboxed); empty (the
    /// default) runs none, and their JavaScript stays on the sandboxed runtime.
    pub allow_node_resources: Vec<String>,
    /// The Node.js binary; empty = `node` on the PATH.
    pub node_path: String,
    /// Set when `[capabilities]` allowlist keys were explicitly configured in `server.toml`.
    pub has_capabilities_section: bool,
    /// V3 Anti-Cheat v2 `[anticheat]` configuration (default enabled in `Warn`/`Log` safe mode).
    pub anticheat: AntiCheatConfig,
    /// Require Ed25519 `.sig.json` resource pack signatures before loading resources (default `false` for V2 compat).
    pub require_signed_resources: bool,
    /// List each player's `ip:<address>` in server Lua `GetPlayerIdentifiers` (default `false`:
    /// player addresses stay out of scripts).
    pub script_player_ips: bool,
    /// Trusted Ed25519 64-hex public keys allowed to sign resources when `require_signed_resources = true`.
    pub resource_signing_pubkeys: Vec<String>,
    /// Enable Masterlist v2 `SignedServerHeartbeat` emission when `masterlist_url` is configured.
    pub masterlist_v2_enabled: bool,
    /// Region code advertised in Masterlist v2 heartbeats (e.g. `"US"`, `"EU"`).
    pub masterlist_region: String,
    /// Language code advertised in Masterlist v2 heartbeats (e.g. `"en"`).
    pub masterlist_language: String,
    /// Tags advertised in Masterlist v2 heartbeats (max 8, sanitized).
    pub masterlist_tags: Vec<String>,
    /// Output directory for anonymized `.ampcap` packet captures.
    pub pcap_dir: PathBuf,
    /// Output directory for SQLite hot backups triggered via `backup` command or `POST /v1/backup`.
    pub backup_dir: PathBuf,
    /// Customizable `[loading_screen]` branding, theme colors, tips, and rules.
    pub loading_screen: LoadingScreenConfig,
    /// Clothing stores and barbers from `[shop_zones]`: the only places a locked character can
    /// change clothes, hair or beard. One line per shop:
    /// `id = "clothing | Name | x, y, z | radius"`.
    pub shop_zones: Vec<americasm_proto::ShopZone>,
    /// `[characters] game_characters`: players may pick any listed game character in the
    /// Creator, not only the four player bodies (default on).
    pub game_characters: bool,
    /// `[characters] locked_groups`: character groups that need the permission
    /// `character.group.<name>` (default none).
    pub locked_character_groups: Vec<americasm_proto::ped_catalog::PedGroup>,
    /// Lua sandbox limits (memory, CPU watchdog) for every server resource. `[scripting]
    /// watchdog_hard_us` in `server.toml` sets `hard_budget_us` (default 2000, valid range
    /// 2000..=20000); embedders and behaviour tests on shared CI machines may still override
    /// `lua_sandbox` directly.
    pub lua_sandbox: americasm_script_lua::sandbox::LuaSandboxConfig,
}

/// Hand-written so `{:?}` never prints `rcon_password` or `admin_api_token`
/// (audit info-01). Add a field here only if it holds no secret.
/// `kind | name | x, y, z | radius` for a clothing store or barber (see [`ServerConfig::shop_zones`]).
fn parse_shop_zone(id: &str, val: &str) -> Option<americasm_proto::ShopZone> {
    use americasm_proto::{ShopKind, ShopZone};
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    let mut parts = val.split('|').map(str::trim);
    let kind = match parts.next()?.to_ascii_lowercase().as_str() {
        "clothing" => ShopKind::Clothing,
        "barber" => ShopKind::Barber,
        _ => return None,
    };
    let name = parts.next()?.to_owned();
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
        return None;
    }
    let xyz: Vec<f32> = parts
        .next()?
        .split(',')
        .map(|n| n.trim().parse::<f32>())
        .collect::<Result<_, _>>()
        .ok()?;
    let radius = parts.next()?.parse::<f32>().ok()?;
    if parts.next().is_some()
        || xyz.len() != 3
        || xyz.iter().any(|v| !v.is_finite() || v.abs() > 100_000.0)
        || !(1.0..=100.0).contains(&radius)
    {
        return None;
    }
    Some(ShopZone {
        id: id.to_owned(),
        name,
        kind,
        pos: [xyz[0], xyz[1], xyz[2]],
        radius,
    })
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind", &self.bind)
            .field("name", &self.name)
            .field("profile", &self.profile)
            .field("max_players", &self.max_players)
            .field("config_path", &self.config_path)
            .field("database_url", &self.database_url.as_ref().map(|_| "***"))
            .field("rcon_password", &self.rcon_password.as_ref().map(|_| "***"))
            .field(
                "webapi_players_token",
                &self.webapi_players_token.as_ref().map(|_| "***"),
            )
            .field(
                "admin_api_token",
                &self.admin_api_token.as_ref().map(|_| "***"),
            )
            .field(
                "webpanel_delegation_token",
                &self.webpanel_delegation_token.as_ref().map(|_| "***"),
            )
            .finish_non_exhaustive()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        let profile = ServerProfile::default();
        Self {
            bind: format!("0.0.0.0:{DEFAULT_PORT}"),
            profile,
            max_players: profile.default_max_players(),
            name: "LARP Server".to_owned(),
            tick_rate_hz: DEFAULT_TICK_RATE_HZ,
            client_timeout_ms: DEFAULT_CLIENT_TIMEOUT_MS,
            resources_dir: PathBuf::from("resources"),
            initial_bot_mode: None,
            admin_identities: Vec::new(),
            allow_loopback_admin: false,
            db_path: None,
            database_url: None,
            bans_path: None,
            characters_path: None,
            economy_path: None,
            admin_audit_path: None,
            disable_sp_economy: false,
            drop_weapon_on_death: false,
            weapon_drop_expiry_secs: americasm_proto::DEFAULT_WEAPON_DROP_EXPIRY_SECS,
            isolate_character_creator_bucket: false,
            builtin_character_creator: true,
            expected_game_build_hash: None,
            allowed_client_builds: Vec::new(),
            webhook_allowed_hosts: Vec::new(),
            websocket_allowed_hosts: Vec::new(),
            private_backend_hosts: Vec::new(),
            max_connecting_queue: 128,
            connecting_timeout_ms: 30_000,
            whitelist_only: false,
            whitelist_ids: Vec::new(),
            max_egress_bytes_per_sec: DEFAULT_MAX_EGRESS_BYTES_PER_SEC,
            client_relay_event_allowlist: vec![
                "player:emote".to_owned(),
                "player:ping".to_owned(),
                "client:custom:*".to_owned(),
            ],
            server_key_path: None,
            enable_anticheat: false,
            enable_wan_discovery: false,
            rate_limit: RateLimitPolicy::default(),
            rcon_password: None,
            rcon_bind: DEFAULT_RCON_BIND.to_owned(),
            rcon_allow_remote: false,
            asset_http_bind: Some(DEFAULT_ASSET_HTTP_BIND.to_owned()),
            connect_page: true,
            webapi_info: true,
            webapi_players: true,
            webapi_dynamic: true,
            webapi_players_token: None,
            server_icon: None,
            asset_cdn_url: None,
            admin_api_token: None,
            webpanel_delegation_token: None,
            admin_api_bind: DEFAULT_ADMIN_API_BIND.to_owned(),
            web_panel_bind: None,
            config_path: None,
            masterlist_url: None,
            public_endpoint: None,
            tags: Vec::new(),
            icon_url: None,
            banner_url: None,
            description: None,
            website: None,
            discord: None,
            privacy: true,
            privacy_player: None,
            privacy_join_epoch: 0,
            ensured_resources: Vec::new(),
            convars: BTreeMap::new(),
            replicated_convars: BTreeMap::new(),
            server_info_convars: BTreeMap::new(),
            story_switches: BTreeMap::new(),
            visibility: ServerVisibility::Private,
            preset: WorldPreset::Freeroam,
            enable_police: true,
            enable_wanted_police: false,
            enable_npc_encounters: true,
            traffic_density: 1.0,
            ped_density: 1.0,
            onesync_population_mode: OneSyncPopulationMode::Vehicles,
            blip_mode: BlipMode::Global,
            enable_pvp: true,
            purge_story_hud: true,
            weather: "CLEAR".to_owned(),
            time_hour: 12,
            time_minute: 0,
            freeze_clock: false,
            enable_economy: true,
            enable_voice: true,
            enabled_resources: Vec::new(),
            enabled_resources_explicit: false,
            disabled_resources: Vec::new(),
            hot_reload: false,
            ace_principals: Vec::new(),
            ace_rules: Vec::new(),
            allow_http_resources: Vec::new(),
            allow_ace_mutate_resources: Vec::new(),
            allow_csharp_resources: Vec::new(),
            allow_node_resources: Vec::new(),
            node_path: String::new(),
            has_capabilities_section: false,
            anticheat: AntiCheatConfig::default(),
            require_signed_resources: false,
            script_player_ips: false,
            resource_signing_pubkeys: Vec::new(),
            masterlist_v2_enabled: false,
            masterlist_region: "US".to_owned(),
            masterlist_language: "en".to_owned(),
            masterlist_tags: Vec::new(),
            pcap_dir: PathBuf::from("netdumps"),
            backup_dir: PathBuf::from("backups"),
            loading_screen: LoadingScreenConfig::default(),
            shop_zones: Vec::new(),
            game_characters: true,
            locked_character_groups: Vec::new(),
            lua_sandbox: americasm_script_lua::sandbox::LuaSandboxConfig::default(),
        }
    }
}

/// The signed server language from a `sets locale` value: one BCP 47 tag, normalized (`pt_br`
/// becomes `pt-BR`). Unset or empty means international, with no warning. Anything that is not
/// exactly one tag, such as a list, also means international, with a warning for the owner.
pub fn server_locale_from(raw: Option<&str>) -> (ServerLocale, Option<String>) {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return (ServerLocale::default(), None);
    };
    match parse_server_locale(raw) {
        Some(tag) => (ServerLocale { tag }, None),
        None => (
            ServerLocale::default(),
            Some(format!(
                "sets locale must be ONE language tag such as pt-BR; got '{raw}'. The server will be listed as International."
            )),
        ),
    }
}

/// Keys seen so far while reading a config, for the settings that depend on each other.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TomlKeyState {
    pub(crate) saw_profile: bool,
    pub(crate) saw_max_players: bool,
    pub(crate) saw_visibility: bool,
    pub(crate) saw_masterlist_url: bool,
    pub(crate) saw_whitelist: bool,
    pub(crate) saw_disable_sp_economy: bool,
    pub(crate) saw_enable_economy: bool,
    pub(crate) saw_enabled_resources: bool,
}

impl ServerConfig {
    /// Returns the sanitized optional masterlist showcase metadata (`icon_url`, `banner_url`,
    /// `description`, `website`, `discord`) configured under `[server]`.
    pub fn server_metadata(&self) -> ServerMetadata {
        ServerMetadata {
            icon_url: self.icon_url.clone(),
            banner_url: self.banner_url.clone(),
            description: self.description.clone(),
            website: self.website.clone(),
            discord: self.discord.clone(),
        }
        .sanitized()
    }

    /// Returns the signed masterlist privacy settings (`sv_privacy`, `sv_privacy_player`,
    /// `sv_privacy_join_epoch`).
    pub fn server_privacy(&self) -> ServerPrivacy {
        ServerPrivacy {
            hide_endpoint: self.privacy,
            // Player names are already masked locally unless explicitly enabled.
            hide_player_names: self.privacy_player == Some(true),
            join_id_epoch: self.privacy_join_epoch,
        }
    }

    /// The raw `sets locale` value from `server.cfg` or `[server_info_convars]`, if any.
    pub fn locale_setting(&self) -> Option<&str> {
        self.server_info_convars
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("locale"))
            .map(|(_, v)| v.as_str())
    }

    /// Whether real player names may be sent to the server list (`sv_privacy_player false`).
    pub fn publishes_player_names(&self) -> bool {
        self.privacy_player == Some(false)
    }

    /// Applies one server-list setting: `icon_url`, `banner_url`, `description`, `website`,
    /// `discord`, `privacy`, `privacy_player` or `privacy_join_epoch`, each also with an `sv_`
    /// prefix. An empty value clears a text setting. A link the masterlist would drop is dropped
    /// here with a warning, so the owner sees why the server list shows no icon. Returns `false`
    /// for any other key.
    fn apply_listing_setting(&mut self, key: &str, value: &str) -> bool {
        let key = key.to_ascii_lowercase();
        let key = key.strip_prefix("sv_").unwrap_or(&key);
        let value = value.trim();
        let link = |max_len: usize| {
            let clean = sanitize_https_public_url(value, max_len);
            if let Some(problem) = listing_link_problem(value, max_len) {
                tracing::warn!(setting = %format!("sv_{key}"), value, "{problem}; ignoring it");
            }
            clean
        };
        match key {
            "icon_url" => self.icon_url = link(MAX_SERVER_IMAGE_URL_LEN),
            "banner_url" => self.banner_url = link(MAX_SERVER_IMAGE_URL_LEN),
            "website" => self.website = link(MAX_SERVER_WEBSITE_URL_LEN),
            "discord" => {
                self.discord = sanitize_discord_invite_url(value);
                if self.discord.is_none() && !value.is_empty() {
                    tracing::warn!(
                        setting = "sv_discord",
                        value,
                        "not an https://discord.gg/<code> invite; ignoring it"
                    );
                }
            }
            "description" => self.description = sanitize_server_description(value),
            "privacy" => {
                if let Some(b) = parse_bool(value) {
                    self.privacy = b;
                }
            }
            "privacy_player" => {
                if let Some(b) = parse_bool(value) {
                    self.privacy_player = Some(b);
                }
            }
            "privacy_join_epoch" => {
                if let Ok(epoch) = value.parse::<u32>() {
                    self.privacy_join_epoch = epoch;
                }
            }
            _ => return false,
        }
        true
    }

    /// Parses a `server.toml` file (supports `[section]` headers, `#` comments,
    /// single- and multi-line `[...]` arrays, quoted strings, booleans, floats, and integers).
    /// Reads one `[shop_zones]` line: `kind | name | x, y, z | radius`.
    pub fn parse_shop_zone_line(id: &str, val: &str) -> Option<americasm_proto::ShopZone> {
        parse_shop_zone(id, val)
    }

    pub fn parse_toml(text: &str) -> Self {
        let mut cfg = Self::default();
        let mut st = TomlKeyState::default();
        cfg.apply_toml_kv(&mut st, collect_toml_kv_lines(text));
        cfg.finish_toml_keys(&st, true);
        cfg
    }

    /// Applies `(section, key, raw value)` settings with the `server.toml` rules. `server.cfg`
    /// setting lines come through here as well, so a key means the same in both formats.
    pub(crate) fn apply_toml_kv(
        &mut self,
        st: &mut TomlKeyState,
        logical_lines: Vec<(String, String, String)>,
    ) {
        let cfg = self;
        for (section, raw_key, raw_val) in logical_lines {
            let key = raw_key.trim().to_ascii_lowercase();
            let val = raw_val.trim();
            let unquoted = unquote(val);

            match section.as_str() {
                "convars" => {
                    let k = unquote(raw_key.trim()).trim().to_owned();
                    if !k.is_empty() {
                        cfg.convars.insert(k, unquoted.to_owned());
                    }
                    continue;
                }
                "replicated_convars" => {
                    let k = unquote(raw_key.trim()).trim().to_owned();
                    if !k.is_empty() {
                        cfg.replicated_convars.insert(k, unquoted.to_owned());
                    }
                    continue;
                }
                "story" => {
                    if americasm_proto::SpDisableSwitches::NAMES.contains(&key.as_str())
                        && let Ok(b) = unquoted.parse::<bool>()
                    {
                        cfg.story_switches.insert(key, b);
                    }
                    continue;
                }
                "server_info_convars" => {
                    let k = unquote(raw_key.trim()).trim().to_owned();
                    if !k.is_empty() {
                        cfg.server_info_convars.insert(k, unquoted.to_owned());
                    }
                    continue;
                }
                "shop_zones" => {
                    let id = unquote(raw_key.trim()).trim();
                    match parse_shop_zone(id, unquoted) {
                        Some(zone) => {
                            cfg.shop_zones.retain(|z| z.id != zone.id);
                            cfg.shop_zones.push(zone);
                        }
                        None => eprintln!(
                            "[config] [shop_zones] {id}: expected \"clothing|barber | Name | x, y, z | radius\", ignored"
                        ),
                    }
                    continue;
                }
                "characters" => {
                    match key.as_str() {
                        "game_characters" => {
                            if let Some(b) = parse_bool(unquoted) {
                                cfg.game_characters = b;
                            }
                        }
                        "locked_groups" => {
                            cfg.locked_character_groups.clear();
                            for name in parse_string_list(val) {
                                match americasm_proto::ped_catalog::PedGroup::parse(&name) {
                                    Some(g) if !cfg.locked_character_groups.contains(&g) => {
                                        cfg.locked_character_groups.push(g);
                                    }
                                    Some(_) => {}
                                    None => eprintln!(
                                        "[config] [characters] locked_groups: unknown group \"{name}\", ignored"
                                    ),
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                "loading_screen" => {
                    match key.as_str() {
                        "enabled" => {
                            if let Some(b) = parse_bool(unquoted) {
                                cfg.loading_screen.enabled = b;
                            }
                        }
                        "title" => {
                            cfg.loading_screen.title =
                                sanitize_loading_text(unquoted, MAX_LOADING_TITLE_LEN);
                        }
                        "subtitle" => {
                            cfg.loading_screen.subtitle =
                                sanitize_loading_text(unquoted, MAX_LOADING_SUBTITLE_LEN);
                        }
                        "accent_hex" => {
                            cfg.loading_screen.accent_hex =
                                sanitize_hex_color(unquoted, DEFAULT_LOADING_ACCENT_HEX);
                        }
                        "bg_hex" => {
                            cfg.loading_screen.bg_hex =
                                sanitize_hex_color(unquoted, DEFAULT_LOADING_BG_HEX);
                        }
                        "discord_url" => {
                            cfg.loading_screen.discord_url =
                                sanitize_loading_url(unquoted, MAX_LOADING_URL_LEN);
                        }
                        "website_url" => {
                            cfg.loading_screen.website_url =
                                sanitize_loading_url(unquoted, MAX_LOADING_URL_LEN);
                        }
                        "tips" => {
                            cfg.loading_screen.tips = parse_string_list(val)
                                .into_iter()
                                .map(|s| sanitize_loading_text(&s, MAX_LOADING_ITEM_LEN))
                                .filter(|s| !s.is_empty())
                                .take(MAX_LOADING_TIPS)
                                .collect();
                        }
                        "rules" => {
                            cfg.loading_screen.rules = parse_string_list(val)
                                .into_iter()
                                .map(|s| sanitize_loading_text(&s, MAX_LOADING_ITEM_LEN))
                                .filter(|s| !s.is_empty())
                                .take(MAX_LOADING_RULES)
                                .collect();
                        }
                        _ => {}
                    }
                    continue;
                }
                "scripting" => {
                    if key == "watchdog_hard_us"
                        && let Ok(v) = unquoted.parse::<u64>()
                    {
                        cfg.lua_sandbox.hard_budget_us =
                            v.clamp(MIN_WATCHDOG_HARD_US, MAX_WATCHDOG_HARD_US);
                    }
                    continue;
                }
                _ => {}
            }

            match key.as_str() {
                "bind" if !unquoted.is_empty() => cfg.bind = unquoted.to_owned(),
                "name" if !unquoted.is_empty() => cfg.name = unquoted.to_owned(),
                "profile" | "server_profile" if !unquoted.is_empty() => {
                    if let Ok(p) = unquoted.parse::<ServerProfile>() {
                        cfg.profile = p;
                        st.saw_profile = true;
                    }
                }
                "max_players" => {
                    if let Ok(v) = unquoted.parse::<u16>() {
                        cfg.max_players = v.clamp(1, MAX_ALLOWED_PLAYERS);
                        st.saw_max_players = true;
                    }
                }
                "tick_rate" | "tick_rate_hz" => {
                    if let Ok(v) = unquoted.parse::<u16>() {
                        cfg.tick_rate_hz = v.clamp(5, 120);
                    }
                }
                "client_timeout_ms" => {
                    if let Ok(v) = unquoted.parse::<u64>() {
                        cfg.client_timeout_ms = v.clamp(500, 300_000);
                    }
                }
                "resources_dir" if !unquoted.is_empty() => {
                    cfg.resources_dir = PathBuf::from(unquoted);
                }
                "hot_reload" => {
                    if let Some(on) = parse_bool(unquoted) {
                        cfg.hot_reload = on;
                    }
                }
                "bot" | "bot_mode" if !unquoted.is_empty() => {
                    if let Ok(mode) = unquoted.parse::<BotMode>() {
                        cfg.initial_bot_mode = Some(mode);
                    }
                }
                "admin_identities" => {
                    cfg.admin_identities = parse_string_list(val);
                }
                "allow_loopback_admin" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.allow_loopback_admin = b;
                    }
                }
                "enable_wan_discovery" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.enable_wan_discovery = b;
                    }
                }
                "db_file" | "db_path" if !unquoted.is_empty() => {
                    cfg.db_path = Some(PathBuf::from(unquoted));
                }
                "database_url" | "sv_database_url" => {
                    let trimmed = unquoted.trim();
                    if trimmed.is_empty()
                        || trimmed.eq_ignore_ascii_case("off")
                        || trimmed.eq_ignore_ascii_case("disabled")
                    {
                        cfg.database_url = None;
                    } else if StorageDsn::parse(trimmed).is_ok() {
                        cfg.database_url = Some(trimmed.to_owned());
                    }
                }
                "bans_file" | "bans_path" if !unquoted.is_empty() => {
                    cfg.bans_path = Some(PathBuf::from(unquoted));
                }
                "characters_file" | "characters_path" if !unquoted.is_empty() => {
                    cfg.characters_path = Some(PathBuf::from(unquoted));
                }
                "economy_file" | "economy_path" if !unquoted.is_empty() => {
                    cfg.economy_path = Some(PathBuf::from(unquoted));
                }
                "admin_audit_file" | "admin_audit_path" if !unquoted.is_empty() => {
                    cfg.admin_audit_path = Some(PathBuf::from(unquoted));
                }
                "disable_sp_economy" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.disable_sp_economy = b;
                        st.saw_disable_sp_economy = true;
                    }
                }
                "drop_weapon_on_death" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.drop_weapon_on_death = b;
                    }
                }
                "weapon_drop_expiry_secs" => {
                    if let Ok(secs) = unquoted.parse::<u64>() {
                        cfg.weapon_drop_expiry_secs =
                            secs.max(americasm_proto::MIN_WEAPON_DROP_EXPIRY_SECS);
                    }
                }
                "isolate_character_creator_bucket" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.isolate_character_creator_bucket = b;
                    }
                }
                "builtin_character_creator" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.builtin_character_creator = b;
                    }
                }
                "max_egress_bytes_per_sec" => {
                    if let Ok(v) = unquoted.parse::<u32>() {
                        cfg.max_egress_bytes_per_sec = v;
                    }
                }
                "allowed_client_builds" => {
                    cfg.allowed_client_builds = parse_string_list(val)
                        .into_iter()
                        .take(MAX_ALLOWED_CLIENT_BUILDS)
                        .collect();
                }
                "webhook_allowed_hosts" => {
                    cfg.webhook_allowed_hosts =
                        parse_string_list(val).into_iter().take(64).collect();
                }
                "websocket_allowed_hosts" => {
                    cfg.websocket_allowed_hosts =
                        parse_string_list(val).into_iter().take(64).collect();
                }
                "private_backend_hosts" => {
                    cfg.private_backend_hosts =
                        parse_string_list(val).into_iter().take(64).collect();
                }
                "max_connecting_queue" => {
                    if let Ok(v) = unquoted.parse::<usize>() {
                        cfg.max_connecting_queue = v.clamp(1, 1024);
                    }
                }
                "connecting_timeout_ms" => {
                    if let Ok(v) = unquoted.parse::<u64>() {
                        cfg.connecting_timeout_ms = v.clamp(1_000, 300_000);
                    }
                }
                "visibility" if !unquoted.is_empty() => {
                    if let Ok(vis) = unquoted.parse::<ServerVisibility>() {
                        cfg.visibility = vis;
                        st.saw_visibility = true;
                    }
                }
                "whitelist_only" | "whitelisted" | "whitelist_enabled" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.whitelist_only = b;
                        st.saw_whitelist = true;
                    }
                }
                "whitelist_ids" | "whitelist" => {
                    cfg.whitelist_ids = parse_string_list(val)
                        .into_iter()
                        .map(|s| s.to_ascii_lowercase())
                        .collect();
                }
                "admin_api_token" if !unquoted.is_empty() => {
                    cfg.admin_api_token = Some(unquoted.to_owned());
                }
                "webpanel_delegation_token" if !unquoted.is_empty() => {
                    cfg.webpanel_delegation_token = Some(unquoted.to_owned());
                }
                "admin_api_bind" if !unquoted.is_empty() => {
                    cfg.admin_api_bind = unquoted.to_owned();
                }
                "web_panel_bind" => {
                    let trimmed = unquoted.trim();
                    if trimmed.is_empty()
                        || trimmed.eq_ignore_ascii_case("off")
                        || trimmed.eq_ignore_ascii_case("disabled")
                    {
                        cfg.web_panel_bind = None;
                    } else {
                        cfg.web_panel_bind = Some(trimmed.to_owned());
                    }
                }
                "server_key_file" | "server_key_path" if !unquoted.is_empty() => {
                    cfg.server_key_path = Some(PathBuf::from(unquoted));
                }
                "enable_anticheat" | "anticheat" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.enable_anticheat = b;
                    }
                }
                "rcon_password" if !unquoted.is_empty() => {
                    cfg.rcon_password = Some(unquoted.to_owned());
                }
                "rcon_bind" if !unquoted.is_empty() => {
                    cfg.rcon_bind = unquoted.to_owned();
                }
                "rcon_allow_remote" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.rcon_allow_remote = b;
                    }
                }
                "asset_http_bind" | "sv_asset_http_bind" => {
                    let trimmed = unquoted.trim();
                    if trimmed.is_empty()
                        || trimmed.eq_ignore_ascii_case("off")
                        || trimmed.eq_ignore_ascii_case("disabled")
                    {
                        cfg.asset_http_bind = None;
                    } else {
                        cfg.asset_http_bind = Some(trimmed.to_owned());
                    }
                }
                "connect_page" | "sv_connect_page" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.connect_page = b;
                    }
                }
                "webapi_info" | "sv_webapi_info" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.webapi_info = b;
                    }
                }
                "webapi_players" | "sv_webapi_players" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.webapi_players = b;
                    }
                }
                "webapi_dynamic" | "sv_webapi_dynamic" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.webapi_dynamic = b;
                    }
                }
                "webapi_players_token" => {
                    cfg.webapi_players_token =
                        Some(unquoted.trim().to_owned()).filter(|t| !t.is_empty());
                }
                "server_icon" => {
                    cfg.server_icon = Some(unquoted.trim())
                        .filter(|p| !p.is_empty())
                        .map(PathBuf::from);
                }
                "asset_cdn_url" | "sv_asset_cdn_url" => {
                    let trimmed = unquoted.trim();
                    if trimmed.is_empty()
                        || trimmed.eq_ignore_ascii_case("off")
                        || trimmed.eq_ignore_ascii_case("disabled")
                    {
                        cfg.asset_cdn_url = None;
                    } else if let Ok(valid) = validate_asset_cdn_url(trimmed) {
                        cfg.asset_cdn_url = Some(valid);
                    }
                }
                "masterlist_url" | "sv_masterlist" => {
                    st.saw_masterlist_url = true;
                    if unquoted.is_empty() {
                        cfg.masterlist_url = None;
                    } else {
                        cfg.masterlist_url = Some(unquoted.to_owned());
                    }
                }
                "public_endpoint" | "sv_endpoint" if !unquoted.is_empty() => {
                    cfg.public_endpoint = Some(unquoted.to_owned());
                }
                "tags" | "sv_tags" => {
                    cfg.tags = parse_string_list(val);
                }
                "icon_url"
                | "sv_icon_url"
                | "banner_url"
                | "sv_banner_url"
                | "description"
                | "sv_description"
                | "website"
                | "sv_website"
                | "discord"
                | "sv_discord"
                | "privacy"
                | "sv_privacy"
                | "privacy_player"
                | "sv_privacy_player"
                | "privacy_join_epoch"
                | "sv_privacy_join_epoch" => {
                    cfg.apply_listing_setting(&key, unquoted);
                }
                // World & AI toggles
                "preset" | "world_preset" if !unquoted.is_empty() => {
                    if let Ok(preset) = unquoted.parse::<WorldPreset>() {
                        cfg.preset = preset;
                        cfg.replicated_convars
                            .insert("world_preset".to_owned(), preset.to_string());
                    }
                }
                "enable_police" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.enable_police = b;
                        cfg.replicated_convars
                            .insert("world_enable_police".to_owned(), b.to_string());
                    }
                }
                "enable_wanted_police" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.enable_wanted_police = b;
                        cfg.replicated_convars
                            .insert("world_enable_wanted_police".to_owned(), b.to_string());
                    }
                }
                // Police scanner and dispatch chatter on clients. Off unless the owner turns it on;
                // server.cfg sets the same switch with `setr police_chatter true`.
                "police_chatter" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.replicated_convars
                            .insert("police_chatter".to_owned(), b.to_string());
                    }
                }
                // Car radio sync on clients. On unless the owner turns it off;
                // server.cfg sets the same switch with `setr vehicle_radio false`.
                "vehicle_radio" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.replicated_convars
                            .insert("vehicle_radio".to_owned(), b.to_string());
                    }
                }
                "enable_npc_encounters" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.enable_npc_encounters = b;
                        cfg.replicated_convars
                            .insert("world_enable_npc_encounters".to_owned(), b.to_string());
                    }
                }
                "traffic_density" => {
                    if let Ok(v) = unquoted.parse::<f32>()
                        && v.is_finite()
                    {
                        let clamped = v.clamp(0.0, 1.0);
                        cfg.traffic_density = clamped;
                        cfg.replicated_convars
                            .insert("world_traffic_density".to_owned(), format!("{clamped:.2}"));
                    }
                }
                "ped_density" => {
                    if let Ok(v) = unquoted.parse::<f32>()
                        && v.is_finite()
                    {
                        let clamped = v.clamp(0.0, 1.0);
                        cfg.ped_density = clamped;
                        cfg.replicated_convars
                            .insert("world_ped_density".to_owned(), format!("{clamped:.2}"));
                    }
                }
                "onesync_population_mode" if !unquoted.is_empty() => {
                    if let Ok(mode) = unquoted.parse::<OneSyncPopulationMode>() {
                        cfg.onesync_population_mode = mode;
                        cfg.replicated_convars
                            .insert("onesync_population_mode".to_owned(), mode.to_string());
                    }
                }
                "blip_mode" | "sv_blip_mode" if !unquoted.is_empty() => {
                    if let Ok(mode) = unquoted.parse::<BlipMode>() {
                        cfg.blip_mode = mode;
                        cfg.replicated_convars
                            .insert("blip_mode".to_owned(), mode.to_string());
                    }
                }
                "enable_pvp" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.enable_pvp = b;
                        cfg.replicated_convars
                            .insert("world_enable_pvp".to_owned(), b.to_string());
                    }
                }
                "purge_story_hud" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.purge_story_hud = b;
                        cfg.replicated_convars
                            .insert("world_purge_story_hud".to_owned(), b.to_string());
                    }
                }
                "weather" if !unquoted.is_empty() => {
                    let upper = unquoted.trim().to_ascii_uppercase();
                    if VALID_WORLD_WEATHERS.contains(&upper.as_str()) {
                        cfg.weather = upper.clone();
                        cfg.replicated_convars
                            .insert("world_weather".to_owned(), upper);
                    }
                }
                "time_hour" => {
                    if let Ok(v) = unquoted.parse::<u8>() {
                        let clamped = v.min(23);
                        cfg.time_hour = clamped;
                        cfg.replicated_convars
                            .insert("world_time_hour".to_owned(), clamped.to_string());
                    }
                }
                "time_minute" => {
                    if let Ok(v) = unquoted.parse::<u8>() {
                        let clamped = v.min(59);
                        cfg.time_minute = clamped;
                        cfg.replicated_convars
                            .insert("world_time_minute".to_owned(), clamped.to_string());
                    }
                }
                "freeze_clock" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.freeze_clock = b;
                        cfg.replicated_convars
                            .insert("world_freeze_clock".to_owned(), b.to_string());
                    }
                }
                "enable_economy" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.enable_economy = b;
                        st.saw_enable_economy = true;
                        cfg.replicated_convars
                            .insert("world_enable_economy".to_owned(), b.to_string());
                    }
                }
                "enable_voice" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.enable_voice = b;
                        cfg.replicated_convars
                            .insert("world_enable_voice".to_owned(), b.to_string());
                    }
                }
                // Modular Lua 5.4 script toggles
                "enabled_resources" => {
                    st.saw_enabled_resources = true;
                    cfg.enabled_resources_explicit = true;
                    cfg.enabled_resources = parse_string_list(val);
                }
                "disabled_resources" => {
                    cfg.disabled_resources = parse_string_list(val);
                }
                // V2.0 ACE & capability allowlists
                "principals" => {
                    cfg.ace_principals = parse_string_list(val)
                        .into_iter()
                        .filter_map(|s| parse_ace_principal_spec(&s))
                        .collect();
                }
                "rules" => {
                    cfg.ace_rules = parse_string_list(val)
                        .into_iter()
                        .filter_map(|s| parse_ace_rule_spec(&s))
                        .collect();
                }
                "allow_http_resources" => {
                    cfg.has_capabilities_section = true;
                    cfg.allow_http_resources = parse_string_list(val);
                }
                "allow_ace_mutate_resources" => {
                    cfg.has_capabilities_section = true;
                    cfg.allow_ace_mutate_resources = parse_string_list(val);
                }
                // Not part of the capability policy: C# runs only where listed, whatever else
                // `[capabilities]` holds.
                "allow_csharp_resources" => {
                    cfg.allow_csharp_resources = parse_string_list(val);
                }
                // Like C#: Node runs only where listed.
                "allow_node_resources" => {
                    cfg.allow_node_resources = parse_string_list(val);
                }
                "node_path" => {
                    cfg.node_path = unquoted.to_owned();
                }
                "anticheat_enabled" | "ac_enabled" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.anticheat.enabled = b;
                    }
                }
                "movement_speed_action" | "ac_movement_speed" => {
                    if let Some(act) = parse_anticheat_action(unquoted) {
                        cfg.anticheat.policy.movement_speed = act;
                    }
                }
                "movement_acceleration_action" | "ac_movement_acceleration" => {
                    if let Some(act) = parse_anticheat_action(unquoted) {
                        cfg.anticheat.policy.movement_acceleration = act;
                    }
                }
                "teleport_action" | "ac_teleport" => {
                    if let Some(act) = parse_anticheat_action(unquoted) {
                        cfg.anticheat.policy.teleport = act;
                    }
                }
                "fire_rate_action" | "ac_fire_rate" => {
                    if let Some(act) = parse_anticheat_action(unquoted) {
                        cfg.anticheat.policy.fire_rate = act;
                    }
                }
                "weapon_range_action" | "ac_weapon_range" => {
                    if let Some(act) = parse_anticheat_action(unquoted) {
                        cfg.anticheat.policy.weapon_range = act;
                    }
                }
                "godmode_action" | "ac_godmode" => {
                    if let Some(act) = parse_anticheat_action(unquoted) {
                        cfg.anticheat.policy.godmode = act;
                    }
                }
                "entity_spam_action" | "ac_entity_spam" => {
                    if let Some(act) = parse_anticheat_action(unquoted) {
                        cfg.anticheat.policy.entity_spam = act;
                    }
                }
                "max_entity_spawns_per_window" => {
                    if let Ok(v) = unquoted.parse::<usize>() {
                        cfg.anticheat.policy.max_entity_spawns_per_window = v.clamp(1, 500);
                    }
                }
                "godmode_damage_threshold" => {
                    if let Ok(v) = unquoted.parse::<u32>() {
                        cfg.anticheat.policy.godmode_damage_threshold = v.clamp(25, 10_000);
                    }
                }
                "require_signed_resources" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.require_signed_resources = b;
                    }
                }
                "resource_signing_pubkeys" => {
                    cfg.resource_signing_pubkeys = parse_string_list(val);
                }
                "script_player_ips" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.script_player_ips = b;
                    }
                }
                "masterlist_v2_enabled" | "masterlist_v2" => {
                    if let Some(b) = parse_bool(unquoted) {
                        cfg.masterlist_v2_enabled = b;
                    }
                }
                "masterlist_region" | "region" if !unquoted.is_empty() => {
                    cfg.masterlist_region = unquoted.to_owned();
                }
                "masterlist_language" | "language" if !unquoted.is_empty() => {
                    cfg.masterlist_language = unquoted.to_owned();
                }
                "masterlist_tags" => {
                    cfg.masterlist_tags = parse_string_list(val);
                }
                "pcap_dir" if !unquoted.is_empty() => {
                    cfg.pcap_dir = PathBuf::from(unquoted);
                }
                "backup_dir" if !unquoted.is_empty() => {
                    cfg.backup_dir = PathBuf::from(unquoted);
                }
                _ => {}
            }
        }
    }

    /// Settles keys that depend on each other once every line is read. `bundled_default` starts
    /// the bundled resources when nothing names any (the `server.toml` default).
    pub(crate) fn finish_toml_keys(&mut self, st: &TomlKeyState, bundled_default: bool) {
        let cfg = self;
        if st.saw_profile && !st.saw_max_players {
            cfg.max_players = cfg.profile.default_max_players();
        }
        if st.saw_visibility {
            match cfg.visibility {
                ServerVisibility::Private => {
                    if !st.saw_masterlist_url {
                        cfg.masterlist_url = None;
                    }
                }
                ServerVisibility::Public => {
                    if !st.saw_masterlist_url {
                        cfg.masterlist_url = Some(DEFAULT_PUBLIC_MASTERLIST_URL.to_owned());
                    }
                    if !st.saw_whitelist {
                        cfg.whitelist_only = false;
                    }
                }
                ServerVisibility::PublicWhitelisted => {
                    if !st.saw_masterlist_url {
                        cfg.masterlist_url = Some(DEFAULT_PUBLIC_MASTERLIST_URL.to_owned());
                    }
                    if !st.saw_whitelist {
                        cfg.whitelist_only = true;
                    }
                }
            }
        }
        if st.saw_enable_economy && !st.saw_disable_sp_economy {
            cfg.disable_sp_economy = cfg.enable_economy;
        }
        if bundled_default && !st.saw_enabled_resources && cfg.ensured_resources.is_empty() {
            for &res in ALL_BUNDLED_RESOURCES {
                let owned = res.to_owned();
                if !cfg.disabled_resources.contains(&owned) {
                    cfg.enabled_resources.push(owned);
                }
            }
        }
        if !cfg.enabled_resources.is_empty() {
            for res in &cfg.enabled_resources {
                if !cfg.disabled_resources.contains(res) && !cfg.ensured_resources.contains(res) {
                    cfg.ensured_resources.push(res.clone());
                }
            }
        }
    }

    /// Parses `server.cfg` text (see [`crate::server_cfg`]). `exec` lines need the file on disk
    /// and are skipped here; [`Self::parse_cfg_file`] follows them.
    pub fn parse_cfg(text: &str) -> Self {
        crate::server_cfg::load_cfg_text("server.cfg", text, None).config
    }

    /// Reads a `server.cfg` and the files its `exec` lines name (resolved against the folder of
    /// the top-level cfg), then parses it. Problems are logged as warnings.
    pub fn parse_cfg_file(path: &Path) -> io::Result<Self> {
        let load = crate::server_cfg::load_cfg_file(path)?;
        load.log_warnings();
        Ok(load.config)
    }

    /// Loads `server.toml` from `path`.
    pub fn load_toml(path: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(path)?;
        Ok(Self::parse_toml(&text))
    }

    /// Loads either `.cfg` (AmericasM directives) or `.toml` automatically based on extension.
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(path)?;
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("cfg"))
        {
            drop(text);
            Self::parse_cfg_file(path)
        } else {
            Ok(Self::parse_toml(&text))
        }
    }

    /// Loads and strictly validates a `.toml` (or `.cfg`) config file, returning plain-English
    /// [`ConfigError`] diagnostics with file, line, column, key, and fix on failure.
    pub fn load_checked(path: &Path) -> Result<Self, ConfigError> {
        let label = path.display().to_string();
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("cfg"))
        {
            let load = crate::server_cfg::load_cfg_file(path).map_err(|err| ConfigError {
                file: label.clone(),
                line: 0,
                column: 0,
                key: None,
                message: format!("could not read '{label}': {err}"),
                fix: format!("Check that '{label}' exists and is readable."),
            })?;
            load.log_warnings();
            return match load.error {
                Some(err) => Err(err),
                None => Ok(load.config),
            };
        }
        let text = fs::read_to_string(path).map_err(|err| ConfigError {
            file: label.clone(),
            line: 0,
            column: 0,
            key: None,
            message: format!("could not read '{label}': {err}"),
            fix: format!("Check that '{label}' exists and is readable, or omit --config to auto-generate server.toml."),
        })?;
        validate_server_toml(&label, &text)
    }

    /// Clamps configurable numeric fields to safe bounds.
    pub fn sanitize(&mut self) {
        self.max_players = self.max_players.clamp(1, MAX_ALLOWED_PLAYERS);
        self.tick_rate_hz = self.tick_rate_hz.clamp(5, 120);
        self.client_timeout_ms = self.client_timeout_ms.clamp(500, 300_000);
        let cleaned_name = clean_server_name(&self.name);
        if cleaned_name != self.name {
            tracing::warn!(
                limit = MAX_SERVER_NAME_BYTES,
                "server name had control characters or was longer than {MAX_SERVER_NAME_BYTES} bytes; using the cleaned and shortened name"
            );
            self.name = cleaned_name;
        }
        if self.name.is_empty() {
            self.name = "LARP Server".to_owned();
        }
        if self.bind.is_empty() {
            self.bind = format!("0.0.0.0:{DEFAULT_PORT}");
        }
        if self.allowed_client_builds.len() > MAX_ALLOWED_CLIENT_BUILDS {
            self.allowed_client_builds
                .truncate(MAX_ALLOWED_CLIENT_BUILDS);
        }
        if self.webhook_allowed_hosts.len() > 64 {
            self.webhook_allowed_hosts.truncate(64);
        }
        if self.websocket_allowed_hosts.len() > 64 {
            self.websocket_allowed_hosts.truncate(64);
        }
        if self.private_backend_hosts.len() > 64 {
            self.private_backend_hosts.truncate(64);
        }
        self.max_connecting_queue = self.max_connecting_queue.clamp(1, 1024);
        self.connecting_timeout_ms = self.connecting_timeout_ms.clamp(1_000, 300_000);
        self.traffic_density = if self.traffic_density.is_finite() {
            self.traffic_density.clamp(0.0, 1.0)
        } else {
            1.0
        };
        self.ped_density = if self.ped_density.is_finite() {
            self.ped_density.clamp(0.0, 1.0)
        } else {
            1.0
        };
        self.time_hour = self.time_hour.min(23);
        self.time_minute = self.time_minute.min(59);
        let upper_weather = self.weather.trim().to_ascii_uppercase();
        if VALID_WORLD_WEATHERS.contains(&upper_weather.as_str()) {
            self.weather = upper_weather;
        } else {
            self.weather = "CLEAR".to_owned();
        }
        if !self.disabled_resources.is_empty() {
            let disabled = &self.disabled_resources;
            self.ensured_resources.retain(|r| !disabled.contains(r));
        }
        if let Some(raw_cdn) = self.asset_cdn_url.as_deref() {
            self.asset_cdn_url = validate_asset_cdn_url(raw_cdn).ok();
        }
        if self.database_url.is_none()
            && let Ok(env_db) = std::env::var("AMERICASM_DATABASE_URL")
            && !env_db.trim().is_empty()
        {
            self.database_url = Some(env_db.trim().to_owned());
        }
        if let Some(raw_db) = self.database_url.as_deref()
            && StorageDsn::parse(raw_db).is_err()
        {
            self.database_url = None;
        }
        if self.pcap_dir.is_relative() {
            let base_dir = self
                .config_path
                .as_deref()
                .and_then(|p| p.parent())
                .filter(|p| !p.as_os_str().is_empty())
                .or_else(|| {
                    self.db_path
                        .as_deref()
                        .and_then(|p| p.parent())
                        .filter(|p| !p.as_os_str().is_empty())
                });
            if let Some(dir) = base_dir {
                self.pcap_dir = dir.join(&self.pcap_dir);
            } else if self.config_path.is_none() && self.db_path.is_none() {
                self.pcap_dir = std::env::temp_dir()
                    .join("americasm-server")
                    .join(&self.pcap_dir);
            }
        }
    }

    /// Parses and returns the configured [`StorageDsn`] when `database_url` is set.
    pub fn validated_storage_dsn(&self) -> Result<Option<StorageDsn>, StorageDsnError> {
        match self.database_url.as_deref() {
            Some(url) => StorageDsn::parse(url).map(Some),
            None => Ok(None),
        }
    }

    /// Validates and returns the normalized `asset_cdn_url` when configured.
    pub fn validated_asset_cdn_url(&self) -> Result<Option<String>, AssetCdnUrlError> {
        match self.asset_cdn_url.as_deref() {
            Some(url) => validate_asset_cdn_url(url).map(Some),
            None => Ok(None),
        }
    }

    /// Discovers modular resource package directories under `resources_dir`,
    /// honoring `enabled_resources` and `disabled_resources` when configured.
    pub fn discover_resources(&self) -> Vec<String> {
        if self.enabled_resources_explicit && self.enabled_resources.is_empty() {
            return Vec::new();
        }
        let Ok(entries) = fs::read_dir(&self.resources_dir) else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && !name.starts_with('.')
            {
                let owned = name.to_owned();
                if self.disabled_resources.contains(&owned) {
                    continue;
                }
                if !self.enabled_resources.is_empty() && !self.enabled_resources.contains(&owned) {
                    continue;
                }
                names.push(owned);
            }
        }
        names.sort();
        names.truncate(MAX_RESOURCES_IN_WELCOME);
        names
    }
}

pub(crate) fn collect_toml_kv_lines(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut current_section = String::new();
    let mut pending: Option<(String, String, String)> = None;

    for raw in text.trim_start_matches('\u{FEFF}').lines() {
        let cleaned = strip_comment(raw).trim();
        if let Some((sec, key, mut acc)) = pending.take() {
            if !cleaned.is_empty() {
                if !acc.ends_with('[') && !cleaned.starts_with(']') {
                    acc.push(' ');
                }
                acc.push_str(cleaned);
            }
            if has_unquoted_close_bracket(&acc) {
                out.push((sec, key, acc));
            } else {
                pending = Some((sec, key, acc));
            }
            continue;
        }

        if cleaned.is_empty() || cleaned.starts_with(';') {
            continue;
        }
        if let Some(rest) = cleaned.strip_prefix('[') {
            if let Some(header) = rest.strip_suffix(']') {
                current_section = header.trim().to_ascii_lowercase();
            }
            continue;
        }
        let Some((key, val)) = cleaned.split_once('=') else {
            continue;
        };
        let val = val.trim();
        if val.starts_with('[') && !has_unquoted_close_bracket(val) {
            pending = Some((
                current_section.clone(),
                key.trim().to_owned(),
                val.to_owned(),
            ));
        } else {
            out.push((
                current_section.clone(),
                key.trim().to_owned(),
                val.to_owned(),
            ));
        }
    }
    if let Some((sec, key, acc)) = pending {
        out.push((sec, key, acc));
    }
    out
}

fn has_unquoted_close_bracket(s: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    for ch in s.chars() {
        match ch {
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            ']' if !in_double && !in_single => return true,
            _ => {}
        }
    }
    false
}

pub(crate) fn parse_string_list(val: &str) -> Vec<String> {
    let trimmed = val.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    // Split on commas outside quotes only: "No RDM, VDM, or metagaming" is one item.
    let mut items = Vec::new();
    let mut start = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, ch) {
            (Some('"'), '\\') => escaped = true,
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => quote = Some(ch),
            (None, ',') => {
                items.push(&inner[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    items.push(&inner[start..]);
    items
        .into_iter()
        .map(|item| unquote(item.trim()).trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn strip_comment(s: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in s.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &s[..idx],
            _ => {}
        }
    }
    s
}

/// Removes FiveM colour codes (`^0`..`^9`) from a display string.
pub fn strip_cfg_color_codes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '^' && chars.peek().is_some_and(char::is_ascii_digit) {
            chars.next();
            continue;
        }
        out.push(c);
    }
    out.trim().to_owned()
}

pub(crate) fn strip_cfg_comment(s: &str) -> &str {
    let mut in_quotes = false;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => in_quotes = !in_quotes,
            b'#' if !in_quotes => return &s[..i],
            // `//` starts a comment at the start of a word only, so `https://...` stays a value.
            b'/' if !in_quotes
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'/'
                && (i == 0 || bytes[i - 1].is_ascii_whitespace()) =>
            {
                return &s[..i];
            }
            _ => {}
        }
        i += 1;
    }
    s
}

pub(crate) fn tokenize_cfg_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    // `""` is an empty value, not a missing one.
    let mut quoted = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                quoted = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() || quoted {
                    out.push(std::mem::take(&mut cur));
                }
                quoted = false;
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() || quoted {
        out.push(cur);
    }
    out
}

pub(crate) fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .or_else(|| {
            s.strip_prefix('\'')
                .and_then(|inner| inner.strip_suffix('\''))
        })
        .unwrap_or(s)
}

/// Why the masterlist would drop the server-list link `raw` (icon, banner or website), or `None`
/// when it is empty or fine.
pub fn listing_link_problem(raw: &str, max_len: usize) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || sanitize_https_public_url(raw, max_len).is_some() {
        return None;
    }
    Some(if raw.len() > max_len {
        format!(
            "link is {} characters long, the limit is {max_len}",
            raw.len()
        )
    } else if !raw
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        "link does not start with https://".to_owned()
    } else {
        "link is not a public https:// address (no IPs, localhost, spaces or quotes)".to_owned()
    })
}

pub(crate) fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn new_databases_and_their_wal_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("americasm_db_mode_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let db = dir.join("server.db");
        precreate_private_db_file(&db);
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(x); INSERT INTO t VALUES (1);")
            .unwrap();
        assert_eq!(mode(&db), 0o600);
        assert_eq!(mode(&dir.join("server.db-wal")), 0o600);
        drop(conn);
        let backup =
            crate::db::backup_sqlite_database_named(&db, &dir.join("backups"), "b.db").unwrap();
        assert_eq!(mode(&backup), 0o600);
        let check = rusqlite::Connection::open(&backup).unwrap();
        let n: i64 = check
            .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        // An existing database keeps its mode, and in-memory paths are left alone.
        fs::set_permissions(&db, fs::Permissions::from_mode(0o640)).unwrap();
        precreate_private_db_file(&db);
        assert_eq!(mode(&db), 0o640);
        precreate_private_db_file(Path::new(":memory:"));
        assert!(!Path::new(":memory:").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_config_is_private_and_a_save_keeps_the_mode_the_admin_chose() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("americasm_cfg_mode_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.toml");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        write_config_atomically(&path, "name = \"a\"\n").unwrap();
        assert_eq!(mode(&path), 0o600);
        let first_run = dir.join("first-run.toml");
        assert!(write_first_run_server_toml(&first_run, None).unwrap());
        assert_eq!(mode(&first_run), 0o600);
        let default = dir.join("default.toml");
        assert!(write_default_server_toml(&default).unwrap());
        assert_eq!(mode(&default), 0o600);
        let first_cfg = dir.join("server.cfg");
        assert!(crate::server_cfg::write_first_run_server_cfg(&first_cfg, None).unwrap());
        assert_eq!(mode(&first_cfg), 0o600);
        let backup = dir.join("server.cfg.before-recipe");
        write_private_file(&backup, b"sv_hostname \"a\"\n").unwrap();
        assert_eq!(mode(&backup), 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        write_config_atomically(&path, "name = \"b\"\n").unwrap();
        assert_eq!(mode(&path), 0o640);
        assert_eq!(fs::read_to_string(&path).unwrap(), "name = \"b\"\n");
        let _ = fs::remove_dir_all(&dir);
    }

    /// `sv_whitelist <bool>` is an alias of `sv_whitelist_only` and takes the same values.
    #[test]
    fn cfg_sv_whitelist_sets_whitelist_only() {
        for (value, want) in [("true", true), ("false", false), ("1", true), ("0", false)] {
            let cfg = ServerConfig::parse_cfg(&format!("sv_whitelist {value}\n"));
            assert_eq!(cfg.whitelist_only, want, "sv_whitelist {value}");
            let cfg = ServerConfig::parse_cfg(&format!("set sv_whitelist {value}\n"));
            assert_eq!(cfg.whitelist_only, want, "set sv_whitelist {value}");
            assert!(!cfg.convars.contains_key("sv_whitelist"));
        }
        // The later line wins, whichever name it uses.
        let cfg = ServerConfig::parse_cfg("sv_whitelist_only true\nsv_whitelist false\n");
        assert!(!cfg.whitelist_only);
        let cfg = ServerConfig::parse_cfg("sv_whitelist false\nsv_whitelist_only 1\n");
        assert!(cfg.whitelist_only);
        // A value that is not a bool leaves the default.
        assert!(!ServerConfig::parse_cfg("sv_whitelist maybe\n").whitelist_only);
    }

    #[test]
    fn story_section_sets_switches_and_rejects_typos() {
        let text = "[story]\ndisable_highlight_mode = false\ndisable_focus_mode = true\n";
        let cfg = validate_server_toml("server.toml", text).expect("valid [story]");
        assert_eq!(
            cfg.story_switches.get("disable_highlight_mode"),
            Some(&false)
        );
        assert_eq!(cfg.story_switches.get("disable_focus_mode"), Some(&true));

        let typo = validate_server_toml("server.toml", "[story]\ndisable_highlite_mode = false\n");
        assert!(typo.is_err());
        let not_bool = validate_server_toml("server.toml", "[story]\ndisable_focus_mode = 1\n");
        assert!(not_bool.is_err());
    }

    /// `blank-sandbox` writes `enabled_resources = []`. That must mean "start nothing", even when
    /// resources_dir is full of folders, and the example must list exactly the bundled set.
    #[test]
    fn explicit_empty_resource_list_discovers_nothing() {
        let tmp = std::env::temp_dir().join(format!("am-blank-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        for name in ["americasm-chat", "americasm-shops"] {
            fs::create_dir_all(tmp.join(name)).unwrap();
        }
        let dir = tmp.display().to_string().replace('\\', "/");

        let blank = ServerConfig::parse_toml(&format!(
            "[resources]\nresources_dir = \"{dir}\"\nenabled_resources = []\n"
        ));
        assert!(blank.enabled_resources_explicit);
        assert!(blank.ensured_resources.is_empty());
        assert!(blank.discover_resources().is_empty());

        let one = ServerConfig::parse_toml(&format!(
            "[resources]\nresources_dir = \"{dir}\"\nenabled_resources = [\"americasm-chat\"]\n"
        ));
        assert_eq!(one.discover_resources(), vec!["americasm-chat".to_owned()]);

        // No list at all keeps the old behaviour: every folder is offered.
        let omitted = ServerConfig {
            resources_dir: tmp.clone(),
            ..ServerConfig::default()
        };
        assert!(!omitted.enabled_resources_explicit);
        assert_eq!(omitted.discover_resources().len(), 2);

        let example = ServerConfig::parse_toml(DEFAULT_SERVER_TOML);
        let mut listed = example.enabled_resources.clone();
        let mut bundled: Vec<String> = ALL_BUNDLED_RESOURCES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        listed.sort();
        bundled.sort();
        assert_eq!(
            listed, bundled,
            "server.example.toml must list every bundled resource"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn characters_section_parses_and_saves() {
        use americasm_proto::ped_catalog::PedGroup;
        // Shipped open: game characters on, nothing locked.
        let example = ServerConfig::parse_toml(include_str!("../../../server.example.toml"));
        assert!(example.game_characters);
        assert!(example.locked_character_groups.is_empty());
        assert!(ServerConfig::default().game_characters);
        let cfg = ServerConfig::parse_toml(
            "[characters]\ngame_characters = false\nlocked_groups = [\"police\", \"Gangs\", \"aliens\", \"police\"]\n",
        );
        assert!(!cfg.game_characters);
        assert_eq!(
            cfg.locked_character_groups,
            vec![PedGroup::Police, PedGroup::Gangs]
        );
        let again = ServerConfig::parse_toml(&render_server_toml_from_config(&cfg));
        assert!(!again.game_characters);
        assert_eq!(again.locked_character_groups, cfg.locked_character_groups);
    }

    #[test]
    fn new_servers_get_a_clothing_store_and_a_barber() {
        use americasm_proto::ShopKind;
        let wizard = ServerConfig::parse_toml(&render_server_toml(&SetupWizardConfig::default()));
        let example = ServerConfig::parse_toml(include_str!("../../../server.example.toml"));
        for cfg in [&wizard, &example] {
            let kinds: Vec<ShopKind> = cfg.shop_zones.iter().map(|z| z.kind).collect();
            assert_eq!(kinds, vec![ShopKind::Clothing, ShopKind::Barber]);
            assert_eq!(cfg.shop_zones[1].pos, [-5364.0, 3456.1, 66.8]);
            assert!((cfg.shop_zones[0].radius - 8.0).abs() < f32::EPSILON);
        }
        // Saved back from the config, the shops stay.
        let again = ServerConfig::parse_toml(&render_server_toml_from_config(&wizard));
        assert_eq!(again.shop_zones, wizard.shop_zones);
        // Bad lines are skipped, not half-read.
        let bad = ServerConfig::parse_toml(
            "[shop_zones]\na = \"gun | X | 1, 2, 3 | 8\"\nb = \"barber | Y | 1, 2 | 8\"\nc = \"barber | Z | 1, 2, 3 | 500\"\nd = \"clothing | Ok | 1, 2, 3 | 5\"\n",
        );
        assert_eq!(bad.shop_zones.len(), 1);
        assert_eq!(bad.shop_zones[0].id, "d");
        // The bare defaults (tests, no config file) keep core free of shops.
        assert!(ServerConfig::default().shop_zones.is_empty());
    }

    #[test]
    fn string_lists_keep_commas_inside_quotes() {
        assert_eq!(
            parse_string_list(r#"["1. Respect", "2. No RDM, VDM, or metagaming", 'a, b']"#),
            vec!["1. Respect", "2. No RDM, VDM, or metagaming", "a, b"]
        );
        assert_eq!(parse_string_list("a, b"), vec!["a", "b"]);
    }

    #[test]
    fn an_invalid_database_url_in_server_cfg_reaches_the_startup_check() {
        let url = "postgress://user@localhost/city";
        let mut cfg = ServerConfig::parse_cfg(&format!("sv_database_url \"{url}\"\n"));
        assert_eq!(cfg.database_url.as_deref(), Some(url));
        cfg.sanitize();
        assert_eq!(cfg.database_url, None);
    }

    #[test]
    fn connect_page_is_on_unless_turned_off() {
        assert!(ServerConfig::default().connect_page);
        assert!(ServerConfig::parse_toml(DEFAULT_SERVER_TOML).connect_page);
        assert!(!ServerConfig::parse_toml("connect_page = false\n").connect_page);
        assert!(!ServerConfig::parse_cfg("sv_connect_page false\n").connect_page);
    }

    #[test]
    fn web_api_endpoints_are_on_unless_turned_off() {
        let on = |c: &ServerConfig| [c.webapi_info, c.webapi_players, c.webapi_dynamic];
        assert_eq!(on(&ServerConfig::default()), [true; 3]);
        assert_eq!(
            on(&ServerConfig::parse_toml(DEFAULT_SERVER_TOML)),
            [true; 3]
        );
        let toml = "webapi_info = false\nwebapi_players = false\nwebapi_dynamic = false\n";
        assert_eq!(on(&ServerConfig::parse_toml(toml)), [false; 3]);
        let cfg = "webapi_info false\nsv_webapi_players false\nWEBAPI_DYNAMIC 0\n";
        assert_eq!(on(&ServerConfig::parse_cfg(cfg)), [false; 3]);
        let cfg = ServerConfig::parse_cfg("webapi_players false\n");
        assert_eq!(on(&cfg), [true, false, true]);
        assert!(validate_server_toml("server.toml", "webapi_info = maybe\n").is_err());
        assert!(validate_server_toml("server.toml", "webapi_players = false\n").is_ok());
    }

    #[test]
    fn players_token_and_icon_come_from_toml_or_cfg() {
        let defaults = ServerConfig::parse_toml(DEFAULT_SERVER_TOML);
        assert_eq!(defaults.webapi_players_token, None);
        assert_eq!(defaults.server_icon, None);
        let toml = ServerConfig::parse_toml(
            "webapi_players_token = \"TOML_TOKEN_0123456789\"\nserver_icon = \"icon.png\"\n",
        );
        assert_eq!(
            toml.webapi_players_token.as_deref(),
            Some("TOML_TOKEN_0123456789")
        );
        assert_eq!(toml.server_icon, Some(PathBuf::from("icon.png")));
        assert!(!format!("{toml:?}").contains("TOML_TOKEN"));
        let cfg =
            ServerConfig::parse_cfg("webapi_players_token CFG_TOKEN_0123\nserver_icon logo.png\n");
        assert_eq!(cfg.webapi_players_token.as_deref(), Some("CFG_TOKEN_0123"));
        assert_eq!(cfg.server_icon, Some(PathBuf::from("logo.png")));
        assert!(cfg.convars.is_empty(), "scripts must not read the token");
        assert!(!format!("{cfg:?}").contains("CFG_TOKEN"));
    }

    #[test]
    fn script_player_ips_is_off_unless_set() {
        assert!(!ServerConfig::parse_toml(DEFAULT_SERVER_TOML).script_player_ips);
        let on = ServerConfig::parse_toml("[resources]\nscript_player_ips = true\n");
        assert!(on.script_player_ips);
    }

    #[test]
    fn default_server_toml_parses_cleanly_and_matches_example_file() {
        let example_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("server.example.toml");
        let example_text = fs::read_to_string(&example_path)
            .expect("server.example.toml must exist at repository root");
        assert_eq!(
            example_text.replace("\r\n", "\n"),
            DEFAULT_SERVER_TOML.replace("\r\n", "\n"),
            "server.example.toml must stay byte-identical (modulo CRLF) to DEFAULT_SERVER_TOML"
        );

        let cfg = ServerConfig::parse_toml(DEFAULT_SERVER_TOML);
        assert_eq!(cfg.name, "AmericasM Dedicated Server");
        assert_eq!(cfg.bind, "0.0.0.0:30120");
        assert_eq!(cfg.profile, ServerProfile::High);
        assert_eq!(cfg.max_players, 64);
        assert_eq!(cfg.tick_rate_hz, 25);
        assert_eq!(cfg.visibility, ServerVisibility::Public);
        assert_eq!(
            cfg.masterlist_url.as_deref(),
            Some(DEFAULT_PUBLIC_MASTERLIST_URL)
        );
        assert!(!cfg.whitelist_only);
        assert_eq!(cfg.preset, WorldPreset::Freeroam);
        assert!(cfg.enable_police);
        assert!(cfg.enable_npc_encounters);
        assert!((cfg.traffic_density - 1.0).abs() < 1e-6);
        assert!((cfg.ped_density - 1.0).abs() < 1e-6);
        assert!(cfg.enable_pvp);
        assert!(cfg.purge_story_hud);
        assert_eq!(cfg.weather, "CLEAR");
        assert_eq!(cfg.time_hour, 12);
        assert_eq!(cfg.time_minute, 0);
        assert!(!cfg.freeze_clock);
        assert!(cfg.enable_economy);
        assert!(cfg.enable_voice);
        assert_eq!(cfg.enabled_resources.len(), ALL_BUNDLED_RESOURCES.len());
        assert_eq!(cfg.ensured_resources.len(), ALL_BUNDLED_RESOURCES.len());
        for &res in ALL_BUNDLED_RESOURCES {
            assert!(
                cfg.enabled_resources.iter().any(|r| r == res),
                "DEFAULT_SERVER_TOML missing bundled resource '{res}'"
            );
        }
    }

    #[test]
    fn visibility_modes_map_masterlist_and_whitelist_with_explicit_overrides() {
        let priv_cfg = ServerConfig::parse_toml("visibility = \"private\"\n");
        assert_eq!(priv_cfg.visibility, ServerVisibility::Private);
        assert_eq!(priv_cfg.masterlist_url, None);
        assert!(!priv_cfg.whitelist_only);

        let pub_cfg = ServerConfig::parse_toml("visibility = \"public\"\n");
        assert_eq!(pub_cfg.visibility, ServerVisibility::Public);
        assert_eq!(
            pub_cfg.masterlist_url.as_deref(),
            Some(DEFAULT_PUBLIC_MASTERLIST_URL)
        );
        assert!(!pub_cfg.whitelist_only);

        let wl_cfg = ServerConfig::parse_toml("visibility = \"public-whitelisted\"\n");
        assert_eq!(wl_cfg.visibility, ServerVisibility::PublicWhitelisted);
        assert_eq!(
            wl_cfg.masterlist_url.as_deref(),
            Some(DEFAULT_PUBLIC_MASTERLIST_URL)
        );
        assert!(wl_cfg.whitelist_only);

        // Explicit masterlist_url & whitelist_enabled override visibility defaults cleanly.
        let custom_cfg = ServerConfig::parse_toml(
            "visibility = \"public-whitelisted\"\n\
             masterlist_url = \"http://127.0.0.1:30130\"\n\
             whitelist_enabled = false\n",
        );
        assert_eq!(custom_cfg.visibility, ServerVisibility::PublicWhitelisted);
        assert_eq!(
            custom_cfg.masterlist_url.as_deref(),
            Some("http://127.0.0.1:30130")
        );
        assert!(!custom_cfg.whitelist_only);
    }

    #[test]
    fn parses_world_ai_toggles_and_resource_exclusions_round_trip() {
        let toml = r#"
[server]
name = "Sunbelt RP"
visibility = "public"

[world]
preset = "rp-starter"
enable_police = false
enable_npc_encounters = false
traffic_density = 0.35
ped_density = 0.25
enable_pvp = false
purge_story_hud = true
weather = "rain"
time_hour = 21
time_minute = 45
freeze_clock = true
enable_economy = true
enable_voice = false

[resources]
enabled_resources = [
    "americasm-lib",
    "americasm-chat",
    "americasm-economy",
]
disabled_resources = ["americasm-economy"]
"#;
        let mut cfg = ServerConfig::parse_toml(toml);
        cfg.sanitize();

        assert_eq!(cfg.name, "Sunbelt RP");
        assert_eq!(cfg.preset, WorldPreset::RpStarter);
        assert!(!cfg.enable_police);
        assert!(!cfg.enable_npc_encounters);
        assert!((cfg.traffic_density - 0.35).abs() < 1e-5);
        assert!((cfg.ped_density - 0.25).abs() < 1e-5);
        assert!(!cfg.enable_pvp);
        assert!(cfg.purge_story_hud);
        assert_eq!(cfg.weather, "RAIN");
        assert_eq!(cfg.time_hour, 21);
        assert_eq!(cfg.time_minute, 45);
        assert!(cfg.freeze_clock);
        assert!(cfg.enable_economy);
        assert!(cfg.disable_sp_economy);
        assert!(!cfg.enable_voice);
        assert_eq!(
            cfg.ensured_resources,
            vec!["americasm-lib", "americasm-chat"]
        );
        assert_eq!(
            cfg.replicated_convars
                .get("world_weather")
                .map(String::as_str),
            Some("RAIN")
        );
        assert_eq!(
            cfg.replicated_convars
                .get("world_enable_police")
                .map(String::as_str),
            Some("false")
        );
    }

    #[test]
    fn write_default_server_toml_auto_generates_once_and_never_clobbers() {
        let tmp_dir =
            std::env::temp_dir().join(format!("cta_default_toml_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let cfg_path = tmp_dir.join("server.toml");
        let _ = fs::remove_file(&cfg_path);

        assert!(
            write_default_server_toml(&cfg_path).expect("write first time"),
            "first call should create server.toml"
        );
        let loaded = ServerConfig::load(&cfg_path).expect("load generated server.toml");
        assert_eq!(loaded.name, "AmericasM Dedicated Server");
        assert_eq!(loaded.enabled_resources.len(), ALL_BUNDLED_RESOURCES.len());

        // Overwrite with custom content and confirm a second call refuses to clobber it!
        fs::write(&cfg_path, "name = \"Custom Host\"\n").unwrap();
        assert!(
            !write_default_server_toml(&cfg_path).expect("second call must not fail"),
            "existing server.toml must never be overwritten"
        );
        let reloaded = ServerConfig::load(&cfg_path).expect("reload custom");
        assert_eq!(reloaded.name, "Custom Host");

        let _ = fs::remove_file(&cfg_path);
        let _ = fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn startup_summary_card_warns_for_prerelease_versions_only() {
        let stable_card = format_startup_summary_card_with_version(
            "Test Server",
            "0.0.0.0:30120",
            Some(30122),
            None,
            None,
            None,
            5,
            32,
            ServerProfile::High,
            OneSyncPopulationMode::Vehicles,
            "3.6.0",
        );

        assert!(
            !stable_card.contains("PRERELEASE BUILD"),
            "Stable versions must not display a prerelease warning:\n{stable_card}"
        );

        let prerelease_card = format_startup_summary_card_with_version(
            "Test Server",
            "0.0.0.0:30120",
            Some(30122),
            None,
            None,
            None,
            5,
            32,
            ServerProfile::High,
            OneSyncPopulationMode::Vehicles,
            "3.6.1-exp.42",
        );

        assert!(
            prerelease_card.contains("WARNING           : PRERELEASE BUILD (3.6.1-exp.42)"),
            "Prerelease versions must display their version in the warning:\n{prerelease_card}"
        );
    }
    #[test]
    fn v2_polish_step7_port_forwarding_card_and_wanted_police_defaults() {
        // 1. Port-forwarding clarity in Startup Summary Card & helper & /setup wizard.
        assert_eq!(parse_bind_port("0.0.0.0:30120", 30120), 30120);
        assert_eq!(parse_bind_port("[::]:30500", 30120), 30500);
        assert_eq!(
            format_port_forwarding_hint(30120, 30122),
            "Public Hosting: Open UDP 30120 (gameplay) + TCP 30122 (resource assets)"
        );
        let card = format_startup_summary_card(
            "Leonida RP",
            "0.0.0.0:30120",
            Some("http://127.0.0.1:40120"),
            None,
            None,
            19,
            64,
            ServerProfile::High,
            OneSyncPopulationMode::Vehicles,
        );
        assert!(
            card.contains("|  Public Hosting   : Open UDP 30120 + TCP 30122 (resource assets)"),
            "Startup summary card must display aligned port-forwarding clarity:\n{card}"
        );
        let disabled_card = format_startup_summary_card_with_asset_port(
            "Leonida RP",
            "0.0.0.0:30120",
            None,
            Some("http://127.0.0.1:40120"),
            None,
            None,
            19,
            64,
            ServerProfile::High,
            OneSyncPopulationMode::Vehicles,
        );
        assert!(
            disabled_card.contains("|  Asset HTTP       : disabled")
                && !disabled_card.contains("+ TCP"),
            "Disabled Asset HTTP card must not falsely advertise TCP port:\n{disabled_card}"
        );
        assert!(
            crate::admin_http::BUILTIN_SETUP_HTML.contains(
                "Public Hosting: Open UDP 30120 (gameplay) + TCP 30122 (resource assets)"
            ),
            "/setup Web Setup Wizard must include port-forwarding hint"
        );
        assert!(
            !crate::admin_http::BUILTIN_PANEL_CSS
                .to_ascii_lowercase()
                .contains("gradient("),
            "Built-in Web Setup Wizard CSS must have ZERO gradients"
        );

        // 2. `enable_wanted_police` defaults `false` in ServerConfig & legacy server.toml,
        //    and is opt-in `true` in `server.example.toml` / `DEFAULT_SERVER_TOML`.
        assert!(
            !ServerConfig::default().enable_wanted_police,
            "ServerConfig::default().enable_wanted_police must default to false"
        );
        let legacy = ServerConfig::parse_toml("[server]\nname = \"Legacy RP\"\n");
        assert!(
            !legacy.enable_wanted_police,
            "existing server.toml without enable_wanted_police must default cleanly to false"
        );
        let example_cfg = ServerConfig::parse_toml(DEFAULT_SERVER_TOML);
        assert!(
            example_cfg.enable_wanted_police,
            "server.example.toml / DEFAULT_SERVER_TOML must opt-in enable_wanted_police = true"
        );
    }

    #[test]
    fn police_chatter_is_off_unless_the_owner_turns_it_on() {
        let example = ServerConfig::parse_toml(DEFAULT_SERVER_TOML);
        assert_eq!(
            example
                .replicated_convars
                .get("police_chatter")
                .map(String::as_str),
            Some("false")
        );
        let on = ServerConfig::parse_toml(
            &DEFAULT_SERVER_TOML.replace("police_chatter = false", "police_chatter = true"),
        );
        assert_eq!(
            on.replicated_convars
                .get("police_chatter")
                .map(String::as_str),
            Some("true")
        );
        let legacy = ServerConfig::parse_toml("[server]\nname = \"Legacy RP\"\n");
        assert!(!legacy.replicated_convars.contains_key("police_chatter"));
    }

    #[test]
    fn vehicle_radio_is_on_unless_the_owner_turns_it_off() {
        let example = ServerConfig::parse_toml(DEFAULT_SERVER_TOML);
        assert_eq!(
            example
                .replicated_convars
                .get("vehicle_radio")
                .map(String::as_str),
            Some("true")
        );
        let off = ServerConfig::parse_toml(
            &DEFAULT_SERVER_TOML.replace("vehicle_radio = true", "vehicle_radio = false"),
        );
        assert_eq!(
            off.replicated_convars
                .get("vehicle_radio")
                .map(String::as_str),
            Some("false")
        );
        for cfg in [
            ServerConfig::parse_cfg("setr vehicle_radio false\n"),
            ServerConfig::parse_cfg("vehicle_radio false\n"),
        ] {
            assert_eq!(
                cfg.replicated_convars
                    .get("vehicle_radio")
                    .map(String::as_str),
                Some("false")
            );
        }
        let legacy = ServerConfig::parse_toml("[server]\nname = \"Legacy RP\"\n");
        assert!(!legacy.replicated_convars.contains_key("vehicle_radio"));
    }

    #[test]
    fn v2_qa_p0_1_default_asset_http_bind_and_non_destructive_setup_render() {
        // 1. Default ServerConfig, DEFAULT_SERVER_TOML, and render_server_toml enable asset_http_bind.
        assert_eq!(
            ServerConfig::default().asset_http_bind.as_deref(),
            Some(DEFAULT_ASSET_HTTP_BIND)
        );
        let parsed_default = ServerConfig::parse_toml(DEFAULT_SERVER_TOML);
        assert_eq!(
            parsed_default.asset_http_bind.as_deref(),
            Some("0.0.0.0:30122")
        );
        let setup = SetupWizardConfig {
            bind: "127.0.0.1:30220".to_owned(),
            ..SetupWizardConfig::default()
        };
        let rendered = render_server_toml(&setup);
        let parsed_setup = ServerConfig::parse_toml(&rendered);
        assert_eq!(
            parsed_setup.asset_http_bind.as_deref(),
            Some("127.0.0.1:30222")
        );
        // Explicit "off" or "" disables asset_http_bind cleanly.
        assert_eq!(
            ServerConfig::parse_toml("asset_http_bind = \"off\"\n").asset_http_bind,
            None
        );
        assert_eq!(
            ServerConfig::parse_toml("asset_http_bind = \"\"\n").asset_http_bind,
            None
        );

        // 2. Non-destructive render_server_toml_from_config preserves custom binds, ACE, identities, whitelist, etc.
        let mut custom = ServerConfig::parse_toml(DEFAULT_SERVER_TOML);
        custom.name = "Updated Server Name".to_owned();
        custom.admin_api_bind = "127.0.0.1:30223".to_owned();
        custom.rcon_bind = "127.0.0.1:30221".to_owned();
        custom.asset_http_bind = Some("127.0.0.1:30222".to_owned());
        custom.admin_identities = vec!["cta:deadbeef".to_owned()];
        custom.whitelist_ids = vec!["cta:cafebabe".to_owned()];
        custom.ace_principals = vec![(
            "identifier.cta:deadbeef".to_owned(),
            "group.admin".to_owned(),
        )];
        custom.ace_rules = vec![("group.mod".to_owned(), "command.kick".to_owned(), true)];
        custom.allow_http_resources = vec!["my-webhook".to_owned()];
        custom.allow_csharp_resources = vec!["my-cs".to_owned()];
        custom.allow_node_resources = vec!["my-node".to_owned()];
        custom.node_path = "/opt/node22/bin/node".to_owned();
        custom.resources_dir = PathBuf::from("custom_resources");
        custom.weather = "RAIN".to_owned();
        custom.traffic_density = 0.45;

        let saved = render_server_toml_from_config(&custom);
        let reloaded = ServerConfig::parse_toml(&saved);
        assert_eq!(reloaded.name, "Updated Server Name");
        assert_eq!(reloaded.admin_api_bind, "127.0.0.1:30223");
        assert_eq!(reloaded.rcon_bind, "127.0.0.1:30221");
        assert_eq!(reloaded.asset_http_bind.as_deref(), Some("127.0.0.1:30222"));
        assert_eq!(reloaded.admin_identities, vec!["cta:deadbeef".to_owned()]);
        assert_eq!(reloaded.whitelist_ids, vec!["cta:cafebabe".to_owned()]);
        assert_eq!(reloaded.ace_principals, custom.ace_principals);
        assert_eq!(reloaded.ace_rules, custom.ace_rules);
        assert_eq!(reloaded.allow_http_resources, vec!["my-webhook".to_owned()]);
        assert_eq!(reloaded.allow_csharp_resources, vec!["my-cs".to_owned()]);
        assert_eq!(reloaded.allow_node_resources, vec!["my-node".to_owned()]);
        assert_eq!(reloaded.node_path, "/opt/node22/bin/node");
        assert_eq!(reloaded.resources_dir, PathBuf::from("custom_resources"));
        assert_eq!(reloaded.weather, "RAIN");
        assert!((reloaded.traffic_density - 0.45).abs() < 1e-4);
    }

    #[test]
    fn minimal_toml_defaults_to_bundled_resources_and_resolves_pcap_dir() {
        let minimal = ServerConfig::parse_toml("name = \"Minimal Server\"\n");
        assert_eq!(minimal.enabled_resources.len(), ALL_BUNDLED_RESOURCES.len());
        assert_eq!(minimal.ensured_resources.len(), ALL_BUNDLED_RESOURCES.len());

        // Explicit empty list still loads zero resources.
        let explicit_empty = ServerConfig::parse_toml("enabled_resources = []\n");
        assert!(explicit_empty.enabled_resources.is_empty());
        assert!(explicit_empty.ensured_resources.is_empty());

        // Relative pcap_dir resolves relative to config_path parent (data dir) or temp dir in bare tests.
        let mut cfg = ServerConfig {
            config_path: Some(PathBuf::from("/data/server.toml")),
            ..Default::default()
        };
        cfg.sanitize();
        assert_eq!(cfg.pcap_dir, PathBuf::from("/data/netdumps"));

        let mut bare = ServerConfig::default();
        bare.sanitize();
        assert!(
            bare.pcap_dir.is_absolute(),
            "bare test config pcap_dir must not pollute repo CWD: {:?}",
            bare.pcap_dir
        );
    }

    #[test]
    fn setup_patch_keeps_unrelated_keys_and_never_writes_overrides() {
        let existing = "\
[server]
name = \"Old Name\"   # inline comment
bind = \"0.0.0.0:30120\"
max_players = 32

[visibility]
visibility = \"private\"

[admin]
allow_loopback_admin = false
rcon_password = \"keep-this-rcon-password-123\"
allowed_client_builds = [
    \"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\",
]
";
        let patched = patch_server_toml_keys(
            existing,
            &[
                ("server", &["name"][..], "\"New Name\"".to_owned()),
                ("server", &["max_players"][..], "48".to_owned()),
                (
                    "world",
                    &["onesync_population_mode"][..],
                    "\"full\"".to_owned(),
                ),
            ],
        );
        let before = ServerConfig::parse_toml(existing);
        let after = ServerConfig::parse_toml(&patched);
        assert_eq!(after.name, "New Name");
        assert_eq!(after.max_players, 48);
        assert_eq!(after.onesync_population_mode, OneSyncPopulationMode::Full);
        assert_eq!(after.bind, before.bind);
        assert_eq!(after.rcon_password, before.rcon_password);
        assert_eq!(after.allowed_client_builds, before.allowed_client_builds);
        assert!(!after.allow_loopback_admin);
        assert!(patched.contains("rcon_password = \"keep-this-rcon-password-123\""));
        assert!(is_setup_toml_string_safe("Harbor City RP"));
        assert!(!is_setup_toml_string_safe("x\" #"));
        assert!(!is_setup_toml_string_safe("a\\b"));
        assert!(!is_setup_toml_string_safe("a\nb"));
    }

    #[test]
    fn server_config_debug_never_prints_secrets() {
        let cfg = ServerConfig {
            database_url: Some("postgres://app:DSN_SECRET_1@db:5432/x".to_owned()),
            rcon_password: Some("RCON_SECRET_2".to_owned()),
            admin_api_token: Some("TOKEN_SECRET_3".to_owned()),
            ..ServerConfig::default()
        };
        let dbg = format!("{cfg:?}");
        for secret in ["DSN_SECRET_1", "RCON_SECRET_2", "TOKEN_SECRET_3"] {
            assert!(!dbg.contains(secret), "Debug leaked {secret}: {dbg}");
        }
    }

    /// defaults-01: generated configs turn the movement guard on; the code default stays off.
    #[test]
    fn default_server_toml_enables_movement_guard() {
        assert!(ServerConfig::parse_toml(DEFAULT_SERVER_TOML).enable_anticheat);
        assert!(
            !ServerConfig::default().enable_anticheat,
            "configs without the key keep the previous behaviour"
        );
    }

    #[test]
    fn loading_screen_toml_parsing_sanitization_and_ace_isolation() {
        let toml = r##"
[server]
name = "Leonida RP"

[ace]
rules = ["group.mod command.kick allow"]

[loading_screen]
enabled = true
title = "Leonida Roleplay"
subtitle = "Serious RP · 64 Slots"
accent_hex = "#4ca3e8"
bg_hex = "not-a-color"
discord_url = "https://discord.gg/leonida"
website_url = "javascript:alert(1)"
tips = ["Tip 1", "Tip 2"]
rules = ["No RDM", "No VDM"]
"##;
        let cfg = ServerConfig::parse_toml(toml);
        assert_eq!(cfg.ace_rules.len(), 1, "[ace].rules must stay isolated");
        assert!(cfg.loading_screen.enabled);
        assert_eq!(cfg.loading_screen.title, "Leonida Roleplay");
        assert_eq!(cfg.loading_screen.subtitle, "Serious RP · 64 Slots");
        assert_eq!(cfg.loading_screen.accent_hex, "#4CA3E8");
        assert_eq!(cfg.loading_screen.bg_hex, DEFAULT_LOADING_BG_HEX);
        assert_eq!(cfg.loading_screen.discord_url, "https://discord.gg/leonida");
        assert!(
            cfg.loading_screen.website_url.is_empty(),
            "javascript: URL must be rejected"
        );
        assert_eq!(cfg.loading_screen.tips, vec!["Tip 1", "Tip 2"]);
        assert_eq!(cfg.loading_screen.rules, vec!["No RDM", "No VDM"]);

        // State bag entries must always stay strictly within MAX_BAG_STR_LEN (256 B).
        let entries = cfg.loading_screen.to_state_bag_entries(&cfg.name);
        assert!(
            entries
                .iter()
                .any(|(k, v)| k == LOADING_SCREEN_STATE_BAG_KEY && v.is_some())
        );
        for (k, v) in &entries {
            if let Some(s) = v {
                assert!(
                    s.len() <= americasm_proto::MAX_BAG_STR_LEN,
                    "state bag key '{k}' exceeded MAX_BAG_STR_LEN: {} bytes",
                    s.len()
                );
            }
        }

        // Patching [loading_screen] must NOT clobber [ace].rules.
        let mut updated = cfg.loading_screen.clone();
        updated.rules = vec!["Rule Alpha".to_owned()];
        let patched = patch_server_toml_keys(toml, &updated.to_toml_updates());
        let reparsed = ServerConfig::parse_toml(&patched);
        assert_eq!(reparsed.ace_rules.len(), 1);
        assert_eq!(reparsed.loading_screen.rules, vec!["Rule Alpha"]);
    }

    #[test]
    fn server_toml_parses_and_sanitizes_optional_showcase_metadata() {
        let valid_toml = r#"
[server]
name = "Portwatch RP"
icon_url = "https://cdn.americasm.tech/portwatch/icon.png"
banner_url = "https://cdn.americasm.tech/portwatch/banner.jpg"
description = "Coastal roleplay with custom jobs & housing."
website = "https://portwatch.example.com"
discord = "https://discord.gg/portwatch2"
"#;
        let cfg = ServerConfig::parse_toml(valid_toml);
        let meta = cfg.server_metadata();
        assert_eq!(
            meta.icon_url.as_deref(),
            Some("https://cdn.americasm.tech/portwatch/icon.png")
        );
        assert_eq!(
            meta.banner_url.as_deref(),
            Some("https://cdn.americasm.tech/portwatch/banner.jpg")
        );
        assert_eq!(
            meta.description.as_deref(),
            Some("Coastal roleplay with custom jobs & housing.")
        );
        assert_eq!(
            meta.website.as_deref(),
            Some("https://portwatch.example.com")
        );
        assert_eq!(
            meta.discord.as_deref(),
            Some("https://discord.gg/portwatch2")
        );

        let unsafe_toml = r#"
[server]
name = "Unsafe Server"
icon_url = "javascript:alert(1)"
banner_url = "https://127.0.0.1/internal.jpg"
description = "Safe text only"
website = "http://not-https.example.com"
discord = "https://discord.com/channels/1/2"
"#;
        let bad = ServerConfig::parse_toml(unsafe_toml);
        assert_eq!(bad.icon_url, None);
        assert_eq!(bad.banner_url, None);
        assert_eq!(bad.description.as_deref(), Some("Safe text only"));
        assert_eq!(bad.website, None);
        assert_eq!(bad.discord, None);
    }

    #[test]
    fn directory_privacy_defaults_to_join_links_and_accepts_explicit_opt_out() {
        assert!(ServerConfig::default().server_privacy().hide_endpoint);
        assert!(
            ServerConfig::parse_toml(DEFAULT_SERVER_TOML)
                .server_privacy()
                .hide_endpoint
        );
        assert!(
            !ServerConfig::parse_cfg("sv_privacy false\n")
                .server_privacy()
                .hide_endpoint
        );
        assert!(
            !ServerConfig::parse_toml("sv_privacy = false\n")
                .server_privacy()
                .hide_endpoint
        );
    }

    #[test]
    fn sets_locale_is_one_language_tag_or_international() {
        let locale = |c: &ServerConfig| server_locale_from(c.locale_setting());
        assert_eq!(
            locale(&ServerConfig::default()),
            (ServerLocale::default(), None)
        );
        assert_eq!(
            locale(&ServerConfig::parse_toml(DEFAULT_SERVER_TOML)),
            (ServerLocale::default(), None)
        );

        let cfg = ServerConfig::parse_cfg("sets locale \"pt_br\"\n");
        assert_eq!(locale(&cfg).0.tag, "pt-BR");
        assert_eq!(locale(&cfg).1, None);
        let toml = ServerConfig::parse_toml("[server_info_convars]\nlocale = \"pl-PL\"\n");
        assert_eq!(locale(&toml).0.tag, "pl-PL");

        // A list (or any other non-tag) is listed as International, with a warning.
        let list = ServerConfig::parse_cfg("sets locale \"pt-BR,en-US\"\n");
        let (tag, warning) = locale(&list);
        assert!(tag.is_international());
        assert_eq!(
            warning.as_deref(),
            Some(
                "sets locale must be ONE language tag such as pt-BR; got 'pt-BR,en-US'. The server will be listed as International."
            )
        );
        assert_eq!(
            server_locale_from(Some("  ")),
            (ServerLocale::default(), None)
        );
    }

    #[test]
    fn server_list_convars_parse_from_toml_and_cfg() {
        let privacy = |c: &ServerConfig| c.server_privacy();
        let defaults = ServerPrivacy {
            hide_endpoint: true,
            ..ServerPrivacy::default()
        };
        assert_eq!(privacy(&ServerConfig::default()), defaults);
        let fresh = ServerConfig::parse_toml(DEFAULT_SERVER_TOML);
        assert_eq!(privacy(&fresh), defaults);
        // Player names are opt-in: only an explicit `false` publishes them.
        assert!(!fresh.publishes_player_names());
        assert!(!ServerConfig::default().publishes_player_names());
        for (value, publishes) in [("false", true), ("true", false), ("maybe", false)] {
            let line = format!("sv_privacy_player {value}\n");
            assert_eq!(
                ServerConfig::parse_cfg(&line).publishes_player_names(),
                publishes,
                "{line}"
            );
        }
        assert!(
            ServerConfig::parse_toml("[visibility]\nsv_privacy_player = false\n")
                .publishes_player_names()
        );

        let toml = r#"
[server]
sv_icon_url = "https://cdn.example.com/icon.png"
sv_banner_url = "https://cdn.example.com/banner.jpg"
sv_description = "Serious RP"
sv_website = "https://example.com"
sv_discord = "https://discord.gg/example"
sv_privacy = true
privacy_player = true
sv_privacy_join_epoch = 3
"#;
        let t = ServerConfig::parse_toml(toml);
        assert_eq!(
            t.icon_url.as_deref(),
            Some("https://cdn.example.com/icon.png")
        );
        assert_eq!(
            t.banner_url.as_deref(),
            Some("https://cdn.example.com/banner.jpg")
        );
        assert_eq!(t.description.as_deref(), Some("Serious RP"));
        assert_eq!(t.website.as_deref(), Some("https://example.com"));
        assert_eq!(t.discord.as_deref(), Some("https://discord.gg/example"));
        assert_eq!(
            privacy(&t),
            ServerPrivacy {
                hide_endpoint: true,
                hide_player_names: true,
                join_id_epoch: 3
            }
        );
        validate_server_toml("server.toml", toml).expect("sv_ listing keys are known");

        let cfg = r#"
sv_icon_url "https://cdn.example.com/icon.png"
set sv_banner_url "https://cdn.example.com/banner.jpg"
sv_description "Serious RP, custom jobs and cars."
sv_discord "https://discord.gg/example"
sv_privacy true
SV_PRIVACY_PLAYER 1
sv_privacy_join_epoch 7
"#;
        let c = ServerConfig::parse_cfg(cfg);
        assert_eq!(
            c.icon_url.as_deref(),
            Some("https://cdn.example.com/icon.png")
        );
        assert_eq!(
            c.banner_url.as_deref(),
            Some("https://cdn.example.com/banner.jpg")
        );
        assert_eq!(
            c.description.as_deref(),
            Some("Serious RP, custom jobs and cars.")
        );
        assert_eq!(c.discord.as_deref(), Some("https://discord.gg/example"));
        assert_eq!(
            privacy(&c),
            ServerPrivacy {
                hide_endpoint: true,
                hide_player_names: true,
                join_id_epoch: 7
            }
        );
        // Bad values leave the defaults.
        let odd = ServerConfig::parse_cfg(
            "sv_privacy maybe\nsv_privacy_join_epoch -1\nsv_icon_url http://x.example/i.png\n",
        );
        assert_eq!(privacy(&odd), defaults);
        assert_eq!(odd.icon_url, None);
        assert!(validate_server_toml("server.toml", "sv_privacy = maybe\n").is_err());
        assert!(validate_server_toml("server.toml", "sv_privacy_join_epoch = -1\n").is_err());
    }

    #[test]
    fn listing_links_explain_why_they_are_dropped() {
        let max = MAX_SERVER_IMAGE_URL_LEN;
        assert_eq!(listing_link_problem("", max), None);
        assert_eq!(
            listing_link_problem("https://cdn.example.com/i.png", max),
            None
        );
        let plain = listing_link_problem("http://cdn.example.com/i.png", max).unwrap();
        assert!(plain.contains("https://"), "{plain}");
        let long = format!("https://cdn.example.com/{}", "a".repeat(max));
        let too_long = listing_link_problem(&long, max).unwrap();
        assert!(too_long.contains("256"), "{too_long}");
        let private = listing_link_problem("https://192.168.1.5/i.png", max).unwrap();
        assert!(private.contains("public"), "{private}");
    }

    #[test]
    fn first_run_default_toml_round_trips_and_validates() {
        let toml_text = render_first_run_server_toml(None);
        let cfg = validate_server_toml("server.toml", &toml_text)
            .expect("generated first-run server.toml must validate cleanly");
        assert_eq!(cfg.name, FIRST_RUN_SERVER_NAME);
        assert_eq!(cfg.bind, "0.0.0.0:30120");
        assert!(cfg.enable_anticheat);
        assert!(!cfg.allow_loopback_admin);
        assert!(
            cfg.enabled_resources
                .iter()
                .any(|r| r == FIRST_RUN_MAP_MARKERS_RESOURCE),
            "first-run server.toml must include americasm-map-markers"
        );
        // Existing shipped templates must also pass strict validation with zero false positives.
        validate_server_toml("server.example.toml", DEFAULT_SERVER_TOML)
            .expect("DEFAULT_SERVER_TOML must pass strict validation");
        validate_server_toml(
            "templates/asx-rp-starter/server.toml",
            include_str!("../../../templates/asx-rp-starter/server.toml"),
        )
        .expect("asx-rp-starter server.toml must pass strict validation");
    }

    #[test]
    fn validate_server_toml_reports_bad_syntax_and_unknown_key_suggestions() {
        let bad_val = validate_server_toml("server.toml", "[server]\nmax_players = abc\n")
            .expect_err("non-numeric max_players must fail");
        assert_eq!(bad_val.line, 2);
        assert!(bad_val.column >= 15);
        assert_eq!(bad_val.key.as_deref(), Some("max_players"));
        assert!(bad_val.to_string().contains("line 2, column"));

        let unclosed = validate_server_toml("server.toml", "[server]\nname = \"oops\n")
            .expect_err("unterminated string must fail");
        assert_eq!(unclosed.line, 2);
        assert_eq!(unclosed.key.as_deref(), Some("name"));

        let typo = validate_server_toml("server.toml", "[server]\nmax_playres = 32\n")
            .expect_err("unknown key must fail");
        assert_eq!(typo.line, 2);
        assert_eq!(typo.key.as_deref(), Some("max_playres"));
        assert!(
            typo.fix.contains("max_players"),
            "expected closest valid key suggestion in: {}",
            typo.fix
        );

        let missing_eq = validate_server_toml("server.toml", "[server]\njust_garbage\n")
            .expect_err("missing '=' must fail");
        assert_eq!(missing_eq.line, 2);
        assert_eq!(missing_eq.column, 1);
    }
}
