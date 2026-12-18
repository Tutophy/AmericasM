//! Track V3 — Ultra-Lightweight Quick-Play Server Hub logic, SP isolation write guard,
//! Direct Connect address sanitizer (with double-paste fixer & command-injection rejection),
//! `<data-mp>/known_servers.json` persistence, and non-blocking UDP server discovery ping.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) with zero heavy dependencies.

#![forbid(unsafe_code)]

pub mod alerts;
pub mod catalog;
pub mod language;
pub mod media;
pub mod news;
pub mod preflight;
pub mod refresh;
pub mod server_detail;
pub mod trust;

use std::cmp::Ordering;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use americasm_browser::ping_server_udp;
use americasm_proto::{KnownServerMeta, KnownServersStore};

use crate::{ConnectTarget, DATA_MP_SUBDIR, InstallerError, parse_americasm_deep_link};

/// Filename of the shared TOFU + Server Browser JSON store inside `<target>\data-mp\`.
pub const KNOWN_SERVERS_FILENAME: &str = "known_servers.json";

/// Environment variable set when Series S Mode is enabled in the Quick-Play Hub.
pub const AMERICASM_SERIES_S_ENV: &str = "AMERICASM_SERIES_S";

/// Set with Series S Mode for older tools only: larp itself reads the console from
/// `--console series-s` on its command line, which the launch adds.
pub const LARP_SERIES_S_ENV: &str = "LARP_SERIES_S";

/// Filter tab active in the Quick-Play Server Hub.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum HubTab {
    #[default]
    All,
    Internet,
    Lan,
    Favorites,
    Recents,
}

/// Live UDP discovery probe result for a server endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HubPingResult {
    pub endpoint: String,
    pub rtt_ms: u32,
    pub server_name: Option<String>,
    pub player_count: u16,
    pub max_players: u16,
}

/// Server entry displayed in the Quick-Play Hub list.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HubServerEntry {
    pub listed: bool,
    pub lan: bool,
    pub saved: bool,
    pub server_id: String,
    pub gamemode: String,
    pub tags: Vec<String>,
    pub endpoint: String,
    pub name: String,
    pub favorite: bool,
    pub last_connected_unix: u64,
    pub profile: String,
    pub ping_ms: Option<u32>,
    pub online: Option<bool>,
    pub players: Option<(u16, u16)>,
    pub icon_url: Option<String>,
    pub banner_url: Option<String>,
    pub description: Option<String>,
    pub website: Option<String>,
    pub discord: Option<String>,
    /// Optional 3.0 masterlist `trust.verified_identity` signal (`None` on 2.0 masterlists).
    pub trust_verified_identity: Option<bool>,
    /// Optional 3.0 masterlist `trust.signed_resources` signal (`None` on 2.0 masterlists).
    pub trust_signed_resources: Option<bool>,
    /// Optional 3.0 masterlist `trust.anomaly_score` scaled `0..=1000` (`None` on 2.0 masterlists).
    pub trust_anomaly_score_milli: Option<u16>,
    /// Optional 3.0 masterlist `trust.delta_manifest_bytes` hint (`None` if omitted).
    pub delta_manifest_bytes: Option<u64>,
    /// The server's one language as the directory sends it (`sets locale`), normalized.
    /// `None` is an international server.
    pub locale: Option<String>,
}

impl HubServerEntry {
    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            &self.endpoint
        } else {
            self.name.trim()
        }
    }

    /// Applies parsed 3.0 `/v1/servers` trust metadata onto this entry.
    pub fn apply_masterlist_trust(&mut self, trust: crate::hub::trust::MasterlistServerTrust) {
        self.trust_verified_identity = Some(trust.verified_identity);
        self.trust_signed_resources = Some(trust.signed_resources);
        let milli = if trust.anomaly_score.is_finite() {
            (trust.anomaly_score.clamp(0.0, 1.0) * 1000.0).round() as u16
        } else {
            0
        };
        self.trust_anomaly_score_milli = Some(milli);
        if trust.delta_manifest_bytes.is_some() {
            self.delta_manifest_bytes = trust.delta_manifest_bytes;
        }
    }
}

/// Strips Windows-ignored trailing dots and spaces from a single path segment
/// (e.g. `"data."` -> `"data"`, `"options.ini "` -> `"options.ini"`).
fn win_canonical_segment(seg: &str) -> &str {
    seg.trim_end_matches(['.', ' '])
}

/// Checks whether a normalized path has any unprotected Singleplayer `data` segment,
/// `Leonardo\game` segment, protected SP filename, or ancestor containing `game_scarlett_master.exe`.
fn check_sp_isolation_segments(path: &Path) -> Result<Vec<String>, InstallerError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(InstallerError::UnsafePath(
            "empty or NUL write path rejected by SP isolation guard".to_owned(),
        ));
    }
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\"))
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .or_else(|| raw.strip_prefix("//?/"))
        .or_else(|| raw.strip_prefix("//./"))
        .unwrap_or(&raw);
    let is_unc = raw.starts_with(r"\\?\UNC\")
        || (stripped.len() == raw.len() && (raw.starts_with(r"\\") || raw.starts_with("//")));
    let normalized = stripped.replace('/', "\\").to_ascii_lowercase();

    let segments: Vec<String> = normalized
        .split('\\')
        .filter(|s| !s.is_empty())
        .map(|s| win_canonical_segment(s).to_owned())
        .collect();

    // Hard-block any path targeting `Leonardo\game` (never touch SP game installation!).
    for window in segments.windows(2) {
        if window[0] == "leonardo" && window[1] == "game" {
            return Err(InstallerError::UnsafePath(format!(
                "refusing write inside protected game directory: {}",
                path.display()
            )));
        }
    }

    // Hard-block protected SP filenames anywhere (even with trailing dots/spaces).
    const PROTECTED_FILENAMES: &[&str] =
        &["options.ini", "controls.ini", "game_scarlett_master.exe"];
    if let Some(last) = segments.last()
        && PROTECTED_FILENAMES.contains(&last.as_str())
    {
        return Err(InstallerError::UnsafePath(format!(
            "refusing write to protected Singleplayer file '{}': {}",
            last,
            path.display()
        )));
    }
    if segments.iter().any(|s| s == "game_scarlett_master.exe") {
        return Err(InstallerError::UnsafePath(format!(
            "refusing write targeting game executable: {}",
            path.display()
        )));
    }

    // Narrowed Singleplayer `data` segment check:
    // Allow an ancestor directory named `Data` (e.g. `D:\Data\Larp Game\data-mp\known_servers.json`)
    // ONLY when an explicit isolated `data-mp` or `americasm-data` segment appears strictly later
    // (at least 2 segments after `data`, never `data\data-mp`), and the `data` segment's parent
    // is not a LARP runtime root on disk.
    let isolated_pos = segments
        .iter()
        .rposition(|s| s == DATA_MP_SUBDIR || s == "americasm-data" || s == "americasm.app");
    for (idx, seg) in segments.iter().enumerate() {
        if seg == "data" {
            let isolated_after = isolated_pos.is_some_and(|iso| iso > idx + 1);
            if !isolated_after {
                return Err(InstallerError::UnsafePath(format!(
                    "refusing write inside Singleplayer data\\ directory: {}",
                    path.display()
                )));
            }
            // Even with a later `data-mp`, reject if this `data`'s parent is a LARP root on disk.
            if idx > 0 {
                let mut parent = PathBuf::new();
                for (p_idx, p_seg) in segments[..idx].iter().enumerate() {
                    if p_idx == 0 && p_seg.ends_with(':') {
                        parent.push(format!("{p_seg}\\"));
                    } else {
                        parent.push(p_seg);
                    }
                }
                if is_unc {
                    // `\\server\share\...`: rebuild as a UNC path, not a relative one.
                    parent = PathBuf::from(format!(r"\\{}", segments[..idx].join("\\")));
                }
                if parent.join("options.ini").is_file()
                    || parent.join("controls.ini").is_file()
                    || parent.join("bin").join("larp.exe").is_file()
                    || crate::has_separate_host_exe(&parent)
                {
                    return Err(InstallerError::UnsafePath(format!(
                        "refusing write inside Singleplayer data\\ directory: {}",
                        path.display()
                    )));
                }
            }
        }
    }

    // Reject any write inside a directory containing `game_scarlett_master.exe`, EXCEPT inside an
    // isolated multiplayer subdirectory (`data-mp\`, `AmericasM.app\`, `logs\`) directly under a
    // single-folder host layout (e.g. OceanDrive `victory.exe` beside `game_scarlett_master.exe`).
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if ancestor.join("game_scarlett_master.exe").is_file() {
            let allowed_single_folder_mp = crate::has_separate_host_exe(ancestor)
                && path.strip_prefix(ancestor).ok().is_some_and(|rel| {
                    let mut comps = rel.components();
                    let first_isolated = matches!(
                        comps.next(),
                        Some(Component::Normal(seg))
                            if seg.eq_ignore_ascii_case(DATA_MP_SUBDIR)
                                || seg.eq_ignore_ascii_case("americasm.app")
                                || seg.eq_ignore_ascii_case("logs")
                    );
                    first_isolated && comps.next().is_some()
                });
            if !allowed_single_folder_mp {
                return Err(InstallerError::UnsafePath(format!(
                    "refusing write inside read-only game directory: {}",
                    ancestor.display()
                )));
            }
        }
    }

    Ok(segments)
}

/// Resolves the deepest existing ancestor of `path` via `fs::canonicalize` so NTFS junctions
/// and symlinks pointing into Singleplayer `data\` or `<game_dir>` cannot bypass lexical checks.
/// An existing path that cannot be resolved (dangling junction / symlink) fails closed.
fn resolve_existing_junction_target(path: &Path) -> Result<Option<PathBuf>, InstallerError> {
    let mut suffix_parts: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path;
    loop {
        if std::fs::symlink_metadata(cur).is_ok() {
            let canon = std::fs::canonicalize(cur).map_err(|e| {
                InstallerError::UnsafePath(format!(
                    "cannot resolve existing path '{}' ({e}); refusing write",
                    cur.display()
                ))
            })?;
            let mut resolved = canon;
            for part in suffix_parts.into_iter().rev() {
                resolved.push(part);
            }
            return Ok(Some(resolved));
        }
        let Some(name) = cur.file_name() else {
            return Ok(None);
        };
        suffix_parts.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return Ok(None);
        };
        cur = parent;
        if cur.as_os_str().is_empty() {
            return Ok(None);
        }
    }
}

/// Ironclad Singleplayer Isolation Guard for user-chosen output paths (such as
/// `--export-crash-bundle <output_dir>`).
///
/// Permits external user directories (Desktop, Downloads, scratch) while strictly rejecting:
/// - Empty paths or parent-directory traversal (`..`)
/// - Any Singleplayer `data\` (or `data.` / `data `) directory
/// - `<game_dir>` containing `game_scarlett_master.exe` or `Leonardo\game`
/// - Protected SP config files (`options.ini`, `controls.ini`)
/// - Existing NTFS junctions / symlinks resolving into any forbidden location
pub fn guard_installer_safe_output_path(path: &Path) -> Result<(), InstallerError> {
    if path.as_os_str().is_empty() {
        return Err(InstallerError::UnsafePath(
            "empty write path rejected by SP isolation guard".to_owned(),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(InstallerError::UnsafePath(format!(
                "path traversal '..' rejected by SP isolation guard: {}",
                path.display()
            )));
        }
    }
    let _ = check_sp_isolation_segments(path)?;
    if let Some(resolved) = resolve_existing_junction_target(path)? {
        let _ = check_sp_isolation_segments(&resolved)?;
    }
    Ok(())
}

/// Ironclad Singleplayer Isolation Write Guard for the installer & Quick-Play Hub.
///
/// Rejects ANY write path that:
/// - Contains parent-directory traversal (`..`)
/// - Targets a Singleplayer `\data\` directory (e.g. `K:\Larp Game\data\...` or `\\?\...\data\...`)
/// - Targets `K:\Leonardo\game\` (or any `\leonardo\game\` path)
/// - Does NOT reside strictly inside a `data-mp` directory!
pub fn guard_installer_mp_write_path(path: &Path) -> Result<(), InstallerError> {
    if path.as_os_str().is_empty() {
        return Err(InstallerError::UnsafePath(
            "empty write path rejected by SP isolation guard".to_owned(),
        ));
    }

    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(InstallerError::UnsafePath(format!(
                "path traversal '..' rejected by SP isolation guard: {}",
                path.display()
            )));
        }
    }

    let segments = check_sp_isolation_segments(path)?;
    if let Some(resolved) = resolve_existing_junction_target(path)? {
        let _ = check_sp_isolation_segments(&resolved)?;
    }

    // Require every guarded MP write to live strictly inside an isolated MP root:
    // `data-mp\**` (including `kvp\*.json`), `AmericasM.app\**`, or `logs\**`.
    let allowed_root_pos = segments
        .iter()
        .position(|seg| seg == DATA_MP_SUBDIR || seg == "americasm.app" || seg == "logs");
    match allowed_root_pos {
        Some(idx) if idx + 1 < segments.len() => Ok(()),
        _ => Err(InstallerError::UnsafePath(format!(
            "refusing MP write outside isolated data-mp\\, AmericasM.app\\, or logs\\ directory: {}",
            path.display()
        ))),
    }
}

/// Returns the isolated `<target>\data-mp\known_servers.json` path after verifying it with
/// [`guard_installer_mp_write_path`].
pub fn known_servers_path_for_target(target_dir: &Path) -> Result<PathBuf, InstallerError> {
    let path = target_dir.join(DATA_MP_SUBDIR).join(KNOWN_SERVERS_FILENAME);
    guard_installer_mp_write_path(&path)?;
    Ok(path)
}

/// Sanitizes a Direct Connect server address entered or pasted by the user.
///
/// Features:
/// - Accepts bare `<host>`, `<host>:<port>`, `[<ipv6>]:<port>`, or full `americasm://connect/<host>[:<port>]`.
/// - Automatically fixes accidental **double-paste** inputs such as:
///   - `127.0.0.1:30120127.0.0.1:30120` -> `127.0.0.1:30120`
///   - `127.0.0.1:30120 127.0.0.1:30120` -> `127.0.0.1:30120`
///   - `play.example.com:30120,play.example.com:30120` -> `play.example.com:30120`
///   - `americasm://connect/127.0.0.1:30120americasm://connect/127.0.0.1:30120` -> `127.0.0.1:30120`
/// - Strictly rejects shell metacharacters, command-injection attempts (`&&`, `;`, `|`, `$`, `` ` ``,
///   quotes, CRLF, control chars, path traversal `..`, extra paths, query strings).
pub fn sanitize_direct_connect_addr(raw: &str) -> Result<ConnectTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("server address is empty".to_owned());
    }

    // Reject control characters (including CR/LF/NUL/tabs) immediately before deduplication.
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("server address contains forbidden control characters".to_owned());
    }

    let deduped = deduplicate_double_paste(trimmed);

    // Strip optional `americasm://connect/` prefix (case-insensitive) if user pasted a full URI.
    let authority = if deduped
        .get(.."americasm://".len())
        .is_some_and(|p| p.eq_ignore_ascii_case("americasm://"))
    {
        return parse_americasm_deep_link(&deduped);
    } else {
        deduped
    };

    // Delegate strict host/port/metacharacter validation to `parse_americasm_deep_link`.
    let synthetic_uri = format!("americasm://connect/{authority}");
    parse_americasm_deep_link(&synthetic_uri)
}

/// Detects and collapses an accidental double-paste (adjacent or space/comma-separated identical halves).
fn deduplicate_double_paste(input: &str) -> String {
    let s = input.trim();
    if s.len() >= 2 && s.len().is_multiple_of(2) {
        let half = s.len() / 2;
        if s.is_char_boundary(half) && s[..half].eq_ignore_ascii_case(&s[half..]) {
            return s[..half].to_owned();
        }
    }

    // Space-separated double-paste: `"127.0.0.1:30120 127.0.0.1:30120"`
    let ws_parts: Vec<&str> = s.split_whitespace().collect();
    if ws_parts.len() == 2 && ws_parts[0].eq_ignore_ascii_case(ws_parts[1]) {
        return ws_parts[0].to_owned();
    }

    // Comma-separated double-paste: `"127.0.0.1:30120,127.0.0.1:30120"`
    if let Some((a, b)) = s.split_once(',') {
        let a_t = a.trim();
        let b_t = b.trim();
        if !a_t.is_empty() && !b_t.contains(',') && a_t.eq_ignore_ascii_case(b_t) {
            return a_t.to_owned();
        }
    }

    s.to_owned()
}

/// Loads Favorites & Recents from `<target>\data-mp\known_servers.json` (read-only; returns empty
/// list if file does not yet exist).
pub fn load_hub_servers(known_servers_path: &Path) -> Result<Vec<HubServerEntry>, InstallerError> {
    let store = KnownServersStore::load(known_servers_path)?;
    let mut entries = Vec::new();
    for (endpoint, meta) in store.all_meta() {
        entries.push(HubServerEntry {
            saved: true,
            endpoint: endpoint.clone(),
            name: meta.name.clone(),
            favorite: meta.favorite,
            last_connected_unix: meta.last_connected_unix,
            profile: meta.profile.clone(),
            ping_ms: None,
            online: None,
            players: None,
            ..Default::default()
        });
    }
    sort_hub_entries(&mut entries);
    Ok(entries)
}

/// Persists a favorite toggle for `endpoint` into `<target>\data-mp\known_servers.json`,
/// preserving all existing TOFU Ed25519 keys and enforcing [`guard_installer_mp_write_path`].
pub fn set_hub_server_favorite(
    known_servers_path: &Path,
    endpoint: &str,
    favorite: bool,
    display_name: Option<&str>,
) -> Result<(), InstallerError> {
    guard_installer_mp_write_path(known_servers_path)?;
    let mut store = KnownServersStore::load(known_servers_path)?;
    let canonical = KnownServersStore::canonical_endpoint(endpoint);
    let mut meta = store
        .all_meta()
        .get(&canonical)
        .cloned()
        .unwrap_or_default();
    meta.favorite = favorite;
    if let Some(name) = display_name
        && !name.trim().is_empty()
    {
        meta.name = name.trim().to_owned();
    }
    store.set_meta(&canonical, meta);
    store.save(known_servers_path)?;
    Ok(())
}

/// Records a recent connection timestamp for `endpoint` into `<target>\data-mp\known_servers.json`,
/// preserving all existing TOFU Ed25519 keys and enforcing [`guard_installer_mp_write_path`].
pub fn record_hub_recent_connection(
    known_servers_path: &Path,
    endpoint: &str,
    display_name: Option<&str>,
) -> Result<(), InstallerError> {
    guard_installer_mp_write_path(known_servers_path)?;
    let mut store = KnownServersStore::load(known_servers_path)?;
    let canonical = KnownServersStore::canonical_endpoint(endpoint);
    let mut meta = store
        .all_meta()
        .get(&canonical)
        .cloned()
        .unwrap_or_default();
    meta.last_connected_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1);
    if let Some(name) = display_name
        && !name.trim().is_empty()
    {
        meta.name = name.trim().to_owned();
    } else if meta.name.is_empty() {
        meta.name = canonical.clone();
    }
    store.set_meta(&canonical, meta);
    store.save(known_servers_path)?;
    Ok(())
}

/// Filters and sorts Hub server entries by active tab (`All`/`Favorites`/`Recents`) and
/// case-insensitive search query matching server name, endpoint, or profile.
pub fn filter_hub_servers(
    entries: &[HubServerEntry],
    query: &str,
    tab: HubTab,
) -> Vec<HubServerEntry> {
    let q = query.trim().to_lowercase();
    let mut out: Vec<HubServerEntry> = entries
        .iter()
        .filter(|e| match tab {
            HubTab::All => true,
            HubTab::Internet => e.listed,
            HubTab::Lan => e.lan,
            HubTab::Favorites => e.favorite,
            HubTab::Recents => e.last_connected_unix > 0,
        })
        .filter(|e| {
            if q.is_empty() {
                return true;
            }
            e.name.to_lowercase().contains(&q)
                || crate::hub::language::search_matches_language(e.locale.as_deref(), &q)
                || e.endpoint.to_ascii_lowercase().contains(&q)
                || e.profile.to_ascii_lowercase().contains(&q)
                || e.gamemode.to_lowercase().contains(&q)
                || e.tags.iter().any(|tag| tag.to_lowercase().contains(&q))
                || e.description
                    .as_deref()
                    .is_some_and(|desc| desc.to_lowercase().contains(&q))
        })
        .cloned()
        .collect();
    if tab == HubTab::Recents {
        out.sort_by_key(|row| std::cmp::Reverse(row.last_connected_unix));
    } else {
        sort_hub_entries(&mut out);
    }
    out
}

fn sort_hub_entries(entries: &mut [HubServerEntry]) {
    entries.sort_by(|a, b| {
        b.favorite
            .cmp(&a.favorite)
            .then_with(|| b.last_connected_unix.cmp(&a.last_connected_unix))
            .then_with(|| {
                a.display_name()
                    .to_ascii_lowercase()
                    .cmp(&b.display_name().to_ascii_lowercase())
            })
            .then_with(|| Ordering::Equal)
    });
}

/// Sends a single non-blocking-bounded LMP2 `DiscoverRequest` UDP probe to `endpoint` and waits up
/// to `timeout` for a `DiscoverResponse`. Intended to be called on a background thread.
pub fn probe_server_udp(endpoint: &str, timeout: Duration) -> Option<HubPingResult> {
    let target = sanitize_direct_connect_addr(endpoint).ok()?;
    let status = ping_server_udp(&target.to_server_addr(), timeout).ok()?;
    Some(HubPingResult {
        endpoint: KnownServersStore::canonical_endpoint(endpoint),
        rtt_ms: status.rtt_ms,
        server_name: (!status.name.trim().is_empty()).then_some(status.name),
        player_count: status.players,
        max_players: status.max_players,
    })
}

/// Updates an existing [`HubServerEntry`] list in-place from a completed [`HubPingResult`].
pub fn apply_ping_result(entries: &mut [HubServerEntry], res: &HubPingResult) {
    let key = KnownServersStore::canonical_endpoint(&res.endpoint);
    for entry in entries.iter_mut() {
        if KnownServersStore::canonical_endpoint(&entry.endpoint) == key {
            entry.ping_ms = Some(res.rtt_ms);
            entry.online = Some(true);
            entry.players = Some((res.player_count, res.max_players));
            if entry.name.trim().is_empty()
                && let Some(ref name) = res.server_name
            {
                entry.name = name.clone();
            }
        }
    }
}

/// Mark a status query unanswered. This does not imply the server refuses joins.
pub fn mark_ping_offline(entries: &mut [HubServerEntry], endpoint: &str) {
    let key = KnownServersStore::canonical_endpoint(endpoint);
    for entry in entries.iter_mut() {
        if KnownServersStore::canonical_endpoint(&entry.endpoint) == key {
            entry.ping_ms = None;
            entry.online = Some(false);
            // Public servers may disable WAN discovery and still publish their population.
            if !entry.listed {
                entry.players = None;
            }
        }
    }
}

/// Helper to build a [`KnownServerMeta`] for tests or callers.
pub fn make_known_server_meta(
    name: &str,
    favorite: bool,
    last_connected_unix: u64,
) -> KnownServerMeta {
    KnownServerMeta {
        name: name.to_owned(),
        favorite,
        last_connected_unix,
        profile: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sp_write_guard_rejects_sp_data_and_leonardo_game_paths() {
        let forbidden = [
            Path::new(r"K:\Larp Game\data\known_servers.json"),
            Path::new(r"\\?\K:\Larp Game\data\known_servers.json"),
            Path::new(r"K:/Larp Game/data/settings.ini"),
            Path::new(r"D:\Data\Larp Game\data\7952987A\save"),
            Path::new(r"K:\Larp Game\data.\test"),
            Path::new(r"K:\Larp Game\options.ini "),
            Path::new(r"K:\Larp Game\data-mp\options.ini "),
            Path::new(r"K:\Larp Game\data-mp\controls.ini."),
            Path::new(r"K:\Leonardo\game\known_servers.json"),
            Path::new(r"\\?\K:\Leonardo\game\mods\test.bin"),
            Path::new(r"k:\leonardo\game\data-mp\known_servers.json"),
            Path::new(r"K:\Larp Game\data-mp\..\data\known_servers.json"),
            Path::new(r"K:\Larp Game\known_servers.json"),
            Path::new(""),
        ];
        for p in forbidden {
            assert!(
                guard_installer_mp_write_path(p).is_err(),
                "expected SP write guard to REJECT '{}'",
                p.display()
            );
        }

        let allowed = [
            Path::new(r"K:\Larp Game\data-mp\known_servers.json"),
            Path::new(r"\\?\K:\Larp Game\data-mp\known_servers.json"),
            Path::new(r"K:\Larp Game\data-mp\config\launcher.ini"),
            Path::new(r"C:\Games\LARP\data-mp\known_servers.json"),
            Path::new(r"D:\Data\Larp Game\data-mp\known_servers.json"),
        ];
        for p in allowed {
            assert!(
                guard_installer_mp_write_path(p).is_ok(),
                "expected SP write guard to ALLOW '{}'",
                p.display()
            );
        }
    }

    #[test]
    fn direct_connect_sanitization_fixes_double_paste_and_rejects_injection() {
        // Normal addresses
        assert_eq!(
            sanitize_direct_connect_addr("127.0.0.1:30120").unwrap(),
            ConnectTarget {
                host: "127.0.0.1".to_owned(),
                port: 30120,
            }
        );
        assert_eq!(
            sanitize_direct_connect_addr("play.americasm.net").unwrap(),
            ConnectTarget {
                host: "play.americasm.net".to_owned(),
                port: 30120,
            }
        );

        // Double-paste adjacent, space-separated, comma-separated, and full URI double-paste
        assert_eq!(
            sanitize_direct_connect_addr("127.0.0.1:30120127.0.0.1:30120").unwrap(),
            ConnectTarget {
                host: "127.0.0.1".to_owned(),
                port: 30120,
            }
        );
        assert_eq!(
            sanitize_direct_connect_addr("play.americasm.net:30125 play.americasm.net:30125")
                .unwrap(),
            ConnectTarget {
                host: "play.americasm.net".to_owned(),
                port: 30125,
            }
        );
        assert_eq!(
            sanitize_direct_connect_addr("10.0.0.5:30120,10.0.0.5:30120").unwrap(),
            ConnectTarget {
                host: "10.0.0.5".to_owned(),
                port: 30120,
            }
        );
        assert_eq!(
            sanitize_direct_connect_addr(
                "americasm://connect/127.0.0.1:30120americasm://connect/127.0.0.1:30120"
            )
            .unwrap(),
            ConnectTarget {
                host: "127.0.0.1".to_owned(),
                port: 30120,
            }
        );

        // Command-injection and malformed inputs MUST be rejected
        let attacks = [
            "127.0.0.1:30120 && calc.exe",
            "127.0.0.1:30120;powershell -c whoami",
            "127.0.0.1:30120|cmd",
            "127.0.0.1:30120`id`",
            "127.0.0.1:30120$(whoami)",
            "\"127.0.0.1:30120\"",
            "127.0.0.1:30120\r\ncalc.exe",
            "../evil:30120",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "",
            "   ",
        ];
        for bad in attacks {
            assert!(
                sanitize_direct_connect_addr(bad).is_err(),
                "expected command-injection / invalid address to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn hub_server_list_filtering_and_sorting() {
        let entries = vec![
            HubServerEntry {
                endpoint: "10.0.0.1:30120".to_owned(),
                name: "Vice RP Main".to_owned(),
                favorite: false,
                last_connected_unix: 100,
                profile: "rp".to_owned(),
                ping_ms: Some(25),
                online: Some(true),
                players: Some((12, 64)),
                ..Default::default()
            },
            HubServerEntry {
                endpoint: "10.0.0.2:30120".to_owned(),
                name: "Drift Arena".to_owned(),
                favorite: true,
                last_connected_unix: 50,
                profile: "freeroam".to_owned(),
                ping_ms: Some(40),
                online: Some(true),
                players: Some((8, 32)),
                ..Default::default()
            },
            HubServerEntry {
                endpoint: "10.0.0.3:30120".to_owned(),
                name: "Sandbox Dev".to_owned(),
                favorite: true,
                last_connected_unix: 0,
                profile: "dev".to_owned(),
                ping_ms: None,
                online: None,
                players: None,
                ..Default::default()
            },
        ];

        // All tab: Favorites first (sorted by recent), then non-favorites
        let all = filter_hub_servers(&entries, "", HubTab::All);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].name, "Drift Arena");
        assert_eq!(all[1].name, "Sandbox Dev");
        assert_eq!(all[2].name, "Vice RP Main");

        // Favorites tab
        let favs = filter_hub_servers(&entries, "", HubTab::Favorites);
        assert_eq!(favs.len(), 2);
        assert!(favs.iter().all(|e| e.favorite));

        // Recents tab
        let recents = filter_hub_servers(&entries, "", HubTab::Recents);
        assert_eq!(recents.len(), 2);
        assert!(recents.iter().all(|e| e.last_connected_unix > 0));

        assert_eq!(recents[0].last_connected_unix, 100, "most recent session first");

        // Text search filter (name, endpoint, profile)
        let by_name = filter_hub_servers(&entries, "vice", HubTab::All);
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].endpoint, "10.0.0.1:30120");

        let by_ip = filter_hub_servers(&entries, "10.0.0.3", HubTab::All);
        assert_eq!(by_ip.len(), 1);
        assert_eq!(by_ip[0].name, "Sandbox Dev");

        let by_profile = filter_hub_servers(&entries, "FREEROAM", HubTab::All);
        assert_eq!(by_profile.len(), 1);
        assert_eq!(by_profile[0].name, "Drift Arena");
    }

    #[test]
    fn hub_timeout_drops_previous_online_player_count() {
        let mut rows = vec![HubServerEntry {
            endpoint: "127.0.0.1:30120".to_owned(),
            name: "Local".to_owned(),
            favorite: true,
            last_connected_unix: 88,
            profile: "high".to_owned(),
            ping_ms: Some(11),
            online: Some(true),
            players: Some((7, 64)),
            ..Default::default()
        }];
        mark_ping_offline(&mut rows, "127.0.0.1:30120");
        assert_eq!(rows[0].players, None);
        assert!(rows[0].favorite);
        assert_eq!(rows[0].last_connected_unix, 88);
    }

    #[test]
    fn hub_known_servers_persistence_preserves_tofu_and_respects_sp_guard() {
        let tmp = std::env::temp_dir().join(format!(
            "americasm_hub_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mp_dir = tmp.join(DATA_MP_SUBDIR);
        std::fs::create_dir_all(&mp_dir).unwrap();
        let known_path = mp_dir.join(KNOWN_SERVERS_FILENAME);

        // Seed a TOFU Ed25519 key first
        let mut store = KnownServersStore::new();
        let fake_pk = [0x42u8; 32];
        store
            .verify_or_trust("127.0.0.1:30120", &fake_pk)
            .expect("pin key");
        store.save(&known_path).unwrap();

        // Mark favorite and record recent via Hub helpers
        set_hub_server_favorite(&known_path, "127.0.0.1:30120", true, Some("Local Dev")).unwrap();
        record_hub_recent_connection(&known_path, "127.0.0.1:30120", None).unwrap();

        // Verify TOFU key was preserved and Hub entries load cleanly
        let reloaded_store = KnownServersStore::load(&known_path).unwrap();
        assert_eq!(reloaded_store.get("127.0.0.1:30120"), Some(&fake_pk));

        let loaded = load_hub_servers(&known_path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "Local Dev");
        assert!(loaded[0].favorite);
        assert!(loaded[0].last_connected_unix > 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn issue60_single_folder_host_allows_data_mp_writes_while_blocking_sp_and_plain_game() {
        let tmp = std::env::temp_dir().join(format!(
            "americasm_hub_issue60_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp);

        let ocean = tmp.join("OceanDrive");
        std::fs::create_dir_all(ocean.join("data")).unwrap();
        std::fs::write(ocean.join("game_scarlett_master.exe"), b"MZ").unwrap();
        std::fs::write(ocean.join("victory.exe"), b"MZ").unwrap();

        // Isolated MP paths under a single-folder host root are allowed.
        assert!(
            guard_installer_mp_write_path(&ocean.join("data-mp").join("known_servers.json"))
                .is_ok()
        );
        assert!(
            guard_installer_mp_write_path(&ocean.join("logs").join("americasm-play.log")).is_ok()
        );
        assert!(known_servers_path_for_target(&ocean).is_ok());

        // SP data\, nested data\...\data-mp\, and non-MP outputs inside the game folder stay hard-blocked.
        assert!(guard_installer_mp_write_path(&ocean.join("data").join("save.dat")).is_err());
        assert!(
            guard_installer_mp_write_path(
                &ocean
                    .join("data")
                    .join("sub")
                    .join("data-mp")
                    .join("known_servers.json")
            )
            .is_err()
        );
        assert!(guard_installer_safe_output_path(&ocean.join("crash-bundle.zip")).is_err());

        // Plain game dir (no host) and Leonardo\game (even with host) remain hard-blocked.
        let plain_game = tmp.join("PlainGame");
        std::fs::create_dir_all(&plain_game).unwrap();
        std::fs::write(plain_game.join("game_scarlett_master.exe"), b"MZ").unwrap();
        assert!(
            guard_installer_mp_write_path(&plain_game.join("data-mp").join("known_servers.json"))
                .is_err()
        );

        let leonardo = tmp.join("Leonardo").join("game");
        std::fs::create_dir_all(&leonardo).unwrap();
        std::fs::write(leonardo.join("game_scarlett_master.exe"), b"MZ").unwrap();
        std::fs::write(leonardo.join("victory.exe"), b"MZ").unwrap();
        assert!(
            guard_installer_mp_write_path(&leonardo.join("data-mp").join("known_servers.json"))
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
