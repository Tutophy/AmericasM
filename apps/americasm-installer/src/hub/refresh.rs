//! Network work for one Quick Play refresh. The window owns the only receiver.
//! A closed window drops the receiver, so late results cannot target a recycled HWND.
use super::catalog::{
    canonical_endpoint_key, find_selected_index, mark_internet_stale, mark_lan_stale,
    merge_internet_discovery, merge_lan_discovery,
};
use super::trust::{
    MasterlistServerTrust, parse_masterlist_locale_json, parse_masterlist_trust_json,
};
use super::{
    HubPingResult, HubServerEntry, apply_ping_result, mark_ping_offline, probe_server_udp,
};
use americasm_browser::{
    CTA_LAN_PING_PORT, LanDiscoveryEntry, LanScanner, fetch_masterlist_servers,
};
use americasm_proto::{
    DEFAULT_PUBLIC_MASTERLIST_URL, ServerListing,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Returns a strictly increasing refresh generation identifier.
pub fn next_generation() -> u64 {
    NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)
}

/// Which discovery source(s) an [`Update::Discovered`] event replaces.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum DiscoveryScope {
    #[default]
    Both,
    Lan,
    Internet,
}

pub enum Update {
    Discovered {
        generation: u64,
        scope: DiscoveryScope,
        listings: Vec<ServerListing>,
        local: Vec<LanDiscoveryEntry>,
        directory_failed: bool,
        lan_failed: bool,
    },
    Trust(HashMap<String, MasterlistServerTrust>),
    /// Each listed server's language by canonical endpoint; a listed server missing here is
    /// international.
    Locales(HashMap<String, String>),
    Status(Vec<Result<HubPingResult, String>>),
    Finished,
}

impl Update {
    pub fn generation(&self) -> Option<u64> {
        match self {
            Self::Discovered { generation, .. } => Some(*generation),
            Self::Trust(_) | Self::Locales(_) | Self::Status(_) | Self::Finished => None,
        }
    }

    pub fn apply(self, entries: &mut Vec<HubServerEntry>) {
        match self {
            Self::Discovered {
                scope,
                listings,
                local,
                directory_failed,
                lan_failed,
                ..
            } => match scope {
                DiscoveryScope::Both => {
                    if directory_failed {
                        if !listings.is_empty() {
                            merge_internet_discovery(entries, listings);
                        }
                        mark_internet_stale(entries);
                    } else {
                        merge_internet_discovery(entries, listings);
                    }
                    if lan_failed {
                        if !local.is_empty() {
                            merge_lan_discovery(entries, local);
                        }
                        mark_lan_stale(entries);
                    } else {
                        merge_lan_discovery(entries, local);
                    }
                }
                DiscoveryScope::Lan => {
                    if lan_failed {
                        if !local.is_empty() {
                            merge_lan_discovery(entries, local);
                        }
                        mark_lan_stale(entries);
                    } else {
                        merge_lan_discovery(entries, local);
                    }
                }
                DiscoveryScope::Internet => {
                    if directory_failed {
                        if !listings.is_empty() {
                            merge_internet_discovery(entries, listings);
                        }
                        mark_internet_stale(entries);
                    } else {
                        merge_internet_discovery(entries, listings);
                    }
                }
            },
            Self::Trust(trust_map) => {
                for entry in entries.iter_mut() {
                    let key = canonical_endpoint_key(&entry.endpoint);
                    if let Some(&trust) = trust_map.get(&key) {
                        entry.apply_masterlist_trust(trust);
                    }
                }
            }
            Self::Locales(locales) => {
                for entry in entries.iter_mut().filter(|e| e.listed) {
                    entry.locale = locales
                        .get(&canonical_endpoint_key(&entry.endpoint))
                        .cloned();
                }
            }
            Self::Status(batch) => {
                for result in batch {
                    match result {
                        Ok(status) => apply_ping_result(entries, &status),
                        Err(endpoint) => mark_ping_offline(entries, &endpoint),
                    }
                }
            }
            Self::Finished => {}
        }
    }
}

/// Tracks the active refresh generation and canonical selected endpoint across incremental updates.
#[derive(Clone, Debug, Default)]
pub struct RefreshTracker {
    current_generation: u64,
    selected_endpoint: Option<String>,
}

impl RefreshTracker {
    pub fn new(generation: u64) -> Self {
        Self {
            current_generation: generation,
            selected_endpoint: None,
        }
    }

    pub fn begin_refresh(&mut self, generation: u64) {
        if generation > self.current_generation {
            self.current_generation = generation;
        }
    }

    pub fn current_generation(&self) -> u64 {
        self.current_generation
    }

    pub fn set_selected(&mut self, endpoint: Option<&str>) {
        self.selected_endpoint = endpoint.map(canonical_endpoint_key);
    }

    pub fn selected_endpoint(&self) -> Option<&str> {
        self.selected_endpoint.as_deref()
    }

    pub fn selected_index(&self, rows: &[HubServerEntry]) -> Option<usize> {
        find_selected_index(rows, self.selected_endpoint.as_deref())
    }

    /// Applies `update` unless it belongs to an older refresh generation. Returns `true` if applied.
    pub fn apply(&mut self, entries: &mut Vec<HubServerEntry>, update: Update) -> bool {
        if let Update::Discovered { generation, .. } = &update {
            if *generation < self.current_generation {
                return false;
            }
            self.current_generation = *generation;
        }
        update.apply(entries);
        true
    }
}

/// The masterlist base URL: `AMERICASM_MASTERLIST_URL`, else the public directory.
pub fn masterlist_url() -> String {
    std::env::var("AMERICASM_MASTERLIST_URL")
        .or_else(|_| std::env::var("CTA_MASTERLIST_URL"))
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PUBLIC_MASTERLIST_URL.to_owned())
}

fn scan(target: SocketAddr) -> Result<Vec<LanDiscoveryEntry>, americasm_browser::BrowserError> {
    let mut scanner = LanScanner::new();
    scanner.start_scan(target)?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(350) {
        scanner.poll();
        thread::sleep(Duration::from_millis(20));
    }
    scanner.poll();
    Ok(scanner.entries())
}

fn should_probe(row: &HubServerEntry) -> bool {
    if row.lan {
        return false;
    }
    // A user-saved destination is an explicit choice. Directory rows alone must not
    // cause local network probes or resolve arbitrary hostnames in the background.
    if row.saved || row.last_connected_unix != 0 {
        return true;
    }
    let Ok(addr) = row.endpoint.parse::<SocketAddr>() else {
        return false;
    };
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => {
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_documentation()
                || matches!(
                    ip.octets(),
                    [0 | 224..=255, ..] | [100, 64..=127, ..] | [198, 18..=19, ..]
                ))
        }
        IpAddr::V6(ip) => {
            (ip.segments()[0] & 0xe000) == 0x2000
                && !matches!(
                    ip.segments(),
                    [0x2001, 0x0db8, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

/// Maximum UDP status probes issued per refresh round.
pub const MAX_PROBES_PER_REFRESH: usize = 32;

/// Selects up to `limit` probeable rows per refresh round:
/// 1. Visible rows (in viewport order)
/// 2. Favorite and recently-connected/saved rows
/// 3. Remaining rows rotated by `rotation_round` so late-page entries are never starved.
pub fn select_probe_targets<'a>(
    candidates: &'a [HubServerEntry],
    visible_endpoints: &[String],
    rotation_round: u64,
    limit: usize,
) -> Vec<&'a HubServerEntry> {
    if limit == 0 || candidates.is_empty() {
        return Vec::new();
    }
    let mut selected = Vec::with_capacity(limit.min(candidates.len()));
    let mut seen = std::collections::HashSet::<String>::new();

    // Index probeable rows by canonical endpoint for O(1) visible-row lookup.
    let mut by_key = std::collections::HashMap::<String, &'a HubServerEntry>::new();
    for row in candidates {
        if should_probe(row) {
            by_key
                .entry(canonical_endpoint_key(&row.endpoint))
                .or_insert(row);
        }
    }

    // Tier 1: Visible rows (current viewport / filtered page).
    for raw in visible_endpoints {
        if selected.len() >= limit {
            return selected;
        }
        let key = canonical_endpoint_key(raw);
        if let Some(&row) = by_key.get(&key)
            && seen.insert(key)
        {
            selected.push(row);
        }
    }

    // Tier 2: Favorites first, then recents/saved.
    for row in candidates.iter().filter(|r| r.favorite && should_probe(r)) {
        if selected.len() >= limit {
            return selected;
        }
        let key = canonical_endpoint_key(&row.endpoint);
        if seen.insert(key) {
            selected.push(row);
        }
    }
    for row in candidates
        .iter()
        .filter(|r| !r.favorite && (r.last_connected_unix > 0 || r.saved) && should_probe(r))
    {
        if selected.len() >= limit {
            return selected;
        }
        let key = canonical_endpoint_key(&row.endpoint);
        if seen.insert(key) {
            selected.push(row);
        }
    }

    // Tier 3: Rotate remaining probeable directory rows across refresh rounds.
    let remaining_budget = limit.saturating_sub(selected.len());
    if remaining_budget == 0 {
        return selected;
    }
    let mut rest = Vec::new();
    let mut rest_seen = std::collections::HashSet::<String>::new();
    for row in candidates {
        if !should_probe(row) {
            continue;
        }
        let key = canonical_endpoint_key(&row.endpoint);
        if !seen.contains(&key) && rest_seen.insert(key) {
            rest.push(row);
        }
    }
    if !rest.is_empty() {
        let step = remaining_budget.max(1);
        let offset = ((rotation_round as usize).saturating_mul(step)) % rest.len();
        let take = remaining_budget.min(rest.len());
        for row in rest.iter().cycle().skip(offset).take(take) {
            selected.push(*row);
        }
    }
    selected
}

/// What the directory gave: the listings, then trust and languages by canonical endpoint.
pub type DirectoryFetch = (
    Vec<ServerListing>,
    HashMap<String, MasterlistServerTrust>,
    HashMap<String, String>,
);

enum SourceDone {
    Lan(Option<Vec<LanDiscoveryEntry>>),
    Internet(Option<DirectoryFetch>),
}

/// Fetches the masterlist `/v1/servers` directory AND parses optional 3.0 `AmericasM-Ops` trust
/// metadata (`verified_identity`, `signed_resources`, `anomaly_score`, `delta_manifest_bytes`),
/// staying 100% compatible with legacy 2.0 masterlists.
pub fn fetch_masterlist_servers_and_trust(
    base_url: &str,
    timeout: Duration,
) -> Option<DirectoryFetch> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if let Some(after_scheme) = trimmed.strip_prefix("https://") {
        let authority = after_scheme.split('/').next().unwrap_or("");
        let host = authority.split(':').next().unwrap_or("");
        if !host.is_empty() {
            let candidates = if after_scheme.contains('/') {
                vec![format!("{trimmed}/v1/servers")]
            } else {
                vec![
                    format!("{trimmed}/v1/servers"),
                    format!("{trimmed}/api/v1/servers"),
                ]
            };
            for candidate_url in candidates {
                if let Ok(bytes) = crate::winhttp::https_get_bytes(
                    &candidate_url,
                    &[host],
                    "application/json",
                    2 * 1024 * 1024,
                    timeout,
                ) && let Ok(body) = std::str::from_utf8(&bytes)
                    && let Ok(listings) = super::catalog::directory_listings(body)
                {
                    let trust = parse_masterlist_trust_json(body);
                    let locales = parse_masterlist_locale_json(body);
                    return Some((listings, trust, locales));
                }
            }
        }
    }
    fetch_masterlist_servers(base_url, timeout)
        .ok()
        .map(|listings| (listings, HashMap::new(), HashMap::new()))
}

pub fn start(
    entries: Vec<HubServerEntry>,
    notify: impl Fn() + Send + Sync + 'static,
) -> std::io::Result<Receiver<Update>> {
    start_with_visible(entries, Vec::new(), notify)
}

/// Starts a refresh round prioritizing `visible_endpoints` (followed by favorites and rotated rest).
pub fn start_with_visible(
    entries: Vec<HubServerEntry>,
    visible_endpoints: Vec<String>,
    notify: impl Fn() + Send + Sync + 'static,
) -> std::io::Result<Receiver<Update>> {
    let url = masterlist_url();
    let generation = next_generation();
    start_with_sources_and_trust(
        entries,
        visible_endpoints,
        generation,
        move || fetch_masterlist_servers_and_trust(&url, Duration::from_secs(3)),
        move || {
            let target = SocketAddr::from(([255; 4], CTA_LAN_PING_PORT));
            scan(target).ok()
        },
        |endpoint| probe_server_udp(endpoint, Duration::from_millis(550)),
        notify,
    )
}

#[cfg(test)]
pub(crate) fn start_with_sources(
    entries: Vec<HubServerEntry>,
    generation: u64,
    fetch_directory: impl FnOnce() -> Option<Vec<ServerListing>> + Send + 'static,
    scan_lan: impl FnOnce() -> Option<Vec<LanDiscoveryEntry>> + Send + 'static,
    probe_udp: impl Fn(&str) -> Option<HubPingResult> + Send + Sync + 'static,
    notify: impl Fn() + Send + Sync + 'static,
) -> std::io::Result<Receiver<Update>> {
    start_with_sources_and_visible(
        entries,
        Vec::new(),
        generation,
        fetch_directory,
        scan_lan,
        probe_udp,
        notify,
    )
}

#[allow(dead_code)]
pub(crate) fn start_with_sources_and_visible(
    entries: Vec<HubServerEntry>,
    visible_endpoints: Vec<String>,
    generation: u64,
    fetch_directory: impl FnOnce() -> Option<Vec<ServerListing>> + Send + 'static,
    scan_lan: impl FnOnce() -> Option<Vec<LanDiscoveryEntry>> + Send + 'static,
    probe_udp: impl Fn(&str) -> Option<HubPingResult> + Send + Sync + 'static,
    notify: impl Fn() + Send + Sync + 'static,
) -> std::io::Result<Receiver<Update>> {
    start_with_sources_and_trust(
        entries,
        visible_endpoints,
        generation,
        move || fetch_directory().map(|v| (v, HashMap::new(), HashMap::new())),
        scan_lan,
        probe_udp,
        notify,
    )
}

pub(crate) fn start_with_sources_and_trust(
    entries: Vec<HubServerEntry>,
    visible_endpoints: Vec<String>,
    generation: u64,
    fetch_directory: impl FnOnce() -> Option<DirectoryFetch>
        + Send
        + 'static,
    scan_lan: impl FnOnce() -> Option<Vec<LanDiscoveryEntry>> + Send + 'static,
    probe_udp: impl Fn(&str) -> Option<HubPingResult> + Send + Sync + 'static,
    notify: impl Fn() + Send + Sync + 'static,
) -> std::io::Result<Receiver<Update>> {
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("quick-play".into())
        .spawn(move || {
            let deliver = |event| {
                if tx.send(event).is_err() {
                    return false;
                }
                notify();
                true
            };
            let (done_tx, done_rx) = mpsc::channel::<SourceDone>();

            let lan_tx = done_tx.clone();
            let lan_spawned = thread::Builder::new()
                .name("quick-play-lan".into())
                .spawn(move || {
                    let _ = lan_tx.send(SourceDone::Lan(scan_lan()));
                })
                .is_ok();
            if !lan_spawned {
                let _ = done_tx.send(SourceDone::Lan(None));
            }

            let inet_tx = done_tx.clone();
            let inet_spawned = thread::Builder::new()
                .name("quick-play-internet".into())
                .spawn(move || {
                    let _ = inet_tx.send(SourceDone::Internet(fetch_directory()));
                })
                .is_ok();
            if !inet_spawned {
                let _ = done_tx.send(SourceDone::Internet(None));
            }
            drop(done_tx);

            let mut candidates = entries;
            let mut directory_failed = false;
            let mut lan_failed = false;
            let mut completed = 0u8;

            while completed < 2 {
                let Ok(done) = done_rx.recv() else {
                    break;
                };
                completed += 1;
                match done {
                    SourceDone::Lan(local_opt) => {
                        lan_failed = local_opt.is_none();
                        let local = local_opt.unwrap_or_default();
                        if lan_failed {
                            mark_lan_stale(&mut candidates);
                        } else {
                            merge_lan_discovery(&mut candidates, local.clone());
                        }
                        if !deliver(Update::Discovered {
                            generation,
                            scope: DiscoveryScope::Lan,
                            listings: Vec::new(),
                            local,
                            directory_failed,
                            lan_failed,
                        }) {
                            return;
                        }
                    }
                    SourceDone::Internet(listing_opt) => {
                        directory_failed = listing_opt.is_none();
                        let (raw_listings, trust_map, locales) = listing_opt.unwrap_or_default();
                        let listings = raw_listings
                            .into_iter()
                            .take(super::catalog::MAX_LISTED)
                            .collect::<Vec<_>>();
                        if directory_failed {
                            mark_internet_stale(&mut candidates);
                        } else {
                            merge_internet_discovery(&mut candidates, listings.clone());
                        }
                        if !deliver(Update::Discovered {
                            generation,
                            scope: DiscoveryScope::Internet,
                            listings,
                            local: Vec::new(),
                            directory_failed,
                            lan_failed,
                        }) {
                            return;
                        }
                        if !trust_map.is_empty() && !deliver(Update::Trust(trust_map)) {
                            return;
                        }
                        if !directory_failed && !deliver(Update::Locales(locales)) {
                            return;
                        }
                    }
                }
            }

            // Keep the existing 32-probe limit. Prioritize visible rows, then favorites/recents,
            // and rotate the remaining directory entries across refresh generations.
            let targets = select_probe_targets(
                &candidates,
                &visible_endpoints,
                generation,
                MAX_PROBES_PER_REFRESH,
            );
            let probe_ref = &probe_udp;
            thread::scope(|scope| {
                for group in targets.chunks(8) {
                    scope.spawn(move || {
                        let mut batch = Vec::new();
                        for entry in group {
                            let result =
                                probe_ref(&entry.endpoint).ok_or_else(|| entry.endpoint.clone());
                            batch.push(result);
                            if batch.len() == 2
                                && !deliver(Update::Status(std::mem::take(&mut batch)))
                            {
                                return;
                            }
                        }
                        if !batch.is_empty() {
                            deliver(Update::Status(batch));
                        }
                    });
                }
            });
            deliver(Update::Finished);
        })?;
    Ok(rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locales_set_each_listed_server_and_clear_the_rest() {
        let row = |ep: &str, listed: bool, locale: Option<&str>| HubServerEntry {
            endpoint: ep.to_owned(),
            listed,
            locale: locale.map(str::to_owned),
            ..Default::default()
        };
        let mut entries = vec![
            row("203.0.113.5:30120", true, None),
            row("203.0.113.6:30120", true, Some("de-DE")),
            row("192.168.1.9:30120", false, None),
        ];
        let mut locales = HashMap::new();
        locales.insert(canonical_endpoint_key("203.0.113.5:30120"), "pt-BR".to_owned());
        locales.insert(canonical_endpoint_key("192.168.1.9:30120"), "pl-PL".to_owned());
        Update::Locales(locales).apply(&mut entries);
        assert_eq!(entries[0].locale.as_deref(), Some("pt-BR"));
        assert_eq!(entries[1].locale, None, "a server that dropped its locale is international");
        assert_eq!(entries[2].locale, None, "only the internet list carries a language");
    }

    #[test]
    fn hub_refresh_does_not_send_directory_probes_to_local_addresses() {
        for endpoint in [
            "0.0.0.0:30120",
            "127.0.0.1:30120",
            "10.1.1.1:30120",
            "192.168.3.1:30120",
            "[::1]:30120",
            "[::ffff:127.0.0.1]:30120",
            "[fe80::1]:30120",
            "[fc00::1]:30120",
            "local.test:30120",
            "255.255.255.255:30120",
        ] {
            let row = HubServerEntry {
                endpoint: endpoint.into(),
                listed: true,
                ..Default::default()
            };
            assert!(!should_probe(&row), "{endpoint}");
        }
        let mut row = HubServerEntry {
            endpoint: "localhost:30120".into(),
            saved: true,
            ..Default::default()
        };
        assert!(should_probe(&row));
        row.lan = true;
        assert!(!should_probe(&row));
    }

    #[test]
    fn hub_refresh_applies_late_status_only_to_the_matching_row() {
        let mut entries = vec![HubServerEntry {
            endpoint: "127.0.0.1:30120".into(),
            favorite: true,
            last_connected_unix: 12,
            ..Default::default()
        }];
        let status = HubPingResult {
            endpoint: "127.0.0.1:30121".into(),
            rtt_ms: 24,
            server_name: Some("Different".into()),
            player_count: 4,
            max_players: 32,
        };
        apply_ping_result(&mut entries, &status);
        assert!(entries[0].players.is_none());
        assert_eq!(entries[0].last_connected_unix, 12);
        assert!(entries[0].favorite);
    }

    #[test]
    fn f09_lan_discovery_is_not_blocked_by_or_wiped_by_internet_update() {
        use americasm_proto::ServerProfile;
        use std::sync::mpsc;

        let lan_row = LanDiscoveryEntry {
            addr: "192.168.1.44:30120".parse().unwrap(),
            profile: ServerProfile::High,
            players: 3,
            max_players: 32,
            name: "Living Room LAN".into(),
            rtt_ms: 2,
        };
        let inet_row = ServerListing {
            name: "AAA Internet".into(),
            endpoint: "play.example:30120".into(),
            profile: ServerProfile::High,
            players: 18,
            max_players: 64,
            tags: vec!["freeroam".into()],
            server_id: "inet-1".into(),
            last_seen_unix: 100,
            ..ServerListing::default()
        };

        // Pause Internet directory behind a barrier while LAN responds immediately.
        let (unblock_tx, unblock_rx) = mpsc::channel::<()>();
        let lan_clone = lan_row.clone();
        let inet_clone = inet_row.clone();
        let gen_id = 42;
        let rx = start_with_sources(
            Vec::new(),
            gen_id,
            move || {
                let _ = unblock_rx.recv();
                Some(vec![inet_clone])
            },
            move || Some(vec![lan_clone]),
            |_| None,
            || {},
        )
        .unwrap();

        let mut entries = Vec::new();
        let mut tracker = RefreshTracker::new(gen_id);

        // LAN MUST arrive promptly even while Internet is still paused.
        let first = rx
            .recv_timeout(Duration::from_millis(500))
            .expect("LAN update blocked waiting for paused Internet directory");
        assert_eq!(first.generation(), Some(gen_id));
        assert!(matches!(
            first,
            Update::Discovered {
                scope: DiscoveryScope::Lan,
                ..
            }
        ));
        assert!(tracker.apply(&mut entries, first));
        assert_eq!(entries.len(), 1);
        assert!(entries[0].lan);

        // Select the LAN row using non-canonical form (missing default port).
        tracker.set_selected(Some("192.168.1.44"));
        assert_eq!(tracker.selected_index(&entries), Some(0));

        // Unblock Internet directory returning a row that sorts BEFORE the LAN row.
        unblock_tx.send(()).unwrap();
        let second = rx
            .recv_timeout(Duration::from_millis(500))
            .expect("Internet update did not arrive after unblocking");
        assert_eq!(second.generation(), Some(gen_id));
        assert!(matches!(
            second,
            Update::Discovered {
                scope: DiscoveryScope::Internet,
                ..
            }
        ));
        assert!(tracker.apply(&mut entries, second));

        // Both sources coexist and canonical selection follows the reordered LAN row.
        assert!(
            entries
                .iter()
                .any(|e| e.endpoint == "192.168.1.44:30120" && e.lan),
            "LAN row was wiped when Internet discovery arrived: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|e| e.endpoint == "play.example:30120" && e.listed),
            "Internet row missing after discovery: {entries:?}"
        );
        let sel_idx = tracker
            .selected_index(&entries)
            .expect("selection lost after Internet reorder");
        assert_eq!(entries[sel_idx].endpoint, "192.168.1.44:30120");
        assert!(crate::hub::catalog::confirms_selection(
            &entries,
            sel_idx,
            Some("192.168.1.44"),
        ));

        // Drain Finished.
        let mut saw_finished = false;
        while let Ok(ev) = rx.recv_timeout(Duration::from_millis(500)) {
            if matches!(ev, Update::Finished) {
                saw_finished = true;
                break;
            }
            tracker.apply(&mut entries, ev);
        }
        assert!(saw_finished);

        // A stale update from an older refresh generation must be ignored.
        let applied = tracker.apply(
            &mut entries,
            Update::Discovered {
                generation: gen_id - 1,
                scope: DiscoveryScope::Internet,
                listings: vec![],
                local: vec![],
                directory_failed: false,
                lan_failed: false,
            },
        );
        assert!(!applied, "stale refresh generation must be rejected");
        assert!(
            entries
                .iter()
                .any(|e| e.endpoint == "play.example:30120" && e.listed),
            "stale generation wiped current Internet rows"
        );
    }

    #[test]
    fn f10_directory_error_retains_last_good_rows_without_stale_occupancy_while_empty_replaces() {
        use americasm_proto::ServerProfile;

        let mut entries = Vec::new();
        let inet_row = ServerListing {
            name: "Harbor RP".into(),
            endpoint: "play.example:30120".into(),
            profile: ServerProfile::High,
            players: 42,
            max_players: 64,
            tags: vec!["rp".into()],
            server_id: "srv-1".into(),
            last_seen_unix: 100,
            ..ServerListing::default()
        };
        let lan_row = LanDiscoveryEntry {
            addr: "192.168.1.50:30120".parse().unwrap(),
            profile: ServerProfile::High,
            players: 3,
            max_players: 32,
            name: "Local Studio".into(),
            rtt_ms: 4,
        };

        // 1. Healthy refresh seeds Internet + LAN rows.
        Update::Discovered {
            generation: 1,
            scope: DiscoveryScope::Both,
            listings: vec![inet_row],
            local: vec![lan_row],
            directory_failed: false,
            lan_failed: false,
        }
        .apply(&mut entries);
        assert_eq!(entries.len(), 2);

        // 2. Internet outage (directory_failed = true) must retain last-good Internet row
        //    WITHOUT presenting stale player occupancy as current live occupancy.
        Update::Discovered {
            generation: 2,
            scope: DiscoveryScope::Internet,
            listings: vec![],
            local: vec![],
            directory_failed: true,
            lan_failed: false,
        }
        .apply(&mut entries);

        let inet = entries
            .iter()
            .find(|e| e.endpoint == "play.example:30120")
            .expect("directory outage dropped last-good Internet row");
        assert!(inet.listed);
        assert_eq!(
            inet.players, None,
            "stale Internet row must not present stale occupancy as current"
        );
        let lan = entries
            .iter()
            .find(|e| e.endpoint == "192.168.1.50:30120")
            .expect("LAN row should remain untouched");
        assert_eq!(lan.players, Some((3, 32)));

        // 3. A successful empty directory (directory_failed = false, listings = []) MUST replace old list.
        Update::Discovered {
            generation: 3,
            scope: DiscoveryScope::Internet,
            listings: vec![],
            local: vec![],
            directory_failed: false,
            lan_failed: false,
        }
        .apply(&mut entries);
        assert!(
            !entries.iter().any(|e| e.endpoint == "play.example:30120"),
            "successful empty directory must replace old Internet rows"
        );
        assert!(entries.iter().any(|e| e.endpoint == "192.168.1.50:30120"));
    }

    #[test]
    fn f11_rotates_probes_across_512_entries_and_never_starves_late_pages() {
        use americasm_proto::ServerProfile;
        use std::collections::HashSet;
        use std::sync::{Arc, Mutex};

        // 512 public-IP directory entries (203.0.113.10:30120..30631).
        let make_listings = || -> Vec<ServerListing> {
            (0..512u16)
                .map(|i| ServerListing {
                    server_id: format!("srv-{i:03}"),
                    name: format!("Server {i:03}"),
                    endpoint: format!("198.52.100.{}:{}", (i % 200) + 1, 30120 + (i / 200)),
                    profile: ServerProfile::High,
                    players: i % 64,
                    max_players: 64,
                    tags: vec!["freeroam".into()],
                    last_seen_unix: 100,
                    ..ServerListing::default()
                })
                .collect()
        };

        let probed_round_1 = Arc::new(Mutex::new(Vec::<String>::new()));
        let probed_round_2 = Arc::new(Mutex::new(Vec::<String>::new()));

        let p1 = Arc::clone(&probed_round_1);
        let listings1 = make_listings();
        let rx1 = start_with_sources(
            Vec::new(),
            100,
            move || Some(listings1),
            || Some(Vec::new()),
            move |ep| {
                p1.lock().unwrap().push(ep.to_owned());
                None
            },
            || {},
        )
        .unwrap();
        while let Ok(ev) = rx1.recv_timeout(Duration::from_secs(2)) {
            if matches!(ev, Update::Finished) {
                break;
            }
        }

        let p2 = Arc::clone(&probed_round_2);
        let listings2 = make_listings();
        let rx2 = start_with_sources(
            Vec::new(),
            101,
            move || Some(listings2),
            || Some(Vec::new()),
            move |ep| {
                p2.lock().unwrap().push(ep.to_owned());
                None
            },
            || {},
        )
        .unwrap();
        while let Ok(ev) = rx2.recv_timeout(Duration::from_secs(2)) {
            if matches!(ev, Update::Finished) {
                break;
            }
        }

        let s1: HashSet<String> = probed_round_1.lock().unwrap().iter().cloned().collect();
        let s2: HashSet<String> = probed_round_2.lock().unwrap().iter().cloned().collect();
        assert_eq!(s1.len(), 32);
        assert_eq!(s2.len(), 32);
        assert!(
            s1.is_disjoint(&s2),
            "subsequent refresh repeated the exact same prefix instead of rotating across 512 entries"
        );
    }

    #[test]
    fn f11_prioritizes_visible_and_favorite_rows_before_rotating_remaining_512_entries() {
        let mut candidates: Vec<HubServerEntry> = (0..512u16)
            .map(|i| HubServerEntry {
                endpoint: format!("198.52.100.{}:{}", (i % 200) + 1, 30120 + (i / 200)),
                name: format!("Server {i:03}"),
                listed: true,
                favorite: i == 505,
                ..Default::default()
            })
            .collect();
        // Add a LAN-discovered entry that must never be UDP-probed again.
        candidates.push(HubServerEntry {
            endpoint: "198.52.100.250:30120".into(),
            name: "LAN Duplicate".into(),
            listed: true,
            lan: true,
            favorite: true,
            ..Default::default()
        });

        let visible = vec![
            candidates[410].endpoint.clone(),
            candidates[411].endpoint.clone(),
            "198.52.100.250:30120".into(), // LAN row: must still be skipped
        ];
        let plan = select_probe_targets(&candidates, &visible, 3, MAX_PROBES_PER_REFRESH);
        assert_eq!(plan.len(), MAX_PROBES_PER_REFRESH);
        // Visible non-LAN rows come first, followed by favorite row #505.
        assert_eq!(plan[0].endpoint, candidates[410].endpoint);
        assert_eq!(plan[1].endpoint, candidates[411].endpoint);
        assert_eq!(plan[2].endpoint, candidates[505].endpoint);
        assert!(
            plan.iter().all(|r| !r.lan),
            "LAN rows must not be re-probed"
        );
    }
}
