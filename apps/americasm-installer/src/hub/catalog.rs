//! Combine one discovery round with Quick Play's local metadata, never with trust keys.
use super::{HubServerEntry, sanitize_direct_connect_addr, sort_hub_entries};
use americasm_browser::{LanDiscoveryEntry, validate_direct_connect};
use americasm_proto::{KnownServersStore, MAX_ALLOWED_PLAYERS, ServerListing, ServerMetadata};
use std::collections::BTreeMap;

pub(super) const MAX_LISTED: usize = 512;

/// Canonical lowercase endpoint key (`host:port` with default `:30120` when omitted).
pub fn canonical_endpoint_key(raw: &str) -> String {
    validate_direct_connect(raw)
        .map(|target| target.endpoint.to_ascii_lowercase())
        .unwrap_or_else(|_| KnownServersStore::canonical_endpoint(raw))
}

fn gamemode(tags: &[String]) -> String {
    for tag in tags {
        if let Some((key, mode)) = tag.split_once(':')
            && (key.eq_ignore_ascii_case("gamemode") || key.eq_ignore_ascii_case("mode"))
            && !mode.trim().is_empty()
        {
            return mode.trim().to_owned();
        }
    }
    for tag in tags {
        let label = match tag.trim().to_ascii_lowercase().as_str() {
            "rp-starter" | "rp" | "roleplay" => "Roleplay",
            "blank-sandbox" | "sandbox" => "Sandbox",
            "freeroam" => "Freeroam",
            "race" | "racing" => "Race",
            "deathmatch" | "dm" => "Deathmatch",
            "drift" => "Drift",
            "pvp" => "PvP",
            "survival" => "Survival",
            _ => continue,
        };
        return label.to_owned();
    }
    String::new()
}

fn label(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect()
}

/// Only the official directory's opaque join IDs may be opened in the browser.
pub fn is_directory_join_link(raw: &str) -> bool {
    raw.strip_prefix("https://americasm.tech/join/").is_some_and(|id| {
        id.len() == 16 && id.bytes().all(|b| b"abcdefghijkmnpqrstuvwxyz23456789".contains(&b))
    })
}

pub(super) fn directory_listings(body: &str) -> Result<Vec<ServerListing>, String> {
    americasm_proto::parse_server_listings_with_links(body, |url| {
        is_directory_join_link(url).then(|| url.to_owned())
    })
}

fn accepted_endpoint(raw: &str) -> Option<String> {
    if is_directory_join_link(raw) {
        return Some(raw.to_owned());
    }
    let endpoint = validate_direct_connect(raw).ok()?.endpoint;
    // Listing rows must survive the exact same normalization as the Join button.
    let target = sanitize_direct_connect_addr(&endpoint).ok()?;
    (target.to_server_addr() == endpoint).then_some(endpoint)
}

fn is_persistent(entry: &HubServerEntry) -> bool {
    entry.saved || entry.favorite || entry.last_connected_unix != 0
}

const MAX_TAGS: usize = 32;

/// Normalizes, case-insensitively deduplicates, and consistently merges LAN/Internet tags
/// so LAN->Internet and Internet->LAN produce identical tag lists.
fn normalize_tags(raw: &[String], include_lan: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let cap = if include_lan { MAX_TAGS - 1 } else { MAX_TAGS };
    for tag in raw {
        let cleaned = label(tag);
        if cleaned.is_empty() {
            continue;
        }
        let lower = cleaned.to_ascii_lowercase();
        if include_lan && lower == "lan" {
            continue;
        }
        if seen.insert(lower) {
            out.push(cleaned);
            if out.len() >= cap {
                break;
            }
        }
    }
    if include_lan {
        out.push("lan".to_owned());
    }
    out
}

fn apply_listings(
    by_endpoint: &mut BTreeMap<String, HubServerEntry>,
    listings: Vec<ServerListing>,
) {
    for listing in listings.into_iter().take(MAX_LISTED) {
        if !(1..=MAX_ALLOWED_PLAYERS).contains(&listing.max_players)
            || listing.players > listing.max_players
        {
            continue;
        }
        let Some(endpoint) = accepted_endpoint(&listing.endpoint) else {
            continue;
        };
        let key = canonical_endpoint_key(&endpoint);
        let row = by_endpoint
            .entry(key)
            .or_insert_with(|| HubServerEntry {
                endpoint,
                ..Default::default()
            });
        if row.listed {
            continue;
        }
        row.listed = true;
        row.server_id = label(&listing.server_id);
        if row.name.is_empty() {
            row.name = label(&listing.name);
        }
        if !row.lan {
            row.profile = listing.profile.to_string();
            row.players = Some((listing.players, listing.max_players));
        } else if row.profile.is_empty() {
            row.profile = listing.profile.to_string();
        }
        row.tags = normalize_tags(&listing.tags, row.lan);
        row.gamemode = gamemode(&row.tags);
        let meta = ServerMetadata {
            icon_url: listing.icon_url.clone(),
            banner_url: listing.banner_url.clone(),
            description: listing.description.clone(),
            website: listing.website.clone(),
            discord: listing.discord.clone(),
        }
        .sanitized();
        row.icon_url = meta.icon_url;
        row.banner_url = meta.banner_url;
        row.description = meta.description;
        row.website = meta.website;
        row.discord = meta.discord;
        // Set again by the directory's locales (`Update::Locales`) right after.
        row.locale = None;
    }
}

fn apply_lan(
    by_endpoint: &mut BTreeMap<String, HubServerEntry>,
    lan: Vec<LanDiscoveryEntry>,
) {
    for local in lan {
        if !(1..=MAX_ALLOWED_PLAYERS).contains(&local.max_players)
            || local.players > local.max_players
        {
            continue;
        }
        let Some(endpoint) = accepted_endpoint(&local.addr.to_string()) else {
            continue;
        };
        let key = canonical_endpoint_key(&endpoint);
        let row = by_endpoint
            .entry(key)
            .or_insert_with(|| HubServerEntry {
                endpoint,
                ..Default::default()
            });
        row.lan = true;
        let lan_name = label(&local.name);
        if row.name.is_empty() || (!is_persistent(row) && !lan_name.is_empty()) {
            row.name = lan_name;
        }
        row.profile = local.profile.to_string();
        row.players = Some((local.players, local.max_players));
        row.online = Some(true);
        row.ping_ms = Some(local.rtt_ms);
        row.tags = normalize_tags(&row.tags, true);
    }
}

/// Replace transient results from both Internet and LAN sources. A single address can belong to
/// both live tabs, plus Favorites and Recent. Directory membership alone is not a successful UDP ping.
pub fn merge_discovery(
    entries: &mut Vec<HubServerEntry>,
    listings: Vec<ServerListing>,
    lan: Vec<LanDiscoveryEntry>,
) {
    let mut by_endpoint = BTreeMap::new();
    for mut saved in entries.drain(..) {
        if !is_persistent(&saved) {
            continue;
        }
        saved.listed = false;
        saved.lan = false;
        saved.server_id.clear();
        saved.players = None;
        saved.ping_ms = None;
        saved.online = None;
        saved.tags.clear();
        saved.gamemode.clear();
        saved.icon_url = None;
        saved.banner_url = None;
        saved.description = None;
        saved.website = None;
        saved.discord = None;
        saved.locale = None;
        by_endpoint.insert(canonical_endpoint_key(&saved.endpoint), saved);
    }
    apply_listings(&mut by_endpoint, listings);
    apply_lan(&mut by_endpoint, lan);
    entries.extend(by_endpoint.into_values());
    sort_hub_entries(entries);
}

/// Replace only the Internet directory source, preserving existing LAN and saved/favorite rows.
pub fn merge_internet_discovery(
    entries: &mut Vec<HubServerEntry>,
    listings: Vec<ServerListing>,
) {
    let mut by_endpoint = BTreeMap::new();
    for mut row in entries.drain(..) {
        if !row.lan && !is_persistent(&row) {
            continue;
        }
        row.listed = false;
        row.server_id.clear();
        row.tags = if row.lan {
            vec!["lan".to_owned()]
        } else {
            Vec::new()
        };
        row.gamemode.clear();
        row.icon_url = None;
        row.banner_url = None;
        row.description = None;
        row.website = None;
        row.discord = None;
        if !row.lan {
            row.players = None;
            row.ping_ms = None;
            row.online = None;
        }
        by_endpoint.insert(canonical_endpoint_key(&row.endpoint), row);
    }
    apply_listings(&mut by_endpoint, listings);
    entries.extend(by_endpoint.into_values());
    sort_hub_entries(entries);
}

/// Replace only the LAN discovery source, preserving existing Internet and saved/favorite rows.
pub fn merge_lan_discovery(
    entries: &mut Vec<HubServerEntry>,
    lan: Vec<LanDiscoveryEntry>,
) {
    let mut by_endpoint = BTreeMap::new();
    for mut row in entries.drain(..) {
        if !row.listed && !is_persistent(&row) {
            continue;
        }
        let was_lan = row.lan;
        row.lan = false;
        if was_lan {
            row.ping_ms = None;
            row.online = None;
            row.tags.retain(|t| !t.eq_ignore_ascii_case("lan"));
            if !row.listed {
                row.players = None;
            }
        }
        by_endpoint.insert(canonical_endpoint_key(&row.endpoint), row);
    }
    apply_lan(&mut by_endpoint, lan);
    entries.extend(by_endpoint.into_values());
    sort_hub_entries(entries);
}

/// Retains existing Internet rows after a directory outage without presenting stale player counts
/// or online status as current live occupancy.
pub fn mark_internet_stale(entries: &mut [HubServerEntry]) {
    for row in entries.iter_mut() {
        if row.listed && !row.lan {
            row.players = None;
            row.online = None;
        }
    }
}

/// Retains existing LAN rows after a LAN scan error without presenting stale ping/occupancy as live.
pub fn mark_lan_stale(entries: &mut [HubServerEntry]) {
    for row in entries.iter_mut() {
        if row.lan {
            row.ping_ms = None;
            row.online = None;
            if !row.listed {
                row.players = None;
            }
        }
    }
}

/// Status of one discovery source (Internet directory or LAN) after an update.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SourceStatus {
    pub stale: bool,
    pub sample_unix: Option<u64>,
    pub last_error: Option<String>,
}

/// Source-specific last-good cache preventing cross-source leakage on masterlist URL changes
/// while retaining stale rows on outage and replacing them on a successful empty response.
#[derive(Clone, Debug, Default)]
pub struct DiscoverySourceCache {
    internet_source: Option<String>,
    internet_listings: Vec<ServerListing>,
    internet_status: SourceStatus,
    lan_entries: Option<Vec<LanDiscoveryEntry>>,
    lan_status: SourceStatus,
}

impl DiscoverySourceCache {
    fn normalize_source_url(raw: &str) -> String {
        americasm_browser::parse_masterlist_base_url(raw)
            .map(|ep| ep.canonical_source_url())
            .unwrap_or_else(|_| raw.trim().trim_end_matches('/').to_ascii_lowercase())
    }

    pub fn internet_status(&self) -> &SourceStatus {
        &self.internet_status
    }

    pub fn lan_status(&self) -> &SourceStatus {
        &self.lan_status
    }

    /// Applies an Internet directory refresh outcome for `source_url`.
    /// - `Ok(listings)` (including empty `vec![]`) replaces the cached list and clears stale status.
    /// - `Err(err)` retains the last-good list with `stale = true` ONLY when `source_url` matches
    ///   the cached source; if the user switched masterlist URLs, old rows are dropped so no row
    ///   crosses sources.
    pub fn apply_internet_result(
        &mut self,
        entries: &mut Vec<HubServerEntry>,
        source_url: &str,
        result: Result<Vec<ServerListing>, String>,
        now_unix: u64,
    ) -> SourceStatus {
        let key = Self::normalize_source_url(source_url);
        match result {
            Ok(listings) => {
                let capped: Vec<ServerListing> =
                    listings.into_iter().take(MAX_LISTED).collect();
                self.internet_source = Some(key);
                self.internet_listings = capped.clone();
                self.internet_status = SourceStatus {
                    stale: false,
                    sample_unix: Some(now_unix),
                    last_error: None,
                };
                merge_internet_discovery(entries, capped);
            }
            Err(err) => {
                if self.internet_source.as_deref() == Some(key.as_str()) {
                    self.internet_status.stale = true;
                    self.internet_status.last_error = Some(err);
                    merge_internet_discovery(entries, self.internet_listings.clone());
                    mark_internet_stale(entries);
                } else {
                    // Switched masterlist URL and the new URL failed: never leak old source rows.
                    self.internet_source = Some(key);
                    self.internet_listings.clear();
                    self.internet_status = SourceStatus {
                        stale: false,
                        sample_unix: None,
                        last_error: Some(err),
                    };
                    merge_internet_discovery(entries, Vec::new());
                }
            }
        }
        self.internet_status.clone()
    }

    /// Applies a LAN scan outcome. A successful empty scan replaces the old LAN list; an error
    /// retains the last-good LAN rows as stale without presenting stale live occupancy as current.
    pub fn apply_lan_result(
        &mut self,
        entries: &mut Vec<HubServerEntry>,
        result: Result<Vec<LanDiscoveryEntry>, String>,
        now_unix: u64,
    ) -> SourceStatus {
        match result {
            Ok(local) => {
                self.lan_entries = Some(local.clone());
                self.lan_status = SourceStatus {
                    stale: false,
                    sample_unix: Some(now_unix),
                    last_error: None,
                };
                merge_lan_discovery(entries, local);
            }
            Err(err) => {
                if let Some(cached) = &self.lan_entries {
                    self.lan_status.stale = true;
                    self.lan_status.last_error = Some(err);
                    merge_lan_discovery(entries, cached.clone());
                    mark_lan_stale(entries);
                } else {
                    self.lan_status = SourceStatus {
                        stale: false,
                        sample_unix: None,
                        last_error: Some(err),
                    };
                }
            }
        }
        self.lan_status.clone()
    }
}

/// Finds the current index of `selected` by canonical endpoint after any list reorder.
pub fn find_selected_index(rows: &[HubServerEntry], selected: Option<&str>) -> Option<usize> {
    let target = canonical_endpoint_key(selected?);
    rows.iter()
        .position(|row| canonical_endpoint_key(&row.endpoint) == target)
}

/// Window updates can reorder rows between the two clicks of a double click.
pub fn confirms_selection(rows: &[HubServerEntry], index: usize, selected: Option<&str>) -> bool {
    let Some(sel) = selected else {
        return false;
    };
    let target = canonical_endpoint_key(sel);
    rows.get(index)
        .is_some_and(|row| canonical_endpoint_key(&row.endpoint) == target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub::{HubTab, filter_hub_servers};
    use americasm_proto::ServerProfile;

    fn listing(addr: &str) -> ServerListing {
        ServerListing {
            name: "Listed".into(),
            endpoint: addr.into(),
            profile: ServerProfile::High,
            players: 2,
            max_players: 64,
            tags: vec!["rp-starter".into(), "whitelisted".into()],
            server_id: "example".into(),
            last_seen_unix: 1,
            ..ServerListing::default()
        }
    }

    #[test]
    fn hub_catalog_retains_current_advertised_counts_when_wan_ping_is_disabled() {
        let endpoint = "play.example:30120";
        let mut rows = vec![];
        merge_discovery(&mut rows, vec![listing(endpoint)], vec![]);
        crate::hub::mark_ping_offline(&mut rows, endpoint);
        assert_eq!(rows[0].players, Some((2, 64)));
        assert_eq!(rows[0].ping_ms, None);
        assert_ne!(rows[0].online, Some(true));
    }

    #[test]
    fn directory_privacy_uses_only_valid_join_links_as_addresses() {
        let link = "https://americasm.tech/join/abcdefghijkmnpqr";
        for (url, accepted) in [
            (link, true),
            ("https://example.net/join/abcdefghijkmnpqr", false),
            ("https://americasm.tech/join/../../other", false),
        ] {
            let body = format!(r#"[{{"name":"Private","server_id":"sid","endpoint":"","privacy":true,"join_url":"{url}","players":1,"max_players":32,"profile":"high","tags":[]}}]"#);
            let listings = directory_listings(&body).unwrap();
            let mut rows = Vec::new();
            merge_discovery(&mut rows, listings, vec![]);
            assert_eq!(rows.first().map(|row| row.endpoint.as_str()), accepted.then_some(link));
            if let Some(row) = rows.first() {
                assert_eq!(crate::deeplink::build_join_link(&row.endpoint), link);
            }
        }
    }

    #[test]
    fn hub_catalog_second_click_only_joins_the_same_endpoint() {
        let mut rows = vec![];
        merge_discovery(&mut rows, vec![listing("b.example")], vec![]);
        let selected = rows[0].endpoint.clone();
        assert!(confirms_selection(&rows, 0, Some(&selected)));
        let mut first = listing("a.example");
        first.name = "AAA".into();
        merge_discovery(&mut rows, vec![first, listing("b.example")], vec![]);
        assert!(!confirms_selection(&rows, 0, Some(&selected)));
        assert!(!confirms_selection(&rows, 5, Some(&selected)));
        assert!(!confirms_selection(&rows, 1, None));
    }

    #[test]
    fn hub_catalog_preserves_saved_metadata_and_accepts_both_sources() {
        let endpoint = "127.0.0.1:30120";
        let saved = HubServerEntry {
            name: "Local name".to_owned(),
            endpoint: endpoint.to_owned(),
            favorite: true,
            last_connected_unix: 99,
            ..Default::default()
        };
        let lan = LanDiscoveryEntry {
            addr: endpoint.parse().unwrap(),
            profile: ServerProfile::High,
            players: 7,
            max_players: 64,
            name: "Live name".into(),
            rtt_ms: 13,
        };
        let mut rows = vec![saved];
        merge_discovery(
            &mut rows,
            vec![listing("127.0.0.1"), listing(endpoint)],
            vec![lan],
        );
        assert_eq!(rows.len(), 1);
        assert!(rows[0].favorite);
        assert_eq!(rows[0].last_connected_unix, 99);
        assert_eq!(rows[0].players, Some((7, 64)));
        assert_eq!(rows[0].ping_ms, Some(13));
        assert_eq!(rows[0].name, "Local name");
        for tab in [
            HubTab::Internet,
            HubTab::Lan,
            HubTab::Favorites,
            HubTab::Recents,
        ] {
            assert_eq!(filter_hub_servers(&rows, "Roleplay", tab).len(), 1);
            assert_eq!(filter_hub_servers(&rows, "whitelisted", tab).len(), 1);
        }
        merge_discovery(&mut rows, vec![], vec![]);
        assert!(filter_hub_servers(&rows, "", HubTab::Internet).is_empty());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ping_ms, None);
        assert_eq!(rows[0].players, None);
    }

    #[test]
    fn hub_catalog_rejects_bad_rows_and_withdraws_stale_listings() {
        let mut rows = Vec::new();
        let mut invalid_count = listing("other.local:3501");
        invalid_count.players = 66;
        let mut mode = listing("Play.Example:30120");
        mode.tags = vec!["gamemode:Free Build".into()];
        merge_discovery(
            &mut rows,
            vec![
                mode,
                listing("bad/name"),
                invalid_count,
                listing("play.example"),
            ],
            vec![],
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].endpoint, "play.example:30120");
        assert_eq!(rows[0].gamemode, "Free Build");
        assert_eq!(rows[0].online, None);
        assert_eq!(rows[0].ping_ms, None);
        merge_discovery(&mut rows, vec![], vec![]);
        assert!(rows.is_empty());
    }

    #[test]
    fn f09_confirms_selection_matches_canonical_endpoint_across_reorders() {
        let mut rows = vec![];
        merge_discovery(&mut rows, vec![listing("play.example:30120")], vec![]);
        // Selection stored with uppercase host or omitted default port must match canonically.
        assert!(confirms_selection(&rows, 0, Some("Play.Example")));
        assert!(confirms_selection(&rows, 0, Some("PLAY.EXAMPLE:30120")));

        // After another row sorts ahead, index 0 is no longer the selected endpoint, index 1 is.
        let mut earlier = listing("alpha.example:30120");
        earlier.name = "Alpha".into();
        merge_discovery(
            &mut rows,
            vec![earlier, listing("play.example:30120")],
            vec![],
        );
        assert!(!confirms_selection(&rows, 0, Some("Play.Example")));
        assert!(confirms_selection(&rows, 1, Some("Play.Example")));
    }

    #[test]
    fn f10_discovery_source_cache_handles_outage_url_switch_empty_and_recovery() {
        let mut cache = DiscoverySourceCache::default();
        let mut rows = Vec::new();
        let url_a = "https://master-a.example";
        let url_b = "https://master-b.example";

        // 1. Healthy refresh on master A.
        let s1 = cache.apply_internet_result(&mut rows, url_a, Ok(vec![listing("a.example:30120")]), 1_000);
        assert!(!s1.stale);
        assert_eq!(s1.sample_unix, Some(1_000));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].players, Some((2, 64)));

        // 2. Outage on master A retains row as stale without stale occupancy.
        let s2 = cache.apply_internet_result(&mut rows, url_a, Err("timeout".into()), 1_030);
        assert!(s2.stale);
        assert_eq!(s2.sample_unix, Some(1_000));
        assert_eq!(s2.last_error.as_deref(), Some("timeout"));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].endpoint, "a.example:30120");
        assert_eq!(rows[0].players, None);

        // 3. Recovery on master A clears stale status and restores live count.
        let mut recovered = listing("a.example:30120");
        recovered.players = 19;
        let s3 = cache.apply_internet_result(&mut rows, url_a, Ok(vec![recovered]), 1_060);
        assert!(!s3.stale);
        assert_eq!(s3.sample_unix, Some(1_060));
        assert_eq!(rows[0].players, Some((19, 64)));

        // 4. Switching to master B during an outage must NEVER leak master A's rows.
        let s4 = cache.apply_internet_result(&mut rows, url_b, Err("dns failed".into()), 1_090);
        assert!(!s4.stale);
        assert_eq!(s4.sample_unix, None);
        assert!(rows.is_empty(), "rows from {url_a} leaked into {url_b}: {rows:?}");

        // 5. Healthy refresh on master B then successful empty directory replaces old list.
        let _ = cache.apply_internet_result(&mut rows, url_b, Ok(vec![listing("b.example:30120")]), 1_120);
        assert_eq!(rows.len(), 1);
        let s5 = cache.apply_internet_result(&mut rows, url_b, Ok(vec![]), 1_150);
        assert!(!s5.stale);
        assert_eq!(s5.sample_unix, Some(1_150));
        assert!(rows.is_empty(), "successful empty directory must replace old list");
    }

    #[test]
    fn f11_merges_lan_and_internet_tags_consistently_regardless_of_arrival_order() {
        let lan_dual = LanDiscoveryEntry {
            addr: "127.0.0.1:30120".parse().unwrap(),
            profile: ServerProfile::High,
            players: 7,
            max_players: 64,
            name: "Dual Live".into(),
            rtt_ms: 13,
        };
        let lan_only = LanDiscoveryEntry {
            addr: "127.0.0.1:30125".parse().unwrap(),
            profile: ServerProfile::Standard,
            players: 2,
            max_players: 16,
            name: "Couch Coop".into(),
            rtt_ms: 1,
        };
        let mut inet_dual = listing("127.0.0.1");
        inet_dual.tags = vec![
            "rp-starter".into(),
            "WHITELISTED".into(),
            "whitelisted".into(),
            "LAN".into(),
        ];

        // Order A: LAN first, then Internet.
        let mut order_a = Vec::new();
        merge_lan_discovery(&mut order_a, vec![lan_dual.clone(), lan_only.clone()]);
        merge_internet_discovery(&mut order_a, vec![inet_dual.clone()]);

        // Order B: Internet first, then LAN.
        let mut order_b = Vec::new();
        merge_internet_discovery(&mut order_b, vec![inet_dual.clone()]);
        merge_lan_discovery(&mut order_b, vec![lan_dual.clone(), lan_only.clone()]);

        // Order C: Both together.
        let mut order_c = Vec::new();
        merge_discovery(&mut order_c, vec![inet_dual], vec![lan_dual, lan_only]);

        assert_eq!(order_a, order_b, "LAN->Internet must match Internet->LAN");
        assert_eq!(order_a, order_c, "incremental merge must match combined merge");

        let dual = order_a
            .iter()
            .find(|r| r.endpoint == "127.0.0.1:30120")
            .unwrap();
        assert!(dual.listed && dual.lan);
        assert_eq!(dual.gamemode, "Roleplay");
        assert_eq!(dual.players, Some((7, 64)));
        assert_eq!(dual.ping_ms, Some(13));
        // Deduplicated case-insensitively and includes "lan" tag.
        assert_eq!(
            dual.tags
                .iter()
                .filter(|t| t.eq_ignore_ascii_case("lan"))
                .count(),
            1,
            "expected exactly one lan tag: {:?}",
            dual.tags
        );
        assert_eq!(
            dual.tags
                .iter()
                .filter(|t| t.eq_ignore_ascii_case("whitelisted"))
                .count(),
            1,
            "expected case-insensitive deduped tags: {:?}",
            dual.tags
        );

        // Searching "lan" in All tab finds BOTH LAN-only and dual LAN+Internet rows.
        assert_eq!(filter_hub_servers(&order_a, "lan", HubTab::All).len(), 2);
    }

    #[test]
    fn merge_internet_discovery_propagates_sanitized_server_metadata_and_clears_removed() {
        let mut entries = vec![HubServerEntry {
            endpoint: "play.example.com:30120".to_owned(),
            name: "Vice RP".to_owned(),
            favorite: true,
            ..Default::default()
        }];
        let listing = ServerListing {
            endpoint: "play.example.com:30120".to_owned(),
            name: "Vice RP".to_owned(),
            players: 18,
            max_players: 64,
            profile: ServerProfile::High,
            tags: vec!["roleplay".to_owned()],
            icon_url: Some("https://cdn.example.com/icon.png".to_owned()),
            banner_url: Some("http://127.0.0.1/evil.png".to_owned()),
            description: Some("Serious coastal roleplay\twith custom jobs.".to_owned()),
            website: Some("https://vicerp.example.com".to_owned()),
            discord: Some("https://discord.gg/vicerp2026".to_owned()),
            ..ServerListing::default()
        };
        merge_internet_discovery(&mut entries, vec![listing]);
        assert_eq!(entries.len(), 1);
        let row = &entries[0];
        assert_eq!(
            row.icon_url.as_deref(),
            Some("https://cdn.example.com/icon.png")
        );
        assert_eq!(
            row.banner_url, None,
            "non-https/loopback banner must be stripped"
        );
        assert_eq!(
            row.description.as_deref(),
            Some("Serious coastal roleplay with custom jobs.")
        );
        assert_eq!(row.website.as_deref(), Some("https://vicerp.example.com"));
        assert_eq!(row.discord.as_deref(), Some("https://discord.gg/vicerp2026"));
        assert_eq!(
            filter_hub_servers(&entries, "coastal", HubTab::All).len(),
            1,
            "description text must be searchable in hub filter"
        );

        // Refresh without metadata clears previously advertised fields cleanly.
        merge_internet_discovery(
            &mut entries,
            vec![ServerListing {
                endpoint: "play.example.com:30120".to_owned(),
                name: "Vice RP".to_owned(),
                players: 19,
                max_players: 64,
                profile: ServerProfile::High,
                tags: vec!["roleplay".to_owned()],
                ..ServerListing::default()
            }],
        );
        assert_eq!(entries[0].icon_url, None);
        assert_eq!(entries[0].description, None);
        assert_eq!(entries[0].website, None);
        assert_eq!(entries[0].discord, None);
    }
}
