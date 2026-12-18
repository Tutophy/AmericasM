//! AmericasM V3.0 L10 — Local Unforgeable Delta-MB Download Preview & Honest Server Trust Badges.
//!
//! 100% read-only & safe Rust (`#![forbid(unsafe_code)]`):
//! - Scans `<data-mp>\resource-cache` (BLAKE3-keyed cached files) read-only without ever writing
//!   or creating directories, ignoring symlinks/reparse points and invalid filenames.
//! - Compares a server's advertised asset manifest (or aggregate advertised pack size) against
//!   verified local cache entries (`filename == 64-char lowercase hex BLAKE3 && file.len() == size`)
//!   to compute an exact local Delta-MB preview (`"Instant join (cached)"` / `"~X.X MB to download"`).
//! - Computes honest non-fakeable trust badges:
//!   - **Verified Identity**: Ed25519 masterlist-verified `server_id` on listed servers.
//!   - **Signed Resources**: server advertises Ed25519-signed resource bundles.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::appdata::{AppDataLayout, RESOURCE_CACHE_SUBDIR};
use crate::hub::HubServerEntry;
use crate::{DATA_MP_SUBDIR, is_symlink_or_reparse_point};

/// Hard sanity cap for advertised asset pack sizes (`64 GiB`).
const MAX_ADVERTISED_PACK_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MIB_F64: f64 = 1024.0 * 1024.0;

/// Returns `true` if `s` is strictly a 64-character lowercase hexadecimal BLAKE3 digest.
#[inline]
pub fn is_valid_blake3_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Resolves the read-only `<data-mp>\resource-cache` path from the active AppData or portable
/// install layout (matching `appdata.rs` precedence; never creates directories).
pub fn resolve_resource_cache_dir(
    target_dir: Option<&Path>,
    active_appdata: Option<&AppDataLayout>,
) -> Option<PathBuf> {
    if let Some(layout) = active_appdata {
        return Some(layout.resource_cache_dir());
    }
    target_dir.map(|dir| dir.join(DATA_MP_SUBDIR).join(RESOURCE_CACHE_SUBDIR))
}

/// Read-only index of BLAKE3-keyed cached files inside `<data-mp>\resource-cache`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LocalResourceCacheIndex {
    entries: HashMap<String, u64>,
}

impl LocalResourceCacheIndex {
    /// Scans `cache_dir` read-only for regular, non-symlink 64-char lowercase hex BLAKE3 files.
    /// Returns an empty index gracefully if `cache_dir` does not exist or cannot be read.
    pub fn scan_read_only(cache_dir: &Path) -> Self {
        let mut entries = HashMap::new();
        let Ok(dir_meta) = fs::symlink_metadata(cache_dir) else {
            return Self { entries };
        };
        if is_symlink_or_reparse_point(&dir_meta) || !dir_meta.is_dir() {
            return Self { entries };
        }
        let Ok(read_dir) = fs::read_dir(cache_dir) else {
            return Self { entries };
        };
        for entry in read_dir.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !is_valid_blake3_hex(&name) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
                continue;
            }
            entries.insert(name, meta.len());
        }
        Self { entries }
    }

    /// Builds an in-memory index directly (for deterministic offline unit tests).
    pub fn from_entries(items: impl IntoIterator<Item = (String, u64)>) -> Self {
        let mut entries = HashMap::new();
        for (hash, size) in items {
            let lower = hash.to_ascii_lowercase();
            if is_valid_blake3_hex(&lower) {
                entries.insert(lower, size);
            }
        }
        Self { entries }
    }

    /// Returns `true` only when `blake3_hex` is a valid 64-hex digest present in the local cache
    /// with the exact expected byte length (preventing truncated files from counting as cached).
    pub fn has_matching_file(&self, blake3_hex: &str, expected_size_bytes: u64) -> bool {
        let lower = blake3_hex.to_ascii_lowercase();
        is_valid_blake3_hex(&lower)
            && self
                .entries
                .get(&lower)
                .is_some_and(|&on_disk_len| on_disk_len == expected_size_bytes)
    }

    /// Number of valid BLAKE3-keyed files indexed.
    pub fn cached_file_count(&self) -> usize {
        self.entries.len()
    }

    /// Total bytes across all valid BLAKE3-keyed files in the index.
    pub fn cached_total_bytes(&self) -> u64 {
        self.entries
            .values()
            .copied()
            .fold(0u64, u64::saturating_add)
    }
}

/// One file entry advertised by a server's asset manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdvertisedAssetEntry {
    pub blake3_hex: String,
    pub size_bytes: u64,
}

/// Source of server asset metadata used to compute a local unforgeable Delta-MB preview.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ServerAssetPreviewSource {
    /// Exact per-file BLAKE3 manifest (deduplicated locally against `<data-mp>\resource-cache`).
    Manifest(Vec<AdvertisedAssetEntry>),
    /// Aggregate advertised pack size without per-file hashes (conservatively never subtracts cache).
    AdvertisedTotalBytes(u64),
    /// Server has not advertised asset manifest or size metadata.
    #[default]
    Unknown,
}

/// Computed local Delta-MB download preview for a server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeltaDownloadPreview {
    pub total_assets: usize,
    pub cached_assets: usize,
    pub total_bytes: u64,
    pub cached_bytes: u64,
    pub delta_bytes: u64,
    pub exact_hash_match: bool,
}

impl DeltaDownloadPreview {
    /// Computes the exact local Delta-MB preview against `cache`.
    /// Returns `None` when `source` is [`ServerAssetPreviewSource::Unknown`].
    pub fn compute(
        source: &ServerAssetPreviewSource,
        cache: &LocalResourceCacheIndex,
    ) -> Option<Self> {
        match source {
            ServerAssetPreviewSource::Unknown => None,
            ServerAssetPreviewSource::AdvertisedTotalBytes(total) => {
                let clamped = (*total).min(MAX_ADVERTISED_PACK_BYTES);
                Some(Self {
                    total_assets: 0,
                    cached_assets: 0,
                    total_bytes: clamped,
                    cached_bytes: 0,
                    delta_bytes: clamped,
                    exact_hash_match: false,
                })
            }
            ServerAssetPreviewSource::Manifest(entries) => {
                let mut seen_hashes = HashSet::with_capacity(entries.len());
                let mut total_assets = 0usize;
                let mut cached_assets = 0usize;
                let mut total_bytes = 0u64;
                let mut cached_bytes = 0u64;

                for item in entries {
                    let lower = item.blake3_hex.trim().to_ascii_lowercase();
                    if !is_valid_blake3_hex(&lower) || !seen_hashes.insert(lower.clone()) {
                        continue;
                    }
                    let sz = item.size_bytes.min(MAX_ADVERTISED_PACK_BYTES);
                    total_assets += 1;
                    total_bytes = total_bytes.saturating_add(sz);
                    if cache.has_matching_file(&lower, sz) {
                        cached_assets += 1;
                        cached_bytes = cached_bytes.saturating_add(sz);
                    }
                }

                let delta_bytes = total_bytes.saturating_sub(cached_bytes);
                Some(Self {
                    total_assets,
                    cached_assets,
                    total_bytes,
                    cached_bytes,
                    delta_bytes,
                    exact_hash_match: true,
                })
            }
        }
    }

    /// Convenience helper that scans `cache_dir` read-only (if present) and computes the preview.
    pub fn compute_from_cache_dir(
        source: &ServerAssetPreviewSource,
        cache_dir: Option<&Path>,
    ) -> Option<Self> {
        if matches!(source, ServerAssetPreviewSource::Unknown) {
            return None;
        }
        let cache = cache_dir
            .map(LocalResourceCacheIndex::scan_read_only)
            .unwrap_or_default();
        Self::compute(source, &cache)
    }

    /// Returns `true` when zero bytes need to be downloaded (`"Instant join (cached)"`).
    pub const fn is_instant(&self) -> bool {
        self.delta_bytes == 0
    }

    /// Formats the user-facing preview string (`"Instant join (cached)"` or `"~X.X MB to download"`).
    pub fn label(&self) -> String {
        if self.delta_bytes == 0 {
            "Instant join (cached)".to_owned()
        } else {
            let mb = (self.delta_bytes as f64 / MIB_F64).max(0.1);
            format!("~{mb:.1} MB to download")
        }
    }
}

/// Parses optional standardized pack-size metadata tags (`assets-bytes:<n>`, `assets-mb:<f>`,
/// `pack-mb:<f>`) into a bounded byte count. Rejects non-finite, negative, or oversized values.
pub fn parse_advertised_size_from_tags(tags: &[String]) -> Option<u64> {
    for tag in tags {
        let Some((k, v)) = tag.trim().split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "assets-bytes" | "pack-bytes" => {
                if let Ok(bytes) = val.parse::<u64>()
                    && bytes <= MAX_ADVERTISED_PACK_BYTES
                {
                    return Some(bytes);
                }
            }
            "assets-mb" | "pack-mb" => {
                if let Ok(mb) = val.parse::<f64>()
                    && mb.is_finite()
                    && mb >= 0.0
                {
                    let bytes = (mb * MIB_F64).round();
                    if bytes.is_finite() && bytes <= MAX_ADVERTISED_PACK_BYTES as f64 {
                        return Some(bytes as u64);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Semantic kind of an L10 server trust badge.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum TrustBadgeKind {
    /// Server identity verified via Ed25519 masterlist heartbeat (`server_id` + directory listing).
    VerifiedIdentity,
    /// Server advertises Ed25519-signed resource bundles (`resource.toml.sig.json`).
    SignedResources,
}

/// Renderable L10 trust badge model for the launcher Server Detail page.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TrustBadge {
    pub kind: TrustBadgeKind,
    pub label: &'static str,
}

/// Optional 3.0 `AmericasM-Ops` `/v1/servers` trust & manifest metadata parsed cleanly with
/// 100% backwards compatibility on 2.0 masterlists.
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct MasterlistServerTrust {
    pub verified_identity: bool,
    pub signed_resources: bool,
    pub anomaly_score: f32,
    pub delta_manifest_bytes: Option<u64>,
}

/// Parses optional 3.0 `/v1/servers` trust fields (`trust.verified_identity`,
/// `trust.signed_resources`, `trust.anomaly_score`, `trust.delta_manifest_bytes`, with fallback
/// to top-level fields) keyed by canonical endpoint (`host:port`).
///
/// 100% backwards-compatible: a 2.0 masterlist JSON array omitting `trust` returns an empty map
/// without error.
pub fn parse_masterlist_trust_json(body: &str) -> HashMap<String, MasterlistServerTrust> {
    let mut out = HashMap::new();
    let mut r = JsonSliceReader::new(body);
    r.skip_ws();
    if r.peek() != Some('[') {
        return out;
    }
    r.advance();
    r.skip_ws();
    if r.peek() == Some(']') {
        return out;
    }
    while out.len() < 4096 {
        r.skip_ws();
        if r.peek() != Some('{') {
            break;
        }
        let Some(obj_str) = r.read_balanced_object() else {
            break;
        };
        if let Some((endpoint, trust)) = parse_single_server_trust_object(obj_str) {
            let key = crate::hub::catalog::canonical_endpoint_key(&endpoint);
            out.insert(key, trust);
        }
        r.skip_ws();
        match r.peek() {
            Some(',') => r.advance(),
            Some(']') | None => break,
            _ => break,
        }
    }
    out
}

/// Parses each listed server's language (`"locale":"pt-BR"`, or `null` with
/// `"international":true`) from a `/v1/servers` body, keyed by canonical endpoint. Only servers
/// with a valid tag are in the map: a missing or invalid locale is international, as is every
/// server on a directory that sends no locales.
pub fn parse_masterlist_locale_json(body: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut r = JsonSliceReader::new(body);
    r.skip_ws();
    if r.peek() != Some('[') {
        return out;
    }
    r.advance();
    let mut seen = 0usize;
    while seen < 4096 {
        r.skip_ws();
        if r.peek() != Some('{') {
            break;
        }
        let Some(obj_str) = r.read_balanced_object() else {
            break;
        };
        seen += 1;
        if let Some((endpoint, tag)) = parse_single_server_locale(obj_str) {
            out.insert(crate::hub::catalog::canonical_endpoint_key(&endpoint), tag);
        }
        r.skip_ws();
        match r.peek() {
            Some(',') => r.advance(),
            _ => break,
        }
    }
    out
}

fn parse_single_server_locale(obj_json: &str) -> Option<(String, String)> {
    let mut r = JsonSliceReader::new(obj_json);
    r.skip_ws();
    if r.peek() != Some('{') {
        return None;
    }
    r.advance();
    let mut endpoint = None;
    let mut locale = None;
    let mut international = false;
    loop {
        r.skip_ws();
        if matches!(r.peek(), Some('}') | None) {
            break;
        }
        let key = r.read_string()?;
        r.skip_ws();
        if r.peek() != Some(':') {
            return None;
        }
        r.advance();
        r.skip_ws();
        match key.as_str() {
            "endpoint" => endpoint = r.read_string(),
            "locale" if r.peek() == Some('"') => locale = r.read_string(),
            "international" => international = r.read_bool().unwrap_or(false),
            _ => {
                if !r.skip_value() {
                    return None;
                }
            }
        }
        r.skip_ws();
        match r.peek() {
            Some(',') => r.advance(),
            Some('}') => break,
            _ => return None,
        }
    }
    if international {
        return None;
    }
    let tag = americasm_proto::normalize_language_tag(&locale?)?;
    Some((endpoint?, tag))
}

fn parse_single_server_trust_object(obj_json: &str) -> Option<(String, MasterlistServerTrust)> {
    let mut r = JsonSliceReader::new(obj_json);
    r.skip_ws();
    if r.peek() != Some('{') {
        return None;
    }
    r.advance();

    let mut endpoint = None;
    let mut top_verified: Option<bool> = None;
    let mut top_signed: Option<bool> = None;
    let mut top_anomaly: Option<f32> = None;
    let mut top_delta: Option<u64> = None;
    let mut nested_trust: Option<MasterlistServerTrust> = None;

    loop {
        r.skip_ws();
        if matches!(r.peek(), Some('}') | None) {
            break;
        }
        let key = r.read_string()?;
        r.skip_ws();
        if r.peek() != Some(':') {
            return None;
        }
        r.advance();
        r.skip_ws();
        match key.as_str() {
            "endpoint" => endpoint = r.read_string(),
            "verified_identity" => top_verified = r.read_bool(),
            "signed_resources" => top_signed = r.read_bool(),
            "anomaly_score" => {
                top_anomaly = r
                    .read_f64()
                    .filter(|v| v.is_finite())
                    .map(|v| (v as f32).clamp(0.0, 1.0));
            }
            "delta_manifest_bytes" => {
                top_delta = r.read_opt_u64().filter(|&b| b <= MAX_ADVERTISED_PACK_BYTES);
            }
            "trust" => {
                if let Some(sub) = r.read_balanced_object() {
                    nested_trust = parse_nested_trust_object(sub);
                } else if !r.skip_value() {
                    return None;
                }
            }
            _ => {
                if !r.skip_value() {
                    return None;
                }
            }
        }
        r.skip_ws();
        match r.peek() {
            Some(',') => r.advance(),
            Some('}') => break,
            _ => return None,
        }
    }

    let ep = endpoint?;
    if let Some(t) = nested_trust {
        return Some((ep, t));
    }
    if top_verified.is_some()
        || top_signed.is_some()
        || top_anomaly.is_some()
        || top_delta.is_some()
    {
        return Some((
            ep,
            MasterlistServerTrust {
                verified_identity: top_verified.unwrap_or(false),
                signed_resources: top_signed.unwrap_or(false),
                anomaly_score: top_anomaly.unwrap_or(0.0),
                delta_manifest_bytes: top_delta,
            },
        ));
    }
    None
}

fn parse_nested_trust_object(obj_json: &str) -> Option<MasterlistServerTrust> {
    let mut r = JsonSliceReader::new(obj_json);
    r.skip_ws();
    if r.peek() != Some('{') {
        return None;
    }
    r.advance();
    let mut trust = MasterlistServerTrust::default();
    let mut saw_any = false;
    loop {
        r.skip_ws();
        if matches!(r.peek(), Some('}') | None) {
            break;
        }
        let key = r.read_string()?;
        r.skip_ws();
        if r.peek() != Some(':') {
            return None;
        }
        r.advance();
        r.skip_ws();
        match key.as_str() {
            "verified_identity" => {
                if let Some(v) = r.read_bool() {
                    trust.verified_identity = v;
                    saw_any = true;
                }
            }
            "signed_resources" => {
                if let Some(v) = r.read_bool() {
                    trust.signed_resources = v;
                    saw_any = true;
                }
            }
            "anomaly_score" => {
                if let Some(v) = r.read_f64().filter(|v| v.is_finite()) {
                    trust.anomaly_score = (v as f32).clamp(0.0, 1.0);
                    saw_any = true;
                }
            }
            "delta_manifest_bytes" => {
                trust.delta_manifest_bytes =
                    r.read_opt_u64().filter(|&b| b <= MAX_ADVERTISED_PACK_BYTES);
                saw_any = true;
            }
            _ => {
                if !r.skip_value() {
                    return None;
                }
            }
        }
        r.skip_ws();
        match r.peek() {
            Some(',') => r.advance(),
            Some('}') => break,
            _ => return None,
        }
    }
    saw_any.then_some(trust)
}

struct JsonSliceReader<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonSliceReader<'a> {
    fn new(src: &'a str) -> Self {
        let trimmed = src.trim_start_matches('\u{FEFF}');
        Self {
            src: trimmed,
            bytes: trimmed.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<char> {
        self.bytes.get(self.pos).map(|&b| b as char)
    }

    fn advance(&mut self) {
        if self.pos < self.bytes.len() {
            self.pos += 1;
        }
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c.is_ascii_whitespace() {
                self.advance();
            } else {
                break;
            }
        }
    }

    fn read_string(&mut self) -> Option<String> {
        if self.peek() != Some('"') {
            return None;
        }
        self.advance();
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => {}
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                    {
                        self.pos += 1;
                    }
                    out.push_str(std::str::from_utf8(&self.bytes[start..self.pos]).ok()?);
                }
            }
        }
        None
    }

    fn read_bool(&mut self) -> Option<bool> {
        let rest = &self.bytes[self.pos..];
        if rest.starts_with(b"true") {
            self.pos += 4;
            Some(true)
        } else if rest.starts_with(b"false") {
            self.pos += 5;
            Some(false)
        } else {
            None
        }
    }

    fn read_f64(&mut self) -> Option<f64> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e' | 'E') {
                self.advance();
            } else {
                break;
            }
        }
        if self.pos == start {
            return None;
        }
        self.src[start..self.pos].parse::<f64>().ok()
    }

    fn read_opt_u64(&mut self) -> Option<u64> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            return None;
        }
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.advance();
            } else {
                break;
            }
        }
        if self.pos == start {
            return None;
        }
        self.src[start..self.pos].parse::<u64>().ok()
    }

    fn read_balanced_object(&mut self) -> Option<&'a str> {
        if self.peek() != Some('{') {
            return None;
        }
        let start = self.pos;
        let mut depth = 0usize;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => {
                    let _ = self.read_string()?;
                    continue;
                }
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    self.pos += 1;
                    if depth == 0 {
                        return Some(&self.src[start..self.pos]);
                    }
                    continue;
                }
                _ => {}
            }
            self.pos += 1;
        }
        None
    }

    fn skip_value(&mut self) -> bool {
        self.skip_ws();
        match self.peek() {
            Some('"') => self.read_string().is_some(),
            Some('{' | '[') => {
                let mut depth = 0usize;
                while self.pos < self.bytes.len() {
                    match self.bytes[self.pos] {
                        b'"' => {
                            if self.read_string().is_none() {
                                return false;
                            }
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.saturating_sub(1);
                            self.pos += 1;
                            if depth == 0 {
                                return true;
                            }
                            continue;
                        }
                        _ => {}
                    }
                    self.pos += 1;
                }
                false
            }
            Some(c) if c.is_ascii_alphanumeric() || c == '-' => {
                while let Some(ch) = self.peek() {
                    if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '+' | '-') {
                        self.advance();
                    } else {
                        break;
                    }
                }
                true
            }
            _ => false,
        }
    }
}

/// Honest L10 trust badge set derived for a [`HubServerEntry`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerTrustBadges {
    pub verified_identity: bool,
    pub signed_resources: bool,
}

impl ServerTrustBadges {
    /// Derives honest L10 trust signals from a [`HubServerEntry`]:
    /// - Prefers explicit 3.0 masterlist `trust` fields when present (`trust_verified_identity`,
    ///   `trust_signed_resources`).
    /// - Falls back seamlessly to 2.0 masterlist signals (`listed && !server_id.is_empty()` and
    ///   `signed-resources` tag) for full 2.0 backwards compatibility.
    pub fn from_entry(entry: &HubServerEntry) -> Self {
        let verified_identity = entry
            .trust_verified_identity
            .unwrap_or_else(|| entry.listed && !entry.server_id.trim().is_empty());
        let signed_resources = entry.trust_signed_resources.unwrap_or_else(|| {
            entry.tags.iter().any(|t| {
                matches!(
                    t.trim().to_ascii_lowercase().as_str(),
                    "signed-resources" | "signed_resources" | "signed-bundles" | "resources:signed"
                )
            })
        });
        Self {
            verified_identity,
            signed_resources,
        }
    }

    /// Returns `true` when no trust badges apply to this server.
    pub const fn is_empty(&self) -> bool {
        !self.verified_identity && !self.signed_resources
    }

    /// Returns ordered badge descriptors for rendering on the Server Detail page.
    pub fn badges(&self) -> Vec<TrustBadge> {
        let mut out = Vec::with_capacity(2);
        if self.verified_identity {
            out.push(TrustBadge {
                kind: TrustBadgeKind::VerifiedIdentity,
                label: "Verified Identity",
            });
        }
        if self.signed_resources {
            out.push(TrustBadge {
                kind: TrustBadgeKind::SignedResources,
                label: "Signed Resources",
            });
        }
        out
    }
}

/// Returns `true` for internal L10 trust/size metadata tags that should be rendered as dedicated
/// trust badges or download previews rather than raw generic tag chips.
pub fn is_internal_trust_or_size_tag(tag: &str) -> bool {
    let lower = tag.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "signed-resources" | "signed_resources" | "signed-bundles"
    ) || lower.starts_with("assets-mb:")
        || lower.starts_with("pack-mb:")
        || lower.starts_with("assets-bytes:")
        || lower.starts_with("pack-bytes:")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_locales_are_read_by_endpoint_and_missing_means_international() {
        let body = r#"[
            {"server_id":"cta:a","name":"Rio","endpoint":"203.0.113.5:30120","locale":"pt-BR","international":false,"trust":{"verified_identity":true}},
            {"server_id":"cta:b","name":"World","endpoint":"203.0.113.6:30120","locale":null,"international":true},
            {"server_id":"cta:c","name":"Old","endpoint":"203.0.113.7:30120"},
            {"server_id":"cta:d","name":"Odd","endpoint":"203.0.113.8:30120","locale":"pt_br"},
            {"server_id":"cta:e","name":"Bad","endpoint":"203.0.113.9:30120","locale":"pt-BR,en-US"}
        ]"#;
        let map = parse_masterlist_locale_json(body);
        let key = |ep: &str| crate::hub::catalog::canonical_endpoint_key(ep);
        assert_eq!(map.get(&key("203.0.113.5:30120")).map(String::as_str), Some("pt-BR"));
        assert_eq!(map.get(&key("203.0.113.8:30120")).map(String::as_str), Some("pt-BR"));
        assert!(!map.contains_key(&key("203.0.113.6:30120")));
        assert!(!map.contains_key(&key("203.0.113.7:30120")));
        assert!(!map.contains_key(&key("203.0.113.9:30120")), "a list is international");
        assert_eq!(map.len(), 2);
        // The trust of the same body still reads.
        assert!(parse_masterlist_trust_json(body).contains_key(&key("203.0.113.5:30120")));
        assert!(parse_masterlist_locale_json("not json").is_empty());
    }
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_cache_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "americasm_l10_trust_{label}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn read_only_cache_scanner_computes_exact_delta_and_instant_join() {
        let dir = temp_cache_dir("delta");
        let a_bytes = vec![0xAAu8; 2 * 1024 * 1024]; // 2 MiB
        let b_bytes = vec![0xBBu8; 3 * 1024 * 1024]; // 3 MiB
        let c_bytes = vec![0xCCu8; 5 * 1024 * 1024]; // 5 MiB

        let hash_a = blake3::hash(&a_bytes).to_hex().to_string();
        let hash_b = blake3::hash(&b_bytes).to_hex().to_string();
        let hash_c = blake3::hash(&c_bytes).to_hex().to_string();

        // Cache contains `a` intact, `b` truncated (must NOT count as cached!), and a junk file.
        fs::write(dir.join(&hash_a), &a_bytes).unwrap();
        fs::write(dir.join(&hash_b), &b_bytes[..1024]).unwrap();
        fs::write(dir.join("not-a-blake3-hash.tmp"), b"ignored").unwrap();

        let index = LocalResourceCacheIndex::scan_read_only(&dir);
        assert_eq!(index.cached_file_count(), 2);
        assert!(index.has_matching_file(&hash_a, a_bytes.len() as u64));
        assert!(
            !index.has_matching_file(&hash_b, b_bytes.len() as u64),
            "truncated cache file must not be treated as cached"
        );

        let manifest = ServerAssetPreviewSource::Manifest(vec![
            AdvertisedAssetEntry {
                blake3_hex: hash_a.clone(),
                size_bytes: a_bytes.len() as u64,
            },
            AdvertisedAssetEntry {
                blake3_hex: hash_b.clone(),
                size_bytes: b_bytes.len() as u64,
            },
            AdvertisedAssetEntry {
                blake3_hex: hash_c.clone(),
                size_bytes: c_bytes.len() as u64,
            },
            // Duplicate entry must be deduplicated cleanly!
            AdvertisedAssetEntry {
                blake3_hex: hash_a.clone(),
                size_bytes: a_bytes.len() as u64,
            },
        ]);

        // Only `a` (2 MiB) is cached intact -> remaining delta = 3 + 5 = 8.0 MiB.
        let partial = DeltaDownloadPreview::compute(&manifest, &index).unwrap();
        assert_eq!(partial.total_assets, 3);
        assert_eq!(partial.cached_assets, 1);
        assert_eq!(partial.cached_bytes, 2 * 1024 * 1024);
        assert_eq!(partial.delta_bytes, 8 * 1024 * 1024);
        assert!(!partial.is_instant());
        assert_eq!(partial.label(), "~8.0 MB to download");

        // Now write full `b` and `c` -> 100% cached -> "Instant join (cached)".
        fs::write(dir.join(&hash_b), &b_bytes).unwrap();
        fs::write(dir.join(&hash_c), &c_bytes).unwrap();
        let full = DeltaDownloadPreview::compute_from_cache_dir(&manifest, Some(&dir)).unwrap();
        assert_eq!(full.cached_assets, 3);
        assert_eq!(full.delta_bytes, 0);
        assert!(full.is_instant());
        assert_eq!(full.label(), "Instant join (cached)");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn advertised_size_tags_and_honest_trust_badges() {
        assert_eq!(
            parse_advertised_size_from_tags(&["roleplay".into(), "assets-mb:18.5".into()]),
            Some((18.5 * MIB_F64).round() as u64)
        );
        assert_eq!(
            parse_advertised_size_from_tags(&["pack-bytes:0".into()]),
            Some(0)
        );
        assert_eq!(
            parse_advertised_size_from_tags(&["assets-mb:-5".into(), "assets-mb:NaN".into()]),
            None
        );

        // Listed server with Ed25519 server_id + signed-resources tag -> both badges.
        let verified = HubServerEntry {
            listed: true,
            server_id: "harbor-ed25519-id".to_owned(),
            tags: vec!["roleplay".into(), "signed-resources".into()],
            ..Default::default()
        };
        let badges = ServerTrustBadges::from_entry(&verified);
        assert!(badges.verified_identity);
        assert!(badges.signed_resources);
        assert_eq!(badges.badges().len(), 2);
        assert_eq!(badges.badges()[0].label, "Verified Identity");
        assert_eq!(badges.badges()[1].label, "Signed Resources");

        // Unlisted LAN server must NOT get Verified Identity even if server_id were set.
        let lan = HubServerEntry {
            listed: false,
            lan: true,
            server_id: "spoofed".to_owned(),
            ..Default::default()
        };
        let lan_badges = ServerTrustBadges::from_entry(&lan);
        assert!(!lan_badges.verified_identity);
        assert!(!lan_badges.signed_resources);
        assert!(lan_badges.is_empty());
    }

    #[test]
    fn parses_masterlist_v3_trust_json_and_stays_compatible_with_v2() {
        let v3_json = r#"[
            {
                "server_id": "srv-a",
                "name": "Coastal RP",
                "endpoint": "203.0.113.10:30120",
                "players": 42,
                "max_players": 64,
                "verified_identity": true,
                "signed_resources": true,
                "anomaly_score": 0.000,
                "delta_manifest_bytes": 18874368,
                "trust": {
                    "verified_identity": true,
                    "signed_resources": true,
                    "anomaly_score": 0.000,
                    "delta_manifest_bytes": 18874368
                }
            },
            {
                "server_id": "srv-b",
                "name": "Bot Farm",
                "endpoint": "203.0.113.11:30120",
                "players": 63,
                "max_players": 64,
                "trust": {
                    "verified_identity": false,
                    "signed_resources": false,
                    "anomaly_score": 0.875,
                    "delta_manifest_bytes": null
                }
            }
        ]"#;
        let parsed = parse_masterlist_trust_json(v3_json);
        assert_eq!(parsed.len(), 2);

        let a = parsed["203.0.113.10:30120"];
        assert!(a.verified_identity);
        assert!(a.signed_resources);
        assert_eq!(a.anomaly_score, 0.0);
        assert_eq!(a.delta_manifest_bytes, Some(18_874_368));

        let b = parsed["203.0.113.11:30120"];
        assert!(!b.verified_identity);
        assert!(!b.signed_resources);
        assert!((b.anomaly_score - 0.875).abs() < 1e-5);
        assert_eq!(b.delta_manifest_bytes, None);

        // Apply onto HubServerEntry and verify ServerTrustBadges respects explicit v3 trust fields!
        let mut entry = HubServerEntry {
            listed: true,
            server_id: "srv-b".to_owned(),
            endpoint: "203.0.113.11:30120".to_owned(),
            ..Default::default()
        };
        entry.apply_masterlist_trust(b);
        assert_eq!(entry.trust_anomaly_score_milli, Some(875));
        let badges = ServerTrustBadges::from_entry(&entry);
        assert!(
            !badges.verified_identity,
            "explicit v3 trust.verified_identity=false must override legacy listed fallback"
        );

        // Legacy 2.0 masterlist JSON omitting `trust` parses cleanly with 0 entries & no panic.
        let v2_json = r#"[{"server_id":"legacy","name":"Old","endpoint":"198.51.100.2:30120","players":4,"max_players":32}]"#;
        assert!(parse_masterlist_trust_json(v2_json).is_empty());
    }
}
