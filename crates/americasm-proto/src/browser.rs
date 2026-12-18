//! resource-based server browser types, Ed25519-signed masterlist heartbeats,
//! pure-Rust JSON codec, and LAN UDP discovery helpers.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::crypto::{Lmp2Frame, encode_discover_request, generate_random_8, parse_lmp2_frame};
use crate::identity::{PlayerIdentity, PlayerIdentityId, verify_ed25519_strict};
use crate::types::ServerProfile;

/// Default TCP HTTP port for `americasm-masterlist`.
pub const DEFAULT_MASTERLIST_PORT: u16 = 30130;

/// Default public AmericasM masterlist / server directory base URL for the startup browser.
pub use crate::config::DEFAULT_PUBLIC_MASTERLIST_URL;

/// Maximum accepted clock skew / replay window for signed heartbeats (seconds).
///
/// Game-server clocks drift, and a heartbeat outside this window is rejected outright (the server
/// then looks offline even though it is running). The masterlist also refuses any heartbeat older
/// than the newest one it already accepted from the same server, so this window bounds clock drift,
/// not replays.
pub const HEARTBEAT_MAX_SKEW_SECS: u64 = 300;

/// Maximum accepted length for `icon_url` and `banner_url`.
pub const MAX_SERVER_IMAGE_URL_LEN: usize = 256;
/// Maximum accepted length (Unicode scalar values) for plain-text server `description`.
pub const MAX_SERVER_DESCRIPTION_CHARS: usize = 500;
/// Maximum accepted length for server `website` URL.
pub const MAX_SERVER_WEBSITE_URL_LEN: usize = 200;
/// Maximum accepted length for server `discord` invite URL.
pub const MAX_SERVER_DISCORD_URL_LEN: usize = 128;

/// Optional owner-authored server showcase metadata carried in 2.0 heartbeats and listings.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerMetadata {
    pub icon_url: Option<String>,
    pub banner_url: Option<String>,
    pub description: Option<String>,
    pub website: Option<String>,
    pub discord: Option<String>,
}

impl ServerMetadata {
    /// Returns `true` when at least one metadata field is present.
    pub fn is_any_some(&self) -> bool {
        self.icon_url.is_some()
            || self.banner_url.is_some()
            || self.description.is_some()
            || self.website.is_some()
            || self.discord.is_some()
    }

    /// Returns a strictly sanitized copy, stripping unsafe/invalid/SSRF/oversized URLs
    /// and scrubbing control/BiDi characters from `description`.
    pub fn sanitized(&self) -> Self {
        Self {
            icon_url: self
                .icon_url
                .as_deref()
                .and_then(|u| sanitize_https_public_url(u, MAX_SERVER_IMAGE_URL_LEN)),
            banner_url: self
                .banner_url
                .as_deref()
                .and_then(|u| sanitize_https_public_url(u, MAX_SERVER_IMAGE_URL_LEN)),
            description: self
                .description
                .as_deref()
                .and_then(sanitize_server_description),
            website: self
                .website
                .as_deref()
                .and_then(|u| sanitize_https_public_url(u, MAX_SERVER_WEBSITE_URL_LEN)),
            discord: self
                .discord
                .as_deref()
                .and_then(sanitize_discord_invite_url),
        }
    }
}

/// Owner-chosen privacy settings carried, signed, in 2.x heartbeats.
///
/// | Server convar | Field |
/// |---|---|
/// | `sv_privacy true` | [`hide_endpoint`](Self::hide_endpoint) |
/// | `sv_privacy_player true` | [`hide_player_names`](Self::hide_player_names) |
/// | `sv_privacy_join_epoch <n>` | [`join_id_epoch`](Self::join_id_epoch) |
///
/// The masterlist applies these server-side: a hidden endpoint never appears in a public
/// response, and hidden player names are replaced by `"Player"` before anything is published.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerPrivacy {
    /// Hide the real `ip:port` from public pages and APIs; publish a join link instead.
    pub hide_endpoint: bool,
    /// Publish every connected player as `"Player"` instead of their username.
    pub hide_player_names: bool,
    /// Raise this number to make the masterlist issue a fresh join ID (and retire the old link).
    pub join_id_epoch: u32,
}

impl ServerPrivacy {
    /// Returns `true` when every field is at its default (no privacy section in the digest).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Longest accepted locale tag in a heartbeat, in bytes.
const MAX_LOCALE_VALUE_LEN: usize = 40;

/// The server's one language, carried signed in heartbeats (`sets locale` in `server.cfg`).
/// Optional: the directory publishes a server without it as international.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerLocale {
    /// One BCP 47 tag such as `pt-BR` or `en`; empty when not set.
    pub tag: String,
}

impl ServerLocale {
    /// Returns `true` when no locale is set (no locale section in the digest).
    pub fn is_default(&self) -> bool {
        self.tag.is_empty()
    }

    /// Normalized copy. An invalid tag, or a list such as `pt-BR,en-US`, becomes no locale.
    pub fn sanitized(&self) -> Self {
        Self {
            tag: normalize_language_tag(&self.tag).unwrap_or_default(),
        }
    }

    /// `true` when the server sets no locale.
    pub fn is_international(&self) -> bool {
        self.tag.is_empty()
    }
}

/// Normalizes a BCP 47 tag: `pt_br` and `PT-br` become `pt-BR`, `zh-hant-tw` becomes
/// `zh-Hant-TW`. Accepts `language[-Script][-REGION]` with a 2-3 letter language, a 4-letter
/// script and a 2-letter or 3-digit region; returns `None` for anything else.
pub fn normalize_language_tag(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_LOCALE_VALUE_LEN {
        return None;
    }
    let mut parts = raw.split(['-', '_']);
    let lang = parts.next()?;
    if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let mut out = lang.to_ascii_lowercase();
    let mut seen_script = false;
    let mut seen_region = false;
    for part in parts {
        if part.len() == 4 && part.bytes().all(|b| b.is_ascii_alphabetic()) && !seen_script && !seen_region {
            seen_script = true;
            out.push('-');
            out.push_str(&part[..1].to_ascii_uppercase());
            out.push_str(&part[1..].to_ascii_lowercase());
        } else if !seen_region
            && ((part.len() == 2 && part.bytes().all(|b| b.is_ascii_alphabetic()))
                || (part.len() == 3 && part.bytes().all(|b| b.is_ascii_digit())))
        {
            seen_region = true;
            out.push('-');
            out.push_str(&part.to_ascii_uppercase());
        } else {
            return None;
        }
    }
    Some(out)
}

/// Reads a `sets locale "pt-BR"` value: exactly one tag, normalized. Returns `None` for an
/// invalid tag or for more than one (`"pt-BR,en-US"`): the server is then international.
pub fn parse_server_locale(raw: &str) -> Option<String> {
    normalize_language_tag(raw)
}

/// Public server listing served by `GET /v1/servers` on `americasm-masterlist`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerListing {
    pub server_id: String,
    pub name: String,
    pub endpoint: String,
    pub profile: ServerProfile,
    pub players: u16,
    pub max_players: u16,
    pub tags: Vec<String>,
    pub last_seen_unix: u64,
    pub icon_url: Option<String>,
    pub banner_url: Option<String>,
    pub description: Option<String>,
    pub website: Option<String>,
    pub discord: Option<String>,
}

impl ServerListing {
    /// Returns `true` when this listing advertises whitelist-only access.
    pub fn is_whitelisted(&self) -> bool {
        self.tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case("whitelisted"))
    }
}

/// Ed25519-signed server heartbeat posted to `POST /v1/heartbeat` on `americasm-masterlist`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedHeartbeat {
    pub server_id: String,
    pub ed25519_pub_hex: String,
    pub name: String,
    pub endpoint: String,
    pub profile: ServerProfile,
    pub players: u16,
    pub max_players: u16,
    pub tags: Vec<String>,
    pub whitelisted: bool,
    pub timestamp_unix: u64,
    pub icon_url: Option<String>,
    pub banner_url: Option<String>,
    pub description: Option<String>,
    pub website: Option<String>,
    pub discord: Option<String>,
    /// `sv_privacy`: hide the real endpoint from public listings.
    pub privacy: bool,
    /// `sv_privacy_player`: publish player names as `"Player"`.
    pub privacy_players: bool,
    /// `sv_privacy_join_epoch`: raising it regenerates the server's join ID.
    pub join_id_epoch: u32,
    /// `sets locale`: one BCP 47 tag, empty when not set.
    pub locale: String,
    pub signature_hex: String,
}

/// LAN UDP server discovered via `LMP2` `Discover` broadcast.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LanServerEntry {
    pub addr: SocketAddr,
    pub name: String,
    pub profile: ServerProfile,
    pub players: u16,
    pub max_players: u16,
}

impl SignedHeartbeat {
    /// Builds and signs a public (`whitelisted = false`) heartbeat using the server's Ed25519 identity.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        identity: &PlayerIdentity,
        name: impl Into<String>,
        endpoint: impl Into<String>,
        profile: ServerProfile,
        players: u16,
        max_players: u16,
        tags: Vec<String>,
        timestamp_unix: u64,
    ) -> Self {
        Self::sign_with_whitelist(
            identity,
            name,
            endpoint,
            profile,
            players,
            max_players,
            tags,
            false,
            timestamp_unix,
        )
    }

    /// Builds and signs a heartbeat including the cryptographically authenticated `whitelisted` flag.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_whitelist(
        identity: &PlayerIdentity,
        name: impl Into<String>,
        endpoint: impl Into<String>,
        profile: ServerProfile,
        players: u16,
        max_players: u16,
        tags: Vec<String>,
        whitelisted: bool,
        timestamp_unix: u64,
    ) -> Self {
        Self::sign_with_metadata(
            identity,
            name,
            endpoint,
            profile,
            players,
            max_players,
            tags,
            whitelisted,
            ServerMetadata::default(),
            timestamp_unix,
        )
    }

    /// Builds and signs a heartbeat including `whitelisted` and optional showcase [`ServerMetadata`].
    ///
    /// When all metadata fields are `None`, the Ed25519 digest is byte-for-byte identical to
    /// 1.x heartbeats (`sign` / `sign_with_whitelist`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_metadata(
        identity: &PlayerIdentity,
        name: impl Into<String>,
        endpoint: impl Into<String>,
        profile: ServerProfile,
        players: u16,
        max_players: u16,
        tags: Vec<String>,
        whitelisted: bool,
        metadata: ServerMetadata,
        timestamp_unix: u64,
    ) -> Self {
        Self::sign_with_privacy(
            identity,
            name,
            endpoint,
            profile,
            players,
            max_players,
            tags,
            whitelisted,
            metadata,
            ServerPrivacy::default(),
            timestamp_unix,
        )
    }

    /// Builds and signs a heartbeat including showcase metadata and [`ServerPrivacy`] settings.
    ///
    /// With default privacy the digest is byte-for-byte identical to [`Self::sign_with_metadata`],
    /// so servers that never set `sv_privacy*` stay compatible with older masterlists.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_privacy(
        identity: &PlayerIdentity,
        name: impl Into<String>,
        endpoint: impl Into<String>,
        profile: ServerProfile,
        players: u16,
        max_players: u16,
        tags: Vec<String>,
        whitelisted: bool,
        metadata: ServerMetadata,
        privacy: ServerPrivacy,
        timestamp_unix: u64,
    ) -> Self {
        Self::sign_with_locale(
            identity,
            name,
            endpoint,
            profile,
            players,
            max_players,
            tags,
            whitelisted,
            metadata,
            privacy,
            ServerLocale::default(),
            timestamp_unix,
        )
    }

    /// Builds and signs a heartbeat including metadata, privacy and [`ServerLocale`].
    ///
    /// With an empty locale the digest is byte-for-byte identical to [`Self::sign_with_privacy`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_locale(
        identity: &PlayerIdentity,
        name: impl Into<String>,
        endpoint: impl Into<String>,
        profile: ServerProfile,
        players: u16,
        max_players: u16,
        tags: Vec<String>,
        whitelisted: bool,
        metadata: ServerMetadata,
        privacy: ServerPrivacy,
        locale: ServerLocale,
        timestamp_unix: u64,
    ) -> Self {
        let pubkey = identity.verifying_key_bytes();
        let server_id = identity.id().as_str().to_owned();
        let ed25519_pub_hex = encode_hex(&pubkey);
        let name = name.into();
        let endpoint = endpoint.into();
        let digest = heartbeat_digest(
            &server_id,
            &pubkey,
            &name,
            &endpoint,
            profile,
            players,
            max_players,
            &tags,
            whitelisted,
            &metadata,
            privacy,
            &locale,
            timestamp_unix,
        );
        let sig = identity.sign(&digest);
        Self {
            server_id,
            ed25519_pub_hex,
            name,
            endpoint,
            profile,
            players,
            max_players,
            tags,
            whitelisted,
            timestamp_unix,
            icon_url: metadata.icon_url,
            banner_url: metadata.banner_url,
            description: metadata.description,
            website: metadata.website,
            discord: metadata.discord,
            privacy: privacy.hide_endpoint,
            privacy_players: privacy.hide_player_names,
            join_id_epoch: privacy.join_id_epoch,
            locale: locale.tag,
            signature_hex: encode_hex(&sig),
        }
    }

    /// The signed [`ServerPrivacy`] settings carried by this heartbeat.
    pub fn privacy_settings(&self) -> ServerPrivacy {
        ServerPrivacy {
            hide_endpoint: self.privacy,
            hide_player_names: self.privacy_players,
            join_id_epoch: self.join_id_epoch,
        }
    }

    /// The signed [`ServerLocale`] as sent (not normalized: use [`ServerLocale::sanitized`]).
    pub fn locale_settings(&self) -> ServerLocale {
        ServerLocale {
            tag: self.locale.clone(),
        }
    }

    /// Strictly verifies the Ed25519 signature, `cta:` ID derivation, and timestamp skew.
    pub fn verify(&self, now_unix: u64) -> Result<(), &'static str> {
        if self.name.is_empty() || self.name.len() > 128 {
            return Err("invalid server name length");
        }
        if self.endpoint.is_empty() || self.endpoint.len() > 128 {
            return Err("invalid server endpoint length");
        }
        if self.tags.len() > 16 || self.tags.iter().any(|t| t.len() > 32) {
            return Err("too many or oversized tags");
        }
        if self.locale.len() > MAX_LOCALE_VALUE_LEN {
            return Err("oversized locale");
        }
        let skew = now_unix.abs_diff(self.timestamp_unix);
        if skew > HEARTBEAT_MAX_SKEW_SECS {
            return Err("heartbeat timestamp outside allowed skew window");
        }
        let pubkey =
            decode_hex_fixed::<32>(&self.ed25519_pub_hex).ok_or("invalid ed25519_pub_hex")?;
        let sig = decode_hex_fixed::<64>(&self.signature_hex).ok_or("invalid signature_hex")?;
        let derived_id = PlayerIdentityId::from_pubkey(&pubkey);
        if !derived_id.as_str().eq_ignore_ascii_case(&self.server_id) {
            return Err("server_id does not match ed25519 public key");
        }
        let metadata = ServerMetadata {
            icon_url: self.icon_url.clone(),
            banner_url: self.banner_url.clone(),
            description: self.description.clone(),
            website: self.website.clone(),
            discord: self.discord.clone(),
        };
        let digest = heartbeat_digest(
            derived_id.as_str(),
            &pubkey,
            &self.name,
            &self.endpoint,
            self.profile,
            self.players,
            self.max_players,
            &self.tags,
            self.whitelisted,
            &metadata,
            self.privacy_settings(),
            &self.locale_settings(),
            self.timestamp_unix,
        );
        if !verify_ed25519_strict(&pubkey, &digest, &sig) {
            return Err("invalid Ed25519 heartbeat signature");
        }
        Ok(())
    }

    /// Converts a verified heartbeat into a public [`ServerListing`], strictly sanitizing
    /// optional showcase metadata (stripping unsafe/non-HTTPS/SSRF/oversized URLs).
    pub fn to_listing(&self, last_seen_unix: u64) -> ServerListing {
        let mut tags = self.tags.clone();
        if self.whitelisted
            && !tags.iter().any(|t| t.eq_ignore_ascii_case("whitelisted"))
            && tags.len() < 16
        {
            tags.push("whitelisted".to_owned());
        }
        let meta = ServerMetadata {
            icon_url: self.icon_url.clone(),
            banner_url: self.banner_url.clone(),
            description: self.description.clone(),
            website: self.website.clone(),
            discord: self.discord.clone(),
        }
        .sanitized();
        ServerListing {
            server_id: self.server_id.to_ascii_lowercase(),
            name: self.name.clone(),
            endpoint: self.endpoint.clone(),
            profile: self.profile,
            players: self.players,
            max_players: self.max_players,
            tags,
            last_seen_unix,
            icon_url: meta.icon_url,
            banner_url: meta.banner_url,
            description: meta.description,
            website: meta.website,
            discord: meta.discord,
        }
    }

    /// Serializes this heartbeat to compact JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(384);
        out.push('{');
        push_kv_str(&mut out, "server_id", &self.server_id, true);
        push_kv_str(&mut out, "ed25519_pub_hex", &self.ed25519_pub_hex, false);
        push_kv_str(&mut out, "name", &self.name, false);
        push_kv_str(&mut out, "endpoint", &self.endpoint, false);
        push_kv_str(&mut out, "profile", self.profile.as_str(), false);
        out.push_str(&format!(
            ",\"players\":{},\"max_players\":{},\"tags\":[",
            self.players, self.max_players
        ));
        for (i, t) in self.tags.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, t);
        }
        out.push_str(&format!(
            "],\"whitelisted\":{},\"timestamp_unix\":{}",
            self.whitelisted, self.timestamp_unix
        ));
        if let Some(ref v) = self.icon_url {
            push_kv_str(&mut out, "icon_url", v, false);
        }
        if let Some(ref v) = self.banner_url {
            push_kv_str(&mut out, "banner_url", v, false);
        }
        if let Some(ref v) = self.description {
            push_kv_str(&mut out, "description", v, false);
        }
        if let Some(ref v) = self.website {
            push_kv_str(&mut out, "website", v, false);
        }
        if let Some(ref v) = self.discord {
            push_kv_str(&mut out, "discord", v, false);
        }
        // Privacy fields are only emitted when set, so default heartbeats stay byte-identical.
        if self.privacy {
            out.push_str(",\"privacy\":true");
        }
        if self.privacy_players {
            out.push_str(",\"privacy_players\":true");
        }
        if self.join_id_epoch != 0 {
            out.push_str(&format!(",\"join_id_epoch\":{}", self.join_id_epoch));
        }
        // The locale too: only when set.
        if !self.locale.is_empty() {
            out.push_str(",\"locale\":");
            push_json_str(&mut out, &self.locale);
        }
        push_kv_str(&mut out, "signature_hex", &self.signature_hex, false);
        out.push('}');
        out
    }

    /// Parses a [`SignedHeartbeat`] from JSON.
    pub fn parse_json(text: &str) -> Result<Self, String> {
        let mut p = JsonReader::new(text);
        p.skip_ws();
        p.expect('{')?;
        let mut server_id = String::new();
        let mut ed25519_pub_hex = String::new();
        let mut name = String::new();
        let mut endpoint = String::new();
        let mut profile = ServerProfile::High;
        let mut players = 0u16;
        let mut max_players = 0u16;
        let mut tags = Vec::new();
        let mut whitelisted = false;
        let mut timestamp_unix = 0u64;
        let mut icon_url = None;
        let mut banner_url = None;
        let mut description = None;
        let mut website = None;
        let mut discord = None;
        let mut privacy = false;
        let mut privacy_players = false;
        let mut join_id_epoch = 0u32;
        let mut locale = String::new();
        let mut signature_hex = String::new();

        p.skip_ws();
        if p.peek() != Some('}') {
            loop {
                p.skip_ws();
                let key = p.read_string()?;
                p.skip_ws();
                p.expect(':')?;
                p.skip_ws();
                match key.as_str() {
                    "server_id" => server_id = p.read_string()?,
                    "ed25519_pub_hex" => ed25519_pub_hex = p.read_string()?,
                    "name" => name = p.read_string()?,
                    "endpoint" => endpoint = p.read_string()?,
                    "profile" => {
                        let s = p.read_string()?;
                        profile = s.parse::<ServerProfile>().map_err(|e| e.to_owned())?;
                    }
                    "players" => {
                        players = u16::try_from(p.read_u64()?)
                            .map_err(|_| "players exceeds u16::MAX".to_owned())?;
                    }
                    "max_players" => {
                        max_players = u16::try_from(p.read_u64()?)
                            .map_err(|_| "max_players exceeds u16::MAX".to_owned())?;
                    }
                    "tags" => tags = p.read_string_array()?,
                    "whitelisted" => whitelisted = p.read_bool()?,
                    "timestamp_unix" => timestamp_unix = p.read_u64()?,
                    "icon_url" => icon_url = p.read_optional_string()?,
                    "banner_url" => banner_url = p.read_optional_string()?,
                    "description" => description = p.read_optional_string()?,
                    "website" => website = p.read_optional_string()?,
                    "discord" => discord = p.read_optional_string()?,
                    "privacy" => privacy = p.read_bool()?,
                    "privacy_players" => privacy_players = p.read_bool()?,
                    "join_id_epoch" => {
                        join_id_epoch = u32::try_from(p.read_u64()?)
                            .map_err(|_| "join_id_epoch exceeds u32::MAX".to_owned())?;
                    }
                    "locale" => locale = p.read_string()?,
                    "signature_hex" => signature_hex = p.read_string()?,
                    _ => p.skip_value()?,
                }
                p.skip_ws();
                match p.peek() {
                    Some(',') => p.advance(),
                    Some('}') => break,
                    other => return Err(format!("expected ',' or '}}', got {other:?}")),
                }
            }
        }
        p.expect('}')?;
        Ok(Self {
            server_id,
            ed25519_pub_hex,
            name,
            endpoint,
            profile,
            players,
            max_players,
            tags,
            whitelisted,
            timestamp_unix,
            icon_url,
            banner_url,
            description,
            website,
            discord,
            privacy,
            privacy_players,
            join_id_epoch,
            locale,
            signature_hex,
        })
    }
}

/// Serializes a slice of [`ServerListing`]s to JSON (`GET /v1/servers` body).
pub fn encode_server_listings_json(servers: &[ServerListing]) -> String {
    encode_server_listings_json_verified(servers, &|_| false)
}

/// Like [`encode_server_listings_json`], adding `"verified":true` to every listing the
/// directory owner has verified (`is_verified`). Only the directory can set the field: nothing a
/// server sends in its heartbeat ends up in it.
pub fn encode_server_listings_json_verified(
    servers: &[ServerListing],
    is_verified: &dyn Fn(&ServerListing) -> bool,
) -> String {
    encode_server_listings_json_with(servers, &|s| {
        if is_verified(s) {
            ",\"verified\":true".to_owned()
        } else {
            String::new()
        }
    })
}

/// Like [`encode_server_listings_json`], appending `extra_fields(listing)` to each object.
/// The closure must return either an empty string or already-escaped JSON members that start
/// with `,` (for example `,"verified":true`). The directory uses this for fields only it can set.
pub fn encode_server_listings_json_with(
    servers: &[ServerListing],
    extra_fields: &dyn Fn(&ServerListing) -> String,
) -> String {
    let mut out = String::from("[");
    for (idx, s) in servers.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        push_kv_str(&mut out, "server_id", &s.server_id, true);
        push_kv_str(&mut out, "name", &s.name, false);
        push_kv_str(&mut out, "endpoint", &s.endpoint, false);
        push_kv_str(&mut out, "profile", s.profile.as_str(), false);
        out.push_str(&format!(
            ",\"players\":{},\"max_players\":{},\"tags\":[",
            s.players, s.max_players
        ));
        for (i, t) in s.tags.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, t);
        }
        out.push_str(&format!(
            "],\"whitelisted\":{},\"last_seen_unix\":{}",
            s.is_whitelisted(),
            s.last_seen_unix
        ));
        if let Some(ref v) = s.icon_url {
            push_kv_str(&mut out, "icon_url", v, false);
        }
        if let Some(ref v) = s.banner_url {
            push_kv_str(&mut out, "banner_url", v, false);
        }
        if let Some(ref v) = s.description {
            push_kv_str(&mut out, "description", v, false);
        }
        if let Some(ref v) = s.website {
            push_kv_str(&mut out, "website", v, false);
        }
        if let Some(ref v) = s.discord {
            push_kv_str(&mut out, "discord", v, false);
        }
        out.push_str(&extra_fields(s));
        out.push('}');
    }
    out.push(']');
    out
}

/// Endpoints of the listings a `GET /v1/servers` body marks `"verified":true`. A body that does
/// not parse yields none.
pub fn parse_verified_endpoints_json(text: &str) -> Vec<String> {
    fn inner(text: &str) -> Result<Vec<String>, String> {
        let mut p = JsonReader::new(text);
        let mut out = Vec::new();
        p.skip_ws();
        p.expect('[')?;
        p.skip_ws();
        if p.peek() == Some(']') {
            return Ok(out);
        }
        loop {
            p.skip_ws();
            p.expect('{')?;
            let mut endpoint = String::new();
            let mut verified = false;
            p.skip_ws();
            if p.peek() != Some('}') {
                loop {
                    p.skip_ws();
                    let key = p.read_string()?;
                    p.skip_ws();
                    p.expect(':')?;
                    p.skip_ws();
                    match key.as_str() {
                        "endpoint" => endpoint = p.read_string()?,
                        "verified" => verified = p.read_bool()?,
                        _ => p.skip_value()?,
                    }
                    p.skip_ws();
                    match p.peek() {
                        Some(',') => p.advance(),
                        Some('}') => break,
                        other => return Err(format!("expected ',' or '}}', got {other:?}")),
                    }
                }
            }
            p.expect('}')?;
            if verified && !endpoint.is_empty() && out.len() < 4096 {
                out.push(endpoint);
            }
            p.skip_ws();
            match p.peek() {
                Some(',') => p.advance(),
                _ => break,
            }
        }
        Ok(out)
    }
    inner(text).unwrap_or_default()
}

/// Parses a JSON array of [`ServerListing`]s returned by `GET /v1/servers`.
pub fn parse_server_listings_json(text: &str) -> Result<Vec<ServerListing>, String> {
    parse_server_listings_with_links(text, |_| None)
}

/// Clients that support private listings can supply a validator for public join URLs.
/// Other clients keep the empty endpoint and never pass a URL to a socket.
pub fn parse_server_listings_with_links(
    text: &str,
    accept_link: impl Fn(&str) -> Option<String>,
) -> Result<Vec<ServerListing>, String> {
    let mut p = JsonReader::new(text);
    p.skip_ws();
    p.expect('[')?;
    let mut out = Vec::new();
    p.skip_ws();
    if p.peek() == Some(']') {
        p.advance();
        return Ok(out);
    }
    loop {
        p.skip_ws();
        p.expect('{')?;
        let mut server_id = String::new();
        let mut name = String::new();
        let mut endpoint = String::new();
        let mut join_url = None;
        let mut private = false;
        let mut profile = ServerProfile::High;
        let mut players = 0u16;
        let mut max_players = 0u16;
        let mut tags = Vec::new();
        let mut whitelisted = false;
        let mut last_seen_unix = 0u64;
        let mut icon_url = None;
        let mut banner_url = None;
        let mut description = None;
        let mut website = None;
        let mut discord = None;

        p.skip_ws();
        if p.peek() != Some('}') {
            loop {
                p.skip_ws();
                let key = p.read_string()?;
                p.skip_ws();
                p.expect(':')?;
                p.skip_ws();
                match key.as_str() {
                    "server_id" => server_id = p.read_string()?,
                    "name" => name = p.read_string()?,
                    "endpoint" => endpoint = p.read_string()?,
                    "join_url" => join_url = p.read_optional_string()?,
                    "privacy" => private = p.read_bool()?,
                    "profile" => {
                        let s = p.read_string()?;
                        profile = s.parse::<ServerProfile>().map_err(|e| e.to_owned())?;
                    }
                    "players" => {
                        players = u16::try_from(p.read_u64()?)
                            .map_err(|_| "players exceeds u16::MAX".to_owned())?;
                    }
                    "max_players" => {
                        max_players = u16::try_from(p.read_u64()?)
                            .map_err(|_| "max_players exceeds u16::MAX".to_owned())?;
                    }
                    "tags" => tags = p.read_string_array()?,
                    "whitelisted" => whitelisted = p.read_bool()?,
                    "last_seen_unix" => last_seen_unix = p.read_u64()?,
                    "icon_url" => icon_url = p.read_optional_string()?,
                    "banner_url" => banner_url = p.read_optional_string()?,
                    "description" => description = p.read_optional_string()?,
                    "website" => website = p.read_optional_string()?,
                    "discord" => discord = p.read_optional_string()?,
                    _ => p.skip_value()?,
                }
                p.skip_ws();
                match p.peek() {
                    Some(',') => p.advance(),
                    Some('}') => break,
                    other => return Err(format!("expected ',' or '}}', got {other:?}")),
                }
            }
        }
        p.expect('}')?;
        if whitelisted
            && !tags.iter().any(|t| t.eq_ignore_ascii_case("whitelisted"))
            && tags.len() < 16
        {
            tags.push("whitelisted".to_owned());
        }
        if out.len() >= 4096 {
            return Err("too many server listings".to_owned());
        }
        if private {
            endpoint = join_url.as_deref().and_then(&accept_link).unwrap_or_default();
        }
        let meta = ServerMetadata {
            icon_url,
            banner_url,
            description,
            website,
            discord,
        }
        .sanitized();
        out.push(ServerListing {
            server_id,
            name,
            endpoint,
            profile,
            players,
            max_players,
            tags,
            last_seen_unix,
            icon_url: meta.icon_url,
            banner_url: meta.banner_url,
            description: meta.description,
            website: meta.website,
            discord: meta.discord,
        });
        p.skip_ws();
        match p.peek() {
            Some(',') => p.advance(),
            Some(']') => {
                p.advance();
                break;
            }
            other => return Err(format!("expected ',' or ']', got {other:?}")),
        }
    }
    Ok(out)
}

/// Broadcasts an `LMP2` LAN discovery probe to `target` (e.g. `255.255.255.255:30120` or
/// `127.0.0.1:<port>`) and collects all responding servers within `timeout`.
pub fn discover_lan_servers(
    target: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<LanServerEntry>> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_broadcast(true)?;
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;

    let nonce =
        generate_random_8().map_err(|e| io::Error::other(format!("OS CSPRNG failure: {e}")))?;
    let probe = encode_discover_request(nonce);
    sock.send_to(&probe, target)?;

    let mut found = Vec::new();
    let mut buf = [0u8; 512];
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((len, src)) => {
                if let Ok(Lmp2Frame::DiscoverResponse {
                    nonce: resp_nonce,
                    profile,
                    players,
                    max_players,
                    name,
                }) = parse_lmp2_frame(&buf[..len])
                    && resp_nonce == nonce
                    && !found.iter().any(|e: &LanServerEntry| e.addr == src)
                {
                    found.push(LanServerEntry {
                        addr: src,
                        name,
                        profile,
                        players,
                        max_players,
                    });
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(found)
}

/// Validates and sanitizes an optional public `https://` URL (`icon_url`, `banner_url`, `website`).
///
/// Rejects non-`https://` schemes (`http:`, `javascript:`, `data:`, etc.), oversized URLs,
/// control/whitespace/HTML-unsafe characters, userinfo (`@`), and SSRF targets (loopback,
/// RFC 1918 private, link-local, CGNAT, ULA, IPv4-mapped IPv6, obfuscated numeric IPs,
/// `localhost`, `.local`, `.internal`, `.lan`, `.arpa`).
pub fn sanitize_https_public_url(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return None;
    }
    if !trimmed.bytes().all(|b| {
        (0x21..=0x7e).contains(&b) && !matches!(b, b'<' | b'>' | b'"' | b'\'' | b'`' | b'\\')
    }) {
        return None;
    }
    if trimmed.len() <= 8 || !trimmed[..8].eq_ignore_ascii_case("https://") {
        return None;
    }
    let after_scheme = &trimmed[8..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let tail = &after_scheme[authority_end..];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = split_url_host_port(authority)?;
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let num = p.parse::<u16>().ok()?;
        if num == 0 {
            return None;
        }
    }
    if !is_public_url_host(host) {
        return None;
    }
    Some(format!("https://{authority}{tail}"))
}

/// Validates and sanitizes an optional Discord invite URL (`https://discord.gg/<code>` or
/// `https://discord.com/invite/<code>`, `<= 128` chars).
pub fn sanitize_discord_invite_url(raw: &str) -> Option<String> {
    let url = sanitize_https_public_url(raw, MAX_SERVER_DISCORD_URL_LEN)?;
    let rest = &url[8..];
    let (authority, path) = rest.split_once('/')?;
    if path.contains('?') || path.contains('#') {
        return None;
    }
    let host = authority.to_ascii_lowercase();
    let trimmed_path = path.trim_end_matches('/');
    let code = if host == "discord.gg" {
        trimmed_path
    } else if host == "discord.com" {
        trimmed_path.strip_prefix("invite/")?
    } else {
        return None;
    };
    if code.is_empty()
        || code.len() > 64
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    if host == "discord.gg" {
        Some(format!("https://discord.gg/{code}"))
    } else {
        Some(format!("https://discord.com/invite/{code}"))
    }
}

/// Sanitizes an optional plain-text server description (`<= 500` Unicode scalar chars).
///
/// Strips control characters and Unicode BiDi/zero-width override markers, collapses newlines/tabs
/// to spaces, and returns `None` if empty after trimming.
pub fn sanitize_server_description(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(MAX_SERVER_DESCRIPTION_CHARS));
    let mut count = 0usize;
    let mut prev_ws = true;
    for ch in raw.chars() {
        if count >= MAX_SERVER_DESCRIPTION_CHARS {
            break;
        }
        if matches!(
            ch,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        ) {
            continue;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' || ch == ' ' {
            if !prev_ws {
                out.push(' ');
                count += 1;
                prev_ws = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
        count += 1;
        prev_ws = false;
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn split_url_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_open.split_once(']')?;
        if ipv6.is_empty() {
            return None;
        }
        if tail.is_empty() {
            Some((authority, None))
        } else if let Some(port) = tail.strip_prefix(':') {
            Some((&authority[..=ipv6.len() + 1], Some(port)))
        } else {
            None
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        Some((h, Some(p)))
    } else {
        Some((authority, None))
    }
}

fn is_public_url_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let Ok(v6) = inner.parse::<Ipv6Addr>() else {
            return false;
        };
        return is_globally_routable_ip(IpAddr::V6(v6));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_globally_routable_ip(ip);
    }
    let clean = host.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || !clean.contains('.') {
        return false;
    }
    if clean == "localhost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
        || clean.ends_with(".lan")
        || clean.ends_with(".arpa")
    {
        return false;
    }
    let labels: Vec<&str> = clean.split('.').collect();
    if labels.iter().all(|lbl| is_numeric_ip_label(lbl)) {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    labels.iter().all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn is_numeric_ip_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label.strip_prefix("0x") {
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        label.bytes().all(|b| b.is_ascii_digit())
    }
}

fn is_globally_routable_ip(ip: IpAddr) -> bool {
    let canon = match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
    };
    match canon {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_this_network = octets[0] == 0;
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
            let is_benchmark = octets[0] == 198 && (octets[1] & 0xfe) == 18;
            let is_reserved = octets[0] >= 240;
            !(is_this_network
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_cgnat
                || is_ietf_protocol
                || is_benchmark
                || is_reserved)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_ipv4_compat = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            let is_ipv4_translated = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0xffff
                && segs[5] == 0;
            let is_6to4 = segs[0] == 0x2002;
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            let is_nat64 = (segs[0] == 0x0064 && segs[1] == 0xff9b)
                && ((segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0)
                    || segs[2] == 0x0001);
            let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            let is_teredo_or_ietf = segs[0] == 0x2001 && (segs[1] & 0xfe00) == 0;
            let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8;
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || is_ipv4_compat
                || is_ipv4_translated
                || is_6to4
                || is_ula
                || is_link_local
                || is_site_local
                || is_nat64
                || is_discard
                || is_teredo_or_ietf
                || is_documentation)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn heartbeat_digest(
    server_id: &str,
    pubkey: &[u8; 32],
    name: &str,
    endpoint: &str,
    profile: ServerProfile,
    players: u16,
    max_players: u16,
    tags: &[String],
    whitelisted: bool,
    metadata: &ServerMetadata,
    privacy: ServerPrivacy,
    locale: &ServerLocale,
    timestamp_unix: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"LMP2-masterlist-heartbeat-v1");
    h.update(server_id.as_bytes());
    h.update(pubkey);
    h.update(&(name.len() as u16).to_le_bytes());
    h.update(name.as_bytes());
    h.update(&(endpoint.len() as u16).to_le_bytes());
    h.update(endpoint.as_bytes());
    h.update(&[profile.as_u8()]);
    h.update(&players.to_le_bytes());
    h.update(&max_players.to_le_bytes());
    h.update(&(tags.len() as u16).to_le_bytes());
    for tag in tags {
        h.update(&(tag.len() as u16).to_le_bytes());
        h.update(tag.as_bytes());
    }
    h.update(&[u8::from(whitelisted)]);
    h.update(&timestamp_unix.to_le_bytes());
    // Preserve exact 1.x Ed25519 digest bytes when all optional showcase metadata fields are absent.
    if metadata.is_any_some() {
        h.update(b"LMP2-masterlist-meta-v1");
        for opt in [
            metadata.icon_url.as_deref(),
            metadata.banner_url.as_deref(),
            metadata.description.as_deref(),
            metadata.website.as_deref(),
            metadata.discord.as_deref(),
        ] {
            match opt {
                Some(v) => {
                    h.update(&[1]);
                    h.update(&(v.len() as u32).to_le_bytes());
                    h.update(v.as_bytes());
                }
                None => {
                    h.update(&[0]);
                }
            }
        }
    }
    // Same rule for privacy: absent (all default) leaves the 1.x / 2.0 digest untouched.
    if !privacy.is_default() {
        h.update(b"LMP2-masterlist-privacy-v1");
        h.update(&[
            u8::from(privacy.hide_endpoint),
            u8::from(privacy.hide_player_names),
        ]);
        h.update(&privacy.join_id_epoch.to_le_bytes());
    }
    // And for the locale: a server that sets none keeps its old digest.
    if !locale.is_default() {
        h.update(b"LMP2-masterlist-locale-v1");
        h.update(&(locale.tag.len() as u16).to_le_bytes());
        h.update(locale.tag.as_bytes());
    }
    *h.finalize().as_bytes()
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_val(bytes[i * 2])?;
        let lo = hex_val(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn push_kv_str(out: &mut String, key: &str, val: &str, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
    push_json_str(out, val);
}

pub(crate) fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(crate) struct JsonReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonReader<'a> {
    pub(crate) fn new(s: &'a str) -> Self {
        Self {
            bytes: s.trim_start_matches('\u{FEFF}').as_bytes(),
            pos: 0,
        }
    }

    pub(crate) fn peek(&self) -> Option<char> {
        self.bytes.get(self.pos).map(|&b| b as char)
    }

    pub(crate) fn advance(&mut self) {
        if self.pos < self.bytes.len() {
            self.pos += 1;
        }
    }

    pub(crate) fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c.is_ascii_whitespace() {
                self.advance();
            } else {
                break;
            }
        }
    }

    pub(crate) fn expect(&mut self, expected: char) -> Result<(), String> {
        match self.peek() {
            Some(c) if c == expected => {
                self.advance();
                Ok(())
            }
            other => Err(format!("expected '{expected}', got {other:?}")),
        }
    }

    pub(crate) fn read_bool(&mut self) -> Result<bool, String> {
        self.skip_ws();
        let rest = &self.bytes[self.pos..];
        if rest.starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if rest.starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err("expected JSON boolean".to_owned())
        }
    }

    fn read_optional_string(&mut self) -> Result<Option<String>, String> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            return Ok(None);
        }
        self.read_string().map(Some)
    }

    pub(crate) fn read_string(&mut self) -> Result<String, String> {
        const MAX_JSON_STRING_BYTES: usize = 4096;
        self.expect('"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape".to_owned());
                    }
                    if out.len().saturating_add(1) > MAX_JSON_STRING_BYTES {
                        return Err("JSON string exceeds length limit".to_owned());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'u' => {
                            let hi = self.read_hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("unpaired surrogate escape".to_owned());
                                }
                                self.pos += 2;
                                let lo = self.read_hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("invalid surrogate pair".to_owned());
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            let c = char::from_u32(cp)
                                .ok_or_else(|| "invalid unicode escape".to_owned())?;
                            if out.len() + c.len_utf8() > MAX_JSON_STRING_BYTES {
                                return Err("JSON string exceeds length limit".to_owned());
                            }
                            out.push(c);
                        }
                        _ => return Err("unsupported escape".to_owned()),
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let max_chunk_end = start
                        .saturating_add(MAX_JSON_STRING_BYTES.saturating_sub(out.len()) + 1)
                        .min(self.bytes.len());
                    while self.pos < max_chunk_end
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                    {
                        self.pos += 1;
                    }
                    let chunk_len = self.pos - start;
                    if out.len().saturating_add(chunk_len) > MAX_JSON_STRING_BYTES {
                        return Err("JSON string exceeds length limit".to_owned());
                    }
                    let s = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid UTF-8")?;
                    out.push_str(s);
                }
            }
        }
        Err("unterminated string".to_owned())
    }

    fn read_hex4(&mut self) -> Result<u32, String> {
        let h = self
            .bytes
            .get(self.pos..self.pos + 4)
            .filter(|b| b.iter().all(u8::is_ascii_hexdigit))
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .ok_or_else(|| "invalid \\u escape".to_owned())?;
        self.pos += 4;
        Ok(h)
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.advance();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err("expected integer".to_owned());
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "bad int")?;
        s.parse::<u64>().map_err(|_| format!("invalid u64 '{s}'"))
    }

    fn read_string_array(&mut self) -> Result<Vec<String>, String> {
        self.expect('[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') {
            self.advance();
            return Ok(items);
        }
        loop {
            if items.len() >= 128 {
                return Err("JSON string array exceeds limit".to_owned());
            }
            self.skip_ws();
            items.push(self.read_string()?);
            self.skip_ws();
            match self.peek() {
                Some(',') => self.advance(),
                Some(']') => {
                    self.advance();
                    break;
                }
                other => return Err(format!("expected ',' or ']', got {other:?}")),
            }
        }
        Ok(items)
    }

    pub(crate) fn skip_value(&mut self) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            Some('"') => {
                let _ = self.read_string()?;
                Ok(())
            }
            Some('[' | '{') => {
                // Iterative (no recursion) so deeply nested input cannot overflow the stack.
                let mut depth = 0usize;
                loop {
                    match self.peek() {
                        None => return Err("unterminated JSON value".to_owned()),
                        Some('"') => {
                            self.read_string()?;
                            continue;
                        }
                        Some('[' | '{') => depth += 1,
                        Some(']' | '}') => depth -= 1,
                        _ => {}
                    }
                    self.advance();
                    if depth == 0 {
                        return Ok(());
                    }
                }
            }
            Some(c) if c.is_ascii_alphanumeric() || c == '-' => {
                while let Some(ch) = self.peek() {
                    if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '+' | '-') {
                        self.advance();
                    } else {
                        break;
                    }
                }
                Ok(())
            }
            other => Err(format!("unexpected JSON value {other:?}")),
        }
    }
}
