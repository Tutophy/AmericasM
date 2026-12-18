//! Core wire protocol types shared between `americasm-proto` clients and `americasm-server`.

use std::fmt;
use std::str::FromStr;

use crate::state_bag::StateBagDelta;
use crate::sync::{
    AnimSync, CharacterCreateRequest, CharacterResult, DamageAck, DoorState, OwnershipTransfer,
    PlayerDied, ServerRespawn, ShopAppearanceRequest, VehicleState, VoiceFrame, WeaponFireEvent,
    WorldEnvState,
};

/// 4-byte UDP packet magic header (`LMP1`).
pub const PROTOCOL_MAGIC: [u8; 4] = *b"LMP1";

/// Current wire protocol version.
///
/// Crossplay rule: this number is **not** bumped for additive changes (new message tags, new
/// trailing fields, new `NetEvent` names). Those ride on capability bits and
/// [`crate::compat::WIRE_SCHEMA_REV`]. A bump is reserved for a change that an older peer cannot
/// skip, and the previous number must then stay inside the supported window below.
pub const PROTOCOL_VERSION: u8 = 2;

/// Oldest wire protocol version this build still accepts in packet headers and `Hello`.
pub const MIN_SUPPORTED_PROTOCOL_VERSION: u8 = 2;

/// True when `version` falls inside `MIN_SUPPORTED_PROTOCOL_VERSION..=PROTOCOL_VERSION`.
#[inline]
pub const fn protocol_version_supported(version: u8) -> bool {
    version >= MIN_SUPPORTED_PROTOCOL_VERSION && version <= PROTOCOL_VERSION
}

/// Default UDP server port.
pub const DEFAULT_PORT: u16 = 30120;

/// Default player cap for the `standard` server profile.
pub const STANDARD_DEFAULT_MAX_PLAYERS: u16 = 32;

/// Default player cap for the `high` server profile.
pub const HIGH_DEFAULT_MAX_PLAYERS: u16 = 64;

/// Default server player cap (matches [`ServerProfile::High`]).
pub const DEFAULT_MAX_PLAYERS: u16 = HIGH_DEFAULT_MAX_PLAYERS;

/// Hard upper bound for configurable server `max_players`.
pub const MAX_ALLOWED_PLAYERS: u16 = 1024;

/// Target safe UDP datagram size ceiling (well below 1500 B Ethernet MTU and IPv6 1280 B min MTU).
pub const MAX_PACKET_SIZE: usize = 1200;

/// Fixed wire size of a single encoded [`PlayerState`].
pub const PLAYER_STATE_WIRE_SIZE: usize = 83;

/// Fixed wire size of the packet header (`magic(4) + ver(1) + flags(1) + seq(4) + ack(4) + ack_bits(4)`).
pub const PACKET_HEADER_SIZE: usize = 18;

/// Maximum number of [`PlayerState`] records per `StateSnapshot` datagram so every
/// datagram stays strictly under [`MAX_PACKET_SIZE`] (`18 + 10 + 14 * 83 = 1190 <= 1200`).
pub const MAX_STATES_PER_SNAPSHOT_PACKET: usize = 14;

/// Maximum UTF-8 byte length for nicknames, server names, chat messages, and event names.
pub const MAX_STRING_LEN: usize = 256;

/// Maximum byte length for a `NetEvent` payload (fits comfortably inside one datagram).
pub const MAX_EVENT_PAYLOAD_LEN: usize = 900;

/// Maximum resource names included in `ServerInfo`.
pub const MAX_RESOURCES_IN_WELCOME: usize = 64;

/// Maximum existing peers packed directly into a `Welcome` packet; any extra peers are
/// sent as individual `PlayerJoin` reliable messages immediately after `Welcome`.
pub const MAX_PEERS_IN_WELCOME: usize = 8;

/// Shared `NetEvent` name for spawning simulated bots (`[mode: u8, count: u16 LE]`).
pub const EVENT_ADMIN_BOT_ADD: &str = "admin:bot_add";

/// Shared `NetEvent` name for clearing all simulated bots (`[]`).
pub const EVENT_ADMIN_BOT_CLEAR: &str = "admin:bot_clear";

/// Synthetic placeholder NPC model IDs shared by simulated bots and example UI pickers.
pub const NPC_MODELS: &[(&str, u64)] = &[
    ("NPC 01", 0x0000_0000_0000_0001),
    ("NPC 02", 0x0000_0000_0000_0002),
    ("NPC 03", 0x0000_0000_0000_0003),
    ("NPC 04", 0x0000_0000_0000_0004),
    ("NPC 05", 0x0000_0000_0000_0005),
    ("NPC 06", 0x0000_0000_0000_0006),
    ("NPC 07", 0x0000_0000_0000_0007),
    ("NPC 08", 0x0000_0000_0000_0008),
    ("NPC 09", 0x0000_0000_0000_0009),
    ("NPC 10", 0x0000_0000_0000_000a),
    ("NPC 11", 0x0000_0000_0000_000b),
];

/// Returns a deterministic placeholder NPC model ID from [`NPC_MODELS`].
#[inline]
pub const fn npc_model_for_index(index: usize) -> u64 {
    NPC_MODELS[index % NPC_MODELS.len()].1
}

/// Looks up the display label for a hash in [`NPC_MODELS`], if present.
pub fn npc_model_name(hash: u64) -> Option<&'static str> {
    NPC_MODELS
        .iter()
        .find_map(|&(name, h)| (h == hash).then_some(name))
}

/// Player state bitflags (`PlayerState::flags`).
pub mod player_flags {
    pub const IN_VEHICLE: u32 = 1 << 0;
    pub const DEAD: u32 = 1 << 1;
    pub const SPRINTING: u32 = 1 << 2;
    pub const CROUCHING: u32 = 1 << 3;
    pub const AIMING: u32 = 1 << 4;
    /// The game's own jump state is on: from the frame after the jump press to the landing.
    pub const JUMPING: u32 = 1 << 5;
    /// Dropping fast with no jump first (off a roof or a ledge), until it lands.
    pub const FALLING: u32 = 1 << 6;
    /// Vaulting over something low (a fence, a wall under 1.3 m).
    pub const VAULTING: u32 = 1 << 7;
    /// Climbing onto something higher (a ledge, a wall).
    pub const CLIMBING: u32 = 1 << 8;
    /// The movement flags above: in the air or getting over something.
    pub const ACTIONS: u32 = JUMPING | FALLING | VAULTING | CLIMBING;
    /// Still behind the loading screen: the world or the spawn is loading. Other players
    /// don't show this character yet (#164). Older clients ignore the bit.
    pub const LOADING: u32 = 1 << 9;
    /// Staff noclip or spectate (`admin:noclip` / `admin:spectate`): other players leave this
    /// character out. Set by the server only; a client's own bit is dropped.
    pub const STAFF_HIDDEN: u32 = 1 << 10;
    /// Bits that keep a player out of everyone else's world.
    pub const HIDDEN: u32 = LOADING | STAFF_HIDDEN;
    /// Reloading the weapon in hand. Older clients ignore the bit.
    pub const RELOADING: u32 = 1 << 11;
    /// Knocked over (a hit, a fall, a car bump) and lying in a ragdoll, while not down or dead.
    /// Older clients ignore the bit.
    pub const KNOCKED_DOWN: u32 = 1 << 12;
}

/// Whether other players leave this player out of their world: still loading in, staff noclip
/// or spectate, or making a character on the Creator stage.
pub fn hidden_from_others(pos: [f32; 3], flags: u32) -> bool {
    flags & player_flags::HIDDEN != 0 || crate::on_creator_stage(pos)
}

/// Unique per-session player identifier (`0` is reserved for server / none).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PlayerId(pub u16);

impl PlayerId {
    /// Sentinel value representing no player / server-originated messages.
    pub const NONE: Self = Self(0);
    /// Alias for server-originated chat or events.
    pub const SERVER: Self = Self(0);

    #[inline]
    pub const fn raw(self) -> u16 {
        self.0
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

impl From<u16> for PlayerId {
    #[inline]
    fn from(v: u16) -> Self {
        Self(v)
    }
}

impl fmt::Display for PlayerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Server-authoritative networked entity identifier (e.g. synced vehicles).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NetEntityId(pub u32);

impl NetEntityId {
    /// Sentinel value representing no networked entity.
    pub const NONE: Self = Self(0);

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

impl From<u32> for NetEntityId {
    #[inline]
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl fmt::Display for NetEntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Capacity tier profile determining default player capacity and VFS cache budget.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ServerProfile {
    /// Standard capacity tier (`default_max_players = 32`).
    Standard = 0,
    /// High capacity tier (`default_max_players = 64`, default).
    #[default]
    High = 1,
}

impl ServerProfile {
    #[inline]
    pub const fn default_max_players(self) -> u16 {
        match self {
            Self::Standard => STANDARD_DEFAULT_MAX_PLAYERS,
            Self::High => HIGH_DEFAULT_MAX_PLAYERS,
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Standard),
            1 => Some(Self::High),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::High => "high",
        }
    }
}

impl fmt::Display for ServerProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ServerProfile {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" | "std" | "0" => Ok(Self::Standard),
            "high" | "hi" | "1" => Ok(Self::High),
            _ => Err("expected 'standard' or 'high'"),
        }
    }
}

/// Complete singleplayer-system disable switch matrix persisted in `multiplayer.ini`.
///
/// By default, story/missions/pause/achievements are disabled for clean freeroam while
/// **police/wanted (`disable_wanted = false`)** and **ambient NPCs & traffic
/// (`server_controls_population = false`)** remain **ON** locally.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SpDisableSwitches {
    // --- Story & Progression ---
    pub disable_story_missions: bool,
    pub disable_cutscenes: bool,
    pub disable_intro_prologue: bool,
    pub disable_sp_autosave: bool,
    pub disable_character_switch: bool,
    pub disable_story_phone_sms: bool,
    pub disable_mission_markers_blips: bool,
    pub disable_sp_random_events: bool,
    /// Suppresses SP Criminal Profile / Honor popups & badges.
    pub disable_sp_criminal_profile: bool,
    /// Suppresses SP help/tutorial toasts, protagonist portraits & switch wheel,
    /// dual SP wallet HUD, and SP phone/cutscene overlays while preserving MP HUD & minimap.
    pub disable_sp_story_hud: bool,

    // --- Pause & Time Scaling ---
    pub disable_pause_on_menu_or_focus: bool,
    pub disable_slowmo_special_ability: bool,

    // --- Police / Wanted (ON by default!) ---
    pub disable_wanted: bool,

    // --- Economy, Shops, Garages, Stats & Respawn ---
    pub disable_sp_economy: bool,
    pub disable_sp_shops_garages: bool,
    pub disable_sp_stats: bool,
    pub server_controls_respawn: bool,

    // --- Online Services & Achievements ---
    pub disable_achievements: bool,
    pub block_platform_online: bool,

    // --- World, Time, Weather & Population (Ambient NPC/Traffic ON by default!) ---
    pub server_controls_time_weather: bool,
    pub server_controls_population: bool,

    // --- Story abilities (on unless the server hides them) ---
    /// Hides the highlight mode (both sticks: loot and doors glow).
    pub disable_highlight_mode: bool,
    /// Hides the red tint on alarmed doors in highlight mode.
    pub disable_alarm_highlight: bool,
    /// Hides focus mode. When on, it never slows time, so players stay in sync.
    pub disable_focus_mode: bool,

    // --- The game's own systems (on unless the server uses its own scripted version) ---
    /// Hides the game's weapon and gear wheel.
    pub disable_native_weapon_wheel: bool,
    /// Hides the game's radio panel in cars (stations, lights, trunk, locks).
    pub disable_native_radio_panel: bool,
    /// Hides the game's phone.
    pub disable_native_phone: bool,
    /// Keeps story-locked interiors and doors locked (by default they are open in multiplayer).
    pub disable_open_interiors: bool,
}

impl Default for SpDisableSwitches {
    fn default() -> Self {
        Self {
            disable_story_missions: true,
            disable_cutscenes: true,
            disable_intro_prologue: true,
            disable_sp_autosave: true,
            disable_character_switch: true,
            disable_story_phone_sms: true,
            disable_mission_markers_blips: true,
            disable_sp_random_events: true,
            disable_sp_criminal_profile: true,
            disable_sp_story_hud: true,
            disable_pause_on_menu_or_focus: true,
            disable_slowmo_special_ability: true,
            disable_wanted: false,
            disable_sp_economy: false,
            disable_sp_shops_garages: false,
            disable_sp_stats: false,
            server_controls_respawn: false,
            disable_achievements: true,
            block_platform_online: true,
            server_controls_time_weather: true,
            server_controls_population: false,
            disable_highlight_mode: false,
            disable_alarm_highlight: false,
            disable_focus_mode: false,
            disable_native_weapon_wheel: false,
            disable_native_radio_panel: false,
            disable_native_phone: false,
            disable_open_interiors: false,
        }
    }
}

/// Lists every switch as `(name, field)` once, for name lookup and the compact bag form.
macro_rules! sp_switch_fields {
    ($m:ident) => {
        $m!(
            disable_story_missions,
            disable_cutscenes,
            disable_intro_prologue,
            disable_sp_autosave,
            disable_character_switch,
            disable_story_phone_sms,
            disable_mission_markers_blips,
            disable_sp_random_events,
            disable_sp_criminal_profile,
            disable_sp_story_hud,
            disable_pause_on_menu_or_focus,
            disable_slowmo_special_ability,
            disable_wanted,
            disable_sp_economy,
            disable_sp_shops_garages,
            disable_sp_stats,
            server_controls_respawn,
            disable_achievements,
            block_platform_online,
            server_controls_time_weather,
            server_controls_population,
            disable_highlight_mode,
            disable_alarm_highlight,
            disable_focus_mode,
            disable_native_weapon_wheel,
            disable_native_radio_panel,
            disable_native_phone,
            disable_open_interiors
        )
    };
}

macro_rules! sp_switch_names {
    ($($f:ident),*) => { &[$(stringify!($f)),*] };
}

/// Global state bag key holding the server's switches in [`SpDisableSwitches::to_bits`] form.
pub const STORY_SWITCHES_BAG_KEY: &str = "world:story_switches";

impl SpDisableSwitches {
    /// Returns true if any story/mission/phone/blip/random-event suppression switch is enabled.
    #[inline]
    pub const fn any_story_disabled(&self) -> bool {
        self.disable_story_missions
            || self.disable_cutscenes
            || self.disable_intro_prologue
            || self.disable_character_switch
            || self.disable_story_phone_sms
            || self.disable_mission_markers_blips
            || self.disable_sp_random_events
            || self.disable_sp_criminal_profile
            || self.disable_sp_story_hud
    }

    /// Toggles all gameplay story-suppression switches together (keeps `disable_sp_autosave`
    /// independent so SP saves stay protected).
    pub fn set_story_group(&mut self, disable: bool) {
        self.disable_story_missions = disable;
        self.disable_cutscenes = disable;
        self.disable_intro_prologue = disable;
        self.disable_character_switch = disable;
        self.disable_story_phone_sms = disable;
        self.disable_mission_markers_blips = disable;
        self.disable_sp_random_events = disable;
        self.disable_sp_criminal_profile = disable;
        self.disable_sp_story_hud = disable;
    }

    /// Every switch name, in the order [`Self::to_bits`] writes them. New switches go at the end.
    pub const NAMES: &'static [&'static str] = sp_switch_fields!(sp_switch_names);

    /// Reads a switch by name.
    pub fn get(&self, name: &str) -> Option<bool> {
        macro_rules! get_field {
            ($($f:ident),*) => {
                match name { $(stringify!($f) => Some(self.$f),)* _ => None }
            };
        }
        sp_switch_fields!(get_field)
    }

    /// Sets a switch by name. Returns `false` for an unknown name.
    pub fn set(&mut self, name: &str, value: bool) -> bool {
        macro_rules! set_field {
            ($($f:ident),*) => {
                match name { $(stringify!($f) => { self.$f = value; true })* _ => false }
            };
        }
        sp_switch_fields!(set_field)
    }

    /// The game controls each `disable_native_*` switch hides from the game when set
    /// (scripts still read them, so a scripted replacement can use the same key).
    ///
    /// The radio panel's control is hidden only while the player is `in_vehicle`: on foot its
    /// key and button belong to other things (taking cover, for one) that must keep working.
    pub fn native_blocked_controls(&self, in_vehicle: bool) -> impl Iterator<Item = i64> {
        [
            // INPUT_SELECT_WEAPON
            (self.disable_native_weapon_wheel, 37),
            // INPUT_VEH_RADIO_WHEEL
            (self.disable_native_radio_panel && in_vehicle, 85),
            // INPUT_PHONE
            (self.disable_native_phone, 27),
        ]
        .into_iter()
        .filter_map(|(on, id)| on.then_some(id))
    }

    /// One `0`/`1` per switch in [`Self::NAMES`] order, small enough for a state bag string.
    pub fn to_bits(&self) -> String {
        Self::NAMES
            .iter()
            .map(|n| if self.get(n) == Some(true) { '1' } else { '0' })
            .collect()
    }

    /// Applies a [`Self::to_bits`] string. Switches past its end, and any character other
    /// than `0` or `1`, keep their current value, so older and newer servers both work.
    pub fn apply_bits(&mut self, bits: &str) {
        for (name, c) in Self::NAMES.iter().zip(bits.chars()) {
            match c {
                '0' => self.set(name, false),
                '1' => self.set(name, true),
                _ => continue,
            };
        }
    }
}

/// Behavior mode for server-simulated remote players ("ghost bots").
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum BotMode {
    /// Mirrors the first real connected player offset by `(+3.0, 0.0, 0.0)`.
    #[default]
    Mirror = 0,
    /// Orbits the first real connected player in a 4 m circle at ~3 m/s.
    Orbit = 1,
    /// Concentric rings spaced ~3.5 m apart around the first real connected player.
    Crowd = 2,
    /// Drives its own car in a 15 m circle around the first real connected player at ~10 m/s
    /// (a steady moving remote car for testing vehicle sync).
    Drive = 3,
    /// Stands on a fixed spot next to the first real connected player and, every 10 s, jumps
    /// twice and then stands 4 s on a 1.4 m ledge that is not there (tests remote jumps and
    /// players on car roofs).
    Hop = 4,
    /// Replays the first real connected player a few seconds late on the same path, in the same
    /// clothes and car, so one person can watch themselves as other players see them.
    Ghost = 5,
}

impl BotMode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Mirror),
            1 => Some(Self::Orbit),
            2 => Some(Self::Crowd),
            3 => Some(Self::Drive),
            4 => Some(Self::Hop),
            5 => Some(Self::Ghost),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mirror => "mirror",
            Self::Orbit => "orbit",
            Self::Crowd => "crowd",
            Self::Drive => "drive",
            Self::Hop => "hop",
            Self::Ghost => "ghost",
        }
    }
}

impl fmt::Display for BotMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BotMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mirror" | "0" => Ok(Self::Mirror),
            "orbit" | "1" => Ok(Self::Orbit),
            "crowd" | "2" => Ok(Self::Crowd),
            "drive" | "3" => Ok(Self::Drive),
            "hop" | "4" => Ok(Self::Hop),
            "ghost" | "5" => Ok(Self::Ghost),
            _ => Err("expected 'mirror', 'orbit', 'crowd', 'drive', 'hop' or 'ghost'"),
        }
    }
}

/// Encodes the payload for [`EVENT_ADMIN_BOT_ADD`] (`[mode: u8, count: u16 LE]`).
#[inline]
pub fn encode_admin_bot_add(mode: BotMode, count: u16) -> [u8; 3] {
    let [lo, hi] = count.to_le_bytes();
    [mode.as_u8(), lo, hi]
}

/// Decodes the payload for [`EVENT_ADMIN_BOT_ADD`] (`[mode: u8, count: u16 LE]`).
#[inline]
pub fn decode_admin_bot_add(payload: &[u8]) -> Option<(BotMode, u16)> {
    if payload.len() != 3 {
        return None;
    }
    let mode = BotMode::from_u8(payload[0])?;
    let count = u16::from_le_bytes([payload[1], payload[2]]);
    Some((mode, count))
}

/// Engine `NetEvent` (server -> client): these vehicles were deleted on the server, so clients
/// drop them at once instead of after their 10 s stale timeout. Payload: [`encode_vehicle_removed`].
/// Clients without it pass it to scripts unhandled and keep the timeout.
pub const EVENT_VEHICLE_REMOVED: &str = "__americasm:vehicle_removed";

/// Most vehicle ids in one [`EVENT_VEHICLE_REMOVED`] payload (fits [`MAX_EVENT_PAYLOAD_LEN`]).
pub const MAX_VEHICLES_REMOVED_PER_EVENT: usize = (MAX_EVENT_PAYLOAD_LEN - 4) / 4;

/// Encodes the payload for [`EVENT_VEHICLE_REMOVED`] (`[server_tick: u32 LE, net_id: u32 LE..]`).
/// Ids past [`MAX_VEHICLES_REMOVED_PER_EVENT`] are left out: send them in another event.
pub fn encode_vehicle_removed(server_tick: u32, ids: &[NetEntityId]) -> Vec<u8> {
    let ids = &ids[..ids.len().min(MAX_VEHICLES_REMOVED_PER_EVENT)];
    let mut out = Vec::with_capacity(4 + ids.len() * 4);
    out.extend_from_slice(&server_tick.to_le_bytes());
    for id in ids {
        out.extend_from_slice(&id.raw().to_le_bytes());
    }
    out
}

/// Decodes the payload for [`EVENT_VEHICLE_REMOVED`]: `(server_tick, ids)`.
pub fn decode_vehicle_removed(payload: &[u8]) -> Option<(u32, Vec<NetEntityId>)> {
    if payload.len() < 8
        || !payload.len().is_multiple_of(4)
        || payload.len() > 4 + 4 * MAX_VEHICLES_REMOVED_PER_EVENT
    {
        return None;
    }
    let mut words = payload
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
    let tick = words.next()?;
    Some((tick, words.map(NetEntityId).collect()))
}

/// Unreliable player & vehicle transform snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct PlayerState {
    pub player_id: PlayerId,
    pub seq: u32,
    pub tick_ms: u32,
    pub pos: [f32; 3],
    pub heading: f32,
    pub vel: [f32; 3],
    pub ped_model: u64,
    pub weapon_hash: u32,
    pub flags: u32,
    pub veh_net_id: NetEntityId,
    pub veh_model: u64,
    pub veh_pos: [f32; 3],
    pub veh_heading: f32,
    /// `-1` when on foot, `0` = driver, `1..` = passenger.
    pub seat_idx: i8,
}

impl Default for PlayerState {
    fn default() -> Self {
        Self {
            player_id: PlayerId::NONE,
            seq: 0,
            tick_ms: 0,
            pos: [0.0; 3],
            heading: 0.0,
            vel: [0.0; 3],
            ped_model: 0,
            weapon_hash: 0,
            flags: 0,
            veh_net_id: NetEntityId::NONE,
            veh_model: 0,
            veh_pos: [0.0; 3],
            veh_heading: 0.0,
            seat_idx: -1,
        }
    }
}

/// Static/slow-changing identity metadata for a connected peer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PeerInfo {
    pub player_id: PlayerId,
    pub nickname: String,
    pub ped_model: u64,
}

/// Server metadata sent during `Welcome` handshake.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerInfo {
    pub name: String,
    pub max_players: u16,
    pub tick_rate_hz: u16,
    /// Server capacity profile (`standard` = 32 default, `high` = 64 default).
    pub server_profile: ServerProfile,
    /// Loaded server resource manifest.
    pub resources: Vec<String>,
}

/// Routing destination for a [`ReliableMsg::NetEvent`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum EventTarget {
    /// Delivered to the server handler only.
    #[default]
    Server,
    /// Broadcast to all other connected clients.
    Broadcast,
    /// Targeted to a single connected player.
    Player(PlayerId),
}

/// Maximum file hashes packed into a single MTU-safe `ResourceManifest` reliable packet.
pub const MAX_MANIFEST_FILES_PER_PACKET: usize = 16;

/// Maximum UTF-8 byte length of a relative resource file path in `ResourceManifest`.
pub const MAX_MANIFEST_PATH_LEN: usize = 192;

/// Maximum UTF-8 byte length of a resource name in `ResourceManifest`.
pub const MAX_MANIFEST_RESOURCE_LEN: usize = 64;

/// Single authenticated file hash entry delivered inside LMP2 AEAD [`ReliableMsg::ResourceManifest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceManifestFile {
    pub path: String,
    pub blake3: [u8; 32],
    pub size: u64,
}

/// Chunked, LMP2-authenticated resource manifest so HTTP asset downloads ONLY accept bytes
/// whose BLAKE3 hashes were already authenticated inside the encrypted UDP control channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceManifestPacket {
    pub revision: u32,
    pub total_chunks: u16,
    pub chunk_index: u16,
    pub resource: String,
    pub blake3_root: [u8; 32],
    pub files: Vec<ResourceManifestFile>,
}

/// Authoritative server-driven snap-back / forced teleport directive (anticheat or admin).
#[derive(Clone, Debug, PartialEq)]
pub struct ForceTeleport {
    pub pos: [f32; 3],
    pub heading: f32,
    pub reason: String,
}

/// Reliable ordered control/event messages.
#[derive(Clone, Debug, PartialEq)]
pub enum ReliableMsg {
    Hello {
        protocol_version: u8,
        nickname: String,
        ped_model: u64,
    },
    Welcome {
        player_id: PlayerId,
        server_info: ServerInfo,
        existing_players: Vec<PeerInfo>,
    },
    PlayerJoin {
        player: PeerInfo,
    },
    PlayerLeave {
        player_id: PlayerId,
        reason: String,
    },
    Disconnect {
        reason: String,
    },
    SetModel {
        player_id: PlayerId,
        ped_model: u64,
    },
    Ping {
        nonce: u32,
        client_time_ms: u32,
    },
    Pong {
        nonce: u32,
        client_time_ms: u32,
        server_time_ms: u32,
    },
    Chat {
        sender_id: PlayerId,
        sender_name: String,
        message: String,
    },
    NetEvent {
        target: EventTarget,
        sender_id: PlayerId,
        name: String,
        payload: Vec<u8>,
    },
    StateBagDelta(StateBagDelta),
    /// Per-tick coalesced batch of State Bag mutations packed into a single MTU-safe datagram.
    StateBagBatch(Vec<StateBagDelta>),
    OwnershipTransfer(OwnershipTransfer),
    WeaponFire(WeaponFireEvent),
    DamageAck(DamageAck),
    PlayerDied(PlayerDied),
    ServerRespawn(ServerRespawn),
    AnimSync(AnimSync),
    DoorState(DoorState),
    WorldEnvState(WorldEnvState),
    CharacterCreate(CharacterCreateRequest),
    ShopAppearance(ShopAppearanceRequest),
    CharacterResult(CharacterResult),
    /// LMP2-authenticated resource file BLAKE3 manifest sent after `Welcome` and on `restart`.
    ResourceManifest(ResourceManifestPacket),
    /// Authoritative anticheat/server snap-back teleport to last accepted position.
    ForceTeleport(ForceTeleport),
    /// 4.0 sync registry changes (`V4_FACETS`, see [`crate::facet`]).
    Facets(Vec<crate::facet::FacetDelta>),
}

/// Unreliable high-frequency state and unblocked keepalive messages.
#[derive(Clone, Debug, PartialEq)]
pub enum UnreliableMsg {
    LocalState(PlayerState),
    /// Client->server local state carrying the client's last acknowledged `StateSnapshot` tick
    /// so the server compares deltas against the client's ACKed baseline rather than unacked sends.
    LocalStateAcked {
        state: PlayerState,
        acked_snapshot_tick: u32,
        /// Receipt bitmask: bit `n` set means snapshot tick `acked_snapshot_tick - n` was received.
        ack_bits: u64,
    },
    StateSnapshot {
        server_tick: u32,
        server_time_ms: u32,
        states: Vec<PlayerState>,
    },
    /// Unblocked client->server keepalive & RTT probe (immune to reliable HOL blocking).
    Keepalive {
        nonce: u32,
        client_time_ms: u32,
    },
    /// Unblocked server->client keepalive & RTT reply.
    KeepaliveAck {
        nonce: u32,
        client_time_ms: u32,
        server_time_ms: u32,
    },
    /// Authoritative owner->server 6-DOF vehicle state update.
    LocalVehicleState(VehicleState),
    /// Authoritative owner->server 6-DOF vehicle state update with optional LMP3 sender capture
    /// timestamp (`V3_VEHICLE_TIMESTAMP`) and/or monotonic ownership epoch (`V3_OWNERSHIP_EPOCH`).
    /// Encodes on `TAG_LOCAL_VEHICLE_STATE` with trailing extension markers so older decoders
    /// ignore unknown trailing bytes and older servers never receive them.
    LocalVehicleStateStamped {
        state: VehicleState,
        /// Sender monotonic capture clock in ms (`0` = unset / legacy).
        client_time_ms: u32,
        /// Sender observed monotonic `owner_epoch` (`0` = unset / legacy).
        owner_epoch: u32,
    },
    /// Server->client chunked 6-DOF vehicle snapshot.
    VehicleSnapshot {
        server_tick: u32,
        vehicles: Vec<VehicleState>,
    },
    /// LMP2 encrypted unreliable 3D proximity or radio voice frame.
    VoiceFrame(VoiceFrame),
    /// Owner -> server unreliable batch of up to 24 nearest on-foot NPCs (`V3_SHARED_NPCS`).
    LocalNpcBatch(crate::shared_npc::LocalNpcBatch),
    /// Server -> viewer compact quantized shared NPC snapshot (`V3_SHARED_NPCS`).
    CompactNpcSnapshot {
        server_tick: u32,
        server_time_ms: u32,
        npcs: Vec<crate::shared_npc::SharedNpcState>,
    },
    /// 4.0 latest-wins sync registry changes (`V4_FACETS`); no 4.0 facet uses it yet.
    Facets(Vec<crate::facet::FacetDelta>),
}

/// Independent ordered reliable stream lanes (eliminates cross-subsystem head-of-line blocking).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ReliableLane {
    /// Core session/combat/chat/gameplay events (default lane 0 for wire compatibility).
    #[default]
    Events = 0,
    /// Replicated State Bag deltas and batches.
    StateBags = 1,
    /// Voice-control / radio-control signaling.
    VoiceControl = 2,
    /// LMP2-authenticated resource manifests & hot-reload notifications.
    Resources = 3,
}

impl ReliableLane {
    pub const COUNT: usize = 4;

    pub const ALL: [Self; Self::COUNT] = [
        Self::Events,
        Self::StateBags,
        Self::VoiceControl,
        Self::Resources,
    ];

    #[inline]
    pub const fn as_index(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn to_flag_bits(self) -> u8 {
        (self as u8) << header_flags::LANE_SHIFT
    }

    #[inline]
    pub const fn from_flag_bits(flags: u8) -> Self {
        match (flags & header_flags::LANE_MASK) >> header_flags::LANE_SHIFT {
            1 => Self::StateBags,
            2 => Self::VoiceControl,
            3 => Self::Resources,
            _ => Self::Events,
        }
    }

    /// Selects the canonical ordered lane for a given [`ReliableMsg`].
    #[inline]
    pub fn for_message(msg: &ReliableMsg) -> Self {
        match msg {
            ReliableMsg::StateBagDelta(_)
            | ReliableMsg::StateBagBatch(_)
            | ReliableMsg::Facets(_) => Self::StateBags,
            ReliableMsg::ResourceManifest(_) => Self::Resources,
            ReliableMsg::NetEvent { name, .. } => {
                if name == "cta:resource_hot_reload"
                    || name == "cta:resource_stopped"
                    || name.starts_with("resource:")
                {
                    Self::Resources
                } else if name.starts_with("voice:") || name.starts_with("radio:") {
                    Self::VoiceControl
                } else {
                    Self::Events
                }
            }
            _ => Self::Events,
        }
    }
}

/// Packet-level header framing (`LMP1`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PacketHeader {
    pub version: u8,
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub ack_bits: u32,
}

/// Packet header flag bits.
pub mod header_flags {
    pub const RELIABLE: u8 = 1 << 0;
    pub const UNRELIABLE: u8 = 1 << 1;
    pub const ACK_ONLY: u8 = 1 << 2;
    pub const KIND_MASK: u8 = RELIABLE | UNRELIABLE | ACK_ONLY;
    /// Bit shift for the 2-bit [`super::ReliableLane`] ID encoded in `PacketHeader::flags`.
    pub const LANE_SHIFT: u8 = 3;
    /// Bit mask covering the 2-bit [`super::ReliableLane`] field (`bits 3..=4`).
    pub const LANE_MASK: u8 = 0b11 << LANE_SHIFT;
    /// Mask of all valid bits permitted in `PacketHeader::flags`.
    pub const VALID_MASK: u8 = KIND_MASK | LANE_MASK;
}

/// Decoded payload of a single UDP datagram.
#[derive(Clone, Debug, PartialEq)]
pub enum PacketPayload {
    Reliable(ReliableMsg),
    Unreliable(UnreliableMsg),
    AckOnly,
}

/// Complete framed UDP packet.
#[derive(Clone, Debug, PartialEq)]
pub struct Packet {
    pub header: PacketHeader,
    pub payload: PacketPayload,
}
