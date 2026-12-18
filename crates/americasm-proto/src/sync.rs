//! Fas c world synchronization, combat lag-compensation, environment, and RP character types.

use crate::types::{NetEntityId, PlayerId};

/// Range for matching a driver to its own car before its first server ID arrives.
pub const OWN_VEH_BIND_RADIUS_M: f32 = 10.0;

/// Until the first ID arrives, both ends must pick the same physical car.
/// An older car of the same model can still belong to this driver after parking.
pub fn nearest_owned_vehicle<'a>(
    candidates: impl Iterator<Item = &'a VehicleState>,
    driver: PlayerId,
    model: u64,
    pos: [f32; 3],
) -> Option<NetEntityId> {
    if !driver.is_valid() || model == 0 {
        return None;
    }
    candidates
        .filter(|v| v.owner == driver && v.model == model && v.net_id.is_valid())
        .filter_map(|v| {
            let d2 = (v.pos[0] - pos[0]).powi(2)
                + (v.pos[1] - pos[1]).powi(2)
                + (v.pos[2] - pos[2]).powi(2);
            (d2 <= OWN_VEH_BIND_RADIUS_M * OWN_VEH_BIND_RADIUS_M).then_some((d2, v.net_id))
        })
        .min_by(|(a, id_a), (b, id_b)| a.total_cmp(b).then_with(|| id_a.cmp(id_b)))
        .map(|(_, id)| id)
}

/// Maximum seat occupancy entries encoded in a single [`VehicleState`].
pub const MAX_VEHICLE_SEATS: usize = 16;

/// Maximum [`VehicleState`] records per unreliable `VehicleSnapshot` datagram (MTU safe:
/// `25 + 9 * 121 = 1114 <= 1200` B guaranteed even with all `MAX_VEHICLE_SEATS = 16` seats filled).
pub const MAX_VEHICLES_PER_SNAPSHOT_PACKET: usize = 9;

/// Bitflags for [`VehicleState::flags`].
pub mod vehicle_flags {
    /// The driver's horn sounds. Bits 7 and 8 are kept for the turn indicators.
    pub const HORN: u16 = 1 << 9;
    pub const HEADLIGHTS: u16 = 1 << 0;
    pub const HIGHBEAMS: u16 = 1 << 1;
    pub const SIREN_LIGHTS: u16 = 1 << 2;
    pub const SIREN_AUDIO: u16 = 1 << 3;
    pub const BRAKE_LIGHTS: u16 = 1 << 4;
    pub const ENGINE_ON: u16 = 1 << 5;
    pub const LOCKED: u16 = 1 << 6;
    pub const INDICATOR_LEFT: u16 = 1 << 7;
    pub const INDICATOR_RIGHT: u16 = 1 << 8;
}

/// Full 6-DOF networked vehicle state (quaternion rotation, angular velocity, steering,
/// lights/siren, and multi-seat occupancy).
#[derive(Clone, Debug, PartialEq)]
pub struct VehicleState {
    pub net_id: NetEntityId,
    pub owner: PlayerId,
    pub model: u64,
    pub pos: [f32; 3],
    /// Unit quaternion `[x, y, z, w]`.
    pub rot_quat: [f32; 4],
    pub vel: [f32; 3],
    pub ang_vel: [f32; 3],
    /// Front-wheel steering angle in radians.
    pub steer_angle: f32,
    /// [`vehicle_flags`] bitmask.
    pub flags: u16,
    /// Occupied `(seat_idx, occupant_player_id)` pairs (`0` = driver, `1..` = passengers).
    pub seat_occupants: Vec<(i8, PlayerId)>,
    /// The driver's steering, throttle, brake and handbrake, when the sender read them. Travels
    /// as an optional extension that older decoders skip (see `codec`).
    pub inputs: Option<VehicleInputs>,
}

impl Default for VehicleState {
    fn default() -> Self {
        Self {
            net_id: NetEntityId::NONE,
            owner: PlayerId::NONE,
            model: 0,
            pos: [0.0; 3],
            rot_quat: [0.0, 0.0, 0.0, 1.0],
            vel: [0.0; 3],
            ang_vel: [0.0; 3],
            steer_angle: 0.0,
            flags: 0,
            seat_occupants: Vec::new(),
            inputs: None,
        }
    }
}

/// A driver's control inputs, quantized for the wire (4 bytes).
///
/// Steering and throttle are signed (`-1..=1` as `-127..=127`), brake and handbrake unsigned
/// (`0..=1` as `0..=255`). Non-finite inputs quantize to zero.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct VehicleInputs {
    pub steer: i8,
    pub throttle: i8,
    pub brake: u8,
    pub handbrake: u8,
}

impl VehicleInputs {
    /// Encoded size in bytes.
    pub const WIRE_SIZE: usize = 4;
    /// Quantized steps a value must move by before a stationary car counts as changed.
    pub const CHANGE_STEPS: i16 = 8;

    /// Quantizes engine inputs.
    pub fn from_f32(steer: f32, throttle: f32, brake: f32, handbrake: f32) -> Self {
        Self {
            steer: quantize_signed_unit(steer),
            throttle: quantize_signed_unit(throttle),
            brake: quantize_unsigned_unit(brake),
            handbrake: quantize_unsigned_unit(handbrake),
        }
    }

    /// Steering in `-1..=1`.
    pub fn steer_f32(self) -> f32 {
        (f32::from(self.steer) / 127.0).max(-1.0)
    }

    /// Throttle in `-1..=1`.
    pub fn throttle_f32(self) -> f32 {
        (f32::from(self.throttle) / 127.0).max(-1.0)
    }

    /// Brake in `0..=1`.
    pub fn brake_f32(self) -> f32 {
        f32::from(self.brake) / 255.0
    }

    /// Handbrake in `0..=1`.
    pub fn handbrake_f32(self) -> f32 {
        f32::from(self.handbrake) / 255.0
    }

    /// No steering, throttle or brakes.
    pub const fn is_neutral(self) -> bool {
        self.steer == 0 && self.throttle == 0 && self.brake == 0 && self.handbrake == 0
    }

    /// Whether observers should hear about the change from `prev`: any input pressed or let go,
    /// or moved by at least [`Self::CHANGE_STEPS`]. Small analog noise on a parked car does not
    /// cost a packet; a moving car is sent for its pose anyway.
    pub fn differs_noticeably(self, prev: Self) -> bool {
        let pairs = [
            (i16::from(self.steer), i16::from(prev.steer)),
            (i16::from(self.throttle), i16::from(prev.throttle)),
            (i16::from(self.brake), i16::from(prev.brake)),
            (i16::from(self.handbrake), i16::from(prev.handbrake)),
        ];
        pairs
            .iter()
            .any(|&(a, b)| (a == 0) != (b == 0) || (a - b).abs() >= Self::CHANGE_STEPS)
    }

    /// Wire bytes: steer, throttle, brake, handbrake.
    pub const fn to_bytes(self) -> [u8; Self::WIRE_SIZE] {
        [
            self.steer as u8,
            self.throttle as u8,
            self.brake,
            self.handbrake,
        ]
    }

    /// Inverse of [`Self::to_bytes`].
    pub const fn from_bytes(b: [u8; Self::WIRE_SIZE]) -> Self {
        Self {
            steer: b[0] as i8,
            throttle: b[1] as i8,
            brake: b[2],
            handbrake: b[3],
        }
    }
}

fn quantize_signed_unit(v: f32) -> i8 {
    if !v.is_finite() {
        return 0;
    }
    (v.clamp(-1.0, 1.0) * 127.0).round() as i8
}

fn quantize_unsigned_unit(v: f32) -> u8 {
    if !v.is_finite() {
        return 0;
    }
    (v.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// Authoritative notification that network ownership of `net_id` migrated to `new_owner`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnershipTransfer {
    pub net_id: NetEntityId,
    pub old_owner: PlayerId,
    pub new_owner: PlayerId,
    pub reason: String,
}

/// Client->server weapon discharge report validated against server lag-compensation history.
#[derive(Clone, Debug, PartialEq)]
pub struct WeaponFireEvent {
    pub shooter_id: PlayerId,
    pub shot_seq: u32,
    pub client_time_ms: u32,
    pub weapon_hash: u32,
    pub origin: [f32; 3],
    pub dir: [f32; 3],
    pub claimed_target: Option<PlayerId>,
    pub claimed_hit_pos: [f32; 3],
    pub headshot: bool,
}

/// Server-authoritative hit & damage confirmation broadcast after lag-comp validation.
#[derive(Clone, Debug, PartialEq)]
pub struct DamageAck {
    pub shot_seq: u32,
    pub shooter_id: PlayerId,
    pub victim_id: PlayerId,
    pub weapon_hash: u32,
    pub accepted: bool,
    pub damage: f32,
    pub remaining_health: f32,
    pub lethal: bool,
    pub hit_pos: [f32; 3],
}

/// Death notification triggering server-driven respawn flow.
#[derive(Clone, Debug, PartialEq)]
pub struct PlayerDied {
    pub player_id: PlayerId,
    pub killer_id: Option<PlayerId>,
    pub weapon_hash: u32,
    pub pos: [f32; 3],
}

/// Authoritative server-driven respawn directive.
#[derive(Clone, Debug, PartialEq)]
pub struct ServerRespawn {
    pub player_id: PlayerId,
    pub pos: [f32; 3],
    pub heading: f32,
    pub ped_model: u64,
    pub health: f32,
}

/// Synchronized ped animation clip state.
#[derive(Clone, Debug, PartialEq)]
pub struct AnimSync {
    pub player_id: PlayerId,
    pub dict_hash: u32,
    pub clip_hash: u32,
    pub phase: f32,
    pub speed: f32,
    pub flags: u32,
}

/// Networked world door lock & open ratio state.
#[derive(Clone, Debug, PartialEq)]
pub struct DoorState {
    pub door_hash: u32,
    pub locked: bool,
    pub open_ratio: f32,
}

/// Synchronized world clock, weather, and opt-in population control state.
///
/// `server_controls_population` defaults to `false` so local ambient NPCs, traffic,
/// and police remain active unless a server explicitly enables population control.
#[derive(Clone, Debug, PartialEq)]
pub struct WorldEnvState {
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub weather_hash: u32,
    pub next_weather_hash: u32,
    pub transition_pct: f32,
    pub freeze_clock: bool,
    pub population_density: f32,
    pub server_controls_population: bool,
    /// Opt-in local SP wanted/police enable flag (`false` by default for RP servers).
    pub enable_wanted_police: bool,
}

impl Default for WorldEnvState {
    fn default() -> Self {
        Self {
            hour: 12,
            minute: 0,
            second: 0,
            weather_hash: 0x36a8_3d84, // CLEAR
            next_weather_hash: 0x36a8_3d84,
            transition_pct: 0.0,
            freeze_clock: false,
            population_density: 1.0,
            server_controls_population: false,
            enable_wanted_police: false,
        }
    }
}

/// Allowed RP appearance-modification shop categories.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ShopKind {
    Clothing = 0,
    Barber = 1,
}

impl ShopKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Clothing),
            1 => Some(Self::Barber),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clothing => "clothing",
            Self::Barber => "barber",
        }
    }
}

/// Server-registered shop zone required before a player may edit clothing or hair/beard.
#[derive(Clone, Debug, PartialEq)]
pub struct ShopZone {
    pub id: String,
    pub name: String,
    pub kind: ShopKind,
    pub pos: [f32; 3],
    pub radius: f32,
}

/// Persistent RP character identity & appearance (permanently locked after creation except
/// clothing/hair edits inside registered [`ShopZone`]s).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CharacterAppearance {
    pub first_name: String,
    pub last_name: String,
    pub ped_model: u64,
    pub hair_style: u16,
    pub hair_color: u8,
    pub beard_style: u16,
    pub top_drawable: u16,
    pub top_texture: u8,
    pub pants_drawable: u16,
    pub pants_texture: u8,
    pub shoes_drawable: u16,
    pub shoes_texture: u8,
    pub accessories_drawable: u16,
    pub accessories_texture: u8,
    /// Hat picked on its own, worn together with the accessory: 1-based index into the
    /// gender's Hats & Caps items, 0 = none. Sent after the older fields, so it is optional.
    pub hat: u16,
    /// Glasses picked on their own: 1-based index into the gender's Glasses items, 0 = none.
    pub glasses: u16,
    /// T-shirt worn under an open top: 1-based index into the gender's T-Shirts & Tops items,
    /// 0 = the plain white T-shirt.
    pub undershirt: u16,
    /// Outfit of a game character (any [`crate::ped_catalog`] model but the player bodies): the
    /// engine outfit hash it wears under any chosen pieces, 0 = its default outfit. Every client
    /// builds the same look from it. Sent after the older fields, so it is optional.
    pub outfit: u32,
    /// Creator settings added in 4.0 (body controls, skin tone and other picks), sorted by key.
    /// The client sends them only in [`CharacterCreateRequest`] to a server that negotiated
    /// [`crate::Lmp3Capabilities::V4_APPEARANCE_EXT`]; everyone else gets them through the
    /// `character:appearance` state bag (`"set"`). See [`AppearanceSetting`].
    pub settings: Vec<AppearanceSetting>,
}

/// One Creator setting. Keys in [`AppearanceSetting::BODY_KEYS`] are body controls in
/// thousandths ([`AppearanceSetting::BODY_MIN`]..=[`AppearanceSetting::BODY_MAX`], so 1000 = 1.0);
/// keys in [`AppearanceSetting::PICK_KEYS`] hold a whole-number choice such as a skin tone
/// (0..=65535). The Creator decides what each key means; the server only checks these ranges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AppearanceSetting {
    pub key: u16,
    pub value: i32,
}

impl AppearanceSetting {
    pub const BODY_KEYS: core::ops::Range<u16> = 0..256;
    pub const PICK_KEYS: core::ops::Range<u16> = 256..512;
    pub const BODY_MIN: i32 = -500;
    pub const BODY_MAX: i32 = 1500;
    pub const PICK_MAX: i32 = 65_535;
    /// Most settings one character may carry.
    pub const MAX: usize = 48;

    fn in_range(self) -> bool {
        if Self::BODY_KEYS.contains(&self.key) {
            (Self::BODY_MIN..=Self::BODY_MAX).contains(&self.value)
        } else if Self::PICK_KEYS.contains(&self.key) {
            (0..=Self::PICK_MAX).contains(&self.value)
        } else {
            false
        }
    }

    /// A list is valid when it holds at most [`Self::MAX`] known keys, each once, in key order,
    /// with every value in its key's range.
    pub fn list_is_valid(list: &[Self]) -> bool {
        list.len() <= Self::MAX
            && list.iter().all(|s| s.in_range())
            && list.windows(2).all(|w| w[0].key < w[1].key)
    }

    /// `"key:value,key:value"`, the form kept in the database, `characters.json` and the
    /// state bag. Empty for no settings.
    pub fn list_to_text(list: &[Self]) -> String {
        let mut out = String::new();
        for s in list {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(&format!("{}:{}", s.key, s.value));
        }
        out
    }

    /// Reads [`Self::list_to_text`]. `None` when the text is malformed or the list is not valid.
    pub fn list_from_text(text: &str) -> Option<Vec<Self>> {
        let text = text.trim();
        if text.is_empty() {
            return Some(Vec::new());
        }
        let mut list = Vec::new();
        for pair in text.split(',') {
            let (k, v) = pair.split_once(':')?;
            list.push(Self {
                key: k.trim().parse().ok()?,
                value: v.trim().parse().ok()?,
            });
            if list.len() > Self::MAX {
                return None;
            }
        }
        Self::list_is_valid(&list).then_some(list)
    }
}

/// Format a character for public chat, including partial names in older saves.
/// Keep a name on one line even if it originally contained a control character.
pub fn character_display_name(first: &str, last: &str) -> Option<String> {
    let mut name = String::new();
    for field in [first, last] {
        for word in field.split(|c: char| c.is_whitespace() || c.is_control()) {
            if !word.is_empty() {
                if !name.is_empty() {
                    name.push(' ');
                }
                name.push_str(word);
            }
        }
    }
    (!name.is_empty()).then_some(name)
}

impl CharacterAppearance {
    /// Compact JSON representation replicated via State Bags (`character:appearance`).
    pub fn to_state_bag_json(&self) -> String {
        let mut json = self.to_state_bag_json_base();
        // 4.0 Creator settings, only when there are some, so older looks keep their old text.
        if !self.settings.is_empty() {
            json.pop();
            json.push_str(&format!(
                r#","set":"{}"}}"#,
                AppearanceSetting::list_to_text(&self.settings)
            ));
        }
        json
    }

    fn to_state_bag_json_base(&self) -> String {
        format!(
            r#"{{"first":"{}","last":"{}","model":"0x{:016x}","hair":[{},{}],"beard":{},"top":[{},{}],"pants":[{},{}],"shoes":[{},{}],"acc":[{},{}],"hat":{},"glasses":{},"under":{},"outfit":{}}}"#,
            escape_json_inline(&self.first_name),
            escape_json_inline(&self.last_name),
            self.ped_model,
            self.hair_style,
            self.hair_color,
            self.beard_style,
            self.top_drawable,
            self.top_texture,
            self.pants_drawable,
            self.pants_texture,
            self.shoes_drawable,
            self.shoes_texture,
            self.accessories_drawable,
            self.accessories_texture,
            self.hat,
            self.glasses,
            self.undershirt,
            self.outfit,
        )
    }
}

/// One-time initial character creation request (rejected once locked for an Ed25519 `cta:` ID).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CharacterCreateRequest {
    pub appearance: CharacterAppearance,
}

/// Shop-gated appearance update request (`Clothing` or `Barber` zone required on server).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShopAppearanceRequest {
    pub shop_id: String,
    pub kind: ShopKind,
    pub hair_style: Option<u16>,
    pub hair_color: Option<u8>,
    pub beard_style: Option<u16>,
    pub top_drawable: Option<u16>,
    pub top_texture: Option<u8>,
    pub pants_drawable: Option<u16>,
    pub pants_texture: Option<u8>,
    pub shoes_drawable: Option<u16>,
    pub shoes_texture: Option<u8>,
    pub accessories_drawable: Option<u16>,
    pub accessories_texture: Option<u8>,
    /// See [`CharacterAppearance::hat`]; clothing stores only.
    pub hat: Option<u16>,
    /// See [`CharacterAppearance::glasses`]; clothing stores only.
    pub glasses: Option<u16>,
    /// See [`CharacterAppearance::undershirt`]; clothing stores only.
    pub undershirt: Option<u16>,
    /// See [`CharacterAppearance::outfit`]; clothing stores only.
    pub outfit: Option<u32>,
}

impl ShopAppearanceRequest {
    pub fn clothing(shop_id: impl Into<String>) -> Self {
        Self {
            shop_id: shop_id.into(),
            kind: ShopKind::Clothing,
            hair_style: None,
            hair_color: None,
            beard_style: None,
            top_drawable: None,
            top_texture: None,
            pants_drawable: None,
            pants_texture: None,
            shoes_drawable: None,
            shoes_texture: None,
            accessories_drawable: None,
            accessories_texture: None,
            hat: None,
            glasses: None,
            undershirt: None,
            outfit: None,
        }
    }

    pub fn barber(shop_id: impl Into<String>) -> Self {
        Self {
            shop_id: shop_id.into(),
            kind: ShopKind::Barber,
            hair_style: None,
            hair_color: None,
            beard_style: None,
            top_drawable: None,
            top_texture: None,
            pants_drawable: None,
            pants_texture: None,
            shoes_drawable: None,
            shoes_texture: None,
            accessories_drawable: None,
            accessories_texture: None,
            hat: None,
            glasses: None,
            undershirt: None,
            outfit: None,
        }
    }
}

/// Server reply to [`CharacterCreateRequest`] or [`ShopAppearanceRequest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CharacterResult {
    pub accepted: bool,
    pub locked: bool,
    pub appearance: Option<CharacterAppearance>,
    pub reason: String,
}

/// Maximum compressed voice frame payload bytes per LMP2 unreliable datagram (MTU safe).
pub const MAX_VOICE_PAYLOAD_BYTES: usize = 640;

/// Proximity voice talk distance presets (`Whisper` 3 m / `Normal` 12 m / `Shout` 30 m).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum VoiceRange {
    Whisper = 0,
    #[default]
    Normal = 1,
    Shout = 2,
}

impl VoiceRange {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Whisper),
            1 => Some(Self::Normal),
            2 => Some(Self::Shout),
            _ => None,
        }
    }

    /// Maximum audible proximity radius in meters.
    pub const fn max_distance_m(self) -> f32 {
        match self {
            Self::Whisper => 3.0,
            Self::Normal => 12.0,
            Self::Shout => 30.0,
        }
    }
}

/// Encrypted LMP2 unreliable positional/radio voice frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VoiceFrame {
    pub speaker_id: PlayerId,
    pub seq: u32,
    /// Codec identifier (`0 = Opus`, `1 = IMA-ADPCM`, `2 = PCM16`).
    pub codec_id: u8,
    pub sample_rate: u16,
    pub channels: u8,
    pub range: VoiceRange,
    /// `0` = 3D proximity voice; `> 0` = radio frequency channel ID.
    pub radio_freq: u32,
    pub data: Vec<u8>,
}

fn escape_json_inline(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}
