//! Zero-panic bounds-checked binary codec for the `LMP1` UDP protocol.

use thiserror::Error;

use crate::shared_npc::{
    LocalNpcBatch, LocalNpcEntry, MAX_NPCS_PER_LOCAL_BATCH, MAX_NPCS_PER_SNAPSHOT_PACKET,
    SharedNpcState, npc_flags, npc_vel_is_nonzero, pack_npc_heading_i16, pack_npc_pos_9b,
    pack_npc_vel_6b, unpack_npc_heading_i16, unpack_npc_pos_9b, unpack_npc_vel_6b,
};
use crate::state_bag::{
    BagTarget, BagValue, MAX_BAG_BYTES_LEN, MAX_BAG_KEY_LEN, MAX_BAG_STR_LEN, StateBagDelta,
};
use crate::sync::{
    AnimSync, AppearanceSetting, CharacterAppearance, CharacterCreateRequest, CharacterResult,
    DamageAck, DoorState,
    MAX_VEHICLE_SEATS, MAX_VEHICLES_PER_SNAPSHOT_PACKET, MAX_VOICE_PAYLOAD_BYTES,
    OwnershipTransfer, PlayerDied, ServerRespawn, ShopAppearanceRequest, ShopKind, VehicleInputs,
    VehicleState, VoiceFrame, VoiceRange, WeaponFireEvent, WorldEnvState,
};
use crate::facet::{FACET_MAX_PAYLOAD, FacetDelta, FacetTarget, MAX_FACETS_PER_MSG};
use crate::types::{
    EventTarget, ForceTeleport, MAX_EVENT_PAYLOAD_LEN, MAX_MANIFEST_FILES_PER_PACKET,
    MAX_MANIFEST_PATH_LEN, MAX_MANIFEST_RESOURCE_LEN, MAX_PACKET_SIZE, MAX_PEERS_IN_WELCOME,
    MAX_RESOURCES_IN_WELCOME, MAX_STATES_PER_SNAPSHOT_PACKET, MAX_STRING_LEN, NetEntityId,
    PACKET_HEADER_SIZE, PROTOCOL_MAGIC, Packet, PacketHeader, PacketPayload, PeerInfo, PlayerId,
    PlayerState, ReliableMsg, ResourceManifestFile, ResourceManifestPacket, ServerInfo,
    ServerProfile, UnreliableMsg, header_flags, protocol_version_supported,
};

/// Errors produced while encoding or decoding an `LMP1` packet.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum CodecError {
    #[error("packet truncated (need {needed} bytes, have {remaining})")]
    Truncated { needed: usize, remaining: usize },
    #[error("invalid protocol magic")]
    BadMagic,
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("invalid packet flags 0x{0:02x}")]
    InvalidFlags(u8),
    #[error("invalid message tag {0}")]
    InvalidTag(u8),
    #[error("field length {len} exceeds limit {limit}")]
    LengthLimitExceeded { len: usize, limit: usize },
    #[error("invalid UTF-8 string")]
    InvalidUtf8,
    #[error("non-finite float in player state")]
    NonFiniteFloat,
    #[error("encoded packet size {size} exceeds MTU cap {limit}")]
    PacketTooLarge { size: usize, limit: usize },
    #[error("unexpected {0} trailing byte(s) after payload")]
    TrailingBytes(usize),
}

// Reliable message discriminant tags.
const TAG_HELLO: u8 = 1;
const TAG_WELCOME: u8 = 2;
const TAG_PLAYER_JOIN: u8 = 3;
const TAG_PLAYER_LEAVE: u8 = 4;
const TAG_DISCONNECT: u8 = 5;
const TAG_SET_MODEL: u8 = 6;
const TAG_PING: u8 = 7;
const TAG_PONG: u8 = 8;
const TAG_CHAT: u8 = 9;
const TAG_NET_EVENT: u8 = 10;
const TAG_STATE_BAG_DELTA: u8 = 11;
const TAG_OWNERSHIP_TRANSFER: u8 = 12;
const TAG_WEAPON_FIRE: u8 = 13;
const TAG_DAMAGE_ACK: u8 = 14;
const TAG_PLAYER_DIED: u8 = 15;
const TAG_SERVER_RESPAWN: u8 = 16;
const TAG_ANIM_SYNC: u8 = 17;
const TAG_DOOR_STATE: u8 = 18;
const TAG_WORLD_ENV_STATE: u8 = 19;
const TAG_CHARACTER_CREATE: u8 = 20;
const TAG_SHOP_APPEARANCE: u8 = 21;
const TAG_CHARACTER_RESULT: u8 = 22;
const TAG_STATE_BAG_BATCH: u8 = 23;
const TAG_RESOURCE_MANIFEST: u8 = 24;
const TAG_FORCE_TELEPORT: u8 = 25;
/// 4.0 sync registry changes (`V4_FACETS`).
const TAG_FACETS: u8 = 26;

/// Maximum [`StateBagDelta`] entries permitted inside a single `StateBagBatch` packet.
pub const MAX_STATE_BAGS_PER_BATCH: usize = 64;

// BagTarget tags.
const BAG_TARGET_GLOBAL: u8 = 0;
const BAG_TARGET_PLAYER: u8 = 1;
const BAG_TARGET_ENTITY: u8 = 2;

// BagValue tags.
const BAG_VAL_NULL: u8 = 0;
const BAG_VAL_BOOL: u8 = 1;
const BAG_VAL_INT: u8 = 2;
const BAG_VAL_FLOAT: u8 = 3;
const BAG_VAL_STR: u8 = 4;
const BAG_VAL_BYTES: u8 = 5;

// Unreliable message discriminant tags.
const TAG_LOCAL_STATE: u8 = 1;
const TAG_STATE_SNAPSHOT: u8 = 2;
const TAG_KEEPALIVE: u8 = 3;
const TAG_KEEPALIVE_ACK: u8 = 4;
const TAG_LOCAL_VEHICLE_STATE: u8 = 5;
const TAG_VEHICLE_SNAPSHOT: u8 = 6;
const TAG_VOICE_FRAME: u8 = 7;
const TAG_COMPACT_STATE_SNAPSHOT: u8 = 8;
const TAG_COMPACT_VEHICLE_SNAPSHOT: u8 = 9;
const TAG_LOCAL_STATE_ACKED: u8 = 10;
/// V3.0 compact quantized player snapshot stripping 21 redundant seated bytes
/// (`veh_model` 8 B + `veh_pos` 11 B + `veh_heading` 2 B) when `veh_net_id.is_valid()`.
const TAG_COMPACT_STATE_SNAPSHOT_V3: u8 = 11;
/// V3.0 owner -> server unreliable shared NPC batch (`V3_SHARED_NPCS`).
const TAG_LOCAL_NPC_BATCH: u8 = 12;
/// V3.0 server -> viewer compact quantized shared NPC snapshot (`V3_SHARED_NPCS`).
const TAG_COMPACT_NPC_SNAPSHOT: u8 = 13;
/// 4.0 latest-wins sync registry changes (`V4_FACETS`; no 4.0 facet uses it yet).
const TAG_FACETS_UNRELIABLE: u8 = 14;

// Presence bitmask for LocalNpcEntry records inside `TAG_LOCAL_NPC_BATCH`.
const LN_HAS_NET_ID: u8 = 1 << 0;
const LN_HAS_EPOCH: u8 = 1 << 1;
const LN_HAS_MODEL: u8 = 1 << 2;
const LN_HAS_VEL: u8 = 1 << 3;

// Packed presence+flags byte for SharedNpcState records inside `TAG_COMPACT_NPC_SNAPSHOT`.
// Low 3 bits are presence bits; high 5 bits store `npc_flags` (`0..=0x1F`).
const CN_HAS_OWNER_EPOCH: u8 = 1 << 0;
const CN_HAS_MODEL: u8 = 1 << 1;
const CN_HAS_VEL: u8 = 1 << 2;
const CN_FLAGS_SHIFT: u8 = 3;

/// Maximum compact quantized player records packed into one MTU-safe `StateSnapshot` datagram.
pub const MAX_COMPACT_STATES_PER_PACKET: usize = 128;

/// Maximum compact quantized vehicle records packed into one MTU-safe `VehicleSnapshot` datagram.
pub const MAX_COMPACT_VEHICLES_PER_PACKET: usize = 48;

// Compact quantized PlayerState presence bitmask.
const CP_HIGH_PREC_POS: u8 = 1 << 0;
const CP_VEL_FINE: u8 = 1 << 1;
const CP_VEL_COARSE: u8 = 1 << 2;
const CP_HAS_PED_MODEL: u8 = 1 << 3;
const CP_HAS_WEAPON: u8 = 1 << 4;
const CP_HAS_FLAGS: u8 = 1 << 5;
const CP_HAS_VEHICLE: u8 = 1 << 6;
const CP_POS_FALLBACK_F32: u8 = 1 << 7;

// Compact quantized VehicleState presence bitmask.
const CV_HIGH_PREC_POS: u8 = 1 << 0;
const CV_HAS_MODEL: u8 = 1 << 1;
const CV_HAS_VEL: u8 = 1 << 2;
const CV_HAS_ANG_VEL: u8 = 1 << 3;
const CV_HAS_STEER: u8 = 1 << 4;
const CV_HAS_FLAGS: u8 = 1 << 5;
const CV_HAS_SEATS: u8 = 1 << 6;
const CV_POS_FALLBACK_F32: u8 = 1 << 7;

// Optional extension of the two vehicle messages carrying driver inputs. Every bit of the
// compact record mask is taken and a record cannot grow without breaking older decoders, so the
// inputs follow the message's last known field, where wire schema revision 1 and later decoders
// ignore bytes they do not know. Senders gate it on `tolerates_unknown`.
//
// - `LocalVehicleState`: `marker(1) inputs(4)`.
// - compact `VehicleSnapshot`: `marker(1) count(1)` then `count` of `record_index(1) inputs(4)`.
const EXT_VEHICLE_INPUTS: u8 = 0xC1;
const EXT_VEHICLE_STAMP: u8 = 0xC3;
const EXT_VEHICLE_EPOCH: u8 = 0xC4;
const VEHICLE_INPUTS_ENTRY_SIZE: usize = 1 + VehicleInputs::WIRE_SIZE;

const INV_SQRT2: f32 = std::f32::consts::FRAC_1_SQRT_2;
const Q11_MAX: f32 = 2047.0;
const COMPACT_Z_OFFSET_M: f32 = 2048.0;

// EventTarget tags.
const TARGET_SERVER: u8 = 0;
const TARGET_BROADCAST: u8 = 1;
const TARGET_PLAYER: u8 = 2;

/// Encodes a framed [`Packet`] into a newly allocated buffer.
pub fn encode_packet(packet: &Packet) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::with_capacity(128);
    encode_packet_into(packet, &mut out)?;
    Ok(out)
}

/// Encodes a framed [`Packet`] into `out` (clearing `out` first).
pub fn encode_packet_into(packet: &Packet, out: &mut Vec<u8>) -> Result<(), CodecError> {
    out.clear();
    let lane_bits = packet.header.flags & header_flags::LANE_MASK;
    let flags = match &packet.payload {
        PacketPayload::Reliable(_) => header_flags::RELIABLE | lane_bits,
        PacketPayload::Unreliable(_) => header_flags::UNRELIABLE | lane_bits,
        PacketPayload::AckOnly => header_flags::ACK_ONLY | lane_bits,
    };

    let mut w = Writer { buf: out };
    encode_header(&mut w, packet.header, flags);

    match &packet.payload {
        PacketPayload::Reliable(msg) => encode_reliable(&mut w, msg)?,
        PacketPayload::Unreliable(msg) => encode_unreliable(&mut w, msg)?,
        PacketPayload::AckOnly => {}
    }

    if w.buf.len() > MAX_PACKET_SIZE {
        return Err(CodecError::PacketTooLarge {
            size: w.buf.len(),
            limit: MAX_PACKET_SIZE,
        });
    }
    Ok(())
}

/// Zero-allocation encoder for `UnreliableMsg::StateSnapshot` directly from a `&[PlayerState]`
/// slice into a reusable `out` buffer. Wire-identical to [`encode_packet_into`].
pub fn encode_state_snapshot_into(
    header: PacketHeader,
    server_tick: u32,
    server_time_ms: u32,
    states: &[PlayerState],
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if states.len() > MAX_STATES_PER_SNAPSHOT_PACKET {
        return Err(CodecError::LengthLimitExceeded {
            len: states.len(),
            limit: MAX_STATES_PER_SNAPSHOT_PACKET,
        });
    }
    let exact_len = PACKET_HEADER_SIZE + 10 + states.len() * crate::types::PLAYER_STATE_WIRE_SIZE;
    out.clear();
    out.reserve(exact_len);
    let mut w = Writer { buf: out };
    let lane_bits = header.flags & header_flags::LANE_MASK;
    encode_header(&mut w, header, header_flags::UNRELIABLE | lane_bits);
    w.u8(TAG_STATE_SNAPSHOT);
    w.u32(server_tick);
    w.u32(server_time_ms);
    w.u8(states.len() as u8);
    for state in states {
        encode_player_state(&mut w, state)?;
    }
    if w.buf.len() > MAX_PACKET_SIZE {
        return Err(CodecError::PacketTooLarge {
            size: w.buf.len(),
            limit: MAX_PACKET_SIZE,
        });
    }
    Ok(())
}

/// Zero-allocation encoder for `UnreliableMsg::VehicleSnapshot` directly from a `&[VehicleState]`
/// slice into a reusable `out` buffer. Wire-identical to [`encode_packet_into`].
pub fn encode_vehicle_snapshot_into(
    header: PacketHeader,
    server_tick: u32,
    vehicles: &[VehicleState],
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if vehicles.len() > MAX_VEHICLES_PER_SNAPSHOT_PACKET {
        return Err(CodecError::LengthLimitExceeded {
            len: vehicles.len(),
            limit: MAX_VEHICLES_PER_SNAPSHOT_PACKET,
        });
    }
    out.clear();
    out.reserve(PACKET_HEADER_SIZE + 6 + vehicles.len() * 80);
    let mut w = Writer { buf: out };
    let lane_bits = header.flags & header_flags::LANE_MASK;
    encode_header(&mut w, header, header_flags::UNRELIABLE | lane_bits);
    w.u8(TAG_VEHICLE_SNAPSHOT);
    w.u32(server_tick);
    w.u8(vehicles.len() as u8);
    for veh in vehicles {
        encode_vehicle_state(&mut w, veh)?;
    }
    if w.buf.len() > MAX_PACKET_SIZE {
        return Err(CodecError::PacketTooLarge {
            size: w.buf.len(),
            limit: MAX_PACKET_SIZE,
        });
    }
    Ok(())
}

/// Zero-allocation encoder for `UnreliableMsg::VehicleSnapshot` selecting vehicles by index from
/// `all_vehicles` without cloning `VehicleState` or its `seat_occupants` `Vec`.
pub fn encode_vehicle_snapshot_indexed_into(
    header: PacketHeader,
    server_tick: u32,
    all_vehicles: &[VehicleState],
    indices: &[usize],
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if indices.len() > MAX_VEHICLES_PER_SNAPSHOT_PACKET {
        return Err(CodecError::LengthLimitExceeded {
            len: indices.len(),
            limit: MAX_VEHICLES_PER_SNAPSHOT_PACKET,
        });
    }
    out.clear();
    out.reserve(PACKET_HEADER_SIZE + 6 + indices.len() * 80);
    let mut w = Writer { buf: out };
    let lane_bits = header.flags & header_flags::LANE_MASK;
    encode_header(&mut w, header, header_flags::UNRELIABLE | lane_bits);
    w.u8(TAG_VEHICLE_SNAPSHOT);
    w.u32(server_tick);
    w.u8(indices.len() as u8);
    for &idx in indices {
        let veh = all_vehicles.get(idx).ok_or(CodecError::Truncated {
            needed: idx.saturating_add(1),
            remaining: all_vehicles.len(),
        })?;
        encode_vehicle_state(&mut w, veh)?;
    }
    if w.buf.len() > MAX_PACKET_SIZE {
        return Err(CodecError::PacketTooLarge {
            size: w.buf.len(),
            limit: MAX_PACKET_SIZE,
        });
    }
    Ok(())
}

/// Zero-allocation encoder for `UnreliableMsg::VoiceFrame` directly from a borrowed [`VoiceFrame`]
/// into a reusable `out` buffer. Wire-identical to [`encode_packet_into`].
pub fn encode_voice_frame_into(
    header: PacketHeader,
    vf: &VoiceFrame,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if vf.data.len() > MAX_VOICE_PAYLOAD_BYTES {
        return Err(CodecError::LengthLimitExceeded {
            len: vf.data.len(),
            limit: MAX_VOICE_PAYLOAD_BYTES,
        });
    }
    out.clear();
    out.reserve(PACKET_HEADER_SIZE + 17 + vf.data.len());
    let mut w = Writer { buf: out };
    let lane_bits = header.flags & header_flags::LANE_MASK;
    encode_header(&mut w, header, header_flags::UNRELIABLE | lane_bits);
    w.u8(TAG_VOICE_FRAME);
    w.u16(vf.speaker_id.raw());
    w.u32(vf.seq);
    w.u8(vf.codec_id);
    w.u16(vf.sample_rate);
    w.u8(vf.channels);
    w.u8(vf.range.as_u8());
    w.u32(vf.radio_freq);
    w.blob(&vf.data, MAX_VOICE_PAYLOAD_BYTES)?;
    if w.buf.len() > MAX_PACKET_SIZE {
        return Err(CodecError::PacketTooLarge {
            size: w.buf.len(),
            limit: MAX_PACKET_SIZE,
        });
    }
    Ok(())
}

/// Zero-allocation encoder for `PacketPayload::AckOnly` into a reusable `out` buffer.
#[inline]
pub fn encode_ack_only_into(header: PacketHeader, out: &mut Vec<u8>) -> Result<(), CodecError> {
    out.clear();
    out.reserve(PACKET_HEADER_SIZE);
    let mut w = Writer { buf: out };
    let lane_bits = header.flags & header_flags::LANE_MASK;
    encode_header(&mut w, header, header_flags::ACK_ONLY | lane_bits);
    Ok(())
}

/// Zero-allocation encoder for a borrowed [`ReliableMsg`] with an explicit [`PacketHeader`].
pub fn encode_reliable_msg_into(
    header: PacketHeader,
    msg: &ReliableMsg,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    out.clear();
    out.reserve(64);
    let mut w = Writer { buf: out };
    let lane_bits = header.flags & header_flags::LANE_MASK;
    encode_header(&mut w, header, header_flags::RELIABLE | lane_bits);
    encode_reliable(&mut w, msg)?;
    if w.buf.len() > MAX_PACKET_SIZE {
        return Err(CodecError::PacketTooLarge {
            size: w.buf.len(),
            limit: MAX_PACKET_SIZE,
        });
    }
    Ok(())
}

/// Zero-allocation encoder for a single [`PlayerState`] (exactly `PLAYER_STATE_WIRE_SIZE` = 83 bytes)
/// appended onto `out` (does NOT clear `out`). Used to pre-encode each actor once per tick.
#[inline]
pub fn append_player_state_wire(state: &PlayerState, out: &mut Vec<u8>) -> Result<(), CodecError> {
    let mut w = Writer { buf: out };
    encode_player_state(&mut w, state)
}

/// Zero-allocation encoder for `UnreliableMsg::StateSnapshot` assembled from pre-encoded
/// `PLAYER_STATE_WIRE_SIZE`-byte slices indexed by `indices`. Wire-identical to [`encode_packet_into`].
pub fn encode_state_snapshot_preencoded_into(
    header: PacketHeader,
    server_tick: u32,
    server_time_ms: u32,
    encoded_states: &[u8],
    indices: &[usize],
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if indices.len() > MAX_STATES_PER_SNAPSHOT_PACKET {
        return Err(CodecError::LengthLimitExceeded {
            len: indices.len(),
            limit: MAX_STATES_PER_SNAPSHOT_PACKET,
        });
    }
    let stride = crate::types::PLAYER_STATE_WIRE_SIZE;
    let exact_len = PACKET_HEADER_SIZE + 10 + indices.len() * stride;
    out.clear();
    out.reserve(exact_len);
    let mut w = Writer { buf: out };
    let lane_bits = header.flags & header_flags::LANE_MASK;
    encode_header(&mut w, header, header_flags::UNRELIABLE | lane_bits);
    w.u8(TAG_STATE_SNAPSHOT);
    w.u32(server_tick);
    w.u32(server_time_ms);
    w.u8(indices.len() as u8);
    for &idx in indices {
        let off = idx.checked_mul(stride).ok_or(CodecError::Truncated {
            needed: usize::MAX,
            remaining: encoded_states.len(),
        })?;
        let end = off.checked_add(stride).ok_or(CodecError::Truncated {
            needed: usize::MAX,
            remaining: encoded_states.len(),
        })?;
        let slice = encoded_states.get(off..end).ok_or(CodecError::Truncated {
            needed: end,
            remaining: encoded_states.len(),
        })?;
        w.bytes(slice);
    }
    if w.buf.len() > MAX_PACKET_SIZE {
        return Err(CodecError::PacketTooLarge {
            size: w.buf.len(),
            limit: MAX_PACKET_SIZE,
        });
    }
    Ok(())
}

/// Estimates the encoded wire size in bytes of a single [`StateBagDelta`] payload (without packet header).
#[inline]
pub fn estimate_state_bag_delta_wire_len(delta: &StateBagDelta) -> usize {
    let target_len = match delta.target {
        BagTarget::Global => 1,
        BagTarget::Player(_) => 3,
        BagTarget::Entity(_) => 5,
    };
    let val_len = match &delta.value {
        BagValue::Null => 1,
        BagValue::Bool(_) => 2,
        BagValue::Int(_) | BagValue::Float(_) => 9,
        BagValue::Str(s) => 3 + s.len(),
        BagValue::Bytes(b) => 3 + b.len(),
    };
    target_len + 2 + delta.key.len() + 8 + 1 + val_len
}

/// Patches `seq`, `ack`, and `ack_bits` in an already-encoded packet buffer in-place (`bytes[6..18]`)
/// so `broadcast_reliable` serializes the message body once instead of N times.
#[inline]
pub fn patch_packet_header_in_place(buf: &mut [u8], header: PacketHeader) {
    debug_assert!(buf.len() >= PACKET_HEADER_SIZE);
    if buf.len() < PACKET_HEADER_SIZE {
        return;
    }
    let kind = buf[5] & header_flags::KIND_MASK;
    buf[5] = kind | (header.flags & header_flags::LANE_MASK);
    buf[6..10].copy_from_slice(&header.seq.to_le_bytes());
    buf[10..14].copy_from_slice(&header.ack.to_le_bytes());
    buf[14..18].copy_from_slice(&header.ack_bits.to_le_bytes());
}

/// Appends a single quantized compact [`PlayerState`] record onto `out` (does NOT clear `out`).
///
/// - `high_precision == true` (Near tier `<= 120 m`): `0.488 mm` sub-millimeter 10 B position,
///   `0.0055°` `u16` heading, and `1.56 cm/s` `3 × i16` velocity (`~21 B` moving / `15 B` idle).
/// - `high_precision == false` (Mid/Far tier `> 120 m`): `3.125 cm` XY / `12.5 cm` Z 7 B position,
///   `1.4°` `u8` heading, and compact `3 × i8` velocity (`~14 B` moving / `11 B` idle).
/// - `include_ped_model == false`: omits the 8-byte `ped_model` on steady-state ticks (client
///   preserves the peer's known `ped_model` from `Welcome`/`PlayerJoin`/`first_sync`).
pub fn append_compact_player_state_wire(
    s: &PlayerState,
    high_precision: bool,
    include_ped_model: bool,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    append_compact_player_state_wire_inner(s, high_precision, include_ped_model, false, out)
}

/// Appends a V3 slim quantized compact [`PlayerState`] record onto `out` for peers that
/// negotiated `V3_SCOPED_STATE_BAGS` (`TAG_COMPACT_STATE_SNAPSHOT_V3`).
///
/// When `slim_seated` is `true` and `s.veh_net_id.is_valid()`, omits the 21 redundant vehicle
/// transform bytes (`veh_model` 8 B + `veh_pos` 11 B + `veh_heading` 2 B) because the observer
/// already receives `VehicleState` for that `veh_net_id`.
pub fn append_compact_player_state_wire_v3(
    s: &PlayerState,
    high_precision: bool,
    include_ped_model: bool,
    slim_seated: bool,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    append_compact_player_state_wire_inner(s, high_precision, include_ped_model, slim_seated, out)
}

fn append_compact_player_state_wire_inner(
    s: &PlayerState,
    high_precision: bool,
    include_ped_model: bool,
    slim_seated: bool,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if !s.pos[0].is_finite()
        || !s.pos[1].is_finite()
        || !s.pos[2].is_finite()
        || !s.heading.is_finite()
        || !s.vel[0].is_finite()
        || !s.vel[1].is_finite()
        || !s.vel[2].is_finite()
    {
        return Err(CodecError::NonFiniteFloat);
    }
    let has_vehicle = s.seat_idx >= 0 || s.veh_model != 0 || s.veh_net_id.is_valid();
    if has_vehicle
        && (!s.veh_pos[0].is_finite()
            || !s.veh_pos[1].is_finite()
            || !s.veh_pos[2].is_finite()
            || !s.veh_heading.is_finite())
    {
        return Err(CodecError::NonFiniteFloat);
    }

    let pos_submm = if high_precision {
        pack_pos_submm_10b(s.pos)
    } else {
        None
    };
    let pos_compact = if !high_precision {
        pack_pos_compact_7b(s.pos)
    } else {
        None
    };
    let use_fallback_pos = if high_precision {
        pos_submm.is_none()
    } else {
        pos_compact.is_none()
    };

    let vel_sq = s.vel[0] * s.vel[0] + s.vel[1] * s.vel[1] + s.vel[2] * s.vel[2];
    let vel_mode = if vel_sq < 1e-6 {
        0u8
    } else if !high_precision
        && s.vel[0].abs() <= 15.5
        && s.vel[1].abs() <= 15.5
        && s.vel[2].abs() <= 15.5
    {
        CP_VEL_COARSE
    } else {
        CP_VEL_FINE
    };

    let mut mask = vel_mode;
    if high_precision {
        mask |= CP_HIGH_PREC_POS;
    }
    if use_fallback_pos {
        mask |= CP_POS_FALLBACK_F32;
    }
    if include_ped_model && s.ped_model != 0 {
        mask |= CP_HAS_PED_MODEL;
    }
    if s.weapon_hash != 0 {
        mask |= CP_HAS_WEAPON;
    }
    if s.flags != 0 {
        mask |= CP_HAS_FLAGS;
    }
    if has_vehicle {
        mask |= CP_HAS_VEHICLE;
    }

    let mut w = Writer { buf: out };
    w.u16(s.player_id.raw());
    w.u8(mask);

    if let Some(p10) = pos_submm {
        w.bytes(&p10);
    } else if let Some(p7) = pos_compact {
        w.bytes(&p7);
    } else {
        w.vec3(s.pos)?;
    }

    if high_precision {
        w.u16(quantize_heading_u16(s.heading));
    } else {
        w.u8(quantize_heading_u8(s.heading));
    }

    if (mask & CP_VEL_FINE) != 0 {
        w.bytes(&quantize_vel_i16(s.vel[0]).to_le_bytes());
        w.bytes(&quantize_vel_i16(s.vel[1]).to_le_bytes());
        w.bytes(&quantize_vel_i16(s.vel[2]).to_le_bytes());
    } else if (mask & CP_VEL_COARSE) != 0 {
        w.i8(quantize_vel_i8(s.vel[0]));
        w.i8(quantize_vel_i8(s.vel[1]));
        w.i8(quantize_vel_i8(s.vel[2]));
    }

    if (mask & CP_HAS_PED_MODEL) != 0 {
        w.u64(s.ped_model);
    }
    if (mask & CP_HAS_WEAPON) != 0 {
        w.u32(s.weapon_hash);
    }
    if (mask & CP_HAS_FLAGS) != 0 {
        w.u32(s.flags);
    }
    if has_vehicle {
        w.u32(s.veh_net_id.raw());
        if slim_seated && s.veh_net_id.is_valid() {
            // V3 slim seated record: omits redundant `veh_model (8 B) + veh_pos (11 B) +
            // veh_heading (2 B)` = 21 B saved when observer tracks `VehicleState(veh_net_id)`.
            w.i8(s.seat_idx);
        } else {
            w.u64(s.veh_model);
            if high_precision {
                if let Some(vp10) = pack_pos_submm_10b(s.veh_pos) {
                    w.u8(1);
                    w.bytes(&vp10);
                } else {
                    w.u8(0);
                    w.vec3(s.veh_pos)?;
                }
                w.u16(quantize_heading_u16(s.veh_heading));
            } else {
                if let Some(vp7) = pack_pos_compact_7b(s.veh_pos) {
                    w.u8(2);
                    w.bytes(&vp7);
                } else {
                    w.u8(0);
                    w.vec3(s.veh_pos)?;
                }
                w.u8(quantize_heading_u8(s.veh_heading));
            }
            w.i8(s.seat_idx);
        }
    }
    Ok(())
}

/// Begins a V3 slim `TAG_COMPACT_STATE_SNAPSHOT_V3` packet inside `out` (clearing `out` first).
#[inline]
pub fn begin_compact_state_snapshot_v3(
    header: PacketHeader,
    server_tick: u32,
    server_time_ms: u32,
    out: &mut Vec<u8>,
) -> usize {
    out.clear();
    let mut w = Writer { buf: out };
    let lane_bits = header.flags & header_flags::LANE_MASK;
    encode_header(&mut w, header, header_flags::UNRELIABLE | lane_bits);
    w.u8(TAG_COMPACT_STATE_SNAPSHOT_V3);
    w.u32(server_tick);
    w.u32(server_time_ms);
    let count_offset = w.buf.len();
    w.u8(0);
    count_offset
}

/// Begins a `TAG_COMPACT_STATE_SNAPSHOT` packet inside `out` (clearing `out` first), returning
/// the byte index of the `count: u8` field so the caller can append pre-encoded compact records
/// up to `MAX_PACKET_SIZE` and finalize with [`finish_compact_snapshot_packet`].
#[inline]
pub fn begin_compact_state_snapshot(
    header: PacketHeader,
    server_tick: u32,
    server_time_ms: u32,
    out: &mut Vec<u8>,
) -> usize {
    out.clear();
    let mut w = Writer { buf: out };
    let lane_bits = header.flags & header_flags::LANE_MASK;
    encode_header(&mut w, header, header_flags::UNRELIABLE | lane_bits);
    w.u8(TAG_COMPACT_STATE_SNAPSHOT);
    w.u32(server_tick);
    w.u32(server_time_ms);
    let count_offset = w.buf.len();
    w.u8(0);
    count_offset
}

/// Appends a single quantized compact [`VehicleState`] record onto `out` (does NOT clear `out`),
/// using Smallest-Three 35-bit (`5 B`) quaternion encoding (`< 0.04°` error) and fixed-point pos.
pub fn append_compact_vehicle_state_wire(
    v: &VehicleState,
    high_precision: bool,
    include_model: bool,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if v.seat_occupants.len() > MAX_VEHICLE_SEATS {
        return Err(CodecError::LengthLimitExceeded {
            len: v.seat_occupants.len(),
            limit: MAX_VEHICLE_SEATS,
        });
    }
    if v.pos.iter().any(|x| !x.is_finite())
        || v.rot_quat.iter().any(|x| !x.is_finite())
        || v.vel.iter().any(|x| !x.is_finite())
        || v.ang_vel.iter().any(|x| !x.is_finite())
        || !v.steer_angle.is_finite()
    {
        return Err(CodecError::NonFiniteFloat);
    }

    let pos_submm = if high_precision {
        pack_pos_submm_10b(v.pos)
    } else {
        None
    };
    let pos_compact = if !high_precision {
        pack_pos_compact_7b(v.pos)
    } else {
        None
    };
    let use_fallback_pos = if high_precision {
        pos_submm.is_none()
    } else {
        pos_compact.is_none()
    };

    let has_vel = (v.vel[0] * v.vel[0] + v.vel[1] * v.vel[1] + v.vel[2] * v.vel[2]) >= 1e-6;
    let has_ang_vel = high_precision
        && (v.ang_vel[0] * v.ang_vel[0]
            + v.ang_vel[1] * v.ang_vel[1]
            + v.ang_vel[2] * v.ang_vel[2])
            >= 1e-6;
    let has_steer = high_precision && v.steer_angle.abs() >= 1e-3;

    let mut mask = 0u8;
    if high_precision {
        mask |= CV_HIGH_PREC_POS;
    }
    if use_fallback_pos {
        mask |= CV_POS_FALLBACK_F32;
    }
    if include_model && v.model != 0 {
        mask |= CV_HAS_MODEL;
    }
    if has_vel {
        mask |= CV_HAS_VEL;
    }
    if has_ang_vel {
        mask |= CV_HAS_ANG_VEL;
    }
    if has_steer {
        mask |= CV_HAS_STEER;
    }
    if v.flags != 0 {
        mask |= CV_HAS_FLAGS;
    }
    if !v.seat_occupants.is_empty() {
        mask |= CV_HAS_SEATS;
    }

    let mut w = Writer { buf: out };
    w.u32(v.net_id.raw());
    w.u16(v.owner.raw());
    w.u8(mask);

    if let Some(p10) = pos_submm {
        w.bytes(&p10);
    } else if let Some(p7) = pos_compact {
        w.bytes(&p7);
    } else {
        w.vec3(v.pos)?;
    }

    w.bytes(&pack_quat35_5b(v.rot_quat));

    if (mask & CV_HAS_MODEL) != 0 {
        w.u64(v.model);
    }
    if has_vel {
        w.bytes(&quantize_vel_i16(v.vel[0]).to_le_bytes());
        w.bytes(&quantize_vel_i16(v.vel[1]).to_le_bytes());
        w.bytes(&quantize_vel_i16(v.vel[2]).to_le_bytes());
    }
    if has_ang_vel {
        w.bytes(&quantize_ang_vel_i16(v.ang_vel[0]).to_le_bytes());
        w.bytes(&quantize_ang_vel_i16(v.ang_vel[1]).to_le_bytes());
        w.bytes(&quantize_ang_vel_i16(v.ang_vel[2]).to_le_bytes());
    }
    if has_steer {
        w.i8(quantize_steer_i8(v.steer_angle));
    }
    if (mask & CV_HAS_FLAGS) != 0 {
        w.u16(v.flags);
    }
    if (mask & CV_HAS_SEATS) != 0 {
        w.u8(v.seat_occupants.len() as u8);
        for &(seat, pid) in &v.seat_occupants {
            w.i8(seat);
            w.u16(pid.raw());
        }
    }
    Ok(())
}

/// Begins a `TAG_COMPACT_VEHICLE_SNAPSHOT` packet inside `out` (clearing `out` first), returning
/// the byte index of the `count: u8` field.
#[inline]
pub fn begin_compact_vehicle_snapshot(
    header: PacketHeader,
    server_tick: u32,
    out: &mut Vec<u8>,
) -> usize {
    out.clear();
    let mut w = Writer { buf: out };
    let lane_bits = header.flags & header_flags::LANE_MASK;
    encode_header(&mut w, header, header_flags::UNRELIABLE | lane_bits);
    w.u8(TAG_COMPACT_VEHICLE_SNAPSHOT);
    w.u32(server_tick);
    let count_offset = w.buf.len();
    w.u8(0);
    count_offset
}

/// Encoded size of the driver-inputs extension for `entries` vehicles (`0` when there are none).
#[inline]
pub const fn vehicle_inputs_ext_len(entries: usize) -> usize {
    if entries == 0 {
        0
    } else {
        2 + entries * VEHICLE_INPUTS_ENTRY_SIZE
    }
}

/// Appends driver inputs after the last record of a compact vehicle snapshot, as
/// `(record index, inputs)` pairs. Only for peers that ignore unknown trailing bytes
/// ([`crate::compat::WIRE_SCHEMA_REV_TOLERANT`]). Writes nothing for no entries.
pub fn append_vehicle_inputs_ext(entries: &[(u8, VehicleInputs)], out: &mut Vec<u8>) {
    debug_assert!(entries.len() <= MAX_COMPACT_VEHICLES_PER_PACKET);
    if entries.is_empty() {
        return;
    }
    let mut w = Writer { buf: out };
    w.u8(EXT_VEHICLE_INPUTS);
    w.u8(entries.len() as u8);
    for &(record, inputs) in entries {
        w.u8(record);
        w.bytes(&inputs.to_bytes());
    }
}

/// Finalizes the record count byte for a compact state or vehicle snapshot packet.
#[inline]
pub fn finish_compact_snapshot_packet(out: &mut [u8], count_offset: usize, count: u8) {
    if let Some(slot) = out.get_mut(count_offset) {
        *slot = count;
    }
}

#[inline]
fn encode_header(w: &mut Writer<'_>, header: PacketHeader, flags: u8) {
    w.bytes(&PROTOCOL_MAGIC);
    w.u8(header.version);
    w.u8(flags);
    w.u32(header.seq);
    w.u32(header.ack);
    w.u32(header.ack_bits);
}

/// A packet whose header parsed but whose message tag this build does not know.
///
/// The header is still valid, so the receiver can process its piggybacked ACK and, for a
/// reliable packet, consume the sequence number instead of stalling the lane forever.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SkippedPacket {
    pub header: PacketHeader,
    /// True for a reliable packet (its `header.seq` must be acknowledged and skipped).
    pub reliable: bool,
    /// The unknown message tag byte.
    pub tag: u8,
}

/// Result of the forward-compatible [`decode_packet_compat`].
#[derive(Clone, Debug, PartialEq)]
pub enum DecodedPacket {
    /// A message this build understands. `trailing` counts bytes a newer peer appended after
    /// the fields this build knows; they are ignored.
    Known { packet: Packet, trailing: usize },
    /// A message tag added by a newer build.
    Skipped(SkippedPacket),
}

impl DecodedPacket {
    /// The decoded packet, or `None` for a skipped unknown message.
    pub fn into_known(self) -> Option<Packet> {
        match self {
            Self::Known { packet, .. } => Some(packet),
            Self::Skipped(_) => None,
        }
    }
}

/// True when `tag` is a reliable message tag this build can decode.
#[inline]
pub const fn reliable_tag_known(tag: u8) -> bool {
    tag >= TAG_HELLO && tag <= TAG_FACETS
}

/// True when `tag` is an unreliable message tag this build can decode.
#[inline]
pub const fn unreliable_tag_known(tag: u8) -> bool {
    tag >= TAG_LOCAL_STATE && tag <= TAG_FACETS_UNRELIABLE
}

/// Decodes a framed [`Packet`] from raw UDP bytes with strict bounds checking.
///
/// Strict form: an unknown tag or trailing bytes are errors. Transports use
/// [`decode_packet_compat`], which lets differently-aged builds talk to each other.
pub fn decode_packet(bytes: &[u8]) -> Result<Packet, CodecError> {
    let (header, mut r) = decode_header(bytes)?;
    let payload = match header.flags & header_flags::KIND_MASK {
        header_flags::RELIABLE => PacketPayload::Reliable(decode_reliable(&mut r)?),
        header_flags::UNRELIABLE => PacketPayload::Unreliable(decode_unreliable(&mut r)?),
        header_flags::ACK_ONLY => PacketPayload::AckOnly,
        _ => return Err(CodecError::InvalidFlags(header.flags)),
    };

    if r.remaining() != 0 {
        return Err(CodecError::TrailingBytes(r.remaining()));
    }

    Ok(Packet { header, payload })
}

/// Forward-compatible decode used by the client and server transports.
///
/// Differs from [`decode_packet`] in two ways, both needed for builds of different ages to
/// share a session:
/// - a top-level message tag this build does not know yields [`DecodedPacket::Skipped`]
///   (the packet boundary delimits it, so no length prefix is needed);
/// - bytes after the last known field of a known message are ignored, so a newer peer can
///   append optional fields.
///
/// A known message that fails to parse is still an error.
pub fn decode_packet_compat(bytes: &[u8]) -> Result<DecodedPacket, CodecError> {
    let (header, mut r) = decode_header(bytes)?;
    let payload = match header.flags & header_flags::KIND_MASK {
        header_flags::RELIABLE => {
            let tag = r.peek_u8()?;
            if !reliable_tag_known(tag) {
                return Ok(DecodedPacket::Skipped(SkippedPacket {
                    header,
                    reliable: true,
                    tag,
                }));
            }
            PacketPayload::Reliable(decode_reliable(&mut r)?)
        }
        header_flags::UNRELIABLE => {
            let tag = r.peek_u8()?;
            if !unreliable_tag_known(tag) {
                return Ok(DecodedPacket::Skipped(SkippedPacket {
                    header,
                    reliable: false,
                    tag,
                }));
            }
            PacketPayload::Unreliable(decode_unreliable(&mut r)?)
        }
        header_flags::ACK_ONLY => PacketPayload::AckOnly,
        _ => return Err(CodecError::InvalidFlags(header.flags)),
    };
    Ok(DecodedPacket::Known {
        packet: Packet { header, payload },
        trailing: r.remaining(),
    })
}

/// For a reliable packet whose message fails to decode although its tag is known (a bug or a
/// version mismatch on the sending side), returns the valid header so the receiver can still
/// consume the sequence number like it does for an unknown tag. Left unconsumed, the sender
/// retransmits the same bytes forever and every later message on the lane waits behind them.
/// Only for use on authenticated packets; [`decode_packet_compat`] itself is unchanged.
pub fn undecodable_reliable_header(bytes: &[u8]) -> Option<SkippedPacket> {
    let (header, r) = decode_header(bytes).ok()?;
    if header.flags & header_flags::KIND_MASK != header_flags::RELIABLE {
        return None;
    }
    let tag = r.peek_u8().ok()?;
    Some(SkippedPacket {
        header,
        reliable: true,
        tag,
    })
}

fn decode_header(bytes: &[u8]) -> Result<(PacketHeader, Reader<'_>), CodecError> {
    if bytes.len() > MAX_PACKET_SIZE {
        return Err(CodecError::PacketTooLarge {
            size: bytes.len(),
            limit: MAX_PACKET_SIZE,
        });
    }
    if bytes.len() < PACKET_HEADER_SIZE {
        return Err(CodecError::Truncated {
            needed: PACKET_HEADER_SIZE,
            remaining: bytes.len(),
        });
    }

    let mut r = Reader { buf: bytes, pos: 0 };
    let magic = r.take(4)?;
    if magic != PROTOCOL_MAGIC {
        return Err(CodecError::BadMagic);
    }
    let version = r.u8()?;
    if !protocol_version_supported(version) {
        return Err(CodecError::UnsupportedVersion(version));
    }
    let flags = r.u8()?;
    let seq = r.u32()?;
    let ack = r.u32()?;
    let ack_bits = r.u32()?;

    if (flags & !header_flags::VALID_MASK) != 0 {
        return Err(CodecError::InvalidFlags(flags));
    }
    Ok((
        PacketHeader {
            version,
            flags,
            seq,
            ack,
            ack_bits,
        },
        r,
    ))
}

fn encode_reliable(w: &mut Writer<'_>, msg: &ReliableMsg) -> Result<(), CodecError> {
    match msg {
        ReliableMsg::Hello {
            protocol_version,
            nickname,
            ped_model,
        } => {
            w.u8(TAG_HELLO);
            w.u8(*protocol_version);
            w.str(nickname, MAX_STRING_LEN)?;
            w.u64(*ped_model);
        }
        ReliableMsg::Welcome {
            player_id,
            server_info,
            existing_players,
        } => {
            w.u8(TAG_WELCOME);
            w.u16(player_id.raw());
            w.str(&server_info.name, MAX_STRING_LEN)?;
            w.u16(server_info.max_players);
            w.u16(server_info.tick_rate_hz);
            w.u8(server_info.server_profile.as_u8());
            if server_info.resources.len() > MAX_RESOURCES_IN_WELCOME {
                return Err(CodecError::LengthLimitExceeded {
                    len: server_info.resources.len(),
                    limit: MAX_RESOURCES_IN_WELCOME,
                });
            }
            w.u8(server_info.resources.len() as u8);
            for res in &server_info.resources {
                w.str(res, MAX_STRING_LEN)?;
            }
            if existing_players.len() > MAX_PEERS_IN_WELCOME {
                return Err(CodecError::LengthLimitExceeded {
                    len: existing_players.len(),
                    limit: MAX_PEERS_IN_WELCOME,
                });
            }
            w.u8(existing_players.len() as u8);
            for peer in existing_players {
                encode_peer_info(w, peer)?;
            }
        }
        ReliableMsg::PlayerJoin { player } => {
            w.u8(TAG_PLAYER_JOIN);
            encode_peer_info(w, player)?;
        }
        ReliableMsg::PlayerLeave { player_id, reason } => {
            w.u8(TAG_PLAYER_LEAVE);
            w.u16(player_id.raw());
            w.str(reason, MAX_STRING_LEN)?;
        }
        ReliableMsg::Disconnect { reason } => {
            w.u8(TAG_DISCONNECT);
            w.str(reason, MAX_STRING_LEN)?;
        }
        ReliableMsg::SetModel {
            player_id,
            ped_model,
        } => {
            w.u8(TAG_SET_MODEL);
            w.u16(player_id.raw());
            w.u64(*ped_model);
        }
        ReliableMsg::Ping {
            nonce,
            client_time_ms,
        } => {
            w.u8(TAG_PING);
            w.u32(*nonce);
            w.u32(*client_time_ms);
        }
        ReliableMsg::Pong {
            nonce,
            client_time_ms,
            server_time_ms,
        } => {
            w.u8(TAG_PONG);
            w.u32(*nonce);
            w.u32(*client_time_ms);
            w.u32(*server_time_ms);
        }
        ReliableMsg::Chat {
            sender_id,
            sender_name,
            message,
        } => {
            w.u8(TAG_CHAT);
            w.u16(sender_id.raw());
            w.str(sender_name, MAX_STRING_LEN)?;
            w.str(message, MAX_STRING_LEN)?;
        }
        ReliableMsg::NetEvent {
            target,
            sender_id,
            name,
            payload,
        } => {
            w.u8(TAG_NET_EVENT);
            match *target {
                EventTarget::Server => w.u8(TARGET_SERVER),
                EventTarget::Broadcast => w.u8(TARGET_BROADCAST),
                EventTarget::Player(id) => {
                    w.u8(TARGET_PLAYER);
                    w.u16(id.raw());
                }
            }
            w.u16(sender_id.raw());
            w.str(name, MAX_STRING_LEN)?;
            w.blob(payload, MAX_EVENT_PAYLOAD_LEN)?;
        }
        ReliableMsg::StateBagDelta(delta) => {
            w.u8(TAG_STATE_BAG_DELTA);
            encode_state_bag_delta_body(w, delta)?;
        }
        ReliableMsg::StateBagBatch(deltas) => {
            if deltas.len() > MAX_STATE_BAGS_PER_BATCH {
                return Err(CodecError::LengthLimitExceeded {
                    len: deltas.len(),
                    limit: MAX_STATE_BAGS_PER_BATCH,
                });
            }
            w.u8(TAG_STATE_BAG_BATCH);
            w.u8(deltas.len() as u8);
            for delta in deltas {
                encode_state_bag_delta_body(w, delta)?;
            }
        }
        ReliableMsg::OwnershipTransfer(ot) => {
            w.u8(TAG_OWNERSHIP_TRANSFER);
            w.u32(ot.net_id.raw());
            w.u16(ot.old_owner.raw());
            w.u16(ot.new_owner.raw());
            w.str(&ot.reason, MAX_STRING_LEN)?;
        }
        ReliableMsg::WeaponFire(ev) => {
            w.u8(TAG_WEAPON_FIRE);
            w.u16(ev.shooter_id.raw());
            w.u32(ev.shot_seq);
            w.u32(ev.client_time_ms);
            w.u32(ev.weapon_hash);
            w.vec3(ev.origin)?;
            w.vec3(ev.dir)?;
            w.u16(ev.claimed_target.map_or(0, PlayerId::raw));
            w.vec3(ev.claimed_hit_pos)?;
            w.u8(u8::from(ev.headshot));
        }
        ReliableMsg::DamageAck(ack) => {
            w.u8(TAG_DAMAGE_ACK);
            w.u32(ack.shot_seq);
            w.u16(ack.shooter_id.raw());
            w.u16(ack.victim_id.raw());
            w.u32(ack.weapon_hash);
            w.u8(u8::from(ack.accepted));
            w.f32(ack.damage)?;
            w.f32(ack.remaining_health)?;
            w.u8(u8::from(ack.lethal));
            w.vec3(ack.hit_pos)?;
        }
        ReliableMsg::PlayerDied(d) => {
            w.u8(TAG_PLAYER_DIED);
            w.u16(d.player_id.raw());
            w.u16(d.killer_id.map_or(0, PlayerId::raw));
            w.u32(d.weapon_hash);
            w.vec3(d.pos)?;
        }
        ReliableMsg::ServerRespawn(r) => {
            w.u8(TAG_SERVER_RESPAWN);
            w.u16(r.player_id.raw());
            w.vec3(r.pos)?;
            w.f32(r.heading)?;
            w.u64(r.ped_model);
            w.f32(r.health)?;
        }
        ReliableMsg::AnimSync(a) => {
            w.u8(TAG_ANIM_SYNC);
            w.u16(a.player_id.raw());
            w.u32(a.dict_hash);
            w.u32(a.clip_hash);
            w.f32(a.phase)?;
            w.f32(a.speed)?;
            w.u32(a.flags);
        }
        ReliableMsg::DoorState(d) => {
            w.u8(TAG_DOOR_STATE);
            w.u32(d.door_hash);
            w.u8(u8::from(d.locked));
            w.f32(d.open_ratio)?;
        }
        ReliableMsg::WorldEnvState(env) => {
            w.u8(TAG_WORLD_ENV_STATE);
            w.u8(env.hour);
            w.u8(env.minute);
            w.u8(env.second);
            w.u32(env.weather_hash);
            w.u32(env.next_weather_hash);
            w.f32(env.transition_pct)?;
            w.u8(u8::from(env.freeze_clock));
            w.f32(env.population_density)?;
            w.u8(u8::from(env.server_controls_population));
            // Trailing field added in 2.0. Pre-2.0 decoders reject any extra byte and then
            // never ACK this message, so it is only written when set; absent decodes as false.
            if env.enable_wanted_police {
                w.u8(1);
            }
        }
        ReliableMsg::CharacterCreate(req) => {
            w.u8(TAG_CHARACTER_CREATE);
            encode_character_appearance(w, &req.appearance)?;
            encode_appearance_extras(w, &req.appearance);
            encode_appearance_settings(w, &req.appearance)?;
        }
        ReliableMsg::ShopAppearance(req) => {
            w.u8(TAG_SHOP_APPEARANCE);
            w.str(&req.shop_id, MAX_STRING_LEN)?;
            w.u8(req.kind.as_u8());
            encode_opt_u16(w, req.hair_style);
            encode_opt_u8(w, req.hair_color);
            encode_opt_u16(w, req.beard_style);
            encode_opt_u16(w, req.top_drawable);
            encode_opt_u8(w, req.top_texture);
            encode_opt_u16(w, req.pants_drawable);
            encode_opt_u8(w, req.pants_texture);
            encode_opt_u16(w, req.shoes_drawable);
            encode_opt_u8(w, req.shoes_texture);
            encode_opt_u16(w, req.accessories_drawable);
            encode_opt_u8(w, req.accessories_texture);
            // Optional trailing fields (older peers stop reading before them).
            if req.hat.is_some()
                || req.glasses.is_some()
                || req.undershirt.is_some()
                || req.outfit.is_some()
            {
                encode_opt_u16(w, req.hat);
                encode_opt_u16(w, req.glasses);
                encode_opt_u16(w, req.undershirt);
            }
            if let Some(outfit) = req.outfit {
                w.u8(1);
                w.u32(outfit);
            }
        }
        ReliableMsg::CharacterResult(res) => {
            w.u8(TAG_CHARACTER_RESULT);
            w.u8(u8::from(res.accepted));
            w.u8(u8::from(res.locked));
            match &res.appearance {
                Some(app) => {
                    w.u8(1);
                    encode_character_appearance(w, app)?;
                }
                None => w.u8(0),
            }
            w.str(&res.reason, MAX_STRING_LEN)?;
            if let Some(app) = &res.appearance {
                encode_appearance_extras(w, app);
            }
        }
        ReliableMsg::ResourceManifest(manifest) => {
            if manifest.files.len() > MAX_MANIFEST_FILES_PER_PACKET {
                return Err(CodecError::LengthLimitExceeded {
                    len: manifest.files.len(),
                    limit: MAX_MANIFEST_FILES_PER_PACKET,
                });
            }
            w.u8(TAG_RESOURCE_MANIFEST);
            w.u32(manifest.revision);
            w.u16(manifest.total_chunks);
            w.u16(manifest.chunk_index);
            w.str(&manifest.resource, MAX_MANIFEST_RESOURCE_LEN)?;
            w.bytes(&manifest.blake3_root);
            w.u8(manifest.files.len() as u8);
            for file in &manifest.files {
                w.str(&file.path, MAX_MANIFEST_PATH_LEN)?;
                w.bytes(&file.blake3);
                w.u64(file.size);
            }
        }
        ReliableMsg::Facets(deltas) => {
            w.u8(TAG_FACETS);
            encode_facets(w, deltas)?;
        }
        ReliableMsg::ForceTeleport(tp) => {
            w.u8(TAG_FORCE_TELEPORT);
            w.vec3(tp.pos)?;
            w.f32(tp.heading)?;
            w.str(&tp.reason, MAX_STRING_LEN)?;
        }
    }
    Ok(())
}

fn decode_reliable(r: &mut Reader<'_>) -> Result<ReliableMsg, CodecError> {
    let tag = r.u8()?;
    match tag {
        TAG_HELLO => Ok(ReliableMsg::Hello {
            protocol_version: r.u8()?,
            nickname: r.str(MAX_STRING_LEN)?,
            ped_model: r.u64()?,
        }),
        TAG_WELCOME => {
            let player_id = PlayerId(r.u16()?);
            let name = r.str(MAX_STRING_LEN)?;
            let max_players = r.u16()?;
            let tick_rate_hz = r.u16()?;
            let profile_raw = r.u8()?;
            let server_profile =
                ServerProfile::from_u8(profile_raw).ok_or(CodecError::InvalidTag(profile_raw))?;
            let res_count = r.u8()? as usize;
            if res_count > MAX_RESOURCES_IN_WELCOME {
                return Err(CodecError::LengthLimitExceeded {
                    len: res_count,
                    limit: MAX_RESOURCES_IN_WELCOME,
                });
            }
            let mut resources = Vec::with_capacity(res_count.min(r.remaining() / 2));
            for _ in 0..res_count {
                resources.push(r.str(MAX_STRING_LEN)?);
            }
            let peer_count = r.u8()? as usize;
            if peer_count > MAX_PEERS_IN_WELCOME {
                return Err(CodecError::LengthLimitExceeded {
                    len: peer_count,
                    limit: MAX_PEERS_IN_WELCOME,
                });
            }
            let mut existing_players = Vec::with_capacity(peer_count.min(r.remaining() / 12));
            for _ in 0..peer_count {
                existing_players.push(decode_peer_info(r)?);
            }
            Ok(ReliableMsg::Welcome {
                player_id,
                server_info: ServerInfo {
                    name,
                    max_players,
                    tick_rate_hz,
                    server_profile,
                    resources,
                },
                existing_players,
            })
        }
        TAG_PLAYER_JOIN => Ok(ReliableMsg::PlayerJoin {
            player: decode_peer_info(r)?,
        }),
        TAG_PLAYER_LEAVE => Ok(ReliableMsg::PlayerLeave {
            player_id: PlayerId(r.u16()?),
            reason: r.str(MAX_STRING_LEN)?,
        }),
        TAG_DISCONNECT => Ok(ReliableMsg::Disconnect {
            reason: r.str(MAX_STRING_LEN)?,
        }),
        TAG_SET_MODEL => Ok(ReliableMsg::SetModel {
            player_id: PlayerId(r.u16()?),
            ped_model: r.u64()?,
        }),
        TAG_PING => Ok(ReliableMsg::Ping {
            nonce: r.u32()?,
            client_time_ms: r.u32()?,
        }),
        TAG_PONG => Ok(ReliableMsg::Pong {
            nonce: r.u32()?,
            client_time_ms: r.u32()?,
            server_time_ms: r.u32()?,
        }),
        TAG_CHAT => Ok(ReliableMsg::Chat {
            sender_id: PlayerId(r.u16()?),
            sender_name: r.str(MAX_STRING_LEN)?,
            message: r.str(MAX_STRING_LEN)?,
        }),
        TAG_NET_EVENT => {
            let target = match r.u8()? {
                TARGET_SERVER => EventTarget::Server,
                TARGET_BROADCAST => EventTarget::Broadcast,
                TARGET_PLAYER => EventTarget::Player(PlayerId(r.u16()?)),
                other => return Err(CodecError::InvalidTag(other)),
            };
            let sender_id = PlayerId(r.u16()?);
            let name = r.str(MAX_STRING_LEN)?;
            let payload = r.blob(MAX_EVENT_PAYLOAD_LEN)?;
            Ok(ReliableMsg::NetEvent {
                target,
                sender_id,
                name,
                payload,
            })
        }
        TAG_STATE_BAG_DELTA => Ok(ReliableMsg::StateBagDelta(decode_state_bag_delta_body(r)?)),
        TAG_STATE_BAG_BATCH => {
            let count = r.u8()? as usize;
            if count > MAX_STATE_BAGS_PER_BATCH {
                return Err(CodecError::LengthLimitExceeded {
                    len: count,
                    limit: MAX_STATE_BAGS_PER_BATCH,
                });
            }
            let mut deltas = Vec::with_capacity(count.min(r.remaining() / 13));
            for _ in 0..count {
                deltas.push(decode_state_bag_delta_body(r)?);
            }
            Ok(ReliableMsg::StateBagBatch(deltas))
        }
        TAG_OWNERSHIP_TRANSFER => Ok(ReliableMsg::OwnershipTransfer(OwnershipTransfer {
            net_id: NetEntityId(r.u32()?),
            old_owner: PlayerId(r.u16()?),
            new_owner: PlayerId(r.u16()?),
            reason: r.str(MAX_STRING_LEN)?,
        })),
        TAG_WEAPON_FIRE => {
            let shooter_id = PlayerId(r.u16()?);
            let shot_seq = r.u32()?;
            let client_time_ms = r.u32()?;
            let weapon_hash = r.u32()?;
            let origin = r.vec3()?;
            let dir = r.vec3()?;
            let raw_target = r.u16()?;
            let claimed_target = (raw_target != 0).then_some(PlayerId(raw_target));
            let claimed_hit_pos = r.vec3()?;
            let headshot = r.u8()? != 0;
            Ok(ReliableMsg::WeaponFire(WeaponFireEvent {
                shooter_id,
                shot_seq,
                client_time_ms,
                weapon_hash,
                origin,
                dir,
                claimed_target,
                claimed_hit_pos,
                headshot,
            }))
        }
        TAG_DAMAGE_ACK => Ok(ReliableMsg::DamageAck(DamageAck {
            shot_seq: r.u32()?,
            shooter_id: PlayerId(r.u16()?),
            victim_id: PlayerId(r.u16()?),
            weapon_hash: r.u32()?,
            accepted: r.u8()? != 0,
            damage: r.f32()?,
            remaining_health: r.f32()?,
            lethal: r.u8()? != 0,
            hit_pos: r.vec3()?,
        })),
        TAG_PLAYER_DIED => {
            let player_id = PlayerId(r.u16()?);
            let raw_killer = r.u16()?;
            let killer_id = (raw_killer != 0).then_some(PlayerId(raw_killer));
            let weapon_hash = r.u32()?;
            let pos = r.vec3()?;
            Ok(ReliableMsg::PlayerDied(PlayerDied {
                player_id,
                killer_id,
                weapon_hash,
                pos,
            }))
        }
        TAG_SERVER_RESPAWN => Ok(ReliableMsg::ServerRespawn(ServerRespawn {
            player_id: PlayerId(r.u16()?),
            pos: r.vec3()?,
            heading: r.f32()?,
            ped_model: r.u64()?,
            health: r.f32()?,
        })),
        TAG_ANIM_SYNC => Ok(ReliableMsg::AnimSync(AnimSync {
            player_id: PlayerId(r.u16()?),
            dict_hash: r.u32()?,
            clip_hash: r.u32()?,
            phase: r.f32()?,
            speed: r.f32()?,
            flags: r.u32()?,
        })),
        TAG_DOOR_STATE => Ok(ReliableMsg::DoorState(DoorState {
            door_hash: r.u32()?,
            locked: r.u8()? != 0,
            open_ratio: r.f32()?,
        })),
        TAG_WORLD_ENV_STATE => Ok(ReliableMsg::WorldEnvState(WorldEnvState {
            hour: r.u8()?,
            minute: r.u8()?,
            second: r.u8()?,
            weather_hash: r.u32()?,
            next_weather_hash: r.u32()?,
            transition_pct: r.f32()?,
            freeze_clock: r.u8()? != 0,
            population_density: r.f32()?,
            server_controls_population: r.u8()? != 0,
            enable_wanted_police: if r.remaining() > 0 {
                r.u8()? != 0
            } else {
                false
            },
        })),
        TAG_CHARACTER_CREATE => {
            let mut appearance = decode_character_appearance(r)?;
            decode_appearance_extras(r, &mut appearance)?;
            decode_appearance_settings(r, &mut appearance)?;
            Ok(ReliableMsg::CharacterCreate(CharacterCreateRequest {
                appearance,
            }))
        }
        TAG_SHOP_APPEARANCE => {
            let shop_id = r.str(MAX_STRING_LEN)?;
            let kind_raw = r.u8()?;
            let kind = ShopKind::from_u8(kind_raw).ok_or(CodecError::InvalidTag(kind_raw))?;
            Ok(ReliableMsg::ShopAppearance(ShopAppearanceRequest {
                shop_id,
                kind,
                hair_style: decode_opt_u16(r)?,
                hair_color: decode_opt_u8(r)?,
                beard_style: decode_opt_u16(r)?,
                top_drawable: decode_opt_u16(r)?,
                top_texture: decode_opt_u8(r)?,
                pants_drawable: decode_opt_u16(r)?,
                pants_texture: decode_opt_u8(r)?,
                shoes_drawable: decode_opt_u16(r)?,
                shoes_texture: decode_opt_u8(r)?,
                accessories_drawable: decode_opt_u16(r)?,
                accessories_texture: decode_opt_u8(r)?,
                hat: if r.remaining() > 0 {
                    decode_opt_u16(r)?
                } else {
                    None
                },
                glasses: if r.remaining() > 0 {
                    decode_opt_u16(r)?
                } else {
                    None
                },
                undershirt: if r.remaining() > 0 {
                    decode_opt_u16(r)?
                } else {
                    None
                },
                outfit: if r.remaining() >= 5 && r.u8()? != 0 {
                    Some(r.u32()?)
                } else {
                    None
                },
            }))
        }
        TAG_CHARACTER_RESULT => {
            let accepted = r.u8()? != 0;
            let locked = r.u8()? != 0;
            let has_app = r.u8()? != 0;
            let appearance = if has_app {
                Some(decode_character_appearance(r)?)
            } else {
                None
            };
            let reason = r.str(MAX_STRING_LEN)?;
            let mut appearance = appearance;
            if let Some(app) = appearance.as_mut() {
                decode_appearance_extras(r, app)?;
            }
            Ok(ReliableMsg::CharacterResult(CharacterResult {
                accepted,
                locked,
                appearance,
                reason,
            }))
        }
        TAG_RESOURCE_MANIFEST => {
            let revision = r.u32()?;
            let total_chunks = r.u16()?;
            let chunk_index = r.u16()?;
            let resource = r.str(MAX_MANIFEST_RESOURCE_LEN)?;
            let mut blake3_root = [0u8; 32];
            blake3_root.copy_from_slice(r.take(32)?);
            let count = r.u8()? as usize;
            if count > MAX_MANIFEST_FILES_PER_PACKET {
                return Err(CodecError::LengthLimitExceeded {
                    len: count,
                    limit: MAX_MANIFEST_FILES_PER_PACKET,
                });
            }
            let mut files = Vec::with_capacity(count.min(r.remaining() / 42));
            for _ in 0..count {
                let path = r.str(MAX_MANIFEST_PATH_LEN)?;
                let mut blake3 = [0u8; 32];
                blake3.copy_from_slice(r.take(32)?);
                let size = r.u64()?;
                files.push(ResourceManifestFile { path, blake3, size });
            }
            Ok(ReliableMsg::ResourceManifest(ResourceManifestPacket {
                revision,
                total_chunks,
                chunk_index,
                resource,
                blake3_root,
                files,
            }))
        }
        TAG_FACETS => Ok(ReliableMsg::Facets(decode_facets(r)?)),
        TAG_FORCE_TELEPORT => {
            let pos = r.vec3()?;
            let heading = r.f32()?;
            let reason = r.str(MAX_STRING_LEN)?;
            Ok(ReliableMsg::ForceTeleport(ForceTeleport {
                pos,
                heading,
                reason,
            }))
        }
        other => Err(CodecError::InvalidTag(other)),
    }
}

fn encode_unreliable(w: &mut Writer<'_>, msg: &UnreliableMsg) -> Result<(), CodecError> {
    match msg {
        UnreliableMsg::Facets(deltas) => {
            w.u8(TAG_FACETS_UNRELIABLE);
            encode_facets(w, deltas)?;
        }
        UnreliableMsg::LocalState(state) => {
            w.u8(TAG_LOCAL_STATE);
            encode_player_state(w, state)?;
        }
        UnreliableMsg::LocalStateAcked {
            state,
            acked_snapshot_tick,
            ack_bits,
        } => {
            w.u8(TAG_LOCAL_STATE_ACKED);
            w.u32(*acked_snapshot_tick);
            w.u64(*ack_bits);
            encode_player_state(w, state)?;
        }
        UnreliableMsg::StateSnapshot {
            server_tick,
            server_time_ms,
            states,
        } => {
            if states.len() > MAX_STATES_PER_SNAPSHOT_PACKET {
                return Err(CodecError::LengthLimitExceeded {
                    len: states.len(),
                    limit: MAX_STATES_PER_SNAPSHOT_PACKET,
                });
            }
            w.u8(TAG_STATE_SNAPSHOT);
            w.u32(*server_tick);
            w.u32(*server_time_ms);
            w.u8(states.len() as u8);
            for state in states {
                encode_player_state(w, state)?;
            }
        }
        UnreliableMsg::Keepalive {
            nonce,
            client_time_ms,
        } => {
            w.u8(TAG_KEEPALIVE);
            w.u32(*nonce);
            w.u32(*client_time_ms);
        }
        UnreliableMsg::KeepaliveAck {
            nonce,
            client_time_ms,
            server_time_ms,
        } => {
            w.u8(TAG_KEEPALIVE_ACK);
            w.u32(*nonce);
            w.u32(*client_time_ms);
            w.u32(*server_time_ms);
        }
        UnreliableMsg::LocalVehicleState(veh) => {
            w.u8(TAG_LOCAL_VEHICLE_STATE);
            encode_vehicle_state(w, veh)?;
            if let Some(inputs) = veh.inputs {
                w.u8(EXT_VEHICLE_INPUTS);
                w.bytes(&inputs.to_bytes());
            }
        }
        UnreliableMsg::LocalVehicleStateStamped {
            state: veh,
            client_time_ms,
            owner_epoch,
        } => {
            w.u8(TAG_LOCAL_VEHICLE_STATE);
            encode_vehicle_state(w, veh)?;
            if let Some(inputs) = veh.inputs {
                w.u8(EXT_VEHICLE_INPUTS);
                w.bytes(&inputs.to_bytes());
            }
            if *client_time_ms != 0 {
                w.u8(EXT_VEHICLE_STAMP);
                w.u32(*client_time_ms);
            }
            if *owner_epoch != 0 {
                w.u8(EXT_VEHICLE_EPOCH);
                w.u32(*owner_epoch);
            }
        }
        UnreliableMsg::VehicleSnapshot {
            server_tick,
            vehicles,
        } => {
            if vehicles.len() > MAX_VEHICLES_PER_SNAPSHOT_PACKET {
                return Err(CodecError::LengthLimitExceeded {
                    len: vehicles.len(),
                    limit: MAX_VEHICLES_PER_SNAPSHOT_PACKET,
                });
            }
            w.u8(TAG_VEHICLE_SNAPSHOT);
            w.u32(*server_tick);
            w.u8(vehicles.len() as u8);
            for veh in vehicles {
                encode_vehicle_state(w, veh)?;
            }
        }
        UnreliableMsg::VoiceFrame(vf) => {
            if vf.data.len() > MAX_VOICE_PAYLOAD_BYTES {
                return Err(CodecError::LengthLimitExceeded {
                    len: vf.data.len(),
                    limit: MAX_VOICE_PAYLOAD_BYTES,
                });
            }
            w.u8(TAG_VOICE_FRAME);
            w.u16(vf.speaker_id.raw());
            w.u32(vf.seq);
            w.u8(vf.codec_id);
            w.u16(vf.sample_rate);
            w.u8(vf.channels);
            w.u8(vf.range.as_u8());
            w.u32(vf.radio_freq);
            w.blob(&vf.data, MAX_VOICE_PAYLOAD_BYTES)?;
        }
        UnreliableMsg::LocalNpcBatch(batch) => {
            if batch.npcs.len() > MAX_NPCS_PER_LOCAL_BATCH {
                return Err(CodecError::LengthLimitExceeded {
                    len: batch.npcs.len(),
                    limit: MAX_NPCS_PER_LOCAL_BATCH,
                });
            }
            w.u8(TAG_LOCAL_NPC_BATCH);
            w.u32(batch.tick_ms);
            w.u8(batch.npcs.len() as u8);
            for npc in &batch.npcs {
                let mut mask = 0u8;
                if npc.net_id.is_valid() {
                    mask |= LN_HAS_NET_ID;
                }
                if npc.owner_epoch != 0 {
                    mask |= LN_HAS_EPOCH;
                }
                if npc.model != 0 {
                    mask |= LN_HAS_MODEL;
                }
                let has_vel = npc_vel_is_nonzero(npc.vel);
                if has_vel {
                    mask |= LN_HAS_VEL;
                }
                w.u8(mask);
                w.u32(npc.local_id);
                if (mask & LN_HAS_NET_ID) != 0 {
                    w.u32(npc.net_id.raw());
                }
                if (mask & LN_HAS_EPOCH) != 0 {
                    w.u32(npc.owner_epoch);
                }
                if (mask & LN_HAS_MODEL) != 0 {
                    w.u64(npc.model);
                }
                let pos_b = pack_npc_pos_9b(npc.pos)?;
                w.bytes(&pos_b);
                w.u16(pack_npc_heading_i16(npc.heading)? as u16);
                if has_vel {
                    let vq = pack_npc_vel_6b(npc.vel)?;
                    w.u16(vq[0] as u16);
                    w.u16(vq[1] as u16);
                    w.u16(vq[2] as u16);
                }
                w.u8(npc.health);
                w.u8(npc.flags & npc_flags::ALL_KNOWN);
            }
        }
        UnreliableMsg::CompactNpcSnapshot {
            server_tick,
            server_time_ms,
            npcs,
        } => {
            if npcs.len() > MAX_NPCS_PER_SNAPSHOT_PACKET {
                return Err(CodecError::LengthLimitExceeded {
                    len: npcs.len(),
                    limit: MAX_NPCS_PER_SNAPSHOT_PACKET,
                });
            }
            w.u8(TAG_COMPACT_NPC_SNAPSHOT);
            w.u32(*server_tick);
            w.u32(*server_time_ms);
            w.u8(npcs.len() as u8);
            for npc in npcs {
                let has_owner_epoch = npc.owner.is_valid() || npc.owner_epoch != 0;
                let has_model = npc.model != 0;
                let has_vel = npc_vel_is_nonzero(npc.vel);
                let mut mask = (npc.flags & npc_flags::ALL_KNOWN) << CN_FLAGS_SHIFT;
                if has_owner_epoch {
                    mask |= CN_HAS_OWNER_EPOCH;
                }
                if has_model {
                    mask |= CN_HAS_MODEL;
                }
                if has_vel {
                    mask |= CN_HAS_VEL;
                }
                w.u32(npc.net_id.raw());
                w.u8(mask);
                let pos_b = pack_npc_pos_9b(npc.pos)?;
                w.bytes(&pos_b);
                w.u16(pack_npc_heading_i16(npc.heading)? as u16);
                w.u8(npc.health);
                if has_vel {
                    let vq = pack_npc_vel_6b(npc.vel)?;
                    w.u16(vq[0] as u16);
                    w.u16(vq[1] as u16);
                    w.u16(vq[2] as u16);
                }
                if has_owner_epoch {
                    w.u16(npc.owner.raw());
                    w.u32(npc.owner_epoch);
                }
                if has_model {
                    w.u64(npc.model);
                }
            }
        }
    }
    Ok(())
}

fn decode_unreliable(r: &mut Reader<'_>) -> Result<UnreliableMsg, CodecError> {
    let tag = r.u8()?;
    match tag {
        TAG_FACETS_UNRELIABLE => Ok(UnreliableMsg::Facets(decode_facets(r)?)),
        TAG_LOCAL_STATE => Ok(UnreliableMsg::LocalState(decode_player_state(r)?)),
        TAG_LOCAL_STATE_ACKED => {
            let acked_snapshot_tick = r.u32()?;
            let ack_bits = r.u64()?;
            let state = decode_player_state(r)?;
            Ok(UnreliableMsg::LocalStateAcked {
                state,
                acked_snapshot_tick,
                ack_bits,
            })
        }
        TAG_STATE_SNAPSHOT => {
            let server_tick = r.u32()?;
            let server_time_ms = r.u32()?;
            let count = r.u8()? as usize;
            if count > MAX_STATES_PER_SNAPSHOT_PACKET {
                return Err(CodecError::LengthLimitExceeded {
                    len: count,
                    limit: MAX_STATES_PER_SNAPSHOT_PACKET,
                });
            }
            let mut states =
                Vec::with_capacity(count.min(r.remaining() / crate::types::PLAYER_STATE_WIRE_SIZE));
            for _ in 0..count {
                states.push(decode_player_state(r)?);
            }
            Ok(UnreliableMsg::StateSnapshot {
                server_tick,
                server_time_ms,
                states,
            })
        }
        TAG_KEEPALIVE => Ok(UnreliableMsg::Keepalive {
            nonce: r.u32()?,
            client_time_ms: r.u32()?,
        }),
        TAG_KEEPALIVE_ACK => Ok(UnreliableMsg::KeepaliveAck {
            nonce: r.u32()?,
            client_time_ms: r.u32()?,
            server_time_ms: r.u32()?,
        }),
        TAG_LOCAL_VEHICLE_STATE => {
            let mut veh = decode_vehicle_state(r)?;
            let mut client_time_ms = 0u32;
            let mut owner_epoch = 0u32;
            loop {
                match r.peek_u8() {
                    Ok(EXT_VEHICLE_INPUTS) if veh.inputs.is_none() => {
                        r.u8()?;
                        veh.inputs = Some(decode_vehicle_inputs(r)?);
                    }
                    Ok(EXT_VEHICLE_STAMP) if client_time_ms == 0 => {
                        r.u8()?;
                        client_time_ms = r.u32()?;
                    }
                    Ok(EXT_VEHICLE_EPOCH) if owner_epoch == 0 => {
                        r.u8()?;
                        owner_epoch = r.u32()?;
                    }
                    _ => break,
                }
            }
            if client_time_ms != 0 || owner_epoch != 0 {
                Ok(UnreliableMsg::LocalVehicleStateStamped {
                    state: veh,
                    client_time_ms,
                    owner_epoch,
                })
            } else {
                Ok(UnreliableMsg::LocalVehicleState(veh))
            }
        }
        TAG_VEHICLE_SNAPSHOT => {
            let server_tick = r.u32()?;
            let count = r.u8()? as usize;
            if count > MAX_VEHICLES_PER_SNAPSHOT_PACKET {
                return Err(CodecError::LengthLimitExceeded {
                    len: count,
                    limit: MAX_VEHICLES_PER_SNAPSHOT_PACKET,
                });
            }
            let mut vehicles = Vec::with_capacity(count.min(r.remaining() / 64));
            for _ in 0..count {
                vehicles.push(decode_vehicle_state(r)?);
            }
            Ok(UnreliableMsg::VehicleSnapshot {
                server_tick,
                vehicles,
            })
        }
        TAG_VOICE_FRAME => {
            let speaker_id = PlayerId(r.u16()?);
            let seq = r.u32()?;
            let codec_id = r.u8()?;
            let sample_rate = r.u16()?;
            let channels = r.u8()?;
            let range_raw = r.u8()?;
            let range = VoiceRange::from_u8(range_raw).ok_or(CodecError::InvalidTag(range_raw))?;
            let radio_freq = r.u32()?;
            let data = r.blob(MAX_VOICE_PAYLOAD_BYTES)?;
            Ok(UnreliableMsg::VoiceFrame(VoiceFrame {
                speaker_id,
                seq,
                codec_id,
                sample_rate,
                channels,
                range,
                radio_freq,
                data,
            }))
        }
        TAG_COMPACT_STATE_SNAPSHOT | TAG_COMPACT_STATE_SNAPSHOT_V3 => {
            let slim_v3 = tag == TAG_COMPACT_STATE_SNAPSHOT_V3;
            let server_tick = r.u32()?;
            let server_time_ms = r.u32()?;
            let count = r.u8()? as usize;
            if count > MAX_COMPACT_STATES_PER_PACKET {
                return Err(CodecError::LengthLimitExceeded {
                    len: count,
                    limit: MAX_COMPACT_STATES_PER_PACKET,
                });
            }
            let mut states = Vec::with_capacity(count.min(r.remaining() / 11));
            for _ in 0..count {
                states.push(decode_compact_player_state(
                    r,
                    server_tick,
                    server_time_ms,
                    slim_v3,
                )?);
            }
            Ok(UnreliableMsg::StateSnapshot {
                server_tick,
                server_time_ms,
                states,
            })
        }
        TAG_COMPACT_VEHICLE_SNAPSHOT => {
            let server_tick = r.u32()?;
            let count = r.u8()? as usize;
            if count > MAX_COMPACT_VEHICLES_PER_PACKET {
                return Err(CodecError::LengthLimitExceeded {
                    len: count,
                    limit: MAX_COMPACT_VEHICLES_PER_PACKET,
                });
            }
            let mut vehicles = Vec::with_capacity(count.min(r.remaining() / 19));
            for _ in 0..count {
                vehicles.push(decode_compact_vehicle_state(r)?);
            }
            if next_is_vehicle_inputs(r) {
                r.u8()?;
                let entries = r.u8()?;
                for _ in 0..entries {
                    let record = r.u8()? as usize;
                    let inputs = decode_vehicle_inputs(r)?;
                    if let Some(veh) = vehicles.get_mut(record) {
                        veh.inputs = Some(inputs);
                    }
                }
            }
            Ok(UnreliableMsg::VehicleSnapshot {
                server_tick,
                vehicles,
            })
        }
        TAG_LOCAL_NPC_BATCH => {
            let tick_ms = r.u32()?;
            let count = r.u8()? as usize;
            if count > MAX_NPCS_PER_LOCAL_BATCH {
                return Err(CodecError::LengthLimitExceeded {
                    len: count,
                    limit: MAX_NPCS_PER_LOCAL_BATCH,
                });
            }
            let mut npcs = Vec::with_capacity(count.min(r.remaining() / 16));
            for _ in 0..count {
                let mask = r.u8()?;
                let local_id = r.u32()?;
                let net_id = if (mask & LN_HAS_NET_ID) != 0 {
                    NetEntityId(r.u32()?)
                } else {
                    NetEntityId::NONE
                };
                let owner_epoch = if (mask & LN_HAS_EPOCH) != 0 {
                    r.u32()?
                } else {
                    0
                };
                let model = if (mask & LN_HAS_MODEL) != 0 {
                    r.u64()?
                } else {
                    0
                };
                let mut pos_b = [0u8; 9];
                for slot in &mut pos_b {
                    *slot = r.u8()?;
                }
                let pos = unpack_npc_pos_9b(pos_b);
                let heading = unpack_npc_heading_i16(r.u16()? as i16);
                let vel = if (mask & LN_HAS_VEL) != 0 {
                    unpack_npc_vel_6b([r.u16()? as i16, r.u16()? as i16, r.u16()? as i16])
                } else {
                    [0.0; 3]
                };
                let health = r.u8()?;
                let flags = r.u8()? & npc_flags::ALL_KNOWN;
                npcs.push(LocalNpcEntry {
                    local_id,
                    net_id,
                    owner_epoch,
                    model,
                    pos,
                    heading,
                    vel,
                    health,
                    flags,
                });
            }
            Ok(UnreliableMsg::LocalNpcBatch(LocalNpcBatch {
                tick_ms,
                npcs,
            }))
        }
        TAG_COMPACT_NPC_SNAPSHOT => {
            let server_tick = r.u32()?;
            let server_time_ms = r.u32()?;
            let count = r.u8()? as usize;
            if count > MAX_NPCS_PER_SNAPSHOT_PACKET {
                return Err(CodecError::LengthLimitExceeded {
                    len: count,
                    limit: MAX_NPCS_PER_SNAPSHOT_PACKET,
                });
            }
            let mut npcs = Vec::with_capacity(count.min(r.remaining() / 17));
            for _ in 0..count {
                let net_id = NetEntityId(r.u32()?);
                let mask = r.u8()?;
                let flags = (mask >> CN_FLAGS_SHIFT) & npc_flags::ALL_KNOWN;
                let mut pos_b = [0u8; 9];
                for slot in &mut pos_b {
                    *slot = r.u8()?;
                }
                let pos = unpack_npc_pos_9b(pos_b);
                let heading = unpack_npc_heading_i16(r.u16()? as i16);
                let health = r.u8()?;
                let vel = if (mask & CN_HAS_VEL) != 0 {
                    unpack_npc_vel_6b([r.u16()? as i16, r.u16()? as i16, r.u16()? as i16])
                } else {
                    [0.0; 3]
                };
                let (owner, owner_epoch) = if (mask & CN_HAS_OWNER_EPOCH) != 0 {
                    (PlayerId(r.u16()?), r.u32()?)
                } else {
                    (PlayerId::NONE, 0)
                };
                let model = if (mask & CN_HAS_MODEL) != 0 {
                    r.u64()?
                } else {
                    0
                };
                npcs.push(SharedNpcState {
                    net_id,
                    owner,
                    owner_epoch,
                    model,
                    pos,
                    heading,
                    vel,
                    health,
                    flags,
                });
            }
            Ok(UnreliableMsg::CompactNpcSnapshot {
                server_tick,
                server_time_ms,
                npcs,
            })
        }
        other => Err(CodecError::InvalidTag(other)),
    }
}

fn encode_facets(w: &mut Writer<'_>, deltas: &[FacetDelta]) -> Result<(), CodecError> {
    if deltas.len() > MAX_FACETS_PER_MSG {
        return Err(CodecError::LengthLimitExceeded {
            len: deltas.len(),
            limit: MAX_FACETS_PER_MSG,
        });
    }
    w.u8(deltas.len() as u8);
    for d in deltas {
        match d.target {
            FacetTarget::Player(id) => {
                w.u8(0);
                w.u16(id.raw());
            }
            FacetTarget::Entity(id) => {
                w.u8(1);
                w.u32(id.raw());
            }
            FacetTarget::World(key) => {
                w.u8(2);
                w.u64(key);
            }
        }
        w.u16(d.facet);
        w.u16(d.sub);
        w.u32(d.epoch);
        w.u32(d.seq);
        w.blob(&d.payload, FACET_MAX_PAYLOAD)?;
    }
    Ok(())
}

fn decode_facets(r: &mut Reader<'_>) -> Result<Vec<FacetDelta>, CodecError> {
    let n = usize::from(r.u8()?);
    if n > MAX_FACETS_PER_MSG {
        return Err(CodecError::LengthLimitExceeded {
            len: n,
            limit: MAX_FACETS_PER_MSG,
        });
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let target = match r.u8()? {
            0 => FacetTarget::Player(PlayerId(r.u16()?)),
            1 => FacetTarget::Entity(NetEntityId(r.u32()?)),
            2 => FacetTarget::World(r.u64()?),
            other => return Err(CodecError::InvalidTag(other)),
        };
        out.push(FacetDelta {
            target,
            facet: r.u16()?,
            sub: r.u16()?,
            epoch: r.u32()?,
            seq: r.u32()?,
            payload: r.blob(FACET_MAX_PAYLOAD)?,
        });
    }
    Ok(out)
}

fn encode_state_bag_delta_body(
    w: &mut Writer<'_>,
    delta: &StateBagDelta,
) -> Result<(), CodecError> {
    match delta.target {
        BagTarget::Global => w.u8(BAG_TARGET_GLOBAL),
        BagTarget::Player(id) => {
            w.u8(BAG_TARGET_PLAYER);
            w.u16(id.raw());
        }
        BagTarget::Entity(id) => {
            w.u8(BAG_TARGET_ENTITY);
            w.u32(id.raw());
        }
    }
    w.str(&delta.key, MAX_BAG_KEY_LEN)?;
    w.u64(delta.revision);
    w.u8(u8::from(delta.replicated));
    match &delta.value {
        BagValue::Null => w.u8(BAG_VAL_NULL),
        BagValue::Bool(b) => {
            w.u8(BAG_VAL_BOOL);
            w.u8(u8::from(*b));
        }
        BagValue::Int(i) => {
            w.u8(BAG_VAL_INT);
            w.bytes(&i.to_le_bytes());
        }
        BagValue::Float(f) => {
            if !f.is_finite() {
                return Err(CodecError::NonFiniteFloat);
            }
            w.u8(BAG_VAL_FLOAT);
            w.bytes(&f.to_le_bytes());
        }
        BagValue::Str(s) => {
            w.u8(BAG_VAL_STR);
            w.str(s, MAX_BAG_STR_LEN)?;
        }
        BagValue::Bytes(b) => {
            w.u8(BAG_VAL_BYTES);
            w.blob(b, MAX_BAG_BYTES_LEN)?;
        }
    }
    Ok(())
}

fn decode_state_bag_delta_body(r: &mut Reader<'_>) -> Result<StateBagDelta, CodecError> {
    let target = match r.u8()? {
        BAG_TARGET_GLOBAL => BagTarget::Global,
        BAG_TARGET_PLAYER => BagTarget::Player(PlayerId(r.u16()?)),
        BAG_TARGET_ENTITY => BagTarget::Entity(NetEntityId(r.u32()?)),
        other => return Err(CodecError::InvalidTag(other)),
    };
    let key = r.str(MAX_BAG_KEY_LEN)?;
    let revision = r.u64()?;
    let replicated = r.u8()? != 0;
    let value = match r.u8()? {
        BAG_VAL_NULL => BagValue::Null,
        BAG_VAL_BOOL => BagValue::Bool(r.u8()? != 0),
        BAG_VAL_INT => {
            let b = r.take(8)?;
            BagValue::Int(i64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        BAG_VAL_FLOAT => {
            let b = r.take(8)?;
            let v = f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            if !v.is_finite() {
                return Err(CodecError::NonFiniteFloat);
            }
            BagValue::Float(v)
        }
        BAG_VAL_STR => BagValue::Str(r.str(MAX_BAG_STR_LEN)?),
        BAG_VAL_BYTES => BagValue::Bytes(r.blob(MAX_BAG_BYTES_LEN)?),
        other => return Err(CodecError::InvalidTag(other)),
    };
    Ok(StateBagDelta {
        target,
        key,
        value,
        revision,
        replicated,
    })
}

fn encode_peer_info(w: &mut Writer<'_>, peer: &PeerInfo) -> Result<(), CodecError> {
    w.u16(peer.player_id.raw());
    w.str(&peer.nickname, MAX_STRING_LEN)?;
    w.u64(peer.ped_model);
    Ok(())
}

fn decode_peer_info(r: &mut Reader<'_>) -> Result<PeerInfo, CodecError> {
    Ok(PeerInfo {
        player_id: PlayerId(r.u16()?),
        nickname: r.str(MAX_STRING_LEN)?,
        ped_model: r.u64()?,
    })
}

#[inline]
fn encode_player_state(w: &mut Writer<'_>, s: &PlayerState) -> Result<(), CodecError> {
    w.u16(s.player_id.raw());
    w.u32(s.seq);
    w.u32(s.tick_ms);
    w.vec3(s.pos)?;
    w.f32(s.heading)?;
    w.vec3(s.vel)?;
    w.u64(s.ped_model);
    w.u32(s.weapon_hash);
    w.u32(s.flags);
    w.u32(s.veh_net_id.raw());
    w.u64(s.veh_model);
    w.vec3(s.veh_pos)?;
    w.f32(s.veh_heading)?;
    w.i8(s.seat_idx);
    Ok(())
}

#[inline]
fn decode_player_state(r: &mut Reader<'_>) -> Result<PlayerState, CodecError> {
    Ok(PlayerState {
        player_id: PlayerId(r.u16()?),
        seq: r.u32()?,
        tick_ms: r.u32()?,
        pos: r.vec3()?,
        heading: r.f32()?,
        vel: r.vec3()?,
        ped_model: r.u64()?,
        weapon_hash: r.u32()?,
        flags: r.u32()?,
        veh_net_id: NetEntityId(r.u32()?),
        veh_model: r.u64()?,
        veh_pos: r.vec3()?,
        veh_heading: r.f32()?,
        seat_idx: r.i8()?,
    })
}

fn encode_vehicle_state(w: &mut Writer<'_>, v: &VehicleState) -> Result<(), CodecError> {
    if v.seat_occupants.len() > MAX_VEHICLE_SEATS {
        return Err(CodecError::LengthLimitExceeded {
            len: v.seat_occupants.len(),
            limit: MAX_VEHICLE_SEATS,
        });
    }
    w.u32(v.net_id.raw());
    w.u16(v.owner.raw());
    w.u64(v.model);
    w.vec3(v.pos)?;
    for &c in &v.rot_quat {
        w.f32(c)?;
    }
    w.vec3(v.vel)?;
    w.vec3(v.ang_vel)?;
    w.f32(v.steer_angle)?;
    w.u16(v.flags);
    w.u8(v.seat_occupants.len() as u8);
    for &(seat, pid) in &v.seat_occupants {
        w.i8(seat);
        w.u16(pid.raw());
    }
    Ok(())
}

/// True when the next bytes are the driver-inputs extension. Any other trailing bytes are a newer
/// build's and stay unread.
fn next_is_vehicle_inputs(r: &Reader<'_>) -> bool {
    r.peek_u8().is_ok_and(|marker| marker == EXT_VEHICLE_INPUTS)
}

fn decode_vehicle_inputs(r: &mut Reader<'_>) -> Result<VehicleInputs, CodecError> {
    let b = r.take(VehicleInputs::WIRE_SIZE)?;
    Ok(VehicleInputs::from_bytes([b[0], b[1], b[2], b[3]]))
}

fn decode_vehicle_state(r: &mut Reader<'_>) -> Result<VehicleState, CodecError> {
    let net_id = NetEntityId(r.u32()?);
    let owner = PlayerId(r.u16()?);
    let model = r.u64()?;
    let pos = r.vec3()?;
    let rot_quat = [r.f32()?, r.f32()?, r.f32()?, r.f32()?];
    let vel = r.vec3()?;
    let ang_vel = r.vec3()?;
    let steer_angle = r.f32()?;
    let flags = r.u16()?;
    let seat_count = r.u8()? as usize;
    if seat_count > MAX_VEHICLE_SEATS {
        return Err(CodecError::LengthLimitExceeded {
            len: seat_count,
            limit: MAX_VEHICLE_SEATS,
        });
    }
    let mut seat_occupants = Vec::with_capacity(seat_count.min(r.remaining() / 3));
    for _ in 0..seat_count {
        seat_occupants.push((r.i8()?, PlayerId(r.u16()?)));
    }
    Ok(VehicleState {
        net_id,
        owner,
        model,
        pos,
        rot_quat,
        vel,
        ang_vel,
        steer_angle,
        flags,
        seat_occupants,
        inputs: None,
    })
}

fn decode_compact_player_state(
    r: &mut Reader<'_>,
    server_tick: u32,
    server_time_ms: u32,
    slim_v3: bool,
) -> Result<PlayerState, CodecError> {
    let player_id = PlayerId(r.u16()?);
    let mask = r.u8()?;
    let high_prec = (mask & CP_HIGH_PREC_POS) != 0;

    let pos = if (mask & CP_POS_FALLBACK_F32) != 0 {
        r.vec3()?
    } else if high_prec {
        let b = r.take(10)?;
        unpack_pos_submm_10b([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9]])
    } else {
        let b = r.take(7)?;
        unpack_pos_compact_7b([b[0], b[1], b[2], b[3], b[4], b[5], b[6]])
    };

    let heading = if high_prec {
        dequantize_heading_u16(r.u16()?)
    } else {
        dequantize_heading_u8(r.u8()?)
    };

    let vel = if (mask & CP_VEL_FINE) != 0 {
        let vx = i16::from_le_bytes({
            let b = r.take(2)?;
            [b[0], b[1]]
        });
        let vy = i16::from_le_bytes({
            let b = r.take(2)?;
            [b[0], b[1]]
        });
        let vz = i16::from_le_bytes({
            let b = r.take(2)?;
            [b[0], b[1]]
        });
        [
            f32::from(vx) * (1.0 / 64.0),
            f32::from(vy) * (1.0 / 64.0),
            f32::from(vz) * (1.0 / 64.0),
        ]
    } else if (mask & CP_VEL_COARSE) != 0 {
        let vx = r.i8()?;
        let vy = r.i8()?;
        let vz = r.i8()?;
        [
            f32::from(vx) * 0.125,
            f32::from(vy) * 0.125,
            f32::from(vz) * 0.125,
        ]
    } else {
        [0.0; 3]
    };

    let ped_model = if (mask & CP_HAS_PED_MODEL) != 0 {
        r.u64()?
    } else {
        0
    };
    let weapon_hash = if (mask & CP_HAS_WEAPON) != 0 {
        r.u32()?
    } else {
        0
    };
    let flags = if (mask & CP_HAS_FLAGS) != 0 {
        r.u32()?
    } else {
        0
    };

    let (veh_net_id, veh_model, veh_pos, veh_heading, seat_idx) = if (mask & CP_HAS_VEHICLE) != 0 {
        let nid = NetEntityId(r.u32()?);
        if slim_v3 && nid.is_valid() {
            let seat = r.i8()?;
            (nid, 0, [0.0; 3], 0.0, seat)
        } else {
            let vmod = r.u64()?;
            let vpos_mode = r.u8()?;
            let vpos = match vpos_mode {
                1 => {
                    let b = r.take(10)?;
                    unpack_pos_submm_10b([
                        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9],
                    ])
                }
                2 => {
                    let b = r.take(7)?;
                    unpack_pos_compact_7b([b[0], b[1], b[2], b[3], b[4], b[5], b[6]])
                }
                0 => r.vec3()?,
                other => return Err(CodecError::InvalidTag(other)),
            };
            let vhdg = if high_prec {
                dequantize_heading_u16(r.u16()?)
            } else {
                dequantize_heading_u8(r.u8()?)
            };
            let seat = r.i8()?;
            (nid, vmod, vpos, vhdg, seat)
        }
    } else {
        (NetEntityId::NONE, 0, [0.0; 3], 0.0, -1)
    };

    Ok(PlayerState {
        player_id,
        seq: server_tick,
        tick_ms: server_time_ms,
        pos,
        heading,
        vel,
        ped_model,
        weapon_hash,
        flags,
        veh_net_id,
        veh_model,
        veh_pos,
        veh_heading,
        seat_idx,
    })
}

fn decode_compact_vehicle_state(r: &mut Reader<'_>) -> Result<VehicleState, CodecError> {
    let net_id = NetEntityId(r.u32()?);
    let owner = PlayerId(r.u16()?);
    let mask = r.u8()?;
    let high_prec = (mask & CV_HIGH_PREC_POS) != 0;

    let pos = if (mask & CV_POS_FALLBACK_F32) != 0 {
        r.vec3()?
    } else if high_prec {
        let b = r.take(10)?;
        unpack_pos_submm_10b([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9]])
    } else {
        let b = r.take(7)?;
        unpack_pos_compact_7b([b[0], b[1], b[2], b[3], b[4], b[5], b[6]])
    };

    let qb = r.take(5)?;
    let rot_quat = unpack_quat35_5b([qb[0], qb[1], qb[2], qb[3], qb[4]]);

    let model = if (mask & CV_HAS_MODEL) != 0 {
        r.u64()?
    } else {
        0
    };
    let vel = if (mask & CV_HAS_VEL) != 0 {
        let vx = i16::from_le_bytes({
            let b = r.take(2)?;
            [b[0], b[1]]
        });
        let vy = i16::from_le_bytes({
            let b = r.take(2)?;
            [b[0], b[1]]
        });
        let vz = i16::from_le_bytes({
            let b = r.take(2)?;
            [b[0], b[1]]
        });
        [
            f32::from(vx) * (1.0 / 64.0),
            f32::from(vy) * (1.0 / 64.0),
            f32::from(vz) * (1.0 / 64.0),
        ]
    } else {
        [0.0; 3]
    };
    let ang_vel = if (mask & CV_HAS_ANG_VEL) != 0 {
        let ax = i16::from_le_bytes({
            let b = r.take(2)?;
            [b[0], b[1]]
        });
        let ay = i16::from_le_bytes({
            let b = r.take(2)?;
            [b[0], b[1]]
        });
        let az = i16::from_le_bytes({
            let b = r.take(2)?;
            [b[0], b[1]]
        });
        [
            f32::from(ax) * (1.0 / 256.0),
            f32::from(ay) * (1.0 / 256.0),
            f32::from(az) * (1.0 / 256.0),
        ]
    } else {
        [0.0; 3]
    };
    let steer_angle = if (mask & CV_HAS_STEER) != 0 {
        f32::from(r.i8()?) * (1.0 / 64.0)
    } else {
        0.0
    };
    let flags = if (mask & CV_HAS_FLAGS) != 0 {
        r.u16()?
    } else {
        0
    };
    let seat_occupants = if (mask & CV_HAS_SEATS) != 0 {
        let seat_count = r.u8()? as usize;
        if seat_count > MAX_VEHICLE_SEATS {
            return Err(CodecError::LengthLimitExceeded {
                len: seat_count,
                limit: MAX_VEHICLE_SEATS,
            });
        }
        let mut seats = Vec::with_capacity(seat_count.min(r.remaining() / 3));
        for _ in 0..seat_count {
            seats.push((r.i8()?, PlayerId(r.u16()?)));
        }
        seats
    } else {
        Vec::new()
    };

    Ok(VehicleState {
        net_id,
        owner,
        model,
        pos,
        rot_quat,
        vel,
        ang_vel,
        steer_angle,
        flags,
        seat_occupants,
        inputs: None,
    })
}

/// Packs 3D world position at `1/2048 m = 0.488 mm` sub-millimeter precision across
/// `±16,384 m` XY and `[-2048, +6143.9995 m]` Z into 10 bytes (26b X + 26b Y + 24b Z).
#[inline]
pub fn pack_pos_submm_10b(pos: [f32; 3]) -> Option<[u8; 10]> {
    if !pos[0].is_finite() || !pos[1].is_finite() || !pos[2].is_finite() {
        return None;
    }
    let qx = (pos[0] * 2048.0).round() as i64;
    let qy = (pos[1] * 2048.0).round() as i64;
    let qz = ((pos[2] + COMPACT_Z_OFFSET_M) * 2048.0).round() as i64;
    if !(-33_554_432..=33_554_431).contains(&qx)
        || !(-33_554_432..=33_554_431).contains(&qy)
        || !(0..=16_777_215).contains(&qz)
    {
        return None;
    }
    let ux = (qx as u64) & 0x03FF_FFFF;
    let uy = (qy as u64) & 0x03FF_FFFF;
    let uz = (qz as u64) & 0x00FF_FFFF;
    let bits: u128 = u128::from(ux) | (u128::from(uy) << 26) | (u128::from(uz) << 52);
    let le = bits.to_le_bytes();
    Some([
        le[0], le[1], le[2], le[3], le[4], le[5], le[6], le[7], le[8], le[9],
    ])
}

#[inline]
pub fn unpack_pos_submm_10b(bytes: [u8; 10]) -> [f32; 3] {
    let mut wide = [0u8; 16];
    wide[..10].copy_from_slice(&bytes);
    let bits = u128::from_le_bytes(wide);
    let raw_x = (bits & 0x03FF_FFFF) as i32;
    let raw_y = ((bits >> 26) & 0x03FF_FFFF) as i32;
    let raw_z = ((bits >> 52) & 0x00FF_FFFF) as u32;
    let sx = (raw_x << 6) >> 6;
    let sy = (raw_y << 6) >> 6;
    [
        (sx as f32) * (1.0 / 2048.0),
        (sy as f32) * (1.0 / 2048.0),
        (raw_z as f32) * (1.0 / 2048.0) - COMPACT_Z_OFFSET_M,
    ]
}

/// Packs 3D world position at `3.125 cm` XY / `12.5 cm` Z precision across `±16,384 m` XY
/// and `[-2048, +6143.875 m]` Z into 7 bytes (20b X + 20b Y + 16b Z).
#[inline]
pub fn pack_pos_compact_7b(pos: [f32; 3]) -> Option<[u8; 7]> {
    if !pos[0].is_finite() || !pos[1].is_finite() || !pos[2].is_finite() {
        return None;
    }
    let qx = (pos[0] * 32.0).round() as i64;
    let qy = (pos[1] * 32.0).round() as i64;
    let qz = ((pos[2] + COMPACT_Z_OFFSET_M) * 8.0).round() as i64;
    if !(-524_288..=524_287).contains(&qx)
        || !(-524_288..=524_287).contains(&qy)
        || !(0..=65_535).contains(&qz)
    {
        return None;
    }
    let ux = (qx as u64) & 0x000F_FFFF;
    let uy = (qy as u64) & 0x000F_FFFF;
    let uz = (qz as u64) & 0xFFFF;
    let bits = ux | (uy << 20) | (uz << 40);
    let le = bits.to_le_bytes();
    Some([le[0], le[1], le[2], le[3], le[4], le[5], le[6]])
}

#[inline]
pub fn unpack_pos_compact_7b(bytes: [u8; 7]) -> [f32; 3] {
    let mut wide = [0u8; 8];
    wide[..7].copy_from_slice(&bytes);
    let bits = u64::from_le_bytes(wide);
    let raw_x = (bits & 0x000F_FFFF) as i32;
    let raw_y = ((bits >> 20) & 0x000F_FFFF) as i32;
    let raw_z = ((bits >> 40) & 0xFFFF) as u32;
    let sx = (raw_x << 12) >> 12;
    let sy = (raw_y << 12) >> 12;
    [
        (sx as f32) * (1.0 / 32.0),
        (sy as f32) * (1.0 / 32.0),
        (raw_z as f32) * 0.125 - COMPACT_Z_OFFSET_M,
    ]
}

/// Packs a unit quaternion using Smallest-Three (2b largest index + 3×11b = 35 bits) into 5 bytes.
/// Max reconstruction error `< 0.04°` (72.7% savings vs raw `4 × f32`).
#[inline]
pub fn pack_quat35_5b(q_raw: [f32; 4]) -> [u8; 5] {
    let norm_sq =
        q_raw[0] * q_raw[0] + q_raw[1] * q_raw[1] + q_raw[2] * q_raw[2] + q_raw[3] * q_raw[3];
    let q = if norm_sq > 1e-8 {
        let inv = 1.0 / norm_sq.sqrt();
        [
            q_raw[0] * inv,
            q_raw[1] * inv,
            q_raw[2] * inv,
            q_raw[3] * inv,
        ]
    } else {
        [0.0, 0.0, 0.0, 1.0]
    };

    let mut largest = 0usize;
    let mut max_abs = q[0].abs();
    for i in 1..4 {
        let a = q[i].abs();
        if a > max_abs {
            max_abs = a;
            largest = i;
        }
    }
    let sign = if q[largest] < 0.0 { -1.0 } else { 1.0 };
    let mut c = [0u64; 3];
    let mut idx = 0usize;
    for i in 0..4 {
        if i == largest {
            continue;
        }
        let norm = ((q[i] * sign / INV_SQRT2).clamp(-1.0, 1.0) + 1.0) * 0.5;
        c[idx] = (norm * Q11_MAX + 0.5) as u64 & 0x7FF;
        idx += 1;
    }
    let bits: u64 = (largest as u64) | (c[0] << 2) | (c[1] << 13) | (c[2] << 24);
    let le = bits.to_le_bytes();
    [le[0], le[1], le[2], le[3], le[4]]
}

#[inline]
pub fn unpack_quat35_5b(bytes: [u8; 5]) -> [f32; 4] {
    let bits = u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], 0, 0, 0]);
    let largest = (bits & 0x3) as usize;
    let c = [
        ((bits >> 2) & 0x7FF) as u16,
        ((bits >> 13) & 0x7FF) as u16,
        ((bits >> 24) & 0x7FF) as u16,
    ];
    let mut q = [0.0f32; 4];
    let mut sum_sq = 0.0f32;
    let mut idx = 0usize;
    for i in 0..4 {
        if i == largest {
            continue;
        }
        let v = ((f32::from(c[idx]) / Q11_MAX) * 2.0 - 1.0) * INV_SQRT2;
        q[i] = v;
        sum_sq += v * v;
        idx += 1;
    }
    q[largest] = (1.0 - sum_sq).max(0.0).sqrt();
    q
}

#[inline]
fn quantize_heading_u16(rad: f32) -> u16 {
    let wrapped = rad.rem_euclid(std::f32::consts::TAU);
    ((wrapped / std::f32::consts::TAU) * 65536.0).round() as u32 as u16
}

#[inline]
fn dequantize_heading_u16(q: u16) -> f32 {
    (f32::from(q) / 65536.0) * std::f32::consts::TAU
}

#[inline]
fn quantize_heading_u8(rad: f32) -> u8 {
    let wrapped = rad.rem_euclid(std::f32::consts::TAU);
    ((wrapped / std::f32::consts::TAU) * 256.0).round() as u32 as u8
}

#[inline]
fn dequantize_heading_u8(q: u8) -> f32 {
    (f32::from(q) / 256.0) * std::f32::consts::TAU
}

#[inline]
fn quantize_vel_i16(v: f32) -> i16 {
    (v * 64.0).round().clamp(-32_767.0, 32_767.0) as i16
}

#[inline]
fn quantize_vel_i8(v: f32) -> i8 {
    (v * 8.0).round().clamp(-127.0, 127.0) as i8
}

/// Steering and angular velocity as observed by a nearby client. Use the
/// same quantization when deciding whether a stationary car needs a packet.
#[inline]
pub fn quantized_vehicle_controls(v: &VehicleState) -> (i8, [i16; 3]) {
    (
        quantize_steer_i8(v.steer_angle),
        v.ang_vel.map(quantize_ang_vel_i16),
    )
}

#[inline]
fn quantize_steer_i8(v: f32) -> i8 {
    (v * 64.0).round().clamp(-127.0, 127.0) as i8
}

#[inline]
fn quantize_ang_vel_i16(v: f32) -> i16 {
    (v * 256.0).round().clamp(-32_767.0, 32_767.0) as i16
}

fn encode_character_appearance(
    w: &mut Writer<'_>,
    a: &CharacterAppearance,
) -> Result<(), CodecError> {
    w.str(&a.first_name, 64)?;
    w.str(&a.last_name, 64)?;
    w.u64(a.ped_model);
    w.u16(a.hair_style);
    w.u8(a.hair_color);
    w.u16(a.beard_style);
    w.u16(a.top_drawable);
    w.u8(a.top_texture);
    w.u16(a.pants_drawable);
    w.u8(a.pants_texture);
    w.u16(a.shoes_drawable);
    w.u8(a.shoes_texture);
    w.u16(a.accessories_drawable);
    w.u8(a.accessories_texture);
    Ok(())
}

fn decode_character_appearance(r: &mut Reader<'_>) -> Result<CharacterAppearance, CodecError> {
    Ok(CharacterAppearance {
        first_name: r.str(64)?,
        last_name: r.str(64)?,
        ped_model: r.u64()?,
        hair_style: r.u16()?,
        hair_color: r.u8()?,
        beard_style: r.u16()?,
        top_drawable: r.u16()?,
        top_texture: r.u8()?,
        pants_drawable: r.u16()?,
        pants_texture: r.u8()?,
        shoes_drawable: r.u16()?,
        shoes_texture: r.u8()?,
        accessories_drawable: r.u16()?,
        accessories_texture: r.u8()?,
        hat: 0,
        glasses: 0,
        undershirt: 0,
        outfit: 0,
        settings: Vec::new(),
    })
}

/// Hat, glasses and undershirt (added after the first release): written after the message's
/// older fields and only when one is set, so messages without them keep their old bytes.
fn encode_appearance_extras(w: &mut Writer<'_>, a: &CharacterAppearance) {
    // Creator settings (4.0) come after the outfit, so both blocks are written before them.
    let settings = !a.settings.is_empty();
    if a.hat != 0 || a.glasses != 0 || a.undershirt != 0 || a.outfit != 0 || settings {
        w.u16(a.hat);
        w.u16(a.glasses);
        w.u16(a.undershirt);
    }
    // A game character's outfit (added in 1.0.0), after the three above.
    if a.outfit != 0 || settings {
        w.u32(a.outfit);
    }
}

/// Version of the settings block written by [`encode_appearance_settings`].
const APPEARANCE_SETTINGS_V1: u8 = 1;

/// Creator settings (4.0) after [`encode_appearance_extras`], only when there are some:
/// a version byte, then a length-prefixed run of `key u16, value i32` pairs. A later version
/// can change the run; readers skip a run whose version they do not know.
fn encode_appearance_settings(
    w: &mut Writer<'_>,
    a: &CharacterAppearance,
) -> Result<(), CodecError> {
    if a.settings.is_empty() {
        return Ok(());
    }
    let mut run = Vec::with_capacity(a.settings.len() * 6);
    for s in &a.settings {
        run.extend_from_slice(&s.key.to_le_bytes());
        run.extend_from_slice(&s.value.to_le_bytes());
    }
    w.u8(APPEARANCE_SETTINGS_V1);
    w.blob(&run, AppearanceSetting::MAX * 6)
}

/// Reads [`encode_appearance_settings`] when the sender wrote it; absent means none.
fn decode_appearance_settings(
    r: &mut Reader<'_>,
    a: &mut CharacterAppearance,
) -> Result<(), CodecError> {
    if r.remaining() == 0 {
        return Ok(());
    }
    let version = r.u8()?;
    let run = r.blob(1024)?;
    if version != APPEARANCE_SETTINGS_V1 {
        return Ok(());
    }
    if run.len() % 6 != 0 || run.len() / 6 > AppearanceSetting::MAX {
        return Err(CodecError::LengthLimitExceeded {
            len: run.len(),
            limit: AppearanceSetting::MAX * 6,
        });
    }
    a.settings = run
        .chunks_exact(6)
        .map(|c| AppearanceSetting {
            key: u16::from_le_bytes([c[0], c[1]]),
            value: i32::from_le_bytes([c[2], c[3], c[4], c[5]]),
        })
        .collect();
    Ok(())
}

/// Reads [`encode_appearance_extras`] when the sender wrote it; absent means none.
fn decode_appearance_extras(
    r: &mut Reader<'_>,
    a: &mut CharacterAppearance,
) -> Result<(), CodecError> {
    if r.remaining() >= 6 {
        a.hat = r.u16()?;
        a.glasses = r.u16()?;
        a.undershirt = r.u16()?;
    }
    if r.remaining() >= 4 {
        a.outfit = r.u32()?;
    }
    Ok(())
}

fn encode_opt_u16(w: &mut Writer<'_>, v: Option<u16>) {
    match v {
        Some(n) => {
            w.u8(1);
            w.u16(n);
        }
        None => w.u8(0),
    }
}

fn decode_opt_u16(r: &mut Reader<'_>) -> Result<Option<u16>, CodecError> {
    if r.u8()? != 0 {
        Ok(Some(r.u16()?))
    } else {
        Ok(None)
    }
}

fn encode_opt_u8(w: &mut Writer<'_>, v: Option<u8>) {
    match v {
        Some(n) => {
            w.u8(1);
            w.u8(n);
        }
        None => w.u8(0),
    }
}

fn decode_opt_u8(r: &mut Reader<'_>) -> Result<Option<u8>, CodecError> {
    if r.u8()? != 0 {
        Ok(Some(r.u8()?))
    } else {
        Ok(None)
    }
}

struct Writer<'a> {
    buf: &'a mut Vec<u8>,
}

impl Writer<'_> {
    #[inline]
    fn bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    #[inline]
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[inline]
    fn i8(&mut self, v: i8) {
        self.buf.push(v as u8);
    }

    #[inline]
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn f32(&mut self, v: f32) -> Result<(), CodecError> {
        if !v.is_finite() {
            return Err(CodecError::NonFiniteFloat);
        }
        self.buf.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }

    #[inline]
    fn vec3(&mut self, v: [f32; 3]) -> Result<(), CodecError> {
        self.f32(v[0])?;
        self.f32(v[1])?;
        self.f32(v[2])?;
        Ok(())
    }

    #[inline]
    fn str(&mut self, s: &str, limit: usize) -> Result<(), CodecError> {
        self.blob(s.as_bytes(), limit)
    }

    #[inline]
    fn blob(&mut self, data: &[u8], limit: usize) -> Result<(), CodecError> {
        if data.len() > limit {
            return Err(CodecError::LengthLimitExceeded {
                len: data.len(),
                limit,
            });
        }
        self.u16(data.len() as u16);
        self.bytes(data);
        Ok(())
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.remaining() < n {
            return Err(CodecError::Truncated {
                needed: n,
                remaining: self.remaining(),
            });
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    #[inline]
    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    #[inline]
    fn peek_u8(&self) -> Result<u8, CodecError> {
        self.buf
            .get(self.pos)
            .copied()
            .ok_or(CodecError::Truncated {
                needed: 1,
                remaining: 0,
            })
    }

    #[inline]
    fn i8(&mut self) -> Result<i8, CodecError> {
        Ok(self.take(1)?[0] as i8)
    }

    #[inline]
    fn u16(&mut self) -> Result<u16, CodecError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    fn u32(&mut self) -> Result<u32, CodecError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    fn u64(&mut self) -> Result<u64, CodecError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    #[inline]
    fn f32(&mut self) -> Result<f32, CodecError> {
        let b = self.take(4)?;
        let v = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if !v.is_finite() {
            return Err(CodecError::NonFiniteFloat);
        }
        Ok(v)
    }

    #[inline]
    fn vec3(&mut self) -> Result<[f32; 3], CodecError> {
        Ok([self.f32()?, self.f32()?, self.f32()?])
    }

    fn blob(&mut self, limit: usize) -> Result<Vec<u8>, CodecError> {
        let len = self.u16()? as usize;
        if len > limit {
            return Err(CodecError::LengthLimitExceeded { len, limit });
        }
        Ok(self.take(len)?.to_vec())
    }

    fn str(&mut self, limit: usize) -> Result<String, CodecError> {
        let bytes = self.blob(limit)?;
        String::from_utf8(bytes).map_err(|_| CodecError::InvalidUtf8)
    }
}

#[cfg(test)]
mod v3_slim_tests {
    use super::*;

    #[test]
    fn v3_slim_seated_player_strips_exactly_21_redundant_bytes() {
        let seated = PlayerState {
            player_id: PlayerId(7),
            seq: 10,
            tick_ms: 400,
            pos: [120.5, -45.25, 30.0],
            heading: 1.25,
            vel: [15.0, 2.0, 0.0],
            ped_model: 0x1122_3344_5566_7788,
            weapon_hash: 0,
            flags: crate::types::player_flags::IN_VEHICLE,
            veh_net_id: NetEntityId(42),
            veh_model: 0x5416_13F9_417C_82BA,
            veh_pos: [120.5, -45.25, 30.0],
            veh_heading: 1.25,
            seat_idx: 0,
        };
        let hdr = PacketHeader {
            version: 2,
            flags: header_flags::UNRELIABLE,
            seq: 1,
            ack: 0,
            ack_bits: 0,
        };

        let mut v2_pkt = Vec::new();
        let c2 = begin_compact_state_snapshot(hdr, 10, 400, &mut v2_pkt);
        append_compact_player_state_wire(&seated, true, false, &mut v2_pkt).unwrap();
        finish_compact_snapshot_packet(&mut v2_pkt, c2, 1);

        let mut v3_pkt = Vec::new();
        let c3 = begin_compact_state_snapshot_v3(hdr, 10, 400, &mut v3_pkt);
        append_compact_player_state_wire_v3(&seated, true, false, true, &mut v3_pkt).unwrap();
        finish_compact_snapshot_packet(&mut v3_pkt, c3, 1);

        assert_eq!(
            v2_pkt.len() - v3_pkt.len(),
            21,
            "V3 slim seated Near record must strip exactly 21 redundant vehicle bytes"
        );

        let decoded = decode_packet(&v3_pkt).expect("decode v3 slim snapshot");
        let PacketPayload::Unreliable(UnreliableMsg::StateSnapshot { states, .. }) =
            decoded.payload
        else {
            panic!("expected StateSnapshot");
        };
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].player_id, PlayerId(7));
        assert_eq!(states[0].veh_net_id, NetEntityId(42));
        assert_eq!(states[0].seat_idx, 0);
        assert_eq!(states[0].veh_model, 0);
    }

    #[test]
    fn t008_local_vehicle_state_stamped_roundtrip_and_legacy_wire_compatibility() {
        let hdr = PacketHeader {
            version: 2,
            flags: header_flags::UNRELIABLE,
            seq: 9,
            ack: 0,
            ack_bits: 0,
        };
        let mut veh = VehicleState {
            net_id: NetEntityId(42),
            owner: PlayerId(7),
            model: 0x5416_13F9_417C_82BA,
            pos: [12.5, -34.25, 10.0],
            rot_quat: [0.0, 0.0, 0.0, 1.0],
            vel: [18.0, 2.0, 0.0],
            ang_vel: [0.0, 0.0, 0.25],
            steer_angle: 0.15,
            flags: crate::sync::vehicle_flags::ENGINE_ON,
            seat_occupants: vec![(0, PlayerId(7))],
            inputs: Some(VehicleInputs::from_f32(0.2, 0.9, 0.0, 0.0)),
        };

        // 1. Both capture timestamp and owner_epoch + inputs round-trip cleanly.
        let pkt_both = Packet {
            header: hdr,
            payload: PacketPayload::Unreliable(UnreliableMsg::LocalVehicleStateStamped {
                state: veh.clone(),
                client_time_ms: 123_456,
                owner_epoch: 5,
            }),
        };
        let wire_both = encode_packet(&pkt_both).expect("encode stamped+epoch");
        let dec_both = decode_packet(&wire_both).expect("decode stamped+epoch");
        assert_eq!(dec_both.payload, pkt_both.payload);

        // 2. Capture timestamp only (owner_epoch == 0) round-trips without epoch bytes.
        let pkt_stamp_only = Packet {
            header: hdr,
            payload: PacketPayload::Unreliable(UnreliableMsg::LocalVehicleStateStamped {
                state: veh.clone(),
                client_time_ms: 99_001,
                owner_epoch: 0,
            }),
        };
        let wire_stamp_only = encode_packet(&pkt_stamp_only).expect("encode stamp-only");
        assert_eq!(wire_both.len() - wire_stamp_only.len(), 5);
        assert_eq!(
            decode_packet(&wire_stamp_only).expect("decode stamp-only").payload,
            pkt_stamp_only.payload
        );

        // 3. Zero stamp & zero epoch decodes as legacy LocalVehicleState with 0 trailing bytes.
        veh.inputs = None;
        let pkt_legacy = Packet {
            header: hdr,
            payload: PacketPayload::Unreliable(UnreliableMsg::LocalVehicleState(veh.clone())),
        };
        let wire_legacy = encode_packet(&pkt_legacy).expect("encode legacy");
        let wire_zero_stamped = encode_packet(&Packet {
            header: hdr,
            payload: PacketPayload::Unreliable(UnreliableMsg::LocalVehicleStateStamped {
                state: veh,
                client_time_ms: 0,
                owner_epoch: 0,
            }),
        })
        .expect("encode zero-stamped");
        assert_eq!(wire_legacy, wire_zero_stamped);
        assert_eq!(
            decode_packet(&wire_legacy).expect("decode legacy").payload,
            pkt_legacy.payload
        );
    }
}
