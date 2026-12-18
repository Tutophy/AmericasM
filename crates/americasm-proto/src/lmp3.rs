//! LMP3 backward-compatible protocol capability negotiation.
//!
//! Legacy `LMP2` peers do not advertise capability flags (`caps = 0`) and negotiate cleanly
//! into `LMP2` fallback mode with zero wire breakage. Peers advertising overlapping `LMP3`
//! capabilities upgrade to `LMP3` (`version = 3`) with the exact bitwise intersection of
//! mutually supported features.

use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, Not};

use crate::codec::CodecError;
use crate::crypto::LMP2_VERSION;

/// Wire protocol version for capability-negotiated LMP3 sessions.
pub const LMP3_VERSION: u8 = 3;

/// 2-byte magic prefix for optional backward-compatible capability trailers (`"L3"`).
pub const LMP3_CAP_TLV_MAGIC: [u8; 2] = *b"L3";

/// 2-byte magic prefix for optional pre-join `ReconnectPriorityToken` trailers on `ClientAuth` (`"RT"`).
pub const LMP3_RECONNECT_TOKEN_TRAILER_MAGIC: [u8; 2] = *b"RT";

/// Truncates `s` to the largest valid UTF-8 character boundary `<= max_bytes`.
#[inline]
fn truncate_utf8_len(s: &str, max_bytes: usize) -> usize {
    let mut len = s.len().min(max_bytes);
    while len > 0 && !s.is_char_boundary(len) {
        len -= 1;
    }
    len
}

/// Exact byte length of an encoded capability TLV trailer (`magic(2) + bits_u64_le(8)`).
pub const LMP3_CAP_TLV_LEN: usize = 10;

/// Built-in reliable NetEvent name (`server -> client`, sent on `ReliableLane::StateBags`)
/// instructing `V3_SCOPED_STATE_BAGS` clients to prune cached state bags for entities/players
/// that left their spatial scope without poisoning monotonic revisions.
pub const EVENT_LMP3_BAG_PRUNE: &str = "__americasm:lmp3:bag_prune";

/// Maximum `BagTarget` records per [`EVENT_LMP3_BAG_PRUNE`] payload (`2 + 128 * 5 = 642 B <= 900 B`).
pub const MAX_BAG_PRUNE_TARGETS_PER_EVENT: usize = 128;

/// Built-in reliable NetEvent (`client -> server`) acknowledging that the client has spawned
/// one or more networked entities locally, gating `V3_ENTITY_SPAWN_ACK` ownership migration.
pub const EVENT_LMP3_ENTITY_SPAWN_ACK: &str = "__americasm:lmp3:spawn_ack";

/// Maximum `NetEntityId` entries per [`EVENT_LMP3_ENTITY_SPAWN_ACK`] event (`2 + 200*4 = 802 B <= 900 B`).
pub const MAX_ENTITY_SPAWN_ACKS_PER_EVENT: usize = 200;

/// Built-in reliable NetEvent (`server -> client`) delivering monotonic `owner_epoch` fencing
/// metadata alongside `OwnershipTransfer` for `V3_OWNERSHIP_EPOCH` peers.
pub const EVENT_LMP3_OWNERSHIP_EPOCH: &str = "__americasm:lmp3:owner_epoch";

/// Built-in reliable NetEvent (`client -> server`) delivering an epoch-fenced vehicle transform
/// update for `V3_OWNERSHIP_EPOCH` peers (stale epochs rejected cleanly by `EntityAuthority`).
pub const EVENT_LMP3_VEHICLE_EPOCH_UPDATE: &str = "__americasm:lmp3:veh_epoch";

/// Built-in reliable NetEvent (`server -> client`) notifying connected peers of an upcoming
/// graceful server restart alongside an Ed25519-signed [`ReconnectPriorityToken`].
pub const EVENT_LMP3_SERVER_RESTARTING: &str = "__americasm:lmp3:restarting";

/// Built-in reliable NetEvent (`client -> server`) presenting an Ed25519-signed
/// [`ReconnectPriorityToken`] on reconnect for guaranteed priority slot reservation.
pub const EVENT_LMP3_RECONNECT_TOKEN: &str = "__americasm:lmp3:reconnect_token";

/// Domain separation prefix for [`ReconnectPriorityToken`] Ed25519 signatures.
pub const RECONNECT_TOKEN_DOMAIN: &[u8] = b"americasm-reconnect-priority-token-v1";

/// Maximum UTF-8 byte length of `identity_id` inside [`ReconnectPriorityToken`].
pub const MAX_RECONNECT_TOKEN_IDENTITY_LEN: usize = 96;

/// Maximum UTF-8 byte length of `reason` inside [`ServerRestarting`].
pub const MAX_SERVER_RESTART_REASON_LEN: usize = 160;

/// Ed25519-signed priority reconnect token issued during graceful server restart so returning
/// players receive guaranteed priority admission slots even after a full server process restart.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconnectPriorityToken {
    pub identity_id: String,
    pub issued_unix_secs: u64,
    pub expires_unix_secs: u64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

impl ReconnectPriorityToken {
    /// Computes the canonical domain-separated BLAKE3 signing digest.
    pub fn signing_digest(
        identity_id: &str,
        issued_unix_secs: u64,
        expires_unix_secs: u64,
        nonce: &[u8; 16],
    ) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(RECONNECT_TOKEN_DOMAIN);
        h.update(&(identity_id.len() as u16).to_le_bytes());
        h.update(identity_id.as_bytes());
        h.update(&issued_unix_secs.to_le_bytes());
        h.update(&expires_unix_secs.to_le_bytes());
        h.update(nonce);
        *h.finalize().as_bytes()
    }

    /// Signs a priority reconnect token for `identity_id` using the server's Ed25519 identity.
    pub fn sign(
        server_identity: &crate::identity::PlayerIdentity,
        identity_id: impl Into<String>,
        issued_unix_secs: u64,
        ttl_secs: u64,
        nonce: [u8; 16],
    ) -> Self {
        let mut identity_id = identity_id.into();
        if identity_id.len() > MAX_RECONNECT_TOKEN_IDENTITY_LEN {
            let end = truncate_utf8_len(&identity_id, MAX_RECONNECT_TOKEN_IDENTITY_LEN);
            identity_id.truncate(end);
        }
        let expires_unix_secs = issued_unix_secs.saturating_add(ttl_secs);
        let digest = Self::signing_digest(&identity_id, issued_unix_secs, expires_unix_secs, &nonce);
        let signature = server_identity.sign(&digest);
        Self {
            identity_id,
            issued_unix_secs,
            expires_unix_secs,
            nonce,
            signature,
        }
    }

    /// Verifies signature integrity, identity binding, and `[issued, expires]` validity window.
    pub fn verify(
        &self,
        server_ed_pub: &[u8; 32],
        expected_identity: &str,
        now_unix_secs: u64,
    ) -> bool {
        if self.identity_id.is_empty()
            || self.identity_id.len() > MAX_RECONNECT_TOKEN_IDENTITY_LEN
            || self.identity_id != expected_identity
            || self.expires_unix_secs < self.issued_unix_secs
            || now_unix_secs < self.issued_unix_secs
            || now_unix_secs > self.expires_unix_secs
        {
            return false;
        }
        let digest = Self::signing_digest(
            &self.identity_id,
            self.issued_unix_secs,
            self.expires_unix_secs,
            &self.nonce,
        );
        crate::identity::verify_ed25519_strict(server_ed_pub, &digest, &self.signature)
    }

    /// Encodes the token into a compact binary payload (`<= 194 B`).
    pub fn encode(&self) -> Vec<u8> {
        let id_len = truncate_utf8_len(&self.identity_id, MAX_RECONNECT_TOKEN_IDENTITY_LEN);
        let id_bytes = self.identity_id.as_bytes();
        let mut out = Vec::with_capacity(2 + id_len + 8 + 8 + 16 + 64);
        out.extend_from_slice(&(id_len as u16).to_le_bytes());
        out.extend_from_slice(&id_bytes[..id_len]);
        out.extend_from_slice(&self.issued_unix_secs.to_le_bytes());
        out.extend_from_slice(&self.expires_unix_secs.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decodes a compact binary [`ReconnectPriorityToken`], rejecting truncated or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (tok, consumed) = Self::decode_prefix(bytes)?;
        (consumed == bytes.len()).then_some(tok)
    }

    fn decode_prefix(bytes: &[u8]) -> Option<(Self, usize)> {
        if bytes.len() < 2 {
            return None;
        }
        let id_len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
        if id_len == 0 || id_len > MAX_RECONNECT_TOKEN_IDENTITY_LEN {
            return None;
        }
        let total = 2 + id_len + 8 + 8 + 16 + 64;
        if bytes.len() < total {
            return None;
        }
        let identity_id = std::str::from_utf8(&bytes[2..2 + id_len]).ok()?.to_owned();
        let mut pos = 2 + id_len;
        let issued_unix_secs = u64::from_le_bytes(bytes[pos..pos + 8].try_into().ok()?);
        pos += 8;
        let expires_unix_secs = u64::from_le_bytes(bytes[pos..pos + 8].try_into().ok()?);
        pos += 8;
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[pos..pos + 16]);
        pos += 16;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[pos..pos + 64]);
        Some((
            Self {
                identity_id,
                issued_unix_secs,
                expires_unix_secs,
                nonce,
                signature,
            },
            total,
        ))
    }
}

/// Graceful server-restart holding notification (`server -> client`) for
/// [`EVENT_LMP3_SERVER_RESTARTING`], carrying countdown seconds, human-readable reason,
/// and the player's signed [`ReconnectPriorityToken`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerRestarting {
    pub reconnect_after_s: u16,
    pub reason: String,
    pub priority_token: ReconnectPriorityToken,
}

impl ServerRestarting {
    /// Encodes the notification into a compact binary payload (`<= 360 B <= MAX_EVENT_PAYLOAD_LEN`).
    pub fn encode(&self) -> Vec<u8> {
        let rlen = truncate_utf8_len(&self.reason, MAX_SERVER_RESTART_REASON_LEN);
        let reason_bytes = self.reason.as_bytes();
        let tok = self.priority_token.encode();
        let mut out = Vec::with_capacity(4 + rlen + tok.len());
        out.extend_from_slice(&self.reconnect_after_s.to_le_bytes());
        out.extend_from_slice(&(rlen as u16).to_le_bytes());
        out.extend_from_slice(&reason_bytes[..rlen]);
        out.extend_from_slice(&tok);
        out
    }

    /// Decodes a [`ServerRestarting`] payload, rejecting malformed or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 4 {
            return None;
        }
        let reconnect_after_s = u16::from_le_bytes([bytes[0], bytes[1]]);
        let rlen = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
        if rlen > MAX_SERVER_RESTART_REASON_LEN || bytes.len() < 4 + rlen {
            return None;
        }
        let reason = std::str::from_utf8(&bytes[4..4 + rlen]).ok()?.to_owned();
        let (priority_token, consumed) =
            ReconnectPriorityToken::decode_prefix(&bytes[4 + rlen..])?;
        if 4 + rlen + consumed != bytes.len() {
            return None;
        }
        Some(Self {
            reconnect_after_s,
            reason,
            priority_token,
        })
    }
}

/// Monotonic `owner_epoch` transfer payload for [`EVENT_LMP3_OWNERSHIP_EPOCH`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnershipEpochWire {
    pub net_id: crate::types::NetEntityId,
    pub old_owner: crate::types::PlayerId,
    pub new_owner: crate::types::PlayerId,
    pub owner_epoch: u32,
    pub reason: String,
}

impl OwnershipEpochWire {
    pub fn encode(&self) -> Vec<u8> {
        let rlen = truncate_utf8_len(&self.reason, 64);
        let reason_bytes = self.reason.as_bytes();
        let mut out = Vec::with_capacity(13 + rlen);
        out.extend_from_slice(&self.net_id.raw().to_le_bytes());
        out.extend_from_slice(&self.old_owner.raw().to_le_bytes());
        out.extend_from_slice(&self.new_owner.raw().to_le_bytes());
        out.extend_from_slice(&self.owner_epoch.to_le_bytes());
        out.push(rlen as u8);
        out.extend_from_slice(&reason_bytes[..rlen]);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 13 {
            return None;
        }
        let net_id = crate::types::NetEntityId(u32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]));
        let old_owner = crate::types::PlayerId(u16::from_le_bytes([bytes[4], bytes[5]]));
        let new_owner = crate::types::PlayerId(u16::from_le_bytes([bytes[6], bytes[7]]));
        let owner_epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let rlen = usize::from(bytes[12]);
        if rlen > 64 || bytes.len() != 13 + rlen {
            return None;
        }
        let reason = std::str::from_utf8(&bytes[13..]).ok()?.to_owned();
        Some(Self {
            net_id,
            old_owner,
            new_owner,
            owner_epoch,
            reason,
        })
    }
}

/// Compact epoch-fenced vehicle transform update (`client -> server`) for
/// [`EVENT_LMP3_VEHICLE_EPOCH_UPDATE`].
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct VehicleEpochUpdateWire {
    pub net_id: crate::types::NetEntityId,
    pub owner_epoch: u32,
    pub model: u64,
    pub pos: [f32; 3],
    pub rot_quat: [f32; 4],
    pub vel: [f32; 3],
}

impl VehicleEpochUpdateWire {
    /// Fixed byte size (`4 + 4 + 8 + 12 + 16 + 12 = 56 B`).
    pub const WIRE_LEN: usize = 56;

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.pos.iter().all(|v| v.is_finite())
            || !self.rot_quat.iter().all(|v| v.is_finite())
            || !self.vel.iter().all(|v| v.is_finite())
        {
            return None;
        }
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(&self.net_id.raw().to_le_bytes());
        out.extend_from_slice(&self.owner_epoch.to_le_bytes());
        out.extend_from_slice(&self.model.to_le_bytes());
        for c in self.pos {
            out.extend_from_slice(&c.to_le_bytes());
        }
        for c in self.rot_quat {
            out.extend_from_slice(&c.to_le_bytes());
        }
        for c in self.vel {
            out.extend_from_slice(&c.to_le_bytes());
        }
        Some(out)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_LEN {
            return None;
        }
        let f = |off: usize| -> f32 {
            f32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
        };
        let net_id = crate::types::NetEntityId(u32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]));
        let owner_epoch = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let model = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let pos = [f(16), f(20), f(24)];
        let rot_quat = [f(28), f(32), f(36), f(40)];
        let vel = [f(44), f(48), f(52)];
        if !pos.iter().all(|v| v.is_finite())
            || !rot_quat.iter().all(|v| v.is_finite())
            || !vel.iter().all(|v| v.is_finite())
        {
            return None;
        }
        Some(Self {
            net_id,
            owner_epoch,
            model,
            pos,
            rot_quat,
            vel,
        })
    }
}

/// Encodes up to [`MAX_ENTITY_SPAWN_ACKS_PER_EVENT`] spawned `NetEntityId`s per payload.
pub fn encode_entity_spawn_ack_payloads(net_ids: &[crate::types::NetEntityId]) -> Vec<Vec<u8>> {
    if net_ids.is_empty() {
        return Vec::new();
    }
    net_ids
        .chunks(MAX_ENTITY_SPAWN_ACKS_PER_EVENT)
        .map(|chunk| {
            let mut out = Vec::with_capacity(2 + chunk.len() * 4);
            out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            for id in chunk {
                out.extend_from_slice(&id.raw().to_le_bytes());
            }
            out
        })
        .collect()
}

/// Decodes an [`EVENT_LMP3_ENTITY_SPAWN_ACK`] binary payload back into `NetEntityId`s.
pub fn decode_entity_spawn_ack_payload(bytes: &[u8]) -> Option<Vec<crate::types::NetEntityId>> {
    if bytes.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    if count > MAX_ENTITY_SPAWN_ACKS_PER_EVENT || bytes.len() != 2 + count * 4 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = 2 + i * 4;
        let raw = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let id = crate::types::NetEntityId(raw);
        if id.is_valid() {
            out.push(id);
        }
    }
    Some(out)
}

/// Encodes a slice of `BagTarget::Player` / `BagTarget::Entity` IDs into compact
/// [`EVENT_LMP3_BAG_PRUNE`] wire payloads (`<= 900 B` each). `BagTarget::Global` is ignored.
pub fn encode_scoped_bag_prune_payloads(targets: &[crate::state_bag::BagTarget]) -> Vec<Vec<u8>> {
    use crate::state_bag::BagTarget;
    let filtered: Vec<BagTarget> = targets
        .iter()
        .copied()
        .filter(|t| !matches!(t, BagTarget::Global))
        .collect();
    if filtered.is_empty() {
        return Vec::new();
    }
    filtered
        .chunks(MAX_BAG_PRUNE_TARGETS_PER_EVENT)
        .map(|chunk| {
            let mut buf = Vec::with_capacity(2 + chunk.len() * 5);
            buf.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            for &t in chunk {
                match t {
                    BagTarget::Player(pid) => {
                        buf.push(1);
                        buf.extend_from_slice(&pid.raw().to_le_bytes());
                    }
                    BagTarget::Entity(nid) => {
                        buf.push(2);
                        buf.extend_from_slice(&nid.raw().to_le_bytes());
                    }
                    BagTarget::Global => {}
                }
            }
            buf
        })
        .collect()
}

/// Decodes a compact [`EVENT_LMP3_BAG_PRUNE`] payload back into `BagTarget` entries.
pub fn decode_scoped_bag_prune_payload(bytes: &[u8]) -> Option<Vec<crate::state_bag::BagTarget>> {
    use crate::state_bag::BagTarget;
    if bytes.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    if count > MAX_BAG_PRUNE_TARGETS_PER_EVENT {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    let mut pos = 2usize;
    for _ in 0..count {
        let tag = *bytes.get(pos)?;
        pos += 1;
        match tag {
            1 => {
                let lo = *bytes.get(pos)?;
                let hi = *bytes.get(pos + 1)?;
                pos += 2;
                out.push(BagTarget::Player(crate::types::PlayerId(u16::from_le_bytes(
                    [lo, hi],
                ))));
            }
            2 => {
                let b0 = *bytes.get(pos)?;
                let b1 = *bytes.get(pos + 1)?;
                let b2 = *bytes.get(pos + 2)?;
                let b3 = *bytes.get(pos + 3)?;
                pos += 4;
                out.push(BagTarget::Entity(crate::types::NetEntityId(
                    u32::from_le_bytes([b0, b1, b2, b3]),
                )));
            }
            _ => return None,
        }
    }
    (pos == bytes.len()).then_some(out)
}

/// Bitflags advertising optional `LMP3` wire and replication capabilities.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Lmp3Capabilities(u64);

impl Lmp3Capabilities {
    /// No LMP3 capabilities (legacy LMP2 peer).
    pub const NONE: Self = Self(0);
    /// Dirty-masked entity delta bitpacking (`EntityDeltaFrame`).
    pub const DELTA_BITPACK: Self = Self(1 << 0);
    /// Smallest-three 40-bit unit quaternion packing (`pack_quat_40`).
    pub const QUANTIZED_QUAT: Self = Self(1 << 1);
    /// Monotonic entity ownership epoch fencing in deltas & transfers.
    pub const OWNERSHIP_EPOCH: Self = Self(1 << 2);
    /// Extended spatial/DSP voice frame metadata (occlusion, radio filter, ducking).
    pub const VOICE_DSP_META: Self = Self(1 << 3);
    /// Scoped interest-management enter/exit entity lifecycle events.
    pub const SCOPE_EVENTS: Self = Self(1 << 4);
    /// Optional zstd frame compression for large reliable bursts.
    pub const ZSTD_FRAMES: Self = Self(1 << 5);
    /// Combat sync: the server relays every shot to nearby players
    /// ([`crate::combat_sync::EVENT_REMOTE_SHOT`]) and accepts the client's own health reports
    /// ([`crate::combat_sync::EVENT_VITALS`]).
    pub const COMBAT_SYNC: Self = Self(1 << 6);
    /// Generation-fenced per-instance environments (F09) & instance-scoped shared variables (F10).
    pub const INSTANCE_STATE: Self = Self(crate::instance_state::INSTANCE_STATE_CAP_BIT);
    /// Server-clock-anchored synchronized cinematic & presentation events (F11).
    pub const PRESENTATION_SYNC: Self = crate::presentation::CAP_PRESENTATION_SYNC;

    // ------------------------------------------------------------------------
    // LMP3.1 / V3.0+ Capabilities (allocated strictly starting at `1 << 9` so
    // burned 2.0.0 bits 1, 2, 3, 5 are never reused and 2.0.0 peers stay safe).
    // ------------------------------------------------------------------------

    /// Scope-driven player/entity state-bag delivery & eviction + compact seated records.
    pub const V3_SCOPED_STATE_BAGS: Self = Self(1 << 9);
    /// Monotonic `owner_epoch` fencing on entity deltas & migrations.
    pub const V3_OWNERSHIP_EPOCH: Self = Self(1 << 10);
    /// Reliable `EntitySpawnedAck(net_id)` gating ownership migration.
    pub const V3_ENTITY_SPAWN_ACK: Self = Self(1 << 11);
    /// Change-only extended vehicle damage, tires, windows, doors, paint/livery, sirens, tuning.
    pub const V3_VEHICLE_EXTENDED: Self = Self(1 << 12);
    /// Binary delta replication for `ServerPed` & `WorldProp`, replacing JSON metadata.
    pub const V3_BINARY_ENTITIES: Self = Self(1 << 13);
    /// Extended combat sync: posture hitboxes, melee, projectiles/explosions, vehicle attribution.
    pub const V3_COMBAT_EXTENDED: Self = Self(1 << 14);
    /// Zstd compression for large reliable bursts & join manifests.
    pub const V3_ZSTD_RELIABLE: Self = Self(1 << 15);
    /// Spatial/radio/megaphone/occlusion voice DSP metadata.
    pub const V3_VOICE_DSP_META: Self = Self(1 << 16);
    /// Sender capture timestamp extension on `LocalVehicleState` (`EXT_VEHICLE_STAMP = 0xC3`).
    pub const V3_VEHICLE_TIMESTAMP: Self = Self(1 << 17);
    /// Shared on-foot NPC replication, epoch-fenced ownership, damage routing & crowd thinning.
    pub const V3_SHARED_NPCS: Self = Self(1 << 18);
    /// 4.0 Creator settings after the older fields of `CharacterCreate`
    /// (`CharacterAppearance::settings`). A client sends them only when the server negotiated it.
    pub const V4_APPEARANCE_EXT: Self = Self(1 << 19);
    /// 4.0 sync registry: `Facets` messages (see [`crate::facet`]), first used for dents.
    pub const V4_FACETS: Self = Self(1 << 20);

    /// Bitwise union of all capabilities known to this build (`0x1F_FFFF`).
    pub const ALL_KNOWN: Self = Self(
        Self::DELTA_BITPACK.0
            | Self::QUANTIZED_QUAT.0
            | Self::OWNERSHIP_EPOCH.0
            | Self::VOICE_DSP_META.0
            | Self::SCOPE_EVENTS.0
            | Self::ZSTD_FRAMES.0
            | Self::COMBAT_SYNC.0
            | Self::INSTANCE_STATE.0
            | Self::PRESENTATION_SYNC.0
            | Self::V3_SCOPED_STATE_BAGS.0
            | Self::V3_OWNERSHIP_EPOCH.0
            | Self::V3_ENTITY_SPAWN_ACK.0
            | Self::V3_VEHICLE_EXTENDED.0
            | Self::V3_BINARY_ENTITIES.0
            | Self::V3_COMBAT_EXTENDED.0
            | Self::V3_ZSTD_RELIABLE.0
            | Self::V3_VOICE_DSP_META.0
            | Self::V3_VEHICLE_TIMESTAMP.0
            | Self::V3_SHARED_NPCS.0
            | Self::V4_APPEARANCE_EXT.0
            | Self::V4_FACETS.0,
    );

    /// Capabilities this build actually acts on server-side (`0xE_1FD1`).
    ///
    /// 2.0.0 peers advertise `0x1FF` in `__americasm:lmp3:hello` / `ack` although only bits
    /// `0, 4, 6, 7, 8` (`0x1D1`) changed behaviour in 2.0.0. Bits `1, 2, 3, 5` are permanently
    /// burned; all V3.0+ features allocate fresh bits starting at `1 << 9` and are added to
    /// `IMPLEMENTED` strictly as they ship so no future bits are ever burned.
    pub const IMPLEMENTED: Self = Self(
        Self::DELTA_BITPACK.0
            | Self::SCOPE_EVENTS.0
            | Self::COMBAT_SYNC.0
            | Self::INSTANCE_STATE.0
            | Self::PRESENTATION_SYNC.0
            | Self::V3_SCOPED_STATE_BAGS.0
            | Self::V3_OWNERSHIP_EPOCH.0
            | Self::V3_ENTITY_SPAWN_ACK.0
            | Self::V3_VEHICLE_EXTENDED.0
            | Self::V3_VEHICLE_TIMESTAMP.0
            | Self::V3_SHARED_NPCS.0
            | Self::V4_APPEARANCE_EXT.0
            | Self::V4_FACETS.0,
    );

    /// Capabilities actively wired and acted upon by the shipping `americasm-client-asi` V3.0
    /// client (`0xA_1FD1` = legacy 2.0 `0x1D1` | `V3_SCOPED_STATE_BAGS` | `V3_OWNERSHIP_EPOCH`
    /// | `V3_ENTITY_SPAWN_ACK` | `V3_VEHICLE_EXTENDED` | `V3_VEHICLE_TIMESTAMP`).
    ///
    /// `V3_VEHICLE_EXTENDED`: the client reads the car it drives (doors, tyres, windows, health)
    /// and applies the server's state to every copy (`vehicle_condition`).
    ///
    /// `V3_SHARED_NPCS` stays OFF by default in `CLIENT_IMPLEMENTED` until a live two-client test
    /// verifies the shared-NPC engine calls (`SET_*PED_DENSITY_MULTIPLIER_THIS_FRAME`,
    /// `HAS_ENTITY_BEEN_DAMAGED_BY_ENTITY`, `FORCE_PED_DEATH`, and ped model/population reads).
    pub const CLIENT_IMPLEMENTED: Self = Self(
        Self::DELTA_BITPACK.0
            | Self::SCOPE_EVENTS.0
            | Self::COMBAT_SYNC.0
            | Self::INSTANCE_STATE.0
            | Self::PRESENTATION_SYNC.0
            | Self::V3_SCOPED_STATE_BAGS.0
            | Self::V3_OWNERSHIP_EPOCH.0
            | Self::V3_ENTITY_SPAWN_ACK.0
            | Self::V3_VEHICLE_EXTENDED.0
            | Self::V3_VEHICLE_TIMESTAMP.0
            | Self::V4_APPEARANCE_EXT.0
            | Self::V4_FACETS.0,
    );

    /// Constructs capabilities from raw bits, preserving unknown future bits for diagnostics.
    #[inline]
    pub const fn from_raw(bits: u64) -> Self {
        Self(bits)
    }

    /// Constructs capabilities from raw bits, truncating any unknown future bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u64) -> Self {
        Self(bits & Self::ALL_KNOWN.0)
    }

    /// Returns the raw `u64` bitmask.
    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` when no capability bits are set (legacy LMP2).
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if any bit in `other` is set in `self`.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Returns the bitwise union of `self` and `other`.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection of `self` and `other`.
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl From<u64> for Lmp3Capabilities {
    #[inline]
    fn from(bits: u64) -> Self {
        Self::from_raw(bits)
    }
}

impl From<u32> for Lmp3Capabilities {
    #[inline]
    fn from(bits: u32) -> Self {
        Self::from_raw(u64::from(bits))
    }
}

impl BitOr for Lmp3Capabilities {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for Lmp3Capabilities {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for Lmp3Capabilities {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for Lmp3Capabilities {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl BitXor for Lmp3Capabilities {
    type Output = Self;

    #[inline]
    fn bitxor(self, rhs: Self) -> Self::Output {
        Self(self.0 ^ rhs.0)
    }
}

impl Not for Lmp3Capabilities {
    type Output = Self;

    #[inline]
    fn not(self) -> Self::Output {
        Self(!self.0)
    }
}

impl fmt::Display for Lmp3Capabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("none");
        }
        let known = [
            (Self::DELTA_BITPACK, "DELTA_BITPACK"),
            (Self::QUANTIZED_QUAT, "QUANTIZED_QUAT"),
            (Self::OWNERSHIP_EPOCH, "OWNERSHIP_EPOCH"),
            (Self::VOICE_DSP_META, "VOICE_DSP_META"),
            (Self::SCOPE_EVENTS, "SCOPE_EVENTS"),
            (Self::ZSTD_FRAMES, "ZSTD_FRAMES"),
            (Self::COMBAT_SYNC, "COMBAT_SYNC"),
            (Self::INSTANCE_STATE, "INSTANCE_STATE"),
            (Self::PRESENTATION_SYNC, "PRESENTATION_SYNC"),
            (Self::V3_SCOPED_STATE_BAGS, "V3_SCOPED_STATE_BAGS"),
            (Self::V3_OWNERSHIP_EPOCH, "V3_OWNERSHIP_EPOCH"),
            (Self::V3_ENTITY_SPAWN_ACK, "V3_ENTITY_SPAWN_ACK"),
            (Self::V3_VEHICLE_EXTENDED, "V3_VEHICLE_EXTENDED"),
            (Self::V3_BINARY_ENTITIES, "V3_BINARY_ENTITIES"),
            (Self::V3_COMBAT_EXTENDED, "V3_COMBAT_EXTENDED"),
            (Self::V3_ZSTD_RELIABLE, "V3_ZSTD_RELIABLE"),
            (Self::V3_VOICE_DSP_META, "V3_VOICE_DSP_META"),
            (Self::V3_VEHICLE_TIMESTAMP, "V3_VEHICLE_TIMESTAMP"),
            (Self::V3_SHARED_NPCS, "V3_SHARED_NPCS"),
            (Self::V4_APPEARANCE_EXT, "V4_APPEARANCE_EXT"),
            (Self::V4_FACETS, "V4_FACETS"),
        ];
        let mut first = true;
        for (flag, name) in known {
            if self.contains(flag) {
                if !first {
                    f.write_str("|")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        let unknown = self.0 & !Self::ALL_KNOWN.0;
        if unknown != 0 {
            if !first {
                f.write_str("|")?;
            }
            write!(f, "UNKNOWN(0x{unknown:x})")?;
        }
        Ok(())
    }
}

/// Result of negotiating wire protocol version and optional `LMP3` capabilities
/// between a client and server.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ProtocolNegotiation {
    /// Active negotiated wire version (`2` for legacy LMP2, `3` for LMP3).
    pub negotiated_version: u8,
    /// Raw capabilities advertised by the client (`NONE` for legacy LMP2 peers).
    pub client_caps: Lmp3Capabilities,
    /// Raw capabilities advertised by the server (`NONE` for legacy LMP2 peers).
    pub server_caps: Lmp3Capabilities,
    /// Mutually supported known capabilities enabled for this session.
    pub active_caps: Lmp3Capabilities,
    /// `true` when the session stays on legacy `LMP2` wire framing (`active_caps == NONE`).
    pub legacy_lmp2_fallback: bool,
}

impl ProtocolNegotiation {
    /// Returns `true` if `cap` was mutually negotiated for this session.
    #[inline]
    pub const fn supports(&self, cap: Lmp3Capabilities) -> bool {
        self.active_caps.contains(cap)
    }

    /// Returns `true` if the session negotiated `LMP3` mode (`negotiated_version >= 3`).
    #[inline]
    pub const fn is_lmp3(&self) -> bool {
        !self.legacy_lmp2_fallback && self.negotiated_version >= LMP3_VERSION
    }
}

/// Negotiates `LMP3` capabilities between client and server.
///
/// Unknown future capability bits are masked out against [`Lmp3Capabilities::ALL_KNOWN`].
/// If either peer advertises `Lmp3Capabilities::NONE` (legacy LMP2) or there are no
/// overlapping known capabilities, the negotiation falls back cleanly to `LMP2`
/// (`negotiated_version = 2`, `active_caps = NONE`, `legacy_lmp2_fallback = true`).
#[inline]
pub const fn negotiate_capabilities(
    client_caps: Lmp3Capabilities,
    server_caps: Lmp3Capabilities,
) -> ProtocolNegotiation {
    let active = Lmp3Capabilities(client_caps.0 & server_caps.0 & Lmp3Capabilities::ALL_KNOWN.0);
    if active.is_empty() {
        ProtocolNegotiation {
            negotiated_version: LMP2_VERSION,
            client_caps,
            server_caps,
            active_caps: Lmp3Capabilities::NONE,
            legacy_lmp2_fallback: true,
        }
    } else {
        ProtocolNegotiation {
            negotiated_version: LMP3_VERSION,
            client_caps,
            server_caps,
            active_caps: active,
            legacy_lmp2_fallback: false,
        }
    }
}

/// Negotiates both wire version and capabilities when peers also report an explicit
/// protocol version number. Any peer reporting `< LMP3_VERSION` forces legacy LMP2 fallback.
#[inline]
pub const fn negotiate_protocol(
    client_version: u8,
    client_caps: Lmp3Capabilities,
    server_version: u8,
    server_caps: Lmp3Capabilities,
) -> ProtocolNegotiation {
    if client_version < LMP3_VERSION || server_version < LMP3_VERSION {
        return ProtocolNegotiation {
            negotiated_version: LMP2_VERSION,
            client_caps,
            server_caps,
            active_caps: Lmp3Capabilities::NONE,
            legacy_lmp2_fallback: true,
        };
    }
    negotiate_capabilities(client_caps, server_caps)
}

/// Appends a 10-byte optional capability TLV trailer (`"L3" || u64_le`) into `out`.
///
/// Legacy `LMP2` peers omit this trailer completely; [`decode_capability_tlv`] treats an
/// empty slice as [`Lmp3Capabilities::NONE`].
pub fn encode_capability_tlv(caps: Lmp3Capabilities, out: &mut Vec<u8>) {
    out.extend_from_slice(&LMP3_CAP_TLV_MAGIC);
    out.extend_from_slice(&caps.bits().to_le_bytes());
}

/// Decodes an optional capability TLV trailer.
///
/// - Empty slice (`&[]`) -> `Ok(Lmp3Capabilities::NONE)` (legacy LMP2 peer).
/// - Valid 10-byte `"L3" || u64_le` -> `Ok(Lmp3Capabilities::from_raw(bits))`.
/// - Truncated, wrong magic, or trailing bytes -> `Err(CodecError)`.
pub fn decode_capability_tlv(bytes: &[u8]) -> Result<Lmp3Capabilities, CodecError> {
    if bytes.is_empty() {
        return Ok(Lmp3Capabilities::NONE);
    }
    if bytes.len() < LMP3_CAP_TLV_LEN {
        return Err(CodecError::Truncated {
            needed: LMP3_CAP_TLV_LEN,
            remaining: bytes.len(),
        });
    }
    if bytes.len() > LMP3_CAP_TLV_LEN {
        return Err(CodecError::TrailingBytes(bytes.len() - LMP3_CAP_TLV_LEN));
    }
    if bytes[0..2] != LMP3_CAP_TLV_MAGIC {
        return Err(CodecError::BadMagic);
    }
    let raw = u64::from_le_bytes([
        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
    ]);
    Ok(Lmp3Capabilities::from_raw(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_lmp2_peer_negotiates_clean_fallback() {
        let server = Lmp3Capabilities::ALL_KNOWN;
        let neg = negotiate_capabilities(Lmp3Capabilities::NONE, server);
        assert_eq!(neg.negotiated_version, LMP2_VERSION);
        assert_eq!(neg.active_caps, Lmp3Capabilities::NONE);
        assert!(neg.legacy_lmp2_fallback);
        assert!(!neg.is_lmp3());

        let rev = negotiate_capabilities(server, Lmp3Capabilities::NONE);
        assert_eq!(rev.negotiated_version, LMP2_VERSION);
        assert_eq!(rev.active_caps, Lmp3Capabilities::NONE);
        assert!(rev.legacy_lmp2_fallback);
    }

    #[test]
    fn lmp3_negotiation_intersects_known_capabilities() {
        let client = Lmp3Capabilities::DELTA_BITPACK
            | Lmp3Capabilities::QUANTIZED_QUAT
            | Lmp3Capabilities::VOICE_DSP_META
            | Lmp3Capabilities::from_raw(1 << 60); // unknown future bit
        let server = Lmp3Capabilities::DELTA_BITPACK
            | Lmp3Capabilities::OWNERSHIP_EPOCH
            | Lmp3Capabilities::VOICE_DSP_META
            | Lmp3Capabilities::from_raw(1 << 60);

        let neg = negotiate_capabilities(client, server);
        assert_eq!(neg.negotiated_version, LMP3_VERSION);
        assert!(!neg.legacy_lmp2_fallback);
        assert!(neg.is_lmp3());
        assert_eq!(
            neg.active_caps,
            Lmp3Capabilities::DELTA_BITPACK | Lmp3Capabilities::VOICE_DSP_META
        );
        assert!(neg.supports(Lmp3Capabilities::DELTA_BITPACK));
        assert!(neg.supports(Lmp3Capabilities::VOICE_DSP_META));
        assert!(!neg.supports(Lmp3Capabilities::QUANTIZED_QUAT));
        assert!(!neg.supports(Lmp3Capabilities::from_raw(1 << 60)));
    }

    #[test]
    fn version_gated_negotiation_forces_lmp2_when_either_peer_is_v2() {
        let neg = negotiate_protocol(
            LMP2_VERSION,
            Lmp3Capabilities::ALL_KNOWN,
            LMP3_VERSION,
            Lmp3Capabilities::ALL_KNOWN,
        );
        assert_eq!(neg.negotiated_version, LMP2_VERSION);
        assert!(neg.legacy_lmp2_fallback);
        assert_eq!(neg.active_caps, Lmp3Capabilities::NONE);

        let neg_v3 = negotiate_protocol(
            LMP3_VERSION,
            Lmp3Capabilities::ALL_KNOWN,
            LMP3_VERSION,
            Lmp3Capabilities::ALL_KNOWN,
        );
        assert_eq!(neg_v3.negotiated_version, LMP3_VERSION);
        assert!(!neg_v3.legacy_lmp2_fallback);
        assert_eq!(neg_v3.active_caps, Lmp3Capabilities::ALL_KNOWN);
    }

    #[test]
    fn capability_tlv_round_trip_and_legacy_empty_slice() {
        assert_eq!(decode_capability_tlv(&[]).unwrap(), Lmp3Capabilities::NONE);

        let caps = Lmp3Capabilities::DELTA_BITPACK
            | Lmp3Capabilities::QUANTIZED_QUAT
            | Lmp3Capabilities::SCOPE_EVENTS
            | Lmp3Capabilities::ZSTD_FRAMES;
        let mut buf = Vec::new();
        encode_capability_tlv(caps, &mut buf);
        assert_eq!(buf.len(), LMP3_CAP_TLV_LEN);
        assert_eq!(decode_capability_tlv(&buf).unwrap(), caps);

        assert_eq!(
            decode_capability_tlv(&buf[..5]),
            Err(CodecError::Truncated {
                needed: LMP3_CAP_TLV_LEN,
                remaining: 5
            })
        );
        buf[0] = b'X';
        assert_eq!(decode_capability_tlv(&buf), Err(CodecError::BadMagic));
    }

    #[test]
    fn display_formats_flags_readably() {
        assert_eq!(Lmp3Capabilities::NONE.to_string(), "none");
        let caps = Lmp3Capabilities::DELTA_BITPACK | Lmp3Capabilities::OWNERSHIP_EPOCH;
        assert_eq!(caps.to_string(), "DELTA_BITPACK|OWNERSHIP_EPOCH");
        let v3_caps = Lmp3Capabilities::V3_SCOPED_STATE_BAGS | Lmp3Capabilities::V3_VOICE_DSP_META;
        assert_eq!(v3_caps.to_string(), "V3_SCOPED_STATE_BAGS|V3_VOICE_DSP_META");
    }

    #[test]
    fn v3_capabilities_start_at_bit_9_and_preserve_v2_0_crossplay() {
        // Verify exact bit positions starting strictly at 1 << 9.
        assert_eq!(Lmp3Capabilities::V3_SCOPED_STATE_BAGS.bits(), 1 << 9);
        assert_eq!(Lmp3Capabilities::V3_OWNERSHIP_EPOCH.bits(), 1 << 10);
        assert_eq!(Lmp3Capabilities::V3_ENTITY_SPAWN_ACK.bits(), 1 << 11);
        assert_eq!(Lmp3Capabilities::V3_VEHICLE_EXTENDED.bits(), 1 << 12);
        assert_eq!(Lmp3Capabilities::V3_BINARY_ENTITIES.bits(), 1 << 13);
        assert_eq!(Lmp3Capabilities::V3_COMBAT_EXTENDED.bits(), 1 << 14);
        assert_eq!(Lmp3Capabilities::V3_ZSTD_RELIABLE.bits(), 1 << 15);
        assert_eq!(Lmp3Capabilities::V3_VOICE_DSP_META.bits(), 1 << 16);
        assert_eq!(Lmp3Capabilities::V3_VEHICLE_TIMESTAMP.bits(), 1 << 17);
        assert_eq!(Lmp3Capabilities::V3_SHARED_NPCS.bits(), 1 << 18);

        // Burned 2.0.0 bits 1, 2, 3, 5 must stay out of IMPLEMENTED.
        let burned_v2_bits = Lmp3Capabilities::QUANTIZED_QUAT
            | Lmp3Capabilities::OWNERSHIP_EPOCH
            | Lmp3Capabilities::VOICE_DSP_META
            | Lmp3Capabilities::ZSTD_FRAMES;
        assert!(!Lmp3Capabilities::IMPLEMENTED.intersects(burned_v2_bits));

        // A 2.0.0 peer advertising 0x1FF negotiates only the 5 legacy 2.0.0 implemented bits
        // and never accidentally enables V3_SCOPED_STATE_BAGS or any future V3 bit.
        let v2_0_peer = Lmp3Capabilities::from_raw(0x1FF);
        let neg_v2 = negotiate_capabilities(v2_0_peer, Lmp3Capabilities::IMPLEMENTED);
        assert_eq!(neg_v2.active_caps.bits(), 0x1D1);
        assert!(!neg_v2.supports(Lmp3Capabilities::V3_SCOPED_STATE_BAGS));

        // A V3.0 peer advertising IMPLEMENTED negotiates the shipped V3 bits cleanly
        // without burning future unimplemented V3 bits (1<<13..=1<<16).
        let neg_v3 = negotiate_capabilities(
            Lmp3Capabilities::IMPLEMENTED,
            Lmp3Capabilities::IMPLEMENTED,
        );
        assert!(neg_v3.supports(Lmp3Capabilities::V3_SCOPED_STATE_BAGS));
        assert!(neg_v3.supports(Lmp3Capabilities::V3_OWNERSHIP_EPOCH));
        assert!(neg_v3.supports(Lmp3Capabilities::V3_ENTITY_SPAWN_ACK));
        assert!(neg_v3.supports(Lmp3Capabilities::V3_VEHICLE_EXTENDED));
        assert!(neg_v3.supports(Lmp3Capabilities::V3_VEHICLE_TIMESTAMP));
        assert!(neg_v3.supports(Lmp3Capabilities::V3_SHARED_NPCS));
        assert!(!neg_v3.supports(Lmp3Capabilities::V3_BINARY_ENTITIES));
        assert!(!neg_v3.supports(Lmp3Capabilities::V3_ZSTD_RELIABLE));

        // Client V3.0 capability hygiene (R2-P1-1): CLIENT_IMPLEMENTED advertises ONLY
        // client-wired V3 bits (`V3_SCOPED_STATE_BAGS | V3_OWNERSHIP_EPOCH |
        // V3_ENTITY_SPAWN_ACK | V3_VEHICLE_EXTENDED | V3_VEHICLE_TIMESTAMP`).
        assert!(!Lmp3Capabilities::CLIENT_IMPLEMENTED.intersects(burned_v2_bits));
        let neg_client_server = negotiate_capabilities(
            Lmp3Capabilities::CLIENT_IMPLEMENTED,
            Lmp3Capabilities::IMPLEMENTED,
        );
        assert!(neg_client_server.supports(Lmp3Capabilities::V3_SCOPED_STATE_BAGS));
        assert!(neg_client_server.supports(Lmp3Capabilities::V3_OWNERSHIP_EPOCH));
        assert!(neg_client_server.supports(Lmp3Capabilities::V3_ENTITY_SPAWN_ACK));
        assert!(neg_client_server.supports(Lmp3Capabilities::V3_VEHICLE_TIMESTAMP));
        assert!(neg_client_server.supports(Lmp3Capabilities::V3_VEHICLE_EXTENDED));
        assert!(!neg_client_server.supports(Lmp3Capabilities::V3_SHARED_NPCS));
        assert!(!neg_client_server.supports(Lmp3Capabilities::V3_BINARY_ENTITIES));
        assert!(!neg_client_server.supports(Lmp3Capabilities::V3_ZSTD_RELIABLE));
    }

    #[test]
    fn t021_fix2_shared_npcs_is_off_by_default_in_client_capabilities() {
        assert!(
            !Lmp3Capabilities::CLIENT_IMPLEMENTED.contains(Lmp3Capabilities::V3_SHARED_NPCS),
            "V3_SHARED_NPCS must remain OFF by default in CLIENT_IMPLEMENTED until live 2-client verification passes"
        );
        let default_neg = negotiate_capabilities(
            Lmp3Capabilities::CLIENT_IMPLEMENTED,
            Lmp3Capabilities::IMPLEMENTED,
        );
        assert!(!default_neg.supports(Lmp3Capabilities::V3_SHARED_NPCS));

        // Explicit opt-in still negotiates cleanly with a supporting server.
        let opt_in = Lmp3Capabilities::CLIENT_IMPLEMENTED | Lmp3Capabilities::V3_SHARED_NPCS;
        let opt_in_neg = negotiate_capabilities(opt_in, Lmp3Capabilities::IMPLEMENTED);
        assert!(opt_in_neg.supports(Lmp3Capabilities::V3_SHARED_NPCS));
    }

    #[test]
    fn server_restarting_and_signed_reconnect_priority_token_roundtrip_and_tamper_guards() {
        let server_id = crate::identity::PlayerIdentity::generate().expect("server identity");
        let other_id = crate::identity::PlayerIdentity::generate().expect("other identity");
        let player_cta = "cta:0123456789abcdef0123456789abcdef";
        let token = ReconnectPriorityToken::sign(
            &server_id,
            player_cta,
            1_700_000_000,
            300,
            [0x42; 16],
        );

        let notice = ServerRestarting {
            reconnect_after_s: 15,
            reason: "Scheduled hotfix restart".to_owned(),
            priority_token: token.clone(),
        };
        let encoded = notice.encode();
        assert!(encoded.len() <= crate::MAX_EVENT_PAYLOAD_LEN);
        let decoded = ServerRestarting::decode(&encoded).expect("decode ServerRestarting");
        assert_eq!(decoded, notice);

        let pub_bytes = server_id.verifying_key_bytes();
        // Valid within [issued, expires] window for matching identity.
        assert!(decoded.priority_token.verify(&pub_bytes, player_cta, 1_700_000_120));
        // Wrong identity rejected.
        assert!(!decoded.priority_token.verify(&pub_bytes, "cta:other", 1_700_000_120));
        // Expired or pre-issued rejected.
        assert!(!decoded.priority_token.verify(&pub_bytes, player_cta, 1_700_000_301));
        assert!(!decoded.priority_token.verify(&pub_bytes, player_cta, 1_699_999_999));
        // Wrong server public key rejected.
        assert!(!decoded.priority_token.verify(&other_id.verifying_key_bytes(), player_cta, 1_700_000_120));
        // Single-bit signature tamper rejected.
        let mut tampered = decoded.priority_token.clone();
        tampered.signature[0] ^= 0x01;
        assert!(!tampered.verify(&pub_bytes, player_cta, 1_700_000_120));
    }

    #[test]
    fn p2_1_multibyte_utf8_truncation_preserves_valid_utf8() {
        // 4-byte emoji straddling byte limit 96 and 64.
        let long_id = format!("{}🚀", "a".repeat(94)); // 98 bytes, emoji at 94..98
        let tok = ReconnectPriorityToken {
            identity_id: long_id,
            issued_unix_secs: 10,
            expires_unix_secs: 20,
            nonce: [7; 16],
            signature: [9; 64],
        };
        let encoded_tok = tok.encode();
        let decoded_tok = ReconnectPriorityToken::decode(&encoded_tok)
            .expect("multibyte truncated token must decode as valid UTF-8");
        assert_eq!(decoded_tok.identity_id, "a".repeat(94));

        let long_reason = format!("{}🎯", "b".repeat(62)); // 66 bytes, emoji at 62..66
        let ev = OwnershipEpochWire {
            net_id: crate::types::NetEntityId(1),
            old_owner: crate::types::PlayerId(1),
            new_owner: crate::types::PlayerId(2),
            owner_epoch: 3,
            reason: long_reason,
        };
        let encoded_ev = ev.encode();
        let decoded_ev = OwnershipEpochWire::decode(&encoded_ev)
            .expect("multibyte truncated ownership epoch reason must decode");
        assert_eq!(decoded_ev.reason, "b".repeat(62));
    }

    #[test]
    fn p0_2_client_auth_reconnect_token_trailer_roundtrip_and_2_0_compat() {
        let server_id = crate::identity::PlayerIdentity::generate().expect("server identity");
        let token = ReconnectPriorityToken::sign(
            &server_id,
            "cta:abcdef0123456789",
            1_700_000_000,
            300,
            [0xAB; 16],
        );
        // Without token: exact 182-byte 2.0 frame.
        let wire_plain = crate::crypto::encode_client_auth_with_reconnect_token(
            [1; 8], 42, [2; 32], [3; 32], [4; 32], [5; 64], None,
        );
        assert_eq!(wire_plain.len(), 182);
        assert!(matches!(
            crate::crypto::parse_lmp2_frame(&wire_plain),
            Ok(crate::crypto::Lmp2Frame::ClientAuth { .. })
        ));
        assert_eq!(
            crate::crypto::parse_client_auth_reconnect_token(&wire_plain).unwrap(),
            None
        );

        // With token: parses cleanly via both parse_lmp2_frame and parse_client_auth_reconnect_token.
        let wire_tok = crate::crypto::encode_client_auth_with_reconnect_token(
            [1; 8],
            42,
            [2; 32],
            [3; 32],
            [4; 32],
            [5; 64],
            Some(&token),
        );
        assert!(wire_tok.len() > 182);
        assert!(matches!(
            crate::crypto::parse_lmp2_frame(&wire_tok),
            Ok(crate::crypto::Lmp2Frame::ClientAuth { .. })
        ));
        assert_eq!(
            crate::crypto::parse_client_auth_reconnect_token(&wire_tok).unwrap(),
            Some(token)
        );

        // Corrupted trailer is rejected by parse_lmp2_frame.
        let mut bad = wire_tok.clone();
        bad[182] ^= 0xFF;
        assert!(crate::crypto::parse_lmp2_frame(&bad).is_err());
    }
}
