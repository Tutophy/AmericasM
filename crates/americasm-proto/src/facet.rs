//! Sync registry (`V4_FACETS`): one table row per synced piece of engine state and one change
//! message, [`FacetDelta`], carried by `ReliableMsg::Facets` (and `UnreliableMsg::Facets` for
//! later high-rate facets). A new synced thing is a row here plus a read and a write function in
//! the client; the server's authority, validation, store, relay and late replay are shared.
//!
//! Not for continuous motion (snapshots) and not a replacement for state bags (script values).
//! Large state is split by the facet into independent sub-keys, never reassembled from chunks.

use crate::types::{NetEntityId, PlayerId};

/// Stable facet id. Never reused.
pub type FacetId = u16;

/// Largest payload of one delta, so one delta plus headers always fits a packet.
pub const FACET_MAX_PAYLOAD: usize = 960;
/// Most deltas in one `Facets` message.
pub const MAX_FACETS_PER_MSG: usize = 32;
/// Senders split batches so one message stays under this many encoded bytes.
pub const FACET_BATCH_BYTES: usize = 1000;
/// Server convar listing facet names to drop (comma or space separated): the kill switch.
pub const DISABLED_FACETS_CONVAR: &str = "sync_disabled_facets";

/// What a delta is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FacetTarget {
    Player(PlayerId),
    Entity(NetEntityId),
    /// A stable hash of a world object (for example model hash and quantised position).
    /// `World(0)` with an empty payload from the server means: forget every world value of
    /// that facet (routing bucket or session change).
    World(u64),
}

/// One change: `payload` is the new value of `(target, facet, sub)`; empty means back to default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FacetDelta {
    pub target: FacetTarget,
    pub facet: FacetId,
    pub sub: u16,
    /// The sender's view of the target's lease epoch (0 for Player and World targets).
    pub epoch: u32,
    /// Client to server: the sender's own counter per key. Server to client: the server's.
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl FacetDelta {
    /// Encoded size in a `Facets` message.
    pub fn wire_len(&self) -> usize {
        let target = match self.target {
            FacetTarget::Player(_) => 2,
            FacetTarget::Entity(_) => 4,
            FacetTarget::World(_) => 8,
        };
        1 + target + 2 + 2 + 4 + 4 + 2 + self.payload.len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    Player,
    Entity,
    World,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FacetKind {
    /// Last value kept by the server and replayed to late viewers.
    State,
    /// Relayed once, never stored.
    Event,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Merge {
    Replace,
    /// One-way bits (for example "broken"): a client can set bits, never clear them.
    BitOr,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Authority {
    /// The target is the sender.
    SelfPlayer,
    /// The entity's owner or its seated driver, in the same routing bucket.
    LeaseOwner,
    /// Anyone within `radius_m` of the target.
    Nearby { radius_m: f32 },
    /// Clients are refused.
    ServerOnly,
}

pub struct FacetSpec {
    pub id: FacetId,
    /// For logs and the kill switch.
    pub name: &'static str,
    pub target: TargetKind,
    pub kind: FacetKind,
    pub merge: Merge,
    pub authority: Authority,
    pub max_bytes: u16,
    pub max_subs: u16,
    /// Per `(sender, target, sub)`.
    pub min_interval_ms: u16,
    /// Per sender: bytes per second, with twice that as burst.
    pub budget_bps: u32,
    /// The client rewrites its engine state when the engine changes it under us.
    pub reassert: bool,
    /// Pure decode and range check of one payload; the empty payload is checked by the caller.
    pub validate: fn(sub: u16, payload: &[u8]) -> bool,
}

/// Dents (`vehicle_deform`): sub = block of 64 cage points.
pub const FACET_VEH_DEFORM: FacetId = 1;
/// Broken map props (fences, lamp posts): target `World(prop_key)`, sub 0, payload
/// [`encode_prop`]. Kept per routing bucket while anyone is in it; a remote break is only
/// undone by that reset, never by a client.
pub const FACET_WORLD_PROP: FacetId = 2;

/// A script animation on the sender's own character (`TaskPlayAnim`): target `Player(self)`,
/// sub 0, payload [`PedAnim::encode`]; empty means it stopped. The sender clears it when the
/// animation ends, so a late viewer never starts one that is already over.
pub const FACET_PED_ANIM: FacetId = 3;

/// Longest animation dictionary or clip name in a `ped.anim` value.
pub const ANIM_NAME_MAX: usize = 63;

/// Payload size of a `world.prop` value: model hash and position.
pub const PROP_PAYLOAD: usize = 16;
/// Largest coordinate a prop position may have, in metres.
pub const PROP_MAX_COORD: f32 = 20_000.0;
/// How far from the reporting player a broken prop may be, in metres.
pub const PROP_REPORT_RADIUS_M: f32 = 250.0;

/// The registry. Ids are stable; append only.
pub static FACETS: &[FacetSpec] = &[
    FacetSpec {
        id: FACET_VEH_DEFORM,
        name: "veh.deform",
        target: TargetKind::Entity,
        kind: FacetKind::State,
        merge: Merge::Replace,
        authority: Authority::LeaseOwner,
        max_bytes: crate::vehicle_deform::MAX_BLOCK_BYTES as u16,
        max_subs: crate::vehicle_deform::MAX_DEFORM_BLOCKS as u16,
        min_interval_ms: 400,
        budget_bps: 4096,
        reassert: true,
        validate: crate::vehicle_deform::validate_block,
    },
    FacetSpec {
        id: FACET_WORLD_PROP,
        name: "world.prop",
        target: TargetKind::World,
        kind: FacetKind::State,
        merge: Merge::Replace,
        authority: Authority::Nearby {
            radius_m: PROP_REPORT_RADIUS_M,
        },
        max_bytes: PROP_PAYLOAD as u16,
        max_subs: 1,
        min_interval_ms: 0,
        budget_bps: 1024,
        reassert: false,
        validate: validate_prop,
    },
    FacetSpec {
        id: FACET_PED_ANIM,
        name: "ped.anim",
        target: TargetKind::Player,
        kind: FacetKind::State,
        merge: Merge::Replace,
        authority: Authority::SelfPlayer,
        max_bytes: (14 + 2 * ANIM_NAME_MAX) as u16,
        max_subs: 1,
        min_interval_ms: 0,
        budget_bps: 1024,
        reassert: false,
        validate: validate_ped_anim,
    },
];

/// `ped.anim` value: what `TaskPlayAnim` was called with.
#[derive(Clone, Debug, PartialEq)]
pub struct PedAnim {
    pub dict: String,
    pub clip: String,
    /// The engine's animation flag bits (loop, upper body, ...), passed through as given.
    pub flags: u32,
    /// -1 plays until stopped.
    pub duration_ms: i32,
    pub blend_in: f32,
}

impl PedAnim {
    /// `flags u32 | duration_ms i32 | blend_in f32 | dict_len u8 dict | clip_len u8 clip`, LE.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(14 + self.dict.len() + self.clip.len());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.duration_ms.to_le_bytes());
        out.extend_from_slice(&self.blend_in.to_le_bytes());
        for name in [&self.dict, &self.clip] {
            out.push(name.len().min(255) as u8);
            out.extend_from_slice(name.as_bytes());
        }
        out
    }

    /// The value in `payload`, if it is well formed (names 1..=63 printable ASCII).
    pub fn decode(payload: &[u8]) -> Option<Self> {
        let word = |i: usize| -> Option<[u8; 4]> { payload.get(i..i + 4)?.try_into().ok() };
        let flags = u32::from_le_bytes(word(0)?);
        let duration_ms = i32::from_le_bytes(word(4)?);
        let blend_in = f32::from_le_bytes(word(8)?);
        let mut at = 12;
        let mut name = || -> Option<String> {
            let len = usize::from(*payload.get(at)?);
            let bytes = payload.get(at + 1..at + 1 + len)?;
            at += 1 + len;
            ((1..=ANIM_NAME_MAX).contains(&len) && bytes.iter().all(|b| b.is_ascii_graphic()))
                .then(|| String::from_utf8_lossy(bytes).into_owned())
        };
        let dict = name()?;
        let clip = name()?;
        (at == payload.len() && blend_in.is_finite() && duration_ms >= -1).then_some(Self {
            dict,
            clip,
            flags,
            duration_ms,
            blend_in,
        })
    }
}

fn validate_ped_anim(sub: u16, payload: &[u8]) -> bool {
    sub == 0 && PedAnim::decode(payload).is_some()
}

/// `world.prop` payload: model hash, then x, y, z (all little endian).
pub fn encode_prop(model: u32, pos: [f32; 3]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROP_PAYLOAD);
    out.extend_from_slice(&model.to_le_bytes());
    for v in pos {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Model hash and position of a `world.prop` payload, if it is well formed.
pub fn decode_prop(payload: &[u8]) -> Option<(u32, [f32; 3])> {
    if payload.len() != PROP_PAYLOAD {
        return None;
    }
    let word = |i: usize| u32::from_le_bytes(payload[i * 4..i * 4 + 4].try_into().unwrap());
    let pos = [1, 2, 3].map(|i| f32::from_bits(word(i)));
    (word(0) != 0 && pos.iter().all(|v| v.is_finite() && v.abs() <= PROP_MAX_COORD))
        .then_some((word(0), pos))
}

fn validate_prop(sub: u16, payload: &[u8]) -> bool {
    sub == 0 && decode_prop(payload).is_some()
}

/// The `World` key of a prop: model hash and its position on a half-metre grid. Never 0.
/// Two reports of one prop near a grid line can get two keys; clients merge them by distance.
pub fn prop_key(model: u32, pos: [f32; 3]) -> u64 {
    let mut h: u32 = 0x811c_9dc5;
    for v in pos {
        for b in ((v * 2.0).round() as i32).to_le_bytes() {
            h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
        }
    }
    (u64::from(model) << 32 | u64::from(h)).max(1)
}

/// The row for `id`.
pub fn spec(id: FacetId) -> Option<&'static FacetSpec> {
    FACETS.iter().find(|s| s.id == id)
}

impl FacetSpec {
    /// Whether `d` fits this row's target kind, size, sub range and value checks.
    pub fn accepts(&self, d: &FacetDelta) -> bool {
        let kind_ok = matches!(
            (self.target, d.target),
            (TargetKind::Player, FacetTarget::Player(_))
                | (TargetKind::Entity, FacetTarget::Entity(_))
                | (TargetKind::World, FacetTarget::World(_))
        );
        kind_ok
            && d.payload.len() <= usize::from(self.max_bytes)
            && d.sub < self.max_subs
            && (d.payload.is_empty() || (self.validate)(d.sub, &d.payload))
    }
}

/// Splits `deltas` into messages of at most [`MAX_FACETS_PER_MSG`] deltas and
/// [`FACET_BATCH_BYTES`] encoded bytes each.
pub fn batches(deltas: Vec<FacetDelta>) -> Vec<Vec<FacetDelta>> {
    let mut out: Vec<Vec<FacetDelta>> = Vec::new();
    let mut bytes = 0;
    for d in deltas {
        let len = d.wire_len();
        match out.last_mut() {
            Some(last) if last.len() < MAX_FACETS_PER_MSG && bytes + len <= FACET_BATCH_BYTES => {
                bytes += len;
                last.push(d);
            }
            _ => {
                bytes = len;
                out.push(vec![d]);
            }
        }
    }
    out
}

/// Whether the facet `name` is listed in the kill-switch value `disabled`.
pub fn is_disabled(disabled: &str, name: &str) -> bool {
    disabled
        .split(|c: char| c == ',' || c.is_whitespace())
        .any(|n| n == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facet_table_ids_are_unique_and_rows_fit_a_packet() {
        for (i, a) in FACETS.iter().enumerate() {
            assert!(usize::from(a.max_bytes) <= FACET_MAX_PAYLOAD, "{}", a.name);
            assert!(FACETS[i + 1..].iter().all(|b| b.id != a.id && b.name != a.name));
            assert!(std::ptr::eq(spec(a.id).unwrap(), a));
        }
        assert!(spec(0).is_none());
    }

    #[test]
    fn batches_stay_under_the_size_and_count_caps() {
        let d = |n: usize| FacetDelta {
            target: FacetTarget::Entity(NetEntityId(5)),
            facet: FACET_VEH_DEFORM,
            sub: 0,
            epoch: 1,
            seq: 1,
            payload: vec![0; n],
        };
        let out = batches(vec![d(386), d(386), d(386), d(0), d(0)]);
        assert_eq!(out.iter().map(Vec::len).collect::<Vec<_>>(), vec![2, 3]);
        assert!(out.iter().all(|b| b.iter().map(FacetDelta::wire_len).sum::<usize>()
            <= FACET_BATCH_BYTES));
        assert_eq!(batches((0..40).map(|_| d(0)).collect()).len(), 2);
        assert!(batches(Vec::new()).is_empty());
    }

    #[test]
    fn spec_rejects_wrong_target_kind_oversize_and_bad_subs() {
        let s = spec(FACET_VEH_DEFORM).unwrap();
        let mut d = FacetDelta {
            target: FacetTarget::Entity(NetEntityId(5)),
            facet: FACET_VEH_DEFORM,
            sub: 0,
            epoch: 0,
            seq: 1,
            payload: Vec::new(),
        };
        assert!(s.accepts(&d), "empty payload is a reset");
        d.target = FacetTarget::Player(PlayerId(3));
        assert!(!s.accepts(&d));
        d.target = FacetTarget::World(7);
        assert!(!s.accepts(&d));
        d.target = FacetTarget::Entity(NetEntityId(5));
        d.sub = s.max_subs;
        assert!(!s.accepts(&d));
        d.sub = 0;
        d.payload = vec![0; usize::from(s.max_bytes) + 1];
        assert!(!s.accepts(&d));
        d.payload = vec![1, 2, 3];
        assert!(!s.accepts(&d), "value check runs");
    }

    #[test]
    fn prop_payload_roundtrips_and_rejects_bad_values() {
        let s = spec(FACET_WORLD_PROP).unwrap();
        let pos = [-512.25, 1033.5, 41.0];
        let payload = encode_prop(0xdead_beef, pos);
        assert_eq!(decode_prop(&payload), Some((0xdead_beef, pos)));
        let key = prop_key(0xdead_beef, pos);
        assert_eq!(key, prop_key(0xdead_beef, [-512.3, 1033.45, 41.1]));
        assert_ne!(key, prop_key(0xdead_beef, [-510.0, 1033.5, 41.0]));
        let mut d = FacetDelta {
            target: FacetTarget::World(key),
            facet: FACET_WORLD_PROP,
            sub: 0,
            epoch: 0,
            seq: 1,
            payload,
        };
        assert!(s.accepts(&d));
        d.sub = 1;
        assert!(!s.accepts(&d));
        d.sub = 0;
        d.payload = encode_prop(0, pos);
        assert!(!s.accepts(&d), "model 0");
        d.payload = encode_prop(7, [f32::NAN, 0.0, 0.0]);
        assert!(!s.accepts(&d));
        d.payload = encode_prop(7, [0.0, 30_000.0, 0.0]);
        assert!(!s.accepts(&d));
        d.payload.truncate(12);
        assert!(!s.accepts(&d));
    }

    #[test]
    fn ped_anim_roundtrips_and_rejects_bad_names() {
        let s = spec(FACET_PED_ANIM).unwrap();
        let anim = PedAnim {
            dict: "amb@world_human_smoking@male@idle_a".into(),
            clip: "idle_c".into(),
            flags: 49,
            duration_ms: -1,
            blend_in: 8.0,
        };
        let mut d = FacetDelta {
            target: FacetTarget::Player(PlayerId(4)),
            facet: FACET_PED_ANIM,
            sub: 0,
            epoch: 0,
            seq: 1,
            payload: anim.encode(),
        };
        assert_eq!(PedAnim::decode(&d.payload), Some(anim.clone()));
        assert!(s.accepts(&d));
        let longest = PedAnim {
            dict: "d".repeat(ANIM_NAME_MAX),
            clip: "c".repeat(ANIM_NAME_MAX),
            ..anim.clone()
        };
        d.payload = longest.encode();
        assert!(s.accepts(&d), "the longest names fit the row");
        for bad in [
            PedAnim { dict: String::new(), ..anim.clone() },
            PedAnim { clip: "a b".into(), ..anim.clone() },
            PedAnim { dict: "d".repeat(ANIM_NAME_MAX + 1), ..anim.clone() },
            PedAnim { duration_ms: -2, ..anim.clone() },
            PedAnim { blend_in: f32::NAN, ..anim.clone() },
        ] {
            assert!(PedAnim::decode(&bad.encode()).is_none(), "{bad:?}");
        }
        let mut trailing = anim.encode();
        trailing.push(0);
        assert!(PedAnim::decode(&trailing).is_none());
        d.payload = Vec::new();
        assert!(s.accepts(&d), "empty is the stop");
        d.target = FacetTarget::Entity(crate::types::NetEntityId(1));
        assert!(!s.accepts(&d));
    }

    #[test]
    fn kill_switch_matches_whole_names() {
        assert!(is_disabled("veh.deform", "veh.deform"));
        assert!(is_disabled("world.prop, veh.deform", "veh.deform"));
        assert!(!is_disabled("veh.deformx", "veh.deform"));
        assert!(!is_disabled("", "veh.deform"));
    }
}
