//! Engine side of dent sync (the `veh.deform` facet, `V4_FACETS`): reads the dent cage of the car this game
//! drives and writes the server's offsets into copies of other players' cars.
//!
//! Layout from the 4.0 static RE (no live check yet): `root = deform_entity_root(car)`,
//! `frag = *(root + 0x170)` (points back to `root` at `+0x100`), `cage = *(frag + 0x118)`, null
//! until the car's first dent. The cage holds `count` float4 points in the car's frame at `+0x140`;
//! the model's rest shape is a packed float3 array at `*(cage + 0x78) + 0x40`. The body is drawn
//! from `point - rest`, and `deform_set_points` bumps the version at `+0xFC` so it is redrawn.
//! Every pointer is checked before use; nothing runs unless the three calls resolved.

use super::local_state::is_plausible_user_ptr;
use super::{read_u32_safe, read_usize_safe};
use crate::discovery::{ResolvedCombatVehicleSync, is_readable_range};
use americasm_proto::facet::{FACET_VEH_DEFORM, FacetDelta, FacetTarget};
use americasm_proto::types::NetEntityId;
use americasm_proto::vehicle_deform::{
    MAX_DEFORM_POINTS, VehicleDeformState, offset_to_mm, offsets_of, plan_blocks,
};

/// The driven car's cage is read at most this often.
pub(super) const SEND_EVERY_MS: u64 = 500;
/// Blocks of 64 points per read (about 1.5 KB): even a fully crushed car is out in about 3 s.
pub(super) const BLOCKS_PER_SEND: usize = 4;
/// Copies are checked this often for the engine changing their dents under us.
pub(super) const RECHECK_MS: u64 = 1000;

/// What the local driver last sent for one car.
#[derive(Debug, Default)]
pub(super) struct DeformSent {
    pub key: Option<CageKey>,
    /// Offsets the server has, one entry per cage point (empty: unknown).
    pub sent: Vec<[i16; 3]>,
    /// More changed points wait for the next read.
    pub pending: bool,
    pub next_ms: u64,
}

impl DeformSent {
    /// Starts from what the server already holds for the car.
    pub fn seeded(known: &VehicleDeformState) -> Self {
        Self {
            sent: offsets_of(known),
            ..Self::default()
        }
    }
}

/// What was written into one copy: which game car, which server change, the cage key after it.
#[derive(Debug, Default)]
pub(super) struct DeformCopy {
    pub veh_ptr: usize,
    pub rev: u32,
    pub key: Option<CageKey>,
    pub next_ms: u64,
}

/// Facet changes that bring the server from `sent` to `now` (empty `now`: the car was repaired),
/// at most [`BLOCKS_PER_SEND`] blocks; `true` when more wait. `sent` is updated for what goes out.
pub(super) fn plan_send(
    net_id: NetEntityId,
    sent: &mut Vec<[i16; 3]>,
    now: &[[i16; 3]],
) -> (Vec<FacetDelta>, bool) {
    let (blocks, more) = plan_blocks(sent, now, BLOCKS_PER_SEND);
    let deltas = blocks
        .into_iter()
        .map(|(sub, payload)| FacetDelta {
            target: FacetTarget::Entity(net_id),
            facet: FACET_VEH_DEFORM,
            sub,
            epoch: 0,
            seq: 0,
            payload,
        })
        .collect();
    (deltas, more)
}

const ROOT_FRAG_OFF: usize = 0x170;
const FRAG_ROOT_OFF: usize = 0x100;
const FRAG_CAGE_OFF: usize = 0x118;
const CAGE_DESC_OFF: usize = 0x78;
const CAGE_GROUP_OFF: usize = 0x98;
const CAGE_VERSION_OFF: usize = 0xFC;
const CAGE_COUNT_OFF: usize = 0x13C;
const CAGE_POINTS_OFF: usize = 0x140;
const DESC_REST_OFF: usize = 0x40;
const NO_GROUP: u32 = 0xFFFF;

/// Which cage a car has and its version: `(0, 0)` when it has none (never dented or repaired).
pub(super) type CageKey = (usize, u32);

struct Cage {
    at: usize,
    count: usize,
    points: usize,
    rest: usize,
}

/// The car's frag instance, or `None` when anything on the way does not check out.
unsafe fn frag_of(base: usize, cv: &ResolvedCombatVehicleSync, veh_ptr: usize) -> Option<usize> {
    let rva = cv.deform_entity_root?;
    if !is_plausible_user_ptr(veh_ptr) {
        return None;
    }
    type RootFn = unsafe extern "C" fn(*mut u8) -> *mut u8;
    // SAFETY: resolved engine call; it checks the entity type itself and returns null otherwise.
    let f: RootFn = unsafe { std::mem::transmute(base + rva) };
    let root = unsafe { f(veh_ptr as *mut u8) } as usize;
    if !is_plausible_user_ptr(root) {
        return None;
    }
    let frag = read_usize_safe(root + ROOT_FRAG_OFF).filter(|&p| is_plausible_user_ptr(p))?;
    (read_usize_safe(frag + FRAG_ROOT_OFF) == Some(root)).then_some(frag)
}

/// `Some(None)` when the car has no active cage, `None` when the memory does not check out.
fn cage_of(frag: usize) -> Option<Option<Cage>> {
    let at = read_usize_safe(frag + FRAG_CAGE_OFF)?;
    if at == 0 {
        return Some(None);
    }
    if !is_plausible_user_ptr(at) {
        return None;
    }
    if read_u32_safe(at + CAGE_GROUP_OFF)? & 0xFFFF == NO_GROUP {
        return Some(None);
    }
    let count = read_u32_safe(at + CAGE_COUNT_OFF)? as usize;
    if count == 0 || count > usize::from(MAX_DEFORM_POINTS) {
        return None;
    }
    let points = read_usize_safe(at + CAGE_POINTS_OFF)
        .filter(|&p| is_plausible_user_ptr(p) && is_readable_range(p, count * 16))?;
    let desc = read_usize_safe(at + CAGE_DESC_OFF).filter(|&p| is_plausible_user_ptr(p))?;
    let rest = read_usize_safe(desc + DESC_REST_OFF)
        .filter(|&p| is_plausible_user_ptr(p) && is_readable_range(p, count * 12))?;
    Some(Some(Cage {
        at,
        count,
        points,
        rest,
    }))
}

fn key_of(cage: Option<&Cage>) -> Option<CageKey> {
    match cage {
        None => Some((0, 0)),
        Some(c) => Some((c.at, read_u32_safe(c.at + CAGE_VERSION_OFF)?)),
    }
}

fn read_f32(addr: usize) -> f32 {
    // SAFETY: callers checked the whole array readable in `cage_of`.
    unsafe { (addr as *const f32).read_unaligned() }
}

/// The car's cage and version; changes whenever the engine dents or repairs it.
///
/// # Safety
/// Main script thread only, with a live `veh_ptr`.
pub(super) unsafe fn cage_key(
    base: usize,
    cv: &ResolvedCombatVehicleSync,
    veh_ptr: usize,
) -> Option<CageKey> {
    let frag = unsafe { frag_of(base, cv, veh_ptr) }?;
    key_of(cage_of(frag)?.as_ref())
}

/// How far each cage point moved from the rest shape, in millimetres. `None` without a cage.
///
/// # Safety
/// Main script thread only, with a live `veh_ptr`.
pub(super) unsafe fn read_offsets(
    base: usize,
    cv: &ResolvedCombatVehicleSync,
    veh_ptr: usize,
) -> Option<Vec<[i16; 3]>> {
    let frag = unsafe { frag_of(base, cv, veh_ptr) }?;
    let c = cage_of(frag)??;
    Some(
        (0..c.count)
            .map(|i| {
                let now = c.points + i * 16;
                let rest = c.rest + i * 12;
                [0, 1, 2].map(|k| offset_to_mm(read_f32(now + 4 * k) - read_f32(rest + 4 * k)))
            })
            .collect(),
    )
}

/// Gives the copy `want`'s shape: rest shape plus the offsets. Creates the cage when the copy has
/// none and there is a dent to show. Returns the cage key after the write, or `None` when it could
/// not be written (calls not resolved, model without a cage, or another cage size).
///
/// # Safety
/// Main script thread only, with a live `veh_ptr`.
pub(super) unsafe fn write_offsets(
    base: usize,
    cv: &ResolvedCombatVehicleSync,
    veh_ptr: usize,
    want: &VehicleDeformState,
) -> Option<CageKey> {
    let set_rva = cv.deform_set_points?;
    let frag = unsafe { frag_of(base, cv, veh_ptr) }?;
    let mut cage = cage_of(frag)?;
    if cage.is_none() {
        if want.offsets.is_empty() {
            return Some((0, 0));
        }
        type EnsureFn = unsafe extern "C" fn(*mut u8, *mut u8, u32) -> u8;
        // SAFETY: resolved engine call; takes its own lock and does nothing for models
        // without a cage.
        let ensure: EnsureFn = unsafe { std::mem::transmute(base + cv.deform_ensure?) };
        unsafe { ensure(frag as *mut u8, std::ptr::null_mut(), 1) };
        cage = cage_of(frag)?;
    }
    let c = cage?;
    if !want.offsets.is_empty() && c.count != usize::from(want.point_count) {
        return None;
    }
    let buf: Vec<[f32; 4]> = (0..c.count)
        .map(|i| {
            let off = want.offsets.get(&(i as u16)).copied().unwrap_or([0; 3]);
            let rest = c.rest + i * 12;
            let [x, y, z] = [0, 1, 2].map(|k| read_f32(rest + 4 * k) + f32::from(off[k]) / 1000.0);
            [x, y, z, read_f32(c.points + i * 16 + 12)]
        })
        .collect();
    type SetFn = unsafe extern "C" fn(*mut u8, *const [f32; 4], u32, i32);
    // SAFETY: resolved engine call; copies `count` points (clamped to the cage) and bumps the
    // version. Main thread only, like the engine's own callers.
    let set: SetFn = unsafe { std::mem::transmute(base + set_rva) };
    unsafe { set(c.at as *mut u8, buf.as_ptr(), 0, c.count as i32) };
    key_of(Some(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dents_go_out_in_bounded_steps_and_a_repair_clears_once() {
        use americasm_proto::vehicle_deform::assemble;
        let id = NetEntityId(9);
        let now = vec![[4i16, -2, 1]; 300];
        // 300 points = 5 blocks: 4 go out, one waits.
        let mut sent = Vec::new();
        let (first, more) = plan_send(id, &mut sent, &now);
        assert_eq!((first.len(), more), (BLOCKS_PER_SEND, true));
        assert!(first.iter().all(|d| d.facet == FACET_VEH_DEFORM && !d.payload.is_empty()));
        let (rest, more) = plan_send(id, &mut sent, &now);
        assert_eq!((rest.len(), rest[0].sub, more), (1, 4, false));
        assert!(plan_send(id, &mut sent, &now).0.is_empty());

        // What the server stores reads back as the car.
        let server = assemble(
            first
                .iter()
                .chain(&rest)
                .map(|d| (d.sub, d.payload.as_slice())),
        );
        assert_eq!(DeformSent::seeded(&server).sent, now);

        // A repair: every block goes back to empty once, in bounded steps, then nothing.
        let (clear, more) = plan_send(id, &mut sent, &[]);
        assert_eq!((clear.len(), more), (BLOCKS_PER_SEND, true));
        assert!(clear.iter().all(|d| d.payload.is_empty()));
        assert_eq!(plan_send(id, &mut sent, &[]).0.len(), 1);
        assert!(plan_send(id, &mut sent, &[]).0.is_empty());
    }

    #[test]
    fn dent_cage_calls_refuse_bad_pointers_and_unresolved_builds() {
        let cv = ResolvedCombatVehicleSync::default();
        let want = VehicleDeformState::default();
        unsafe {
            assert_eq!(cage_key(0x1000, &cv, 0x10_0000), None);
            assert_eq!(read_offsets(0x1000, &cv, 0x10_0000), None);
            assert_eq!(write_offsets(0x1000, &cv, 0x10_0000, &want), None);
        }
    }
}
