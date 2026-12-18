//! Dents on other players' cars: the `veh.deform` facet ([`crate::facet::FACET_VEH_DEFORM`]).
//!
//! The engine keeps a car's dents as a cage of up to [`MAX_DEFORM_POINTS`] points in the car's own
//! frame; the body mesh follows how far each point moved from the model's rest shape. The game
//! that drives a car sends those offsets in millimetres, in blocks of [`DEFORM_BLOCK`] points: the
//! facet's sub-key is the block index, and each block stands on its own. An empty payload puts a
//! block back to rest. Offsets are absolute, so applying a block twice changes nothing.
//!
//! Block payload: `point_count u16 | offsets [i16; 3] * n` (little-endian), where `point_count`
//! is the whole cage's size and `n` the points in this block.
//!
//! Plain functions, tested without the game.

use std::collections::BTreeMap;

/// Largest cage the engine has room for (its GPU slot size).
pub const MAX_DEFORM_POINTS: u16 = 1536;
/// Points per block (sub-key).
pub const DEFORM_BLOCK: usize = 64;
/// Blocks of the largest cage.
pub const MAX_DEFORM_BLOCKS: usize = MAX_DEFORM_POINTS as usize / DEFORM_BLOCK;
/// Largest block payload: 386 bytes.
pub const MAX_BLOCK_BYTES: usize = 2 + DEFORM_BLOCK * 6;
/// Farthest a point may sit from its rest position, in millimetres.
pub const MAX_DEFORM_OFFSET_MM: i16 = 2000;

/// A car's dents as the receiver uses them: cage size and the points that moved.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VehicleDeformState {
    pub point_count: u16,
    pub offsets: BTreeMap<u16, [i16; 3]>,
}

fn block_len(point_count: u16, sub: u16) -> Option<usize> {
    let start = usize::from(sub) * DEFORM_BLOCK;
    let count = usize::from(point_count);
    (count <= usize::from(MAX_DEFORM_POINTS) && start < count)
        .then(|| (count - start).min(DEFORM_BLOCK))
}

/// Payload for block `sub` of a cage of `point_count` points; `block` holds that block's offsets.
/// Empty when every offset is zero (the block is at rest).
pub fn encode_block(point_count: u16, block: &[[i16; 3]]) -> Vec<u8> {
    if block.iter().all(|v| *v == [0; 3]) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2 + block.len() * 6);
    out.extend_from_slice(&point_count.to_le_bytes());
    for v in block {
        for c in v {
            out.extend_from_slice(&c.to_le_bytes());
        }
    }
    out
}

/// `(point_count, offsets of block sub)` from a non-empty payload, or `None` when it does not
/// check out: cage too large, `sub` outside it, wrong length, or an offset over 2 m.
pub fn decode_block(sub: u16, payload: &[u8]) -> Option<(u16, Vec<[i16; 3]>)> {
    let point_count = u16::from_le_bytes([*payload.first()?, *payload.get(1)?]);
    let n = block_len(point_count, sub)?;
    let body = payload.get(2..)?;
    if body.len() != n * 6 {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for p in body.chunks_exact(6) {
        let v = [0, 1, 2].map(|k| i16::from_le_bytes([p[2 * k], p[2 * k + 1]]));
        if v.iter().any(|c| c.unsigned_abs() > MAX_DEFORM_OFFSET_MM.unsigned_abs()) {
            return None;
        }
        out.push(v);
    }
    Some((point_count, out))
}

/// The facet's value check (see [`crate::facet::FacetSpec::validate`]).
pub fn validate_block(sub: u16, payload: &[u8]) -> bool {
    decode_block(sub, payload).is_some()
}

/// A car's dents from its stored blocks. Blocks of another cage size than the first one are
/// left out (a car's cage size does not change; this only guards against a bad mix).
pub fn assemble<'a>(blocks: impl IntoIterator<Item = (u16, &'a [u8])>) -> VehicleDeformState {
    let mut state = VehicleDeformState::default();
    for (sub, payload) in blocks {
        let Some((count, offsets)) = decode_block(sub, payload) else {
            continue;
        };
        if state.offsets.is_empty() {
            state.point_count = count;
        } else if count != state.point_count {
            continue;
        }
        let first = usize::from(sub) * DEFORM_BLOCK;
        for (i, v) in offsets.into_iter().enumerate() {
            if v != [0; 3] {
                state.offsets.insert((first + i) as u16, v);
            }
        }
    }
    state
}

/// The whole offset array of `state`, one entry per cage point.
pub fn offsets_of(state: &VehicleDeformState) -> Vec<[i16; 3]> {
    let mut v = vec![[0; 3]; usize::from(state.point_count)];
    for (&i, &off) in &state.offsets {
        if let Some(slot) = v.get_mut(usize::from(i)) {
            *slot = off;
        }
    }
    v
}

/// Blocks that bring the server from `sent` to `now` (both one entry per cage point; an empty
/// `now` means the car has no dents), at most `max_blocks`, and whether more wait. `sent` is
/// updated for what goes out.
pub fn plan_blocks(
    sent: &mut Vec<[i16; 3]>,
    now: &[[i16; 3]],
    max_blocks: usize,
) -> (Vec<(u16, Vec<u8>)>, bool) {
    let now: Vec<[i16; 3]> = if now.is_empty() {
        vec![[0; 3]; sent.len()]
    } else {
        now.iter()
            .take(usize::from(MAX_DEFORM_POINTS))
            .copied()
            .collect()
    };
    if sent.len() != now.len() {
        *sent = vec![[0; 3]; now.len()];
    }
    let point_count = now.len() as u16;
    let mut out = Vec::new();
    let mut more = false;
    for (b, (s, n)) in sent
        .chunks_mut(DEFORM_BLOCK)
        .zip(now.chunks(DEFORM_BLOCK))
        .enumerate()
    {
        if s == n {
            continue;
        }
        if out.len() == max_blocks {
            more = true;
            break;
        }
        s.copy_from_slice(n);
        out.push((b as u16, encode_block(point_count, n)));
    }
    (out, more)
}

/// Metres to whole millimetres, clamped to [`MAX_DEFORM_OFFSET_MM`]; non-finite values count as
/// no offset.
pub fn offset_to_mm(m: f32) -> i16 {
    if !m.is_finite() {
        return 0;
    }
    let max = f32::from(MAX_DEFORM_OFFSET_MM);
    (m * 1000.0).round().clamp(-max, max) as i16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deform_blocks_round_trip_and_reject_bad_input() {
        let block = vec![[1, -2, 3]; DEFORM_BLOCK];
        let p = encode_block(300, &block);
        assert_eq!(p.len(), MAX_BLOCK_BYTES);
        assert_eq!(decode_block(0, &p), Some((300, block.clone())));
        // Last block of 300 points holds 44.
        let last = vec![[0, 0, 7]; 300 - 4 * DEFORM_BLOCK];
        let p = encode_block(300, &last);
        assert_eq!(decode_block(4, &p), Some((300, last)));
        assert_eq!(decode_block(3, &p), None, "length must match the block");
        assert_eq!(decode_block(5, &encode_block(300, &[[0, 0, 1]])), None);
        assert!(encode_block(300, &[[0; 3]; 10]).is_empty());
        assert_eq!(decode_block(0, &[]), None);
        assert_eq!(decode_block(0, &[1]), None);
        let mut big = encode_block(MAX_DEFORM_POINTS + 1, &[[1, 0, 0]]);
        assert_eq!(decode_block(0, &big), None);
        big = encode_block(10, &[[2001, 0, 0]; 10]);
        assert_eq!(decode_block(0, &big), None, "over 2 m");
        assert!(validate_block(0, &encode_block(10, &[[2000, -2000, 0]; 10])));
    }

    #[test]
    fn deform_plan_sends_changed_blocks_in_bounded_steps_and_resets_on_repair() {
        let mut now = vec![[0i16; 3]; 300];
        now[3] = [5, 0, 0];
        now[70] = [0, -9, 0];
        now[299] = [0, 0, 1];
        let mut sent = Vec::new();
        let (out, more) = plan_blocks(&mut sent, &now, 2);
        assert_eq!(out.iter().map(|b| b.0).collect::<Vec<_>>(), vec![0, 1]);
        assert!(more);
        let (out, more) = plan_blocks(&mut sent, &now, 2);
        assert_eq!((out.len(), out[0].0, more), (1, 4, false));
        assert!(plan_blocks(&mut sent, &now, 2).0.is_empty());

        // The receiver ends up with the same shape.
        let mut fresh = Vec::new();
        let all = plan_blocks(&mut fresh, &now, 99).0;
        let state = assemble(all.iter().map(|(s, p)| (*s, p.as_slice())));
        assert_eq!((state.point_count, offsets_of(&state)), (300, now.clone()));

        // A point going back to rest empties its block.
        now[70] = [0; 3];
        let (out, _) = plan_blocks(&mut sent, &now, 9);
        assert_eq!(out, vec![(1, Vec::new())]);

        // A repair: every block that still has dents is reset once.
        let (out, more) = plan_blocks(&mut sent, &[], 9);
        assert_eq!(
            out,
            vec![(0, Vec::new()), (4, Vec::new())],
            "only blocks with dents"
        );
        assert!(!more);
        assert!(plan_blocks(&mut sent, &[], 9).0.is_empty());
    }

    #[test]
    fn deform_assemble_skips_bad_and_mismatched_blocks() {
        let a = encode_block(128, &[[1, 1, 1]; 64]);
        let b = encode_block(200, &[[2, 2, 2]; 64]);
        let state = assemble([(0, a.as_slice()), (1, b.as_slice()), (1, &[9u8][..])]);
        assert_eq!(state.point_count, 128);
        assert_eq!(state.offsets.len(), 64);
        assert_eq!(offset_to_mm(f32::NAN), 0);
        assert_eq!(offset_to_mm(0.0125), 13);
        assert_eq!(offset_to_mm(-9.0), -MAX_DEFORM_OFFSET_MM);
    }
}
