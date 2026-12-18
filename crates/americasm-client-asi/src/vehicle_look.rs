//! Car look sync: the variant preset and fitted parts a car was made with. Each game picks its
//! own preset for a car it creates, so without this every player saw the same car model in a
//! different body, paint and parts (issue #112).
//!
//! The player who drives a car (or owns it parked nearby) writes its look once, as the
//! `entity:look` state bag on that car. Every copy of the car is then brought to that look.
//! The first look written wins, so copies converge on one look and a copy never overwrites it.

use crate::native_invoker::NativeGuid;
use crate::world_sync::{
    MAX_VEHICLE_APPEARANCE_ITEMS, VehicleAppearanceDiff, VehicleAppearanceState,
};

/// Entity state bag key holding a car's look.
pub const LOOK_BAG_KEY: &str = "entity:look";
/// Encoding version byte at the start of the bag value.
const LOOK_FORMAT_V1: u8 = 1;
/// How often each car's look is checked, in milliseconds.
pub const LOOK_CHECK_INTERVAL_MS: u64 = 1_000;

/// Encodes a look as `[version, preset u32 LE, item u32 LE...]` (at most 261 bytes).
pub fn encode_look(look: &VehicleAppearanceState) -> Vec<u8> {
    let items = &look.fitted_items[..look.fitted_items.len().min(MAX_VEHICLE_APPEARANCE_ITEMS)];
    let mut out = Vec::with_capacity(5 + items.len() * 4);
    out.push(LOOK_FORMAT_V1);
    out.extend_from_slice(&look.preset_hash.to_le_bytes());
    for item in items {
        out.extend_from_slice(&item.to_le_bytes());
    }
    out
}

/// Decodes a look written by [`encode_look`]. `None` for any other format.
pub fn decode_look(bytes: &[u8]) -> Option<VehicleAppearanceState> {
    let (&version, rest) = bytes.split_first()?;
    if version != LOOK_FORMAT_V1 || rest.len() < 4 || rest.len() % 4 != 0 {
        return None;
    }
    let mut words = rest
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
    let preset = words.next()?;
    let items: Vec<u32> = words.take(MAX_VEHICLE_APPEARANCE_ITEMS).collect();
    Some(VehicleAppearanceState::canonical(preset, items))
}

/// Whether a read look says anything worth sharing (an unread component reads as all zero).
pub fn is_shareable(look: &VehicleAppearanceState) -> bool {
    look.preset_hash != 0 || !look.fitted_items.is_empty()
}

/// Whether the local player should write this car's look: only when nobody has yet, so the
/// look the car first had stays the one everyone sees. A car a client script tuned while the
/// local player drives it (`tuned`) is written again when its look changed.
pub fn should_publish(
    existing_bag: Option<&[u8]>,
    read: &VehicleAppearanceState,
    tuned: bool,
) -> bool {
    if !is_shareable(read) {
        return false;
    }
    match existing_bag.and_then(decode_look) {
        None => true,
        Some(shared) => tuned && shared != *read,
    }
}

/// Cars a client script changed the look of (preset or parts), by script handle.
static TUNED: std::sync::Mutex<Vec<[u64; 2]>> = std::sync::Mutex::new(Vec::new());

/// Called after a client script's native call went through: keeps the cars whose look a script
/// changed (first two slots the car's handle).
pub fn note_script_call(hash: u64, packed: &[u64]) {
    use crate::native_hashes as nh;
    if packed.len() < 2
        || !matches!(
            hash,
            nh::APPLY_VEHICLE_PRESET_BY_HASH
                | nh::ADD_VEHICLE_CUSTOM_ITEM
                | nh::REMOVE_VEHICLE_CUSTOM_ITEM
        )
    {
        return;
    }
    let guid = [packed[0], packed[1]];
    let mut tuned = TUNED.lock().unwrap_or_else(|e| e.into_inner());
    if !tuned.contains(&guid) {
        if tuned.len() >= 64 {
            tuned.remove(0);
        }
        tuned.push(guid);
    }
}

/// Whether a script tuned this car since the last ask; forgets it.
pub fn take_tuned(guid: NativeGuid) -> bool {
    let mut tuned = TUNED.lock().unwrap_or_else(|e| e.into_inner());
    let before = tuned.len();
    tuned.retain(|g| *g != guid.0);
    tuned.len() != before
}

/// Puts a look diff on a car with the game's own appearance natives. Returns the calls made.
///
/// # Safety
/// Main script thread only, with `veh` naming a live vehicle.
pub unsafe fn apply_diff(veh: NativeGuid, diff: &VehicleAppearanceDiff) -> usize {
    use crate::native_hashes as nh;
    use crate::native_invoker::invoke_sync_optional;

    let mut calls = 0usize;
    let mut call = |hash: u64, value: u32| {
        let mut args = nh::args_vehicle_hash_op(veh, value);
        if unsafe { invoke_sync_optional(hash, &mut args) }.is_some() {
            calls += 1;
        }
    };
    if let Some(preset) = diff.apply_preset {
        call(nh::APPLY_VEHICLE_PRESET_BY_HASH, preset);
    }
    for &item in &diff.items_to_remove {
        call(nh::REMOVE_VEHICLE_CUSTOM_ITEM, item);
    }
    for &item in &diff.items_to_add {
        call(nh::ADD_VEHICLE_CUSTOM_ITEM, item);
    }
    calls
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_look_survives_the_bag_round_trip_in_canonical_order() {
        let look = VehicleAppearanceState::canonical(0xDEAD_BEEF, vec![7, 3, 3, 0, 9]);
        let bytes = encode_look(&look);
        assert_eq!(bytes.len(), 1 + 4 + 3 * 4);
        assert_eq!(decode_look(&bytes), Some(look));
    }

    #[test]
    fn the_largest_look_fits_a_state_bag() {
        let items: Vec<u32> = (1..=200).collect();
        let look = VehicleAppearanceState::canonical(1, items);
        let bytes = encode_look(&look);
        assert!(bytes.len() <= americasm_proto::state_bag::MAX_BAG_BYTES_LEN);
        assert_eq!(
            decode_look(&bytes).map(|l| l.fitted_items.len()),
            Some(MAX_VEHICLE_APPEARANCE_ITEMS)
        );
    }

    #[test]
    fn foreign_or_broken_bag_values_are_not_looks() {
        assert_eq!(decode_look(&[]), None);
        assert_eq!(decode_look(&[2, 1, 0, 0, 0]), None);
        assert_eq!(decode_look(&[1, 1, 0, 0]), None);
        assert_eq!(decode_look(&[1, 1, 0, 0, 0, 5]), None);
    }

    #[test]
    fn only_the_first_real_look_is_published() {
        let real = VehicleAppearanceState::canonical(0x1234, vec![]);
        let unread = VehicleAppearanceState::canonical(0, vec![]);
        assert!(should_publish(None, &real, false));
        assert!(!should_publish(None, &unread, false));
        let written = encode_look(&real);
        let other = VehicleAppearanceState::canonical(0x9999, vec![4]);
        assert!(!should_publish(Some(&written), &other, false));
        // A broken value someone else left does not block the real look.
        assert!(should_publish(Some(&[0xFF]), &real, false));
    }

    #[test]
    fn a_car_tuned_by_a_script_shares_its_new_look() {
        use crate::native_hashes::{
            ADD_VEHICLE_CUSTOM_ITEM, REMOVE_VEHICLE_CUSTOM_ITEM, SET_VEHICLE_LIGHTS,
        };
        let first = VehicleAppearanceState::canonical(0x1234, vec![]);
        let tuned = VehicleAppearanceState::canonical(0x1234, vec![7]);
        let written = encode_look(&first);
        assert!(should_publish(Some(&written), &tuned, true));
        // Same look as shared, or nothing readable: nothing to write.
        assert!(!should_publish(Some(&written), &first, true));
        let unread = VehicleAppearanceState::canonical(0, vec![]);
        assert!(!should_publish(Some(&written), &unread, true));
        // Only look calls mark a car, and asking forgets it.
        let car = NativeGuid([0x7001, 0x7002]);
        note_script_call(SET_VEHICLE_LIGHTS, &[0x7001, 0x7002, 1]);
        assert!(!take_tuned(car));
        note_script_call(ADD_VEHICLE_CUSTOM_ITEM, &[0x7001, 0x7002, 7]);
        note_script_call(ADD_VEHICLE_CUSTOM_ITEM, &[0x7001, 0x7002, 8]);
        assert!(take_tuned(car));
        assert!(!take_tuned(car));
        note_script_call(REMOVE_VEHICLE_CUSTOM_ITEM, &[0x7001, 0x7002, 7]);
        assert!(take_tuned(car));
        assert!(!take_tuned(car));
    }

    #[test]
    fn a_copy_in_another_preset_gets_the_shared_one() {
        let shared = decode_look(&encode_look(&VehicleAppearanceState::canonical(0xAA, vec![])))
            .expect("look");
        let copy = VehicleAppearanceState::canonical(0xBB, vec![]);
        assert_eq!(copy.diff_to(&shared).apply_preset, Some(0xAA));
        assert!(shared.diff_to(&shared).is_empty());
    }
}
