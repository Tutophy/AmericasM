//! Reads the game's own radio for `GetPlayerRadioState`: whether the player sits in a vehicle,
//! whether a station plays, and which.
//!
//! The radio object and its fields on build 1.0.2.1 (`b99f876b`) come from
//! GTA-VI-Spotify-Radio (MIT, Copyright (c) 2026 c4k3ss); see THIRD_PARTY_NOTICES.md. Only plain
//! reads: no game function is called and nothing is written. The object is used only when its
//! vtable is the one at the known place, so on any other build the radio reads as unknown.

use americasm_scripting::GameRadioState;

/// Global holding the radio object.
const RADIO_GLOBAL_RVA: usize = 0xab5_cdf8;
/// The radio object's vtable.
const RADIO_VTABLE_RVA: usize = 0x61d_a110;
/// Station the player hears (0 out of a car, and for passengers).
const O_CURRENT: usize = 0xF60;
/// The player's vehicle, driver or passenger.
const O_PLAYER_VEHICLE: usize = 0xF90;
/// `1` while the radio is on.
const O_ON: usize = 0x1000;
/// Station -> its asset record; the record's name hash is at +8.
const ST_ASSET: usize = 0x360;

fn read_u64(addr: usize) -> Option<usize> {
    if !crate::discovery::is_readable_range(addr, 8) {
        return None;
    }
    // SAFETY: the range was just checked to be committed and readable.
    Some(unsafe { std::ptr::read_unaligned(addr as *const u64) } as usize)
}

fn read_u32(addr: usize) -> Option<u32> {
    if !crate::discovery::is_readable_range(addr, 4) {
        return None;
    }
    // SAFETY: as above.
    Some(unsafe { std::ptr::read_unaligned(addr as *const u32) })
}

fn read_u8(addr: usize) -> Option<u8> {
    if !crate::discovery::is_readable_range(addr, 1) {
        return None;
    }
    // SAFETY: as above.
    Some(unsafe { std::ptr::read_volatile(addr as *const u8) })
}

/// The radio object, if the game image at `base` (of `size` bytes) has one where expected.
fn radio_object(base: usize, size: usize) -> Option<usize> {
    if base == 0 || size <= RADIO_GLOBAL_RVA + 8 {
        return None;
    }
    let radio = read_u64(base + RADIO_GLOBAL_RVA)?;
    if radio == 0 || read_u64(radio)? != base + RADIO_VTABLE_RVA {
        return None;
    }
    Some(radio)
}

/// The local player's radio, read from the game at `base`. `known` is false when the build or
/// the object does not match.
pub fn read(base: usize, size: usize) -> GameRadioState {
    let Some(radio) = radio_object(base, size) else {
        return GameRadioState::default();
    };
    let (Some(vehicle), Some(current), Some(on)) = (
        read_u64(radio + O_PLAYER_VEHICLE),
        read_u64(radio + O_CURRENT),
        read_u8(radio + O_ON),
    ) else {
        return GameRadioState::default();
    };
    let station = if current == 0 {
        0
    } else {
        read_u64(current + ST_ASSET)
            .filter(|&asset| asset != 0)
            .and_then(|asset| read_u32(asset + 8))
            .unwrap_or(0)
    };
    GameRadioState {
        known: true,
        in_vehicle: vehicle != 0,
        on: on == 1 && current != 0,
        station,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_without_the_radio_reads_as_unknown() {
        assert_eq!(read(0, 0), GameRadioState::default());
        // A small readable buffer stands in for an image that is too short.
        let buf = [0u8; 64];
        assert!(!read(buf.as_ptr() as usize, buf.len()).known);
    }
}
