//! Reloading and knocked-down state of the local player, sent in `player_flags::RELOADING` and
//! `player_flags::KNOCKED_DOWN`, and played on other players' copies of that character.
//!
//! The local state comes from `IsPedReloading` and `IsPedRagdoll`. A native missing on this
//! build is not asked again; the bit then stays off.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use americasm_proto::player_flags;

use crate::native_hashes::{IS_PED_RAGDOLL, IS_PED_RELOADING};
use crate::native_invoker::{NativeCallArgs, NativeGuid, SyncInvokeError, invoke_sync};

static RELOAD_MISSING: AtomicBool = AtomicBool::new(false);
static RAGDOLL_MISSING: AtomicBool = AtomicBool::new(false);

/// Longest a copy lies in a knock-down ragdoll, in case the bit gets stuck.
pub const KNOCKED_MAX: Duration = Duration::from_secs(6);
/// Ragdoll time asked for on a copy per request; renewed while the bit stays on.
pub const KNOCKED_RAGDOLL_MS: i32 = 1200;

/// Asks the game one yes/no question about `ped`. `None` when it cannot be asked this tick.
///
/// # Safety
/// Script tick thread; `ped` is the live local ped's script handle.
unsafe fn ask(hash: u64, ped: NativeGuid, missing: &AtomicBool) -> Option<bool> {
    if missing.load(Ordering::Relaxed) {
        return None;
    }
    let mut args = NativeCallArgs::with_returns(1);
    args.push_guid(ped);
    // SAFETY: see the function's contract.
    match unsafe { invoke_sync(hash, &mut args) } {
        Ok(v) => Some(v.as_bool()),
        Err(SyncInvokeError::UnknownHash(_)) => {
            missing.store(true, Ordering::Relaxed);
            crate::diag_log::log("ped_action_bits", &format!("native {hash:#018x} missing"));
            None
        }
        Err(_) => None,
    }
}

/// The reload and knock-down bits of the local player. `on_foot_alive` is false in a car, while
/// down or dead: then neither bit is sent (down has its own bit).
///
/// # Safety
/// Script tick thread; `ped` is the live local ped's script handle.
pub unsafe fn local_bits(ped: Option<NativeGuid>, on_foot_alive: bool) -> u32 {
    let Some(ped) = ped.filter(|_| on_foot_alive) else {
        return 0;
    };
    let mut bits = 0;
    // SAFETY: as above.
    if unsafe { ask(IS_PED_RELOADING, ped, &RELOAD_MISSING) } == Some(true) {
        bits |= player_flags::RELOADING;
    }
    // SAFETY: as above.
    if unsafe { ask(IS_PED_RAGDOLL, ped, &RAGDOLL_MISSING) } == Some(true) {
        bits |= player_flags::KNOCKED_DOWN;
    }
    bits
}

/// What a copy does this tick about the knocked-down bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Knock {
    /// Not knocked: move the copy as usual.
    None,
    /// Knocked: ask for a ragdoll now and hold the copy still.
    Ragdoll,
    /// Knocked and the ragdoll is running: hold the copy still.
    Hold,
}

/// Steps a copy's knock-down state. `since` is when the bit came on; `renew` is true on the ticks
/// the running ragdoll is asked for again. After [`KNOCKED_MAX`] the copy moves on regardless.
pub fn knock_step(since: &mut Option<Instant>, knocked: bool, renew: bool, now: Instant) -> Knock {
    if !knocked {
        *since = None;
        return Knock::None;
    }
    match *since {
        None => {
            *since = Some(now);
            Knock::Ragdoll
        }
        Some(t) if now.saturating_duration_since(t) >= KNOCKED_MAX => Knock::None,
        Some(_) if renew => Knock::Ragdoll,
        Some(_) => Knock::Hold,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_knock_down_ragdolls_at_once_renews_and_gives_up_when_stuck() {
        let t0 = Instant::now();
        let mut since = None;
        assert_eq!(knock_step(&mut since, false, true, t0), Knock::None);
        assert_eq!(knock_step(&mut since, true, false, t0), Knock::Ragdoll);
        assert_eq!(knock_step(&mut since, true, false, t0 + Duration::from_millis(100)), Knock::Hold);
        assert_eq!(knock_step(&mut since, true, true, t0 + Duration::from_millis(500)), Knock::Ragdoll);
        assert_eq!(knock_step(&mut since, true, true, t0 + KNOCKED_MAX), Knock::None);
        // The bit going off ends it; the next knock starts over.
        assert_eq!(knock_step(&mut since, false, false, t0 + KNOCKED_MAX), Knock::None);
        assert_eq!(since, None);
        assert_eq!(knock_step(&mut since, true, false, t0 + KNOCKED_MAX), Knock::Ragdoll);
    }

    #[test]
    fn no_bits_in_a_car_or_while_down() {
        // SAFETY: returns before any native is asked.
        assert_eq!(unsafe { local_bits(Some(NativeGuid([1, 2])), false) }, 0);
        assert_eq!(unsafe { local_bits(None, true) }, 0);
    }
}
