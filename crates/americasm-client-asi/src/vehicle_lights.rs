//! Headlights and high beams of the car the local player drives, as the driver's game shows
//! them, so other players see them too.
//!
//! The car's own light state cannot be read on this build: no native returns it, and the bits
//! of the lights component do not follow the headlight button or `SET_VEHICLE_LIGHTS`. So the
//! driver's client follows the state itself, from the two things that change it:
//!
//! - the headlight control (`INPUT_VEH_HEADLIGHT`: `H`, or d-pad right on a pad), which steps
//!   normal, off, on, high beam and back to normal;
//! - client scripts calling `SetVehicleLights` / `SetVehicleFullbeam` on that car (seen in
//!   [`crate::native_table::invoke`] through [`note_script_call`]).
//!
//! The result travels in the existing `vehicle_flags::HEADLIGHTS` / `HIGHBEAMS` bits. Other
//! clients light their copy with the same two natives (see [`natives_for`]).
//!
//! Sirens and turn indicators follow the same way, from client script calls: the repo's control
//! table has no siren or indicator control. The indicators also have three keys of their own
//! (left, right, hazard; `KeybindRegistry` actions, see [`note_indicator_press`]): a press changes
//! the tracked indicators and the driver's game shows them. For the siren, `IsVehicleSirenOn` is
//! read first when the build has it (`AMERICASM_SIREN_READ=0` turns the read off) and the tracked
//! state is the fallback. They travel in `SIREN_LIGHTS` / `SIREN_AUDIO` and `INDICATOR_LEFT` /
//! `INDICATOR_RIGHT`; older clients ignore the indicator bits.

use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use americasm_proto::vehicle_flags;

use crate::native_hashes::{
    IS_VEHICLE_SIREN_ON, SET_EMERGENCY_VEHICLE_SIREN_STATE, SET_VEHICLE_ENGINE_ON,
    SET_VEHICLE_FULLBEAM, SET_VEHICLE_INDICATOR_LIGHTS, SET_VEHICLE_LIGHTS,
};

/// `H`.
const VK_H: usize = 0x48;
/// GameInput d-pad right.
const PAD_DPAD_RIGHT: u32 = 0x200;

/// Light setting of one car, in the order the headlight control steps through it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LightMode {
    /// The game decides (lights at night).
    #[default]
    Normal,
    Off,
    On,
    High,
}

impl LightMode {
    /// The next setting after one press of the headlight control.
    pub fn stepped(self) -> Self {
        match self {
            Self::Normal => Self::Off,
            Self::Off => Self::On,
            Self::On => Self::High,
            Self::High => Self::Normal,
        }
    }

    /// The bits other players receive. Normal and off both send none: the receiving game then
    /// runs its own normal lights.
    pub fn flags(self) -> u16 {
        match self {
            Self::Normal | Self::Off => 0,
            Self::On => vehicle_flags::HEADLIGHTS,
            Self::High => vehicle_flags::HEADLIGHTS | vehicle_flags::HIGHBEAMS,
        }
    }
}

/// `SET_VEHICLE_LIGHTS` mode (0 normal, 2 always on) and `SET_VEHICLE_FULLBEAM` value for the
/// light bits of another player's car.
pub fn natives_for(light_flags: u16) -> (i32, bool) {
    let full = light_flags & vehicle_flags::HIGHBEAMS != 0;
    let on = full || light_flags & vehicle_flags::HEADLIGHTS != 0;
    (if on { 2 } else { 0 }, full)
}

/// Presses of the headlight control since the driver's state last took them.
static PRESSES: AtomicU32 = AtomicU32::new(0);
/// Whether the control was down on the last polled frame.
static WAS_DOWN: Mutex<bool> = Mutex::new(false);

/// One frame of input: counts a press when `H` or d-pad right goes down. Nothing counts while
/// chat, the console or a focused page owns the input.
pub fn note_input(keys: &[u64; 4], pad_buttons: u32, suppressed: bool) {
    let down = !suppressed
        && (keys[VK_H / 64] >> (VK_H % 64) & 1 != 0 || pad_buttons & PAD_DPAD_RIGHT != 0);
    let mut was = WAS_DOWN.lock().unwrap_or_else(|e| e.into_inner());
    if down && !*was {
        PRESSES.fetch_add(1, Ordering::Relaxed);
    }
    *was = down;
}

/// One of the three turn indicator keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndicatorKey {
    Left,
    Right,
    Hazard,
}

/// Presses of each indicator key (left, right, hazard) since the driver's state last took them.
static INDICATOR_PRESSES: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

/// Counts one press of an indicator key.
pub fn note_indicator_press(key: IndicatorKey) {
    INDICATOR_PRESSES[key as usize].fetch_add(1, Ordering::Relaxed);
}

/// The indicator bits after one press of `key`. Left and right switch each other off; the hazard
/// key puts both on, or both off when both are on.
pub fn indicators_after_press(current: u16, key: IndicatorKey) -> u16 {
    use vehicle_flags::{INDICATOR_LEFT as L, INDICATOR_RIGHT as R};
    let target = match key {
        IndicatorKey::Left => L,
        IndicatorKey::Right => R,
        IndicatorKey::Hazard => L | R,
    };
    if current & (L | R) == target { 0 } else { target }
}

/// A client script's light call on some car: its script handle and what it set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ScriptCall {
    guid: [u64; 2],
    lights: Option<i32>,
    full: Option<bool>,
    siren: Option<bool>,
    /// Indicator bit and whether the call switched it on.
    indicator: Option<(u16, bool)>,
    engine: Option<bool>,
}

static SCRIPT_CALLS: Mutex<Vec<ScriptCall>> = Mutex::new(Vec::new());

/// Called after a client script's native call went through: keeps the light, siren and indicator
/// calls (first two slots the car's handle, then the values).
pub fn note_script_call(hash: u64, packed: &[u64]) {
    if packed.len() < 3 {
        return;
    }
    let guid = [packed[0], packed[1]];
    let call = match hash {
        SET_VEHICLE_LIGHTS => {
            ScriptCall { guid, lights: Some(packed[2] as u32 as i32), ..Default::default() }
        }
        SET_VEHICLE_FULLBEAM => {
            ScriptCall { guid, full: Some(packed[2] & 0xff != 0), ..Default::default() }
        }
        SET_EMERGENCY_VEHICLE_SIREN_STATE => {
            ScriptCall { guid, siren: Some(packed[2] & 0xff != 0), ..Default::default() }
        }
        SET_VEHICLE_INDICATOR_LIGHTS if packed.len() >= 4 => {
            // Signal 0 is the right indicator, 1 the left one.
            let bit = if packed[2] as u32 == 1 {
                vehicle_flags::INDICATOR_LEFT
            } else {
                vehicle_flags::INDICATOR_RIGHT
            };
            ScriptCall { guid, indicator: Some((bit, packed[3] & 0xff != 0)), ..Default::default() }
        }
        SET_VEHICLE_ENGINE_ON => {
            ScriptCall { guid, engine: Some(packed[2] & 0xff != 0), ..Default::default() }
        }
        _ => return,
    };
    let mut calls = SCRIPT_CALLS.lock().unwrap_or_else(|e| e.into_inner());
    if calls.len() >= 64 {
        calls.remove(0);
    }
    calls.push(call);
}

/// The light setting of the car the local player drives.
#[derive(Debug, Default)]
pub struct DriverLights {
    veh_ptr: usize,
    mode: LightMode,
    /// Siren as the scripts last set it: the fallback when the game cannot be asked.
    siren: bool,
    indicators: u16,
    /// A client script switched this car's engine off (`SetVehicleEngineOn(car, false)`).
    engine_off: bool,
    /// An indicator key changed the indicators in the last [`Self::step`].
    key_changed_indicators: bool,
}

impl DriverLights {
    /// Whether the engine runs as far as this client knows: on unless a script switched it off.
    /// The game's own engine state has no getter on this build.
    pub fn engine_on(&self) -> bool {
        !self.engine_off
    }

    /// Brings the setting up to date for this tick and returns the bits to send. `guid` is the
    /// car's script handle, to match script calls. A new car starts at normal.
    pub fn step(&mut self, veh_ptr: usize, guid: Option<[u64; 2]>) -> u16 {
        let mut presses = PRESSES.swap(0, Ordering::Relaxed);
        let mut indicator_presses: [u32; 3] =
            std::array::from_fn(|i| INDICATOR_PRESSES[i].swap(0, Ordering::Relaxed));
        self.key_changed_indicators = false;
        let calls = std::mem::take(&mut *SCRIPT_CALLS.lock().unwrap_or_else(|e| e.into_inner()));
        if veh_ptr != self.veh_ptr {
            // Presses made on foot or in the last car do not carry over.
            self.veh_ptr = veh_ptr;
            self.mode = LightMode::Normal;
            self.siren = false;
            self.indicators = 0;
            self.engine_off = false;
            presses = 0;
            indicator_presses = [0; 3];
        }
        let before = self.mode;
        let indicators_before = self.indicators;
        for (key, n) in [IndicatorKey::Left, IndicatorKey::Right, IndicatorKey::Hazard]
            .into_iter()
            .zip(indicator_presses)
        {
            // Two presses of a key cancel out, so only the parity matters.
            for _ in 0..n % 2 {
                self.indicators = indicators_after_press(self.indicators, key);
            }
        }
        self.key_changed_indicators = self.indicators != indicators_before;
        for _ in 0..presses % 4 {
            self.mode = self.mode.stepped();
        }
        for call in calls.iter().filter(|c| Some(c.guid) == guid) {
            self.mode = apply_script_call(self.mode, call.lights, call.full);
            if let Some(on) = call.siren {
                self.siren = on;
            }
            if let Some((bit, on)) = call.indicator {
                self.indicators = if on { self.indicators | bit } else { self.indicators & !bit };
            }
            if let Some(on) = call.engine {
                self.engine_off = !on;
            }
        }
        let siren = read_siren(guid).unwrap_or(self.siren);
        if self.mode != before {
            crate::diag_log::log(
                "local_veh_lights",
                &format!(
                    "mode={:?} presses={presses} script_calls={} flags={:#06x}",
                    self.mode,
                    calls.iter().filter(|c| Some(c.guid) == guid).count(),
                    self.mode.flags()
                ),
            );
        }
        self.mode.flags() | siren_flags(siren) | self.indicators
    }

    /// Whether a key press changed the indicators in the last [`Self::step`]: the driver's own
    /// game then needs them set (script calls already did it themselves).
    pub fn key_changed_indicators(&self) -> bool {
        self.key_changed_indicators
    }

    /// On foot: the next car starts over.
    pub fn clear(&mut self) {
        self.veh_ptr = 0;
        self.mode = LightMode::Normal;
        self.siren = false;
        self.indicators = 0;
        self.engine_off = false;
        PRESSES.store(0, Ordering::Relaxed);
        for p in &INDICATOR_PRESSES {
            p.store(0, Ordering::Relaxed);
        }
    }
}

/// The bits of a running siren (lights and sound travel together).
pub fn siren_flags(on: bool) -> u16 {
    if on { vehicle_flags::SIREN_LIGHTS | vehicle_flags::SIREN_AUDIO } else { 0 }
}

/// `SET_VEHICLE_INDICATOR_LIGHTS` calls (signal, on) that give another player's car the
/// indicator bits of `flags`: right, then left.
pub fn indicator_calls(flags: u16) -> [(i32, bool); 2] {
    [
        (0, flags & vehicle_flags::INDICATOR_RIGHT != 0),
        (1, flags & vehicle_flags::INDICATOR_LEFT != 0),
    ]
}

/// Whether the game says the car's siren is on, or `None` when it cannot be asked: the read is
/// switched off, or the native is missing on this build (then it is not tried again). Logs once
/// which source the siren comes from.
fn read_siren(guid: Option<[u64; 2]>) -> Option<bool> {
    use crate::native_invoker::{NativeCallArgs, NativeGuid, SyncInvokeError, invoke_sync};
    static ENABLED: OnceLock<bool> = OnceLock::new();
    static MISSING: AtomicBool = AtomicBool::new(false);
    static LOGGED: AtomicBool = AtomicBool::new(false);
    let enabled = *ENABLED
        .get_or_init(|| !std::env::var("AMERICASM_SIREN_READ").is_ok_and(|v| v.trim() == "0"));
    let guid = guid?;
    let mut value = None;
    let mut settled = !enabled || MISSING.load(Ordering::Relaxed);
    if !settled {
        let mut args = NativeCallArgs::with_returns(1);
        args.push_guid(NativeGuid([guid[0], guid[1]]));
        // SAFETY: script tick thread; `guid` is the handle of the live car the local player drives.
        match unsafe { invoke_sync(IS_VEHICLE_SIREN_ON, &mut args) } {
            Ok(v) => {
                value = Some(v.as_bool());
                settled = true;
            }
            Err(SyncInvokeError::UnknownHash(_)) => {
                MISSING.store(true, Ordering::Relaxed);
                settled = true;
            }
            // Not up yet or off the script thread: ask again next tick.
            Err(_) => {}
        }
    }
    if settled && !LOGGED.swap(true, Ordering::Relaxed) {
        let source = if value.is_some() { "native IsVehicleSirenOn" } else { "script calls" };
        crate::diag_log::log("local_veh_siren", &format!("source={source}"));
    }
    value
}

fn apply_script_call(mode: LightMode, lights: Option<i32>, full: Option<bool>) -> LightMode {
    let mut mode = match lights {
        Some(0) => LightMode::Normal,
        Some(1) => LightMode::Off,
        Some(2) if mode == LightMode::High => LightMode::High,
        Some(2) => LightMode::On,
        _ => mode,
    };
    match full {
        Some(true) => mode = LightMode::High,
        Some(false) if mode == LightMode::High => mode = LightMode::On,
        _ => {}
    }
    mode
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indicator_keys_toggle_left_right_and_hazard() {
        use IndicatorKey::*;
        let (l, r) = (vehicle_flags::INDICATOR_LEFT, vehicle_flags::INDICATOR_RIGHT);
        assert_eq!(indicators_after_press(0, Left), l);
        assert_eq!(indicators_after_press(l, Left), 0);
        assert_eq!(indicators_after_press(l, Right), r);
        assert_eq!(indicators_after_press(r, Right), 0);
        assert_eq!(indicators_after_press(0, Hazard), l | r);
        assert_eq!(indicators_after_press(l | r, Hazard), 0);
        assert_eq!(indicators_after_press(l | r, Left), l);
        // Other flag bits never leak through.
        assert_eq!(indicators_after_press(vehicle_flags::HEADLIGHTS, Hazard), l | r);
    }

    #[test]
    fn the_control_steps_normal_off_on_high_and_back() {
        let mut m = LightMode::Normal;
        let seen: Vec<u16> = (0..4)
            .map(|_| {
                m = m.stepped();
                m.flags()
            })
            .collect();
        assert_eq!(
            seen,
            [
                0,
                vehicle_flags::HEADLIGHTS,
                vehicle_flags::HEADLIGHTS | vehicle_flags::HIGHBEAMS,
                0
            ]
        );
        assert_eq!(m, LightMode::Normal);
    }

    #[test]
    fn script_calls_set_the_mode() {
        use LightMode::*;
        assert_eq!(apply_script_call(Normal, Some(2), None), On);
        assert_eq!(apply_script_call(On, None, Some(true)), High);
        assert_eq!(apply_script_call(High, None, Some(false)), On);
        assert_eq!(apply_script_call(High, Some(2), None), High);
        assert_eq!(apply_script_call(On, Some(1), None), Off);
        assert_eq!(apply_script_call(Off, Some(0), None), Normal);
        assert_eq!(apply_script_call(Off, None, Some(false)), Off);
    }

    #[test]
    fn siren_and_indicator_bits_map_to_what_receivers_apply() {
        assert_eq!(siren_flags(false), 0);
        assert_eq!(siren_flags(true), vehicle_flags::SIREN_LIGHTS | vehicle_flags::SIREN_AUDIO);
        assert_eq!(indicator_calls(0), [(0, false), (1, false)]);
        assert_eq!(indicator_calls(vehicle_flags::INDICATOR_RIGHT), [(0, true), (1, false)]);
        let both = vehicle_flags::INDICATOR_LEFT | vehicle_flags::INDICATOR_RIGHT;
        assert_eq!(indicator_calls(both | vehicle_flags::HEADLIGHTS), [(0, true), (1, true)]);
        // The new bits do not collide with the existing ones.
        let known = vehicle_flags::HEADLIGHTS | vehicle_flags::HIGHBEAMS | vehicle_flags::SIREN_LIGHTS
            | vehicle_flags::SIREN_AUDIO | vehicle_flags::BRAKE_LIGHTS | vehicle_flags::ENGINE_ON
            | vehicle_flags::LOCKED;
        assert_eq!(known & both, 0);
    }

    #[test]
    fn receivers_light_the_car_with_the_natives() {
        assert_eq!(natives_for(0), (0, false));
        assert_eq!(natives_for(vehicle_flags::HEADLIGHTS), (2, false));
        assert_eq!(natives_for(vehicle_flags::HIGHBEAMS), (2, true));
        assert_eq!(
            natives_for(vehicle_flags::HEADLIGHTS | vehicle_flags::BRAKE_LIGHTS),
            (2, false)
        );
    }

    #[test]
    fn driver_state_follows_presses_and_its_own_cars_script_calls() {
        // One test owns the shared counters, so the steps run in order.
        let mut d = DriverLights::default();
        let car = [0x11, 0x22];
        let mut keys = [0u64; 4];
        assert_eq!(d.step(0x1000, Some(car)), 0);
        keys[VK_H / 64] |= 1 << (VK_H % 64);
        note_input(&keys, 0, false);
        note_input(&keys, 0, false); // held: still one press
        note_input(&[0; 4], 0, false);
        note_input(&[0; 4], PAD_DPAD_RIGHT, false);
        note_input(&[0; 4], 0, false);
        assert_eq!(d.step(0x1000, Some(car)), vehicle_flags::HEADLIGHTS);
        // Suppressed input (chat open) does not count.
        note_input(&keys, 0, true);
        note_input(&[0; 4], 0, true);
        assert_eq!(d.step(0x1000, Some(car)), vehicle_flags::HEADLIGHTS);
        // Another car's script call is ignored; this car's counts.
        note_script_call(SET_VEHICLE_FULLBEAM, &[0x99, 0x22, 1]);
        assert_eq!(d.step(0x1000, Some(car)), vehicle_flags::HEADLIGHTS);
        note_script_call(SET_VEHICLE_FULLBEAM, &[0x11, 0x22, 1]);
        assert_eq!(
            d.step(0x1000, Some(car)),
            vehicle_flags::HEADLIGHTS | vehicle_flags::HIGHBEAMS
        );
        note_script_call(SET_VEHICLE_LIGHTS, &[0x11, 0x22, 1]);
        assert_eq!(d.step(0x1000, Some(car)), 0);
        // A different car starts at normal.
        note_script_call(SET_VEHICLE_LIGHTS, &[0x11, 0x22, 2]);
        assert_eq!(d.step(0x2000, Some([0x33, 0x44])), 0);
        // Siren and indicator calls on this car set the bits; another car's are ignored.
        let car = [0x33, 0x44];
        let siren = vehicle_flags::SIREN_LIGHTS | vehicle_flags::SIREN_AUDIO;
        note_script_call(SET_EMERGENCY_VEHICLE_SIREN_STATE, &[0x99, 0x22, 1]);
        note_script_call(SET_VEHICLE_INDICATOR_LIGHTS, &[0x99, 0x22, 1, 1]);
        assert_eq!(d.step(0x2000, Some(car)), 0);
        note_script_call(SET_EMERGENCY_VEHICLE_SIREN_STATE, &[0x33, 0x44, 1]);
        note_script_call(SET_VEHICLE_INDICATOR_LIGHTS, &[0x33, 0x44, 1, 1]);
        assert_eq!(d.step(0x2000, Some(car)), siren | vehicle_flags::INDICATOR_LEFT);
        note_script_call(SET_VEHICLE_INDICATOR_LIGHTS, &[0x33, 0x44, 0, 1]);
        note_script_call(SET_VEHICLE_INDICATOR_LIGHTS, &[0x33, 0x44, 1, 0]);
        note_script_call(SET_EMERGENCY_VEHICLE_SIREN_STATE, &[0x33, 0x44, 0]);
        assert_eq!(d.step(0x2000, Some(car)), vehicle_flags::INDICATOR_RIGHT);
        // A script switching this car's engine off and on again; another car's call is ignored.
        assert!(d.engine_on());
        note_script_call(SET_VEHICLE_ENGINE_ON, &[0x99, 0x22, 0]);
        d.step(0x2000, Some(car));
        assert!(d.engine_on());
        note_script_call(SET_VEHICLE_ENGINE_ON, &[0x33, 0x44, 0]);
        d.step(0x2000, Some(car));
        assert!(!d.engine_on());
        note_script_call(SET_VEHICLE_ENGINE_ON, &[0x33, 0x44, 1]);
        d.step(0x2000, Some(car));
        assert!(d.engine_on());
        note_script_call(SET_VEHICLE_ENGINE_ON, &[0x33, 0x44, 0]);
        d.step(0x2000, Some(car));
        // A new car starts with lights normal, indicators off and the engine on.
        assert_eq!(d.step(0x3000, Some([0x55, 0x66])), 0);
        assert!(d.engine_on());
    }
}
