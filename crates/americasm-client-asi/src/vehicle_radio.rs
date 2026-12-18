//! Car radio sync (issue #163): everyone in and around a car hears the same game radio, on or
//! off and on the same station.
//!
//! The car's radio is its `entity:radio` state bag, which every client receives. Anyone sitting
//! in the car may write it (the server checks the seat): their client reads the car radio and
//! writes the bag when they turn the radio on or off or change the station. Every other client
//! puts the bag's state on its own copy of the car, whether they sit in it or are near it. A
//! player who gets into a car with a shared state adopts it during the first seconds in the
//! seat; after that their own changes are shared.
//!
//! The bag holds an integer: `0` when the radio is off, otherwise the station's 32-bit name hash
//! (the value `GET_RADIO_STATION_NAME` returns for a wheel slot).
//!
//! The radio natives were named and their arguments read by VISE (MIT, see
//! `THIRD_PARTY_NOTICES.md`); every hash below is in `docs/game/native-catalog.tsv` with the
//! handler RVA VISE lists for it. Whether `_CHANGE_ENTITY_RADIO_STATION` tunes a car to a station
//! hash is not settled, so each apply is read back and retried a few times, and the outcome goes
//! to the diagnostics log.
//!
//! Off by default: the server's `vehicle_radio` switch (server.cfg) turns it on and is sent to
//! clients.

use std::sync::atomic::{AtomicBool, Ordering};

use americasm_proto::state_bag::BagValue;
use americasm_proto::types::NetEntityId;

use crate::native_invoker::{NativeCallArgs, NativeGuid};

/// Entity state bag key holding a car's shared radio state.
pub const RADIO_BAG_KEY: &str = "entity:radio";

/// How often the car radio is read, in milliseconds.
pub const CHECK_INTERVAL_MS: u64 = 500;
/// How long the radio of a player who just sat down is not shared, in milliseconds. The game
/// switches a car radio on by itself when a player gets in; the shared state is put on the car
/// meanwhile.
pub const SETTLE_MS: u64 = 2_000;
/// How long an apply gets to land before it is read back, in milliseconds (a retune takes a
/// moment).
pub const APPLY_SETTLE_MS: u64 = 1_500;
/// Applies of one state before giving up on it until the state or the car changes.
pub const MAX_APPLY_TRIES: u8 = 4;

/// `joaat("OFF")`: the station name the game uses for a radio that is off.
pub const OFF_STATION_HASH: u32 = 0x077E_9145;
/// `_GET_VEHICLE_RADIO_STATION_INDEX` result for a car whose radio is off.
pub const INDEX_RADIO_OFF: i32 = 255;

/// `_GET_VEHICLE_RADIO_STATION_INDEX(vehicle) -> int`: wheel index, 255 when off, negative
/// without radio audio.
pub const GET_VEHICLE_RADIO_STATION_INDEX: u64 = 0x33D8_038E_C542_9B60;
/// `_GET_ENTITY_RADIO_STATION(entity) -> u32`: name hash of the station the radio plays, or 0.
pub const GET_ENTITY_RADIO_STATION: u64 = 0x3834_62BD_52AD_0E50;
/// `_TURN_ENTITY_RADIO_ON(entity, bool) -> bool`.
pub const TURN_ENTITY_RADIO_ON: u64 = 0x31B0_1D2D_A84E_FE7B;
/// `_TURN_ENTITY_RADIO_OFF(entity, bool) -> bool`.
pub const TURN_ENTITY_RADIO_OFF: u64 = 0xE762_788D_9217_7600;
/// `_CHANGE_ENTITY_RADIO_STATION(entity, station hash, bool, bool) -> bool`.
pub const CHANGE_ENTITY_RADIO_STATION: u64 = 0xBB47_85FF_35F1_69D8;
/// `_REMOVE_ENTITY_RADIO_STATE_OVERRIDE(entity) -> bool`: drops the on/off entry the two
/// `_TURN_ENTITY_RADIO_*` natives pushed.
pub const REMOVE_ENTITY_RADIO_STATE_OVERRIDE: u64 = 0x4ED9_D3B8_5094_E07B;

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Sets whether the sync is on, from the server's replicated `vehicle_radio` switch.
pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

/// Whether the sync is on: off until the server's `vehicle_radio` switch reaches the client.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// A car radio: off, or on and tuned to a station (its 32-bit name hash).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RadioState {
    Off,
    Station(u32),
}

impl RadioState {
    /// The state bag value: `0` for off, otherwise the station hash.
    pub fn to_bag(self) -> BagValue {
        match self {
            Self::Off => BagValue::Int(0),
            Self::Station(hash) => BagValue::Int(i64::from(hash)),
        }
    }

    /// Reads a state bag value written by [`Self::to_bag`]. `None` for anything else.
    pub fn from_bag(value: &BagValue) -> Option<Self> {
        let BagValue::Int(raw) = *value else {
            return None;
        };
        match u32::try_from(raw).ok()? {
            0 | OFF_STATION_HASH => Some(Self::Off),
            hash => Some(Self::Station(hash)),
        }
    }

    /// The state from a car's radio natives: the wheel index and the playing station's hash.
    /// `None` while the car has no radio audio or the station cannot be read yet.
    pub fn from_reading(index: i32, station: u32) -> Option<Self> {
        if index == INDEX_RADIO_OFF {
            return Some(Self::Off);
        }
        if index < 0 {
            return None;
        }
        match station {
            0 => None,
            OFF_STATION_HASH => Some(Self::Off),
            hash => Some(Self::Station(hash)),
        }
    }
}

/// One radio check of the car the local player sits in.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct RadioTick {
    pub now_ms: u64,
    /// The car (its network id and local engine handle), `None` on foot.
    pub car: Option<(NetEntityId, u32)>,
    /// The local player drives the car.
    pub drives: bool,
    /// The car's shared state.
    pub shared: Option<RadioState>,
    /// What the local copy of the car plays.
    pub heard: Option<RadioState>,
}

/// What the caller does for one tick.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RadioAction {
    /// Write this state into the car's `entity:radio` bag.
    Publish(RadioState),
    /// Put this state on the local copy of the car. `attempt` counts from 0.
    Apply { state: RadioState, attempt: u8 },
    /// Drop the on/off override the applies left on the car, now that we drive it.
    ReleaseOverride,
    /// The state did not land after [`MAX_APPLY_TRIES`] applies.
    GiveUp(RadioState),
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct Seat {
    id: NetEntityId,
    handle: u32,
    drives: bool,
    since_ms: u64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct Applying {
    state: RadioState,
    tries: u8,
    at_ms: u64,
}

/// Decides, per tick, what the local player shares or adopts for the car they sit in.
#[derive(Clone, Debug, Default)]
pub struct RadioSync {
    seat: Option<Seat>,
    next_check_ms: u64,
    /// The last state this client wrote for the current car.
    published: Option<RadioState>,
    /// The car's shared state and what its radio played at the last check, to tell a change
    /// someone else shared from one the local player made.
    seen_shared: Option<RadioState>,
    last_heard: Option<RadioState>,
    applying: Option<Applying>,
    gave_up: Option<RadioState>,
    /// An apply may have left an on/off override on the current car.
    overridden: bool,
}

impl RadioSync {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a check is due at `now_ms`, so the caller can skip the native reads.
    pub fn due(&self, now_ms: u64, car: Option<(NetEntityId, u32)>, drives: bool) -> bool {
        match (self.seat, car) {
            (None, None) => false,
            (Some(s), Some((id, handle)))
                if s.id == id && s.handle == handle && s.drives == drives =>
            {
                now_ms >= self.next_check_ms
            }
            _ => true,
        }
    }

    /// One tick. Returns at most one action.
    pub fn step(&mut self, tick: RadioTick) -> Option<RadioAction> {
        let Some((id, handle)) = tick.car.filter(|(id, _)| id.is_valid()) else {
            *self = Self::default();
            return None;
        };
        match self.seat {
            Some(s) if s.id == id && s.handle == handle => {
                if s.drives != tick.drives {
                    // Moved to or from the wheel of the same car: the role starts over, and an
                    // override left by earlier applies stays to release.
                    self.seat = Some(Seat {
                        drives: tick.drives,
                        since_ms: tick.now_ms,
                        ..s
                    });
                    self.reset_role();
                }
            }
            _ => {
                *self = Self {
                    seat: Some(Seat {
                        id,
                        handle,
                        drives: tick.drives,
                        since_ms: tick.now_ms,
                    }),
                    ..Self::default()
                };
            }
        }
        if tick.now_ms < self.next_check_ms {
            return None;
        }
        self.next_check_ms = tick.now_ms + CHECK_INTERVAL_MS;
        let seat = self.seat?;
        let heard = tick.heard?;
        let shared = tick.shared;
        let settling = tick.now_ms.saturating_sub(seat.since_ms) < SETTLE_MS;
        let new_shared = shared != self.seen_shared;
        self.seen_shared = shared;
        // The radio changed while nothing of ours was landing: the local player did it.
        let local_change = self.last_heard.is_some_and(|h| h != heard) && self.applying.is_none();
        self.last_heard = Some(heard);

        if shared.is_some_and(|s| plays(heard, s)) {
            self.applying = None;
            self.gave_up = None;
            if self.overridden && seat.drives && !settling {
                // The driver's own radio controls work again.
                self.overridden = false;
                return Some(RadioAction::ReleaseOverride);
            }
            return None;
        }
        if let Some(shared) = shared
            && !local_change
            && (settling || new_shared || self.applying.is_some())
        {
            // Someone else changed the car's radio, or we just sat down: adopt it.
            return self.follow(shared, heard, tick.now_ms);
        }
        if settling {
            return None;
        }
        if (local_change || shared.is_none()) && Some(heard) != self.published {
            self.published = Some(heard);
            return Some(RadioAction::Publish(heard));
        }
        None
    }

    fn reset_role(&mut self) {
        self.published = None;
        self.applying = None;
        self.gave_up = None;
        self.next_check_ms = 0;
    }

    fn follow(
        &mut self,
        shared: RadioState,
        heard: RadioState,
        now_ms: u64,
    ) -> Option<RadioAction> {
        if plays(heard, shared) {
            self.applying = None;
            self.gave_up = None;
            return None;
        }
        if self.gave_up == Some(shared) {
            return None;
        }
        let tries = match self.applying {
            Some(a) if a.state == shared => {
                if now_ms.saturating_sub(a.at_ms) < APPLY_SETTLE_MS {
                    return None;
                }
                a.tries
            }
            _ => 0,
        };
        if tries >= MAX_APPLY_TRIES {
            self.applying = None;
            self.gave_up = Some(shared);
            return Some(RadioAction::GiveUp(shared));
        }
        self.applying = Some(Applying {
            state: shared,
            tries: tries + 1,
            at_ms: now_ms,
        });
        self.overridden = true;
        Some(RadioAction::Apply {
            state: shared,
            attempt: tries,
        })
    }
}

/// The server's own station (`SetCustomRadioStation`).
pub const CUSTOM_STATION: u32 = americasm_scripting::CUSTOM_RADIO_STATION_HASH;

/// Whether a copy playing `heard` carries the car's shared state `want`. The server's own
/// station is on the wheel of this client only once picked there, and the game cannot tune a
/// copy to it by name; a copy with its game radio off carries it, played from the car by the
/// client ([`plays_station_from_car`]).
pub fn plays(heard: RadioState, want: RadioState) -> bool {
    heard == want || (want == RadioState::Station(CUSTOM_STATION) && heard == RadioState::Off)
}

/// Whether the client plays the server's station from a car whose shared state is `want` and
/// whose copy plays `heard` (`None`: not readable).
pub fn plays_station_from_car(want: RadioState, heard: Option<RadioState>) -> bool {
    want == RadioState::Station(CUSTOM_STATION) && heard != Some(want)
}

/// How often the radio of a car near the player, which they do not sit in, is checked (ms).
pub const COPY_CHECK_MS: u64 = 1_000;
/// Applies to such a car before giving up on a state (its radio may not read back).
pub const MAX_COPY_TRIES: u8 = 3;

/// The radio put on a nearby car's local copy: the copy (engine handle), the shared state,
/// tries so far and when it is next checked.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CopyRadio {
    pub handle: u32,
    pub state: RadioState,
    pub tries: u8,
    pub next_ms: u64,
}

/// For a car near the player that they do not sit in: whether to put `want` (the car's shared
/// state) on its copy now. `heard` is what the copy plays, `None` when it cannot be read.
/// Returns the new record, and the attempt to make (counting from 0) if any.
pub fn plan_copy(
    prev: Option<CopyRadio>,
    handle: u32,
    want: RadioState,
    heard: Option<RadioState>,
    now_ms: u64,
) -> (CopyRadio, Option<u8>) {
    let fresh = CopyRadio {
        handle,
        state: want,
        tries: 0,
        next_ms: now_ms,
    };
    let mut rec = match prev {
        Some(p) if p.handle == handle && p.state == want => p,
        _ => fresh,
    };
    if now_ms < rec.next_ms || heard.is_some_and(|h| plays(h, want)) || rec.tries >= MAX_COPY_TRIES {
        return (rec, None);
    }
    let attempt = rec.tries;
    rec.tries += 1;
    rec.next_ms = now_ms + APPLY_SETTLE_MS.max(COPY_CHECK_MS);
    (rec, Some(attempt))
}

/// The native calls that put `state` on a car, in order. Odd attempts also tune by name for an
/// off radio, in case one of the two ways does not take on this build.
pub fn apply_calls(veh: NativeGuid, state: RadioState, attempt: u8) -> Vec<(u64, NativeCallArgs)> {
    let entity_bool = |hash: u64| {
        let mut a = NativeCallArgs::with_returns(1);
        a.push_guid(veh).push_bool(true);
        (hash, a)
    };
    let tune = |station: u32| {
        let mut a = NativeCallArgs::with_returns(1);
        a.push_guid(veh)
            .push_u32(station)
            .push_bool(true)
            .push_bool(false);
        (CHANGE_ENTITY_RADIO_STATION, a)
    };
    match state {
        RadioState::Off => {
            let mut calls = vec![entity_bool(TURN_ENTITY_RADIO_OFF)];
            if attempt % 2 == 1 {
                calls.push(tune(OFF_STATION_HASH));
            }
            calls
        }
        // The server's own station cannot be tuned by name: the copy's game radio goes quiet
        // and the client plays the station from the car instead (see `plays`).
        RadioState::Station(CUSTOM_STATION) => vec![entity_bool(TURN_ENTITY_RADIO_OFF)],
        RadioState::Station(hash) => vec![entity_bool(TURN_ENTITY_RADIO_ON), tune(hash)],
    }
}

/// Reads what a car's radio plays.
///
/// # Safety
/// Main script thread only, with `veh` naming a live vehicle.
pub unsafe fn read(veh: NativeGuid) -> Option<RadioState> {
    use crate::native_invoker::invoke_sync_optional;

    let mut index_args = NativeCallArgs::with_returns(1);
    index_args.push_guid(veh);
    let index =
        unsafe { invoke_sync_optional(GET_VEHICLE_RADIO_STATION_INDEX, &mut index_args) }?.as_i32();
    if index == INDEX_RADIO_OFF || index < 0 {
        return RadioState::from_reading(index, 0);
    }
    let mut station_args = NativeCallArgs::with_returns(1);
    station_args.push_guid(veh);
    let station =
        unsafe { invoke_sync_optional(GET_ENTITY_RADIO_STATION, &mut station_args) }?.as_u32();
    RadioState::from_reading(index, station)
}

/// Puts `state` on a car. Returns how many calls the game took.
///
/// # Safety
/// Main script thread only, with `veh` naming a live vehicle.
pub unsafe fn apply(veh: NativeGuid, state: RadioState, attempt: u8) -> usize {
    use crate::native_invoker::invoke_sync_optional;

    apply_calls(veh, state, attempt)
        .into_iter()
        .filter_map(|(hash, mut args)| unsafe { invoke_sync_optional(hash, &mut args) })
        .count()
}

/// Drops the on/off override earlier applies left on a car.
///
/// # Safety
/// Main script thread only, with `veh` naming a live vehicle.
pub unsafe fn release_override(veh: NativeGuid) -> bool {
    use crate::native_invoker::invoke_sync_optional;

    let mut args = NativeCallArgs::with_returns(1);
    args.push_guid(veh);
    unsafe { invoke_sync_optional(REMOVE_ENTITY_RADIO_STATE_OVERRIDE, &mut args) }.is_some()
}

/// Human-readable state for the diagnostics log.
pub fn describe(state: Option<RadioState>) -> String {
    match state {
        None => "unknown".to_owned(),
        Some(RadioState::Off) => "off".to_owned(),
        Some(RadioState::Station(hash)) => format!("0x{hash:08x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAR: NetEntityId = NetEntityId(41);
    const HANDLE: u32 = 0x1234;
    const ROCK: RadioState = RadioState::Station(0xAAAA_0001);
    const JAZZ: RadioState = RadioState::Station(0xBBBB_0002);

    fn tick(
        now_ms: u64,
        drives: bool,
        shared: Option<RadioState>,
        heard: Option<RadioState>,
    ) -> RadioTick {
        RadioTick {
            now_ms,
            car: Some((CAR, HANDLE)),
            drives,
            shared,
            heard,
        }
    }

    #[test]
    fn a_nearby_car_gets_its_shared_radio_a_few_times_at_most() {
        let (rec, go) = plan_copy(None, HANDLE, JAZZ, Some(ROCK), 0);
        assert_eq!(go, Some(0));
        // Not again before the retune had its time.
        assert_eq!(plan_copy(Some(rec), HANDLE, JAZZ, Some(ROCK), 500).1, None);
        let (rec, go) = plan_copy(Some(rec), HANDLE, JAZZ, None, APPLY_SETTLE_MS);
        assert_eq!(go, Some(1));
        let (rec, go) = plan_copy(Some(rec), HANDLE, JAZZ, None, 2 * APPLY_SETTLE_MS);
        assert_eq!(go, Some(2));
        let (rec, go) = plan_copy(Some(rec), HANDLE, JAZZ, None, 10 * APPLY_SETTLE_MS);
        assert_eq!(go, None, "given up after {MAX_COPY_TRIES}");
        // A new shared state, or a new copy of the car, starts over.
        assert_eq!(plan_copy(Some(rec), HANDLE, ROCK, None, 11 * APPLY_SETTLE_MS).1, Some(0));
        assert_eq!(plan_copy(Some(rec), HANDLE + 1, JAZZ, None, 11 * APPLY_SETTLE_MS).1, Some(0));
        // Already playing it: nothing to do.
        assert_eq!(plan_copy(None, HANDLE, JAZZ, Some(JAZZ), 0).1, None);
    }

    #[test]
    fn the_servers_station_is_played_from_the_car_where_the_game_cannot_tune_it() {
        let ours = RadioState::Station(CUSTOM_STATION);
        let veh = NativeGuid::new(7, 9);
        let hashes: Vec<u64> = apply_calls(veh, ours, 0).iter().map(|(h, _)| *h).collect();
        assert_eq!(hashes, vec![TURN_ENTITY_RADIO_OFF], "the copy's game radio goes quiet");
        assert!(plays(RadioState::Off, ours), "a quiet copy carries the station");
        assert!(plays(ours, ours), "picked on the wheel here");
        assert!(!plays(ROCK, ours));
        assert!(!plays(RadioState::Off, ROCK));
        assert!(plays_station_from_car(ours, Some(RadioState::Off)));
        assert!(plays_station_from_car(ours, None));
        assert!(!plays_station_from_car(ours, Some(ours)), "the game plays it already");
        assert!(!plays_station_from_car(ROCK, Some(RadioState::Off)));

        // A passenger follows a driver who picked it: the passenger's game radio goes off, and
        // that counts as landed.
        let mut sync = RadioSync::new();
        assert_eq!(
            sync.step(tick(0, false, Some(ours), Some(ROCK))),
            Some(RadioAction::Apply { state: ours, attempt: 0 })
        );
        assert_eq!(sync.step(tick(APPLY_SETTLE_MS, false, Some(ours), Some(RadioState::Off))), None);
        assert_eq!(sync.step(tick(5_000, false, Some(ours), Some(RadioState::Off))), None);
        // Turning the radio on to a station of the game is the passenger's change to share.
        assert_eq!(
            sync.step(tick(5_500, false, Some(ours), Some(JAZZ))),
            Some(RadioAction::Publish(JAZZ))
        );
    }

    #[test]
    fn the_sync_is_off_until_the_server_switch_turns_it_on() {
        set_enabled(false);
        assert!(!enabled());
        set_enabled(true);
        assert!(enabled());
        set_enabled(false);
        assert!(!enabled());
    }

    #[test]
    fn the_bag_value_round_trips_and_rejects_other_values() {
        for state in [RadioState::Off, ROCK, RadioState::Station(u32::MAX)] {
            assert_eq!(RadioState::from_bag(&state.to_bag()), Some(state));
        }
        assert_eq!(
            RadioState::from_bag(&BagValue::Int(i64::from(OFF_STATION_HASH))),
            Some(RadioState::Off)
        );
        assert_eq!(RadioState::from_bag(&BagValue::Int(-1)), None);
        assert_eq!(RadioState::from_bag(&BagValue::Int(1 << 40)), None);
        assert_eq!(RadioState::from_bag(&BagValue::Bool(true)), None);
        assert_eq!(RadioState::from_bag(&BagValue::Null), None);
    }

    #[test]
    fn readings_map_off_unknown_and_stations() {
        assert_eq!(RadioState::from_reading(255, 0), Some(RadioState::Off));
        assert_eq!(
            RadioState::from_reading(255, 0xAAAA_0001),
            Some(RadioState::Off)
        );
        assert_eq!(RadioState::from_reading(-1, 0xAAAA_0001), None);
        assert_eq!(RadioState::from_reading(3, 0), None);
        assert_eq!(
            RadioState::from_reading(3, OFF_STATION_HASH),
            Some(RadioState::Off)
        );
        assert_eq!(RadioState::from_reading(3, 0xAAAA_0001), Some(ROCK));
    }

    #[test]
    fn a_passenger_turns_their_radio_off_when_the_driver_has_it_off() {
        // Issue #163: the driver's radio is off, the passenger's game starts its own station.
        let mut sync = RadioSync::new();
        assert_eq!(
            sync.step(tick(0, false, Some(RadioState::Off), Some(ROCK))),
            Some(RadioAction::Apply {
                state: RadioState::Off,
                attempt: 0
            })
        );
        // Landed: nothing more to do.
        assert_eq!(
            sync.step(tick(
                2_000,
                false,
                Some(RadioState::Off),
                Some(RadioState::Off)
            )),
            None
        );
    }

    #[test]
    fn a_passenger_follows_the_drivers_station_changes() {
        let mut sync = RadioSync::new();
        assert_eq!(sync.step(tick(0, false, Some(ROCK), Some(ROCK))), None);
        assert_eq!(
            sync.step(tick(600, false, Some(JAZZ), Some(ROCK))),
            Some(RadioAction::Apply {
                state: JAZZ,
                attempt: 0
            })
        );
        assert_eq!(sync.step(tick(1_200, false, Some(JAZZ), Some(JAZZ))), None);
    }

    #[test]
    fn a_passenger_shares_their_own_change_and_the_driver_follows() {
        let mut sync = RadioSync::new();
        assert_eq!(sync.step(tick(0, false, Some(ROCK), Some(ROCK))), None);
        assert_eq!(sync.step(tick(SETTLE_MS, false, Some(ROCK), Some(ROCK))), None);
        // The passenger tunes in to another station on their wheel.
        assert_eq!(
            sync.step(tick(SETTLE_MS + 500, false, Some(ROCK), Some(JAZZ))),
            Some(RadioAction::Publish(JAZZ))
        );
        assert_eq!(sync.step(tick(SETTLE_MS + 1_000, false, Some(JAZZ), Some(JAZZ))), None);

        // The driver's client sees the passenger's change and puts it on the car.
        let mut driver = RadioSync::new();
        assert_eq!(driver.step(tick(0, true, Some(ROCK), Some(ROCK))), None);
        assert_eq!(driver.step(tick(SETTLE_MS, true, Some(ROCK), Some(ROCK))), None);
        assert_eq!(
            driver.step(tick(SETTLE_MS + 500, true, Some(JAZZ), Some(ROCK))),
            Some(RadioAction::Apply {
                state: JAZZ,
                attempt: 0
            })
        );
    }

    #[test]
    fn a_state_we_gave_up_on_is_not_overwritten_by_our_own_radio() {
        let mut sync = RadioSync::new();
        let mut now = 0;
        while sync.step(tick(now, false, Some(JAZZ), Some(ROCK))) != Some(RadioAction::GiveUp(JAZZ)) {
            now += CHECK_INTERVAL_MS;
            assert!(now < 60_000);
        }
        assert_eq!(sync.step(tick(now + 5_000, false, Some(JAZZ), Some(ROCK))), None);
        // A change the player makes afterwards is theirs to share.
        assert_eq!(
            sync.step(tick(now + 6_000, false, Some(JAZZ), Some(RadioState::Off))),
            Some(RadioAction::Publish(RadioState::Off))
        );
    }

    #[test]
    fn an_apply_is_read_back_retried_and_given_up() {
        let mut sync = RadioSync::new();
        let mut now = 0;
        for attempt in 0..MAX_APPLY_TRIES {
            assert_eq!(
                sync.step(tick(now, false, Some(JAZZ), Some(ROCK))),
                Some(RadioAction::Apply {
                    state: JAZZ,
                    attempt
                })
            );
            // Not read back before the retune had its time.
            assert_eq!(
                sync.step(tick(now + CHECK_INTERVAL_MS, false, Some(JAZZ), Some(ROCK))),
                None
            );
            now += APPLY_SETTLE_MS;
        }
        assert_eq!(
            sync.step(tick(now, false, Some(JAZZ), Some(ROCK))),
            Some(RadioAction::GiveUp(JAZZ))
        );
        assert_eq!(
            sync.step(tick(now + 5_000, false, Some(JAZZ), Some(ROCK))),
            None
        );
        // A new shared state is tried again.
        assert_eq!(
            sync.step(tick(now + 10_000, false, Some(RadioState::Off), Some(ROCK))),
            Some(RadioAction::Apply {
                state: RadioState::Off,
                attempt: 0
            })
        );
    }

    #[test]
    fn a_driver_shares_their_radio_after_settling_and_only_on_change() {
        let mut sync = RadioSync::new();
        // No shared state yet: nothing during the first seconds at the wheel.
        assert_eq!(sync.step(tick(0, true, None, Some(ROCK))), None);
        assert_eq!(sync.step(tick(1_000, true, None, Some(ROCK))), None);
        assert_eq!(
            sync.step(tick(SETTLE_MS, true, None, Some(ROCK))),
            Some(RadioAction::Publish(ROCK))
        );
        // Waiting for the server's echo: not written twice.
        assert_eq!(
            sync.step(tick(SETTLE_MS + 500, true, None, Some(ROCK))),
            None
        );
        assert_eq!(
            sync.step(tick(SETTLE_MS + 1_000, true, Some(ROCK), Some(ROCK))),
            None
        );
        assert_eq!(
            sync.step(tick(
                SETTLE_MS + 1_500,
                true,
                Some(ROCK),
                Some(RadioState::Off)
            )),
            Some(RadioAction::Publish(RadioState::Off))
        );
    }

    #[test]
    fn a_new_driver_adopts_the_cars_radio_then_releases_the_override_before_sharing() {
        let mut sync = RadioSync::new();
        assert_eq!(
            sync.step(tick(0, true, Some(RadioState::Off), Some(ROCK))),
            Some(RadioAction::Apply {
                state: RadioState::Off,
                attempt: 0
            })
        );
        assert_eq!(
            sync.step(tick(
                1_500,
                true,
                Some(RadioState::Off),
                Some(RadioState::Off)
            )),
            None
        );
        assert_eq!(
            sync.step(tick(
                SETTLE_MS,
                true,
                Some(RadioState::Off),
                Some(RadioState::Off)
            )),
            Some(RadioAction::ReleaseOverride)
        );
        // Same as the car's state: nothing to share.
        assert_eq!(
            sync.step(tick(
                SETTLE_MS + 500,
                true,
                Some(RadioState::Off),
                Some(RadioState::Off)
            )),
            None
        );
        // The driver's own change is shared.
        assert_eq!(
            sync.step(tick(
                SETTLE_MS + 1_000,
                true,
                Some(RadioState::Off),
                Some(JAZZ)
            )),
            Some(RadioAction::Publish(JAZZ))
        );
    }

    #[test]
    fn a_passenger_who_takes_the_wheel_starts_a_new_settle_and_releases_their_override() {
        let mut sync = RadioSync::new();
        assert!(matches!(
            sync.step(tick(0, false, Some(ROCK), Some(JAZZ))),
            Some(RadioAction::Apply { .. })
        ));
        assert_eq!(sync.step(tick(2_000, false, Some(ROCK), Some(ROCK))), None);
        // Now at the wheel of the same car.
        assert_eq!(sync.step(tick(3_000, true, Some(ROCK), Some(ROCK))), None);
        assert_eq!(
            sync.step(tick(3_000 + SETTLE_MS, true, Some(ROCK), Some(ROCK))),
            Some(RadioAction::ReleaseOverride)
        );
    }

    #[test]
    fn another_car_or_getting_out_starts_over() {
        let mut sync = RadioSync::new();
        assert_eq!(sync.step(tick(0, true, None, Some(ROCK))), None);
        assert_eq!(
            sync.step(RadioTick {
                car: None,
                ..tick(500, true, None, None)
            }),
            None
        );
        assert!(!sync.due(600, None, false));
        // Back at the wheel: the settle runs again before sharing.
        assert!(sync.due(700, Some((CAR, HANDLE)), true));
        assert_eq!(sync.step(tick(700, true, None, Some(ROCK))), None);
        assert_eq!(
            sync.step(tick(700 + SETTLE_MS, true, None, Some(ROCK))),
            Some(RadioAction::Publish(ROCK))
        );
        // A different car (another engine handle) is a new car too.
        assert!(sync.due(700 + SETTLE_MS + 1, Some((CAR, HANDLE + 1)), true));
    }

    #[test]
    fn unreadable_radios_do_nothing() {
        let mut sync = RadioSync::new();
        assert_eq!(sync.step(tick(0, false, Some(ROCK), None)), None);
        assert_eq!(sync.step(tick(10_000, true, None, None)), None);
    }

    #[test]
    fn checks_are_paced() {
        let mut sync = RadioSync::new();
        assert!(sync.due(0, Some((CAR, HANDLE)), false));
        assert_eq!(sync.step(tick(0, false, Some(ROCK), Some(ROCK))), None);
        assert!(!sync.due(CHECK_INTERVAL_MS - 1, Some((CAR, HANDLE)), false));
        assert!(sync.due(CHECK_INTERVAL_MS, Some((CAR, HANDLE)), false));
        // A seat change is checked at once.
        assert!(sync.due(1, Some((CAR, HANDLE)), true));
    }

    #[test]
    fn applies_turn_the_radio_on_and_tune_or_turn_it_off() {
        let veh = NativeGuid::new(7, 9);
        let hashes = |state, attempt| -> Vec<u64> {
            apply_calls(veh, state, attempt)
                .iter()
                .map(|(h, _)| *h)
                .collect()
        };
        assert_eq!(
            hashes(JAZZ, 0),
            vec![TURN_ENTITY_RADIO_ON, CHANGE_ENTITY_RADIO_STATION]
        );
        assert_eq!(hashes(RadioState::Off, 0), vec![TURN_ENTITY_RADIO_OFF]);
        assert_eq!(
            hashes(RadioState::Off, 1),
            vec![TURN_ENTITY_RADIO_OFF, CHANGE_ENTITY_RADIO_STATION]
        );
        let calls = apply_calls(veh, JAZZ, 0);
        // Entity (two cells), station hash, then the two flags.
        assert_eq!(calls[1].1.as_slice(), &[7, 9, 0xBBBB_0002, 1, 0]);
        assert_eq!(calls[0].1.as_slice(), &[7, 9, 1]);
        let off = apply_calls(veh, RadioState::Off, 1);
        assert_eq!(
            off[1].1.as_slice(),
            &[7, 9, u64::from(OFF_STATION_HASH), 1, 0]
        );
    }
}
