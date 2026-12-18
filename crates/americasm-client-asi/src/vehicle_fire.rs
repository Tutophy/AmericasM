//! Only the driver reports changes. Copies follow the replicated flag, including on stream-in.
use crate::native_invoker::{NativeCallArgs, NativeGuid, invoke_sync_optional};
use crate::vehicle_condition::{ConditionOp, apply_ops};
use americasm_proto::{BagTarget, BagValue, ClientTransport, NetEntityId, vehicle_ext::veh_status};
use std::collections::HashMap;
use std::time::{Duration, Instant};

const KEY: &str = "veh:burning";
const IS_ENTITY_ON_FIRE: u64 = 0x31DA83C1E4283C8E;
const START_ENTITY_FIRE: u64 = 0x5BB297DD3B238BE7;
const STOP_ENTITY_FIRE: u64 = 0x3BF3E1677C6F8AE2;

#[derive(Default)]
pub(crate) struct VehicleFires {
    next: Option<Instant>,
    cars: HashMap<u32, Fire>,
}

#[derive(Default)]
struct Fire {
    guid: [u64; 2],
    following: bool,
    was_driver: bool,
    retry_at: Option<Instant>,
    reported: Option<bool>,
    wrecked: bool,
}

#[derive(Debug, PartialEq)]
enum Action {
    Report(bool),
    Set(bool),
    Wreck,
}

impl Fire {
    fn plan(
        &mut self,
        driver: bool,
        burning: bool,
        wrecked: bool,
        observed: Option<bool>,
    ) -> Option<Action> {
        if wrecked {
            // Normal remote copies already apply wrecks in world_sync. The driver
            // and recently exited owner publish condition instead of applying it.
            return (self.was_driver && !self.wrecked).then_some(Action::Wreck);
        }
        self.wrecked = false;
        if driver {
            self.was_driver |= burning || observed == Some(true);
            let on = observed?;
            if self.reported.is_none() && burning && !on {
                return Some(Action::Set(true));
            }
            if on == burning && self.reported.is_none() {
                self.reported = Some(on);
            }
            return (self.reported != Some(on)).then_some(Action::Report(on));
        }
        self.reported = None;
        let follow = self.following || burning;
        self.following = burning || (follow && observed != Some(false));
        (follow && observed == Some(!burning)).then_some(Action::Set(burning))
    }
}

fn sync_enabled(driver: bool, setting: Option<&BagValue>) -> bool {
    driver || match setting {
        Some(BagValue::Bool(on)) => *on,
        Some(BagValue::Str(value)) => crate::police_quiet::convar_on(Some(value)),
        _ => true,
    }
}

impl VehicleFires {
    /// # Safety
    /// Called only on the game script thread with this frame's live vehicle GUIDs.
    pub(crate) unsafe fn sync(
        &mut self,
        handles: &HashMap<u32, [u64; 2]>,
        driven: Option<NetEntityId>,
        transport: &mut ClientTransport,
        now: Instant,
    ) {
        if self.next.is_some_and(|next| now < next) {
            return;
        }
        self.next = Some(now + Duration::from_millis(250));
        self.cars
            .retain(|id, car| handles.get(id) == Some(&car.guid));
        for (&raw, &guid) in handles {
            let id = NetEntityId(raw);
            let target = BagTarget::Entity(id);
            let driver = driven == Some(id);
            let burning = transport.get_state_bag(target, KEY) == Some(&BagValue::Bool(true));
            if !driver && !burning && !self.cars.contains_key(&raw) {
                continue;
            }
            let setting = transport.get_state_bag(BagTarget::Global, "__convar:vehicle_fire_copies");
            if !sync_enabled(driver, setting) {
                continue;
            }
            let car = self.cars.entry(raw).or_insert_with(|| Fire {
                guid,
                ..Fire::default()
            });
            let wrecked = transport
                .vehicle_extended(id)
                .is_some_and(|s| s.status & veh_status::WRECKED != 0);
            let veh = NativeGuid(guid);
            let observed = if !wrecked && (driver || burning || car.following) {
                let mut args = crate::native_hashes::args_entity_query(veh);
                unsafe { invoke_sync_optional(IS_ENTITY_ON_FIRE, &mut args) }.map(|v| v.as_bool())
            } else {
                None
            };
            // A seat claim can reach the server after the first fire report.
            if driver && car.reported == Some(burning) {
                car.retry_at = None;
            } else if car.retry_at.is_some_and(|at| now >= at) {
                car.reported = None;
                car.retry_at = None;
            }
            match car.plan(driver, burning, wrecked, observed) {
                Some(Action::Report(on)) => {
                    if transport
                        .set_state_bag(target, KEY, BagValue::Bool(on), true)
                        .is_ok()
                    {
                        car.reported = Some(on);
                        car.retry_at = Some(now + Duration::from_secs(1));
                    }
                }
                Some(Action::Set(on)) => {
                    let mut args = NativeCallArgs::new();
                    args.push_guid(veh);
                    let hash = if on {
                        args.push_f32(1.0).push_i32(0).push_i32(0);
                        START_ENTITY_FIRE
                    } else {
                        args.push_bool(false).push_bool(false);
                        STOP_ENTITY_FIRE
                    };
                    let _ = unsafe { invoke_sync_optional(hash, &mut args) };
                }
                Some(Action::Wreck) => {
                    let mut args = crate::native_hashes::args_entity_query(veh);
                    let dead = unsafe {
                        invoke_sync_optional(crate::native_hashes::IS_ENTITY_DEAD, &mut args)
                    };
                    car.wrecked = dead.is_some_and(|r| r.as_bool())
                        || unsafe { apply_ops(veh, &[ConditionOp::Explode], false) } > 0;
                }
                None => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vehicle_fire_switch_disables_only_copies() {
        assert!(sync_enabled(false, None));
        assert!(sync_enabled(false, Some(&BagValue::Str("on".into()))));
        for off in [
            BagValue::Bool(false),
            BagValue::Str("0".into()),
            BagValue::Str("false".into()),
        ] {
            assert!(!sync_enabled(false, Some(&off)));
            assert!(sync_enabled(true, Some(&off)));
        }
    }

    #[test]
    fn vehicle_fire_reports_edges_and_reconciles_copies() {
        let mut car = Fire::default();
        assert_eq!(car.plan(true, false, false, Some(false)), None);
        assert_eq!(
            car.plan(true, false, false, Some(true)),
            Some(Action::Report(true))
        );
        car.reported = Some(true);
        assert_eq!(car.plan(true, false, false, Some(true)), None);
        assert_eq!(car.plan(true, true, false, None), None);
        assert_eq!(
            car.plan(true, true, false, Some(false)),
            Some(Action::Report(false))
        );
        assert_eq!(
            car.plan(false, true, false, Some(false)),
            Some(Action::Set(true))
        );
        assert_eq!(car.plan(false, true, false, Some(true)), None);
        assert_eq!(
            car.plan(false, false, false, Some(true)),
            Some(Action::Set(false))
        );
        assert_eq!(
            car.plan(false, false, true, Some(false)),
            Some(Action::Wreck)
        );
        car.wrecked = true;
        assert_eq!(car.plan(false, true, true, Some(true)), None);
        let mut late = Fire::default();
        assert_eq!(
            late.plan(false, true, false, Some(false)),
            Some(Action::Set(true))
        );
        assert_eq!(late.plan(false, false, true, None), None);
    }
}
