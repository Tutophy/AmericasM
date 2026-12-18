//! Only operate on cameras this resource created and the game still recognizes.
//! The game script borrowed by the native host can end before the resource does.

use crate::native_table::invoke_camera;
use americasm_proto::{BagTarget, BagValue, StateBagStore};
use americasm_script_lua::{NativeArg, NativeResult};
use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};

const CREATE: u64 = 0x15B9_93B9_A832_0786;
const CREATE_PARAMS: u64 = 0xD81D_29F4_6746_6460;
const EXISTS: u64 = 0x89B0_28FB_EAC5_2BA8;
const COORD: u64 = 0x611B_6219_0611_82BE;
const POINT: u64 = 0xE3C5_BF3D_6B74_C6CB;
const FOV: u64 = 0x7726_2BD6_D899_91A6;
const ACTIVE: u64 = 0x9EC7_FF37_78D6_A435;
const RENDER: u64 = 0x1B6B_D1B0_CCD7_EE98;
const DESTROY: u64 = 0x2802_AEBA_B198_1F49;

// DEFAULT_SCRIPTED_CAMERA is a metadata record key in this title's
// camScriptedCameraMetadata group, not the runtime camScriptedCamera class tag.
const DEFAULT_CAMERA: i64 = 0x0192_86A9;
type CallResult = Result<NativeResult, String>;
static CAMERAS: LazyLock<Mutex<Cameras>> = LazyLock::new(Mutex::default);

pub(crate) fn manages(hash: u64) -> bool {
    matches!(
        hash,
        CREATE | CREATE_PARAMS | COORD | POINT | FOV | ACTIVE | RENDER | DESTROY
    )
}

pub(crate) fn invoke(hash: u64, args: &[NativeArg]) -> CallResult {
    let Some(resource) = americasm_script_lua::calling_resource() else {
        return Ok(NativeResult::default());
    };
    let mut cams = CAMERAS
        .try_lock()
        .map_err(|_| "script cameras unavailable".to_owned())?;
    cams.dispatch(&resource, hash, args, invoke_camera)
}

// Resource teardown can run off the game thread. Revoke ownership now and
// defer all engine calls to the next active script tick, even on disconnect.
pub(crate) fn resource_stopped(resource: &str) {
    if let Ok(mut cams) = CAMERAS.lock() {
        cams.retire(Some(resource));
    }
}

fn enabled(bags: &StateBagStore) -> bool {
    match bags.get(BagTarget::Global, "__convar:script_cameras") {
        None => true,
        Some(BagValue::Bool(on)) => *on,
        Some(BagValue::Str(value)) => crate::police_quiet::convar_on(Some(value)),
        _ => false,
    }
}

pub(crate) fn tick(bags: &StateBagStore) {
    if let Ok(mut cams) = CAMERAS.lock() {
        cams.update(enabled(bags), invoke_camera);
    }
}

#[derive(Default)]
struct Cameras {
    enabled: bool,
    owners: BTreeMap<i64, String>,
    active: Option<i64>,
    rendering: Option<i64>,
    retired: Vec<i64>,
}

impl Cameras {
    fn retire(&mut self, resource: Option<&str>) {
        self.owners.retain(|&id, owner| {
            if resource.is_some_and(|name| name != owner) {
                return true;
            }
            self.retired.push(id);
            false
        });
    }

    fn update(&mut self, enabled: bool, mut call: impl FnMut(u64, &[NativeArg]) -> CallResult) {
        self.enabled = enabled;
        if !enabled {
            self.retire(None);
        }
        while let Some(id) = self.retired.pop() {
            let args = [NativeArg::Int(id), NativeArg::Int(0)];
            if let Err(error) = self.destroy(id, &args, &mut call) {
                crate::diag_log::log("script_camera_cleanup", &error);
            }
            self.forget(id);
        }
    }

    fn activate(&mut self, id: i64) {
        self.active = Some(id);
        // Rendering is global. Once enabled it follows this resource's active
        // camera, so destroying the previous one must not cut back to gameplay.
        if self.rendering.is_some() {
            self.rendering = Some(id);
        }
    }

    fn forget(&mut self, id: i64) {
        self.owners.remove(&id);
        if self.active == Some(id) {
            self.active = None;
        }
        if self.rendering == Some(id) {
            self.rendering = None;
        }
    }

    fn exists(
        id: i64,
        call: &mut impl FnMut(u64, &[NativeArg]) -> CallResult,
    ) -> Result<bool, String> {
        Ok(call(EXISTS, &[NativeArg::Int(id)])?.ret[0] != 0)
    }

    fn destroy(
        &mut self,
        id: i64,
        args: &[NativeArg],
        call: &mut impl FnMut(u64, &[NativeArg]) -> CallResult,
    ) -> CallResult {
        if !Self::exists(id, call)? {
            self.forget(id);
            return Ok(NativeResult::default());
        }
        if self.rendering == Some(id) {
            call(RENDER, &[const { NativeArg::Int(0) }; 6])?;
        }
        let result = call(DESTROY, args)?;
        self.forget(id);
        Ok(result)
    }

    fn dispatch(
        &mut self,
        resource: &str,
        hash: u64,
        args: &[NativeArg],
        mut call: impl FnMut(u64, &[NativeArg]) -> CallResult,
    ) -> CallResult {
        use NativeArg::{Float, Int, Vector};

        let refused = || Ok(NativeResult::default());
        if !self.enabled || resource.is_empty() {
            return refused();
        }
        let finite = |v: &[f32; 3]| v.iter().all(|n| n.is_finite());
        let owns = |id| self.owners.get(&id).is_some_and(|owner| owner == resource);
        let may_activate = self.rendering.is_none_or(owns);
        if matches!(hash, CREATE | CREATE_PARAMS) {
            let active = match (hash, args) {
                (CREATE, [Int(DEFAULT_CAMERA), Int(active)]) => *active != 0,
                (
                    CREATE_PARAMS,
                    [
                        Int(DEFAULT_CAMERA),
                        Vector(pos),
                        Vector(rot),
                        Float(fov),
                        Int(active),
                        Int(_),
                    ],
                ) if finite(pos) && finite(rot) && fov.is_finite() => *active != 0,
                _ => return refused(),
            };
            if active && !may_activate {
                return refused();
            }
            let result = call(hash, args)?;
            let Ok(handle) = i32::try_from(result.ret[0]) else {
                return refused();
            };
            let id = i64::from(handle);
            if id <= 0 || !Self::exists(id, &mut call)? {
                return refused();
            }
            self.owners.insert(id, resource.to_owned());
            if active {
                self.activate(id);
            }
            return Ok(result);
        }

        // RenderScriptCams takes six scalar slots and no handle. Only the
        // resource rendering the current view may switch it off.
        let id = match (hash, args) {
            (RENDER, [Int(on), Int(_), Int(_), Int(_), Int(_), Int(_)]) => {
                if *on == 0 {
                    self.rendering
                } else if may_activate {
                    self.active
                } else {
                    None
                }
            }
            (COORD, [Int(id), Vector(pos), Int(_)]) | (POINT, [Int(id), Vector(pos)])
                if finite(pos) =>
            {
                Some(*id)
            }
            (FOV, [Int(id), Float(fov)]) if fov.is_finite() => Some(*id),
            (ACTIVE, [Int(id), Int(on)]) if *on == 0 || may_activate => Some(*id),
            (DESTROY, [Int(id), Int(_)]) => Some(*id),
            _ => None,
        };
        let Some(id) = id.filter(|&id| owns(id)) else {
            return refused();
        };
        if hash == DESTROY {
            return self.destroy(id, args, &mut call);
        }
        if !Self::exists(id, &mut call)? {
            self.forget(id);
            return refused();
        }
        let result = call(hash, args)?;
        match (hash, args) {
            (ACTIVE, [_, Int(0)]) if self.active == Some(id) => self.active = None,
            (ACTIVE, [_, Int(on)]) if *on != 0 => self.activate(id),
            (RENDER, [Int(on), ..]) => self.rendering = (*on != 0).then_some(id),
            _ => {}
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use NativeArg::{Float, Int, Vector};

    fn result(value: u64) -> NativeResult {
        NativeResult {
            ret: [value, 0, 0, 0],
            ..NativeResult::default()
        }
    }

    #[test]
    fn script_camera_guard_refuses_unknown_keys_invalid_handles_and_orphan_render() {
        let mut cams = Cameras::default();
        let mut calls = Vec::new();
        let mut native = |hash, _: &[NativeArg]| {
            calls.push(hash);
            Ok(result(7))
        };
        let create = [Int(0x0192_86A9), Int(1)];
        assert_eq!(
            cams.dispatch("shop", CREATE, &create, &mut native)
                .unwrap()
                .ret[0],
            0
        );
        cams.enabled = true;
        for hash in [CREATE, CREATE_PARAMS] {
            let args = [Int(0x1234_5678), Int(1)];
            assert_eq!(
                cams.dispatch("shop", hash, &args, &mut native).unwrap().ret[0],
                0
            );
        }
        for id in [0, -1, 13] {
            for (hash, args) in [
                (COORD, vec![Int(id), Vector([1.0; 3]), Int(0)]),
                (POINT, vec![Int(id), Vector([2.0; 3])]),
                (FOV, vec![Int(id), Float(45.0)]),
                (ACTIVE, vec![Int(id), Int(1)]),
                (DESTROY, vec![Int(id), Int(0)]),
            ] {
                cams.dispatch("shop", hash, &args, &mut native).unwrap();
            }
        }
        let render = [Int(1), Int(0), Int(0), Int(1), Int(0), Int(0)];
        cams.dispatch("shop", RENDER, &render, &mut native).unwrap();
        assert!(
            calls.is_empty(),
            "invalid inputs reached game handlers: {calls:?}"
        );
    }

    #[test]
    fn script_camera_guard_checks_owner_existence_and_six_render_slots() {
        let mut cams = Cameras {
            enabled: true,
            ..Default::default()
        };
        let mut calls = Vec::new();
        let mut run = |who, hash, args: &[NativeArg], exists: bool| {
            cams.dispatch(who, hash, args, |target, _| {
                calls.push(target);
                Ok(result(if target == EXISTS {
                    u64::from(exists)
                } else {
                    42
                }))
            })
            .unwrap()
        };
        assert_eq!(
            run("shop", CREATE, &[Int(0x0192_86A9), Int(0)], true).ret[0],
            42
        );
        run("other", ACTIVE, &[Int(42), Int(1)], true);
        run("shop", ACTIVE, &[Int(42), Int(1)], true);
        let render = [Int(1), Int(0), Int(0), Int(1), Int(0), Int(0)];
        run("shop", RENDER, &render[..5], true);
        run("other", RENDER, &render, true);
        run("shop", RENDER, &render, true);
        run("shop", FOV, &[Int(42), Float(50.0)], false);
        run("shop", ACTIVE, &[Int(42), Int(1)], true);
        run("shop", RENDER, &render, true);
        assert!(calls.contains(&EXISTS));
        calls.retain(|&h| h != EXISTS);
        assert_eq!(calls, [CREATE, ACTIVE, RENDER]);
    }

    #[test]
    fn script_camera_guard_stops_rendering_before_destroy_and_forgets_the_handle() {
        let mut cams = Cameras {
            enabled: true,
            ..Default::default()
        };
        let mut calls = Vec::new();
        let mut native = |hash, args: &[NativeArg]| {
            if hash == EXISTS {
                return Ok(result(1));
            }
            calls.push((hash, args.to_vec()));
            Ok(result(12))
        };
        let render = vec![Int(1), Int(0), Int(0), Int(1), Int(0), Int(0)];
        for (hash, args) in [
            (CREATE, vec![Int(0x0192_86A9), Int(0)]),
            (COORD, vec![Int(12), Vector([2.0; 3]), Int(0)]),
            (POINT, vec![Int(12), Vector([1.0; 3])]),
            (FOV, vec![Int(12), Float(45.0)]),
            (ACTIVE, vec![Int(12), Int(1)]),
            (RENDER, render),
            (DESTROY, vec![Int(12), Int(0)]),
            (ACTIVE, vec![Int(12), Int(1)]),
        ] {
            cams.dispatch("shop", hash, &args, &mut native).unwrap();
        }
        assert_eq!(
            calls.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
            [CREATE, COORD, POINT, FOV, ACTIVE, RENDER, RENDER, DESTROY]
        );
        assert_eq!(calls[6].1.len(), 6);
        assert_eq!(calls[6].1[0], Int(0));
    }

    #[test]
    fn script_camera_guard_keeps_rendering_when_the_previous_camera_is_destroyed() {
        let mut cams = Cameras {
            enabled: true,
            ..Default::default()
        };
        let mut next = 0;
        let mut rendered = Vec::new();
        let mut call = |h, args: &[NativeArg]| {
            if h == CREATE {
                next += 1;
                return Ok(result(next));
            }
            if h == RENDER {
                rendered.push(args[0].clone());
            }
            Ok(result(1))
        };
        for active in [1, 0] {
            cams.dispatch(
                "shop",
                CREATE,
                &[Int(DEFAULT_CAMERA), Int(active)],
                &mut call,
            )
            .unwrap();
        }
        let on = [Int(1), Int(0), Int(0), Int(1), Int(0), Int(0)];
        cams.dispatch("shop", RENDER, &on, &mut call).unwrap();
        cams.dispatch("shop", ACTIVE, &[Int(2), Int(1)], &mut call)
            .unwrap();
        cams.dispatch("shop", DESTROY, &[Int(1), Int(0)], &mut call)
            .unwrap();
        assert_eq!(rendered, [Int(1)]);
        assert_eq!(cams.rendering, Some(2));
    }

    #[test]
    fn script_camera_guard_returns_zero_for_failed_creation() {
        let mut cams = Cameras {
            enabled: true,
            ..Default::default()
        };
        for invalid in [0, u64::MAX, u64::from(u32::MAX), 14] {
            let value = cams
                .dispatch("shop", CREATE, &[Int(0x0192_86A9), Int(1)], |h, _| {
                    Ok(result(if h == EXISTS { 0 } else { invalid }))
                })
                .unwrap();
            assert_eq!(value.ret[0], 0);
        }
    }

    #[test]
    fn script_camera_guard_defaults_on_and_retires_stopped_or_disabled_resources() {
        let mut bags = StateBagStore::new();
        let mut cams = Cameras::default();
        let mut next = 10;
        let mut destroyed = Vec::new();
        let mut native = |hash, args: &[NativeArg]| {
            if hash == CREATE {
                next += 1;
                return Ok(result(next));
            }
            if hash == DESTROY {
                destroyed.push(args[0].clone());
            }
            Ok(result(1))
        };
        assert!(enabled(&bags));
        cams.update(enabled(&bags), &mut native);
        let args = [Int(DEFAULT_CAMERA), Int(0)];
        cams.dispatch("shop", CREATE, &args, &mut native).unwrap();
        cams.dispatch("garage", CREATE, &args, &mut native).unwrap();
        cams.retire(Some("shop"));
        assert!(!cams.owners.contains_key(&11));
        assert!(cams.owners.contains_key(&12));
        cams.update(true, &mut native);
        bags.apply_authoritative(
            BagTarget::Global,
            "__convar:script_cameras",
            BagValue::Str("false".into()),
            true,
        );
        cams.update(enabled(&bags), &mut native);
        assert_eq!(
            cams.dispatch("shop", CREATE, &args, &mut native)
                .unwrap()
                .ret[0],
            0
        );
        assert!(cams.owners.is_empty());
        assert_eq!(destroyed, [Int(11), Int(12)]);
    }

    #[test]
    fn script_camera_guard_blocks_unowned_calls_at_the_native_entry_point() {
        let refused = crate::native_table::invoke(CREATE, &[Int(0x1234_5678), Int(1)], false, 1);
        assert_eq!(refused.unwrap(), NativeResult::default());
        for hash in [CREATE_PARAMS, ACTIVE, COORD, POINT, FOV, RENDER, DESTROY] {
            assert_eq!(
                crate::native_table::invoke(hash, &[Int(0)], false, 1).unwrap(),
                NativeResult::default()
            );
        }
    }
}
