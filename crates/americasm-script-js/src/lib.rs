//! Sandboxed, deterministic **JavaScript-subset** [`ScriptRuntime`] for AmericasM (`runtime = "js"`).
//!
//! Security & performance guarantees:
//! - `#![forbid(unsafe_code)]`, zero heavy external engine dependencies (instant builds!).
//! - Strict step-counter CPU watchdog (`ScriptError::WatchdogTimeout` on infinite loops).
//! - Hard per-VM memory cap (`16 MiB` default) & recursion cap.
//! - Zero `eval`, zero `Function`, zero filesystem/OS/network, prototype-pollution blocked.
//! - Supports `RegisterNetEvent`, `AddEventHandler`, `TriggerEvent`, `TriggerClientEvent`,
//!   `TriggerServerEvent`, `exports.register(name, fn)`, `exports.call(res, name, ...)`,
//!   `onResourceStart`, `onResourceStop`, `print(...)`, `JSON.stringify`/`JSON.parse`,
//!   variables, functions, arrow functions, objects, arrays, conditionals, and loops.

#![forbid(unsafe_code)]

pub mod eval;
pub mod lexer;
pub mod parser;

use std::collections::BTreeMap;
#[cfg(test)]
use std::fs;
use std::time::Instant;

use americasm_resources::{ResourceBundle, TypedEventsManifest};
use americasm_scripting::{
    ResourceMetrics, ScriptError, ScriptEvent, ScriptHostApi, ScriptRuntime, ScriptSide,
    ScriptValue, TypedEventRegistry, ValidatedTypedEvent,
};

pub use eval::{
    ExportBridge, JsHostFunc, JsSandboxConfig, JsValue, js_to_script_value, script_to_js_value,
};

use eval::JsResourceVm;
use parser::parse_program;

/// Sandboxed JS-subset [`ScriptRuntime`] managing isolated per-resource VMs.
pub struct JsScriptRuntime {
    side: ScriptSide,
    config: JsSandboxConfig,
    vms: BTreeMap<String, JsResourceVm>,
    metrics: BTreeMap<String, ResourceMetrics>,
    typed_events: TypedEventRegistry,
}

impl JsScriptRuntime {
    pub fn new(side: ScriptSide, config: JsSandboxConfig) -> Self {
        Self {
            side,
            config,
            vms: BTreeMap::new(),
            metrics: BTreeMap::new(),
            typed_events: TypedEventRegistry::new(),
        }
    }

    pub fn typed_events(&self) -> &TypedEventRegistry {
        &self.typed_events
    }

    /// Registers typed event schemas owned by a non-JS resource (e.g. Lua or WASM) so JS
    /// listeners receiving cross-runtime typed network events decode and validate identically.
    pub fn register_external_typed_events(
        &mut self,
        resource: &str,
        manifest: &TypedEventsManifest,
    ) -> Result<(), ScriptError> {
        self.typed_events.register_resource(resource, manifest)
    }

    /// Removes typed event schemas previously registered via [`Self::register_external_typed_events`].
    pub fn unregister_external_typed_events(&mut self, resource: &str) {
        self.typed_events.unregister_resource(resource);
    }

    pub fn has_resource(&self, name: &str) -> bool {
        self.vms.contains_key(name)
    }

    /// Returns `true` if any loaded JS resource has a local, net, or typed net handler for `name`.
    pub fn has_event_handler(&self, name: &str) -> bool {
        self.vms.values().any(|vm| {
            vm.local_events.get(name).is_some_and(|h| !h.is_empty())
                || vm.net_events.get(name).is_some_and(|h| !h.is_empty())
                || vm.typed_net_events.get(name).is_some_and(|h| !h.is_empty())
        })
    }

    /// Loads a JS resource bundle with an optional cross-runtime export bridge.
    pub fn load_resource_with_bridge(
        &mut self,
        res: &ResourceBundle,
        host: &dyn ScriptHostApi,
        mut bridge: Option<&mut dyn ExportBridge>,
    ) -> Result<(), ScriptError> {
        let name = res.name().to_owned();
        self.typed_events
            .register_resource(&name, &res.manifest.events)?;
        let mut vm = JsResourceVm::new_for_side(name.clone(), self.side, self.config.clone());
        vm.typed_events = res.manifest.events.clone();
        let scripts: Vec<&str> = match self.side {
            ScriptSide::Server => res
                .manifest
                .scripts
                .shared
                .iter()
                .chain(res.manifest.scripts.server.iter())
                .map(String::as_str)
                .collect(),
            ScriptSide::Client => res
                .manifest
                .scripts
                .shared
                .iter()
                .chain(res.manifest.scripts.client.iter())
                .map(String::as_str)
                .collect(),
        };

        let start = Instant::now();
        for rel in scripts {
            let src = match res.read_verified_file(rel) {
                Ok(bytes) => match String::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(_) => {
                        self.typed_events.unregister_resource(&name);
                        return Err(ScriptError::Runtime {
                            resource: name,
                            message: format!("failed to read script '{rel}': not valid UTF-8"),
                        });
                    }
                },
                Err(err) => {
                    self.typed_events.unregister_resource(&name);
                    return Err(err.into());
                }
            };
            let ast = match parse_program(&src) {
                Ok(ast) => ast,
                Err(e) => {
                    self.typed_events.unregister_resource(&name);
                    return Err(ScriptError::Runtime {
                        resource: name,
                        message: format!("syntax error in '{rel}': {e}"),
                    });
                }
            };
            if let Err(err) = vm.exec_program(&ast, host, &mut bridge) {
                self.typed_events.unregister_resource(&name);
                return Err(err);
            }
        }

        let elapsed_us = start.elapsed().as_micros() as u64;
        let mem = vm.estimated_memory_bytes();
        self.vms.insert(name.clone(), vm);
        self.metrics.insert(
            name,
            ResourceMetrics {
                last_tick_us: elapsed_us,
                tick_ema_us: elapsed_us as f64,
                tick_p99_us: elapsed_us,
                warnings: 0,
                throttled_ticks: 0,
                memory_bytes: mem,
            },
        );
        Ok(())
    }

    /// Dispatches an event to all loaded JS VMs with an optional cross-runtime export bridge.
    pub fn dispatch_event_with_bridge(
        &mut self,
        ev: &ScriptEvent,
        host: &dyn ScriptHostApi,
        bridge: Option<&mut dyn ExportBridge>,
    ) -> Result<(), ScriptError> {
        self.dispatch_to(None, ev, host, bridge)
    }

    /// Sends an event only to its owning resource, even when other VMs listen for it.
    pub fn dispatch_event_to_resource(
        &mut self,
        resource: &str,
        ev: &ScriptEvent,
        host: &dyn ScriptHostApi,
    ) -> Result<(), ScriptError> {
        self.dispatch_to(Some(resource), ev, host, None)
    }

    fn dispatch_to(
        &mut self,
        target: Option<&str>,
        ev: &ScriptEvent,
        host: &dyn ScriptHostApi,
        mut bridge: Option<&mut dyn ExportBridge>,
    ) -> Result<(), ScriptError> {
        // Automatically validate network events against any declared typed schema BEFORE
        // invoking any JS handler. Untyped events pass through unchanged.
        let validated: Option<ValidatedTypedEvent> = if ev.source.is_some() {
            let check = match self.side {
                ScriptSide::Server => self
                    .typed_events
                    .validate_inbound_c2s(&ev.name, &ev.args, |perm| {
                        ev.source
                            .is_some_and(|src| host.is_player_ace_allowed(src, perm))
                    }),
                ScriptSide::Client => self.typed_events.validate_inbound_s2c(&ev.name, &ev.args),
            };
            match check {
                Ok(v) => v,
                Err(err) => {
                    host.log(&err.resource, &err.to_string());
                    return Err(err.to_script_error());
                }
            }
        } else {
            None
        };

        // Only local server-originated (`ev.source.is_none()`) `playerConnecting` events receive
        // deferral callbacks so untrusted remote clients can NEVER spoof `playerConnecting` (`SEC-25`).
        let js_args: Vec<JsValue> = if self.side == ScriptSide::Server
            && ev.source.is_none()
            && ev.name == "playerConnecting"
            && ev.args.len() == 3
            && let (
                ScriptValue::Str(player_name),
                ScriptValue::Str(cta_id),
                ScriptValue::Int(token_i64),
            ) = (&ev.args[0], &ev.args[1], &ev.args[2])
            && let Ok(token) = u64::try_from(*token_i64)
        {
            build_connecting_deferral_js_args(player_name, cta_id, token)
        } else if let Some(ref v) = validated {
            v.positional_args.iter().map(script_to_js_value).collect()
        } else {
            ev.args.iter().map(script_to_js_value).collect()
        };
        let typed_js_args: Vec<JsValue> = if let Some(ref v) = validated {
            let mut args = vec![script_to_js_value(&ScriptValue::Map(
                v.named_fields.clone(),
            ))];
            if let Some(src) = ev.source {
                args.push(JsValue::Int(i64::from(src.0)));
            }
            args
        } else {
            js_args.clone()
        };
        let res_names: Vec<String> = match target {
            Some(resource) => vec![resource.to_owned()],
            None => self.vms.keys().cloned().collect(),
        };
        // A failing VM must not stop delivery to the remaining VMs; report the first error.
        let mut first_err: Option<ScriptError> = None;

        for rname in res_names {
            let Some(vm) = self.vms.get_mut(&rname) else {
                continue;
            };
            let handlers = if ev.source.is_some() {
                vm.net_events.get(&ev.name).cloned().unwrap_or_default()
            } else {
                let mut h = vm.local_events.get(&ev.name).cloned().unwrap_or_default();
                if let Some(net_h) = vm.net_events.get(&ev.name) {
                    h.extend(net_h.iter().cloned());
                }
                h
            };
            let typed_handlers = if ev.source.is_some() {
                vm.typed_net_events
                    .get(&ev.name)
                    .cloned()
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            let start = Instant::now();
            for func in handlers {
                if let Err(e) = vm.call_func(&func, js_args.clone(), host, &mut bridge) {
                    first_err.get_or_insert(e);
                    break;
                }
            }
            for func in typed_handlers {
                if let Err(e) = vm.call_func(&func, typed_js_args.clone(), host, &mut bridge) {
                    first_err.get_or_insert(e);
                    break;
                }
            }
            let elapsed_us = start.elapsed().as_micros() as u64;
            if let Some(m) = self.metrics.get_mut(&rname) {
                m.last_tick_us = elapsed_us;
                m.memory_bytes = vm.estimated_memory_bytes();
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Calls an export on a loaded JS resource, allowing cross-runtime export chaining.
    pub fn call_export_with_bridge(
        &mut self,
        resource: &str,
        export: &str,
        args: Vec<ScriptValue>,
        host: &dyn ScriptHostApi,
        mut bridge: Option<&mut dyn ExportBridge>,
    ) -> Result<ScriptValue, ScriptError> {
        let vm = self
            .vms
            .get_mut(resource)
            .ok_or_else(|| ScriptError::ResourceNotLoaded(resource.to_owned()))?;
        let func = vm
            .exports
            .get(export)
            .cloned()
            .ok_or_else(|| ScriptError::ExportNotFound {
                resource: resource.to_owned(),
                export: export.to_owned(),
            })?;
        let js_args: Vec<JsValue> = args.iter().map(script_to_js_value).collect();
        let out = vm.call_func(&func, js_args, host, &mut bridge)?;
        js_to_script_value(&out)
    }
}

impl JsScriptRuntime {
    /// Runs the `setTimeout` / `setInterval` / `setImmediate` callbacks due after `dt_ms` more
    /// milliseconds, in every loaded resource. One failing resource does not stop the others;
    /// the first error is returned.
    pub fn tick_with_bridge(
        &mut self,
        dt_ms: u32,
        host: &dyn ScriptHostApi,
        mut bridge: Option<&mut dyn ExportBridge>,
    ) -> Result<(), ScriptError> {
        let mut first_err = None;
        for (name, vm) in &mut self.vms {
            if vm.pending_timers() == 0 {
                vm.run_timers(dt_ms, host, &mut bridge)?;
                continue;
            }
            let start = Instant::now();
            if let Err(e) = vm.run_timers(dt_ms, host, &mut bridge) {
                host.log(name, &format!("timer callback failed: {e}"));
                first_err.get_or_insert(e);
            }
            if let Some(m) = self.metrics.get_mut(name) {
                m.last_tick_us = start.elapsed().as_micros() as u64;
                m.memory_bytes = vm.estimated_memory_bytes();
            }
        }
        first_err.map_or(Ok(()), Err)
    }
}

impl ScriptRuntime for JsScriptRuntime {
    fn language(&self) -> &'static str {
        "js"
    }

    fn load_resource(
        &mut self,
        res: &ResourceBundle,
        host: &dyn ScriptHostApi,
    ) -> Result<(), ScriptError> {
        self.load_resource_with_bridge(res, host, None)
    }

    fn unload_resource(&mut self, name: &str) -> Result<(), ScriptError> {
        self.vms.remove(name);
        self.metrics.remove(name);
        self.typed_events.unregister_resource(name);
        Ok(())
    }

    fn dispatch_event(
        &mut self,
        ev: &ScriptEvent,
        host: &dyn ScriptHostApi,
    ) -> Result<(), ScriptError> {
        self.dispatch_event_with_bridge(ev, host, None)
    }

    fn call_export(
        &mut self,
        resource: &str,
        export: &str,
        args: Vec<ScriptValue>,
        host: &dyn ScriptHostApi,
    ) -> Result<ScriptValue, ScriptError> {
        self.call_export_with_bridge(resource, export, args, host, None)
    }

    fn tick(&mut self, dt_ms: u32, host: &dyn ScriptHostApi) -> Result<(), ScriptError> {
        self.tick_with_bridge(dt_ms, host, None)
    }

    fn metrics(&self, resource: &str) -> Option<ResourceMetrics> {
        self.metrics.get(resource).cloned()
    }
}

fn build_connecting_deferral_js_args(player_name: &str, cta_id: &str, token: u64) -> Vec<JsValue> {
    let mut deferrals = BTreeMap::new();
    deferrals.insert("defer".to_owned(), JsValue::HostFunc(JsHostFunc::DeferralDefer(token)));
    deferrals.insert(
        "update".to_owned(),
        JsValue::HostFunc(JsHostFunc::DeferralUpdate(token)),
    );
    deferrals.insert("done".to_owned(), JsValue::HostFunc(JsHostFunc::DeferralDone(token)));

    vec![
        JsValue::Str(player_name.into()),
        JsValue::HostFunc(JsHostFunc::DeferralKick(token)),
        JsValue::Object(std::sync::Arc::new(deferrals)),
        JsValue::Str(cta_id.into()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use americasm_proto::{EventTarget, PlayerId};
    use americasm_resources::ResourceCatalog;
    use americasm_scripting::{InMemoryHostApi, OutboundEvent};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_js_resource(name: &str, script: &str) -> (std::path::PathBuf, ResourceBundle) {
        let root = std::env::temp_dir().join(format!(
            "americasm_js_test_{name}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let res_dir = root.join(name);
        fs::create_dir_all(&res_dir).unwrap();
        fs::write(
            res_dir.join("resource.toml"),
            format!(
                "[resource]\nname = \"{name}\"\nversion = \"1.0.0\"\nruntime = \"js\"\n[scripts]\nserver = [\"main.js\"]\n"
            ),
        )
        .unwrap();
        fs::write(res_dir.join("main.js"), script).unwrap();
        let mut catalog = ResourceCatalog::new(&root);
        let (count, errs) = catalog.refresh();
        assert_eq!(count, 1, "errors: {errs:?}");
        let bundle = catalog.start_with_deps(name).unwrap().pop().unwrap();
        (root, bundle)
    }

    #[test]
    fn js_timers_run_on_ticks_and_can_be_cleared() {
        let script = r#"
            let fired = [];
            let ticks = 0;
            setTimeout((tag) => { fired.push(tag); }, 100, "late");
            setImmediate(() => { fired.push("now"); });
            let gone = setTimeout(() => { fired.push("cleared"); }, 10);
            clearTimeout(gone);
            let iv = setInterval(() => {
                ticks += 1;
                if (ticks == 3) { clearInterval(iv); }
            }, 20);
            exports.register("state", () => JSON.stringify({ fired: fired, ticks: ticks }));
        "#;
        let (root, bundle) = make_temp_js_resource("js_timers", script);
        let host = InMemoryHostApi::new();
        let mut rt = JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default());
        rt.load_resource(&bundle, &host).unwrap();
        let state = |rt: &mut JsScriptRuntime| {
            rt.call_export("js_timers", "state", vec![], &host).unwrap()
        };
        assert_eq!(
            state(&mut rt),
            ScriptValue::Str(r#"{"fired":[],"ticks":0}"#.to_owned())
        );
        rt.tick(0, &host).unwrap();
        assert_eq!(
            state(&mut rt),
            ScriptValue::Str(r#"{"fired":["now"],"ticks":0}"#.to_owned())
        );
        for _ in 0..10 {
            rt.tick(20, &host).unwrap();
        }
        assert_eq!(
            state(&mut rt),
            ScriptValue::Str(r#"{"fired":["now","late"],"ticks":3}"#.to_owned())
        );
        assert_eq!(rt.vms["js_timers"].pending_timers(), 0);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn js_runtime_executes_events_exports_json_and_lifecycle() {
        let script = r#"
            let started = "";
            let total = 0;

            onResourceStart((res) => {
                started = res;
                print("started:" + res);
            });

            RegisterNetEvent("shop:buy", function(item, qty) {
                let payload = JSON.stringify({ item: item, qty: qty });
                let parsed = JSON.parse(payload);
                total += parsed.qty;
                TriggerClientEvent("shop:receipt", -1, parsed.item, total);
                TriggerEvent("audit:logged", parsed.item);
            });

            exports.register("sumRange", (n) => {
                let s = 0;
                for (let i = 1; i <= n; i++) {
                    s += i;
                }
                return s;
            });

            exports.register("getStarted", () => started);
        "#;
        let (root, bundle) = make_temp_js_resource("js_shop", script);
        let host = InMemoryHostApi::new();
        let mut rt = JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default());
        rt.load_resource(&bundle, &host).unwrap();

        rt.dispatch_event(
            &ScriptEvent {
                name: "onResourceStart".to_owned(),
                source: None,
                args: vec![ScriptValue::Str("js_shop".to_owned())],
            },
            &host,
        )
        .unwrap();

        assert_eq!(
            rt.call_export("js_shop", "getStarted", vec![], &host)
                .unwrap(),
            ScriptValue::Str("js_shop".to_owned())
        );
        assert_eq!(
            rt.call_export("js_shop", "sumRange", vec![ScriptValue::Int(10)], &host)
                .unwrap(),
            ScriptValue::Int(55)
        );

        rt.dispatch_event(
            &ScriptEvent {
                name: "shop:buy".to_owned(),
                source: Some(PlayerId(1)),
                args: vec![ScriptValue::Str("medkit".to_owned()), ScriptValue::Int(3)],
            },
            &host,
        )
        .unwrap();

        let outbound = host.drain_outbound_events();
        assert!(outbound.iter().any(|e| matches!(
            e,
            OutboundEvent::Client {
                name,
                target: EventTarget::Broadcast,
                ..
            } if name == "shop:receipt"
        )));
        assert!(outbound.iter().any(|e| matches!(
            e,
            OutboundEvent::Local { name, .. } if name == "audit:logged"
        )));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn js_sandbox_aborts_infinite_loops_and_blocks_eval_and_proto_pollution() {
        let host = InMemoryHostApi::new();
        let mut rt = JsScriptRuntime::new(
            ScriptSide::Server,
            JsSandboxConfig {
                step_budget: 2_000,
                hard_budget_us: 1_000,
                max_memory_bytes: 1024 * 1024,
            },
        );

        let (root1, bundle1) = make_temp_js_resource("js_loop", "while (true) {}");
        let err = rt.load_resource(&bundle1, &host).unwrap_err();
        assert!(
            matches!(err, ScriptError::WatchdogTimeout { .. }),
            "expected WatchdogTimeout, got {err:?}"
        );
        let _ = fs::remove_dir_all(&root1);

        let (root2, bundle2) = make_temp_js_resource("js_eval", "eval('1+1');");
        let err = rt.load_resource(&bundle2, &host).unwrap_err();
        assert!(
            matches!(err, ScriptError::SandboxViolation(_)),
            "expected SandboxViolation for eval, got {err:?}"
        );
        let _ = fs::remove_dir_all(&root2);

        let (root3, bundle3) =
            make_temp_js_resource("js_proto", "let o = {}; o.__proto__ = { admin: true };");
        let err = rt.load_resource(&bundle3, &host).unwrap_err();
        assert!(
            matches!(err, ScriptError::SandboxViolation(_)),
            "expected SandboxViolation for __proto__, got {err:?}"
        );
        let _ = fs::remove_dir_all(&root3);
    }

    #[test]
    fn js_i64_min_mod_neg_one_does_not_panic() {
        let script = r#"
            exports.register("rem", () => (-9223372036854775807 - 1) % -1);
        "#;
        let (root, bundle) = make_temp_js_resource("js_rem", script);
        let host = InMemoryHostApi::new();
        let mut rt = JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default());
        rt.load_resource(&bundle, &host).unwrap();
        let out = rt.call_export("js_rem", "rem", vec![], &host).unwrap();
        assert_eq!(out, ScriptValue::Int(0));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn js_deep_unary_and_assignment_chains_return_err_without_stack_overflow() {
        let bangs = format!("let x = {}1;", "!".repeat(20_000));
        assert!(
            parser::parse_program(&bangs).is_err(),
            "20,000 unary `!` must return parse Err without stack overflow"
        );
        let assigns = format!("{}1;", "a = ".repeat(500));
        assert!(
            parser::parse_program(&assigns).is_err(),
            "500 chained assignments must return parse Err"
        );
        let ternaries = format!("{}1", "a ? 1 : ".repeat(500));
        assert!(
            parser::parse_program(&ternaries).is_err(),
            "500 chained ternaries must return parse Err"
        );
    }

    #[test]
    fn js_long_left_associative_chains_are_depth_bounded() {
        // Each loop-built left-nested chain must hit the depth cap instead of building a
        // 200k-deep AST that overflows the native stack on eval or drop.
        let n = 200_000;
        let chains = [
            format!("var x = 1{};", "+1".repeat(n)),
            format!("var x = a{};", "*a".repeat(n)),
            format!("var x = a{};", "||a".repeat(n)),
            format!("var x = a{};", "&&a".repeat(n)),
            format!("var x = a{};", "==a".repeat(n)),
            format!("var x = a{};", "<a".repeat(n)),
            format!("var x = a{};", ".b".repeat(n)),
            format!("var x = a{};", "[0]".repeat(n)),
            format!("var x = f{};", "()".repeat(n)),
            format!("var x = a{};", "++".repeat(n)),
            format!("var x = {}a;", "-".repeat(n)),
        ];
        for src in &chains {
            assert!(
                parser::parse_program(src).is_err(),
                "chain starting {:?} must be rejected",
                &src[..12]
            );
        }
        // Short chains still parse.
        assert!(parser::parse_program(&format!("var x = 1{};", "+1".repeat(40))).is_ok());
        assert!(parser::parse_program("var x = a.b.c.d(1)(2)[3].e;").is_ok());
    }

    #[test]
    fn js_step_budget_bounds_cpu_for_large_live_values() {
        // A 4 MiB string and a ~160k-node nested array stay live. Reading them, scanning them
        // and popping scopes next to them must not cost O(size) per interpreter step.
        let script = r#"
            var s = "x";
            while (s.length < 4000000) { s = s + s; }
            var a = [0, 0, 0, 0, 0, 0, 0, 0];
            for (let i = 0; i < 14; i++) { a = [a, a]; }
            AddEventHandler("spin:read", function() { for (;;) { let t = s; let u = a; } });
            AddEventHandler("spin:len", function() { for (;;) { s.length; } });
            AddEventHandler("spin:scope", function() { for (;;) {} });
        "#;
        let (root, bundle) = make_temp_js_resource("js_cpu_bound", script);
        let host = InMemoryHostApi::new();
        let mut rt = JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default());
        rt.load_resource(&bundle, &host).unwrap();
        for name in ["spin:read", "spin:len", "spin:scope"] {
            let start = Instant::now();
            let err = rt
                .dispatch_event(
                    &ScriptEvent {
                        name: name.to_owned(),
                        source: None,
                        args: vec![],
                    },
                    &host,
                )
                .unwrap_err();
            let elapsed = start.elapsed();
            assert!(
                matches!(err, ScriptError::WatchdogTimeout { .. }),
                "{name}: expected WatchdogTimeout, got {err:?}"
            );
            assert!(
                elapsed.as_millis() < 1_500,
                "{name}: one turn took {elapsed:?}; the step budget does not bound CPU"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn js_shared_values_keep_copy_semantics_and_memory_accounting() {
        let script = r#"
            let a = [1, 2];
            let b = a;
            b.push(3);
            b[0] = 9;
            let o = { k: "v" };
            let p = o;
            p.k = "w";
            p["n"] = a;
            let grow = [];
            exports.register("snapshot", () => JSON.stringify({ a: a, b: b, o: o, p: p }));
            exports.register("grow", () => {
                for (;;) { grow.push("0123456789abcdef0123456789abcdef"); }
            });
            let nest = [];
            exports.register("nest", () => {
                for (;;) { nest = [nest]; }
            });
        "#;
        let (root, bundle) = make_temp_js_resource("js_cow", script);
        let host = InMemoryHostApi::new();
        let mut rt = JsScriptRuntime::new(
            ScriptSide::Server,
            JsSandboxConfig {
                step_budget: 1_000_000,
                hard_budget_us: 100_000,
                max_memory_bytes: 256 * 1024,
            },
        );
        rt.load_resource(&bundle, &host).unwrap();
        assert_eq!(
            rt.call_export("js_cow", "snapshot", vec![], &host).unwrap(),
            ScriptValue::Str(
                r#"{"a":[1,2],"b":[9,2,3],"o":{"k":"v"},"p":{"k":"w","n":[1,2]}}"#.to_owned()
            )
        );
        let err = rt.call_export("js_cow", "grow", vec![], &host).unwrap_err();
        assert!(
            matches!(err, ScriptError::SandboxViolation(_)),
            "in-place push must still be charged against the memory cap, got {err:?}"
        );
        let err = rt.call_export("js_cow", "nest", vec![], &host).unwrap_err();
        assert!(
            matches!(err, ScriptError::SandboxViolation(_)),
            "value nesting must be capped, got {err:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn js_failing_resource_does_not_block_later_resources() {
        let (root_a, bundle_a) = make_temp_js_resource(
            "aaa_bad",
            r#"AddEventHandler("ping", () => { undefinedFn(); });"#,
        );
        let (root_b, bundle_b) = make_temp_js_resource(
            "bbb_good",
            r#"
                let pings = 0;
                AddEventHandler("ping", () => { pings += 1; });
                exports.register("pings", () => pings);
            "#,
        );
        let host = InMemoryHostApi::new();
        let mut rt = JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default());
        rt.load_resource(&bundle_a, &host).unwrap();
        rt.load_resource(&bundle_b, &host).unwrap();
        let res = rt.dispatch_event(
            &ScriptEvent {
                name: "ping".to_owned(),
                source: None,
                args: vec![],
            },
            &host,
        );
        assert!(res.is_err(), "the failing handler's error is still reported");
        assert_eq!(
            rt.call_export("bbb_good", "pings", vec![], &host).unwrap(),
            ScriptValue::Int(1)
        );
        let _ = fs::remove_dir_all(&root_a);
        let _ = fs::remove_dir_all(&root_b);
    }

    #[test]
    fn js_deep_recursion_through_nested_expressions_errors_without_stack_overflow() {
        // 32 nested calls x ~29 nested parentheses each: every level is within the parser
        // and call-depth caps, but together they used to overflow the native stack.
        let mut expr = "f(n - 1)".to_owned();
        for _ in 0..29 {
            expr = format!("1 + ({expr})");
        }
        let script = format!(
            "function f(n) {{ if (n < 1) {{ return 0; }} return {expr}; }}\n\
             exports.register(\"go\", () => f(40));"
        );
        let (root, bundle) = make_temp_js_resource("js_deep_eval", &script);
        // Unoptimized frames are ~10x larger than release ones; give the capped depth room.
        let err = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let host = InMemoryHostApi::new();
                let mut rt = JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default());
                rt.load_resource(&bundle, &host).unwrap();
                rt.call_export("js_deep_eval", "go", vec![], &host).unwrap_err()
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(
            matches!(&err, ScriptError::Runtime { message, .. } if message.contains("evaluation depth")),
            "got {err:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn js_array_join_oom_bomb_is_blocked_before_allocation() {
        let script = r#"
            let s = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            for (let i = 0; i < 8; i++) {
                s = s + s;
            }
            let arr = [];
            for (let j = 0; j < 200; j++) {
                arr.push("x");
            }
            let boom = arr.join(s);
        "#;
        let (root, bundle) = make_temp_js_resource("js_join_bomb", script);
        let host = InMemoryHostApi::new();
        let mut rt = JsScriptRuntime::new(
            ScriptSide::Server,
            JsSandboxConfig {
                step_budget: 50_000,
                hard_budget_us: 100_000,
                max_memory_bytes: 512 * 1024,
            },
        );
        let err = rt.load_resource(&bundle, &host).unwrap_err();
        assert!(
            matches!(err, ScriptError::SandboxViolation(_)),
            "expected SandboxViolation on Array.join OOM bomb, got {err:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn js_long_running_vm_reclaims_memory_across_5000_event_calls() {
        let script = r#"
            let count = 0;
            AddEventHandler("tick:ping", (payload) => {
                let tmp = payload + ":" + payload + ":" + payload + ":" + payload;
                let j = JSON.stringify({ k: tmp, n: count });
                count += 1;
            });
            exports.register("getCount", () => count);
        "#;
        let (root, bundle) = make_temp_js_resource("js_reclaim", script);
        let host = InMemoryHostApi::new();
        // Tight 64 KiB cap; 5,000 calls * ~1 KiB/call = ~5 MiB cumulative if not reclaimed!
        let mut rt = JsScriptRuntime::new(
            ScriptSide::Server,
            JsSandboxConfig {
                step_budget: 50_000,
                hard_budget_us: 100_000,
                max_memory_bytes: 64 * 1024,
            },
        );
        rt.load_resource(&bundle, &host).unwrap();
        let payload = "x".repeat(256);
        for _ in 0..5_000 {
            rt.dispatch_event(
                &ScriptEvent {
                    name: "tick:ping".to_owned(),
                    source: None,
                    args: vec![ScriptValue::Str(payload.clone())],
                },
                &host,
            )
            .unwrap();
        }
        let count = rt
            .call_export("js_reclaim", "getCount", vec![], &host)
            .unwrap();
        assert_eq!(count, ScriptValue::Int(5_000));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn js_convars_and_kvp_parity_isolation_and_client_gating() {
        let host = InMemoryHostApi::new();
        host.set_convar_scoped_value(
            "sv_seed",
            "42",
            americasm_scripting::ConVarScope::Replicated,
        )
        .unwrap();

        let script_a = r#"
            SetConvar("js_priv_secret", "hidden");
            SetConvarReplicated("js_rep_mode", "strict");
            SetConvarServerInfo("js_info_name", "AmericasM JS");

            SetResourceKvp("p:name", "Alice");
            SetResourceKvpInt("p:level", 77);
            SetResourceKvpFloat("p:rate", 1.25);

            exports.register("check", () => {
                let h = StartFindKvp("p:");
                let keys = [];
                while (true) {
                    let k = FindKvp(h);
                    if (k == null) { break; }
                    keys.push(k);
                }
                EndFindKvp(h);
                return {
                    seed: GetConvarInt("sv_seed", 0),
                    mode: GetConvar("js_rep_mode", "none"),
                    info: GetConvar("js_info_name", "none"),
                    name: GetResourceKvpString("p:name"),
                    level: GetResourceKvpInt("p:level"),
                    rate: GetResourceKvpFloat("p:rate"),
                    keys: keys.join(","),
                    deleted: DeleteResourceKvp("p:rate"),
                };
            });
        "#;
        let script_b = r#"
            exports.register("probe", () => {
                return {
                    seesA: GetResourceKvpString("p:name") != null,
                    delA: DeleteResourceKvp("p:name"),
                };
            });
        "#;

        let (root_a, bundle_a) = make_temp_js_resource("js_kvp_a", script_a);
        let (root_b, bundle_b) = make_temp_js_resource("js_kvp_b", script_b);
        let mut rt = JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default());
        rt.load_resource(&bundle_a, &host).unwrap();
        rt.load_resource(&bundle_b, &host).unwrap();

        let out_a = rt.call_export("js_kvp_a", "check", vec![], &host).unwrap();
        let dbg_a = format!("{out_a:?}");
        assert!(dbg_a.contains("Int(42)"), "expected seed 42: {dbg_a}");
        assert!(dbg_a.contains("\"strict\""), "expected strict: {dbg_a}");
        assert!(dbg_a.contains("\"AmericasM JS\""), "expected info: {dbg_a}");
        assert!(dbg_a.contains("\"Alice\""), "expected Alice: {dbg_a}");
        assert!(dbg_a.contains("Int(77)"), "expected 77: {dbg_a}");
        assert!(
            dbg_a.contains("\"p:level,p:name,p:rate\""),
            "expected sorted prefix keys: {dbg_a}"
        );

        // Resource B cannot see or delete Resource A's KVP!
        let out_b = rt.call_export("js_kvp_b", "probe", vec![], &host).unwrap();
        let dbg_b = format!("{out_b:?}");
        assert!(dbg_b.contains("\"seesA\": Bool(false)"), "{dbg_b}");
        assert!(dbg_b.contains("\"delA\": Bool(false)"), "{dbg_b}");

        // ServerOnly convar NEVER replicated
        let rep = host.replicated_convars();
        assert!(rep.contains(&("js_rep_mode".to_owned(), "strict".to_owned())));
        assert!(!rep.iter().any(|(k, _)| k == "js_priv_secret"));

        // Client JS runtime MUST reject SetConvar* with PermissionDenied
        let root_c = std::env::temp_dir().join(format!(
            "americasm_js_cli_cv_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let res_c_dir = root_c.join("js_cli_cv");
        fs::create_dir_all(&res_c_dir).unwrap();
        fs::write(
            res_c_dir.join("resource.toml"),
            "[resource]\nname = \"js_cli_cv\"\nversion = \"1.0.0\"\nruntime = \"js\"\n[scripts]\nclient = [\"client.js\"]\n",
        )
        .unwrap();
        fs::write(
            res_c_dir.join("client.js"),
            r#"SetConvarReplicated("evil", "1");"#,
        )
        .unwrap();
        let bundle_c = ResourceBundle::load_from_dir(&res_c_dir).unwrap();
        let mut cli_rt = JsScriptRuntime::new(ScriptSide::Client, JsSandboxConfig::default());
        let err = cli_rt.load_resource(&bundle_c, &host).unwrap_err();
        assert!(
            matches!(err, ScriptError::PermissionDenied(_)),
            "client JS SetConvar* must be PermissionDenied, got {err:?}"
        );

        let _ = fs::remove_dir_all(&root_a);
        let _ = fs::remove_dir_all(&root_b);
        let _ = fs::remove_dir_all(&root_c);
    }

    #[test]
    fn js_player_connecting_deferrals_and_orphan_mode_and_server_info_aliases() {
        use americasm_proto::NetEntityId;
        use americasm_scripting::{
            CONVAR_GAMETYPE, CONVAR_MAPNAME, ConVarScope, DeferralAction, DeferralKind,
            EntityOrphanMode, ServerWorldOp,
        };

        let host = InMemoryHostApi::new();
        let script = r#"
            let savedDeferral = null;
            let netHadDeferrals = false;

            SetGameType("Roleplay");
            SetMapName("Vice City");
            SetEntityOrphanMode(42, 2);
            SetEntityOrphanMode(43, 1);
            SetEntityOrphanMode(0, 2);

            RegisterNetEvent("playerConnecting", (name, setKick, deferrals, ctaId) => {
                if (typeof deferrals == "object" && deferrals != null && typeof deferrals.defer == "function") {
                    if (name == "Queued") {
                        deferrals.defer();
                        deferrals.update("Checking allowlist...");
                        savedDeferral = deferrals;
                    } else if (name == "Denied") {
                        deferrals.defer();
                        deferrals.done("banned");
                    } else if (name == "Kicked") {
                        setKick("maintenance");
                    }
                } else {
                    netHadDeferrals = false;
                }
            });

            exports.register("release", () => {
                if (savedDeferral != null) {
                    savedDeferral.done();
                    savedDeferral = null;
                    return true;
                }
                return false;
            });
        "#;
        let (root, bundle) = make_temp_js_resource("js_compat_parity", script);
        let mut rt = JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default());
        rt.load_resource(&bundle, &host).unwrap();

        // 1. Verify SetGameType / SetMapName wrote ServerInfo ConVars.
        assert_eq!(host.get_convar(CONVAR_GAMETYPE).as_deref(), Some("Roleplay"));
        assert_eq!(host.get_convar(CONVAR_MAPNAME).as_deref(), Some("Vice City"));
        let scoped = host.convars_scoped_snapshot();
        assert!(scoped.contains(&(
            CONVAR_GAMETYPE.to_owned(),
            "Roleplay".to_owned(),
            ConVarScope::ServerInfo
        )));
        assert!(scoped.contains(&(
            CONVAR_MAPNAME.to_owned(),
            "Vice City".to_owned(),
            ConVarScope::ServerInfo
        )));

        // 2. Verify SetEntityOrphanMode emitted ServerWorldOps (ignoring invalid netId 0).
        let ops = host.drain_world_ops();
        assert_eq!(
            ops,
            vec![
                ServerWorldOp::SetEntityOrphanMode {
                    net_id: NetEntityId(42),
                    mode: EntityOrphanMode::KeepEntity,
                },
                ServerWorldOp::SetEntityOrphanMode {
                    net_id: NetEntityId(43),
                    mode: EntityOrphanMode::DeleteOnOwnerDisconnect,
                },
            ]
        );

        // 3. Deferred allow flow: defer -> update -> async done()
        rt.dispatch_event(
            &ScriptEvent {
                name: "playerConnecting".to_owned(),
                source: None,
                args: vec![
                    ScriptValue::Str("Queued".to_owned()),
                    ScriptValue::Str("cta:aaaa".to_owned()),
                    ScriptValue::Int(101),
                ],
            },
            &host,
        )
        .unwrap();
        assert_eq!(
            host.drain_deferral_actions(),
            vec![
                DeferralAction {
                    token: 101,
                    kind: DeferralKind::Defer,
                },
                DeferralAction {
                    token: 101,
                    kind: DeferralKind::Update("Checking allowlist...".to_owned()),
                },
            ]
        );
        let released = rt.call_export("js_compat_parity", "release", vec![], &host).unwrap();
        assert_eq!(released, ScriptValue::Bool(true));
        assert_eq!(
            host.drain_deferral_actions(),
            vec![DeferralAction {
                token: 101,
                kind: DeferralKind::Done(None),
            }]
        );

        // 4. Deferred reject flow: defer -> done("banned")
        rt.dispatch_event(
            &ScriptEvent {
                name: "playerConnecting".to_owned(),
                source: None,
                args: vec![
                    ScriptValue::Str("Denied".to_owned()),
                    ScriptValue::Str("cta:bbbb".to_owned()),
                    ScriptValue::Int(102),
                ],
            },
            &host,
        )
        .unwrap();
        assert_eq!(
            host.drain_deferral_actions(),
            vec![
                DeferralAction {
                    token: 102,
                    kind: DeferralKind::Defer,
                },
                DeferralAction {
                    token: 102,
                    kind: DeferralKind::Done(Some("banned".to_owned())),
                },
            ]
        );

        // 5. setKickReason flow
        rt.dispatch_event(
            &ScriptEvent {
                name: "playerConnecting".to_owned(),
                source: None,
                args: vec![
                    ScriptValue::Str("Kicked".to_owned()),
                    ScriptValue::Str("cta:cccc".to_owned()),
                    ScriptValue::Int(103),
                ],
            },
            &host,
        )
        .unwrap();
        assert_eq!(
            host.drain_deferral_actions(),
            vec![DeferralAction {
                token: 103,
                kind: DeferralKind::Done(Some("maintenance".to_owned())),
            }]
        );

        // 6. SEC-25: Network-originated `playerConnecting` MUST NOT receive deferral callbacks!
        rt.dispatch_event(
            &ScriptEvent {
                name: "playerConnecting".to_owned(),
                source: Some(PlayerId(7)),
                args: vec![
                    ScriptValue::Str("Queued".to_owned()),
                    ScriptValue::Str("cta:spoof".to_owned()),
                    ScriptValue::Int(104),
                ],
            },
            &host,
        )
        .unwrap();
        assert!(host.drain_deferral_actions().is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn js_runtime_blocks_reserved_system_and_lmp3_event_prefixes() {
        for (tag, script) in [
            ("tce_am", r#"TriggerClientEvent("__am:spoof", -1, 1);"#),
            (
                "tce_lmp3",
                r#"TriggerClientEvent("__americasm:lmp3:scope", -1, 1);"#,
            ),
            ("tse_am", r#"TriggerServerEvent("__AM:spoof", 1);"#),
            (
                "reg_lmp3",
                r#"RegisterNetEvent("__americasm:lmp3:voice", function() {});"#,
            ),
        ] {
            let (root, bundle) = make_temp_js_resource(&format!("js_reserved_{tag}"), script);
            let host = InMemoryHostApi::new();
            let mut rt = JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default());
            let err = rt.load_resource(&bundle, &host).unwrap_err();
            assert!(
                matches!(err, ScriptError::SandboxViolation(_)),
                "expected SandboxViolation for {tag}, got {err:?}"
            );
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn js_typed_events_enforce_ace_local_isolation_and_strict_mode() {
        let root = std::env::temp_dir().join(format!(
            "americasm_js_typed_sec_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let res_dir = root.join("typed_sec");
        fs::create_dir_all(&res_dir).unwrap();
        fs::write(
            res_dir.join("resource.toml"),
            r#"
[resource]
api_version = 2
name = "typed_sec"
version = "1.0.0"
runtime = "js"

[scripts]
server = ["main.js"]

[events]
strict = true
c2s = [
  { name = "sec:action", version = 1, require_permission = "sec.exec", args = [ { name = "code", type = "int", min = 1 } ] }
]
"#,
        )
        .unwrap();
        fs::write(
            res_dir.join("main.js"),
            r#"
let typedHits = 0;
let localHits = 0;

RegisterTypedNetEvent("sec:action", function(payload, src) {
    typedHits = typedHits + payload.code + src;
});
AddEventHandler("sec:action", function(v) {
    localHits = localHits + v;
});
exports("emitUndeclaredClient", function() {
    TriggerTypedClientEvent("sec:undeclared_s2c", -1, { x: 1 });
});
exports("emitUndeclaredServer", function() {
    TriggerTypedServerEvent("sec:undeclared_c2s", { x: 1 });
});
exports("hits", function() {
    return { typed: typedHits, local: localHits };
});
"#,
        )
        .unwrap();

        let mut catalog = ResourceCatalog::new(&root);
        let (count, errs) = catalog.refresh();
        assert_eq!(count, 1, "errs: {errs:?}");
        let bundle = catalog.start_with_deps("typed_sec").unwrap().pop().unwrap();

        let host = InMemoryHostApi::new();
        let mut rt = JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default());
        rt.load_resource(&bundle, &host).expect("load typed_sec");

        // Finding 1: Denied player is rejected with PermissionDenied on direct JsScriptRuntime dispatch.
        let mut fields = BTreeMap::new();
        fields.insert("code".to_owned(), ScriptValue::Int(10));
        let env = americasm_scripting::encode_typed_event_envelope(1, fields);
        let denied = rt
            .dispatch_event(
                &ScriptEvent {
                    name: "sec:action".to_owned(),
                    source: Some(PlayerId(5)),
                    args: vec![env.clone()],
                },
                &host,
            )
            .expect_err("denied player must be blocked by ACE");
        assert!(matches!(denied, ScriptError::PermissionDenied(_)));

        // Finding 2: Local TriggerEvent (source == None) does NOT invoke RegisterTypedNetEvent.
        rt.dispatch_event(
            &ScriptEvent {
                name: "sec:action".to_owned(),
                source: None,
                args: vec![ScriptValue::Int(7)],
            },
            &host,
        )
        .expect("local event runs local AddEventHandler only");
        let hits0 = rt.call_export("typed_sec", "hits", vec![], &host).unwrap();
        if let ScriptValue::Map(m) = hits0 {
            assert_eq!(m.get("typed"), Some(&ScriptValue::Int(0)));
            assert_eq!(m.get("local"), Some(&ScriptValue::Int(7)));
        } else {
            panic!("expected map");
        }

        // Grant verified ACE identity for player 5 -> now direct typed C2S succeeds!
        let mut id_map = BTreeMap::new();
        id_map.insert(PlayerId(5), "cta:0000000000000005".to_owned());
        host.set_player_identifiers(id_map);
        host.ace()
            .lock()
            .unwrap()
            .add_ace("identifier.cta:0000000000000005", "sec.exec", true, None)
            .unwrap();
        rt.dispatch_event(
            &ScriptEvent {
                name: "sec:action".to_owned(),
                source: Some(PlayerId(5)),
                args: vec![env],
            },
            &host,
        )
        .expect("authorized player succeeds");
        let hits1 = rt.call_export("typed_sec", "hits", vec![], &host).unwrap();
        if let ScriptValue::Map(m) = hits1 {
            assert_eq!(m.get("typed"), Some(&ScriptValue::Int(15)));
        } else {
            panic!("expected map");
        }

        // Finding 3: Strict mode rejects undeclared TriggerTypedClientEvent & TriggerTypedServerEvent.
        let err_c = rt
            .call_export("typed_sec", "emitUndeclaredClient", vec![], &host)
            .expect_err("strict mode must reject undeclared client event");
        assert!(matches!(err_c, ScriptError::InvalidPayload(_)));
        let err_s = rt
            .call_export("typed_sec", "emitUndeclaredServer", vec![], &host)
            .expect_err("strict mode must reject undeclared server event");
        assert!(matches!(err_s, ScriptError::InvalidPayload(_)));

        let _ = fs::remove_dir_all(&root);
    }
}
