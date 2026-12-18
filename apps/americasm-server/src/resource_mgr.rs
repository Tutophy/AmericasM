//! Server-side resource lifecycle & sandboxed Lua 5.4 script manager.
//!
//! Coordinates [`ResourceCatalog`] (`start`/`stop`/`restart`/`ensure`/`refresh`),
//! [`LuaScriptRuntime`], hot-reload BLAKE3 diffs, and tick-boundary flushing of
//! outbound script NetEvents and coalesced State Bag writes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use americasm_proto::{
    AsiReleaseSignature, BagTarget, BagValue, PlayerId, PlayerIdentity, ShopZone, StateBagStore,
    decode_ed25519_pubkey_hex, sign_asi_bytes, verify_asi_bytes,
};
use americasm_resources::{
    ManifestDiff, ResourceBundle, ResourceCatalog, ResourceError, Semver, parse_resource_toml,
};
use americasm_script_js::{JsSandboxConfig, JsScriptRuntime};
use americasm_script_lua::LuaScriptRuntime;
use americasm_script_lua::sandbox::LuaSandboxConfig;
use americasm_script_wasm::{WasmSandboxConfig, WasmScriptRuntime};
use americasm_scripting::{
    AceEngine, CapabilityPolicy, DbBridge, DeferralAction, EVENT_NET_EVENT_RATE_LIMITED,
    EconomyBridge, HttpBridge, InMemoryHostApi, NetEventVerdict, OutboundEvent,
    PersistentTaskBridge, ResourceMetrics, RoutingBucketOp,
    ScriptError, ScriptEvent, ScriptHostApi, ScriptRuntime, ScriptSide, ScriptValue, ServerWorldOp,
    TypedEventRegistry, decode_script_args, resource_db_table_prefix,
};

pub use americasm_resources::bundle_tree::compute_bundle_tree_manifest_bytes;
use americasm_resources::bundle_tree::{collect_bundle_tree_hashes, encode_bundle_tree_entries};

/// Signs the full resource bundle tree in `root_dir` and writes `resource.toml.sig.json`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn sign_resource_bundle(
    root_dir: &Path,
    version: &str,
    signer: &PlayerIdentity,
) -> Result<AsiReleaseSignature, String> {
    let tree_bytes = compute_bundle_tree_manifest_bytes(root_dir)
        .map_err(|e| format!("bundle hash failed: {e}"))?;
    let sig = sign_asi_bytes(&tree_bytes, "resource.toml", version, signer)
        .map_err(|e| format!("bundle sign failed: {e}"))?;
    let sidecar_path = root_dir.join("resource.toml.sig.json");
    sig.save_json(&sidecar_path)
        .map_err(|e| format!("failed to write sidecar: {e}"))?;
    Ok(sig)
}

/// Built-in reliable NetEvent name broadcast on resource hot-reload with BLAKE3 delta JSON.
pub const EVENT_RESOURCE_HOT_RELOAD: &str = "cta:resource_hot_reload";

/// Built-in reliable NetEvent name broadcast when a single resource is stopped live so
/// connected clients unload ONLY that resource without disconnecting.
pub const EVENT_RESOURCE_STOPPED: &str = "cta:resource_stopped";

/// Player flags by which a script takes responsibility for bringing a dead player back.
pub(crate) const RESPAWN_FLAGS: [&str; 2] = ["player:downed", "death:respawnPending"];

/// Result of flushing script side-effects at a tick or command boundary.
#[derive(Default)]
pub struct ScriptFlush {
    pub outbound_events: Vec<OutboundEvent>,
    pub dirty_state_bags: Vec<(BagTarget, String, BagValue, bool)>,
    /// `(player, key, private)` from `SetPlayerStatePrivate`, applied with `dirty_state_bags`.
    pub private_state_keys: Vec<(PlayerId, String, bool)>,
    pub routing_bucket_ops: Vec<RoutingBucketOp>,
    pub world_ops: Vec<ServerWorldOp>,
    pub deferral_actions: Vec<DeferralAction>,
    pub replicated_convars: Vec<(String, String)>,
    pub instance_env_ops: Vec<americasm_scripting::instance_world_api::QueuedInstanceEnvOp>,
    pub instance_var_ops: Vec<americasm_scripting::instance_world_api::QueuedInstanceVarOp>,
    pub presentation_ops: Vec<americasm_scripting::PresentationScriptOp>,
    pub unloaded_resources: Vec<String>,
    pub logs: Vec<(String, String)>,
}

/// Script engine runtime selected by `[resource].runtime` in `resource.toml` (defaults to Lua).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ResourceRuntimeKind {
    Lua,
    Js,
    Wasm,
}

/// `node` lists the resources whose JavaScript runs with Node.js: they load as Lua resources
/// (their `.js` server scripts go to Node over the Lua API), whether their manifest says
/// `runtime = "js"` (as FiveM imports do) or `"node"`. A `"node"` resource that is not listed is
/// refused before loading unless the operator explicitly allows it.
fn detect_resource_runtime(
    bundle: &ResourceBundle,
    node: &BTreeSet<String>,
) -> Result<ResourceRuntimeKind, ScriptError> {
    let manifest_path = bundle.root_dir.join("resource.toml");
    let Ok(text) = std::fs::read_to_string(&manifest_path) else {
        return Ok(ResourceRuntimeKind::Lua);
    };
    let mut in_resource_section = false;
    for raw in text.trim_start_matches('\u{FEFF}').lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_resource_section = line[1..line.len() - 1]
                .trim()
                .eq_ignore_ascii_case("resource");
            continue;
        }
        if in_resource_section
            && let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("runtime")
        {
            let cleaned = v
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            return match cleaned.as_str() {
                "" | "lua" => Ok(ResourceRuntimeKind::Lua),
                "js" | "javascript" if node.contains(bundle.name()) => Ok(ResourceRuntimeKind::Lua),
                "js" | "javascript" => Ok(ResourceRuntimeKind::Js),
                "node" | "nodejs" if node.contains(bundle.name()) => Ok(ResourceRuntimeKind::Lua),
                "node" | "nodejs" => Err(ScriptError::Runtime {
                    resource: bundle.name().to_owned(),
                    message: "runtime 'node' requires an entry in allow_node_resources".to_owned(),
                }),
                "wasm" | "webassembly" => Ok(ResourceRuntimeKind::Wasm),
                other => Err(ScriptError::Runtime {
                    resource: bundle.name().to_owned(),
                    message: format!(
                        "unsupported resource runtime '{other}' (expected lua, js, node, or wasm)"
                    ),
                }),
            };
        }
    }
    Ok(ResourceRuntimeKind::Lua)
}

/// Where compiled TypeScript is kept: `cache/typescript` next to the resources folder.
pub fn typescript_cache_dir(resources_dir: &Path) -> PathBuf {
    let dir = std::path::absolute(resources_dir).unwrap_or_else(|_| resources_dir.to_path_buf());
    dir.parent()
        .unwrap_or(&dir)
        .join("cache")
        .join("typescript")
}

/// Compiles a resource's `.ts` and `.tsx` scripts to Lua as it starts (a catalog step), and
/// writes the files editors need next to them.
#[derive(Clone)]
struct TypeScriptStep {
    compiler: Arc<americasm_typescript::ResourceCompiler>,
    /// `allow_node_resources`: their server scripts stay TypeScript, for Node.
    node: Arc<std::sync::RwLock<BTreeSet<String>>>,
    /// The resources the last start saw, for [`Self::prewarm`].
    others: Arc<Mutex<BTreeMap<String, ResourceBundle>>>,
}

impl TypeScriptStep {
    fn new(dir: PathBuf, reuse: bool, node: Arc<std::sync::RwLock<BTreeSet<String>>>) -> Self {
        Self {
            compiler: Arc::new(americasm_typescript::ResourceCompiler::new(dir, reuse)),
            node,
            others: Arc::default(),
        }
    }

    fn compile(
        &self,
        bundle: &mut ResourceBundle,
        others: &BTreeMap<String, ResourceBundle>,
        starting: bool,
    ) -> Result<Option<americasm_typescript::Report>, americasm_resources::ResourceError> {
        let node = self.node.read().unwrap_or_else(|e| e.into_inner()).clone();
        if bundle.typescript_scripts().is_empty()
            || !matches!(
                detect_resource_runtime(bundle, &node),
                Ok(ResourceRuntimeKind::Lua)
            )
        {
            return Ok(None);
        }
        if starting {
            // A failed start still needs the same export types when the watcher retries.
            *self.others.lock().unwrap_or_else(|e| e.into_inner()) = others.clone();
            if let Err(err) = americasm_typescript::write_editor_files(bundle, others) {
                tracing::warn!(resource = %bundle.name(), %err, "could not write the TypeScript editor files");
            }
        }
        let server_runs_node = node.contains(bundle.name());
        self.compiler
            .compile(bundle, others, server_runs_node)
            .map(Some)
    }

    fn catalog_step(self) -> americasm_resources::PrepareBundle {
        Box::new(move |bundle, others| {
            if let Some(report) = self.compile(bundle, others, true)? {
                let name = bundle.name();
                for d in &report.warnings {
                    tracing::warn!("{name}/{d}");
                }
                for line in report.lines(name).into_iter().skip(report.warnings.len()) {
                    tracing::info!("{line}");
                }
            }
            Ok(())
        })
    }

    /// Compiles the resource in `root` off the game loop, so that restarting it right after finds
    /// its Lua ready instead of compiling during a tick.
    fn prewarm(&self, root: &Path) {
        let Ok(mut bundle) = ResourceBundle::load_from_dir(root) else {
            return;
        };
        let others = self.others.lock().unwrap_or_else(|e| e.into_inner()).clone();
        // Errors are reported by the restart itself.
        let _ = self.compile(&mut bundle, &others, false);
    }
}

/// Name a Lua export sees as `GetInvokingResource()` for a cross-runtime call: the calling
/// JS/WASM resource, or the runtime tag (`@js` / `@wasm`) if the runtime did not name one.
fn bridge_invoker<'a>(caller: &'a str, runtime_tag: &'a str) -> &'a str {
    if caller.is_empty() {
        runtime_tag
    } else {
        caller
    }
}

/// Runs C# only for the resources `allow_csharp_resources` names.
struct CsAllowList {
    allowed: std::collections::BTreeSet<String>,
    loader: americasm_script_cs::CsLoader,
}

impl americasm_script_lua::AssemblyLoader for CsAllowList {
    fn load(
        &self,
        resource: &str,
        root_dir: &Path,
        lua: &mlua::Lua,
        dlls: &[PathBuf],
    ) -> Result<Box<dyn std::any::Any + Send>, String> {
        if !self.allowed.contains(resource) {
            return Err(format!(
                "{resource} is not in allow_csharp_resources, so its C# does not run"
            ));
        }
        self.loader.load(resource, root_dir, lua, dlls)
    }
}

/// Runs JavaScript with Node.js only for the resources `allow_node_resources` names.
struct NodeAllowList {
    allowed: BTreeSet<String>,
    loader: americasm_script_node::NodeLoader,
}

impl americasm_script_lua::AssemblyLoader for NodeAllowList {
    fn load(
        &self,
        resource: &str,
        root_dir: &Path,
        lua: &mlua::Lua,
        scripts: &[PathBuf],
    ) -> Result<Box<dyn std::any::Any + Send>, String> {
        if !self.allowed.contains(resource) {
            return Err(format!(
                "{resource} has JavaScript server scripts for Node.js but is not in allow_node_resources, so it does not run"
            ));
        }
        self.loader.load(resource, root_dir, lua, scripts)
    }
}

/// Manages discovered/running server resources and their sandboxed Lua 5.4, JS, and WASM VMs.
pub struct ResourceManager {
    catalog: ResourceCatalog,
    runtime: LuaScriptRuntime,
    /// Fraction of a millisecond left after the last tick, in units of 1 / tick_rate_hz.
    script_ms_remainder: u32,
    js_runtime: JsScriptRuntime,
    wasm_runtime: WasmScriptRuntime,
    /// Resources whose JavaScript runs with Node.js (`allow_node_resources`).
    node_resources: BTreeSet<String>,
    /// The same, for the TypeScript compile step, which runs inside the catalog.
    node_for_typescript: Arc<std::sync::RwLock<BTreeSet<String>>>,
    typescript: TypeScriptStep,
    resource_runtimes: HashMap<String, ResourceRuntimeKind>,
    host: InMemoryHostApi,
    require_signed_resources: bool,
    trusted_signing_pubkeys: Vec<[u8; 32]>,
    /// Highest signed version started per resource (audit sig-03 rollback floor).
    signed_version_floor: BTreeMap<String, Semver>,
    /// Where the floor is persisted; `None` keeps it in memory only.
    signed_version_floor_path: Option<PathBuf>,
    /// Registry of optional typed network event schemas declared in `resource.toml` (`[events]`).
    typed_events: TypedEventRegistry,
    /// Resources unloaded since the last `drain_flush()` (used to cancel F11 presentations).
    unloaded_resources: Vec<String>,
}

/// The server's file cache next to its resources folder: `<server>\cache\files\hashes.tsv`.
pub fn file_hash_cache_path(resources_dir: &Path) -> PathBuf {
    resources_dir
        .parent()
        .unwrap_or(resources_dir)
        .join("cache")
        .join("files")
        .join("hashes.tsv")
}

impl ResourceManager {
    /// Keeps resource file hashes in `cache` between runs (see
    /// [`americasm_resources::file_hash_cache`]).
    pub fn set_file_hash_cache(&mut self, cache: americasm_resources::file_hash_cache::FileHashCache) {
        self.catalog.set_file_hash_cache(cache);
    }

    pub fn new(resources_dir: impl Into<PathBuf>, sandbox: LuaSandboxConfig) -> Self {
        let host = InMemoryHostApi::new();
        host.watch_player_flags(&RESPAWN_FLAGS);
        let resources_dir: PathBuf = resources_dir.into();
        let node_for_typescript = Arc::default();
        let typescript = TypeScriptStep::new(
            typescript_cache_dir(&resources_dir),
            true,
            Arc::clone(&node_for_typescript),
        );
        let mut catalog = ResourceCatalog::new(&resources_dir);
        catalog.set_prepare(typescript.clone().catalog_step());
        Self {
            catalog,
            runtime: LuaScriptRuntime::new(ScriptSide::Server, sandbox),
            script_ms_remainder: 0,
            js_runtime: JsScriptRuntime::new(ScriptSide::Server, JsSandboxConfig::default()),
            wasm_runtime: WasmScriptRuntime::new(ScriptSide::Server, WasmSandboxConfig::default()),
            node_resources: BTreeSet::new(),
            node_for_typescript,
            typescript,
            resource_runtimes: HashMap::new(),
            host,
            require_signed_resources: false,
            trusted_signing_pubkeys: Vec::new(),
            signed_version_floor: BTreeMap::new(),
            signed_version_floor_path: None,
            typed_events: TypedEventRegistry::new(),
            unloaded_resources: Vec::new(),
        }
    }

    /// Updates the read-through F10 instance variable cache exposed to server scripts.
    pub fn sync_instance_var(&self, bucket: u32, key: &str, value: Option<BagValue>) {
        self.host.sync_instance_var(bucket, key, value);
    }

    /// Clears all cached F10 instance variables for `bucket`.
    pub fn clear_instance_vars_bucket(&self, bucket: u32) {
        self.host.clear_instance_vars_bucket(bucket);
    }

    /// Returns the runtime registry of declared typed network event schemas and validation metrics.
    pub fn typed_events(&self) -> &TypedEventRegistry {
        &self.typed_events
    }

    /// Returns the runtime language backing a currently loaded resource, if any.
    pub fn resource_runtime_kind(&self, name: &str) -> Option<ResourceRuntimeKind> {
        self.resource_runtimes.get(name).copied()
    }

    fn dispatch_event_all(&mut self, ev: &ScriptEvent) -> Result<(), ScriptError> {
        self.dispatch_event_for_group_split(ev, ev, None)
    }

    fn dispatch_event_all_split(
        &mut self,
        lua_wasm_ev: &ScriptEvent,
        js_ev: &ScriptEvent,
    ) -> Result<(), ScriptError> {
        self.dispatch_event_for_group_split(lua_wasm_ev, js_ev, None)
    }

    fn dispatch_event_for_group(
        &mut self,
        ev: &ScriptEvent,
        starting: Option<&[String]>,
    ) -> Result<(), ScriptError> {
        self.dispatch_event_for_group_split(ev, ev, starting)
    }

    fn dispatch_event_for_group_split(
        &mut self,
        lua_wasm_ev: &ScriptEvent,
        js_ev: &ScriptEvent,
        starting: Option<&[String]>,
    ) -> Result<(), ScriptError> {
        // Existing observers still receive lifecycle events, but their errors must neither
        // veto the new group nor hide an initialization error in another Lua VM.
        let relevant = |err: &ScriptError| match err {
            ScriptError::Runtime { resource, .. }
            | ScriptError::WatchdogTimeout { resource, .. } => {
                starting.is_none_or(|names| names.contains(resource))
            }
            _ => true,
        };
        let mut first_err = match self
            .runtime
            .dispatch_event_cancellable_detailed(lua_wasm_ev, &self.host)
        {
            Ok((_, errors)) => errors.into_iter().find(relevant),
            Err(err) => Some(err),
        };

        {
            let lua_rt = &mut self.runtime;
            let wasm_rt = &mut self.wasm_runtime;
            let host = &self.host;
            let runtimes = &self.resource_runtimes;
            let mut bridge =
                |caller: &str, target_res: &str, export_name: &str, args: Vec<ScriptValue>| {
                    match runtimes
                        .get(target_res)
                        .copied()
                        .unwrap_or(ResourceRuntimeKind::Lua)
                    {
                        ResourceRuntimeKind::Lua => lua_rt.call_export_from(
                            Some(bridge_invoker(caller, "@js")),
                            target_res,
                            export_name,
                            args,
                            host,
                        ),
                        ResourceRuntimeKind::Wasm => {
                            wasm_rt.call_export(target_res, export_name, args, host)
                        }
                        ResourceRuntimeKind::Js => Err(ScriptError::ExportNotFound {
                            resource: target_res.to_owned(),
                            export: export_name.to_owned(),
                        }),
                    }
                };
            if let Err(e) = self
                .js_runtime
                .dispatch_event_with_bridge(js_ev, host, Some(&mut bridge))
                && first_err.is_none()
                && relevant(&e)
            {
                first_err = Some(e);
            }
        }

        {
            let lua_rt = &mut self.runtime;
            let js_rt = &mut self.js_runtime;
            let host = &self.host;
            let runtimes = &self.resource_runtimes;
            let mut bridge =
                |caller: &str, target_res: &str, export_name: &str, args: Vec<ScriptValue>| {
                    match runtimes
                        .get(target_res)
                        .copied()
                        .unwrap_or(ResourceRuntimeKind::Lua)
                    {
                        ResourceRuntimeKind::Lua => lua_rt.call_export_from(
                            Some(bridge_invoker(caller, "@wasm")),
                            target_res,
                            export_name,
                            args,
                            host,
                        ),
                        ResourceRuntimeKind::Js => {
                            js_rt.call_export(target_res, export_name, args, host)
                        }
                        ResourceRuntimeKind::Wasm => Err(ScriptError::ExportNotFound {
                            resource: target_res.to_owned(),
                            export: export_name.to_owned(),
                        }),
                    }
                };
            if let Err(e) = self.wasm_runtime.dispatch_event_with_bridge(
                lua_wasm_ev,
                host,
                Some(&mut bridge),
            ) && first_err.is_none()
                && relevant(&e)
            {
                first_err = Some(e);
            }
        }

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn load_into_runtime(
        &mut self,
        bundle: &ResourceBundle,
    ) -> Result<ResourceRuntimeKind, ScriptError> {
        let rname = bundle.name().to_owned();
        self.typed_events
            .register_resource(&rname, &bundle.manifest.events)?;
        let kind = match detect_resource_runtime(bundle, &self.node_resources) {
            Ok(k) => k,
            Err(err) => {
                self.typed_events.unregister_resource(&rname);
                return Err(err);
            }
        };
        let load_res = match kind {
            ResourceRuntimeKind::Lua => {
                let res = self.runtime.load_resource(bundle, &self.host);
                if res.is_ok() && !bundle.manifest.events.is_empty() {
                    let _ = self
                        .js_runtime
                        .register_external_typed_events(&rname, &bundle.manifest.events);
                }
                res
            }
            ResourceRuntimeKind::Js => {
                let lua_rt = &mut self.runtime;
                let wasm_rt = &mut self.wasm_runtime;
                let host = &self.host;
                let runtimes = &self.resource_runtimes;
                let mut bridge =
                    |caller: &str, target_res: &str, export_name: &str, args: Vec<ScriptValue>| {
                        match runtimes
                            .get(target_res)
                            .copied()
                            .unwrap_or(ResourceRuntimeKind::Lua)
                        {
                            ResourceRuntimeKind::Lua => lua_rt.call_export_from(
                                Some(bridge_invoker(caller, "@js")),
                                target_res,
                                export_name,
                                args,
                                host,
                            ),
                            ResourceRuntimeKind::Wasm => {
                                wasm_rt.call_export(target_res, export_name, args, host)
                            }
                            ResourceRuntimeKind::Js => Err(ScriptError::ExportNotFound {
                                resource: target_res.to_owned(),
                                export: export_name.to_owned(),
                            }),
                        }
                    };
                self.js_runtime
                    .load_resource_with_bridge(bundle, host, Some(&mut bridge))
            }
            ResourceRuntimeKind::Wasm => {
                let res = self
                    .wasm_runtime
                    .load_resource_with_bridge(bundle, &self.host, None);
                if res.is_ok() && !bundle.manifest.events.is_empty() {
                    let _ = self
                        .js_runtime
                        .register_external_typed_events(&rname, &bundle.manifest.events);
                }
                res
            }
        };
        if let Err(err) = load_res {
            self.typed_events.unregister_resource(&rname);
            self.js_runtime.unregister_external_typed_events(&rname);
            return Err(err);
        }
        self.resource_runtimes.insert(rname, kind);
        Ok(kind)
    }

    fn unload_from_runtime(&mut self, name: &str) {
        self.typed_events.unregister_resource(name);
        self.js_runtime.unregister_external_typed_events(name);
        if !self.unloaded_resources.iter().any(|r| r == name) {
            self.unloaded_resources.push(name.to_owned());
        }
        let kind = self
            .resource_runtimes
            .remove(name)
            .unwrap_or(ResourceRuntimeKind::Lua);
        match kind {
            ResourceRuntimeKind::Lua => {
                if self
                    .runtime
                    .unload_resource_with_host(name, &self.host)
                    .is_err()
                {
                    let _ = self.host.dispose_resource(name);
                }
            }
            ResourceRuntimeKind::Js => {
                let _ = self.js_runtime.unload_resource(name);
                let _ = self.host.dispose_resource(name);
            }
            ResourceRuntimeKind::Wasm => {
                let _ = self.wasm_runtime.unload_resource(name);
                let _ = self.host.dispose_resource(name);
            }
        }
    }

    /// Configures optional Ed25519 `.sig.json` resource pack signature enforcement.
    /// Defaults to `require_signed = false` for 100% V2 backward compatibility.
    pub fn set_signed_resource_policy(
        &mut self,
        require_signed: bool,
        trusted_hex_pubkeys: &[String],
    ) {
        self.require_signed_resources = require_signed;
        self.trusted_signing_pubkeys = trusted_hex_pubkeys
            .iter()
            .filter_map(|hex| decode_ed25519_pubkey_hex(hex.trim()))
            .collect();
    }

    /// Compiles TypeScript again on every start, never reusing Lua from an earlier run. For servers
    /// that only run signed resources.
    pub fn set_typescript_cache(&mut self, dir: PathBuf, reuse: bool) {
        self.typescript = TypeScriptStep::new(dir, reuse, Arc::clone(&self.node_for_typescript));
        self.catalog
            .set_prepare(self.typescript.clone().catalog_step());
    }

    pub(crate) fn reload_snapshot(&self) -> ResourceCatalog {
        self.catalog.reload_snapshot(self.typescript.clone().catalog_step())
    }

    /// Compiles the TypeScript of the resource in a folder, for a thread other than the game
    /// loop: a restart right after reuses the Lua.
    pub fn typescript_prewarm(&self) -> crate::hot_reload::Prewarm {
        let step = self.typescript.clone();
        Arc::new(move |root: &Path| step.prewarm(root))
    }

    /// Verifies a resource bundle's full canonical BLAKE3 file tree (`resource.toml` plus every
    /// script, NUI, and stream file in `root_dir`) against its detached Ed25519
    /// `resource.toml.sig.json` sidecar when `require_signed_resources` is enabled.
    fn verify_bundle_signature(
        &self,
        bundle: &ResourceBundle,
        name: &str,
    ) -> Result<(), ScriptError> {
        if !self.require_signed_resources {
            return Ok(());
        }
        let fail = |message: String| ScriptError::Runtime {
            resource: name.to_owned(),
            message,
        };
        if self.trusted_signing_pubkeys.is_empty() {
            return Err(fail(
                "require_signed_resources=true but no valid resource_signing_pubkeys configured"
                    .to_owned(),
            ));
        }
        let root_dir = bundle.root_dir.as_path();
        let sidecar_path = root_dir.join("resource.toml.sig.json");
        let sig = AsiReleaseSignature::load_json(&sidecar_path)
            .map_err(|e| fail(format!("failed to load resource.toml.sig.json: {e}")))?;
        let mut entries = BTreeMap::new();
        collect_bundle_tree_hashes(root_dir, root_dir, &mut entries).map_err(|e| {
            fail(format!(
                "failed to compute resource bundle tree digest: {e}"
            ))
        })?;
        let tree_bytes = encode_bundle_tree_entries(&entries).map_err(|e| {
            fail(format!(
                "failed to compute resource bundle tree digest: {e}"
            ))
        })?;
        let mut last_err = String::new();
        let mut verified = false;
        for pk in &self.trusted_signing_pubkeys {
            match verify_asi_bytes(&tree_bytes, "resource.toml", None, &sig, pk) {
                Ok(()) => {
                    verified = true;
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        if !verified {
            return Err(fail(format!(
                "failed Ed25519 bundle tree .sig.json verification: {last_err}"
            )));
        }
        // Audit sig-02: the manifest that gets registered and the files that get executed must be
        // the ones just verified, not the copy parsed at refresh time.
        let manifest_bytes = std::fs::read(root_dir.join("resource.toml"))
            .map_err(|e| fail(format!("failed to read resource.toml: {e}")))?;
        let manifest_in_tree =
            entries.get("resource.toml") == Some(blake3::hash(&manifest_bytes).as_bytes());
        let signed_manifest = std::str::from_utf8(&manifest_bytes)
            .ok()
            .and_then(|text| parse_resource_toml(text).ok());
        if !manifest_in_tree || signed_manifest.as_ref() != Some(&bundle.manifest) {
            return Err(fail(
                "resource.toml changed after it was loaded and no longer matches the signed bundle; run refresh and start it again"
                    .to_owned(),
            ));
        }
        // Compiled TypeScript is checked by its sources, and by every file the compiler read.
        let compiled = bundle.compiled.as_ref();
        let sources = bundle.files.iter().map(|(rel, file)| {
            let source = compiled.and_then(|c| c.sources.get(rel)).unwrap_or(file);
            (rel, source.blake3_hex.as_str())
        });
        let inputs = compiled
            .into_iter()
            .flat_map(|c| c.inputs.iter().map(|(rel, hex)| (rel, hex.as_str())));
        for (rel, hex) in sources.chain(inputs) {
            let signed_hex = entries
                .get(rel)
                .map(|digest| blake3::Hash::from(*digest).to_hex());
            if signed_hex.as_ref().map(|h| h.as_str()) != Some(hex) {
                return Err(fail(format!(
                    "'{rel}' changed after it was indexed and no longer matches the signed bundle; run refresh and start it again"
                )));
            }
        }
        Ok(())
    }

    /// Refuses `name` when another installed resource maps to the same `res_<clean>__` DB
    /// namespace (audit db-01). Every discovered resource counts, running or not, so a
    /// colliding resource cannot claim the namespace while its owner is stopped.
    fn check_db_namespace_unique(&self, name: &str) -> Result<(), ScriptError> {
        let prefix = resource_db_table_prefix(name);
        if let Some(other) = self
            .catalog
            .discovered()
            .keys()
            .find(|k| k.as_str() != name && resource_db_table_prefix(k) == prefix)
        {
            return Err(ScriptError::PermissionDenied(format!(
                "resource '{name}' shares DB table namespace '{prefix}' with installed resource '{other}'; rename or remove one of them"
            )));
        }
        Ok(())
    }

    /// Loads and persists the per-resource signed-version floor in `path` (one `name version`
    /// line per resource) so a rollback to an older signed bundle is refused across restarts.
    /// `path` must be outside `resources_dir`.
    pub fn set_signed_version_floor_file(&mut self, path: PathBuf) {
        if let Ok(text) = std::fs::read_to_string(&path) {
            for line in text.lines() {
                if let Some((res, ver)) = line.trim().split_once(' ')
                    && let Ok(v) = Semver::parse(ver.trim())
                {
                    self.signed_version_floor.insert(res.to_owned(), v);
                }
            }
        }
        self.signed_version_floor_path = Some(path);
    }

    /// Validate without advancing the floor for a group that may still fail to start.
    fn check_version_floor(&self, name: &str, version: &str) -> Result<(), ScriptError> {
        if !self.require_signed_resources {
            return Ok(());
        }
        let Ok(v) = Semver::parse(version) else {
            return Ok(());
        };
        if let Some(floor) = self.signed_version_floor.get(name)
            && v < *floor
        {
            return Err(ScriptError::Runtime {
                resource: name.to_owned(),
                message: format!(
                    "signed bundle version {version} is older than the last started version {floor}; rollback refused"
                ),
            });
        }
        Ok(())
    }

    fn raise_version_floor(&mut self, name: &str, version: &str) {
        if !self.require_signed_resources {
            return;
        }
        let Ok(v) = Semver::parse(version) else {
            return;
        };
        if self.signed_version_floor.get(name) != Some(&v) {
            self.signed_version_floor.insert(name.to_owned(), v);
            if let Some(path) = &self.signed_version_floor_path {
                let text: String = self
                    .signed_version_floor
                    .iter()
                    .map(|(res, ver)| format!("{res} {ver}\n"))
                    .collect();
                let _ = std::fs::write(path, text);
            }
        }
    }

    pub fn catalog(&self) -> &ResourceCatalog {
        &self.catalog
    }

    pub fn runtime(&self) -> &LuaScriptRuntime {
        &self.runtime
    }

    pub fn host(&self) -> &InMemoryHostApi {
        &self.host
    }

    /// Returns the shared [`AceEngine`] used for command/script/admin permission checks.
    pub fn ace(&self) -> Arc<Mutex<AceEngine>> {
        self.host.ace()
    }

    /// Configures server-level capability allowlists enforced on `api_version >= 2` resources.
    pub fn set_capability_policy(&self, policy: CapabilityPolicy) {
        self.host.set_capability_policy(policy);
    }

    /// Lets the named resources run C# (compiled `.dll` server scripts) with the .NET runtime in
    /// `runtime_dir`; an empty list runs none.
    pub fn set_csharp_resources(&mut self, allowed: &[String], runtime_dir: PathBuf) {
        let loader = (!allowed.is_empty()).then(|| {
            Arc::new(CsAllowList {
                allowed: allowed.iter().cloned().collect(),
                loader: americasm_script_cs::CsLoader { dir: runtime_dir },
            }) as Arc<dyn americasm_script_lua::AssemblyLoader>
        });
        self.runtime.set_assembly_loader(loader);
    }

    /// Lets the named resources run their JavaScript server scripts with Node.js (`node_path`,
    /// empty = `node` on the PATH); an empty list runs none.
    pub fn set_node_resources(&mut self, allowed: &[String], node_path: &str) {
        self.node_resources = allowed.iter().cloned().collect();
        *self
            .node_for_typescript
            .write()
            .unwrap_or_else(|e| e.into_inner()) = self.node_resources.clone();
        let loader = Arc::new(NodeAllowList {
            allowed: self.node_resources.clone(),
            loader: americasm_script_node::NodeLoader {
                node: americasm_script_node::node_command(node_path),
            },
        }) as Arc<dyn americasm_script_lua::AssemblyLoader>;
        // Always set, so an unlisted resource is told how to turn Node on.
        self.runtime.set_node_loader(Some(loader));
    }

    /// Evaluates whether a connected player's verified Ed25519 identity is allowed `object`.
    pub fn is_player_ace_allowed(&self, player_id: PlayerId, object: &str) -> bool {
        self.host.is_player_ace_allowed(player_id, object)
    }

    /// Dispatches a client->server RPC request (`__am:rpc:req`) to the registered server callback.
    pub fn dispatch_server_callback(
        &mut self,
        sender: PlayerId,
        req_id: u32,
        name: &str,
        args: Vec<ScriptValue>,
    ) -> Result<(bool, ScriptValue), ScriptError> {
        if self.catalog.running().is_empty() {
            return Ok((
                false,
                ScriptValue::Str(format!("unknown server callback '{name}'")),
            ));
        }
        self.runtime
            .dispatch_server_callback(sender, req_id, name, args, &self.host)
    }

    /// Attaches (or clears) a host SQLite [`DbBridge`] for server-side Lua `DbQuery` / `DbExecute`.
    pub fn set_db_bridge(&self, bridge: Option<Arc<dyn DbBridge>>) {
        self.host.set_db_bridge(bridge.clone());
        self.runtime.set_db_bridge(bridge);
    }

    /// Attaches (or clears) an SSRF-safe outbound [`HttpBridge`] for server-side `PerformHttpRequest`.
    pub fn set_http_bridge(&self, bridge: Option<Arc<dyn HttpBridge>>) {
        self.host.set_http_bridge(bridge.clone());
        self.runtime.set_http_bridge(bridge);
    }

    /// Attaches (or clears) the outbound WebSocket client behind server-side `WebSocketConnect`.
    pub fn set_websocket_bridge(
        &self,
        bridge: Option<Arc<dyn americasm_scripting::WebSocketBridge>>,
    ) {
        self.runtime.set_websocket_bridge(bridge);
    }

    /// Attaches (or clears) a server-authoritative [`EconomyBridge`] for server-side Lua economy natives.
    pub fn set_economy_bridge(&self, bridge: Option<Arc<dyn EconomyBridge>>) {
        self.host.set_economy_bridge(bridge.clone());
        self.runtime.set_economy_bridge(bridge);
    }

    /// Attaches (or clears) a persistent per-resource [`americasm_scripting::KvpBridge`] (SQLite WAL).
    pub fn set_kvp_bridge(&self, bridge: Option<Arc<dyn americasm_scripting::KvpBridge>>) {
        self.host.set_kvp_bridge(bridge.clone());
        self.runtime.set_kvp_bridge(bridge);
    }

    /// Attaches (or clears) a restart-safe [`PersistentTaskBridge`] for server-side F13 tasks.
    pub fn set_persistent_task_bridge(&self, bridge: Option<Arc<dyn PersistentTaskBridge>>) {
        self.host.set_persistent_task_bridge(bridge.clone());
        self.runtime.set_persistent_task_bridge(bridge);
    }

    /// Seeds or updates a ConVar in the shared host [`americasm_scripting::ConVarStore`].
    pub fn set_convar(&self, name: &str, value: &str, replicated: bool) -> Result<(), ScriptError> {
        self.host.set_convar("server", name, value, replicated)
    }

    /// Seeds or updates a ConVar with an explicit [`americasm_scripting::ConVarScope`].
    pub fn set_convar_scoped(
        &self,
        name: &str,
        value: &str,
        scope: americasm_scripting::ConVarScope,
    ) -> Result<(), ScriptError> {
        self.host.set_convar_scoped("server", name, value, scope)
    }

    /// Reads a ConVar string value from the shared host [`americasm_scripting::ConVarStore`].
    pub fn get_convar(&self, name: &str) -> Option<String> {
        self.host.get_convar(name)
    }

    /// Returns a snapshot of all `(key, value, replicated)` ConVars.
    pub fn convars_snapshot(&self) -> Vec<(String, String, bool)> {
        self.host.convars_snapshot()
    }

    /// Returns a snapshot of all `(key, value, scope)` ConVars.
    pub fn convars_scoped_snapshot(
        &self,
    ) -> Vec<(String, String, americasm_scripting::ConVarScope)> {
        self.host.convars_scoped_snapshot()
    }

    /// Dispatches the server-originated `playerDropped(src, reason)` event to all running server Lua VMs
    /// (uses `source: None` so untrusted clients cannot spoof `playerDropped` via `RegisterNetEvent`).
    pub fn dispatch_player_dropped(&mut self, player_id: PlayerId, reason: &str) {
        if let Some(limiter) = self.host.net_event_limiter() {
            limiter.remove_player(player_id);
        }
        if self.catalog.running().is_empty() {
            return;
        }
        let _ = self.dispatch_event_all(&ScriptEvent {
            name: "playerDropped".to_owned(),
            source: None,
            args: vec![
                ScriptValue::Int(i64::from(player_id.raw())),
                ScriptValue::Str(reason.to_owned()),
            ],
        });
    }

    /// Dispatches the server-originated `playerJoining(src, name)` event to all running server
    /// VMs once a player has fully joined. Like `playerDropped` it uses `source: None`, so clients
    /// cannot spoof it; the Lua host still sets the `source` global to the player for FiveM-style
    /// handlers.
    pub fn dispatch_player_joining(&mut self, player_id: PlayerId, name: &str) {
        if self.catalog.running().is_empty() {
            return;
        }
        let _ = self.dispatch_event_all(&ScriptEvent {
            name: "playerJoining".to_owned(),
            source: None,
            args: vec![
                ScriptValue::Int(i64::from(player_id.raw())),
                ScriptValue::Str(name.to_owned()),
            ],
        });
    }

    /// Dispatches the server-originated `onResourceConfigChanged(resource, values)` event to all
    /// running server VMs after an F16 live settings update or reset.
    pub fn dispatch_resource_config_changed(
        &mut self,
        resource: &str,
        values: &BTreeMap<String, americasm_resources::ConfigValue>,
    ) {
        if self.catalog.running().is_empty() {
            return;
        }
        let mut map = BTreeMap::new();
        for (k, v) in values {
            let sv = match v {
                americasm_resources::ConfigValue::Bool(b) => ScriptValue::Bool(*b),
                americasm_resources::ConfigValue::Integer(i) => ScriptValue::Int(*i),
                americasm_resources::ConfigValue::Float(f) => ScriptValue::Float(*f),
                americasm_resources::ConfigValue::Text(s)
                | americasm_resources::ConfigValue::Dropdown(s) => ScriptValue::Str(s.clone()),
                americasm_resources::ConfigValue::List(items) => {
                    ScriptValue::Array(items.iter().cloned().map(ScriptValue::Str).collect())
                }
            };
            map.insert(k.clone(), sv);
        }
        let _ = self.dispatch_event_all(&ScriptEvent {
            name: "onResourceConfigChanged".to_owned(),
            source: None,
            args: vec![
                ScriptValue::Str(resource.to_owned()),
                ScriptValue::Map(map),
            ],
        });
    }

    pub fn metrics(&self, resource: &str) -> Option<ResourceMetrics> {
        match self.resource_runtimes.get(resource).copied() {
            Some(ResourceRuntimeKind::Js) => self.js_runtime.metrics(resource),
            Some(ResourceRuntimeKind::Wasm) => self.wasm_runtime.metrics(resource),
            _ => self.runtime.metrics(resource),
        }
    }

    /// Scans `resources_dir` for valid `resource.toml` directories.
    pub fn refresh(&mut self) -> (usize, Vec<(String, ResourceError)>) {
        self.catalog.refresh()
    }

    fn rollback_started_group(&mut self, started_names: &[String]) {
        for name in started_names.iter().rev() {
            if let Err(err) = self.dispatch_event_all(&ScriptEvent {
                name: "onResourceStop".to_owned(),
                source: None,
                args: vec![ScriptValue::Str(name.clone())],
            }) {
                tracing::warn!(resource = %name, %err, "resource rollback stop hook failed");
            }
            self.unload_from_runtime(name);
            let _ = self.host.purge_persistent_tasks_for_resource(name);
        }
    }

    /// Starts missing dependencies in topological order, publishing only a successful group.
    pub fn start(&mut self, name: &str) -> Result<Vec<String>, ScriptError> {
        if !self.catalog.discovered().contains_key(name) {
            let _ = self.catalog.refresh();
        }
        let staged = self.catalog.stage_start_with_deps(name)?;
        for bundle in staged.bundles() {
            let rname = bundle.name();
            self.check_db_namespace_unique(rname)?;
            self.verify_bundle_signature(bundle, rname)?;
            self.check_version_floor(rname, &bundle.manifest.resource.version)?;
            detect_resource_runtime(bundle, &self.node_resources)?;
        }

        let mut started_names = Vec::with_capacity(staged.bundles().len());
        for bundle in staged.bundles() {
            let rname = bundle.name().to_owned();
            self.host.register_resource_capabilities(
                &rname,
                bundle.manifest.resource.api_version,
                bundle.manifest.capabilities,
            );
            if let Err(err) = self.load_into_runtime(bundle) {
                self.unload_from_runtime(&rname);
                let _ = self.host.purge_persistent_tasks_for_resource(&rname);
                self.rollback_started_group(&started_names);
                return Err(err);
            }
            started_names.push(rname.clone());
            if let Err(err) = self.dispatch_event_for_group(
                &ScriptEvent {
                    name: "onResourceStart".to_owned(),
                    source: None,
                    args: vec![ScriptValue::Str(rname)],
                },
                Some(&started_names),
            ) {
                self.rollback_started_group(&started_names);
                return Err(err);
            }
        }
        for bundle in staged.bundles() {
            self.raise_version_floor(bundle.name(), &bundle.manifest.resource.version);
        }
        self.catalog.commit_started_bundles(staged);
        Ok(started_names)
    }

    /// Ensures `name` is running (idempotent if already running; starts with deps if stopped).
    pub fn ensure(&mut self, name: &str) -> Result<Vec<String>, ScriptError> {
        if self.catalog.is_running(name) {
            return Ok(Vec::new());
        }
        self.start(name)
    }

    /// Stops a running resource, unloads its isolated Lua 5.4 VM, and deterministically disposes all handles.
    pub fn stop(&mut self, name: &str) -> Result<bool, ScriptError> {
        if !self.catalog.is_running(name) {
            return Ok(false);
        }
        let _ = self.dispatch_event_all(&ScriptEvent {
            name: "onResourceStop".to_owned(),
            source: None,
            args: vec![ScriptValue::Str(name.to_owned())],
        });
        self.unload_from_runtime(name);
        self.catalog.stop(name);
        Ok(true)
    }

    /// Hot-reloads `name` from disk, computes the BLAKE3 [`ManifestDiff`], restarts its VM,
    /// and returns the diff so the server can notify connected clients without disconnecting them!
    ///
    /// Validates the candidate replacement (manifest, dependencies, imports, DB namespace,
    /// signature, version floor, runtime kind) BEFORE unloading the active working revision so a
    /// rejected reload never knocks an active service offline. If runtime load or `onResourceStart`
    /// fails after retiring the previous VM, both the runtime and catalog transition cleanly to
    /// an explicit stopped state.
    pub fn restart(&mut self, name: &str) -> Result<ManifestDiff, ScriptError> {
        if !self.catalog.discovered().contains_key(name) && !self.catalog.is_running(name) {
            let _ = self.catalog.refresh();
        }
        let staged = self.catalog.stage_reload_resource(name)?;
        self.apply_restart(name, staged)
    }

    pub(crate) fn apply_restart(
        &mut self,
        name: &str,
        (bundle, diff): (ResourceBundle, ManifestDiff),
    ) -> Result<ManifestDiff, ScriptError> {
        let was_running = self.catalog.is_running(name);
        self.check_db_namespace_unique(name)?;
        // Same gate as `start()`: a hot-reload must not load tampered or never-signed code.
        self.verify_bundle_signature(&bundle, name)?;
        self.check_version_floor(name, &bundle.manifest.resource.version)?;
        let _kind = detect_resource_runtime(&bundle, &self.node_resources)?;

        if was_running {
            let _ = self.dispatch_event_all(&ScriptEvent {
                name: "onResourceStop".to_owned(),
                source: None,
                args: vec![ScriptValue::Str(name.to_owned())],
            });
            self.unload_from_runtime(name);
        }

        self.host.register_resource_capabilities(
            name,
            bundle.manifest.resource.api_version,
            bundle.manifest.capabilities,
        );
        if let Err(err) = self.load_into_runtime(&bundle) {
            let _ = self.host.dispose_resource(name);
            self.catalog.stop(name);
            return Err(err);
        }
        let restart_group = [name.to_owned()];
        if let Err(err) = self.dispatch_event_for_group(
            &ScriptEvent {
                name: "onResourceStart".to_owned(),
                source: None,
                args: vec![ScriptValue::Str(name.to_owned())],
            },
            Some(&restart_group),
        ) {
            let _ = self.dispatch_event_all(&ScriptEvent {
                name: "onResourceStop".to_owned(),
                source: None,
                args: vec![ScriptValue::Str(name.to_owned())],
            });
            self.unload_from_runtime(name);
            self.catalog.stop(name);
            return Err(err);
        }

        self.raise_version_floor(name, &bundle.manifest.resource.version);
        self.catalog.commit_reloaded_resource(bundle);
        Ok(diff)
    }

    /// Refreshes the read-only host snapshot (player coords, routing buckets, State Bags, ShopZones) for Lua VMs.
    pub fn sync_snapshot(
        &self,
        players: BTreeMap<PlayerId, [f32; 3]>,
        routing_buckets: BTreeMap<PlayerId, u32>,
        state_bags: &StateBagStore,
        shop_zones: Vec<ShopZone>,
    ) {
        let player_map: HashMap<PlayerId, [f32; 3]> =
            players.iter().map(|(&id, &p)| (id, p)).collect();
        let bucket_map: HashMap<PlayerId, u32> =
            routing_buckets.iter().map(|(&id, &b)| (id, b)).collect();
        self.host.set_player_snapshot(players);
        self.host.set_player_routing_buckets(routing_buckets);
        self.host.set_shop_zones(shop_zones);
        self.host.sync_state_bags_from(state_bags);

        // Sync ALL State Bags (including `replicated == false` server-private bags) from the full
        // authoritative store when its mutation epoch advances (or Lua wrote a bag), skipping the
        // full clone + cache rebuild on unchanged ticks (`perf-sync`).
        self.runtime.replace_host_cache_full_if_changed(
            player_map,
            state_bags.mutation_epoch(),
            || {
                state_bags
                    .iter_entries()
                    .map(|(t, k, v, _, rep)| (t, k.to_owned(), v.clone(), rep))
                    .collect::<Vec<_>>()
            },
        );
        self.runtime.sync_routing_buckets(bucket_map);
    }

    /// Number of distinct [`BagTarget`] keys currently held in the Lua bridge State Bag cache.
    pub fn lua_bag_cache_target_count(&self) -> usize {
        self.runtime.bag_cache_target_count()
    }

    /// The server's cars and who sits in them, for server scripts' `IsPlayerInVehicle(id)`,
    /// `GetPlayerVehicle(id)`, `GetVehicleState` and `GetKnownVehicles`.
    pub fn sync_world_vehicles(&self, vehicles: Vec<americasm_scripting::ScriptVehicle>) {
        self.runtime.sync_world_vehicles(vehicles);
    }

    /// Synchronizes each connected player's server-authoritative health for `GetPlayerHealth(id)`.
    pub fn sync_player_healths(&self, healths: HashMap<PlayerId, f32>) {
        self.runtime.sync_player_healths(healths);
    }

    /// Server peds' health for `GetPedHealth` / `IsPedDead`, and forgets the audio settings of
    /// players who left.
    pub(crate) fn sync_server_peds_and_audio(
        &self,
        authority: &crate::entity_authority::EntityAuthority,
        connected: impl FnMut(PlayerId) -> bool,
    ) {
        self.runtime.sync_server_peds(authority.server_peds().map(|p| {
            (
                p.net_id,
                americasm_script_lua::ScriptServerPed {
                    resource: Arc::from(p.owner_resource.as_str()),
                    health: p.health,
                    max_health: p.max_health,
                    dead: p.dead,
                    invincible: p.invincible,
                },
            )
        }));
        self.runtime.retain_player_audio(connected);
    }

    /// Sends a server-originated event (`source` = none, so no client can fake it) to one
    /// resource only.
    pub(crate) fn dispatch_event_to_resource(&mut self, resource: &str, ev: &ScriptEvent) {
        if !self.catalog.running().contains_key(resource) {
            return;
        }
        if matches!(
            self.resource_runtimes.get(resource),
            Some(ResourceRuntimeKind::Js)
        ) {
            if let Err(err) = self
                .js_runtime
                .dispatch_event_to_resource(resource, ev, &self.host)
            {
                self.host.log(resource, &err.to_string());
            }
            return;
        }
        let _ = self.runtime.dispatch_event_to_resource(resource, ev, &self.host);
    }

    /// Whether running `resource` ships `file` to clients as a page file (`[nui] files`) or a
    /// streamed asset (`[stream] assets`), so a client can play it.
    pub(crate) fn resource_ships_client_file(&self, resource: &str, file: &str) -> bool {
        self.catalog.running().get(resource).is_some_and(|bundle| {
            bundle.files.get(file).is_some_and(|f| {
                matches!(
                    f.kind,
                    americasm_resources::FileKind::NuiFile
                        | americasm_resources::FileKind::StreamAsset
                )
            })
        })
    }

    pub(crate) fn track_spawned_vehicle(
        &self,
        resource: &str,
        id: americasm_proto::NetEntityId,
        pos: [f32; 3],
        bucket: u32,
    ) {
        self.runtime
            .track_spawned_vehicle(resource, id, pos, bucket);
    }

    pub(crate) fn sync_spawned_vehicles(
        &self,
        authority: &crate::entity_authority::EntityAuthority,
    ) {
        self.runtime
            .sync_spawned_vehicles(|id| Some((authority.vehicle(id)?, authority.bucket_of(id))));
    }

    /// The world clock and weather server scripts read (`GetWorldTime`, `GetWorldWeather`).
    pub fn sync_world_env(&self, env: americasm_scripting::WorldEnvView) {
        self.host.set_world_env_snapshot(env);
    }

    /// Synchronizes entity owners (net ID -> player) for script `NetworkGetEntityOwner`.
    pub fn sync_entity_owners(&self, owners: HashMap<u32, PlayerId>) {
        self.runtime.sync_entity_owners(owners);
    }

    /// Synchronizes the monotonic next entity ID hint into the scripting host so `SpawnServerVehicle`
    /// allocates collision-free `NetEntityId`s synchronously.
    pub fn sync_next_entity_id(&self, next_id: u32) {
        self.host.set_next_entity_id_hint(next_id);
    }

    /// Synchronizes connected players' verified Ed25519 `cta:<hex>` identities into server Lua VMs
    /// for `GetPlayerIdentifier(playerId)` (`SEC-05`).
    pub fn sync_player_identities(&self, identities: BTreeMap<PlayerId, String>) {
        let id_map: HashMap<PlayerId, String> = identities
            .iter()
            .map(|(&pid, id)| (pid, id.clone()))
            .collect();
        self.host.set_player_identifiers(identities);
        self.runtime.sync_player_identifiers(id_map);
    }

    /// Synchronizes connected players' verified federated identity tokens (`discord:...`, `steam:...`,
    /// `github:...`, `sso:...`) into server Lua VMs for `GetPlayerIdentifiers(playerId)`.
    pub fn sync_player_federated_identities(&self, federated: BTreeMap<PlayerId, Vec<String>>) {
        let fed_map: HashMap<PlayerId, Vec<String>> = federated
            .iter()
            .map(|(&pid, toks)| (pid, toks.clone()))
            .collect();
        self.host.set_player_federated_identities(federated);
        self.runtime.sync_player_federated_identities(fed_map);
    }

    /// Dispatches a Lua command registered via `RegisterCommand`, enforcing `restricted = true`
    /// against `(source == PlayerId::SERVER || is_admin)` (`SEC-07`).
    pub fn dispatch_command_checked(
        &mut self,
        source: PlayerId,
        is_admin: bool,
        command: &str,
        args: &[String],
        raw: &str,
    ) -> Result<bool, ScriptError> {
        if self.catalog.running().is_empty() {
            return Ok(false);
        }
        // M2-F06-01: tag synchronous outbound `cta:ui:chatMessage` emitted inside player commands
        // with `source` so 2-arg third-party RP scripts cannot bypass personal text blocks.
        let prev_origin = self
            .host
            .set_active_origin_player(source.is_valid().then_some(source));
        let res = self
            .runtime
            .dispatch_command_checked(source, is_admin, command, args, raw, &self.host);
        self.host.set_active_origin_player(prev_origin);
        res
    }

    /// Counts a client->server NetEvent against the limits scripts set with
    /// `SetNetEventRateLimit`. A dropped one must not be dispatched.
    pub fn check_net_event_limit(
        &self,
        sender_id: PlayerId,
        name: &str,
        now: Instant,
    ) -> NetEventVerdict {
        self.host
            .net_event_limiter()
            .map_or(NetEventVerdict::Allow, |l| l.check(sender_id, name, now))
    }

    /// Dispatches the server-originated `onNetEventRateLimited(player, eventName)` event.
    pub fn dispatch_net_event_rate_limited(&mut self, player_id: PlayerId, name: &str) {
        let _ = self.dispatch_event_all(&ScriptEvent {
            name: EVENT_NET_EVENT_RATE_LIMITED.to_owned(),
            source: None,
            args: vec![
                ScriptValue::Int(i64::from(player_id.raw())),
                ScriptValue::Str(name.to_owned()),
            ],
        });
    }

    /// Dispatches a client->server NetEvent to all loaded VMs listening via `RegisterNetEvent`.
    ///
    /// If `name` is declared as a typed event in any running resource's `resource.toml`, the
    /// payload is automatically validated (direction, version, payload size, field types/bounds,
    /// collection limits, and optional ACE permission) **before** any Lua, JS, or WASM handler
    /// executes. Untyped events pass through unchanged.
    pub fn dispatch_client_net_event(
        &mut self,
        sender_id: PlayerId,
        name: &str,
        payload: &[u8],
    ) -> Result<(), ScriptError> {
        let args = match decode_script_args(payload) {
            Ok(decoded) => decoded,
            Err(_) => {
                if payload.is_empty() {
                    Vec::new()
                } else if let Ok(s) = std::str::from_utf8(payload) {
                    vec![ScriptValue::Str(s.to_owned())]
                } else {
                    vec![ScriptValue::Bytes(payload.to_vec())]
                }
            }
        };
        let host = &self.host;
        let validated = self
            .typed_events
            .validate_inbound_c2s(name, &args, |perm| {
                host.is_player_ace_allowed(sender_id, perm)
            });
        match validated {
            Err(err) => {
                self.host.log(&err.resource, &err.to_string());
                Err(err.to_script_error())
            }
            Ok(Some(v)) => {
                let lua_ev = ScriptEvent {
                    name: name.to_owned(),
                    source: Some(sender_id),
                    args: v.positional_args.clone(),
                };
                let js_ev = ScriptEvent {
                    name: name.to_owned(),
                    source: Some(sender_id),
                    args: vec![v.to_wire_envelope()],
                };
                let prev_origin = self
                    .host
                    .set_active_origin_player(sender_id.is_valid().then_some(sender_id));
                let res = self.dispatch_event_all_split(&lua_ev, &js_ev);
                self.host.set_active_origin_player(prev_origin);
                res
            }
            Ok(None) => {
                let prev_origin = self
                    .host
                    .set_active_origin_player(sender_id.is_valid().then_some(sender_id));
                let res = self.dispatch_event_all(&ScriptEvent {
                    name: name.to_owned(),
                    source: Some(sender_id),
                    args,
                });
                self.host.set_active_origin_player(prev_origin);
                res
            }
        }
    }

    /// Dispatches a server-side hook event (such as `OnSuspiciousAction`, `OnEntityCreating`,
    /// `OnWeaponDamage`, or `playerConnecting`) to running Lua and JS resources and returns `true`
    /// if any Lua handler called `CancelEvent()`. Fast-paths cleanly with zero allocations if no
    /// resources are running.
    pub fn dispatch_server_hook(
        &mut self,
        name: &str,
        source: Option<PlayerId>,
        args: Vec<ScriptValue>,
    ) -> Result<bool, ScriptError> {
        if self.catalog.running().is_empty() {
            return Ok(false);
        }
        let ev = ScriptEvent {
            name: name.to_owned(),
            source,
            args,
        };
        let cancelled = self.runtime.dispatch_event_cancellable(&ev, &self.host)?;
        if self
            .resource_runtimes
            .values()
            .any(|&k| k == ResourceRuntimeKind::Js)
        {
            let _ = self.js_runtime.dispatch_event(&ev, &self.host);
        }
        Ok(cancelled)
    }

    /// Returns `true` if any running Lua or JS resource handles the server hook `name`, so hot
    /// paths can skip building and dispatching hooks nobody listens to.
    pub fn has_server_hook_handler(&self, name: &str) -> bool {
        if self.catalog.running().is_empty() {
            return false;
        }
        self.runtime.has_event_handler(name)
            || (self
                .resource_runtimes
                .values()
                .any(|&k| k == ResourceRuntimeKind::Js)
                && self.js_runtime.has_event_handler(name))
    }

    /// Returns all `ServerInfo` (`sets` / `SetConvarServerInfo` / `SetGameType` / `SetMapName`)
    /// ConVars sorted by key.
    pub fn server_info_convars(&self) -> Vec<(String, String)> {
        self.host
            .convars_scoped_snapshot()
            .into_iter()
            .filter_map(|(k, v, scope)| {
                (scope == americasm_scripting::ConVarScope::ServerInfo).then_some((k, v))
            })
            .collect()
    }

    /// Advance the scheduler once per server tick, including fixed-phase catch-up ticks.
    pub(crate) fn tick_fixed(&mut self, tick_rate_hz: u16) -> Result<(), ScriptError> {
        let rate = u32::from(tick_rate_hz).max(1);
        let numerator = self.script_ms_remainder + 1000;
        self.script_ms_remainder = numerator % rate;
        self.tick(numerator / rate)
    }

    /// Ticks all running Lua resources (with watchdog isolation & bounded incremental GC), then
    /// runs the JS resources' due timers (`setTimeout`, `setInterval`, `setImmediate`).
    pub fn tick(&mut self, dt_ms: u32) -> Result<(), ScriptError> {
        if self.catalog.running().is_empty() {
            return Ok(());
        }
        let lua = self.runtime.tick(dt_ms, &self.host);
        let lua_rt = &mut self.runtime;
        let wasm_rt = &mut self.wasm_runtime;
        let host = &self.host;
        let runtimes = &self.resource_runtimes;
        let mut bridge =
            |caller: &str, target_res: &str, export_name: &str, args: Vec<ScriptValue>| {
                match runtimes
                    .get(target_res)
                    .copied()
                    .unwrap_or(ResourceRuntimeKind::Lua)
                {
                    ResourceRuntimeKind::Lua => lua_rt.call_export_from(
                        Some(bridge_invoker(caller, "@js")),
                        target_res,
                        export_name,
                        args,
                        host,
                    ),
                    ResourceRuntimeKind::Wasm => {
                        wasm_rt.call_export(target_res, export_name, args, host)
                    }
                    ResourceRuntimeKind::Js => Err(ScriptError::ExportNotFound {
                        resource: target_res.to_owned(),
                        export: export_name.to_owned(),
                    }),
                }
            };
        let js = self
            .js_runtime
            .tick_with_bridge(dt_ms, host, Some(&mut bridge));
        lua.and(js)
    }

    /// Calls an exported Lua, JS, or WASM function directly (enabling cross-language calls).
    pub fn call_export(
        &mut self,
        resource: &str,
        export: &str,
        args: Vec<ScriptValue>,
    ) -> Result<ScriptValue, ScriptError> {
        let kind = self
            .resource_runtimes
            .get(resource)
            .copied()
            .unwrap_or(ResourceRuntimeKind::Lua);
        match kind {
            ResourceRuntimeKind::Lua => {
                self.runtime.call_export(resource, export, args, &self.host)
            }
            ResourceRuntimeKind::Js => {
                let lua_rt = &mut self.runtime;
                let wasm_rt = &mut self.wasm_runtime;
                let host = &self.host;
                let runtimes = &self.resource_runtimes;
                let mut bridge = |caller: &str,
                                  target_res: &str,
                                  export_name: &str,
                                  cb_args: Vec<ScriptValue>| {
                    match runtimes
                        .get(target_res)
                        .copied()
                        .unwrap_or(ResourceRuntimeKind::Lua)
                    {
                        ResourceRuntimeKind::Lua => lua_rt.call_export_from(
                            Some(bridge_invoker(caller, "@js")),
                            target_res,
                            export_name,
                            cb_args,
                            host,
                        ),
                        ResourceRuntimeKind::Wasm => {
                            wasm_rt.call_export(target_res, export_name, cb_args, host)
                        }
                        ResourceRuntimeKind::Js => Err(ScriptError::ExportNotFound {
                            resource: target_res.to_owned(),
                            export: export_name.to_owned(),
                        }),
                    }
                };
                self.js_runtime.call_export_with_bridge(
                    resource,
                    export,
                    args,
                    host,
                    Some(&mut bridge),
                )
            }
            ResourceRuntimeKind::Wasm => {
                let lua_rt = &mut self.runtime;
                let js_rt = &mut self.js_runtime;
                let host = &self.host;
                let runtimes = &self.resource_runtimes;
                let mut bridge = |caller: &str,
                                  target_res: &str,
                                  export_name: &str,
                                  cb_args: Vec<ScriptValue>| {
                    match runtimes
                        .get(target_res)
                        .copied()
                        .unwrap_or(ResourceRuntimeKind::Lua)
                    {
                        ResourceRuntimeKind::Lua => lua_rt.call_export_from(
                            Some(bridge_invoker(caller, "@wasm")),
                            target_res,
                            export_name,
                            cb_args,
                            host,
                        ),
                        ResourceRuntimeKind::Js => {
                            js_rt.call_export(target_res, export_name, cb_args, host)
                        }
                        ResourceRuntimeKind::Wasm => Err(ScriptError::ExportNotFound {
                            resource: target_res.to_owned(),
                            export: export_name.to_owned(),
                        }),
                    }
                };
                self.wasm_runtime.call_export_with_bridge(
                    resource,
                    export,
                    args,
                    host,
                    Some(&mut bridge),
                )
            }
        }
    }

    /// Drains queued script logs, outbound events, and coalesced dirty State Bag writes.
    pub fn drain_flush(&mut self) -> ScriptFlush {
        let logs = self.host.drain_logs();
        let mut outbound_events = self.host.drain_outbound_events();
        // Dispatch queued Local events across all loaded runtimes (up to 4 bounded hops so
        // cross-language event chains like WASM -> JS -> Lua complete deterministically without cycles).
        let mut remaining_outbound = Vec::new();
        for _hop in 0..4 {
            let mut local_hop = Vec::new();
            for ev in outbound_events.drain(..) {
                if let OutboundEvent::Local { name, args, .. } = ev {
                    local_hop.push((name, args));
                } else {
                    remaining_outbound.push(ev);
                }
            }
            if local_hop.is_empty() {
                break;
            }
            for (name, args) in local_hop {
                let _ = self.dispatch_event_all(&ScriptEvent {
                    name,
                    source: None,
                    args,
                });
            }
            outbound_events = self.host.drain_outbound_events();
        }
        remaining_outbound.extend(
            outbound_events
                .into_iter()
                .filter(|e| !matches!(e, OutboundEvent::Local { .. })),
        );
        let dirty_state_bags = self.host.drain_dirty_state_bags();
        let private_state_keys = self.host.drain_private_state_keys();
        let routing_bucket_ops = self.host.drain_routing_bucket_ops();
        let world_ops = self.host.drain_world_ops();
        let deferral_actions = self.host.drain_deferral_actions();
        let replicated_convars: Vec<(String, String)> = self
            .host
            .convars_snapshot()
            .into_iter()
            .filter_map(|(k, v, rep)| rep.then_some((k, v)))
            .collect();
        let mut all_logs = logs;
        all_logs.extend(self.host.drain_logs());
        // Validate outbound server->client typed events before transmission; drop malformed
        // typed S2C events with exact field-path diagnostics while keeping untyped events intact.
        let mut validated_outbound = Vec::with_capacity(remaining_outbound.len());
        for ev in remaining_outbound {
            match ev {
                OutboundEvent::Client {
                    resource,
                    name,
                    target,
                    args,
                } => match self
                    .typed_events
                    .validate_outbound_s2c(&resource, &name, &args)
                {
                    Ok(Some(v)) => {
                        validated_outbound.push(OutboundEvent::Client {
                            resource,
                            name,
                            target,
                            args: vec![v.to_wire_envelope()],
                        });
                    }
                    Ok(None) => {
                        validated_outbound.push(OutboundEvent::Client {
                            resource,
                            name,
                            target,
                            args,
                        });
                    }
                    Err(err) => {
                        all_logs.push((err.resource.clone(), err.to_string()));
                    }
                },
                other => validated_outbound.push(other),
            }
        }
        let instance_env_ops = self.host.drain_instance_env_ops();
        let instance_var_ops = self.host.drain_instance_var_ops();
        let presentation_ops = self.host.drain_presentation_ops();
        let unloaded_resources = std::mem::take(&mut self.unloaded_resources);
        ScriptFlush {
            outbound_events: validated_outbound,
            dirty_state_bags,
            private_state_keys,
            routing_bucket_ops,
            world_ops,
            deferral_actions,
            replicated_convars,
            instance_env_ops,
            instance_var_ops,
            presentation_ops,
            unloaded_resources,
            logs: all_logs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use americasm_proto::{encode_ed25519_pubkey_hex, sign_asi_file};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_bundle_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "americasm_res_sig_{tag}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let res = dir.join("signed_demo");
        std::fs::create_dir_all(res.join("server")).unwrap();
        std::fs::write(
            res.join("resource.toml"),
            "[resource]\nname = \"signed_demo\"\nversion = \"1.0.0\"\n[scripts]\nserver = [\"server/main.lua\"]\n",
        )
        .unwrap();
        std::fs::write(res.join("server/main.lua"), "print('legit')\n").unwrap();
        dir
    }

    fn write_test_resource(
        root: &Path,
        name: &str,
        deps: &[&str],
        server_lua: &str,
        client_lua: Option<&str>,
    ) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(dir.join("server")).unwrap();
        let mut toml = format!("[resource]\nname = \"{name}\"\nversion = \"1.0.0\"\n");
        if !deps.is_empty() {
            let dep_list: Vec<String> = deps.iter().map(|d| format!("\"{d} >=1.0.0\"")).collect();
            toml.push_str(&format!("dependencies = [{}]\n", dep_list.join(", ")));
        }
        toml.push_str("\n[scripts]\nserver = [\"server/main.lua\"]\n");
        if let Some(clua) = client_lua {
            std::fs::create_dir_all(dir.join("client")).unwrap();
            std::fs::write(dir.join("client/main.lua"), clua).unwrap();
            toml.push_str("client = [\"client/main.lua\"]\n");
        }
        std::fs::write(dir.join("resource.toml"), toml).unwrap();
        std::fs::write(dir.join("server/main.lua"), server_lua).unwrap();
        dir
    }

    #[test]
    fn node_runtime_requires_an_explicit_allow_list_entry() {
        let root = make_temp_bundle_root("node_denied");
        let dir = root.join("signed_demo");
        for runtime in ["node", "nodejs"] {
            std::fs::write(
                dir.join("resource.toml"),
                format!("[resource]\nname = 'signed_demo'\nruntime = '{runtime}'\n[scripts]\nserver = ['server/main.lua']\n"),
            )
            .unwrap();
            let mut manager = ResourceManager::new(&root, LuaSandboxConfig::default());
            let error = manager.start("signed_demo").unwrap_err().to_string();
            assert!(error.contains("allow_node_resources"), "{error}");
            assert!(!manager.catalog.is_running("signed_demo"));
            let bundle = ResourceBundle::load_from_dir(&dir).unwrap();
            let allowed = BTreeSet::from(["signed_demo".to_owned()]);
            assert!(matches!(
                detect_resource_runtime(&bundle, &allowed),
                Ok(ResourceRuntimeKind::Lua)
            ));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn typescript_prewarm_skips_catalog_copy_for_plain_lua() {
        let root = make_temp_bundle_root("no_ts_snapshot");
        let mut bundle = ResourceBundle::load_from_dir(&root.join("signed_demo")).unwrap();
        let others = BTreeMap::from([(bundle.name().to_owned(), bundle.clone())]);
        let step = TypeScriptStep::new(root.join("cache"), true, Arc::default());
        step.clone().catalog_step()(&mut bundle, &others).unwrap();
        assert!(step.others.lock().unwrap().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn typescript_prewarm_keeps_the_catalog_after_a_failed_start() {
        let root = make_temp_bundle_root("failed_ts_snapshot");
        let dir = root.join("signed_demo");
        std::fs::write(
            dir.join("resource.toml"),
            "[resource]\nname = \"signed_demo\"\n[scripts]\nserver = [\"server/main.ts\"]\n",
        )
        .unwrap();
        std::fs::write(dir.join("server/main.ts"), "const value = ;").unwrap();
        let mut bundle = ResourceBundle::load_from_dir(&dir).unwrap();
        let others = BTreeMap::from([(bundle.name().to_owned(), bundle.clone())]);
        let step = TypeScriptStep::new(root.join("cache"), true, Arc::default());
        let err = step.clone().catalog_step()(&mut bundle, &others).unwrap_err();
        assert!(err.to_string().contains("server/main.ts"), "{err}");
        assert!(step.others.lock().unwrap().contains_key("signed_demo"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn r01_failed_dependency_rolls_back_only_new_resources_and_assets() {
        let root = std::env::temp_dir().join(format!(
            "americasm_r01_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();

        write_test_resource(
            &root,
            "unrelated",
            &[],
            "exports('ping', function() return 'unrelated-ok' end)\n",
            Some("print('unrelated client')\n"),
        );
        write_test_resource(
            &root,
            "res_c",
            &[],
            r#"
exports('c_ready', function() return 'c-up' end)
RegisterServerCallback('c:ping', function(src) return 'c-cb' end)
AddEventHandler('onResourceStop', function(res)
    if res == 'res_c' then
        print('RES_C_CLEANUP_RAN')
    end
end)
"#,
            Some("print('res_c client')\n"),
        );
        write_test_resource(
            &root,
            "res_b",
            &["res_c"],
            "error('res_b init boom')\n",
            Some("print('res_b client')\n"),
        );
        write_test_resource(
            &root,
            "res_a",
            &["res_b"],
            "exports('a_ready', function() return 'a-up' end)\n",
            Some("print('res_a client')\n"),
        );

        let mut mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        let (count, errs) = mgr.refresh();
        assert_eq!(count, 4);
        assert!(errs.is_empty());

        let unrelated_hash = mgr.catalog().discovered()["unrelated"].files["client/main.lua"]
            .blake3_hex
            .clone();
        let a_hash = mgr.catalog().discovered()["res_a"].files["client/main.lua"]
            .blake3_hex
            .clone();
        let b_hash = mgr.catalog().discovered()["res_b"].files["client/main.lua"]
            .blake3_hex
            .clone();
        let c_hash = mgr.catalog().discovered()["res_c"].files["client/main.lua"]
            .blake3_hex
            .clone();

        mgr.start("unrelated").expect("unrelated must start");
        let _ = mgr.drain_flush();

        let staged = mgr.catalog().stage_start_with_deps("res_a").unwrap();
        let names: Vec<_> = staged.bundles().iter().map(ResourceBundle::name).collect();
        assert_eq!(names, ["res_c", "res_b", "res_a"]);
        assert_eq!(mgr.catalog().running().len(), 1);
        for hash in [&a_hash, &b_hash, &c_hash] {
            assert!(mgr.catalog().lookup_client_asset_by_hash(hash).is_none());
        }

        let err = mgr
            .start("res_a")
            .expect_err("starting A->B->C must fail when B init fails");
        assert!(err.to_string().contains("res_b init boom"), "got {err}");

        // 1. Catalog running state: no advertised-but-unstarted A, no B, and newly-started C rolled back.
        assert!(
            !mgr.catalog().is_running("res_a"),
            "unstarted dependent res_a must NOT be marked running"
        );
        assert!(
            !mgr.catalog().is_running("res_b"),
            "failed dependency res_b must NOT be marked running"
        );
        assert!(
            !mgr.catalog().is_running("res_c"),
            "newly-started dependency res_c must be rolled back"
        );
        assert!(
            mgr.catalog().is_running("unrelated"),
            "preexisting unrelated resource must remain running"
        );

        // 2. Asset index & client manifest must NOT expose A, B, or rolled-back C, while keeping unrelated.
        assert!(mgr.catalog().lookup_client_asset_by_hash(&a_hash).is_none());
        assert!(mgr.catalog().lookup_client_asset_by_hash(&b_hash).is_none());
        assert!(mgr.catalog().lookup_client_asset_by_hash(&c_hash).is_none());
        assert!(
            mgr.catalog()
                .lookup_client_asset_by_hash(&unrelated_hash)
                .is_some()
        );
        let manifest_json = mgr.catalog().active_client_manifest_json();
        assert!(!manifest_json.contains("\"res_a\""));
        assert!(!manifest_json.contains("\"res_b\""));
        assert!(!manifest_json.contains("\"res_c\""));
        assert!(manifest_json.contains("\"unrelated\""));

        // 3. Runtime / exports / callbacks: res_c must be unloaded; unrelated still works.
        assert!(mgr.call_export("res_c", "c_ready", vec![]).is_err());
        assert!(mgr.call_export("res_a", "a_ready", vec![]).is_err());
        let (cb_ok, _) = mgr
            .dispatch_server_callback(PlayerId(1), 1, "c:ping", vec![])
            .unwrap();
        assert!(
            !cb_ok,
            "rolled-back res_c callback must not remain registered"
        );
        assert_eq!(
            mgr.call_export("unrelated", "ping", vec![]).unwrap(),
            ScriptValue::Str("unrelated-ok".to_owned())
        );

        // 4. Cleanup handler for newly-started res_c ran during rollback.
        let flush = mgr.drain_flush();
        assert!(
            flush
                .logs
                .iter()
                .any(|(_, msg)| msg.contains("RES_C_CLEANUP_RAN")),
            "expected res_c onResourceStop cleanup handler to run on rollback, logs={:?}",
            flush.logs
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn r01_preexisting_dependency_survives_rollback_and_start_hook_failure_rolls_back() {
        let root = std::env::temp_dir().join(format!(
            "americasm_r01_preexisting_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();

        write_test_resource(
            &root,
            "base_c",
            &[],
            r#"
exports('alive', function() return 'base-ok' end)
AddEventHandler('onResourceStart', function(res)
    if res ~= 'base_c' then error('unrelated observer failed') end
end)
"#,
            Some("print('base_c')\n"),
        );
        write_test_resource(
            &root,
            "mid_b",
            &["base_c"],
            r#"
exports('mid', function() return 'mid-up' end)
AddEventHandler('onResourceStart', function(res)
    if res == 'mid_b' then
        error('mid_b start hook failed')
    end
end)
"#,
            Some("print('mid_b')\n"),
        );
        write_test_resource(
            &root,
            "top_a",
            &["mid_b"],
            "exports('top', function() return 'top-up' end)\n",
            Some("print('top_a')\n"),
        );

        let mut mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        let _ = mgr.refresh();
        mgr.start("base_c").expect("base_c starts first");

        let err = mgr
            .start("top_a")
            .expect_err("mid_b onResourceStart failure must fail top_a start");
        assert!(
            err.to_string().contains("mid_b start hook failed"),
            "got {err}"
        );

        // Preexisting base_c MUST stay running, while mid_b and top_a are rolled back / never started.
        assert!(mgr.catalog().is_running("base_c"));
        assert!(!mgr.catalog().is_running("mid_b"));
        assert!(!mgr.catalog().is_running("top_a"));
        assert_eq!(
            mgr.call_export("base_c", "alive", vec![]).unwrap(),
            ScriptValue::Str("base-ok".to_owned())
        );
        assert!(mgr.call_export("mid_b", "mid", vec![]).is_err());

        // A preexisting listener cannot block a subsequent valid start.
        std::fs::write(root.join("mid_b/server/main.lua"), "print('ready')").unwrap();
        assert!(mgr.refresh().1.is_empty());
        assert_eq!(mgr.start("top_a").unwrap(), ["mid_b", "top_a"]);
        assert!(mgr.catalog().is_running("base_c"));
        assert!(mgr.catalog().is_running("mid_b"));
        assert!(mgr.catalog().is_running("top_a"));
        assert!(mgr.ensure("top_a").unwrap().is_empty());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn r01_uses_running_dependency_version_even_after_refresh() {
        let root = make_temp_bundle_root("running_version");
        let mut mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        mgr.start("signed_demo").unwrap();
        let dep = root.join("signed_demo/resource.toml");
        let previous = std::fs::read_to_string(&dep).unwrap();
        std::fs::write(dep, previous.replace("1.0.0", "2.0.0")).unwrap();
        let app = write_test_resource(&root, "app", &["signed_demo"], "", None);
        let manifest = app.join("resource.toml");
        let previous = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(manifest, previous.replace(">=1.0.0", ">=2.0.0")).unwrap();
        assert!(mgr.refresh().1.is_empty());
        assert!(matches!(
            mgr.start("app"),
            Err(ScriptError::Resource(
                ResourceError::IncompatibleDependencyVersion { .. }
            ))
        ));
        assert_eq!(mgr.catalog().running().len(), 1);
        assert!(mgr.resource_runtime_kind("signed_demo").is_some());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn r01_failed_signed_group_does_not_raise_version_floor() {
        let root = make_temp_bundle_root("failed_floor");
        let failed = write_test_resource(&root, "app", &["signed_demo"], "error('boom')", None);
        let signer = PlayerIdentity::generate().unwrap();
        let pubkey = encode_ed25519_pubkey_hex(&signer.verifying_key_bytes());
        sign_resource_bundle(&root.join("signed_demo"), "1.0.0", &signer).unwrap();
        sign_resource_bundle(&failed, "1.0.0", &signer).unwrap();
        let floor = root.join("floor.txt");
        let mut mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        mgr.set_signed_resource_policy(true, &[pubkey]);
        mgr.set_signed_version_floor_file(floor.clone());
        assert!(mgr.start("app").unwrap_err().to_string().contains("boom"));
        assert!(mgr.signed_version_floor.is_empty());
        assert!(!floor.exists());
        assert!(mgr.catalog().running().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fixed_ticks_keep_lua_timers_on_the_simulation_clock() {
        let root = make_temp_bundle_root("fixed_clock");
        std::fs::write(
            root.join("signed_demo/server/main.lua"),
            r#"
            local elapsed, frames, fired = 0, 0, 0
            OnTick(function(dt)
                elapsed = elapsed + dt
                frames = frames + 1
            end)
            SetTimeout(1000, function() fired = fired + 1 end)
            SetTimeout(5000, function() fired = fired + 1 end)
            exports("clock", function() return {elapsed, frames, fired} end)
            "#,
        )
        .unwrap();
        let mut failures = Vec::new();
        for hz in [5_u16, 25, 30, 60, 120] {
            let mut mgr = ResourceManager::new(
                &root,
                LuaSandboxConfig {
                    hard_budget_us: 200_000,
                    ..LuaSandboxConfig::default()
                },
            );
            mgr.start("signed_demo").unwrap();
            let rate = i64::from(hz);
            for frame in 1..=5 * rate + 1 {
                mgr.tick_fixed(hz).unwrap();
                let observed = mgr.call_export("signed_demo", "clock", vec![]).unwrap();
                let elapsed = frame * 1000 / rate;
                let fired = i64::from(elapsed >= 1000) + i64::from(elapsed >= 5000);
                let expected = ScriptValue::Array(vec![
                    ScriptValue::Int(elapsed),
                    ScriptValue::Int(frame),
                    ScriptValue::Int(fired),
                ]);
                if observed != expected {
                    failures.push((hz, frame, observed));
                    break;
                }
            }
        }
        std::fs::remove_dir_all(&root).unwrap();
        assert!(failures.is_empty(), "Lua clock drift: {failures:?}");
    }

    #[test]
    fn quarantine_releases_both_pending_and_already_downed_players() {
        let root = make_temp_bundle_root("downed");
        std::fs::write(
            root.join("signed_demo/server/main.lua"),
            r#"
            AddEventHandler("playerDied", function(pid)
                if pid == 1 then
                    SetStateBag("player:1", "player:downed", true, true)
                else
                    SetStateBag("player:2", "death:respawnPending", true, false)
                    while true do end
                end
            end)
        "#,
        )
        .unwrap();
        let sandbox = LuaSandboxConfig {
            hard_budget_us: 50_000,
            ..LuaSandboxConfig::default()
        };
        let mut mgr = ResourceManager::new(&root, sandbox);
        assert!(mgr.refresh().1.is_empty());
        mgr.start("signed_demo").unwrap();
        mgr.dispatch_server_hook("playerDied", None, vec![ScriptValue::Int(1)])
            .unwrap();
        assert_eq!(mgr.drain_flush().dirty_state_bags.len(), 1);
        assert!(mgr.host().drain_abandoned_player_flags().is_empty());
        // One slow call is a strike, not a kill: quarantine needs 3 trips inside 60 s.
        for strike in 1..=3 {
            let err = mgr
                .dispatch_server_hook("playerDied", None, vec![ScriptValue::Int(2)])
                .unwrap_err();
            assert!(matches!(err, ScriptError::WatchdogTimeout { .. }));
            assert_eq!(mgr.runtime().is_quarantined("signed_demo"), strike == 3);
            if strike < 3 {
                assert!(mgr.host().drain_abandoned_player_flags().is_empty());
            }
        }
        let _ = mgr.drain_flush();
        let mut lost = mgr.host().drain_abandoned_player_flags();
        lost.sort();
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(
            lost,
            vec![
                (PlayerId(1), "player:downed"),
                (PlayerId(2), "death:respawnPending")
            ]
        );
    }

    #[test]
    fn signed_resource_verification_rejects_script_tampering_and_manifest_only_sigs() {
        let root = make_temp_bundle_root("tamper");
        let res_dir = root.join("signed_demo");
        let signer = PlayerIdentity::generate().unwrap();
        let pubkey_hex = encode_ed25519_pubkey_hex(&signer.verifying_key_bytes());

        // 1. Valid full-tree bundle signature loads cleanly.
        sign_resource_bundle(&res_dir, "1.0.0", &signer).unwrap();
        let mut mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        mgr.set_signed_resource_policy(true, std::slice::from_ref(&pubkey_hex));
        let _ = mgr.refresh();
        let started = mgr
            .start("signed_demo")
            .expect("valid signed bundle must start");
        assert_eq!(started, vec!["signed_demo".to_owned()]);

        // 2. Tamper with server/main.lua while keeping resource.toml + resource.toml.sig.json intact -> REJECTED!
        std::fs::write(res_dir.join("server/main.lua"), "print('pwned')\n").unwrap();
        let mut mgr2 = ResourceManager::new(&root, LuaSandboxConfig::default());
        mgr2.set_signed_resource_policy(true, std::slice::from_ref(&pubkey_hex));
        let _ = mgr2.refresh();
        let err2 = mgr2
            .start("signed_demo")
            .expect_err("tampered script must be rejected");
        assert!(
            err2.to_string().contains(".sig.json") || err2.to_string().contains("verification"),
            "expected signature verification error, got {err2}"
        );

        // 3. Old bypass: signing only resource.toml directly (not the bundle tree) -> REJECTED!
        let manifest_only =
            sign_asi_file(&res_dir.join("resource.toml"), "1.0.0", &signer).unwrap();
        manifest_only
            .save_json(&res_dir.join("resource.toml.sig.json"))
            .unwrap();
        let mut mgr3 = ResourceManager::new(&root, LuaSandboxConfig::default());
        mgr3.set_signed_resource_policy(true, std::slice::from_ref(&pubkey_hex));
        let _ = mgr3.refresh();
        let err3 = mgr3
            .start("signed_demo")
            .expect_err("manifest-only signature must not bypass tree digest");
        assert!(
            err3.to_string().contains(".sig.json") || err3.to_string().contains("verification"),
            "expected signature verification error, got {err3}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn restart_enforces_bundle_signature_like_start() {
        let root = make_temp_bundle_root("restart");
        let res_dir = root.join("signed_demo");
        let signer = PlayerIdentity::generate().unwrap();
        let pubkey_hex = encode_ed25519_pubkey_hex(&signer.verifying_key_bytes());
        sign_resource_bundle(&res_dir, "1.0.0", &signer).unwrap();
        let mut mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        mgr.set_signed_resource_policy(true, std::slice::from_ref(&pubkey_hex));
        let _ = mgr.refresh();
        mgr.start("signed_demo")
            .expect("valid signed bundle must start");
        mgr.restart("signed_demo")
            .expect("untouched signed bundle must restart");

        // Tampered script + restart (audit sig-01 + R02) must be refused BEFORE unloading
        // the previously verified running revision, and must never execute the tampered script.
        let _ = mgr.drain_flush();
        std::fs::write(res_dir.join("server/main.lua"), "print('pwned')\n").unwrap();
        let err = mgr
            .restart("signed_demo")
            .expect_err("tampered bundle must not hot-reload");
        assert!(err.to_string().contains("verification"), "got {err}");
        assert!(
            mgr.catalog().is_running("signed_demo"),
            "previously verified running revision must remain active when tampered replacement is rejected"
        );
        let flush = mgr.drain_flush();
        assert!(
            !flush.logs.iter().any(|(_, m)| m.contains("pwned")),
            "tampered script must never execute"
        );

        // A never-started unsigned resource must not load through restart either.
        let evil = root.join("evil");
        std::fs::create_dir_all(evil.join("server")).unwrap();
        std::fs::write(
            evil.join("resource.toml"),
            "[resource]\nname = \"evil\"\nversion = \"1.0.0\"\n[scripts]\nserver = [\"server/main.lua\"]\n",
        )
        .unwrap();
        std::fs::write(evil.join("server/main.lua"), "print('evil')\n").unwrap();
        assert!(mgr.restart("evil").is_err());
        assert!(!mgr.catalog().is_running("evil"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn signed_start_refuses_manifest_or_script_swapped_after_refresh() {
        let root = make_temp_bundle_root("toctou");
        let res_dir = root.join("signed_demo");
        let signer = PlayerIdentity::generate().unwrap();
        let pubkey_hex = encode_ed25519_pubkey_hex(&signer.verifying_key_bytes());
        sign_resource_bundle(&res_dir, "1.0.0", &signer).unwrap();
        let signed_manifest = std::fs::read(res_dir.join("resource.toml")).unwrap();

        // 1. A different manifest is on disk at refresh time; the signed one is restored before
        //    start. The refresh-time manifest must not be registered.
        std::fs::write(
            res_dir.join("resource.toml"),
            "[resource]\nname = \"signed_demo\"\nversion = \"1.0.1\"\n[scripts]\nserver = [\"server/main.lua\"]\n",
        )
        .unwrap();
        let mut mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        mgr.set_signed_resource_policy(true, std::slice::from_ref(&pubkey_hex));
        let _ = mgr.refresh();
        std::fs::write(res_dir.join("resource.toml"), &signed_manifest).unwrap();
        let err = mgr
            .start("signed_demo")
            .expect_err("manifest parsed before verification must not be registered");
        assert!(err.to_string().contains("signed"), "got {err}");
        assert!(!mgr.catalog().is_running("signed_demo"));

        // 2. Script bytes that differ from the indexed digest are never executed.
        let mut mgr2 = ResourceManager::new(&root, LuaSandboxConfig::default());
        let _ = mgr2.refresh();
        std::fs::write(res_dir.join("server/main.lua"), "print('swapped')\n").unwrap();
        assert!(mgr2.start("signed_demo").is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn signed_bundle_rollback_to_older_version_is_refused() {
        let root = make_temp_bundle_root("rollback");
        let res_dir = root.join("signed_demo");
        let signer = PlayerIdentity::generate().unwrap();
        let pubkey_hex = encode_ed25519_pubkey_hex(&signer.verifying_key_bytes());
        // Keep a signed copy of 1.0.0 to roll back to later.
        sign_resource_bundle(&res_dir, "1.0.0", &signer).unwrap();
        let v1_manifest = std::fs::read(res_dir.join("resource.toml")).unwrap();
        let v1_sig = std::fs::read(res_dir.join("resource.toml.sig.json")).unwrap();
        // Publish 1.1.0.
        std::fs::write(
            res_dir.join("resource.toml"),
            "[resource]\nname = \"signed_demo\"\nversion = \"1.1.0\"\n[scripts]\nserver = [\"server/main.lua\"]\n",
        )
        .unwrap();
        sign_resource_bundle(&res_dir, "1.1.0", &signer).unwrap();

        let floor_file = root.join("signed_floor.txt");
        let mut mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        mgr.set_signed_resource_policy(true, std::slice::from_ref(&pubkey_hex));
        mgr.set_signed_version_floor_file(floor_file.clone());
        let _ = mgr.refresh();
        mgr.start("signed_demo").expect("signed 1.1.0 must start");
        mgr.stop("signed_demo").unwrap();

        // Roll back to the still validly signed 1.0.0 bundle.
        std::fs::write(res_dir.join("resource.toml"), &v1_manifest).unwrap();
        std::fs::write(res_dir.join("resource.toml.sig.json"), &v1_sig).unwrap();
        let err = mgr
            .restart("signed_demo")
            .expect_err("older signed bundle must be refused");
        assert!(err.to_string().contains("rollback"), "got {err}");

        // The floor survives a server restart.
        let mut mgr2 = ResourceManager::new(&root, LuaSandboxConfig::default());
        mgr2.set_signed_resource_policy(true, std::slice::from_ref(&pubkey_hex));
        mgr2.set_signed_version_floor_file(floor_file);
        let _ = mgr2.refresh();
        assert!(mgr2.start("signed_demo").is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_snapshot_prunes_departed_players_over_1200_reconnect_cycles() {
        let root = std::env::temp_dir().join(format!(
            "am_resmgr_bag_cache_soak_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&root);
        let mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        let mut bags = StateBagStore::new();
        bags.apply_authoritative(
            BagTarget::Global,
            "world:weather",
            BagValue::Str("CLEAR".to_owned()),
            true,
        );

        for cycle in 1..=1_200u16 {
            let pid = PlayerId(cycle);
            bags.apply_authoritative(
                BagTarget::Player(pid),
                "economy:balance",
                BagValue::Int(500),
                true,
            );
            bags.apply_authoritative(
                BagTarget::Player(pid),
                "server:private_note",
                BagValue::Bool(true),
                false,
            );
            let players = BTreeMap::from([(pid, [1.0, 2.0, 30.0])]);
            let buckets = BTreeMap::from([(pid, 0u32)]);
            mgr.sync_snapshot(players, buckets, &bags, Vec::new());
            // Player disconnects and server clears their StateBagStore entries.
            bags.remove_player(pid);
            mgr.sync_snapshot(BTreeMap::new(), BTreeMap::new(), &bags, Vec::new());
        }

        let targets = mgr.lua_bag_cache_target_count();
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            targets <= 1,
            "departed player entries leaked in Lua bag_cache: {targets} targets after 1,200 cycles"
        );
    }

    #[test]
    fn soak_23res_permissions_and_compat_framework_stay_bounded_across_400_unique_joins() {
        let res_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("resources");
        assert!(res_root.is_dir(), "workspace resources/ missing");

        let mut mgr = ResourceManager::new(
            &res_root,
            LuaSandboxConfig {
                hard_budget_us: 200_000,
                ..LuaSandboxConfig::default()
            },
        );
        let _ = mgr.refresh();
        mgr.start("americasm-permissions")
            .expect("americasm-permissions must start");
        mgr.start("americasm-compat-framework")
            .expect("americasm-compat-framework must start");
        let _ = mgr.drain_flush();

        let baseline_ace = mgr
            .ace()
            .lock()
            .unwrap()
            .ephemeral_count_for("americasm-permissions");
        let mut mem_at_50 = 0usize;

        for cycle in 1..=400u16 {
            let pid = PlayerId(cycle);
            let cta = format!("cta:soak-{cycle:04}");
            let mut idents = BTreeMap::new();
            idents.insert(pid, cta);
            mgr.sync_player_identities(idents);
            mgr.dispatch_player_joining(pid, "SoakBot");
            let _ = mgr.drain_flush();

            // Mirrors end_client_session: client is removed from active roster before playerDropped.
            mgr.sync_player_identities(BTreeMap::new());
            mgr.dispatch_player_dropped(pid, "quit");
            let _ = mgr.drain_flush();
            if cycle % 10 == 0 {
                let _ = mgr.tick_fixed(25);
                let _ = mgr.drain_flush();
            }
            if cycle == 50 {
                mem_at_50 = mgr
                    .metrics("americasm-compat-framework")
                    .expect("compat-framework metrics")
                    .memory_bytes;
            }
        }

        // Flush incremental Lua GC so dead tables are collected before measuring heap delta.
        for _ in 0..40 {
            let _ = mgr.tick_fixed(25);
            let _ = mgr.drain_flush();
        }
        let mem_at_400 = mgr
            .metrics("americasm-compat-framework")
            .expect("compat-framework metrics")
            .memory_bytes;

        let after_ace = mgr
            .ace()
            .lock()
            .unwrap()
            .ephemeral_count_for("americasm-permissions");
        assert_eq!(
            after_ace, baseline_ace,
            "americasm-permissions leaked ephemeral ACE principals: baseline={baseline_ace} after_400={after_ace}"
        );

        // Player #401 joining after 400 unique cycles must still receive its native ACE principal
        // (would fail at MAX_EPHEMERAL_ACE_PER_RESOURCE=256 without cleanup), and drop cleanly.
        let pid_401 = PlayerId(401);
        mgr.sync_player_identities(BTreeMap::from([(pid_401, "cta:soak-0401".to_owned())]));
        mgr.dispatch_player_joining(pid_401, "Soak401");
        let _ = mgr.drain_flush();
        let active_ace = mgr
            .ace()
            .lock()
            .unwrap()
            .ephemeral_count_for("americasm-permissions");
        assert_eq!(
            active_ace,
            baseline_ace + 1,
            "player #401 must receive its native ACE principal past 256 unique joins"
        );
        // Modified compat-framework player state must still survive disconnect + reconnect.
        let set_job_ok = mgr
            .call_export(
                "americasm-compat-framework",
                "SetJob",
                vec![
                    ScriptValue::Int(401),
                    ScriptValue::Str("police".to_owned()),
                    ScriptValue::Int(2),
                ],
            )
            .unwrap();
        assert_eq!(set_job_ok, ScriptValue::Bool(true));
        mgr.sync_player_identities(BTreeMap::new());
        mgr.dispatch_player_dropped(pid_401, "quit");
        let _ = mgr.drain_flush();
        assert_eq!(
            mgr.ace()
                .lock()
                .unwrap()
                .ephemeral_count_for("americasm-permissions"),
            baseline_ace
        );
        let pid_402 = PlayerId(402);
        mgr.sync_player_identities(BTreeMap::from([(pid_402, "cta:soak-0401".to_owned())]));
        mgr.dispatch_player_joining(pid_402, "Soak401Rejoined");
        let _ = mgr.drain_flush();
        let job_rejoined = mgr
            .call_export(
                "americasm-compat-framework",
                "GetPlayerData",
                vec![ScriptValue::Int(402)],
            )
            .unwrap();
        assert!(
            format!("{job_rejoined:?}").contains("police"),
            "modified job must survive disconnect/reconnect: got {job_rejoined:?}"
        );

        let growth = mem_at_400.saturating_sub(mem_at_50);
        assert!(
            growth <= 64 * 1024,
            "americasm-compat-framework Lua heap leaked across 350 unique join/drop cycles: at_50={mem_at_50} B, at_400={mem_at_400} B (growth={growth} B)"
        );
    }

    #[test]
    fn soak_character_creator_evicts_db_backed_grants_on_drop_and_reloads_from_sqlite() {
        let res_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("resources");
        assert!(res_root.is_dir(), "workspace resources/ missing");

        let db_dir = std::env::temp_dir().join(format!(
            "am_resmgr_char_creator_f1_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&db_dir);
        std::fs::create_dir_all(&db_dir).unwrap();
        let db_path = db_dir.join("creator_f1.sqlite");
        let (mut db, _snap) = crate::db::ServerDb::open(&db_path, None, None, None)
            .expect("open temp ServerDb");

        let mut mgr = ResourceManager::new(
            &res_root,
            LuaSandboxConfig {
                hard_budget_us: 200_000,
                ..LuaSandboxConfig::default()
            },
        );
        mgr.set_db_bridge(Some(Arc::new(db.handle())));
        let _ = mgr.refresh();
        mgr.start("americasm-character-creator")
            .expect("americasm-character-creator must start");
        let _ = mgr.drain_flush();

        let mut bags = StateBagStore::new();
        let mut mem_at_50 = 0usize;

        for cycle in 1..=400u16 {
            let pid = PlayerId(cycle);
            let cta = format!("cta:cc-{cycle:04}");
            bags.apply_authoritative(
                BagTarget::Player(pid),
                "character:appearance",
                BagValue::Str(format!(
                    r#"{{"first":"Alex","last":"User{cycle}","model":"mp_m_freemode_01"}}"#
                )),
                true,
            );
            let players = BTreeMap::from([(pid, [0.0, 0.0, 30.0])]);
            let buckets = BTreeMap::from([(pid, 0u32)]);
            mgr.sync_player_identities(BTreeMap::from([(pid, cta)]));
            mgr.sync_snapshot(players, buckets, &bags, Vec::new());

            let done = mgr
                .call_export(
                    "americasm-character-creator",
                    "CompleteCreator",
                    vec![
                        ScriptValue::Int(i64::from(cycle)),
                        ScriptValue::Str("Alex".to_owned()),
                        ScriptValue::Str(format!("User{cycle}")),
                        ScriptValue::Str("mp_m_freemode_01".to_owned()),
                    ],
                )
                .unwrap();
            assert!(
                format!("{done:?}").contains("ok\": Bool(true)")
                    || format!("{done:?}").contains("(\"ok\", Bool(true))"),
                "CompleteCreator failed at cycle {cycle}: {done:?}"
            );
            let _ = mgr.drain_flush();

            // Mirrors end_client_session: client removed from roster before playerDropped.
            bags.remove_player(pid);
            mgr.sync_player_identities(BTreeMap::new());
            mgr.sync_snapshot(BTreeMap::new(), BTreeMap::new(), &bags, Vec::new());
            mgr.dispatch_player_dropped(pid, "quit");
            let _ = mgr.drain_flush();

            if cycle % 10 == 0 {
                let _ = mgr.tick_fixed(25);
                let _ = mgr.drain_flush();
            }
            if cycle == 50 {
                for _ in 0..20 {
                    let _ = mgr.tick_fixed(25);
                    let _ = mgr.drain_flush();
                }
                mem_at_50 = mgr
                    .metrics("americasm-character-creator")
                    .expect("character-creator metrics")
                    .memory_bytes;
            }
        }

        for _ in 0..40 {
            let _ = mgr.tick_fixed(25);
            let _ = mgr.drain_flush();
        }
        let mem_at_400 = mgr
            .metrics("americasm-character-creator")
            .expect("character-creator metrics")
            .memory_bytes;

        // Reconnect cta:cc-0001 on a fresh PlayerId WITHOUT character:appearance bag;
        // must still be RP-locked via SQLite loadLockedFromDb reload!
        let pid_rejoin = PlayerId(500);
        mgr.sync_player_identities(BTreeMap::from([(pid_rejoin, "cta:cc-0001".to_owned())]));
        mgr.sync_snapshot(
            BTreeMap::from([(pid_rejoin, [0.0, 0.0, 30.0])]),
            BTreeMap::from([(pid_rejoin, 0u32)]),
            &bags,
            Vec::new(),
        );
        let locked = mgr
            .call_export(
                "americasm-character-creator",
                "IsCharacterLocked",
                vec![ScriptValue::Int(500)],
            )
            .unwrap();
        assert_eq!(
            locked,
            ScriptValue::Bool(true),
            "evicted DB-backed grant must reload as RP-locked on reconnect"
        );
        mgr.sync_player_identities(BTreeMap::new());
        mgr.dispatch_player_dropped(pid_rejoin, "quit");
        let _ = mgr.drain_flush();

        drop(mgr);
        let _ = db.shutdown();
        let _ = std::fs::remove_dir_all(&db_dir);

        let growth = mem_at_400.saturating_sub(mem_at_50);
        assert!(
            growth <= 40 * 1024,
            "americasm-character-creator Lua heap leaked across 350 unique character creations: at_50={mem_at_50} B, at_400={mem_at_400} B (growth={growth} B)"
        );
    }

    #[test]
    fn r02_hot_reload_validates_before_unloading_active_working_resource() {
        let root = std::env::temp_dir().join(format!(
            "americasm_r02_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let svc_dir = write_test_resource(
            &root,
            "svc",
            &[],
            "exports('ver', function() return 'v1' end)\n",
            Some("print('svc client v1')\n"),
        );

        let mut mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        let _ = mgr.refresh();
        mgr.start("svc").expect("svc v1 must start");
        let v1_hash = mgr.catalog().running()["svc"].files["client/main.lua"]
            .blake3_hex
            .clone();

        // 1. Malformed resource.toml on hot reload must keep v1 serving untouched!
        std::fs::write(svc_dir.join("resource.toml"), "[resource\nnot valid toml").unwrap();
        assert!(
            mgr.restart("svc").is_err(),
            "malformed resource.toml must fail hot reload"
        );
        assert!(
            mgr.catalog().is_running("svc"),
            "v1 must remain running in catalog after malformed manifest reload"
        );
        assert_eq!(
            mgr.call_export("svc", "ver", vec![]).unwrap(),
            ScriptValue::Str("v1".to_owned()),
            "v1 runtime must still serve active callers after malformed manifest reload"
        );
        assert!(mgr.catalog().lookup_client_asset_by_hash(&v1_hash).is_some());

        // 2. Missing dependency on hot reload must also keep v1 serving untouched!
        std::fs::write(
            svc_dir.join("resource.toml"),
            "[resource]\nname = \"svc\"\nversion = \"1.1.0\"\ndependencies = [\"nonexistent_dep >=1.0.0\"]\n\n[scripts]\nserver = [\"server/main.lua\"]\nclient = [\"client/main.lua\"]\n",
        )
        .unwrap();
        assert!(
            mgr.restart("svc").is_err(),
            "missing dependency must fail hot reload"
        );
        assert!(
            mgr.catalog().is_running("svc"),
            "v1 must remain running after missing-dependency reload"
        );
        assert_eq!(
            mgr.call_export("svc", "ver", vec![]).unwrap(),
            ScriptValue::Str("v1".to_owned()),
            "v1 runtime must still serve active callers after missing-dependency reload"
        );

        // 3. Valid config but failing onResourceStart hook must fail reload and report explicit stopped state everywhere.
        std::fs::write(
            svc_dir.join("resource.toml"),
            "[resource]\nname = \"svc\"\nversion = \"1.2.0\"\n\n[scripts]\nserver = [\"server/main.lua\"]\nclient = [\"client/main.lua\"]\n",
        )
        .unwrap();
        std::fs::write(
            svc_dir.join("server/main.lua"),
            r#"
exports('ver', function() return 'v2-broken' end)
AddEventHandler('onResourceStart', function(res)
    if res == 'svc' then
        error('v2 start hook failed')
    end
end)
"#,
        )
        .unwrap();
        let hook_err = mgr
            .restart("svc")
            .expect_err("failed onResourceStart hook must fail hot reload");
        assert!(hook_err.to_string().contains("v2 start hook failed"), "got {hook_err}");
        assert!(
            !mgr.catalog().is_running("svc"),
            "catalog must explicitly report stopped after failed start hook"
        );
        assert!(
            mgr.call_export("svc", "ver", vec![]).is_err(),
            "failed v2 runtime must be unloaded"
        );
        assert!(
            mgr.catalog().lookup_client_asset_by_hash(&v1_hash).is_none(),
            "stopped resource assets must be cleared from client index"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
