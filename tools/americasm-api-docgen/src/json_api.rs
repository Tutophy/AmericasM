//! Machine-readable API and SDK reference (`americasm-api.json`) for tools, editor plugins
//! and the website: every scripting function, built-in event, typed resource export and
//! named game native, plus where the SDK files live. Same source as the Markdown and stubs.

use serde_json::{Value, json};

use americasm_scripting::ApiDocEntry;

use crate::ResourceExportsEntry;
use crate::events::BuiltinEvent;
use crate::named_natives::{self, NamedNative};

/// File name inside the output folder.
pub const JSON_FILE: &str = "americasm-api.json";

/// Version of this file's layout. Bump it when a field is renamed or removed.
pub const SCHEMA_VERSION: u32 = 1;

/// SDK files published next to the JSON, relative to the repository root.
const SDK_FILES: &[(&str, &str)] = &[
    ("lua", "sdk/americasm_natives.lua"),
    ("luaNamedNatives", "sdk/americasm_named_natives.lua"),
    ("typescript", "sdk/americasm.d.ts"),
    ("typescriptToLua", "sdk/typescript"),
    ("csharp", "dotnet/AmericasM.Runtime/API.g.cs"),
    ("markdown", "docs/AMERICASM_LUA_API.md"),
];

/// Renders the reference as pretty-printed JSON ending in a newline. Output is
/// deterministic (no timestamps) so `--check` can compare it.
pub fn render_json(
    version: &str,
    entries: &[ApiDocEntry],
    events: &[BuiltinEvent],
    exports: &[ResourceExportsEntry],
    natives: &[NamedNative],
) -> String {
    let functions: Vec<Value> = entries
        .iter()
        .map(|e| {
            json!({
                "name": e.name,
                "category": e.category,
                "side": e.side,
                "summary": e.summary,
                "params": e.params.iter().map(|p| json!({
                    "name": p.name,
                    "type": p.lua_type,
                    "description": p.description,
                })).collect::<Vec<_>>(),
                "returns": e.returns,
                "example": e.example,
            })
        })
        .collect();
    let events: Vec<Value> = events
        .iter()
        .map(|e| {
            json!({
                "name": e.name,
                "side": e.side.tag(),
                "cancellable": e.cancellable,
                "params": e.params.iter().map(|(name, ty)| json!({ "name": name, "type": ty })).collect::<Vec<_>>(),
                "description": e.description,
            })
        })
        .collect();
    let export_list = |list: &[americasm_resources::ExportSignatureDoc]| -> Vec<Value> {
        list.iter()
            .map(|x| {
                json!({
                    "name": x.name,
                    "params": x.params,
                    "returns": x.returns,
                    "description": x.description,
                })
            })
            .collect()
    };
    let resources: Vec<Value> = exports
        .iter()
        .map(|r| {
            json!({
                "resource": r.resource,
                "version": r.version,
                "description": r.description,
                "server": export_list(&r.server),
                "client": export_list(&r.client),
            })
        })
        .collect();
    let natives: Vec<Value> = natives
        .iter()
        .map(|n| {
            let (params, outs) = named_natives::signature(n);
            json!({
                "name": n.name,
                "hash": n.hash,
                "side": "client",
                "params": params.iter().map(|(name, ty)| json!({ "name": name, "type": ty })).collect::<Vec<_>>(),
                "returns": named_natives::return_type(n),
                "outReturns": outs,
            })
        })
        .collect();
    let sdk: serde_json::Map<String, Value> = SDK_FILES
        .iter()
        .map(|(key, path)| {
            (
                (*key).to_owned(),
                json!(format!(
                    "https://github.com/Vonsek/AmericasM/tree/v{version}/{path}"
                )),
            )
        })
        .collect();
    let doc = json!({
        "schemaVersion": SCHEMA_VERSION,
        "version": version,
        "source": "https://github.com/Vonsek/AmericasM",
        "counts": {
            "functions": functions.len(),
            "events": events.len(),
            "resources": resources.len(),
            "natives": natives.len(),
        },
        "sdk": sdk,
        "functions": functions,
        "events": events,
        "resourceExports": resources,
        "natives": natives,
    });
    let mut out = serde_json::to_string_pretty(&doc).expect("JSON values always serialize");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use americasm_scripting::BUILTIN_API_DOCS;

    #[test]
    fn json_lists_every_function_and_event() {
        let natives = named_natives::parse_named_natives(
            "\"WaypointRecordingGetCoord\", 0xA36F4C9ED04768BF, \"b\", \"iiV\",\n",
        );
        let text = render_json(
            "4.0.0",
            BUILTIN_API_DOCS,
            crate::events::BUILTIN_EVENTS,
            &[],
            &natives,
        );
        let v: Value = serde_json::from_str(&text).expect("valid JSON");
        assert_eq!(v["schemaVersion"], SCHEMA_VERSION);
        assert_eq!(v["version"], "4.0.0");
        assert_eq!(
            v["functions"].as_array().unwrap().len(),
            BUILTIN_API_DOCS.len()
        );
        assert_eq!(
            v["events"].as_array().unwrap().len(),
            crate::events::BUILTIN_EVENTS.len()
        );
        let native = &v["natives"][0];
        assert_eq!(native["name"], "WaypointRecordingGetCoord");
        assert_eq!(native["returns"], "boolean");
        assert_eq!(native["outReturns"][0], "vector3");
        assert_eq!(native["params"].as_array().unwrap().len(), 2);
        assert!(
            v["sdk"]["typescript"]
                .as_str()
                .unwrap()
                .contains("/v4.0.0/sdk/americasm.d.ts")
        );
        assert!(text.ends_with("}\n"));
    }
}
