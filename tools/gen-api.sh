#!/usr/bin/env sh
# Regenerates the scripting API reference and editor files from the engine's own tables:
#   docs/AMERICASM_LUA_API.md, docs/americasm.d.ts, docs/americasm_natives.lua,
#   docs/americasm_named_natives.lua, docs/americasm-api.json (machine-readable), and the same editor files in sdk/ (npm types package
#   and VS Code extension), plus sdk/typescript/ (types for TypeScript that compiles to Lua).
# Check only (CI): tools/gen-api.sh --check
set -eu
cd "$(dirname "$0")/.."
if [ "${1:-}" = "--check" ]; then
    exec cargo run -q -p americasm-api-docgen -- --out-dir docs --sdk-dir sdk --check
fi
out="${CARGO_TARGET_DIR:-target}/api-gen"
cargo run -q -p americasm-api-docgen -- --out-dir "$out" --sdk-dir sdk
for f in AMERICASM_LUA_API.md americasm.d.ts americasm_natives.lua americasm_named_natives.lua americasm-api.json; do
    cp "$out/$f" "docs/$f"
done
cp "$out/americasm_natives.lua" sdk/cta_natives.lua
cp "$out/API.g.cs" dotnet/AmericasM.Runtime/API.g.cs
echo "Updated docs/ and sdk/."
