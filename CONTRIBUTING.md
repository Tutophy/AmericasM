# Contributing to AmericasM

Thanks for helping. Bug reports, fixes, docs and new features are all welcome.

## Report a bug

The quickest way is `/bug` in the [Discord](https://discord.gg/8CRqESWxuS): attach your log and the bot files the issue for you.

On GitHub, use the [bug report form](https://github.com/Vonsek/AmericasM/issues/new/choose). Attach `americasm.log` from `%LOCALAPPDATA%\AmericasM\logs` (press **Win + R** and paste the path).

Security problems go through the [security policy](SECURITY.md), never a public issue.

## Branches

- `main` holds the latest release.
- `dev` is where the next release comes together. **Open pull requests against `dev`.**

Keep one change per pull request, and say how you tested it.

## Build and test

You need Windows, Rust 1.89 or newer, and the .NET 8 SDK for the C# tests. The server, protocol and script crates also build on Linux and macOS.

```powershell
cargo fmt --all
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace -- --test-threads=1
```

If you change bundled resources, also run:

```powershell
cargo run --locked -p americasm-cli -- validate resources
cargo run --locked -p americasm-cli -- conflicts resources
```

CI runs the same checks on every pull request.

## Style

- Rust is formatted with `cargo fmt` and must pass clippy with no warnings.
- Bundled UI uses flat colours: no CSS gradients in `resources/` (CI checks this).
- Commit messages follow `type(scope): what changed`, for example `fix(client): keep the car when a friend gets in`.

## Licence

By contributing you agree that your code is released under the licence of the folder it lands in: AGPL-3.0-or-later for `crates/`, `apps/`, `tools/`, `dotnet/` and `docker/`, MIT for `resources/` and `sdk/`.
