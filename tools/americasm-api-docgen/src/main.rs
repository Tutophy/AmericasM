//! CLI binary for `americasm-api-docgen`.

#![forbid(unsafe_code)]

use std::io;
use std::path::PathBuf;

use americasm_api_docgen::{HtmlSiteConfig, TYPESCRIPT_DIR, generate_docs, generate_html_site};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "americasm-api-docgen",
    about = "Generate Markdown docs (AMERICASM_LUA_API.md), LuaLS stubs (americasm_natives.lua), TypeScript declarations (americasm.d.ts), and optional Flat Industrial static HTML docs site (--html-site)"
)]
struct Cli {
    /// Output directory where generated Markdown docs and IDE stubs will be written.
    /// Defaults to `docs/generated` unless `--html-site` is specified alone.
    #[arg(long)]
    out_dir: Option<PathBuf>,

    /// Optional resources directory containing `*/resource.toml` manifests with `[exports]`.
    #[arg(long)]
    resources_dir: Option<PathBuf>,

    /// Generate a zero-dependency Flat Industrial static HTML/CSS/JS docs site in `<dir>`.
    #[arg(long)]
    html_site: Option<PathBuf>,

    /// Directory containing source Markdown guides (`MODDING_SDK.md`, `MIGRATING_FROM_FIVEM.md`, `SERVER_ADMIN_GUIDE.md`).
    #[arg(long, default_value = "docs")]
    docs_dir: PathBuf,

    /// Also copy the editor files (LuaLS stubs and TypeScript declarations) into this folder
    /// (the npm types package and the VS Code extension read them from `sdk/`).
    #[arg(long)]
    sdk_dir: Option<PathBuf>,

    /// Write nothing: exit with an error when the committed files in `--out-dir` (and
    /// `--sdk-dir`) differ from what the generator produces now.
    #[arg(long)]
    check: bool,

    /// Directory containing example gamemode resources (`examples/*/resource.toml`).
    #[arg(long, default_value = "examples")]
    examples_dir: PathBuf,
}

/// Files `--check` compares.
const CHECKED_FILES: &[&str] = &[
    "AMERICASM_LUA_API.md",
    "americasm_natives.lua",
    "americasm_named_natives.lua",
    "americasm.d.ts",
    "americasm-api.json",
];

/// Files copied to `--sdk-dir`.
const SDK_FILES: &[&str] = &[
    "americasm_natives.lua",
    "americasm_named_natives.lua",
    "americasm.d.ts",
];

fn main() -> io::Result<()> {
    let cli = Cli::parse();
    let default_resources = PathBuf::from("resources");
    let resources_dir = match cli.resources_dir.as_deref() {
        Some(dir) => Some(dir.to_path_buf()),
        None if default_resources.is_dir() => Some(default_resources),
        None => None,
    };

    // Emit Markdown + IDE stubs when `--out-dir` is given or when `--html-site` is not set.
    let emit_out_dir = match (&cli.out_dir, &cli.html_site) {
        (Some(dir), _) => Some(dir.clone()),
        (None, None) => Some(PathBuf::from("docs/generated")),
        (None, Some(_)) => None,
    };

    if let Some(out_dir) = emit_out_dir {
        if cli.check {
            let tmp = std::env::temp_dir().join(format!("americasm-docgen-check-{}", std::process::id()));
            generate_docs(&tmp, resources_dir.as_deref())?;
            let mut stale = Vec::new();
            for name in CHECKED_FILES {
                let fresh = std::fs::read(tmp.join(name)).unwrap_or_default();
                let mut targets = vec![out_dir.join(name)];
                if let Some(sdk) = &cli.sdk_dir
                    && SDK_FILES.contains(name)
                {
                    targets.push(sdk.join(name));
                }
                for t in targets {
                    if std::fs::read(&t).unwrap_or_default() != fresh {
                        stale.push(t.display().to_string());
                    }
                }
            }
            if let Some(sdk) = &cli.sdk_dir {
                for entry in std::fs::read_dir(tmp.join(TYPESCRIPT_DIR))? {
                    let entry = entry?;
                    let committed = sdk.join(TYPESCRIPT_DIR).join(entry.file_name());
                    if std::fs::read(&committed).unwrap_or_default() != std::fs::read(entry.path())? {
                        stale.push(committed.display().to_string());
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&tmp);
            if stale.is_empty() {
                println!("Generated API files are up to date.");
                return Ok(());
            }
            eprintln!("Out of date (run americasm-api-docgen without --check):");
            for s in &stale {
                eprintln!("  {s}");
            }
            std::process::exit(1);
        }
        let report = generate_docs(&out_dir, resources_dir.as_deref())?;
        if let Some(sdk) = &cli.sdk_dir {
            std::fs::create_dir_all(sdk)?;
            for name in SDK_FILES {
                let from = out_dir.join(name);
                if from.is_file() {
                    std::fs::copy(&from, sdk.join(name))?;
                }
            }
            let types = sdk.join(TYPESCRIPT_DIR);
            std::fs::create_dir_all(&types)?;
            for entry in std::fs::read_dir(out_dir.join(TYPESCRIPT_DIR))? {
                let entry = entry?;
                std::fs::copy(entry.path(), types.join(entry.file_name()))?;
            }
        }
        println!(
            "Typed {} built-in events and {} named client natives.",
            report.event_count, report.named_native_count
        );
        println!(
            "Generated AMERICASM_LUA_API.md, americasm_natives.lua, americasm.d.ts, API.g.cs (+ legacy CTA aliases): {} bindings, {} resources ({} exports) in {}",
            report.binding_count,
            report.resource_count,
            report.export_count,
            out_dir.display()
        );
    }

    if let Some(site_dir) = cli.html_site {
        let config = HtmlSiteConfig {
            out_dir: site_dir.clone(),
            resources_dir,
            docs_dir: cli.docs_dir,
            examples_dir: cli.examples_dir.is_dir().then_some(cli.examples_dir),
        };
        let report = generate_html_site(&config)?;
        println!(
            "Generated static HTML docs site in {}: {} pages, {} bindings, {} exports, {} examples ({} total files)",
            site_dir.display(),
            report.pages_written,
            report.binding_count,
            report.export_count,
            report.example_count,
            report.written_files.len()
        );
    }

    Ok(())
}
