//! BLAKE3 file hash index, static `@<dep>/<path>` import resolver, hot-reload manifest diffing,
//! and resource catalog manager.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::ResourceError;
use crate::file_hash_cache::FileHashCache;
use crate::graph::resolve_start_order;
use crate::manifest::{ResourceManifest, parse_import_spec, resolve_confined_path};

/// Classification of a file declared in `resource.toml`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum FileKind {
    SharedScript,
    ServerScript,
    ClientScript,
    NuiFile,
    StreamAsset,
    /// The resource's own `resource.toml`: clients need its `[nui]` page/layer, script order,
    /// API version and capabilities to load the resource the same way the server does.
    Manifest,
}

impl FileKind {
    /// Returns true if clients are allowed to download this file over the BLAKE3 asset endpoint.
    ///
    /// Server-only scripts (`ServerScript`) are **NEVER** exposed to clients!
    pub const fn is_client_downloadable(self) -> bool {
        matches!(
            self,
            Self::SharedScript
                | Self::ClientScript
                | Self::NuiFile
                | Self::StreamAsset
                | Self::Manifest
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SharedScript => "shared_script",
            Self::ServerScript => "server_script",
            Self::ClientScript => "client_script",
            Self::NuiFile => "nui_file",
            Self::StreamAsset => "stream_asset",
            Self::Manifest => "manifest",
        }
    }
}

/// Indexed file entry with verified BLAKE3 hash and confined disk path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexedFile {
    pub rel_path: String,
    pub blake3_hex: String,
    pub size_bytes: u64,
    pub kind: FileKind,
    pub disk_path: PathBuf,
}

/// Whether a script path names a compiled .NET assembly (a C# resource's `.dll`).
pub fn is_assembly(rel: &str) -> bool {
    rel.len() > 4 && rel[rel.len() - 4..].eq_ignore_ascii_case(".dll")
}

/// Whether a script path names a JavaScript or TypeScript file that a server runs with Node.js
/// (`.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`). Type declarations (`.d.ts`) hold no code
/// and are skipped.
pub fn is_node_script(rel: &str) -> bool {
    let l = rel.to_ascii_lowercase();
    !is_type_declaration(rel)
        && [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"]
            .iter()
            .any(|e| l.ends_with(e))
}

/// Whether a script path names a TypeScript declaration file (`.d.ts`, `.d.mts`, `.d.cts`),
/// which editors read and no runtime runs.
pub fn is_type_declaration(rel: &str) -> bool {
    let l = rel.to_ascii_lowercase();
    [".d.ts", ".d.mts", ".d.cts"].iter().any(|e| l.ends_with(e))
}

/// Whether a script path names TypeScript that compiles to Lua (`.ts`, `.tsx`).
pub fn is_typescript(rel: &str) -> bool {
    let l = rel.to_ascii_lowercase();
    !is_type_declaration(rel) && (l.ends_with(".ts") || l.ends_with(".tsx"))
}

/// Complete indexed resource bundle ready for Lua VM loading and BLAKE3 asset serving.
#[derive(Clone, Debug)]
pub struct ResourceBundle {
    pub root_dir: PathBuf,
    pub manifest: ResourceManifest,
    pub files: BTreeMap<String, IndexedFile>,
    /// Verified static `@<dep>/<rel_path>` imported files resolved strictly from declared
    /// dependencies' allowlisted scripts.
    pub resolved_imports: BTreeMap<String, IndexedFile>,
    /// Set when this bundle's TypeScript was compiled to Lua.
    pub compiled: Option<CompiledScripts>,
}

/// What [`ResourceBundle::use_compiled`] replaced.
#[derive(Clone, Debug, Default)]
pub struct CompiledScripts {
    /// The TypeScript files as indexed. [`ResourceBundle::files`] has their Lua, under the same
    /// name.
    pub sources: BTreeMap<String, IndexedFile>,
    /// BLAKE3 of every file the compiler read, which includes files that only an import names.
    pub inputs: BTreeMap<String, String>,
    /// The server's `.ts` scripts run with Node.js from their sources; only clients get the Lua.
    pub server_runs_node: bool,
}

impl ResourceBundle {
    /// Loads `resource.toml` from `root_dir`, confines & hashes every declared file with BLAKE3.
    pub fn load_from_dir(root_dir: &Path) -> Result<Self, ResourceError> {
        Self::load_from_dir_cached(root_dir, None)
    }

    /// [`Self::load_from_dir`], taking the hash of each unchanged file from `hash_cache`.
    pub fn load_from_dir_cached(
        root_dir: &Path,
        hash_cache: Option<&FileHashCache>,
    ) -> Result<Self, ResourceError> {
        let manifest_path = root_dir.join("resource.toml");
        let mut manifest = ResourceManifest::load(&manifest_path)?;
        expand_stream_dirs(root_dir, &mut manifest)?;
        let mut files: BTreeMap<String, IndexedFile> = BTreeMap::new();

        let mut index_group = |paths: &[String], kind: FileKind| -> Result<(), ResourceError> {
            for rel in paths {
                let (norm, disk_path) = resolve_confined_path(root_dir, rel)?;
                if let Some(existing) = files.get(&norm)
                    && existing.kind != kind
                {
                    return Err(ResourceError::InvalidManifest(format!(
                        "conflicting FileKind for '{norm}': {:?} vs {:?}",
                        existing.kind, kind
                    )));
                }
                // Streamed: stream assets can be hundreds of MiB and must not be loaded whole.
                let hashed = match hash_cache {
                    Some(cache) => cache.hash_file(&disk_path, hash_file_streaming),
                    None => hash_file_streaming(&disk_path),
                };
                let (blake3_hex, size_bytes) = hashed.map_err(|source| ResourceError::Io {
                    path: disk_path.display().to_string(),
                    source,
                })?;
                files.insert(
                    norm.clone(),
                    IndexedFile {
                        rel_path: norm,
                        blake3_hex,
                        size_bytes,
                        kind,
                        disk_path,
                    },
                );
            }
            Ok(())
        };

        index_group(&manifest.scripts.shared, FileKind::SharedScript)?;
        index_group(&manifest.scripts.server, FileKind::ServerScript)?;
        index_group(&manifest.scripts.client, FileKind::ClientScript)?;
        index_group(&manifest.nui.files, FileKind::NuiFile)?;
        index_group(&manifest.stream.assets, FileKind::StreamAsset)?;
        index_group(&["resource.toml".to_owned()], FileKind::Manifest)?;

        Ok(Self {
            root_dir: root_dir.to_path_buf(),
            manifest,
            files,
            resolved_imports: BTreeMap::new(),
            compiled: None,
        })
    }

    /// The scripts that compile to Lua, with the side each runs on, in load order.
    pub fn typescript_scripts(&self) -> Vec<(String, FileKind)> {
        let s = &self.manifest.scripts;
        [
            (&s.shared, FileKind::SharedScript),
            (&s.server, FileKind::ServerScript),
            (&s.client, FileKind::ClientScript),
        ]
        .into_iter()
        .flat_map(|(list, kind)| list.iter().map(move |rel| (rel.clone(), kind)))
        .filter(|(rel, _)| is_typescript(rel))
        .collect()
    }

    /// Puts compiled Lua in place of TypeScript scripts: `lua` maps a script to the file on disk
    /// that holds its Lua. `inputs` and `server_runs_node` are kept as in [`CompiledScripts`].
    pub fn use_compiled(
        &mut self,
        lua: BTreeMap<String, PathBuf>,
        inputs: BTreeMap<String, String>,
        server_runs_node: bool,
    ) -> Result<(), ResourceError> {
        let mut sources = BTreeMap::new();
        for (rel, disk_path) in lua {
            let entry = self
                .files
                .get_mut(&rel)
                .ok_or_else(|| ResourceError::UnsafePath(rel.clone()))?;
            let (blake3_hex, size_bytes) =
                hash_file_streaming(&disk_path).map_err(|source| ResourceError::Io {
                    path: disk_path.display().to_string(),
                    source,
                })?;
            let compiled = IndexedFile {
                rel_path: rel.clone(),
                blake3_hex,
                size_bytes,
                kind: entry.kind,
                disk_path,
            };
            sources.insert(rel, std::mem::replace(entry, compiled));
        }
        self.compiled = Some(CompiledScripts {
            sources,
            inputs,
            server_runs_node,
        });
        Ok(())
    }

    /// Undoes [`Self::use_compiled`].
    pub fn restore_sources(&mut self) {
        if let Some(compiled) = self.compiled.take() {
            self.files.extend(compiled.sources);
        }
    }

    /// The TypeScript behind a compiled script.
    fn typescript_source(&self, rel: &str) -> Option<&IndexedFile> {
        self.compiled.as_ref()?.sources.get(rel)
    }

    /// Whether the server hands this script to Node.js.
    fn runs_on_node(&self, rel: &str) -> bool {
        is_node_script(rel)
            && self
                .compiled
                .as_ref()
                .is_none_or(|c| c.server_runs_node || !c.sources.contains_key(rel))
    }

    pub fn name(&self) -> &str {
        &self.manifest.resource.name
    }

    /// Resolves all declared `[imports]` (`@<dep>/<rel_path>`) strictly against verified files
    /// inside loaded declared dependencies in `available_deps`.
    ///
    /// Security invariants:
    /// - `<dep>` MUST be declared in `self.manifest.resource.dependencies` and present in `available_deps`.
    /// - `imports.shared` may ONLY reference `FileKind::SharedScript`.
    /// - `imports.client` may ONLY reference `FileKind::SharedScript | FileKind::ClientScript` (never server scripts).
    /// - `imports.server` may reference `FileKind::SharedScript | FileKind::ServerScript`.
    /// - Live disk bytes MUST match the dependency's indexed BLAKE3 digest and byte size.
    pub fn resolve_imports_from(
        &mut self,
        available_deps: &BTreeMap<String, ResourceBundle>,
    ) -> Result<(), ResourceError> {
        self.resolved_imports.clear();
        if self.manifest.imports.is_empty() {
            return Ok(());
        }

        let res_name = self.manifest.resource.name.clone();
        let groups: [(&[String], FileKind); 3] = [
            (&self.manifest.imports.shared, FileKind::SharedScript),
            (&self.manifest.imports.client, FileKind::ClientScript),
            (&self.manifest.imports.server, FileKind::ServerScript),
        ];

        for (specs, target_kind) in groups {
            for spec in specs {
                let (dep_name, rel_path) = parse_import_spec(spec)?;
                if !self.manifest.resource.has_dependency(&dep_name) {
                    return Err(ResourceError::InvalidImport {
                        resource: res_name,
                        import: spec.clone(),
                        reason: format!(
                            "dependency '{dep_name}' is not declared in [resource].dependencies"
                        ),
                    });
                }
                let Some((_, dep_bundle)) =
                    crate::graph::resolve_provider(available_deps, &dep_name, |b| &b.manifest)?
                else {
                    return Err(ResourceError::InvalidImport {
                        resource: res_name,
                        import: spec.clone(),
                        reason: format!("declared dependency '{dep_name}' is not loaded"),
                    });
                };
                let Some(dep_file) = dep_bundle.files.get(&rel_path) else {
                    return Err(ResourceError::InvalidImport {
                        resource: res_name,
                        import: spec.clone(),
                        reason: format!(
                            "file '{rel_path}' is not an indexed script of dependency '{dep_name}'"
                        ),
                    });
                };

                let kind_allowed = match target_kind {
                    FileKind::SharedScript => dep_file.kind == FileKind::SharedScript,
                    FileKind::ClientScript => {
                        matches!(
                            dep_file.kind,
                            FileKind::SharedScript | FileKind::ClientScript
                        )
                    }
                    FileKind::ServerScript => {
                        matches!(
                            dep_file.kind,
                            FileKind::SharedScript | FileKind::ServerScript
                        )
                    }
                    _ => false,
                };
                if !kind_allowed {
                    return Err(ResourceError::InvalidImport {
                        resource: res_name,
                        import: spec.clone(),
                        reason: format!(
                            "cannot import {} file '{}' into {} scope",
                            dep_file.kind.as_str(),
                            rel_path,
                            target_kind.as_str()
                        ),
                    });
                }

                // Verify live on-disk BLAKE3 matches dependency's indexed hash.
                let bytes = crate::private_cache::read(&dep_file.disk_path).map_err(|source| ResourceError::Io {
                    path: dep_file.disk_path.display().to_string(),
                    source,
                })?;
                let actual_hex = blake3::hash(&bytes).to_hex().to_string();
                if actual_hex != dep_file.blake3_hex || bytes.len() as u64 != dep_file.size_bytes {
                    return Err(ResourceError::InvalidImport {
                        resource: res_name,
                        import: spec.clone(),
                        reason: "dependency file BLAKE3 digest mismatch".to_owned(),
                    });
                }

                // Never downgrade an already client-downloadable import entry to ServerScript.
                let effective_kind = match self.resolved_imports.get(spec) {
                    Some(existing) if existing.kind.is_client_downloadable() => existing.kind,
                    _ => target_kind,
                };
                self.resolved_imports.insert(
                    spec.clone(),
                    IndexedFile {
                        rel_path: spec.clone(),
                        blake3_hex: dep_file.blake3_hex.clone(),
                        size_bytes: dep_file.size_bytes,
                        kind: effective_kind,
                        disk_path: dep_file.disk_path.clone(),
                    },
                );
            }
        }
        Ok(())
    }

    fn read_verified_script(
        &self,
        entry: &IndexedFile,
        label: &str,
    ) -> Result<(String, String), ResourceError> {
        let bytes = crate::private_cache::read(&entry.disk_path).map_err(|source| ResourceError::Io {
            path: entry.disk_path.display().to_string(),
            source,
        })?;
        let actual = blake3::hash(&bytes).to_hex().to_string();
        if actual != entry.blake3_hex || bytes.len() as u64 != entry.size_bytes {
            return Err(ResourceError::InvalidImport {
                resource: self.name().to_owned(),
                import: label.to_owned(),
                reason: "script file BLAKE3 verification failed".to_owned(),
            });
        }
        let src = String::from_utf8(bytes).map_err(|_| {
            ResourceError::InvalidManifest(format!("script '{label}' is not valid UTF-8"))
        })?;
        Ok((label.to_owned(), src))
    }

    /// Reads a file declared in this bundle and checks it still matches the BLAKE3 digest and
    /// size recorded when the bundle was indexed (audit sig-02). Runtimes load scripts through
    /// this, so the bytes they execute are the bytes that were indexed and, when signing is
    /// enforced, verified.
    pub fn read_verified_file(&self, rel: &str) -> Result<Vec<u8>, ResourceError> {
        let (norm, _) = resolve_confined_path(&self.root_dir, rel)?;
        let entry = self
            .files
            .get(&norm)
            .ok_or_else(|| ResourceError::UnsafePath(rel.to_owned()))?;
        self.read_indexed(entry, &norm)
    }

    fn read_indexed(&self, entry: &IndexedFile, norm: &str) -> Result<Vec<u8>, ResourceError> {
        let bytes = crate::private_cache::read(&entry.disk_path).map_err(|source| ResourceError::Io {
            path: entry.disk_path.display().to_string(),
            source,
        })?;
        if bytes.len() as u64 != entry.size_bytes
            || blake3::hash(&bytes).to_hex().as_str() != entry.blake3_hex
        {
            return Err(ResourceError::InvalidManifest(format!(
                "resource '{}' file '{norm}' changed on disk after it was indexed; run refresh or restart",
                self.name()
            )));
        }
        Ok(bytes)
    }

    /// Reads all server-side Lua script sources in deterministic load order:
    /// resolved `[imports]` (`shared` then `server`) prepended before `[scripts]` (`shared` then `server`).
    pub fn load_server_script_sources(&self) -> Result<Vec<(String, String)>, ResourceError> {
        let mut out = Vec::new();
        for spec in self
            .manifest
            .imports
            .shared
            .iter()
            .chain(self.manifest.imports.server.iter())
        {
            let entry =
                self.resolved_imports
                    .get(spec)
                    .ok_or_else(|| ResourceError::InvalidImport {
                        resource: self.name().to_owned(),
                        import: spec.clone(),
                        reason: "static import has not been resolved against loaded dependencies"
                            .to_owned(),
                    })?;
            out.push(self.read_verified_script(entry, spec)?);
        }
        for rel in self
            .manifest
            .scripts
            .shared
            .iter()
            .chain(self.manifest.scripts.server.iter())
            .filter(|rel| {
                !is_assembly(rel) && !self.runs_on_node(rel) && !is_type_declaration(rel)
            })
        {
            let bytes = self.read_verified_file(rel)?;
            let src = String::from_utf8(bytes).map_err(|_| {
                ResourceError::InvalidManifest(format!("script '{rel}' is not valid UTF-8"))
            })?;
            out.push((rel.clone(), src));
        }
        Ok(out)
    }

    /// The compiled .NET assemblies (`.dll`) listed as server scripts, in order: checked against
    /// their hashes, as their full paths for the host that runs them. Left out of
    /// [`Self::load_server_script_sources`].
    pub fn server_assemblies(&self) -> Result<Vec<PathBuf>, ResourceError> {
        let mut out = Vec::new();
        let server = &self.manifest.scripts.server;
        for rel in server.iter().filter(|r| is_assembly(r)) {
            self.read_verified_file(rel)?;
            let (_, disk_path) = resolve_confined_path(&self.root_dir, rel)?;
            out.push(disk_path);
        }
        Ok(out)
    }

    /// The JavaScript and TypeScript files ([`is_node_script`]) listed as shared or server
    /// scripts, in order:
    /// checked against their hashes, as their full paths for Node.js to run. Left out of
    /// [`Self::load_server_script_sources`].
    pub fn server_node_scripts(&self) -> Result<Vec<PathBuf>, ResourceError> {
        let mut out = Vec::new();
        let scripts = &self.manifest.scripts;
        for rel in scripts
            .shared
            .iter()
            .chain(scripts.server.iter())
            .filter(|r| self.runs_on_node(r))
        {
            let (norm, disk_path) = resolve_confined_path(&self.root_dir, rel)?;
            match self.typescript_source(&norm) {
                Some(source) => self.read_indexed(source, &norm)?,
                None => self.read_verified_file(rel)?,
            };
            out.push(disk_path);
        }
        Ok(out)
    }

    /// Reads all client-side Lua script sources in deterministic load order:
    /// resolved `[imports]` (`shared` then `client`) prepended before `[scripts]` (`shared` then `client`).
    pub fn load_client_script_sources(&self) -> Result<Vec<(String, String)>, ResourceError> {
        let mut out = Vec::new();
        for spec in self
            .manifest
            .imports
            .shared
            .iter()
            .chain(self.manifest.imports.client.iter())
        {
            let entry =
                self.resolved_imports
                    .get(spec)
                    .ok_or_else(|| ResourceError::InvalidImport {
                        resource: self.name().to_owned(),
                        import: spec.clone(),
                        reason: "static import has not been resolved against loaded dependencies"
                            .to_owned(),
                    })?;
            if !entry.kind.is_client_downloadable() {
                return Err(ResourceError::InvalidImport {
                    resource: self.name().to_owned(),
                    import: spec.clone(),
                    reason: "server-only import cannot be loaded in client VM".to_owned(),
                });
            }
            out.push(self.read_verified_script(entry, spec)?);
        }
        for rel in self
            .manifest
            .scripts
            .shared
            .iter()
            .chain(self.manifest.scripts.client.iter())
        {
            let entry = self
                .files
                .get(rel)
                .ok_or_else(|| ResourceError::UnsafePath(rel.clone()))?;
            // Single read that is both verified and returned (toctou-script-01).
            out.push(self.read_verified_script(entry, rel)?);
        }
        Ok(out)
    }

    /// Returns all client-downloadable files (including resolved shared/client `@dep` imports;
    /// strictly excludes server-only scripts!).
    pub fn client_files(&self) -> impl Iterator<Item = &IndexedFile> {
        self.files
            .values()
            .chain(self.resolved_imports.values())
            .filter(|f| f.kind.is_client_downloadable())
    }

    /// Computes a hot-reload diff from `old` -> `self`.
    pub fn diff_from(&self, old: &Self) -> ManifestDiff {
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut removed = Vec::new();

        for (rel, new_file) in self.files.iter().chain(self.resolved_imports.iter()) {
            let old_entry = old.files.get(rel).or_else(|| old.resolved_imports.get(rel));
            match old_entry {
                None => added.push(new_file.clone()),
                Some(old_file) if old_file.blake3_hex != new_file.blake3_hex => {
                    modified.push(new_file.clone());
                }
                Some(_) => {}
            }
        }
        for rel in old.files.keys().chain(old.resolved_imports.keys()) {
            if !self.files.contains_key(rel) && !self.resolved_imports.contains_key(rel) {
                removed.push(rel.clone());
            }
        }

        ManifestDiff {
            resource: self.name().to_owned(),
            added,
            modified,
            removed,
        }
    }
}

/// File-level BLAKE3 delta produced when restarting/refreshing a resource for hot-reload.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ManifestDiff {
    pub resource: String,
    pub added: Vec<IndexedFile>,
    pub modified: Vec<IndexedFile>,
    pub removed: Vec<String>,
}

impl ManifestDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.removed.is_empty()
    }

    /// Compact JSON payload for broadcasting hot-reload deltas to connected clients.
    /// Excludes server-only scripts so clients only fetch client/shared/NUI/stream hashes!
    pub fn to_client_json(&self) -> String {
        let changed: Vec<&IndexedFile> = self
            .added
            .iter()
            .chain(self.modified.iter())
            .filter(|f| f.kind.is_client_downloadable())
            .collect();
        let mut out = format!(
            r#"{{"resource":"{}","changed":["#,
            escape_json(&self.resource)
        );
        for (i, f) in changed.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                r#"{{"path":"{}","blake3":"{}","size":{},"kind":"{}"}}"#,
                escape_json(&f.rel_path),
                f.blake3_hex,
                f.size_bytes,
                f.kind.as_str()
            ));
        }
        out.push_str(r#"],"removed":["#);
        for (i, r) in self.removed.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(r#""{}""#, escape_json(r)));
        }
        out.push_str("]}");
        out
    }
}

/// A dependency-ordered group with resolved imports. Only the catalog constructs it.
pub struct StagedStart(Vec<ResourceBundle>);

impl StagedStart {
    pub fn bundles(&self) -> &[ResourceBundle] {
        &self.0
    }
}

/// Scans a `resources/` directory, maintains discovered manifests, active running bundles,
/// and a strict BLAKE3 hash -> confined disk path lookup table for client asset serving.
pub struct ResourceCatalog {
    resources_dir: PathBuf,
    discovered: BTreeMap<String, ResourceBundle>,
    running: BTreeMap<String, ResourceBundle>,
    client_asset_by_hash: HashMap<String, IndexedFile>,
    import_fxmanifest: bool,
    /// The server's file cache, when enabled ([`Self::set_file_hash_cache`]).
    hash_cache: Option<Arc<FileHashCache>>,
    prepare: Option<PrepareBundle>,
}

/// Called with a bundle that is about to start, and with every resource on this server by name.
pub type PrepareBundle = Box<
    dyn Fn(
            &mut ResourceBundle,
            &BTreeMap<String, ResourceBundle>,
        ) -> Result<(), ResourceError>
        + Send,
>;

/// File extensions never streamed from a `[stream].dirs` folder (shaders, executables, scripts);
/// clients reject these anyway, so skipping them keeps one stray file from failing the resource.
const STREAM_DIR_SKIPPED_EXTENSIONS: &[&str] = &[
    "pso", "cso", "dxil", "spv", "fxc", "hlsl", "glsl", "sps", "shaders", "exe", "dll", "asi",
    "sys", "bat", "cmd", "ps1", "com", "scr", "msi", "so", "dylib", "sh", "vbs", "hta", "lnk",
    "lua", "md", "txt",
];
/// Upper bound on files a resource may stream from `[stream].dirs`.
const MAX_STREAM_DIR_FILES: usize = 8_192;
const MAX_STREAM_DIR_DEPTH: usize = 16;

/// Appends every eligible file under each `[stream].dirs` folder to `manifest.stream.assets`
/// (sorted, de-duplicated, never following symlinks or reparse points).
fn expand_stream_dirs(
    root_dir: &Path,
    manifest: &mut ResourceManifest,
) -> Result<(), ResourceError> {
    if manifest.stream.dirs.is_empty() {
        return Ok(());
    }
    let declared: std::collections::HashSet<String> = manifest
        .scripts
        .shared
        .iter()
        .chain(&manifest.scripts.server)
        .chain(&manifest.scripts.client)
        .chain(&manifest.nui.files)
        .map(|p| p.to_ascii_lowercase())
        .collect();
    let mut found: Vec<String> = Vec::new();
    for dir in manifest.stream.dirs.clone() {
        let mut stack = vec![(root_dir.join(&dir), dir.clone(), 0usize)];
        while let Some((abs, rel, depth)) = stack.pop() {
            let Ok(entries) = fs::read_dir(&abs) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                let child_rel = format!("{rel}/{name}");
                if meta.is_dir() {
                    if depth < MAX_STREAM_DIR_DEPTH {
                        stack.push((entry.path(), child_rel, depth + 1));
                    }
                    continue;
                }
                let ext = name
                    .rsplit_once('.')
                    .map(|(_, e)| e.to_ascii_lowercase())
                    .unwrap_or_default();
                if STREAM_DIR_SKIPPED_EXTENSIONS.contains(&ext.as_str())
                    || declared.contains(&child_rel.to_ascii_lowercase())
                {
                    continue;
                }
                found.push(child_rel);
                if found.len() > MAX_STREAM_DIR_FILES {
                    return Err(ResourceError::InvalidManifest(format!(
                        "resource '{}' streams more than {MAX_STREAM_DIR_FILES} files from [stream].dirs",
                        manifest.resource.name
                    )));
                }
            }
        }
    }
    found.sort();
    for rel in found {
        let norm = crate::manifest::validate_relative_path(&rel)?;
        if !manifest.stream.assets.contains(&norm) {
            manifest.stream.assets.push(norm);
        }
    }
    Ok(())
}

/// Deepest `[category]` nesting followed while scanning (FiveM allows nested categories).
const MAX_CATEGORY_DEPTH: usize = 4;

/// True for a `[category]` folder name, which groups resources rather than being one.
pub fn is_category_dir_name(name: &str) -> bool {
    name.len() > 2 && name.starts_with('[') && name.ends_with(']')
}

/// Collects candidate resource folders `(path, folder_name)` under `dir`, descending into
/// FiveM-style `[category]` folders. Symlinks and reparse points are never followed.
fn collect_resource_dirs(dir: &Path, depth: usize, out: &mut Vec<(PathBuf, String)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut sorted: Vec<_> = entries.flatten().collect();
    sorted.sort_by_key(|e| e.file_name());
    for entry in sorted {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if is_category_dir_name(&name) {
            if depth < MAX_CATEGORY_DEPTH {
                collect_resource_dirs(&path, depth + 1, out);
            }
            continue;
        }
        out.push((path, name));
    }
}

impl ResourceCatalog {
    pub fn new(resources_dir: impl Into<PathBuf>) -> Self {
        Self {
            resources_dir: resources_dir.into(),
            discovered: BTreeMap::new(),
            running: BTreeMap::new(),
            client_asset_by_hash: HashMap::new(),
            import_fxmanifest: true,
            hash_cache: None,
            prepare: None,
        }
    }

    /// Keeps file hashes in `cache` between runs, so unchanged files are not read and hashed
    /// again on each start, `refresh` or reload (see [`crate::file_hash_cache`]).
    pub fn set_file_hash_cache(&mut self, cache: FileHashCache) {
        self.hash_cache = Some(Arc::new(cache));
    }

    /// The file cache, if enabled.
    pub fn file_hash_cache(&self) -> Option<&FileHashCache> {
        self.hash_cache.as_deref()
    }

    /// Saves the file cache. A failed save only means more hashing on the next start.
    fn save_file_hash_cache(&self) {
        if let Some(cache) = &self.hash_cache {
            let _ = cache.save();
        }
    }

    /// Runs `prepare` on every bundle that starts or reloads, before other resources import from
    /// it. An error keeps the resource from starting.
    pub fn set_prepare(&mut self, prepare: PrepareBundle) {
        self.prepare = Some(prepare);
    }

    /// Copies the resources needed to stage a reload on a worker without sharing live state.
    pub fn reload_snapshot(&self, prepare: PrepareBundle) -> Self {
        Self {
            discovered: self.discovered.clone(),
            running: self.running.clone(),
            prepare: Some(prepare),
            ..Self::new(&self.resources_dir)
        }
    }

    fn prepare(&self, bundle: &mut ResourceBundle) -> Result<(), ResourceError> {
        match &self.prepare {
            Some(prepare) => prepare(bundle, &self.discovered),
            None => Ok(()),
        }
    }

    pub fn resources_dir(&self) -> &Path {
        &self.resources_dir
    }

    pub fn discovered(&self) -> &BTreeMap<String, ResourceBundle> {
        &self.discovered
    }

    pub fn running(&self) -> &BTreeMap<String, ResourceBundle> {
        &self.running
    }

    pub fn is_running(&self, name: &str) -> bool {
        self.running.contains_key(name)
    }

    /// Discovered resources inside a `[category]` folder, at any depth below it, sorted by name.
    pub fn category_members(&self, category: &str) -> Vec<String> {
        self.discovered
            .values()
            .filter(|bundle| {
                bundle
                    .root_dir
                    .strip_prefix(&self.resources_dir)
                    .ok()
                    .and_then(Path::parent)
                    .is_some_and(|dirs| dirs.components().any(|c| c.as_os_str() == category))
            })
            .map(|bundle| bundle.name().to_owned())
            .collect()
    }

    /// Turns automatic `fxmanifest.lua` -> `resource.toml` conversion during [`Self::refresh`]
    /// on or off (on by default).
    pub fn set_import_fxmanifest(&mut self, enabled: bool) {
        self.import_fxmanifest = enabled;
    }

    /// Scans `resources_dir` for subdirectories containing `resource.toml` and indexes them.
    /// Returns the number of valid discovered resources (invalid manifests are returned as warnings).
    ///
    /// FiveM layout conventions are honoured: folders named `[category]` are scanned one level
    /// deeper (nested up to four levels), and a folder holding only `fxmanifest.lua` /
    /// `__resource.lua` gets a generated `resource.toml` when fxmanifest import is enabled.
    pub fn refresh(&mut self) -> (usize, Vec<(String, ResourceError)>) {
        self.discovered.clear();
        let mut errors = Vec::new();
        let mut dirs = Vec::new();
        collect_resource_dirs(&self.resources_dir, 0, &mut dirs);
        for (path, dir_name) in dirs {
            let manifest_path = path.join("resource.toml");
            let has_toml = match fs::symlink_metadata(&manifest_path) {
                Ok(m) => {
                    if m.file_type().is_symlink() || is_windows_reparse_point(&m) || !m.is_file() {
                        continue;
                    }
                    true
                }
                Err(_) => false,
            };
            if !has_toml {
                if !self.import_fxmanifest || !crate::fxmanifest::has_fxmanifest(&path) {
                    continue;
                }
                if let Err(err) = crate::fxmanifest::import_fxmanifest_dir(&path, &dir_name) {
                    errors.push((dir_name, err));
                    continue;
                }
            }
            match ResourceBundle::load_from_dir_cached(&path, self.hash_cache.as_deref()) {
                Ok(bundle) => {
                    // A second folder declaring an already discovered name must not silently
                    // replace it (it could impersonate e.g. a trusted dependency).
                    if self.discovered.contains_key(bundle.name()) {
                        errors.push((
                            dir_name,
                            ResourceError::InvalidManifest(format!(
                                "duplicate resource name '{}'",
                                bundle.name()
                            )),
                        ));
                        continue;
                    }
                    self.discovered.insert(bundle.name().to_owned(), bundle);
                }
                Err(err) => {
                    errors.push((dir_name, err));
                }
            }
        }
        self.save_file_hash_cache();
        (self.discovered.len(), errors)
    }

    /// Resolves start order for `targets` (including transitive dependencies) from discovered resources.
    pub fn resolve_order(&self, targets: &[String]) -> Result<Vec<String>, ResourceError> {
        let manifests: BTreeMap<String, ResourceManifest> = self
            .discovered
            .iter()
            .map(|(k, b)| (k.clone(), b.manifest.clone()))
            .collect();
        resolve_start_order(&manifests, targets)
    }

    /// Resolves `bundle`'s static `@<dep>/<path>` imports strictly against currently running
    /// declared dependencies.
    pub fn resolve_imports(&self, bundle: &mut ResourceBundle) -> Result<(), ResourceError> {
        bundle.resolve_imports_from(&self.running)
    }

    /// Resolves `bundle`'s static `@<dep>/<path>` imports against discovered bundles (for offline
    /// static validation such as `americasm validate`).
    pub fn resolve_imports_from_discovered(
        &self,
        bundle: &mut ResourceBundle,
    ) -> Result<(), ResourceError> {
        bundle.resolve_imports_from(&self.discovered)
    }

    /// Resolve dependencies without changing the running set or client asset index.
    pub fn stage_start_with_deps(&self, name: &str) -> Result<StagedStart, ResourceError> {
        // A refresh can discover a different version than the VM still serving imports.
        let manifests = self
            .discovered
            .iter()
            .chain(&self.running)
            .map(|(key, bundle)| (key.clone(), bundle.manifest.clone()))
            .collect();
        let order = resolve_start_order(&manifests, &[name.to_owned()])?;
        let mut available = BTreeMap::new();
        let mut staged = Vec::new();
        for res_name in order {
            if let Some(running) = self.running.get(&res_name) {
                available.insert(res_name, running.clone());
                continue;
            }
            let mut bundle = self
                .discovered
                .get(&res_name)
                .cloned()
                .ok_or_else(|| ResourceError::MissingResource(res_name.clone()))?;
            self.prepare(&mut bundle)?;
            bundle.resolve_imports_from(&available)?;
            available.insert(res_name, bundle.clone());
            staged.push(bundle);
        }
        Ok(StagedStart(staged))
    }

    /// Publish once all VMs have started. The caller must keep this catalog unchanged between
    /// staging and commit.
    pub fn commit_started_bundles(&mut self, staged: StagedStart) {
        if staged.0.is_empty() {
            return;
        }
        for bundle in staged.0 {
            self.running.insert(bundle.name().to_owned(), bundle);
        }
        self.rebuild_asset_index();
    }

    /// Publish the dependency group immediately for callers without a VM initialization phase.
    pub fn start_with_deps(&mut self, name: &str) -> Result<Vec<ResourceBundle>, ResourceError> {
        let staged = self.stage_start_with_deps(name)?;
        let started = staged.0.clone();
        self.commit_started_bundles(staged);
        Ok(started)
    }

    /// Stops a running resource, returning its previous bundle if it was running.
    pub fn stop(&mut self, name: &str) -> Option<ResourceBundle> {
        let removed = self.running.remove(name);
        if removed.is_some() {
            self.rebuild_asset_index();
        }
        removed
    }

    /// Re-indexes `name` from disk, verifies its declared dependencies and static `@<dep>/<path>`
    /// imports against currently running resources, and computes the [`ManifestDiff`] against the
    /// active running version WITHOUT modifying [`Self::discovered`], [`Self::running`], or the
    /// client BLAKE3 asset index.
    ///
    /// Callers (such as `ResourceManager::restart`) validate signatures, capabilities, and runtime
    /// startup before calling [`Self::commit_reloaded_resource`].
    pub fn stage_reload_resource(
        &self,
        name: &str,
    ) -> Result<(ResourceBundle, ManifestDiff), ResourceError> {
        let root_dir = self
            .running
            .get(name)
            .or_else(|| self.discovered.get(name))
            .map(|b| b.root_dir.clone())
            .ok_or_else(|| ResourceError::MissingResource(name.to_owned()))?;

        let new_bundle = ResourceBundle::load_from_dir_cached(&root_dir, self.hash_cache.as_deref());
        self.save_file_hash_cache();
        let mut new_bundle = new_bundle?;
        if new_bundle.name() != name {
            return Err(ResourceError::InvalidManifest(format!(
                "hot-reload cannot rename resource '{name}' to '{}'; stop and start the renamed resource explicitly",
                new_bundle.name()
            )));
        }
        for dep in &new_bundle.manifest.resource.dependencies {
            if dep.name == name {
                return Err(ResourceError::DependencyCycle(vec![
                    name.to_owned(),
                    dep.name.clone(),
                ]));
            }
            let Some((provider, _)) =
                crate::graph::resolve_provider(&self.discovered, &dep.name, |b| &b.manifest)?
            else {
                return Err(ResourceError::MissingDependency {
                    resource: name.to_owned(),
                    dependency: dep.name.clone(),
                });
            };
            if provider == name {
                return Err(ResourceError::DependencyCycle(vec![name.to_owned(), name.to_owned()]));
            }
            let Some(running_dep) = self.running.get(provider) else {
                return Err(ResourceError::MissingDependency {
                    resource: name.to_owned(),
                    dependency: dep.name.clone(),
                });
            };
            if let Some(req) = &dep.version_req {
                let found = crate::manifest::Semver::parse(&running_dep.manifest.resource.version)?;
                if !req.matches(found) {
                    return Err(ResourceError::IncompatibleDependencyVersion {
                        resource: name.to_owned(),
                        dependency: dep.name.clone(),
                        required: req.raw.clone(),
                        found: running_dep.manifest.resource.version.clone(),
                    });
                }
            }
        }
        self.prepare(&mut new_bundle)?;
        new_bundle.resolve_imports_from(&self.running)?;
        let diff = match self.running.get(name) {
            Some(old) => new_bundle.diff_from(old),
            None => ManifestDiff {
                resource: new_bundle.name().to_owned(),
                added: new_bundle
                    .files
                    .values()
                    .chain(new_bundle.resolved_imports.values())
                    .cloned()
                    .collect(),
                modified: Vec::new(),
                removed: Vec::new(),
            },
        };
        Ok((new_bundle, diff))
    }

    /// Commits a previously staged hot-reload bundle into [`Self::discovered`] and
    /// [`Self::running`], rebuilding the client BLAKE3 asset index once.
    pub fn commit_reloaded_resource(&mut self, new_bundle: ResourceBundle) {
        self.discovered
            .insert(new_bundle.name().to_owned(), new_bundle.clone());
        self.running
            .insert(new_bundle.name().to_owned(), new_bundle);
        self.rebuild_asset_index();
    }

    /// Re-indexes `name` from disk, resolves static `@<dep>/<path>` imports against running
    /// declared dependencies, computes the [`ManifestDiff`] against the previous running
    /// version, updates the running catalog & BLAKE3 index, and returns `(new_bundle, diff)`.
    pub fn reload_resource(
        &mut self,
        name: &str,
    ) -> Result<(ResourceBundle, ManifestDiff), ResourceError> {
        let (new_bundle, diff) = self.stage_reload_resource(name)?;
        self.commit_reloaded_resource(new_bundle.clone());
        Ok((new_bundle, diff))
    }

    /// O(1) lookup of a client-downloadable file by its exact 64-char lowercase BLAKE3 hex hash.
    /// Returns `None` for any unregistered hash or server-only script!
    pub fn lookup_client_asset_by_hash(&self, blake3_hex: &str) -> Option<&IndexedFile> {
        if blake3_hex.len() != 64
            || !blake3_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        self.client_asset_by_hash.get(blake3_hex)
    }

    /// Renders the active client asset manifest as JSON for `GET /manifest`.
    pub fn active_client_manifest_json(&self) -> String {
        let mut out = String::from(r#"{"resources":["#);
        for (ri, bundle) in self.running.values().enumerate() {
            if ri > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                r#"{{"name":"{}","version":"{}","api_version":{},"files":["#,
                escape_json(bundle.name()),
                escape_json(&bundle.manifest.resource.version),
                bundle.manifest.resource.api_version,
            ));
            for (fi, f) in bundle.client_files().enumerate() {
                if fi > 0 {
                    out.push(',');
                }
                out.push_str(&format!(
                    r#"{{"path":"{}","blake3":"{}","size":{},"kind":"{}"}}"#,
                    escape_json(&f.rel_path),
                    f.blake3_hex,
                    f.size_bytes,
                    f.kind.as_str()
                ));
            }
            out.push_str("]}");
        }
        out.push_str("]}");
        out
    }

    fn rebuild_asset_index(&mut self) {
        self.client_asset_by_hash.clear();
        for bundle in self.running.values() {
            for f in bundle.client_files() {
                self.client_asset_by_hash
                    .insert(f.blake3_hex.clone(), f.clone());
            }
        }
    }
}

fn hash_file_streaming(path: &Path) -> std::io::Result<(String, u64)> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().to_hex().to_string(), total))
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(windows)]
fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}
