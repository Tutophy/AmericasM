//! Universal Command Palette (F01) core catalog, search, autocomplete, permissions,
//! preferences persistence, controller navigation, and server-side re-validation.
//!
//! Design invariants:
//! - Zero external Cargo dependencies (`--locked` clean).
//! - Strictly bounded collections (catalog cap, per-resource cap, recents/favorites caps).
//! - Zero blocking disk I/O on the game/render thread; persistence helpers use `sp_isolation`.
//! - Fail-closed authorization: explicit deny overrides allow/admin, and every execution
//!   produces a generation-pinned [`ExecutionRequest`] re-validated server-side via
//!   [`ServerCommandAuthorizer`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use americasm_scripting::ScriptCommand;

use crate::overlay_ui::{OverlayCommand, parse_gadget_arg};
use crate::pad_input::PadState;

/// Keybind registry action identifier for toggling the Universal Command Palette.
pub const ACTION_COMMAND_PALETTE: &str = "command_palette";
/// Default keyboard shortcut registered in [`crate::keybinds::KeybindRegistry`].
/// Uses `F3` (`0x72`) to avoid colliding with `americasm-freeroam-template`'s `F2` menu bind.
pub const DEFAULT_PALETTE_KEY: &str = "F3";
/// Default Win32 VK code matching [`DEFAULT_PALETTE_KEY`] (`F3`).
pub const DEFAULT_PALETTE_VK: u32 = 0x72;
/// Default persisted preferences file inside `<data-mp>\`.
pub const PALETTE_PREFS_FILENAME: &str = "command_palette.json";

/// Maximum persisted preferences file size read from disk (64 KiB DoS cap).
pub const MAX_PREFS_FILE_BYTES: u64 = 64 * 1024;
/// Maximum total commands stored in the catalog across all resources.
pub const MAX_CATALOG_COMMANDS: usize = 1024;
/// Maximum commands registered by a single resource.
pub const MAX_COMMANDS_PER_RESOURCE: usize = 128;
/// Maximum recently executed commands retained.
pub const MAX_RECENT_COMMANDS: usize = 24;
/// Maximum favorited commands retained.
pub const MAX_FAVORITE_COMMANDS: usize = 32;
/// Maximum characters accepted in the palette search/command input box.
pub const MAX_QUERY_CHARS: usize = 180;
/// Maximum UTF-8 bytes in an execution raw line (aligned with protocol chat string cap).
pub const MAX_RAW_LINE_BYTES: usize = americasm_proto::MAX_STRING_LEN;
/// Maximum argument specs per command entry.
pub const MAX_ARGS_PER_COMMAND: usize = 12;
/// Maximum usage examples per command entry.
pub const MAX_EXAMPLES_PER_COMMAND: usize = 4;
/// Maximum aliases per command entry.
pub const MAX_ALIASES_PER_COMMAND: usize = 6;
/// Maximum argument suggestions returned at once.
pub const MAX_ARG_SUGGESTIONS: usize = 12;

/// Execution scope of a registered command.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum CommandScope {
    /// Built-in client command handled directly by the overlay/runtime (e.g., `/photo`, `/gadget`).
    Builtin,
    /// Client-side resource script command (`RegisterCommand` in client Lua/JS).
    Client,
    /// Server-authoritative command executed over LMP2 and re-validated server-side.
    Server,
}

impl CommandScope {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Builtin => "Built-in",
            Self::Client => "Client",
            Self::Server => "Server",
        }
    }
}

/// Argument type used for autocomplete suggestions and strict validation.
#[derive(Clone, Debug, PartialEq)]
pub enum ArgKind {
    PlayerId,
    Integer { min: Option<i64>, max: Option<i64> },
    Float { min: Option<f64>, max: Option<f64> },
    Enum(Vec<String>),
    Bool,
    ResourceName,
    Coordinate,
    Text,
}

/// Specification for a single positional command argument.
#[derive(Clone, Debug, PartialEq)]
pub struct ArgSpec {
    pub name: String,
    pub kind: ArgKind,
    pub required: bool,
    pub description: String,
    pub default_value: Option<String>,
}

impl ArgSpec {
    pub fn required(name: impl Into<String>, kind: ArgKind, description: impl Into<String>) -> Self {
        Self {
            name: sanitize_text(&name.into(), 32),
            kind,
            required: true,
            description: sanitize_text(&description.into(), 96),
            default_value: None,
        }
    }

    pub fn optional(name: impl Into<String>, kind: ArgKind, description: impl Into<String>) -> Self {
        Self {
            name: sanitize_text(&name.into(), 32),
            kind,
            required: false,
            description: sanitize_text(&description.into(), 96),
            default_value: None,
        }
    }

    #[must_use]
    pub fn with_default(mut self, default_value: impl Into<String>) -> Self {
        self.default_value = Some(sanitize_text(&default_value.into(), 48));
        self
    }

    /// Formats the argument placeholder (`<name>` if required, `[name]` if optional).
    pub fn syntax_token(&self) -> String {
        if self.required {
            format!("<{}>", self.name)
        } else {
            format!("[{}]", self.name)
        }
    }
}

/// Unique key identifying a command registration (`(resource_lc, command_lc)`).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct CommandKey {
    pub resource: String,
    pub name: String,
}

impl CommandKey {
    pub fn new(resource: &str, name: &str) -> Self {
        Self {
            resource: normalize_ident(resource, 48),
            name: normalize_command_name(name),
        }
    }

    pub fn qualified(&self) -> String {
        format!("{}:{}", self.resource, self.name)
    }
}

/// Keyboard shortcut configuration for opening/closing the Universal Command Palette.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PaletteHotkeyConfig {
    /// Also allow `Ctrl+K` chord in addition to the rebound `KeybindRegistry` key.
    pub enable_ctrl_k: bool,
}

impl Default for PaletteHotkeyConfig {
    fn default() -> Self {
        Self {
            enable_ctrl_k: true,
        }
    }
}

impl PaletteHotkeyConfig {
    /// Win32 VK code for `K`.
    pub const VK_K: u32 = 0x4B;

    /// Returns `true` when `(vk, ctrl, shift)` should toggle the palette given `bound_vk`.
    pub const fn matches_toggle_key(
        self,
        vk: u32,
        ctrl: bool,
        shift: bool,
        bound_vk: u32,
    ) -> bool {
        if self.enable_ctrl_k && ctrl && !shift && vk == Self::VK_K {
            return true;
        }
        !ctrl && !shift && vk == bound_vk
    }
}

/// Optional metadata enrichment patch supplied by resources after `RegisterCommand`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CommandMetadataPatch {
    pub category: Option<String>,
    pub description: Option<String>,
    pub usage: Option<String>,
    pub examples: Option<Vec<String>>,
    pub aliases: Option<Vec<String>>,
    pub args: Option<Vec<ArgSpec>>,
    pub required_ace: Option<String>,
}

/// Suggestion rendered inline by the in-world chat input bar when typing `/...`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChatCommandSuggestion {
    pub insert_text: String,
    pub display: String,
    pub detail: String,
    pub is_argument: bool,
}

/// Builds permission-aware command or argument suggestions for a chat input line starting with `/`.
pub fn suggest_for_chat_input(
    catalog: &CommandCatalog,
    perms: &PermissionSnapshot,
    prefs: &PalettePrefs,
    ctx: &CompletionContext,
    chat_input: &str,
    limit: usize,
) -> Vec<ChatCommandSuggestion> {
    let trimmed = chat_input.trim_start();
    if !trimmed.starts_with('/') || limit == 0 {
        return Vec::new();
    }
    let mut temp = CommandPaletteState::with_prefs(prefs.clone());
    temp.set_query(trimmed);

    // If past the command token, return live argument suggestions.
    let arg_sugs = temp.argument_suggestions(catalog, perms, ctx);
    if !arg_sugs.is_empty() {
        return arg_sugs
            .into_iter()
            .take(limit)
            .map(|s| ChatCommandSuggestion {
                insert_text: s.insert_text,
                display: s.label,
                detail: s.detail,
                is_argument: true,
            })
            .collect();
    }

    // If user typed spaces after a command with no argument suggestions, don't clutter with command list.
    if trimmed.contains(char::is_whitespace) {
        return Vec::new();
    }

    let mut results: Vec<_> = catalog
        .search(trimmed, perms, prefs, PaletteFilterTab::All)
        .into_iter()
        .take(limit)
        .map(|m| {
            let prefix = if m.has_duplicate_name {
                format!("/{}:{}", m.entry.resource, m.entry.name)
            } else {
                format!("/{}", m.entry.name)
            };
            let insert = if m.entry.args.is_empty() {
                prefix.clone()
            } else {
                format!("{prefix} ")
            };
            ChatCommandSuggestion {
                insert_text: insert,
                display: m.entry.usage.clone(),
                detail: if m.entry.description.is_empty() {
                    format!("[{}]", m.entry.resource)
                } else {
                    m.entry.description
                },
                is_argument: false,
            }
        })
        .collect();
    let query = normalize_command_name(trimmed);
    for (key, help) in &catalog.chat_suggestions {
        if !key.name.starts_with(&query) {
            continue;
        }
        let command = format!("/{}", key.name);
        if let Some(entry) = results.iter_mut().find(|s| s.insert_text.trim() == command) {
            entry.detail.clone_from(help);
        } else if results.len() < limit && !catalog.name_counts.contains_key(&key.name) {
            results.push(ChatCommandSuggestion {
                insert_text: command.clone(),
                display: command,
                detail: help.clone(),
                is_argument: false,
            });
        }
    }
    results
}

/// Complete metadata for a command visible in the Universal Command Palette.
#[derive(Clone, Debug, PartialEq)]
pub struct CommandEntry {
    pub resource: String,
    pub name: String,
    pub generation: u64,
    pub scope: CommandScope,
    pub category: String,
    pub description: String,
    pub usage: String,
    pub examples: Vec<String>,
    pub aliases: Vec<String>,
    pub args: Vec<ArgSpec>,
    pub restricted: bool,
    pub required_ace: Option<String>,
}

impl CommandEntry {
    pub fn new(resource: impl Into<String>, name: impl Into<String>, generation: u64) -> Self {
        let res = normalize_ident(&resource.into(), 48);
        let cmd = normalize_command_name(&name.into());
        let usage = format!("/{cmd}");
        Self {
            resource: res,
            name: cmd,
            generation,
            scope: CommandScope::Server,
            category: "General".to_owned(),
            description: String::new(),
            usage,
            examples: Vec::new(),
            aliases: Vec::new(),
            args: Vec::new(),
            restricted: false,
            required_ace: None,
        }
    }

    pub fn key(&self) -> CommandKey {
        CommandKey {
            resource: self.resource.clone(),
            name: self.name.clone(),
        }
    }

    /// Effective ACE permission node checked when `self.restricted` is true.
    pub fn effective_ace(&self) -> String {
        match &self.required_ace {
            Some(ace) if !ace.trim().is_empty() => ace.trim().to_ascii_lowercase(),
            _ => format!("command.{}", self.name),
        }
    }

    #[must_use]
    pub fn with_scope(mut self, scope: CommandScope) -> Self {
        self.scope = scope;
        self
    }

    #[must_use]
    pub fn with_category(mut self, category: impl Into<String>) -> Self {
        let clean = sanitize_text(&category.into(), 32);
        self.category = if clean.is_empty() {
            "General".to_owned()
        } else {
            clean
        };
        self
    }

    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = sanitize_text(&description.into(), 180);
        self
    }

    #[must_use]
    pub fn with_usage(mut self, usage: impl Into<String>) -> Self {
        let clean = sanitize_text(&usage.into(), 140);
        if !clean.is_empty() {
            self.usage = clean;
        }
        self
    }

    #[must_use]
    pub fn with_examples(mut self, examples: Vec<String>) -> Self {
        self.examples = examples
            .into_iter()
            .map(|e| sanitize_text(&e, 140))
            .filter(|e| !e.is_empty())
            .take(MAX_EXAMPLES_PER_COMMAND)
            .collect();
        self
    }

    #[must_use]
    pub fn with_aliases(mut self, aliases: Vec<String>) -> Self {
        self.aliases = aliases
            .into_iter()
            .map(|a| normalize_command_name(&a))
            .filter(|a| !a.is_empty() && *a != self.name)
            .take(MAX_ALIASES_PER_COMMAND)
            .collect();
        self
    }

    #[must_use]
    pub fn with_args(mut self, args: Vec<ArgSpec>) -> Self {
        self.args = args.into_iter().take(MAX_ARGS_PER_COMMAND).collect();
        if self.usage == format!("/{}", self.name) && !self.args.is_empty() {
            let tokens: Vec<String> = self.args.iter().map(ArgSpec::syntax_token).collect();
            self.usage = format!("/{} {}", self.name, tokens.join(" "));
        }
        self
    }

    #[must_use]
    pub fn with_restricted(mut self, restricted: bool) -> Self {
        self.restricted = restricted;
        self
    }

    #[must_use]
    pub fn with_required_ace(mut self, ace: impl Into<String>) -> Self {
        let clean = sanitize_text(&ace.into(), 96).to_ascii_lowercase();
        if !clean.is_empty() {
            self.restricted = true;
            self.required_ace = Some(clean);
        }
        self
    }
}

/// Permission state evaluated fail-closed for command visibility and server re-validation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PermissionSnapshot {
    pub is_admin: bool,
    pub granted_aces: BTreeSet<String>,
    pub denied_aces: BTreeSet<String>,
    pub permission_epoch: u64,
}

impl PermissionSnapshot {
    pub fn player() -> Self {
        Self::default()
    }

    pub fn admin() -> Self {
        Self {
            is_admin: true,
            granted_aces: BTreeSet::new(),
            denied_aces: BTreeSet::new(),
            permission_epoch: 1,
        }
    }

    pub fn grant_ace(&mut self, ace: &str) {
        let norm = ace.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.denied_aces.remove(&norm);
            self.granted_aces.insert(norm);
            self.permission_epoch = self.permission_epoch.wrapping_add(1);
        }
    }

    pub fn revoke_ace(&mut self, ace: &str) {
        let norm = ace.trim().to_ascii_lowercase();
        if self.granted_aces.remove(&norm) {
            self.permission_epoch = self.permission_epoch.wrapping_add(1);
        }
    }

    pub fn deny_ace(&mut self, ace: &str) {
        let norm = ace.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.granted_aces.remove(&norm);
            self.denied_aces.insert(norm);
            self.permission_epoch = self.permission_epoch.wrapping_add(1);
        }
    }

    pub fn set_admin(&mut self, is_admin: bool) {
        if self.is_admin != is_admin {
            self.is_admin = is_admin;
            self.permission_epoch = self.permission_epoch.wrapping_add(1);
        }
    }

    /// Evaluates whether the principal may see and invoke `entry`.
    /// Explicit deny rules always win (fail-closed), even over wildcards and `is_admin`.
    pub fn can_use(&self, entry: &CommandEntry) -> bool {
        let ace = entry.effective_ace();
        if self.is_explicitly_denied(&ace) {
            return false;
        }
        if !entry.restricted {
            return true;
        }
        if self.is_admin {
            return true;
        }
        self.is_explicitly_granted(&ace)
    }

    fn is_explicitly_denied(&self, ace: &str) -> bool {
        matches_ace_set(&self.denied_aces, ace)
    }

    fn is_explicitly_granted(&self, ace: &str) -> bool {
        matches_ace_set(&self.granted_aces, ace)
    }
}

fn matches_ace_set(set: &BTreeSet<String>, target: &str) -> bool {
    if set.contains("*") || set.contains(target) {
        return true;
    }
    if let Some((prefix, _)) = target.rsplit_once('.')
        && set.contains(&format!("{prefix}.*"))
    {
        return true;
    }
    false
}

/// Filter tab shown in the Command Palette header.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum PaletteFilterTab {
    #[default]
    All,
    Favorites,
    Recent,
}

impl PaletteFilterTab {
    pub const ALL: [Self; 3] = [Self::All, Self::Favorites, Self::Recent];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Favorites => "Favorites",
            Self::Recent => "Recent",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Favorites,
            Self::Favorites => Self::Recent,
            Self::Recent => Self::All,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::All => Self::Recent,
            Self::Favorites => Self::All,
            Self::Recent => Self::Favorites,
        }
    }
}

/// Single recently executed command entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecentCommand {
    pub resource: String,
    pub command_name: String,
    pub raw_line: String,
    pub executed_at_unix: u64,
}

/// Bounded user preferences for the Command Palette (favorites + recent command history).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PalettePrefs {
    favorites: Vec<CommandKey>,
    recent: VecDeque<RecentCommand>,
}

impl PalettePrefs {
    pub fn favorites(&self) -> &[CommandKey] {
        &self.favorites
    }

    pub fn recent(&self) -> &VecDeque<RecentCommand> {
        &self.recent
    }

    pub fn is_favorite(&self, resource: &str, command_name: &str) -> bool {
        let key = CommandKey::new(resource, command_name);
        self.favorites.contains(&key)
    }

    /// Toggles favorite status; returns `true` if now favorited, `false` if removed or cap reached.
    pub fn toggle_favorite(&mut self, resource: &str, command_name: &str) -> bool {
        let key = CommandKey::new(resource, command_name);
        if key.resource.is_empty() || key.name.is_empty() {
            return false;
        }
        if let Some(pos) = self.favorites.iter().position(|k| *k == key) {
            self.favorites.remove(pos);
            return false;
        }
        if self.favorites.len() >= MAX_FAVORITE_COMMANDS {
            self.favorites.remove(0);
        }
        self.favorites.push(key);
        true
    }

    /// Records a command execution at the front of the bounded recents list (deduplicated).
    pub fn record_recent(
        &mut self,
        resource: &str,
        command_name: &str,
        raw_line: &str,
        executed_at_unix: u64,
    ) {
        let res = normalize_ident(resource, 48);
        let cmd = normalize_command_name(command_name);
        let line = sanitize_text(raw_line, MAX_QUERY_CHARS);
        if res.is_empty() || cmd.is_empty() || line.is_empty() {
            return;
        }
        self.recent
            .retain(|r| !(r.resource == res && r.command_name == cmd));
        while self.recent.len() >= MAX_RECENT_COMMANDS {
            self.recent.pop_back();
        }
        self.recent.push_front(RecentCommand {
            resource: res,
            command_name: cmd,
            raw_line: line,
            executed_at_unix,
        });
    }

    /// Returns the recency rank (`0` = most recent) if `(resource, command_name)` was used recently.
    pub fn recent_rank(&self, resource: &str, command_name: &str) -> Option<usize> {
        let key = CommandKey::new(resource, command_name);
        self.recent
            .iter()
            .position(|r| r.resource == key.resource && r.command_name == key.name)
    }

    /// Serializes preferences to deterministic, zero-dependency JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\n  \"version\": 1,\n  \"favorites\": [\n");
        for (idx, fav) in self.favorites.iter().enumerate() {
            let comma = if idx + 1 < self.favorites.len() { "," } else { "" };
            out.push_str(&format!(
                "    {{\"resource\": \"{}\", \"command\": \"{}\"}}{comma}\n",
                escape_json(&fav.resource),
                escape_json(&fav.name),
            ));
        }
        out.push_str("  ],\n  \"recent\": [\n");
        for (idx, rec) in self.recent.iter().enumerate() {
            let comma = if idx + 1 < self.recent.len() { "," } else { "" };
            out.push_str(&format!(
                "    {{\"resource\": \"{}\", \"command\": \"{}\", \"raw\": \"{}\", \"ts\": {}}}{comma}\n",
                escape_json(&rec.resource),
                escape_json(&rec.command_name),
                escape_json(&rec.raw_line),
                rec.executed_at_unix,
            ));
        }
        out.push_str("  ]\n}\n");
        out
    }

    /// Parses preferences from JSON produced by [`Self::to_json`], ignoring malformed entries.
    pub fn from_json(raw: &str) -> Self {
        let mut prefs = Self::default();
        if let Some(fav_section) = extract_json_array_body(raw, "\"favorites\"") {
            for line in fav_section.lines() {
                let trimmed = line.trim();
                if !trimmed.starts_with('{') {
                    continue;
                }
                if let (Some(res), Some(cmd)) = (
                    extract_json_str_field(trimmed, "resource"),
                    extract_json_str_field(trimmed, "command"),
                ) && prefs.favorites.len() < MAX_FAVORITE_COMMANDS
                {
                    let key = CommandKey::new(&res, &cmd);
                    if !key.resource.is_empty()
                        && !key.name.is_empty()
                        && !prefs.favorites.contains(&key)
                    {
                        prefs.favorites.push(key);
                    }
                }
            }
        }
        if let Some(rec_section) = extract_json_array_body(raw, "\"recent\"") {
            for line in rec_section.lines() {
                let trimmed = line.trim();
                if !trimmed.starts_with('{') {
                    continue;
                }
                if let (Some(res), Some(cmd), Some(raw_line)) = (
                    extract_json_str_field(trimmed, "resource"),
                    extract_json_str_field(trimmed, "command"),
                    extract_json_str_field(trimmed, "raw"),
                ) && prefs.recent.len() < MAX_RECENT_COMMANDS
                {
                    let ts = extract_json_u64_field(trimmed, "ts").unwrap_or(0);
                    let res_norm = normalize_ident(&res, 48);
                    let cmd_norm = normalize_command_name(&cmd);
                    let line_clean = sanitize_text(&raw_line, MAX_QUERY_CHARS);
                    if !res_norm.is_empty() && !cmd_norm.is_empty() && !line_clean.is_empty() {
                        prefs.recent.push_back(RecentCommand {
                            resource: res_norm,
                            command_name: cmd_norm,
                            raw_line: line_clean,
                            executed_at_unix: ts,
                        });
                    }
                }
            }
        }
        prefs
    }

    /// Loads preferences from `<data-mp>\command_palette.json` (call off the render thread).
    /// Refuses oversized files (> [`MAX_PREFS_FILE_BYTES`]) safely without panicking.
    pub fn load_from_dir(data_mp_dir: &Path) -> Self {
        let path = data_mp_dir.join(PALETTE_PREFS_FILENAME);
        let Ok(meta) = fs::metadata(&path) else {
            return Self::default();
        };
        if !meta.is_file() || meta.len() > MAX_PREFS_FILE_BYTES {
            return Self::default();
        }
        fs::read_to_string(&path)
            .map(|raw| Self::from_json(&raw))
            .unwrap_or_default()
    }

    /// Atomically saves preferences inside `<data-mp>\` using `sp_isolation` path guard.
    pub fn save_to_dir(&self, data_mp_dir: &Path) -> io::Result<()> {
        let raw_path = data_mp_dir.join(PALETTE_PREFS_FILENAME);
        let path = crate::sp_isolation::guard_mp_write_path_io(&raw_path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = crate::sp_isolation::guard_mp_write_path_io(&path.with_extension("json.tmp"))?;
        fs::write(&tmp, self.to_json())?;
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        fs::rename(&tmp, &path)
    }
}

/// Ranked search hit returned by [`CommandCatalog::search`].
#[derive(Clone, Debug, PartialEq)]
pub struct SearchMatch {
    pub entry: CommandEntry,
    pub score: i32,
    pub is_favorite: bool,
    pub is_recent: bool,
    pub has_duplicate_name: bool,
    pub matched_alias: Option<String>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct ResourceLifecycle {
    generation: u64,
    active: bool,
}

/// Multi-resource command catalog with monotonic generation tracking and duplicate command preservation.
#[derive(Clone, Debug, Default)]
pub struct CommandCatalog {
    chat_suggestions: BTreeMap<CommandKey, String>,
    entries: BTreeMap<CommandKey, CommandEntry>,
    resource_lifecycles: BTreeMap<String, ResourceLifecycle>,
    name_counts: BTreeMap<String, usize>,
    revision: u64,
}

impl CommandCatalog {
    pub(crate) fn update_chat_suggestion(&mut self, key: CommandKey, help: Option<String>) {
        if let Some(help) = help {
            if self.chat_suggestions.len() < 256 || self.chat_suggestions.contains_key(&key) {
                self.chat_suggestions.insert(key, help);
            }
        } else {
            self.chat_suggestions.remove(&key);
        }
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a catalog pre-populated with built-in AmericasM client commands.
    pub fn with_builtins() -> Self {
        let mut cat = Self::new();
        let gen_core = cat.begin_resource_start("core");
        let builtins = [
            CommandEntry::new("core", "photo", gen_core)
                .with_scope(CommandScope::Builtin)
                .with_category("Camera")
                .with_description("Toggle free-camera Photo Mode")
                .with_usage("/photo")
                .with_aliases(vec!["photomode".to_owned()])
                .with_examples(vec!["/photo".to_owned()]),
            CommandEntry::new("core", "gadget", gen_core)
                .with_scope(CommandScope::Builtin)
                .with_category("Equipment")
                .with_description("Equip or stow a handheld gadget")
                .with_usage("/gadget <item>")
                .with_args(vec![ArgSpec::required(
                    "item",
                    ArgKind::Enum(vec![
                        "rod".to_owned(),
                        "binoculars".to_owned(),
                        "flashlight".to_owned(),
                        "off".to_owned(),
                    ]),
                    "Handheld gadget or off",
                )])
                .with_examples(vec![
                    "/gadget flashlight".to_owned(),
                    "/gadget off".to_owned(),
                ]),
            CommandEntry::new("core", "binds", gen_core)
                .with_scope(CommandScope::Builtin)
                .with_category("Controls")
                .with_description("List all active keyboard keybinds in the F8 console")
                .with_usage("/binds")
                .with_examples(vec!["/binds".to_owned()]),
            CommandEntry::new("core", "voice_test", gen_core)
                .with_scope(CommandScope::Builtin)
                .with_category("Audio")
                .with_description("Play a short stereo voice output calibration tone")
                .with_usage("/voice_test")
                .with_examples(vec!["/voice_test".to_owned()]),
            CommandEntry::new("core", "disconnect", gen_core)
                .with_scope(CommandScope::Builtin)
                .with_category("Session")
                .with_description("Disconnect cleanly from the current server")
                .with_usage("/disconnect")
                .with_examples(vec!["/disconnect".to_owned()]),
        ];
        for entry in builtins {
            let _ = cat.register_command(entry);
        }
        cat
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn resource_generation(&self, resource: &str) -> Option<u64> {
        let res = normalize_ident(resource, 48);
        self.resource_lifecycles
            .get(&res)
            .filter(|lc| lc.active)
            .map(|lc| lc.generation)
    }

    /// Starts (or advances) a resource lifecycle epoch monotonically and purges any prior generation entries.
    /// Generations never reset to 1 across stop -> start cycles so stale requests remain fenced.
    pub fn begin_resource_start(&mut self, resource: &str) -> u64 {
        let res = normalize_ident(resource, 48);
        let next_gen = self
            .resource_lifecycles
            .get(&res)
            .map_or(0, |lc| lc.generation)
            .saturating_add(1);
        self.resource_lifecycles.insert(
            res.clone(),
            ResourceLifecycle {
                generation: next_gen,
                active: true,
            },
        );
        self.remove_resource_entries(&res);
        self.bump_revision();
        next_gen
    }

    /// Atomically restarts a resource: increments generation and purges old entries.
    pub fn on_resource_restart(&mut self, resource: &str) -> u64 {
        self.begin_resource_start(resource)
    }

    /// Removes all commands owned by `resource` when it stops while preserving monotonic generation memory.
    pub fn on_resource_stop(&mut self, resource: &str) {
        let res = normalize_ident(resource, 48);
        if let Some(lc) = self.resource_lifecycles.get_mut(&res) {
            lc.active = false;
        }
        self.remove_resource_entries(&res);
        self.bump_revision();
    }

    /// Removes all server-scoped and non-builtin client-resource commands on server disconnect.
    pub fn clear_session_commands(&mut self) {
        self.chat_suggestions.clear();
        let to_remove: Vec<CommandKey> = self
            .entries
            .iter()
            .filter(|(_, e)| e.scope != CommandScope::Builtin)
            .map(|(k, _)| k.clone())
            .collect();
        for key in to_remove {
            if let Some(removed) = self.entries.remove(&key) {
                self.decrement_name_count(&removed.name);
            }
        }
        for (res, lc) in &mut self.resource_lifecycles {
            if res != "core" {
                lc.active = false;
            }
        }
        self.bump_revision();
    }

    /// Registers or updates a command entry, rejecting stale generations and enforcing caps.
    pub fn register_command(&mut self, entry: CommandEntry) -> Result<(), String> {
        if entry.resource.is_empty() || entry.name.is_empty() {
            return Err("command resource and name must be non-empty".to_owned());
        }
        let lc = self
            .resource_lifecycles
            .get(&entry.resource)
            .copied();
        match lc {
            None => {
                self.resource_lifecycles.insert(
                    entry.resource.clone(),
                    ResourceLifecycle {
                        generation: entry.generation.max(1),
                        active: true,
                    },
                );
            }
            Some(existing) if !existing.active && entry.generation <= existing.generation => {
                return Err(format!(
                    "stale registration for stopped resource '{}:{}' (got gen {}, last gen {})",
                    entry.resource, entry.name, entry.generation, existing.generation
                ));
            }
            Some(existing) if entry.generation < existing.generation => {
                return Err(format!(
                    "stale registration for '{}:{}' (got gen {}, active gen {})",
                    entry.resource, entry.name, entry.generation, existing.generation
                ));
            }
            Some(existing) => {
                if !existing.active || entry.generation > existing.generation {
                    self.resource_lifecycles.insert(
                        entry.resource.clone(),
                        ResourceLifecycle {
                            generation: entry.generation,
                            active: true,
                        },
                    );
                }
            }
        }

        let key = entry.key();
        let is_new = !self.entries.contains_key(&key);
        if is_new {
            if self.entries.len() >= MAX_CATALOG_COMMANDS {
                return Err(format!(
                    "command catalog full (max {MAX_CATALOG_COMMANDS} commands)"
                ));
            }
            let res_count = self
                .entries
                .keys()
                .filter(|k| k.resource == key.resource)
                .count();
            if res_count >= MAX_COMMANDS_PER_RESOURCE {
                return Err(format!(
                    "resource '{}' reached max {MAX_COMMANDS_PER_RESOURCE} commands",
                    key.resource
                ));
            }
            *self.name_counts.entry(entry.name.clone()).or_insert(0) += 1;
        }
        self.entries.insert(key, entry);
        self.bump_revision();
        Ok(())
    }

    /// Synchronizes basic commands registered via `RegisterCommand` in `americasm-scripting`.
    pub fn sync_script_commands(
        &mut self,
        resource: &str,
        generation: u64,
        scope: CommandScope,
        commands: &[ScriptCommand],
    ) {
        let res_norm = normalize_ident(resource, 48);
        for sc in commands {
            if normalize_ident(&sc.resource, 48) != res_norm {
                continue;
            }
            // Skip internal hold-release commands (`-action`) from user-facing palette clutter.
            if sc.name.trim().starts_with('-') {
                continue;
            }
            let key = CommandKey::new(&sc.resource, &sc.name);
            if let Some(existing) = self.entries.get_mut(&key)
                && existing.generation == generation
            {
                existing.restricted = sc.restricted;
                continue;
            }
            let entry = CommandEntry::new(&sc.resource, &sc.name, generation)
                .with_scope(scope)
                .with_restricted(sc.restricted)
                .with_description(format!("Command from {}", sc.resource));
            let _ = self.register_command(entry);
        }
    }

    /// Applies metadata enrichment to an existing registered command, enforcing generation checks.
    pub fn apply_metadata(
        &mut self,
        resource: &str,
        name: &str,
        generation: u64,
        patch: CommandMetadataPatch,
    ) -> Result<(), String> {
        let key = CommandKey::new(resource, name);
        let Some(active_gen) = self.resource_generation(&key.resource) else {
            return Err(format!("resource '{}' is not active", key.resource));
        };
        if generation < active_gen {
            return Err(format!(
                "stale metadata update for '{}' (got gen {generation}, active gen {active_gen})",
                key.qualified()
            ));
        }
        let Some(entry) = self.entries.get_mut(&key) else {
            return Err(format!("command '{}' is not registered", key.qualified()));
        };
        if let Some(cat) = patch.category {
            let clean = sanitize_text(&cat, 32);
            if !clean.is_empty() {
                entry.category = clean;
            }
        }
        if let Some(desc) = patch.description {
            entry.description = sanitize_text(&desc, 180);
        }
        if let Some(usage) = patch.usage {
            let clean = sanitize_text(&usage, 140);
            if !clean.is_empty() {
                entry.usage = clean;
            }
        }
        if let Some(examples) = patch.examples {
            entry.examples = examples
                .into_iter()
                .map(|e| sanitize_text(&e, 140))
                .filter(|e| !e.is_empty())
                .take(MAX_EXAMPLES_PER_COMMAND)
                .collect();
        }
        if let Some(aliases) = patch.aliases {
            let cmd_name = entry.name.clone();
            entry.aliases = aliases
                .into_iter()
                .map(|a| normalize_command_name(&a))
                .filter(|a| !a.is_empty() && *a != cmd_name)
                .take(MAX_ALIASES_PER_COMMAND)
                .collect();
        }
        if let Some(args) = patch.args {
            entry.args = args.into_iter().take(MAX_ARGS_PER_COMMAND).collect();
        }
        if let Some(ace) = patch.required_ace {
            let clean = sanitize_text(&ace, 96).to_ascii_lowercase();
            if !clean.is_empty() {
                entry.restricted = true;
                entry.required_ace = Some(clean);
            }
        }
        self.bump_revision();
        Ok(())
    }

    /// Returns whether more than one *permitted* resource currently registers `name`.
    /// Prevents permission-oracle leaks where a hidden restricted command would reveal itself.
    pub fn has_visible_duplicate_name(&self, name: &str, perms: &PermissionSnapshot) -> bool {
        let norm = normalize_command_name(name);
        let mut count = 0usize;
        for entry in self.entries.values() {
            if entry.name == norm && perms.can_use(entry) {
                count += 1;
                if count > 1 {
                    return true;
                }
            }
        }
        false
    }

    /// Looks up a command by exact `(resource, name)` key.
    pub fn get(&self, resource: &str, name: &str) -> Option<&CommandEntry> {
        self.entries.get(&CommandKey::new(resource, name))
    }

    /// Every registered command, ordered by resource then name (for the `F8` `cmdlist`).
    pub fn entries(&self) -> impl Iterator<Item = &CommandEntry> {
        self.entries.values()
    }

    /// Returns whether more than one resource currently registers `name`.
    pub fn has_duplicate_name(&self, name: &str) -> bool {
        let norm = normalize_command_name(name);
        self.name_counts.get(&norm).copied().unwrap_or(0) > 1
    }

    /// Returns all entries matching command `name` (or alias), ordered deterministically.
    pub fn find_by_name(&self, name: &str) -> Vec<&CommandEntry> {
        let norm = normalize_command_name(name);
        let mut out: Vec<&CommandEntry> = self
            .entries
            .values()
            .filter(|e| e.name == norm || e.aliases.iter().any(|a| a == &norm))
            .collect();
        out.sort_by(|a, b| {
            let a_exact = a.name == norm;
            let b_exact = b.name == norm;
            b_exact
                .cmp(&a_exact)
                .then_with(|| b.generation.cmp(&a.generation))
                .then_with(|| a.resource.cmp(&b.resource))
        });
        out
    }

    /// Searches permitted commands using fuzzy/prefix/description/resource ranking.
    pub fn search(
        &self,
        raw_query: &str,
        perms: &PermissionSnapshot,
        prefs: &PalettePrefs,
        tab: PaletteFilterTab,
    ) -> Vec<SearchMatch> {
        let parsed = parse_search_query(raw_query);
        let mut matches = Vec::new();

        for entry in self.entries.values() {
            if !perms.can_use(entry) {
                continue;
            }
            let is_fav = prefs.is_favorite(&entry.resource, &entry.name);
            let recent_rank = prefs.recent_rank(&entry.resource, &entry.name);
            let is_recent = recent_rank.is_some();

            match tab {
                PaletteFilterTab::All => {}
                PaletteFilterTab::Favorites if !is_fav => continue,
                PaletteFilterTab::Recent if !is_recent => continue,
                _ => {}
            }

            if let Some(ref res_filter) = parsed.resource_filter
                && !entry.resource.contains(res_filter.as_str())
            {
                continue;
            }

            let mut matched_alias = None;
            let base_score = if parsed.command_term.is_empty() {
                if is_fav {
                    1_200
                } else if let Some(rank) = recent_rank {
                    900 - (rank as i32 * 10)
                } else {
                    100
                }
            } else {
                match score_entry(entry, &parsed.command_term, &mut matched_alias) {
                    Some(s) => {
                        let fav_boost = if is_fav { 40 } else { 0 };
                        let recent_boost = recent_rank
                            .map(|r| (25 - (r as i32)).max(5))
                            .unwrap_or(0);
                        s + fav_boost + recent_boost
                    }
                    None => continue,
                }
            };

            matches.push(SearchMatch {
                entry: entry.clone(),
                score: base_score,
                is_favorite: is_fav,
                is_recent,
                has_duplicate_name: self.has_visible_duplicate_name(&entry.name, perms),
                matched_alias,
            });
        }

        matches.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.entry.name.cmp(&b.entry.name))
                .then_with(|| a.entry.resource.cmp(&b.entry.resource))
        });
        matches
    }

    fn remove_resource_entries(&mut self, res_norm: &str) {
        self.chat_suggestions.retain(|key, _| key.resource != res_norm);
        let keys: Vec<CommandKey> = self
            .entries
            .keys()
            .filter(|k| k.resource == res_norm)
            .cloned()
            .collect();
        for key in keys {
            if let Some(removed) = self.entries.remove(&key) {
                self.decrement_name_count(&removed.name);
            }
        }
    }

    fn decrement_name_count(&mut self, name: &str) {
        if let Some(count) = self.name_counts.get_mut(name) {
            if *count <= 1 {
                self.name_counts.remove(name);
            } else {
                *count -= 1;
            }
        }
    }

    fn bump_revision(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }
}

/// Online player entry supplied for `ArgKind::PlayerId` autocomplete.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlayerSuggestion {
    pub id: u16,
    pub name: String,
}

/// Dynamic context passed to argument suggestion generation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CompletionContext {
    pub players: Vec<PlayerSuggestion>,
    pub resources: Vec<String>,
}

/// Single autocomplete suggestion item for an active command argument.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArgSuggestion {
    pub insert_text: String,
    pub label: String,
    pub detail: String,
}

/// Generation-pinned execution request produced by the palette and re-validated server-side.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionRequest {
    pub resource: String,
    pub command_name: String,
    pub generation: u64,
    pub scope: CommandScope,
    pub args: Vec<String>,
    pub raw_line: String,
    pub client_permission_epoch: u64,
}

/// Actionable execution or validation error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecutionError {
    EmptyInput,
    CommandNotFound(String),
    PermissionDenied(String),
    StaleResourceGeneration {
        resource: String,
        expected: u64,
        got: u64,
    },
    InvalidArguments(String),
    LineTooLong {
        bytes: usize,
        max_bytes: usize,
    },
}

impl std::fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "Enter a command to execute."),
            Self::CommandNotFound(cmd) => write!(f, "Command '/{cmd}' is not registered."),
            Self::PermissionDenied(msg) => write!(f, "Permission denied: {msg}"),
            Self::StaleResourceGeneration {
                resource,
                expected,
                got,
            } => write!(
                f,
                "Resource '{resource}' restarted (expected gen {expected}, got {got}). Re-select command."
            ),
            Self::InvalidArguments(msg) => write!(f, "Invalid arguments: {msg}"),
            Self::LineTooLong { bytes, max_bytes } => {
                write!(f, "Command line too long ({bytes} bytes, max {max_bytes}).")
            }
        }
    }
}

/// Authoritative re-validator run on execution (client preflight AND server-side dispatch).
pub struct ServerCommandAuthorizer<'a> {
    catalog: &'a CommandCatalog,
}

impl<'a> ServerCommandAuthorizer<'a> {
    pub fn new(catalog: &'a CommandCatalog) -> Self {
        Self { catalog }
    }

    /// Re-validates resource liveness, generation, authoritative permissions, and argument types.
    pub fn authorize_and_validate(
        &self,
        req: &ExecutionRequest,
        authoritative_perms: &PermissionSnapshot,
    ) -> Result<CommandEntry, ExecutionError> {
        if req.raw_line.len() > MAX_RAW_LINE_BYTES {
            return Err(ExecutionError::LineTooLong {
                bytes: req.raw_line.len(),
                max_bytes: MAX_RAW_LINE_BYTES,
            });
        }
        if req.raw_line.chars().any(char::is_control) {
            return Err(ExecutionError::InvalidArguments(
                "control characters are not allowed in command input".to_owned(),
            ));
        }

        let Some(active_gen) = self.catalog.resource_generation(&req.resource) else {
            return Err(ExecutionError::CommandNotFound(req.command_name.clone()));
        };
        if req.generation != active_gen {
            return Err(ExecutionError::StaleResourceGeneration {
                resource: req.resource.clone(),
                expected: active_gen,
                got: req.generation,
            });
        }

        let Some(entry) = self.catalog.get(&req.resource, &req.command_name) else {
            return Err(ExecutionError::CommandNotFound(req.command_name.clone()));
        };
        if entry.generation != req.generation {
            return Err(ExecutionError::StaleResourceGeneration {
                resource: req.resource.clone(),
                expected: entry.generation,
                got: req.generation,
            });
        }

        if !authoritative_perms.can_use(entry) {
            return Err(ExecutionError::PermissionDenied(format!(
                "command '/{}' in '{}' requires '{}'",
                entry.name,
                entry.resource,
                entry.effective_ace()
            )));
        }

        validate_args(entry, &req.args)?;
        Ok(entry.clone())
    }
}

/// High-level dispatch action produced when a palette command executes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PaletteAction {
    /// Built-in overlay/runtime command.
    Overlay(OverlayCommand),
    /// Client-side Lua/JS resource command.
    ClientScript(ExecutionRequest),
    /// Server-side command dispatched over LMP2 for server-authoritative re-validation.
    ServerCommand(ExecutionRequest),
}

/// GameInput gamepad button masks matching `crate::pad_input::PadState`.
pub struct ControllerButtonMask;

impl ControllerButtonMask {
    pub const MENU: u32 = 0x0001;
    pub const VIEW: u32 = 0x0002;
    pub const A: u32 = 0x0004;
    pub const B: u32 = 0x0008;
    pub const X: u32 = 0x0010;
    pub const Y: u32 = 0x0020;
    pub const DPAD_UP: u32 = 0x0040;
    pub const DPAD_DOWN: u32 = 0x0080;
    pub const DPAD_LEFT: u32 = 0x0100;
    pub const DPAD_RIGHT: u32 = 0x0200;
    pub const LB: u32 = 0x0400;
    pub const RB: u32 = 0x0800;
    pub const LS: u32 = 0x1000;
    pub const RS: u32 = 0x2000;
}

/// High-level navigation action produced from controller polling.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ControllerNavAction {
    TogglePalette,
    MoveUp,
    MoveDown,
    PrevTab,
    NextTab,
    Autocomplete,
    ToggleFavorite,
    Execute,
    Close,
}

/// Edge-triggered + repeat-gated controller input handler for the Command Palette.
#[derive(Clone, Debug)]
pub struct ControllerNavState {
    pub open_chord_mask: u32,
    pub repeat_delay: Duration,
    pub repeat_interval: Duration,
    pub stick_deadzone: f32,
    prev_buttons: u32,
    prev_chord_active: bool,
    repeat_dir: i8,
    repeat_next_at: Option<Instant>,
}

impl Default for ControllerNavState {
    fn default() -> Self {
        Self::new()
    }
}

impl ControllerNavState {
    pub fn new() -> Self {
        Self {
            open_chord_mask: ControllerButtonMask::LB | ControllerButtonMask::Y,
            repeat_delay: Duration::from_millis(320),
            repeat_interval: Duration::from_millis(110),
            stick_deadzone: 0.55,
            prev_buttons: 0,
            prev_chord_active: false,
            repeat_dir: 0,
            repeat_next_at: None,
        }
    }

    pub fn set_open_chord(&mut self, button_mask: u32) {
        if button_mask != 0 {
            self.open_chord_mask = button_mask;
        }
    }

    /// Polls a gamepad reading and emits at most one discrete navigation action.
    pub fn poll(
        &mut self,
        pad: PadState,
        palette_open: bool,
        now: Instant,
    ) -> Option<ControllerNavAction> {
        let chord_active =
            self.open_chord_mask != 0 && (pad.buttons & self.open_chord_mask) == self.open_chord_mask;
        let rising = pad.buttons & !self.prev_buttons;
        self.prev_buttons = pad.buttons;

        if chord_active && !self.prev_chord_active {
            self.prev_chord_active = true;
            self.repeat_dir = 0;
            self.repeat_next_at = None;
            return Some(ControllerNavAction::TogglePalette);
        }
        if !chord_active {
            self.prev_chord_active = false;
        }

        if !palette_open {
            self.repeat_dir = 0;
            self.repeat_next_at = None;
            return None;
        }

        // Prevent chord buttons from double-firing on the same frame the chord is held.
        if chord_active {
            return None;
        }

        if (rising & ControllerButtonMask::B) != 0 {
            return Some(ControllerNavAction::Close);
        }
        if (rising & ControllerButtonMask::A) != 0 {
            return Some(ControllerNavAction::Execute);
        }
        if (rising & ControllerButtonMask::X) != 0 {
            return Some(ControllerNavAction::ToggleFavorite);
        }
        if (rising & ControllerButtonMask::Y) != 0 {
            return Some(ControllerNavAction::Autocomplete);
        }
        if (rising & (ControllerButtonMask::LB | ControllerButtonMask::DPAD_LEFT)) != 0 {
            return Some(ControllerNavAction::PrevTab);
        }
        if (rising & (ControllerButtonMask::RB | ControllerButtonMask::DPAD_RIGHT)) != 0 {
            return Some(ControllerNavAction::NextTab);
        }

        // Vertical navigation via D-Pad or left stick Y (axis 3: positive = up).
        let ly = pad.axes[3];
        let dir: i8 = if (pad.buttons & ControllerButtonMask::DPAD_UP) != 0
            || ly > self.stick_deadzone
        {
            -1
        } else if (pad.buttons & ControllerButtonMask::DPAD_DOWN) != 0
            || ly < -self.stick_deadzone
        {
            1
        } else {
            0
        };

        if dir == 0 {
            self.repeat_dir = 0;
            self.repeat_next_at = None;
            return None;
        }

        if dir != self.repeat_dir {
            self.repeat_dir = dir;
            self.repeat_next_at = Some(now + self.repeat_delay);
            return Some(if dir < 0 {
                ControllerNavAction::MoveUp
            } else {
                ControllerNavAction::MoveDown
            });
        }

        if let Some(next_at) = self.repeat_next_at
            && now >= next_at
        {
            self.repeat_next_at = Some(now + self.repeat_interval);
            return Some(if dir < 0 {
                ControllerNavAction::MoveUp
            } else {
                ControllerNavAction::MoveDown
            });
        }

        None
    }
}

/// Interactive UI state for the Universal Command Palette.
#[derive(Clone, Debug, Default)]
pub struct CommandPaletteState {
    open: bool,
    query: String,
    select_all: bool,
    filter_tab: PaletteFilterTab,
    selected_idx: usize,
    scroll_offset: usize,
    suggestion_idx: usize,
    pinned_selection: Option<(CommandKey, u64)>,
    last_error: Option<String>,
    pub prefs: PalettePrefs,
    pub controller: ControllerNavState,
}

impl CommandPaletteState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_prefs(prefs: PalettePrefs) -> Self {
        Self {
            prefs,
            ..Self::default()
        }
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn open(&mut self) {
        self.open = true;
        self.select_all = false;
        self.last_error = None;
        self.selected_idx = 0;
        self.scroll_offset = 0;
        self.suggestion_idx = 0;
        self.pinned_selection = None;
    }

    pub fn close(&mut self) {
        self.open = false;
        self.select_all = false;
        self.last_error = None;
        self.pinned_selection = None;
    }

    /// Pins the currently highlighted command's `(resource, name, generation)` so later
    /// role revocation or resource restarts fail closed instead of silently running another row.
    pub fn pin_selected_match(
        &mut self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
    ) {
        self.pinned_selection = self.selected_match(catalog, perms).map(|m| {
            (
                CommandKey::new(&m.entry.resource, &m.entry.name),
                m.entry.generation,
            )
        });
    }

    /// Clears the pinned `(resource, name, generation)` selection.
    pub fn clear_pinned_selection(&mut self) {
        self.pinned_selection = None;
    }

    /// Returns the currently pinned `(CommandKey, generation)` if set.
    pub fn pinned_selection(&self) -> Option<&(CommandKey, u64)> {
        self.pinned_selection.as_ref()
    }

    /// Sets an inline error message for display inside the palette.
    pub fn set_last_error(&mut self, msg: impl Into<String>) {
        self.last_error = Some(msg.into());
    }

    pub fn toggle(&mut self) {
        if self.open {
            self.close();
        } else {
            self.open();
        }
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn select_all_active(&self) -> bool {
        self.select_all
    }

    pub fn filter_tab(&self) -> PaletteFilterTab {
        self.filter_tab
    }

    pub fn selected_idx(&self) -> usize {
        self.selected_idx
    }

    pub fn scroll_offset(&self) -> usize {
        self.scroll_offset
    }

    pub fn suggestion_idx(&self) -> usize {
        self.suggestion_idx
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn clear_error(&mut self) {
        self.last_error = None;
    }

    pub fn set_query(&mut self, text: impl Into<String>) {
        self.query = sanitize_query_preserving_trailing_space(&text.into());
        self.select_all = false;
        self.selected_idx = 0;
        self.scroll_offset = 0;
        self.suggestion_idx = 0;
        self.pinned_selection = None;
        self.last_error = None;
    }

    pub fn push_char(&mut self, ch: char) {
        if ch.is_control() {
            return;
        }
        if self.select_all {
            self.query.clear();
            self.select_all = false;
        }
        if self.query.chars().count() < MAX_QUERY_CHARS
            && self.query.len() + ch.len_utf8() <= MAX_RAW_LINE_BYTES
        {
            self.query.push(ch);
            self.selected_idx = 0;
            self.scroll_offset = 0;
            self.suggestion_idx = 0;
            self.pinned_selection = None;
            self.last_error = None;
        }
    }

    pub fn backspace(&mut self) {
        if self.select_all {
            self.query.clear();
            self.select_all = false;
        } else {
            self.query.pop();
        }
        self.selected_idx = 0;
        self.scroll_offset = 0;
        self.suggestion_idx = 0;
        self.pinned_selection = None;
        self.last_error = None;
    }

    pub fn mark_select_all(&mut self) {
        if !self.query.is_empty() {
            self.select_all = true;
        }
    }

    pub fn paste(&mut self, raw: &str) {
        if self.select_all {
            self.query.clear();
            self.select_all = false;
        }
        for ch in raw.chars().filter(|c| !c.is_control()) {
            if self.query.chars().count() >= MAX_QUERY_CHARS
                || self.query.len() + ch.len_utf8() > MAX_RAW_LINE_BYTES
            {
                break;
            }
            self.query.push(ch);
        }
        self.selected_idx = 0;
        self.scroll_offset = 0;
        self.suggestion_idx = 0;
        self.pinned_selection = None;
        self.last_error = None;
    }

    pub fn set_filter_tab(&mut self, tab: PaletteFilterTab) {
        if self.filter_tab != tab {
            self.filter_tab = tab;
            self.selected_idx = 0;
            self.scroll_offset = 0;
            self.pinned_selection = None;
            self.last_error = None;
        }
    }

    pub fn next_filter_tab(&mut self) {
        self.set_filter_tab(self.filter_tab.next());
    }

    pub fn prev_filter_tab(&mut self) {
        self.set_filter_tab(self.filter_tab.prev());
    }

    pub fn select_row(&mut self, idx: usize, total: usize, visible_rows: usize) {
        if total == 0 {
            self.selected_idx = 0;
            self.scroll_offset = 0;
            return;
        }
        self.selected_idx = idx.min(total - 1);
        self.ensure_selection_visible(visible_rows.max(1));
        self.suggestion_idx = 0;
    }

    pub fn move_up(&mut self, total: usize, visible_rows: usize) {
        if total == 0 {
            self.selected_idx = 0;
            self.scroll_offset = 0;
            return;
        }
        self.selected_idx = if self.selected_idx == 0 {
            total - 1
        } else {
            self.selected_idx - 1
        };
        self.ensure_selection_visible(visible_rows.max(1));
        self.suggestion_idx = 0;
    }

    pub fn move_down(&mut self, total: usize, visible_rows: usize) {
        if total == 0 {
            self.selected_idx = 0;
            self.scroll_offset = 0;
            return;
        }
        self.selected_idx = (self.selected_idx + 1) % total;
        self.ensure_selection_visible(visible_rows.max(1));
        self.suggestion_idx = 0;
    }

    pub fn scroll_wheel(&mut self, delta_rows: i32, total: usize, visible_rows: usize) {
        let max_scroll = total.saturating_sub(visible_rows.max(1));
        if delta_rows < 0 {
            self.scroll_offset = self
                .scroll_offset
                .saturating_add(delta_rows.unsigned_abs() as usize)
                .min(max_scroll);
        } else if delta_rows > 0 {
            self.scroll_offset = self.scroll_offset.saturating_sub(delta_rows as usize);
        }
    }

    fn ensure_selection_visible(&mut self, visible_rows: usize) {
        if self.selected_idx < self.scroll_offset {
            self.scroll_offset = self.selected_idx;
        } else if self.selected_idx >= self.scroll_offset + visible_rows {
            self.scroll_offset = self.selected_idx + 1 - visible_rows;
        }
    }

    /// Computes live permission-filtered search results for the current query and tab.
    pub fn visible_results(
        &self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
    ) -> Vec<SearchMatch> {
        catalog.search(&self.query, perms, &self.prefs, self.filter_tab)
    }

    /// Returns the currently selected command entry (clamping stale selection safely).
    pub fn selected_match(
        &self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
    ) -> Option<SearchMatch> {
        let results = self.visible_results(catalog, perms);
        if results.is_empty() {
            return None;
        }
        let idx = self.selected_idx.min(results.len() - 1);
        results.into_iter().nth(idx)
    }

    /// Toggles favorite status on the currently selected command.
    pub fn toggle_selected_favorite(
        &mut self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
    ) -> Option<bool> {
        let m = self.selected_match(catalog, perms)?;
        Some(self.prefs.toggle_favorite(&m.entry.resource, &m.entry.name))
    }

    /// Computes live argument suggestions for the active token in `self.query`.
    pub fn argument_suggestions(
        &self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
        ctx: &CompletionContext,
    ) -> Vec<ArgSuggestion> {
        let Some((entry, args, trailing_space)) = self.active_command_and_args(catalog, perms)
        else {
            return Vec::new();
        };
        if entry.args.is_empty() {
            return Vec::new();
        }
        // Only suggest arguments once the user has moved past the command token (via space).
        if !trailing_space && args.is_empty() {
            return Vec::new();
        }
        let (arg_index, prefix) = if trailing_space {
            (args.len(), "")
        } else {
            (args.len().saturating_sub(1), args.last().map_or("", String::as_str))
        };
        let Some(spec) = entry.args.get(arg_index) else {
            return Vec::new();
        };
        build_suggestions_for_spec(spec, prefix, ctx)
    }

    /// Moves highlight to the next argument suggestion chip without modifying input yet.
    pub fn select_next_suggestion(
        &mut self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
        ctx: &CompletionContext,
    ) -> bool {
        let count = self.argument_suggestions(catalog, perms, ctx).len();
        if count == 0 {
            return false;
        }
        self.suggestion_idx = (self.suggestion_idx + 1) % count;
        true
    }

    /// Moves highlight to the previous argument suggestion chip without modifying input yet.
    pub fn select_prev_suggestion(
        &mut self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
        ctx: &CompletionContext,
    ) -> bool {
        let count = self.argument_suggestions(catalog, perms, ctx).len();
        if count == 0 {
            return false;
        }
        self.suggestion_idx = if self.suggestion_idx == 0 {
            count - 1
        } else {
            self.suggestion_idx - 1
        };
        true
    }

    /// Applies the next autocomplete candidate (command name or active argument).
    pub fn autocomplete_next(
        &mut self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
        ctx: &CompletionContext,
    ) -> bool {
        self.autocomplete_step(catalog, perms, ctx, 1)
    }

    /// Applies the previous autocomplete candidate (`Shift+Tab`).
    pub fn autocomplete_prev(
        &mut self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
        ctx: &CompletionContext,
    ) -> bool {
        self.autocomplete_step(catalog, perms, ctx, -1)
    }

    /// Explicitly inserts `suggestion_text` for the active argument slot.
    pub fn apply_argument_suggestion(
        &mut self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
        suggestion_text: &str,
    ) -> bool {
        let Some((entry, mut args, trailing_space)) = self.active_command_and_args(catalog, perms)
        else {
            return false;
        };
        let insert = if suggestion_text.contains(char::is_whitespace) {
            format!("\"{suggestion_text}\"")
        } else {
            suggestion_text.to_owned()
        };
        if trailing_space {
            args.push(insert);
        } else if let Some(last) = args.last_mut() {
            *last = insert;
        } else {
            args.push(insert);
        }

        let cmd_prefix = self.command_prefix_for_entry(&entry, catalog, perms);
        let needs_more = args.len() < entry.args.len();
        let mut next = if args.is_empty() {
            cmd_prefix
        } else {
            format!("{cmd_prefix} {}", args.join(" "))
        };
        if needs_more {
            next.push(' ');
        }
        self.query = sanitize_query_preserving_trailing_space(&next);
        self.select_all = false;
        self.suggestion_idx = 0;
        self.last_error = None;
        true
    }

    fn autocomplete_step(
        &mut self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
        ctx: &CompletionContext,
        delta: isize,
    ) -> bool {
        let suggestions = self.argument_suggestions(catalog, perms, ctx);
        if !suggestions.is_empty() {
            let len = suggestions.len() as isize;
            let idx = if self.suggestion_idx >= suggestions.len() {
                0
            } else {
                self.suggestion_idx
            };
            let pick = &suggestions[idx];
            let inserted = pick.insert_text.clone();
            let applied = self.apply_argument_suggestion(catalog, perms, &inserted);
            if applied {
                let next_idx = ((idx as isize + delta).rem_euclid(len)) as usize;
                self.suggestion_idx = next_idx;
            }
            return applied;
        }

        // Complete command name from currently selected match.
        let Some(selected) = self.selected_match(catalog, perms) else {
            return false;
        };
        let cmd_prefix = self.command_prefix_for_entry(&selected.entry, catalog, perms);
        let mut completed = cmd_prefix;
        if !selected.entry.args.is_empty() {
            completed.push(' ');
        }
        self.query = sanitize_query_preserving_trailing_space(&completed);
        self.select_all = false;
        self.suggestion_idx = 0;
        self.last_error = None;
        true
    }

    fn command_prefix_for_entry(
        &self,
        entry: &CommandEntry,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
    ) -> String {
        if catalog.has_visible_duplicate_name(&entry.name, perms) {
            format!("/{}:{}", entry.resource, entry.name)
        } else {
            format!("/{}", entry.name)
        }
    }

    /// Resolves the command and validates arguments into a generation-pinned [`ExecutionRequest`].
    pub fn build_execution_request(
        &self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
    ) -> Result<ExecutionRequest, ExecutionError> {
        let trimmed = self.query.trim();
        let has_explicit_args = trimmed.contains(char::is_whitespace);
        let explicit_qualified = trimmed
            .trim_start_matches('/')
            .split_whitespace()
            .next()
            .is_some_and(|tok| tok.contains(':'));
        let (entry, args) = if trimmed.is_empty() || trimmed.starts_with('@') {
            if let Some((ref key, expected_gen)) = self.pinned_selection {
                let Some(active_gen) = catalog.resource_generation(&key.resource) else {
                    return Err(ExecutionError::CommandNotFound(key.name.clone()));
                };
                if active_gen != expected_gen {
                    return Err(ExecutionError::StaleResourceGeneration {
                        resource: key.resource.clone(),
                        expected: active_gen,
                        got: expected_gen,
                    });
                }
                let Some(pinned) = catalog.get(&key.resource, &key.name) else {
                    return Err(ExecutionError::CommandNotFound(key.name.clone()));
                };
                if pinned.generation != expected_gen {
                    return Err(ExecutionError::StaleResourceGeneration {
                        resource: key.resource.clone(),
                        expected: pinned.generation,
                        got: expected_gen,
                    });
                }
                (pinned.clone(), Vec::new())
            } else {
                let selected = self
                    .selected_match(catalog, perms)
                    .ok_or(ExecutionError::EmptyInput)?;
                (selected.entry, Vec::new())
            }
        } else if let Some((resolved, parsed_args, _)) =
            self.active_command_and_args(catalog, perms)
        {
            if let Some((ref key, expected_gen)) = self.pinned_selection
                && key.resource == resolved.resource
                && key.name == resolved.name
                && resolved.generation != expected_gen
            {
                return Err(ExecutionError::StaleResourceGeneration {
                    resource: key.resource.clone(),
                    expected: resolved.generation,
                    got: expected_gen,
                });
            }
            (resolved, parsed_args)
        } else if !trimmed.starts_with('/') && !has_explicit_args {
            // Pure fuzzy search term without leading `/` or arguments runs the highlighted match,
            // honoring any pinned `(resource, name, generation)` so revocations/restarts fail closed.
            if let Some((ref key, expected_gen)) = self.pinned_selection {
                let Some(active_gen) = catalog.resource_generation(&key.resource) else {
                    return Err(ExecutionError::CommandNotFound(key.name.clone()));
                };
                if active_gen != expected_gen {
                    return Err(ExecutionError::StaleResourceGeneration {
                        resource: key.resource.clone(),
                        expected: active_gen,
                        got: expected_gen,
                    });
                }
                let Some(pinned) = catalog.get(&key.resource, &key.name) else {
                    return Err(ExecutionError::CommandNotFound(key.name.clone()));
                };
                if pinned.generation != expected_gen {
                    return Err(ExecutionError::StaleResourceGeneration {
                        resource: key.resource.clone(),
                        expected: pinned.generation,
                        got: expected_gen,
                    });
                }
                (pinned.clone(), Vec::new())
            } else {
                let selected = self
                    .selected_match(catalog, perms)
                    .ok_or_else(|| ExecutionError::CommandNotFound(trimmed.to_owned()))?;
                (selected.entry, Vec::new())
            }
        } else {
            let first = trimmed
                .trim_start_matches('/')
                .split_whitespace()
                .next()
                .unwrap_or(trimmed);
            // If an explicit `/cmd` exists in the catalog but fails permissions, report PermissionDenied.
            let hidden_match = if let Some((res_part, cmd_part)) = first.split_once(':') {
                catalog.get(res_part, cmd_part)
            } else {
                catalog.find_by_name(first).into_iter().next()
            };
            if let Some(denied_entry) = hidden_match
                && !perms.can_use(denied_entry)
            {
                return Err(ExecutionError::PermissionDenied(format!(
                    "command '/{}' in '{}' requires '{}'",
                    denied_entry.name,
                    denied_entry.resource,
                    denied_entry.effective_ace()
                )));
            }
            return Err(ExecutionError::CommandNotFound(first.to_owned()));
        };

        if !perms.can_use(&entry) {
            return Err(ExecutionError::PermissionDenied(format!(
                "command '/{}' in '{}' requires '{}'",
                entry.name,
                entry.resource,
                entry.effective_ace()
            )));
        }

        validate_args(&entry, &args)?;

        // Preserve resource identity in `raw_line` whenever duplicate command names exist
        // across resources or the user explicitly qualified `/resource:command`.
        let cmd_head = if explicit_qualified || catalog.has_duplicate_name(&entry.name) {
            format!("/{}:{}", entry.resource, entry.name)
        } else {
            format!("/{}", entry.name)
        };
        let raw_line = if args.is_empty() {
            cmd_head
        } else {
            format!("{cmd_head} {}", format_args_for_raw_line(&args))
        };
        if raw_line.len() > MAX_RAW_LINE_BYTES {
            return Err(ExecutionError::LineTooLong {
                bytes: raw_line.len(),
                max_bytes: MAX_RAW_LINE_BYTES,
            });
        }

        Ok(ExecutionRequest {
            resource: entry.resource,
            command_name: entry.name,
            generation: entry.generation,
            scope: entry.scope,
            args,
            raw_line,
            client_permission_epoch: perms.permission_epoch,
        })
    }

    /// Executes the current query/selection, recording it in recents and closing the palette on success.
    /// On validation or permission error, keeps the palette open and stores the error for inline display.
    pub fn execute_current(
        &mut self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
        now_unix: u64,
    ) -> Result<PaletteAction, ExecutionError> {
        let req = match self.build_execution_request(catalog, perms) {
            Ok(req) => req,
            Err(err) => {
                self.last_error = Some(err.to_string());
                return Err(err);
            }
        };

        // Re-check resource liveness, generation, authoritative permission, and arguments right at invoke.
        if let Err(err) = ServerCommandAuthorizer::new(catalog).authorize_and_validate(&req, perms)
        {
            self.last_error = Some(err.to_string());
            return Err(err);
        }

        let action = match req.scope {
            CommandScope::Builtin => match builtin_overlay_command(&req) {
                Ok(cmd) => PaletteAction::Overlay(cmd),
                Err(err) => {
                    self.last_error = Some(err.to_string());
                    return Err(err);
                }
            },
            CommandScope::Client => PaletteAction::ClientScript(req.clone()),
            CommandScope::Server => PaletteAction::ServerCommand(req.clone()),
        };

        self.prefs
            .record_recent(&req.resource, &req.command_name, &req.raw_line, now_unix);
        self.query.clear();
        self.close();
        Ok(action)
    }

    /// Resets transient state when disconnecting from a server (preserves favorites & recents).
    pub fn on_disconnect(&mut self) {
        self.query.clear();
        self.close();
    }

    fn active_command_and_args(
        &self,
        catalog: &CommandCatalog,
        perms: &PermissionSnapshot,
    ) -> Option<(CommandEntry, Vec<String>, bool)> {
        let tokens = tokenize_command_line(&self.query);
        let first = tokens.tokens.first()?;
        let cmd_token = first.trim_start_matches('/');
        if cmd_token.is_empty() || cmd_token.starts_with('@') {
            return None;
        }
        let args = tokens.tokens[1..].to_vec();

        // Explicit qualified form: `/resource:command`
        if let Some((res_part, cmd_part)) = cmd_token.split_once(':') {
            let entry = catalog.get(res_part, cmd_part)?;
            if perms.can_use(entry) {
                return Some((entry.clone(), args, tokens.trailing_space));
            }
            return None;
        }

        // Exact command or alias match.
        let candidates: Vec<&CommandEntry> = catalog
            .find_by_name(cmd_token)
            .into_iter()
            .filter(|e| perms.can_use(e))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        // If user highlighted one of the matching duplicate rows, prefer that exact resource.
        if let Some(selected) = self.selected_match(catalog, perms)
            && candidates.iter().any(|c| {
                c.resource == selected.entry.resource && c.name == selected.entry.name
            })
        {
            return Some((selected.entry, args, tokens.trailing_space));
        }
        Some((candidates[0].clone(), args, tokens.trailing_space))
    }
}

fn builtin_overlay_command(req: &ExecutionRequest) -> Result<OverlayCommand, ExecutionError> {
    match req.command_name.as_str() {
        "photo" | "photomode" => Ok(OverlayCommand::PhotoMode),
        "binds" => Ok(OverlayCommand::ListKeybinds),
        "voice_test" => Ok(OverlayCommand::VoiceTest),
        "disconnect" => Ok(OverlayCommand::Disconnect),
        "gadget" => {
            let arg = req.args.first().map(String::as_str).unwrap_or("");
            parse_gadget_arg(arg)
                .map(OverlayCommand::Gadget)
                .ok_or_else(|| {
                    ExecutionError::InvalidArguments(
                        "expected one of: rod, binoculars, flashlight, off".to_owned(),
                    )
                })
        }
        other => Err(ExecutionError::CommandNotFound(other.to_owned())),
    }
}

fn validate_args(entry: &CommandEntry, args: &[String]) -> Result<(), ExecutionError> {
    for (idx, spec) in entry.args.iter().enumerate() {
        let Some(raw) = args.get(idx) else {
            if spec.required {
                return Err(ExecutionError::InvalidArguments(format!(
                    "missing required argument '{}' (usage: {})",
                    spec.name, entry.usage
                )));
            }
            continue;
        };
        if raw.chars().any(char::is_control) {
            return Err(ExecutionError::InvalidArguments(format!(
                "argument '{}' contains disallowed control characters",
                spec.name
            )));
        }
        match &spec.kind {
            ArgKind::PlayerId => {
                let parsed = raw.parse::<u16>().map_err(|_| {
                    ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be a valid player ID (1..=65535), got '{raw}'",
                        spec.name
                    ))
                })?;
                if parsed == 0 {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' player ID must be >= 1",
                        spec.name
                    )));
                }
            }
            ArgKind::Integer { min, max } => {
                let val = raw.parse::<i64>().map_err(|_| {
                    ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be an integer, got '{raw}'",
                        spec.name
                    ))
                })?;
                if let Some(lo) = min
                    && val < *lo
                {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be >= {lo}, got {val}",
                        spec.name
                    )));
                }
                if let Some(hi) = max
                    && val > *hi
                {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be <= {hi}, got {val}",
                        spec.name
                    )));
                }
            }
            ArgKind::Float { min, max } => {
                let val = raw.parse::<f64>().map_err(|_| {
                    ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be a number, got '{raw}'",
                        spec.name
                    ))
                })?;
                if !val.is_finite() {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be a finite number",
                        spec.name
                    )));
                }
                if let Some(lo) = min
                    && val < *lo
                {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be >= {lo}, got {val}",
                        spec.name
                    )));
                }
                if let Some(hi) = max
                    && val > *hi
                {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be <= {hi}, got {val}",
                        spec.name
                    )));
                }
            }
            ArgKind::Enum(variants) => {
                let matched = variants.iter().any(|v| v.eq_ignore_ascii_case(raw));
                if !matched {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be one of [{}], got '{raw}'",
                        spec.name,
                        variants.join(", ")
                    )));
                }
            }
            ArgKind::Bool => {
                let ok = matches!(
                    raw.to_ascii_lowercase().as_str(),
                    "true" | "false" | "1" | "0" | "on" | "off" | "yes" | "no"
                );
                if !ok {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be true/false/on/off, got '{raw}'",
                        spec.name
                    )));
                }
            }
            ArgKind::Coordinate => {
                let val = raw.parse::<f64>().map_err(|_| {
                    ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be a coordinate number, got '{raw}'",
                        spec.name
                    ))
                })?;
                if !val.is_finite() || val.abs() > 100_000.0 {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' coordinate out of world bounds",
                        spec.name
                    )));
                }
            }
            ArgKind::ResourceName => {
                if raw.is_empty()
                    || raw.len() > 64
                    || !raw
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' must be a valid resource name, got '{raw}'",
                        spec.name
                    )));
                }
            }
            ArgKind::Text => {
                if raw.is_empty() {
                    return Err(ExecutionError::InvalidArguments(format!(
                        "argument '{}' cannot be empty",
                        spec.name
                    )));
                }
            }
        }
    }
    Ok(())
}

fn build_suggestions_for_spec(
    spec: &ArgSpec,
    prefix: &str,
    ctx: &CompletionContext,
) -> Vec<ArgSuggestion> {
    let prefix_lc = prefix.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    match &spec.kind {
        ArgKind::PlayerId => {
            for p in &ctx.players {
                let id_str = p.id.to_string();
                let name_lc = p.name.to_ascii_lowercase();
                if prefix_lc.is_empty()
                    || id_str.starts_with(&prefix_lc)
                    || name_lc.contains(&prefix_lc)
                {
                    out.push(ArgSuggestion {
                        insert_text: id_str.clone(),
                        label: format!("#{id_str} {}", p.name),
                        detail: spec.name.clone(),
                    });
                }
                if out.len() >= MAX_ARG_SUGGESTIONS {
                    break;
                }
            }
        }
        ArgKind::Enum(variants) => {
            for v in variants {
                if prefix_lc.is_empty() || v.to_ascii_lowercase().starts_with(&prefix_lc) {
                    out.push(ArgSuggestion {
                        insert_text: v.clone(),
                        label: v.clone(),
                        detail: spec.description.clone(),
                    });
                }
                if out.len() >= MAX_ARG_SUGGESTIONS {
                    break;
                }
            }
        }
        ArgKind::Bool => {
            for val in ["true", "false", "on", "off"] {
                if prefix_lc.is_empty() || val.starts_with(&prefix_lc) {
                    out.push(ArgSuggestion {
                        insert_text: val.to_owned(),
                        label: val.to_owned(),
                        detail: spec.name.clone(),
                    });
                }
            }
        }
        ArgKind::ResourceName => {
            for res in &ctx.resources {
                if prefix_lc.is_empty() || res.to_ascii_lowercase().contains(&prefix_lc) {
                    out.push(ArgSuggestion {
                        insert_text: res.clone(),
                        label: res.clone(),
                        detail: "resource".to_owned(),
                    });
                }
                if out.len() >= MAX_ARG_SUGGESTIONS {
                    break;
                }
            }
        }
        ArgKind::Integer { .. }
        | ArgKind::Float { .. }
        | ArgKind::Coordinate
        | ArgKind::Text => {
            if let Some(def) = &spec.default_value
                && (prefix_lc.is_empty() || def.to_ascii_lowercase().starts_with(&prefix_lc))
            {
                out.push(ArgSuggestion {
                    insert_text: def.clone(),
                    label: def.clone(),
                    detail: format!("default ({})", spec.name),
                });
            }
        }
    }
    out
}

struct ParsedSearchQuery {
    resource_filter: Option<String>,
    command_term: String,
}

fn parse_search_query(raw: &str) -> ParsedSearchQuery {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedSearchQuery {
            resource_filter: None,
            command_term: String::new(),
        };
    }

    let mut resource_filter = None;
    let mut cmd_terms = Vec::new();

    for (idx, part) in trimmed.split_whitespace().enumerate() {
        let lower = part.to_ascii_lowercase();
        if let Some(res) = lower.strip_prefix('@') {
            if !res.is_empty() {
                resource_filter = Some(res.to_owned());
            }
            continue;
        }
        if let Some(res) = lower.strip_prefix("resource:") {
            if !res.is_empty() {
                resource_filter = Some(res.to_owned());
            }
            continue;
        }
        if idx == 0 {
            let stripped = lower.trim_start_matches('/');
            if let Some((res, cmd)) = stripped.split_once(':') {
                if !res.is_empty() {
                    resource_filter = Some(res.to_owned());
                }
                if !cmd.is_empty() {
                    cmd_terms.push(cmd.to_owned());
                }
                continue;
            }
            if !stripped.is_empty() {
                cmd_terms.push(stripped.to_owned());
            }
        } else if !trimmed.starts_with('/') {
            // In free-text search (not `/cmd arg1`), additional words narrow description/command search.
            cmd_terms.push(lower);
        }
    }

    ParsedSearchQuery {
        resource_filter,
        command_term: cmd_terms.join(" "),
    }
}

fn score_entry(
    entry: &CommandEntry,
    term: &str,
    matched_alias: &mut Option<String>,
) -> Option<i32> {
    if term.is_empty() {
        return Some(100);
    }
    if entry.name == term {
        return Some(1_000);
    }
    if entry.name.starts_with(term) {
        let tightness = 32_i32.saturating_sub((entry.name.len() - term.len()) as i32).max(0);
        return Some(800 + tightness);
    }
    for alias in &entry.aliases {
        if alias == term {
            *matched_alias = Some(alias.clone());
            return Some(760);
        }
        if alias.starts_with(term) {
            *matched_alias = Some(alias.clone());
            return Some(680);
        }
    }
    if entry.name.contains(term) {
        return Some(600);
    }
    if let Some(fuzzy) = fuzzy_subsequence_score(&entry.name, term) {
        return Some(500 + fuzzy);
    }
    let desc_lc = entry.description.to_ascii_lowercase();
    if desc_lc.contains(term) {
        return Some(350);
    }
    let cat_lc = entry.category.to_ascii_lowercase();
    if cat_lc.contains(term) || entry.resource.contains(term) {
        return Some(250);
    }
    for ex in &entry.examples {
        if ex.to_ascii_lowercase().contains(term) {
            return Some(200);
        }
    }
    // Multi-word query: every word must match across name/resource/category/description.
    let words: Vec<&str> = term.split_whitespace().collect();
    if words.len() > 1 {
        let haystack = format!(
            "{} {} {} {} {}",
            entry.name,
            entry.resource,
            cat_lc,
            desc_lc,
            entry.aliases.join(" ")
        );
        if words.iter().all(|w| haystack.contains(w)) {
            return Some(300);
        }
    }
    None
}

fn fuzzy_subsequence_score(haystack: &str, needle: &str) -> Option<i32> {
    if needle.contains(char::is_whitespace) || needle.len() < 2 {
        return None;
    }
    let mut h_chars = haystack.chars().enumerate();
    let mut score = 0i32;
    let mut prev_pos: Option<usize> = None;
    for nc in needle.chars() {
        let mut found = None;
        for (idx, hc) in h_chars.by_ref() {
            if hc == nc {
                found = Some(idx);
                break;
            }
        }
        let pos = found?;
        if let Some(p) = prev_pos
            && pos == p + 1
        {
            score += 12;
        }
        prev_pos = Some(pos);
    }
    Some(score)
}

/// Tokenized representation of the palette command line.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TokenizedCommandLine {
    pub tokens: Vec<String>,
    pub trailing_space: bool,
}

/// Tokenizes a command line respecting double-quoted arguments and trailing whitespace.
pub fn tokenize_command_line(input: &str) -> TokenizedCommandLine {
    let trailing_space = input.ends_with(char::is_whitespace);
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '\\'
                && let Some(&next) = chars.peek()
                && (next == '"' || next == '\\')
            {
                current.push(next);
                chars.next();
            } else if ch == '"' {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    TokenizedCommandLine {
        tokens,
        trailing_space,
    }
}

fn format_args_for_raw_line(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if a.contains(char::is_whitespace) {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn normalize_command_name(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('/')
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn normalize_ident(raw: &str, max_len: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .take(max_len)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn sanitize_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn sanitize_query_preserving_trailing_space(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars().filter(|c| !c.is_control()).take(MAX_QUERY_CHARS) {
        if out.len() + ch.len_utf8() > MAX_RAW_LINE_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn unescape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn extract_json_array_body<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    let idx = raw.find(key)?;
    let after = &raw[idx + key.len()..];
    let open = after.find('[')?;
    let body = &after[open + 1..];
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 1usize;
    for (pos, ch) in body.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else {
            match ch {
                '"' => in_string = true,
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&body[..pos]);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn extract_json_str_field(line: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\":");
    let idx = line.find(&needle)?;
    let rest = line[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut escaped = false;
    let mut end = None;
    for (pos, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            end = Some(pos);
            break;
        }
    }
    Some(unescape_json(&rest[..end?]))
}

fn extract_json_u64_field(line: &str, field: &str) -> Option<u64> {
    let needle = format!("\"{field}\":");
    let idx = line.find(&needle)?;
    let rest = line[idx + needle.len()..].trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_handles_quotes_and_trailing_space() {
        let t = tokenize_command_line("/announce \"Server restarting soon\" ");
        assert_eq!(t.tokens, vec!["/announce", "Server restarting soon"]);
        assert!(t.trailing_space);
    }

    #[test]
    fn sync_script_commands_skips_release_minus_commands() {
        let mut cat = CommandCatalog::new();
        let g = cat.begin_resource_start("americasm-weaponwheel");
        let cmds = vec![
            ScriptCommand {
                resource: "americasm-weaponwheel".to_owned(),
                name: "+weaponwheel".to_owned(),
                restricted: false,
            },
            ScriptCommand {
                resource: "americasm-weaponwheel".to_owned(),
                name: "-weaponwheel".to_owned(),
                restricted: false,
            },
        ];
        cat.sync_script_commands("americasm-weaponwheel", g, CommandScope::Client, &cmds);
        assert_eq!(cat.len(), 1);
        assert!(cat.get("americasm-weaponwheel", "+weaponwheel").is_some());
    }
}
