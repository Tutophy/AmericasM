//! `server.cfg`, the line-based server config: one command per line, read from top to bottom,
//! and a later line wins over an earlier one.
//!
//! - `ensure`/`start`/`restart <resource>` start a resource at boot and `stop <resource>` takes
//!   it out again. `ensure [folder]` starts every resource inside `resources/[folder]`.
//! - `set`/`setr`/`sets <name> <value>` store a server-only, replicated or server-info convar.
//! - `exec <file>` reads another cfg in place, relative to the folder of the main cfg.
//! - `add_ace`, `remove_ace`, `add_principal`, `remove_principal`, `add_admin`, `add_whitelist`.
//! - Every `server.toml` setting is a line `<key> <value>`, and `sv_<key> <value>` works too. A
//!   key of a section with keys of its own (`[loading_screen]`, `[characters]`, `[scripting]`,
//!   `[story]`, `[shop_zones]`) is written `<section>.<key>`. See [`resolve_cfg_setting`]. The
//!   value goes through the same code as the `server.toml` key, so both formats mean the same.
//! - Any other `name value` line stores the convar `name`, as `set` does.
//!
//! Comments start with `#`, or with `//` at the start of a word. Values with spaces go in
//! double quotes. Bad lines give a warning with file, line and fix; only an invalid
//! `sv_database_url` stops startup, because falling back to the local database would hide it.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use americasm_scripting::{parse_ace_principal_spec, parse_ace_rule_spec};

use crate::config::{
    ConfigError, FIRST_RUN_MAP_MARKERS_RESOURCE, FIRST_RUN_SERVER_NAME,
    KNOWN_CHARACTERS_KEYS, KNOWN_LOADING_SCREEN_KEYS, KNOWN_SCRIPTING_KEYS,
    KNOWN_SERVER_TOML_KEYS, ServerConfig, SetupWizardConfig, TomlKeyState, damerau_levenshtein,
    first_run_default_resources, parse_string_list, render_server_toml, strip_cfg_color_codes,
    strip_cfg_comment, tokenize_cfg_line, validate_typed_toml_value,
};

/// Deepest `exec` nesting followed; deeper includes are skipped with a warning.
pub const MAX_CFG_EXEC_DEPTH: usize = 8;
/// Upper bound on the cfg text read through `exec`.
pub const MAX_CFG_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// One problem in a `server.cfg` line. It never holds a setting's value, so it is safe to log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfgWarning {
    pub file: String,
    pub line: usize,
    pub message: String,
    pub fix: String,
}

impl fmt::Display for CfgWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} line {}: {}. Fix: {}",
            self.file, self.line, self.message, self.fix
        )
    }
}

/// A read `server.cfg`: the config, its warnings and the error that must stop startup, if any.
pub struct CfgLoad {
    pub config: ServerConfig,
    pub warnings: Vec<CfgWarning>,
    pub error: Option<ConfigError>,
}

impl CfgLoad {
    /// Logs every warning.
    pub fn log_warnings(&self) {
        for warning in &self.warnings {
            tracing::warn!("{warning}");
        }
    }
}

/// The `server.toml` section and key a `server.cfg` setting name sets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfgSetting {
    /// The section for keys only valid inside one (`loading_screen`, ...); empty otherwise.
    pub section: String,
    pub key: String,
}

/// Names other cfg servers use for a setting. Every other name follows [`resolve_cfg_setting`].
const CFG_NAME_ALIASES: &[(&str, &str)] = &[
    ("sv_hostname", "name"),
    ("sv_maxclients", "max_players"),
    ("endpoint_add_udp", "bind"),
    ("sv_whitelist", "whitelist_only"),
];

/// Settings `set <name> <value>` changes too, instead of storing a convar: the whitelist switch,
/// a token that scripts could read if it became a convar, and the server-list entry settings.
pub fn set_changes_setting(name: &str) -> bool {
    [
        "sv_whitelist",
        "webapi_players_token",
        "sv_webapi_players_token",
        "sv_icon_url",
        "sv_banner_url",
        "sv_description",
        "sv_website",
        "sv_discord",
        "sv_privacy",
        "sv_privacy_player",
        "sv_privacy_join_epoch",
    ]
    .iter()
    .any(|n| n.eq_ignore_ascii_case(name.trim()))
}

/// Lists whose items older `server.cfg` files separate with spaces (`sv_tags pvp drift`).
const CFG_SPACE_SEPARATED_LISTS: &[&str] = &[
    "sv_tags",
    "sv_allowed_client_builds",
    "sv_webhook_allowed_hosts",
    "sv_private_backend_hosts",
    "sv_websocket_allowed_hosts",
    "sv_allow_http_resources",
];

/// `server.toml` sections whose keys are only valid inside them, written `section.key`.
pub const CFG_SCOPED_SECTIONS: &[&str] = &[
    "loading_screen",
    "characters",
    "scripting",
    "story",
    "shop_zones",
];

/// Maps a `server.cfg` setting name to its `server.toml` key: a listed alias (`sv_hostname`), a
/// `server.toml` key itself, or `sv_` + a `server.toml` key; `section.key` for a key of
/// [`CFG_SCOPED_SECTIONS`]. A key added to the `server.toml` key list works here at once.
pub fn resolve_cfg_setting(name: &str) -> Option<CfgSetting> {
    let name = name.trim();
    let lower = name.to_ascii_lowercase();
    if let Some((section, key)) = lower.split_once('.') {
        let known: &[&str] = match section {
            "loading_screen" => KNOWN_LOADING_SCREEN_KEYS,
            "characters" => KNOWN_CHARACTERS_KEYS,
            "scripting" => KNOWN_SCRIPTING_KEYS,
            "story" => americasm_proto::SpDisableSwitches::NAMES,
            "shop_zones" => {
                // Shop ids are free-form: keep the owner's spelling.
                let id = name.split_once('.').map_or("", |(_, id)| id);
                return (!id.is_empty()).then(|| CfgSetting {
                    section: "shop_zones".to_owned(),
                    key: id.to_owned(),
                });
            }
            _ => return None,
        };
        return known.contains(&key).then(|| CfgSetting {
            section: section.to_owned(),
            key: key.to_owned(),
        });
    }
    let known = |k: &str| KNOWN_SERVER_TOML_KEYS.iter().copied().find(|c| *c == k);
    let key = CFG_NAME_ALIASES
        .iter()
        .find(|(alias, _)| *alias == lower)
        .map(|(_, key)| *key)
        .or_else(|| known(&lower))
        .or_else(|| lower.strip_prefix("sv_").and_then(known))?;
    Some(CfgSetting {
        section: String::new(),
        key: key.to_owned(),
    })
}

/// The name a new `server.cfg` line uses for a `server.toml` key.
pub fn cfg_name_for(section: &str, key: &str) -> String {
    if CFG_SCOPED_SECTIONS.contains(&section) {
        return format!("{section}.{key}");
    }
    CFG_NAME_ALIASES
        .iter()
        .find(|(_, k)| *k == key)
        .map_or_else(|| key.to_owned(), |(alias, _)| (*alias).to_owned())
}

/// True for convar names that look like they hold a password, token, key or database address.
pub fn looks_secret(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    americasm_scripting::is_sensitive_convar_key(&lower)
        || ["database", "connection", "webhook", "license", "credential"]
            .iter()
            .any(|needle| lower.contains(needle))
}

/// Warning text for `setr`/`sets` of a secret-looking convar, or `None`.
pub fn public_convar_warning(directive: &str, name: &str) -> Option<(String, String)> {
    if !looks_secret(name) {
        return None;
    }
    let reach = if directive.eq_ignore_ascii_case("sets") {
        "publishes it in the server list"
    } else {
        "sends it to every player"
    };
    Some((
        format!("'{directive} {name}' {reach}, and the name looks like a secret"),
        format!("Use 'set {name} ...' instead, so only the server and its scripts can read it"),
    ))
}

/// Reads `server.cfg` text. `base` is the folder `exec` paths are relative to; without it
/// `exec` lines are skipped with a warning.
pub fn load_cfg_text(label: &str, text: &str, base: Option<&Path>) -> CfgLoad {
    let mut eval = CfgEval {
        total_bytes: text.len(),
        ..CfgEval::default()
    };
    eval.run_text(label, text, base);
    eval.finish()
}

/// Reads a `server.cfg` file and the files its `exec` lines name.
pub fn load_cfg_file(path: &Path) -> io::Result<CfgLoad> {
    let text = fs::read_to_string(path)?;
    let base = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut eval = CfgEval {
        stack: vec![path.canonicalize().unwrap_or_else(|_| path.to_path_buf())],
        total_bytes: text.len(),
        ..CfgEval::default()
    };
    eval.run_text(&path.display().to_string(), &text, Some(base));
    Ok(eval.finish())
}

#[derive(Default)]
struct CfgEval {
    cfg: ServerConfig,
    st: TomlKeyState,
    warnings: Vec<CfgWarning>,
    error: Option<ConfigError>,
    stack: Vec<PathBuf>,
    total_bytes: usize,
    saw_sv_tags: bool,
}

impl CfgEval {
    fn finish(mut self) -> CfgLoad {
        self.cfg.finish_toml_keys(&self.st, false);
        // Other cfg servers list their tags as `sets tags "a, b"`; `sv_tags` wins when both exist.
        if !self.saw_sv_tags
            && let Some(raw) = self
                .cfg
                .server_info_convars
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("tags"))
                .map(|(_, v)| v.clone())
        {
            self.cfg.tags = raw
                .split(',')
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .take(32)
                .collect();
        }
        CfgLoad {
            config: self.cfg,
            warnings: self.warnings,
            error: self.error,
        }
    }

    fn warn(&mut self, file: &str, line: usize, message: String, fix: String) {
        self.warnings.push(CfgWarning {
            file: file.to_owned(),
            line,
            message,
            fix,
        });
    }

    fn usage(&mut self, file: &str, line: usize, cmd: &str, args: &str) {
        self.warn(
            file,
            line,
            format!("'{cmd}' needs {args}; line ignored"),
            format!("Write it as '{cmd} {args}', or remove the line"),
        );
    }

    fn run_text(&mut self, file: &str, text: &str, base: Option<&Path>) {
        for (idx, raw) in text.trim_start_matches('\u{FEFF}').lines().enumerate() {
            self.run_line(file, idx + 1, raw, base);
        }
    }

    fn run_line(&mut self, file: &str, line_no: usize, raw: &str, base: Option<&Path>) {
        let line = strip_cfg_comment(raw).trim();
        if line.is_empty() {
            return;
        }
        if line.matches('"').count() % 2 == 1 {
            self.warn(
                file,
                line_no,
                "a quote is not closed, so the rest of the line is one value".to_owned(),
                "Add the missing '\"'".to_owned(),
            );
        }
        let tokens = tokenize_cfg_line(line);
        let Some((first, args)) = tokens.split_first() else {
            return;
        };
        let cmd = first.to_ascii_lowercase();
        match cmd.as_str() {
            "exec" => match args.first() {
                Some(target) => self.exec(file, line_no, target, base),
                None => self.usage(file, line_no, "exec", "<file>"),
            },
            "ensure" | "start" | "restart" => match args.first() {
                Some(res) if !res.is_empty() => {
                    if !self.cfg.ensured_resources.contains(res) {
                        self.cfg.ensured_resources.push(res.clone());
                    }
                }
                _ => self.usage(file, line_no, &cmd, "<resource>"),
            },
            "stop" => match args.first() {
                Some(res) => self.cfg.ensured_resources.retain(|r| r != res),
                None => self.usage(file, line_no, "stop", "<resource>"),
            },
            // Resources are found when the server starts.
            "refresh" => {}
            "set" | "setr" | "sets" => self.convar(file, line_no, &cmd, args),
            "add_ace" => {
                if args.len() < 3 {
                    return self.usage(file, line_no, "add_ace", "<principal> <object> <allow|deny>");
                }
                match parse_ace_rule_spec(&format!("{} {} {}", args[0], args[1], args[2])) {
                    Some(rule) => self.cfg.ace_rules.push(rule),
                    None => self.warn(
                        file,
                        line_no,
                        "add_ace has an invalid principal, object or mode; line ignored".to_owned(),
                        "Write it as 'add_ace group.admin command.kick allow' (allow or deny)"
                            .to_owned(),
                    ),
                }
            }
            "remove_ace" => {
                if args.len() < 2 {
                    return self.usage(file, line_no, "remove_ace", "<principal> <object>");
                }
                // Like the console: the rule goes whatever its mode, so a third word is optional.
                match parse_ace_rule_spec(&format!("{} {} allow", args[0], args[1])) {
                    Some((principal, object, _)) => self
                        .cfg
                        .ace_rules
                        .retain(|(p, o, _)| !(p == &principal && o == &object)),
                    None => self.warn(
                        file,
                        line_no,
                        "remove_ace has an invalid principal or object; line ignored".to_owned(),
                        "Write it as 'remove_ace group.admin command.kick'".to_owned(),
                    ),
                }
            }
            "add_principal" | "remove_principal" => {
                if args.len() < 2 {
                    return self.usage(file, line_no, &cmd, "<child> <parent>");
                }
                match parse_ace_principal_spec(&format!("{} {}", args[0], args[1])) {
                    Some(pair) if cmd == "add_principal" => self.cfg.ace_principals.push(pair),
                    Some(pair) => self.cfg.ace_principals.retain(|p| p != &pair),
                    None => self.warn(
                        file,
                        line_no,
                        format!("{cmd} has an invalid or circular principal pair; line ignored"),
                        format!("Write it as '{cmd} identifier.cta:<id> group.admin'"),
                    ),
                }
            }
            "add_admin" => match args.first() {
                Some(id) if !id.is_empty() => self.cfg.admin_identities.push(id.clone()),
                _ => self.usage(file, line_no, "add_admin", "<cta:id>"),
            },
            "add_whitelist" => {
                let id = args.first().map(|s| s.trim().to_ascii_lowercase());
                match id {
                    Some(id) if !id.is_empty() => {
                        if !self.cfg.whitelist_ids.contains(&id) {
                            self.cfg.whitelist_ids.push(id);
                        }
                    }
                    _ => self.usage(file, line_no, "add_whitelist", "<cta:id>"),
                }
            }
            _ => self.setting_or_convar(file, line_no, first, args),
        }
    }

    fn convar(&mut self, file: &str, line_no: usize, cmd: &str, args: &[String]) {
        let (Some(key), true) = (args.first(), args.len() >= 2) else {
            return self.usage(file, line_no, cmd, "<name> <value>");
        };
        if set_changes_setting(key) {
            return self.setting_or_convar(file, line_no, key, &args[1..]);
        }
        let mut value = args[1..].join(" ");
        if cmd != "set"
            && let Some((message, fix)) = public_convar_warning(cmd, key)
        {
            self.warn(file, line_no, message, fix);
        }
        if cmd == "set"
            && key.to_ascii_lowercase().starts_with("sv_")
            && resolve_cfg_setting(key).is_some()
        {
            self.warn(
                file,
                line_no,
                format!("'set {key}' only stores a convar and does not change the server setting"),
                format!("Write '{key} <value>' without 'set'"),
            );
        }
        match cmd {
            "setr" => {
                self.cfg.replicated_convars.insert(key.clone(), value);
            }
            "sets" => {
                if key.eq_ignore_ascii_case("sv_projectName")
                    || key.eq_ignore_ascii_case("sv_projectDesc")
                {
                    value = strip_cfg_color_codes(&value);
                }
                if key.eq_ignore_ascii_case("locale") && !value.trim().is_empty() {
                    self.cfg.masterlist_language = value.trim().to_owned();
                }
                self.cfg.server_info_convars.insert(key.clone(), value);
            }
            _ => {
                self.cfg.convars.insert(key.clone(), value);
            }
        }
    }

    fn setting_or_convar(&mut self, file: &str, line_no: usize, name: &str, args: &[String]) {
        let Some(setting) = resolve_cfg_setting(name) else {
            if args.is_empty() {
                return self.warn(
                    file,
                    line_no,
                    format!("unknown command '{name}'; line ignored"),
                    format!("Write '{name} <value>' to store a convar, or remove the line"),
                );
            }
            if let Some(suggestion) = suggest_cfg_name(name) {
                self.warn(
                    file,
                    line_no,
                    format!("'{name}' is not a server setting, so it was stored as a convar"),
                    format!("Did you mean '{suggestion}'? Keep it as it is for a script convar"),
                );
            }
            self.cfg.convars.insert(name.to_owned(), args.join(" "));
            return;
        };
        if args.is_empty() {
            return self.warn(
                file,
                line_no,
                format!("'{name}' needs a value; line ignored"),
                format!("Write it as '{name} <value>'"),
            );
        }
        let lower = name.to_ascii_lowercase();
        let value = if lower == "sv_hostname" {
            // Hostnames from other cfg servers carry `^1`..`^9` colour codes.
            strip_cfg_color_codes(&args.join(" "))
        } else if args.len() > 1 && CFG_SPACE_SEPARATED_LISTS.contains(&lower.as_str()) {
            args.join(",")
        } else {
            args.join(" ")
        };
        if let Err(err) = check_cfg_value(file, line_no, name, &setting, &value) {
            if matches!(setting.key.as_str(), "database_url" | "sv_database_url") {
                // Kept even when invalid, as the old reader did: a caller that only takes
                // `config` still reaches the startup check instead of falling back to SQLite.
                self.cfg.database_url = Some(value.trim().to_owned());
                self.error.get_or_insert(err);
            } else {
                self.warn(
                    file,
                    line_no,
                    format!("{}; line ignored", err.message),
                    err.fix.trim_end_matches('.').to_owned(),
                );
            }
            return;
        }
        if setting.section.is_empty() && matches!(setting.key.as_str(), "tags" | "sv_tags") {
            self.saw_sv_tags = true;
        }
        self.cfg
            .apply_toml_kv(&mut self.st, vec![(setting.section, setting.key, value)]);
    }

    fn exec(&mut self, file: &str, line_no: usize, target: &str, base: Option<&Path>) {
        let skip = |eval: &mut Self, message: String, fix: &str| {
            eval.warn(file, line_no, message, fix.to_owned());
        };
        if target.starts_with('@') {
            return skip(
                self,
                format!("'exec {target}' reads from a resource, which is not supported"),
                "Use a path relative to the server folder, for example 'exec cfg/permissions.cfg'",
            );
        }
        if !is_cfg_path(Path::new(target)) {
            return skip(
                self,
                format!("'exec {target}' was skipped: only .cfg files are read"),
                "Give the file a name that ends in .cfg",
            );
        }
        let Some(base) = base else {
            return skip(
                self,
                format!("'exec {target}' was skipped: this cfg text has no folder"),
                "Load the cfg from a file",
            );
        };
        if self.stack.len() > MAX_CFG_EXEC_DEPTH {
            return skip(
                self,
                format!("'exec {target}' is nested more than {MAX_CFG_EXEC_DEPTH} deep"),
                "Reduce the exec nesting",
            );
        }
        let path = base.join(target);
        let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
        if self.stack.contains(&canonical) {
            return skip(
                self,
                format!("'exec {target}' would read a file that is already being read"),
                "Remove the exec line that loops back",
            );
        }
        match fs::read_to_string(&path) {
            Ok(inner) if self.total_bytes + inner.len() <= MAX_CFG_TOTAL_BYTES => {
                self.total_bytes += inner.len();
                self.stack.push(canonical);
                self.run_text(&path.display().to_string(), &inner, Some(base));
                self.stack.pop();
            }
            Ok(_) => skip(
                self,
                format!("'exec {target}' would read more than 4 MiB of config"),
                "Split or shorten the cfg files",
            ),
            Err(err) => skip(
                self,
                format!("'exec {target}' could not be read ({err})"),
                "Check the path; it is relative to the folder of the main server.cfg",
            ),
        }
    }
}

/// Checks a setting value with the `server.toml` rules, worded for `server.cfg`.
fn check_cfg_value(
    file: &str,
    line_no: usize,
    written: &str,
    setting: &CfgSetting,
    value: &str,
) -> Result<(), ConfigError> {
    let fail = |message: String, fix: String| ConfigError {
        file: file.to_owned(),
        line: line_no,
        column: 0,
        key: Some(written.to_owned()),
        message,
        fix,
    };
    match setting.section.as_str() {
        "story" => {
            if value.trim().parse::<bool>().is_err() {
                return Err(fail(
                    format!("'{written}' must be true or false"),
                    format!("Write '{written} true' or '{written} false'"),
                ));
            }
            return Ok(());
        }
        "shop_zones" => {
            if ServerConfig::parse_shop_zone_line(&setting.key, value).is_none() {
                return Err(fail(
                    format!("'{written}' is not a shop line"),
                    format!("Write '{written} \"clothing | Name | x, y, z | radius\"' (clothing or barber)"),
                ));
            }
            return Ok(());
        }
        _ => {}
    }
    let section = setting.section.as_str();
    let key = setting.key.as_str();
    validate_typed_toml_value(file, section, key, value, line_no, 0).map_err(|mut err| {
        let quoted_key = format!("'{key}'");
        let quoted_written = format!("'{written}'");
        err.key = Some(written.to_owned());
        err.message = err
            .message
            .replace(&format!("'[{section}] {key}'"), &quoted_written)
            .replace(&quoted_key, &quoted_written);
        err.fix = err
            .fix
            .replace(&format!(" under [{section}]"), "")
            .replace(&format!("'{key} = "), &format!("'{written} "))
            .replace(&quoted_key, &quoted_written)
            .replace(&format!("{key} = "), &format!("{written} "));
        err
    })
}

/// Closest setting name to a mistyped one, when it is close enough to be a typo.
fn suggest_cfg_name(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    if lower.len() < 5 || lower.contains('.') {
        return None;
    }
    let candidates = CFG_NAME_ALIASES
        .iter()
        .map(|(alias, _)| (*alias).to_owned())
        .chain(KNOWN_SERVER_TOML_KEYS.iter().map(|k| (*k).to_owned()))
        .chain(KNOWN_SERVER_TOML_KEYS.iter().map(|k| format!("sv_{k}")));
    candidates
        .map(|c| (damerau_levenshtein(&lower, &c), c))
        .filter(|(dist, _)| *dist <= 2)
        .min_by_key(|(dist, _)| *dist)
        .map(|(_, c)| c)
}

/// Turns a `server.toml` value (`"text"`, `true`, `12`, `["a", "b"]`) into a `server.cfg` value.
pub fn cfg_value_from_toml(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.starts_with('[') {
        let items = parse_string_list(trimmed);
        return cfg_list_value(&items);
    }
    trimmed.to_owned()
}

/// A `server.cfg` list value: `"a, b"`, with items holding a comma in single quotes.
pub fn cfg_list_value(items: &[String]) -> String {
    let parts: Vec<String> = items
        .iter()
        .map(|item| {
            let clean = item.replace(['"', '\r', '\n'], "");
            if clean.contains(',') {
                format!("'{}'", clean.replace('\'', ""))
            } else {
                clean
            }
        })
        .collect();
    format!("\"{}\"", parts.join(", "))
}

/// Rewrites only the given settings of an existing `server.cfg`: comments, order, line endings
/// and every other line stay. Each update is `(section, keys, value)` as for
/// [`crate::config::patch_server_toml_keys`]: `keys[0]` is the `server.toml` key, the rest are
/// aliases, and `value` is a `server.toml` value. Every line setting one of the keys keeps its
/// own spelling and comment and gets the new value; a setting with no line is appended.
pub fn patch_server_cfg_keys(existing: &str, updates: &[(&str, &[&str], String)]) -> String {
    let bom = existing.starts_with('\u{feff}');
    let newline = if existing.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = existing
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::to_owned)
        .collect();
    for (section, keys, toml_value) in updates {
        let Some(canonical) = keys.first() else {
            continue;
        };
        let section = if CFG_SCOPED_SECTIONS.contains(section) {
            *section
        } else {
            ""
        };
        if section.is_empty() && keys.contains(&"enabled_resources") {
            replace_resource_lines(&mut lines, &parse_string_list(toml_value));
            continue;
        }
        let value = cfg_value_from_toml(toml_value);
        let mut replaced = false;
        for line in &mut lines {
            let code = strip_cfg_comment(line);
            let tokens = tokenize_cfg_line(code.trim());
            // `set sv_whitelist true` is a setting line as well.
            let words = match tokens.as_slice() {
                [set, name, ..]
                    if ["set", "setr", "sets"].iter().any(|s| set.eq_ignore_ascii_case(s))
                        && set_changes_setting(name) =>
                {
                    &tokens[..2]
                }
                [_, ..] => &tokens[..1],
                [] => continue,
            };
            let Some(setting) = words.last().and_then(|name| resolve_cfg_setting(name)) else {
                continue;
            };
            let first = words.join(" ");
            if setting.section != section || !keys.iter().any(|k| *k == setting.key) {
                continue;
            }
            let indent = &code[..code.len() - code.trim_start().len()];
            let gap = &code[code.trim_end().len()..];
            let comment = &line[code.len()..];
            *line = format!("{indent}{first} {value}{gap}{comment}");
            replaced = true;
        }
        if !replaced {
            lines.push(format!("{} {value}", cfg_name_for(section, canonical)));
        }
    }
    let mut out = String::new();
    if bom {
        out.push('\u{feff}');
    }
    out.push_str(&lines.join(newline));
    out.push_str(newline);
    out
}

/// Replaces the startup resource list of a `server.cfg`: every `ensure`/`start`/`restart` line
/// and `enabled_resources` setting goes, and the new `ensure` lines take the place of the first.
fn replace_resource_lines(lines: &mut Vec<String>, resources: &[String]) {
    let mut first = None;
    let mut kept = Vec::with_capacity(lines.len());
    for line in lines.drain(..) {
        let words = tokenize_cfg_line(strip_cfg_comment(&line).trim());
        let is_resource_line = words.first().is_some_and(|w| {
            matches!(w.to_ascii_lowercase().as_str(), "ensure" | "start" | "restart")
                || resolve_cfg_setting(w)
                    .is_some_and(|s| s.section.is_empty() && s.key == "enabled_resources")
        });
        if is_resource_line {
            first.get_or_insert(kept.len());
        } else {
            kept.push(line);
        }
    }
    let new_lines: Vec<String> = if resources.is_empty() {
        vec!["enabled_resources \"\"".to_owned()]
    } else {
        resources.iter().map(|r| format!("ensure {r}")).collect()
    };
    let at = first.unwrap_or(kept.len());
    kept.splice(at..at, new_lines);
    *lines = kept;
}

/// True when a `server.cfg` names its startup resources in a way a starter or recipe cannot
/// rewrite safely: `exec` includes, `stop` lines, `ensure [folder]` or a replicated preset.
pub fn cfg_resource_list_is_custom(text: &str) -> bool {
    text.lines().any(|raw| {
        let words = tokenize_cfg_line(strip_cfg_comment(raw).trim());
        let first = words.first().map(|w| w.to_ascii_lowercase()).unwrap_or_default();
        let second = words.get(1).map(String::as_str).unwrap_or("");
        match first.as_str() {
            "exec" | "stop" => true,
            "ensure" | "start" | "restart" => americasm_resources::is_category_dir_name(second),
            "setr" => second.eq_ignore_ascii_case("world_preset"),
            _ => false,
        }
    })
}

/// Turns `server.toml` text into `server.cfg` lines with the same meaning (comments are not
/// kept). `enabled_resources` becomes `ensure` lines.
pub fn convert_toml_to_cfg(toml_text: &str) -> String {
    let mut out = String::new();
    for (section, raw_key, raw_val) in crate::config::collect_toml_kv_lines(toml_text) {
        let key = raw_key.trim().trim_matches('"').to_owned();
        let value = cfg_value_from_toml(&raw_val);
        let line = match section.as_str() {
            "convars" => format!("set {key} {value}"),
            "replicated_convars" => format!("setr {key} {value}"),
            "server_info_convars" => format!("sets {key} {value}"),
            s if CFG_SCOPED_SECTIONS.contains(&s) => format!("{s}.{key} {value}"),
            _ if key.eq_ignore_ascii_case("enabled_resources") => {
                let items = parse_string_list(&raw_val);
                if items.is_empty() {
                    "enabled_resources \"\"".to_owned()
                } else {
                    items
                        .iter()
                        .map(|r| format!("ensure {r}"))
                        .collect::<Vec<_>>()
                        .join("\n")
                }
            }
            _ => format!("{} {value}", cfg_name_for("", &key.to_ascii_lowercase())),
        };
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// A `server.cfg` from the setup wizard's answers, with the same settings as
/// [`render_server_toml`].
pub fn render_server_cfg(setup: &SetupWizardConfig) -> String {
    format!(
        "# ==============================================================================\n\
         # AmericasM dedicated server config (server.cfg)\n\
         # Generated by the AmericasM setup wizard. One command per line, read top to bottom;\n\
         # a later line wins. Comments start with # or //. See server.example.cfg for more.\n\
         # ==============================================================================\n\n{}",
        convert_toml_to_cfg(&render_server_toml(setup))
    )
}

/// The settings the setup wizard writes into an existing config, as `server.toml` updates.
pub fn setup_wizard_updates(setup: &SetupWizardConfig) -> Vec<(&'static str, &'static [&'static str], String)> {
    let full = ServerConfig::parse_toml(&render_server_toml(setup));
    vec![
        ("server", &["name"][..], format!("\"{}\"", full.name)),
        ("server", &["bind"][..], format!("\"{}\"", full.bind)),
        (
            "server",
            &["asset_http_bind", "sv_asset_http_bind"][..],
            format!("\"{}\"", full.asset_http_bind.unwrap_or_default()),
        ),
        ("server", &["profile", "server_profile"][..], format!("\"{}\"", full.profile)),
        ("server", &["max_players"][..], full.max_players.to_string()),
        ("visibility", &["visibility"][..], format!("\"{}\"", full.visibility)),
        (
            "visibility",
            &["whitelist_enabled", "whitelist_only", "whitelisted"][..],
            full.whitelist_only.to_string(),
        ),
        ("world", &["preset", "world_preset"][..], format!("\"{}\"", full.preset)),
        (
            "world",
            &["onesync_population_mode"][..],
            format!("\"{}\"", full.onesync_population_mode),
        ),
        (
            "admin",
            &["web_panel_bind"][..],
            format!("\"{}\"", full.web_panel_bind.unwrap_or_default()),
        ),
    ]
}

/// Commented default `server.cfg` written on first launch, with the same settings and resources
/// as the default `server.toml` (a test holds them equal).
pub const DEFAULT_SERVER_CFG: &str = r#"# ==============================================================================
# AmericasM dedicated server config (server.cfg)
# ==============================================================================
# One command per line, read from top to bottom; a later line wins over an earlier one.
# Comments start with # or //. Put values with spaces, # or // in "double quotes".
# Every server.toml setting works here as `<setting> <value>` (`sv_<setting>` works too). A
# setting from a server.toml section such as [loading_screen] is written loading_screen.<key>.
# Any other `name value` line stores a convar, like `set name value`.
# Restart americasm-server after editing to apply changes; `exec <file.cfg>` in the console
# or over RCON runs a cfg file's commands while the server runs.

## Server ----------------------------------------------------------------------
# Name shown in the server browser and the welcome banner.
sv_hostname "AmericasM Dedicated Server"
# UDP address to listen on (0.0.0.0:30120 listens on all interfaces).
endpoint_add_udp "0.0.0.0:30120"
# TCP address that serves resource files to players ("off" turns it off).
asset_http_bind "0.0.0.0:30122"
# Web page with a Connect button for people who open http://<your server>:30120 in a
# browser (TCP on the game port; also on the asset port above). Needs asset_http_bind.
sv_connect_page true
# Public JSON for server lists and status bots on the game and asset ports: /info.json,
# /players.json and /dynamic.json. /players.json shows only the player count unless a request
# sends webapi_players_token (16 characters or more) in its X-Players-Token header.
webapi_info true
webapi_players true
webapi_dynamic true
# webapi_players_token "a-long-random-string"
# PNG (64 KiB at most, 96x96 works best) sent in /info.json as Base64:
# server_icon "icon.png"
# Hardware tier: high (64 default slots) or standard (32 default slots).
sv_profile high
# Most players at once (1 to 1024).
sv_maxclients 64
# Snapshot rate in Hz (5 to 120; 25 to 30 recommended).
tick_rate_hz 25
# Tags shown in the server browser, separated by commas.
sv_tags "freeroam, rp, cross-play"
# RCON stays off until it has a password. setr would send it to players; never use setr here.
# rcon_password "change-me"
# Optional PostgreSQL database instead of the local SQLite file:
# sv_database_url "postgres://user:password@127.0.0.1:5432/americasm"

## Visibility ------------------------------------------------------------------
#   private            -> unlisted (direct connect / LAN only)
#   public             -> listed on https://americasm.tech (open join)
#   public-whitelisted -> listed on https://americasm.tech (whitelist required)
visibility public
# Optional masterlist URL override:
# sv_masterlist "https://americasm.tech"
# Optional public ip:port advertised to the masterlist:
# sv_endpoint "203.0.113.10:30120"
# true: only identities on the whitelist may join. `add_whitelist cta:<id>` adds one. Change it
# while the server runs with `sv_whitelist true|false` in the console; this line is updated.
sv_whitelist false

## World -----------------------------------------------------------------------
# Gameplay preset: rp-starter, freeroam, blank-sandbox or custom.
preset freeroam
# AI police response and wanted levels.
enable_police true
enable_wanted_police true
# Police scanner and dispatch chatter for players.
police_chatter false
# Nearby players see temporary markers for thrown or fired items by default.
# setr sync_projectiles false
# Car radio sync for players (on by default).
vehicle_radio true
# Ambient story and world NPC encounters.
enable_npc_encounters true
# Ambient traffic and pedestrians (0.0 = empty, 1.0 = full).
traffic_density 1.0
ped_density 1.0
# OneSync ambient population: off, vehicles or full (vehicles and NPCs).
onesync_population_mode vehicles
# Player-vs-player damage.
enable_pvp true
# Hide singleplayer story HUD prompts.
purge_story_hud true
# EXTRASUNNY, CLEAR, CLOUDS, SMOG, FOGGY, OVERCAST, RAIN, THUNDER, CLEARING, SNOWLIGHT
weather CLEAR
# World clock (hour 0 to 23, minute 0 to 59) and whether it stands still.
time_hour 12
time_minute 0
freeze_clock false
# Server economy ledger and proximity/radio voice.
enable_economy true
enable_voice true

## Story and singleplayer features ---------------------------------------------
# The same for every player. true hides the feature, false brings the game's own back.
# Highlight mode (press both sticks and loot and doors glow) and its alarmed-door glow.
story.disable_highlight_mode false
story.disable_alarm_highlight false
# Focus mode. It never slows time in multiplayer.
story.disable_focus_mode false
# The game's own weapon wheel, car radio panel and phone. true hides one so a script can
# replace it; scripts read these with GetStorySwitch("disable_native_weapon_wheel").
story.disable_native_weapon_wheel false
story.disable_native_radio_panel false
story.disable_native_phone false
# Story-locked interiors and doors are open; true keeps them locked.
story.disable_open_interiors false
# Every other switch from the admin panel's world policy works too, for example:
# story.disable_cutscenes true

## Admin -----------------------------------------------------------------------
# Server-side movement and combat checks.
enable_anticheat true
# Anti-Cheat v2 (log, warn, snapback, kick or ban): impossible speed and teleports are put
# back; a player is kicked only after ignoring 3 snapbacks in a row.
ac_movement_speed snapback
ac_teleport snapback
# Admin rights for players joining from this machine (keep false in production).
allow_loopback_admin false
# Admin REST API, RCON and the built-in localhost web panel ("" turns the panel off).
admin_api_bind "127.0.0.1:30123"
rcon_bind "127.0.0.1:30121"
web_panel_bind "127.0.0.1:40120"
# Permanent admins from any IP: add_admin cta:<id>

## Permissions -----------------------------------------------------------------
# add_principal identifier.cta:<id> group.admin
# add_ace group.admin command allow
# add_ace group.mod command.kick allow

## Capabilities ----------------------------------------------------------------
# Resources that may call PerformHttpRequest (hosts still need webhook_allowed_hosts).
allow_http_resources ""
# Resources that may change ACE rules at runtime.
allow_ace_mutate_resources "americasm-permissions"
# C# (.dll) and Node.js server scripts are not sandboxed: list only resources you trust.
allow_csharp_resources ""
allow_node_resources ""

## Characters ------------------------------------------------------------------
# Players may pick any of the game's 2,000+ tested characters, not only the player bodies.
characters.game_characters true
# Groups that need character.group.<name>: player, story, police, gangs, men, women, workers, other.
characters.locked_groups ""

## Clothing stores and barbers -------------------------------------------------
# The only places a locked character can change clothes, hair or beard.
shop_zones.harbor_clothing_1 "clothing | Harbor Outfitters | -5284.2, 3466.2, 65.9 | 8"
shop_zones.harbor_barber_1 "barber | Back Alley Barber | -5364.0, 3456.1, 66.8 | 8"

## Resources -------------------------------------------------------------------
resources_dir "resources"
# Script cameras are on by default. Uncomment to disable them for all clients.
# setr script_cameras false
# Restart a resource by itself shortly after one of its files is saved (--dev turns it on).
hot_reload false
# `ensure <name>` starts a resource; `ensure [folder]` starts every resource in resources/[folder].
ensure americasm-lib
ensure americasm-permissions
ensure americasm-core-ui
ensure americasm-loadingscreen
ensure americasm-freeroam-template
ensure americasm-spawnmanager
ensure americasm-chat
ensure americasm-admin
ensure americasm-admin-menu
ensure americasm-shops
ensure americasm-vehicles
ensure americasm-economy
ensure americasm-character-creator
ensure americasm-voice-ui
ensure americasm-inventory
ensure americasm-jobs-starter
ensure americasm-garage
ensure americasm-death-respawn
ensure americasm-resmon
ensure americasm-queue
ensure americasm-emotes
ensure americasm-weaponwheel
ensure americasm-welcome
"#;

/// The first-launch `server.cfg`: [`DEFAULT_SERVER_CFG`] named [`FIRST_RUN_SERVER_NAME`], with
/// `americasm-map-markers` (commented out when `resources_dir` exists without it).
pub fn render_first_run_server_cfg(resources_dir: Option<&Path>) -> String {
    let markers_present_or_unknown = match resources_dir {
        Some(dir) if dir.is_dir() => dir.join(FIRST_RUN_MAP_MARKERS_RESOURCE).is_dir(),
        _ => true,
    };
    let marker_line = if markers_present_or_unknown {
        format!("ensure {FIRST_RUN_MAP_MARKERS_RESOURCE}\n")
    } else {
        format!(
            "# ensure {FIRST_RUN_MAP_MARKERS_RESOURCE}  # uncomment once it is in resources/\n"
        )
    };
    let mut text = DEFAULT_SERVER_CFG.replace(
        "sv_hostname \"AmericasM Dedicated Server\"",
        &format!("sv_hostname \"{FIRST_RUN_SERVER_NAME}\""),
    );
    text.push_str(&marker_line);
    debug_assert!(
        first_run_default_resources()
            .iter()
            .all(|r| text.contains(&format!("ensure {r}"))),
        "every first-run resource needs an ensure line"
    );
    text
}

/// Creates the first-launch `server.cfg` at `path` unless a file is already there.
/// Returns `Ok(true)` if it wrote one.
pub fn write_first_run_server_cfg(path: &Path, resources_dir: Option<&Path>) -> io::Result<bool> {
    // Owner-only on Unix, like every other file that can hold passwords or tokens.
    match crate::config::private_file_options()
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => {
            file.write_all(render_first_run_server_cfg(resources_dir).as_bytes())?;
            file.flush()?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err),
    }
}

/// True when `path` names a `.cfg` file.
pub fn is_cfg_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cfg"))
}

/// Resolves an `exec` path typed in the console or over RCON. It must be relative, stay inside
/// `base` (the server folder), name a `.cfg` file after symlinks are followed, and exist. The
/// folder also holds files such as `admin_token.txt`, which an RCON user must not read this way.
pub fn resolve_console_exec_path(base: &Path, target: &str) -> Result<PathBuf, String> {
    let target = target.trim();
    if target.is_empty() {
        return Err("usage: exec <file.cfg>".to_owned());
    }
    if target.starts_with('@') {
        return Err(format!(
            "exec {target}: reading from a resource is not supported; use a path inside the server folder"
        ));
    }
    let rel = Path::new(target);
    if !rel
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(format!(
            "exec {target}: only paths inside the server folder are allowed (no '..' or absolute paths)"
        ));
    }
    let only_cfg = || Err(format!("exec {target}: only .cfg files can be run"));
    if !is_cfg_path(rel) {
        return only_cfg();
    }
    let base = base
        .canonicalize()
        .map_err(|err| format!("exec {target}: server folder unreadable ({err})"))?;
    let path = base
        .join(rel)
        .canonicalize()
        .map_err(|err| format!("exec {target}: could not open the file ({err})"))?;
    if !path.starts_with(&base) {
        return Err(format!(
            "exec {target}: the file is outside the server folder"
        ));
    }
    if !is_cfg_path(&path) {
        return only_cfg();
    }
    if !path.is_file() {
        return Err(format!("exec {target}: not a file"));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::{DEFAULT_SERVER_TOML, render_first_run_server_toml};

    /// Every field of a config as text. The destructuring has no `..`: a new field fails to
    /// compile here until it is added, so the parity tests below can see it.
    fn fingerprint(cfg: &ServerConfig) -> BTreeMap<&'static str, String> {
        let ServerConfig {
            bind,
            profile,
            max_players,
            name,
            tick_rate_hz,
            client_timeout_ms,
            resources_dir,
            initial_bot_mode,
            admin_identities,
            allow_loopback_admin,
            db_path,
            database_url,
            bans_path,
            characters_path,
            economy_path,
            admin_audit_path,
            disable_sp_economy,
            drop_weapon_on_death,
            weapon_drop_expiry_secs,
            isolate_character_creator_bucket,
            builtin_character_creator,
            expected_game_build_hash,
            allowed_client_builds,
            webhook_allowed_hosts,
            websocket_allowed_hosts,
            private_backend_hosts,
            max_connecting_queue,
            connecting_timeout_ms,
            whitelist_only,
            whitelist_ids,
            max_egress_bytes_per_sec,
            client_relay_event_allowlist,
            server_key_path,
            enable_anticheat,
            enable_wan_discovery,
            rate_limit,
            rcon_password,
            rcon_bind,
            rcon_allow_remote,
            asset_http_bind,
            connect_page,
            webapi_info,
            webapi_players,
            webapi_dynamic,
            webapi_players_token,
            server_icon,
            asset_cdn_url,
            admin_api_token,
            webpanel_delegation_token,
            admin_api_bind,
            web_panel_bind,
            config_path,
            masterlist_url,
            public_endpoint,
            tags,
            icon_url,
            banner_url,
            description,
            website,
            discord,
            privacy,
            privacy_player,
            privacy_join_epoch,
            ensured_resources,
            convars,
            replicated_convars,
            server_info_convars,
            story_switches,
            visibility,
            preset,
            enable_police,
            enable_wanted_police,
            enable_npc_encounters,
            traffic_density,
            ped_density,
            onesync_population_mode,
            blip_mode,
            enable_pvp,
            purge_story_hud,
            weather,
            time_hour,
            time_minute,
            freeze_clock,
            enable_economy,
            enable_voice,
            enabled_resources,
            enabled_resources_explicit,
            disabled_resources,
            hot_reload,
            ace_principals,
            ace_rules,
            allow_http_resources,
            allow_ace_mutate_resources,
            allow_csharp_resources,
            allow_node_resources,
            node_path,
            has_capabilities_section,
            anticheat,
            require_signed_resources,
            script_player_ips,
            resource_signing_pubkeys,
            masterlist_v2_enabled,
            masterlist_region,
            masterlist_language,
            masterlist_tags,
            pcap_dir,
            backup_dir,
            loading_screen,
            shop_zones,
            game_characters,
            locked_character_groups,
            lua_sandbox,
        } = cfg;
        let mut out = BTreeMap::new();
        macro_rules! put {
            ($($field:ident),* $(,)?) => {
                $( out.insert(stringify!($field), format!("{:?}", $field)); )*
            };
        }
        put!(
            bind, profile, max_players, name, tick_rate_hz, client_timeout_ms, resources_dir,
            initial_bot_mode, admin_identities, allow_loopback_admin, db_path, database_url,
            bans_path, characters_path, economy_path, admin_audit_path, disable_sp_economy,
            drop_weapon_on_death, weapon_drop_expiry_secs, isolate_character_creator_bucket,
            builtin_character_creator, expected_game_build_hash, allowed_client_builds,
            webhook_allowed_hosts, websocket_allowed_hosts, private_backend_hosts,
            max_connecting_queue, connecting_timeout_ms, whitelist_only, whitelist_ids,
            max_egress_bytes_per_sec, client_relay_event_allowlist, server_key_path,
            enable_anticheat, enable_wan_discovery, rate_limit, rcon_password, rcon_bind,
            rcon_allow_remote, asset_http_bind, connect_page, webapi_info, webapi_players,
            webapi_dynamic, webapi_players_token, server_icon, asset_cdn_url, admin_api_token,
            webpanel_delegation_token, admin_api_bind, web_panel_bind, config_path,
            masterlist_url, public_endpoint, tags, icon_url, banner_url, description, website,
            discord, privacy, privacy_player, privacy_join_epoch, ensured_resources, convars,
            replicated_convars, server_info_convars,
            story_switches, visibility, preset, enable_police, enable_wanted_police,
            enable_npc_encounters, traffic_density, ped_density, onesync_population_mode,
            blip_mode, enable_pvp, purge_story_hud, weather, time_hour, time_minute,
            freeze_clock, enable_economy, enable_voice, enabled_resources,
            enabled_resources_explicit, disabled_resources, hot_reload, ace_principals,
            ace_rules, allow_http_resources, allow_ace_mutate_resources, allow_csharp_resources,
            allow_node_resources, node_path, has_capabilities_section, anticheat,
            require_signed_resources, script_player_ips, resource_signing_pubkeys,
            masterlist_v2_enabled, masterlist_region, masterlist_language, masterlist_tags,
            pcap_dir, backup_dir, loading_screen, shop_zones, game_characters,
            locked_character_groups, lua_sandbox,
        );
        out
    }

    /// Fields that differ from `base`, with their new values.
    fn changes(
        base: &BTreeMap<&'static str, String>,
        now: &BTreeMap<&'static str, String>,
    ) -> BTreeMap<&'static str, String> {
        now.iter()
            .filter(|(k, v)| base.get(*k) != Some(*v))
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    /// Sample `server.toml` values tried for each key until one changes the config.
    const SAMPLE_TOML_VALUES: &[&str] = &[
        "true",
        "false",
        "7",
        "30000",
        "0.5",
        "\"high\"",
        "\"standard\"",
        "\"#123456\"",
        "\"public\"",
        "\"rp-starter\"",
        "\"full\"",
        "\"global\"",
        "\"RAIN\"",
        "\"kick\"",
        "\"crowd\"",
        "\"https://example.com/a.png\"",
        "\"https://discord.gg/abcdef\"",
        "\"postgres://user:pw@127.0.0.1:5432/americasm\"",
        "\"127.0.0.1:1\"",
        "[\"group.a -> group.b\"]",
        "[\"group.a command.x allow\"]",
        "[\"police\", \"gangs\"]",
        "[\"a\", \"b\"]",
        "\"value-x\"",
    ];

    fn toml_line(section: &str, key: &str, value: &str) -> String {
        let header = if section.is_empty() { "server" } else { section };
        format!("[{header}]\n{key} = {value}\n")
    }

    /// The parity rule: for every key a `server.toml` accepts, the `server.cfg` line
    /// `<cfg name> <value>` changes exactly the same fields to exactly the same values.
    #[test]
    fn every_server_toml_key_is_settable_from_cfg_with_the_same_effect() {
        let toml_base = fingerprint(&ServerConfig::parse_toml(""));
        let cfg_base = fingerprint(&ServerConfig::parse_cfg(""));
        let mut keys: Vec<(&str, String)> = KNOWN_SERVER_TOML_KEYS
            .iter()
            .map(|k| ("", (*k).to_owned()))
            .collect();
        for (section, list) in [
            ("loading_screen", KNOWN_LOADING_SCREEN_KEYS),
            ("characters", KNOWN_CHARACTERS_KEYS),
            ("scripting", KNOWN_SCRIPTING_KEYS),
            ("story", americasm_proto::SpDisableSwitches::NAMES),
        ] {
            keys.extend(list.iter().map(|k| (section, (*k).to_owned())));
        }
        keys.push(("shop_zones", "test_shop".to_owned()));
        let mut failures = Vec::new();
        for (section, key) in &keys {
            let mut samples: Vec<String> =
                SAMPLE_TOML_VALUES.iter().map(|v| (*v).to_owned()).collect();
            if *key == "watchdog_hard_us" {
                samples.insert(0, "5000".to_owned());
            }
            if *section == "shop_zones" {
                samples.insert(0, "\"barber | Cut | 1, 2, 3 | 8\"".to_owned());
            }
            let found = samples.iter().find_map(|v| {
                let toml = changes(
                    &toml_base,
                    &fingerprint(&ServerConfig::parse_toml(&toml_line(section, key, v))),
                );
                (!toml.is_empty()).then(|| (v.clone(), toml))
            });
            let Some((value, toml_changes)) = found else {
                failures.push(format!("{section}.{key}: no sample value changes the config"));
                continue;
            };
            let cfg_name = cfg_name_for(section, key);
            assert_eq!(
                resolve_cfg_setting(&cfg_name).map(|s| s.key.to_ascii_lowercase()),
                Some(key.to_ascii_lowercase()),
                "{cfg_name} must resolve back to {key}"
            );
            for written in [cfg_name.clone(), key.clone(), format!("sv_{key}")] {
                if (!section.is_empty() || key.starts_with("sv_")) && written != cfg_name {
                    continue;
                }
                // In a cfg `sv_whitelist` is the on/off switch; `whitelist` is the list of ids.
                if key == "whitelist" && written == "sv_whitelist" {
                    continue;
                }
                let line = format!("{written} {}\n", cfg_value_from_toml(&value));
                let load = load_cfg_text("server.cfg", &line, None);
                let cfg_changes = changes(&cfg_base, &fingerprint(&load.config));
                if cfg_changes != toml_changes || !load.warnings.is_empty() {
                    failures.push(format!(
                        "{line:?}: cfg {cfg_changes:?} / toml {toml_changes:?} / warnings {:?}",
                        load.warnings
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "cfg/toml parity:\n{}", failures.join("\n"));
    }

    #[test]
    fn first_run_cfg_matches_the_first_run_toml() {
        for dir in [None, Some(Path::new("definitely-missing-resources-dir"))] {
            let toml = ServerConfig::parse_toml(&render_first_run_server_toml(dir));
            let load = load_cfg_text("server.cfg", &render_first_run_server_cfg(dir), None);
            assert!(load.warnings.is_empty(), "{:?}", load.warnings);
            assert!(load.error.is_none());
            let mut a = fingerprint(&toml);
            let mut b = fingerprint(&load.config);
            // `ensure` lines instead of the enabled_resources list: same resources, same order.
            for field in ["enabled_resources", "enabled_resources_explicit"] {
                a.remove(field);
                b.remove(field);
            }
            assert_eq!(changes(&a, &b), BTreeMap::new(), "cfg differs from toml");
            assert_eq!(changes(&b, &a), BTreeMap::new(), "toml differs from cfg");
            assert!(load.config.ensured_resources.len() >= 23);
        }
        // The plain default template matches the plain default TOML as well.
        let mut a = fingerprint(&ServerConfig::parse_toml(DEFAULT_SERVER_TOML));
        let mut b = fingerprint(&ServerConfig::parse_cfg(DEFAULT_SERVER_CFG));
        for field in ["enabled_resources", "enabled_resources_explicit"] {
            a.remove(field);
            b.remove(field);
        }
        assert_eq!(changes(&a, &b), BTreeMap::new());
    }

    #[test]
    fn example_cfg_file_is_the_default_template() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server.example.cfg");
        let text = fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
        assert_eq!(text, DEFAULT_SERVER_CFG, "regenerate server.example.cfg from DEFAULT_SERVER_CFG");
    }

    #[test]
    fn lines_run_in_order_and_later_lines_win() {
        let cfg = ServerConfig::parse_cfg(
            "sv_maxclients 10\n\
             sv_maxclients 20 # later wins\n\
             ensure a\n\
             ensure [gameplay]\n\
             stop a\n\
             start a\n\
             // a comment line\n\
             sv_hostname \"Night // City # 1\"  // trailing comment\n\
             website https://example.com/page\n\
             my_script_option \"hello world\"\n\
             set other_one 5\n\
             set empty_one \"\"\n\
             loading_screen.title \"Welcome in\"\n\
             story.disable_focus_mode true\n\
             refresh\n",
        );
        assert_eq!(cfg.max_players, 20);
        assert_eq!(cfg.ensured_resources, vec!["[gameplay]", "a"]);
        assert_eq!(cfg.name, "Night // City # 1");
        assert_eq!(cfg.website.as_deref(), Some("https://example.com/page"));
        assert_eq!(
            cfg.convars.get("my_script_option").map(String::as_str),
            Some("hello world")
        );
        assert_eq!(cfg.convars.get("other_one").map(String::as_str), Some("5"));
        assert_eq!(cfg.convars.get("empty_one").map(String::as_str), Some(""));
        assert_eq!(cfg.loading_screen.title, "Welcome in");
        assert_eq!(cfg.story_switches.get("disable_focus_mode"), Some(&true));
    }

    #[test]
    fn existing_cfg_spellings_keep_working() {
        let cfg = ServerConfig::parse_cfg(
            "sv_hostname ^1Red ^7Server\n\
             sv_profile standard\n\
             endpoint_add_udp 127.0.0.1:0\n\
             sv_tags pvp drift\n\
             sv_allowed_client_builds high-v1 standard-v1\n\
             sv_whitelist_only true\n\
             sv_db_file data/world.db\n\
             sv_max_connecting_queue 9\n\
             rcon_password hunter2\n\
             add_admin cta:abc\n\
             add_whitelist CTA:DEF\n",
        );
        assert_eq!(cfg.name, "Red Server");
        assert_eq!(cfg.max_players, 32, "sv_profile without sv_maxclients uses the tier default");
        assert_eq!(cfg.bind, "127.0.0.1:0");
        assert_eq!(cfg.tags, vec!["pvp", "drift"]);
        assert_eq!(cfg.allowed_client_builds, vec!["high-v1", "standard-v1"]);
        assert!(cfg.whitelist_only);
        assert_eq!(cfg.db_path.as_deref(), Some(Path::new("data/world.db")));
        assert_eq!(cfg.max_connecting_queue, 9);
        assert_eq!(cfg.rcon_password.as_deref(), Some("hunter2"));
        assert_eq!(cfg.admin_identities, vec!["cta:abc"]);
        assert_eq!(cfg.whitelist_ids, vec!["cta:def"]);
    }

    #[test]
    fn bad_lines_warn_with_file_line_and_fix_without_printing_secrets() {
        let load = load_cfg_text(
            "server.cfg",
            "sv_maxclients lots\n\
             rcon_password\n\
             frobnicate\n\
             sv_maxclient 48\n\
             setr mysql_connection_string \"mysql://root:topsecret@db/x\"\n\
             setr admin_api_token topsecret\n\
             sets license_key topsecret\n\
             set sv_hostname \"Shadow\"\n\
             add_ace group.admin command maybe\n\
             ensure\n\
             sv_hostname \"unclosed\n\
             story.disable_focus_mode perhaps\n\
             weather SUNNYISH\n",
            None,
        );
        let lines: Vec<usize> = load.warnings.iter().map(|w| w.line).collect();
        assert_eq!(lines, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13], "{:#?}", load.warnings);
        for w in &load.warnings {
            let text = w.to_string();
            assert!(text.starts_with("server.cfg line "), "{text}");
            assert!(!w.fix.is_empty(), "{text}");
            assert!(!text.contains("topsecret"), "a warning printed a secret: {text}");
        }
        assert!(load.warnings[0].message.contains("sv_maxclients"));
        assert!(load.warnings[3].fix.contains("sv_maxclients"), "{}", load.warnings[3]);
        assert!(load.warnings[4].message.contains("every player"));
        assert!(load.warnings[6].message.contains("server list"));
        assert!(load.error.is_none());
        // A bad value leaves the default in place; the valid lines still apply.
        assert_eq!(load.config.max_players, ServerConfig::default().max_players);
        assert_eq!(load.config.convars.get("sv_maxclient").map(String::as_str), Some("48"));
    }

    #[test]
    fn invalid_database_url_is_a_startup_error_without_the_password() {
        let load = load_cfg_text(
            "server.cfg",
            "sv_hostname ok\nsv_database_url \"postgres://user:supersecret@\"\n",
            None,
        );
        let err = load.error.expect("an invalid database url must stop startup");
        assert_eq!(err.line, 2);
        let text = err.to_string();
        assert!(text.contains("sv_database_url"), "{text}");
        assert!(!text.contains("supersecret"), "{text}");
        // The raw value stays in the config for the startup check, which drops it in sanitize().
        let mut cfg = load.config;
        assert_eq!(cfg.database_url.as_deref(), Some("postgres://user:supersecret@"));
        cfg.sanitize();
        assert!(cfg.database_url.is_none());
        let ok = load_cfg_text(
            "server.cfg",
            "sv_database_url postgres://u:p@127.0.0.1:5432/americasm\n",
            None,
        );
        assert!(ok.error.is_none());
        assert!(ok.config.database_url.is_some());
    }

    #[test]
    fn connect_page_is_read_from_server_cfg() {
        assert!(ServerConfig::parse_cfg("").connect_page);
        assert!(ServerConfig::parse_cfg(DEFAULT_SERVER_CFG).connect_page);
        for line in ["sv_connect_page false", "connect_page false", "sv_connect_page \"off\""] {
            let load = load_cfg_text("server.cfg", &format!("{line}\n"), None);
            assert!(load.warnings.is_empty(), "{line}: {:?}", load.warnings);
            assert!(!load.config.connect_page, "{line}");
        }
        // A later line wins.
        let cfg = ServerConfig::parse_cfg("sv_connect_page false\nsv_connect_page true\n");
        assert!(cfg.connect_page);
        // `set` only stores a convar, as with every other server setting.
        let load = load_cfg_text("server.cfg", "set sv_connect_page false\n", None);
        assert!(load.config.connect_page);
        assert_eq!(load.warnings.len(), 1, "{:?}", load.warnings);
    }

    #[test]
    fn set_changes_the_whitelist_and_never_stores_the_players_token() {
        for line in [
            "sv_whitelist true",
            "SV_WHITELIST 1",
            "set sv_whitelist true",
            "set sv_whitelist \"on\"",
            "setr sv_whitelist yes",
            "sv_whitelist_only true",
            "whitelist_enabled true",
        ] {
            let load = load_cfg_text("server.cfg", &format!("{line}\n"), None);
            assert!(load.config.whitelist_only, "{line}");
            assert!(load.warnings.is_empty(), "{line}: {:?}", load.warnings);
            assert!(load.config.convars.is_empty(), "{line}");
            assert!(load.config.replicated_convars.is_empty(), "{line}");
        }
        for line in [
            "webapi_players_token TOKEN_0123456789",
            "sv_webapi_players_token TOKEN_0123456789",
            "set webapi_players_token TOKEN_0123456789",
            "setr sv_webapi_players_token TOKEN_0123456789",
            "sets webapi_players_token \"TOKEN_0123456789\"",
        ] {
            let cfg = load_cfg_text("server.cfg", &format!("{line}\n"), None).config;
            assert_eq!(
                cfg.webapi_players_token.as_deref(),
                Some("TOKEN_0123456789"),
                "{line}"
            );
            assert!(cfg.convars.is_empty(), "{line}");
            assert!(cfg.replicated_convars.is_empty(), "{line}");
            assert!(cfg.server_info_convars.is_empty(), "{line}");
        }
        // Saving the switch changes every line that sets it, whichever way it is written.
        let keys = &["whitelist_enabled", "whitelist_only", "whitelisted"][..];
        let text = "set sv_whitelist false # doors\nsv_whitelist false\nset other false\n";
        let next = patch_server_cfg_keys(text, &[("visibility", keys, "true".to_owned())]);
        assert_eq!(
            next,
            "set sv_whitelist true # doors\nsv_whitelist true\nset other false\n"
        );
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "americasm_server_cfg_{tag}_{}_{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn exec_follows_includes_with_a_loop_guard_and_per_file_line_numbers() {
        let dir = temp_dir("exec");
        fs::create_dir_all(dir.join("cfg")).unwrap();
        fs::write(dir.join("server.cfg"), "exec cfg/a.cfg\nsv_maxclients 40\n").unwrap();
        fs::write(dir.join("cfg/a.cfg"), "ensure one\nexec cfg/b.cfg\n").unwrap();
        fs::write(dir.join("cfg/b.cfg"), "sv_maxclients nope\nexec cfg/a.cfg\nexec server.cfg\n")
            .unwrap();
        let load = load_cfg_file(&dir.join("server.cfg")).unwrap();
        assert_eq!(load.config.ensured_resources, vec!["one"]);
        assert_eq!(load.config.max_players, 40);
        let found: Vec<(String, usize)> = load
            .warnings
            .iter()
            .map(|w| {
                (
                    Path::new(&w.file).file_name().unwrap().to_string_lossy().into_owned(),
                    w.line,
                )
            })
            .collect();
        assert_eq!(
            found,
            vec![("b.cfg".to_owned(), 1), ("b.cfg".to_owned(), 2), ("b.cfg".to_owned(), 3)]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_launch_writes_the_cfg_once() {
        let dir = temp_dir("first");
        let path = dir.join("server.cfg");
        assert!(write_first_run_server_cfg(&path, None).unwrap());
        fs::write(&path, "sv_hostname mine\n").unwrap();
        assert!(!write_first_run_server_cfg(&path, None).unwrap(), "never overwrites");
        assert_eq!(fs::read_to_string(&path).unwrap(), "sv_hostname mine\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wizard_round_trip_keeps_comments_order_and_unknown_lines() {
        let existing = "\u{feff}# my server\r\n\
             sv_hostname \"Old\"   # the name\r\n\
             set mysql_connection_string \"x\"\r\n\
             sv_maxclients 10\r\n\
             onesync on\r\n\
             // web panel next\r\n\
             sv_web_panel_bind \"127.0.0.1:40120\"\r\n\
             ensure my-resource\r\n";
        let setup = SetupWizardConfig {
            name: "New Name".to_owned(),
            max_players: 48,
            ..SetupWizardConfig::default()
        };
        let next = patch_server_cfg_keys(existing, &setup_wizard_updates(&setup));
        assert!(next.starts_with('\u{feff}'));
        assert!(!next.replace("\r\n", "").contains('\n'), "keeps CRLF");
        let lines: Vec<&str> = next.trim_start_matches('\u{feff}').lines().collect();
        assert_eq!(lines[0], "# my server");
        assert_eq!(lines[1], "sv_hostname \"New Name\"   # the name");
        assert_eq!(lines[2], "set mysql_connection_string \"x\"");
        assert_eq!(lines[3], "sv_maxclients 48");
        assert_eq!(lines[4], "onesync on");
        assert_eq!(lines[5], "// web panel next");
        assert_eq!(lines[6], "sv_web_panel_bind \"127.0.0.1:40120\"");
        assert_eq!(lines[7], "ensure my-resource");
        let cfg = ServerConfig::parse_cfg(&next);
        assert_eq!(cfg.name, "New Name");
        assert_eq!(cfg.max_players, 48);
        assert_eq!(cfg.preset, setup.preset);
        assert_eq!(cfg.ensured_resources, vec!["my-resource"]);
        assert_eq!(cfg.convars.get("onesync").map(String::as_str), Some("on"));
        // A second save changes nothing more.
        assert_eq!(patch_server_cfg_keys(&next, &setup_wizard_updates(&setup)), next);
        // A loading screen list with a comma inside an item survives.
        let tips = vec!["No RDM, no VDM".to_owned(), "Have fun".to_owned()];
        let next = patch_server_cfg_keys(
            "",
            &[("loading_screen", &["tips"][..], format!("[\"{}\", \"{}\"]", tips[0], tips[1]))],
        );
        assert_eq!(ServerConfig::parse_cfg(&next).loading_screen.tips, tips);
    }

    #[test]
    fn wizard_render_matches_the_wizard_toml() {
        for preset in [
            crate::config::WorldPreset::Freeroam,
            crate::config::WorldPreset::RpStarter,
            crate::config::WorldPreset::BlankSandbox,
        ] {
            let setup = SetupWizardConfig {
                preset,
                ..SetupWizardConfig::default()
            };
            let toml = fingerprint(&ServerConfig::parse_toml(&render_server_toml(&setup)));
            let load = load_cfg_text("server.cfg", &render_server_cfg(&setup), None);
            assert!(load.warnings.is_empty(), "{:?}", load.warnings);
            let mut a = toml;
            let mut b = fingerprint(&load.config);
            let explicit_empty = a["enabled_resources"] == "[]";
            if !explicit_empty {
                for field in ["enabled_resources", "enabled_resources_explicit"] {
                    a.remove(field);
                    b.remove(field);
                }
            }
            assert_eq!(changes(&a, &b), BTreeMap::new(), "{preset}");
        }
    }

    #[test]
    fn console_exec_stays_inside_the_server_folder() {
        let dir = temp_dir("console_exec");
        fs::create_dir_all(dir.join("cfg")).unwrap();
        fs::write(dir.join("cfg/ok.cfg"), "ensure a\n").unwrap();
        fs::write(dir.join("admin_token.txt"), "TOPSECRET\n").unwrap();
        fs::write(dir.join("server.toml"), "name = \"x\"\n").unwrap();
        let outside = temp_dir("console_exec_outside");
        fs::write(outside.join("x.cfg"), "ensure a\n").unwrap();
        assert!(resolve_console_exec_path(&dir, "cfg/ok.cfg").is_ok());
        assert!(resolve_console_exec_path(&dir, "./cfg/ok.cfg").is_ok());
        for bad in [
            "../x.cfg".to_owned(),
            "cfg/../../x.cfg".to_owned(),
            outside.join("x.cfg").display().to_string(),
            "@res/x.cfg".to_owned(),
            "cfg/missing.cfg".to_owned(),
            "cfg".to_owned(),
            "admin_token.txt".to_owned(),
            "./admin_token.txt".to_owned(),
            "server.toml".to_owned(),
            String::new(),
        ] {
            assert!(resolve_console_exec_path(&dir, &bad).is_err(), "{bad} must be refused");
        }
        // A .cfg name that points at another kind of file is refused as well.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("admin_token.txt"), dir.join("link.cfg")).unwrap();
            assert!(resolve_console_exec_path(&dir, "link.cfg").is_err());
        }
        // `exec` in server.cfg follows the same rule.
        fs::write(dir.join("server.cfg"), "exec admin_token.txt\n").unwrap();
        let load = load_cfg_file(&dir.join("server.cfg")).unwrap();
        assert!(load.config.convars.is_empty());
        assert_eq!(load.warnings.len(), 1, "{:?}", load.warnings);
        assert!(!load.warnings[0].to_string().contains("TOPSECRET"));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }
}
