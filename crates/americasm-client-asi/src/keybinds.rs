//! Persistent `RegisterKeyMapping` client keybind registry (`<data-mp>\keybinds.json`).
//!
//! Allows players and client Lua resources to bind and remap actions cleanly (e.g. console,
//! voice PTT, scoreboard, chat, radio) without colliding with reserved host/emergency keys
//! (`Alt+F4`, `Alt+Enter`, `Esc`, `Shift+Esc`) and without ever touching singleplayer `data\`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Default persisted filename inside `<data-mp>\`.
pub const KEYBINDS_FILENAME: &str = "keybinds.json";

/// Maximum registered keybind entries (DoS cap).
pub const MAX_KEYBIND_ENTRIES: usize = 256;

/// Built-in client action IDs.
pub const ACTION_CONSOLE: &str = "console";
pub const ACTION_VOICE_PTT: &str = "voice_ptt";
pub const ACTION_SCOREBOARD: &str = "scoreboard";
pub const ACTION_CHAT: &str = "chat";
pub const ACTION_PHOTO_MODE: &str = "photo_mode";
pub const ACTION_DROP_WEAPON: &str = "drop";
/// Turn indicator keys of the car the player drives (see [`crate::vehicle_lights`]).
pub const ACTION_INDICATOR_LEFT: &str = "indicator_left";
pub const ACTION_INDICATOR_RIGHT: &str = "indicator_right";
pub const ACTION_HAZARD_LIGHTS: &str = "hazard_lights";

/// Single registered key mapping entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyMapping {
    pub action: String,
    pub resource: String,
    pub description: String,
    pub default_key: String,
    pub bound_key: String,
    pub vk_code: u32,
}

/// Active collision where two or more actions (built-in or resource) share one virtual key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyConflict {
    pub vk_code: u32,
    pub key_name: String,
    pub actions: Vec<KeyMapping>,
}

/// Persistent client keybind registry saved in `<data-mp>\keybinds.json`.
#[derive(Clone, Debug)]
pub struct KeybindRegistry {
    entries: BTreeMap<String, KeyMapping>,
    storage_path: Option<PathBuf>,
}

impl Default for KeybindRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl KeybindRegistry {
    /// Creates a registry populated with the standard AmericasM default keybinds.
    pub fn new() -> Self {
        let mut reg = Self {
            entries: BTreeMap::new(),
            storage_path: None,
        };
        let defaults = [
            (ACTION_CONSOLE, "Toggle F8 Developer Console", "F8"),
            (ACTION_VOICE_PTT, "Proximity Voice Push-to-Talk", "N"),
            (ACTION_SCOREBOARD, "Hold Player Scoreboard", "Z"),
            (ACTION_CHAT, "Open In-Game Chat", "T"),
            (ACTION_PHOTO_MODE, "Toggle Photo Mode", "F6"),
            (
                ACTION_DROP_WEAPON,
                "Drop Held Weapon",
                crate::weapon_drops::DEFAULT_DROP_WEAPON_KEY,
            ),
            (ACTION_INDICATOR_LEFT, "Left Turn Indicator", "NUM4"),
            (ACTION_INDICATOR_RIGHT, "Right Turn Indicator", "NUM6"),
            (ACTION_HAZARD_LIGHTS, "Hazard Lights", "NUM5"),
            (
                crate::command_palette::ACTION_COMMAND_PALETTE,
                "Open Command Palette",
                crate::command_palette::DEFAULT_PALETTE_KEY,
            ),
            (
                crate::notification_center::ACTION_NOTIFICATION_INBOX,
                "Toggle Notification Inbox",
                crate::notification_center::DEFAULT_NOTIFICATION_INBOX_KEY,
            ),
            (
                crate::hud_layout::ACTION_HUD_EDITOR,
                "Toggle HUD Layout Editor",
                crate::hud_layout::DEFAULT_HUD_EDITOR_KEY,
            ),
            (
                crate::streamer_mode::ACTION_STREAMER_MODE,
                "Toggle Streamer Mode",
                crate::streamer_mode::DEFAULT_STREAMER_MODE_KEY,
            ),
        ];
        for (action, desc, key) in defaults {
            let _ = reg.register_key_mapping("core", action, desc, key);
        }
        reg
    }

    /// Loads persisted remaps from `<data-mp>\keybinds.json` (creating defaults if absent).
    pub fn load_or_default(data_mp_dir: &Path) -> Self {
        let mut reg = Self::new();
        let path = data_mp_dir.join(KEYBINDS_FILENAME);
        reg.storage_path = Some(path.clone());
        if let Ok(raw) = fs::read_to_string(&path) {
            reg.apply_persisted_json(&raw);
        }
        reg
    }

    /// Configures `<data-mp>\keybinds.json` path and merges any existing saved remaps.
    pub fn configure_storage_dir(&mut self, data_mp_dir: &Path) {
        let path = data_mp_dir.join(KEYBINDS_FILENAME);
        self.storage_path = Some(path.clone());
        if let Ok(raw) = fs::read_to_string(&path) {
            self.apply_persisted_json(&raw);
        }
    }

    /// Returns the configured storage file path, if any.
    pub fn storage_path(&self) -> Option<&Path> {
        self.storage_path.as_deref()
    }

    /// Registers a `RegisterKeyMapping` entry for a resource or built-in action.
    ///
    /// If the player already has a saved custom bind for `action`, the custom bind is preserved
    /// while updating the resource/description/default metadata.
    pub fn register_key_mapping(
        &mut self,
        resource: &str,
        action: &str,
        description: &str,
        default_key: &str,
    ) -> Result<(), String> {
        let norm_action = normalize_action_name(action)?;
        let (canonical_key, vk) = parse_bindable_key(default_key)?;
        if let Some(existing) = self.entries.get_mut(&norm_action) {
            // A player who never rebound the action follows the resource's new default key.
            if existing.bound_key == existing.default_key && existing.default_key != canonical_key {
                existing.bound_key = canonical_key.clone();
                existing.vk_code = vk;
            }
            existing.resource = sanitize_label(resource, 48);
            existing.description = sanitize_label(description, 96);
            existing.default_key = canonical_key;
            return Ok(());
        }
        if self.entries.len() >= MAX_KEYBIND_ENTRIES {
            return Err(format!(
                "keybind registry full (max {MAX_KEYBIND_ENTRIES} actions)"
            ));
        }
        self.entries.insert(
            norm_action.clone(),
            KeyMapping {
                action: norm_action,
                resource: sanitize_label(resource, 48),
                description: sanitize_label(description, 96),
                default_key: canonical_key.clone(),
                bound_key: canonical_key,
                vk_code: vk,
            },
        );
        Ok(())
    }

    /// Remaps `action` to `key_name`, rejecting reserved host/emergency keys and collisions
    /// with other bound actions. Persists immediately to `<data-mp>\keybinds.json` when configured.
    pub fn rebind(&mut self, action: &str, key_name: &str) -> Result<KeyMapping, String> {
        let norm_action = normalize_action_name(action)?;
        let (canonical_key, vk) = parse_bindable_key(key_name)?;

        if let Some((other_action, _)) = self
            .entries
            .iter()
            .find(|(a, m)| a.as_str() != norm_action && m.vk_code == vk)
        {
            return Err(format!(
                "key '{canonical_key}' is already bound to '{other_action}'"
            ));
        }

        let entry = self
            .entries
            .entry(norm_action.clone())
            .or_insert_with(|| KeyMapping {
                action: norm_action.clone(),
                resource: "user".to_owned(),
                description: format!("Custom bind ({norm_action})"),
                default_key: canonical_key.clone(),
                bound_key: canonical_key.clone(),
                vk_code: vk,
            });
        entry.bound_key = canonical_key;
        entry.vk_code = vk;
        let updated = entry.clone();

        if let Err(err) = self.save() {
            return Err(format!("bind updated in memory but failed to save: {err}"));
        }
        Ok(updated)
    }

    /// Returns the Win32 virtual-key code currently bound to `action`, if registered.
    pub fn vk_for_action(&self, action: &str) -> Option<u32> {
        self.entries
            .get(&action.trim().to_ascii_lowercase())
            .map(|m| m.vk_code)
    }

    /// Another action bound to the same key as `action` (a resource `RegisterKeyMapping` on a
    /// built-in key), if any. Built-in actions that can yield use this to step aside.
    pub fn other_action_on_same_key(&self, action: &str) -> Option<&KeyMapping> {
        let own = self.get(action)?;
        self.entries
            .values()
            .find(|m| m.action != own.action && m.vk_code == own.vk_code)
    }

    /// All other actions currently sharing the same virtual key as `action`.
    pub fn conflicts_for_action(&self, action: &str) -> Vec<&KeyMapping> {
        let Some(own) = self.get(action) else {
            return Vec::new();
        };
        self.entries
            .values()
            .filter(|m| m.action != own.action && m.vk_code == own.vk_code)
            .collect()
    }

    /// Detects all active key conflicts across built-in and resource bindings.
    pub fn conflicts(&self) -> Vec<KeyConflict> {
        let mut by_vk: BTreeMap<u32, Vec<KeyMapping>> = BTreeMap::new();
        for m in self.entries.values() {
            by_vk.entry(m.vk_code).or_default().push(m.clone());
        }
        by_vk
            .into_iter()
            .filter(|(_, actions)| actions.len() > 1)
            .map(|(vk_code, actions)| KeyConflict {
                vk_code,
                key_name: key_name_for_vk(vk_code)
                    .unwrap_or_else(|| actions[0].bound_key.clone()),
                actions,
            })
            .collect()
    }

    /// All mappings currently bound to `vk` (built-in and resource owners).
    pub fn owners_of_vk(&self, vk: u32) -> Vec<&KeyMapping> {
        self.entries.values().filter(|m| m.vk_code == vk).collect()
    }

    /// Restores a single `action` back to its `default_key`, rejecting if another action currently
    /// holds that key. Persists immediately when storage is configured.
    pub fn restore_default(&mut self, action: &str) -> Result<KeyMapping, String> {
        let norm_action = normalize_action_name(action)?;
        let default_key = self
            .entries
            .get(&norm_action)
            .ok_or_else(|| format!("unknown action '{norm_action}'"))?
            .default_key
            .clone();
        self.rebind(&norm_action, &default_key)
    }

    /// Restores all registered key mappings back to their `default_key` (resolving swaps cleanly)
    /// and persists to `<data-mp>\keybinds.json` when configured. Returns the number changed.
    pub fn restore_defaults(&mut self) -> Result<usize, String> {
        let mut changed = 0usize;
        for entry in self.entries.values_mut() {
            let Ok((canonical_key, vk)) = parse_bindable_key(&entry.default_key) else {
                continue;
            };
            if entry.bound_key != canonical_key || entry.vk_code != vk {
                entry.bound_key = canonical_key;
                entry.vk_code = vk;
                changed += 1;
            }
        }
        if changed > 0
            && let Err(err) = self.save()
        {
            return Err(format!("defaults restored in memory but failed to save: {err}"));
        }
        Ok(changed)
    }

    /// Whether any action (a resource `RegisterKeyMapping` or a built-in) is bound to `vk`, so a
    /// fixed debug key can step aside for it.
    pub fn any_action_on_vk(&self, vk: u32) -> bool {
        self.entries.values().any(|m| m.vk_code == vk)
    }

    /// Returns the key mapping for `action`, if registered.
    pub fn get(&self, action: &str) -> Option<&KeyMapping> {
        self.entries.get(&action.trim().to_ascii_lowercase())
    }

    /// Returns all registered key mappings sorted alphabetically by action name.
    pub fn list(&self) -> Vec<KeyMapping> {
        self.entries.values().cloned().collect()
    }

    /// Serializes the registry into deterministic, zero-dependency JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\n  \"version\": 1,\n  \"binds\": {\n");
        let len = self.entries.len();
        for (idx, (action, m)) in self.entries.iter().enumerate() {
            let comma = if idx + 1 < len { "," } else { "" };
            out.push_str(&format!(
                "    \"{}\": {{\"key\": \"{}\", \"default\": \"{}\", \"resource\": \"{}\", \"description\": \"{}\"}}{comma}\n",
                escape_json_str(action),
                escape_json_str(&m.bound_key),
                escape_json_str(&m.default_key),
                escape_json_str(&m.resource),
                escape_json_str(&m.description),
            ));
        }
        out.push_str("  }\n}\n");
        out
    }

    /// Atomically writes `<data-mp>\keybinds.json` when a storage path is configured.
    pub fn save(&self) -> io::Result<()> {
        let Some(raw_path) = self.storage_path.as_deref() else {
            return Ok(());
        };
        let path = crate::sp_isolation::guard_mp_write_path_io(raw_path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let tmp = crate::sp_isolation::guard_mp_write_path_io(&tmp)?;
        fs::write(&tmp, self.to_json())?;
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        fs::rename(&tmp, &path)
    }

    /// Merges saved keybinds from JSON text, ignoring malformed or reserved entries cleanly while
    /// preserving atomic key swaps (e.g. `chat <-> scoreboard`).
    fn apply_persisted_json(&mut self, raw: &str) {
        let Some(binds_idx) = raw.find("\"binds\"") else {
            return;
        };
        let rest = &raw[binds_idx..];
        let Some(open_brace) = rest.find('{') else {
            return;
        };
        let body = &rest[open_brace + 1..];

        let mut parsed: BTreeMap<String, KeyMapping> = BTreeMap::new();
        for line in body.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('"') {
                continue;
            }
            let Some((action_raw, rhs)) = trimmed.split_once(':') else {
                continue;
            };
            let action = unescape_json_str(action_raw.trim().trim_matches('"'));
            let Some(key_str) = extract_json_field(rhs, "key") else {
                continue;
            };
            let Ok(norm_action) = normalize_action_name(&action) else {
                continue;
            };
            let Ok((canonical_key, vk)) = parse_bindable_key(&key_str) else {
                continue;
            };
            let resource = extract_json_field(rhs, "resource").unwrap_or_else(|| "user".to_owned());
            let description =
                extract_json_field(rhs, "description").unwrap_or_else(|| norm_action.clone());
            let default_key =
                extract_json_field(rhs, "default").unwrap_or_else(|| canonical_key.clone());

            // Skip intra-file duplicates claiming the same VK as an earlier persisted action.
            if parsed
                .iter()
                .any(|(a, m)| a.as_str() != norm_action && m.vk_code == vk)
            {
                continue;
            }
            parsed.insert(
                norm_action.clone(),
                KeyMapping {
                    action: norm_action,
                    resource: sanitize_label(&resource, 48),
                    description: sanitize_label(&description, 96),
                    default_key,
                    bound_key: canonical_key,
                    vk_code: vk,
                },
            );
        }

        // Unpersisted defaults keep their VKs; filter out persisted entries that collide with them
        // (and cascade if dropping a persisted entry restores a default VK that another entry wants).
        let mut accepted = parsed;
        loop {
            let mut fixed_vks: Vec<u32> = self
                .entries
                .iter()
                .filter(|(a, _)| !accepted.contains_key(*a))
                .map(|(_, m)| m.vk_code)
                .collect();
            fixed_vks.sort_unstable();
            fixed_vks.dedup();
            let before = accepted.len();
            accepted.retain(|_, m| !fixed_vks.contains(&m.vk_code));
            if accepted.len() == before {
                break;
            }
        }

        for (norm_action, incoming) in accepted {
            if let Some(existing) = self.entries.get_mut(&norm_action) {
                existing.bound_key = incoming.bound_key;
                existing.vk_code = incoming.vk_code;
            } else if self.entries.len() < MAX_KEYBIND_ENTRIES {
                self.entries.insert(norm_action, incoming);
            }
        }
    }
}

/// Validates and normalizes an action identifier (`[a-z0-9_:-]`, 1..=48 chars).
pub fn normalize_action_name(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 48 {
        return Err("action name must be 1..=48 characters".to_owned());
    }
    if !norm
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b':'))
    {
        return Err("action name may only contain a-z, 0-9, '_', '-', ':'".to_owned());
    }
    Ok(norm)
}

/// Parses a human-readable key name into `(CANONICAL_NAME, WIN32_VK)`, rejecting reserved
/// host/emergency keys (`ESC`, `ALT+F4`, `ALT+ENTER`, `SHIFT+ESC`, `ENTER`, `BACKSPACE`).
pub fn parse_bindable_key(raw: &str) -> Result<(String, u32), String> {
    let key = raw.trim().to_ascii_uppercase();
    if key.is_empty() {
        return Err("key name cannot be empty".to_owned());
    }
    // Reject reserved host / emergency keys that must never be hijacked by bindings.
    if matches!(
        key.as_str(),
        "ESC"
            | "ESCAPE"
            | "ALT+F4"
            | "ALT+ENTER"
            | "SHIFT+ESC"
            | "RETURN"
            | "ENTER"
            | "BACKSPACE"
            | "LWIN"
            | "RWIN"
    ) {
        return Err(format!("key '{key}' is reserved by the host runtime"));
    }

    if key.len() == 1 {
        let b = key.as_bytes()[0];
        if b.is_ascii_uppercase() || b.is_ascii_digit() {
            return Ok((key, u32::from(b)));
        }
    }

    let mapped = match key.as_str() {
        "F1" => ("F1", 0x70),
        "F2" => ("F2", 0x71),
        "F3" => ("F3", 0x72),
        "F4" => ("F4", 0x73),
        "F5" => ("F5", 0x74),
        "F6" => ("F6", 0x75),
        "F7" => ("F7", 0x76),
        "F8" => ("F8", 0x77),
        "F9" => ("F9", 0x78),
        "F10" => ("F10", 0x79),
        "F11" => ("F11", 0x7A),
        "F12" => ("F12", 0x7B),
        "TAB" => ("TAB", 0x09),
        "SPACE" => ("SPACE", 0x20),
        "CAPSLOCK" | "CAPS" => ("CAPSLOCK", 0x14),
        "TILDE" | "GRAVE" | "`" => ("TILDE", 0xC0),
        "INSERT" | "INS" => ("INSERT", 0x2D),
        "DELETE" | "DEL" => ("DELETE", 0x2E),
        "HOME" => ("HOME", 0x24),
        "END" => ("END", 0x23),
        "PGUP" | "PAGEUP" => ("PGUP", 0x21),
        "PGDN" | "PAGEDOWN" => ("PGDN", 0x22),
        "LALT" => ("LALT", 0xA4),
        "RALT" => ("RALT", 0xA5),
        "LCTRL" => ("LCTRL", 0xA2),
        "RCTRL" => ("RCTRL", 0xA3),
        "LSHIFT" => ("LSHIFT", 0xA0),
        "RSHIFT" => ("RSHIFT", 0xA1),
        "NUM0" => ("NUM0", 0x60),
        "NUM1" => ("NUM1", 0x61),
        "NUM2" => ("NUM2", 0x62),
        "NUM3" => ("NUM3", 0x63),
        "NUM4" => ("NUM4", 0x64),
        "NUM5" => ("NUM5", 0x65),
        "NUM6" => ("NUM6", 0x66),
        "NUM7" => ("NUM7", 0x67),
        "NUM8" => ("NUM8", 0x68),
        "NUM9" => ("NUM9", 0x69),
        "MOUSE4" | "XBUTTON1" => ("MOUSE4", 0x05),
        "MOUSE5" | "XBUTTON2" => ("MOUSE5", 0x06),
        _ => return Err(format!("unsupported key name '{key}'")),
    };
    Ok((mapped.0.to_owned(), mapped.1))
}

/// Returns `true` if `vk` produces printable/text-entry characters (letters, digits, space,
/// tilde/grave, or numpad digits) and must not hijack text input in chat, console, Creator, or NUI.
pub const fn is_text_entry_vk(vk: u32) -> bool {
    matches!(
        vk,
        0x20 | 0x30..=0x39 | 0x41..=0x5A | 0x60..=0x69 | 0xC0
    )
}

/// The canonical names of the named (non letter, non digit) bindable keys.
const NAMED_KEYS: [&str; 40] = [
    "F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11", "F12", "TAB", "SPACE",
    "CAPSLOCK", "TILDE", "INSERT", "DELETE", "HOME", "END", "PGUP", "PGDN", "LALT", "RALT",
    "LCTRL", "RCTRL", "LSHIFT", "RSHIFT", "NUM0", "NUM1", "NUM2", "NUM3", "NUM4", "NUM5", "NUM6",
    "NUM7", "NUM8", "NUM9", "MOUSE4", "MOUSE5",
];

/// The canonical name [`parse_bindable_key`] gives the Win32 virtual key `vk`, if a binding can
/// name it.
pub fn key_name_for_vk(vk: u32) -> Option<String> {
    if let Ok(b) = u8::try_from(vk)
        && (b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Some(char::from(b).to_string());
    }
    NAMED_KEYS.iter().find_map(|n| match parse_bindable_key(n) {
        Ok((name, v)) if v == vk => Some(name),
        _ => None,
    })
}

fn sanitize_label(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn unescape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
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
            out.push(c);
        }
    }
    out
}

fn extract_json_field(obj_text: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let start = obj_text.find(&needle)?;
    let after_key = &obj_text[start + needle.len()..];
    let colon = after_key.find(':')?;
    let after_colon = after_key[colon + 1..].trim_start();
    let rest = after_colon.strip_prefix('"')?;
    let mut escaped = false;
    let mut end_idx = None;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            end_idx = Some(idx);
            break;
        }
    }
    let raw_val = &rest[..end_idx?];
    Some(unescape_json_str(raw_val))
}

#[cfg(test)]
mod tests {
    #[test]
    fn indicator_keys_are_registered_without_collisions() {
        let reg = KeybindRegistry::new();
        for a in [ACTION_INDICATOR_LEFT, ACTION_INDICATOR_RIGHT, ACTION_HAZARD_LIGHTS] {
            assert!(reg.vk_for_action(a).is_some(), "{a} has a key");
            assert!(reg.other_action_on_same_key(a).is_none(), "{a} shares its key");
        }
    }

    use super::*;

    #[test]
    fn every_bindable_key_has_a_name_that_parses_back() {
        let mut named = 0;
        for vk in 0..=0xFFu32 {
            if let Some(name) = key_name_for_vk(vk) {
                assert_eq!(parse_bindable_key(&name), Ok((name.clone(), vk)), "{vk:#x}");
                named += 1;
            }
        }
        // 26 letters, 10 digits and the named keys.
        assert_eq!(named, 26 + 10 + NAMED_KEYS.len());
        assert_eq!(key_name_for_vk(0x0D), None, "Enter is reserved");
        assert_eq!(key_name_for_vk(0x1B), None, "Esc is reserved");
        assert_eq!(key_name_for_vk(0x77).as_deref(), Some("F8"));
    }

    #[test]
    fn a_debug_key_steps_aside_for_any_resource_on_it() {
        let mut reg = KeybindRegistry::new();
        assert!(!reg.any_action_on_vk(0x78));
        reg.register_key_mapping("jobs", "open_jobs", "Jobs menu", "F9")
            .expect("F9 is bindable");
        assert!(reg.any_action_on_vk(0x78));
    }

    #[test]
    fn keybinds_json_persists_remaps_and_rejects_reserved_or_colliding_keys() {
        let dir =
            std::env::temp_dir().join(format!("americasm_keybinds_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let mut reg = KeybindRegistry::load_or_default(&dir);
        assert_eq!(reg.vk_for_action(ACTION_CONSOLE), Some(0x77)); // F8
        assert_eq!(reg.vk_for_action(ACTION_VOICE_PTT), Some(b'N' as u32));

        // Reserved host keys rejected cleanly.
        assert!(reg.rebind(ACTION_VOICE_PTT, "ALT+F4").is_err());
        assert!(reg.rebind(ACTION_VOICE_PTT, "ESC").is_err());

        // Collision with existing bind rejected cleanly.
        assert!(reg.rebind(ACTION_VOICE_PTT, "F8").is_err());

        // Valid remap persists to `<data-mp>\keybinds.json`.
        let updated = reg
            .rebind(ACTION_VOICE_PTT, "V")
            .expect("remap voice_ptt to V");
        assert_eq!(updated.bound_key, "V");
        assert_eq!(updated.vk_code, b'V' as u32);

        // Resource-registered key mapping also persists (F7: F6 is the built-in photo mode key).
        reg.register_key_mapping("police-mdt", "open_mdt", "Open Police MDT", "F7")
            .expect("register custom resource bind");
        reg.save().expect("save keybinds.json");

        // Reload from disk and verify persistence.
        let reloaded = KeybindRegistry::load_or_default(&dir);
        assert_eq!(reloaded.vk_for_action(ACTION_VOICE_PTT), Some(b'V' as u32));
        assert_eq!(reloaded.vk_for_action("open_mdt"), Some(0x76)); // F7

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_default_key_moves_only_unbound_players() {
        let mut reg = KeybindRegistry::new();
        reg.register_key_mapping("emotes", "emotewheel", "Open emote wheel", "F7")
            .expect("old default");
        reg.register_key_mapping("emotes", "emotewheel", "Open emote wheel", "F5")
            .expect("new default");
        assert_eq!(reg.vk_for_action("emotewheel"), Some(0x74)); // F5

        reg.register_key_mapping("jobs", "jobmenu", "Job menu", "F7")
            .expect("old default");
        reg.rebind("jobmenu", "K").expect("player rebinds");
        reg.register_key_mapping("jobs", "jobmenu", "Job menu", "F5")
            .expect("new default");
        assert_eq!(reg.vk_for_action("jobmenu"), Some(b'K' as u32));
    }

    #[test]
    fn a_resource_mapping_on_the_photo_key_is_reported_as_shared() {
        let mut reg = KeybindRegistry::new();
        assert!(reg.other_action_on_same_key(ACTION_PHOTO_MODE).is_none());
        reg.register_key_mapping("job-menu", "open_job_menu", "Job menu", "F6")
            .expect("resource mapping on F6");
        let other = reg
            .other_action_on_same_key(ACTION_PHOTO_MODE)
            .expect("F6 is shared");
        assert_eq!(other.action, "open_job_menu");
        assert!(reg.other_action_on_same_key("no_such_action").is_none());
    }

    #[test]
    fn u14_swapped_persisted_binds_survive_reload() {
        let dir = std::env::temp_dir().join(format!(
            "americasm_keybinds_u14_swap_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let mut reg = KeybindRegistry::load_or_default(&dir);
        // Swap chat (T) <-> scoreboard (Z) via a temporary key.
        reg.rebind(ACTION_CHAT, "V").expect("chat -> V");
        reg.rebind(ACTION_SCOREBOARD, "T").expect("scoreboard -> T");
        reg.rebind(ACTION_CHAT, "Z").expect("chat -> Z");

        let reloaded = KeybindRegistry::load_or_default(&dir);
        assert_eq!(
            reloaded.vk_for_action(ACTION_CHAT),
            Some(u32::from(b'Z')),
            "swapped chat bind must survive reload"
        );
        assert_eq!(
            reloaded.vk_for_action(ACTION_SCOREBOARD),
            Some(u32::from(b'T')),
            "swapped scoreboard bind must survive reload"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn u14_conflict_detection_owners_text_entry_guard_and_restore_defaults() {
        let mut reg = KeybindRegistry::new();
        assert!(reg.conflicts().is_empty());
        assert!(is_text_entry_vk(u32::from(b'K')));
        assert!(is_text_entry_vk(0x20)); // SPACE
        assert!(is_text_entry_vk(0xC0)); // TILDE
        assert!(!is_text_entry_vk(0x77)); // F8
        assert!(!is_text_entry_vk(0x2D)); // INSERT

        // Register a resource mapping colliding with built-in photo_mode (F6).
        reg.register_key_mapping("job-menu", "open_job_menu", "Job menu", "F6")
            .unwrap();
        let conflicts = reg.conflicts();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].key_name, "F6");
        assert_eq!(conflicts[0].actions.len(), 2);
        assert_eq!(reg.conflicts_for_action(ACTION_PHOTO_MODE).len(), 1);
        assert_eq!(reg.owners_of_vk(0x75).len(), 2);

        // Swap chat (T) <-> scoreboard (Z), then restore_defaults resolves the swap cleanly.
        reg.rebind(ACTION_CHAT, "V").unwrap();
        reg.rebind(ACTION_SCOREBOARD, "T").unwrap();
        reg.rebind(ACTION_CHAT, "Z").unwrap();
        let restored = reg.restore_defaults().unwrap();
        assert_eq!(restored, 2);
        assert_eq!(reg.vk_for_action(ACTION_CHAT), Some(u32::from(b'T')));
        assert_eq!(reg.vk_for_action(ACTION_SCOREBOARD), Some(u32::from(b'Z')));
    }
}
