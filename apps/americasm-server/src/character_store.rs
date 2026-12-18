//! RP-locked character persistence (`characters.json`) keyed by verified Ed25519 `cta:` ID.
//!
//! Rules enforced strictly server-side:
//! 1. Each Ed25519 `cta:` identity may create a character **once**; once created, it is
//!    permanently locked (first name, last name, and base `ped_model` can never be replaced).
//! 2. Subsequent appearance edits are **rejected** unless the server verifies the player's
//!    current position is inside a registered [`ShopZone`] matching the requested [`ShopKind`]:
//!    - [`ShopKind::Clothing`] zones allow editing top/pants/shoes/accessories only.
//!    - [`ShopKind::Barber`] zones allow editing hair style/color and beard style only.
//! 3. All accepted creations and shop edits are persisted atomically to `characters.json`
//!    (when configured) and replicated across peers via State Bag key [`CHARACTER_BAG_KEY`].

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use americasm_scripting::AppearancePatch;

use americasm_proto::{
    CharacterAppearance, CharacterCreateRequest, CharacterResult, ShopAppearanceRequest, ShopKind,
    ShopZone,
};

/// Replicated player State Bag key storing the player's RP character appearance JSON.
pub const CHARACTER_BAG_KEY: &str = "character:appearance";

/// Maximum character first/last name length in bytes.
const MAX_NAME_LEN: usize = 32;

/// Stored persistent record for a single Ed25519 `cta:` identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CharacterRecord {
    pub cta_id: String,
    pub locked: bool,
    pub appearance: CharacterAppearance,
}

/// Default core shop zones — intentionally empty so core AmericasM never places hardcoded
/// clothing/barber zones in arbitrary world locations. Servers register shop zones explicitly
/// via Lua resources (`RegisterShopZone` / `americasm-shops`) or server admin configuration.
pub fn default_shop_zones() -> Vec<ShopZone> {
    Vec::new()
}

/// Server-authoritative RP character store with JSON persistence and ShopZone gating.
pub struct CharacterStore {
    records: BTreeMap<String, CharacterRecord>,
    shop_zones: Vec<ShopZone>,
    path: Option<PathBuf>,
    /// Set when the file at `path` was damaged at load: saving would replace it with a store
    /// that is missing its records, so every save fails with this message instead.
    save_blocked: Option<String>,
}

impl Default for CharacterStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CharacterStore {
    pub fn new() -> Self {
        Self {
            records: BTreeMap::new(),
            shop_zones: default_shop_zones(),
            path: None,
            save_blocked: None,
        }
    }

    /// Loads `characters.json` from `path`. A missing file is a first run (empty store); an
    /// unreadable, truncated or otherwise damaged file is an error, never an empty store.
    pub fn load(path: &Path) -> io::Result<Self> {
        let mut store = Self {
            records: BTreeMap::new(),
            shop_zones: default_shop_zones(),
            path: Some(path.to_path_buf()),
            save_blocked: None,
        };
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(store),
            Err(e) => return Err(e),
        };
        let records = parse_characters_json(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        for rec in records {
            store.records.insert(rec.cta_id.clone(), rec);
        }
        Ok(store)
    }

    /// Like [`Self::load`], but a damaged file does not stop the caller: it is copied aside,
    /// logged as an error, and the returned (empty) store refuses every save, so the damaged
    /// file is never overwritten by an empty or partial one. Prefer [`Self::load`] at startup.
    pub fn load_or_empty(path: &Path) -> Self {
        match Self::load(path) {
            Ok(store) => store,
            Err(err) => {
                let copy = preserve_damaged_file(path);
                let msg = format!(
                    "{} could not be loaded ({err}); saving is disabled so it is not \
                     overwritten (copy kept at {})",
                    path.display(),
                    copy.as_deref()
                        .map_or_else(|| "<copy failed>".to_owned(), |p| p.display().to_string())
                );
                tracing::error!("{msg}");
                Self {
                    records: BTreeMap::new(),
                    shop_zones: default_shop_zones(),
                    path: Some(path.to_path_buf()),
                    save_blocked: Some(msg),
                }
            }
        }
    }

    /// Initializes a store from pre-loaded records (e.g. from SQLite WAL) without sync JSON writes.
    pub fn from_records(records: Vec<CharacterRecord>) -> Self {
        let mut map = BTreeMap::new();
        for rec in records {
            map.insert(normalize_id(&rec.cta_id), rec);
        }
        Self {
            records: map,
            shop_zones: default_shop_zones(),
            path: None,
            save_blocked: None,
        }
    }

    /// Iterates over all stored character records.
    pub fn records(&self) -> impl Iterator<Item = &CharacterRecord> {
        self.records.values()
    }

    /// Disables synchronous `characters.json` writes when off-tick SQLite WAL owns persistence.
    pub fn disable_json_writes(&mut self) {
        self.path = None;
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn shop_zones(&self) -> &[ShopZone] {
        &self.shop_zones
    }

    pub fn register_shop_zone(&mut self, zone: ShopZone) {
        if let Some(existing) = self.shop_zones.iter_mut().find(|z| z.id == zone.id) {
            *existing = zone;
        } else {
            self.shop_zones.push(zone);
        }
    }

    pub fn get(&self, cta_id: &str) -> Option<&CharacterRecord> {
        let key = normalize_id(cta_id);
        self.records.get(&key)
    }

    /// One-time character creation for `cta_id`. Permanently locked once accepted!
    pub fn create_character(
        &mut self,
        cta_id: &str,
        req: &CharacterCreateRequest,
    ) -> CharacterResult {
        let key = normalize_id(cta_id);
        if let Some(existing) = self.records.get(&key) {
            return CharacterResult {
                accepted: false,
                locked: true,
                appearance: Some(existing.appearance.clone()),
                reason: "character is permanently locked after first creation".to_owned(),
            };
        }

        let first = req.appearance.first_name.trim();
        let last = req.appearance.last_name.trim();
        if first.is_empty() || last.is_empty() {
            return CharacterResult {
                accepted: false,
                locked: false,
                appearance: None,
                reason: "first_name and last_name are required".to_owned(),
            };
        }
        if first.len() > MAX_NAME_LEN || last.len() > MAX_NAME_LEN {
            return CharacterResult {
                accepted: false,
                locked: false,
                appearance: None,
                reason: "character name exceeds 32 bytes".to_owned(),
            };
        }
        if req.appearance.ped_model == 0 {
            return CharacterResult {
                accepted: false,
                locked: false,
                appearance: None,
                reason: "valid ped_model hash is required".to_owned(),
            };
        }
        if !americasm_proto::AppearanceSetting::list_is_valid(&req.appearance.settings) {
            return CharacterResult {
                accepted: false,
                locked: false,
                appearance: None,
                reason: "a Creator setting is out of range".to_owned(),
            };
        }

        let mut appearance = req.appearance.clone();
        appearance.first_name = first.to_owned();
        appearance.last_name = last.to_owned();

        let record = CharacterRecord {
            cta_id: key.clone(),
            locked: true,
            appearance: appearance.clone(),
        };
        self.records.insert(key.clone(), record);
        if let Err(err) = self.save() {
            // Not on disk: undo, so the player is not told a character exists that a restart
            // would lose.
            self.records.remove(&key);
            tracing::error!(%err, "failed to persist characters.json after create; undone");
            return CharacterResult {
                accepted: false,
                locked: false,
                appearance: None,
                reason: "the character could not be saved; try again".to_owned(),
            };
        }

        CharacterResult {
            accepted: true,
            locked: true,
            appearance: Some(appearance),
            reason: "character created and permanently locked".to_owned(),
        }
    }

    /// Applies a shop-gated clothing or barber edit after verifying the player's server-side
    /// position is inside a registered [`ShopZone`] matching `req.kind`.
    pub fn apply_shop_appearance(
        &mut self,
        cta_id: &str,
        player_pos: [f32; 3],
        req: &ShopAppearanceRequest,
    ) -> CharacterResult {
        let key = normalize_id(cta_id);
        let Some(existing_snapshot) = self.records.get(&key).map(|r| r.appearance.clone()) else {
            return CharacterResult {
                accepted: false,
                locked: false,
                appearance: None,
                reason: "character must be created before visiting a shop".to_owned(),
            };
        };

        if player_pos.iter().any(|v| !v.is_finite()) {
            return CharacterResult {
                accepted: false,
                locked: true,
                appearance: Some(existing_snapshot),
                reason: "invalid player coordinates".to_owned(),
            };
        }

        let zone = if !req.shop_id.trim().is_empty() {
            self.shop_zones
                .iter()
                .find(|z| z.id.eq_ignore_ascii_case(req.shop_id.trim()))
        } else {
            self.shop_zones
                .iter()
                .find(|z| z.kind == req.kind && dist_3d(player_pos, z.pos) <= z.radius)
        };

        let Some(zone) = zone else {
            return CharacterResult {
                accepted: false,
                locked: true,
                appearance: Some(existing_snapshot),
                reason: "not inside a registered shop zone".to_owned(),
            };
        };

        if zone.kind != req.kind {
            return CharacterResult {
                accepted: false,
                locked: true,
                appearance: Some(existing_snapshot),
                reason: format!(
                    "shop '{}' is a {} shop, not a {} shop",
                    zone.id,
                    zone.kind.as_str(),
                    req.kind.as_str()
                ),
            };
        }

        let d = dist_3d(player_pos, zone.pos);
        if d > zone.radius {
            return CharacterResult {
                accepted: false,
                locked: true,
                appearance: Some(existing_snapshot),
                reason: format!(
                    "player is {:.1} m outside shop '{}' (radius {:.1} m)",
                    d, zone.id, zone.radius
                ),
            };
        }

        let has_barber_edits =
            req.hair_style.is_some() || req.hair_color.is_some() || req.beard_style.is_some();
        let has_clothing_edits = req.top_drawable.is_some()
            || req.top_texture.is_some()
            || req.pants_drawable.is_some()
            || req.pants_texture.is_some()
            || req.shoes_drawable.is_some()
            || req.shoes_texture.is_some()
            || req.accessories_drawable.is_some()
            || req.accessories_texture.is_some()
            || req.hat.is_some()
            || req.glasses.is_some()
            || req.undershirt.is_some()
            || req.outfit.is_some();

        match req.kind {
            ShopKind::Clothing if has_barber_edits => {
                return CharacterResult {
                    accepted: false,
                    locked: true,
                    appearance: Some(existing_snapshot),
                    reason: "hair/beard changes are only allowed at a barber shop".to_owned(),
                };
            }
            ShopKind::Barber if has_clothing_edits => {
                return CharacterResult {
                    accepted: false,
                    locked: true,
                    appearance: Some(existing_snapshot),
                    reason: "clothing changes are only allowed at a clothing shop".to_owned(),
                };
            }
            _ => {}
        }

        let Some(rec) = self.records.get_mut(&key) else {
            return CharacterResult {
                accepted: false,
                locked: false,
                appearance: None,
                reason: "create a character before visiting a shop".to_owned(),
            };
        };
        match req.kind {
            ShopKind::Clothing => {
                if let Some(v) = req.top_drawable {
                    rec.appearance.top_drawable = v;
                }
                if let Some(v) = req.top_texture {
                    rec.appearance.top_texture = v;
                }
                if let Some(v) = req.pants_drawable {
                    rec.appearance.pants_drawable = v;
                }
                if let Some(v) = req.pants_texture {
                    rec.appearance.pants_texture = v;
                }
                if let Some(v) = req.shoes_drawable {
                    rec.appearance.shoes_drawable = v;
                }
                if let Some(v) = req.shoes_texture {
                    rec.appearance.shoes_texture = v;
                }
                if let Some(v) = req.accessories_drawable {
                    rec.appearance.accessories_drawable = v;
                }
                if let Some(v) = req.accessories_texture {
                    rec.appearance.accessories_texture = v;
                }
                if let Some(v) = req.hat {
                    rec.appearance.hat = v;
                }
                if let Some(v) = req.glasses {
                    rec.appearance.glasses = v;
                }
                if let Some(v) = req.undershirt {
                    rec.appearance.undershirt = v;
                }
                if let Some(v) = req.outfit {
                    rec.appearance.outfit = v;
                }
            }
            ShopKind::Barber => {
                if let Some(v) = req.hair_style {
                    rec.appearance.hair_style = v;
                }
                if let Some(v) = req.hair_color {
                    rec.appearance.hair_color = v;
                }
                if let Some(v) = req.beard_style {
                    rec.appearance.beard_style = v;
                }
            }
        }
        let updated = rec.appearance.clone();
        if let Err(err) = self.save() {
            if let Some(rec) = self.records.get_mut(&key) {
                rec.appearance = existing_snapshot.clone();
            }
            tracing::error!(%err, "failed to persist characters.json after shop edit; undone");
            return CharacterResult {
                accepted: false,
                locked: true,
                appearance: Some(existing_snapshot),
                reason: "the change could not be saved; try again".to_owned(),
            };
        }

        CharacterResult {
            accepted: true,
            locked: true,
            appearance: Some(updated),
            reason: format!("appearance updated at {}", zone.name),
        }
    }

    /// Applies a server script's appearance change (`SetPlayerAppearance`). Unlike shop edits there
    /// is no zone check: server scripts are trusted. The player must already have a character.
    pub fn apply_script_appearance(
        &mut self,
        cta_id: &str,
        patch: &AppearancePatch,
    ) -> CharacterResult {
        let key = normalize_id(cta_id);
        let Some(rec) = self.records.get_mut(&key) else {
            return CharacterResult {
                accepted: false,
                locked: false,
                appearance: None,
                reason: "player has no character yet".to_owned(),
            };
        };
        let before = rec.appearance.clone();
        let app = &mut rec.appearance;
        if let Some(v) = patch.ped_model.filter(|m| *m != 0) {
            // An outfit belongs to one model: a new model starts in its own default outfit.
            if app.ped_model != v {
                app.outfit = 0;
            }
            app.ped_model = v;
        }
        if let Some(v) = patch.hair_style {
            app.hair_style = v;
        }
        if let Some(v) = patch.hair_color {
            app.hair_color = v;
        }
        if let Some(v) = patch.beard_style {
            app.beard_style = v;
        }
        // The eyebrow item travels in the top texture byte (see the client wardrobe packing).
        if let Some(v) = patch.eyebrows {
            app.top_texture = v;
        }
        if let Some(v) = patch.top {
            app.top_drawable = v;
        }
        if let Some(v) = patch.pants {
            app.pants_drawable = v;
        }
        if let Some(v) = patch.shoes {
            app.shoes_drawable = v;
        }
        if let Some(v) = patch.accessories {
            app.accessories_drawable = v;
        }
        if let Some(v) = patch.hat {
            app.hat = v;
        }
        if let Some(v) = patch.glasses {
            app.glasses = v;
        }
        if let Some(v) = patch.undershirt {
            app.undershirt = v;
        }
        let updated = app.clone();
        let locked = rec.locked;
        if let Err(err) = self.save() {
            if let Some(rec) = self.records.get_mut(&key) {
                rec.appearance = before.clone();
            }
            tracing::error!(
                %err,
                "failed to persist characters.json after script appearance edit; undone"
            );
            return CharacterResult {
                accepted: false,
                locked,
                appearance: Some(before),
                reason: "the change could not be saved".to_owned(),
            };
        }
        CharacterResult {
            accepted: true,
            locked,
            appearance: Some(updated),
            reason: "appearance updated by a server script".to_owned(),
        }
    }

    /// Saves all characters atomically to `characters.json` when a persistence path is configured.
    pub fn save(&self) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(msg) = &self.save_blocked {
            return Err(io::Error::other(msg.clone()));
        }
        atomic_write_file(path, self.to_json().as_bytes())
    }

    /// Serializes all character records as human-readable JSON (zero external JSON crate needed).
    pub fn to_json(&self) -> String {
        let mut out = String::from("[\n");
        for (idx, rec) in self.records.values().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            let a = &rec.appearance;
            out.push_str(&format!(
                concat!(
                    "  {{\n",
                    "    \"cta_id\": \"{}\",\n",
                    "    \"locked\": {},\n",
                    "    \"first_name\": \"{}\",\n",
                    "    \"last_name\": \"{}\",\n",
                    "    \"ped_model\": {},\n",
                    "    \"hair_style\": {},\n",
                    "    \"hair_color\": {},\n",
                    "    \"beard_style\": {},\n",
                    "    \"top_drawable\": {},\n",
                    "    \"top_texture\": {},\n",
                    "    \"pants_drawable\": {},\n",
                    "    \"pants_texture\": {},\n",
                    "    \"shoes_drawable\": {},\n",
                    "    \"shoes_texture\": {},\n",
                    "    \"accessories_drawable\": {},\n",
                    "    \"accessories_texture\": {},\n",
                    "    \"hat\": {},\n",
                    "    \"glasses\": {},\n",
                    "    \"undershirt\": {},\n",
                    "    \"outfit\": {},\n",
                    "    \"settings\": \"{}\"\n",
                    "  }}"
                ),
                escape_json(&rec.cta_id),
                rec.locked,
                escape_json(&a.first_name),
                escape_json(&a.last_name),
                a.ped_model,
                a.hair_style,
                a.hair_color,
                a.beard_style,
                a.top_drawable,
                a.top_texture,
                a.pants_drawable,
                a.pants_texture,
                a.shoes_drawable,
                a.shoes_texture,
                a.accessories_drawable,
                a.accessories_texture,
                a.hat,
                a.glasses,
                a.undershirt,
                a.outfit,
                americasm_proto::AppearanceSetting::list_to_text(&a.settings),
            ));
        }
        out.push_str("\n]\n");
        out
    }
}

fn normalize_id(cta_id: &str) -> String {
    cta_id.trim().to_ascii_lowercase()
}

/// Writes `bytes` to `path` so that `path` is never missing or half-written: the data goes to a
/// temporary file next to it, is flushed to disk, and is then renamed over the old file in one
/// step (`std::fs::rename` replaces an existing file atomically, on Windows too). The old file is
/// never deleted first: if the rename keeps failing, it stays as it was and the error is returned.
pub(crate) fn atomic_write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let res = (|| {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        // A virus scanner or backup tool can hold the old file open for a moment.
        let mut attempt = 0;
        loop {
            match fs::rename(&tmp, path) {
                Ok(()) => return Ok(()),
                Err(err) if attempt >= 4 => return Err(err),
                Err(_) => {
                    attempt += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    })();
    if res.is_err() && tmp.is_file() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Copies a store file that failed to load to `<file>.damaged-<unix secs>` for recovery.
pub(crate) fn preserve_damaged_file(path: &Path) -> Option<PathBuf> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut copy = path.as_os_str().to_owned();
    copy.push(format!(".damaged-{secs}"));
    let copy = PathBuf::from(copy);
    fs::copy(path, &copy).ok().map(|_| copy)
}

/// Checks that `text` is one complete JSON array of objects and returns how many objects it
/// holds, so a truncated or damaged store file can never pass as a shorter one.
pub(crate) fn json_object_array_len(text: &str) -> Result<usize, String> {
    let bytes = text.trim_start_matches('\u{FEFF}').as_bytes();
    let mut pos = 0;
    let ws = |pos: &mut usize| {
        while bytes.get(*pos).is_some_and(u8::is_ascii_whitespace) {
            *pos += 1;
        }
    };
    ws(&mut pos);
    if bytes.get(pos) != Some(&b'[') {
        return Err("the file is not a JSON array (empty or cut off?)".to_owned());
    }
    pos += 1;
    let mut count = 0;
    ws(&mut pos);
    if bytes.get(pos) == Some(&b']') {
        pos += 1;
    } else {
        loop {
            ws(&mut pos);
            if bytes.get(pos) != Some(&b'{') {
                return Err(format!("expected an object at byte {pos}"));
            }
            skip_json_value(bytes, &mut pos, 0)?;
            count += 1;
            ws(&mut pos);
            match bytes.get(pos) {
                Some(b',') => pos += 1,
                Some(b']') => {
                    pos += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or ']' at byte {pos} (cut off?)")),
            }
        }
    }
    ws(&mut pos);
    if pos != bytes.len() {
        return Err(format!("unexpected data after the array at byte {pos}"));
    }
    Ok(count)
}

fn skip_json_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<(), String> {
    if depth > 32 {
        return Err("JSON nested too deeply".to_owned());
    }
    let ws = |pos: &mut usize| {
        while bytes.get(*pos).is_some_and(u8::is_ascii_whitespace) {
            *pos += 1;
        }
    };
    ws(pos);
    match bytes.get(*pos) {
        Some(b'{') | Some(b'[') => {
            let (close, object) = if bytes[*pos] == b'{' {
                (b'}', true)
            } else {
                (b']', false)
            };
            *pos += 1;
            ws(pos);
            if bytes.get(*pos) == Some(&close) {
                *pos += 1;
                return Ok(());
            }
            loop {
                ws(pos);
                if object {
                    if bytes.get(*pos) != Some(&b'"') {
                        return Err(format!("expected a key at byte {pos}"));
                    }
                    skip_json_value(bytes, pos, depth + 1)?;
                    ws(pos);
                    if bytes.get(*pos) != Some(&b':') {
                        return Err(format!("expected ':' at byte {pos}"));
                    }
                    *pos += 1;
                }
                skip_json_value(bytes, pos, depth + 1)?;
                ws(pos);
                match bytes.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(c) if *c == close => {
                        *pos += 1;
                        return Ok(());
                    }
                    _ => return Err(format!("unterminated JSON container at byte {pos}")),
                }
            }
        }
        Some(b'"') => {
            *pos += 1;
            while let Some(&c) = bytes.get(*pos) {
                *pos += 1;
                match c {
                    b'"' => return Ok(()),
                    b'\\' => *pos += 1,
                    _ => {}
                }
            }
            Err("unterminated JSON string".to_owned())
        }
        Some(c) if c.is_ascii_digit() || *c == b'-' => {
            let start = *pos;
            while bytes.get(*pos).is_some_and(|c| {
                c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E')
            }) {
                *pos += 1;
            }
            std::str::from_utf8(&bytes[start..*pos])
                .ok()
                .and_then(|s| s.parse::<f64>().ok())
                .map(|_| ())
                .ok_or_else(|| format!("bad JSON number at byte {start}"))
        }
        _ => {
            for lit in [&b"true"[..], b"false", b"null"] {
                if bytes[*pos..].starts_with(lit) {
                    *pos += lit.len();
                    return Ok(());
                }
            }
            Err(format!("unexpected JSON at byte {pos}"))
        }
    }
}

#[inline]
fn dist_3d(a: [f32; 3], b: [f32; 3]) -> f32 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    let dz = a[2] - b[2];
    (dx * dx + dy * dy + dz * dz).sqrt()
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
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

/// Parses the `characters.json` layout this module writes. The whole document must be valid,
/// every object must become a record and every known value must parse; anything else is an
/// error rather than a silently shorter store.
fn parse_characters_json(text: &str) -> Result<Vec<CharacterRecord>, String> {
    let objects = json_object_array_len(text)?;
    let mut out = Vec::new();
    let mut in_obj = false;
    let mut cur_id = String::new();
    let mut cur_locked = true;
    let mut cur_app = CharacterAppearance::default();

    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('{') {
            in_obj = true;
            cur_id.clear();
            cur_locked = true;
            cur_app = CharacterAppearance::default();
            continue;
        }
        if line.starts_with('}') {
            if in_obj && cur_id.is_empty() {
                return Err(format!("character record {} has no cta_id", out.len() + 1));
            }
            if in_obj {
                out.push(CharacterRecord {
                    cta_id: normalize_id(&cur_id),
                    locked: cur_locked,
                    appearance: cur_app.clone(),
                });
            }
            in_obj = false;
            continue;
        }
        if !in_obj {
            continue;
        }
        let line = line.trim_end_matches(',');
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = unquote_json(k.trim());
        let val = v.trim();
        match key.as_str() {
            "cta_id" => cur_id = unquote_json(val),
            "locked" => {
                cur_locked = match val {
                    "true" => true,
                    "false" => false,
                    other => return Err(format!("bad value for locked: {other}")),
                }
            }
            "first_name" => cur_app.first_name = unquote_json(val),
            "last_name" => cur_app.last_name = unquote_json(val),
            "ped_model" => {
                cur_app.ped_model = parse_num::<u64>(&key, val)?;
            }
            "hair_style" => {
                cur_app.hair_style = parse_num::<u16>(&key, val)?;
            }
            "hair_color" => {
                cur_app.hair_color = parse_num::<u8>(&key, val)?;
            }
            "beard_style" => {
                cur_app.beard_style = parse_num::<u16>(&key, val)?;
            }
            "top_drawable" => {
                cur_app.top_drawable = parse_num::<u16>(&key, val)?;
            }
            "top_texture" => {
                cur_app.top_texture = parse_num::<u8>(&key, val)?;
            }
            "pants_drawable" => {
                cur_app.pants_drawable = parse_num::<u16>(&key, val)?;
            }
            "pants_texture" => {
                cur_app.pants_texture = parse_num::<u8>(&key, val)?;
            }
            "shoes_drawable" => {
                cur_app.shoes_drawable = parse_num::<u16>(&key, val)?;
            }
            "shoes_texture" => {
                cur_app.shoes_texture = parse_num::<u8>(&key, val)?;
            }
            "accessories_drawable" => {
                cur_app.accessories_drawable = parse_num::<u16>(&key, val)?;
            }
            "accessories_texture" => {
                cur_app.accessories_texture = parse_num::<u8>(&key, val)?;
            }
            "hat" => {
                cur_app.hat = parse_num::<u16>(&key, val)?;
            }
            "glasses" => {
                cur_app.glasses = parse_num::<u16>(&key, val)?;
            }
            "undershirt" => {
                cur_app.undershirt = parse_num::<u16>(&key, val)?;
            }
            "outfit" => {
                cur_app.outfit = parse_num::<u32>(&key, val)?;
            }
            "settings" => {
                cur_app.settings =
                    americasm_proto::AppearanceSetting::list_from_text(&unquote_json(val))
                        .ok_or_else(|| format!("bad value for settings: {val}"))?;
            }
            _ => {}
        }
    }
    if out.len() != objects {
        return Err(format!(
            "read {} of {objects} character records (unexpected layout)",
            out.len()
        ));
    }
    Ok(out)
}

fn parse_num<T: std::str::FromStr>(key: &str, val: &str) -> Result<T, String> {
    val.parse()
        .map_err(|_| format!("bad value for {key}: {val}"))
}

fn unquote_json(s: &str) -> String {
    let trimmed = s.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        unescape_json(inner)
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permanent_lock_and_shop_zone_gating() {
        let mut store = CharacterStore::new();
        assert!(
            store.shop_zones().is_empty(),
            "core default_shop_zones must be empty until scripts/config register zones"
        );
        store.register_shop_zone(ShopZone {
            id: "midtown_clothing_1".to_owned(),
            name: "Midtown Boutique".to_owned(),
            kind: ShopKind::Clothing,
            pos: [125.0, -220.0, 54.0],
            radius: 15.0,
        });
        store.register_shop_zone(ShopZone {
            id: "midtown_barber_1".to_owned(),
            name: "Midtown Barber".to_owned(),
            kind: ShopKind::Barber,
            pos: [-815.0, -184.0, 37.5],
            radius: 12.0,
        });
        let cta = "cta:0123456789abcdef0123456789abcdef";
        let create = CharacterCreateRequest {
            appearance: CharacterAppearance {
                first_name: "Alex".to_owned(),
                last_name: "Rivera".to_owned(),
                ped_model: 0x0000_0000_0000_1001,
                hair_style: 3,
                hair_color: 1,
                beard_style: 0,
                top_drawable: 10,
                top_texture: 2,
                pants_drawable: 5,
                pants_texture: 0,
                shoes_drawable: 4,
                shoes_texture: 1,
                accessories_drawable: 0,
                accessories_texture: 0,
                hat: 0,
                glasses: 0,
                undershirt: 0,
                outfit: 0,
                settings: Vec::new(),
            },
        };

        // 1. First creation succeeds & locks permanently.
        let r1 = store.create_character(cta, &create);
        assert!(r1.accepted && r1.locked);

        // 2. Second creation is rejected!
        let r2 = store.create_character(cta, &create);
        assert!(!r2.accepted && r2.locked);

        // 3. Clothing edit outside any shop is rejected!
        let mut cloth = ShopAppearanceRequest::clothing("midtown_clothing_1");
        cloth.top_drawable = Some(42);
        let r3 = store.apply_shop_appearance(cta, [0.0, 0.0, 0.0], &cloth);
        assert!(!r3.accepted);

        // 4. Clothing edit inside midtown_clothing_1 succeeds!
        let r4 = store.apply_shop_appearance(cta, [126.0, -219.0, 54.0], &cloth);
        assert!(r4.accepted);
        assert_eq!(r4.appearance.as_ref().unwrap().top_drawable, 42);

        // 5. Hair edit inside clothing shop is rejected!
        let mut bad_barber = ShopAppearanceRequest::barber("midtown_clothing_1");
        bad_barber.hair_style = Some(9);
        let r5 = store.apply_shop_appearance(cta, [126.0, -219.0, 54.0], &bad_barber);
        assert!(!r5.accepted);

        // 6. Hair edit inside midtown_barber_1 succeeds!
        let mut good_barber = ShopAppearanceRequest::barber("midtown_barber_1");
        good_barber.hair_style = Some(9);
        good_barber.hair_color = Some(4);
        let r6 = store.apply_shop_appearance(cta, [-814.0, -183.0, 37.5], &good_barber);
        assert!(r6.accepted);
        let app = r6.appearance.unwrap();
        assert_eq!(app.hair_style, 9);
        assert_eq!(app.hair_color, 4);
        assert_eq!(app.first_name, "Alex");

        // 7. JSON round-trip preserves everything.
        let parsed = parse_characters_json(&store.to_json()).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].appearance, app);
    }

    #[test]
    fn registered_shop_zones_are_explicit_and_gated() {
        let spawn = [-5361.0_f32, 3481.0, 66.8];
        let mut store = CharacterStore::new();
        assert!(
            default_shop_zones().is_empty() && store.shop_zones().is_empty(),
            "core must ship zero hardcoded shop zones"
        );

        let clothing = ShopZone {
            id: "script_clothing_1".to_owned(),
            name: "Script Clothing Boutique".to_owned(),
            kind: ShopKind::Clothing,
            pos: [-5333.0, 3481.0, 66.8],
            radius: 12.0,
        };
        let barber = ShopZone {
            id: "script_barber_1".to_owned(),
            name: "Script Barber Shop".to_owned(),
            kind: ShopKind::Barber,
            pos: [-5361.0, 3451.0, 66.5],
            radius: 12.0,
        };
        store.register_shop_zone(clothing.clone());
        store.register_shop_zone(barber.clone());

        assert_eq!(store.shop_zones().len(), 2);
        assert_eq!(clothing.kind, ShopKind::Clothing);
        assert_eq!(barber.kind, ShopKind::Barber);

        let d_cloth = dist_3d(spawn, clothing.pos);
        let d_barber = dist_3d(spawn, barber.pos);
        assert!(
            (25.0..=40.0).contains(&d_cloth) && d_cloth > clothing.radius,
            "clothing shop should be 25-40 m from spawn and outside spawn radius (got {d_cloth:.1} m)"
        );
        assert!(
            (25.0..=40.0).contains(&d_barber) && d_barber > barber.radius,
            "barber shop should be 25-40 m from spawn and outside spawn radius (got {d_barber:.1} m)"
        );
        assert!(
            dist_3d(clothing.pos, barber.pos) > clothing.radius + barber.radius,
            "clothing and barber shop zones must not overlap"
        );

        let cta = "cta:abcdef0123456789abcdef0123456789";
        let create = CharacterCreateRequest {
            appearance: CharacterAppearance {
                first_name: "Sam".to_owned(),
                last_name: "Morgan".to_owned(),
                ped_model: 0x0000_0000_0000_1002,
                ..CharacterAppearance::default()
            },
        };
        assert!(store.create_character(cta, &create).accepted);

        // At spawn (outside shops), edits must be rejected.
        let mut cloth_req = ShopAppearanceRequest::clothing("");
        cloth_req.top_drawable = Some(7);
        assert!(!store.apply_shop_appearance(cta, spawn, &cloth_req).accepted);

        // Inside Downtown Boutique: clothing accepted, barber rejected.
        let res = store.apply_shop_appearance(cta, clothing.pos, &cloth_req);
        assert!(res.accepted);
        assert_eq!(res.appearance.as_ref().unwrap().top_drawable, 7);

        let mut barber_req = ShopAppearanceRequest::barber("");
        barber_req.hair_style = Some(5);
        assert!(
            !store
                .apply_shop_appearance(cta, clothing.pos, &barber_req)
                .accepted
        );

        // Inside Harbor Barber: barber accepted, clothing rejected.
        let res = store.apply_shop_appearance(cta, barber.pos, &barber_req);
        assert!(res.accepted);
        assert_eq!(res.appearance.as_ref().unwrap().hair_style, 5);
        assert!(
            !store
                .apply_shop_appearance(cta, barber.pos, &cloth_req)
                .accepted
        );
    }

    #[test]
    fn windows_consecutive_character_saves_succeed() {
        let tmp =
            std::env::temp_dir().join(format!("larp_chars_save_twice_{}.json", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut store = CharacterStore::load_or_empty(&tmp);
        let cta = "cta:22223333444455556666777788889999";
        let req = CharacterCreateRequest {
            appearance: CharacterAppearance {
                first_name: "Alex".to_owned(),
                last_name: "Rivera".to_owned(),
                ped_model: 0x1234_5678,
                ..CharacterAppearance::default()
            },
        };
        assert!(store.create_character(cta, &req).accepted);
        store.save().expect("first save");
        store
            .save()
            .expect("second consecutive save over existing file must succeed on Windows");

        let reloaded = CharacterStore::load_or_empty(&tmp);
        assert!(reloaded.get(cta).is_some());
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn creator_settings_are_checked_saved_and_reloaded() {
        use americasm_proto::AppearanceSetting;
        let tmp =
            std::env::temp_dir().join(format!("larp_chars_settings_{}.json", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut store = CharacterStore::load_or_empty(&tmp);
        let mut req = sample_request();
        req.appearance.settings = vec![AppearanceSetting { key: 2, value: 1501 }];
        let res = store.create_character("cta:a", &req);
        assert!(!res.accepted && !res.locked, "{}", res.reason);

        req.appearance.settings = vec![
            AppearanceSetting { key: 2, value: -500 },
            AppearanceSetting { key: 300, value: 7 },
        ];
        assert!(store.create_character("cta:a", &req).accepted);
        store.save().expect("save");
        let reloaded = CharacterStore::load_or_empty(&tmp);
        assert_eq!(
            reloaded.get("cta:a").expect("record").appearance.settings,
            req.appearance.settings
        );
        let _ = fs::remove_file(&tmp);
    }

    fn sample_request() -> CharacterCreateRequest {
        CharacterCreateRequest {
            appearance: CharacterAppearance {
                first_name: "Alex".to_owned(),
                last_name: "Rivera".to_owned(),
                ped_model: 0x1234_5678,
                ..CharacterAppearance::default()
            },
        }
    }

    #[test]
    fn failed_save_is_reported_and_keeps_the_old_file() {
        let dir = std::env::temp_dir().join(format!("larp_chars_fail_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("characters.json");
        let mut store = CharacterStore::load(&path).unwrap();
        assert!(
            store
                .create_character("cta:first", &sample_request())
                .accepted
        );
        let saved = fs::read_to_string(&path).unwrap();

        // The temporary file cannot be created (a directory is in the way): the save fails.
        fs::create_dir_all(dir.join("characters.json.tmp")).unwrap();
        let res = store.create_character("cta:second", &sample_request());
        assert!(
            !res.accepted,
            "an unsaved character must not be acknowledged"
        );
        assert!(
            store.get("cta:second").is_none(),
            "the unsaved change is undone"
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            saved,
            "old file untouched"
        );

        // Once the disk works again, the same request succeeds.
        fs::remove_dir_all(dir.join("characters.json.tmp")).unwrap();
        assert!(
            store
                .create_character("cta:second", &sample_request())
                .accepted
        );
        assert_eq!(CharacterStore::load(&path).unwrap().len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn damaged_file_is_never_loaded_as_empty_or_overwritten() {
        let dir = std::env::temp_dir().join(format!("larp_chars_damaged_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("characters.json");
        let mut store = CharacterStore::load(&path).unwrap();
        assert!(
            store
                .create_character("cta:one", &sample_request())
                .accepted
        );
        assert!(
            store
                .create_character("cta:two", &sample_request())
                .accepted
        );
        let full = fs::read_to_string(&path).unwrap();

        // Cut off in the middle of the second record, as a crash or full disk would leave it.
        let cut = &full[..full.len() * 3 / 4];
        fs::write(&path, cut).unwrap();
        assert!(
            CharacterStore::load(&path).is_err(),
            "strict load refuses it"
        );

        let mut fallback = CharacterStore::load_or_empty(&path);
        assert!(fallback.is_empty());
        assert!(
            !fallback
                .create_character("cta:three", &sample_request())
                .accepted
        );
        assert!(
            fallback.save().is_err(),
            "saving over the damaged file is refused"
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            cut,
            "damaged file kept as is"
        );
        let copies = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".damaged-"))
            .count();
        assert_eq!(copies, 1, "a copy of the damaged file is kept for recovery");

        // A value that does not parse is damage too, not a default.
        fs::write(
            &path,
            full.replacen("\"hair_style\": 0", "\"hair_style\": x", 1),
        )
        .unwrap();
        assert!(CharacterStore::load(&path).is_err());
        // A missing file is a first run.
        fs::remove_file(&path).unwrap();
        assert!(CharacterStore::load(&path).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
