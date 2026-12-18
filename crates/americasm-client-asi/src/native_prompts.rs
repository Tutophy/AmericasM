//! The game's own interaction prompts for client scripts (`UiPrompt*` natives), shown and worded.
//!
//! A prompt registered through the natives is valid and enabled but never drawn. The game's
//! prompt manager only evaluates prompts whose group (prompt +0xC48) is one of the groups added in
//! the current frame, and it forgets its groups every frame; only the game's own systems add them
//! again, and no native does. So every frame, while any script prompt exists, each one is put into
//! our group and that group is handed to the manager, the way the game's systems hand theirs.
//!
//! The natives also only word a prompt with one of the game's labels, so [`set_text`]
//! (`UiPromptSetText` in Lua) writes any text into the prompt's string and asks the prompt to
//! rebuild, as the game's own text setter does.
//!
//! Every prompt is kept under the resource that registered it and deleted when that resource stops.
//!
//! The game's functions and globals come from `americasm-signatures.toml`. When any pattern is
//! not found, prompts are made as before but not shown or worded, and the log says which.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use americasm_script_lua::{NativeArg, NativeResult};

/// Our group id ("AMPR"): a value the game's own groups do not use.
const GROUP: u32 = 0x414D_5052;

/// `UiPromptRegisterEnd(prompt)`: a prompt is complete and the script owns it from here.
const REGISTER_END: u64 = 0x5DD5_2746_0855_D969;
/// `UiPromptDelete(prompt)`.
const DELETE: u64 = 0xB2EC_30A6_FF12_1772;

/// Prompt fields: its text (a game string), the text's hash (0 = no text), its "changed" flags,
/// its group.
const P_TEXT: usize = 0xB50;
const P_TEXT_HASH: usize = 0xB60;
const P_FLAGS: usize = 0x124;
const P_GROUP: usize = 0xC48;
/// Longest text written into a prompt, in bytes.
const MAX_TEXT: usize = 120;

type LookupFn = unsafe extern "C" fn(i32) -> usize;
type GroupDescFn = unsafe extern "C" fn(usize, usize, usize, u32, *mut i32, usize, i32, f32) -> usize;
type AddGroupFn = unsafe extern "C" fn(usize, usize);
type StrMakeFn = unsafe extern "C" fn(usize, *const u8, i32) -> usize;
type StrFreeFn = unsafe extern "C" fn(usize);
type RebuildFn = unsafe extern "C" fn(usize, i32);

/// Script prompts by handle, with the resource that registered each.
static TRACKED: Mutex<BTreeMap<i32, Arc<str>>> = Mutex::new(BTreeMap::new());
/// Prompts of stopped resources, deleted on the next script tick.
static TO_DELETE: Mutex<Vec<i32>> = Mutex::new(Vec::new());

/// The game's functions and globals prompts use, from `americasm-signatures.toml`. The text
/// setter body and the group setter are only matched: their patterns hold the field offsets
/// [`P_TEXT`], [`P_TEXT_HASH`], [`P_FLAGS`] and [`P_GROUP`] used here.
struct Game {
    lookup: usize,
    group_desc: usize,
    add_group: usize,
    str_make: usize,
    str_free: usize,
    rebuild: usize,
    manager: usize,
    local_player: usize,
}

/// The pattern names, all needed.
const NAMES: [&str; 10] = [
    "prompt_lookup",
    "prompt_group_desc",
    "prompt_add_group",
    "game_string_make",
    "game_string_free",
    "prompt_set_text_body",
    "prompt_rebuild",
    "prompt_set_group",
    "prompt_manager",
    "prompt_local_player",
];

/// Decided once the patterns were resolved: `None` when any is missing.
static GAME: OnceLock<Option<Game>> = OnceLock::new();

fn game() -> Option<&'static Game> {
    if let Some(g) = GAME.get() {
        return g.as_ref();
    }
    let map = crate::discovery::last_resolved_symbol_map();
    if map.is_empty() {
        // Not resolved yet: ask again later.
        return None;
    }
    let (base, _) = crate::crash::title_span()?;
    let missing: Vec<&str> = NAMES.iter().copied().filter(|n| !map.contains_key(*n)).collect();
    let at = |name: &str| map.get(name).map(|rva| base + rva);
    let g = if missing.is_empty() {
        Some(Game {
            lookup: at("prompt_lookup")?,
            group_desc: at("prompt_group_desc")?,
            add_group: at("prompt_add_group")?,
            str_make: at("game_string_make")?,
            str_free: at("game_string_free")?,
            rebuild: at("prompt_rebuild")?,
            manager: at("prompt_manager")?,
            local_player: at("prompt_local_player")?,
        })
    } else {
        None
    };
    crate::diag_log::log(
        "native_prompts",
        &if g.is_some() {
            format!("ready group=0x{GROUP:08x}")
        } else {
            format!("patterns not found ({}): script prompts stay hidden", missing.join(","))
        },
    );
    GAME.get_or_init(|| g).as_ref()
}

/// After a successful native call from a client script: keeps track of the script's prompts.
pub fn note_call(hash: u64, args: &[NativeArg], resource: Option<Arc<str>>) {
    let Some(NativeArg::Int(handle)) = args.first() else {
        return;
    };
    let Ok(handle) = i32::try_from(*handle) else {
        return;
    };
    match hash {
        REGISTER_END if handle != 0 => {
            let owner = resource.unwrap_or_else(|| Arc::from("?"));
            if let Ok(mut t) = TRACKED.lock() {
                t.insert(handle, owner);
            }
        }
        DELETE => {
            if let Ok(mut t) = TRACKED.lock() {
                t.remove(&handle);
            }
        }
        _ => {}
    }
}

/// A stopping resource's prompts: they are deleted on the next script tick.
pub fn resource_stopped(resource: &str) {
    let gone: Vec<i32> = match TRACKED.lock() {
        Ok(mut t) => {
            let gone: Vec<i32> =
                t.iter().filter(|(_, r)| &***r == resource).map(|(h, _)| *h).collect();
            for h in &gone {
                t.remove(h);
            }
            gone
        }
        Err(_) => return,
    };
    if !gone.is_empty()
        && let Ok(mut d) = TO_DELETE.lock()
    {
        d.extend(gone);
    }
}

/// Every active script tick, on the game's script thread, before client scripts run: deletes the
/// prompts of stopped resources and adds our group so the script prompts are drawn this frame.
pub fn tick() {
    let deletes: Vec<i32> = TO_DELETE.lock().map(|mut d| std::mem::take(&mut *d)).unwrap_or_default();
    for h in deletes {
        let _ = crate::native_table::invoke(DELETE, &[NativeArg::Int(i64::from(h))], false, 1);
    }
    let Some(g) = game() else {
        return;
    };
    let handles: Vec<i32> = match TRACKED.lock() {
        Ok(t) if !t.is_empty() => t.keys().copied().collect(),
        _ => return,
    };
    // SAFETY: the game's prompt lookup, found by its pattern; it takes any handle and answers 0
    // for one that is not a prompt.
    let lookup: LookupFn = unsafe { std::mem::transmute(g.lookup) };
    let mut live = 0usize;
    let mut gone = Vec::new();
    for h in handles {
        // SAFETY: on the game's script thread, as the natives call it.
        let p = unsafe { lookup(h) };
        if p == 0 || !crate::discovery::is_readable_range(p + P_GROUP, 4) {
            gone.push(h);
            continue;
        }
        // SAFETY: a live prompt object; the group field's offset was checked in the game's own
        // setter.
        unsafe { ((p + P_GROUP) as *mut u32).write(GROUP) };
        live += 1;
    }
    if !gone.is_empty()
        && let Ok(mut t) = TRACKED.lock()
    {
        for h in gone {
            t.remove(&h);
        }
    }
    if live > 0 {
        // SAFETY: every function was found by its pattern.
        unsafe { add_group(g) };
    }
}

/// Hands our group to the manager for this frame: a descriptor with our id, mode 2 (kept even
/// when no prompt is near), the local player as its owner and no title.
///
/// # Safety
/// On the game's script thread.
unsafe fn add_group(g: &Game) {
    // SAFETY: the game's globals, found through the code that reads them.
    let mgr = unsafe { (g.manager as *const usize).read() };
    let owner = unsafe { (g.local_player as *const usize).read() };
    if mgr == 0 || owner == 0 {
        return;
    }
    #[repr(C, align(16))]
    struct Buf<const N: usize>([u8; N]);
    let mut title = Buf::<0x20>([0; 0x20]);
    let mut src = Buf::<0x100>([0; 0x100]);
    let mut desc = Buf::<0x140>([0; 0x140]);
    let mut mode: i32 = 2;
    // SAFETY: the game's functions, called with buffers as large as its own callers use.
    unsafe {
        let str_make: StrMakeFn = std::mem::transmute(g.str_make);
        let str_free: StrFreeFn = std::mem::transmute(g.str_free);
        let make_desc: GroupDescFn = std::mem::transmute(g.group_desc);
        let add: AddGroupFn = std::mem::transmute(g.add_group);
        let title_ptr = title.0.as_mut_ptr() as usize;
        let desc_ptr = desc.0.as_mut_ptr() as usize;
        str_make(title_ptr, std::ptr::null(), 0);
        make_desc(
            desc_ptr,
            title_ptr,
            src.0.as_mut_ptr() as usize,
            GROUP,
            &mut mode,
            owner,
            0,
            0.0,
        );
        add(mgr, desc_ptr);
        str_free(desc_ptr + 0xE8);
        str_free(title_ptr);
    }
}

/// `UiPromptSetText(prompt, text)`: writes `text` (control characters dropped, at most
/// [`MAX_TEXT`] bytes) into the prompt. `Ok(false)` when it is not a prompt or prompts are off.
pub fn set_text(prompt: i64, text: &str) -> Result<bool, String> {
    if !crate::native_table::in_script_tick() {
        return Err("prompt words are set only during the script tick".to_owned());
    }
    let Ok(prompt) = i32::try_from(prompt) else {
        return Ok(false);
    };
    let Some(g) = game() else {
        return Ok(false);
    };
    let text = clean_text(text);
    // SAFETY: the game's functions found by their patterns, on the game's script thread (inside
    // the script tick).
    unsafe {
        let lookup: LookupFn = std::mem::transmute(g.lookup);
        let p = lookup(prompt);
        if p == 0 || !crate::discovery::is_readable_range(p + P_TEXT, P_GROUP + 4 - P_TEXT) {
            return Ok(false);
        }
        let str_make: StrMakeFn = std::mem::transmute(g.str_make);
        let str_free: StrFreeFn = std::mem::transmute(g.str_free);
        let rebuild: RebuildFn = std::mem::transmute(g.rebuild);
        str_free(p + P_TEXT);
        str_make(p + P_TEXT, text.as_ptr(), text.len() as i32);
        ((p + P_TEXT_HASH) as *mut u32).write(text_hash(&text));
        *((p + P_FLAGS) as *mut u8) |= 2;
        rebuild(p, 0);
    }
    Ok(true)
}

/// `text` without control characters, cut to [`MAX_TEXT`] bytes on a character boundary.
fn clean_text(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_TEXT {
            break;
        }
        out.push(c);
    }
    out
}

/// A hash of our own for the text field, never 0 (0 means "no text" to the game).
fn text_hash(text: &str) -> u32 {
    let mut h: u32 = 2_166_136_261;
    for b in text.bytes() {
        h = (h ^ u32::from(b)).wrapping_mul(16_777_619);
    }
    h | 1
}

/// After a call to `invoke`: what the prompt bookkeeping needs, with the calling resource.
pub fn after_call(hash: u64, args: &[NativeArg], result: &Result<NativeResult, String>) {
    if result.is_ok() && (hash == REGISTER_END || hash == DELETE) {
        note_call(hash, args, americasm_script_lua::calling_resource());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_is_in_the_signatures_file() {
        let toml = include_str!("../../../americasm-signatures.toml");
        for name in NAMES.iter().chain(&["script_handles_of_running", "script_thread_by_id"]) {
            assert!(toml.contains(&format!("name = \"{name}\"")), "{name} missing");
        }
    }

    #[test]
    fn text_is_cleaned_and_cut_on_a_character_boundary() {
        assert_eq!(clean_text("Pick\nthe lock"), "Pickthe lock");
        let long = "ł".repeat(100);
        let cut = clean_text(&long);
        assert!(cut.len() <= MAX_TEXT);
        assert!(cut.chars().all(|c| c == 'ł'));
    }

    #[test]
    fn the_text_hash_is_never_zero() {
        assert_ne!(text_hash(""), 0);
        assert_eq!(text_hash("a") & 1, 1);
    }

    #[test]
    fn prompts_are_kept_per_resource_and_dropped_when_it_stops() {
        note_call(REGISTER_END, &[NativeArg::Int(901)], Some(Arc::from("lockpick")));
        note_call(REGISTER_END, &[NativeArg::Int(902)], Some(Arc::from("other")));
        resource_stopped("lockpick");
        let t = TRACKED.lock().unwrap();
        assert!(!t.contains_key(&901));
        assert!(t.contains_key(&902));
        drop(t);
        assert!(TO_DELETE.lock().unwrap().contains(&901));
        note_call(DELETE, &[NativeArg::Int(902)], None);
        assert!(!TRACKED.lock().unwrap().contains_key(&902));
    }
}
