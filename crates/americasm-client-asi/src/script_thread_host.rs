//! A game script thread to own what a client script makes.
//!
//! Some natives file what they make under the game script that is running: an interaction
//! prompt (`UiPromptRegisterBegin`) or a scripted camera (`CreateCamera`) goes into that script's
//! list of handles. The game finds the script through a slot in its thread-local block, which
//! holds the running script's entry, and that entry names its thread (`[entry + 8]`) only while
//! the script runs. Client scripts call natives between game script runs, when neither is set,
//! and such a native then reads through a null pointer and the game closes.
//!
//! The script run call site already hooked in multiplayer (`scr_thread_run_call_site`) sees the
//! slot just filled. [`note_running`] keeps the first allowed script the game finds a handle
//! list for, with its thread and id. [`with_owner`] checks through the game's own lookup that
//! the script still lives, then fills the slot and names the thread in the entry, as a run does,
//! for the length of one call to a native in [`needs_owner`], and puts both back. What the native
//! made lives as long as that game script does; prompts are also deleted when their resource
//! stops.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The natives that file what they make under the running game script thread.
const OWNED_NATIVES: [u64; 6] = [
    0xA5AE_6BE6_FB06_821B, // UiPromptRegisterBegin
    0x15B9_93B9_A832_0786, // CreateCamera
    0xD81D_29F4_6746_6460, // CreateCameraWithParams
    0x2802_AEBA_B198_1F49, // DestroyCam
    0x389B_C6BE_95B2_DDB0, // LoadCameraDataDict
    0x6C6C_9CD4_8674_1BC3, // UnloadCameraDataDict
];

/// Bytes before the hooked call that read and write the slot:
/// `mov rax, gs:[0x58]; mov r14, [rax]; mov r12, [r14 + disp32]; mov [r14 + disp32], rsi`.
const SITE_PREFIX: [u8; 12] = [
    0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0x00, 0x00, 0x00, 0x4C, 0x8B, 0x30,
];
/// The same read where the game's host replaced `mov rax, gs:[0x58]` with a call to its own
/// thread-local getter and a 4-byte nop: `call rel32; nop dword [rax + 0]; mov r14, [rax]`.
const HOSTED_TAIL: [u8; 7] = [0x0F, 0x1F, 0x40, 0x00, 0x4C, 0x8B, 0x30];
/// Where the call sits after the start of [`SITE_PREFIX`].
const SITE_CALL_OFFSET: usize = 26;
/// The script id in a thread, which the game reads through the slot (`[[slot] + 8] + 0x348`).
const THREAD_ID_OFF: usize = 0x348;
/// The slot's offset in the game's thread-local block; `0` until read from the call site.
static SLOT_OFF: AtomicUsize = AtomicUsize::new(0);
/// The host's thread-local getter (returns what `gs:[0x58]` would), when it replaced that read;
/// `0` to read `gs:[0x58]` itself.
static TLS_GETTER: AtomicUsize = AtomicUsize::new(0);
/// The thread that owns what client scripts make; `0` until a script ran. Kept while it lives,
/// so made things stay under one script; client scripts run before the game's scripts in a tick.
static OWNER: AtomicUsize = AtomicUsize::new(0);
/// The owner's thread and script id, read in the hook where the game reads them, so later
/// checks go through the game's own lookup instead of reading its pool memory.
static OWNER_THREAD: AtomicUsize = AtomicUsize::new(0);
static OWNER_ID: AtomicUsize = AtomicUsize::new(0);

/// Whether `hash` files what it makes under the running game script thread.
pub fn needs_owner(hash: u64) -> bool {
    OWNED_NATIVES.contains(&hash)
}

/// The slot offset written by the code before the call at `call_site`, when that code is the
/// expected one.
///
/// # Safety
/// `call_site` must point into the game image with at least [`SITE_CALL_OFFSET`] readable bytes
/// before it.
pub unsafe fn read_slot_offset(call_site: usize) -> Option<usize> {
    let start = call_site.checked_sub(SITE_CALL_OFFSET)?;
    // SAFETY: the caller guarantees these bytes are readable.
    let code = unsafe { std::slice::from_raw_parts(start as *const u8, SITE_CALL_OFFSET) };
    let (off, getter_rel) = slot_from_code(code)?;
    let getter = getter_rel.map_or(0, |rel| (start as i64 + 5 + i64::from(rel)) as usize);
    TLS_GETTER.store(getter, Ordering::Release);
    Some(off)
}

/// The offset in `code` (the [`SITE_CALL_OFFSET`] bytes before the call), when the read and the
/// write name the same slot.
pub fn slot_offset_from_code(code: &[u8]) -> Option<usize> {
    slot_from_code(code).map(|(off, _)| off)
}

/// The slot offset, and the relative target of the host's thread-local getter when the code
/// calls one in place of reading `gs:[0x58]`.
fn slot_from_code(code: &[u8]) -> Option<(usize, Option<i32>)> {
    if code.len() != SITE_CALL_OFFSET {
        return None;
    }
    let getter = if code[..12] == SITE_PREFIX {
        None
    } else if code[0] == 0xE8 && code[5..12] == HOSTED_TAIL {
        Some(i32::from_le_bytes(code[1..5].try_into().ok()?))
    } else {
        return None;
    };
    // mov r12, [r14 + disp32] = 4D 8B A6 d32; mov [r14 + disp32], rsi = 49 89 B6 d32
    if code[12..15] != [0x4D, 0x8B, 0xA6] || code[19..22] != [0x49, 0x89, 0xB6] {
        return None;
    }
    let read = u32::from_le_bytes(code[15..19].try_into().ok()?);
    let write = u32::from_le_bytes(code[22..26].try_into().ok()?);
    (read == write && read != 0 && read < 0x1_0000).then_some((read as usize, getter))
}

/// The bytes before the call at `call_site` in hex, for the log when they are not the expected
/// ones.
pub fn code_before_hex(call_site: usize) -> String {
    let Some(start) = call_site.checked_sub(SITE_CALL_OFFSET + 16) else {
        return String::new();
    };
    if !crate::discovery::is_readable_range(start, SITE_CALL_OFFSET + 16) {
        return "unreadable".to_owned();
    }
    // SAFETY: readable, checked just above.
    let code = unsafe { std::slice::from_raw_parts(start as *const u8, SITE_CALL_OFFSET + 16) };
    code.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// Remembers the slot offset found at the hooked call site.
pub fn set_slot_offset(off: usize) {
    SLOT_OFF.store(off, Ordering::Release);
}

/// From the script run hook, for a script that is allowed to run: the thread in the slot now.
pub fn note_running() {
    if OWNER.load(Ordering::Acquire) != 0 {
        return;
    }
    let off = SLOT_OFF.load(Ordering::Acquire);
    if off == 0 {
        return;
    }
    // SAFETY: on the game thread inside the script run hook, the slot was just written.
    let read = unsafe { slot_ptr(off) }.map(|p| unsafe { p.read() });
    let Some(entry) = read else {
        return;
    };
    if entry == 0 {
        return;
    }
    // The slot holds this script now: keep it only if the game would find a handle list for it.
    // SAFETY: on the game thread inside the script run hook, as the game's natives call it.
    if !entry_readable(entry) || !unsafe { handles_of_running() }.is_some_and(|h| h != 0) {
        return;
    }
    // SAFETY: readable, checked just above.
    let thread = unsafe { ((entry + 8) as *const usize).read() };
    // SAFETY: as above.
    let id = unsafe { ((thread + THREAD_ID_OFF) as *const u32).read() } as usize;
    OWNER_THREAD.store(thread, Ordering::Release);
    OWNER_ID.store(id, Ordering::Release);
    OWNER.store(entry, Ordering::Release);
    crate::diag_log::log("script_thread_host", &format!("owner script id {id}"));
}

/// Calls `f` with the owner in the slot when `hash` needs one, and puts back what was there.
/// Without an owner, or when the game no longer finds a handle list for it, such a native is
/// refused rather than called.
pub fn with_owner<R>(hash: u64, f: impl FnOnce() -> R) -> Result<R, String> {
    if !needs_owner(hash) {
        return Ok(f());
    }
    let refused = || {
        format!(
            "native 0x{hash:016x} needs a running game script to own what it makes, and none runs"
        )
    };
    let off = SLOT_OFF.load(Ordering::Acquire);
    let owner = OWNER.load(Ordering::Acquire);
    // The game still knows that script by its id: the entry and its thread are live.
    // SAFETY: the game's own lookup by id, no memory of ours read.
    let found = unsafe { thread_by_id(OWNER_ID.load(Ordering::Acquire)) };
    if off == 0 || owner == 0 || found.is_none_or(|t| t != OWNER_THREAD.load(Ordering::Acquire)) {
        OWNER.store(0, Ordering::Release);
        return Err(refused());
    }
    // SAFETY: on the game's script thread, between script runs (natives only run in the tick).
    let Some(slot) = (unsafe { slot_ptr(off) }) else {
        return Err("the game's thread-local block is not readable".to_owned());
    };
    // The entry names its thread only while that script runs (`[entry + 8]`, 0 between runs):
    // name it again for this call, as a run would.
    let thread = OWNER_THREAD.load(Ordering::Acquire);
    if !readable_now(owner, 0x10) {
        OWNER.store(0, Ordering::Release);
        return Err(refused());
    }
    let named = (owner + 8) as *mut usize;
    // SAFETY: readable checked above; the game's own entry, written by the game the same way.
    let was_named = unsafe { named.read() };
    if was_named != 0 && was_named != thread {
        return Err(refused());
    }
    // SAFETY: `slot` is this thread's own slot, read and written only on this thread.
    let saved = unsafe { slot.read() };
    unsafe { slot.write(owner) };
    // SAFETY: as above.
    unsafe { named.write(thread) };
    let put_back = || {
        // SAFETY: as above.
        unsafe {
            named.write(was_named);
            slot.write(saved);
        }
    };
    // SAFETY: the owner is in the slot, as when the game's own scripts call these natives.
    if !unsafe { handles_of_running() }.is_some_and(|h| h != 0) {
        put_back();
        // That script ended: the next one to run is kept in its place.
        OWNER.store(0, Ordering::Release);
        return Err(refused());
    }
    let out = f();
    put_back();
    Ok(out)
}

/// The game's script lookup by id (`u32 -> thread*`, null when there is none).
fn lookup_fn() -> Option<usize> {
    static FN: OnceLock<Option<usize>> = OnceLock::new();
    resolved(&FN, "script_thread_by_id")
}

/// The thread the game finds for script `id`, or `None` when the lookup was not found.
///
/// # Safety
/// On a game thread.
unsafe fn thread_by_id(id: usize) -> Option<usize> {
    let at = lookup_fn()?;
    let id = u32::try_from(id).ok()?;
    // SAFETY: the game's own lookup, one u32 argument, takes its own lock.
    Some(unsafe { std::mem::transmute::<usize, unsafe extern "C" fn(u32) -> usize>(at)(id) })
}

/// The address of pattern `name` from `americasm-signatures.toml`, kept in `cell` once the
/// patterns were resolved (asked again while they are not).
fn resolved(cell: &OnceLock<Option<usize>>, name: &str) -> Option<usize> {
    if let Some(at) = cell.get() {
        return *at;
    }
    let map = crate::discovery::last_resolved_symbol_map();
    if map.is_empty() {
        return None;
    }
    let (base, _) = crate::crash::title_span()?;
    let at = map.get(name).map(|rva| base + rva);
    crate::diag_log::log(
        "script_thread_host",
        &format!("{name} {}", if at.is_some() { "found" } else { "not found: client scripts cannot make prompts or cameras" }),
    );
    *cell.get_or_init(|| at)
}

/// Whether a slot entry and the thread it points to (`[entry + 8]`) can be read where the game
/// reads them.
fn entry_readable(entry: usize) -> bool {
    if !readable_now(entry, 0x10) {
        return false;
    }
    // SAFETY: readable, checked above.
    let thread = unsafe { ((entry + 8) as *const usize).read() };
    thread != 0 && readable_now(thread, THREAD_ID_OFF + 4)
}

/// Whether `[addr, addr + len)` is committed and readable now, asked of the system each time:
/// the shared page cache is per thread and can hold an older answer for these pool pages.
#[cfg(all(target_arch = "x86_64", windows))]
fn readable_now(addr: usize, len: usize) -> bool {
    use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEMORY_BASIC_INFORMATION, VirtualQuery};
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    let mut cursor = addr;
    while cursor < end {
        // SAFETY: zeroed is a valid MEMORY_BASIC_INFORMATION; VirtualQuery only writes it.
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: querying an address is always allowed; the size passed is the struct's.
        let got = unsafe {
            VirtualQuery(cursor as *const _, &mut info, std::mem::size_of::<MEMORY_BASIC_INFORMATION>())
        };
        if got == 0 || info.State != MEM_COMMIT || !crate::discovery::is_readable_protect(info.Protect) {
            return false;
        }
        let region_end = (info.BaseAddress as usize).saturating_add(info.RegionSize);
        if region_end <= cursor {
            return false;
        }
        cursor = region_end;
    }
    addr != 0 && len != 0
}

#[cfg(not(all(target_arch = "x86_64", windows)))]
fn readable_now(_addr: usize, _len: usize) -> bool {
    false
}

/// The game's getter for the handle list of the script in the slot (`[thread + 0x378]`, found
/// by the script's id); null for a script that keeps none, and the natives then read through it.
fn handles_fn() -> Option<usize> {
    static FN: OnceLock<Option<usize>> = OnceLock::new();
    resolved(&FN, "script_handles_of_running")
}

/// The handle list the game finds for the script in the slot (`0` for none), or `None` when the
/// getter was not found.
///
/// # Safety
/// On the game's script thread with a live entry (or none) in the slot.
unsafe fn handles_of_running() -> Option<usize> {
    let at = handles_fn()?;
    // SAFETY: the game's own getter, no arguments; the caller keeps the slot valid.
    Some(unsafe { std::mem::transmute::<usize, unsafe extern "C" fn() -> usize>(at)() })
}

/// This thread's slot in the game's thread-local block.
///
/// # Safety
/// On a game thread, whose first thread-local block is the game's.
#[cfg(all(target_arch = "x86_64", windows))]
unsafe fn slot_ptr(off: usize) -> Option<*mut usize> {
    let getter = TLS_GETTER.load(Ordering::Acquire);
    let tls: usize = if getter != 0 {
        // SAFETY: the host's getter, called by the game in the same place with no arguments; it
        // answers what `gs:[0x58]` would.
        unsafe { std::mem::transmute::<usize, unsafe extern "C" fn() -> usize>(getter)() }
    } else {
        let tls: usize;
        // SAFETY: gs:[0x58] is the thread environment block's thread-local storage pointer.
        unsafe { std::arch::asm!("mov {}, gs:[0x58]", out(reg) tls, options(nostack, readonly, preserves_flags)) };
        tls
    };
    if tls == 0 || !crate::discovery::is_readable_range(tls, 8) {
        return None;
    }
    // SAFETY: readable checked above.
    let block = unsafe { (tls as *const usize).read() };
    let slot = block.checked_add(off)?;
    (block != 0 && crate::discovery::is_readable_range(slot, 8)).then_some(slot as *mut usize)
}

#[cfg(not(all(target_arch = "x86_64", windows)))]
unsafe fn slot_ptr(_off: usize) -> Option<*mut usize> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(read: u32, write: u32) -> Vec<u8> {
        let mut c = SITE_PREFIX.to_vec();
        c.extend([0x4D, 0x8B, 0xA6]);
        c.extend(read.to_le_bytes());
        c.extend([0x49, 0x89, 0xB6]);
        c.extend(write.to_le_bytes());
        c
    }

    #[test]
    fn the_slot_offset_is_read_from_the_code_before_the_call() {
        assert_eq!(slot_offset_from_code(&site(0x1478, 0x1478)), Some(0x1478));
    }

    #[test]
    fn a_host_that_replaced_the_read_with_a_call_is_followed() {
        let mut c = site(0x1478, 0x1478);
        c[..9].copy_from_slice(&[0xE8, 0xC6, 0xDF, 0x20, 0xFC, 0x0F, 0x1F, 0x40, 0x00]);
        assert_eq!(slot_from_code(&c), Some((0x1478, Some(-0x3df_203a))));
    }

    #[test]
    fn other_code_gives_no_slot() {
        assert_eq!(slot_offset_from_code(&site(0x1478, 0x1480)), None);
        assert_eq!(slot_offset_from_code(&site(0, 0)), None);
        let mut c = site(0x1478, 0x1478);
        c[5] = 0x60;
        assert_eq!(slot_offset_from_code(&c), None);
        assert_eq!(slot_offset_from_code(&c[..20]), None);
    }

    #[test]
    fn only_the_natives_that_file_under_a_script_need_an_owner() {
        assert!(needs_owner(0xA5AE_6BE6_FB06_821B));
        assert!(needs_owner(0x15B9_93B9_A832_0786));
        assert!(!needs_owner(0x6B5F_7DA7_4ACA_D48B));
    }

    #[test]
    fn a_native_needing_no_owner_is_called_as_is() {
        assert_eq!(with_owner(0x6B5F_7DA7_4ACA_D48B, || 5), Ok(5));
    }

    #[test]
    fn without_an_owner_such_a_native_is_refused_not_called() {
        let mut called = false;
        assert!(with_owner(0xA5AE_6BE6_FB06_821B, || called = true).is_err());
        assert!(!called);
    }
}
