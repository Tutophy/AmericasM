//! Code patching for the custom station: a code page within rel32 reach of the game image,
//! entry detours with a trampoline, whole-function replacement and a vtable slot swap.
//!
//! Adapted from GTA-VI-Spotify-Radio (MIT, Copyright (c) 2026 c4k3ss); see
//! THIRD_PARTY_NOTICES.md. Every patch first checks the bytes it replaces, so another build or
//! another mod's hook at the same place leaves the game untouched.

use std::sync::atomic::{AtomicUsize, Ordering};

use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_FREE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE,
    PAGE_READWRITE, VirtualAlloc, VirtualProtect, VirtualQuery,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// Code space on one page near the image: trampolines and entry thunks are written one after
/// the other, 16-byte aligned.
pub struct CodePage {
    at: usize,
    end: usize,
}

impl CodePage {
    /// One read-write-execute page in the first free region after the image, so `jmp rel32`
    /// from the image reaches it.
    pub fn near(image: usize) -> Option<Self> {
        // SAFETY: VirtualQuery and VirtualAlloc only inspect and reserve address space.
        unsafe {
            let mut a = image;
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            while a < image + 0x7000_0000 {
                if VirtualQuery(
                    a as *const _,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                ) == 0
                {
                    return None;
                }
                let b = mbi.BaseAddress as usize;
                if mbi.State == MEM_FREE && mbi.RegionSize >= 0x20000 {
                    let want = (b + 0xffff) & !0xffff;
                    let p = VirtualAlloc(
                        want as *const _,
                        0x1000,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_EXECUTE_READWRITE,
                    );
                    if !p.is_null() {
                        let at = p as usize;
                        return Some(Self { at, end: at + 0x1000 });
                    }
                }
                a = b + mbi.RegionSize;
            }
            None
        }
    }

    /// Copies `code` to the page; returns where it went.
    fn put(&mut self, code: &[u8]) -> Result<usize, String> {
        let here = self.at;
        let next = here + ((code.len() + 15) & !15);
        if next > self.end {
            return Err("the code page is full".to_owned());
        }
        // SAFETY: `here..next` lies inside our own committed RWX page.
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), here as *mut u8, code.len()) };
        self.at = next;
        Ok(here)
    }
}

/// A fresh read-write page of our own (station copy, wheel row, text objects). Never freed: the
/// game may hold pointers into it for the rest of the process.
pub fn data_page() -> Option<usize> {
    alloc(0x1000)
}

/// `size` fresh zeroed read-write bytes of our own, never freed (as [`data_page`]).
pub fn alloc(size: usize) -> Option<usize> {
    // SAFETY: allocates new memory; nothing else is touched.
    let p = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    (!p.is_null()).then_some(p as usize)
}

/// `jmp rel32` from `site` to `target`, padded with `nop` to `len` bytes.
pub fn jmp_rel32(site: usize, target: usize, len: usize) -> Vec<u8> {
    let rel = (target as i64 - (site as i64 + 5)) as i32;
    let mut b = vec![0xe9u8];
    b.extend_from_slice(&rel.to_le_bytes());
    while b.len() < len {
        b.push(0x90);
    }
    b
}

/// `mov rax, target; jmp rax`.
fn abs_thunk(target: usize) -> Vec<u8> {
    let mut t = vec![0x48, 0xb8];
    t.extend_from_slice(&(target as u64).to_le_bytes());
    t.extend_from_slice(&[0xff, 0xe0]);
    t
}

/// Writes `new` over `expect` at `site` (same length). Bytes that fit in one aligned 8-byte
/// word go in with one compare-exchange, so the write is never torn.
///
/// # Safety
/// `site..site + new.len()` must be code of the game image.
unsafe fn patch(site: usize, expect: &[u8], new: &[u8]) -> Result<(), String> {
    use std::sync::atomic::AtomicU64;
    let n = new.len();
    // SAFETY: the caller names mapped game code.
    let cur = unsafe { std::slice::from_raw_parts(site as *const u8, n) }.to_vec();
    if cur == new {
        return Ok(());
    }
    if cur != expect {
        return Err(format!("unexpected bytes {cur:02x?} at {site:#x}"));
    }
    let mut old = 0u32;
    // SAFETY: changes the protection of game code we are about to patch.
    if unsafe { VirtualProtect(site as *const _, n, PAGE_EXECUTE_READWRITE, &mut old) } == 0 {
        return Err("VirtualProtect failed".to_owned());
    }
    let (word, at) = (site & !7, site & 7);
    let mut res = Ok(());
    if n > 0 && at + n <= 8 {
        // SAFETY: the aligned word holding the bytes is mapped and now writable.
        let w = unsafe { &*(word as *const AtomicU64) };
        let mut was = w.load(Ordering::SeqCst);
        loop {
            let mut b = was.to_le_bytes();
            if b[at..at + n] != *expect {
                res = Err("the bytes changed meanwhile".to_owned());
                break;
            }
            b[at..at + n].copy_from_slice(new);
            match w.compare_exchange(was, u64::from_le_bytes(b), Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break,
                Err(now) => was = now,
            }
        }
    } else {
        // SAFETY: as above.
        unsafe { std::ptr::copy_nonoverlapping(new.as_ptr(), site as *mut u8, n) };
    }
    let mut tmp = 0u32;
    // SAFETY: restores the protection set above; flushes our own change.
    unsafe {
        VirtualProtect(site as *const _, n, old, &mut tmp);
        FlushInstructionCache(GetCurrentProcess(), site as *const _, n);
    }
    res
}

/// Detours the function at `site`, whose first bytes are `prologue` (whole instructions that do
/// not depend on where they run), into `hook_fn`. A trampoline (the moved prologue, then a jump
/// back) is stored in `orig` before the jump goes in, so the hook can call the game's own code.
///
/// # Safety
/// `site` must be the start of a game function matching `prologue`; `hook_fn` must have the
/// function's signature.
pub unsafe fn detour(
    page: &mut CodePage,
    site: usize,
    prologue: &[u8],
    hook_fn: usize,
    orig: &AtomicUsize,
) -> Result<(), String> {
    // SAFETY: as for this function.
    unsafe { detour_inner(page, site, prologue, hook_fn, orig, false) }
}

/// [`detour`] for a function of at most two arguments whose hook takes a third: the return
/// address of the game's call (`mov r8, [rsp]` before the jump to the hook).
///
/// # Safety
/// As for [`detour`]; `hook_fn` takes the function's two arguments and then the return address.
pub unsafe fn detour_with_caller(
    page: &mut CodePage,
    site: usize,
    prologue: &[u8],
    hook_fn: usize,
    orig: &AtomicUsize,
) -> Result<(), String> {
    // SAFETY: as for this function.
    unsafe { detour_inner(page, site, prologue, hook_fn, orig, true) }
}

unsafe fn detour_inner(
    page: &mut CodePage,
    site: usize,
    prologue: &[u8],
    hook_fn: usize,
    orig: &AtomicUsize,
    pass_caller: bool,
) -> Result<(), String> {
    if !crate::discovery::is_readable_range(site, prologue.len()) {
        return Err(format!("{site:#x} is not readable"));
    }
    // SAFETY: just checked readable.
    let cur = unsafe { std::slice::from_raw_parts(site as *const u8, prologue.len()) };
    if cur != prologue {
        return Err(format!(
            "{site:#x} starts with {cur:02x?}, not the expected prologue (another build or another hook)"
        ));
    }
    let mut tramp = prologue.to_vec();
    tramp.extend_from_slice(&[0xff, 0x25, 0, 0, 0, 0]);
    tramp.extend_from_slice(&((site + prologue.len()) as u64).to_le_bytes());
    let tramp = page.put(&tramp)?;
    let mut entry = Vec::new();
    if pass_caller {
        entry.extend_from_slice(&[0x4c, 0x8b, 0x04, 0x24]); // mov r8, [rsp]
    }
    entry.extend_from_slice(&abs_thunk(hook_fn));
    let thunk = page.put(&entry)?;
    orig.store(tramp, Ordering::SeqCst);
    // SAFETY: the caller vouches for the site; the bytes were checked above.
    unsafe { patch(site, prologue, &jmp_rel32(site, thunk, prologue.len())) }
}

/// Replaces the whole function at `site` (`len` bytes, checked against their BLAKE3 hash) by
/// `hook_fn`, which must do everything the function did. Only its first 5 bytes change.
///
/// # Safety
/// As for [`detour`].
pub unsafe fn replace(
    page: &mut CodePage,
    site: usize,
    len: usize,
    hash: &[u8; 32],
    hook_fn: usize,
) -> Result<(), String> {
    if len < 5 || !crate::discovery::is_readable_range(site, len) {
        return Err(format!("{site:#x} is not readable"));
    }
    // SAFETY: just checked readable.
    let body = unsafe { std::slice::from_raw_parts(site as *const u8, len) }.to_vec();
    if blake3::hash(&body).as_bytes() != hash {
        return Err(format!(
            "{site:#x} is not the expected function (another build or another hook)"
        ));
    }
    let thunk = page.put(&abs_thunk(hook_fn))?;
    // SAFETY: as above.
    unsafe { patch(site, &body[..5], &jmp_rel32(site, thunk, 5)) }
}

/// Points a vtable slot at `new` if it still holds `expect`.
///
/// # Safety
/// `slot` must be a vtable entry of the game image.
pub unsafe fn swap_slot(slot: usize, expect: usize, new: usize) -> Result<(), String> {
    if !crate::discovery::is_readable_range(slot, 8) {
        return Err(format!("{slot:#x} is not readable"));
    }
    // SAFETY: just checked readable.
    let cur = unsafe { std::ptr::read_volatile(slot as *const usize) };
    if cur != expect {
        return Err(format!("the slot at {slot:#x} holds {cur:#x}, not the game's function"));
    }
    let mut old = 0u32;
    // SAFETY: makes the vtable entry writable, writes one pointer, puts the protection back.
    unsafe {
        if VirtualProtect(slot as *const _, 8, PAGE_READWRITE, &mut old) == 0 {
            return Err("VirtualProtect failed".to_owned());
        }
        std::ptr::write_volatile(slot as *mut usize, new);
        let mut tmp = 0u32;
        VirtualProtect(slot as *const _, 8, old, &mut tmp);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    type F = extern "system" fn(u32) -> u32;
    /// push r15; push r14; push r13
    const PRO: [u8; 6] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x55];
    /// pop r13; pop r14; pop r15; lea eax, [rcx+1000]; ret
    const BODY: [u8; 13] = [
        0x41, 0x5d, 0x41, 0x5e, 0x41, 0x5f, 0x8d, 0x81, 0xe8, 0x03, 0, 0, 0xc3,
    ];

    static ORIG: AtomicUsize = AtomicUsize::new(0);
    extern "system" fn ours(x: u32) -> u32 {
        if x == 7 {
            return 42;
        }
        // SAFETY: ORIG holds the trampoline with this signature.
        let f: F = unsafe { std::mem::transmute(ORIG.load(Ordering::SeqCst)) };
        f(x)
    }
    extern "system" fn plus_2000(x: u32) -> u32 {
        x + 2000
    }

    fn call(site: usize, x: u32) -> u32 {
        // SAFETY: the test wrote a function with this signature at `site`.
        let f: F = unsafe { std::mem::transmute(site) };
        f(x)
    }

    #[test]
    fn functions_are_detoured_replaced_and_refused_when_they_differ() {
        let mut page = CodePage::near(data_page().unwrap()).expect("code page");
        let mut game = CodePage::near(data_page().unwrap()).expect("game page");
        let mut body = PRO.to_vec();
        body.extend_from_slice(&BODY);
        let f1 = game.put(&body).unwrap();
        let f2 = game.put(&body).unwrap();
        let f3 = game.put(&body).unwrap();
        assert_eq!(call(f1, 5), 1005);
        // SAFETY: f1..f3 are functions the test wrote.
        unsafe {
            detour(&mut page, f1, &PRO, ours as *const () as usize, &ORIG).expect("detour");
            assert_eq!((call(f1, 7), call(f1, 5)), (42, 1005));
            let hash = *blake3::hash(&body).as_bytes();
            replace(&mut page, f2, body.len(), &hash, plus_2000 as *const () as usize)
                .expect("replace");
            assert_eq!(call(f2, 5), 2005);
            // A function that differs is left alone.
            std::ptr::write((f3 + body.len() - 1) as *mut u8, 0xc3);
            std::ptr::write((f3 + 7) as *mut u8, 0x5c);
            assert!(replace(&mut page, f3, body.len(), &hash, plus_2000 as *const () as usize).is_err());
            assert!(detour(&mut page, f2, &PRO, ours as *const () as usize, &ORIG).is_err());
        }
    }

    #[test]
    fn a_vtable_slot_is_swapped_only_from_the_expected_value() {
        let slot = data_page().unwrap();
        // SAFETY: our own page.
        unsafe {
            std::ptr::write(slot as *mut usize, 0x1234);
            assert!(swap_slot(slot, 0x9999, 0x5678).is_err());
            swap_slot(slot, 0x1234, 0x5678).unwrap();
            assert_eq!(std::ptr::read(slot as *const usize), 0x5678);
        }
    }
}
