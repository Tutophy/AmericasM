//! The server's station on the radio wheel: a copy of an idle game station (VCRR) in a page of
//! our own, inserted at the end of the wheel, with a wheel row and a name of its own.
//!
//! Layout and method for build 1.0.2.1 from GTA-VI-Spotify-Radio (MIT, Copyright (c) 2026
//! c4k3ss); see THIRD_PARTY_NOTICES.md.
//!
//! - The wheel's UI table (radio object +8, rows `{u32 hash, u32 text key, u64 icon key, u32,
//!   u32}`, u16 count at +0x10) is full. Its only reader is the row scan at image+0x2462970
//!   `(rows, u16 count, hash, out)`; ours does the same scan and answers our hash with our row.
//!   Nothing of the game's table is written. The row reuses the template's icon.
//! - The text lookup (image+0x37580d0 `(ctx, key, flag, out) -> text object`) answers our name
//!   key with a text object of ours. The song title and artist helpers (image+0x4c0bbd0 and
//!   image+0x4c0bd00) answer our keys while the player's radio is tuned to our station, so the
//!   carrier song's own name never shows.

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use super::game::*;
use super::patch::{self, CodePage};

/// Our station's name hash (`joaat("americasm_radio_custom")`).
pub const STATION_HASH: u32 = americasm_scripting::CUSTOM_RADIO_STATION_HASH;
/// The station copied: VCRR.
const TEMPLATE: u32 = 0xa7e5_57a1;
/// Our wheel row's text key.
const NAME_KEY: u32 = joaat_const(b"americasm_radio_name");
const TITLE_KEY: u32 = joaat_const(b"americasm_radio_title");
const ARTIST_KEY: u32 = joaat_const(b"americasm_radio_artist");
/// Each name change gets a fresh key (the wheel reads a key's text once): base + generation.
const NKEYS: u32 = 64;

const ST_SIZE: usize = 0x670;
const AS_OFF: usize = 0x700;
const AS_MAX: usize = 0x400;
const ST_SLOT: usize = 0x61c;
const O_TAB: usize = 0x8;
const O_TAB_CNT: usize = 0x10;
const ROW_SIZE: usize = 0x18;
/// Text key the scan gives a hash without a row.
const NO_TEXT: u32 = 0xa4cb_4487;

const FN_ROW_SCAN: usize = 0x246_2970;
const ROW_SCAN_LEN: usize = 57;
/// BLAKE3 of the row scan's 57 bytes on build 1.0.2.1.
const ROW_SCAN_HASH: [u8; 32] = [
    0x7f, 0x8b, 0x15, 0x41, 0x08, 0xf0, 0xb2, 0xfc, 0xce, 0xd0, 0xea, 0xc0, 0xcf, 0x0d, 0x31, 0xaa,
    0xb3, 0xa3, 0x82, 0x44, 0xb3, 0x32, 0x8a, 0xd2, 0xc7, 0xef, 0x0c, 0xf9, 0x13, 0x0b, 0x75, 0x5b,
];
const FN_TEXT_RESOLVE: usize = 0x375_80d0;
const FN_TITLE_KEY: usize = 0x4c0_bbd0;
const FN_ARTIST_KEY: usize = 0x4c0_bd00;
/// push r15; push r14; push r13
const PRO_RESOLVE: [u8; 6] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x55];
/// push rsi; sub rsp, 0x50
const PRO_KEY: [u8; 5] = [0x56, 0x48, 0x83, 0xec, 0x50];
/// The game's text object vtable and its first entry: the build check for our text objects.
const VT_TEXT: usize = 0x650_1a20;
const VT_TEXT_FIRST: usize = 0x375_6740;

/// Longest text we show (bytes, with the terminating zero).
pub const TEXT_MAX: usize = 0x100;
// Our data page: text objects {vtable, char*} at +0/+0x10/+0x20, generation at +0x40, the three
// texts from +0x100.
const D_NAME_OBJ: usize = 0x00;
const D_TITLE_OBJ: usize = 0x10;
const D_ARTIST_OBJ: usize = 0x20;
const D_GEN: usize = 0x40;
const D_NAME: usize = 0x100;
const D_TITLE: usize = 0x200;
const D_ARTIST: usize = 0x300;

/// Our station copy (0 = none yet).
pub static CLONE: AtomicUsize = AtomicUsize::new(0);
static IMAGE: AtomicUsize = AtomicUsize::new(0);
static ROW: AtomicUsize = AtomicUsize::new(0);
static DATA: AtomicUsize = AtomicUsize::new(0);
static MODEL_NAME_KEY: AtomicU32 = AtomicU32::new(0);
/// The template's icon key, our row's until a picture of the server's is on the wheel.
static TEMPLATE_ICON: AtomicUsize = AtomicUsize::new(0);
static ORIG_RESOLVE: AtomicUsize = AtomicUsize::new(0);
static ORIG_TITLE: AtomicUsize = AtomicUsize::new(0);
static ORIG_ARTIST: AtomicUsize = AtomicUsize::new(0);

/// joaat at compile time (lower-case ASCII input).
pub const fn joaat_const(s: &[u8]) -> u32 {
    let mut h: u32 = 0;
    let mut i = 0;
    while i < s.len() {
        h = h.wrapping_add(s[i].to_ascii_lowercase() as u32);
        h = h.wrapping_add(h << 10);
        h ^= h >> 6;
        i += 1;
    }
    h = h.wrapping_add(h << 3);
    h ^= h >> 11;
    h.wrapping_add(h << 15)
}

fn find_in_list(r: usize, hash: u32) -> Option<(usize, usize)> {
    let n = station_count(r)? as usize;
    (0..n.min(MAX_STATIONS))
        .filter_map(|i| Some((i, station_at(r, i)?)))
        .find(|&(_, s)| s != 0 && station_hash(s) == Some(hash))
}

/// The station list is filled and holds the template in the layout we copy, and the wheel's
/// UI table has the template's row.
pub fn ready(r: usize) -> bool {
    let (Some(count), Some(wheel)) = (station_count(r), wheel_count(r)) else {
        return false;
    };
    if !(100..255).contains(&count) || !(20..=24).contains(&wheel) {
        return false;
    }
    if find_in_list(r, STATION_HASH).is_none() {
        let Some((_, tpl)) = find_in_list(r, TEMPLATE) else {
            return false;
        };
        if !template_layout(tpl) {
            return false;
        }
    }
    template_row(r).is_some()
}

fn template_layout(tpl: usize) -> bool {
    rq(tpl) == Some(tpl)
        && rq(tpl + 0x18) == Some(tpl + 0x20)
        && rq(tpl + 0x190) == Some(tpl + 0x198)
        && rq(tpl + 0x268) == Some(tpl + 0x270)
        && rq(tpl + ST_ASSET).is_some_and(|a| a != 0)
        && crate::discovery::is_readable_range(tpl, ST_SIZE)
}

fn template_row(r: usize) -> Option<usize> {
    let tab = rq(r + O_TAB)?;
    let n = (rd(r + O_TAB_CNT)? & 0xffff) as usize;
    if tab == 0 || !crate::discovery::is_readable_range(tab, n * ROW_SIZE) {
        return None;
    }
    (0..n)
        .map(|i| tab + i * ROW_SIZE)
        .find(|&e| rd(e) == Some(TEMPLATE))
}

#[inline]
unsafe fn wq(a: usize, v: usize) {
    // SAFETY: callers write only into pages of our own.
    unsafe { std::ptr::write_unaligned(a as *mut usize, v) }
}
#[inline]
unsafe fn wd(a: usize, v: u32) {
    // SAFETY: as above, or the radio object's list fields named in the docs.
    unsafe { std::ptr::write_unaligned(a as *mut u32, v) }
}

/// Copies the template into a fresh page (with its asset record), makes it ours and inserts it
/// at the end of the wheel. Returns the copy.
///
/// # Safety
/// `r` must be the game's radio object and [`ready`] must hold.
unsafe fn add_station(r: usize) -> Result<usize, String> {
    if let Some((_, s)) = find_in_list(r, STATION_HASH) {
        return Ok(s);
    }
    let (_, tpl) = find_in_list(r, TEMPLATE).ok_or("the template station is not in the list")?;
    if !template_layout(tpl) {
        return Err("the template station has another layout".to_owned());
    }
    let count = station_count(r).unwrap_or(0) as usize;
    let wheel = wheel_count(r).unwrap_or(0) as usize;
    if !(100..255).contains(&count) || !(20..=24).contains(&wheel) {
        return Err(format!("unexpected station count {count} / wheel {wheel}"));
    }
    let asset = rq(tpl + ST_ASSET).unwrap_or(0);
    if !crate::discovery::is_readable_range(asset, AS_MAX) {
        return Err("the template's asset record is not readable".to_owned());
    }
    let page = patch::data_page().ok_or("no memory for the station")?;
    // SAFETY: `page` is a fresh page of ours; `tpl` and `asset` were checked readable; the
    // radio object's list has room for 255 entries (count < 255).
    unsafe {
        let st = std::slice::from_raw_parts_mut(page as *mut u8, ST_SIZE);
        st.copy_from_slice(std::slice::from_raw_parts(tpl as *const u8, ST_SIZE));
        let a = std::slice::from_raw_parts_mut((page + AS_OFF) as *mut u8, AS_MAX);
        a.copy_from_slice(std::slice::from_raw_parts(asset as *const u8, AS_MAX));
        let mut alen = AS_MAX;
        for k in 12..AS_MAX - 5 {
            if a[k] == 0x10 && a[k + 2] == 0xa0 && a[k + 3] == 0xaa && a[k + 4] == 0xaa {
                alen = k;
                break;
            }
        }
        a[alen..].fill(0);
        for (off, d) in [(0usize, 0usize), (0x18, 0x20), (0x190, 0x198), (0x268, 0x270)] {
            wq(page + off, page + d);
        }
        wq(page + ST_ASSET, page + AS_OFF);
        // No sound id yet: the game gives the station its own when first tuned in, so our
        // audio never lands in VCRR's players.
        std::ptr::write_unaligned((page + ST_SOUND_ID) as *mut u16, u16::MAX);
        // Empty stream list, no physical slot.
        wd(page + 0x14, 0);
        st[0x20..0x120].fill(0);
        wq(page + 0x330, 0xffff_ffff);
        wd(page + 0x338, 0);
        wq(page + 0x340, 0x7f);
        wq(page + 0x348, 0x7f);
        st[0x350..0x360].fill(0);
        st[0x368..0x3a0].fill(0);
        wq(page + 0x3a0, 0xbff0_0000_0000_0000);
        st[0x3e7..0x60a].fill(0);
        wd(page + ST_SLOT, 0xffff_ffff);
        // The asset: our hash, no tracks, no stereo effect.
        wd(page + AS_OFF + 8, STATION_HASH);
        if alen > 0x48 {
            wd(page + AS_OFF + 0x3c, 0);
            a[0x40..alen].fill(0);
        }
        wd(page + AS_OFF + 0x38, 0);
        wd(page + AS_OFF + 0x14, 0xffff_ffff);
        a[0x18..0x40].fill(0);
        wd(page + AS_OFF + AS_EFFECT, 0xffff_ffff);
        CLONE.store(page, Ordering::SeqCst);
        // list[count] = list[wheel]; list[wheel] = ours; both counts + 1; changed.
        let l = r + O_LIST;
        wq(l + 8 * count, rq(l + 8 * wheel).unwrap_or(0));
        wd(r + O_COUNT, (count + 1) as u32);
        wq(l + 8 * wheel, page);
        wd(r + O_WHEEL, (wheel + 1) as u32);
        wd(r + O_CHANGE, 1);
    }
    Ok(page)
}

/// The game's row scan with our row after the game's rows. Runs on the game's script thread:
/// no locks, no allocation, no logging.
unsafe extern "system" fn row_scan(rows: usize, count: u16, hash: u32, out: usize) {
    // SAFETY: the game passes its own table and an output row.
    unsafe {
        let copy = |e: usize| {
            wd(out, std::ptr::read_unaligned(e as *const u32));
            wd(out + 4, std::ptr::read_unaligned((e + 4) as *const u32));
            wq(out + 8, std::ptr::read_unaligned((e + 8) as *const usize));
            wd(out + 0x10, std::ptr::read_unaligned((e + 0x10) as *const u32));
        };
        let mut e = rows;
        for _ in 0..count {
            if std::ptr::read_unaligned(e as *const u32) == hash {
                copy(e);
                return;
            }
            e += ROW_SIZE;
        }
        let ours = ROW.load(Ordering::Acquire);
        if hash == STATION_HASH && ours != 0 {
            copy(ours);
            return;
        }
        wd(out + 4, NO_TEXT);
    }
}

fn generation() -> u32 {
    let d = DATA.load(Ordering::Relaxed);
    if d == 0 {
        return 0;
    }
    // SAFETY: our own data page.
    unsafe { std::ptr::read_volatile((d + D_GEN) as *const u32) % NKEYS }
}

/// Whether the player's car radio is tuned to our station (playing or not), as the wheel's
/// song text helpers read it.
fn ours_tuned() -> bool {
    let clone = CLONE.load(Ordering::Relaxed);
    let image = IMAGE.load(Ordering::Relaxed);
    clone != 0 && tuned_station(image) == Some(clone)
}

unsafe extern "system" fn title_key_hook(handle: usize) -> u32 {
    // SAFETY: ORIG_TITLE is the trampoline of the function this replaces.
    let f: unsafe extern "system" fn(usize) -> u32 =
        unsafe { std::mem::transmute(ORIG_TITLE.load(Ordering::Relaxed)) };
    // SAFETY: as the game called it.
    let k = unsafe { f(handle) };
    if ours_tuned() { TITLE_KEY.wrapping_add(generation()) } else { k }
}

unsafe extern "system" fn artist_key_hook(handle: usize) -> u32 {
    // SAFETY: as above.
    let f: unsafe extern "system" fn(usize) -> u32 =
        unsafe { std::mem::transmute(ORIG_ARTIST.load(Ordering::Relaxed)) };
    // SAFETY: as the game called it.
    let k = unsafe { f(handle) };
    if ours_tuned() { ARTIST_KEY.wrapping_add(generation()) } else { k }
}

unsafe extern "system" fn resolve_hook(ctx: usize, key: u32, flag: usize, out: usize) -> usize {
    // SAFETY: ORIG_RESOLVE is the trampoline of the text lookup.
    let f: unsafe extern "system" fn(usize, u32, usize, usize) -> usize =
        unsafe { std::mem::transmute(ORIG_RESOLVE.load(Ordering::Relaxed)) };
    let data = DATA.load(Ordering::Relaxed);
    if data != 0 {
        if key.wrapping_sub(NAME_KEY) < NKEYS {
            // The asking label takes its text only while `out` names a loaded text block: look
            // the template's name up the game's way to fill it, then answer with ours.
            let m = MODEL_NAME_KEY.load(Ordering::Relaxed);
            if out != 0 && m != 0 {
                // SAFETY: the game's own lookup with the game's arguments.
                unsafe {
                    if f(ctx, m, flag, out) == 0 {
                        let mut any: u64 = 0;
                        f(&mut any as *mut u64 as usize, m, flag, out);
                    }
                }
            }
            return data + D_NAME_OBJ;
        }
        if key.wrapping_sub(TITLE_KEY) < NKEYS {
            return data + D_TITLE_OBJ;
        }
        if key.wrapping_sub(ARTIST_KEY) < NKEYS {
            return data + D_ARTIST_OBJ;
        }
    }
    // SAFETY: as the game called it.
    unsafe { f(ctx, key, flag, out) }
}

fn write_text(at: usize, text: &str) {
    let mut n = text.len().min(TEXT_MAX - 1);
    while !text.is_char_boundary(n) {
        n -= 1;
    }
    // SAFETY: `at..at + TEXT_MAX` is inside our data page.
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), at as *mut u8, n);
        std::ptr::write_bytes((at + n) as *mut u8, 0, TEXT_MAX - n);
    }
}

/// Shows `name` on the wheel and `title` / `artist` as the playing song.
pub fn set_texts(name: &str, title: &str, artist: &str) {
    let d = DATA.load(Ordering::SeqCst);
    if d == 0 {
        return;
    }
    write_text(d + D_NAME, name);
    write_text(d + D_TITLE, title);
    write_text(d + D_ARTIST, artist);
    // SAFETY: our own data page.
    unsafe {
        let g = (d + D_GEN) as *mut u32;
        std::ptr::write_volatile(g, std::ptr::read_volatile(g).wrapping_add(1));
    }
    if let Some(row) = std::num::NonZeroUsize::new(ROW.load(Ordering::SeqCst)) {
        // SAFETY: our own row page.
        unsafe { wd(row.get() + 4, NAME_KEY.wrapping_add(generation())) };
    }
}

/// Our row's icon: `key` (a picture of ours), or the template's again (`None`). The wheel
/// redoes its rows.
pub fn set_icon_key(key: Option<u64>) {
    let row = ROW.load(Ordering::SeqCst);
    let image = IMAGE.load(Ordering::SeqCst);
    if row == 0 {
        return;
    }
    let key = key.map_or(TEMPLATE_ICON.load(Ordering::SeqCst), |k| k as usize);
    // SAFETY: our own row page; the radio object is the game's live one.
    unsafe {
        let at = (row + 8) as *const AtomicUsize;
        (*at).store(key, Ordering::Release);
        if let Some(r) = super::game::radio_object(image, usize::MAX) {
            wd(r + O_CHANGE, 0x0001_0001);
        }
    }
}

/// The station's hash in a wheel row at `row`, if readable (for the icon's readiness check).
pub fn row_hash(row: usize) -> Option<u32> {
    rd(row)
}

/// The wheel's UI table: rows and their count.
pub fn wheel_rows(r: usize) -> Option<(usize, usize)> {
    let tab = rq(r + O_TAB)?;
    let n = (rd(r + O_TAB_CNT)? & 0xffff) as usize;
    (tab != 0 && crate::discovery::is_readable_range(tab, n * ROW_SIZE)).then_some((tab, n))
}

/// Size of a wheel row.
pub const ROW_BYTES: usize = ROW_SIZE;

/// Puts the station on the wheel: copy, text hooks, row. Returns the copy.
///
/// # Safety
/// `image` must be the game image of build 1.0.2.1 and `r` its radio object, with [`ready`].
pub unsafe fn install(image: usize, r: usize) -> Result<usize, String> {
    if rq(image + VT_TEXT) != Some(image + VT_TEXT_FIRST) {
        return Err("the game's text vtable is not where expected".to_owned());
    }
    let tpl_row = template_row(r).ok_or("the template's wheel row is missing")?;
    IMAGE.store(image, Ordering::SeqCst);
    // Our texts first: the lookup must answer before the row hands our keys out.
    let data = patch::data_page().ok_or("no memory for the station texts")?;
    let vt = image + VT_TEXT;
    // SAFETY: our own fresh page.
    unsafe {
        for (obj, text) in [(D_NAME_OBJ, D_NAME), (D_TITLE_OBJ, D_TITLE), (D_ARTIST_OBJ, D_ARTIST)] {
            wq(data + obj, vt);
            wq(data + obj + 8, data + text);
        }
    }
    DATA.store(data, Ordering::SeqCst);
    MODEL_NAME_KEY.store(rd(tpl_row + 4).unwrap_or(0), Ordering::SeqCst);
    let mut page = CodePage::near(image).ok_or("no free code page near the game")?;
    // SAFETY: the sites are this build's functions; each detour checks its bytes first.
    unsafe {
        patch::detour(
            &mut page,
            image + FN_TEXT_RESOLVE,
            &PRO_RESOLVE,
            resolve_hook as *const () as usize,
            &ORIG_RESOLVE,
        )?;
        // The song text: optional, the station plays without it.
        for (site, hook, orig) in [
            (FN_TITLE_KEY, title_key_hook as *const () as usize, &ORIG_TITLE),
            (FN_ARTIST_KEY, artist_key_hook as *const () as usize, &ORIG_ARTIST),
        ] {
            if let Err(e) = patch::detour(&mut page, image + site, &PRO_KEY, hook, orig) {
                log!("song text hook: {e}");
            }
        }
    }
    // SAFETY: [`ready`] held, checked again inside.
    let clone = unsafe { add_station(r)? };
    let row = patch::data_page().ok_or("no memory for the wheel row")?;
    // SAFETY: our own page; the template row was checked readable.
    unsafe {
        wd(row, STATION_HASH);
        wd(row + 4, NAME_KEY.wrapping_add(generation()));
        TEMPLATE_ICON.store(rq(tpl_row + 8).unwrap_or(0), Ordering::SeqCst);
        wq(row + 8, TEMPLATE_ICON.load(Ordering::SeqCst));
        wd(row + 0x10, rd(tpl_row + 0x10).unwrap_or(0));
        wd(row + 0x14, rd(tpl_row + 0x14).unwrap_or(0));
    }
    ROW.store(row, Ordering::Release);
    // SAFETY: as above.
    unsafe {
        patch::replace(
            &mut page,
            image + FN_ROW_SCAN,
            ROW_SCAN_LEN,
            &ROW_SCAN_HASH,
            row_scan as *const () as usize,
        )?;
        wd(r + O_CHANGE, 0x0001_0001);
    }
    Ok(clone)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_joaat_of_their_names_and_stay_apart() {
        // The game's own hash of a known station name.
        assert_eq!(joaat_const(b"vip_radio_custom"), 0xF60C_F1EA);
        assert_eq!(joaat_const(b"americasm_radio_custom"), STATION_HASH);
        for (a, b) in [(NAME_KEY, TITLE_KEY), (NAME_KEY, ARTIST_KEY), (TITLE_KEY, ARTIST_KEY)] {
            assert!(a.wrapping_sub(b) >= NKEYS && b.wrapping_sub(a) >= NKEYS);
        }
    }

    #[test]
    fn our_row_scan_answers_game_rows_and_ours() {
        let mut rows = [0u8; 2 * ROW_SIZE];
        let tab = rows.as_mut_ptr() as usize;
        let mut mine = [0u8; ROW_SIZE];
        let m = mine.as_mut_ptr() as usize;
        // SAFETY: local buffers.
        unsafe {
            wd(tab, 0x1000);
            wd(tab + 4, 0x2000);
            wd(tab + ROW_SIZE, 0x1001);
            wd(tab + ROW_SIZE + 4, 0x2001);
            wd(m, STATION_HASH);
            wd(m + 4, 0x7777);
            let ask = |hash: u32| {
                let mut out = [0u8; ROW_SIZE];
                row_scan(tab, 2, hash, out.as_mut_ptr() as usize);
                std::ptr::read_unaligned(out.as_ptr().add(4) as *const u32)
            };
            assert_eq!(ask(0x1001), 0x2001);
            assert_eq!(ask(STATION_HASH), NO_TEXT, "no row of ours yet");
            ROW.store(m, Ordering::SeqCst);
            assert_eq!(ask(STATION_HASH), 0x7777);
            assert_eq!(ask(0x9999), NO_TEXT);
            ROW.store(0, Ordering::SeqCst);
        }
    }
}
