//! The station's picture on the radio wheel, from a PNG the server's resource ships.
//!
//! Adapted from GTA-VI-Spotify-Radio `icon.rs` (MIT, Copyright (c) 2026 c4k3ss); see
//! THIRD_PARTY_NOTICES.md. Addresses are build 1.0.2.1's (`b99f876b`).
//!
//! The wheel turns a row's 64-bit icon key into an 8-byte registry entry {texture description
//! index : 12 bits, ..., u16 mip slot at +6} (lookup at image+0x4f66960), then draws the texture
//! in that slot (16-byte slots {texture, u16 refs, u16 next free, residency bytes}). Our row
//! carries [`OWN_KEY`], a key no pack has. Only the wheel's own two lookups get our entry for it
//! and only the wheel's loaded checks are told it is loaded; every other caller sees an unknown
//! key, as for any key no pack has. The entry lives in a page of ours that is never freed and
//! names a slot from the game's allocator holding our texture with a standing ref, so nothing of
//! the game's ever releases it. The texture is 256 x 256 RGBA8 in linear rows over a buffer of
//! ours. A new picture gets its own buffer and texture, and our texture's view is pointed at it:
//! the view the open wheel holds stays valid.

use super::game::{radio_object, rd, rq};
use super::patch::{self, CodePage};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

macro_rules! log {
    ($($t:tt)*) => { crate::diag_log::log("custom_radio", &format!($($t)*)) };
}

const FN_TLS_INIT: usize = 0x55d_b994;
const G_TLS_INDEX: usize = 0x6e0_8b2c;
const FN_CREATE: usize = 0x520_4e60;
const G_SLOTS: usize = 0x9c3_e108;
const G_SLOT_N: usize = 0x92a_7f4c;
const G_SLOT_USED: usize = 0x9c3_e118;
/// Free slots there must be before we take one: the allocator stops the game when none is left.
const SLOT_MARGIN: u32 = 256;
const FN_SLOT_ALLOC: usize = 0x55c_c180;
const G_DESC: usize = 0x9c3_e1d0;
/// The texture description of the game's 256 x 256 station icons.
const DESC_CLASS: u64 = 0x10;
const FN_LOOKUP: usize = 0x4f6_6960;
const FN_LOADED: usize = 0x13b_8a20;
const PRO_LOOKUP: [u8; 5] = [0x56, 0x48, 0x83, 0xec, 0x20];
const PRO_LOADED: [u8; 6] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x55];
/// Return addresses of the wheel's registry lookups: the row size and the draw.
const LOOKUP_SITES: [usize; 2] = [0x15b_e97c, 0x403_7a2d];
/// Return addresses of the wheel's loaded checks: the request, before the draw, the update.
const LOADED_SITES: [usize; 3] = [0x13b_88dc, 0x22c_ad08, 0x15b_e7a6];
/// Our row's icon key ("am_radio"): no pack of this build has it (checked at install).
pub const OWN_KEY: u64 = 0x616d_5f72_6164_696f;
pub const SIDE: usize = 256;
pub const PIXELS: usize = SIDE * SIDE * 4;
/// The station icon class with the format R8G8B8A8_UNORM and no swizzle: linear rows.
const DESC: [u8; 16] = [
    0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x01, 0x1c, 0x00, 0x00, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00,
];
/// Shader resource.
const BIND: u64 = 8;
/// Every buffer handed to game code is this big and zeroed, so a write past what it is known to
/// use stays inside it.
const SPARE: usize = 256;
/// The largest picture a resource may give (either side).
const MAX_SIDE: u32 = 4096;
/// The largest PNG file read.
pub const MAX_FILE: u64 = 4 << 20;

static IMAGE: AtomicUsize = AtomicUsize::new(0);
static ORIG_LOOKUP: AtomicUsize = AtomicUsize::new(0);
static ORIG_LOADED: AtomicUsize = AtomicUsize::new(0);
/// Our registry entry once its slot holds our texture; the hooks answer only then.
static ENTRY: AtomicUsize = AtomicUsize::new(0);

struct Shown {
    hooked: bool,
    /// The picture asked for (`None`: the template's icon).
    want: Option<Arc<Vec<u8>>>,
    /// The picture on the wheel.
    shown: Option<Arc<Vec<u8>>>,
    /// Our slot, our first texture, its view's own descriptor and what we last left in the view.
    slot: usize,
    tex: usize,
    left: usize,
    /// The game said no for good: no picture this session.
    failed: bool,
}

static STATE: Mutex<Shown> = Mutex::new(Shown {
    hooked: false,
    want: None,
    shown: None,
    slot: 0,
    tex: 0,
    left: 0,
    failed: false,
});

fn state() -> std::sync::MutexGuard<'static, Shown> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The picture to show (256 x 256 RGBA8), or the template's icon again (`None`).
pub fn set_picture(px: Option<Arc<Vec<u8>>>) {
    state().want = px.filter(|p| p.len() == PIXELS);
}

#[inline]
fn called_from(ret: usize, sites: &[usize]) -> bool {
    sites.contains(&ret.wrapping_sub(IMAGE.load(Ordering::Relaxed)))
}

/// The registry lookup (called all the time): a compare, then the game's own function.
unsafe extern "system" fn lookup_hook(key: u64, a2: u64, ret: usize) -> u64 {
    if key == OWN_KEY {
        let e = ENTRY.load(Ordering::Acquire);
        if e != 0 && called_from(ret, &LOOKUP_SITES) {
            return e as u64;
        }
    }
    // SAFETY: the trampoline to the game's own function, set before the hook went in.
    unsafe {
        let f: unsafe extern "system" fn(u64, u64) -> u64 =
            std::mem::transmute(ORIG_LOOKUP.load(Ordering::Relaxed));
        f(key, a2)
    }
}

/// The loaded check (key at obj+8): from the wheel's sites, our key is loaded once published.
unsafe extern "system" fn loaded_hook(obj: u64, a2: u64, ret: usize) -> u64 {
    if ENTRY.load(Ordering::Acquire) != 0
        && called_from(ret, &LOADED_SITES)
        && rq(obj as usize + 8) == Some(OWN_KEY as usize)
    {
        return 1;
    }
    // SAFETY: as in `lookup_hook`.
    unsafe {
        let f: unsafe extern "system" fn(u64, u64) -> u64 =
            std::mem::transmute(ORIG_LOADED.load(Ordering::Relaxed));
        f(obj, a2)
    }
}

/// The game's thread-local block for this thread, made if not yet.
unsafe fn tls_ready(image: usize) {
    thread_local! { static DONE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    if DONE.with(|d| d.replace(true)) {
        return;
    }
    let array: usize;
    // SAFETY: reads this thread's TLS array pointer from the TEB.
    unsafe { std::arch::asm!("mov {}, gs:[0x58]", out(reg) array, options(nostack, readonly, preserves_flags)) };
    let Some(index) = rd(image + G_TLS_INDEX) else { return };
    let block = rq(array + 8 * index as usize).unwrap_or(0);
    if block == 0 || rq(block + 8).is_none_or(|b| b & 0xff == 0) {
        // SAFETY: the game's own initialiser for the calling thread.
        unsafe {
            let init: unsafe extern "system" fn() -> usize = std::mem::transmute(image + FN_TLS_INIT);
            init();
        }
    }
}

/// The registry's entry for `key`, through the game's own function.
unsafe fn lookup(image: usize, key: u64) -> usize {
    let o = ORIG_LOOKUP.load(Ordering::SeqCst);
    // SAFETY: the game's lookup (or its trampoline once hooked).
    unsafe {
        let f: unsafe extern "system" fn(u64, u64) -> u64 =
            std::mem::transmute(if o != 0 { o } else { image + FN_LOOKUP });
        f(key, 0) as usize
    }
}

fn rw(a: usize) -> Option<u16> {
    rd(a).map(|v| v as u16)
}

fn rb(a: usize) -> Option<u8> {
    rd(a).map(|v| v as u8)
}

/// The game's own station icons are loaded (another wheel row's texture is resident): from
/// then on a texture of ours is usable on the wheel.
unsafe fn game_icons_loaded(image: usize, r: usize) -> bool {
    let Some(slots) = rq(image + G_SLOTS).filter(|&s| s != 0) else { return false };
    let Some((tab, n)) = super::station::wheel_rows(r) else { return false };
    for i in 0..n.min(64) {
        let row = tab + i * super::station::ROW_BYTES;
        let key = rq(row + 8).unwrap_or(0) as u64;
        if super::station::row_hash(row) == Some(super::station::STATION_HASH) || key == 0 || key == OWN_KEY {
            continue;
        }
        // SAFETY: the game's lookup with a key from its own table.
        let e = unsafe { lookup(image, key) };
        let Some(idx) = (e != 0).then(|| rw(e + 6)).flatten().filter(|&i| i != 0) else { continue };
        let s = slots + 16 * idx as usize;
        if rq(s).is_some_and(|t| t != 0)
            && rb(s + 0xc).unwrap_or(0).min(rb(s + 0xe).unwrap_or(0)) != 0
        {
            return true;
        }
    }
    false
}

/// A texture of ours over `buf` (PIXELS bytes, filled before). 0 = failed.
unsafe fn create_over(image: usize, buf: usize) -> usize {
    let mut desc = [0u8; SPARE];
    desc[..DESC.len()].copy_from_slice(&DESC);
    let mut placement = [0u8; SPARE];
    placement[0x10..0x18].copy_from_slice(&(buf as u64).to_le_bytes());
    placement[0x18..0x20].copy_from_slice(&(PIXELS as u64).to_le_bytes());
    let mut clear = [0u8; SPARE];
    // SAFETY: the game's texture creation with buffers big enough for what it writes.
    unsafe {
        let create: unsafe extern "system" fn(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64) -> u64 =
            std::mem::transmute(image + FN_CREATE);
        create(
            OWN_KEY,
            desc.as_mut_ptr() as u64,
            1,
            2,
            placement.as_mut_ptr() as u64,
            BIND,
            0,
            clear.as_mut_ptr() as u64,
            0,
            0,
        ) as usize
    }
}

/// The descriptor record the draw reads: texture+0x28 -> view, view+0x18 -> record.
fn view_record(texture: usize) -> usize {
    if texture == 0 {
        return 0;
    }
    rq(texture + 0x28).filter(|&v| v != 0).and_then(|v| rq(v + 0x18)).unwrap_or(0)
}

/// Points `view` at `record` only while it still holds what we left there (`left`; 0 =
/// stopped). Anything else there: the texture is being taken down, the view is left alone.
/// Returns what we leave there now (0: stopped).
unsafe fn steer_view(view: usize, left: usize, record: usize) -> usize {
    if left == 0 || view == 0 || rq(view + 0x18) != Some(left) {
        return 0;
    }
    if record != 0 && record != left {
        // SAFETY: our texture's view, one aligned pointer.
        unsafe { (*((view + 0x18) as *const AtomicUsize)).store(record, Ordering::Release) };
        return record;
    }
    left
}

/// Our slot as we left it: our texture, our one ref.
fn slot_intact(s: usize, tex: usize) -> bool {
    s != 0 && rq(s) == Some(tex) && rd(s + 8) == Some(1)
}

/// Our entry: a slot from the game's allocator holding `tex` with a standing ref, named by an
/// 8-byte entry in a page of ours. Returns (entry, slot).
unsafe fn make_entry(image: usize, tex: usize) -> Result<(usize, usize), String> {
    let d = image + G_DESC + DESC_CLASS as usize * 0x38;
    if (rw(d + 8), rw(d + 10)) != (Some(SIDE as u16), Some(SIDE as u16)) {
        return Err(format!("texture description {DESC_CLASS:#x} is not {SIDE} x {SIDE}"));
    }
    let slots = rq(image + G_SLOTS).filter(|&s| s != 0).ok_or("no texture slot table")?;
    let (n, used) = (rd(image + G_SLOT_N).unwrap_or(0), rd(image + G_SLOT_USED).unwrap_or(u32::MAX));
    if n.saturating_sub(used) < SLOT_MARGIN {
        return Err(format!("only {} of {n} texture slots free", n.saturating_sub(used)));
    }
    let page = patch::data_page().ok_or("no memory for the entry")?;
    // SAFETY: our own page; the allocator takes an entry and writes its slot index at +6.
    unsafe {
        std::ptr::write_unaligned(page as *mut u64, DESC_CLASS);
        let alloc: unsafe extern "system" fn(usize) = std::mem::transmute(image + FN_SLOT_ALLOC);
        alloc(page);
    }
    let idx = rw(page + 6).unwrap_or(0) as usize;
    if idx == 0 {
        return Err("the allocator gave slot 0".to_owned());
    }
    let s = slots + 16 * idx;
    // SAFETY: the slot the allocator just gave us.
    unsafe {
        std::ptr::write_unaligned(s as *mut usize, tex);
        std::ptr::write_unaligned((s + 8) as *mut u32, 1); // one ref, ours; not on the free list
        for o in [0xc, 0xd, 0xe] {
            std::ptr::write((s + o) as *mut u8, 1); // resident, as the game's loaded icons
        }
        std::ptr::write((s + 0xf) as *mut u8, 0);
    }
    Ok((page, s))
}

/// Hooks the wheel's lookups (they answer only once [`keep`] has published our entry).
///
/// # Safety
/// `image` is the game image of build 1.0.2.1, with our station installed.
pub unsafe fn install(image: usize) -> Result<(), String> {
    let mut st = state();
    if st.hooked {
        return Ok(());
    }
    // SAFETY: the game's lookup, on the game's thread.
    if unsafe { lookup(image, OWN_KEY) } != 0 {
        st.failed = true;
        return Err(format!("the game knows our icon key {OWN_KEY:#x}"));
    }
    IMAGE.store(image, Ordering::SeqCst);
    let mut page = CodePage::near(image).ok_or("no free code page near the game")?;
    // SAFETY: the sites are this build's functions; each detour checks its bytes first.
    unsafe {
        patch::detour_with_caller(
            &mut page,
            image + FN_LOOKUP,
            &PRO_LOOKUP,
            lookup_hook as *const () as usize,
            &ORIG_LOOKUP,
        )?;
        patch::detour_with_caller(
            &mut page,
            image + FN_LOADED,
            &PRO_LOADED,
            loaded_hook as *const () as usize,
            &ORIG_LOADED,
        )?;
    }
    st.hooked = true;
    Ok(())
}

/// Per frame on the game's thread: puts up the picture asked for once the game's own icons are
/// loaded, and keeps an eye on our slot.
///
/// # Safety
/// As for [`install`].
pub unsafe fn keep(image: usize) {
    let mut st = state();
    if !st.hooked || st.failed {
        return;
    }
    let same = match (&st.want, &st.shown) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a == b,
        _ => false,
    };
    if same {
        if st.slot != 0 && !slot_intact(st.slot, st.tex) {
            ENTRY.store(0, Ordering::SeqCst);
            st.failed = true;
            super::station::set_icon_key(None);
            log!("icon: our texture slot changed under us; the station keeps the template's icon");
        }
        return;
    }
    let Some(want) = st.want.clone() else {
        st.shown = None;
        super::station::set_icon_key(None);
        return;
    };
    let Some(r) = radio_object(image, usize::MAX) else { return };
    // SAFETY: the game's functions on the game's thread, with buffers of ours.
    unsafe {
        tls_ready(image);
        if ENTRY.load(Ordering::SeqCst) == 0 && !game_icons_loaded(image, r) {
            return;
        }
        let Some(buf) = patch::alloc(PIXELS) else { return };
        std::ptr::copy_nonoverlapping(want.as_ptr(), buf as *mut u8, PIXELS);
        let t = create_over(image, buf);
        let record = view_record(t);
        if t == 0 || record == 0 {
            st.failed = true;
            log!("icon: the game made no texture; the station keeps the template's icon");
            return;
        }
        if ENTRY.load(Ordering::SeqCst) == 0 {
            match make_entry(image, t) {
                Ok((entry, s)) => {
                    st.slot = s;
                    st.tex = t;
                    st.left = record;
                    ENTRY.store(entry, Ordering::Release);
                }
                Err(e) => {
                    st.failed = true;
                    log!("icon: {e}; the station keeps the template's icon");
                    return;
                }
            }
        } else {
            st.left = steer_view(rq(st.tex + 0x28).unwrap_or(0), st.left, record);
            if st.left == 0 {
                st.failed = true;
                log!("icon: our texture's view changed under us; the picture stays as it is");
                return;
            }
        }
        st.shown = Some(want);
        super::station::set_icon_key(Some(OWN_KEY));
    }
    log!("icon: the station's picture is on the wheel");
}

/// A PNG as the wheel's 256 x 256 RGBA8: cropped to a centred square, then scaled.
pub fn decode_png(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut dec = png::Decoder::new(std::io::Cursor::new(bytes));
    dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    dec.set_limits(png::Limits { bytes: 64 << 20 });
    let mut reader = dec.read_info().map_err(|e| format!("not a PNG picture: {e}"))?;
    let (w, h) = {
        let i = reader.info();
        (i.width, i.height)
    };
    if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE {
        return Err(format!("the picture is {w} x {h}; at most {MAX_SIDE} on a side"));
    }
    let mut raw = vec![0u8; reader.output_buffer_size()];
    let frame = reader.next_frame(&mut raw).map_err(|e| format!("the PNG is damaged: {e}"))?;
    let ch = match frame.color_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => return Err("the PNG's palette could not be read".to_owned()),
    };
    let (w, h, stride) = (w as usize, h as usize, frame.line_size);
    let rgba = |x: usize, y: usize| -> [u32; 4] {
        let p = &raw[y * stride + x * ch..];
        match ch {
            1 => [p[0] as u32, p[0] as u32, p[0] as u32, 255],
            2 => [p[0] as u32, p[0] as u32, p[0] as u32, p[1] as u32],
            3 => [p[0] as u32, p[1] as u32, p[2] as u32, 255],
            _ => [p[0] as u32, p[1] as u32, p[2] as u32, p[3] as u32],
        }
    };
    let side = w.min(h);
    let (x0, y0) = ((w - side) / 2, (h - side) / 2);
    let mut out = vec![0u8; PIXELS];
    for oy in 0..SIDE {
        let (sy0, sy1) = (oy * side / SIDE, ((oy + 1) * side / SIDE).max(oy * side / SIDE + 1));
        for ox in 0..SIDE {
            let (sx0, sx1) = (ox * side / SIDE, ((ox + 1) * side / SIDE).max(ox * side / SIDE + 1));
            // Box filter, colours weighted by alpha so clear pixels do not darken the edges.
            let (mut c, mut a, mut n) = ([0u32; 3], 0u32, 0u32);
            for sy in sy0..sy1 {
                for sx in sx0..sx1 {
                    let p = rgba(x0 + sx, y0 + sy);
                    for k in 0..3 {
                        c[k] += p[k] * p[3];
                    }
                    a += p[3];
                    n += 1;
                }
            }
            let o = (oy * SIDE + ox) * 4;
            for k in 0..3 {
                out[o + k] = c[k].checked_div(a).unwrap_or(0) as u8;
            }
            out[o + 3] = (a / n) as u8;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_of(w: u32, h: u32, color: png::ColorType, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut out, w, h);
            enc.set_color(color);
            enc.set_depth(png::BitDepth::Eight);
            let mut wr = enc.write_header().unwrap();
            wr.write_image_data(data).unwrap();
        }
        out
    }

    #[test]
    fn only_the_wheels_sites_count() {
        IMAGE.store(0x1_4000_0000, Ordering::SeqCst);
        assert!(called_from(0x1_4000_0000 + 0x15b_e97c, &LOOKUP_SITES));
        assert!(called_from(0x1_4000_0000 + 0x22c_ad08, &LOADED_SITES));
        assert!(!called_from(0x1_4000_0000 + 0x15b_e97d, &LOOKUP_SITES), "one byte off");
        assert!(!called_from(0x15b_e97c, &LOOKUP_SITES), "below the image");
        assert!(!called_from(0x1_4000_0000 + 0x13b_88dc, &LOOKUP_SITES));
    }

    #[test]
    fn our_slot_is_checked_as_left() {
        let mut s = [0x1234u64, 1];
        let a = s.as_mut_ptr() as usize;
        let refs = |v: u64| unsafe { std::ptr::write_volatile((a + 8) as *mut u64, v) };
        assert!(slot_intact(a, 0x1234));
        assert!(!slot_intact(a, 0x9999), "another texture");
        refs(0);
        assert!(!slot_intact(a, 0x1234), "ref gone");
        refs(0x0005_0001);
        assert!(!slot_intact(a, 0x1234), "on the free list");
        assert!(!slot_intact(0, 0x1234));
    }

    #[test]
    fn a_view_changed_under_us_is_not_written_again() {
        let (ours, cover, theirs) = (0x111usize, 0x222usize, 0x333usize);
        let mut view = [0usize, 0, 0, ours];
        let v = view.as_mut_ptr() as usize;
        unsafe {
            assert_eq!(steer_view(v, ours, cover), cover);
            assert_eq!(view[3], cover);
            assert_eq!(steer_view(v, cover, 0), cover, "no record: unchanged");
            view[3] = theirs;
            assert_eq!(steer_view(v, cover, ours), 0, "changed under us: stop");
            assert_eq!(view[3], theirs);
            assert_eq!(steer_view(0, ours, cover), 0);
        }
    }

    #[test]
    fn a_png_becomes_a_square_256_picture() {
        // 512 x 256 RGB: left half red, right half blue; the centred square is half each.
        let mut data = Vec::new();
        for _ in 0..256 {
            for x in 0..512 {
                data.extend_from_slice(if x < 256 { &[255, 0, 0] } else { &[0, 0, 255] });
            }
        }
        let px = decode_png(&png_of(512, 256, png::ColorType::Rgb, &data)).unwrap();
        assert_eq!(px.len(), PIXELS);
        assert_eq!(&px[..4], &[255, 0, 0, 255], "top left is red");
        assert_eq!(&px[(SIDE - 1) * 4..SIDE * 4], &[0, 0, 255, 255], "top right is blue");
        // Clear pixels keep their alpha and do not darken their neighbours.
        let px = decode_png(&png_of(2, 2, png::ColorType::Rgba, &[0, 255, 0, 255, 0, 255, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0])).unwrap();
        assert_eq!(&px[..4], &[0, 255, 0, 255]);
        assert_eq!(px[PIXELS - 1], 0, "the clear half stays clear");
        let px = decode_png(&png_of(2, 2, png::ColorType::Grayscale, &[10, 10, 10, 10])).unwrap();
        assert_eq!(&px[..4], &[10, 10, 10, 255]);
    }

    #[test]
    fn bad_pictures_are_refused() {
        assert!(decode_png(b"not a png").is_err());
        let mut damaged = png_of(4, 4, png::ColorType::Rgb, &[7; 48]);
        let n = damaged.len();
        damaged.truncate(n - 20);
        assert!(decode_png(&damaged).is_err());
    }
}
