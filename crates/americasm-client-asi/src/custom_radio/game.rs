//! Radio object layout on build 1.0.2.1 (`b99f876b`), from GTA-VI-Spotify-Radio (MIT,
//! Copyright (c) 2026 c4k3ss); see THIRD_PARTY_NOTICES.md. Every read checks that the memory is
//! readable first.

/// Global holding the radio object, and the object's vtable (the build check).
pub const GLOBAL_RVA: usize = 0xab5_cdf8;
pub const VTABLE_RVA: usize = 0x61d_a110;
/// Station pointer list (count at [`O_COUNT`]); the first [`O_WHEEL`] entries are the wheel.
pub const O_LIST: usize = 0x40;
pub const O_COUNT: usize = 0x840;
pub const O_WHEEL: usize = 0x964;
/// Write `0x00010001` (or 1) after changing the list or the wheel's rows.
pub const O_CHANGE: usize = 0x978;
/// Station the player hears (0 out of a car).
pub const O_CUR: usize = 0xF60;
/// The player's vehicle, driver or passenger.
pub const O_PLAYER_VEH: usize = 0xF90;
/// Station -> asset record; its name hash is at +8.
pub const ST_ASSET: usize = 0x360;
/// Station -> u16 sound id its wave players carry (0xffff until first tuned in).
pub const ST_SOUND_ID: usize = 0x08;
/// Asset -> stereo submix effect, 0xffffffff = none.
pub const AS_EFFECT: usize = 0x2c;
/// The list holds at most this many stations.
pub const MAX_STATIONS: usize = 255;

fn readable(a: usize, n: usize) -> bool {
    crate::discovery::is_readable_range(a, n)
}

pub fn rq(a: usize) -> Option<usize> {
    // SAFETY: checked readable first.
    readable(a, 8).then(|| unsafe { std::ptr::read_unaligned(a as *const usize) })
}

pub fn rd(a: usize) -> Option<u32> {
    // SAFETY: checked readable first.
    readable(a, 4).then(|| unsafe { std::ptr::read_unaligned(a as *const u32) })
}

/// The radio object, if the image at `image` has one with the known vtable.
pub fn radio_object(image: usize, size: usize) -> Option<usize> {
    if image == 0 || size <= GLOBAL_RVA + 8 {
        return None;
    }
    let r = rq(image + GLOBAL_RVA)?;
    (r != 0 && rq(r)? == image + VTABLE_RVA).then_some(r)
}

pub fn station_count(r: usize) -> Option<u32> {
    rd(r + O_COUNT)
}

pub fn wheel_count(r: usize) -> Option<u32> {
    rd(r + O_WHEEL)
}

pub fn station_at(r: usize, i: usize) -> Option<usize> {
    rq(r + O_LIST + 8 * i)
}

pub fn station_hash(st: usize) -> Option<u32> {
    let a = rq(st + ST_ASSET)?;
    if a == 0 { None } else { rd(a + 8) }
}

/// Image base for the hooks that need the radio object from the game's threads.
static IMAGE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static IMAGE_SIZE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn remember_image(image: usize, size: usize) {
    IMAGE.store(image, std::sync::atomic::Ordering::SeqCst);
    IMAGE_SIZE.store(size, std::sync::atomic::Ordering::SeqCst);
}

/// The station the player's car radio is on (driver or passenger), as the radio object holds
/// it; `None` out of a car.
pub fn tuned_station(image: usize) -> Option<usize> {
    let image = if image == 0 { IMAGE.load(std::sync::atomic::Ordering::Relaxed) } else { image };
    let r = radio_object(image, IMAGE_SIZE.load(std::sync::atomic::Ordering::Relaxed))?;
    rq(r + O_PLAYER_VEH).filter(|&v| v != 0)?;
    rq(r + O_CUR).filter(|&s| s != 0)
}
