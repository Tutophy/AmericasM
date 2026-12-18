//! Emote clips on peds through the engine's standalone clip helper.
//!
//! The engine has no "play anim" call. Tasks embed a small clip helper that builds a network,
//! sets one clip and plugs it into the ped's secondary animation slot, on top of locomotion.
//! This module owns a pool of those helpers (memory the engine reads and writes, never freed),
//! streams the clip set in first, starts the clip once the set is ready, updates the helper
//! every tick while a clip is set, and stops it before its ped is destroyed.
//!
//! Every call runs on the main script tick thread.

use std::sync::{Mutex, Weak};
use std::time::{Duration, Instant};

use crate::discovery::{ResolvedExtendedSync, is_readable_range};

const HELPER_SIZE: usize = 0xA0;
/// Clip pointer inside the helper: non-null while a clip is set.
const HELPER_CLIP_OFF: usize = 0x60;
const MAX_SLOTS: usize = 64;
/// Give up on a clip set that has not streamed in by then.
pub const READY_TIMEOUT: Duration = Duration::from_secs(5);
const BLEND_IN: f32 = 4.0;
const BLEND_OUT: f32 = -8.0;
/// Request arguments the engine itself uses for clip sets.
const REQUEST_KIND: u32 = 7;
const REQUEST_PRIORITY: u8 = 1;
const REQUEST_TAG: u16 = 0xFFFF;

const MIN_USER_ADDR: usize = 0x10000;
const MAX_USER_ADDR: usize = 0x7FFF_FFFF_FFFF;

#[repr(C, align(16))]
struct ClipHelper([u8; HELPER_SIZE]);

#[repr(C)]
struct ClipSetRequest {
    handle: *mut u8,
    tag: u32,
    _pad: u32,
}

type CtorFn = unsafe extern "C" fn(*mut u8) -> *mut u8;
type StartFn =
    unsafe extern "C" fn(*mut u8, *mut u8, *const u32, *const u32, f32, f32, u32, u32, u8) -> u8;
type HelperFn = unsafe extern "C" fn(*mut u8);
type RequestFn = unsafe extern "C" fn(*mut ClipSetRequest, u32, u32, u8, u16);
type ReadyFn = unsafe extern "C" fn(*mut u8) -> u8;

/// Absolute addresses of the six engine functions.
#[derive(Debug, Clone, Copy)]
struct ClipFns {
    ctor: usize,
    start: usize,
    update: usize,
    stop: usize,
    request: usize,
    ready: usize,
}

impl ClipFns {
    fn resolve(base: usize, ext: &ResolvedExtendedSync) -> Option<Self> {
        Some(Self {
            ctor: base + ext.clip_helper_ctor?,
            start: base + ext.clip_helper_start?,
            update: base + ext.clip_helper_update?,
            stop: base + ext.clip_helper_stop?,
            request: base + ext.clip_set_request?,
            ready: base + ext.clip_set_request_ready?,
        })
    }
}

struct Pending {
    set: u32,
    clip: u32,
    flags: u32,
    blend_in: f32,
    requests: u16,
    since: Instant,
}

impl Pending {
    fn can_request(&self, now: Instant) -> bool {
        self.requests < 300 && now.saturating_duration_since(self.since) < READY_TIMEOUT
    }
}

#[cfg(test)]
#[test]
fn task_anim_request_stops_at_either_bound() {
    let since = Instant::now();
    let mut pending = Pending {
        set: 1,
        clip: 2,
        flags: 0,
        blend_in: 4.0,
        requests: 1,
        since,
    };
    assert!(pending.can_request(since));
    assert!(!pending.can_request(since + Duration::from_secs(5)));
    pending.requests = 300;
    assert!(!pending.can_request(since + Duration::from_millis(5)));
}

pub(crate) struct ClipRequest {
    pub set: u32,
    pub clip: u32,
    pub flags: u32,
    pub blend_in: f32,
    pub task: Option<Weak<()>>,
}

struct Slot {
    helper: Box<ClipHelper>,
    req: Box<ClipSetRequest>,
    /// Ped the slot belongs to; 0 when free.
    ped: usize,
    pending: Option<Pending>,
    task: Option<Weak<()>>,
    playing: bool,
}

// SAFETY: the raw pointers are engine-owned handles only touched on the script tick thread.
unsafe impl Send for Slot {}

struct Pool {
    fns: Option<ClipFns>,
    slots: Vec<Slot>,
}

static POOL: Mutex<Pool> = Mutex::new(Pool {
    fns: None,
    slots: Vec::new(),
});

fn is_plausible_user_ptr(addr: usize) -> bool {
    (MIN_USER_ADDR..=MAX_USER_ADDR).contains(&addr)
}

fn helper_has_clip(helper: &ClipHelper) -> bool {
    let addr = helper.0.as_ptr() as usize + HELPER_CLIP_OFF;
    // SAFETY: inside our own 0xA0-byte allocation.
    is_readable_range(addr, 8) && unsafe { std::ptr::read_unaligned(addr as *const u64) } != 0
}

impl Pool {
    /// Slot of `ped`, or a free one (constructing a new helper when the pool still grows).
    unsafe fn slot_for(&mut self, fns: &ClipFns, ped: usize) -> Option<&mut Slot> {
        if let Some(i) = self.slots.iter().position(|s| s.ped == ped) {
            return self.slots.get_mut(i);
        }
        if let Some(i) = self.slots.iter().position(|s| s.ped == 0) {
            let s = &mut self.slots[i];
            s.ped = ped;
            return Some(s);
        }
        if self.slots.len() >= MAX_SLOTS {
            return None;
        }
        let mut helper = Box::new(ClipHelper([0; HELPER_SIZE]));
        // SAFETY: zeroed, 16-byte aligned, 0xA0 bytes as the engine expects; constructed once.
        let ctor: CtorFn = unsafe { std::mem::transmute(fns.ctor) };
        unsafe { ctor(helper.0.as_mut_ptr()) };
        self.slots.push(Slot {
            helper,
            req: Box::new(ClipSetRequest {
                handle: std::ptr::null_mut(),
                tag: u32::from(REQUEST_TAG),
                _pad: 0,
            }),
            ped,
            pending: None,
            task: None,
            playing: false,
        });
        self.slots.last_mut()
    }
}

unsafe fn stop_slot(fns: &ClipFns, slot: &mut Slot) {
    slot.pending = None;
    slot.task = None;
    if slot.playing || helper_has_clip(&slot.helper) {
        // SAFETY: constructed helper, script tick thread.
        let stop: HelperFn = unsafe { std::mem::transmute(fns.stop) };
        unsafe { stop(slot.helper.0.as_mut_ptr()) };
    }
    slot.playing = false;
}

/// Queues `clip` from clip set `set` on `ped` (entity pointer). The set is streamed in first;
/// [`tick`] starts the clip once it is ready. Returns false when the helpers are not resolved.
///
/// # Safety
/// Script tick thread only; `ped` must be a live ped entity.
pub unsafe fn play(
    base: usize,
    ext: &ResolvedExtendedSync,
    ped: usize,
    set: u32,
    clip: u32,
    flags: u32,
    now: Instant,
) -> bool {
    let request = ClipRequest {
        set,
        clip,
        flags,
        blend_in: BLEND_IN,
        task: None,
    };
    unsafe { request_clip(base, ext, ped, request, now) }
}

pub(crate) unsafe fn request_clip(
    base: usize,
    ext: &ResolvedExtendedSync,
    ped: usize,
    request: ClipRequest,
    now: Instant,
) -> bool {
    let ClipRequest {
        set,
        clip,
        flags,
        blend_in,
        task,
    } = request;
    if !is_plausible_user_ptr(ped) || set == 0 || clip == 0 {
        return false;
    }
    let Ok(mut pool) = POOL.lock() else {
        return false;
    };
    let Some(fns) = pool.fns.or_else(|| ClipFns::resolve(base, ext)) else {
        return false;
    };
    pool.fns = Some(fns);
    let Some(slot) = (unsafe { pool.slot_for(&fns, ped) }) else {
        return false;
    };
    unsafe { stop_slot(&fns, slot) };
    // SAFETY: the slot's own request block; the engine reuses it for the same or another set.
    let request: RequestFn = unsafe { std::mem::transmute(fns.request) };
    unsafe {
        request(
            &mut *slot.req,
            set,
            REQUEST_KIND,
            REQUEST_PRIORITY,
            REQUEST_TAG,
        )
    };
    slot.task = task;
    slot.pending = Some(Pending {
        set,
        clip,
        flags,
        blend_in,
        requests: 1,
        since: now,
    });
    true
}

/// Stops the clip on `ped`, if any. Returns true when `ped` had a slot.
///
/// # Safety
/// Script tick thread only.
pub unsafe fn stop(ped: usize) -> bool {
    let Ok(mut pool) = POOL.lock() else {
        return false;
    };
    let Some(fns) = pool.fns else {
        return false;
    };
    let Some(slot) = pool.slots.iter_mut().find(|s| s.ped == ped && ped != 0) else {
        return false;
    };
    unsafe { stop_slot(&fns, slot) };
    true
}

/// Stops and frees `ped`'s slot. Call right before the ped is destroyed.
///
/// # Safety
/// Script tick thread only.
pub unsafe fn release_for_ped(ped: usize) {
    if ped == 0 {
        return;
    }
    let Ok(mut pool) = POOL.lock() else {
        return;
    };
    let Some(fns) = pool.fns else {
        return;
    };
    for slot in pool.slots.iter_mut().filter(|s| s.ped == ped) {
        unsafe { stop_slot(&fns, slot) };
        slot.ped = 0;
    }
}

/// Starts clips whose set has streamed in, gives up on slow ones, and updates playing helpers.
///
/// # Safety
/// Script tick thread only, once per tick.
pub unsafe fn tick(now: Instant) {
    let Ok(mut pool) = POOL.lock() else {
        return;
    };
    let Some(fns) = pool.fns else {
        return;
    };
    // SAFETY: resolved engine functions with the documented prototypes.
    let (request, ready, start, update) = unsafe {
        (
            std::mem::transmute::<usize, RequestFn>(fns.request),
            std::mem::transmute::<usize, ReadyFn>(fns.ready),
            std::mem::transmute::<usize, StartFn>(fns.start),
            std::mem::transmute::<usize, HelperFn>(fns.update),
        )
    };
    for slot in pool.slots.iter_mut().filter(|s| s.ped != 0) {
        if slot
            .task
            .as_ref()
            .is_some_and(|task| task.strong_count() == 0)
        {
            unsafe { stop_slot(&fns, slot) };
            continue;
        }
        if let Some(p) = slot.pending.as_mut() {
            let (set, clip, flags) = (p.set, p.clip, p.flags);
            let blend_in = p.blend_in;
            let waited = now.saturating_duration_since(p.since);
            if !p.can_request(now) {
                slot.pending = None;
                slot.task = None;
                crate::diag_log::log(
                    "emote_clip_timeout",
                    &format!(
                        "set=0x{set:08X} clip=0x{clip:08X} waited_ms={}",
                        waited.as_millis()
                    ),
                );
                continue;
            }
            p.requests += 1;
            // The engine re-requests every tick while it waits; same set on the same block.
            unsafe {
                request(
                    &mut *slot.req,
                    set,
                    REQUEST_KIND,
                    REQUEST_PRIORITY,
                    REQUEST_TAG,
                )
            };
            let is_ready = !slot.req.handle.is_null() && unsafe { ready(slot.req.handle) } != 0;
            if is_ready {
                slot.pending = None;
                let ret = unsafe {
                    start(
                        slot.helper.0.as_mut_ptr(),
                        slot.ped as *mut u8,
                        &set,
                        &clip,
                        blend_in,
                        BLEND_OUT,
                        flags,
                        0,
                        1,
                    )
                };
                slot.playing = ret != 0;
                if !slot.playing {
                    slot.task = None;
                }
                crate::diag_log::log(
                    "emote_clip_start",
                    &format!(
                        "set=0x{set:08X} clip=0x{clip:08X} flags=0x{flags:X} ready_ms={} ret={ret}",
                        waited.as_millis()
                    ),
                );
            }
            continue;
        }
        if slot.playing {
            if helper_has_clip(&slot.helper) {
                unsafe { update(slot.helper.0.as_mut_ptr()) };
            } else {
                slot.playing = false;
                slot.task = None;
            }
        }
    }
}
