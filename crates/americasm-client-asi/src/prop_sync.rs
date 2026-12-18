//! Broken map objects. No script handles are allocated. The registry owns bucket scope
//! and replay. Drop this state on a bucket or session change.
use crate::discovery::{ResolvedWorld3dSync, is_readable_range};
use crate::runtime::untag_ptr;
use crate::world_props::{dist, handle_good};
use crate::world_sync::{
    ENTITY_HANDLE_OFF, MAX_PENDING_WORLD_OBJECTS, WORLD_OBJ_BROKEN_OFF, WORLD_OBJ_FLAG_BROKEN,
    WORLD_OBJ_SAME_PLACE_M, WorldObjectDeltaOut, WorldObjectSample, WorldObjectStateTracker,
    is_plausible_user_ptr, is_valid_world_pos, read_entity_pos, read_u8_safe, read_u32_safe,
    read_u64_safe,
};
use std::collections::HashMap;
use std::time::Instant;

const PAGE: usize = 256;
const MAX_APPLY: usize = 4;
const GOING_OFF: u32 = 1;
const BROKEN: u32 = 2;
const HAS_FRAGMENT: u32 = 0x10;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Pool {
    items: usize,
    flags: usize,
    stride: usize,
    slots: usize,
    used: u32,
}

impl Pool {
    fn read(ptr: usize) -> Option<Self> {
        if !is_plausible_user_ptr(ptr) {
            return None;
        }
        let pool = Self {
            items: untag_ptr(read_u64_safe(ptr)?),
            flags: untag_ptr(read_u64_safe(ptr + 0x28)?),
            stride: read_u32_safe(ptr + 8)? as usize,
            slots: read_u32_safe(ptr + 12)? as usize,
            used: read_u32_safe(ptr + 0x30)?,
        };
        (is_plausible_user_ptr(pool.items)
            && is_plausible_user_ptr(pool.flags)
            && (0xb4..=0x4000).contains(&pool.stride)
            && (1..=0x20000).contains(&pool.slots)
            && pool.used != 0)
            .then_some(pool)
    }

    fn sample(&self, slot: usize) -> Option<WorldObjectSample> {
        if slot >= self.slots {
            return None;
        }
        let word = read_u32_safe(self.flags + slot * 4)?;
        if word & self.used != self.used {
            return None;
        }
        let ptr = self.items + slot * self.stride;
        let handle = read_u32_safe(ptr + ENTITY_HANDLE_OFF)?;
        if handle as usize & 0x1ffff != slot
            || !handle_good(handle, word, self.used)
            || read_u8_safe(ptr + 0x30)? & 0xfe != 4
        {
            return None;
        }
        let flags = read_u32_safe(ptr + WORLD_OBJ_BROKEN_OFF)?;
        if flags & GOING_OFF != 0 {
            return None;
        }
        let model = untag_ptr(read_u64_safe(ptr + 0x20)?);
        if !is_plausible_user_ptr(model) {
            return None;
        }
        let model_hash = read_u32_safe(model + 0x60)?;
        let pos = read_entity_pos(ptr)?;
        (model_hash != 0 && is_valid_world_pos(pos)).then_some(WorldObjectSample {
            ptr,
            generation: handle >> 22,
            model_hash,
            pos,
            state_bits: if flags & BROKEN != 0 {
                WORLD_OBJ_FLAG_BROKEN
            } else {
                0
            },
        })
    }

    fn ready(&self, sample: WorldObjectSample) -> bool {
        let Some(offset) = sample.ptr.checked_sub(self.items) else {
            return false;
        };
        let Some(live) = self.sample(offset / self.stride) else {
            return false;
        };
        live.ptr == sample.ptr
            && live.generation == sample.generation
            && live.model_hash == sample.model_hash
            && live.state_bits == 0
            && read_u32_safe(live.ptr + WORLD_OBJ_BROKEN_OFF).is_some_and(|f| f & HAS_FRAGMENT != 0)
    }
}

#[derive(Default)]
pub struct PropSync {
    pool: Option<Pool>,
    page: usize,
    // scan_readonly forgets absent slots. Each page needs its own previous pass.
    pages: Vec<WorldObjectStateTracker>,
    remote: HashMap<u32, Vec<[f32; 3]>>,
    remote_count: usize,
}

impl PropSync {
    /// Retain the desired state across stream-out and stream-in.
    pub fn queue_remote(&mut self, model: u32, pos: [f32; 3], _now: Instant) {
        if model == 0 || !is_valid_world_pos(pos) || self.remote_count >= MAX_PENDING_WORLD_OBJECTS
        {
            return;
        }
        let places = self.remote.entry(model).or_default();
        if !places
            .iter()
            .any(|&p| dist(p, pos) <= WORLD_OBJ_SAME_PLACE_M)
        {
            places.push(pos);
            self.remote_count += 1;
        }
    }

    fn scan(
        &mut self,
        ptr: usize,
        now: Instant,
        mut apply: impl FnMut(WorldObjectSample),
    ) -> Vec<WorldObjectDeltaOut> {
        let Some(pool) = Pool::read(ptr) else {
            return Vec::new();
        };
        if self.pool != Some(pool) {
            self.pool = Some(pool);
            self.page = 0;
            self.pages.clear();
            self.pages
                .resize_with(pool.slots.div_ceil(PAGE), WorldObjectStateTracker::default);
        }
        let start = self.page * PAGE;
        let tracker = &mut self.pages[self.page];
        self.page = (self.page + 1) % pool.slots.div_ceil(PAGE);
        let samples: Vec<_> = (start..pool.slots.min(start + PAGE))
            .filter_map(|slot| pool.sample(slot))
            .collect();
        for sample in &samples {
            if sample.state_bits == 0
                && let Some(places) = self.remote.get(&sample.model_hash)
                && let Some(&pos) = places
                    .iter()
                    .find(|&&p| dist(p, sample.pos) <= WORLD_OBJ_SAME_PLACE_M)
            {
                tracker.queue_remote(sample.model_hash, pos, WORLD_OBJ_FLAG_BROKEN, now);
            }
        }
        let (out, todos) = tracker.scan_readonly(&samples, now);
        let mut applied = 0;
        for todo in todos {
            if let Some(&sample) = samples
                .iter()
                .find(|s| s.ptr == todo.ptr && s.generation == todo.generation)
                && Pool::read(ptr) == Some(pool)
                && pool.ready(sample)
            {
                apply(sample);
                applied += 1;
                if applied >= MAX_APPLY {
                    break;
                }
            }
        }
        out
    }

    /// # Safety
    /// Main script tick only. The base and resolved addresses must belong to the live title.
    pub unsafe fn tick(
        &mut self,
        base: usize,
        w3d: &ResolvedWorld3dSync,
        now: Instant,
    ) -> Vec<WorldObjectDeltaOut> {
        let (Some(pool), Some(get), Some(break_all)) = (
            w3d.object_pool,
            w3d.entity_frag_inst,
            w3d.frag_break_all_groups,
        ) else {
            return Vec::new();
        };
        let Some(ptr) = read_u64_safe(base + pool).map(untag_ptr) else {
            return Vec::new();
        };
        if get == 0
            || break_all == 0
            || !is_readable_range(base + get, 1)
            || !is_readable_range(base + break_all, 1)
        {
            return Vec::new();
        }
        // SAFETY: optional direct signatures from the current image, only invoked after
        // rechecking the slot generation, type, fragment ownership and destruction flag.
        let get: unsafe extern "system" fn(usize) -> usize =
            unsafe { std::mem::transmute(base + get) };
        let break_all: unsafe extern "system" fn(usize) =
            unsafe { std::mem::transmute(base + break_all) };
        self.scan(ptr, now, |sample| {
            let frag = unsafe { get(sample.ptr) };
            if is_plausible_user_ptr(frag)
                && is_readable_range(frag, 0x1b0)
                && let Some(groups) = read_u64_safe(frag + 0x1a8).map(untag_ptr)
                && is_plausible_user_ptr(groups)
                && is_readable_range(groups + 0x34, 4)
            {
                unsafe { break_all(frag) };
            }
        })
    }
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[derive(Clone)]
    #[repr(align(16))]
    struct Aligned<const N: usize>([u32; N]);

    #[test]
    fn prop_sync_preserves_origins_across_pages_and_suppresses_remote_echo() {
        let mut items = vec![Aligned([0u32; 64]); 257];
        let mut model = Aligned([0u32; 32]);
        model.0[0x60 / 4] = 123;
        let mut words = Aligned([0u32; 260]);
        let mut pool = Aligned([0u32; 16]);
        let set_ptr = |buf: &mut [u32], offset: usize, address: usize| {
            buf[offset / 4] = address as u32;
            buf[offset / 4 + 1] = (address >> 32) as u32;
        };
        set_ptr(&mut pool.0, 0, items.as_ptr() as usize);
        set_ptr(&mut pool.0, 0x28, words.0.as_ptr() as usize);
        pool.0[2] = 256;
        pool.0[3] = 257;
        pool.0[12] = 1;
        for i in [0, 256] {
            let obj = &mut items[i].0;
            set_ptr(obj, 0x20, model.0.as_ptr() as usize);
            obj[0x30 / 4] = 4;
            obj[0x70 / 4] = (i as f32 + 10.).to_bits();
            obj[0x9c / 4] = i as u32 | (1 << 22);
            obj[0xb0 / 4] = 0x10;
            words.0[i] = 1 | (1 << 17);
        }
        let ptr = pool.0.as_ptr() as usize;
        let mut sync = PropSync::default();
        let now = Instant::now();
        sync.queue_remote(123, [266., 0., 0.], now);
        let mut applied = Vec::new();
        assert!(sync.scan(ptr, now, |_| panic!()).is_empty());
        assert!(sync.scan(ptr, now, |s| applied.push(s)).is_empty());
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].ptr, items[256].0.as_ptr() as usize);
        let view = Pool::read(ptr).unwrap();
        let saved = applied[0];
        assert!(view.ready(saved));
        words.0[256] = 0;
        assert!(!view.ready(saved));
        words.0[256] = 1 | (2 << 17);
        items[256].0[0x9c / 4] = 256 | (2 << 22);
        assert!(!view.ready(saved));
        words.0[256] = 1 | (1 << 17);
        items[256].0[0x9c / 4] = 256 | (1 << 22);
        items[256].0[0xb0 / 4] = 0x11;
        assert!(!view.ready(saved));
        items[256].0[0xb0 / 4] = 0x10;
        items[256].0[0xb0 / 4] |= 2;
        items[0].0[0xb0 / 4] |= 2;
        items[0].0[0x70 / 4] = 11f32.to_bits();
        let out = sync.scan(ptr, now, |_| panic!());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].origin_pos, [10., 0., 0.]);
        assert_eq!(out[0].new_bits, 1);
        assert!(sync.scan(ptr, now, |_| panic!()).is_empty());
        // A replacement in the same slot must get the remembered remote state.
        words.0[256] = 1 | (2 << 17);
        items[256].0[0x9c / 4] = 256 | (2 << 22);
        items[256].0[0xb0 / 4] = 0x10;
        assert!(sync.scan(ptr, now, |_| panic!()).is_empty());
        assert!(sync.scan(ptr, now, |s| applied.push(s)).is_empty());
        assert_eq!(applied[1].generation, 2);
        assert_eq!(applied[1].generation, words.0[256] >> 17);

        // Drive the resolved call path against a synthetic fragment, never the game.
        extern "system" fn fragment(object: usize) -> usize {
            read_u64_safe(object + 0x38).map_or(0, untag_ptr)
        }
        unsafe extern "system" fn record_break(fragment: usize) {
            // SAFETY: the fixture supplies a writable, aligned counter at offset zero.
            unsafe { *(fragment as *mut u32) += 1 };
        }
        let mut frag = Aligned([0u32; 112]);
        let groups = Aligned([0u32; 16]);
        set_ptr(&mut frag.0, 0x1a8, groups.0.as_ptr() as usize);
        set_ptr(&mut items[256].0, 0x38, frag.0.as_mut_ptr() as usize);
        let globals = ResolvedWorld3dSync {
            object_pool: Some(std::ptr::addr_of!(ptr) as usize),
            entity_frag_inst: Some(fragment as *const () as usize),
            frag_break_all_groups: Some(record_break as *const () as usize),
            ..Default::default()
        };
        // SAFETY: base zero makes the supplied test addresses absolute.
        unsafe {
            sync.tick(0, &globals, now);
            sync.tick(0, &globals, now);
        }
        assert_eq!(frag.0[0], 1);
    }
}
