//! Cosmetic markers only. Exact model matching is unverified. Neither hash is a model key:
//! never load an asset or create a physical entity in response to a peer's event.

use crate::discovery::DiscoveredTitle;
use crate::overlay_ui::WorldMarkerRender;
use crate::runtime::untag_ptr;
use crate::world_sync::{
    ENTITY_HANDLE_OFF, is_plausible_user_ptr, read_entity_pos, read_u32_safe, read_u64_safe,
};
use americasm_proto::{BagTarget, BagValue, ClientTransport, PlayerId, SyncedProjectileEvent};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub(crate) const EVENT: &str = "__americasm:projectile";
const MAX_VISUALS: usize = 32;
const MAX_SLOTS: usize = 1024;
const MAX_AGE: Duration = Duration::from_secs(5);

fn distance_sq(a: [f32; 3], b: [f32; 3]) -> f32 {
    (0..3).map(|i| (a[i] - b[i]).powi(2)).sum()
}

struct Visual {
    event: SyncedProjectileEvent,
    handle: u32,
    start: Instant,
    expires: Instant,
}

impl Visual {
    fn position(&self, now: Instant) -> [f32; 3] {
        let t = now.saturating_duration_since(self.start).as_secs_f32();
        let mut pos = self.event.origin;
        if self.event.velocity != [0.0; 3] {
            for (p, v) in pos.iter_mut().zip(self.event.velocity) {
                *p += v * t;
            }
            pos[2] -= 4.905 * t * t;
        }
        pos
    }
}

struct Sample {
    pos: [f32; 3],
    seen: Instant,
    moved: Instant,
    sent: bool,
    settled: bool,
}

#[derive(Default)]
pub(crate) struct ProjectileSync {
    visuals: Vec<Visual>,
    next_id: u32,
    samples: BTreeMap<(usize, u32), Sample>,
    last_scan: Option<Instant>,
    driver_vehicle: Option<u32>,
}

impl ProjectileSync {
    pub(crate) fn receive(
        &mut self,
        sender: PlayerId,
        local: PlayerId,
        bytes: &[u8],
        now: Instant,
    ) {
        if sender != PlayerId::SERVER || !local.is_valid() {
            return;
        }
        let Ok(event) = SyncedProjectileEvent::decode(bytes) else {
            return;
        };
        if !event.shooter_id.is_valid() || event.shooter_id == local {
            return;
        }
        self.visuals.retain(|v| now < v.expires);
        if event.velocity == [0.0; 3]
            && let Some(v) = self
                .visuals
                .iter_mut()
                .filter(|v| {
                    v.event.shooter_id == event.shooter_id
                        && v.event.projectile_hash == event.projectile_hash
                        && v.event.velocity != [0.0; 3]
                })
                .min_by(|a, b| {
                    distance_sq(a.position(now), event.origin)
                        .total_cmp(&distance_sq(b.position(now), event.origin))
                })
        {
            v.event = event;
            return;
        }
        if self.visuals.len() >= MAX_VISUALS {
            self.visuals.remove(0);
        }
        self.next_id = self.next_id.wrapping_add(1);
        let ttl = Duration::from_millis(u64::from(event.fuse_ms) + 2000).min(MAX_AGE);
        self.visuals.push(Visual {
            event,
            handle: 0xc000_0000 | self.next_id,
            start: now,
            expires: now + ttl,
        });
    }

    pub(crate) fn peer_left(&mut self, id: PlayerId) {
        self.visuals.retain(|v| v.event.shooter_id != id);
    }

    pub(crate) fn clear_near(&mut self, pos: [f32; 3], now: Instant) {
        self.visuals
            .retain(|v| distance_sq(v.position(now), pos) > 9.0);
    }

    pub(crate) fn append_markers(&mut self, now: Instant, out: &mut Vec<WorldMarkerRender>) {
        self.visuals.retain(|v| now < v.expires);
        out.extend(self.visuals.iter().map(|v| {
            let mut pos = v.position(now);
            // The centre of a diamond marker is 0.9 scale units above its anchor.
            pos[2] -= 0.18;
            WorldMarkerRender {
                handle: v.handle,
                kind: 1,
                pos,
                scale: [0.2; 3],
                color: [218, 234, 221, 255],
                draw_dist: 100.0,
                ground: None,
                visible: 1.0,
            }
        }));
    }

    // Only the script thread reads the pool. A missing optional signature disables sampling.
    pub(crate) fn tick(
        &mut self,
        title: &DiscoveredTitle,
        transport: &mut ClientTransport,
        ped: usize,
        driven: Option<usize>,
        now: Instant,
    ) {
        if let Some(BagValue::Str(value)) = transport
            .state_bags()
            .get(BagTarget::Global, "__convar:sync_projectiles")
            && !["on", "true", "1", "yes"]
                .iter()
                .any(|v| value.trim().eq_ignore_ascii_case(v))
        {
            self.samples.clear();
            self.visuals.clear();
            return;
        }
        if self
            .last_scan
            .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(16))
        {
            return;
        }
        self.last_scan = Some(now);
        let Some(local) = transport.local_player_id() else {
            return;
        };
        let Some(rva) = title.world_3d_sync.projectile_pool else {
            return;
        };
        let Some(pool) = read_u64_safe(title.base + rva)
            .map(untag_ptr)
            .filter(|p| is_plausible_user_ptr(*p))
        else {
            self.samples.clear();
            return;
        };
        let handle =
            |p: usize| read_u32_safe(p + ENTITY_HANDLE_OFF).filter(|&h| h != 0 && h != u32::MAX);
        let Some(owner) = handle(ped) else { return };
        self.driver_vehicle = driven.and_then(handle);
        for event in self.sample(local, owner, pool, now) {
            if let Ok(bytes) = event.encode_array()
                && transport.send_net_event(EVENT, &bytes).is_err()
            {
                break;
            }
        }
    }

    fn sample(
        &mut self,
        local: PlayerId,
        owner: u32,
        pool: usize,
        now: Instant,
    ) -> Vec<SyncedProjectileEvent> {
        let mut events = Vec::new();
        let Some((items, flags, stride, count, mask)) = pool_layout(pool) else {
            self.samples.clear();
            return events;
        };
        for index in 0..count {
            let Some(word) = read_u32_safe(flags + index * 4).filter(|w| w & mask == mask) else {
                continue;
            };
            let slot = items + index * stride;
            let Some(source) = read_u32_safe(slot + 0x2c) else {
                continue;
            };
            if source != owner && self.driver_vehicle != Some(source) {
                continue;
            }
            let Some(kind) = read_u32_safe(slot + 0x10).filter(|k| *k != 0) else {
                continue;
            };
            let Some(entity) = read_u64_safe(slot + 8)
                .map(untag_ptr)
                .filter(|p| is_plausible_user_ptr(*p))
            else {
                continue;
            };
            let Some(pos) = read_entity_pos(entity) else {
                continue;
            };
            if read_u32_safe(flags + index * 4) != Some(word) {
                continue;
            }
            // Two samples determine initial motion. Generation changes must not reuse velocity.
            let prev = self.samples.entry((index, word >> 17)).or_insert(Sample {
                pos,
                seen: now,
                moved: now,
                sent: false,
                settled: false,
            });
            let dt = now.saturating_duration_since(prev.seen);
            prev.seen = now;
            if dt.is_zero() || prev.settled {
                continue;
            }
            let start = std::mem::replace(&mut prev.pos, pos);
            if dt > Duration::from_millis(250) {
                prev.moved = now;
                continue;
            }
            let moving = distance_sq(start, pos) > 0.0001;
            if moving {
                prev.moved = now;
                if prev.sent {
                    continue;
                }
            } else if now.saturating_duration_since(prev.moved) < Duration::from_millis(120) {
                continue;
            }
            let event = SyncedProjectileEvent {
                shooter_id: local,
                // Neither the source class nor its timer has a verified mapping. The timeout
                // is cosmetic only and never schedules a gameplay action.
                weapon_hash: 0,
                projectile_hash: kind,
                origin: if moving { start } else { pos },
                velocity: if moving {
                    std::array::from_fn(|i| (pos[i] - start[i]) / dt.as_secs_f32())
                } else {
                    [0.0; 3]
                },
                target_net_id: None,
                fuse_ms: 1000,
            };
            if event.validate().is_ok() && events.len() < MAX_VISUALS {
                events.push(event);
                prev.sent = true;
                prev.settled = !moving;
            }
        }
        self.samples.retain(|_, sample| sample.seen == now);
        events
    }
}

fn pool_layout(pool: usize) -> Option<(usize, usize, usize, usize, u32)> {
    if !is_plausible_user_ptr(pool) || read_u32_safe(pool + 0x10)? == 0 {
        return None;
    }
    let items = usize::try_from(read_u64_safe(pool)?).ok()?;
    let flags = usize::try_from(read_u64_safe(pool + 0x28)?).ok()?;
    let stride = read_u32_safe(pool + 8)? as usize;
    let count = read_u32_safe(pool + 12)? as usize;
    let mask = read_u32_safe(pool + 0x30)?;
    (is_plausible_user_ptr(items)
        && is_plausible_user_ptr(flags)
        && mask != 0
        && (0x30..=0x4000).contains(&stride)
        && (1..=MAX_SLOTS).contains(&count))
    .then_some((items, flags, stride, count, mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: u32) -> SyncedProjectileEvent {
        SyncedProjectileEvent {
            shooter_id: PlayerId(4),
            weapon_hash: 0,
            projectile_hash: id,
            origin: [0.0, 0.0, 10.0],
            velocity: [2.0, 0.0, 0.0],
            target_net_id: None,
            fuse_ms: 1000,
        }
    }

    fn markers(sync: &mut ProjectileSync, now: Instant) -> Vec<WorldMarkerRender> {
        let mut out = Vec::new();
        sync.append_markers(now, &mut out);
        out
    }

    #[test]
    fn projectile_visual_only_accepts_remote_server_reports_then_settles_and_expires() {
        let mut sync = ProjectileSync::default();
        let now = Instant::now();
        let local = PlayerId(5);
        let bytes = event(2).encode_array().unwrap();
        sync.receive(PlayerId(4), local, &bytes, now);
        sync.receive(PlayerId::SERVER, PlayerId(4), &bytes, now);
        sync.receive(PlayerId::SERVER, local, &bytes[..39], now);
        assert!(markers(&mut sync, now).is_empty());
        sync.receive(PlayerId::SERVER, local, &bytes, now);
        let later = now + Duration::from_millis(500);
        let moving = markers(&mut sync, later);
        assert_eq!(moving.len(), 1);
        assert!((moving[0].pos[0] - 1.0).abs() < 0.001);
        let mut stop = event(2);
        stop.origin = [1.0, 0.0, 8.0];
        stop.velocity = [0.0; 3];
        sync.receive(
            PlayerId::SERVER,
            local,
            &stop.encode_array().unwrap(),
            later,
        );
        let settled = markers(&mut sync, later + Duration::from_secs(1));
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].handle, moving[0].handle);
        assert_eq!(settled[0].pos[0], 1.0);
        assert!(markers(&mut sync, now + Duration::from_secs(4)).is_empty());
    }

    #[test]
    fn projectile_visual_live_cap_evicts_oldest_without_reusing_active_handles() {
        let mut sync = ProjectileSync::default();
        let now = Instant::now();
        for id in 1..=40 {
            let mut item = event(id);
            item.origin[0] = id as f32;
            sync.receive(
                PlayerId::SERVER,
                PlayerId(5),
                &item.encode_array().unwrap(),
                now,
            );
        }
        let out = markers(&mut sync, now);
        assert_eq!(out.len(), 32);
        assert!(out.iter().all(|m| m.pos[0] >= 9.0));
        let ids: std::collections::HashSet<_> = out.iter().map(|m| m.handle).collect();
        assert_eq!(ids.len(), 32);
    }

    #[test]
    fn projectile_visual_samples_only_local_live_slots_and_sends_once_per_generation() {
        let mut sync = ProjectileSync::default();
        let mut pool = [0_u64; 8];
        let mut slot = [0_u64; 96];
        #[repr(align(16))]
        struct Entity([u64; 32]);
        let mut entity = Entity([0; 32]);
        let mut flag = 1_u32 | (1 << 17);
        pool[0] = slot.as_ptr() as u64;
        pool[1] = (1_u64 << 32) | 768;
        pool[2] = 1;
        pool[5] = std::ptr::addr_of!(flag) as u64;
        pool[6] = 1;
        slot[1] = entity.0.as_ptr() as u64 | 3;
        slot[2] = 17;
        slot[5] = 123_u64 << 32;
        entity.0[14] = u64::from(1.0_f32.to_bits());
        let ptr = pool.as_ptr() as usize;
        let now = Instant::now();
        let mut step =
            |owner, ms| sync.sample(PlayerId(4), owner, ptr, now + Duration::from_millis(ms));
        assert!(step(111, 0).is_empty());
        assert!(step(123, 10).is_empty());
        entity.0[14] = u64::from(2.0_f32.to_bits());
        let first = step(123, 60);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].projectile_hash, 17);
        assert_eq!(first[0].origin[0], 1.0);
        assert!((first[0].velocity[0] - 20.0).abs() < 0.01);
        entity.0[14] = u64::from(3.0_f32.to_bits());
        assert!(step(123, 110).is_empty());
        flag = 1 | (2 << 17);
        std::hint::black_box(&flag);
        assert!(step(123, 160).is_empty());
        entity.0[14] = u64::from(4.0_f32.to_bits());
        assert_eq!(step(123, 210).len(), 1);
        flag = 0;
        assert!(step(123, 260).is_empty());
        std::hint::black_box((flag, entity, slot));
    }
}
