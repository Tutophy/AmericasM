use super::{
    DiscoveredTitle, ENTITY_HANDLE_OFF, RemoteAvatar, StandaloneWorldSync, is_valid_ped_entity,
    read_u32_safe, read_usize_safe,
};
use crate::emote_clip::{self, ClipRequest};
use americasm_proto::facet::{self, FACET_PED_ANIM, FacetDelta, FacetTarget, PedAnim};
use americasm_proto::{ClientTransport, PlayerId};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SAFE_FLAGS: u32 = 0x20 | 0x8000 | 0x20_0000;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Actor {
    pid: PlayerId,
    ped: usize,
    handle: u32,
}

impl Actor {
    fn is_copy_of_peer(self, local: Self) -> bool {
        self.pid.is_valid()
            && self.pid != local.pid
            && self.ped != local.ped
            && self.handle != 0
            && self.handle != local.handle
    }
}

fn clip_key(name: &str) -> Option<u32> {
    let key = if let Some(hex) = name.strip_prefix("0x").or_else(|| name.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        name.parse()
            .unwrap_or_else(|_| crate::metaped_wardrobe::joaat(name))
    };
    (key != 0).then_some(key)
}

struct Playback {
    lease: Arc<()>,
    until: Option<Instant>,
}

impl Playback {
    fn start(
        anim: &PedAnim,
        now: Instant,
        request: impl FnOnce(ClipRequest) -> bool,
    ) -> Option<Self> {
        if anim.duration_ms == 0 {
            return None;
        }
        let lease = Arc::new(());
        let clip = ClipRequest {
            set: clip_key(&anim.dict)?,
            clip: clip_key(&anim.clip)?,
            flags: anim.flags & SAFE_FLAGS,
            blend_in: anim.blend_in.clamp(0.1, 8.0),
            task: Some(Arc::downgrade(&lease)),
        };
        request(clip).then(|| Self {
            lease,
            until: u64::try_from(anim.duration_ms)
                .ok()
                .map(|ms| now + Duration::from_millis(ms)),
        })
    }

    fn live(&self, now: Instant) -> bool {
        Arc::weak_count(&self.lease) != 0 && self.until.is_none_or(|end| now < end)
    }
}

#[derive(Default)]
struct Sender {
    sent: Option<PedAnim>,
    charges: VecDeque<(Instant, usize)>,
}

impl Sender {
    fn publish(
        &mut self,
        pid: PlayerId,
        desired: Option<&PedAnim>,
        now: Instant,
        send: impl FnOnce(FacetDelta) -> bool,
    ) {
        if !pid.is_valid() || desired == self.sent.as_ref() {
            return;
        }
        while self
            .charges
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= Duration::from_secs(1))
        {
            self.charges.pop_front();
        }
        let Some(spec) = facet::spec(FACET_PED_ANIM) else {
            return;
        };
        let used: usize = self.charges.iter().map(|(_, cost)| cost).sum();
        let mut delta = FacetDelta {
            target: FacetTarget::Player(pid),
            facet: FACET_PED_ANIM,
            sub: 0,
            epoch: 0,
            seq: 0,
            payload: Vec::new(),
        };
        let clear_cost = delta.wire_len();
        let remaining = (spec.budget_bps as usize).saturating_sub(used);
        if remaining < clear_cost {
            return;
        }
        if let Some(anim) = desired {
            delta.payload = anim.encode();
            if delta.wire_len() + clear_cost > remaining {
                if self.sent.is_none() {
                    return;
                }
                delta.payload.clear();
            }
        }
        let clearing = delta.payload.is_empty();
        self.charges.push_back((now, delta.wire_len()));
        if send(delta) {
            self.sent = if clearing { None } else { desired.cloned() };
        }
    }
}

struct Remote {
    actor: Actor,
    revision: u32,
    playback: Option<Playback>,
}

#[derive(Default)]
pub(super) struct TaskAnimations {
    pending: Option<(PlayerId, PedAnim)>,
    local: Option<(Actor, PedAnim, Playback)>,
    sender: Sender,
    remote: HashMap<PlayerId, Remote>,
}

impl TaskAnimations {
    fn update_local(
        &mut self,
        local: Actor,
        now: Instant,
        request: impl FnOnce(ClipRequest) -> bool,
    ) {
        self.local
            .take_if(|(actor, _, clip)| *actor != local || !clip.live(now));
        if let Some((owner, anim)) = self.pending.take()
            && owner == local.pid
            && let Some(clip) = Playback::start(&anim, now, request)
        {
            self.local = Some((local, anim, clip));
        }
    }

    pub(super) fn flags(&self, pid: PlayerId) -> Option<u32> {
        self.local
            .as_ref()
            .filter(|(actor, _, _)| actor.pid == pid)
            .map(|(_, anim, _)| anim.flags & SAFE_FLAGS)
    }

    pub(super) fn interrupt(&mut self, pid: PlayerId) -> bool {
        if let Some(remote) = self.remote.get_mut(&pid) {
            remote.playback = None;
        }
        let pending = self.pending.take_if(|(player, _)| *player == pid);
        let playing = self.local.take_if(|(actor, _, _)| actor.pid == pid);
        pending.is_some() || playing.is_some()
    }

    pub(super) fn forget(&mut self, pid: PlayerId) {
        self.remote.remove(&pid);
        self.interrupt(pid);
    }

    pub(super) fn remote_playing(&self, pid: PlayerId) -> bool {
        self.remote
            .get(&pid)
            .is_some_and(|remote| remote.playback.is_some())
    }

    fn update_remote(
        &mut self,
        local: Actor,
        actor: Actor,
        revision: Option<u32>,
        now: Instant,
        read: impl FnOnce() -> Option<PedAnim>,
        request: impl FnOnce(ClipRequest) -> bool,
    ) {
        let Some(revision) = revision.filter(|_| actor.is_copy_of_peer(local)) else {
            self.remote.remove(&actor.pid);
            return;
        };
        if let Some(previous) = self.remote.get_mut(&actor.pid)
            && previous.actor == actor
            && previous.revision == revision
        {
            previous.playback.take_if(|clip| !clip.live(now));
            return;
        }
        let playback = read().and_then(|anim| Playback::start(&anim, now, request));
        self.remote.insert(
            actor.pid,
            Remote {
                actor,
                revision,
                playback,
            },
        );
    }
}

impl RemoteAvatar {
    pub(super) fn accepts_task_anim(&self) -> bool {
        !self.downed
            && self.missing_comps == 0
            && is_valid_ped_entity(self.ped_ptr, self.handle, self.vtable)
    }
}

impl StandaloneWorldSync {
    pub(crate) fn queue_task_anim(&mut self, pid: PlayerId, anim: PedAnim) {
        if pid.is_valid() {
            self.interrupt_emote(pid);
            self.task_anims.pending = Some((pid, anim));
        }
    }

    pub(crate) fn stop_task_anim(&mut self, pid: PlayerId) -> bool {
        self.task_anims.interrupt(pid)
    }

    pub(crate) unsafe fn sync_task_animations(
        &mut self,
        title: DiscoveredTitle,
        transport: &mut ClientTransport,
        local_ped: usize,
        now: Instant,
    ) {
        let tasks = &mut self.task_anims;
        let Some(pid) = transport.local_player_id().filter(|pid| pid.is_valid()) else {
            *tasks = TaskAnimations::default();
            return;
        };
        let Some(handle) =
            read_u32_safe(local_ped.saturating_add(ENTITY_HANDLE_OFF)).filter(|handle| {
                *handle != 0
                    && read_usize_safe(local_ped)
                        .is_some_and(|vt| is_valid_ped_entity(local_ped, *handle, vt))
            })
        else {
            tasks.local = None;
            tasks.pending = None;
            tasks.remote.clear();
            tasks.sender.publish(pid, None, now, |delta| {
                transport.send_facets(vec![delta]).is_ok()
            });
            return;
        };
        let local = Actor {
            pid,
            ped: local_ped,
            handle,
        };
        let request = |ped, clip| unsafe {
            emote_clip::request_clip(title.base, &title.extended_sync, ped, clip, now)
        };
        tasks.update_local(local, now, |clip| request(local_ped, clip));
        tasks.sender.publish(
            pid,
            tasks.local.as_ref().map(|(_, anim, _)| anim),
            now,
            |delta| transport.send_facets(vec![delta]).is_ok(),
        );
        tasks.remote.retain(|pid, _| self.avatars.contains_key(pid));
        for (&peer, avatar) in &self.avatars {
            let target = FacetTarget::Player(peer);
            let revision = transport.facet_rev(target, FACET_PED_ANIM);
            if revision.is_none() && !tasks.remote.contains_key(&peer) {
                continue;
            }
            let actor = Actor {
                pid: peer,
                ped: avatar.ped_ptr,
                handle: avatar.handle,
            };
            let revision = revision.filter(|_| avatar.accepts_task_anim());
            tasks.update_remote(
                local,
                actor,
                revision,
                now,
                || {
                    let subs = transport.facet_subs(target, FACET_PED_ANIM);
                    let [(0, payload)] = subs.as_slice() else {
                        return None;
                    };
                    PedAnim::decode(payload)
                },
                |clip| request(actor.ped, clip),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Actor = Actor {
        pid: PlayerId(7),
        ped: 0x10300,
        handle: 17,
    };
    const COPY: Actor = Actor {
        pid: PlayerId(9),
        ped: 0x10700,
        handle: 23,
    };

    fn wave() -> PedAnim {
        PedAnim {
            dict: "0xD90B970A".into(),
            clip: "0xC6E5A1DB".into(),
            flags: u32::MAX,
            duration_ms: -1,
            blend_in: 30.0,
        }
    }

    #[test]
    fn task_anim_only_replays_on_the_remote_copy_and_releases_on_clear_and_prune() {
        let now = Instant::now();
        let mut tasks = TaskAnimations::default();
        for actor in [
            Actor {
                pid: LOCAL.pid,
                ..COPY
            },
            Actor {
                ped: LOCAL.ped,
                ..COPY
            },
            Actor {
                handle: LOCAL.handle,
                ..COPY
            },
            Actor { handle: 0, ..COPY },
        ] {
            tasks.update_remote(
                LOCAL,
                actor,
                Some(1),
                now,
                || panic!("not a copy"),
                |_| unreachable!(),
            );
        }
        for clear in [Some(2), None] {
            let mut slot = None;
            tasks.update_remote(
                LOCAL,
                COPY,
                Some(1),
                now,
                || Some(wave()),
                |clip| {
                    assert_eq!((clip.set, clip.clip), (0xD90B_970A, 0xC6E5_A1DB));
                    assert_eq!(clip.flags, 0x20_8020);
                    assert_eq!(clip.blend_in, 8.0);
                    slot = clip.task;
                    true
                },
            );
            let lease = slot.unwrap();
            assert!(lease.upgrade().is_some());
            assert!(tasks.remote_playing(COPY.pid));
            tasks.update_remote(
                LOCAL,
                COPY,
                Some(1),
                now,
                || panic!("replayed unchanged revision"),
                |_| unreachable!(),
            );
            tasks.update_remote(LOCAL, COPY, clear, now, || None, |_| unreachable!());
            assert!(!tasks.remote_playing(COPY.pid));
            assert!(lease.upgrade().is_none());
        }
    }

    #[test]
    fn task_anim_failed_load_is_not_retried_until_a_new_revision() {
        let mut tasks = TaskAnimations::default();
        let now = Instant::now();
        tasks.update_remote(LOCAL, COPY, Some(1), now, || Some(wave()), |_| false);
        tasks.update_remote(
            LOCAL,
            COPY,
            Some(1),
            now + Duration::from_secs(8),
            || panic!("gave up on this dictionary"),
            |_| unreachable!(),
        );
        assert!(tasks.remote[&COPY.pid].playback.is_none());
    }

    #[test]
    fn task_anim_ends_on_timeout_interruption_replacement_and_engine_end() {
        let now = Instant::now();
        let mut world = StandaloneWorldSync::default();
        let anim = PedAnim {
            duration_ms: 100,
            blend_in: 2.5,
            ..wave()
        };
        let mut slot = None;
        world.queue_task_anim(LOCAL.pid, anim.clone());
        world.task_anims.update_local(LOCAL, now, |clip| {
            assert_eq!(clip.blend_in, 2.5);
            slot = clip.task;
            true
        });
        let lease = slot.unwrap();
        assert!(lease.upgrade().is_some());
        world
            .task_anims
            .update_local(LOCAL, now + Duration::from_millis(100), |_| unreachable!());
        assert!(lease.upgrade().is_none());
        assert!(world.task_anims.local.is_none());
        for end in ["stop", "replace", "engine", "death"] {
            let mut slot = None;
            world.queue_task_anim(LOCAL.pid, wave());
            world.task_anims.update_local(LOCAL, now, |clip| {
                slot = clip.task;
                true
            });
            assert_eq!(world.active_emote_flags(LOCAL.pid), Some(SAFE_FLAGS));
            match end {
                "stop" => assert!(world.stop_task_anim(LOCAL.pid)),
                "replace" => world.queue_task_anim(LOCAL.pid, anim.clone()),
                "engine" => {
                    drop(slot.take());
                    world
                        .task_anims
                        .update_local(LOCAL, now, |_| unreachable!());
                }
                _ => world.interrupt_emote(LOCAL.pid),
            }
            assert!(world.task_anims.local.is_none());
            assert!(slot.is_none_or(|lease| lease.upgrade().is_none()));
        }
    }

    #[test]
    fn task_anim_limits_wire_bytes_coalesces_changes_and_reserves_a_clear() {
        let now = Instant::now();
        let mut sender = Sender::default();
        let mut sent = Vec::new();
        let mut anim = PedAnim {
            dict: "d".repeat(63),
            clip: "c".repeat(63),
            ..wave()
        };
        let mut publish = |desired: Option<&PedAnim>| {
            sender.publish(LOCAL.pid, desired, now, |delta| {
                sent.push(delta);
                true
            });
        };
        publish(Some(&anim));
        publish(Some(&anim));
        for duration_ms in 1..=100 {
            anim.duration_ms = duration_ms;
            publish(Some(&anim));
        }
        publish(None);
        assert_eq!(sent.len(), 7);
        assert!(
            sent.iter()
                .all(|d| d.target == FacetTarget::Player(LOCAL.pid) && d.facet == FACET_PED_ANIM)
        );
        assert!(sent.iter().map(FacetDelta::wire_len).sum::<usize>() <= 1024);
        assert_ne!(sent[0].payload, sent[1].payload);
        assert!(sent.last().unwrap().payload.is_empty());
        sender.publish(
            LOCAL.pid,
            Some(&anim),
            now + Duration::from_secs(1),
            |delta| {
                assert_eq!(PedAnim::decode(&delta.payload).as_ref(), Some(&anim));
                true
            },
        );
        assert_eq!(sender.sent, Some(anim));
    }
}
