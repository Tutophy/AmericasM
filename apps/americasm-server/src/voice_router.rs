//! Encrypted LMP2 proximity & radio voice relay router with per-player byte-rate limiting
//! and server-authoritative mute enforcement.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use americasm_proto::{MAX_VOICE_PAYLOAD_BYTES, PlayerId, VoiceFrame, VoiceRange};

use crate::player_blocks::ServerBlockRegistry;
use crate::security::TokenBucket;

/// Default sustained voice bandwidth cap per speaker (16 KB/s ≈ 128 kbps — generous for
/// 24–64 kbps Opus/ADPCM, blocks voice amplification/bandwidth floods cold).
pub const DEFAULT_MAX_VOICE_BYTES_PER_SEC: f64 = 16_000.0;

/// Default burst allowance in bytes (~1.5 s burst headroom).
pub const DEFAULT_VOICE_BURST_BYTES: f64 = 24_000.0;

/// Most players one speaker can talk to directly (radio and phone scripts' voice targets).
pub const MAX_VOICE_TARGETS: usize = 64;

/// Client script event that sets the sender's voice targets: one list of player server ids.
pub const EVENT_VOICE_TARGETS: &str = "__americasm:voice:targets";

/// Reason an incoming voice frame was dropped by [`VoiceRouter`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VoiceDropReason {
    Muted,
    PayloadTooLarge,
    RateLimited,
    PositionUnknown,
}

/// Distinguishes a transient per-session mute from an identity-scoped operator sanction.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MuteKind {
    /// Bound to the currently connected session; cleared on disconnect or numeric ID reuse.
    Session,
    /// Bound to a stable player identity; survives reconnects until expiry or explicit lift.
    OperatorSanction,
}

/// Explicit lifetime for a server-enforced voice mute or operator sanction.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MuteLifetime {
    /// Active until explicitly lifted (or until disconnect for [`MuteKind::Session`]).
    Permanent,
    /// Automatically expires once `now >= expires_at`.
    Until(Instant),
}

/// Active mute metadata reported by [`VoiceRouter::active_mute_at`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveMute {
    pub kind: MuteKind,
    pub lifetime: MuteLifetime,
    pub reason: String,
}

impl MuteLifetime {
    fn is_active_at(self, now: Instant) -> bool {
        match self {
            MuteLifetime::Permanent => true,
            MuteLifetime::Until(expires_at) => now < expires_at,
        }
    }
}

#[derive(Clone, Debug)]
struct PlayerSession {
    identity_id: String,
    session_gen: u64,
}

#[derive(Copy, Clone, Debug)]
struct SessionMute {
    session_gen: u64,
    lifetime: MuteLifetime,
}

#[derive(Clone, Debug)]
struct OperatorSanction {
    lifetime: MuteLifetime,
    reason: String,
}

/// Routes encrypted [`VoiceFrame`]s strictly to listeners within 3D proximity (`Whisper` 3 m /
/// `Normal` 12 m / `Shout` 30 m) or tuned to the matching `radio_freq`, enforcing per-session
/// mutes, identity-bound operator sanctions with explicit lifetimes, per-listener mutes, and
/// per-player byte-rate limits.
pub struct VoiceRouter {
    sessions: HashMap<PlayerId, PlayerSession>,
    next_session_gen: u64,
    session_muted: HashMap<PlayerId, SessionMute>,
    identity_sanctions: HashMap<String, OperatorSanction>,
    listener_mutes: HashMap<PlayerId, HashSet<PlayerId>>,
    radio_freqs: HashMap<PlayerId, u32>,
    /// Proximity range the server set for a speaker; it replaces the range the client sends.
    forced_ranges: HashMap<PlayerId, VoiceRange>,
    /// Phone call each player is in (the other party). A call carries audio only once both
    /// sides name each other, so a call that still rings carries none.
    call_partners: HashMap<PlayerId, PlayerId>,
    /// Players each speaker's proximity voice also reaches at any distance (script voice
    /// targets: radio members, phone call parties).
    voice_targets: HashMap<PlayerId, Vec<PlayerId>>,
    rate_buckets: HashMap<PlayerId, TokenBucket>,
    max_bytes_per_sec: f64,
    burst_bytes: f64,
}

impl Default for VoiceRouter {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_VOICE_BYTES_PER_SEC, DEFAULT_VOICE_BURST_BYTES)
    }
}

impl VoiceRouter {
    pub fn new(max_bytes_per_sec: f64, burst_bytes: f64) -> Self {
        Self {
            sessions: HashMap::new(),
            next_session_gen: 0,
            session_muted: HashMap::new(),
            identity_sanctions: HashMap::new(),
            listener_mutes: HashMap::new(),
            radio_freqs: HashMap::new(),
            forced_ranges: HashMap::new(),
            call_partners: HashMap::new(),
            voice_targets: HashMap::new(),
            rate_buckets: HashMap::new(),
            max_bytes_per_sec,
            burst_bytes,
        }
    }

    pub fn clear(&mut self) {
        self.sessions.clear();
        self.session_muted.clear();
        self.identity_sanctions.clear();
        self.listener_mutes.clear();
        self.radio_freqs.clear();
        self.forced_ranges.clear();
        self.call_partners.clear();
        self.voice_targets.clear();
        self.rate_buckets.clear();
    }

    fn clear_session_state(&mut self, id: PlayerId) {
        self.session_muted.remove(&id);
        self.radio_freqs.remove(&id);
        self.forced_ranges.remove(&id);
        self.call_partners.remove(&id);
        self.call_partners.retain(|_, partner| *partner != id);
        self.voice_targets.remove(&id);
        self.voice_targets.retain(|_, targets| {
            targets.retain(|t| *t != id);
            !targets.is_empty()
        });
        self.rate_buckets.remove(&id);
        self.listener_mutes.remove(&id);
        self.listener_mutes.retain(|_, muted_speakers| {
            muted_speakers.remove(&id);
            !muted_speakers.is_empty()
        });
    }

    /// Registers a connected player's numeric `PlayerId` with its stable `identity_id`.
    /// Clears any stale session-scoped mute, radio channel, rate bucket, and per-listener mutes
    /// left behind by a previous occupant of `id` while preserving identity-bound operator
    /// sanctions.
    pub fn register_player(&mut self, id: PlayerId, identity_id: impl Into<String>) -> u64 {
        self.clear_session_state(id);
        self.next_session_gen = self.next_session_gen.wrapping_add(1).max(1);
        let session_gen = self.next_session_gen;
        self.sessions.insert(
            id,
            PlayerSession {
                identity_id: identity_id.into(),
                session_gen,
            },
        );
        session_gen
    }

    /// Removes a disconnected player's session state while keeping identity-bound operator
    /// sanctions intact for future reconnects until expiry or explicit lift.
    pub fn remove_player(&mut self, id: PlayerId) {
        self.sessions.remove(&id);
        self.clear_session_state(id);
    }

    /// Sets or clears a transient session mute for `id`. Does not clear an active operator
    /// sanction; use [`Self::clear_identity_sanction`] to lift a sanction.
    pub fn set_muted(&mut self, id: PlayerId, muted: bool) {
        if muted {
            self.set_session_mute(id, None);
        } else {
            self.session_muted.remove(&id);
        }
    }

    /// Sets a session-scoped mute for `id` with an optional explicit expiration time.
    pub fn set_session_mute(&mut self, id: PlayerId, expires_at: Option<Instant>) {
        let session_gen = self.sessions.get(&id).map_or(0, |s| s.session_gen);
        let lifetime = expires_at.map_or(MuteLifetime::Permanent, MuteLifetime::Until);
        self.session_muted.insert(
            id,
            SessionMute {
                session_gen,
                lifetime,
            },
        );
    }

    /// Applies an identity-bound operator sanction with an explicit lifetime and reason.
    pub fn set_identity_sanction(
        &mut self,
        identity_id: impl Into<String>,
        lifetime: MuteLifetime,
        reason: impl Into<String>,
    ) {
        self.identity_sanctions.insert(
            identity_id.into(),
            OperatorSanction {
                lifetime,
                reason: reason.into(),
            },
        );
    }

    /// Explicitly lifts an identity-bound operator sanction.
    pub fn clear_identity_sanction(&mut self, identity_id: &str) -> bool {
        self.identity_sanctions.remove(identity_id).is_some()
    }

    /// Returns the active mute (operator sanction taking precedence over session mute) at `now`.
    pub fn active_mute_at(&self, id: PlayerId, now: Instant) -> Option<ActiveMute> {
        if let Some(session) = self.sessions.get(&id)
            && let Some(sanction) = self.identity_sanctions.get(&session.identity_id)
            && sanction.lifetime.is_active_at(now)
        {
            return Some(ActiveMute {
                kind: MuteKind::OperatorSanction,
                lifetime: sanction.lifetime,
                reason: sanction.reason.clone(),
            });
        }
        if let Some(sm) = self.session_muted.get(&id) {
            let current_gen = self.sessions.get(&id).map_or(0, |s| s.session_gen);
            if sm.session_gen == current_gen && sm.lifetime.is_active_at(now) {
                return Some(ActiveMute {
                    kind: MuteKind::Session,
                    lifetime: sm.lifetime,
                    reason: String::new(),
                });
            }
        }
        None
    }

    pub fn is_muted_at(&self, id: PlayerId, now: Instant) -> bool {
        self.active_mute_at(id, now).is_some()
    }

    pub fn is_muted(&self, id: PlayerId) -> bool {
        self.is_muted_at(id, Instant::now())
    }

    /// Removes expired session mutes and operator sanctions as of `now`.
    pub fn prune_expired_mutes(&mut self, now: Instant) {
        self.session_muted
            .retain(|_, sm| sm.lifetime.is_active_at(now));
        self.identity_sanctions
            .retain(|_, sanction| sanction.lifetime.is_active_at(now));
    }

    /// Records or clears a per-listener mute so `listener` never receives audio from `speaker`.
    pub fn set_listener_mute(&mut self, listener: PlayerId, speaker: PlayerId, muted: bool) {
        if listener == speaker {
            return;
        }
        if muted {
            self.listener_mutes
                .entry(listener)
                .or_default()
                .insert(speaker);
        } else if let Some(set) = self.listener_mutes.get_mut(&listener) {
            set.remove(&speaker);
            if set.is_empty() {
                self.listener_mutes.remove(&listener);
            }
        }
    }

    pub fn is_listener_muting(&self, listener: PlayerId, speaker: PlayerId) -> bool {
        self.listener_mutes
            .get(&listener)
            .is_some_and(|set| set.contains(&speaker))
    }

    /// Tunes a player to a radio frequency (`0` = radio off).
    pub fn set_radio_freq(&mut self, id: PlayerId, freq: u32) {
        if freq == 0 {
            self.radio_freqs.remove(&id);
        } else {
            self.radio_freqs.insert(id, freq);
        }
    }

    pub fn radio_freq(&self, id: PlayerId) -> u32 {
        self.radio_freqs.get(&id).copied().unwrap_or(0)
    }

    /// Sets the proximity range the server allows `id` (`None` = use the range the client
    /// sends). A set range replaces the client's range on every proximity frame.
    pub fn set_forced_range(&mut self, id: PlayerId, range: Option<VoiceRange>) {
        match range {
            Some(r) => {
                self.forced_ranges.insert(id, r);
            }
            None => {
                self.forced_ranges.remove(&id);
            }
        }
    }

    pub fn forced_range(&self, id: PlayerId) -> Option<VoiceRange> {
        self.forced_ranges.get(&id).copied()
    }

    /// Records the phone call `id` is in (`None` = not in a call). Audio flows only while both
    /// players name each other.
    pub fn set_call_partner(&mut self, id: PlayerId, partner: Option<PlayerId>) {
        match partner {
            Some(p) if p != id && p.is_valid() => {
                self.call_partners.insert(id, p);
            }
            _ => {
                self.call_partners.remove(&id);
            }
        }
    }

    pub fn call_partner(&self, id: PlayerId) -> Option<PlayerId> {
        self.call_partners.get(&id).copied()
    }

    /// The other party of `id`'s call once both sides have joined it.
    pub fn connected_call_partner(&self, id: PlayerId) -> Option<PlayerId> {
        let partner = self.call_partner(id)?;
        (self.call_partner(partner) == Some(id)).then_some(partner)
    }

    /// Sets the players `id`'s proximity voice also reaches at any distance, inside the speaker's
    /// routing bucket only (empty = none). Drops `id` itself, invalid ids and repeats, and keeps at most
    /// [`MAX_VOICE_TARGETS`].
    pub fn set_voice_targets(&mut self, id: PlayerId, targets: &[PlayerId]) {
        let mut list: Vec<PlayerId> = Vec::with_capacity(targets.len().min(MAX_VOICE_TARGETS));
        for &t in targets {
            if list.len() == MAX_VOICE_TARGETS {
                break;
            }
            if t != id && t.is_valid() && !list.contains(&t) {
                list.push(t);
            }
        }
        if list.is_empty() {
            self.voice_targets.remove(&id);
        } else {
            self.voice_targets.insert(id, list);
        }
    }

    pub fn voice_targets(&self, id: PlayerId) -> &[PlayerId] {
        self.voice_targets.get(&id).map_or(&[], Vec::as_slice)
    }

    /// Bucket-aware voice recipient routing: proximity voice (`radio_freq == 0`) strictly delivers
    /// only to listeners in `speaker_bucket`, while tuned radio channels (`radio_freq > 0`) deliver
    /// to peers tuned to the same frequency across buckets.
    #[allow(clippy::too_many_arguments)]
    pub fn route_recipients_in_bucket_into(
        &mut self,
        speaker_id: PlayerId,
        speaker_pos: Option<[f32; 3]>,
        speaker_bucket: u32,
        frame: &VoiceFrame,
        listeners: &[(PlayerId, Option<[f32; 3]>, u32)],
        now: Instant,
        out: &mut Vec<PlayerId>,
    ) -> Result<(), VoiceDropReason> {
        out.clear();
        if self.is_muted_at(speaker_id, now) {
            return Err(VoiceDropReason::Muted);
        }
        // Lazily drop an expired session mute for this speaker once past its lifetime.
        if self
            .session_muted
            .get(&speaker_id)
            .is_some_and(|sm| !sm.lifetime.is_active_at(now))
        {
            self.session_muted.remove(&speaker_id);
        }
        if frame.data.len() > MAX_VOICE_PAYLOAD_BYTES {
            return Err(VoiceDropReason::PayloadTooLarge);
        }
        let cost = (frame.data.len() as f64).max(32.0);
        let bucket = self
            .rate_buckets
            .entry(speaker_id)
            .or_insert_with(|| TokenBucket::new(self.burst_bytes, self.max_bytes_per_sec, now));
        if !bucket.allow(cost, now) {
            return Err(VoiceDropReason::RateLimited);
        }

        // Radio channel routing (`radio_freq > 0`): requires speaker to be tuned to that freq
        // and delivers ONLY to peers tuned to the same radio_freq (cross-bucket radio works!).
        if frame.radio_freq > 0 {
            let speaker_freq = self.radio_freq(speaker_id);
            if speaker_freq != frame.radio_freq {
                return Ok(());
            }
            for &(lid, _, _) in listeners {
                if lid != speaker_id
                    && self.radio_freq(lid) == frame.radio_freq
                    && !self.is_listener_muting(lid, speaker_id)
                {
                    out.push(lid);
                }
            }
            return Ok(());
        }

        // The other party of a connected phone call hears the speaker at any distance.
        if let Some(partner) = self.connected_call_partner(speaker_id)
            && !self.is_listener_muting(partner, speaker_id)
            && listeners.iter().any(|&(lid, _, _)| lid == partner)
        {
            out.push(partner);
        }

        // Voice targets hear proximity voice at any distance, but only within the speaker's bucket
        // (a client picks its own targets, so they must not cross instances).
        if let Some(targets) = self.voice_targets.get(&speaker_id) {
            for &(lid, _, l_bucket) in listeners {
                if l_bucket == speaker_bucket
                    && targets.contains(&lid)
                    && !self.is_listener_muting(lid, speaker_id)
                    && !out.contains(&lid)
                {
                    out.push(lid);
                }
            }
        }

        // 3D proximity routing (`radio_freq == 0`): requires same routing bucket & known positions!
        let Some(spos) = speaker_pos else {
            if !out.is_empty() {
                return Ok(());
            }
            return Err(VoiceDropReason::PositionUnknown);
        };
        let range = self.forced_range(speaker_id).unwrap_or(frame.range);
        let max_dist = range.max_distance_m();
        let max_dist_sq = max_dist * max_dist;
        for &(lid, lpos_opt, l_bucket) in listeners {
            if lid == speaker_id || l_bucket != speaker_bucket {
                continue;
            }
            let Some(lpos) = lpos_opt else {
                continue;
            };
            let dx = lpos[0] - spos[0];
            let dy = lpos[1] - spos[1];
            let dz = lpos[2] - spos[2];
            let dist_sq = dx * dx + dy * dy + dz * dz;
            // Range test first: the mute hash lookup and `out` scan only run for in-range peers.
            if dist_sq <= max_dist_sq
                && !self.is_listener_muting(lid, speaker_id)
                && !out.contains(&lid)
            {
                out.push(lid);
            }
        }
        Ok(())
    }

    /// Bucket-aware voice recipient routing with integrated F06 personal voice-block suppression
    /// (`M2-F06-01..04`).
    ///
    /// Computes proximity or radio recipients into `out`, then filters out any listener who has
    /// `speaker_id` voice-blocked in `blocks` in O(1) per recipient with zero heap allocations.
    #[allow(clippy::too_many_arguments)]
    pub fn route_recipients_in_bucket_filtered_into(
        &mut self,
        speaker_id: PlayerId,
        speaker_pos: Option<[f32; 3]>,
        speaker_bucket: u32,
        frame: &VoiceFrame,
        listeners: &[(PlayerId, Option<[f32; 3]>, u32)],
        now: Instant,
        blocks: Option<&ServerBlockRegistry>,
        out: &mut Vec<PlayerId>,
    ) -> Result<(), VoiceDropReason> {
        self.route_recipients_in_bucket_into(
            speaker_id,
            speaker_pos,
            speaker_bucket,
            frame,
            listeners,
            now,
            out,
        )?;
        if let Some(registry) = blocks {
            registry.filter_voice_recipients(speaker_id, out);
        }
        Ok(())
    }

    /// Computes authorized recipient `PlayerId`s for `frame` with optional F06 voice-block
    /// suppression (all players assumed in default routing bucket `0`).
    pub fn route_recipients_filtered(
        &mut self,
        speaker_id: PlayerId,
        speaker_pos: Option<[f32; 3]>,
        frame: &VoiceFrame,
        listeners: &[(PlayerId, Option<[f32; 3]>)],
        now: Instant,
        blocks: Option<&ServerBlockRegistry>,
    ) -> Result<Vec<PlayerId>, VoiceDropReason> {
        let mut out = Vec::new();
        self.route_recipients_into(speaker_id, speaker_pos, frame, listeners, now, &mut out)?;
        if let Some(registry) = blocks {
            registry.filter_voice_recipients(speaker_id, &mut out);
        }
        Ok(out)
    }

    /// Computes authorized recipient `PlayerId`s for `frame` into `out` (clearing `out` first)
    /// assuming all players are in default routing bucket `0`.
    pub fn route_recipients_into(
        &mut self,
        speaker_id: PlayerId,
        speaker_pos: Option<[f32; 3]>,
        frame: &VoiceFrame,
        listeners: &[(PlayerId, Option<[f32; 3]>)],
        now: Instant,
        out: &mut Vec<PlayerId>,
    ) -> Result<(), VoiceDropReason> {
        let with_buckets: Vec<(PlayerId, Option<[f32; 3]>, u32)> =
            listeners.iter().map(|&(id, pos)| (id, pos, 0)).collect();
        self.route_recipients_in_bucket_into(
            speaker_id,
            speaker_pos,
            0,
            frame,
            &with_buckets,
            now,
            out,
        )
    }

    /// Computes authorized recipient `PlayerId`s for `frame` after enforcing mute, payload size,
    /// and per-player byte-rate limits.
    pub fn route_recipients(
        &mut self,
        speaker_id: PlayerId,
        speaker_pos: Option<[f32; 3]>,
        frame: &VoiceFrame,
        listeners: &[(PlayerId, Option<[f32; 3]>)],
        now: Instant,
    ) -> Result<Vec<PlayerId>, VoiceDropReason> {
        let mut out = Vec::new();
        self.route_recipients_into(speaker_id, speaker_pos, frame, listeners, now, &mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use americasm_proto::VoiceRange;

    #[test]
    fn voice_targets_hear_proximity_voice_at_any_distance_once() {
        let mut router = VoiceRouter::default();
        let now = Instant::now();
        let frame = VoiceFrame {
            speaker_id: PlayerId(1),
            seq: 1,
            codec_id: 0,
            sample_rate: 48_000,
            channels: 1,
            range: VoiceRange::Normal,
            radio_freq: 0,
            data: vec![1; 60],
        };
        // 2 is near, 3 is far in the same bucket, 4 has no known position.
        let listeners = [
            (PlayerId(1), Some([0.0; 3]), 0),
            (PlayerId(2), Some([5.0, 0.0, 0.0]), 0),
            (PlayerId(3), Some([900.0, 0.0, 0.0]), 0),
            (PlayerId(4), None, 0),
        ];
        let mut out = Vec::new();
        let route = |router: &mut VoiceRouter, pos, out: &mut Vec<PlayerId>| {
            router.route_recipients_in_bucket_into(
                PlayerId(1),
                pos,
                0,
                &frame,
                &listeners,
                now,
                out,
            )
        };
        assert_eq!(route(&mut router, Some([0.0; 3]), &mut out), Ok(()));
        assert_eq!(out, [PlayerId(2)]);

        // Self, repeats and invalid ids are dropped; a near target is listed once.
        router.set_voice_targets(
            PlayerId(1),
            &[
                PlayerId(3),
                PlayerId(1),
                PlayerId(3),
                PlayerId(4),
                PlayerId(2),
            ],
        );
        assert_eq!(
            router.voice_targets(PlayerId(1)),
            [PlayerId(3), PlayerId(4), PlayerId(2)]
        );
        route(&mut router, Some([0.0; 3]), &mut out).unwrap();
        out.sort_by_key(|p| p.0);
        assert_eq!(out, [PlayerId(2), PlayerId(3), PlayerId(4)]);

        // Without a speaker position the targets still hear them; a listener mute still holds.
        router.set_listener_mute(PlayerId(3), PlayerId(1), true);
        route(&mut router, None, &mut out).unwrap();
        out.sort_by_key(|p| p.0);
        assert_eq!(out, [PlayerId(2), PlayerId(4)]);

        // A target that leaves is forgotten, and clearing the list restores plain proximity.
        router.remove_player(PlayerId(4));
        assert_eq!(
            router.voice_targets(PlayerId(1)),
            [PlayerId(3), PlayerId(2)]
        );
        router.set_voice_targets(PlayerId(1), &[]);
        assert_eq!(
            route(&mut router, None, &mut out),
            Err(VoiceDropReason::PositionUnknown)
        );
        let many: Vec<PlayerId> = (10..200).map(PlayerId).collect();
        router.set_voice_targets(PlayerId(1), &many);
        assert_eq!(router.voice_targets(PlayerId(1)).len(), MAX_VOICE_TARGETS);
    }

    #[test]
    fn voice_targets_never_cross_buckets() {
        let mut router = VoiceRouter::default();
        let frame = VoiceFrame {
            speaker_id: PlayerId(1),
            seq: 1,
            codec_id: 0,
            sample_rate: 48_000,
            channels: 1,
            range: VoiceRange::Normal,
            radio_freq: 0,
            data: vec![1; 60],
        };
        let listeners = [
            (PlayerId(1), Some([0.0; 3]), 0),
            (PlayerId(2), Some([900.0, 0.0, 0.0]), 1),
            (PlayerId(3), Some([900.0, 0.0, 0.0]), 0),
        ];
        router.set_voice_targets(PlayerId(1), &[PlayerId(2), PlayerId(3)]);
        let mut out = Vec::new();
        router
            .route_recipients_in_bucket_into(
                PlayerId(1),
                Some([0.0; 3]),
                0,
                &frame,
                &listeners,
                Instant::now(),
                &mut out,
            )
            .unwrap();
        assert_eq!(out, [PlayerId(3)]);
    }

    #[test]
    fn server_range_overrides_client_range_and_calls_need_both_sides() {
        let mut router = VoiceRouter::default();
        let now = Instant::now();
        let frame = VoiceFrame {
            speaker_id: PlayerId(1),
            seq: 1,
            codec_id: 0,
            sample_rate: 48_000,
            channels: 1,
            range: VoiceRange::Shout,
            radio_freq: 0,
            data: vec![1; 60],
        };
        // 2 is 8 m away; 3 is far away in another bucket.
        let listeners = [
            (PlayerId(1), Some([0.0; 3]), 0),
            (PlayerId(2), Some([8.0, 0.0, 0.0]), 0),
            (PlayerId(3), Some([900.0, 0.0, 0.0]), 4),
        ];
        let mut out = Vec::new();
        let mut route = |router: &mut VoiceRouter| {
            router
                .route_recipients_in_bucket_into(
                    PlayerId(1),
                    Some([0.0; 3]),
                    0,
                    &frame,
                    &listeners,
                    now,
                    &mut out,
                )
                .unwrap();
            out.clone()
        };
        assert_eq!(route(&mut router), [PlayerId(2)]);
        router.set_forced_range(PlayerId(1), Some(VoiceRange::Whisper));
        assert!(route(&mut router).is_empty(), "server whisper wins over client shout");
        router.set_forced_range(PlayerId(1), None);

        // A ringing call carries nothing; a connected one reaches the other party only.
        router.set_call_partner(PlayerId(1), Some(PlayerId(3)));
        assert_eq!(route(&mut router), [PlayerId(2)]);
        router.set_call_partner(PlayerId(3), Some(PlayerId(1)));
        assert_eq!(router.connected_call_partner(PlayerId(1)), Some(PlayerId(3)));
        assert_eq!(route(&mut router), [PlayerId(3), PlayerId(2)]);
        router.set_call_partner(PlayerId(3), None);
        assert_eq!(route(&mut router), [PlayerId(2)]);

        // A player leaving ends their call for the other party too.
        router.set_call_partner(PlayerId(3), Some(PlayerId(1)));
        router.remove_player(PlayerId(3));
        assert_eq!(router.call_partner(PlayerId(1)), None);
    }

    #[test]
    fn enforces_proximity_radio_mute_and_byte_rate_limit() {
        let mut router = VoiceRouter::new(1000.0, 500.0);
        let now = Instant::now();
        let listeners = [
            (PlayerId(1), Some([0.0, 0.0, 0.0])),
            (PlayerId(2), Some([2.5, 0.0, 0.0])), // within Whisper (3m)
            (PlayerId(3), Some([10.0, 0.0, 0.0])), // within Normal (12m), outside Whisper
            (PlayerId(4), Some([50.0, 0.0, 0.0])), // outside Shout (30m)
        ];

        // Whisper reaches only Player 2.
        let whisper = VoiceFrame {
            speaker_id: PlayerId(1),
            seq: 1,
            codec_id: 1,
            sample_rate: 16_000,
            channels: 1,
            range: VoiceRange::Whisper,
            radio_freq: 0,
            data: vec![1; 100],
        };
        assert_eq!(
            router.route_recipients(PlayerId(1), Some([0.0; 3]), &whisper, &listeners, now),
            Ok(vec![PlayerId(2)])
        );

        // Normal reaches Players 2 & 3.
        let normal = VoiceFrame {
            range: VoiceRange::Normal,
            ..whisper.clone()
        };
        assert_eq!(
            router.route_recipients(PlayerId(1), Some([0.0; 3]), &normal, &listeners, now),
            Ok(vec![PlayerId(2), PlayerId(3)])
        );

        // Radio channel reaches far Player 4 when tuned to same freq!
        router.set_radio_freq(PlayerId(1), 911);
        router.set_radio_freq(PlayerId(4), 911);
        let radio = VoiceFrame {
            radio_freq: 911,
            ..whisper.clone()
        };
        assert_eq!(
            router.route_recipients(PlayerId(1), Some([0.0; 3]), &radio, &listeners, now),
            Ok(vec![PlayerId(4)])
        );

        // Mute blocks speaker immediately!
        router.set_muted(PlayerId(1), true);
        assert_eq!(
            router.route_recipients(PlayerId(1), Some([0.0; 3]), &radio, &listeners, now),
            Err(VoiceDropReason::Muted)
        );
        router.set_muted(PlayerId(1), false);

        // Exceeding 500 B burst triggers RateLimited!
        let big = VoiceFrame {
            data: vec![1; 400],
            ..whisper
        };
        assert_eq!(
            router.route_recipients(PlayerId(1), Some([0.0; 3]), &big, &listeners, now),
            Err(VoiceDropReason::RateLimited)
        );
    }

    #[test]
    fn suppresses_blocked_listeners_on_proximity_and_radio_voice() {
        use americasm_proto::{BlockChannels, PlayerIdentity, ServerBlockSecret};

        let mut router = VoiceRouter::default();
        let now = Instant::now();
        let server_pk = [0x42u8; 32];
        let secret = ServerBlockSecret::generate().expect("csprng secret");
        let mut blocks = ServerBlockRegistry::new(&server_pk, secret);

        let speaker = PlayerIdentity::generate().unwrap();
        let blocked_voice = PlayerIdentity::generate().unwrap();
        let blocked_text_only = PlayerIdentity::generate().unwrap();
        let unblocked = PlayerIdentity::generate().unwrap();
        let speaker_id = speaker.id().clone();
        let blocked_voice_id = blocked_voice.id().clone();
        let blocked_text_only_id = blocked_text_only.id().clone();
        let unblocked_id = unblocked.id().clone();

        let speaker_opaque = blocks
            .on_player_joined(PlayerId(1), speaker_id, "Speaker")
            .unwrap();
        blocks
            .on_player_joined(PlayerId(2), blocked_voice_id.clone(), "VoiceBlocker")
            .unwrap();
        blocks
            .on_player_joined(PlayerId(3), blocked_text_only_id.clone(), "TextOnlyBlocker")
            .unwrap();
        blocks
            .on_player_joined(PlayerId(4), unblocked_id, "Unblocked")
            .unwrap();

        blocks
            .set_block_for_identity(
                &blocked_voice_id,
                speaker_opaque,
                BlockChannels::VOICE,
                "Speaker",
                100,
            )
            .unwrap();
        blocks
            .set_block_for_identity(
                &blocked_text_only_id,
                speaker_opaque,
                BlockChannels::TEXT,
                "Speaker",
                100,
            )
            .unwrap();

        let listeners = [
            (PlayerId(1), Some([0.0, 0.0, 0.0]), 0),
            (PlayerId(2), Some([2.0, 0.0, 0.0]), 0),
            (PlayerId(3), Some([3.0, 0.0, 0.0]), 0),
            (PlayerId(4), Some([4.0, 0.0, 0.0]), 0),
        ];
        let prox = VoiceFrame {
            speaker_id: PlayerId(1),
            seq: 1,
            codec_id: 1,
            sample_rate: 48_000,
            channels: 1,
            range: VoiceRange::Normal,
            radio_freq: 0,
            data: vec![7; 64],
        };
        let mut out = Vec::new();
        router
            .route_recipients_in_bucket_filtered_into(
                PlayerId(1),
                Some([0.0; 3]),
                0,
                &prox,
                &listeners,
                now,
                Some(&blocks),
                &mut out,
            )
            .unwrap();
        assert_eq!(out, vec![PlayerId(3), PlayerId(4)]);

        // Radio channel also suppresses voice-blocked listener (PlayerId(2)) even across buckets!
        router.set_radio_freq(PlayerId(1), 911);
        router.set_radio_freq(PlayerId(2), 911);
        router.set_radio_freq(PlayerId(4), 911);
        let radio = VoiceFrame {
            radio_freq: 911,
            ..prox
        };
        router
            .route_recipients_in_bucket_filtered_into(
                PlayerId(1),
                Some([0.0; 3]),
                0,
                &radio,
                &listeners,
                now,
                Some(&blocks),
                &mut out,
            )
            .unwrap();
        assert_eq!(out, vec![PlayerId(4)]);
    }

    #[test]
    fn v06_numeric_id_reuse_by_different_identity_does_not_inherit_session_mute() {
        let mut router = VoiceRouter::new(10_000.0, 5_000.0);
        let now = Instant::now();
        let frame = VoiceFrame {
            speaker_id: PlayerId(1),
            seq: 1,
            codec_id: 1,
            sample_rate: 48_000,
            channels: 1,
            range: VoiceRange::Normal,
            radio_freq: 0,
            data: vec![7; 64],
        };
        let listeners = [
            (PlayerId(1), Some([0.0, 0.0, 0.0])),
            (PlayerId(2), Some([2.0, 0.0, 0.0])),
        ];

        router.register_player(PlayerId(1), "cta:alice");
        router.register_player(PlayerId(2), "cta:listener");
        router.set_muted(PlayerId(1), true);
        assert_eq!(
            router.route_recipients(PlayerId(1), Some([0.0; 3]), &frame, &listeners, now),
            Err(VoiceDropReason::Muted)
        );

        // Numeric PlayerId(1) is reused by a different identity (e.g. rapid reconnect / slot reuse):
        // must NEVER accidentally inherit Alice's session mute.
        router.register_player(PlayerId(1), "cta:bob");
        assert!(
            !router.is_muted_at(PlayerId(1), now),
            "different identity reusing numeric PlayerId(1) must not inherit previous session mute"
        );
        assert_eq!(
            router.route_recipients(PlayerId(1), Some([0.0; 3]), &frame, &listeners, now),
            Ok(vec![PlayerId(2)])
        );
    }

    #[test]
    fn v06_operator_sanction_survives_reconnect_and_expires_on_lifetime() {
        use std::time::Duration;

        let mut router = VoiceRouter::new(10_000.0, 5_000.0);
        let t0 = Instant::now();
        let expires = t0 + Duration::from_secs(60);
        let frame_for = |speaker| VoiceFrame {
            speaker_id: speaker,
            seq: 1,
            codec_id: 1,
            sample_rate: 48_000,
            channels: 1,
            range: VoiceRange::Normal,
            radio_freq: 0,
            data: vec![7; 64],
        };

        router.register_player(PlayerId(1), "cta:troll");
        router.register_player(PlayerId(2), "cta:listener");
        router.set_identity_sanction("cta:troll", MuteLifetime::Until(expires), "mic spam");

        // Troll is muted with OperatorSanction kind.
        let active = router
            .active_mute_at(PlayerId(1), t0 + Duration::from_secs(5))
            .expect("operator sanction must mute registered troll");
        assert_eq!(active.kind, MuteKind::OperatorSanction);
        assert_eq!(active.lifetime, MuteLifetime::Until(expires));

        // Troll disconnects; innocent Alice reuses PlayerId(1) -> Alice is NOT muted.
        router.remove_player(PlayerId(1));
        router.register_player(PlayerId(1), "cta:alice");
        assert!(!router.is_muted_at(PlayerId(1), t0 + Duration::from_secs(10)));

        // Troll reconnects under a new numeric PlayerId(7) -> STILL sanctioned!
        router.register_player(PlayerId(7), "cta:troll");
        let listeners = [
            (PlayerId(7), Some([0.0, 0.0, 0.0])),
            (PlayerId(2), Some([2.0, 0.0, 0.0])),
        ];
        assert_eq!(
            router.route_recipients(
                PlayerId(7),
                Some([0.0; 3]),
                &frame_for(PlayerId(7)),
                &listeners,
                t0 + Duration::from_secs(20),
            ),
            Err(VoiceDropReason::Muted)
        );

        // Session unmute (`set_muted(false)`) must NOT wipe an active operator sanction.
        router.set_muted(PlayerId(7), false);
        assert!(router.is_muted_at(PlayerId(7), t0 + Duration::from_secs(30)));

        // Once the explicit sanction lifetime expires, Troll can speak again automatically.
        assert_eq!(
            router.route_recipients(
                PlayerId(7),
                Some([0.0; 3]),
                &frame_for(PlayerId(7)),
                &listeners,
                expires + Duration::from_secs(1),
            ),
            Ok(vec![PlayerId(2)])
        );
    }

    #[test]
    fn v06_session_mute_with_explicit_lifetime_expires_automatically() {
        use std::time::Duration;

        let mut router = VoiceRouter::new(10_000.0, 5_000.0);
        let t0 = Instant::now();
        let expires = t0 + Duration::from_secs(10);
        let frame = VoiceFrame {
            speaker_id: PlayerId(1),
            seq: 1,
            codec_id: 1,
            sample_rate: 48_000,
            channels: 1,
            range: VoiceRange::Normal,
            radio_freq: 0,
            data: vec![7; 64],
        };
        let listeners = [
            (PlayerId(1), Some([0.0, 0.0, 0.0])),
            (PlayerId(2), Some([2.0, 0.0, 0.0])),
        ];

        router.register_player(PlayerId(1), "cta:alice");
        router.set_session_mute(PlayerId(1), Some(expires));
        assert_eq!(
            router.route_recipients(
                PlayerId(1),
                Some([0.0; 3]),
                &frame,
                &listeners,
                t0 + Duration::from_secs(5),
            ),
            Err(VoiceDropReason::Muted)
        );
        assert_eq!(
            router.route_recipients(
                PlayerId(1),
                Some([0.0; 3]),
                &frame,
                &listeners,
                expires + Duration::from_secs(1),
            ),
            Ok(vec![PlayerId(2)])
        );
    }

    #[test]
    fn v06_per_listener_mute_blocks_audio_to_muting_listener_and_clears_on_id_reuse() {
        let mut router = VoiceRouter::new(10_000.0, 5_000.0);
        let now = Instant::now();
        let prox_frame = VoiceFrame {
            speaker_id: PlayerId(1),
            seq: 1,
            codec_id: 1,
            sample_rate: 48_000,
            channels: 1,
            range: VoiceRange::Normal,
            radio_freq: 0,
            data: vec![7; 64],
        };
        let radio_frame = VoiceFrame {
            radio_freq: 911,
            ..prox_frame.clone()
        };
        let listeners = [
            (PlayerId(1), Some([0.0, 0.0, 0.0])),
            (PlayerId(2), Some([2.0, 0.0, 0.0])),
            (PlayerId(3), Some([3.0, 0.0, 0.0])),
        ];

        router.register_player(PlayerId(1), "cta:speaker");
        router.register_player(PlayerId(2), "cta:muting_listener");
        router.register_player(PlayerId(3), "cta:other_listener");
        router.set_radio_freq(PlayerId(1), 911);
        router.set_radio_freq(PlayerId(2), 911);
        router.set_radio_freq(PlayerId(3), 911);

        // Listener 2 mutes Speaker 1 -> Speaker 1 reaches Listener 3 only (both proximity & radio).
        router.set_listener_mute(PlayerId(2), PlayerId(1), true);
        assert!(router.is_listener_muting(PlayerId(2), PlayerId(1)));
        assert_eq!(
            router.route_recipients(PlayerId(1), Some([0.0; 3]), &prox_frame, &listeners, now),
            Ok(vec![PlayerId(3)])
        );
        assert_eq!(
            router.route_recipients(PlayerId(1), Some([0.0; 3]), &radio_frame, &listeners, now),
            Ok(vec![PlayerId(3)])
        );

        // Speaker 1 disconnects and a new identity reuses PlayerId(1) -> Listener 2's stale mute
        // must NOT carry over to the new occupant!
        router.remove_player(PlayerId(1));
        router.register_player(PlayerId(1), "cta:new_player");
        assert!(!router.is_listener_muting(PlayerId(2), PlayerId(1)));
        assert_eq!(
            router.route_recipients(PlayerId(1), Some([0.0; 3]), &prox_frame, &listeners, now),
            Ok(vec![PlayerId(2), PlayerId(3)])
        );
    }
}
