//! Multi-stream reliable ordered UDP channel state shared by both clients and server.
//!
//! Splits reliable traffic into 4 independent ordered lanes ([`ReliableLane`]:
//! `Events`, `StateBags`, `VoiceControl`, `Resources`) so a dropped chunk on one lane
//! (e.g. a `ResourceManifest` chunk) NEVER head-of-line blocks chat, combat events, or
//! State Bags on other lanes!
//!
//! Each lane uses cumulative acknowledgement (`ack = next_deliver_seq - 1`) paired with
//! a 32-bit forward selective-ack bitmask (`ack_bits`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::types::{
    PROTOCOL_VERSION, Packet, PacketHeader, PacketPayload, ReliableLane, ReliableMsg,
    UnreliableMsg, header_flags,
};

/// Maximum buffered out-of-order incoming reliable messages per lane before dropping far-future seqs.
const MAX_REORDER_BUFFER: usize = 2048;

/// Maximum unacked outgoing reliable messages retained in flight per lane.
pub const MAX_IN_FLIGHT: usize = 2048;

/// Maximum aggregate unacked outgoing reliable payload bytes across all lanes per peer (512 KiB).
pub const MAX_IN_FLIGHT_BYTES: usize = 512 * 1024;

/// Maximum estimated bytes buffered out of order across all lanes per peer. A well-behaved
/// sender never has more than [`MAX_IN_FLIGHT_BYTES`] unacked plus 32 selectively acked
/// messages per lane outstanding, so this cap only bites a peer that withholds a sequence.
/// Messages over the cap are dropped unacked, so an honest sender simply retransmits them.
pub const MAX_REORDER_BYTES: usize = 2 * MAX_IN_FLIGHT_BYTES;

/// How long a lane may hold out-of-order messages without its next sequence arriving before
/// [`ReliableChannel::reorder_gap_expired`] reports the peer as stalled.
pub const REORDER_GAP_TIMEOUT: Duration = Duration::from_secs(30);

/// Errors returned by fallible [`ReliableChannel`] queueing operations.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Error)]
pub enum ReliableError {
    /// Lane already holds [`MAX_IN_FLIGHT`] unacknowledged messages; refusing to evict the
    /// oldest packet prevents permanent head-of-line deadlock on the receiver.
    #[error("reliable lane {lane:?} in-flight queue is full ({limit} messages)")]
    QueueFull { lane: ReliableLane, limit: usize },
    /// Peer's aggregate unacknowledged payload bytes across all lanes would exceed
    /// [`MAX_IN_FLIGHT_BYTES`].
    #[error("reliable channel in-flight byte budget exceeded on {lane:?} ({limit_bytes} bytes)")]
    ByteBudgetExceeded {
        lane: ReliableLane,
        limit_bytes: usize,
    },
}

/// Default retransmission interval for unacknowledged reliable messages.
pub const DEFAULT_RESEND_INTERVAL: Duration = Duration::from_millis(150);

/// Maximum reliable retransmissions emitted in a single tick across all lanes.
pub const MAX_RETRANSMITS_PER_TICK: usize = 16;

struct PendingReliable {
    msg: Arc<ReliableMsg>,
    approx_bytes: usize,
    first_sent: Instant,
    last_sent: Instant,
    retries: u32,
    /// Queued by [`ReliableChannel::queue_deferred`] and not handed to the transport yet, so
    /// there is nothing to retransmit.
    deferred: bool,
}

struct LaneState {
    next_reliable_seq: u32,
    in_flight: BTreeMap<u32, PendingReliable>,
    in_flight_bytes: usize,
    /// Next reliable sequence number to deliver in-order on this lane (starts at 1).
    next_deliver_seq: u32,
    /// Out-of-order received reliable messages awaiting earlier sequences on this lane.
    /// `None` marks a sequence that carried a message this build could not decode: it is
    /// acknowledged and consumed in order, but nothing is delivered for it.
    reorder_buf: BTreeMap<u32, Option<ReliableMsg>>,
    /// Estimated bytes held in `reorder_buf`.
    reorder_bytes: usize,
    /// `(next_deliver_seq, first seen)` while `reorder_buf` waits on the same missing sequence.
    reorder_stall: Option<(u32, Instant)>,
    /// True whenever a reliable packet arrived on this lane since the last outgoing ACK for it.
    ack_dirty: bool,
    /// Result of the last retransmit scan that found nothing more to send.
    idle_scan: Option<IdleScan>,
}

/// Until when a lane's unacked messages need no retransmit scan. Acknowledgements only remove
/// messages, so they never make it wrong, only early.
#[derive(Clone, Copy)]
struct IdleScan {
    /// Interval the scan ran with. A shorter one needs a new scan.
    interval: Duration,
    /// Earliest deadline among the messages the scan saw.
    due: Instant,
    /// Send time of the first message queued after the scan.
    queued_since: Option<Instant>,
}

impl IdleScan {
    fn covers(&self, now: Instant, interval: Duration) -> bool {
        interval >= self.interval
            && now < self.due
            && self
                .queued_since
                .is_none_or(|t| now.saturating_duration_since(t) < interval)
    }
}

impl LaneState {
    fn new() -> Self {
        Self {
            next_reliable_seq: 1,
            in_flight: BTreeMap::new(),
            in_flight_bytes: 0,
            next_deliver_seq: 1,
            reorder_buf: BTreeMap::new(),
            reorder_bytes: 0,
            reorder_stall: None,
            ack_dirty: false,
            idle_scan: None,
        }
    }

    fn needs_resend_scan(&self, now: Instant, interval: Duration) -> bool {
        !self.in_flight.is_empty() && !self.idle_scan.is_some_and(|s| s.covers(now, interval))
    }

    fn ack_pair(&self) -> (u32, u32) {
        let ack = self.next_deliver_seq.saturating_sub(1);
        let mut bits = 0u32;
        for &seq in self.reorder_buf.keys() {
            let diff = seq.saturating_sub(ack);
            if (1..=32).contains(&diff) {
                bits |= 1u32 << (diff - 1);
            } else if diff > 32 {
                break;
            }
        }
        (ack, bits)
    }
}

/// Per-peer multi-lane reliable + unreliable sequence/ack state machine.
pub struct ReliableChannel {
    lanes: [LaneState; ReliableLane::COUNT],
    next_unreliable_seq: u32,
    ack_rr_cursor: usize,
    resend_rr_cursor: usize,
    overflowed: bool,
}

impl Default for ReliableChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl ReliableChannel {
    pub fn new() -> Self {
        Self {
            lanes: [
                LaneState::new(),
                LaneState::new(),
                LaneState::new(),
                LaneState::new(),
            ],
            next_unreliable_seq: 1,
            ack_rr_cursor: 0,
            resend_rr_cursor: 0,
            overflowed: false,
        }
    }

    /// Resets all sequence and ack state across every lane (e.g. on reconnect).
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Total outgoing reliable packets still awaiting acknowledgement across all lanes.
    pub fn in_flight_count(&self) -> usize {
        self.lanes.iter().map(|l| l.in_flight.len()).sum()
    }

    /// Aggregate estimated payload bytes still awaiting acknowledgement across all lanes.
    pub fn in_flight_bytes(&self) -> usize {
        self.lanes
            .iter()
            .fold(0usize, |acc, l| acc.saturating_add(l.in_flight_bytes))
    }

    /// True if an infallible queueing call overflowed the bounded in-flight window.
    pub fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Outgoing reliable packets still awaiting acknowledgement on a specific `lane`.
    pub fn in_flight_count_lane(&self, lane: ReliableLane) -> usize {
        self.lanes[lane.as_index()].in_flight.len()
    }

    /// True if ANY lane received a reliable packet since the last outgoing ACK for that lane.
    pub fn needs_ack(&self) -> bool {
        self.lanes.iter().any(|l| l.ack_dirty)
    }

    /// True if the specified `lane` has reached [`MAX_IN_FLIGHT`] or the channel has reached
    /// [`MAX_IN_FLIGHT_BYTES`].
    pub fn is_lane_full(&self, lane: ReliableLane) -> bool {
        self.lanes[lane.as_index()].in_flight.len() >= MAX_IN_FLIGHT
            || self.in_flight_bytes() >= MAX_IN_FLIGHT_BYTES
    }

    /// Picks the next dirty lane (round-robin) to piggyback its ACK, rotating across all 4
    /// lanes even when idle so no lane's cumulative ACK ever starves.
    fn select_ack_lane(&mut self) -> ReliableLane {
        for offset in 0..ReliableLane::COUNT {
            let idx = (self.ack_rr_cursor + offset) % ReliableLane::COUNT;
            if self.lanes[idx].ack_dirty {
                self.ack_rr_cursor = (idx + 1) % ReliableLane::COUNT;
                return ReliableLane::ALL[idx];
            }
        }
        let idx = self.ack_rr_cursor % ReliableLane::COUNT;
        self.ack_rr_cursor = (idx + 1) % ReliableLane::COUNT;
        ReliableLane::ALL[idx]
    }

    /// Backpressure-aware queueing on an explicit [`ReliableLane`].
    ///
    /// Returns [`ReliableError::QueueFull`] or [`ReliableError::ByteBudgetExceeded`] without
    /// evicting the oldest unacked message when `in_flight` reaches [`MAX_IN_FLIGHT`] or
    /// [`MAX_IN_FLIGHT_BYTES`], preventing both OOM DoS and receiver head-of-line deadlock.
    pub fn try_queue_reliable_header_on_lane(
        &mut self,
        lane: ReliableLane,
        msg: impl Into<Arc<ReliableMsg>>,
        now: Instant,
    ) -> Result<PacketHeader, ReliableError> {
        let msg: Arc<ReliableMsg> = msg.into();
        let total_bytes = self.in_flight_bytes();
        let approx_bytes = estimate_reliable_msg_bytes(&msg);
        let state = &mut self.lanes[lane.as_index()];
        if state.in_flight.len() >= MAX_IN_FLIGHT {
            return Err(ReliableError::QueueFull {
                lane,
                limit: MAX_IN_FLIGHT,
            });
        }
        if total_bytes.saturating_add(approx_bytes) > MAX_IN_FLIGHT_BYTES {
            return Err(ReliableError::ByteBudgetExceeded {
                lane,
                limit_bytes: MAX_IN_FLIGHT_BYTES,
            });
        }
        let seq = state.next_reliable_seq;
        state.next_reliable_seq = state.next_reliable_seq.wrapping_add(1).max(1);
        state.in_flight_bytes = state.in_flight_bytes.saturating_add(approx_bytes);
        state.in_flight.insert(
            seq,
            PendingReliable {
                msg,
                approx_bytes,
                first_sent: now,
                last_sent: now,
                retries: 0,
                deferred: false,
            },
        );
        if let Some(scan) = &mut state.idle_scan {
            scan.queued_since.get_or_insert(now);
        }
        state.ack_dirty = false;
        let (ack, ack_bits) = state.ack_pair();

        Ok(PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::RELIABLE | lane.to_flag_bits(),
            seq,
            ack,
            ack_bits,
        })
    }

    /// Backpressure-aware queueing on the canonical [`ReliableLane`] for `msg`.
    pub fn try_queue_reliable_header(
        &mut self,
        msg: ReliableMsg,
        now: Instant,
    ) -> Result<PacketHeader, ReliableError> {
        let lane = ReliableLane::for_message(&msg);
        self.try_queue_reliable_header_on_lane(lane, msg, now)
    }

    /// Backpressure-aware queueing on an explicit [`ReliableLane`] returning the framed [`Packet`].
    pub fn try_queue_reliable_on_lane(
        &mut self,
        lane: ReliableLane,
        msg: ReliableMsg,
        now: Instant,
    ) -> Result<Packet, ReliableError> {
        let header = self.try_queue_reliable_header_on_lane(lane, msg.clone(), now)?;
        Ok(Packet {
            header,
            payload: PacketPayload::Reliable(msg),
        })
    }

    /// Backpressure-aware queueing on the canonical [`ReliableLane`] returning the framed [`Packet`].
    pub fn try_queue_reliable(
        &mut self,
        msg: ReliableMsg,
        now: Instant,
    ) -> Result<Packet, ReliableError> {
        let lane = ReliableLane::for_message(&msg);
        self.try_queue_reliable_on_lane(lane, msg, now)
    }

    /// Queues an outgoing reliable message on an explicit [`ReliableLane`] and returns its [`PacketHeader`].
    ///
    /// Preserves the oldest unacked message (never evicting it) and enforces [`MAX_IN_FLIGHT`]
    /// and [`MAX_IN_FLIGHT_BYTES`]; if full, sets [`Self::is_overflowed`] without allocating
    /// unboundedly in `in_flight`. Prefer [`Self::try_queue_reliable_header_on_lane`].
    pub fn queue_reliable_header_on_lane(
        &mut self,
        lane: ReliableLane,
        msg: impl Into<Arc<ReliableMsg>>,
        now: Instant,
    ) -> PacketHeader {
        match self.try_queue_reliable_header_on_lane(lane, msg, now) {
            Ok(header) => header,
            Err(_) => {
                self.overflowed = true;
                let state = &mut self.lanes[lane.as_index()];
                // not retained: seq 0 is ignored so it can't shadow the next real seq
                let seq = 0;
                state.ack_dirty = false;
                let (ack, ack_bits) = state.ack_pair();
                PacketHeader {
                    version: PROTOCOL_VERSION,
                    flags: header_flags::RELIABLE | lane.to_flag_bits(),
                    seq,
                    ack,
                    ack_bits,
                }
            }
        }
    }

    /// Queues an outgoing reliable message on its canonical [`ReliableLane`] and returns only its [`PacketHeader`].
    pub fn queue_reliable_header(
        &mut self,
        msg: impl Into<Arc<ReliableMsg>>,
        now: Instant,
    ) -> PacketHeader {
        let msg: Arc<ReliableMsg> = msg.into();
        let lane = ReliableLane::for_message(&msg);
        self.queue_reliable_header_on_lane(lane, msg, now)
    }

    /// Gives `msg` its place in `lane` without sending it, for a sender that batches many
    /// recipients. The caller sends it later with the header [`Self::release_deferred`] returns.
    /// Messages queued and sent in between arrive first and wait in the receiver's reorder
    /// buffer, so the lane order is the queue order.
    ///
    /// Returns the sequence, or `None` (and sets [`Self::is_overflowed`]) when the lane is full.
    pub fn queue_deferred(
        &mut self,
        lane: ReliableLane,
        msg: Arc<ReliableMsg>,
        now: Instant,
    ) -> Option<u32> {
        let ack_dirty = self.lanes[lane.as_index()].ack_dirty;
        let Ok(header) = self.try_queue_reliable_header_on_lane(lane, msg, now) else {
            self.overflowed = true;
            return None;
        };
        let state = &mut self.lanes[lane.as_index()];
        // No datagram carries the acknowledgement yet.
        state.ack_dirty = ack_dirty;
        if let Some(entry) = state.in_flight.get_mut(&header.seq) {
            entry.deferred = true;
        }
        Some(header.seq)
    }

    /// Header for the first send of a [`Self::queue_deferred`] message, with the newest
    /// acknowledgement. The retransmit and round-trip clocks start at `now`.
    pub fn release_deferred(
        &mut self,
        lane: ReliableLane,
        seq: u32,
        now: Instant,
    ) -> Option<PacketHeader> {
        let state = &mut self.lanes[lane.as_index()];
        let entry = state.in_flight.get_mut(&seq).filter(|e| e.deferred)?;
        entry.deferred = false;
        entry.first_sent = now;
        entry.last_sent = now;
        state.ack_dirty = false;
        let (ack, ack_bits) = state.ack_pair();
        Some(PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::RELIABLE | lane.to_flag_bits(),
            seq,
            ack,
            ack_bits,
        })
    }

    /// Queues an outgoing reliable message on an explicit [`ReliableLane`] and returns the framed [`Packet`].
    pub fn queue_reliable_on_lane(
        &mut self,
        lane: ReliableLane,
        msg: ReliableMsg,
        now: Instant,
    ) -> Packet {
        let header = self.queue_reliable_header_on_lane(lane, msg.clone(), now);
        Packet {
            header,
            payload: PacketPayload::Reliable(msg),
        }
    }

    /// Queues an outgoing reliable message on its canonical [`ReliableLane`] and returns the framed [`Packet`].
    pub fn queue_reliable(&mut self, msg: ReliableMsg, now: Instant) -> Packet {
        let lane = ReliableLane::for_message(&msg);
        self.queue_reliable_on_lane(lane, msg, now)
    }

    /// Advances the unreliable sequence counter, piggybacking an ACK for the next dirty lane.
    #[inline]
    pub fn next_unreliable_header(&mut self) -> PacketHeader {
        let seq = self.next_unreliable_seq;
        self.next_unreliable_seq = self.next_unreliable_seq.wrapping_add(1).max(1);
        let ack_lane = self.select_ack_lane();
        let state = &mut self.lanes[ack_lane.as_index()];
        state.ack_dirty = false;
        let (ack, ack_bits) = state.ack_pair();
        PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::UNRELIABLE | ack_lane.to_flag_bits(),
            seq,
            ack,
            ack_bits,
        }
    }

    /// Builds an unreliable packet carrying the latest ack header for the next dirty lane.
    pub fn build_unreliable(&mut self, msg: UnreliableMsg) -> Packet {
        let header = self.next_unreliable_header();
        Packet {
            header,
            payload: PacketPayload::Unreliable(msg),
        }
    }

    /// Clears `ack_dirty` for the next dirty lane and returns an ack-only [`PacketHeader`].
    #[inline]
    pub fn next_ack_only_header(&mut self) -> PacketHeader {
        let header = self.prepare_ack_only_header();
        self.commit_ack(header);
        header
    }

    /// Build an ACK without losing it if encoding or the socket fails.
    pub fn prepare_ack_only_header(&mut self) -> PacketHeader {
        let ack_lane = self.select_ack_lane();
        let (ack, ack_bits) = self.lanes[ack_lane.as_index()].ack_pair();
        PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::ACK_ONLY | ack_lane.to_flag_bits(),
            seq: 0,
            ack,
            ack_bits,
        }
    }

    /// Clear only the receive state actually covered by a sent header.
    pub fn commit_ack(&mut self, header: PacketHeader) {
        let lane = ReliableLane::from_flag_bits(header.flags);
        let state = &mut self.lanes[lane.as_index()];
        if state.ack_pair() == (header.ack, header.ack_bits) {
            state.ack_dirty = false;
        }
    }

    /// Builds an ack-only packet to flush pending acknowledgements for the next dirty lane.
    pub fn build_ack_only(&mut self) -> Packet {
        let header = self.next_ack_only_header();
        Packet {
            header,
            payload: PacketPayload::AckOnly,
        }
    }

    /// Builds ack-only packets for ALL currently dirty lanes (useful when multiple lanes
    /// received packets in the same tick and need prompt independent ACKs).
    pub fn build_all_pending_acks(&mut self) -> Vec<Packet> {
        let mut out = Vec::new();
        for lane in ReliableLane::ALL {
            let state = &mut self.lanes[lane.as_index()];
            if state.ack_dirty {
                state.ack_dirty = false;
                let (ack, ack_bits) = state.ack_pair();
                out.push(Packet {
                    header: PacketHeader {
                        version: PROTOCOL_VERSION,
                        flags: header_flags::ACK_ONLY | lane.to_flag_bits(),
                        seq: 0,
                        ack,
                        ack_bits,
                    },
                    payload: PacketPayload::AckOnly,
                });
            }
        }
        out
    }

    /// Processes `(ack, ack_bits)` from a received [`PacketHeader`] targeting the lane encoded in `flags`.
    pub fn process_ack_for_flags(
        &mut self,
        flags: u8,
        ack: u32,
        ack_bits: u32,
        now: Instant,
    ) -> Option<Duration> {
        let lane = ReliableLane::from_flag_bits(flags);
        self.process_ack_on_lane(lane, ack, ack_bits, now)
    }

    /// Processes `(ack, ack_bits)` on a specific [`ReliableLane`].
    pub fn process_ack_on_lane(
        &mut self,
        lane: ReliableLane,
        ack: u32,
        ack_bits: u32,
        now: Instant,
    ) -> Option<Duration> {
        let state = &mut self.lanes[lane.as_index()];
        if (ack == 0 && ack_bits == 0) || state.in_flight.is_empty() {
            return None;
        }
        let mut rtt_sample = None;
        let mut freed_bytes = 0usize;
        let mut free = |entry: PendingReliable| {
            if entry.retries == 0 {
                rtt_sample = Some(now.saturating_duration_since(entry.first_sent));
            }
            freed_bytes = freed_bytes.saturating_add(entry.approx_bytes);
        };
        while let Some(e) = state.in_flight.first_entry() {
            if *e.key() > ack {
                break;
            }
            free(e.remove());
        }
        for i in 0..32u32 {
            if ack_bits & (1 << i) != 0
                && let Some(seq) = ack.checked_add(i + 1)
                && let Some(entry) = state.in_flight.remove(&seq)
            {
                free(entry);
            }
        }
        state.in_flight_bytes = state.in_flight_bytes.saturating_sub(freed_bytes);
        rtt_sample
    }

    /// Backward-compatible ACK processing on default lane (`ReliableLane::Events`).
    pub fn process_ack(&mut self, ack: u32, ack_bits: u32, now: Instant) -> Option<Duration> {
        self.process_ack_on_lane(ReliableLane::Events, ack, ack_bits, now)
    }

    /// Records an incoming reliable message on an explicit [`ReliableLane`] (from `header.flags`).
    pub fn on_receive_reliable_on_lane(&mut self, lane: ReliableLane, seq: u32, msg: ReliableMsg) {
        if seq == 0 {
            return;
        }
        let total_reorder_bytes: usize = self.lanes.iter().map(|l| l.reorder_bytes).sum();
        let state = &mut self.lanes[lane.as_index()];
        state.ack_dirty = true;

        if seq < state.next_deliver_seq || state.reorder_buf.contains_key(&seq) {
            return;
        }
        if seq.saturating_sub(state.next_deliver_seq) as usize >= MAX_REORDER_BUFFER {
            return;
        }
        let bytes = estimate_reliable_msg_bytes(&msg);
        if total_reorder_bytes.saturating_add(bytes) > MAX_REORDER_BYTES {
            return;
        }
        state.reorder_bytes = state.reorder_bytes.saturating_add(bytes);
        state.reorder_buf.insert(seq, Some(msg));
    }

    /// Consumes reliable sequence `seq` on `lane` without delivering a message.
    ///
    /// Used for a reliable packet whose tag this build does not know (sent by a newer peer).
    /// Not acknowledging it would make the sender retransmit the same bytes forever and block
    /// every later message on the lane, so the sequence is acknowledged and skipped instead.
    pub fn on_receive_skipped_on_lane(&mut self, lane: ReliableLane, seq: u32) {
        if seq == 0 {
            return;
        }
        let state = &mut self.lanes[lane.as_index()];
        state.ack_dirty = true;
        if seq < state.next_deliver_seq || state.reorder_buf.contains_key(&seq) {
            return;
        }
        if seq.saturating_sub(state.next_deliver_seq) as usize >= MAX_REORDER_BUFFER {
            return;
        }
        state.reorder_buf.insert(seq, None);
    }

    /// True when some lane has held out-of-order messages for at least `timeout` while still
    /// waiting on the same missing sequence (a peer that never fills the gap). Call once per tick.
    pub fn reorder_gap_expired(&mut self, now: Instant, timeout: Duration) -> bool {
        let mut expired = false;
        for state in &mut self.lanes {
            if state.reorder_buf.is_empty() {
                state.reorder_stall = None;
                continue;
            }
            match state.reorder_stall {
                Some((seq, since)) if seq == state.next_deliver_seq => {
                    expired |= now.saturating_duration_since(since) >= timeout;
                }
                _ => state.reorder_stall = Some((state.next_deliver_seq, now)),
            }
        }
        expired
    }

    /// Records an incoming reliable message, inferring its lane via [`ReliableLane::for_message`].
    pub fn on_receive_reliable(&mut self, seq: u32, msg: ReliableMsg) {
        let lane = ReliableLane::for_message(&msg);
        self.on_receive_reliable_on_lane(lane, seq, msg);
    }

    /// Drains all consecutive ready messages across ALL 4 independent lanes into `out`!
    /// A missing sequence on one lane NEVER stalls ready messages on any other lane.
    pub fn drain_ordered_into(&mut self, out: &mut Vec<ReliableMsg>) {
        out.clear();
        for state in &mut self.lanes {
            while let Some(slot) = state.reorder_buf.remove(&state.next_deliver_seq) {
                if let Some(msg) = slot {
                    state.reorder_bytes = state
                        .reorder_bytes
                        .saturating_sub(estimate_reliable_msg_bytes(&msg));
                    out.push(msg);
                }
                state.next_deliver_seq = state.next_deliver_seq.wrapping_add(1).max(1);
            }
        }
    }

    /// Drains all consecutive reliable messages ready for in-order delivery across all lanes.
    pub fn drain_ordered(&mut self) -> Vec<ReliableMsg> {
        let mut out = Vec::new();
        self.drain_ordered_into(&mut out);
        out
    }

    /// Collects unacknowledged reliable packets due for retransmission across all lanes into `out`.
    ///
    /// Caps emissions to [`MAX_RETRANSMITS_PER_TICK`] (`16`) per tick with exponential backoff
    /// (`interval * 2^min(retries, 4)`) to prevent outbound amplification against stalled peers.
    pub fn collect_resends_into(
        &mut self,
        now: Instant,
        interval: Duration,
        out: &mut Vec<Packet>,
    ) {
        self.collect_resends_limited_into(now, interval, out, MAX_RETRANSMITS_PER_TICK);
    }

    /// Use the caller's remaining allowance when polling several times per tick.
    /// Deferred packets must keep their original retry deadlines.
    pub fn collect_resends_limited_into(
        &mut self,
        now: Instant,
        interval: Duration,
        out: &mut Vec<Packet>,
        remaining: usize,
    ) {
        self.prepare_resends_into(now, interval, out, remaining);
        for packet in out.iter() {
            self.commit_resend(packet.header, now);
        }
    }

    /// True when a retransmit scan could find a due message. The answer comes from the last scan,
    /// so polling it every step does not walk the unacked messages.
    pub fn resends_may_be_due(&self, now: Instant, interval: Duration) -> bool {
        self.lanes
            .iter()
            .any(|lane| lane.needs_resend_scan(now, interval))
    }

    /// Select due packets without changing retry deadlines or pending acknowledgements.
    /// Call commit_resend for each packet accepted by the transport.
    pub fn prepare_resends_into(
        &mut self,
        now: Instant,
        interval: Duration,
        out: &mut Vec<Packet>,
        remaining: usize,
    ) {
        out.clear();
        let limit = remaining.min(MAX_RETRANSMITS_PER_TICK);
        if limit == 0 {
            return;
        }
        let start = self.resend_rr_cursor % ReliableLane::COUNT;
        for offset in 0..ReliableLane::COUNT {
            let lane = ReliableLane::ALL[(start + offset) % ReliableLane::COUNT];
            let state = &mut self.lanes[lane.as_index()];
            if !state.needs_resend_scan(now, interval) {
                continue;
            }
            let (ack, ack_bits) = state.ack_pair();
            let found = out.len();
            let mut next_due: Option<Instant> = None;
            for (&seq, entry) in &state.in_flight {
                if out.len() >= limit {
                    break;
                }
                let shift = entry.retries.min(4);
                let backoff = interval.saturating_mul(1u32 << shift);
                if !entry.deferred && now.saturating_duration_since(entry.last_sent) >= backoff {
                    out.push(Packet {
                        header: PacketHeader {
                            version: PROTOCOL_VERSION,
                            flags: header_flags::RELIABLE | lane.to_flag_bits(),
                            seq,
                            ack,
                            ack_bits,
                        },
                        payload: PacketPayload::Reliable(ReliableMsg::clone(&entry.msg)),
                    });
                } else if let Some(due) = entry.last_sent.checked_add(backoff) {
                    next_due = Some(next_due.map_or(due, |d| d.min(due)));
                }
            }
            // A found message stays due until the caller commits its resend: scan again then.
            state.idle_scan = next_due.filter(|_| out.len() == found).map(|due| IdleScan {
                interval,
                due,
                queued_since: None,
            });
            if out.len() >= limit {
                break;
            }
        }
    }

    /// Start backoff only after a prepared resend reaches the local transport.
    pub fn commit_resend(&mut self, header: PacketHeader, now: Instant) {
        let lane = ReliableLane::from_flag_bits(header.flags);
        if let Some(entry) = self.lanes[lane.as_index()].in_flight.get_mut(&header.seq) {
            entry.last_sent = now;
            entry.retries = entry.retries.saturating_add(1);
            self.resend_rr_cursor = (lane.as_index() + 1) % ReliableLane::COUNT;
        }
        self.commit_ack(header);
    }

    /// Collects unacknowledged reliable packets due for retransmission.
    pub fn collect_resends(&mut self, now: Instant, interval: Duration) -> Vec<Packet> {
        let mut out = Vec::new();
        self.collect_resends_into(now, interval, &mut out);
        out
    }
}

fn estimate_bag_value_bytes(v: &crate::state_bag::BagValue) -> usize {
    use crate::state_bag::BagValue;
    match v {
        BagValue::Null | BagValue::Bool(_) => 2,
        BagValue::Int(_) | BagValue::Float(_) => 9,
        BagValue::Str(s) => 4 + s.len(),
        BagValue::Bytes(b) => 4 + b.len(),
    }
}

fn estimate_reliable_msg_bytes(msg: &ReliableMsg) -> usize {
    match msg {
        ReliableMsg::Ping { .. } | ReliableMsg::Pong { .. } => 16,
        ReliableMsg::Hello { nickname, .. } => 24 + nickname.len(),
        ReliableMsg::Welcome {
            server_info,
            existing_players,
            ..
        } => {
            64 + server_info.name.len()
                + server_info
                    .resources
                    .iter()
                    .map(|r| 8 + r.len())
                    .sum::<usize>()
                + existing_players
                    .iter()
                    .map(|p| 24 + p.nickname.len())
                    .sum::<usize>()
        }
        ReliableMsg::PlayerJoin { player } => 24 + player.nickname.len(),
        ReliableMsg::PlayerLeave { reason, .. } | ReliableMsg::Disconnect { reason } => {
            16 + reason.len()
        }
        ReliableMsg::SetModel { .. } => 20,
        ReliableMsg::Chat {
            sender_name,
            message,
            ..
        } => 24 + sender_name.len() + message.len(),
        ReliableMsg::NetEvent { name, payload, .. } => 24 + name.len() + payload.len(),
        ReliableMsg::StateBagDelta(d) => 24 + d.key.len() + estimate_bag_value_bytes(&d.value),
        ReliableMsg::StateBagBatch(deltas) => {
            16 + deltas
                .iter()
                .map(|d| 24 + d.key.len() + estimate_bag_value_bytes(&d.value))
                .sum::<usize>()
        }
        ReliableMsg::ResourceManifest(m) => {
            64 + m.resource.len() + m.files.iter().map(|f| 48 + f.path.len()).sum::<usize>()
        }
        ReliableMsg::ForceTeleport(tp) => 32 + tp.reason.len(),
        ReliableMsg::Facets(deltas) => {
            8 + deltas
                .iter()
                .map(crate::facet::FacetDelta::wire_len)
                .sum::<usize>()
        }
        ReliableMsg::CharacterResult(res) => 64 + res.reason.len(),
        ReliableMsg::CharacterCreate(_)
        | ReliableMsg::AnimSync(_)
        | ReliableMsg::OwnershipTransfer(_)
        | ReliableMsg::WeaponFire(_)
        | ReliableMsg::DamageAck(_)
        | ReliableMsg::PlayerDied(_)
        | ReliableMsg::ServerRespawn(_)
        | ReliableMsg::DoorState(_)
        | ReliableMsg::WorldEnvState(_)
        | ReliableMsg::ShopAppearance(_) => 64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::EventTarget;

    fn ping(n: u32) -> ReliableMsg {
        ReliableMsg::Ping {
            nonce: n,
            client_time_ms: n,
        }
    }

    #[test]
    fn overflow_header_uses_seq_zero_and_does_not_burn_seq() {
        let now = Instant::now();
        let lane = ReliableLane::Events;
        let mut ch = ReliableChannel::new();
        for i in 0..MAX_IN_FLIGHT {
            ch.try_queue_reliable_on_lane(lane, ping(i as u32), now)
                .unwrap();
        }
        let next = MAX_IN_FLIGHT as u32 + 1;
        let h = ch.queue_reliable_header_on_lane(lane, ping(9), now);
        assert_eq!(h.seq, 0);
        assert!(ch.is_overflowed());

        let mut rx = ReliableChannel::new();
        rx.on_receive_reliable_on_lane(lane, h.seq, ping(9));
        assert!(rx.drain_ordered().is_empty());

        ch.process_ack_on_lane(lane, 1, 0, now);
        let h2 = ch
            .try_queue_reliable_header_on_lane(lane, ping(10), now)
            .unwrap();
        assert_eq!(h2.seq, next);
    }

    #[test]
    fn ack_removes_cumulative_and_selective_with_byte_accounting() {
        let now = Instant::now();
        let lane = ReliableLane::Events;
        let mut ch = ReliableChannel::new();
        for i in 1..=40u32 {
            ch.try_queue_reliable_on_lane(lane, ping(i), now).unwrap();
        }
        let per = ch.in_flight_bytes() / 40;
        ch.process_ack_on_lane(lane, 5, 0b101, now);
        let left: Vec<u32> = ch.lanes[lane.as_index()]
            .in_flight
            .keys()
            .copied()
            .collect();
        let mut want = vec![7];
        want.extend(9..=40);
        assert_eq!(left, want);
        assert_eq!(ch.in_flight_bytes(), per * 33);
    }

    #[test]
    fn shared_arc_msg_queued_on_two_channels_resends_equal_payload() {
        let now = Instant::now();
        let msg = ReliableMsg::StateBagBatch(Vec::new());
        let shared = Arc::new(msg.clone());
        let mut a = ReliableChannel::new();
        let mut b = ReliableChannel::new();
        a.queue_reliable_header(Arc::clone(&shared), now);
        b.queue_reliable_header(Arc::clone(&shared), now);
        assert_eq!(Arc::strong_count(&shared), 3);
        let later = now + Duration::from_secs(60);
        let resent = a.collect_resends(later, Duration::from_millis(50));
        assert_eq!(resent.len(), 1);
        assert!(matches!(&resent[0].payload, PacketPayload::Reliable(m) if *m == msg));
    }

    #[test]
    fn try_queue_rejects_beyond_max_in_flight_and_byte_cap() {
        let now = Instant::now();

        // 1. Message count cap (MAX_IN_FLIGHT).
        let mut ch = ReliableChannel::new();
        for i in 0..MAX_IN_FLIGHT {
            ch.try_queue_reliable_on_lane(
                ReliableLane::Events,
                ReliableMsg::Ping {
                    nonce: i as u32,
                    client_time_ms: i as u32,
                },
                now,
            )
            .expect("within MAX_IN_FLIGHT");
        }
        assert_eq!(
            ch.try_queue_reliable_on_lane(
                ReliableLane::Events,
                ReliableMsg::Ping {
                    nonce: 0,
                    client_time_ms: 0,
                },
                now,
            ),
            Err(ReliableError::QueueFull {
                lane: ReliableLane::Events,
                limit: MAX_IN_FLIGHT,
            })
        );

        // Legacy infallible queue_reliable caps in_flight and flags overflowed instead of OOMing.
        let _ = ch.queue_reliable_on_lane(
            ReliableLane::Events,
            ReliableMsg::Ping {
                nonce: 1,
                client_time_ms: 1,
            },
            now,
        );
        assert!(ch.is_overflowed());
        assert_eq!(ch.in_flight_count_lane(ReliableLane::Events), MAX_IN_FLIGHT);

        // 2. Aggregate byte cap (MAX_IN_FLIGHT_BYTES = 512 KiB).
        let mut ch_bytes = ReliableChannel::new();
        let big_payload = vec![0xABu8; 4096];
        let mut queued = 0usize;
        let mut hit_byte_cap = false;
        for i in 0..512 {
            let msg = ReliableMsg::NetEvent {
                sender_id: crate::types::PlayerId::SERVER,
                target: EventTarget::Broadcast,
                name: format!("evt:{i}"),
                payload: big_payload.clone(),
            };
            match ch_bytes.try_queue_reliable(msg, now) {
                Ok(_) => queued += 1,
                Err(ReliableError::ByteBudgetExceeded { limit_bytes, .. }) => {
                    assert_eq!(limit_bytes, MAX_IN_FLIGHT_BYTES);
                    hit_byte_cap = true;
                    break;
                }
                Err(other) => panic!("expected ByteBudgetExceeded, got {other:?}"),
            }
        }
        assert!(hit_byte_cap, "large payloads must hit MAX_IN_FLIGHT_BYTES");
        assert!(queued > 0 && queued < MAX_IN_FLIGHT);
        assert!(ch_bytes.in_flight_bytes() <= MAX_IN_FLIGHT_BYTES);

        // 3. Retransmits capped at MAX_RETRANSMITS_PER_TICK (16) with exponential backoff.
        let resends1 =
            ch.collect_resends(now + Duration::from_millis(160), DEFAULT_RESEND_INTERVAL);
        assert_eq!(resends1.len(), MAX_RETRANSMITS_PER_TICK);
        // Immediate follow-up at +160 ms after first resend (320 ms total): the first 16 packets
        // now require 2x backoff (300 ms since last_sent), so seq=1 must NOT resend yet.
        let resends2 =
            ch.collect_resends(now + Duration::from_millis(320), DEFAULT_RESEND_INTERVAL);
        assert_eq!(resends2.len(), MAX_RETRANSMITS_PER_TICK);
        assert!(
            resends2.iter().all(|p| p.header.seq != 1),
            "seq=1 must wait for 2x exponential backoff"
        );
    }

    fn reorder_bytes_of(ch: &ReliableChannel) -> usize {
        ch.lanes
            .iter()
            .flat_map(|l| l.reorder_buf.values().flatten())
            .map(estimate_reliable_msg_bytes)
            .sum()
    }

    /// Remembering the last scan must not change which messages are retransmitted, or when.
    #[test]
    fn idle_scan_never_hides_a_due_message() {
        let lane = ReliableLane::Events;
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut ch = ReliableChannel::new();
        // Deadlines kept by hand: seq -> (last sent, retries).
        let mut model: BTreeMap<u32, (Instant, u32)> = BTreeMap::new();
        let mut scans_skipped = 0;
        for step in 0..4_000u32 {
            let now = t0 + ms(u64::from(step));
            if step % 37 == 0 {
                let hdr = ch.queue_reliable_header_on_lane(lane, ping(step), now);
                model.insert(hdr.seq, (now, 0));
            }
            if step % 211 == 0
                && let Some((&seq, _)) = model.iter().nth(1)
            {
                ch.process_ack_on_lane(lane, seq, 0, now);
                model.retain(|&s, _| s > seq);
            }
            let interval = if step % 900 < 450 { ms(150) } else { ms(60) };
            let expected: Vec<u32> = model
                .iter()
                .filter(|(_, (sent, retries))| {
                    now.duration_since(*sent) >= interval * (1 << (*retries).min(4))
                })
                .map(|(&seq, _)| seq)
                .take(MAX_RETRANSMITS_PER_TICK)
                .collect();
            if !ch.resends_may_be_due(now, interval) {
                scans_skipped += 1;
                assert!(expected.is_empty(), "step {step} hid {expected:?}");
            }
            let got: Vec<u32> = ch
                .collect_resends(now, interval)
                .iter()
                .map(|p| p.header.seq)
                .collect();
            assert_eq!(got, expected, "step {step}");
            for seq in got {
                let entry = model.get_mut(&seq).unwrap();
                *entry = (now, entry.1 + 1);
            }
        }
        assert!(scans_skipped > 3_000, "only {scans_skipped} scans skipped");
    }

    /// wire-04: a peer that never sends the missing sequence cannot park megabytes of
    /// out-of-order messages in the reorder buffer.
    #[test]
    fn audit_reorder_buffer_is_bounded_by_bytes() {
        let mut rx = ReliableChannel::new();
        let big = ReliableMsg::NetEvent {
            sender_id: crate::types::PlayerId(1),
            target: EventTarget::Server,
            name: "a".repeat(256),
            payload: vec![0u8; 900],
        };
        for lane in ReliableLane::ALL {
            for seq in 2..=MAX_REORDER_BUFFER as u32 {
                rx.on_receive_reliable_on_lane(lane, seq, big.clone());
            }
        }
        let held = reorder_bytes_of(&rx);
        assert!(
            held <= 2 * MAX_IN_FLIGHT_BYTES,
            "reorder buffers hold {held} bytes for one peer"
        );
        // The well-behaved window still works: filling the gap delivers in order.
        let mut ok = ReliableChannel::new();
        for seq in (1..=40u32).rev() {
            ok.on_receive_reliable_on_lane(ReliableLane::Events, seq, big.clone());
        }
        assert_eq!(ok.drain_ordered().len(), 40);
        assert_eq!(reorder_bytes_of(&ok), 0);
        assert_eq!(ok.lanes[0].reorder_bytes, 0);
    }

    /// A deferred message holds its place in the lane, is not retransmitted before its first
    /// send, and leaves the pending acknowledgement alone until then.
    #[test]
    fn deferred_message_waits_for_its_release() {
        let t0 = Instant::now();
        let later = t0 + DEFAULT_RESEND_INTERVAL * 2;
        let lane = ReliableLane::Events;
        let mut ch = ReliableChannel::new();
        ch.on_receive_reliable_on_lane(lane, 1, ping(1));
        let _ = ch.drain_ordered();
        let seq = ch.queue_deferred(lane, Arc::new(ping(1)), t0).unwrap();
        assert!(ch.needs_ack());
        let next = ch.queue_reliable_on_lane(lane, ping(2), t0);
        assert_eq!(next.header.seq, seq + 1);

        let due: Vec<u32> = ch
            .collect_resends(later, DEFAULT_RESEND_INTERVAL)
            .iter()
            .map(|p| p.header.seq)
            .collect();
        assert_eq!(due, [seq + 1], "only the sent message is retransmitted");

        let hdr = ch.release_deferred(lane, seq, later).unwrap();
        assert_eq!((hdr.seq, hdr.ack), (seq, 1));
        assert!(ch.release_deferred(lane, seq, later).is_none());
        let retry_at = later + DEFAULT_RESEND_INTERVAL;
        assert!(
            ch.collect_resends(retry_at, DEFAULT_RESEND_INTERVAL)
                .iter()
                .any(|p| p.header.seq == seq)
        );
    }

    /// wire-04: a gap that is never filled is reported after the timeout; progress resets it.
    #[test]
    fn audit_reorder_gap_expires_only_while_stalled() {
        let t0 = Instant::now();
        let timeout = REORDER_GAP_TIMEOUT;
        let mut rx = ReliableChannel::new();
        assert!(!rx.reorder_gap_expired(t0, timeout));
        rx.on_receive_reliable_on_lane(ReliableLane::Events, 3, ping(3));
        assert!(!rx.reorder_gap_expired(t0, timeout));
        assert!(!rx.reorder_gap_expired(t0 + timeout / 2, timeout));
        // Seq 1 arrives: progress restarts the clock even though seq 2 is still missing.
        rx.on_receive_reliable_on_lane(ReliableLane::Events, 1, ping(1));
        assert_eq!(rx.drain_ordered().len(), 1);
        assert!(!rx.reorder_gap_expired(t0 + timeout, timeout));
        assert!(!rx.reorder_gap_expired(t0 + timeout + timeout / 2, timeout));
        assert!(rx.reorder_gap_expired(t0 + timeout * 2, timeout));
        // Filling the gap clears the stall.
        rx.on_receive_reliable_on_lane(ReliableLane::Events, 2, ping(2));
        assert_eq!(rx.drain_ordered().len(), 2);
        assert!(!rx.reorder_gap_expired(t0 + timeout * 10, timeout));
    }
}
