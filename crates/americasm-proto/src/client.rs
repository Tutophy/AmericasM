//! Non-blocking host UDP client session (`ClientTransport` / `ClientSession`)
//! running transparently over LMP2 authenticated encryption (`ChaCha20-Poly1305` + Ed25519 + X25519).
//!
//! Runs strictly on host sockets (`std::net::UdpSocket`), completely isolated from
//! `larp-hle`'s title networking loopback shim.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::codec::{
    CodecError, DecodedPacket, SkippedPacket, decode_packet_compat, encode_packet_into,
    encode_reliable_msg_into, undecodable_reliable_header,
};
use crate::compat::{BuildInfo, CompatReport, EVENT_COMPAT_BUILD};
use crate::crypto::{
    CryptoError, DEFAULT_GAME_BUILD_HASH, KnownServersStore, Lmp2Frame, MAX_WIRE_PACKET_SIZE,
    SessionCipher, TofuOutcome, client_finish_handshake, encode_client_auth_with_reconnect_token,
    encode_client_hello,
    generate_random_8, generate_x25519_keypair, handshake_transcript_hash_with_context,
    parse_lmp2_frame,
};
use crate::identity::{IdentityError, PlayerIdentity, PlayerIdentityId};
use crate::impair::{ImpairedUdpSocket, ImpairmentStats, NetImpairmentConfig};
use crate::interp::{InterpolatedState, RemotePlayer};
use crate::net_timeline::RenderClock;
use crate::reliability::{
    DEFAULT_RESEND_INTERVAL, MAX_IN_FLIGHT, MAX_IN_FLIGHT_BYTES, ReliableChannel,
};
use crate::state_bag::{BagTarget, BagValue, StateBagDelta, StateBagStore};
use crate::sync::{
    AnimSync, CharacterAppearance, CharacterCreateRequest, CharacterResult, DamageAck, DoorState,
    OwnershipTransfer, PlayerDied, ServerRespawn, ShopAppearanceRequest, VehicleInputs,
    VehicleState, VoiceFrame, WeaponFireEvent, WorldEnvState,
};
use crate::types::{
    DEFAULT_PORT, EVENT_VEHICLE_REMOVED, EventTarget, ForceTeleport, MAX_EVENT_PAYLOAD_LEN,
    MAX_PACKET_SIZE, NetEntityId, PROTOCOL_VERSION, Packet, PacketHeader, PacketPayload, PeerInfo,
    PlayerId, PlayerState, ReliableLane, ReliableMsg, ServerInfo, ServerProfile, UnreliableMsg,
    decode_vehicle_removed,
};

/// Normalizes a user-supplied server endpoint string into a `host:port` form ready for
/// `ToSocketAddrs` and consistent TOFU `known_servers.json` pinning.
///
/// - Trims surrounding whitespace.
/// - Strips optional `americasm://`, `cta://`, or `udp://` scheme (case-insensitively) and trailing `/`.
/// - Appends `:{DEFAULT_PORT}` (`:30120`) when no explicit port is supplied, handling bare hostnames,
///   IPv4 addresses, bracketed IPv6 (`[::1]`), and unbracketed IPv6 (`::1`).
pub fn normalize_server_endpoint(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_scheme = strip_scheme_ascii_ci(trimmed, "americasm://")
        .or_else(|| strip_scheme_ascii_ci(trimmed, "cta://"))
        .or_else(|| strip_scheme_ascii_ci(trimmed, "udp://"))
        .unwrap_or(trimmed);
    let cleaned = without_scheme.trim().trim_end_matches('/').trim();
    if cleaned.is_empty() {
        return String::new();
    }

    if cleaned.starts_with('[') {
        if let Some(close_idx) = cleaned.find(']') {
            let after = &cleaned[close_idx + 1..];
            if after.is_empty() {
                return format!("{cleaned}:{DEFAULT_PORT}");
            }
            if after == ":" {
                return format!("{}:{DEFAULT_PORT}", &cleaned[..=close_idx]);
            }
            return cleaned.to_owned();
        }
        return cleaned.to_owned();
    }

    let colon_count = cleaned.bytes().filter(|&b| b == b':').count();
    match colon_count {
        0 => format!("{cleaned}:{DEFAULT_PORT}"),
        1 => {
            if let Some((host, port)) = cleaned.split_once(':')
                && port.is_empty()
            {
                return format!("{host}:{DEFAULT_PORT}");
            }
            cleaned.to_owned()
        }
        _ => {
            if cleaned.parse::<Ipv6Addr>().is_ok() {
                format!("[{cleaned}]:{DEFAULT_PORT}")
            } else {
                cleaned.to_owned()
            }
        }
    }
}

fn strip_scheme_ascii_ci<'a>(s: &'a str, scheme: &str) -> Option<&'a str> {
    let prefix = s.get(..scheme.len())?;
    if prefix.eq_ignore_ascii_case(scheme) {
        s.get(scheme.len()..)
    } else {
        None
    }
}

/// Default handshake timeout before giving up on `Connecting`.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest total wait for `Welcome` while the server holds the join in a `playerConnecting`
/// deferral (a queue, a slow check in a script) and keeps the encrypted session alive. Just
/// above the largest `connecting_timeout_ms` a server can set (300 s).
const MAX_DEFERRED_CONNECT_WAIT: Duration = Duration::from_secs(330);

/// Default server inactivity timeout before declaring connection lost.
/// Generous 15 s window prevents false disconnects during game pauses, loading
/// screens, or 100+ bot spawn bursts.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Handshake packet resend interval while awaiting `ServerChallenge` / `ServerHello`.
const HANDSHAKE_RESEND_INTERVAL: Duration = Duration::from_millis(250);

/// Periodic unblocked keepalive & RTT probe interval.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);

/// Rolling window duration for `rx_packets_per_sec` telemetry.
const RX_RATE_WINDOW: Duration = Duration::from_millis(500);

/// Maximum UDP datagrams drained per `poll()` call (bounds worst-case frame time
/// while easily absorbing 128+ bot snapshot bursts after frame hitches).
const MAX_RECV_PER_POLL: usize = 4096;

/// Bounded per-client queue caps preventing unbounded memory growth if a caller
/// does not drain optional event/voice queues every frame.
const MAX_PENDING_BAG_DELTAS: usize = 512;
const MAX_PENDING_WORLD_EVENTS: usize = 512;
const MAX_PENDING_VOICE_FRAMES: usize = 256;

/// Player State Bag key the server sets to the other party of the player's phone call.
const VOICE_CALL_BAG_KEY: &str = "voice:call";
/// Client script events to the server leave at most this many at once and this many per second.
/// The server's default `RateLimitPolicy` allows 24 at once and 12 per second for every NetEvent
/// of a client, game events included, and drops the rest without telling the script. Scripts get
/// half the burst and two thirds of the rate, so the game's own events keep room.
const SCRIPT_EVENT_BURST: f64 = 12.0;
pub const SCRIPT_EVENTS_PER_SEC: f64 = 8.0;
/// Script events also wait while the reliable window is half full, so a script that splits a
/// large value into parts never overflows it (which disconnects the client).
const SCRIPT_WINDOW_PACKETS: usize = MAX_IN_FLIGHT / 2;
const SCRIPT_WINDOW_BYTES: usize = MAX_IN_FLIGHT_BYTES / 2;
/// Most script event bytes waiting to be paced. Past it new events are dropped and counted.
const MAX_SCRIPT_BACKLOG_BYTES: usize = 16 * 1024 * 1024;
/// A backlog that needs longer than this to leave is reported once, until it empties.
const SCRIPT_BACKLOG_WARN_SECS: f64 = 5.0;
const MAX_CLIENT_DOORS: usize = 2048;

/// Maximum simultaneous remote players tracked by a [`ClientTransport`] (memory DoS guard).
pub const MAX_REMOTE_PLAYERS: usize = 512;

/// Sanity clamp on computed local-vs-server clock offset (~31 years in ms, preventing `i64` overflow).
const MAX_CLOCK_OFFSET_MS: i64 = 1_000_000_000_000;

/// Metadata tracking consistency across multi-chunk `ResourceManifest` packets for one resource.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ManifestAssemblyMeta {
    revision: u32,
    total_chunks: u16,
    blake3_root: [u8; 32],
}
const MAX_CLIENT_VEHICLES: usize = 512;
const CLIENT_VEHICLE_STALE_TTL: Duration = Duration::from_secs(10);
const MAX_RECENTLY_LEFT: usize = 1024;

/// `(server_tick, server_time_ms)` pairs kept to stamp vehicle snapshots on the server timeline.
const TICK_TIME_RING: usize = 16;

/// Server tick and its playback time. A player snapshot from the same
/// broadcast can replace an estimated time after the car arrived.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VehicleStamp {
    pub tick: u32,
    pub server_ms: u64,
}

/// A superseded pose. Never replay a past occupant list or ownership change.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VehicleMotion {
    pub stamp: VehicleStamp,
    pub pos: [f32; 3],
    pub rot_quat: [f32; 4],
    pub vel: [f32; 3],
    pub ang_vel: [f32; 3],
    pub steer_angle: f32,
}

impl VehicleMotion {
    pub fn from_state(stamp: VehicleStamp, car: &VehicleState) -> Self {
        Self {
            stamp,
            pos: car.pos,
            rot_quat: car.rot_quat,
            vel: car.vel,
            ang_vel: car.ang_vel,
            steer_angle: car.steer_angle,
        }
    }
}

const MAX_EARLIER_POSES: usize = TICK_TIME_RING - 1;
const HISTORY_MS: u64 = 500;

/// One facet of one target: its revision and every part as `(sequence, payload)`.
#[derive(Clone, Debug, Default)]
struct FacetSlot {
    rev: u32,
    subs: BTreeMap<u16, (u32, Vec<u8>)>,
}

#[derive(Clone, Debug, PartialEq)]
struct VehicleReceipt {
    stamp: VehicleStamp,
    published_ms: std::cell::Cell<Option<u64>>,
    polled: bool,
    received: Instant,
    consumed: bool,
    earlier: Vec<VehicleMotion>,
}

impl VehicleReceipt {
    fn new(stamp: VehicleStamp, received: Instant) -> Self {
        Self {
            stamp,
            published_ms: std::cell::Cell::new(None),
            polled: false,
            received,
            consumed: false,
            earlier: Vec::new(),
        }
    }

    fn advance(
        &mut self,
        prev: &VehicleState,
        next: &VehicleState,
        stamp: VehicleStamp,
        now: Instant,
    ) -> usize {
        let mut dropped = 0;
        if prev.owner != next.owner
            || prev.model != next.model
            || now.saturating_duration_since(self.received) > Duration::from_millis(HISTORY_MS)
        {
            self.earlier.clear();
        } else if !self.consumed && self.stamp.tick != stamp.tick {
            self.earlier
                .retain(|m| stamp.server_ms.saturating_sub(m.stamp.server_ms) <= HISTORY_MS);
            if stamp.server_ms.saturating_sub(self.stamp.server_ms) <= HISTORY_MS {
                if self.earlier.len() == MAX_EARLIER_POSES {
                    self.earlier.remove(0);
                    dropped = 1;
                }
                self.earlier
                    .push(VehicleMotion::from_state(self.stamp, prev));
            }
        }
        if self.stamp.tick != stamp.tick {
            self.published_ms.set(None);
            self.polled = false;
        }
        self.stamp = stamp;
        self.received = now;
        self.consumed = false;
        dropped
    }
}

/// Remote-player interpolation counters accumulated by
/// [`ClientTransport::sample_remote_players`] (read and reset with `take_interp_stats`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterpStats {
    /// Peer samples taken.
    pub samples: u64,
    /// Samples of a moving peer that had to extrapolate past the newest snapshot (buffer ran
    /// dry). A standing peer is only refreshed by slow idle heartbeats and simply holds its pose
    /// between them, so it is not counted (see [`dead_reckoned_ms`]).
    pub extrapolated: u64,
    /// Sum of buffered snapshot counts over all samples (`depth_sum / samples` = mean depth).
    pub depth_sum: u64,
    /// Largest extrapolation past the newest snapshot (ms).
    pub max_extrapolation_ms: u32,
}

/// Speed (m/s) below which a peer counts as standing for [`InterpStats`].
const STANDING_SPEED_MPS: f32 = 0.2;

/// How far (ms) a sample at `render_ms` dead-reckons past the newest snapshot, or `None` when it
/// interpolates or the peer stands still in that snapshot (nothing is guessed then).
pub fn dead_reckoned_ms(render_ms: u64, newest_ms: u64, newest_vel: [f32; 3]) -> Option<u32> {
    let speed_sq = newest_vel.iter().map(|v| v * v).sum::<f32>();
    (render_ms > newest_ms && speed_sq > STANDING_SPEED_MPS * STANDING_SPEED_MPS)
        .then(|| (render_ms - newest_ms).min(u64::from(u32::MAX)) as u32)
}

#[inline]
fn push_bounded_vec<T>(buf: &mut Vec<T>, item: T, limit: usize) {
    if buf.len() >= limit {
        let drop_n = (buf.len() - limit) + 1;
        buf.drain(..drop_n);
    }
    buf.push(item);
}

/// Transport errors returned by [`ClientTransport`] operations.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("not connected to a server")]
    NotConnected,
    #[error("failed to resolve server address '{addr}': {source}")]
    Resolve { addr: String, source: io::Error },
    #[error("server address '{0}' resolved to no socket addresses")]
    NoAddresses(String),
    #[error("UDP socket error: {0}")]
    Io(#[from] io::Error),
    #[error("packet codec error: {0}")]
    Codec(#[from] CodecError),
    #[error("LMP2 crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Ed25519 identity error: {0}")]
    Identity(#[from] IdentityError),
}

/// Connection lifecycle state.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum ConnectionStatus {
    #[default]
    Disconnected,
    Connecting,
    Connected,
}

impl ConnectionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "Disconnected",
            Self::Connecting => "Connecting...",
            Self::Connected => "Connected",
        }
    }
}

impl fmt::Display for ConnectionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Discrete events produced by [`ClientTransport::poll`].
#[derive(Clone, Debug, PartialEq)]
pub enum ClientEvent {
    Connected {
        local_player_id: PlayerId,
        server_info: ServerInfo,
    },
    Disconnected {
        reason: String,
    },
    PlayerJoined(PeerInfo),
    PlayerLeft {
        player_id: PlayerId,
        reason: String,
    },
    ModelChanged {
        player_id: PlayerId,
        ped_model: u64,
    },
    Chat {
        sender_id: PlayerId,
        sender_name: String,
        message: String,
    },
    NetEvent {
        sender_id: PlayerId,
        name: String,
        payload: Vec<u8>,
    },
    SnapshotReceived {
        server_tick: u32,
        count: usize,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerDeparture {
    RoutingBucket,
    Disconnected,
}

impl PeerDeparture {
    fn allows_voice(self, frame: &VoiceFrame) -> bool {
        self == Self::RoutingBucket && frame.radio_freq != 0
    }
}

/// Life and placement changes on the ordered Events lane.
#[derive(Clone, Debug, PartialEq)]
pub enum LifeEvent {
    Teleport(ForceTeleport),
    Respawn(ServerRespawn),
    Death(PlayerDied),
    Damage(DamageAck),
    ScriptSpawn(Vec<u8>),
}

/// World-sync, combat, environment, and RP character events drained via
/// [`ClientTransport::drain_world_events`] (kept separate from [`ClientEvent`] for source compatibility).
#[derive(Clone, Debug, PartialEq)]
pub enum WorldSyncEvent {
    OwnershipTransfer(OwnershipTransfer),
    DamageAck(DamageAck),
    PlayerDied(PlayerDied),
    ServerRespawn(ServerRespawn),
    AnimSync(AnimSync),
    DoorState(DoorState),
    WorldEnvState(WorldEnvState),
    CharacterResult(CharacterResult),
    VehicleSnapshot { server_tick: u32, count: usize },
}

/// Compact UI/HUD status snapshot returned by [`ClientTransport::summary`] and [`ClientTransport::poll`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ClientSummary {
    pub status: ConnectionStatus,
    pub local_player_id: Option<PlayerId>,
    /// Total players in the session (including local player when connected).
    pub player_count: usize,
    /// Number of remote players (real peers + server bots) currently tracked.
    pub remote_player_count: usize,
    /// Server-advertised player limit (0 when disconnected).
    pub max_players: u16,
    /// Server-advertised capacity profile (`standard` = 32 default, `high` = 64 default).
    pub server_profile: ServerProfile,
    /// Smoothed round-trip time in milliseconds.
    pub rtt_ms: u32,
    /// Observed incoming UDP packet rate (packets/second).
    pub rx_packets_per_sec: u32,
    /// Server display name from `Welcome`.
    pub server_name: String,
    /// Last disconnect or connection error message, if any.
    pub last_error: Option<String>,
}

/// Return value of [`ClientTransport::poll`].
#[derive(Clone, Debug, Default)]
pub struct PollOutput {
    pub events: Vec<ClientEvent>,
    pub summary: ClientSummary,
}

/// Alias requested in the M1 specification.
pub type ClientSession = ClientTransport;

enum HandshakeState {
    Idle,
    SentHello {
        client_random: [u8; 8],
        eph_secret: [u8; 32],
        eph_pub: [u8; 32],
        hello_packet: [u8; 118],
        last_sent: Instant,
    },
    SentAuth {
        client_random: [u8; 8],
        eph_secret: [u8; 32],
        server_static_x25519: [u8; 32],
        server_ed_pub: [u8; 32],
        transcript_hash: [u8; 32],
        auth_packet: Vec<u8>,
        last_sent: Instant,
    },
    Established(Box<SessionCipher>),
}

enum ClientSocket {
    Raw(UdpSocket),
    Impaired(Box<ImpairedUdpSocket>),
}

impl ClientSocket {
    fn send_to(&mut self, buf: &[u8], addr: SocketAddr, now: Instant) -> io::Result<usize> {
        match self {
            Self::Raw(s) => s.send_to(buf, addr),
            Self::Impaired(s) => s.send_to(buf, addr, now),
        }
    }

    fn recv_from(&mut self, buf: &mut [u8], now: Instant) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Raw(s) => s.recv_from(buf),
            Self::Impaired(s) => s.recv_from(buf, now),
        }
    }

    fn pump(&mut self, now: Instant) {
        if let Self::Impaired(s) = self {
            s.pump(now);
        }
    }

    fn rebind(&mut self, fresh: UdpSocket) {
        match self {
            Self::Raw(s) => *s = fresh,
            Self::Impaired(s) => s.rebind_socket(fresh),
        }
    }

    fn impairment_stats(&self) -> Option<ImpairmentStats> {
        match self {
            Self::Raw(_) => None,
            Self::Impaired(s) => Some(s.stats()),
        }
    }
}

/// Non-blocking UDP client transport managing LMP2 handshake, AEAD encryption,
/// reliability, RTT, and N-player peers.
pub struct ClientTransport {
    socket: Option<ClientSocket>,
    impairment: Option<NetImpairmentConfig>,
    server_addr: Option<SocketAddr>,
    status: ConnectionStatus,
    local_player_id: Option<PlayerId>,
    nickname: String,
    ped_model: u64,
    server_info: ServerInfo,
    server_build_info: Option<BuildInfo>,
    skipped_unknown_packets: u64,
    last_error: Option<String>,

    identity: Option<PlayerIdentity>,
    pinned_server_ed_pub: Option<[u8; 32]>,
    known_servers_path: Option<PathBuf>,
    authenticated_server_ed_pub: Option<[u8; 32]>,
    server_endpoint_label: String,
    game_build_hash: [u8; 32],
    handshake: HandshakeState,
    reliable: ReliableChannel,
    remote_players: BTreeMap<PlayerId, RemotePlayer>,
    recently_left: BTreeMap<PlayerId, PeerDeparture>,
    /// Last publication actually seen for a previous visit. Only active
    /// and recently departed players can retain an entry in this session.
    retired_pose_ticks: BTreeMap<PlayerId, u32>,
    /// Per-peer visibility generation incremented on every `PlayerLeave` and `PlayerJoin`
    /// so pose, seat, emote, and voice state share one consistent lifecycle epoch.
    peer_visibility_gen: BTreeMap<PlayerId, u32>,
    /// Last reported local player position used for S08 vehicle-cap distance priority.
    last_local_pos: [f32; 3],
    state_bags: StateBagStore,
    bag_notifications: bool,
    pending_bag_deltas: Vec<StateBagDelta>,
    vehicles: BTreeMap<NetEntityId, VehicleState>,
    /// Last accepted broadcast tick and local receipt time for each car.
    /// Vehicles are spread over independent datagrams and update cadences.
    vehicle_last_seen: BTreeMap<NetEntityId, VehicleReceipt>,
    vehicle_motion_overflows: u64,
    /// Vehicles the server deleted: server tick of the deletion and when we heard. A reordered
    /// snapshot from before the deletion cannot bring them back while the entry lasts.
    removed_vehicles: BTreeMap<NetEntityId, (u32, Instant)>,
    /// Negotiated LMP3 capability bitmask observed from server `__americasm:lmp3:ack`.
    negotiated_lmp3_caps: crate::lmp3::Lmp3Capabilities,
    /// Monotonic `owner_epoch` tracked per entity for `V3_OWNERSHIP_EPOCH` peers.
    entity_owner_epochs: BTreeMap<NetEntityId, u32>,
    /// Change-only extended vehicle states tracked for `V3_VEHICLE_EXTENDED` peers.
    vehicle_extended: BTreeMap<NetEntityId, crate::vehicle_ext::VehicleExtendedState>,
    /// Synced facet values per target and facet (`V4_FACETS`).
    facets: BTreeMap<(crate::facet::FacetTarget, crate::facet::FacetId), FacetSlot>,
    /// Grows on every facet change, so a revision is never reused after a target goes away.
    facet_rev: u32,
    /// Sequence stamped on facet changes this game sends.
    facet_send_seq: u32,
    /// Replicated shared on-foot NPC states received via `CompactNpcSnapshot` (`V3_SHARED_NPCS`).
    shared_npcs: BTreeMap<NetEntityId, crate::shared_npc::SharedNpcState>,
    /// Last accepted server broadcast tick per shared NPC (ignores out-of-order older packets).
    shared_npc_last_tick: BTreeMap<NetEntityId, u32>,
    /// Server -> owner `(local_id -> net_id, owner_epoch)` confirmations.
    pending_npc_assignments: Vec<crate::shared_npc::NpcAssignment>,
    /// Server -> viewer shared NPC despawn / out-of-scope removals.
    pending_npc_despawns: Vec<NetEntityId>,
    /// Server -> owner authoritative incoming NPC damage forwards.
    pending_npc_damage: Vec<crate::shared_npc::NpcDamageWire>,
    pending_vehicle_shots: Vec<crate::vehicle_shot::VehicleShotWire>,
    /// Server -> this player's game: script audio commands (`EVENT_SCRIPT_AUDIO`), in order.
    pending_script_audio: Vec<crate::script_audio::ScriptAudioCmd>,
    /// Epoch-stamped ownership transfers relevant to shared NPCs (`EVENT_LMP3_OWNERSHIP_EPOCH`).
    pending_npc_ownership_transfers: Vec<crate::lmp3::OwnershipEpochWire>,
    /// Most recent graceful server-restart holding directive & signed reconnect priority token
    /// (retained across disconnect so the holding screen can present it on reconnect).
    last_server_restarting: Option<crate::lmp3::ServerRestarting>,
    /// Explicit reconnect priority token queued for the next pre-join `ClientAuth` handshake.
    pending_reconnect_token: Option<crate::lmp3::ReconnectPriorityToken>,
    doors: BTreeMap<u32, DoorState>,
    world_env: WorldEnvState,
    instance_env_fence: crate::instance_state::ClientInstanceEnvFence,
    instance_vars: crate::instance_state::ClientInstanceVarStore,
    pending_instance_var_changes: Vec<crate::instance_state::ClientInstanceVarChange>,
    presentation_player: crate::presentation::PresentationTimelinePlayer,
    character: Option<CharacterAppearance>,
    character_locked: bool,
    pending_world_events: Vec<WorldSyncEvent>,
    receive_voice: bool,
    pending_voice_frames: Vec<VoiceFrame>,
    authenticated_manifests: BTreeMap<String, BTreeMap<String, ([u8; 32], u64)>>,
    manifest_meta: BTreeMap<String, ManifestAssemblyMeta>,
    pending_force_teleports: Vec<ForceTeleport>,
    // Present only while polling the ordered API. The per-poll receive limit and
    // reorder window bound this batch. Never evict an earlier revive mid-batch.
    life_batch: Option<Vec<LifeEvent>>,

    started_at: Instant,
    connect_started: Instant,
    last_heard: Instant,
    last_ping_sent: Instant,
    next_ping_nonce: u32,
    local_state_seq: u32,
    last_rx_snapshot_tick: u32,
    /// Bit `n` set: snapshot tick `last_rx_snapshot_tick - n` was received.
    rx_tick_bits: u64,
    /// The first and the newest numbered unreliable packet the server sent us, and a 64-packet
    /// window (bit `n`: packet `seen_unreliable_seq - n` arrived) for
    /// [`packet_loss_pct`](Self::packet_loss_pct). The server numbers only packets it sends, so
    /// a gap is a lost packet: ticks it skips for an idle peer do not count, and a reordered
    /// packet still does.
    first_unreliable_seq: u32,
    seen_unreliable_seq: u32,
    seen_unreliable_bits: u64,
    /// A loss may have swallowed the start of the next sparse player batch,
    /// even if the first packet after the gap carries vehicle state.
    gap_before_snapshot: bool,
    pending_snapshot_tick: Option<u32>,
    pending_snapshot_seen: BTreeSet<PlayerId>,
    pending_snapshot_had_gap: bool,
    last_server_time_u32: Option<u32>,
    server_time_epoch_ms: u64,
    latest_server_time_ms: Option<u64>,
    server_time_offset_ms: Option<i64>,
    /// Smooth monotonic render clock on the server timeline (remote peds and vehicles).
    render_clock: RenderClock,
    /// Local time of the previous [`poll`](Self::poll), and the gap before the current one:
    /// packets are read only when the game polls, so each waited up to that long in the socket.
    last_poll_ms: Option<u64>,
    poll_gap_ms: u64,
    /// Recent `(server_tick, server_time_ms)` pairs from player snapshots, for stamping vehicles.
    tick_times: [Option<(u32, u64)>; TICK_TIME_RING],
    tick_times_head: usize,
    interp_stats: InterpStats,
    rtt_ms: u32,

    connect_timeout: Duration,
    idle_timeout: Duration,
    resend_interval: Duration,

    rx_window_start: Instant,
    rx_window_packets: u32,
    rx_packets_per_sec: u32,
    rx_wire_bytes: u64,
    /// Encrypted packets received, and wire bytes and packets sent, this session (F8 `netgraph`).
    rx_wire_packets: u64,
    tx_wire_bytes: u64,
    tx_wire_packets: u64,
    replay_window_drops: u64,

    /// Client script events to the server waiting for the pacing budget, oldest first.
    script_backlog: VecDeque<(String, Vec<u8>)>,
    script_backlog_bytes: usize,
    script_tokens: f64,
    script_tokens_at: Instant,
    script_backlog_warned: bool,
    script_events_dropped: u64,

    tx_buf: Vec<u8>,
    wire_tx_buf: Vec<u8>,
    plain_rx_buf: Vec<u8>,
    rx_buf: [u8; MAX_WIRE_PACKET_SIZE + 64],
    /// Local source IP for the UDP socket; `None` binds the wildcard address.
    local_bind_ip: Option<IpAddr>,
}

impl Default for ClientTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientTransport {
    /// Creates an idle, disconnected transport (zero sockets or allocations until `connect`).
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            socket: None,
            local_bind_ip: None,
            impairment: None,
            server_addr: None,
            status: ConnectionStatus::Disconnected,
            local_player_id: None,
            nickname: String::new(),
            ped_model: 0,
            server_info: ServerInfo::default(),
            server_build_info: None,
            skipped_unknown_packets: 0,
            last_error: None,
            identity: None,
            pinned_server_ed_pub: None,
            known_servers_path: None,
            authenticated_server_ed_pub: None,
            server_endpoint_label: String::new(),
            game_build_hash: DEFAULT_GAME_BUILD_HASH,
            handshake: HandshakeState::Idle,
            reliable: ReliableChannel::new(),
            remote_players: BTreeMap::new(),
            recently_left: BTreeMap::new(),
            retired_pose_ticks: BTreeMap::new(),
            peer_visibility_gen: BTreeMap::new(),
            last_local_pos: [0.0; 3],
            state_bags: StateBagStore::new(),
            bag_notifications: true,
            pending_bag_deltas: Vec::new(),
            vehicles: BTreeMap::new(),
            vehicle_last_seen: BTreeMap::new(),
            vehicle_motion_overflows: 0,
            removed_vehicles: BTreeMap::new(),
            negotiated_lmp3_caps: crate::lmp3::Lmp3Capabilities::NONE,
            entity_owner_epochs: BTreeMap::new(),
            vehicle_extended: BTreeMap::new(),
            facets: BTreeMap::new(),
            facet_rev: 0,
            facet_send_seq: 0,
            shared_npcs: BTreeMap::new(),
            shared_npc_last_tick: BTreeMap::new(),
            pending_npc_assignments: Vec::new(),
            pending_npc_despawns: Vec::new(),
            pending_npc_damage: Vec::new(),
            pending_vehicle_shots: Vec::new(),
            pending_script_audio: Vec::new(),
            pending_npc_ownership_transfers: Vec::new(),
            last_server_restarting: None,
            pending_reconnect_token: None,
            doors: BTreeMap::new(),
            world_env: WorldEnvState::default(),
            instance_env_fence: crate::instance_state::ClientInstanceEnvFence::new(),
            instance_vars: crate::instance_state::ClientInstanceVarStore::new(),
            pending_instance_var_changes: Vec::new(),
            presentation_player: crate::presentation::PresentationTimelinePlayer::new(
                crate::interp::DEFAULT_SNAPSHOT_INTERVAL_MS as f32,
            ),
            character: None,
            character_locked: false,
            pending_world_events: Vec::new(),
            receive_voice: true,
            pending_voice_frames: Vec::new(),
            authenticated_manifests: BTreeMap::new(),
            manifest_meta: BTreeMap::new(),
            pending_force_teleports: Vec::new(),
            life_batch: None,
            started_at: now,
            connect_started: now,
            last_heard: now,
            last_ping_sent: now,
            next_ping_nonce: 1,
            local_state_seq: 1,
            last_rx_snapshot_tick: 0,
            rx_tick_bits: 0,
            first_unreliable_seq: 0,
            seen_unreliable_seq: 0,
            seen_unreliable_bits: 0,
            gap_before_snapshot: false,
            pending_snapshot_tick: None,
            pending_snapshot_seen: BTreeSet::new(),
            pending_snapshot_had_gap: false,
            last_server_time_u32: None,
            server_time_epoch_ms: 0,
            latest_server_time_ms: None,
            server_time_offset_ms: None,
            render_clock: RenderClock::default(),
            last_poll_ms: None,
            poll_gap_ms: 0,
            tick_times: [None; TICK_TIME_RING],
            tick_times_head: 0,
            interp_stats: InterpStats::default(),
            rtt_ms: 0,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            resend_interval: DEFAULT_RESEND_INTERVAL,
            rx_window_start: now,
            rx_window_packets: 0,
            rx_packets_per_sec: 0,
            rx_wire_bytes: 0,
            rx_wire_packets: 0,
            tx_wire_bytes: 0,
            tx_wire_packets: 0,
            replay_window_drops: 0,
            script_backlog: VecDeque::new(),
            script_backlog_bytes: 0,
            script_tokens: SCRIPT_EVENT_BURST,
            script_tokens_at: now,
            script_backlog_warned: false,
            script_events_dropped: 0,
            tx_buf: Vec::with_capacity(MAX_PACKET_SIZE),
            wire_tx_buf: Vec::with_capacity(MAX_WIRE_PACKET_SIZE),
            plain_rx_buf: Vec::with_capacity(MAX_PACKET_SIZE),
            rx_buf: [0u8; MAX_WIRE_PACKET_SIZE + 64],
        }
    }

    /// Sets an explicit Ed25519 identity keypair for LMP2 authentication.
    pub fn set_identity(&mut self, identity: PlayerIdentity) {
        self.identity = Some(identity);
    }

    /// Loads or generates an Ed25519 identity keypair at `path` (e.g. `<data_dir>/identity.key`).
    pub fn load_or_create_identity(
        &mut self,
        path: &Path,
    ) -> Result<PlayerIdentityId, IdentityError> {
        let id = PlayerIdentity::load_or_generate(path)?;
        let cta_id = id.id().clone();
        self.identity = Some(id);
        Ok(cta_id)
    }

    /// Returns the active Ed25519 `cta:...` identity ID, if an identity has been loaded/generated.
    pub fn identity_id(&self) -> Option<&PlayerIdentityId> {
        self.identity.as_ref().map(PlayerIdentity::id)
    }

    /// The nickname this client connected with: the name the server and other players see.
    pub fn nickname(&self) -> &str {
        &self.nickname
    }

    /// Returns the total encrypted wire bytes received during this session.
    pub fn rx_wire_bytes(&self) -> u64 {
        self.rx_wire_bytes
    }

    /// Returns the number of encrypted packets received during this session.
    pub fn rx_wire_packets(&self) -> u64 {
        self.rx_wire_packets
    }

    /// Returns the wire bytes sent during this session.
    pub fn tx_wire_bytes(&self) -> u64 {
        self.tx_wire_bytes
    }

    /// Returns the packets sent during this session.
    pub fn tx_wire_packets(&self) -> u64 {
        self.tx_wire_packets
    }

    /// Returns the number of encrypted packets rejected by `ReplayWindow` during this session.
    pub fn replay_window_drops(&self) -> u64 {
        self.replay_window_drops
    }

    /// Returns true once the LMP2 ChaCha20-Poly1305 encrypted session is established.
    pub fn is_encrypted(&self) -> bool {
        matches!(self.handshake, HandshakeState::Established(_))
    }

    /// Overrides handshake and idle timeouts (useful for integration tests).
    /// Binds the next `connect` to this local source IP instead of the wildcard address.
    /// Load tests use distinct loopback IPs (`127.x.y.z`) so a crowd of simulated players on
    /// one host is not one IP to the server's per-IP rate limits.
    pub fn set_local_bind_ip(&mut self, ip: Option<IpAddr>) {
        self.local_bind_ip = ip;
    }

    pub fn set_timeouts(&mut self, connect_timeout: Duration, idle_timeout: Duration) {
        self.connect_timeout = connect_timeout;
        self.idle_timeout = idle_timeout;
    }

    /// Overrides the reliable packet retransmission interval.
    pub fn set_resend_interval(&mut self, interval: Duration) {
        self.resend_interval = interval;
    }

    /// Configures a persistent Trust-On-First-Use (TOFU) `known_servers.json` file path.
    ///
    /// On first connect to a server endpoint, its Ed25519 public key is recorded; on any
    /// subsequent connect, a changed server key is rejected immediately with a MITM error.
    pub fn set_known_servers_path(&mut self, path: impl Into<PathBuf>) {
        self.known_servers_path = Some(path.into());
    }

    /// Overrides the 32-byte game-executable build hash bound into the LMP2 handshake/AEAD transcript.
    pub fn set_game_build_hash(&mut self, hash: [u8; 32]) {
        self.game_build_hash = hash;
    }

    /// Configures programmatic WAN impairment (loss, RTT/jitter, reordering, dup, MTU cap)
    /// for subsequent connections (also auto-detected from `CTA_NET_IMPAIR` when unset).
    pub fn set_impairment(&mut self, config: Option<NetImpairmentConfig>) {
        self.impairment = config;
    }

    /// Returns WAN impairment counters when the client socket is running under impairment.
    pub fn impairment_stats(&self) -> Option<ImpairmentStats> {
        self.socket
            .as_ref()
            .and_then(ClientSocket::impairment_stats)
    }

    /// Returns the last `StateSnapshot` server tick received and acknowledged by this client.
    pub fn last_rx_snapshot_tick(&self) -> u32 {
        self.last_rx_snapshot_tick
    }

    /// Returns the latest monotonic unwrapped wire `server_time_ms` observed from the server.
    pub fn latest_server_time_ms(&self) -> Option<u64> {
        self.latest_server_time_ms
    }

    /// Estimates the current server timeline in milliseconds using the tracked clock offset.
    pub fn estimated_server_time_ms(&self) -> Option<u64> {
        let offset = self.server_time_offset_ms?;
        let local_now_ms = self.elapsed_ms_u64(Instant::now()) as i64;
        Some(local_now_ms.saturating_sub(offset).max(0) as u64)
    }

    /// Rebinds the active local UDP socket to a fresh ephemeral port (simulating a live NAT
    /// address/port rebinding mid-session while keeping the established LMP2 AEAD session!).
    pub fn simulate_nat_rebind(&mut self) -> Result<SocketAddr, TransportError> {
        let Some(addr) = self.server_addr else {
            return Err(TransportError::NotConnected);
        };
        let bind_addr = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let fresh = UdpSocket::bind(bind_addr)?;
        fresh.set_nonblocking(true)?;
        let new_local = fresh.local_addr()?;
        let Some(sock) = &mut self.socket else {
            return Err(TransportError::NotConnected);
        };
        sock.rebind(fresh);
        Ok(new_local)
    }

    /// Returns the authenticated server Ed25519 public key from the active/last LMP2 handshake.
    pub fn server_ed_pub(&self) -> Option<[u8; 32]> {
        self.authenticated_server_ed_pub
    }

    /// Returns the LMP2-authenticated resource file manifest map (`resource -> path -> (blake3, size)`).
    pub fn authenticated_manifests(&self) -> &BTreeMap<String, BTreeMap<String, ([u8; 32], u64)>> {
        &self.authenticated_manifests
    }

    /// Removes a stopped resource's manifest entry from the authenticated manifest table so
    /// subsequent client resource sync ticks do not resurrect unloaded resources.
    pub fn remove_authenticated_manifest(&mut self, resource: &str) -> bool {
        self.manifest_meta.remove(resource);
        self.authenticated_manifests.remove(resource).is_some()
    }

    /// Verifies raw bytes downloaded over HTTP against the BLAKE3 hash & size already
    /// authenticated inside the encrypted `LMP2` `ResourceManifest` control channel.
    pub fn verify_http_asset_bytes(&self, resource: &str, path: &str, bytes: &[u8]) -> bool {
        let Some((expected_hash, expected_size)) = self
            .authenticated_manifests
            .get(resource)
            .and_then(|files| files.get(path))
        else {
            return false;
        };
        if bytes.len() as u64 != *expected_size {
            return false;
        }
        blake3::hash(bytes) == blake3::Hash::from_bytes(*expected_hash)
    }

    /// Drains any authoritative server `ForceTeleport` snap-back directives received since last call.
    pub fn drain_force_teleports(&mut self) -> Vec<ForceTeleport> {
        std::mem::take(&mut self.pending_force_teleports)
    }

    /// Resolves `server_addr`, opens a non-blocking UDP socket, and initiates the LMP2
    /// authenticated X25519/Ed25519 handshake requiring an exact pinned `expected_server_ed_pub`.
    pub fn connect_pinned(
        &mut self,
        server_addr: &str,
        nickname: impl Into<String>,
        ped_model: u64,
        expected_server_ed_pub: [u8; 32],
    ) -> Result<(), TransportError> {
        self.pinned_server_ed_pub = Some(expected_server_ed_pub);
        self.connect_internal(server_addr, nickname, ped_model)
    }

    /// Resolves `server_addr`, opens a non-blocking UDP socket, and initiates the LMP2
    /// authenticated X25519/Ed25519 handshake followed by encrypted `Hello`.
    pub fn connect(
        &mut self,
        server_addr: &str,
        nickname: impl Into<String>,
        ped_model: u64,
    ) -> Result<(), TransportError> {
        self.pinned_server_ed_pub = None;
        self.connect_internal(server_addr, nickname, ped_model)
    }

    fn connect_internal(
        &mut self,
        server_addr: &str,
        nickname: impl Into<String>,
        ped_model: u64,
    ) -> Result<(), TransportError> {
        let normalized = normalize_server_endpoint(server_addr);
        let addr = match normalized.to_socket_addrs() {
            Ok(mut iter) => match iter.next() {
                Some(a) => a,
                None => {
                    let err = TransportError::NoAddresses(normalized.clone());
                    self.last_error =
                        Some(format!("Could not resolve server address '{normalized}'."));
                    return Err(err);
                }
            },
            Err(source) => {
                self.last_error = Some(format!(
                    "Invalid or unreachable server address '{normalized}': {source}"
                ));
                return Err(TransportError::Resolve {
                    addr: normalized,
                    source,
                });
            }
        };

        let bind_addr = match self.local_bind_ip {
            Some(ip) => SocketAddr::new(ip, 0),
            None if addr.is_ipv6() => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            None => SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;

        // Ensure an Ed25519 identity exists (ephemeral in-memory fallback when no file was loaded).
        let client_ed_pub = match &self.identity {
            Some(id) => id.verifying_key_bytes(),
            None => self
                .identity
                .insert(PlayerIdentity::generate()?)
                .verifying_key_bytes(),
        };

        let (eph_secret, eph_pub) = generate_x25519_keypair()?;
        let client_random = generate_random_8()?;
        let hello_packet = encode_client_hello(client_random, eph_pub, client_ed_pub);

        let now = Instant::now();
        let active_impairment = self.impairment.or_else(NetImpairmentConfig::from_env);
        let client_sock = match active_impairment {
            Some(cfg) if cfg.is_active() => {
                ClientSocket::Impaired(Box::new(ImpairedUdpSocket::new(socket, cfg)))
            }
            _ => ClientSocket::Raw(socket),
        };
        self.socket = Some(client_sock);
        self.server_addr = Some(addr);
        self.server_endpoint_label = normalized;
        self.authenticated_server_ed_pub = None;
        self.status = ConnectionStatus::Connecting;
        self.local_player_id = None;
        self.nickname = nickname.into();
        self.ped_model = ped_model;
        self.server_info = ServerInfo::default();
        self.last_error = None;
        self.reliable.reset();
        self.script_backlog.clear();
        self.script_backlog_bytes = 0;
        self.script_backlog_warned = false;
        self.remote_players.clear();
        self.recently_left.clear();
        self.retired_pose_ticks.clear();
        self.peer_visibility_gen.clear();
        self.last_local_pos = [0.0; 3];
        self.state_bags.clear();
        self.pending_bag_deltas.clear();
        self.vehicles.clear();
        self.vehicle_last_seen.clear();
        self.removed_vehicles.clear();
        self.negotiated_lmp3_caps = crate::lmp3::Lmp3Capabilities::NONE;
        self.entity_owner_epochs.clear();
        self.vehicle_extended.clear();
        self.facets.clear();
        self.facet_rev = self.facet_rev.wrapping_add(1);
        self.shared_npcs.clear();
        self.shared_npc_last_tick.clear();
        self.pending_npc_assignments.clear();
        self.pending_npc_despawns.clear();
        self.pending_npc_damage.clear();
        self.pending_vehicle_shots.clear();
        self.pending_script_audio.clear();
        self.pending_npc_ownership_transfers.clear();
        self.rx_wire_bytes = 0;
        self.rx_wire_packets = 0;
        self.tx_wire_bytes = 0;
        self.tx_wire_packets = 0;
        self.replay_window_drops = 0;
        self.doors.clear();
        self.world_env = WorldEnvState::default();
        self.instance_env_fence.reset();
        self.instance_vars.reset();
        self.pending_instance_var_changes.clear();
        self.presentation_player.reset();
        self.character = None;
        self.character_locked = false;
        self.pending_world_events.clear();
        self.pending_voice_frames.clear();
        self.authenticated_manifests.clear();
        self.manifest_meta.clear();
        self.pending_force_teleports.clear();
        self.life_batch = None;
        self.started_at = now;
        self.connect_started = now;
        self.last_heard = now;
        self.last_ping_sent = now;
        self.local_state_seq = 1;
        self.last_rx_snapshot_tick = 0;
        self.rx_tick_bits = 0;
        self.first_unreliable_seq = 0;
        self.seen_unreliable_seq = 0;
        self.seen_unreliable_bits = 0;
        self.gap_before_snapshot = false;
        self.pending_snapshot_tick = None;
        self.pending_snapshot_seen.clear();
        self.pending_snapshot_had_gap = false;
        self.last_server_time_u32 = None;
        self.server_time_epoch_ms = 0;
        self.latest_server_time_ms = None;
        self.server_time_offset_ms = None;
        self.reset_net_timelines();
        self.rtt_ms = 0;
        self.rx_window_start = now;
        self.rx_window_packets = 0;
        self.rx_packets_per_sec = 0;
        self.handshake = HandshakeState::SentHello {
            client_random,
            eph_secret,
            eph_pub,
            hello_packet,
            last_sent: now,
        };

        self.send_wire_bytes(&hello_packet)?;
        Ok(())
    }

    /// Sends a best-effort encrypted `Disconnect` notice and resets the session to `Disconnected`.
    pub fn disconnect(&mut self, reason: impl Into<String>) {
        if self.status != ConnectionStatus::Disconnected && self.is_encrypted() {
            let mut reason = reason.into();
            let mut end = reason.len().min(crate::MAX_STRING_LEN);
            while !reason.is_char_boundary(end) {
                end -= 1;
            }
            reason.truncate(end);
            let now = Instant::now();
            let pkt = self
                .reliable
                .queue_reliable(ReliableMsg::Disconnect { reason }, now);
            if let Some(ClientSocket::Impaired(socket)) = &mut self.socket {
                socket.begin_close(now);
            }
            // No later poll can retransmit a dropped final notice. As on
            // server close, repeat one event sequence with fresh encryption.
            for _ in 0..3 {
                if let Err(error) = self.send_packet(&pkt) {
                    tracing::debug!(%error, "could not send disconnect notice");
                }
            }
        }
        self.reset_disconnected(None);
    }

    pub fn status(&self) -> ConnectionStatus {
        self.status
    }

    /// Returns the most recent human-readable disconnect or rejection reason, if any.
    pub fn last_disconnect_reason(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Returns `true` if the most recent disconnect was caused by a TOFU server-key mismatch.
    pub fn last_disconnect_is_tofu_mismatch(&self) -> bool {
        self.last_error.as_deref().is_some_and(|msg| {
            let lc = msg.to_ascii_lowercase();
            lc.contains("tofu")
                || lc.contains("known_servers")
                || lc.contains("public key mismatch")
        })
    }

    pub fn local_player_id(&self) -> Option<PlayerId> {
        self.local_player_id
    }

    pub fn server_addr(&self) -> Option<SocketAddr> {
        self.server_addr
    }

    pub fn server_info(&self) -> &ServerInfo {
        &self.server_info
    }

    pub fn rtt_ms(&self) -> u32 {
        self.rtt_ms
    }

    pub fn max_players(&self) -> u16 {
        if self.status == ConnectionStatus::Connected {
            self.server_info.max_players
        } else {
            0
        }
    }

    /// Build descriptor the server sent after `Welcome`, or `None` for a server that predates
    /// the exchange (treat it as [`BuildInfo::legacy`]).
    pub fn server_build_info(&self) -> Option<&BuildInfo> {
        self.server_build_info.as_ref()
    }

    /// What this build and the connected server can do together.
    pub fn server_compat(&self) -> CompatReport {
        let local = BuildInfo::local();
        match &self.server_build_info {
            Some(server) => local.negotiate(server),
            None => local.negotiate(&BuildInfo::legacy()),
        }
    }

    /// Packets skipped this process lifetime because a newer server sent a message tag this
    /// build does not know.
    pub fn skipped_unknown_packets(&self) -> u64 {
        self.skipped_unknown_packets
    }

    pub fn server_profile(&self) -> ServerProfile {
        self.server_info.server_profile
    }

    /// Periodic unblocked keepalive & RTT probe interval.
    pub fn send_keepalive_heartbeat(&mut self, now: Instant) -> bool {
        if self.status != ConnectionStatus::Connected || !self.is_encrypted() {
            return false;
        }
        if now.saturating_duration_since(self.last_ping_sent) < KEEPALIVE_INTERVAL {
            return false;
        }
        self.last_ping_sent = now;
        let nonce = self.next_ping_nonce;
        self.next_ping_nonce = self.next_ping_nonce.wrapping_add(1).max(1);
        let pkt = self.reliable.build_unreliable(UnreliableMsg::Keepalive {
            nonce,
            client_time_ms: self.elapsed_ms_u32(now),
        });
        let sent = self.send_packet(&pkt).is_ok();
        self.flush_pending_acks();
        sent
    }

    /// Returns `true` when the LMP2 handshake has verified `ServerChallenge` and sent `ClientAuth`.
    pub fn is_authenticating(&self) -> bool {
        matches!(self.handshake, HandshakeState::SentAuth { .. })
    }

    /// Returns the server's advertised tick rate in Hz (e.g. `25`).
    pub fn server_tick_hz(&self) -> u16 {
        self.server_info.tick_rate_hz
    }

    /// Recent downlink packet loss (`0.0..=100.0`): the share of the last 64 numbered
    /// unreliable packets the server sent that never arrived. `0.0` when disconnected or before
    /// 4 packets.
    pub fn packet_loss_pct(&self) -> f32 {
        if self.status != ConnectionStatus::Connected {
            return 0.0;
        }
        unreliable_loss_pct(
            self.first_unreliable_seq,
            self.seen_unreliable_seq,
            self.seen_unreliable_bits,
        )
    }

    /// Records a numbered unreliable packet in the [`packet_loss_pct`](Self::packet_loss_pct)
    /// window.
    fn note_unreliable_rx(&mut self, seq: u32) {
        if seq == 0 {
            return;
        }
        if self.first_unreliable_seq == 0 {
            self.first_unreliable_seq = seq;
        }
        note_tick_in_window(
            &mut self.seen_unreliable_seq,
            &mut self.seen_unreliable_bits,
            seq,
        );
    }

    pub fn rx_packets_per_sec(&self) -> u32 {
        self.rx_packets_per_sec
    }

    pub fn remote_players(&self) -> &BTreeMap<PlayerId, RemotePlayer> {
        &self.remote_players
    }

    pub fn remote_player(&self, id: PlayerId) -> Option<&RemotePlayer> {
        self.remote_players.get(&id)
    }

    /// Returns the replicated State Bag store synced from the server.
    pub fn state_bags(&self) -> &StateBagStore {
        &self.state_bags
    }

    /// Reads a replicated State Bag value locally.
    pub fn get_state_bag(&self, target: BagTarget, key: &str) -> Option<&BagValue> {
        self.state_bags.get(target, key)
    }

    /// Snapshot readers can opt out of the incremental notification queue.
    pub fn set_bag_notifications(&mut self, enabled: bool) {
        self.bag_notifications = enabled;
        if !enabled {
            self.pending_bag_deltas.clear();
        }
    }

    fn receive_bag_delta(&mut self, delta: StateBagDelta) {
        if self.state_bags.apply_remote(&delta) && self.bag_notifications {
            push_bounded_vec(&mut self.pending_bag_deltas, delta, MAX_PENDING_BAG_DELTAS);
        }
    }

    /// Drains applied state bag deltas. Notifications default to enabled.
    pub fn drain_state_bag_deltas(&mut self) -> Vec<StateBagDelta> {
        std::mem::take(&mut self.pending_bag_deltas)
    }

    /// Drains all world-sync, combat, environment, and RP character events received since last call.
    pub fn drain_world_events(&mut self) -> Vec<WorldSyncEvent> {
        std::mem::take(&mut self.pending_world_events)
    }

    /// Stop retaining speech while this listener has voice disabled. Network
    /// polling continues during silence, including on the background thread.
    pub fn set_voice_reception(&mut self, enabled: bool) {
        self.receive_voice = enabled;
        if !enabled {
            self.pending_voice_frames.clear();
        }
    }

    /// Whether the server put the local player in a phone call with `speaker` (the local
    /// player's `voice:call` State Bag names them). Call audio crosses routing buckets.
    fn is_call_partner(&self, speaker: PlayerId) -> bool {
        let Some(me) = self.local_player_id else {
            return false;
        };
        match self.state_bags.get(BagTarget::Player(me), VOICE_CALL_BAG_KEY) {
            Some(BagValue::Int(id)) => *id == i64::from(speaker.0),
            Some(BagValue::Float(f)) => *f == f64::from(speaker.0),
            _ => false,
        }
    }

    /// Drains all encrypted LMP2 positional/radio voice frames received since last call.
    pub fn drain_voice_frames(&mut self) -> Vec<VoiceFrame> {
        std::mem::take(&mut self.pending_voice_frames)
    }

    /// Returns the latest replicated 6-DOF vehicle states keyed by [`NetEntityId`].
    pub fn vehicles(&self) -> &BTreeMap<NetEntityId, VehicleState> {
        &self.vehicles
    }

    /// A newer snapshot can restore an ID before its removal record expires.
    pub fn vehicle_removed(&self, id: NetEntityId) -> bool {
        self.removed_vehicles.contains_key(&id) && !self.vehicles.contains_key(&id)
    }

    /// Copy the current car poses for the world step. The transport keeps the
    /// original snapshots for motion history and future packet comparisons.
    pub fn copy_world_vehicles(&self, out: &mut Vec<(NetEntityId, VehicleState)>) {
        out.resize_with(self.vehicles.len(), Default::default);
        for (slot, (&id, car)) in out.iter_mut().zip(&self.vehicles) {
            // Reuse seat storage across frames, even if a different car now
            // occupies this position in the sorted list. Replace every field.
            let (key, view) = slot;
            *key = id;
            let mut seats = std::mem::take(&mut view.seat_occupants);
            seats.clone_from(&car.seat_occupants);
            *view = VehicleState {
                seat_occupants: seats,
                ..*car
            };
            if !view.seat_occupants.is_empty() {
                let car_tick = self.vehicle_last_seen.get(&id).map(|p| p.stamp.tick);
                // A stale driver would cancel the exit grace and move a parked car
                // back to an old echo. A new driver cannot make that old pose fresh.
                view.seat_occupants.retain(|&(seat, pid)| {
                    self.remote_players.get(&pid).is_none_or(|peer| {
                        !self.awaiting_returning_pose(pid, peer)
                            && (!Self::pose_newer_than_car(peer, car_tick)
                                || peer
                                    .latest_state()
                                    .is_none_or(|s| Self::pose_seat(s, id) == Some(seat)))
                    })
                });
            }
        }
    }

    fn awaiting_returning_pose(&self, pid: PlayerId, peer: &RemotePlayer) -> bool {
        peer.last_snapshot_tick.is_none() && self.retired_pose_ticks.contains_key(&pid)
    }

    fn pose_newer_than_car(peer: &RemotePlayer, car_tick: Option<u32>) -> bool {
        car_tick.is_none_or(|tick| {
            peer.last_snapshot_tick
                .is_some_and(|t| (t.wrapping_sub(tick) as i32) > 0)
        })
    }

    fn pose_seat(s: &PlayerState, id: NetEntityId) -> Option<i8> {
        (s.veh_net_id == id && s.flags & crate::types::player_flags::IN_VEHICLE != 0)
            .then_some(s.seat_idx)
    }

    /// Drain the earlier, unseen poses in tick order, alongside the stamp for
    /// the current state in vehicles(). Consume once per script frame even if
    /// the model is still loading or the local driver controls the car.
    pub fn drain_vehicle_motion(
        &mut self,
    ) -> impl Iterator<
        Item = (
            NetEntityId,
            VehicleStamp,
            std::vec::Drain<'_, VehicleMotion>,
        ),
    > {
        self.vehicle_last_seen.iter_mut().map(|(id, receipt)| {
            receipt.consumed = true;
            (*id, receipt.stamp, receipt.earlier.drain(..))
        })
    }

    /// Earlier poses displaced by the interpolation ring limit this session.
    pub fn vehicle_motion_overflows(&self) -> u64 {
        self.vehicle_motion_overflows
    }

    /// Seats currently held by players other than this client in the given car.
    pub fn remote_vehicle_seats(&self, id: NetEntityId) -> impl Iterator<Item = i8> + '_ {
        // The two unreliable streams can arrive in either order. The server's
        // seat table wins ties. Only a newer pose may replace a rider or show
        // that they got out. Compare ticks, not the projected render clock.
        let car_tick = self.vehicle_last_seen.get(&id).map(|p| p.stamp.tick);
        let newer_pose = move |peer: &RemotePlayer| Self::pose_newer_than_car(peer, car_tick);
        let seats = self
            .vehicles
            .get(&id)
            .into_iter()
            .flat_map(|car| &car.seat_occupants)
            .filter_map(move |&(seat, pid)| {
                (pid.is_valid()
                    && Some(pid) != self.local_player_id
                    && !self
                        .remote_players
                        .get(&pid)
                        .is_some_and(|peer| {
                            self.awaiting_returning_pose(pid, peer) || newer_pose(peer)
                        }))
                .then_some(seat)
            });
        let arrivals = self
            .remote_players
            .values()
            .filter(move |peer| Some(peer.player_id) != self.local_player_id && newer_pose(peer))
            .filter_map(RemotePlayer::latest_state)
            .filter_map(move |s| Self::pose_seat(s, id));
        seats
            .chain(arrivals)
            .filter(|&seat| (0..crate::sync::MAX_VEHICLE_SEATS as i8).contains(&seat))
    }

    /// Returns the latest replicated world door states keyed by door hash.
    pub fn doors(&self) -> &BTreeMap<u32, DoorState> {
        &self.doors
    }

    /// Returns the latest synchronized world environment state (clock, weather, population flag).
    pub fn world_env(&self) -> &WorldEnvState {
        &self.world_env
    }

    /// Returns the local player's server-confirmed RP character appearance, if created/loaded.
    pub fn character(&self) -> Option<&CharacterAppearance> {
        self.character.as_ref()
    }

    /// Returns true once the local player's RP character is permanently locked on the server.
    pub fn character_locked(&self) -> bool {
        self.character_locked
    }

    /// Requests a State Bag write (validated & stamped with canonical revision by the server).
    pub fn set_state_bag(
        &mut self,
        target: BagTarget,
        key: impl Into<String>,
        value: BagValue,
        replicated: bool,
    ) -> Result<(), TransportError> {
        if self.local_player_id.is_none() {
            return Err(TransportError::NotConnected);
        }
        let delta = StateBagDelta {
            target,
            key: key.into(),
            value,
            revision: 0,
            replicated,
        };
        let pkt = self.queue_reliable_checked(ReliableMsg::StateBagDelta(delta))?;
        self.send_packet(&pkt)
    }

    /// Samples all buffered players at the same instant as the vehicles in this frame.
    /// Before the first server timestamp, use the local arrival timeline.
    pub fn sample_remote_players_at(
        &mut self,
        render_ms: Option<u64>,
        mut visit: impl FnMut(PlayerId, InterpolatedState, &RemotePlayer),
    ) {
        if let Some(render_ms) = render_ms {
            for (&id, rp) in &self.remote_players {
                let Some(st) = rp.sample_rendered(render_ms) else {
                    continue;
                };
                let stats = &mut self.interp_stats;
                stats.samples = stats.samples.saturating_add(1);
                stats.depth_sum = stats.depth_sum.saturating_add(rp.snapshot_count() as u64);
                if let (Some(newest), Some(latest)) =
                    (rp.newest_server_time_ms(), rp.latest_state())
                    && let Some(ahead) = dead_reckoned_ms(render_ms, newest, latest.vel)
                {
                    stats.extrapolated = stats.extrapolated.saturating_add(1);
                    stats.max_extrapolation_ms = stats.max_extrapolation_ms.max(ahead);
                }
                visit(id, st, rp);
            }
        } else {
            let now_ms = self.elapsed_ms_u64(Instant::now());
            for (&id, rp) in &self.remote_players {
                if let Some(st) = rp.sample(now_ms) {
                    visit(id, st, rp);
                }
            }
        }
    }

    /// Samples smoothly interpolated transforms for all remote players at the current instant,
    /// on the smooth render clock (jitter-sized buffer, never steps backward).
    pub fn sample_remote_players(&mut self) -> Vec<(PlayerId, InterpolatedState)> {
        let render_ms = self.render_server_time_ms();
        let mut out = Vec::with_capacity(self.remote_players.len());
        self.sample_remote_players_at(render_ms, |id, st, _| out.push((id, st)));
        out
    }

    /// Builds a compact UI/HUD status snapshot.
    pub fn summary(&self) -> ClientSummary {
        let remote_player_count = self.remote_players.len();
        let player_count = if self.status == ConnectionStatus::Connected {
            remote_player_count + 1
        } else {
            0
        };
        ClientSummary {
            status: self.status,
            local_player_id: self.local_player_id,
            player_count,
            remote_player_count,
            max_players: self.max_players(),
            server_profile: self.server_info.server_profile,
            rtt_ms: self.rtt_ms,
            rx_packets_per_sec: self.rx_packets_per_sec,
            server_name: self.server_info.name.clone(),
            last_error: self.last_error.clone(),
        }
    }

    /// Current visibility generation for `id` (incremented on every `PlayerJoin` / `PlayerLeave`).
    pub fn peer_visibility_gen(&self, id: PlayerId) -> u32 {
        self.peer_visibility_gen.get(&id).copied().unwrap_or(0)
    }

    fn bump_peer_visibility_gen(&mut self, id: PlayerId) {
        if self.peer_visibility_gen.len() >= MAX_RECENTLY_LEFT * 2
            && !self.peer_visibility_gen.contains_key(&id)
            && let Some(&evicted) = self
                .peer_visibility_gen
                .keys()
                .find(|pid| !self.remote_players.contains_key(pid))
        {
            self.peer_visibility_gen.remove(&evicted);
        }
        let epoch = self.peer_visibility_gen.entry(id).or_insert(0);
        *epoch = epoch.wrapping_add(1).max(1);
    }

    fn highest_observed_server_tick(&self) -> Option<u32> {
        let mut best: Option<u32> = (self.rx_tick_bits != 0).then_some(self.last_rx_snapshot_tick);
        let mut consider = |tick: u32| {
            best = Some(match best {
                Some(cur) if (tick.wrapping_sub(cur) as i32) <= 0 => cur,
                _ => tick,
            });
        };
        for &(t, _) in self.tick_times.iter().flatten() {
            consider(t);
        }
        for receipt in self.vehicle_last_seen.values() {
            consider(receipt.stamp.tick);
        }
        best
    }

    fn select_vehicle_eviction_victim(&self, incoming: &VehicleState) -> Option<NetEntityId> {
        let local_id = self.local_player_id;
        let incoming_occupied = !incoming.seat_occupants.is_empty()
            || (incoming.owner.is_valid() && Some(incoming.owner) == local_id);
        let dist_sq = |p: [f32; 3]| {
            let dx = p[0] - self.last_local_pos[0];
            let dy = p[1] - self.last_local_pos[1];
            let dz = p[2] - self.last_local_pos[2];
            let sq = dx * dx + dy * dy + dz * dz;
            if sq.is_finite() { sq } else { f32::MAX }
        };
        let incoming_dist = dist_sq(incoming.pos).sqrt();
        let mut victim: Option<(NetEntityId, f32, Instant)> = None;
        for (&vid, v) in &self.vehicles {
            if !v.seat_occupants.is_empty() || (v.owner.is_valid() && Some(v.owner) == local_id) {
                continue;
            }
            let d = dist_sq(v.pos).sqrt();
            let rx = self
                .vehicle_last_seen
                .get(&vid)
                .map_or(self.started_at, |r| r.received);
            let better = match victim {
                None => true,
                Some((_, best_d, best_rx)) => {
                    d > best_d + 1.0 || ((d - best_d).abs() <= 1.0 && rx < best_rx)
                }
            };
            if better {
                victim = Some((vid, d, rx));
            }
        }
        let (vid, victim_dist, _) = victim?;
        if incoming_occupied || incoming_dist + 25.0 < victim_dist {
            Some(vid)
        } else {
            None
        }
    }

    /// Returns the transport's local monotonic clock in milliseconds (always non-zero, wrapping
    /// at 2^32) for stamping [`PlayerState::tick_ms`] at engine capture time before
    /// [`Self::send_local_state`].
    pub fn local_tick_ms(&self) -> u32 {
        self.local_tick_ms_at(Instant::now())
    }

    /// Returns the transport's local monotonic clock at an explicit `Instant` (always non-zero).
    pub fn local_tick_ms_at(&self, now: Instant) -> u32 {
        self.elapsed_ms_u32(now).max(1)
    }

    /// Sends the local player's latest transform/vehicle state over the encrypted unreliable channel.
    ///
    /// Preserves a caller-supplied non-zero `state.tick_ms` capture timestamp; only falls back to
    /// send time when `state.tick_ms == 0`.
    pub fn send_local_state(&mut self, state: &PlayerState) -> Result<(), TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        if state.pos.iter().all(|v| v.is_finite()) {
            self.last_local_pos = state.pos;
        }
        let mut stamped = state.clone();
        stamped.player_id = local_id;
        if stamped.seq == 0 {
            stamped.seq = self.local_state_seq;
            self.local_state_seq = self.local_state_seq.wrapping_add(1).max(1);
        }
        if stamped.tick_ms == 0 {
            stamped.tick_ms = self.local_tick_ms();
        }
        let pkt = self
            .reliable
            .build_unreliable(UnreliableMsg::LocalStateAcked {
                state: stamped,
                acked_snapshot_tick: self.last_rx_snapshot_tick,
                ack_bits: self.rx_tick_bits,
            });
        self.send_packet(&pkt)
    }

    /// Announces a local NPC ped model change over the encrypted reliable channel.
    pub fn send_set_model(&mut self, ped_model: u64) -> Result<(), TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        self.ped_model = ped_model;
        let pkt = self.reliable.queue_reliable(
            ReliableMsg::SetModel {
                player_id: local_id,
                ped_model,
            },
            Instant::now(),
        );
        self.send_packet(&pkt)
    }

    /// Sends a chat message over the encrypted reliable channel.
    pub fn send_chat(&mut self, message: &str) -> Result<(), TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        let pkt = self.queue_reliable_checked(ReliableMsg::Chat {
            sender_id: local_id,
            sender_name: self.nickname.clone(),
            message: message.to_owned(),
        })?;
        self.send_packet(&pkt)
    }

    /// Sends a resource-based reliable `NetEvent` targeting the server (`EventTarget::Server`).
    pub fn send_net_event(&mut self, name: &str, payload: &[u8]) -> Result<(), TransportError> {
        self.send_net_event_to(EventTarget::Server, name, payload)
    }

    /// Returns the negotiated LMP3 capability bitmask observed from the server.
    pub fn negotiated_lmp3_caps(&self) -> crate::lmp3::Lmp3Capabilities {
        self.negotiated_lmp3_caps
    }

    /// Returns the latest monotonic `owner_epoch` observed for `net_id` (`V3_OWNERSHIP_EPOCH`).
    pub fn entity_owner_epoch(&self, net_id: NetEntityId) -> Option<u32> {
        self.entity_owner_epochs.get(&net_id).copied()
    }

    /// Returns the latest extended vehicle state tracked for `net_id` (`V3_VEHICLE_EXTENDED`).
    pub fn vehicle_extended(
        &self,
        net_id: NetEntityId,
    ) -> Option<&crate::vehicle_ext::VehicleExtendedState> {
        self.vehicle_extended.get(&net_id)
    }

    /// Sends reliable [`crate::lmp3::EVENT_LMP3_ENTITY_SPAWN_ACK`] acknowledging local entity spawns.
    pub fn send_entity_spawn_ack(&mut self, net_ids: &[NetEntityId]) -> Result<(), TransportError> {
        for payload in crate::lmp3::encode_entity_spawn_ack_payloads(net_ids) {
            self.send_net_event(crate::lmp3::EVENT_LMP3_ENTITY_SPAWN_ACK, &payload)?;
        }
        Ok(())
    }

    /// Sends a change-only [`crate::vehicle_ext::VehicleExtendedDelta`] to the server (`V3_VEHICLE_EXTENDED`).
    pub fn send_vehicle_extended_delta(
        &mut self,
        delta: &crate::vehicle_ext::VehicleExtendedDelta,
    ) -> Result<(), TransportError> {
        if delta.is_empty() {
            return Ok(());
        }
        let payload = delta.encode();
        self.send_net_event(crate::vehicle_ext::EVENT_LMP3_VEHICLE_EXT, &payload)
    }

    /// The revision of one facet of `target`; it changes whenever any part of it changes
    /// (`V4_FACETS`).
    pub fn facet_rev(
        &self,
        target: crate::facet::FacetTarget,
        facet: crate::facet::FacetId,
    ) -> Option<u32> {
        self.facets.get(&(target, facet)).map(|slot| slot.rev)
    }

    /// The non-empty parts of one facet of `target`, as `(sub, payload)` (`V4_FACETS`).
    pub fn facet_subs(
        &self,
        target: crate::facet::FacetTarget,
        facet: crate::facet::FacetId,
    ) -> Vec<(u16, &[u8])> {
        self.facets
            .get(&(target, facet))
            .map(|slot| {
                slot.subs
                    .iter()
                    .filter(|(_, (_, bytes))| !bytes.is_empty())
                    .map(|(sub, (_, bytes))| (*sub, bytes.as_slice()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Grows on every facet change here, including resets (`V4_FACETS`).
    pub fn facets_rev(&self) -> u32 {
        self.facet_rev
    }

    /// Every `World` value of `facet` as `(key, payload)` (`V4_FACETS`).
    pub fn world_facets(&self, facet: crate::facet::FacetId) -> Vec<(u64, &[u8])> {
        self.facets
            .iter()
            .filter_map(|((target, f), slot)| match target {
                crate::facet::FacetTarget::World(key) if *f == facet => {
                    slot.subs.get(&0).map(|(_, bytes)| (*key, bytes.as_slice()))
                }
                _ => None,
            })
            .filter(|(_, bytes)| !bytes.is_empty())
            .collect()
    }

    /// Sends facet changes this game owns (`V4_FACETS`) and keeps them as the known values, so
    /// the target is not set back to older values once someone else owns it. Epoch and sequence
    /// are filled in here.
    pub fn send_facets(
        &mut self,
        mut deltas: Vec<crate::facet::FacetDelta>,
    ) -> Result<(), TransportError> {
        if deltas.is_empty()
            || !self
                .negotiated_lmp3_caps
                .contains(crate::lmp3::Lmp3Capabilities::V4_FACETS)
        {
            return Ok(());
        }
        for d in &mut deltas {
            self.facet_send_seq = self.facet_send_seq.wrapping_add(1);
            d.seq = self.facet_send_seq;
            d.epoch = match d.target {
                crate::facet::FacetTarget::Entity(net_id) => {
                    self.entity_owner_epoch(net_id).unwrap_or(0)
                }
                _ => 0,
            };
            // Keep the last server sequence: a later relay from the server must still win.
            let seq = self
                .facets
                .get(&(d.target, d.facet))
                .and_then(|slot| slot.subs.get(&d.sub))
                .map_or(0, |(seq, _)| *seq);
            self.store_facet(d.target, d.facet, d.sub, seq, d.payload.clone());
        }
        for batch in crate::facet::batches(deltas) {
            let pkt = self
                .reliable
                .queue_reliable(ReliableMsg::Facets(batch), Instant::now());
            self.send_packet(&pkt)?;
        }
        Ok(())
    }

    fn store_facet(
        &mut self,
        target: crate::facet::FacetTarget,
        facet: crate::facet::FacetId,
        sub: u16,
        seq: u32,
        payload: Vec<u8>,
    ) {
        let slot = self.facets.entry((target, facet)).or_default();
        let changed = slot.subs.get(&sub).is_none_or(|(_, old)| *old != payload);
        slot.subs.insert(sub, (seq, payload));
        if changed {
            self.facet_rev = self.facet_rev.wrapping_add(1);
            slot.rev = self.facet_rev;
        }
    }

    fn receive_facets(&mut self, deltas: Vec<crate::facet::FacetDelta>) {
        for d in deltas {
            if !crate::facet::spec(d.facet).is_some_and(|spec| spec.accepts(&d)) {
                continue;
            }
            if d.target == crate::facet::FacetTarget::World(0) {
                // The server's reset: our world values of this facet belonged to the old bucket.
                if d.payload.is_empty() {
                    self.facets.retain(|(target, f), _| {
                        *f != d.facet || !matches!(target, crate::facet::FacetTarget::World(_))
                    });
                    self.facet_rev = self.facet_rev.wrapping_add(1);
                }
                continue;
            }
            let stale = self
                .facets
                .get(&(d.target, d.facet))
                .and_then(|slot| slot.subs.get(&d.sub))
                .is_some_and(|(seq, _)| d.seq <= *seq);
            if !stale {
                self.store_facet(d.target, d.facet, d.sub, d.seq, d.payload);
            }
        }
    }

    fn drop_entity_facets(
        facets: &mut BTreeMap<(crate::facet::FacetTarget, crate::facet::FacetId), FacetSlot>,
        net_id: NetEntityId,
    ) {
        facets.retain(|(target, _), _| *target != crate::facet::FacetTarget::Entity(net_id));
    }

    /// Returns the most recent graceful [`crate::lmp3::ServerRestarting`] notice (with signed
    /// [`crate::lmp3::ReconnectPriorityToken`]), preserved across disconnect for reconnect handoff.
    pub fn last_server_restarting(&self) -> Option<&crate::lmp3::ServerRestarting> {
        self.last_server_restarting.as_ref()
    }

    /// Configures a signed [`crate::lmp3::ReconnectPriorityToken`] to be carried in the pre-join
    /// `ClientAuth` handshake trailer on the next connect attempt (bypassing full-server rejection
    /// after a graceful restart).
    pub fn set_reconnect_priority_token(
        &mut self,
        token: Option<crate::lmp3::ReconnectPriorityToken>,
    ) {
        self.pending_reconnect_token = token;
    }

    /// Presents a previously issued signed [`crate::lmp3::ReconnectPriorityToken`] to the server.
    pub fn send_reconnect_priority_token(
        &mut self,
        token: &crate::lmp3::ReconnectPriorityToken,
    ) -> Result<(), TransportError> {
        let payload = token.encode();
        self.send_net_event(crate::lmp3::EVENT_LMP3_RECONNECT_TOKEN, &payload)
    }

    /// Sends an epoch-fenced vehicle transform update (`V3_OWNERSHIP_EPOCH`).
    pub fn send_vehicle_epoch_update(
        &mut self,
        update: &crate::lmp3::VehicleEpochUpdateWire,
    ) -> Result<(), TransportError> {
        let Some(payload) = update.encode() else {
            return Ok(());
        };
        self.send_net_event(crate::lmp3::EVENT_LMP3_VEHICLE_EPOCH_UPDATE, &payload)
    }

    /// Returns the latest replicated shared NPCs received via `CompactNpcSnapshot` (`V3_SHARED_NPCS`).
    pub fn shared_npcs(&self) -> &BTreeMap<NetEntityId, crate::shared_npc::SharedNpcState> {
        &self.shared_npcs
    }

    /// Drains server -> owner `NpcAssignment` confirmations (`local_id -> net_id, owner_epoch`).
    pub fn drain_npc_assignments(&mut self) -> Vec<crate::shared_npc::NpcAssignment> {
        std::mem::take(&mut self.pending_npc_assignments)
    }

    /// Drains server -> viewer shared NPC despawn notifications.
    pub fn drain_npc_despawns(&mut self) -> Vec<NetEntityId> {
        std::mem::take(&mut self.pending_npc_despawns)
    }

    /// Drains server -> owner incoming shared NPC damage forwards (`EVENT_LMP3_NPC_DAMAGE`).
    pub fn drain_npc_damage(&mut self) -> Vec<crate::shared_npc::NpcDamageWire> {
        std::mem::take(&mut self.pending_npc_damage)
    }

    /// Drains server -> owner hits on cars this game drives or owns (`EVENT_LMP3_VEHICLE_SHOT`).
    pub fn drain_vehicle_shots(&mut self) -> Vec<crate::vehicle_shot::VehicleShotWire> {
        std::mem::take(&mut self.pending_vehicle_shots)
    }

    /// Drains script audio commands for this player's game, oldest first.
    pub fn drain_script_audio(&mut self) -> Vec<crate::script_audio::ScriptAudioCmd> {
        std::mem::take(&mut self.pending_script_audio)
    }

    /// Reports a hit by the local player on a script-spawned server ped. `dmg.damage` is the
    /// percent of the ped's health the hit took; the server checks and applies it.
    pub fn send_server_ped_damage(
        &mut self,
        dmg: &crate::shared_npc::NpcDamageWire,
    ) -> Result<(), TransportError> {
        if self.local_player_id.is_none() {
            return Err(TransportError::NotConnected);
        }
        let Some(payload) = dmg.encode() else {
            return Ok(());
        };
        self.send_net_event(crate::script_audio::EVENT_SERVER_PED_DAMAGE, &payload)
    }

    /// Drains epoch-stamped ownership transfers relevant to shared NPCs.
    pub fn drain_npc_ownership_transfers(&mut self) -> Vec<crate::lmp3::OwnershipEpochWire> {
        std::mem::take(&mut self.pending_npc_ownership_transfers)
    }

    /// Sends an unreliable batch of owned on-foot NPCs to the server (`V3_SHARED_NPCS`).
    /// No-op when `V3_SHARED_NPCS` has not been negotiated with the server.
    pub fn send_local_npc_batch(
        &mut self,
        batch: &crate::shared_npc::LocalNpcBatch,
    ) -> Result<(), TransportError> {
        if self.local_player_id.is_none() {
            return Err(TransportError::NotConnected);
        }
        if !self
            .negotiated_lmp3_caps
            .contains(crate::lmp3::Lmp3Capabilities::V3_SHARED_NPCS)
        {
            return Ok(());
        }
        if batch.npcs.is_empty() {
            return Ok(());
        }
        let mut capped = batch.clone();
        if capped.npcs.len() > crate::shared_npc::MAX_NPCS_PER_LOCAL_BATCH {
            capped
                .npcs
                .truncate(crate::shared_npc::MAX_NPCS_PER_LOCAL_BATCH);
        }
        if capped.tick_ms == 0 {
            capped.tick_ms = self.local_tick_ms();
        }
        let pkt = self
            .reliable
            .build_unreliable(UnreliableMsg::LocalNpcBatch(capped));
        self.send_packet(&pkt)
    }

    /// Sends a reliable damage report for a remote shared NPC copy (`attacker -> server`).
    /// No-op when `V3_SHARED_NPCS` has not been negotiated.
    pub fn send_npc_damage(
        &mut self,
        dmg: &crate::shared_npc::NpcDamageWire,
    ) -> Result<(), TransportError> {
        if self.local_player_id.is_none() {
            return Err(TransportError::NotConnected);
        }
        if !self
            .negotiated_lmp3_caps
            .contains(crate::lmp3::Lmp3Capabilities::V3_SHARED_NPCS)
        {
            return Ok(());
        }
        let Some(payload) = dmg.encode() else {
            return Ok(());
        };
        self.send_net_event(crate::shared_npc::EVENT_LMP3_NPC_DAMAGE, &payload)
    }

    /// Reports a hit on another player's car (`shooter -> server`). No-op without
    /// `V3_VEHICLE_EXTENDED`, which the owner needs to show the damage.
    pub fn send_vehicle_shot(
        &mut self,
        shot: &crate::vehicle_shot::VehicleShotWire,
    ) -> Result<(), TransportError> {
        if self.local_player_id.is_none() {
            return Err(TransportError::NotConnected);
        }
        if !self
            .negotiated_lmp3_caps
            .contains(crate::lmp3::Lmp3Capabilities::V3_VEHICLE_EXTENDED)
        {
            return Ok(());
        }
        let Some(payload) = shot.encode() else {
            return Ok(());
        };
        self.send_net_event(crate::vehicle_shot::EVENT_LMP3_VEHICLE_SHOT, &payload)
    }

    /// Sends a resource-based reliable `NetEvent` with an explicit routing target.
    /// Sends an event from a client script to the server, paced so it is neither dropped by the
    /// server's default event rate limit nor overflows the reliable window. Events keep their
    /// order and leave from here and from [`Self::poll`]. Returns `Ok(false)` when the backlog
    /// already holds [`MAX_SCRIPT_BACKLOG_BYTES`]: the event is dropped and counted (see
    /// [`Self::take_script_events_dropped`]).
    pub fn send_script_event(
        &mut self,
        name: &str,
        payload: &[u8],
    ) -> Result<bool, TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        // Refuse an event that cannot encode here, where the script author sees the error,
        // not later when the paced backlog reaches it. Checked without copying a huge payload.
        if payload.len() > MAX_EVENT_PAYLOAD_LEN {
            return Err(CodecError::LengthLimitExceeded {
                len: payload.len(),
                limit: MAX_EVENT_PAYLOAD_LEN,
            }
            .into());
        }
        self.reliable_encodes(&ReliableMsg::NetEvent {
            target: EventTarget::Server,
            sender_id: local_id,
            name: name.to_owned(),
            payload: payload.to_vec(),
        })?;
        let size = name.len() + payload.len();
        if self.script_backlog_bytes + size > MAX_SCRIPT_BACKLOG_BYTES {
            self.script_events_dropped += 1;
            tracing::warn!(
                event = name,
                queued_events = self.script_backlog.len(),
                queued_bytes = self.script_backlog_bytes,
                "client script event dropped: too much is already waiting to be sent to the server"
            );
            return Ok(false);
        }
        self.script_backlog
            .push_back((name.to_owned(), payload.to_vec()));
        self.script_backlog_bytes += size;
        self.drain_script_events(Instant::now())?;
        Ok(true)
    }

    /// Client script events still waiting for the pacing budget: `(events, bytes)`.
    pub fn script_event_backlog(&self) -> (usize, usize) {
        (self.script_backlog.len(), self.script_backlog_bytes)
    }

    /// Client script events dropped since the last call because the backlog was full.
    pub fn take_script_events_dropped(&mut self) -> u64 {
        std::mem::take(&mut self.script_events_dropped)
    }

    fn drain_script_events(&mut self, now: Instant) -> Result<(), TransportError> {
        let dt = now
            .saturating_duration_since(self.script_tokens_at)
            .as_secs_f64();
        self.script_tokens_at = now;
        self.script_tokens =
            (self.script_tokens + dt * SCRIPT_EVENTS_PER_SEC).min(SCRIPT_EVENT_BURST);
        while self.script_tokens >= 1.0
            && self.reliable.in_flight_count() < SCRIPT_WINDOW_PACKETS
            && self.reliable.in_flight_bytes() < SCRIPT_WINDOW_BYTES
        {
            let Some((name, payload)) = self.script_backlog.pop_front() else {
                break;
            };
            self.script_backlog_bytes -= name.len() + payload.len();
            self.script_tokens -= 1.0;
            self.send_net_event(&name, &payload)?;
        }
        if self.script_backlog.is_empty() {
            self.script_backlog_warned = false;
        } else if !self.script_backlog_warned
            && self.script_backlog.len() as f64 / SCRIPT_EVENTS_PER_SEC > SCRIPT_BACKLOG_WARN_SECS
        {
            self.script_backlog_warned = true;
            tracing::warn!(
                queued_events = self.script_backlog.len(),
                queued_bytes = self.script_backlog_bytes,
                seconds = (self.script_backlog.len() as f64 / SCRIPT_EVENTS_PER_SEC).ceil(),
                "client scripts queue events faster than the server accepts them; keep client to server values under about 16 KiB"
            );
        }
        Ok(())
    }

    pub fn send_net_event_to(
        &mut self,
        target: EventTarget,
        name: &str,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        let pkt = self.queue_reliable_checked(ReliableMsg::NetEvent {
            target,
            sender_id: local_id,
            name: name.to_owned(),
            payload: payload.to_vec(),
        })?;
        self.send_packet(&pkt)
    }

    /// Queues `msg` on its reliable lane, but only when it encodes. A message the wire format
    /// cannot carry (an event over [`MAX_EVENT_PAYLOAD_LEN`] bytes, a string over its limit)
    /// would take a sequence number, never leave, and block every later message on its lane
    /// until the server dropped the player for lost packets. It is refused with the codec
    /// error instead and the lane is untouched.
    fn queue_reliable_checked(&mut self, msg: ReliableMsg) -> Result<Packet, TransportError> {
        self.reliable_encodes(&msg)?;
        Ok(self.reliable.queue_reliable(msg, Instant::now()))
    }

    /// Whether `msg` fits the wire format, without spending a sequence number on it.
    fn reliable_encodes(&mut self, msg: &ReliableMsg) -> Result<(), CodecError> {
        let placeholder = PacketHeader {
            version: PROTOCOL_VERSION,
            flags: crate::types::header_flags::RELIABLE,
            seq: 0,
            ack: 0,
            ack_bits: 0,
        };
        encode_reliable_msg_into(placeholder, msg, &mut self.tx_buf)
    }

    /// Sends an LMP2 encrypted unreliable 3D proximity or radio voice frame to the server.
    pub fn send_voice_frame(&mut self, frame: &VoiceFrame) -> Result<(), TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        let mut stamped = frame.clone();
        stamped.speaker_id = local_id;
        let pkt = self
            .reliable
            .build_unreliable(UnreliableMsg::VoiceFrame(stamped));
        self.send_packet(&pkt)
    }

    /// Sends a 6-DOF vehicle state update for an entity owned by the local player.
    ///
    /// When `V3_VEHICLE_TIMESTAMP` is negotiated, attaches the local monotonic clock so the
    /// server uses the sender's capture timestamp directly instead of motion heuristics.
    /// When `V3_OWNERSHIP_EPOCH` is negotiated and an epoch was observed for `state.net_id`,
    /// attaches that epoch for server-side stale-owner fencing.
    pub fn send_vehicle_state(&mut self, state: &VehicleState) -> Result<(), TransportError> {
        self.send_vehicle_state_at(state, 0)
    }

    /// Sends a 6-DOF vehicle state update using an explicit capture timestamp (`capture_ms`,
    /// from [`Self::local_tick_ms`] at pose-read time; falls back to send time when `0`).
    ///
    /// Both `client_time_ms` and `owner_epoch` extensions are strictly gated on the negotiated
    /// LMP3 capability bits so older servers receive legacy `LocalVehicleState` bytes only.
    pub fn send_vehicle_state_at(
        &mut self,
        state: &VehicleState,
        capture_ms: u32,
    ) -> Result<(), TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        let mut stamped = state.clone();
        stamped.owner = local_id;
        stamped.inputs = self.sendable_inputs(state);
        let client_time_ms = if self
            .negotiated_lmp3_caps
            .contains(crate::lmp3::Lmp3Capabilities::V3_VEHICLE_TIMESTAMP)
        {
            if capture_ms != 0 {
                capture_ms
            } else {
                self.local_tick_ms()
            }
        } else {
            0
        };
        let owner_epoch = if stamped.net_id.is_valid()
            && self
                .negotiated_lmp3_caps
                .contains(crate::lmp3::Lmp3Capabilities::V3_OWNERSHIP_EPOCH)
        {
            self.entity_owner_epoch(stamped.net_id).unwrap_or(0)
        } else {
            0
        };
        let msg = if client_time_ms != 0 || owner_epoch != 0 {
            UnreliableMsg::LocalVehicleStateStamped {
                state: stamped,
                client_time_ms,
                owner_epoch,
            }
        } else {
            UnreliableMsg::LocalVehicleState(stamped)
        };
        let pkt = self.reliable.build_unreliable(msg);
        self.send_packet(&pkt)
    }

    /// Sends a 6-DOF vehicle state update with explicit capture timestamp and owner epoch
    /// (for testing stale-epoch fencing without mutating tracked epochs).
    pub fn send_vehicle_state_with_stamp_and_epoch(
        &mut self,
        state: &VehicleState,
        client_time_ms: u32,
        owner_epoch: u32,
    ) -> Result<(), TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        let mut stamped = state.clone();
        stamped.owner = local_id;
        stamped.inputs = self.sendable_inputs(state);
        let msg = if client_time_ms != 0 || owner_epoch != 0 {
            UnreliableMsg::LocalVehicleStateStamped {
                state: stamped,
                client_time_ms,
                owner_epoch,
            }
        } else {
            UnreliableMsg::LocalVehicleState(stamped)
        };
        let pkt = self.reliable.build_unreliable(msg);
        self.send_packet(&pkt)
    }

    /// The driver inputs to send with `state`. They are appended bytes, over which a server that
    /// never told its build drops the whole message.
    fn sendable_inputs(&self, state: &VehicleState) -> Option<VehicleInputs> {
        state
            .inputs
            .filter(|_| self.server_compat().tolerates_unknown())
    }

    /// Sends a weapon fire event for server lag-compensation validation.
    pub fn send_weapon_fire(&mut self, event: &WeaponFireEvent) -> Result<(), TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        let mut stamped = event.clone();
        stamped.shooter_id = local_id;
        let pkt = self
            .reliable
            .queue_reliable(ReliableMsg::WeaponFire(stamped), Instant::now());
        self.send_packet(&pkt)
    }

    /// Reports local player death to trigger server-authoritative respawn flow.
    pub fn send_player_died(&mut self, event: &PlayerDied) -> Result<(), TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        let mut stamped = event.clone();
        stamped.player_id = local_id;
        let pkt = self
            .reliable
            .queue_reliable(ReliableMsg::PlayerDied(stamped), Instant::now());
        self.send_packet(&pkt)
    }

    /// Broadcasts a synchronized ped animation clip state.
    pub fn send_anim_sync(&mut self, anim: &AnimSync) -> Result<(), TransportError> {
        let Some(local_id) = self.local_player_id else {
            return Err(TransportError::NotConnected);
        };
        let mut stamped = anim.clone();
        stamped.player_id = local_id;
        let pkt = self
            .reliable
            .queue_reliable(ReliableMsg::AnimSync(stamped), Instant::now());
        self.send_packet(&pkt)
    }

    /// Requests a networked world door lock/open-ratio update.
    pub fn send_door_state(&mut self, door: &DoorState) -> Result<(), TransportError> {
        if self.local_player_id.is_none() {
            return Err(TransportError::NotConnected);
        }
        let pkt = self
            .reliable
            .queue_reliable(ReliableMsg::DoorState(door.clone()), Instant::now());
        self.send_packet(&pkt)
    }

    /// Sends the one-time RP character creation request (permanently locked once accepted).
    pub fn send_character_create(
        &mut self,
        req: &CharacterCreateRequest,
    ) -> Result<(), TransportError> {
        if self.local_player_id.is_none() {
            return Err(TransportError::NotConnected);
        }
        let mut req = req.clone();
        // An older server rejects the 4.0 settings bytes; it gets the look without them.
        if !self
            .negotiated_lmp3_caps
            .contains(crate::lmp3::Lmp3Capabilities::V4_APPEARANCE_EXT)
        {
            req.appearance.settings.clear();
        }
        let pkt = self
            .reliable
            .queue_reliable(ReliableMsg::CharacterCreate(req), Instant::now());
        self.send_packet(&pkt)
    }

    /// Sends a shop-gated clothing or barber appearance update request.
    pub fn send_shop_appearance(
        &mut self,
        req: &ShopAppearanceRequest,
    ) -> Result<(), TransportError> {
        if self.local_player_id.is_none() {
            return Err(TransportError::NotConnected);
        }
        let pkt = self
            .reliable
            .queue_reliable(ReliableMsg::ShopAppearance(req.clone()), Instant::now());
        self.send_packet(&pkt)
    }

    /// As [`Self::poll`], but route this poll's placement, damage, death and
    /// respawn directives to one ordered batch instead of two separate drains.
    /// Script notifications still reach [`PollOutput`]. A disconnect cancels the batch.
    pub fn poll_with_life_events(&mut self) -> (PollOutput, Vec<LifeEvent>) {
        self.collect_life_events(Self::poll)
    }

    fn collect_life_events<T>(
        &mut self,
        receive: impl FnOnce(&mut Self) -> T,
    ) -> (T, Vec<LifeEvent>) {
        self.life_batch = Some(Vec::new());
        let out = receive(self);
        (out, self.life_batch.take().unwrap_or_default())
    }

    /// Non-blocking poll: drains UDP socket, advances LMP2 handshake / decrypts AEAD packets,
    /// handles resends/keepalives/timeouts, and returns events plus updated UI summary.
    pub fn poll(&mut self) -> PollOutput {
        let mut events = Vec::new();
        if self.status == ConnectionStatus::Disconnected {
            return PollOutput {
                events,
                summary: self.summary(),
            };
        }

        let now = Instant::now();
        let now_ms = self.elapsed_ms_u64(now);
        self.poll_gap_ms = self
            .last_poll_ms
            .map_or(0, |prev| now_ms.saturating_sub(prev));
        self.last_poll_ms = Some(now_ms);

        // 1. Drain pending datagrams from our non-blocking UDP socket.
        let mut raw_datagrams: Vec<Vec<u8>> = Vec::new();
        if let (Some(socket), Some(expected_server)) = (&mut self.socket, self.server_addr) {
            socket.pump(now);
            let mut received = 0usize;
            while received < MAX_RECV_PER_POLL {
                match socket.recv_from(&mut self.rx_buf, now) {
                    Ok((len, src)) => {
                        received += 1;
                        if src != expected_server {
                            continue;
                        }
                        self.rx_window_packets = self.rx_window_packets.saturating_add(1);
                        raw_datagrams.push(self.rx_buf[..len].to_vec());
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::Interrupted =>
                    {
                        break;
                    }
                    // Windows UDP sockets return WSAECONNRESET (10054) on ICMP Port Unreachable.
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        continue;
                    }
                    Err(e) => {
                        tracing::debug!(%e, "UDP recv error");
                        break;
                    }
                }
            }
        }

        for raw in raw_datagrams {
            self.handle_wire_datagram(&raw, now, now_ms, &mut events);
            if self.status == ConnectionStatus::Disconnected {
                return PollOutput {
                    events,
                    summary: self.summary(),
                };
            }
        }

        // 2. Update rolling incoming packet-rate gauge.
        let rate_elapsed = now.saturating_duration_since(self.rx_window_start);
        if rate_elapsed >= RX_RATE_WINDOW {
            let secs = rate_elapsed.as_secs_f64();
            self.rx_packets_per_sec = if secs > 0.0 {
                (f64::from(self.rx_window_packets) / secs).round() as u32
            } else {
                0
            };
            self.rx_window_packets = 0;
            self.rx_window_start = now;
        }

        // 3. Enforce handshake / idle timeouts.
        match self.status {
            ConnectionStatus::Connecting => {
                // Once the encrypted session exists the server may hold the join for a while
                // (a `playerConnecting` deferral) and sends a packet every second meanwhile:
                // the timeout then counts from the last packet it authenticated.
                let waited = now.saturating_duration_since(self.connect_started);
                let quiet = if matches!(self.handshake, HandshakeState::Established(_)) {
                    now.saturating_duration_since(self.last_heard.max(self.connect_started))
                } else {
                    waited
                };
                if quiet >= self.connect_timeout
                    || waited >= self.connect_timeout.max(MAX_DEFERRED_CONNECT_WAIT)
                {
                    let reason =
                        "No answer from the server. It may be offline or unreachable, or your AmericasM may be out of date: start AmericasM from its shortcut, which updates it."
                            .to_owned();
                    self.reset_disconnected(Some(reason.clone()));
                    events.push(ClientEvent::Disconnected { reason });
                    return PollOutput {
                        events,
                        summary: self.summary(),
                    };
                }
            }
            ConnectionStatus::Connected => {
                if now.saturating_duration_since(self.last_heard) >= self.idle_timeout {
                    let reason = "Lost connection to server (timed out).".to_owned();
                    self.reset_disconnected(Some(reason.clone()));
                    events.push(ClientEvent::Disconnected { reason });
                    return PollOutput {
                        events,
                        summary: self.summary(),
                    };
                }
            }
            ConnectionStatus::Disconnected => {}
        }

        // 4. Retransmit handshake frame if LMP2 session isn't established yet.
        let mut resend_handshake: Option<Vec<u8>> = None;
        match &mut self.handshake {
            HandshakeState::SentHello {
                hello_packet,
                last_sent,
                ..
            } => {
                if now.saturating_duration_since(*last_sent) >= HANDSHAKE_RESEND_INTERVAL {
                    *last_sent = now;
                    resend_handshake = Some(hello_packet.to_vec());
                }
            }
            HandshakeState::SentAuth {
                auth_packet,
                last_sent,
                ..
            } => {
                if now.saturating_duration_since(*last_sent) >= HANDSHAKE_RESEND_INTERVAL {
                    *last_sent = now;
                    resend_handshake = Some(auth_packet.to_vec());
                }
            }
            HandshakeState::Idle | HandshakeState::Established(_) => {}
        }
        if let Some(bytes) = resend_handshake {
            let _ = self.send_wire_bytes(&bytes);
            return PollOutput {
                events,
                summary: self.summary(),
            };
        }

        if !self.is_encrypted() {
            return PollOutput {
                events,
                summary: self.summary(),
            };
        }

        // 5. Send paced client script events, then retransmit any unacked reliable packets over
        // the encrypted session.
        let _ = self.drain_script_events(now);
        let mut resends = Vec::new();
        self.reliable.prepare_resends_into(
            now,
            self.resend_interval,
            &mut resends,
            crate::reliability::MAX_RETRANSMITS_PER_TICK,
        );
        for pkt in resends {
            if self.try_send_packet(&pkt).is_ok() {
                self.reliable.commit_resend(pkt.header, now);
            }
        }
        if self.reliable.is_overflowed() {
            let reason = "Reliable send queue overflow.".to_owned();
            self.reset_disconnected(Some(reason.clone()));
            events.push(ClientEvent::Disconnected { reason });
            return PollOutput {
                events,
                summary: self.summary(),
            };
        }

        // 6. Periodic unblocked keepalive & RTT probe while connected (piggybacks ACKs
        //    and cannot be head-of-line blocked by large reliable join/leave bursts).
        if self.status == ConnectionStatus::Connected
            && now.saturating_duration_since(self.last_ping_sent) >= KEEPALIVE_INTERVAL
        {
            self.last_ping_sent = now;
            let nonce = self.next_ping_nonce;
            self.next_ping_nonce = self.next_ping_nonce.wrapping_add(1).max(1);
            let pkt = self.reliable.build_unreliable(UnreliableMsg::Keepalive {
                nonce,
                client_time_ms: self.elapsed_ms_u32(now),
            });
            let _ = self.send_packet(&pkt);
        }

        // 7. Evict stale vehicles that have not received a snapshot within TTL.
        if self.status == ConnectionStatus::Connected && !self.vehicles.is_empty() {
            let last_seen = &mut self.vehicle_last_seen;
            let vehicle_extended = &mut self.vehicle_extended;
            let facets = &mut self.facets;
            let entity_owner_epochs = &mut self.entity_owner_epochs;
            self.vehicles.retain(|net_id, _| {
                let keep = last_seen.get_mut(net_id).is_some_and(|receipt| {
                    // Mark polled so the first caller reading `vehicle_server_time_ms` freezes the
                    // published stamp for this tick, without freezing before unread polls refine it.
                    receipt.polled = true;
                    now.saturating_duration_since(receipt.received) < CLIENT_VEHICLE_STALE_TTL
                });
                if !keep {
                    last_seen.remove(net_id);
                    vehicle_extended.remove(net_id);
                    Self::drop_entity_facets(facets, *net_id);
                    entity_owner_epochs.remove(net_id);
                }
                keep
            });
        }
        if !self.removed_vehicles.is_empty() {
            self.removed_vehicles
                .retain(|_, (_, at)| now.saturating_duration_since(*at) < CLIENT_VEHICLE_STALE_TTL);
        }

        // 8. Flush pending ACKs across ALL dirty reliable lanes promptly.
        self.flush_pending_acks();

        PollOutput {
            events,
            summary: self.summary(),
        }
    }

    fn handle_wire_datagram(
        &mut self,
        raw: &[u8],
        now: Instant,
        now_ms: u64,
        events: &mut Vec<ClientEvent>,
    ) {
        let frame = match parse_lmp2_frame(raw) {
            Ok(f) => f,
            Err(err) => {
                tracing::debug!(%err, len = raw.len(), "dropping non-LMP2 or malformed datagram");
                return;
            }
        };

        match frame {
            Lmp2Frame::HandshakeReject {
                client_random,
                reason,
            } => {
                // Only honor HandshakeReject once we have received ServerChallenge and sent
                // ClientAuth (after cookie verification). Ignore unauthenticated rejects during
                // SentHello so off-path spoofed datagrams cannot trivially abort a handshake.
                match &self.handshake {
                    HandshakeState::SentAuth {
                        client_random: r, ..
                    } if *r == client_random => {
                        let clean_reason = if reason.trim().is_empty() {
                            "Connection rejected by server.".to_owned()
                        } else {
                            reason
                        };
                        self.reset_disconnected(Some(clean_reason.clone()));
                        events.push(ClientEvent::Disconnected {
                            reason: clean_reason,
                        });
                    }
                    HandshakeState::SentHello {
                        client_random: r, ..
                    } if *r == client_random => {
                        tracing::debug!(
                            reason = %reason,
                            "ignoring unauthenticated HandshakeReject during SentHello"
                        );
                    }
                    _ => {}
                }
            }
            Lmp2Frame::ServerChallenge {
                client_random,
                cookie_epoch,
                cookie_mac,
                server_static_x25519,
                server_ed_pub,
            } => {
                let HandshakeState::SentHello {
                    client_random: expected_rand,
                    eph_secret,
                    eph_pub,
                    ..
                } = self.handshake
                else {
                    return;
                };
                if client_random != expected_rand {
                    return;
                }
                // Check existing pinned/TOFU server identity READ-ONLY before signing ClientAuth.
                // Never persist a new TOFU pin or set `authenticated_server_ed_pub` until
                // `ServerHello` proves Ed25519 key possession over the full handshake transcript!
                if let Some(expected_key) = self.pinned_server_ed_pub {
                    if blake3::Hash::from_bytes(expected_key)
                        != blake3::Hash::from_bytes(server_ed_pub)
                    {
                        let reason =
                            "server Ed25519 public key mismatch (pinned key rejected — possible MITM)"
                                .to_owned();
                        self.reset_disconnected(Some(reason.clone()));
                        events.push(ClientEvent::Disconnected { reason });
                        return;
                    }
                } else if let Some(tofu_path) = self.known_servers_path.clone() {
                    let endpoint_key = self.tofu_endpoint_key();
                    match KnownServersStore::load(&tofu_path) {
                        Ok(store) => {
                            if let Err(err) = store.verify_existing(&endpoint_key, &server_ed_pub) {
                                let reason = format!(
                                    "Server identity key changed (TOFU mismatch): {err}. Use 'Reset Server Key & Retry' if the server was reinstalled."
                                );
                                self.reset_disconnected(Some(reason.clone()));
                                events.push(ClientEvent::Disconnected { reason });
                                return;
                            }
                        }
                        Err(err) => {
                            let reason = format!(
                                "failed to read TOFU known_servers store {}: {err}",
                                tofu_path.display()
                            );
                            self.reset_disconnected(Some(reason.clone()));
                            events.push(ClientEvent::Disconnected { reason });
                            return;
                        }
                    }
                }

                let Some(identity) = &self.identity else {
                    return;
                };
                let client_ed_pub = identity.verifying_key_bytes();
                let transcript_hash = handshake_transcript_hash_with_context(
                    &client_random,
                    &eph_pub,
                    &client_ed_pub,
                    &server_static_x25519,
                    &server_ed_pub,
                    cookie_epoch,
                    &cookie_mac,
                    PROTOCOL_VERSION,
                    &self.game_build_hash,
                );
                let sig = identity.sign(&transcript_hash);
                let reconnect_token = self.pending_reconnect_token.as_ref().or_else(|| {
                    let notice = self.last_server_restarting.as_ref()?;
                    let now_unix = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    notice
                        .priority_token
                        .verify(&server_ed_pub, identity.id().as_str(), now_unix)
                        .then_some(&notice.priority_token)
                });
                let auth_packet = encode_client_auth_with_reconnect_token(
                    client_random,
                    cookie_epoch,
                    cookie_mac,
                    eph_pub,
                    client_ed_pub,
                    sig,
                    reconnect_token,
                );
                self.last_heard = now;
                let _ = self.send_wire_bytes(&auth_packet);
                self.handshake = HandshakeState::SentAuth {
                    client_random,
                    eph_secret,
                    server_static_x25519,
                    server_ed_pub,
                    transcript_hash,
                    auth_packet,
                    last_sent: now,
                };
            }
            Lmp2Frame::ServerHello {
                client_random,
                session_id,
                server_eph_pub,
                server_sig,
            } => {
                let HandshakeState::SentAuth {
                    client_random: expected_rand,
                    eph_secret,
                    server_static_x25519,
                    server_ed_pub,
                    transcript_hash,
                    ..
                } = self.handshake
                else {
                    return;
                };
                if client_random != expected_rand {
                    return;
                }
                match client_finish_handshake(
                    eph_secret,
                    server_static_x25519,
                    server_ed_pub,
                    transcript_hash,
                    session_id,
                    server_eph_pub,
                    server_sig,
                ) {
                    Ok(cipher) => {
                        // ServerHello Ed25519 signature verified! Now (and ONLY now) commit new
                        // TOFU key pins and expose `authenticated_server_ed_pub`.
                        if self.pinned_server_ed_pub.is_none()
                            && let Some(tofu_path) = self.known_servers_path.clone()
                        {
                            let endpoint_key = self.tofu_endpoint_key();
                            match KnownServersStore::load(&tofu_path) {
                                Ok(mut store) => {
                                    match store.verify_or_trust(&endpoint_key, &server_ed_pub) {
                                        Ok(TofuOutcome::Matched) => {}
                                        Ok(TofuOutcome::TrustedNew) => {
                                            if let Err(err) = store.save(&tofu_path) {
                                                tracing::warn!(%err, path = %tofu_path.display(), "failed to persist TOFU known_servers.json");
                                            }
                                        }
                                        Err(err) => {
                                            let reason = format!(
                                                "Server identity key changed (TOFU mismatch): {err}. Use 'Reset Server Key & Retry' if the server was reinstalled."
                                            );
                                            self.reset_disconnected(Some(reason.clone()));
                                            events.push(ClientEvent::Disconnected { reason });
                                            return;
                                        }
                                    }
                                }
                                Err(err) => {
                                    let reason = format!(
                                        "failed to read TOFU known_servers store {}: {err}",
                                        tofu_path.display()
                                    );
                                    self.reset_disconnected(Some(reason.clone()));
                                    events.push(ClientEvent::Disconnected { reason });
                                    return;
                                }
                            }
                        }
                        self.authenticated_server_ed_pub = Some(server_ed_pub);
                        self.last_heard = now;
                        self.handshake = HandshakeState::Established(Box::new(cipher));
                        let hello = ReliableMsg::Hello {
                            protocol_version: PROTOCOL_VERSION,
                            nickname: self.nickname.clone(),
                            ped_model: self.ped_model,
                        };
                        // A nickname the wire cannot carry would leave the Events lane wedged
                        // behind a Hello that never leaves; say why instead of timing out.
                        if let Err(err) = self.reliable_encodes(&hello) {
                            let reason =
                                format!("Your nickname cannot be sent to the server: {err}.");
                            self.reset_disconnected(Some(reason.clone()));
                            events.push(ClientEvent::Disconnected { reason });
                            return;
                        }
                        let hello = self.reliable.queue_reliable(hello, now);
                        let _ = self.send_packet(&hello);
                    }
                    Err(err) => {
                        tracing::warn!(%err, "LMP2 ServerHello verification failed");
                        let reason = format!(
                            "The server refused the connection ({err}). Your AmericasM may be out of date: start AmericasM from its shortcut, which updates it."
                        );
                        self.reset_disconnected(Some(reason.clone()));
                        events.push(ClientEvent::Disconnected { reason });
                    }
                }
            }
            Lmp2Frame::EncryptedData { .. } => {
                self.rx_wire_bytes = self.rx_wire_bytes.saturating_add(raw.len() as u64);
                self.rx_wire_packets = self.rx_wire_packets.saturating_add(1);
                let HandshakeState::Established(cipher) = &mut self.handshake else {
                    return;
                };
                if let Err(err) = cipher.decrypt_into(raw, &mut self.plain_rx_buf) {
                    if matches!(err, CryptoError::ReplayDetected(_)) {
                        self.replay_window_drops = self.replay_window_drops.saturating_add(1);
                    }
                    tracing::debug!(%err, "dropping tampered/replayed LMP2 packet");
                    return;
                }
                match decode_packet_compat(&self.plain_rx_buf) {
                    Ok(DecodedPacket::Known { packet, .. }) => {
                        self.handle_packet(packet, now, now_ms, events);
                    }
                    Ok(DecodedPacket::Skipped(skipped)) => {
                        self.handle_skipped_packet(skipped, now, now_ms, events);
                    }
                    Err(err) => {
                        // A known message that does not decode must still be consumed on its
                        // lane, as an unknown tag is, or the lane stalls behind it for good.
                        if let Some(skipped) = undecodable_reliable_header(&self.plain_rx_buf) {
                            tracing::warn!(%err, tag = skipped.tag, "skipping a reliable server message that does not decode");
                            self.handle_skipped_packet(skipped, now, now_ms, events);
                        } else {
                            tracing::debug!(%err, "dropping malformed inner server packet");
                        }
                    }
                }
            }
            Lmp2Frame::ClientHello { .. }
            | Lmp2Frame::ClientAuth { .. }
            | Lmp2Frame::Discover { .. }
            | Lmp2Frame::DiscoverResponse { .. } => {}
        }
    }

    /// Handles a packet whose message tag this build does not know (a newer server).
    ///
    /// The header ACK is still processed, and a reliable sequence is acknowledged and consumed
    /// so the messages queued behind it on the same lane keep flowing.
    fn handle_skipped_packet(
        &mut self,
        skipped: SkippedPacket,
        now: Instant,
        now_ms: u64,
        events: &mut Vec<ClientEvent>,
    ) {
        let header = skipped.header;
        self.last_heard = now;
        self.skipped_unknown_packets = self.skipped_unknown_packets.saturating_add(1);
        if let Some(rtt) =
            self.reliable
                .process_ack_for_flags(header.flags, header.ack, header.ack_bits, now)
        {
            self.record_rtt_ms(rtt.as_millis().min(u128::from(u32::MAX)) as u32);
        }
        tracing::debug!(
            tag = skipped.tag,
            reliable = skipped.reliable,
            "skipping message tag unknown to this build"
        );
        if !skipped.reliable {
            return;
        }
        let lane = ReliableLane::from_flag_bits(header.flags);
        self.reliable.on_receive_skipped_on_lane(lane, header.seq);
        for msg in self.reliable.drain_ordered() {
            self.handle_reliable(msg, now, now_ms, events);
            if self.status == ConnectionStatus::Disconnected {
                return;
            }
        }
    }

    fn handle_packet(
        &mut self,
        pkt: Packet,
        now: Instant,
        now_ms: u64,
        events: &mut Vec<ClientEvent>,
    ) {
        self.last_heard = now;
        if let Some(rtt) = self.reliable.process_ack_for_flags(
            pkt.header.flags,
            pkt.header.ack,
            pkt.header.ack_bits,
            now,
        ) {
            self.record_rtt_ms(rtt.as_millis().min(u128::from(u32::MAX)) as u32);
        }

        let mut forward = false;
        if matches!(pkt.payload, PacketPayload::Unreliable(_)) {
            let seq = pkt.header.seq;
            let prev = self.seen_unreliable_seq;
            forward = seq != 0 && (prev == 0 || (seq.wrapping_sub(prev) as i32) > 0);
            if forward && seq != prev.wrapping_add(1).max(1) {
                // With no chunk count on the wire, either side of a sequence
                // gap can be incomplete. Never use such a tick as a delta base.
                self.pending_snapshot_had_gap = true;
                self.gap_before_snapshot = true;
            }
            self.note_unreliable_rx(seq);
        }

        match pkt.payload {
            // A Disconnect (already AEAD-authenticated) ends the session at once, even when it
            // arrives ahead of a lost reliable message: held in the reorder buffer, a kick was
            // never applied and the kicked game kept playing until its own timeout.
            PacketPayload::Reliable(ReliableMsg::Disconnect { reason }) => {
                self.handle_reliable(ReliableMsg::Disconnect { reason }, now, now_ms, events);
            }
            PacketPayload::Reliable(msg) => {
                let lane = ReliableLane::from_flag_bits(pkt.header.flags);
                self.reliable
                    .on_receive_reliable_on_lane(lane, pkt.header.seq, msg);
                let ordered = self.reliable.drain_ordered();
                for msg in ordered {
                    self.handle_reliable(msg, now, now_ms, events);
                    if self.status == ConnectionStatus::Disconnected {
                        return;
                    }
                }
            }
            PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick,
                server_time_ms,
                states,
            }) => {
                if self.status != ConnectionStatus::Connected {
                    self.gap_before_snapshot |= forward;
                    return;
                }
                let wire_server_ms = self.unwrap_server_time_ms(server_time_ms, now_ms);
                self.record_tick_time(server_tick, wire_server_ms);
                let snapshot_interval = self.snapshot_interval_ms();

                // Late chunks can update actors, but cannot open or seal an ACK batch.
                if forward {
                    let gap = std::mem::take(&mut self.gap_before_snapshot);
                    let prev = self
                        .pending_snapshot_tick
                        .unwrap_or(self.last_rx_snapshot_tick);
                    if prev == 0 || (server_tick.wrapping_sub(prev) as i32) > 0 {
                        self.finish_snapshot_batch();
                        self.pending_snapshot_tick = Some(server_tick);
                        self.pending_snapshot_had_gap = gap;
                    }
                }

                let count = states.len();
                for state in states {
                    if Some(state.player_id) == self.local_player_id || !state.player_id.is_valid()
                    {
                        continue;
                    }
                    let id = state.player_id;
                    // Never resurrect a recently-left or unknown peer from unreliable snapshots.
                    if self.reject_departed_update(id, server_tick) {
                        self.pending_snapshot_had_gap |=
                            self.pending_snapshot_tick == Some(server_tick);
                        continue;
                    }
                    let Some(peer) = self.remote_players.get_mut(&id) else {
                        // The reliable join may still be in flight. ACKing this
                        // batch would let the server suppress the missing pose.
                        self.pending_snapshot_had_gap |=
                            self.pending_snapshot_tick == Some(server_tick);
                        continue;
                    };
                    if self.pending_snapshot_tick == Some(server_tick) {
                        self.pending_snapshot_seen.insert(id);
                    }
                    // Hydrate slim V3 seated `PlayerState` records (which omit the 21 redundant
                    // vehicle bytes) from the observer's synced `VehicleState` table, falling back
                    // to the peer's last cached vehicle snapshot or the player's own pose so a
                    // transient vehicle cache miss never snaps to `(0, 0, 0)` / model `0`.
                    let mut state = state;
                    if self
                        .negotiated_lmp3_caps
                        .contains(crate::lmp3::Lmp3Capabilities::V3_SCOPED_STATE_BAGS)
                        && state.veh_net_id.is_valid()
                        && state.veh_model == 0
                        && state.veh_pos == [0.0, 0.0, 0.0]
                        && state.veh_heading == 0.0
                    {
                        if let Some(veh) = self.vehicles.get(&state.veh_net_id) {
                            state.veh_model = if veh.model != 0 {
                                veh.model
                            } else {
                                peer.latest_state()
                                    .filter(|prev| prev.veh_net_id == state.veh_net_id)
                                    .map_or(0, |prev| prev.veh_model)
                            };
                            state.veh_pos = veh.pos;
                            let [qx, qy, qz, qw] = veh.rot_quat;
                            state.veh_heading = (2.0 * (qw * qz + qx * qy))
                                .atan2(1.0 - 2.0 * (qy * qy + qz * qz));
                        } else if let Some(prev) = peer.latest_state()
                            && prev.veh_net_id == state.veh_net_id
                            && prev.veh_model != 0
                        {
                            state.veh_model = prev.veh_model;
                            state.veh_pos = prev.veh_pos;
                            state.veh_heading = prev.veh_heading;
                        } else {
                            state.veh_pos = state.pos;
                            state.veh_heading = state.heading;
                        }
                    }
                    peer.set_snapshot_interval_ms(snapshot_interval);
                    peer.observe_arrival(
                        now_ms,
                        wire_server_ms,
                        self.poll_gap_ms,
                        self.render_clock.delay_ms(),
                    );
                    peer.push_snapshot_at_tick(state, now_ms, wire_server_ms, Some(server_tick));
                }

                // Promote immediately once all currently known remote peers have been covered
                // (single-packet tick or final chunk of a multi-packet tick).
                if self.pending_snapshot_tick == Some(server_tick)
                    && !self.pending_snapshot_seen.is_empty()
                    && self.pending_snapshot_seen.len() == self.remote_players.len()
                {
                    self.finish_snapshot_batch();
                }

                events.push(ClientEvent::SnapshotReceived { server_tick, count });
            }
            PacketPayload::Unreliable(UnreliableMsg::KeepaliveAck {
                client_time_ms,
                server_time_ms,
                ..
            }) => {
                let _ = self.unwrap_server_time_ms(server_time_ms, now_ms);
                // Keepalives are issued between complete snapshot broadcasts.
                if forward {
                    self.finish_snapshot_batch();
                    self.gap_before_snapshot = false;
                }
                let sample = self.elapsed_ms_u32(now).saturating_sub(client_time_ms);
                self.record_rtt_ms(sample);
            }
            PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot {
                server_tick,
                vehicles,
                ..
            }) => {
                if self.status != ConnectionStatus::Connected {
                    return;
                }
                let fallback_ms = self.render_clock.server_now_ms(now_ms).unwrap_or(0);
                let vehicle_ms = self.server_ms_for_tick(server_tick, fallback_ms);
                let mut count = 0;
                for mut vehicle in vehicles {
                    if !vehicle.net_id.is_valid() {
                        continue;
                    }
                    let deleted = self
                        .removed_vehicles
                        .get(&vehicle.net_id)
                        .is_some_and(|&(gone, _)| (server_tick.wrapping_sub(gone) as i32) <= 0);
                    if deleted {
                        continue;
                    }
                    // A more recent update for B must not invalidate A's latest
                    // driver change, even if they share this older datagram.
                    if self
                        .vehicle_last_seen
                        .get(&vehicle.net_id)
                        .is_some_and(|last| (server_tick.wrapping_sub(last.stamp.tick) as i32) < 0)
                    {
                        // Only the first sync and periodic refresh carry the model.
                        if vehicle.model != 0
                            && let Some(known) = self.vehicles.get_mut(&vehicle.net_id)
                            && known.model == 0
                        {
                            known.model = vehicle.model;
                        }
                        continue;
                    }
                    let exists = self.vehicles.contains_key(&vehicle.net_id);
                    if !exists && self.vehicles.len() >= MAX_CLIENT_VEHICLES {
                        if let Some(victim) = self.select_vehicle_eviction_victim(&vehicle) {
                            self.vehicles.remove(&victim);
                            self.vehicle_last_seen.remove(&victim);
                            self.vehicle_extended.remove(&victim);
                            Self::drop_entity_facets(&mut self.facets, victim);
                            self.entity_owner_epochs.remove(&victim);
                        } else {
                            continue;
                        }
                    }
                    if vehicle.model == 0
                        && let Some(prev) = self.vehicles.get(&vehicle.net_id)
                    {
                        vehicle.model = prev.model;
                    }
                    // Leave and movement travel independently. A later datagram
                    // can carry a newer pose but still list a departed driver.
                    if !self.recently_left.is_empty() || !self.retired_pose_ticks.is_empty() {
                        vehicle
                            .seat_occupants
                            .retain(|&(_, pid)| !self.reject_departed_update(pid, server_tick));
                        if self.reject_departed_update(vehicle.owner, server_tick) {
                            vehicle.owner = PlayerId::NONE;
                        }
                    }
                    let stamp = VehicleStamp {
                        tick: server_tick,
                        server_ms: vehicle_ms,
                    };
                    if let (Some(last), Some(prev)) = (
                        self.vehicle_last_seen.get_mut(&vehicle.net_id),
                        self.vehicles.get(&vehicle.net_id),
                    ) {
                        self.vehicle_motion_overflows +=
                            last.advance(prev, &vehicle, stamp, now) as u64;
                    } else {
                        self.vehicle_last_seen
                            .insert(vehicle.net_id, VehicleReceipt::new(stamp, now));
                    }
                    count += 1;
                    self.vehicles.insert(vehicle.net_id, vehicle);
                }
                if count > 0 {
                    push_bounded_vec(
                        &mut self.pending_world_events,
                        WorldSyncEvent::VehicleSnapshot { server_tick, count },
                        MAX_PENDING_WORLD_EVENTS,
                    );
                }
            }
            PacketPayload::Unreliable(UnreliableMsg::VoiceFrame(frame)) => {
                if !self.receive_voice || self.status != ConnectionStatus::Connected {
                    return;
                }
                if Some(frame.speaker_id) != self.local_player_id
                    && frame.speaker_id.is_valid()
                    && (self
                        .recently_left
                        .get(&frame.speaker_id)
                        .is_none_or(|left| left.allows_voice(&frame))
                        || self.is_call_partner(frame.speaker_id))
                {
                    push_bounded_vec(
                        &mut self.pending_voice_frames,
                        frame,
                        MAX_PENDING_VOICE_FRAMES,
                    );
                }
            }
            PacketPayload::Unreliable(UnreliableMsg::CompactNpcSnapshot {
                server_tick,
                npcs,
                ..
            }) => {
                if self.status != ConnectionStatus::Connected {
                    return;
                }
                for mut npc in npcs {
                    if !npc.net_id.is_valid() {
                        continue;
                    }
                    if let Some(&prev_tick) = self.shared_npc_last_tick.get(&npc.net_id)
                        && server_tick.wrapping_sub(prev_tick) >= 0x8000_0000
                    {
                        continue;
                    }
                    self.shared_npc_last_tick.insert(npc.net_id, server_tick);
                    if let Some(prev) = self.shared_npcs.get(&npc.net_id) {
                        if !npc.owner.is_valid() {
                            npc.owner = prev.owner;
                        }
                        if npc.owner_epoch == 0 {
                            npc.owner_epoch = prev.owner_epoch;
                        }
                        if npc.model == 0 {
                            npc.model = prev.model;
                        }
                    }
                    if npc.owner_epoch != 0 {
                        let cur = self
                            .entity_owner_epochs
                            .get(&npc.net_id)
                            .copied()
                            .unwrap_or(0);
                        if npc.owner_epoch >= cur {
                            self.entity_owner_epochs.insert(npc.net_id, npc.owner_epoch);
                        }
                    }
                    self.shared_npcs.insert(npc.net_id, npc);
                }
            }
            PacketPayload::Unreliable(
                UnreliableMsg::LocalState(_)
                | UnreliableMsg::LocalStateAcked { .. }
                | UnreliableMsg::LocalVehicleState(_)
                | UnreliableMsg::LocalVehicleStateStamped { .. }
                | UnreliableMsg::LocalNpcBatch(_)
                | UnreliableMsg::Facets(_)
                | UnreliableMsg::Keepalive { .. },
            )
            | PacketPayload::AckOnly => {}
        }
    }

    /// Forgets vehicles the server deleted (so the world drops them now, not after the stale
    /// timeout) and remembers them briefly against reordered older snapshots.
    fn drop_removed_vehicles(&mut self, server_tick: u32, ids: &[NetEntityId], now: Instant) {
        self.removed_vehicles
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < CLIENT_VEHICLE_STALE_TTL);
        for &id in ids {
            if self
                .removed_vehicles
                .get(&id)
                .is_some_and(|&(tick, _)| (server_tick.wrapping_sub(tick) as i32) < 0)
            {
                continue;
            }
            // A delayed leave from the old routing bucket must not erase a
            // car already received again in a newer snapshot.
            if self
                .vehicle_last_seen
                .get(&id)
                .is_none_or(|last| (server_tick.wrapping_sub(last.stamp.tick) as i32) >= 0)
            {
                self.vehicles.remove(&id);
                self.vehicle_last_seen.remove(&id);
                self.vehicle_extended.remove(&id);
                Self::drop_entity_facets(&mut self.facets, id);
                self.entity_owner_epochs.remove(&id);
            }
            if self.removed_vehicles.len() < MAX_CLIENT_VEHICLES
                || self.removed_vehicles.contains_key(&id)
            {
                self.removed_vehicles.insert(id, (server_tick, now));
            }
        }
    }

    // A caller draining life events first cannot play pre-death emotes
    // afterwards. Drop only the interrupted actor's earlier queue entries.
    fn discard_pending_emotes(&mut self, player_id: PlayerId) {
        self.pending_world_events.retain(
            |ev| !matches!(ev, WorldSyncEvent::AnimSync(anim) if anim.player_id == player_id),
        );
    }

    fn handle_reliable(
        &mut self,
        msg: ReliableMsg,
        now: Instant,
        now_ms: u64,
        events: &mut Vec<ClientEvent>,
    ) {
        match msg {
            ReliableMsg::Welcome {
                player_id,
                server_info,
                existing_players,
            } => {
                self.status = ConnectionStatus::Connected;
                self.local_player_id = Some(player_id);
                self.server_info = server_info.clone();
                self.pending_reconnect_token = None;
                let max_p = usize::from(server_info.max_players);
                self.state_bags.set_caps(
                    max_p
                        .saturating_mul(32)
                        .max(crate::state_bag::MAX_STATE_BAG_ENTRIES),
                    max_p
                        .saturating_mul(16)
                        .max(crate::state_bag::MAX_CLIENT_STATE_BAG_ENTRIES),
                );
                self.render_clock
                    .set_nominal_interval_ms(self.snapshot_interval_ms() as f32);
                self.last_error = None;
                self.last_ping_sent = now;
                self.recently_left.clear();
                self.retired_pose_ticks.clear();
                // Tell the server which build this is. Servers that predate the event ignore it.
                let build = self.reliable.queue_reliable(
                    ReliableMsg::NetEvent {
                        target: EventTarget::Server,
                        sender_id: player_id,
                        name: EVENT_COMPAT_BUILD.to_owned(),
                        payload: BuildInfo::local().encode(),
                    },
                    now,
                );
                let _ = self.send_packet(&build);
                for peer in existing_players {
                    if peer.player_id != player_id
                        && peer.player_id.is_valid()
                        && (self.remote_players.len() < MAX_REMOTE_PLAYERS
                            || self.remote_players.contains_key(&peer.player_id))
                    {
                        self.remote_players
                            .entry(peer.player_id)
                            .or_insert_with(|| RemotePlayer::from_peer_info(peer));
                    }
                }
                events.push(ClientEvent::Connected {
                    local_player_id: player_id,
                    server_info,
                });
            }
            ReliableMsg::PlayerJoin { player } => {
                if Some(player.player_id) == self.local_player_id || !player.player_id.is_valid() {
                    return;
                }
                if self.remote_players.len() >= MAX_REMOTE_PLAYERS
                    && !self.remote_players.contains_key(&player.player_id)
                {
                    tracing::warn!(
                        player_id = player.player_id.raw(),
                        cap = MAX_REMOTE_PLAYERS,
                        "ignoring PlayerJoin beyond MAX_REMOTE_PLAYERS cap"
                    );
                    return;
                }
                self.recently_left.remove(&player.player_id);
                self.bump_peer_visibility_gen(player.player_id);
                let entry = self
                    .remote_players
                    .entry(player.player_id)
                    .or_insert_with(|| RemotePlayer::from_peer_info(player.clone()));
                entry.nickname = player.nickname.clone();
                if player.ped_model != 0 {
                    entry.ped_model = player.ped_model;
                }
                events.push(ClientEvent::PlayerJoined(player));
            }
            ReliableMsg::PlayerLeave { player_id, reason } => {
                self.bump_peer_visibility_gen(player_id);
                let seen_tick = self
                    .remote_players
                    .remove(&player_id)
                    .and_then(|peer| peer.last_snapshot_tick);
                if let Some(tick) = seen_tick {
                    self.retired_pose_ticks.insert(player_id, tick);
                } else if !self.retired_pose_ticks.contains_key(&player_id)
                    && let Some(tick) = self.highest_observed_server_tick()
                {
                    // Peer left before any pose arrived for this visit: seed the retired
                    // boundary with the highest observed server tick so delayed in-flight
                    // snapshots from the departed visit cannot resurrect after rejoin (S03).
                    self.retired_pose_ticks.insert(player_id, tick);
                }
                self.pending_snapshot_seen.remove(&player_id);
                // The server replays a player's facets when they come back into view.
                self.facets.retain(|(target, _), _| {
                    *target != crate::facet::FacetTarget::Player(player_id)
                });
                // A routing-bucket hop is not a disconnect: the server never replays player bags
                // on return, so keep appearance/health/downed instead of wiping them.
                let departure = if reason == "routing_bucket" {
                    PeerDeparture::RoutingBucket
                } else {
                    self.state_bags.remove_player(player_id);
                    self.pending_bag_deltas
                        .retain(|delta| delta.target != BagTarget::Player(player_id));
                    PeerDeparture::Disconnected
                };
                // A rejoin can arrive before the next game tick drains either queue.
                self.discard_pending_emotes(player_id);
                self.pending_voice_frames
                    .retain(|frame| frame.speaker_id != player_id || departure.allows_voice(frame));
                for veh in self.vehicles.values_mut() {
                    veh.seat_occupants.retain(|&(_, pid)| pid != player_id);
                    if veh.owner == player_id {
                        veh.owner = PlayerId::NONE;
                    }
                }
                if self.recently_left.len() >= MAX_RECENTLY_LEFT
                    && !self.recently_left.contains_key(&player_id)
                    && let Some(&evicted) = self.recently_left.keys().next()
                {
                    self.recently_left.remove(&evicted);
                    self.retired_pose_ticks.remove(&evicted);
                }
                self.recently_left.insert(player_id, departure);
                events.push(ClientEvent::PlayerLeft { player_id, reason });
            }
            ReliableMsg::Disconnect { reason } => {
                let clean_reason = if reason.trim().is_empty() {
                    "Disconnected by server.".to_owned()
                } else {
                    reason
                };
                self.reset_disconnected(Some(clean_reason.clone()));
                events.push(ClientEvent::Disconnected {
                    reason: clean_reason,
                });
            }
            ReliableMsg::SetModel {
                player_id,
                ped_model,
            } => {
                if self.recently_left.contains_key(&player_id) {
                    return;
                }
                if let Some(peer) = self.remote_players.get_mut(&player_id) {
                    peer.ped_model = ped_model;
                }
                self.discard_pending_emotes(player_id);
                events.push(ClientEvent::ModelChanged {
                    player_id,
                    ped_model,
                });
            }
            ReliableMsg::Pong {
                client_time_ms,
                server_time_ms,
                ..
            } => {
                let _ = self.unwrap_server_time_ms(server_time_ms, now_ms);
                let elapsed = self.elapsed_ms_u32(now);
                let sample = elapsed.saturating_sub(client_time_ms);
                self.record_rtt_ms(sample);
            }
            ReliableMsg::Chat {
                sender_id,
                sender_name,
                message,
            } => {
                events.push(ClientEvent::Chat {
                    sender_id,
                    sender_name,
                    message,
                });
            }
            ReliableMsg::NetEvent {
                sender_id,
                name,
                payload,
                target,
            } => {
                if sender_id == PlayerId::SERVER
                    && name == "cta:spawn:ServerRespawn"
                    && matches!(target, EventTarget::Player(id) if Some(id) == self.local_player_id)
                    && let Some(batch) = &mut self.life_batch
                {
                    batch.push(LifeEvent::ScriptSpawn(payload.clone()));
                }
                if name == EVENT_COMPAT_BUILD {
                    // Engine-internal: only the server may describe itself.
                    if sender_id == PlayerId::SERVER {
                        match BuildInfo::decode(&payload) {
                            Ok(info) => {
                                tracing::info!(server_build = %info, "server build descriptor");
                                self.server_build_info = Some(info);
                            }
                            Err(err) => {
                                tracing::debug!(%err, "ignoring malformed server build descriptor");
                            }
                        }
                    }
                    return;
                }
                if name == EVENT_VEHICLE_REMOVED {
                    // Engine-internal: only the server deletes vehicles.
                    if sender_id == PlayerId::SERVER
                        && let Some((tick, ids)) = decode_vehicle_removed(&payload)
                    {
                        self.drop_removed_vehicles(tick, &ids, now);
                    }
                    return;
                }
                if sender_id == PlayerId::SERVER {
                    if name == crate::instance_state::EVENT_INSTANCE_ENV_SYNC {
                        if let Some(frame) =
                            crate::instance_state::InstanceEnvSyncFrame::decode(&payload)
                            && let Some(env) = self.instance_env_fence.apply_fenced_frame(frame)
                        {
                            let env = env.clone();
                            self.world_env = env.clone();
                            push_bounded_vec(
                                &mut self.pending_world_events,
                                WorldSyncEvent::WorldEnvState(env),
                                MAX_PENDING_WORLD_EVENTS,
                            );
                        }
                        return;
                    }
                    if name == crate::instance_state::EVENT_INSTANCE_VAR_SNAPSHOT {
                        if let Some(chunk) =
                            crate::instance_state::InstanceVarSnapshotChunk::decode(&payload)
                        {
                            self.instance_vars.apply_snapshot_chunk(
                                chunk,
                                &mut self.pending_instance_var_changes,
                            );
                            const MAX_PENDING_VAR_CHANGES: usize = 512;
                            if self.pending_instance_var_changes.len() > MAX_PENDING_VAR_CHANGES {
                                let excess =
                                    self.pending_instance_var_changes.len() - MAX_PENDING_VAR_CHANGES;
                                self.pending_instance_var_changes.drain(..excess);
                            }
                        }
                        return;
                    }
                    if name == crate::instance_state::EVENT_INSTANCE_VAR_DELTA {
                        if let Some(batch) =
                            crate::instance_state::InstanceVarDeltaBatch::decode(&payload)
                        {
                            self.instance_vars.apply_delta_batch(
                                batch,
                                &mut self.pending_instance_var_changes,
                            );
                            const MAX_PENDING_VAR_CHANGES: usize = 512;
                            if self.pending_instance_var_changes.len() > MAX_PENDING_VAR_CHANGES {
                                let excess =
                                    self.pending_instance_var_changes.len() - MAX_PENDING_VAR_CHANGES;
                                self.pending_instance_var_changes.drain(..excess);
                            }
                        }
                        return;
                    }
                    if name == crate::instance_state::EVENT_INSTANCE_VAR_CLEAR {
                        if let Some(frame) =
                            crate::instance_state::InstanceVarClearFrame::decode(&payload)
                        {
                            self.instance_vars.apply_clear(
                                frame,
                                &mut self.pending_instance_var_changes,
                            );
                            const MAX_PENDING_VAR_CHANGES: usize = 512;
                            if self.pending_instance_var_changes.len() > MAX_PENDING_VAR_CHANGES {
                                let excess =
                                    self.pending_instance_var_changes.len() - MAX_PENDING_VAR_CHANGES;
                                self.pending_instance_var_changes.drain(..excess);
                            }
                        }
                        return;
                    }
                    if name == crate::presentation::EVENT_PRESENTATION_SYNC {
                        if let Ok(msg) = crate::presentation::PresentationWireMsg::decode(&payload)
                        {
                            let local_ms = self.elapsed_ms_u64(now);
                            self.presentation_player
                                .apply_wire_msg(msg, local_ms, self.poll_gap_ms);
                        }
                        return;
                    }
                    if name == crate::lmp3::EVENT_LMP3_BAG_PRUNE {
                        if let Some(targets) =
                            crate::lmp3::decode_scoped_bag_prune_payload(&payload)
                        {
                            for target in targets {
                                self.state_bags.prune_scoped_target(target);
                                if let BagTarget::Entity(net_id) = target {
                                    self.vehicle_extended.remove(&net_id);
                                    Self::drop_entity_facets(&mut self.facets, net_id);
                                    self.entity_owner_epochs.remove(&net_id);
                                } else if let BagTarget::Player(pid) = target {
                                    self.facets.retain(|(t, _), _| {
                                        *t != crate::facet::FacetTarget::Player(pid)
                                    });
                                }
                            }
                        }
                        return;
                    }
                    if name == crate::lmp3::EVENT_LMP3_OWNERSHIP_EPOCH {
                        if let Some(ev) = crate::lmp3::OwnershipEpochWire::decode(&payload) {
                            let cur = self
                                .entity_owner_epochs
                                .get(&ev.net_id)
                                .copied()
                                .unwrap_or(0);
                            if ev.owner_epoch >= cur {
                                self.entity_owner_epochs.insert(ev.net_id, ev.owner_epoch);
                                if let Some(veh) = self.vehicles.get_mut(&ev.net_id) {
                                    veh.owner = ev.new_owner;
                                }
                                let is_npc = if let Some(npc) = self.shared_npcs.get_mut(&ev.net_id)
                                {
                                    npc.owner = ev.new_owner;
                                    npc.owner_epoch = ev.owner_epoch;
                                    true
                                } else {
                                    !self.vehicles.contains_key(&ev.net_id)
                                };
                                if is_npc {
                                    push_bounded_vec(
                                        &mut self.pending_npc_ownership_transfers,
                                        ev,
                                        MAX_PENDING_WORLD_EVENTS,
                                    );
                                }
                            }
                        }
                        return;
                    }
                    if name == crate::shared_npc::EVENT_LMP3_NPC_ASSIGN {
                        if let Some(assigns) = crate::shared_npc::decode_npc_assignments(&payload) {
                            for assign in assigns {
                                let cur = self
                                    .entity_owner_epochs
                                    .get(&assign.net_id)
                                    .copied()
                                    .unwrap_or(0);
                                if assign.owner_epoch >= cur {
                                    self.entity_owner_epochs
                                        .insert(assign.net_id, assign.owner_epoch);
                                }
                                push_bounded_vec(
                                    &mut self.pending_npc_assignments,
                                    assign,
                                    MAX_PENDING_WORLD_EVENTS,
                                );
                            }
                        }
                        return;
                    }
                    if name == crate::shared_npc::EVENT_LMP3_NPC_DESPAWN {
                        if let Some(ids) = crate::shared_npc::decode_npc_despawns(&payload) {
                            for id in ids {
                                self.shared_npcs.remove(&id);
                                self.shared_npc_last_tick.remove(&id);
                                self.entity_owner_epochs.remove(&id);
                                push_bounded_vec(
                                    &mut self.pending_npc_despawns,
                                    id,
                                    MAX_PENDING_WORLD_EVENTS,
                                );
                            }
                        }
                        return;
                    }
                    if name == crate::script_audio::EVENT_SCRIPT_AUDIO {
                        if let Some(cmd) = crate::script_audio::ScriptAudioCmd::decode(&payload) {
                            push_bounded_vec(
                                &mut self.pending_script_audio,
                                cmd,
                                MAX_PENDING_WORLD_EVENTS,
                            );
                        }
                        return;
                    }
                    if name == crate::shared_npc::EVENT_LMP3_NPC_DAMAGE {
                        if let Some(dmg) = crate::shared_npc::NpcDamageWire::decode(&payload) {
                            push_bounded_vec(
                                &mut self.pending_npc_damage,
                                dmg,
                                MAX_PENDING_WORLD_EVENTS,
                            );
                        }
                        return;
                    }
                    if name == crate::vehicle_shot::EVENT_LMP3_VEHICLE_SHOT {
                        // Only the server forwards hits, after checking them.
                        if sender_id == PlayerId::SERVER
                            && let Some(shot) =
                                crate::vehicle_shot::VehicleShotWire::decode(&payload)
                        {
                            push_bounded_vec(
                                &mut self.pending_vehicle_shots,
                                shot,
                                MAX_PENDING_WORLD_EVENTS,
                            );
                        }
                        return;
                    }
                    if name == crate::vehicle_ext::EVENT_LMP3_VEHICLE_EXT {
                        if let Ok(delta) =
                            crate::vehicle_ext::VehicleExtendedDelta::decode(&payload)
                        {
                            let entry = self
                                .vehicle_extended
                                .entry(delta.net_id)
                                .or_insert_with(|| {
                                    crate::vehicle_ext::VehicleExtendedState::new(delta.net_id)
                                });
                            entry.apply_delta(&delta);
                        }
                        return;
                    }
                    if name == "__americasm:lmp3:ack" {
                        let parsed = crate::lmp3::decode_capability_tlv(&payload)
                            .ok()
                            .or_else(|| {
                                let text = std::str::from_utf8(&payload).ok()?.trim();
                                let bits = if let Some(hex) = text
                                    .strip_prefix("0x")
                                    .or_else(|| text.strip_prefix("0X"))
                                {
                                    u64::from_str_radix(hex, 16).ok()?
                                } else {
                                    text.parse::<u64>().ok()?
                                };
                                Some(crate::lmp3::Lmp3Capabilities::from_bits_truncate(bits))
                            });
                        if let Some(caps) = parsed {
                            self.negotiated_lmp3_caps = caps;
                        }
                    }
                    if name == crate::lmp3::EVENT_LMP3_SERVER_RESTARTING
                        && let Some(notice) = crate::lmp3::ServerRestarting::decode(&payload)
                    {
                        self.last_server_restarting = Some(notice);
                    }
                }
                events.push(ClientEvent::NetEvent {
                    sender_id,
                    name,
                    payload,
                });
            }
            ReliableMsg::StateBagDelta(delta) => self.receive_bag_delta(delta),
            ReliableMsg::Facets(deltas) => self.receive_facets(deltas),
            ReliableMsg::StateBagBatch(deltas) => {
                for delta in deltas {
                    self.receive_bag_delta(delta);
                }
            }
            ReliableMsg::OwnershipTransfer(transfer) => {
                if self.recently_left.contains_key(&transfer.new_owner) {
                    return;
                }
                if let Some(veh) = self.vehicles.get_mut(&transfer.net_id) {
                    veh.owner = transfer.new_owner;
                }
                push_bounded_vec(
                    &mut self.pending_world_events,
                    WorldSyncEvent::OwnershipTransfer(transfer),
                    MAX_PENDING_WORLD_EVENTS,
                );
            }
            ReliableMsg::DamageAck(ack) => {
                if let Some(batch) = &mut self.life_batch {
                    batch.push(LifeEvent::Damage(ack));
                    return;
                }
                push_bounded_vec(
                    &mut self.pending_world_events,
                    WorldSyncEvent::DamageAck(ack),
                    MAX_PENDING_WORLD_EVENTS,
                );
            }
            ReliableMsg::PlayerDied(died) => {
                if let Some(batch) = &mut self.life_batch {
                    let player = died.player_id;
                    batch.push(LifeEvent::Death(died));
                    self.discard_pending_emotes(player);
                    return;
                }
                push_bounded_vec(
                    &mut self.pending_world_events,
                    WorldSyncEvent::PlayerDied(died),
                    MAX_PENDING_WORLD_EVENTS,
                );
            }
            ReliableMsg::ServerRespawn(respawn) => {
                if let Some(batch) = &mut self.life_batch {
                    let player = respawn.player_id;
                    batch.push(LifeEvent::Respawn(respawn));
                    self.discard_pending_emotes(player);
                    return;
                }
                push_bounded_vec(
                    &mut self.pending_world_events,
                    WorldSyncEvent::ServerRespawn(respawn),
                    MAX_PENDING_WORLD_EVENTS,
                );
            }
            ReliableMsg::AnimSync(anim) => {
                if self.recently_left.contains_key(&anim.player_id) {
                    return;
                }
                push_bounded_vec(
                    &mut self.pending_world_events,
                    WorldSyncEvent::AnimSync(anim),
                    MAX_PENDING_WORLD_EVENTS,
                );
            }
            ReliableMsg::DoorState(door) => {
                if self.doors.len() < MAX_CLIENT_DOORS || self.doors.contains_key(&door.door_hash) {
                    self.doors.insert(door.door_hash, door.clone());
                }
                push_bounded_vec(
                    &mut self.pending_world_events,
                    WorldSyncEvent::DoorState(door),
                    MAX_PENDING_WORLD_EVENTS,
                );
            }
            ReliableMsg::WorldEnvState(env) => {
                if self.instance_env_fence.is_fenced() {
                    return;
                }
                let env = self.instance_env_fence.apply_legacy_env(env).clone();
                self.world_env = env.clone();
                push_bounded_vec(
                    &mut self.pending_world_events,
                    WorldSyncEvent::WorldEnvState(env),
                    MAX_PENDING_WORLD_EVENTS,
                );
            }
            ReliableMsg::CharacterResult(res) => {
                if let Some(app) = &res.appearance {
                    self.character = Some(app.clone());
                }
                if res.locked {
                    self.character_locked = true;
                }
                push_bounded_vec(
                    &mut self.pending_world_events,
                    WorldSyncEvent::CharacterResult(res),
                    MAX_PENDING_WORLD_EVENTS,
                );
            }
            ReliableMsg::ResourceManifest(manifest) => {
                const MAX_MANIFEST_RESOURCES: usize = 128;
                const MAX_MANIFEST_FILES_PER_RESOURCE: usize = 1024;
                if manifest.total_chunks == 0 || manifest.chunk_index >= manifest.total_chunks {
                    tracing::warn!(
                        resource = %manifest.resource,
                        chunk_index = manifest.chunk_index,
                        total_chunks = manifest.total_chunks,
                        "dropping malformed ResourceManifest chunk bounds"
                    );
                    return;
                }
                if self.authenticated_manifests.len() >= MAX_MANIFEST_RESOURCES
                    && !self
                        .authenticated_manifests
                        .contains_key(&manifest.resource)
                {
                    return;
                }
                let incoming_meta = ManifestAssemblyMeta {
                    revision: manifest.revision,
                    total_chunks: manifest.total_chunks,
                    blake3_root: manifest.blake3_root,
                };
                if manifest.chunk_index == 0 {
                    // Reject stale downgrades to an older manifest revision for the same resource.
                    if let Some(prev) = self.manifest_meta.get(&manifest.resource)
                        && manifest.revision < prev.revision
                    {
                        return;
                    }
                    self.manifest_meta
                        .insert(manifest.resource.clone(), incoming_meta);
                    let entry = self
                        .authenticated_manifests
                        .entry(manifest.resource)
                        .or_default();
                    entry.clear();
                    for file in manifest.files {
                        if entry.len() < MAX_MANIFEST_FILES_PER_RESOURCE
                            || entry.contains_key(&file.path)
                        {
                            entry.insert(file.path, (file.blake3, file.size));
                        }
                    }
                } else {
                    // Continuation chunk MUST match chunk 0's (revision, total_chunks, blake3_root).
                    let Some(expected_meta) = self.manifest_meta.get(&manifest.resource) else {
                        return;
                    };
                    if *expected_meta != incoming_meta {
                        tracing::warn!(
                            resource = %manifest.resource,
                            chunk_index = manifest.chunk_index,
                            "dropping inconsistent ResourceManifest continuation chunk"
                        );
                        return;
                    }
                    let entry = self
                        .authenticated_manifests
                        .entry(manifest.resource)
                        .or_default();
                    for file in manifest.files {
                        if entry.len() < MAX_MANIFEST_FILES_PER_RESOURCE
                            || entry.contains_key(&file.path)
                        {
                            entry.insert(file.path, (file.blake3, file.size));
                        }
                    }
                }
            }
            ReliableMsg::ForceTeleport(tp) => {
                let payload = format!(
                    r#"{{"x":{:.3},"y":{:.3},"z":{:.3},"heading":{:.4}}}"#,
                    tp.pos[0], tp.pos[1], tp.pos[2], tp.heading
                )
                .into_bytes();
                if let Some(batch) = &mut self.life_batch {
                    batch.push(LifeEvent::Teleport(tp));
                } else {
                    push_bounded_vec(&mut self.pending_force_teleports, tp, 64);
                }
                // Read-only notification: never execute this movement a second time.
                events.push(ClientEvent::NetEvent {
                    sender_id: PlayerId::SERVER,
                    name: "cta:teleported".to_owned(),
                    payload,
                });
            }
            ReliableMsg::Hello { .. }
            | ReliableMsg::Ping { .. }
            | ReliableMsg::WeaponFire(_)
            | ReliableMsg::CharacterCreate(_)
            | ReliableMsg::ShopAppearance(_) => {}
        }
    }

    fn flush_pending_acks(&mut self) {
        while self.reliable.needs_ack() {
            let header = self.reliable.prepare_ack_only_header();
            let packet = Packet { header, payload: PacketPayload::AckOnly };
            if self.try_send_packet(&packet).is_err() {
                break;
            }
            self.reliable.commit_ack(header);
        }
    }

    fn send_packet(&mut self, pkt: &Packet) -> Result<(), TransportError> {
        match self.try_send_packet(pkt) {
            // Preserve the best-effort contract for new traffic. Resends and
            // ACK-only frames need the actual socket result before committing.
            Err(TransportError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            result => result,
        }
    }

    fn try_send_packet(&mut self, pkt: &Packet) -> Result<(), TransportError> {
        encode_packet_into(pkt, &mut self.tx_buf)?;
        let HandshakeState::Established(cipher) = &mut self.handshake else {
            return Err(TransportError::NotConnected);
        };
        cipher.encrypt_into(&self.tx_buf, &mut self.wire_tx_buf)?;
        let (Some(socket), Some(addr)) = (&mut self.socket, self.server_addr) else {
            return Err(TransportError::NotConnected);
        };
        socket.send_to(&self.wire_tx_buf, addr, Instant::now())?;
        self.tx_wire_bytes = self
            .tx_wire_bytes
            .saturating_add(self.wire_tx_buf.len() as u64);
        self.tx_wire_packets = self.tx_wire_packets.saturating_add(1);
        Ok(())
    }

    fn send_wire_bytes(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        let (Some(socket), Some(addr)) = (&mut self.socket, self.server_addr) else {
            return Err(TransportError::NotConnected);
        };
        match socket.send_to(bytes, addr, Instant::now()) {
            Ok(_) => {
                self.tx_wire_bytes = self.tx_wire_bytes.saturating_add(bytes.len() as u64);
                self.tx_wire_packets = self.tx_wire_packets.saturating_add(1);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(TransportError::Io(e)),
        }
    }

    /// A later tick for another peer says nothing about this one's next
    /// visit. An unseen, newer packet cannot be ordered against PlayerLeave.
    fn reject_departed_update(&self, id: PlayerId, tick: u32) -> bool {
        self.recently_left.contains_key(&id)
            || self
                .retired_pose_ticks
                .get(&id)
                .is_some_and(|&last| (tick.wrapping_sub(last) as i32) <= 0)
    }

    fn finish_snapshot_batch(&mut self) {
        if let Some(tick) = self.pending_snapshot_tick.take()
            && !self.pending_snapshot_had_gap
        {
            self.promote_acked_snapshot_tick(tick);
        }
        self.pending_snapshot_seen.clear();
    }

    fn promote_acked_snapshot_tick(&mut self, tick: u32) {
        note_tick_in_window(
            &mut self.last_rx_snapshot_tick,
            &mut self.rx_tick_bits,
            tick,
        );
    }

    fn unwrap_server_time_ms(&mut self, wire_ms: u32, local_now_ms: u64) -> u64 {
        let unwrapped = match self.last_server_time_u32 {
            None => {
                self.last_server_time_u32 = Some(wire_ms);
                self.server_time_epoch_ms = 0;
                u64::from(wire_ms)
            }
            Some(prev) => {
                let diff = wire_ms.wrapping_sub(prev) as i32;
                if diff > 0 {
                    if wire_ms < prev {
                        self.server_time_epoch_ms =
                            self.server_time_epoch_ms.saturating_add(1u64 << 32);
                    }
                    self.last_server_time_u32 = Some(wire_ms);
                    self.server_time_epoch_ms + u64::from(wire_ms)
                } else if wire_ms > prev && self.server_time_epoch_ms >= (1u64 << 32) {
                    // Reordered packet just before a 32-bit epoch rollover.
                    (self.server_time_epoch_ms - (1u64 << 32)) + u64::from(wire_ms)
                } else {
                    self.server_time_epoch_ms + u64::from(wire_ms)
                }
            }
        };
        self.latest_server_time_ms = Some(
            self.latest_server_time_ms
                .map_or(unwrapped, |prev| prev.max(unwrapped)),
        );
        let local_i64 = i64::try_from(local_now_ms).unwrap_or(i64::MAX);
        let server_i64 = i64::try_from(unwrapped).unwrap_or(i64::MAX);
        let sample_offset = local_i64
            .saturating_sub(server_i64)
            .clamp(-MAX_CLOCK_OFFSET_MS, MAX_CLOCK_OFFSET_MS);
        self.server_time_offset_ms = Some(match self.server_time_offset_ms {
            None => sample_offset,
            Some(prev) if sample_offset.abs_diff(prev) > 2000 => sample_offset,
            Some(prev) => prev.saturating_add(sample_offset.saturating_sub(prev) / 8),
        });
        self.render_clock
            .observe_polled(local_now_ms, unwrapped, self.poll_gap_ms);
        self.presentation_player
            .observe_server_clock(local_now_ms, unwrapped, self.poll_gap_ms);
        unwrapped
    }

    fn reset_net_timelines(&mut self) {
        self.render_clock.reset();
        self.tick_times = [None; TICK_TIME_RING];
        self.tick_times_head = 0;
        self.vehicle_motion_overflows = 0;
        self.interp_stats = InterpStats::default();
    }

    /// Server snapshot spacing in ms derived from the advertised tick rate (40 ms at 25 Hz).
    pub fn snapshot_interval_ms(&self) -> u64 {
        match self.server_info.tick_rate_hz {
            0 => crate::interp::DEFAULT_SNAPSHOT_INTERVAL_MS,
            hz => (1000 / u64::from(hz)).clamp(5, 200),
        }
    }

    fn record_tick_time(&mut self, tick: u32, server_ms: u64) {
        if self.tick_times.iter().flatten().any(|&(t, _)| t == tick) {
            return;
        }
        // The server normally sends cars first. A late broadcast followed by
        // a catch-up is not spaced at the nominal tick interval. Repair only
        // the matching tick, once per broadcast even for chunked snapshots.
        for receipt in self.vehicle_last_seen.values_mut() {
            if receipt.stamp.tick == tick {
                receipt.stamp.server_ms = server_ms;
            } else if let Some(earlier) = receipt.earlier.iter_mut().find(|m| m.stamp.tick == tick)
            {
                earlier.stamp.server_ms = server_ms;
            }
        }
        self.tick_times[self.tick_times_head] = Some((tick, server_ms));
        self.tick_times_head = (self.tick_times_head + 1) % TICK_TIME_RING;
    }

    /// Server time (ms) at which `tick` was broadcast: exact when a player snapshot of the same
    /// tick arrived, otherwise projected from the nearest known tick at the nominal rate.
    fn server_ms_for_tick(&self, tick: u32, fallback_ms: u64) -> u64 {
        let interval = self.snapshot_interval_ms() as i64;
        let mut best: Option<(i64, u64)> = None;
        for &(t, ms) in self.tick_times.iter().flatten() {
            let d = tick.wrapping_sub(t) as i32 as i64;
            if d == 0 {
                return ms;
            }
            if best.is_none_or(|(bd, _)| d.abs() < bd.abs()) {
                best = Some((d, ms));
            }
        }
        match best {
            Some((d, ms)) if d.abs() <= 250 => (ms as i64 + d * interval).max(0) as u64,
            Some((d, ms)) if d.abs() <= 10_000 && fallback_ms > 0 => {
                let projected = (ms as i64 + d * interval).max(0) as u64;
                if projected.abs_diff(fallback_ms) <= 500 {
                    projected
                } else {
                    fallback_ms
                }
            }
            _ => fallback_ms,
        }
    }

    /// Server time to render remote entities at this instant (smooth and monotonic). `None`
    /// until the first server-stamped packet arrived.
    pub fn render_server_time_ms(&mut self) -> Option<u64> {
        let local_ms = self.elapsed_ms_u64(Instant::now());
        self.render_clock.render_ms(local_ms)
    }

    /// The render clock (delay, jitter and snap counters).
    pub fn render_clock(&self) -> &RenderClock {
        &self.render_clock
    }

    /// Playback time in ms when poll first published this car update.
    /// Stable for that tick. Interpolators can refine an undisplayed pose
    /// through [`Self::drain_vehicle_motion`].
    pub fn vehicle_server_time_ms(&self, id: NetEntityId) -> Option<u64> {
        self.vehicle_last_seen.get(&id).map(|last| {
            if let Some(ms) = last.published_ms.get() {
                ms
            } else {
                let ms = last.stamp.server_ms;
                if last.polled {
                    last.published_ms.set(Some(ms));
                }
                ms
            }
        })
    }

    /// Interpolation statistics since the last call (extrapolation share, buffer depth).
    pub fn take_interp_stats(&mut self) -> InterpStats {
        std::mem::take(&mut self.interp_stats)
    }

    fn tofu_endpoint_key(&self) -> String {
        if self.server_endpoint_label.is_empty() {
            self.server_addr
                .map(|a| a.to_string())
                .unwrap_or_else(|| "unknown".to_owned())
        } else {
            normalize_server_endpoint(&self.server_endpoint_label).to_ascii_lowercase()
        }
    }

    /// Returns a read-only view of the client's F09 fenced instance environment state.
    pub fn instance_env_fence(&self) -> &crate::instance_state::ClientInstanceEnvFence {
        &self.instance_env_fence
    }

    /// Returns a read-only view of the client's F10 instance-scoped shared variable store.
    pub fn instance_vars(&self) -> &crate::instance_state::ClientInstanceVarStore {
        &self.instance_vars
    }

    /// Drains all accepted F10 instance variable change notifications since the previous call.
    pub fn drain_instance_var_changes(
        &mut self,
    ) -> Vec<crate::instance_state::ClientInstanceVarChange> {
        std::mem::take(&mut self.pending_instance_var_changes)
    }

    /// Returns a read-only view of the F11 synchronized presentation timeline player.
    pub fn presentation_player(&self) -> &crate::presentation::PresentationTimelinePlayer {
        &self.presentation_player
    }

    /// Advances all active F11 synchronized presentations using the transport's monotonic clock.
    pub fn tick_presentations_now(
        &mut self,
        out: &mut Vec<crate::presentation::PresentationFrameEvent>,
    ) {
        let local_ms = self.elapsed_ms_u64(Instant::now());
        self.presentation_player.tick(local_ms, out);
    }

    /// Advances all active F11 synchronized presentations at an explicit `local_ms` timestamp.
    pub fn tick_presentations(
        &mut self,
        local_ms: u64,
        out: &mut Vec<crate::presentation::PresentationFrameEvent>,
    ) {
        self.presentation_player.tick(local_ms, out);
    }

    fn reset_disconnected(&mut self, error: Option<String>) {
        self.socket = None;
        self.server_addr = None;
        self.status = ConnectionStatus::Disconnected;
        self.local_player_id = None;
        self.server_info = ServerInfo::default();
        self.server_build_info = None;
        self.authenticated_server_ed_pub = None;
        self.pinned_server_ed_pub = None;
        self.server_endpoint_label.clear();
        self.handshake = HandshakeState::Idle;
        self.reliable.reset();
        self.script_backlog.clear();
        self.script_backlog_bytes = 0;
        self.script_backlog_warned = false;
        self.remote_players.clear();
        self.recently_left.clear();
        self.retired_pose_ticks.clear();
        self.peer_visibility_gen.clear();
        self.last_local_pos = [0.0; 3];
        self.state_bags.clear();
        self.pending_bag_deltas.clear();
        self.vehicles.clear();
        self.vehicle_last_seen.clear();
        self.removed_vehicles.clear();
        self.negotiated_lmp3_caps = crate::lmp3::Lmp3Capabilities::NONE;
        self.entity_owner_epochs.clear();
        self.vehicle_extended.clear();
        self.facets.clear();
        self.facet_rev = self.facet_rev.wrapping_add(1);
        self.shared_npcs.clear();
        self.shared_npc_last_tick.clear();
        self.pending_npc_assignments.clear();
        self.pending_npc_despawns.clear();
        self.pending_npc_damage.clear();
        self.pending_vehicle_shots.clear();
        self.pending_script_audio.clear();
        self.pending_npc_ownership_transfers.clear();
        self.rx_wire_bytes = 0;
        self.rx_wire_packets = 0;
        self.tx_wire_bytes = 0;
        self.tx_wire_packets = 0;
        self.replay_window_drops = 0;
        self.doors.clear();
        self.world_env = WorldEnvState::default();
        self.instance_env_fence.reset();
        self.instance_vars.reset();
        self.pending_instance_var_changes.clear();
        self.presentation_player.reset();
        self.character = None;
        self.character_locked = false;
        self.pending_world_events.clear();
        self.pending_voice_frames.clear();
        self.authenticated_manifests.clear();
        self.manifest_meta.clear();
        self.pending_force_teleports.clear();
        self.life_batch = None;
        self.last_rx_snapshot_tick = 0;
        self.rx_tick_bits = 0;
        self.first_unreliable_seq = 0;
        self.seen_unreliable_seq = 0;
        self.seen_unreliable_bits = 0;
        self.gap_before_snapshot = false;
        self.pending_snapshot_tick = None;
        self.pending_snapshot_seen.clear();
        self.pending_snapshot_had_gap = false;
        self.last_server_time_u32 = None;
        self.server_time_epoch_ms = 0;
        self.latest_server_time_ms = None;
        self.server_time_offset_ms = None;
        self.reset_net_timelines();
        self.rtt_ms = 0;
        self.rx_window_packets = 0;
        self.rx_packets_per_sec = 0;
        self.last_error = error;
    }

    fn record_rtt_ms(&mut self, sample_ms: u32) {
        if self.rtt_ms == 0 {
            self.rtt_ms = sample_ms;
        } else {
            self.rtt_ms = (self.rtt_ms.saturating_mul(3).saturating_add(sample_ms)) / 4;
        }
        self.presentation_player.observe_rtt_ms(self.rtt_ms);
    }

    fn elapsed_ms_u64(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.started_at).as_millis() as u64
    }

    fn elapsed_ms_u32(&self, now: Instant) -> u32 {
        self.elapsed_ms_u64(now) as u32
    }
}

/// Marks `tick` in a 64-tick window whose bit `n` stands for tick `*newest - n`.
/// Share (%) of the numbered packets from `first_seq` to `newest_seq` (at most the last 64) that
/// are missing from `bits` (bit `n`: packet `newest_seq - n` arrived). `0.0` below 4 packets.
fn unreliable_loss_pct(first_seq: u32, newest_seq: u32, bits: u64) -> f32 {
    if first_seq == 0 || newest_seq == 0 {
        return 0.0;
    }
    let span = newest_seq.wrapping_sub(first_seq).saturating_add(1);
    if span < 4 {
        return 0.0;
    }
    let window = (span as usize).min(64);
    let mask = if window >= 64 {
        u64::MAX
    } else {
        (1u64 << window) - 1
    };
    let lost = window.saturating_sub((bits & mask).count_ones() as usize);
    ((lost as f32) * 100.0 / (window as f32)).clamp(0.0, 100.0)
}

fn note_tick_in_window(newest: &mut u32, bits: &mut u64, tick: u32) {
    if tick == 0 {
        return;
    }
    if *newest == 0 {
        *newest = tick;
        *bits = 1;
        return;
    }
    let d = tick.wrapping_sub(*newest) as i32;
    if d > 0 {
        *bits = if d >= 64 { 0 } else { *bits << d } | 1;
        *newest = tick;
    } else if d > -64 {
        *bits |= 1u64 << d.unsigned_abs();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn standing_peers_between_heartbeats_are_not_dead_reckoning() {
        use super::dead_reckoned_ms;
        // Walking peer, render 80 ms past its newest snapshot: dead reckoning.
        assert_eq!(dead_reckoned_ms(1_080, 1_000, [1.4, 0.0, 0.0]), Some(80));
        // Standing peer 500 ms after its last idle heartbeat: just holding still.
        assert_eq!(dead_reckoned_ms(1_500, 1_000, [0.0, 0.05, 0.0]), None);
        // Interpolating inside the buffer.
        assert_eq!(dead_reckoned_ms(990, 1_000, [5.0, 0.0, 0.0]), None);
    }

    use super::*;
    use crate::types::{PacketHeader, header_flags};

    #[test]
    fn loss_counts_missing_packets_not_ticks_the_server_skipped() {
        let mut c = ClientTransport::new();
        c.status = ConnectionStatus::Connected;
        // An idle peer: the server sends one packet every ~15 ticks, numbered 1, 2, 3, ...
        // Every one of them arrived, so nothing was lost however many ticks passed.
        for seq in 1..=40 {
            c.note_unreliable_rx(seq);
        }
        assert_eq!(c.packet_loss_pct(), 0.0);
        // One packet of the next 24 never arrives, one arrives late (out of order).
        for seq in (41..=64).filter(|&s| s != 50 && s != 60) {
            c.note_unreliable_rx(seq);
        }
        c.note_unreliable_rx(60);
        let loss = c.packet_loss_pct();
        assert!((loss - 100.0 / 64.0).abs() < 1e-4, "{loss}");
        // Too few packets yet, or disconnected: no figure.
        let mut fresh = ClientTransport::new();
        fresh.status = ConnectionStatus::Connected;
        fresh.note_unreliable_rx(7);
        fresh.note_unreliable_rx(9);
        assert_eq!(fresh.packet_loss_pct(), 0.0);
        c.status = ConnectionStatus::Disconnected;
        assert_eq!(c.packet_loss_pct(), 0.0);
    }

    #[test]
    fn rx_tick_bits_shift_and_set_on_promote() {
        let mut c = ClientTransport::new();
        c.promote_acked_snapshot_tick(100);
        assert_eq!((c.last_rx_snapshot_tick, c.rx_tick_bits), (100, 1));
        c.promote_acked_snapshot_tick(103);
        assert_eq!(c.rx_tick_bits, 0b1001);
        c.promote_acked_snapshot_tick(101);
        assert_eq!(c.rx_tick_bits, 0b1101);
        c.promote_acked_snapshot_tick(103 - 64);
        assert_eq!(c.rx_tick_bits, 0b1101, "tick outside 64 window is ignored");
        c.promote_acked_snapshot_tick(103 + 64);
        assert_eq!((c.last_rx_snapshot_tick, c.rx_tick_bits), (167, 1));
    }

    fn connected_client_with_peers(peers: &[u16]) -> ClientTransport {
        let mut client = ClientTransport::new();
        let now = Instant::now();
        let mut events = Vec::new();
        let existing_players = peers
            .iter()
            .map(|&id| PeerInfo {
                player_id: PlayerId(id),
                nickname: format!("Peer-{id}"),
                ped_model: 0x1234,
            })
            .collect();
        client.handle_reliable(
            ReliableMsg::Welcome {
                player_id: PlayerId(1),
                server_info: ServerInfo::default(),
                existing_players,
            },
            now,
            100,
            &mut events,
        );
        client
    }

    fn make_state(id: u16, seq: u32, x: f32) -> PlayerState {
        PlayerState {
            player_id: PlayerId(id),
            seq,
            tick_ms: 1000 + seq * 40,
            pos: [x, 0.0, 10.0],
            heading: 0.0,
            vel: [0.0, 0.0, 0.0],
            ped_model: 0x1234,
            weapon_hash: 0,
            flags: 0,
            veh_net_id: NetEntityId::NONE,
            veh_model: 0,
            veh_pos: [0.0; 3],
            veh_heading: 0.0,
            seat_idx: -1,
        }
    }

    #[test]
    fn ped_and_vehicle_sampling_share_a_frame_even_when_work_between_them_stalls() {
        let mut client = connected_client_with_peers(&[2, 3]);
        let peer = client.remote_players.get_mut(&PlayerId(2)).unwrap();
        peer.push_snapshot_with_server_time(make_state(2, 1, 0.), 100, 5_000);
        peer.push_snapshot_with_server_time(make_state(2, 2, 2.), 140, 5_040);
        // The script chose this frame before performing UI or resource work.
        // Sampling at the current clock again would give a different position.
        client.render_clock.observe(0, 5_500);
        let mut seen = Vec::new();
        client.sample_remote_players_at(Some(5_020), |id, st, peer| {
            seen.push((id, st.pos[0], peer.latest_server_time_ms()));
        });
        assert_eq!(seen, vec![(PlayerId(2), 1., 5_040)]);
        assert_eq!(client.take_interp_stats().samples, 1);
        assert_eq!(client.take_interp_stats().samples, 0);
    }

    #[test]
    fn disabled_voice_drops_pending_and_new_audio_without_suppressing_fresh_speech() {
        let now = Instant::now();
        let mut events = Vec::new();
        let mut client = connected_client_with_peers(&[2]);
        let mut sender = ReliableChannel::new();
        let mut send = |client: &mut ClientTransport, seq| {
            let frame = VoiceFrame {
                speaker_id: PlayerId(2),
                seq,
                codec_id: 2,
                sample_rate: 16_000,
                channels: 1,
                range: crate::VoiceRange::Normal,
                radio_freq: if seq % 2 == 0 { 42 } else { 0 },
                data: vec![1; 16],
            };
            let packet = sender.build_unreliable(UnreliableMsg::VoiceFrame(frame));
            client.handle_packet(packet, now, u64::from(seq), &mut events);
        };
        send(&mut client, 1);
        assert_eq!(client.pending_voice_frames.len(), 1);
        client.set_voice_reception(false);
        assert!(
            client.pending_voice_frames.is_empty(),
            "queued before disabling"
        );
        for seq in 2..=301 {
            send(&mut client, seq);
        }
        assert!(
            client.pending_voice_frames.is_empty(),
            "queued during silence"
        );
        client.set_voice_reception(true);
        assert!(client.drain_voice_frames().is_empty());
        send(&mut client, 302);
        client.set_voice_reception(true);
        send(&mut client, 303);
        let seqs: Vec<_> = client.drain_voice_frames().iter().map(|f| f.seq).collect();
        assert_eq!(seqs, [302, 303], "new speech on either route");
    }

    #[test]
    fn peer_departure_preserves_only_cross_bucket_radio_and_the_new_occupant() {
        for reason in ["quit", "routing_bucket"] {
            let mut client = connected_client_with_peers(&[2, 3]);
            let now = Instant::now();
            let mut events = Vec::new();
            let mut sender = ReliableChannel::new();
            let mut packet = |id, seq, radio_freq| {
                sender.build_unreliable(UnreliableMsg::VoiceFrame(VoiceFrame {
                    speaker_id: PlayerId(id),
                    seq,
                    codec_id: 2,
                    sample_rate: 16_000,
                    channels: 1,
                    range: crate::VoiceRange::Normal,
                    radio_freq,
                    data: vec![1; 16],
                }))
            };
            client.handle_packet(packet(2, 1, 0), now, 101, &mut events);
            client.handle_packet(packet(3, 5, 0), now, 102, &mut events);
            client.handle_packet(packet(2, 2, 42), now, 103, &mut events);
            client.handle_reliable(
                ReliableMsg::PlayerLeave {
                    player_id: PlayerId(2),
                    reason: reason.into(),
                },
                now,
                104,
                &mut events,
            );
            client.handle_packet(packet(2, 3, 0), now, 105, &mut events);
            client.handle_packet(packet(2, 4, 42), now, 106, &mut events);
            client.handle_reliable(
                ReliableMsg::PlayerJoin {
                    player: PeerInfo {
                        player_id: PlayerId(2),
                        nickname: "Back".into(),
                        ped_model: 0x1234,
                    },
                },
                now,
                107,
                &mut events,
            );
            client.handle_packet(packet(2, 6, 0), now, 108, &mut events);
            let accepted: Vec<_> = client.drain_voice_frames().iter().map(|f| f.seq).collect();
            let expected = if reason == "routing_bucket" {
                vec![5, 2, 4, 6]
            } else {
                vec![5, 6]
            };
            assert_eq!(accepted, expected, "{reason}");
        }
    }

    #[test]
    fn life_order_only_post_boundary_emotes_survive_a_split_drain() {
        let now = Instant::now();
        let emote = |id, clip_hash| {
            ReliableMsg::AnimSync(AnimSync {
                player_id: PlayerId(id),
                dict_hash: 3,
                clip_hash,
                phase: 0.,
                speed: 1.,
                flags: 0,
            })
        };
        let died = ReliableMsg::PlayerDied(PlayerDied {
            player_id: PlayerId(2),
            killer_id: None,
            weapon_hash: 0,
            pos: [0.; 3],
        });
        let revived = ReliableMsg::ServerRespawn(ServerRespawn {
            player_id: PlayerId(2),
            pos: [1., 2., 3.],
            heading: 0.,
            ped_model: 9,
            health: 100.,
        });
        for boundary in [
            vec![died.clone()],
            vec![revived.clone()],
            vec![died, revived],
        ] {
            let mut client = connected_client_with_peers(&[2, 3]);
            let (_, life) = client.collect_life_events(|client| {
                let mut events = Vec::new();
                client.handle_reliable(emote(2, 10), now, 101, &mut events);
                client.handle_reliable(emote(3, 11), now, 102, &mut events);
                for msg in &boundary {
                    client.handle_reliable(msg.clone(), now, 103, &mut events);
                }
                client.handle_reliable(emote(2, 12), now, 104, &mut events);
            });
            assert_eq!(life.len(), boundary.len());
            let clips: Vec<_> = client
                .drain_world_events()
                .into_iter()
                .filter_map(|ev| match ev {
                    WorldSyncEvent::AnimSync(anim) => Some((anim.player_id, anim.clip_hash)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                clips,
                [(PlayerId(3), 11), (PlayerId(2), 12)],
                "{boundary:?}"
            );
        }
    }

    #[test]
    fn life_order_a_single_world_drain_keeps_original_emote_order() {
        let mut client = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();
        let emote = AnimSync {
            player_id: PlayerId(2),
            dict_hash: 3,
            clip_hash: 10,
            phase: 0.,
            speed: 1.,
            flags: 0,
        };
        let died = PlayerDied {
            player_id: PlayerId(2),
            killer_id: None,
            weapon_hash: 0,
            pos: [0.; 3],
        };
        client.handle_reliable(ReliableMsg::AnimSync(emote.clone()), now, 101, &mut events);
        client.handle_reliable(ReliableMsg::PlayerDied(died.clone()), now, 102, &mut events);
        assert_eq!(
            client.drain_world_events(),
            [
                WorldSyncEvent::AnimSync(emote),
                WorldSyncEvent::PlayerDied(died)
            ]
        );
    }

    #[test]
    fn peer_departure_drops_an_emote_queued_before_slot_reuse() {
        let mut client = connected_client_with_peers(&[2, 3]);
        let now = Instant::now();
        let mut events = Vec::new();
        let emote = |id, clip_hash| {
            ReliableMsg::AnimSync(AnimSync {
                player_id: PlayerId(id),
                dict_hash: 3,
                clip_hash,
                phase: 0.,
                speed: 1.,
                flags: 0,
            })
        };
        client.handle_reliable(emote(2, 10), now, 100, &mut events);
        client.handle_reliable(emote(3, 11), now, 101, &mut events);
        client.handle_reliable(
            ReliableMsg::PlayerLeave {
                player_id: PlayerId(2),
                reason: "routing_bucket".into(),
            },
            now,
            102,
            &mut events,
        );
        client.handle_reliable(
            ReliableMsg::PlayerJoin {
                player: PeerInfo {
                    player_id: PlayerId(2),
                    nickname: "Back".into(),
                    ped_model: 0x1234,
                },
            },
            now,
            103,
            &mut events,
        );
        client.handle_reliable(emote(2, 12), now, 104, &mut events);
        let clips: Vec<_> = client
            .drain_world_events()
            .into_iter()
            .filter_map(|ev| {
                if let WorldSyncEvent::AnimSync(anim) = ev {
                    Some(anim.clip_hash)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(clips, [11, 12]);
    }

    #[test]
    fn model_change_discards_pre_swap_emotes_and_ignores_departed_peers() {
        let now = Instant::now();
        let mut client = connected_client_with_peers(&[2, 3]);
        let mut events = Vec::new();
        let emote = |id, clip| {
            ReliableMsg::AnimSync(AnimSync {
                player_id: PlayerId(id),
                dict_hash: 1,
                clip_hash: clip,
                phase: 0.,
                speed: 1.,
                flags: 0,
            })
        };
        client.handle_reliable(emote(2, 10), now, 100, &mut events);
        client.handle_reliable(emote(3, 11), now, 101, &mut events);
        client.handle_reliable(
            ReliableMsg::SetModel {
                player_id: PlayerId(2),
                ped_model: 0x2222,
            },
            now,
            102,
            &mut events,
        );
        client.handle_reliable(emote(2, 12), now, 103, &mut events);
        let clips: Vec<_> = client
            .drain_world_events()
            .into_iter()
            .filter_map(|ev| match ev {
                WorldSyncEvent::AnimSync(anim) => Some((anim.player_id, anim.clip_hash)),
                _ => None,
            })
            .collect();
        assert_eq!(clips, [(PlayerId(3), 11), (PlayerId(2), 12)]);
        assert_eq!(client.remote_player(PlayerId(2)).unwrap().ped_model, 0x2222);

        // Departed peer must ignore late SetModel until rejoin.
        events.clear();
        client.handle_reliable(
            ReliableMsg::PlayerLeave {
                player_id: PlayerId(2),
                reason: "quit".into(),
            },
            now,
            104,
            &mut events,
        );
        events.clear();
        client.handle_reliable(
            ReliableMsg::SetModel {
                player_id: PlayerId(2),
                ped_model: 0x3333,
            },
            now,
            105,
            &mut events,
        );
        assert!(
            !events
                .iter()
                .any(|ev| matches!(ev, ClientEvent::ModelChanged { player_id, .. } if *player_id == PlayerId(2))),
            "stale SetModel leaked for departed peer: {events:?}"
        );
    }

    #[test]
    fn departed_peer_anim_sync_is_dropped_until_rejoin() {
        let now = Instant::now();
        for reason in ["quit", "routing_bucket"] {
            let mut client = connected_client_with_peers(&[2, 3]);
            let mut events = Vec::new();
            let emote = |id, clip| {
                ReliableMsg::AnimSync(AnimSync {
                    player_id: PlayerId(id),
                    dict_hash: 1,
                    clip_hash: clip,
                    phase: 0.,
                    speed: 1.,
                    flags: 0,
                })
            };
            client.handle_reliable(
                ReliableMsg::PlayerLeave {
                    player_id: PlayerId(2),
                    reason: reason.into(),
                },
                now,
                100,
                &mut events,
            );
            client.handle_reliable(emote(2, 20), now, 101, &mut events);
            client.handle_reliable(emote(3, 21), now, 102, &mut events);
            let before_rejoin: Vec<_> = client
                .drain_world_events()
                .into_iter()
                .filter_map(|ev| match ev {
                    WorldSyncEvent::AnimSync(anim) => Some((anim.player_id, anim.clip_hash)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                before_rejoin,
                [(PlayerId(3), 21)],
                "departed peer AnimSync leaked ({reason})"
            );
            client.handle_reliable(
                ReliableMsg::PlayerJoin {
                    player: PeerInfo {
                        player_id: PlayerId(2),
                        nickname: "Back".into(),
                        ped_model: 0x1234,
                    },
                },
                now,
                103,
                &mut events,
            );
            client.handle_reliable(emote(2, 22), now, 104, &mut events);
            let after_rejoin: Vec<_> = client
                .drain_world_events()
                .into_iter()
                .filter_map(|ev| match ev {
                    WorldSyncEvent::AnimSync(anim) => Some((anim.player_id, anim.clip_hash)),
                    _ => None,
                })
                .collect();
            assert_eq!(after_rejoin, [(PlayerId(2), 22)], "{reason}");
        }
    }

    fn compact_peer_pose(id: u16, tick: u32, datagram: u32, x: f32) -> Packet {
        let header = vehicle_update(datagram, vec![]).header;
        let mut buf = vec![];
        let offset = crate::codec::begin_compact_state_snapshot(
            header,
            tick,
            tick.wrapping_mul(40),
            &mut buf,
        );
        crate::codec::append_compact_player_state_wire(&make_state(id, 1, x), true, true, &mut buf)
            .unwrap();
        crate::codec::finish_compact_snapshot_packet(&mut buf, offset, 1);
        crate::codec::decode_packet(&buf).unwrap()
    }

    #[test]
    fn compact_pose_order_treats_zero_as_a_publication_tick() {
        let now = Instant::now();
        for (latest, stale) in [(0, u32::MAX - 2), (2, 0), (0, 0)] {
            let mut c = connected_client_with_peers(&[2]);
            let mut ev = Vec::new();
            c.handle_packet(compact_peer_pose(2, latest, 4, 90.), now, 100, &mut ev);
            c.handle_packet(compact_peer_pose(2, stale, 3, 11.), now, 150, &mut ev);
            let peer = c.remote_player(PlayerId(2)).unwrap();
            assert_eq!(
                peer.latest_state().unwrap().pos[0],
                90.,
                "latest {latest} stale {stale}"
            );
            assert_eq!(peer.snapshot_count(), 1);
            assert_eq!(peer.last_recv_ms, 100);
            c.handle_packet(compact_peer_pose(2, latest + 1, 5, 95.), now, 190, &mut ev);
            assert_eq!(
                c.remote_player(PlayerId(2))
                    .unwrap()
                    .latest_state()
                    .unwrap()
                    .pos[0],
                95.
            );
        }
        let mut c = connected_client_with_peers(&[2]);
        for (datagram, tick, x) in [(1, u32::MAX, 9.), (2, 0, 10.), (3, 1, 11.)] {
            c.handle_packet(
                compact_peer_pose(2, tick, datagram, x),
                now,
                u64::from(datagram) * 40,
                &mut vec![],
            );
            assert_eq!(
                c.remote_player(PlayerId(2))
                    .unwrap()
                    .latest_state()
                    .unwrap()
                    .pos[0],
                x
            );
        }
    }

    fn peer_two_returns(c: &mut ClientTransport, reason: &str, now: Instant) {
        let mut events = Vec::new();
        c.handle_reliable(
            ReliableMsg::PlayerLeave {
                player_id: PlayerId(2),
                reason: reason.into(),
            },
            now,
            130,
            &mut events,
        );
        c.handle_reliable(
            ReliableMsg::PlayerJoin {
                player: PeerInfo {
                    player_id: PlayerId(2),
                    nickname: "Back".into(),
                    ped_model: 0x1234,
                },
            },
            now,
            140,
            &mut events,
        );
    }

    #[test]
    fn returning_peer_rejects_an_old_pose_without_discarding_another_players_tick() {
        let now = Instant::now();
        for reason in ["routing_bucket", "quit"] {
            for (known, stale, fresh) in [
                (100, 99, 103u32),
                (100, 100, 103),
                (0, u32::MAX, 1),
                (u32::MAX, u32::MAX, 0),
            ] {
                let mut c = connected_client_with_peers(&[2, 3]);
                let mut ev = Vec::new();
                c.handle_packet(compact_peer_pose(2, known, 2, 12.), now, 100, &mut ev);
                let newer = fresh.wrapping_add(1);
                c.handle_packet(compact_peer_pose(3, newer, 5, 23.), now, 110, &mut ev);
                peer_two_returns(&mut c, reason, now);
                peer_two_returns(&mut c, reason, now);
                c.handle_packet(compact_peer_pose(2, stale, 1, 11.), now, 150, &mut ev);
                let peer = c.remote_player(PlayerId(2)).unwrap();
                assert!(
                    peer.latest_state().is_none(),
                    "{reason}: tick {stale} seeded a new visit after {known}"
                );
                c.handle_packet(compact_peer_pose(2, fresh, 4, 90.), now, 160, &mut ev);
                let peer = c.remote_player(PlayerId(2)).unwrap();
                assert_eq!(peer.snapshot_count(), 1);
                assert_eq!(peer.latest_state().unwrap().pos[0], 90.);
                assert_eq!(
                    c.remote_player(PlayerId(3))
                        .unwrap()
                        .latest_state()
                        .unwrap()
                        .pos[0],
                    23.
                );
            }
        }
    }

    #[test]
    fn returning_peer_rejects_old_car_claims_without_dropping_the_other_riders() {
        let now = Instant::now();
        let mut c = connected_client_with_peers(&[2, 3]);
        let mut ev = Vec::new();
        let pid = PlayerId(2);
        let vid = NetEntityId(9);
        let car = VehicleState {
            net_id: vid,
            owner: pid,
            seat_occupants: vec![(0, pid), (1, PlayerId(3))],
            ..Default::default()
        };
        c.handle_packet(compact_peer_pose(2, 100, 4, 12.), now, 100, &mut ev);
        peer_two_returns(&mut c, "routing_bucket", now);
        c.handle_packet(vehicle_update(100, vec![car.clone()]), now, 150, &mut ev);
        assert_eq!(c.vehicles()[&vid].owner, PlayerId::NONE);
        assert_eq!(c.vehicles()[&vid].seat_occupants, [(1, PlayerId(3))]);
        assert_eq!(other_seats(&c, vid), [1]);
        c.handle_packet(vehicle_update(102, vec![car.clone()]), now, 160, &mut ev);
        assert_eq!(c.vehicles()[&vid], car);
    }

    #[test]
    fn returning_peer_history_is_bounded_and_stays_with_its_connection() {
        let now = Instant::now();
        let mut c = connected_client_with_peers(&[2]);
        let mut events = Vec::new();
        c.handle_packet(compact_peer_pose(2, 100, 1, 21.), now, 100, &mut events);
        peer_two_returns(&mut c, "routing_bucket", now);
        for n in 3..(MAX_RECENTLY_LEFT + 9) {
            let id = u16::try_from(n).unwrap();
            let player_id = PlayerId(id);
            events.clear();
            c.handle_reliable(
                ReliableMsg::PlayerJoin {
                    player: PeerInfo {
                        player_id,
                        nickname: "Temp".into(),
                        ped_model: 0x1234,
                    },
                },
                now,
                150,
                &mut events,
            );
            c.handle_packet(
                compact_peer_pose(id, 120, u32::from(id), 11.),
                now,
                160,
                &mut events,
            );
            c.handle_reliable(
                ReliableMsg::PlayerLeave {
                    player_id,
                    reason: "quit".into(),
                },
                now,
                170,
                &mut events,
            );
        }
        assert_eq!(c.recently_left.len(), MAX_RECENTLY_LEFT);
        assert_eq!(c.retired_pose_ticks.len(), MAX_RECENTLY_LEFT + 1);
        assert!(c.reject_departed_update(PlayerId(2), 100));
        assert!(!c.reject_departed_update(PlayerId(2), 101));
        c.reset_disconnected(None);
        assert!(!c.reject_departed_update(PlayerId(2), 1));
        assert!(c.retired_pose_ticks.is_empty());
    }

    #[test]
    fn p0_10_late_snapshot_after_player_leave_does_not_resurrect_ghost() {
        let mut client = connected_client_with_peers(&[2, 3]);
        let now = Instant::now();
        let mut events = Vec::new();

        // Player 2 leaves cleanly.
        client.handle_reliable(
            ReliableMsg::PlayerLeave {
                player_id: PlayerId(2),
                reason: "quit".to_owned(),
            },
            now,
            200,
            &mut events,
        );
        assert!(client.remote_player(PlayerId(2)).is_none());

        // Late unreliable snapshot still carrying Player 2 and an unknown Player 99 must NOT resurrect/insert them.
        let pkt = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::UNRELIABLE,
                seq: 1,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick: 10,
                server_time_ms: 400,
                states: vec![
                    make_state(2, 1, 5.0),
                    make_state(99, 1, 5.0),
                    make_state(3, 1, 8.0),
                ],
            }),
        };
        client.handle_packet(pkt, now, 210, &mut events);
        assert!(client.remote_player(PlayerId(2)).is_none());
        assert!(client.remote_player(PlayerId(99)).is_none());
        assert!(client.remote_player(PlayerId(3)).is_some());

        // If Player 2 later joins again via reliable PlayerJoin, snapshots resume normally.
        client.handle_reliable(
            ReliableMsg::PlayerJoin {
                player: PeerInfo {
                    player_id: PlayerId(2),
                    nickname: "Peer-2-Rejoined".to_owned(),
                    ped_model: 0x5678,
                },
            },
            now,
            300,
            &mut events,
        );
        let pkt2 = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::UNRELIABLE,
                seq: 2,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick: 11,
                server_time_ms: 440,
                states: vec![make_state(2, 2, 12.0)],
            }),
        };
        client.handle_packet(pkt2, now, 310, &mut events);
        assert_eq!(
            client
                .remote_player(PlayerId(2))
                .and_then(|rp| rp.latest_state())
                .map(|s| s.pos[0]),
            Some(12.0)
        );
    }

    #[test]
    fn only_complete_snapshot_ticks_enter_the_ack_window() {
        let chunk = |seq, tick, id| {
            let mut packet = seat_peer_packet(tick, id, tick, -1);
            packet.header.seq = seq;
            packet
        };
        let keepalive = |seq| {
            let mut packet = vehicle_update(seq, vec![]);
            packet.payload = PacketPayload::Unreliable(UnreliableMsg::KeepaliveAck {
                nonce: 1,
                client_time_ms: 0,
                server_time_ms: 100,
            });
            packet
        };
        let now = Instant::now();
        for lost in 4..=6 {
            for reordered in [false, true] {
                let mut client = connected_client_with_peers(&[2, 3, 4]);
                let mut events = Vec::new();
                for (seq, id) in [(1, 2), (2, 3), (3, 4)] {
                    client.handle_packet(chunk(seq, 1, id), now, 100, &mut events);
                }
                assert_eq!(client.last_rx_snapshot_tick(), 1);
                if reordered {
                    client.handle_packet(vehicle_update(7, vec![]), now, 140, &mut events);
                }
                for (seq, id) in [(4, 2), (5, 3), (6, 4)] {
                    if seq != lost {
                        client.handle_packet(chunk(seq, 2, id), now, 140, &mut events);
                    }
                }
                if !reordered {
                    client.handle_packet(vehicle_update(7, vec![]), now, 140, &mut events);
                }
                client.handle_packet(keepalive(8), now, 150, &mut events);
                assert_eq!(
                    client.last_rx_snapshot_tick(),
                    1,
                    "lost seq {lost}, reordered {reordered}"
                );
                // A later intact sparse tick still advances the window without filling the hole.
                client.handle_packet(chunk(9, 3, 2), now, 180, &mut events);
                client.handle_packet(keepalive(10), now, 190, &mut events);
                assert_eq!(
                    (client.last_rx_snapshot_tick(), client.rx_tick_bits),
                    (3, 0b101)
                );
            }
        }

        // A vehicle can expose the missing first packet before the remaining player chunk.
        let mut client = connected_client_with_peers(&[2, 3]);
        let mut events = Vec::new();
        client.handle_packet(vehicle_update(2, vec![]), now, 100, &mut events);
        client.handle_packet(chunk(3, 1, 3), now, 100, &mut events);
        client.handle_packet(keepalive(4), now, 110, &mut events);
        assert_eq!(client.last_rx_snapshot_tick(), 0);
    }

    #[test]
    fn a_pose_arriving_before_player_join_is_not_a_received_baseline() {
        let now = Instant::now();
        let mut client = connected_client_with_peers(&[2]);
        let mut events = Vec::new();
        client.handle_packet(seat_peer_packet(1, 3, 1, -1), now, 100, &mut events);
        client.handle_packet(seat_peer_packet(2, 2, 2, -1), now, 140, &mut events);
        assert_eq!(client.last_rx_snapshot_tick(), 2);
        assert_eq!(
            client.rx_tick_bits, 1,
            "tick 1 was ignored before PlayerJoined"
        );
    }

    #[test]
    fn p0_11_chunked_snapshot_packet2_drop_does_not_prematurely_ack_tick() {
        // 30 remote peers split across 2 packets per tick (15 + 15).
        let peers: Vec<u16> = (2..=31).collect();
        let mut client = connected_client_with_peers(&peers);
        let now = Instant::now();
        let mut events = Vec::new();

        // Tick 1 arrives complete in 2 chunks (seq 1, 2) -> ACK advances to 1.
        let p1_a = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::UNRELIABLE,
                seq: 1,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick: 1,
                server_time_ms: 40,
                states: (2..=16).map(|id| make_state(id, 1, 1.0)).collect(),
            }),
        };
        let p1_b = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::UNRELIABLE,
                seq: 2,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick: 1,
                server_time_ms: 40,
                states: (17..=31).map(|id| make_state(id, 1, 1.0)).collect(),
            }),
        };
        client.handle_packet(p1_a, now, 100, &mut events);
        assert_eq!(
            client.last_rx_snapshot_tick(),
            0,
            "chunk 1 of 2 must NOT prematurely advance last_rx_snapshot_tick"
        );
        client.handle_packet(p1_b, now, 100, &mut events);
        assert_eq!(client.last_rx_snapshot_tick(), 1);

        // Tick 2: chunk 1 (seq 3) arrives, chunk 2 (seq 4) is DROPPED, then Tick 3 chunk 1 (seq 5) arrives.
        let p2_a = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::UNRELIABLE,
                seq: 3,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick: 2,
                server_time_ms: 80,
                states: (2..=16).map(|id| make_state(id, 2, 2.0)).collect(),
            }),
        };
        let p3_a = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::UNRELIABLE,
                seq: 5, // gap: seq 4 (tick 2 chunk 2) was lost!
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick: 3,
                server_time_ms: 120,
                states: (2..=16).map(|id| make_state(id, 3, 3.0)).collect(),
            }),
        };
        client.handle_packet(p2_a, now, 140, &mut events);
        assert_eq!(client.last_rx_snapshot_tick(), 1);
        client.handle_packet(p3_a, now, 180, &mut events);
        assert_eq!(
            client.last_rx_snapshot_tick(),
            1,
            "tick 2 with dropped chunk 2 must NOT be promoted on seq gap"
        );
    }

    #[test]
    fn vehicle_order_does_not_drop_a_different_cars_latest_driver_and_seats() {
        let mut c = connected_client_with_peers(&[2, 3]);
        let now = Instant::now();
        c.record_tick_time(50, 2000);
        let mut events = Vec::new();
        let mut a = VehicleState {
            net_id: NetEntityId(19),
            pos: [12., 10., 20.],
            model: 65,
            owner: PlayerId(2),
            seat_occupants: vec![(0, PlayerId(2))],
            ..VehicleState::default()
        };
        let mut b = VehicleState {
            net_id: NetEntityId(22),
            pos: [3., 12., 31.],
            model: 91,
            ..VehicleState::default()
        };
        c.handle_packet(
            vehicle_update(48, vec![a.clone(), b.clone()]),
            now,
            2000,
            &mut events,
        );
        b.pos[1] += 9.;
        c.handle_packet(vehicle_update(51, vec![b.clone()]), now, 2050, &mut events);
        a.pos[0] += 0.85;
        a.model = 0;
        a.seat_occupants.push((1, PlayerId(3)));
        // A's only update is bundled with a superseded copy of B.
        let mut stale = b.clone();
        stale.pos[1] -= 3.;
        c.handle_packet(
            vehicle_update(50, vec![a.clone(), stale]),
            now,
            2075,
            &mut events,
        );
        assert_eq!(c.vehicles()[&b.net_id], b);
        a.model = 65;
        assert_eq!(c.vehicles()[&a.net_id], a);
        assert_eq!(c.vehicle_server_time_ms(a.net_id), Some(2000));
    }

    fn vehicle_update(server_tick: u32, vehicles: Vec<VehicleState>) -> Packet {
        Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::UNRELIABLE,
                seq: server_tick,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot {
                server_tick,
                vehicles,
            }),
        }
    }

    fn timed_rider(tick: u32, at: u32) -> Packet {
        let mut pkt = seat_peer_packet(tick, 2, 1, 0);
        pkt.header.seq = tick.wrapping_mul(2).wrapping_add(1);
        let PacketPayload::Unreliable(UnreliableMsg::StateSnapshot { server_time_ms, .. }) =
            &mut pkt.payload
        else {
            unreachable!();
        };
        *server_time_ms = at;
        pkt
    }

    fn timed_car(tick: u32, x: f32) -> Packet {
        let car = VehicleState {
            net_id: NetEntityId(19),
            owner: PlayerId(2),
            seat_occupants: vec![(0, PlayerId(2))],
            pos: [x, 0., 0.],
            model: 42,
            ..Default::default()
        };
        let mut pkt = vehicle_update(tick, vec![car]);
        pkt.header.seq = tick.wrapping_mul(2);
        pkt
    }

    fn collect_motion(c: &mut ClientTransport) -> Vec<(u64, [f32; 3])> {
        let mut output = Vec::new();
        let latest = c.vehicles()[&NetEntityId(19)].pos;
        for (id, stamp, earlier) in c.drain_vehicle_motion() {
            assert_eq!(id, NetEntityId(19));
            output.extend(earlier.map(|m| (m.stamp.server_ms, m.pos)));
            output.push((stamp.server_ms, latest));
        }
        output
    }

    #[test]
    fn vehicle_motion_keeps_a_turn_and_brake_batched_before_the_script_tick() {
        let now = Instant::now();
        let receive = |batched: bool| {
            let mut c = connected_client_with_peers(&[2]);
            c.server_info.tick_rate_hz = 25;
            let mut output = Vec::new();
            for (tick, ms, x, y) in [
                (100, 4000, 0., 0.),
                (101, 4070, 1., 0.),
                (102, 4080, 1., 0.1),
                (103, 4120, 1., 0.1),
            ] {
                let mut packet = timed_car(tick, x);
                let PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot { vehicles, .. }) =
                    &mut packet.payload
                else {
                    unreachable!()
                };
                vehicles[0].pos[1] = y;
                c.handle_packet(packet, now, ms, &mut Vec::new());
                if !batched {
                    c.handle_packet(timed_rider(tick, ms as u32), now, ms, &mut Vec::new());
                    output.extend(collect_motion(&mut c));
                }
            }
            if batched {
                for (tick, ms) in [(100, 4000), (101, 4070), (102, 4080), (103, 4120)] {
                    c.handle_packet(timed_rider(tick, ms), now, u64::from(ms), &mut Vec::new());
                }
                output.extend(collect_motion(&mut c));
            }
            assert_eq!(c.vehicles()[&NetEntityId(19)].pos, [1., 0.1, 0.]);
            output
        };
        let single = receive(false);
        assert_eq!(single.len(), 4);
        assert_eq!(single[1], (4070, [1., 0., 0.]));
        assert_eq!(receive(true), single);
    }

    #[test]
    fn vehicle_motion_does_not_replay_consumed_duplicates_or_previous_owners() {
        let now = Instant::now();
        let mut c = connected_client_with_peers(&[2, 3]);
        c.server_info.tick_rate_hz = 25;
        c.handle_packet(timed_rider(100, 4000), now, 4000, &mut Vec::new());
        for tick in [100, 101, 101, 100, 102] {
            c.handle_packet(timed_car(tick, tick as f32), now, 4090, &mut Vec::new());
        }
        let xs =
            |list: Vec<(u64, [f32; 3])>| list.into_iter().map(|(_, p)| p[0]).collect::<Vec<_>>();
        assert_eq!(xs(collect_motion(&mut c)), [100., 101., 102.]);
        c.handle_packet(timed_car(103, 103.), now, 4130, &mut Vec::new());
        assert_eq!(xs(collect_motion(&mut c)), [103.]);
        c.handle_packet(timed_car(104, 104.), now, 4170, &mut Vec::new());
        let mut next = timed_car(105, 105.);
        let PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot { vehicles, .. }) =
            &mut next.payload
        else {
            unreachable!()
        };
        vehicles[0].owner = PlayerId(3);
        vehicles[0].seat_occupants = vec![(0, PlayerId(3))];
        c.handle_packet(next, now, 4210, &mut Vec::new());
        assert_eq!(xs(collect_motion(&mut c)), [105.]);
        assert_eq!(
            c.remote_vehicle_seats(NetEntityId(19)).collect::<Vec<_>>(),
            [0]
        );
    }

    #[test]
    fn vehicle_motion_bounds_unconsumed_history_by_count_and_time() {
        let mut c = connected_client_with_peers(&[2]);
        c.server_info.tick_rate_hz = 50;
        let now = Instant::now();
        for tick in 1..=20 {
            let at = 4000 + 20 * tick;
            c.handle_packet(timed_rider(tick, at), now, u64::from(at), &mut Vec::new());
            c.handle_packet(
                timed_car(tick, tick as f32),
                now,
                u64::from(at),
                &mut Vec::new(),
            );
        }
        let samples = collect_motion(&mut c);
        assert_eq!(samples.len(), 16);
        assert_eq!(samples[0].0, 4100);
        assert_eq!(samples.last().unwrap().0, 4400);
        assert_eq!(c.vehicle_motion_overflows(), 4);
        c.handle_packet(timed_car(21, 21.), now, 4420, &mut Vec::new());
        c.handle_packet(timed_car(51, 51.), now, 5020, &mut Vec::new());
        assert_eq!(collect_motion(&mut c), [(5020, [51., 0., 0.])]);
        c.handle_packet(timed_car(52, 52.), now, 5040, &mut Vec::new());
        c.handle_packet(
            timed_car(53, 53.),
            now + Duration::from_secs(2),
            7040,
            &mut Vec::new(),
        );
        assert_eq!(collect_motion(&mut c), [(5060, [53., 0., 0.])]);
    }

    #[test]
    fn vehicle_time_refinement_does_not_publish_a_second_stopped_car_on_a_later_poll() {
        let now = Instant::now();
        let mut c = connected_client_with_peers(&[2]);
        c.handshake =
            HandshakeState::Established(Box::new(SessionCipher::from_keys(10, [1; 32], [2; 32])));
        c.server_info.tick_rate_hz = 25;
        let id = NetEntityId(19);
        c.handle_packet(timed_rider(100, 4000), now, 4000, &mut Vec::new());
        c.handle_packet(timed_car(101, 1.), now, 4040, &mut Vec::new());
        let _ = c.poll();
        assert_eq!(c.vehicle_server_time_ms(id), Some(4040));
        c.handle_packet(timed_rider(101, 4070), now, 4070, &mut Vec::new());
        let _ = c.poll();
        // An observer of the published latest state must see no new pose.
        assert_eq!(c.vehicle_server_time_ms(id), Some(4040));
        // Playback can still retime a sample it has not displayed.
        assert_eq!(collect_motion(&mut c), [(4070, [1., 0., 0.])]);
        c.handle_packet(timed_car(102, 1.2), now, 4080, &mut Vec::new());
        c.handle_packet(timed_rider(102, 4080), now, 4080, &mut Vec::new());
        let _ = c.poll();
        assert_eq!(c.vehicle_server_time_ms(id), Some(4080));
    }

    #[test]
    fn wire_counters_count_sent_packets_and_start_again_after_a_disconnect() {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut c = connected_client_with_peers(&[]);
        c.socket = Some(ClientSocket::Raw(UdpSocket::bind("127.0.0.1:0").unwrap()));
        c.server_addr = Some(peer.local_addr().unwrap());
        c.handshake =
            HandshakeState::Established(Box::new(SessionCipher::from_keys(10, [1; 32], [2; 32])));
        let (bytes, packets) = (c.tx_wire_bytes(), c.tx_wire_packets());
        c.send_wire_bytes(&[0; 100]).unwrap();
        assert_eq!((c.tx_wire_bytes(), c.tx_wire_packets()), (bytes + 100, packets + 1));
        c.send_chat("hi").unwrap();
        assert!(c.tx_wire_packets() >= packets + 2, "encrypted packets count too");
        c.reset_disconnected(None);
        assert_eq!((c.tx_wire_bytes(), c.tx_wire_packets(), c.rx_wire_packets()), (0, 0, 0));
    }

    #[test]
    fn vehicle_time_refinement_before_read_updates_published_timestamp() {
        let now = Instant::now();
        let mut c = connected_client_with_peers(&[2]);
        c.handshake =
            HandshakeState::Established(Box::new(SessionCipher::from_keys(10, [1; 32], [2; 32])));
        c.server_info.tick_rate_hz = 25;
        let id = NetEntityId(19);
        c.handle_packet(timed_rider(100, 4000), now, 4000, &mut Vec::new());
        c.handle_packet(timed_car(101, 1.), now, 4040, &mut Vec::new());
        // Poll runs before the 60 Hz frame consumes vehicle_server_time_ms.
        let _ = c.poll();
        // Matching StateSnapshot arrives on a later poll before the frame reads the timestamp.
        c.handle_packet(timed_rider(101, 4070), now, 4070, &mut Vec::new());
        let _ = c.poll();
        assert_eq!(
            c.vehicle_server_time_ms(id),
            Some(4070),
            "unread poll prematurely froze nominal vehicle timestamp"
        );
    }

    #[test]
    fn vehicle_time_stays_continuous_past_250_ticks_without_actor_snapshots() {
        let now = Instant::now();
        let mut c = connected_client_with_peers(&[2]);
        c.server_info.tick_rate_hz = 25;
        let id = NetEntityId(19);
        // Anchor tick 100 at 4000 ms.
        c.handle_packet(timed_rider(100, 4000), now, 4020, &mut Vec::new());
        // Advance >250 ticks with KeepaliveAcks keeping render_clock alive and jittery arrival.
        let ack = c.reliable.build_unreliable(UnreliableMsg::KeepaliveAck {
            nonce: 1,
            client_time_ms: 0,
            server_time_ms: 14_000,
        });
        c.handle_packet(ack, now, 14_020, &mut Vec::new());
        c.handle_packet(timed_car(350, 10.0), now, 14_020, &mut Vec::new());
        let t_250 = c.vehicle_server_time_ms(id).unwrap();
        // Tick 351 arrives 30 ms late due to jitter.
        c.handle_packet(timed_car(351, 10.8), now, 14_090, &mut Vec::new());
        let t_251 = c.vehicle_server_time_ms(id).unwrap();
        assert_eq!(
            t_251.saturating_sub(t_250),
            40,
            "tick 351 jumped from {t_250} to {t_251} past 250-tick window"
        );
    }

    #[test]
    fn vehicle_time_matches_its_rider_after_a_late_tick_and_catch_up_in_either_order() {
        let now = Instant::now();
        let stamps = |car_first: bool| {
            let mut c = connected_client_with_peers(&[2]);
            c.server_info.tick_rate_hz = 25;
            let mut times = Vec::new();
            for (tick, ms) in [(100, 4000), (101, 4070), (102, 4080)] {
                let mut packets = [
                    timed_car(tick, (ms - 4000) as f32 * 0.018),
                    timed_rider(tick, ms),
                ];
                if !car_first {
                    packets.reverse();
                }
                for packet in packets {
                    c.handle_packet(packet, now, u64::from(ms), &mut Vec::new());
                }
                times.push(c.vehicle_server_time_ms(NetEntityId(19)));
            }
            times
        };
        let actor_first = stamps(false);
        let car_first = stamps(true);
        assert_eq!(actor_first, [Some(4000), Some(4070), Some(4080)]);
        assert_eq!(car_first, actor_first);
    }

    #[test]
    fn vehicle_time_does_not_wait_for_a_missing_player_update_or_refresh_a_stale_car() {
        let mut c = connected_client_with_peers(&[2]);
        c.server_info.tick_rate_hz = 25;
        let id = NetEntityId(19);
        let now = Instant::now();
        c.handle_packet(timed_rider(100, 4000), now, 4000, &mut Vec::new());
        c.handle_packet(timed_car(101, 1.), now, 4040, &mut Vec::new());
        assert_eq!(c.vehicle_server_time_ms(id), Some(4040));
        c.handle_packet(timed_rider(102, 4090), now, 4090, &mut Vec::new());
        assert_eq!(c.vehicle_server_time_ms(id), Some(4040));
        c.handle_packet(
            timed_rider(101, 4060),
            now + Duration::from_secs(1),
            5050,
            &mut Vec::new(),
        );
        assert_eq!(c.vehicle_server_time_ms(id), Some(4060));
        assert_eq!(c.vehicle_last_seen[&id].received, now);
    }

    #[test]
    fn vehicle_time_accepts_tick_zero_and_never_uses_an_older_riders_stamp() {
        let mut c = connected_client_with_peers(&[2]);
        c.server_info.tick_rate_hz = 25;
        let id = NetEntityId(19);
        let now = Instant::now();
        let mut send = |pkt| c.handle_packet(pkt, now, 5000, &mut Vec::new());
        send(timed_rider(u32::MAX, 4000));
        send(timed_car(0, 1.));
        send(timed_rider(0, 4055));
        send(timed_rider(u32::MAX, 4000));
        assert_eq!(c.vehicle_server_time_ms(id), Some(4055));
        for tick in 1..=24 {
            c.handle_packet(
                timed_rider(tick, 4055 + tick * 40),
                now,
                5200,
                &mut Vec::new(),
            );
        }
        // The exact stamp must survive eviction from the tick ring.
        assert_eq!(c.vehicle_server_time_ms(id), Some(4055));
    }

    #[test]
    fn vehicle_order_keeps_a_newer_car_during_a_delayed_removal_and_tick_wrap() {
        let mut c = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();
        let id = NetEntityId(19);
        let mut v = VehicleState {
            net_id: id,
            pos: [6., 7., 8.],
            model: 2,
            ..VehicleState::default()
        };
        c.handle_packet(
            vehicle_update(u32::MAX - 2, vec![v.clone()]),
            now,
            100,
            &mut events,
        );
        v.pos[0] = 23.;
        v.model = 4;
        c.handle_packet(vehicle_update(0, vec![v.clone()]), now, 230, &mut events);
        c.drop_removed_vehicles(u32::MAX - 1, &[id], now);
        assert!(!c.vehicle_removed(id));
        assert_eq!(
            c.vehicles().get(&id),
            Some(&v),
            "late bucket exit erased the returning car"
        );
        let mut stale = v.clone();
        stale.pos[0] = 0.;
        c.handle_packet(
            vehicle_update(u32::MAX, vec![stale.clone()]),
            now,
            240,
            &mut events,
        );
        assert_eq!(c.vehicles().get(&id), Some(&v));
        c.drop_removed_vehicles(3, &[id], now);
        c.drop_removed_vehicles(1, &[id], now);
        c.handle_packet(vehicle_update(2, vec![stale]), now, 260, &mut events);
        assert!(
            !c.vehicles().contains_key(&id),
            "a late removal weakened a newer deletion"
        );
    }

    #[test]
    fn vehicle_order_can_recover_a_missing_model_without_rewinding_or_refreshing_the_pose() {
        let mut c = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();
        let mut v = VehicleState {
            net_id: NetEntityId(38),
            pos: [40., 5., 12.],
            model: 0,
            ..VehicleState::default()
        };
        c.handle_packet(vehicle_update(52, vec![v.clone()]), now, 100, &mut events);
        let first_seen = c.vehicle_last_seen.get(&v.net_id).cloned();
        let mut initial = v.clone();
        initial.pos[0] = 4.;
        initial.model = 5;
        c.handle_packet(
            vehicle_update(50, vec![initial]),
            now + Duration::from_secs(2),
            2100,
            &mut events,
        );
        v.model = 5;
        assert_eq!(c.vehicles().get(&v.net_id), Some(&v));
        assert_eq!(first_seen, c.vehicle_last_seen.get(&v.net_id).cloned());
    }

    #[test]
    fn vehicle_leave_filters_late_seat_and_owner_updates_until_the_player_returns() {
        for reason in ["routing_bucket", "quit"] {
            let mut c = connected_client_with_peers(&[2, 3]);
            let now = Instant::now();
            let mut events = Vec::new();
            let pid = PlayerId(2);
            let mut v = VehicleState {
                net_id: NetEntityId(19),
                pos: [12., 10., 20.],
                model: 65,
                owner: pid,
                seat_occupants: vec![(0, pid), (1, PlayerId(3))],
                ..VehicleState::default()
            };
            c.handle_packet(vehicle_update(40, vec![v.clone()]), now, 2000, &mut events);
            c.handle_reliable(
                ReliableMsg::PlayerLeave {
                    player_id: pid,
                    reason: reason.into(),
                },
                now,
                2001,
                &mut events,
            );
            v.pos[0] += 0.5;
            c.handle_packet(vehicle_update(41, vec![v.clone()]), now, 2050, &mut events);
            let parked = &c.vehicles()[&v.net_id];
            assert_eq!(
                parked.seat_occupants,
                vec![(1, PlayerId(3))],
                "old driver returned after {reason}"
            );
            assert_eq!(parked.owner, PlayerId::NONE);
            assert_eq!(parked.pos, v.pos);
            c.handle_reliable(
                ReliableMsg::PlayerJoin {
                    player: PeerInfo {
                        player_id: pid,
                        nickname: "Back".into(),
                        ped_model: 123,
                    },
                },
                now,
                2090,
                &mut events,
            );
            c.handle_packet(vehicle_update(42, vec![v.clone()]), now, 2120, &mut events);
            assert_eq!(c.vehicles()[&v.net_id], v);
        }
    }

    #[test]
    fn vehicle_leave_ignores_a_stale_ownership_transfer_to_an_absent_driver() {
        let mut c = connected_client_with_peers(&[2, 3]);
        let now = Instant::now();
        let mut events = Vec::new();
        let v = VehicleState {
            net_id: NetEntityId(19),
            pos: [12., 10., 20.],
            model: 65,
            owner: PlayerId(3),
            ..VehicleState::default()
        };
        c.handle_packet(vehicle_update(40, vec![v.clone()]), now, 2000, &mut events);
        c.handle_reliable(
            ReliableMsg::PlayerLeave {
                player_id: PlayerId(2),
                reason: "quit".into(),
            },
            now,
            2001,
            &mut events,
        );
        c.drain_world_events();
        c.handle_reliable(
            ReliableMsg::OwnershipTransfer(OwnershipTransfer {
                net_id: v.net_id,
                old_owner: PlayerId(3),
                new_owner: PlayerId(2),
                reason: "driver_seat_handoff".into(),
            }),
            now,
            2010,
            &mut events,
        );
        assert_eq!(c.vehicles()[&v.net_id].owner, PlayerId(3));
        assert!(c.drain_world_events().is_empty());
    }

    fn departure_bag_delta(id: u16, revision: u64) -> StateBagDelta {
        StateBagDelta {
            target: BagTarget::Player(PlayerId(id)),
            key: "world:pop_owner".into(),
            value: BagValue::Bool(revision > 1),
            revision,
            replicated: true,
        }
    }

    #[test]
    fn snapshot_only_consumers_apply_every_bag_without_retaining_a_second_copy() {
        let now = Instant::now();
        let mut c = connected_client_with_peers(&[2, 3]);
        let mut events = Vec::new();
        let first = departure_bag_delta(2, 1);
        c.handle_reliable(
            ReliableMsg::StateBagDelta(first.clone()),
            now,
            0,
            &mut events,
        );
        assert_eq!(c.pending_bag_deltas, [first]);
        c.set_bag_notifications(false);
        for i in 1..=512 {
            let a = departure_bag_delta(2, i * 3);
            let b = departure_bag_delta(3, i * 3 + 1);
            let next = departure_bag_delta(2, i * 3 + 2);
            c.handle_reliable(ReliableMsg::StateBagBatch(vec![a, b]), now, i, &mut events);
            c.handle_reliable(ReliableMsg::StateBagDelta(next), now, i, &mut events);
        }
        let target = BagTarget::Player(PlayerId(2));
        assert_eq!(
            c.state_bags().get_with_revision(target, "world:pop_owner"),
            Some((&BagValue::Bool(true), 1538))
        );
        assert_eq!(c.state_bags().len(), 2);
        assert_eq!(c.drain_state_bag_deltas().len(), 0);
        c.set_bag_notifications(true);
        let fresh = departure_bag_delta(2, 1539);
        c.handle_reliable(
            ReliableMsg::StateBagDelta(fresh.clone()),
            now,
            513,
            &mut events,
        );
        assert_eq!(c.drain_state_bag_deltas(), [fresh]);
    }

    fn departure_bag_case(batch: bool, late: bool, reason: &str) {
        let mut c = connected_client_with_peers(&[2, 3]);
        let now = Instant::now();
        let mut sender = ReliableChannel::new();
        let mut events = Vec::new();
        let old = departure_bag_delta(2, 1);
        let baseline = sender.queue_reliable(ReliableMsg::StateBagDelta(old.clone()), now);
        c.handle_packet(baseline, now, 101, &mut events);
        assert_eq!(c.drain_state_bag_deltas(), vec![old]);
        let player = departure_bag_delta(2, 2);
        let other = departure_bag_delta(3, 3);
        let data = if batch {
            ReliableMsg::StateBagBatch(vec![player.clone(), other.clone()])
        } else {
            ReliableMsg::StateBagDelta(player.clone())
        };
        let update = sender.queue_reliable(data, now);
        let leave = sender.queue_reliable(
            ReliableMsg::PlayerLeave {
                player_id: PlayerId(2),
                reason: reason.into(),
            },
            now,
        );
        assert_ne!(
            ReliableLane::from_flag_bits(update.header.flags),
            ReliableLane::from_flag_bits(leave.header.flags)
        );
        let ordered = if late {
            [leave, update]
        } else {
            [update, leave]
        };
        for (i, packet) in ordered.into_iter().enumerate() {
            c.handle_packet(packet, now, 102 + i as u64, &mut events);
        }
        assert!(c.remote_player(PlayerId(2)).is_none());
        let retained = c.get_state_bag(player.target, &player.key).cloned();
        let pending = c.drain_state_bag_deltas();
        if batch {
            assert_eq!(
                c.get_state_bag(other.target, &other.key),
                Some(&other.value)
            );
            assert!(pending.contains(&other));
        }
        let visible = reason == "routing_bucket";
        assert_eq!(
            (retained, pending.contains(&player)),
            (visible.then_some(player.value), visible),
            "batch={batch} late={late} reason={reason}"
        );
    }

    #[test]
    fn departure_bag_queued_single() {
        departure_bag_case(false, false, "quit");
    }
    #[test]
    fn departure_bag_queued_batch() {
        departure_bag_case(true, false, "quit");
    }
    #[test]
    fn departure_bag_bucket_controls() {
        for batch in [false, true] {
            for late in [false, true] {
                departure_bag_case(batch, late, "routing_bucket");
            }
        }
    }

    fn departure_bag_join_case(leave: Option<&str>, early: bool) {
        let mut c = connected_client_with_peers(if leave.is_some() { &[2] } else { &[] });
        let mut sender = ReliableChannel::new();
        let now = Instant::now();
        let mut events = Vec::new();
        let player = departure_bag_delta(2, 2);
        if let Some(reason) = leave {
            let leave = sender.queue_reliable(
                ReliableMsg::PlayerLeave {
                    player_id: PlayerId(2),
                    reason: reason.into(),
                },
                now,
            );
            c.handle_packet(leave, now, 100, &mut events);
        }
        let join = sender.queue_reliable(
            ReliableMsg::PlayerJoin {
                player: PeerInfo {
                    player_id: PlayerId(2),
                    nickname: "Back".into(),
                    ped_model: 0x1234,
                },
            },
            now,
        );
        let baseline = sender.queue_reliable(ReliableMsg::StateBagDelta(player.clone()), now);
        let ordered = if early {
            [baseline, join]
        } else {
            [join, baseline]
        };
        for (i, packet) in ordered.into_iter().enumerate() {
            c.handle_packet(packet, now, 101 + i as u64, &mut events);
        }
        assert!(c.remote_player(PlayerId(2)).is_some());
        assert_eq!(
            c.get_state_bag(player.target, &player.key),
            Some(&player.value)
        );
        assert_eq!(c.drain_state_bag_deltas(), vec![player]);
    }

    #[test]
    fn departure_bag_baseline_before_join() {
        departure_bag_join_case(None, true);
        departure_bag_join_case(Some("routing_bucket"), true);
        departure_bag_join_case(Some("quit"), false);
    }

    // Characterization only. Without a generation, a post-quit baseline racing
    // ahead of same-ID PlayerJoin has the same prefix as a late prior update.
    #[test]
    fn departure_bag_reused_id_early_baseline() {
        departure_bag_join_case(Some("quit"), true);
    }

    #[test]
    fn seat_claim_protects_a_driver_before_their_player_packet_arrives() {
        let mut c = connected_client_with_peers(&[2, 3]);
        let id = NetEntityId(19);
        let car = VehicleState {
            net_id: id,
            seat_occupants: vec![(0, PlayerId(2)), (1, PlayerId(1)), (2, PlayerId(3))],
            ..Default::default()
        };
        c.handle_packet(
            vehicle_update(50, vec![car]),
            Instant::now(),
            400,
            &mut vec![],
        );
        assert_eq!(other_seats(&c, id), [0, 2]);
        assert!(other_seats(&c, NetEntityId(55)).is_empty());
    }

    fn other_seats(c: &ClientTransport, id: NetEntityId) -> Vec<i8> {
        let mut seats: Vec<_> = c.remote_vehicle_seats(id).collect();
        seats.sort_unstable();
        seats
    }

    fn seat_peer_packet(tick: u32, player: u16, seq: u32, seat: i8) -> Packet {
        let mut st = make_state(player, seq, 1.);
        if seat >= 0 {
            st.veh_net_id = NetEntityId(19);
            st.flags |= crate::types::player_flags::IN_VEHICLE;
            st.seat_idx = seat;
        }
        let mut pkt = vehicle_update(tick, vec![]);
        pkt.payload = PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
            server_tick: tick,
            server_time_ms: tick.wrapping_mul(40),
            states: vec![st],
        });
        pkt
    }

    #[test]
    fn vehicle_world_step_reuses_seat_storage_and_replaces_every_car_field() {
        let mut c = connected_client_with_peers(&[2, 3]);
        let now = Instant::now();
        let mut ev = Vec::new();
        let a = VehicleState {
            net_id: NetEntityId(19),
            owner: PlayerId(2),
            model: 42,
            flags: 4,
            seat_occupants: vec![(0, PlayerId(2)), (1, PlayerId(3))],
            ..Default::default()
        };
        let b = VehicleState {
            net_id: NetEntityId(20),
            owner: PlayerId(3),
            model: 77,
            pos: [1., 2., 3.],
            vel: [4., 5., 6.],
            ang_vel: [0., 0., 1.],
            steer_angle: 0.125,
            seat_occupants: vec![(0, PlayerId(3))],
            ..Default::default()
        };
        c.handle_packet(
            vehicle_update(2, vec![b.clone(), a.clone()]),
            now,
            0,
            &mut ev,
        );
        let mut out = Vec::new();
        c.copy_world_vehicles(&mut out);
        assert_eq!(out, [(a.net_id, a.clone()), (b.net_id, b.clone())]);
        out[0].1.seat_occupants.reserve(6);
        let capacity = out[0].1.seat_occupants.capacity();
        c.drop_removed_vehicles(3, &[a.net_id], now);
        c.copy_world_vehicles(&mut out);
        assert_eq!(out, [(b.net_id, b.clone())]);
        assert_eq!(out[0].1.seat_occupants.capacity(), capacity);
        c.drop_removed_vehicles(4, &[b.net_id], now);
        c.copy_world_vehicles(&mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn vehicle_world_step_skips_stale_driver_echo_in_either_arrival_order() {
        let id = NetEntityId(19);
        let driver = PlayerId(2);
        let car = VehicleState {
            net_id: id,
            owner: driver,
            seat_occupants: vec![(0, driver), (1, PlayerId(1)), (2, PlayerId(3))],
            ..Default::default()
        };
        let now = Instant::now();
        for pose_first in [true, false] {
            let mut c = connected_client_with_peers(&[2, 3]);
            let mut ev = Vec::new();
            if pose_first {
                c.handle_packet(seat_peer_packet(103, 2, 1, -1), now, 0, &mut ev);
            }
            c.handle_packet(vehicle_update(101, vec![car.clone()]), now, 40, &mut ev);
            if !pose_first {
                c.handle_packet(seat_peer_packet(103, 2, 1, -1), now, 80, &mut ev);
            }
            let mut out = Vec::new();
            c.copy_world_vehicles(&mut out);
            let (_, view) = &out[0];
            assert_eq!(other_seats(&c, id), [2]);
            assert_eq!(view.seat_occupants, [(1, PlayerId(1)), (2, PlayerId(3))]);
            // Authority and packet history remain intact. A nearby player may own an empty car.
            assert_eq!(view.owner, driver);
            assert_eq!(c.vehicles()[&id].seat_occupants, car.seat_occupants);
            c.handle_packet(vehicle_update(103, vec![car.clone()]), now, 120, &mut ev);
            c.copy_world_vehicles(&mut out);
            assert_eq!(out[0].1.seat_occupants, car.seat_occupants);
        }
    }

    #[test]
    fn vehicle_world_step_does_not_assign_a_new_driver_to_an_old_transform() {
        let mut c = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut ev = Vec::new();
        let car = VehicleState {
            net_id: NetEntityId(19),
            seat_occupants: vec![(1, PlayerId(2))],
            ..Default::default()
        };
        c.handle_packet(vehicle_update(u32::MAX, vec![car]), now, 0, &mut ev);
        c.handle_packet(seat_peer_packet(0, 2, 1, 1), now, 40, &mut ev);
        let mut out = Vec::new();
        c.copy_world_vehicles(&mut out);
        assert_eq!(out[0].1.seat_occupants, [(1, PlayerId(2))]);
        c.handle_packet(seat_peer_packet(1, 2, 2, 0), now, 80, &mut ev);
        assert_eq!(other_seats(&c, NetEntityId(19)), [0]);
        c.copy_world_vehicles(&mut out);
        assert!(out[0].1.seat_occupants.is_empty());
    }

    #[test]
    fn bucket_rejoin_ignores_unseen_pre_leave_car_seat_before_first_new_pose() {
        let mut c = connected_client_with_peers(&[2, 3]);
        let id = NetEntityId(19);
        let now = Instant::now();
        let mut ev = Vec::new();
        // Peer 2 was seated in car 19 at tick 100 before hopping routing buckets.
        c.handle_packet(seat_peer_packet(100, 2, 1, 0), now, 0, &mut ev);
        c.handle_reliable(
            ReliableMsg::PlayerLeave {
                player_id: PlayerId(2),
                reason: "routing_bucket".into(),
            },
            now,
            10,
            &mut ev,
        );
        c.handle_reliable(
            ReliableMsg::PlayerJoin {
                player: PeerInfo {
                    player_id: PlayerId(2),
                    nickname: "Returning".into(),
                    ped_model: 123,
                },
            },
            now,
            20,
            &mut ev,
        );
        // Unseen pre-leave car snapshot at tick 101 arrives after PlayerJoin but before
        // Peer 2's first fresh pose. Peer 3's seat stays valid, Peer 2 must not claim seat 0.
        let car = VehicleState {
            net_id: id,
            owner: PlayerId(2),
            seat_occupants: vec![(0, PlayerId(2)), (1, PlayerId(3))],
            ..Default::default()
        };
        c.handle_packet(vehicle_update(101, vec![car.clone()]), now, 40, &mut ev);
        assert_eq!(other_seats(&c, id), [1]);
        let mut out = Vec::new();
        c.copy_world_vehicles(&mut out);
        assert_eq!(out[0].1.seat_occupants, [(1, PlayerId(3))]);

        // Once Peer 2's fresh on-foot pose (103) arrives, car 101 stays filtered.
        c.handle_packet(seat_peer_packet(103, 2, 2, -1), now, 80, &mut ev);
        assert_eq!(other_seats(&c, id), [1]);
        c.copy_world_vehicles(&mut out);
        assert_eq!(out[0].1.seat_occupants, [(1, PlayerId(3))]);

        // A genuinely fresh car snapshot at tick 104 confirming Peer 2 in seat 0 is accepted.
        c.handle_packet(vehicle_update(104, vec![car]), now, 120, &mut ev);
        assert_eq!(other_seats(&c, id), [0, 1]);
        c.copy_world_vehicles(&mut out);
        assert_eq!(
            out[0].1.seat_occupants,
            [(0, PlayerId(2)), (1, PlayerId(3))]
        );
    }

    #[test]
    fn seat_claim_tracks_the_latest_authority_per_rider_even_if_one_snapshot_is_lost() {
        let mut c = connected_client_with_peers(&[2, 3]);
        let id = NetEntityId(19);
        let now = Instant::now();
        let mut ev = Vec::new();
        c.handle_packet(seat_peer_packet(49, 2, 1, 0), now, 30, &mut ev);
        assert_eq!(other_seats(&c, id), [0]);
        // Vehicle update beats the player's exit. We must not eject the new local driver.
        let car = VehicleState {
            net_id: id,
            seat_occupants: vec![(0, PlayerId(1)), (1, PlayerId(3))],
            ..Default::default()
        };
        c.handle_packet(vehicle_update(50, vec![car.clone()]), now, 60, &mut ev);
        assert_eq!(other_seats(&c, id), [1]);
        // A passenger changes seats and the car packet is lost.
        c.handle_packet(seat_peer_packet(52, 3, 1, 2), now, 150, &mut ev);
        assert_eq!(other_seats(&c, id), [2]);
        // An older car reaches us after the move. No duplicate occupancy.
        c.handle_packet(vehicle_update(51, vec![car]), now, 175, &mut ev);
        assert_eq!(other_seats(&c, id), [2]);
        c.handle_packet(seat_peer_packet(53, 3, 2, -1), now, 185, &mut ev);
        assert!(other_seats(&c, id).is_empty());
    }

    #[test]
    fn seat_claim_uses_vehicle_on_ties_and_handles_tick_wrap_without_server_clock_samples() {
        let mut c = connected_client_with_peers(&[2]);
        let id = NetEntityId(19);
        let now = Instant::now();
        let mut ev = Vec::new();
        let car = VehicleState {
            net_id: id,
            seat_occupants: vec![(1, PlayerId(2))],
            ..Default::default()
        };
        c.handle_packet(vehicle_update(u32::MAX, vec![car]), now, 0, &mut ev);
        c.handle_packet(seat_peer_packet(u32::MAX, 2, 1, 0), now, 1, &mut ev);
        assert_eq!(other_seats(&c, id), [1]);
        c.handle_packet(seat_peer_packet(0, 2, 2, 3), now, 2, &mut ev);
        assert_eq!(other_seats(&c, id), [3]);
        c.handle_packet(
            vehicle_update(
                1,
                vec![VehicleState {
                    net_id: id,
                    ..Default::default()
                }],
            ),
            now,
            3,
            &mut ev,
        );
        assert!(other_seats(&c, id).is_empty());
    }

    #[test]
    fn p0_08_vehicle_snapshot_ordering_cap_and_player_leave_seat_cleanup() {
        let mut client = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();

        let mk_veh = |id: u32, x: f32| VehicleState {
            net_id: NetEntityId(id),
            owner: PlayerId(2),
            model: 0xabcd,
            pos: [x, 0.0, 5.0],
            rot_quat: [0.0, 0.0, 0.0, 1.0],
            vel: [0.0; 3],
            ang_vel: [0.0; 3],
            steer_angle: 0.0,
            flags: 0,
            seat_occupants: vec![(0, PlayerId(2)), (1, PlayerId(1))],
            inputs: None,
        };

        // Tick 20 arrives first.
        client.handle_packet(
            Packet {
                header: PacketHeader {
                    version: PROTOCOL_VERSION,
                    flags: header_flags::UNRELIABLE,
                    seq: 1,
                    ack: 0,
                    ack_bits: 0,
                },
                payload: PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot {
                    server_tick: 20,
                    vehicles: vec![mk_veh(10, 50.0)],
                }),
            },
            now,
            100,
            &mut events,
        );
        assert_eq!(client.vehicles()[&NetEntityId(10)].pos[0], 50.0);

        // Out-of-order older tick 15 must be rejected!
        client.handle_packet(
            Packet {
                header: PacketHeader {
                    version: PROTOCOL_VERSION,
                    flags: header_flags::UNRELIABLE,
                    seq: 2,
                    ack: 0,
                    ack_bits: 0,
                },
                payload: PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot {
                    server_tick: 15,
                    vehicles: vec![mk_veh(10, 1.0)],
                }),
            },
            now,
            110,
            &mut events,
        );
        assert_eq!(client.vehicles()[&NetEntityId(10)].pos[0], 50.0);

        // PlayerLeave scrubs player 2 from vehicle seat_occupants and clears ownership.
        client.handle_reliable(
            ReliableMsg::PlayerLeave {
                player_id: PlayerId(2),
                reason: "left".to_owned(),
            },
            now,
            120,
            &mut events,
        );
        let veh = &client.vehicles()[&NetEntityId(10)];
        assert_eq!(veh.owner, PlayerId::NONE);
        assert_eq!(veh.seat_occupants, vec![(1, PlayerId(1))]);
    }

    #[test]
    fn s03_unseen_visit_leave_rejects_delayed_pre_leave_pose_after_rejoin() {
        let now = Instant::now();
        let mut c = connected_client_with_peers(&[2, 3]);
        let mut ev = Vec::new();
        // Peer 3 establishes server timeline at tick 100 while Peer 2 has no seen pose yet.
        c.handle_packet(compact_peer_pose(3, 100, 1, 20.0), now, 100, &mut ev);
        let gen0 = c.peer_visibility_gen(PlayerId(2));
        // Peer 2 leaves before any pose for Peer 2 was received, then rejoins.
        c.handle_reliable(
            ReliableMsg::PlayerLeave {
                player_id: PlayerId(2),
                reason: "routing_bucket".to_owned(),
            },
            now,
            110,
            &mut ev,
        );
        let gen1 = c.peer_visibility_gen(PlayerId(2));
        assert!(gen1 > gen0, "leave must advance peer visibility generation");
        c.handle_reliable(
            ReliableMsg::PlayerJoin {
                player: PeerInfo {
                    player_id: PlayerId(2),
                    nickname: "Peer2".to_owned(),
                    ped_model: 0x1234,
                },
            },
            now,
            120,
            &mut ev,
        );
        let gen2 = c.peer_visibility_gen(PlayerId(2));
        assert!(gen2 > gen1, "rejoin must advance peer visibility generation");
        // Delayed unseen pose from visit 1 (tick 98 <= 100) must NOT resurrect after rejoin.
        c.handle_packet(compact_peer_pose(2, 98, 2, 55.0), now, 130, &mut ev);
        assert!(
            c.remote_player(PlayerId(2))
                .unwrap()
                .latest_state()
                .is_none(),
            "delayed unseen pose from departed visit resurrected after rejoin"
        );
        // Fresh visit 2 pose (tick 105 > 100) is accepted cleanly.
        c.handle_packet(compact_peer_pose(2, 105, 3, 99.0), now, 140, &mut ev);
        assert_eq!(
            c.remote_player(PlayerId(2))
                .unwrap()
                .latest_state()
                .unwrap()
                .pos[0],
            99.0
        );
    }

    #[test]
    fn s08_occupied_vehicle_evicts_farthest_parked_car_at_cap() {
        let now = Instant::now();
        let mut c = connected_client_with_peers(&[2]);
        let mut ev = Vec::new();
        // Fill all 64 slots with unoccupied parked cars at distances 10..=640 m.
        let parked: Vec<VehicleState> = (1..=MAX_CLIENT_VEHICLES as u32)
            .map(|i| VehicleState {
                net_id: NetEntityId(i),
                owner: PlayerId::NONE,
                model: 0xabcd,
                pos: [i as f32 * 10.0, 0.0, 0.0],
                ..VehicleState::default()
            })
            .collect();
        c.handle_packet(vehicle_update(10, parked), now, 100, &mut ev);
        assert_eq!(c.vehicles().len(), MAX_CLIENT_VEHICLES);
        // Approaching occupied car (net_id 999) must evict farthest parked car (net_id 64).
        let occupied = VehicleState {
            net_id: NetEntityId(999),
            owner: PlayerId(2),
            model: 0xabcd,
            pos: [30.0, 0.0, 0.0],
            seat_occupants: vec![(0, PlayerId(2))],
            ..VehicleState::default()
        };
        c.handle_packet(vehicle_update(11, vec![occupied]), now, 140, &mut ev);
        assert_eq!(c.vehicles().len(), MAX_CLIENT_VEHICLES);
        assert!(
            c.vehicles().contains_key(&NetEntityId(999)),
            "approaching occupied vehicle was rejected by 64 parked cars"
        );
        assert!(
            !c.vehicles().contains_key(&NetEntityId(MAX_CLIENT_VEHICLES as u32)),
            "expected farthest parked car to be evicted"
        );
    }

    #[test]
    fn v9_server_vehicle_removal_drops_the_car_now_and_blocks_older_snapshots() {
        let mut client = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();
        let veh = |id: u32, x: f32| VehicleState {
            net_id: NetEntityId(id),
            owner: PlayerId(2),
            model: 0xabcd,
            pos: [x, 0.0, 5.0],
            rot_quat: [0.0, 0.0, 0.0, 1.0],
            vel: [0.0; 3],
            ang_vel: [0.0; 3],
            steer_angle: 0.0,
            flags: 0,
            seat_occupants: Vec::new(),
            inputs: None,
        };
        let snap = |seq: u32, server_tick: u32, vehicles: Vec<VehicleState>| Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::UNRELIABLE,
                seq,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot {
                server_tick,
                vehicles,
            }),
        };
        let removed = |sender_id: PlayerId, tick: u32| ReliableMsg::NetEvent {
            target: EventTarget::Broadcast,
            sender_id,
            name: EVENT_VEHICLE_REMOVED.to_owned(),
            payload: crate::types::encode_vehicle_removed(tick, &[NetEntityId(10)]),
        };

        client.handle_packet(
            snap(1, 20, vec![veh(10, 1.0), veh(11, 2.0)]),
            now,
            100,
            &mut events,
        );
        assert_eq!(client.vehicles().len(), 2);

        // A player cannot delete vehicles for everyone, and engine events never reach scripts.
        client.handle_reliable(removed(PlayerId(2), 21), now, 110, &mut events);
        assert!(!client.vehicle_removed(NetEntityId(10)));
        assert!(client.vehicles().contains_key(&NetEntityId(10)));
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, ClientEvent::NetEvent { .. }))
        );

        // The server's deletion drops the car at once; the other car stays.
        client.handle_reliable(removed(PlayerId::SERVER, 21), now, 120, &mut events);
        assert!(client.vehicle_removed(NetEntityId(10)));
        assert!(!client.vehicles().contains_key(&NetEntityId(10)));
        assert!(client.vehicles().contains_key(&NetEntityId(11)));

        // A snapshot from before the deletion arriving late cannot bring it back...
        client.handle_packet(snap(2, 21, vec![veh(10, 3.0)]), now, 130, &mut events);
        assert!(!client.vehicles().contains_key(&NetEntityId(10)));
        // ...a newer one can (the id was reused for a new car).
        client.handle_packet(snap(3, 22, vec![veh(10, 4.0)]), now, 140, &mut events);
        assert!(!client.vehicle_removed(NetEntityId(10)));
        assert_eq!(client.vehicles()[&NetEntityId(10)].pos[0], 4.0);

        // Tombstones expire with the stale timeout.
        let later = now + CLIENT_VEHICLE_STALE_TTL + Duration::from_millis(1);
        let other = ReliableMsg::NetEvent {
            target: EventTarget::Broadcast,
            sender_id: PlayerId::SERVER,
            name: EVENT_VEHICLE_REMOVED.to_owned(),
            payload: crate::types::encode_vehicle_removed(23, &[NetEntityId(11)]),
        };
        client.handle_reliable(other, later, 150, &mut events);
        assert_eq!(
            client.removed_vehicles.keys().copied().collect::<Vec<_>>(),
            vec![NetEntityId(11)]
        );
        assert!(client.vehicles().contains_key(&NetEntityId(10)));
        assert!(!client.vehicles().contains_key(&NetEntityId(11)));
    }

    fn receive_close(config: Option<NetImpairmentConfig>, reason: &str) -> Vec<(u32, String)> {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.set_nonblocking(true).unwrap();
        let mut client = connected_client_with_peers(&[]);
        client.socket = Some(match config {
            Some(cfg) => ClientSocket::Impaired(Box::new(ImpairedUdpSocket::new(tx, cfg))),
            None => ClientSocket::Raw(tx),
        });
        client.server_addr = Some(rx.local_addr().unwrap());
        client.handshake =
            HandshakeState::Established(Box::new(SessionCipher::from_keys(10, [1; 32], [2; 32])));
        let mut peer = SessionCipher::from_keys(10, [2; 32], [1; 32]);
        client.disconnect(reason);
        assert!(client.socket.is_none());
        let mut buf = [0; 2048];
        let mut clear = Vec::new();
        let mut delivered = Vec::new();
        loop {
            let n = match rx.recv_from(&mut buf) {
                Ok((size, _)) => size,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(err) => panic!("failed to read terminal packet: {err}"),
            };
            peer.decrypt_into(&buf[..n], &mut clear)
                .expect("each send uses its own nonce");
            let pkt = crate::codec::decode_packet(&clear).unwrap();
            let PacketPayload::Reliable(ReliableMsg::Disconnect { reason }) = pkt.payload else {
                panic!("wrong final message")
            };
            delivered.push((pkt.header.seq, reason));
        }
        delivered
    }

    #[test]
    fn closing_transport_repeats_one_ordered_notice_without_polling_again() {
        let reason = "driver quit";
        let packets = receive_close(None, reason);
        assert_eq!(packets.len(), 3);
        assert!(
            packets
                .iter()
                .all(|(seq, text)| *seq == packets[0].0 && text == reason)
        );
        let delay = NetImpairmentConfig {
            rtt_ms: 120,
            jitter_ms: 25,
            reorder_pct: 100.,
            ..Default::default()
        };
        assert_eq!(receive_close(Some(delay), reason), packets);
    }

    #[test]
    fn closing_transport_respects_simulated_loss_and_mtu_on_its_last_send() {
        for cfg in [
            NetImpairmentConfig {
                loss_pct: 100.,
                rtt_ms: 100,
                ..Default::default()
            },
            NetImpairmentConfig {
                mtu_bytes: 10,
                rtt_ms: 100,
                ..Default::default()
            },
        ] {
            assert!(receive_close(Some(cfg), "quit").is_empty());
        }
    }

    #[test]
    fn closing_transport_keeps_a_long_reason_encodable() {
        let prefix = "x".repeat(crate::MAX_STRING_LEN - 1);
        let packets = receive_close(None, &format!("{prefix}☃"));
        assert!(!packets.is_empty());
        assert!(packets.iter().all(|(_, text)| *text == prefix));
    }

    #[test]
    fn p1_06_and_p2_02_reset_disconnected_clears_all_session_fields_and_force_teleport_event() {
        let mut client = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();

        client.authenticated_server_ed_pub = Some([0x11; 32]);
        client.pinned_server_ed_pub = Some([0x22; 32]);
        client.server_endpoint_label = "server-a.example:30120".to_owned();
        client
            .authenticated_manifests
            .entry("freeroam".to_owned())
            .or_default()
            .insert("client.lua".to_owned(), ([0x33; 32], 128));

        // P2-02: ForceTeleport pushes pending_force_teleports and emits read-only "cta:teleported" (NOT "admin:tp").
        client.handle_reliable(
            ReliableMsg::ForceTeleport(ForceTeleport {
                pos: [100.0, 200.0, 30.0],
                heading: 1.5,
                reason: "test".to_owned(),
            }),
            now,
            150,
            &mut events,
        );
        assert_eq!(client.pending_force_teleports.len(), 1);
        assert!(events.iter().any(|ev| matches!(
            ev,
            ClientEvent::NetEvent { name, .. } if name == "cta:teleported"
        )));
        assert!(!events.iter().any(|ev| matches!(
            ev,
            ClientEvent::NetEvent { name, .. } if name == "admin:tp"
        )));

        // P1-06: disconnect() / reset_disconnected() clears all 5 previously leaked fields.
        client.disconnect("switch server");
        assert!(client.authenticated_manifests().is_empty());
        assert!(client.drain_force_teleports().is_empty());
        assert!(client.server_ed_pub().is_none());
        assert!(client.pinned_server_ed_pub.is_none());
        assert!(client.server_endpoint_label.is_empty());
        assert!(client.latest_server_time_ms().is_none());
    }

    #[test]
    fn unverified_server_challenge_does_not_persist_tofu_pin() {
        let now = Instant::now();
        let tofu_path = std::env::temp_dir().join(format!(
            "cta_sec09_tofu_{}_{}.json",
            std::process::id(),
            now.elapsed().as_nanos()
        ));
        let _ = std::fs::remove_file(&tofu_path);

        let mut client = ClientTransport::new();
        client.set_identity(PlayerIdentity::generate().unwrap());
        client.set_known_servers_path(&tofu_path);
        client.server_endpoint_label = "example.org:30120".to_owned();
        let client_random = [0x42u8; 8];
        let (eph_secret, eph_pub) = generate_x25519_keypair().unwrap();
        let hello_packet = encode_client_hello(client_random, eph_pub, [0x11; 32]);
        client.status = ConnectionStatus::Connecting;
        client.handshake = HandshakeState::SentHello {
            client_random,
            eph_secret,
            eph_pub,
            hello_packet,
            last_sent: now,
        };

        // 1. Unauthenticated HandshakeReject during SentHello MUST be ignored (no disconnect).
        let spoof_reject = crate::crypto::encode_handshake_reject(client_random, "spoofed");
        let mut events = Vec::new();
        client.handle_wire_datagram(&spoof_reject, now, 100, &mut events);
        assert_eq!(client.status(), ConnectionStatus::Connecting);
        assert!(events.is_empty());

        // 2. Unsigned ServerChallenge advances to SentAuth, but MUST NOT persist TOFU pin or
        //    expose `authenticated_server_ed_pub` before ServerHello signature verification!
        let attacker_ed = [0x99u8; 32];
        let challenge = crate::crypto::encode_server_challenge(
            client_random,
            1,
            [0x55; 32],
            [0x77; 32],
            attacker_ed,
        );
        client.handle_wire_datagram(&challenge, now, 110, &mut events);
        assert!(
            client.server_ed_pub().is_none(),
            "authenticated_server_ed_pub must stay None until ServerHello verifies"
        );
        assert!(
            !tofu_path.exists(),
            "known_servers.json must NOT be created from unverified ServerChallenge"
        );
        let _ = std::fs::remove_file(&tofu_path);
    }

    #[test]
    fn extreme_server_timestamp_does_not_overflow_clock_offset() {
        let mut client = ClientTransport::new();
        // Force extreme epoch + local time values that would previously panic on `prev * 7 + sample`.
        client.server_time_offset_ms = Some(i64::MAX / 2);
        let _ = client.unwrap_server_time_ms(u32::MAX, u64::MAX);
        client.server_time_offset_ms = Some(i64::MIN / 2);
        let _ = client.unwrap_server_time_ms(0, 0);

        // Verify remote_players respects MAX_REMOTE_PLAYERS cap.
        let now = Instant::now();
        let mut events = Vec::new();
        client.local_player_id = Some(PlayerId(1));
        for pid in 2u16..=(MAX_REMOTE_PLAYERS as u16 + 50) {
            client.handle_reliable(
                ReliableMsg::PlayerJoin {
                    player: PeerInfo {
                        player_id: PlayerId(pid),
                        nickname: format!("p{pid}"),
                        ped_model: 0,
                    },
                },
                now,
                100,
                &mut events,
            );
        }
        assert_eq!(client.remote_players().len(), MAX_REMOTE_PLAYERS);

        // Verify ResourceManifest rejects inconsistent continuation chunks.
        client.handle_reliable(
            ReliableMsg::ResourceManifest(crate::types::ResourceManifestPacket {
                resource: "res_a".to_owned(),
                revision: 2,
                chunk_index: 0,
                total_chunks: 2,
                blake3_root: [0x11; 32],
                files: vec![crate::types::ResourceManifestFile {
                    path: "a.lua".to_owned(),
                    blake3: [0xAA; 32],
                    size: 10,
                }],
            }),
            now,
            110,
            &mut events,
        );
        // Mismatched blake3_root on chunk 1 -> dropped!
        client.handle_reliable(
            ReliableMsg::ResourceManifest(crate::types::ResourceManifestPacket {
                resource: "res_a".to_owned(),
                revision: 2,
                chunk_index: 1,
                total_chunks: 2,
                blake3_root: [0x22; 32],
                files: vec![crate::types::ResourceManifestFile {
                    path: "evil.lua".to_owned(),
                    blake3: [0xBB; 32],
                    size: 10,
                }],
            }),
            now,
            120,
            &mut events,
        );
        let files = client.authenticated_manifests().get("res_a").unwrap();
        assert!(files.contains_key("a.lua"));
        assert!(!files.contains_key("evil.lua"));
    }

    #[test]
    fn normalize_server_endpoint_appends_default_port_and_unifies_tofu_keys() {
        assert_eq!(
            normalize_server_endpoint("play.americasm.tech"),
            format!("play.americasm.tech:{DEFAULT_PORT}")
        );
        assert_eq!(
            normalize_server_endpoint("136.148.214.244"),
            format!("136.148.214.244:{DEFAULT_PORT}")
        );
        assert_eq!(
            normalize_server_endpoint("play.americasm.tech:30125"),
            "play.americasm.tech:30125"
        );
        assert_eq!(
            normalize_server_endpoint("americasm://play.americasm.tech"),
            format!("play.americasm.tech:{DEFAULT_PORT}")
        );
        assert_eq!(
            normalize_server_endpoint("  AMERICASM://play.americasm.tech/  "),
            format!("play.americasm.tech:{DEFAULT_PORT}")
        );
        assert_eq!(
            normalize_server_endpoint("cta://136.148.214.244/"),
            format!("136.148.214.244:{DEFAULT_PORT}")
        );
        assert_eq!(
            normalize_server_endpoint("udp://play.americasm.tech:30125/"),
            "play.americasm.tech:30125"
        );
        assert_eq!(
            normalize_server_endpoint("[::1]"),
            format!("[::1]:{DEFAULT_PORT}")
        );
        assert_eq!(normalize_server_endpoint("[::1]:30125"), "[::1]:30125");
        assert_eq!(
            normalize_server_endpoint("::1"),
            format!("[::1]:{DEFAULT_PORT}")
        );
        assert_eq!(normalize_server_endpoint("   "), "");
        assert_eq!(normalize_server_endpoint("americasm://"), "");

        // TOFU endpoint key must match identically across bare host, scheme URL, and explicit default port.
        let mut c1 = ClientTransport::new();
        c1.server_endpoint_label = "play.americasm.tech".to_owned();
        let mut c2 = ClientTransport::new();
        c2.server_endpoint_label = "AMERICASM://PLAY.AMERICASM.TECH/".to_owned();
        let mut c3 = ClientTransport::new();
        c3.server_endpoint_label = format!("play.americasm.tech:{DEFAULT_PORT}");
        assert_eq!(
            c1.tofu_endpoint_key(),
            format!("play.americasm.tech:{DEFAULT_PORT}")
        );
        assert_eq!(c1.tofu_endpoint_key(), c2.tofu_endpoint_key());
        assert_eq!(c1.tofu_endpoint_key(), c3.tofu_endpoint_key());

        // Real socket resolution via connect() accepts bare IPv4 without explicit port.
        let mut live = ClientTransport::new();
        live.connect("127.0.0.1", "BareIp", 0)
            .expect("bare IPv4 should resolve with DEFAULT_PORT");
        assert_eq!(
            live.server_addr,
            Some(SocketAddr::from(([127, 0, 0, 1], DEFAULT_PORT)))
        );
        assert_eq!(
            live.tofu_endpoint_key(),
            format!("127.0.0.1:{DEFAULT_PORT}")
        );
        live.disconnect("test cleanup");
    }

    #[test]
    fn life_order_script_spawn_stays_between_moves_and_ignores_peer_payloads() {
        let mut client = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();
        let spawn = |sender_id| ReliableMsg::NetEvent {
            sender_id,
            name: "cta:spawn:ServerRespawn".into(),
            target: EventTarget::Player(PlayerId(1)),
            payload: vec![42],
        };
        let tp = ForceTeleport {
            pos: [1., 2., 3.],
            heading: 1.,
            reason: "script".into(),
        };
        let (_, changes) = client.collect_life_events(|c| {
            c.handle_reliable(
                ReliableMsg::ForceTeleport(tp.clone()),
                now,
                101,
                &mut events,
            );
            c.handle_reliable(spawn(PlayerId(2)), now, 102, &mut events);
            c.handle_reliable(spawn(PlayerId::SERVER), now, 103, &mut events);
            c.handle_reliable(
                ReliableMsg::ForceTeleport(tp.clone()),
                now,
                104,
                &mut events,
            );
        });
        assert_eq!(events.len(), 4, "keep script notifications");
        assert_eq!(
            changes,
            [
                LifeEvent::Teleport(tp.clone()),
                LifeEvent::ScriptSpawn(vec![42]),
                LifeEvent::Teleport(tp),
            ]
        );
    }

    #[test]
    fn life_order_disconnect_drops_this_polls_changes_and_preserves_legacy_drains() {
        let mut client = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();
        let died = PlayerDied {
            player_id: PlayerId(1),
            killer_id: None,
            weapon_hash: 0,
            pos: [1., 2., 3.],
        };
        let (_, changes) = client.collect_life_events(|c| {
            c.handle_reliable(ReliableMsg::PlayerDied(died.clone()), now, 101, &mut events);
            c.reset_disconnected(None);
        });
        assert!(changes.is_empty());
        client.handle_reliable(ReliableMsg::PlayerDied(died.clone()), now, 102, &mut events);
        assert_eq!(
            client.drain_world_events(),
            [WorldSyncEvent::PlayerDied(died)]
        );
    }

    #[test]
    fn life_order_split_polls_preserve_both_directions_and_local_script_target() {
        let now = Instant::now();
        let mut events = Vec::new();
        let died = PlayerDied {
            player_id: PlayerId(1),
            killer_id: None,
            weapon_hash: 0,
            pos: [1., 2., 3.],
        };
        let revive = ServerRespawn {
            player_id: PlayerId(1),
            pos: [8., 9., 30.],
            heading: 1.,
            health: 85.,
            ped_model: 0,
        };
        let moved = ForceTeleport {
            pos: [15., 22., 30.],
            heading: 2.,
            reason: "correction".into(),
        };
        let messages = [
            ReliableMsg::ForceTeleport(moved.clone()),
            ReliableMsg::ServerRespawn(revive.clone()),
            ReliableMsg::PlayerDied(died.clone()),
            ReliableMsg::NetEvent {
                sender_id: PlayerId::SERVER,
                name: "cta:spawn:ServerRespawn".into(),
                target: EventTarget::Player(PlayerId(2)),
                payload: vec![42],
            },
            ReliableMsg::ServerRespawn(revive.clone()),
            ReliableMsg::ForceTeleport(moved.clone()),
        ];
        let expected = [
            LifeEvent::Teleport(moved.clone()),
            LifeEvent::Respawn(revive.clone()),
            LifeEvent::Death(died),
            LifeEvent::Respawn(revive),
            LifeEvent::Teleport(moved),
        ];
        for split in 0..=messages.len() {
            let mut client = connected_client_with_peers(&[2]);
            let mut sender = ReliableChannel::new();
            let mut changes = Vec::new();
            for batch in [&messages[..split], &messages[split..]] {
                let (_, part) = client.collect_life_events(|c| {
                    for message in batch {
                        let packet = sender.queue_reliable(message.clone(), now);
                        c.handle_packet(packet, now, 101, &mut events);
                    }
                });
                changes.extend(part);
            }
            assert_eq!(changes, expected, "split at {split}");
        }
    }

    #[test]
    fn life_order_gap_recovery_keeps_a_newer_move_after_the_revive() {
        let mut client = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut sender = ReliableChannel::new();
        let revive = ServerRespawn {
            player_id: PlayerId(1),
            pos: [1., 2., 30.],
            heading: 1.,
            health: 85.,
            ped_model: 0,
        };
        let station = ForceTeleport {
            pos: [8., 9., 31.],
            heading: 2.,
            reason: "script".into(),
        };
        let first = sender.queue_reliable(ReliableMsg::ServerRespawn(revive.clone()), now);
        let next = sender.queue_reliable(ReliableMsg::ForceTeleport(station.clone()), now);
        let mut events = Vec::new();
        let (_, changes) = client.collect_life_events(|c| {
            c.handle_packet(next.clone(), now, 101, &mut events);
            c.handle_packet(first, now, 102, &mut events);
            c.handle_packet(next, now, 103, &mut events);
        });
        assert_eq!(
            changes,
            [LifeEvent::Respawn(revive), LifeEvent::Teleport(station)]
        );
        assert!(client.drain_force_teleports().is_empty());
        assert!(client.drain_world_events().is_empty());
        assert!(
            matches!(events.as_slice(), [ClientEvent::NetEvent { name, .. }] if name == "cta:teleported")
        );
    }

    fn chat_packet(seq: u32, message: &str) -> Packet {
        Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::RELIABLE,
                seq,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Reliable(ReliableMsg::Chat {
                sender_id: PlayerId(2),
                sender_name: "Peer-2".to_owned(),
                message: message.to_owned(),
            }),
        }
    }

    fn chat_messages(events: &[ClientEvent]) -> Vec<&str> {
        events
            .iter()
            .filter_map(|e| match e {
                ClientEvent::Chat { message, .. } => Some(message.as_str()),
                _ => None,
            })
            .collect()
    }

    /// A newer server's unknown reliable message must not block the lane behind it.
    #[test]
    fn client_refused_resend_keeps_pending_ack_and_original_deadline() {
        let mut client = connected_client_with_peers(&[2]);
        client.handshake =
            HandshakeState::Established(Box::new(SessionCipher::from_keys(10, [1; 32], [2; 32])));
        client.socket = None;
        let now = Instant::now();
        client.last_ping_sent = now;
        client.reliable.reset();
        client.reliable.try_queue_reliable(
            ReliableMsg::Ping { nonce: 5, client_time_ms: 0 },
            now - DEFAULT_RESEND_INTERVAL,
        ).unwrap();
        client.handle_packet(chat_packet(1, "hello"), now, 100, &mut Vec::new());
        assert!(client.reliable.needs_ack());
        client.poll();
        assert_eq!(
            (client.reliable.needs_ack(), client.reliable.collect_resends(now, DEFAULT_RESEND_INTERVAL).len()),
            (true, 1)
        );
    }

    #[test]
    fn crossplay_unknown_reliable_tag_is_acked_and_lane_keeps_flowing() {
        let mut client = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();

        // Seq 2 arrives first and waits for seq 1.
        client.handle_packet(chat_packet(2, "after"), now, 100, &mut events);
        assert!(chat_messages(&events).is_empty());

        // Seq 1 carries a tag this build does not know.
        let mut wire = crate::codec::encode_packet(&chat_packet(1, "x")).unwrap();
        wire[crate::types::PACKET_HEADER_SIZE] = 200;
        let DecodedPacket::Skipped(skipped) = decode_packet_compat(&wire).unwrap() else {
            panic!("unknown tag must be skippable");
        };
        client.handle_skipped_packet(skipped, now, 110, &mut events);

        assert_eq!(chat_messages(&events), ["after"]);
        assert_eq!(client.skipped_unknown_packets(), 1);
        // The skipped sequence is covered by the cumulative ACK sent back to the server.
        assert_eq!(client.reliable.build_ack_only().header.ack, 2);
    }

    /// The server's build descriptor is consumed by the transport and never reaches scripts.
    #[test]
    fn crossplay_server_build_descriptor_is_stored_not_forwarded() {
        let mut client = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();
        assert!(client.server_build_info().is_none());
        assert!(!client.server_compat().tolerates_unknown());
        let driven = VehicleState {
            inputs: Some(VehicleInputs::from_f32(0.5, 1.0, 0.0, 0.0)),
            ..VehicleState::default()
        };
        assert_eq!(client.sendable_inputs(&driven), None);
        assert!(client.server_compat().is_compatible());

        let build_event = |sender_id: PlayerId, payload: Vec<u8>| ReliableMsg::NetEvent {
            target: EventTarget::Player(PlayerId(1)),
            sender_id,
            name: EVENT_COMPAT_BUILD.to_owned(),
            payload,
        };
        // A descriptor relayed from another player is ignored.
        client.handle_reliable(
            build_event(PlayerId(2), BuildInfo::local().encode()),
            now,
            100,
            &mut events,
        );
        assert!(client.server_build_info().is_none());
        // Garbage from the server is ignored too.
        client.handle_reliable(
            build_event(PlayerId::SERVER, vec![1, 2, 3]),
            now,
            100,
            &mut events,
        );
        assert!(client.server_build_info().is_none());

        client.handle_reliable(
            build_event(PlayerId::SERVER, BuildInfo::local().encode()),
            now,
            100,
            &mut events,
        );
        assert_eq!(client.server_build_info(), Some(&BuildInfo::local()));
        assert!(client.server_compat().tolerates_unknown());
        assert!(client.server_compat().same_release);
        assert_eq!(client.sendable_inputs(&driven), driven.inputs);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, ClientEvent::NetEvent { .. })),
            "build descriptor must not surface as a script NetEvent"
        );
    }

    #[test]
    fn p0_3_slim_seated_hydration_fallbacks_and_3d_quat_yaw() {
        let mut client = connected_client_with_peers(&[2]);
        client.negotiated_lmp3_caps = crate::lmp3::Lmp3Capabilities::IMPLEMENTED;
        let now = Instant::now();
        let mut events = Vec::new();
        let vid = NetEntityId(77);

        // 1. Cache miss with no prior snapshot falls back to player pos/heading (NEVER [0,0,0]).
        let slim_no_veh = PlayerState {
            player_id: PlayerId(2),
            seq: 1,
            pos: [120.0, 240.0, 15.0],
            heading: 1.25,
            flags: crate::types::player_flags::IN_VEHICLE,
            veh_net_id: vid,
            veh_model: 0,
            veh_pos: [0.0, 0.0, 0.0],
            veh_heading: 0.0,
            ..PlayerState::default()
        };
        let pkt1 = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                seq: 1,
                ack: 0,
                ack_bits: 0,
                flags: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick: 10,
                server_time_ms: 500,
                states: vec![slim_no_veh],
            }),
        };
        client.handle_packet(pkt1, now, 500, &mut events);
        let st1 = client
            .remote_players
            .get(&PlayerId(2))
            .unwrap()
            .latest_state()
            .unwrap()
            .clone();
        assert_eq!(st1.veh_pos, [120.0, 240.0, 15.0]);
        assert!((st1.veh_heading - 1.25).abs() < 1e-5);

        // 2. Vehicle arrives with 3D pitch + yaw quaternion AND negated double-cover sign.
        let yaw = 0.75_f32;
        let pitch = 0.35_f32;
        let roll = -0.20_f32;
        let (sy, cy) = (yaw * 0.5).sin_cos();
        let (sp, cp) = (pitch * 0.5).sin_cos();
        let (sr, cr) = (roll * 0.5).sin_cos();
        // ZYX quaternion [x, y, z, w], negated to test double-cover invariance!
        let q = [
            -(sr * cp * cy - cr * sp * sy),
            -(cr * sp * cy + sr * cp * sy),
            -(cr * cp * sy - sr * sp * cy),
            -(cr * cp * cy + sr * sp * sy),
        ];
        client.vehicles.insert(
            vid,
            VehicleState {
                net_id: vid,
                model: 0xDEAD_BEEF,
                pos: [125.0, 245.0, 16.0],
                rot_quat: q,
                ..VehicleState::default()
            },
        );
        let slim_with_veh = PlayerState {
            player_id: PlayerId(2),
            seq: 2,
            pos: [125.0, 245.0, 16.0],
            heading: 0.0,
            flags: crate::types::player_flags::IN_VEHICLE,
            veh_net_id: vid,
            veh_model: 0,
            veh_pos: [0.0, 0.0, 0.0],
            veh_heading: 0.0,
            ..PlayerState::default()
        };
        let pkt2 = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                seq: 2,
                ack: 0,
                ack_bits: 0,
                flags: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick: 11,
                server_time_ms: 550,
                states: vec![slim_with_veh],
            }),
        };
        client.handle_packet(pkt2, now, 550, &mut events);
        let st2 = client
            .remote_players
            .get(&PlayerId(2))
            .unwrap()
            .latest_state()
            .unwrap()
            .clone();
        assert_eq!(st2.veh_model, 0xDEAD_BEEF);
        assert_eq!(st2.veh_pos, [125.0, 245.0, 16.0]);
        assert!(
            (st2.veh_heading - yaw).abs() < 1e-4,
            "3D ZYX quat yaw extraction failed: got {}, expected {}",
            st2.veh_heading,
            yaw
        );

        // 3. Vehicle drops from cache; next slim snapshot preserves prior cached veh_model/veh_pos/veh_heading.
        client.vehicles.remove(&vid);
        let slim_after_drop = PlayerState {
            player_id: PlayerId(2),
            seq: 3,
            pos: [130.0, 250.0, 16.0],
            heading: 0.0,
            flags: crate::types::player_flags::IN_VEHICLE,
            veh_net_id: vid,
            veh_model: 0,
            veh_pos: [0.0, 0.0, 0.0],
            veh_heading: 0.0,
            ..PlayerState::default()
        };
        let pkt3 = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                seq: 3,
                ack: 0,
                ack_bits: 0,
                flags: 0,
            },
            payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick: 12,
                server_time_ms: 600,
                states: vec![slim_after_drop],
            }),
        };
        client.handle_packet(pkt3, now, 600, &mut events);
        let st3 = client
            .remote_players
            .get(&PlayerId(2))
            .unwrap()
            .latest_state()
            .unwrap()
            .clone();
        assert_eq!(st3.veh_model, 0xDEAD_BEEF);
        assert_eq!(st3.veh_pos, [125.0, 245.0, 16.0]);
        assert!((st3.veh_heading - yaw).abs() < 1e-4);
    }

    #[test]
    fn p1_2_vehicle_extended_and_owner_epochs_pruned_on_remove_and_bag_prune() {
        let mut client = connected_client_with_peers(&[2]);
        let now = Instant::now();
        let mut events = Vec::new();
        let v1 = NetEntityId(101);
        let v2 = NetEntityId(102);

        client
            .vehicle_extended
            .insert(v1, crate::vehicle_ext::VehicleExtendedState::new(v1));
        client.entity_owner_epochs.insert(v1, 5);
        client
            .vehicle_extended
            .insert(v2, crate::vehicle_ext::VehicleExtendedState::new(v2));
        client.entity_owner_epochs.insert(v2, 9);

        // EVENT_VEHICLE_REMOVED prunes v1.
        client.drop_removed_vehicles(10, &[v1], now);
        assert!(client.vehicle_extended(v1).is_none());
        assert!(client.entity_owner_epoch(v1).is_none());
        assert!(client.vehicle_extended(v2).is_some());

        // EVENT_LMP3_BAG_PRUNE for Entity(v2) prunes v2.
        let prune_payload =
            crate::lmp3::encode_scoped_bag_prune_payloads(&[BagTarget::Entity(v2)])
                .pop()
                .unwrap();
        client.handle_reliable(
            ReliableMsg::NetEvent {
                target: EventTarget::Player(PlayerId(1)),
                sender_id: PlayerId::SERVER,
                name: crate::lmp3::EVENT_LMP3_BAG_PRUNE.to_owned(),
                payload: prune_payload,
            },
            now,
            100,
            &mut events,
        );
        assert!(client.vehicle_extended(v2).is_none());
        assert!(client.entity_owner_epoch(v2).is_none());
    }

    #[test]
    fn t007_send_local_state_preserves_capture_tick_ms_and_fills_zero() {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback sink");
        srv_sock.set_nonblocking(false).unwrap();
        srv_sock
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();

        let cli_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client sock");
        cli_sock.set_nonblocking(true).unwrap();

        let mut client = ClientTransport::new();
        client.started_at = Instant::now() - Duration::from_secs(5);
        client.local_player_id = Some(PlayerId(1));
        client.status = ConnectionStatus::Connected;
        client.server_addr = Some(srv_addr);
        client.socket = Some(ClientSocket::Raw(cli_sock));
        client.handshake =
            HandshakeState::Established(Box::new(SessionCipher::from_keys(10, [1; 32], [2; 32])));
        let mut peer_cipher = SessionCipher::from_keys(10, [2; 32], [1; 32]);

        // Never returns 0 even right at `started_at`.
        assert!(client.local_tick_ms_at(client.started_at) >= 1);

        // 1. Non-zero capture stamp (e.g. captured 180 ms before send) MUST be preserved.
        let capture_stamp = client.local_tick_ms().saturating_sub(180).max(1);
        let captured = PlayerState {
            pos: [10.0, 20.0, 1.0],
            vel: [5.5, 0.0, 0.0],
            tick_ms: capture_stamp,
            ..PlayerState::default()
        };
        client.send_local_state(&captured).unwrap();

        let mut buf = [0u8; 2048];
        let mut clear = Vec::new();
        let (n, _) = srv_sock.recv_from(&mut buf).expect("recv captured state");
        peer_cipher
            .decrypt_into(&buf[..n], &mut clear)
            .expect("decrypt captured state");
        let pkt = crate::decode_packet(&clear).expect("decode captured state");
        match pkt.payload {
            PacketPayload::Unreliable(UnreliableMsg::LocalStateAcked { state, .. }) => {
                assert_eq!(
                    state.tick_ms, capture_stamp,
                    "send_local_state must preserve non-zero capture tick_ms"
                );
            }
            other => panic!("expected LocalStateAcked, got {other:?}"),
        }

        // 2. Zero tick_ms falls back to a non-zero send-time stamp.
        let unstamped = PlayerState {
            pos: [11.0, 20.0, 1.0],
            tick_ms: 0,
            ..PlayerState::default()
        };
        let min_send_ms = client.local_tick_ms();
        client.send_local_state(&unstamped).unwrap();
        let (n2, _) = srv_sock.recv_from(&mut buf).expect("recv unstamped state");
        clear.clear();
        peer_cipher
            .decrypt_into(&buf[..n2], &mut clear)
            .expect("decrypt unstamped state");
        let pkt2 = crate::decode_packet(&clear).expect("decode unstamped state");
        match pkt2.payload {
            PacketPayload::Unreliable(UnreliableMsg::LocalStateAcked { state, .. }) => {
                assert!(
                    state.tick_ms >= min_send_ms,
                    "zero tick_ms must fall back to send time (>= {min_send_ms}), got {}",
                    state.tick_ms
                );
            }
            other => panic!("expected LocalStateAcked, got {other:?}"),
        }
    }
}
