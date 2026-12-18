//! F05 — Server Availability Alerts for the AmericasM Launcher & Quick-Play Server Hub.
//!
//! Tracks watched favorite servers, detects offline-to-online recovery and full-to-open slot
//! availability, prevents notification spam via two-confirmation debounce + cooldown + dismissal
//! disarm, strictly rejects stale directory/heartbeat samples, supports optional zero-dependency
//! Windows desktop notifications, and enforces explicit two-step user confirmation before joining
//! from any notification.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`, inherited from `hub.rs`) with zero external crates.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use americasm_browser::LanDiscoveryEntry;
use americasm_proto::{KnownServersStore, MAX_ALLOWED_PLAYERS, ServerListing};
use thiserror::Error;

use super::refresh::Update;
use super::{
    HubPingResult, HubServerEntry, guard_installer_mp_write_path, sanitize_direct_connect_addr,
};
use crate::{ConnectTarget, DATA_MP_SUBDIR, InstallerError, atomic_write, escape_json};

/// Persisted availability alert preferences and watch rules inside `<target>\data-mp\`.
pub const AVAILABILITY_ALERTS_FILENAME: &str = "availability_alerts.json";

/// Hard upper bound on simultaneously watched servers.
pub const MAX_WATCHED_SERVERS: usize = 64;

/// Hard upper bound on retained alert records in memory.
pub const MAX_ALERT_HISTORY: usize = 128;

/// Hard upper bound on `availability_alerts.json` size (`128 KiB`).
pub const MAX_ALERTS_FILE_BYTES: usize = 128 * 1024;

/// Minimum consecutive fresh confirmation samples before an availability alert may fire.
pub const MIN_CONFIRMATION_SAMPLES: u8 = 2;

/// Default consecutive fresh confirmation samples (two-confirmation debounce).
pub const DEFAULT_CONFIRMATION_SAMPLES: u8 = 2;

/// Maximum configurable consecutive confirmation samples.
pub const MAX_CONFIRMATION_SAMPLES: u8 = 10;

/// Default per-server notification cooldown in seconds (5 minutes).
pub const DEFAULT_COOLDOWN_SECS: u64 = 300;

/// Minimum per-server notification cooldown in seconds.
pub const MIN_COOLDOWN_SECS: u64 = 30;

/// Maximum per-server notification cooldown in seconds (24 hours).
pub const MAX_COOLDOWN_SECS: u64 = 86_400;

/// Default maximum age for directory heartbeat timestamps before treated as stale (90s).
pub const DEFAULT_STALE_HEARTBEAT_SECS: u64 = 90;

/// Minimum configurable stale-heartbeat threshold (seconds).
pub const MIN_STALE_HEARTBEAT_SECS: u64 = 15;

/// Maximum configurable stale-heartbeat threshold (seconds).
pub const MAX_STALE_HEARTBEAT_SECS: u64 = 600;

/// Maximum allowed future clock skew for a directory heartbeat timestamp (seconds).
pub const MAX_FUTURE_SKEW_SECS: u64 = 120;

/// Default minimum open player slots required before firing a slot-available alert.
pub const DEFAULT_MIN_FREE_SLOTS: u16 = 1;

/// Maximum configurable minimum open player slots.
pub const MAX_MIN_FREE_SLOTS: u16 = 64;

/// Default hub watch poll interval in seconds.
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 30;

/// Minimum hub watch poll interval in seconds.
pub const MIN_POLL_INTERVAL_SECS: u64 = 10;

/// Maximum hub watch poll interval in seconds.
pub const MAX_POLL_INTERVAL_SECS: u64 = 600;

/// Time-to-live (seconds) for an explicit join-from-notification confirmation dialog.
pub const JOIN_CONFIRMATION_TTL_SECS: u64 = 60;

/// Maximum character length for a sanitized desktop notification title.
pub const MAX_DESKTOP_TITLE_CHARS: usize = 96;

/// Maximum character length for a sanitized desktop notification body.
pub const MAX_DESKTOP_BODY_CHARS: usize = 240;

/// Errors returned by availability alert watch management and join confirmation flows.
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum AlertError {
    #[error("invalid server endpoint '{0}'")]
    InvalidEndpoint(String),
    #[error("maximum watched server limit ({MAX_WATCHED_SERVERS}) reached")]
    WatchLimitReached,
    #[error("alert #{0} was not found")]
    AlertNotFound(u64),
    #[error("alert #{0} is already dismissed or consumed")]
    AlertInactive(u64),
    #[error("explicit user join confirmation has not been requested for alert #{0}")]
    ConfirmationNotRequested(u64),
    #[error("join confirmation token is invalid for alert #{0}")]
    InvalidConfirmationToken(u64),
    #[error("join confirmation for alert #{0} expired; click Join again to reconfirm")]
    ConfirmationExpired(u64),
}

/// User-configurable preferences for Server Availability Alerts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlertPreferences {
    /// Master switch for all server availability alerts.
    pub enabled: bool,
    /// Automatically watch servers marked as favorite in the Quick-Play Hub.
    pub watch_favorites_automatically: bool,
    /// Notify when a watched offline server returns online.
    pub notify_server_online: bool,
    /// Notify when a watched full server opens up free slots.
    pub notify_slot_available: bool,
    /// Opt-in Windows desktop notification dispatch (zero paid services).
    pub desktop_notifications: bool,
    /// Show flat industrial in-app notification banners inside the Hub.
    pub in_app_banner: bool,
    /// Consecutive fresh samples required before firing an alert (clamped to `2..=10`).
    pub confirmation_samples: u8,
    /// Minimum seconds between alerts for the same watched server (`30..=86400`).
    pub cooldown_secs: u64,
    /// Maximum directory heartbeat age in seconds before samples are rejected as stale (`15..=600`).
    pub stale_heartbeat_secs: u64,
    /// Minimum free slots required before a full server triggers a slot alert (`1..=64`).
    pub min_free_slots: u16,
    /// Recommended hub background watch poll interval in seconds (`10..=600`).
    pub poll_interval_secs: u64,
    /// Suppress alerts during configured UTC quiet hours.
    pub quiet_hours_enabled: bool,
    /// Quiet-hours start hour in UTC (`0..=23`).
    pub quiet_hours_start_utc: u8,
    /// Quiet-hours end hour in UTC (`0..=23`).
    pub quiet_hours_end_utc: u8,
}

impl Default for AlertPreferences {
    fn default() -> Self {
        Self {
            enabled: true,
            watch_favorites_automatically: true,
            notify_server_online: true,
            notify_slot_available: true,
            desktop_notifications: false,
            in_app_banner: true,
            confirmation_samples: DEFAULT_CONFIRMATION_SAMPLES,
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
            stale_heartbeat_secs: DEFAULT_STALE_HEARTBEAT_SECS,
            min_free_slots: DEFAULT_MIN_FREE_SLOTS,
            poll_interval_secs: DEFAULT_POLL_INTERVAL_SECS,
            quiet_hours_enabled: false,
            quiet_hours_start_utc: 23,
            quiet_hours_end_utc: 7,
        }
    }
}

impl AlertPreferences {
    /// Returns a clamped copy enforcing all safety and anti-spam invariants.
    pub fn sanitized(&self) -> Self {
        Self {
            enabled: self.enabled,
            watch_favorites_automatically: self.watch_favorites_automatically,
            notify_server_online: self.notify_server_online,
            notify_slot_available: self.notify_slot_available,
            desktop_notifications: self.desktop_notifications,
            in_app_banner: self.in_app_banner,
            confirmation_samples: self
                .confirmation_samples
                .clamp(MIN_CONFIRMATION_SAMPLES, MAX_CONFIRMATION_SAMPLES),
            cooldown_secs: self
                .cooldown_secs
                .clamp(MIN_COOLDOWN_SECS, MAX_COOLDOWN_SECS),
            stale_heartbeat_secs: self
                .stale_heartbeat_secs
                .clamp(MIN_STALE_HEARTBEAT_SECS, MAX_STALE_HEARTBEAT_SECS),
            min_free_slots: self
                .min_free_slots
                .clamp(DEFAULT_MIN_FREE_SLOTS, MAX_MIN_FREE_SLOTS),
            poll_interval_secs: self
                .poll_interval_secs
                .clamp(MIN_POLL_INTERVAL_SECS, MAX_POLL_INTERVAL_SECS),
            quiet_hours_enabled: self.quiet_hours_enabled,
            quiet_hours_start_utc: self.quiet_hours_start_utc.min(23),
            quiet_hours_end_utc: self.quiet_hours_end_utc.min(23),
        }
    }

    /// Returns `true` when `now_unix` falls inside the configured UTC quiet-hours window.
    pub fn is_quiet_hour(&self, now_unix: u64) -> bool {
        if !self.quiet_hours_enabled {
            return false;
        }
        let hour = ((now_unix / 3600) % 24) as u8;
        let start = self.quiet_hours_start_utc.min(23);
        let end = self.quiet_hours_end_utc.min(23);
        if start == end {
            return true;
        }
        if start < end {
            hour >= start && hour < end
        } else {
            hour >= start || hour < end
        }
    }
}

/// Per-server watch rule persisted in `<target>\data-mp\availability_alerts.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchedServerRule {
    pub endpoint: String,
    pub display_name: String,
    pub watch_online: bool,
    pub watch_slot_available: bool,
    pub min_free_slots_override: Option<u16>,
    /// `false` after dismissal disarm until the user explicitly re-arms the watch.
    pub armed: bool,
    /// `true` when added automatically because the server is marked as a Hub favorite.
    pub auto_watched_favorite: bool,
}

impl WatchedServerRule {
    pub fn new(endpoint: &str, display_name: &str) -> Result<Self, AlertError> {
        let canonical = canonicalize_watch_endpoint(endpoint)?;
        let label = sanitize_label(display_name);
        Ok(Self {
            display_name: if label.is_empty() {
                canonical.clone()
            } else {
                label
            },
            endpoint: canonical,
            watch_online: true,
            watch_slot_available: true,
            min_free_slots_override: None,
            armed: true,
            auto_watched_favorite: false,
        })
    }

    /// Effective minimum free slots required for this server.
    pub fn effective_min_free_slots(&self, prefs: &AlertPreferences) -> u16 {
        self.min_free_slots_override
            .unwrap_or(prefs.min_free_slots)
            .clamp(DEFAULT_MIN_FREE_SLOTS, MAX_MIN_FREE_SLOTS)
    }
}

/// Origin of a server status observation, used to enforce heartbeat freshness checks.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ObservationSource {
    /// Direct live UDP `DiscoverResponse` or timeout probe from this launcher.
    DirectUdpProbe,
    /// Live LAN discovery probe response.
    LanDiscovery,
    /// Directory/masterlist listing entry carrying its signed heartbeat `last_seen_unix`.
    DirectoryHeartbeat { last_seen_unix: u64 },
}

/// Result of validating observation freshness and capacity sanity.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ObservationFreshness {
    Fresh,
    StaleHeartbeat { age_secs: u64, max_age_secs: u64 },
    MissingHeartbeatTimestamp,
    FutureHeartbeatSkew { ahead_secs: u64 },
    InvalidCapacity { players: u16, max_players: u16 },
}

/// Single server status observation fed into [`AvailabilityAlertTracker::ingest_observation`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerObservation {
    pub endpoint: String,
    pub server_name: Option<String>,
    pub online: Option<bool>,
    pub players: Option<(u16, u16)>,
    pub observed_at_unix: u64,
    pub source: ObservationSource,
}

impl ServerObservation {
    /// Builds an observation from a direct live [`HubPingResult`].
    pub fn from_ping(res: &HubPingResult, observed_at_unix: u64) -> Self {
        Self {
            endpoint: KnownServersStore::canonical_endpoint(&res.endpoint),
            server_name: res.server_name.clone(),
            online: Some(true),
            players: Some((res.player_count, res.max_players)),
            observed_at_unix,
            source: ObservationSource::DirectUdpProbe,
        }
    }

    /// Builds an explicit offline observation from an unanswered direct UDP probe.
    pub fn offline(endpoint: &str, observed_at_unix: u64) -> Self {
        Self {
            endpoint: KnownServersStore::canonical_endpoint(endpoint),
            server_name: None,
            online: Some(false),
            players: None,
            observed_at_unix,
            source: ObservationSource::DirectUdpProbe,
        }
    }

    /// Builds an observation from a live [`LanDiscoveryEntry`].
    pub fn from_lan(entry: &LanDiscoveryEntry, observed_at_unix: u64) -> Self {
        Self {
            endpoint: KnownServersStore::canonical_endpoint(&entry.addr.to_string()),
            server_name: (!entry.name.trim().is_empty()).then(|| entry.name.clone()),
            online: Some(true),
            players: Some((entry.players, entry.max_players)),
            observed_at_unix,
            source: ObservationSource::LanDiscovery,
        }
    }

    /// Builds an observation from a public directory [`ServerListing`].
    pub fn from_listing(listing: &ServerListing, observed_at_unix: u64) -> Self {
        Self {
            endpoint: KnownServersStore::canonical_endpoint(&listing.endpoint),
            server_name: (!listing.name.trim().is_empty()).then(|| listing.name.clone()),
            online: Some(true),
            players: Some((listing.players, listing.max_players)),
            observed_at_unix,
            source: ObservationSource::DirectoryHeartbeat {
                last_seen_unix: listing.last_seen_unix,
            },
        }
    }

    /// Builds an observation from a [`HubServerEntry`] plus optional directory `last_seen_unix`.
    pub fn from_hub_entry(
        entry: &HubServerEntry,
        observed_at_unix: u64,
        directory_last_seen_unix: Option<u64>,
    ) -> Self {
        let source = if entry.lan {
            ObservationSource::LanDiscovery
        } else if entry.ping_ms.is_some() || entry.online == Some(false) {
            ObservationSource::DirectUdpProbe
        } else if let Some(last_seen_unix) = directory_last_seen_unix {
            ObservationSource::DirectoryHeartbeat { last_seen_unix }
        } else if entry.listed {
            ObservationSource::DirectoryHeartbeat { last_seen_unix: 0 }
        } else {
            ObservationSource::DirectUdpProbe
        };

        let online = match source {
            ObservationSource::DirectoryHeartbeat { .. } if entry.listed => Some(true),
            _ => entry.online,
        };

        Self {
            endpoint: KnownServersStore::canonical_endpoint(&entry.endpoint),
            server_name: (!entry.name.trim().is_empty()).then(|| entry.name.clone()),
            online,
            players: entry.players,
            observed_at_unix,
            source,
        }
    }

    /// Validates heartbeat freshness and capacity bounds against `prefs`.
    pub fn check_freshness(&self, prefs: &AlertPreferences) -> ObservationFreshness {
        let prefs = prefs.sanitized();
        if let Some((players, max_players)) = self.players
            && (max_players == 0 || max_players > MAX_ALLOWED_PLAYERS || players > max_players)
        {
            return ObservationFreshness::InvalidCapacity {
                players,
                max_players,
            };
        }

        match self.source {
            ObservationSource::DirectUdpProbe | ObservationSource::LanDiscovery => {
                ObservationFreshness::Fresh
            }
            ObservationSource::DirectoryHeartbeat { last_seen_unix } => {
                if last_seen_unix == 0 {
                    return ObservationFreshness::MissingHeartbeatTimestamp;
                }
                if last_seen_unix > self.observed_at_unix {
                    let ahead_secs = last_seen_unix - self.observed_at_unix;
                    if ahead_secs > MAX_FUTURE_SKEW_SECS {
                        return ObservationFreshness::FutureHeartbeatSkew { ahead_secs };
                    }
                    return ObservationFreshness::Fresh;
                }
                let age_secs = self.observed_at_unix - last_seen_unix;
                if age_secs > prefs.stale_heartbeat_secs {
                    ObservationFreshness::StaleHeartbeat {
                        age_secs,
                        max_age_secs: prefs.stale_heartbeat_secs,
                    }
                } else {
                    ObservationFreshness::Fresh
                }
            }
        }
    }
}

/// Confirmed baseline state tracked per watched server.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum ServerBaselineState {
    #[default]
    Unknown,
    Offline,
    OnlineFull {
        max_players: u16,
    },
    OnlineOpen {
        players: u16,
        max_players: u16,
    },
}

/// Live runtime anti-spam and debounce state for a single watched server.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerWatchRuntime {
    pub baseline: ServerBaselineState,
    pub pending_online_confirmations: u8,
    pub pending_slot_confirmations: u8,
    pub pending_offline_confirmations: u8,
    pub confirmed_in_current_refresh: bool,
    pub last_fresh_unix: Option<u64>,
    pub last_fresh_directory_unix: Option<u64>,
    pub last_pending_sample_unix: Option<u64>,
    pub last_notified_unix: Option<u64>,
    pub last_stale_unix: Option<u64>,
    pub stale_samples_ignored: u64,
    pub cooldown_suppressions: u64,
}

/// Kind of availability transition that triggered an alert.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AvailabilityAlertKind {
    ServerCameOnline,
    SlotAvailable {
        players: u16,
        max_players: u16,
        free_slots: u16,
    },
}

/// Lifecycle state of an emitted availability alert.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AlertStatus {
    Active,
    AwaitingJoinConfirmation,
    Joined,
    Dismissed,
}

/// Emitted availability alert surfaced in the Hub banner and optionally as a Windows desktop notice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityAlert {
    pub alert_id: u64,
    pub endpoint: String,
    pub server_name: String,
    pub kind: AvailabilityAlertKind,
    pub created_at_unix: u64,
    pub title: String,
    pub body: String,
    pub status: AlertStatus,
}

/// Pending confirmation challenge shown before launching a server from a notification.
///
/// Clicking a notification NEVER launches the game directly; the UI must present this prompt and
/// feed `confirmation_token` back into [`AvailabilityAlertTracker::confirm_join_from_alert`] only
/// after the user explicitly confirms.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingJoinConfirmation {
    pub alert_id: u64,
    pub endpoint: String,
    pub server_name: String,
    pub prompt: String,
    pub confirmation_token: String,
    pub requested_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Flat industrial RGB color token (`DESIGN.md` — Design #2: Flat Industrial Catalog).
pub type RgbToken = (u8, u8, u8);

/// Flat industrial surface token (`--bg-surface: #232C39`).
pub const TOKEN_BG_SURFACE: RgbToken = (35, 44, 57);
/// Flat industrial 1px structural border (`--border: #2E3A4B`).
pub const TOKEN_BORDER: RgbToken = (46, 58, 75);
/// Flat industrial primary text (`--text-primary: #F0F4F8`).
pub const TOKEN_TEXT_PRIMARY: RgbToken = (240, 244, 248);
/// Flat industrial secondary text (`--text-secondary: #9AB0C4`).
pub const TOKEN_TEXT_SECONDARY: RgbToken = (154, 176, 196);
/// Flat industrial primary CTA (`--accent-play: #4C7A17`).
pub const TOKEN_ACCENT_PLAY: RgbToken = (76, 122, 23);
/// Flat industrial status ok (`--status-ok: #38B261`).
pub const TOKEN_STATUS_OK: RgbToken = (56, 178, 97);
/// Flat industrial blue accent (`--accent-blue: #4CA3E8`).
pub const TOKEN_ACCENT_BLUE: RgbToken = (76, 163, 232);

/// Pure-data Hub banner view model adhering strictly to `DESIGN.md` flat industrial tokens
/// (zero gradients, zero neon glow, 100% English UI copy).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlertBannerViewModel {
    pub alert_id: u64,
    pub badge_label: &'static str,
    pub title: String,
    pub body: String,
    pub primary_action_label: &'static str,
    pub secondary_action_label: &'static str,
    pub surface_rgb: RgbToken,
    pub border_rgb: RgbToken,
    pub accent_rgb: RgbToken,
    pub title_rgb: RgbToken,
    pub body_rgb: RgbToken,
    pub cta_rgb: RgbToken,
}

impl AlertBannerViewModel {
    /// Builds a flat-industrial Hub banner model for an active [`AvailabilityAlert`].
    pub fn from_alert(alert: &AvailabilityAlert) -> Self {
        let (badge_label, accent_rgb) = match alert.kind {
            AvailabilityAlertKind::ServerCameOnline => ("ONLINE", TOKEN_STATUS_OK),
            AvailabilityAlertKind::SlotAvailable { .. } => ("SLOT OPEN", TOKEN_ACCENT_BLUE),
        };
        Self {
            alert_id: alert.alert_id,
            badge_label,
            title: alert.title.clone(),
            body: alert.body.clone(),
            primary_action_label: "Join Server",
            secondary_action_label: "Dismiss",
            surface_rgb: TOKEN_BG_SURFACE,
            border_rgb: TOKEN_BORDER,
            accent_rgb,
            title_rgb: TOKEN_TEXT_PRIMARY,
            body_rgb: TOKEN_TEXT_SECONDARY,
            cta_rgb: TOKEN_ACCENT_PLAY,
        }
    }
}

/// Pure-data explicit join confirmation dialog view model (100% English, flat industrial tokens).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JoinConfirmationViewModel {
    pub alert_id: u64,
    pub heading: &'static str,
    pub prompt: String,
    pub confirm_label: &'static str,
    pub cancel_label: &'static str,
    pub confirmation_token: String,
    pub surface_rgb: RgbToken,
    pub border_rgb: RgbToken,
    pub confirm_cta_rgb: RgbToken,
}

impl JoinConfirmationViewModel {
    pub fn from_pending(pending: &PendingJoinConfirmation) -> Self {
        Self {
            alert_id: pending.alert_id,
            heading: "Confirm Server Join",
            prompt: pending.prompt.clone(),
            confirm_label: "Confirm Join",
            cancel_label: "Cancel",
            confirmation_token: pending.confirmation_token.clone(),
            surface_rgb: TOKEN_BG_SURFACE,
            border_rgb: TOKEN_BORDER,
            confirm_cta_rgb: TOKEN_ACCENT_PLAY,
        }
    }
}

/// Validated join target returned ONLY after explicit user confirmation succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfirmedJoinTarget {
    pub alert_id: u64,
    pub endpoint: String,
    pub server_name: String,
    pub connect_target: ConnectTarget,
}

/// Outcome of processing a single [`ServerObservation`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObservationOutcome {
    NotWatched,
    IgnoredStale(ObservationFreshness),
    IgnoredDisabledOrQuiet,
    IgnoredDisarmed,
    BaselineEstablished(ServerBaselineState),
    PendingConfirmation {
        kind: AvailabilityAlertKind,
        count: u8,
        required: u8,
    },
    SuppressedCooldown {
        remaining_secs: u64,
    },
    NoTransition,
    AlertFired(AvailabilityAlert),
}

/// Sanitized desktop notification payload handed to a [`DesktopNotifier`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DesktopNotificationPayload {
    pub alert_id: u64,
    pub endpoint: String,
    pub title: String,
    pub body: String,
}

impl DesktopNotificationPayload {
    /// Builds a sanitized, bounded desktop notification payload from an [`AvailabilityAlert`].
    pub fn from_alert(alert: &AvailabilityAlert) -> Self {
        Self {
            alert_id: alert.alert_id,
            endpoint: alert.endpoint.clone(),
            title: sanitize_desktop_text(&alert.title, MAX_DESKTOP_TITLE_CHARS),
            body: sanitize_desktop_text(&alert.body, MAX_DESKTOP_BODY_CHARS),
        }
    }
}

/// Abstraction for optional desktop notification delivery (enables clean testing with zero popups).
pub trait DesktopNotifier {
    fn send(&self, payload: &DesktopNotificationPayload) -> Result<(), String>;
}

/// Silent notifier used in tests or when desktop notifications are disabled.
#[derive(Copy, Clone, Debug, Default)]
pub struct NoopDesktopNotifier;

impl DesktopNotifier for NoopDesktopNotifier {
    fn send(&self, _payload: &DesktopNotificationPayload) -> Result<(), String> {
        Ok(())
    }
}

/// Native Windows desktop notification dispatcher using zero `unsafe` code and zero paid services.
///
/// Spawns a non-blocking hidden PowerShell child process (`CREATE_NO_WINDOW`) displaying a native
/// Windows tray balloon notification via `System.Windows.Forms.NotifyIcon`. Untrusted server names
/// and alert bodies are passed strictly via environment variables (`AMERICASM_NOTIFY_TITLE`,
/// `AMERICASM_NOTIFY_BODY`) — never interpolated into script code.
#[derive(Copy, Clone, Debug, Default)]
pub struct WindowsDesktopNotifier;

impl WindowsDesktopNotifier {
    /// Returns the static Windows notification script (for inspection and audit tests).
    pub const fn windows_script() -> &'static str {
        concat!(
            "Add-Type -AssemblyName System.Windows.Forms; ",
            "Add-Type -AssemblyName System.Drawing; ",
            "$n = New-Object System.Windows.Forms.NotifyIcon; ",
            "$n.Icon = [System.Drawing.SystemIcons]::Information; ",
            "$n.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Info; ",
            "$n.BalloonTipTitle = $env:AMERICASM_NOTIFY_TITLE; ",
            "$n.BalloonTipText = $env:AMERICASM_NOTIFY_BODY; ",
            "$n.Visible = $true; ",
            "$n.ShowBalloonTip(6000); ",
            "Start-Sleep -Milliseconds 6500; ",
            "$n.Visible = $false; ",
            "$n.Dispose()"
        )
    }
}

impl DesktopNotifier for WindowsDesktopNotifier {
    #[cfg(windows)]
    fn send(&self, payload: &DesktopNotificationPayload) -> Result<(), String> {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let title = sanitize_desktop_text(&payload.title, MAX_DESKTOP_TITLE_CHARS);
        let body = sanitize_desktop_text(&payload.body, MAX_DESKTOP_BODY_CHARS);
        if title.is_empty() || body.is_empty() {
            return Err("desktop notification payload is empty".to_owned());
        }

        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            Self::windows_script(),
        ])
        .env("AMERICASM_NOTIFY_TITLE", title)
        .env("AMERICASM_NOTIFY_BODY", body)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);

        cmd.spawn()
            .map(|_| ())
            .map_err(|err| format!("failed to spawn Windows desktop notifier: {err}"))
    }

    #[cfg(not(windows))]
    fn send(&self, _payload: &DesktopNotificationPayload) -> Result<(), String> {
        Ok(())
    }
}

/// Persisted snapshot of alert preferences and watch rules.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AlertConfigSnapshot {
    pub preferences: AlertPreferences,
    pub watched_servers: Vec<WatchedServerRule>,
}

/// Core state machine managing watched servers, debounce, cooldown, dismissal disarm,
/// stale-heartbeat rejection, and two-step join confirmations.
#[derive(Clone, Debug)]
pub struct AvailabilityAlertTracker {
    prefs: AlertPreferences,
    rules: BTreeMap<String, WatchedServerRule>,
    runtime: BTreeMap<String, ServerWatchRuntime>,
    alerts: VecDeque<AvailabilityAlert>,
    pending_confirmations: BTreeMap<u64, PendingJoinConfirmation>,
    next_alert_id: u64,
}

impl Default for AvailabilityAlertTracker {
    fn default() -> Self {
        Self::new(AlertPreferences::default())
    }
}

impl AvailabilityAlertTracker {
    pub fn new(prefs: AlertPreferences) -> Self {
        Self {
            prefs: prefs.sanitized(),
            rules: BTreeMap::new(),
            runtime: BTreeMap::new(),
            alerts: VecDeque::new(),
            pending_confirmations: BTreeMap::new(),
            next_alert_id: 1,
        }
    }

    /// Reconstructs a tracker from a persisted [`AlertConfigSnapshot`].
    pub fn from_snapshot(snapshot: AlertConfigSnapshot) -> Self {
        let mut tracker = Self::new(snapshot.preferences);
        for rule in snapshot.watched_servers.into_iter().take(MAX_WATCHED_SERVERS) {
            if let Ok(canonical) = canonicalize_watch_endpoint(&rule.endpoint) {
                let mut clean = rule;
                clean.endpoint = canonical.clone();
                let label = sanitize_label(&clean.display_name);
                clean.display_name = if label.is_empty() {
                    canonical.clone()
                } else {
                    label
                };
                clean.min_free_slots_override = clean
                    .min_free_slots_override
                    .map(|v| v.clamp(DEFAULT_MIN_FREE_SLOTS, MAX_MIN_FREE_SLOTS));
                tracker.rules.insert(canonical.clone(), clean);
                tracker.runtime.entry(canonical).or_default();
            }
        }
        tracker
    }

    /// Exports the current preferences and watched server rules for disk persistence.
    pub fn to_snapshot(&self) -> AlertConfigSnapshot {
        AlertConfigSnapshot {
            preferences: self.prefs.clone(),
            watched_servers: self.rules.values().cloned().collect(),
        }
    }

    pub fn preferences(&self) -> &AlertPreferences {
        &self.prefs
    }

    pub fn set_preferences(&mut self, prefs: AlertPreferences) {
        self.prefs = prefs.sanitized();
    }

    /// Returns all currently watched server rules.
    pub fn watched_servers(&self) -> Vec<WatchedServerRule> {
        self.rules.values().cloned().collect()
    }

    /// Returns the watch rule for `endpoint`, if watched.
    pub fn watch_rule(&self, endpoint: &str) -> Option<&WatchedServerRule> {
        let key = KnownServersStore::canonical_endpoint(endpoint);
        self.rules.get(&key)
    }

    /// Returns the runtime debounce/cooldown diagnostics for `endpoint`, if watched.
    pub fn watch_runtime(&self, endpoint: &str) -> Option<&ServerWatchRuntime> {
        let key = KnownServersStore::canonical_endpoint(endpoint);
        self.runtime.get(&key)
    }

    /// Adds or updates a watched server rule.
    pub fn set_watch(&mut self, rule: WatchedServerRule) -> Result<(), AlertError> {
        let canonical = canonicalize_watch_endpoint(&rule.endpoint)?;
        if !self.rules.contains_key(&canonical) && self.rules.len() >= MAX_WATCHED_SERVERS {
            return Err(AlertError::WatchLimitReached);
        }
        let mut clean = rule;
        clean.endpoint = canonical.clone();
        let label = sanitize_label(&clean.display_name);
        clean.display_name = if label.is_empty() {
            canonical.clone()
        } else {
            label
        };
        clean.min_free_slots_override = clean
            .min_free_slots_override
            .map(|v| v.clamp(DEFAULT_MIN_FREE_SLOTS, MAX_MIN_FREE_SLOTS));
        self.rules.insert(canonical.clone(), clean);
        self.runtime.entry(canonical).or_default();
        Ok(())
    }

    /// Removes a watched server and clears its transient runtime state.
    pub fn remove_watch(&mut self, endpoint: &str) -> bool {
        let key = KnownServersStore::canonical_endpoint(endpoint);
        self.runtime.remove(&key);
        self.rules.remove(&key).is_some()
    }

    /// Re-arms a previously disarmed watched server (e.g. after dismissal disarm).
    pub fn rearm_watch(&mut self, endpoint: &str) -> bool {
        let key = KnownServersStore::canonical_endpoint(endpoint);
        let Some(rule) = self.rules.get_mut(&key) else {
            return false;
        };
        rule.armed = true;
        if let Some(rt) = self.runtime.get_mut(&key) {
            rt.pending_online_confirmations = 0;
            rt.pending_slot_confirmations = 0;
            rt.pending_offline_confirmations = 0;
        }
        true
    }

    /// Synchronizes favorite servers from the Quick-Play Hub into the watchlist when
    /// `watch_favorites_automatically` is enabled.
    ///
    /// Existing watched rules (including disarmed state and custom overrides) are preserved; only
    /// missing favorites are added up to [`MAX_WATCHED_SERVERS`].
    pub fn sync_favorites_from_hub_entries(&mut self, entries: &[HubServerEntry]) -> usize {
        if !self.prefs.watch_favorites_automatically {
            return 0;
        }
        let mut added = 0;
        for entry in entries.iter().filter(|e| e.favorite) {
            let Ok(canonical) = canonicalize_watch_endpoint(&entry.endpoint) else {
                continue;
            };
            if let Some(existing) = self.rules.get_mut(&canonical) {
                let label = sanitize_label(entry.display_name());
                if !label.is_empty() && existing.display_name == existing.endpoint {
                    existing.display_name = label;
                }
                continue;
            }
            if self.rules.len() >= MAX_WATCHED_SERVERS {
                break;
            }
            if let Ok(mut rule) = WatchedServerRule::new(&canonical, entry.display_name()) {
                rule.auto_watched_favorite = true;
                self.rules.insert(canonical.clone(), rule);
                self.runtime.entry(canonical).or_default();
                added += 1;
            }
        }
        added
    }

    /// Synchronizes a single Hub favorite toggle (`set_hub_server_favorite`).
    ///
    /// When `is_favorite` is `true` and `watch_favorites_automatically` is enabled, automatically
    /// watches the server if not already present. When `is_favorite` is `false`, removes the rule
    /// ONLY if it was auto-added as a favorite (preserving explicit custom watch rules).
    pub fn on_favorite_toggled(
        &mut self,
        endpoint: &str,
        display_name: &str,
        is_favorite: bool,
    ) -> Result<bool, AlertError> {
        let canonical = canonicalize_watch_endpoint(endpoint)?;
        if is_favorite {
            if !self.prefs.watch_favorites_automatically {
                return Ok(false);
            }
            if self.rules.contains_key(&canonical) {
                return Ok(false);
            }
            if self.rules.len() >= MAX_WATCHED_SERVERS {
                return Err(AlertError::WatchLimitReached);
            }
            let mut rule = WatchedServerRule::new(&canonical, display_name)?;
            rule.auto_watched_favorite = true;
            self.rules.insert(canonical.clone(), rule);
            self.runtime.entry(canonical).or_default();
            Ok(true)
        } else if self
            .rules
            .get(&canonical)
            .is_some_and(|rule| rule.auto_watched_favorite)
        {
            self.remove_watch(&canonical);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Ingests a single [`ServerObservation`], advancing debounce counters and emitting an
    /// [`AvailabilityAlert`] only when all anti-spam and freshness guards pass.
    pub fn ingest_observation(&mut self, obs: &ServerObservation) -> ObservationOutcome {
        let key = KnownServersStore::canonical_endpoint(&obs.endpoint);
        let Some(rule) = self.rules.get(&key).cloned() else {
            return ObservationOutcome::NotWatched;
        };

        let freshness = obs.check_freshness(&self.prefs);
        if freshness != ObservationFreshness::Fresh {
            if let Some(rt) = self.runtime.get_mut(&key) {
                rt.last_stale_unix = Some(obs.observed_at_unix);
                rt.stale_samples_ignored = rt.stale_samples_ignored.saturating_add(1);
            }
            return ObservationOutcome::IgnoredStale(freshness);
        }

        // Update display name if the observation has a nicer name than the raw endpoint.
        if let Some(ref name) = obs.server_name {
            let clean = sanitize_label(name);
            if !clean.is_empty()
                && let Some(r) = self.rules.get_mut(&key)
                && r.display_name == r.endpoint
            {
                r.display_name = clean;
            }
        }
        let display_name = self
            .rules
            .get(&key)
            .map(|r| r.display_name.clone())
            .unwrap_or_else(|| rule.display_name.clone());

        let prefs = self.prefs.clone();
        let required = prefs.confirmation_samples;
        let min_free = rule.effective_min_free_slots(&prefs);
        let now = obs.observed_at_unix;

        let rt = self.runtime.entry(key.clone()).or_default();

        // Ignore out-of-order older observations when we already processed a newer fresh sample.
        if let Some(prev_fresh) = rt.last_fresh_unix
            && now < prev_fresh
        {
            rt.last_stale_unix = Some(now);
            rt.stale_samples_ignored = rt.stale_samples_ignored.saturating_add(1);
            return ObservationOutcome::IgnoredStale(ObservationFreshness::StaleHeartbeat {
                age_secs: prev_fresh - now,
                max_age_secs: prefs.stale_heartbeat_secs,
            });
        }

        // Enforce strict monotonicity on directory heartbeats: reject regressed mirror timestamps
        // as stale, and never double-count an unchanged cached heartbeat toward confirmations.
        if let ObservationSource::DirectoryHeartbeat { last_seen_unix } = obs.source
            && let Some(prev_dir) = rt.last_fresh_directory_unix
        {
            if last_seen_unix < prev_dir {
                rt.last_stale_unix = Some(now);
                rt.stale_samples_ignored = rt.stale_samples_ignored.saturating_add(1);
                return ObservationOutcome::IgnoredStale(ObservationFreshness::StaleHeartbeat {
                    age_secs: prev_dir - last_seen_unix,
                    max_age_secs: prefs.stale_heartbeat_secs,
                });
            }
            if last_seen_unix == prev_dir {
                return ObservationOutcome::NoTransition;
            }
        }

        // Expire any stale partial confirmation streak if too much time elapsed since the prior
        // sample (prevents two unrelated spikes minutes apart from combining into a false alert).
        if let Some(prev_pending) = rt.last_pending_sample_unix
            && now.saturating_sub(prev_pending) > prefs.stale_heartbeat_secs
        {
            rt.pending_online_confirmations = 0;
            rt.pending_slot_confirmations = 0;
            rt.pending_offline_confirmations = 0;
            rt.last_pending_sample_unix = None;
        }

        rt.last_fresh_unix = Some(now);
        if let ObservationSource::DirectoryHeartbeat { last_seen_unix } = obs.source {
            rt.last_fresh_directory_unix = Some(last_seen_unix);
        }

        // Classify the fresh observation.
        let sample_state = classify_observation(obs, min_free);
        let Some(sample_state) = sample_state else {
            return ObservationOutcome::NoTransition;
        };

        // Establish initial baseline silently so launcher startup never floods the user.
        if rt.baseline == ServerBaselineState::Unknown {
            rt.baseline = sample_state;
            rt.pending_online_confirmations = 0;
            rt.pending_slot_confirmations = 0;
            rt.pending_offline_confirmations = 0;
            rt.last_pending_sample_unix = None;
            return ObservationOutcome::BaselineEstablished(sample_state);
        }

        // Respect master toggle and quiet hours while still keeping baseline accurate on offline/full.
        if !prefs.enabled || prefs.is_quiet_hour(now) {
            rt.pending_online_confirmations = 0;
            rt.pending_slot_confirmations = 0;
            rt.last_pending_sample_unix = None;
            if sample_state == ServerBaselineState::Offline {
                rt.pending_offline_confirmations =
                    rt.pending_offline_confirmations.saturating_add(1);
                if rt.pending_offline_confirmations >= required {
                    rt.baseline = ServerBaselineState::Offline;
                    rt.pending_offline_confirmations = 0;
                }
            } else {
                rt.pending_offline_confirmations = 0;
                if matches!(sample_state, ServerBaselineState::OnlineFull { .. }) {
                    rt.baseline = sample_state;
                }
            }
            return ObservationOutcome::IgnoredDisabledOrQuiet;
        }

        if !rule.armed {
            rt.pending_online_confirmations = 0;
            rt.pending_slot_confirmations = 0;
            rt.pending_offline_confirmations = 0;
            rt.last_pending_sample_unix = None;
            return ObservationOutcome::IgnoredDisarmed;
        }

        match (rt.baseline, sample_state) {
            // --- Offline server returning online ---
            (
                ServerBaselineState::Offline,
                ServerBaselineState::OnlineOpen { .. } | ServerBaselineState::OnlineFull { .. },
            ) => {
                rt.pending_offline_confirmations = 0;
                rt.pending_slot_confirmations = 0;
                if !prefs.notify_server_online || !rule.watch_online {
                    rt.baseline = sample_state;
                    rt.pending_online_confirmations = 0;
                    rt.last_pending_sample_unix = None;
                    return ObservationOutcome::NoTransition;
                }

                rt.pending_online_confirmations = rt.pending_online_confirmations.saturating_add(1);
                rt.last_pending_sample_unix = Some(now);
                if rt.pending_online_confirmations < required {
                    return ObservationOutcome::PendingConfirmation {
                        kind: AvailabilityAlertKind::ServerCameOnline,
                        count: rt.pending_online_confirmations,
                        required,
                    };
                }

                // Confirmed online transition! Check cooldown before emitting alert.
                rt.baseline = sample_state;
                rt.pending_online_confirmations = 0;
                rt.last_pending_sample_unix = None;

                if let Some(remaining) = cooldown_remaining(rt.last_notified_unix, now, prefs.cooldown_secs) {
                    rt.cooldown_suppressions = rt.cooldown_suppressions.saturating_add(1);
                    return ObservationOutcome::SuppressedCooldown {
                        remaining_secs: remaining,
                    };
                }

                rt.last_notified_unix = Some(now);
                let alert = self.push_alert(
                    key,
                    display_name,
                    AvailabilityAlertKind::ServerCameOnline,
                    now,
                );
                ObservationOutcome::AlertFired(alert)
            }

            // Still offline -> reset any partial online confirmation streak.
            (ServerBaselineState::Offline, ServerBaselineState::Offline) => {
                rt.pending_online_confirmations = 0;
                rt.pending_slot_confirmations = 0;
                rt.pending_offline_confirmations = 0;
                rt.last_pending_sample_unix = None;
                ObservationOutcome::NoTransition
            }

            // --- Full server opening free slots ---
            (
                ServerBaselineState::OnlineFull { .. },
                ServerBaselineState::OnlineOpen {
                    players,
                    max_players,
                },
            ) => {
                rt.pending_offline_confirmations = 0;
                rt.pending_online_confirmations = 0;
                let free_slots = max_players.saturating_sub(players);
                if !prefs.notify_slot_available || !rule.watch_slot_available {
                    rt.baseline = sample_state;
                    rt.pending_slot_confirmations = 0;
                    rt.last_pending_sample_unix = None;
                    return ObservationOutcome::NoTransition;
                }

                rt.pending_slot_confirmations = rt.pending_slot_confirmations.saturating_add(1);
                rt.last_pending_sample_unix = Some(now);
                let kind = AvailabilityAlertKind::SlotAvailable {
                    players,
                    max_players,
                    free_slots,
                };
                if rt.pending_slot_confirmations < required {
                    return ObservationOutcome::PendingConfirmation {
                        kind,
                        count: rt.pending_slot_confirmations,
                        required,
                    };
                }

                // Confirmed slot opening! Check cooldown before emitting alert.
                rt.baseline = sample_state;
                rt.pending_slot_confirmations = 0;
                rt.last_pending_sample_unix = None;

                if let Some(remaining) = cooldown_remaining(rt.last_notified_unix, now, prefs.cooldown_secs) {
                    rt.cooldown_suppressions = rt.cooldown_suppressions.saturating_add(1);
                    return ObservationOutcome::SuppressedCooldown {
                        remaining_secs: remaining,
                    };
                }

                rt.last_notified_unix = Some(now);
                let alert = self.push_alert(key, display_name, kind, now);
                ObservationOutcome::AlertFired(alert)
            }

            // Still full -> reset partial slot confirmation streak (fluctuation protection!).
            (
                ServerBaselineState::OnlineFull { .. },
                ServerBaselineState::OnlineFull { max_players },
            ) => {
                rt.baseline = ServerBaselineState::OnlineFull { max_players };
                rt.pending_slot_confirmations = 0;
                rt.pending_offline_confirmations = 0;
                rt.last_pending_sample_unix = None;
                ObservationOutcome::NoTransition
            }

            // --- Online server becoming full ---
            (
                ServerBaselineState::OnlineOpen { .. },
                ServerBaselineState::OnlineFull { max_players },
            ) => {
                rt.baseline = ServerBaselineState::OnlineFull { max_players };
                rt.pending_slot_confirmations = 0;
                rt.pending_offline_confirmations = 0;
                rt.last_pending_sample_unix = None;
                ObservationOutcome::NoTransition
            }

            // Online open remaining open -> update latest population, clear offline streak.
            (
                ServerBaselineState::OnlineOpen { .. },
                ServerBaselineState::OnlineOpen {
                    players,
                    max_players,
                },
            ) => {
                rt.baseline = ServerBaselineState::OnlineOpen {
                    players,
                    max_players,
                };
                rt.pending_offline_confirmations = 0;
                rt.pending_slot_confirmations = 0;
                rt.last_pending_sample_unix = None;
                ObservationOutcome::NoTransition
            }

            // --- Online server going offline (debounced to ignore single dropped UDP probes) ---
            (
                ServerBaselineState::OnlineOpen { .. } | ServerBaselineState::OnlineFull { .. },
                ServerBaselineState::Offline,
            ) => {
                rt.pending_online_confirmations = 0;
                rt.pending_slot_confirmations = 0;
                rt.pending_offline_confirmations =
                    rt.pending_offline_confirmations.saturating_add(1);
                rt.last_pending_sample_unix = Some(now);
                if rt.pending_offline_confirmations >= required {
                    rt.baseline = ServerBaselineState::Offline;
                    rt.pending_offline_confirmations = 0;
                    rt.last_pending_sample_unix = None;
                }
                ObservationOutcome::NoTransition
            }

            (ServerBaselineState::Unknown, _) | (_, ServerBaselineState::Unknown) => {
                ObservationOutcome::NoTransition
            }
        }
    }

    /// Directly consumes a Quick-Play Hub [`Update`] stream event (call before `update.apply`).
    ///
    /// - Deduplicates positive confirmations within a single refresh cycle
    ///   (`Update::Discovered -> Update::Status -> Update::Finished`) so a directory listing and
    ///   its follow-up UDP probe milliseconds later count as at most 1 confirmation while a
    ///   disagreeing UDP probe (e.g. still full) still resets pending streaks.
    /// - Preserves exact `last_seen_unix` timestamps on directory listings so stale, unchanged, or
    ///   regressed masterlist heartbeats cannot trigger or double-confirm alerts.
    /// - During a directory outage (`directory_failed == true`), never marks watched servers
    ///   offline while still processing fresh LAN entries.
    /// - For public servers that disable WAN UDP discovery pings while still publishing fresh
    ///   signed directory heartbeats, ignores unanswered UDP probes until the directory heartbeat
    ///   ages past `stale_heartbeat_secs`.
    pub fn ingest_refresh_update(
        &mut self,
        update: &Update,
        observed_at_unix: u64,
    ) -> Vec<AvailabilityAlert> {
        let mut fired = Vec::new();
        match update {
            Update::Discovered {
                listings,
                local,
                directory_failed,
                ..
            } => {
                self.reset_refresh_cycle_dedup();
                if !directory_failed {
                    for listing in listings {
                        let obs = ServerObservation::from_listing(listing, observed_at_unix);
                        if let Some(alert) = self.ingest_refresh_observation(&obs) {
                            fired.push(alert);
                        }
                    }
                }
                for lan_entry in local {
                    let obs = ServerObservation::from_lan(lan_entry, observed_at_unix);
                    if let Some(alert) = self.ingest_refresh_observation(&obs) {
                        fired.push(alert);
                    }
                }
            }
            Update::Trust(_) | Update::Locales(_) => {}
            Update::Status(batch) => {
                let stale_limit = self.prefs.stale_heartbeat_secs;
                for result in batch {
                    match result {
                        Ok(ping) => {
                            let obs = ServerObservation::from_ping(ping, observed_at_unix);
                            if let Some(alert) = self.ingest_refresh_observation(&obs) {
                                fired.push(alert);
                            }
                        }
                        Err(endpoint) => {
                            let key = KnownServersStore::canonical_endpoint(endpoint);
                            let has_fresh_directory = self
                                .runtime
                                .get(&key)
                                .and_then(|rt| rt.last_fresh_directory_unix)
                                .is_some_and(|dir_ts| {
                                    observed_at_unix.saturating_sub(dir_ts) <= stale_limit
                                });
                            if has_fresh_directory {
                                continue;
                            }
                            let obs = ServerObservation::offline(endpoint, observed_at_unix);
                            if let ObservationOutcome::AlertFired(alert) =
                                self.ingest_observation(&obs)
                            {
                                fired.push(alert);
                            }
                        }
                    }
                }
            }
            Update::Finished => {
                self.reset_refresh_cycle_dedup();
            }
        }
        fired
    }

    fn reset_refresh_cycle_dedup(&mut self) {
        for rt in self.runtime.values_mut() {
            rt.confirmed_in_current_refresh = false;
        }
    }

    fn ingest_refresh_observation(
        &mut self,
        obs: &ServerObservation,
    ) -> Option<AvailabilityAlert> {
        let key = KnownServersStore::canonical_endpoint(&obs.endpoint);
        if let (Some(rule), Some(rt)) = (self.rules.get(&key), self.runtime.get(&key))
            && rt.confirmed_in_current_refresh
            && obs.check_freshness(&self.prefs) == ObservationFreshness::Fresh
        {
            let min_free = rule.effective_min_free_slots(&self.prefs);
            if let Some(sample_state) = classify_observation(obs, min_free) {
                let agrees_with_positive_confirmation = matches!(
                    (rt.baseline, sample_state),
                    (
                        ServerBaselineState::Offline,
                        ServerBaselineState::OnlineOpen { .. }
                            | ServerBaselineState::OnlineFull { .. }
                    ) | (
                        ServerBaselineState::OnlineFull { .. },
                        ServerBaselineState::OnlineOpen { .. }
                    )
                );
                if agrees_with_positive_confirmation {
                    // Already counted one positive confirmation in this refresh cycle; do not
                    // double-count a follow-up UDP/LAN probe from the same refresh.
                    if let Some(rt_mut) = self.runtime.get_mut(&key)
                        && obs.observed_at_unix >= rt_mut.last_fresh_unix.unwrap_or(0)
                    {
                        rt_mut.last_fresh_unix = Some(obs.observed_at_unix);
                    }
                    return None;
                }
            }
            // Disagreeing probe (e.g. UDP reports server is still full) must clear dedup and run
            // through `ingest_observation` so pending confirmation streaks reset immediately.
            if let Some(rt_mut) = self.runtime.get_mut(&key) {
                rt_mut.confirmed_in_current_refresh = false;
            }
        }

        match self.ingest_observation(obs) {
            ObservationOutcome::PendingConfirmation { .. } => {
                if let Some(rt_mut) = self.runtime.get_mut(&key) {
                    rt_mut.confirmed_in_current_refresh = true;
                }
                None
            }
            ObservationOutcome::AlertFired(alert) => {
                if let Some(rt_mut) = self.runtime.get_mut(&key) {
                    rt_mut.confirmed_in_current_refresh = true;
                }
                Some(alert)
            }
            _ => None,
        }
    }

    /// Convenience batch helper to ingest a set of [`HubServerEntry`] snapshots along with an
    /// optional map of `canonical_endpoint -> directory_last_seen_unix`.
    pub fn ingest_hub_snapshot(
        &mut self,
        entries: &[HubServerEntry],
        observed_at_unix: u64,
        directory_heartbeats: &BTreeMap<String, u64>,
    ) -> Vec<AvailabilityAlert> {
        self.sync_favorites_from_hub_entries(entries);
        let mut fired = Vec::new();
        for entry in entries {
            let key = KnownServersStore::canonical_endpoint(&entry.endpoint);
            let dir_ts = directory_heartbeats.get(&key).copied();
            let obs = ServerObservation::from_hub_entry(entry, observed_at_unix, dir_ts);
            if let ObservationOutcome::AlertFired(alert) = self.ingest_observation(&obs) {
                fired.push(alert);
            }
        }
        fired
    }

    /// Dispatches newly fired alerts to `notifier` ONLY when desktop notifications are enabled and
    /// `now_unix` is outside quiet hours. Returns the number of successfully dispatched notices.
    pub fn dispatch_desktop_notifications(
        &self,
        alerts: &[AvailabilityAlert],
        now_unix: u64,
        notifier: &dyn DesktopNotifier,
    ) -> usize {
        if !self.prefs.enabled
            || !self.prefs.desktop_notifications
            || self.prefs.is_quiet_hour(now_unix)
        {
            return 0;
        }
        let mut sent = 0;
        for alert in alerts {
            if alert.status == AlertStatus::Dismissed {
                continue;
            }
            let payload = DesktopNotificationPayload::from_alert(alert);
            if notifier.send(&payload).is_ok() {
                sent += 1;
            }
        }
        sent
    }

    /// Returns all active (non-dismissed, non-joined) alerts ready for display in the Hub banner.
    pub fn active_alerts(&self) -> Vec<AvailabilityAlert> {
        self.alerts
            .iter()
            .filter(|a| {
                matches!(
                    a.status,
                    AlertStatus::Active | AlertStatus::AwaitingJoinConfirmation
                )
            })
            .cloned()
            .collect()
    }

    /// Returns the bounded alert history (oldest to newest).
    pub fn alert_history(&self) -> Vec<AvailabilityAlert> {
        self.alerts.iter().cloned().collect()
    }

    /// Dismisses an alert AND disarms that watched server (`armed = false`) so the player is not
    /// nagged again until they explicitly re-arm the watch.
    pub fn dismiss_alert(&mut self, alert_id: u64) -> Result<(), AlertError> {
        let Some(alert) = self.alerts.iter_mut().find(|a| a.alert_id == alert_id) else {
            return Err(AlertError::AlertNotFound(alert_id));
        };
        alert.status = AlertStatus::Dismissed;
        let endpoint = alert.endpoint.clone();
        self.pending_confirmations.remove(&alert_id);

        if let Some(rule) = self.rules.get_mut(&endpoint) {
            rule.armed = false;
        }
        if let Some(rt) = self.runtime.get_mut(&endpoint) {
            rt.pending_online_confirmations = 0;
            rt.pending_slot_confirmations = 0;
            rt.pending_offline_confirmations = 0;
            rt.last_pending_sample_unix = None;
        }
        Ok(())
    }

    /// Step 1 of explicit join-from-notification: user clicked "Join" on an alert.
    ///
    /// Does **NOT** return a [`ConnectTarget`]; instead returns a [`PendingJoinConfirmation`]
    /// challenge that the UI must present for explicit user confirmation.
    pub fn request_join_from_alert(
        &mut self,
        alert_id: u64,
        now_unix: u64,
    ) -> Result<PendingJoinConfirmation, AlertError> {
        let Some(alert) = self.alerts.iter_mut().find(|a| a.alert_id == alert_id) else {
            return Err(AlertError::AlertNotFound(alert_id));
        };
        if matches!(alert.status, AlertStatus::Dismissed | AlertStatus::Joined) {
            return Err(AlertError::AlertInactive(alert_id));
        }

        // Re-validate endpoint before even presenting a confirmation prompt.
        sanitize_direct_connect_addr(&alert.endpoint)
            .map_err(|_| AlertError::InvalidEndpoint(alert.endpoint.clone()))?;

        alert.status = AlertStatus::AwaitingJoinConfirmation;
        let token = compute_confirmation_token(alert.alert_id, &alert.endpoint, now_unix);
        let challenge = PendingJoinConfirmation {
            alert_id: alert.alert_id,
            endpoint: alert.endpoint.clone(),
            server_name: alert.server_name.clone(),
            prompt: format!(
                "Join {} ({}) now?",
                alert.server_name, alert.endpoint
            ),
            confirmation_token: token,
            requested_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(JOIN_CONFIRMATION_TTL_SECS),
        };
        self.pending_confirmations.insert(alert_id, challenge.clone());
        Ok(challenge)
    }

    /// Step 2 of explicit join-from-notification: user explicitly confirmed the prompt.
    ///
    /// Validates the pending confirmation token and expiry, consumes the token (single-use),
    /// re-sanitizes the destination endpoint, and returns [`ConfirmedJoinTarget`].
    pub fn confirm_join_from_alert(
        &mut self,
        alert_id: u64,
        confirmation_token: &str,
        now_unix: u64,
    ) -> Result<ConfirmedJoinTarget, AlertError> {
        let Some(pending) = self.pending_confirmations.get(&alert_id).cloned() else {
            return Err(AlertError::ConfirmationNotRequested(alert_id));
        };
        if now_unix > pending.expires_at_unix {
            self.pending_confirmations.remove(&alert_id);
            if let Some(alert) = self.alerts.iter_mut().find(|a| a.alert_id == alert_id)
                && alert.status == AlertStatus::AwaitingJoinConfirmation
            {
                alert.status = AlertStatus::Active;
            }
            return Err(AlertError::ConfirmationExpired(alert_id));
        }
        if !constant_time_eq(
            pending.confirmation_token.as_bytes(),
            confirmation_token.as_bytes(),
        ) {
            return Err(AlertError::InvalidConfirmationToken(alert_id));
        }

        let Some(alert) = self.alerts.iter_mut().find(|a| a.alert_id == alert_id) else {
            self.pending_confirmations.remove(&alert_id);
            return Err(AlertError::AlertNotFound(alert_id));
        };
        if alert.status != AlertStatus::AwaitingJoinConfirmation {
            self.pending_confirmations.remove(&alert_id);
            return Err(AlertError::AlertInactive(alert_id));
        }

        let connect_target = sanitize_direct_connect_addr(&alert.endpoint)
            .map_err(|_| AlertError::InvalidEndpoint(alert.endpoint.clone()))?;

        // Consume token so replay is impossible.
        self.pending_confirmations.remove(&alert_id);
        alert.status = AlertStatus::Joined;

        Ok(ConfirmedJoinTarget {
            alert_id,
            endpoint: alert.endpoint.clone(),
            server_name: alert.server_name.clone(),
            connect_target,
        })
    }

    /// Cancels an active join confirmation prompt and restores the alert to `Active`.
    pub fn cancel_join_confirmation(&mut self, alert_id: u64) -> bool {
        let removed = self.pending_confirmations.remove(&alert_id).is_some();
        if let Some(alert) = self.alerts.iter_mut().find(|a| a.alert_id == alert_id)
            && alert.status == AlertStatus::AwaitingJoinConfirmation
        {
            alert.status = AlertStatus::Active;
        }
        removed
    }

    fn push_alert(
        &mut self,
        endpoint: String,
        server_name: String,
        kind: AvailabilityAlertKind,
        created_at_unix: u64,
    ) -> AvailabilityAlert {
        let alert_id = self.next_alert_id;
        self.next_alert_id = self.next_alert_id.saturating_add(1);

        let (title, body) = match kind {
            AvailabilityAlertKind::ServerCameOnline => (
                format!("{server_name} is now online"),
                format!(
                    "{server_name} ({endpoint}) came back online. Confirm in AmericasM Hub to join."
                ),
            ),
            AvailabilityAlertKind::SlotAvailable {
                players,
                max_players,
                free_slots,
            } => {
                let slot_word = if free_slots == 1 { "slot" } else { "slots" };
                (
                    format!("Slot open on {server_name}"),
                    format!(
                        "{server_name} has {free_slots} open {slot_word} ({players}/{max_players}). Confirm in AmericasM Hub to join."
                    ),
                )
            }
        };

        let alert = AvailabilityAlert {
            alert_id,
            endpoint,
            server_name,
            kind,
            created_at_unix,
            title,
            body,
            status: AlertStatus::Active,
        };

        if self.alerts.len() >= MAX_ALERT_HISTORY
            && let Some(evicted) = self.alerts.pop_front()
        {
            self.pending_confirmations.remove(&evicted.alert_id);
        }
        self.alerts.push_back(alert.clone());
        alert
    }
}

/// Returns the isolated `<target>\data-mp\availability_alerts.json` path after enforcing
/// [`guard_installer_mp_write_path`].
pub fn availability_alerts_path_for_target(target_dir: &Path) -> Result<PathBuf, InstallerError> {
    let path = target_dir
        .join(DATA_MP_SUBDIR)
        .join(AVAILABILITY_ALERTS_FILENAME);
    guard_installer_mp_write_path(&path)?;
    Ok(path)
}

/// Loads persisted alert preferences and watch rules from `path` (returns defaults if missing).
pub fn load_alert_config(path: &Path) -> Result<AlertConfigSnapshot, InstallerError> {
    if !path.is_file() {
        return Ok(AlertConfigSnapshot::default());
    }
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_ALERTS_FILE_BYTES as u64 {
        return Err(InstallerError::Manifest(
            "availability_alerts.json exceeds maximum allowed size".to_owned(),
        ));
    }
    let raw = fs::read_to_string(path).map_err(|_| {
        InstallerError::Manifest("availability_alerts.json is not valid UTF-8".to_owned())
    })?;
    parse_alert_config_json(&raw).map_err(InstallerError::Manifest)
}

/// Atomically persists alert preferences and watch rules into `<target>\data-mp\availability_alerts.json`
/// after enforcing [`guard_installer_mp_write_path`].
pub fn save_alert_config(
    path: &Path,
    snapshot: &AlertConfigSnapshot,
) -> Result<(), InstallerError> {
    guard_installer_mp_write_path(path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serialize_alert_config_json(snapshot);
    atomic_write(path, json.as_bytes())?;
    Ok(())
}

/// Serializes an [`AlertConfigSnapshot`] into deterministic, human-readable JSON (zero deps).
pub fn serialize_alert_config_json(snapshot: &AlertConfigSnapshot) -> String {
    let prefs = snapshot.preferences.sanitized();
    let mut out = String::with_capacity(512);
    out.push_str("{\n");
    out.push_str("  \"schema_version\": 1,\n");
    out.push_str("  \"preferences\": {\n");
    out.push_str(&format!("    \"enabled\": {},\n", prefs.enabled));
    out.push_str(&format!(
        "    \"watch_favorites_automatically\": {},\n",
        prefs.watch_favorites_automatically
    ));
    out.push_str(&format!(
        "    \"notify_server_online\": {},\n",
        prefs.notify_server_online
    ));
    out.push_str(&format!(
        "    \"notify_slot_available\": {},\n",
        prefs.notify_slot_available
    ));
    out.push_str(&format!(
        "    \"desktop_notifications\": {},\n",
        prefs.desktop_notifications
    ));
    out.push_str(&format!("    \"in_app_banner\": {},\n", prefs.in_app_banner));
    out.push_str(&format!(
        "    \"confirmation_samples\": {},\n",
        prefs.confirmation_samples
    ));
    out.push_str(&format!("    \"cooldown_secs\": {},\n", prefs.cooldown_secs));
    out.push_str(&format!(
        "    \"stale_heartbeat_secs\": {},\n",
        prefs.stale_heartbeat_secs
    ));
    out.push_str(&format!(
        "    \"min_free_slots\": {},\n",
        prefs.min_free_slots
    ));
    out.push_str(&format!(
        "    \"poll_interval_secs\": {},\n",
        prefs.poll_interval_secs
    ));
    out.push_str(&format!(
        "    \"quiet_hours_enabled\": {},\n",
        prefs.quiet_hours_enabled
    ));
    out.push_str(&format!(
        "    \"quiet_hours_start_utc\": {},\n",
        prefs.quiet_hours_start_utc
    ));
    out.push_str(&format!(
        "    \"quiet_hours_end_utc\": {}\n",
        prefs.quiet_hours_end_utc
    ));
    out.push_str("  },\n");
    out.push_str("  \"watched_servers\": [\n");
    let count = snapshot.watched_servers.len().min(MAX_WATCHED_SERVERS);
    for (idx, rule) in snapshot.watched_servers.iter().take(count).enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"endpoint\": \"{}\",\n",
            escape_json(&rule.endpoint)
        ));
        out.push_str(&format!(
            "      \"display_name\": \"{}\",\n",
            escape_json(&rule.display_name)
        ));
        out.push_str(&format!("      \"watch_online\": {},\n", rule.watch_online));
        out.push_str(&format!(
            "      \"watch_slot_available\": {},\n",
            rule.watch_slot_available
        ));
        match rule.min_free_slots_override {
            Some(v) => out.push_str(&format!("      \"min_free_slots_override\": {v},\n")),
            None => out.push_str("      \"min_free_slots_override\": null,\n"),
        }
        out.push_str(&format!("      \"armed\": {},\n", rule.armed));
        out.push_str(&format!(
            "      \"auto_watched_favorite\": {}\n",
            rule.auto_watched_favorite
        ));
        if idx + 1 < count {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Parses an [`AlertConfigSnapshot`] from JSON produced by [`serialize_alert_config_json`].
pub fn parse_alert_config_json(raw: &str) -> Result<AlertConfigSnapshot, String> {
    let mut parser = JsonCursor::new(raw);
    let root = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err("unexpected trailing characters in availability_alerts.json".to_owned());
    }
    let JsonValue::Object(root_map) = root else {
        return Err("availability_alerts.json root must be a JSON object".to_owned());
    };

    let mut prefs = AlertPreferences::default();
    if let Some(JsonValue::Object(p)) = root_map.get("preferences") {
        if let Some(v) = p.get("enabled").and_then(JsonValue::as_bool) {
            prefs.enabled = v;
        }
        if let Some(v) = p
            .get("watch_favorites_automatically")
            .and_then(JsonValue::as_bool)
        {
            prefs.watch_favorites_automatically = v;
        }
        if let Some(v) = p.get("notify_server_online").and_then(JsonValue::as_bool) {
            prefs.notify_server_online = v;
        }
        if let Some(v) = p.get("notify_slot_available").and_then(JsonValue::as_bool) {
            prefs.notify_slot_available = v;
        }
        if let Some(v) = p.get("desktop_notifications").and_then(JsonValue::as_bool) {
            prefs.desktop_notifications = v;
        }
        if let Some(v) = p.get("in_app_banner").and_then(JsonValue::as_bool) {
            prefs.in_app_banner = v;
        }
        if let Some(v) = p.get("confirmation_samples").and_then(JsonValue::as_u64) {
            prefs.confirmation_samples = v.min(u8::MAX as u64) as u8;
        }
        if let Some(v) = p.get("cooldown_secs").and_then(JsonValue::as_u64) {
            prefs.cooldown_secs = v;
        }
        if let Some(v) = p.get("stale_heartbeat_secs").and_then(JsonValue::as_u64) {
            prefs.stale_heartbeat_secs = v;
        }
        if let Some(v) = p.get("min_free_slots").and_then(JsonValue::as_u64) {
            prefs.min_free_slots = v.min(u16::MAX as u64) as u16;
        }
        if let Some(v) = p.get("poll_interval_secs").and_then(JsonValue::as_u64) {
            prefs.poll_interval_secs = v;
        }
        if let Some(v) = p.get("quiet_hours_enabled").and_then(JsonValue::as_bool) {
            prefs.quiet_hours_enabled = v;
        }
        if let Some(v) = p.get("quiet_hours_start_utc").and_then(JsonValue::as_u64) {
            prefs.quiet_hours_start_utc = v.min(23) as u8;
        }
        if let Some(v) = p.get("quiet_hours_end_utc").and_then(JsonValue::as_u64) {
            prefs.quiet_hours_end_utc = v.min(23) as u8;
        }
    }

    let mut watched_servers = Vec::new();
    if let Some(JsonValue::Array(items)) = root_map.get("watched_servers") {
        for item in items.iter().take(MAX_WATCHED_SERVERS) {
            let JsonValue::Object(map) = item else {
                continue;
            };
            let Some(ep) = map.get("endpoint").and_then(JsonValue::as_str) else {
                continue;
            };
            let Ok(canonical) = canonicalize_watch_endpoint(ep) else {
                continue;
            };
            let display_name = map
                .get("display_name")
                .and_then(JsonValue::as_str)
                .map(sanitize_label)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| canonical.clone());
            let watch_online = map
                .get("watch_online")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            let watch_slot_available = map
                .get("watch_slot_available")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            let min_free_slots_override = map
                .get("min_free_slots_override")
                .and_then(JsonValue::as_u64)
                .map(|v| (v.min(u16::MAX as u64) as u16).clamp(DEFAULT_MIN_FREE_SLOTS, MAX_MIN_FREE_SLOTS));
            let armed = map
                .get("armed")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            let auto_watched_favorite = map
                .get("auto_watched_favorite")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);

            watched_servers.push(WatchedServerRule {
                endpoint: canonical,
                display_name,
                watch_online,
                watch_slot_available,
                min_free_slots_override,
                armed,
                auto_watched_favorite,
            });
        }
    }

    Ok(AlertConfigSnapshot {
        preferences: prefs.sanitized(),
        watched_servers,
    })
}

fn canonicalize_watch_endpoint(raw: &str) -> Result<String, AlertError> {
    let target = sanitize_direct_connect_addr(raw)
        .map_err(|_| AlertError::InvalidEndpoint(raw.to_owned()))?;
    Ok(KnownServersStore::canonical_endpoint(&target.to_server_addr()))
}

fn sanitize_label(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect()
}

fn sanitize_desktop_text(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn classify_observation(obs: &ServerObservation, min_free_slots: u16) -> Option<ServerBaselineState> {
    match obs.online {
        Some(false) => Some(ServerBaselineState::Offline),
        Some(true) => match obs.players {
            Some((players, max_players)) => {
                let free = max_players.saturating_sub(players);
                if free >= min_free_slots {
                    Some(ServerBaselineState::OnlineOpen {
                        players,
                        max_players,
                    })
                } else {
                    Some(ServerBaselineState::OnlineFull { max_players })
                }
            }
            None => Some(ServerBaselineState::OnlineOpen {
                players: 0,
                max_players: 1,
            }),
        },
        None => None,
    }
}

fn cooldown_remaining(last_notified_unix: Option<u64>, now_unix: u64, cooldown_secs: u64) -> Option<u64> {
    let last = last_notified_unix?;
    let elapsed = now_unix.saturating_sub(last);
    if elapsed < cooldown_secs {
        Some(cooldown_secs - elapsed)
    } else {
        None
    }
}

fn compute_confirmation_token(alert_id: u64, endpoint: &str, now_unix: u64) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"americasm-f05-join-confirm-v1\0");
    hasher.update(&alert_id.to_le_bytes());
    hasher.update(b"\0");
    hasher.update(endpoint.as_bytes());
    hasher.update(b"\0");
    hasher.update(&now_unix.to_le_bytes());
    let hash = hasher.finalize();
    let hex = hash.to_hex();
    hex.as_str()[..32].to_owned()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// --- Minimal zero-dependency recursive JSON parser (bounded depth, safe Rust) ---

#[derive(Debug)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Parses one bounded JSON document with the parser below; trailing bytes are an error.
pub(crate) fn parse_json_value(raw: &str) -> Result<JsonValue, String> {
    let mut parser = JsonCursor::new(raw);
    let root = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err("unexpected trailing characters after JSON value".to_owned());
    }
    Ok(root)
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonCursor<'a> {
    const MAX_DEPTH: usize = 8;

    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        if self.depth > Self::MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON".to_owned())?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.consume_literal(b"true").map(|()| JsonValue::Bool(true)),
            b'f' => self
                .consume_literal(b"false")
                .map(|()| JsonValue::Bool(false)),
            b'n' => self.consume_literal(b"null").map(|()| JsonValue::Null),
            b'0'..=b'9' => self.parse_u64().map(JsonValue::U64),
            _ => Err(format!("unexpected JSON token at byte {}", self.pos)),
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_owned())?;
        text.parse::<u64>()
            .map_err(|_| format!("invalid integer '{text}'"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".to_owned());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape sequence".to_owned());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex_bytes = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| "truncated \\u escape".to_owned())?;
                            let hex = std::str::from_utf8(hex_bytes)
                                .map_err(|_| "invalid \\u escape".to_owned())?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| "invalid \\u hex digits".to_owned())?;
                            self.pos += 4;
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                        _ => return Err("unknown JSON escape".to_owned()),
                    }
                }
                _ => {
                    // Advance across full UTF-8 character safely.
                    let rest = std::str::from_utf8(&self.bytes[self.pos - 1..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "unexpected EOF in string".to_owned())?;
                    out.push(ch);
                    self.pos += ch.len_utf8() - 1;
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        self.depth += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_owned()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        self.depth += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after JSON object key".to_owned());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_owned()),
            }
        }
    }
}
