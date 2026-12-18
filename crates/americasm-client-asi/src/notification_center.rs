//! F03 Notification Center: bounded notification inbox, priority-reserved live toast stack,
//! deduplication & grouping, per-resource controls/mute, configurable expiration, and Lua/JS
//! resource scripting API.
//!
//! Strictly excludes private chat and proximity/radio voice channels so conversational messages
//! and voice state never pollute the notification inbox.

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use americasm_scripting::ScriptValue;

/// Fixed upper bound on stored notification history entries (bounded memory guarantee).
pub const MAX_NOTIFICATION_HISTORY: usize = 128;

/// Minimum configurable history ring capacity.
pub const MIN_NOTIFICATION_HISTORY: usize = 16;

/// Maximum simultaneous HUD toast popups.
pub const MAX_ACTIVE_TOASTS: usize = 5;

/// Minimum toast slots reserved for `Important` / `Critical` notifications under normal floods.
pub const IMPORTANT_RESERVED_TOAST_SLOTS: usize = 2;

/// Number of history ring slots protected for unread `Important` / `Critical` notices before
/// evicting them under low/normal spam.
pub const IMPORTANT_HISTORY_RESERVE: usize = 16;

/// Fixed upper bound on per-resource control records (DoS / memory cap).
pub const MAX_RESOURCE_CONTROLS: usize = 128;

/// Expiration bounds for toast popups (milliseconds).
pub const MIN_EXPIRATION_MS: u64 = 1_500;
pub const DEFAULT_EXPIRATION_MS: u64 = 5_000;
pub const IMPORTANT_EXPIRATION_MS: u64 = 8_000;
pub const MAX_EXPIRATION_MS: u64 = 60_000;

/// Default deduplication / grouping window (milliseconds).
pub const DEFAULT_DEDUP_WINDOW_MS: u64 = 10_000;
pub const MAX_DEDUP_WINDOW_MS: u64 = 120_000;

/// Text & identifier sanitization caps.
pub const MAX_TITLE_CHARS: usize = 64;
pub const MAX_BODY_CHARS: usize = 240;
pub const MAX_RESOURCE_NAME_CHARS: usize = 48;
pub const MAX_DEDUP_KEY_CHARS: usize = 64;

/// Persisted preferences filename inside `<data-mp>\`.
pub const NOTIFICATION_PREFS_FILENAME: &str = "notification_prefs.json";

/// Built-in keybind action name for toggling the Notification Inbox.
pub const ACTION_NOTIFICATION_INBOX: &str = "notification_inbox";
/// Default keybind for toggling the Notification Inbox (`F1`, collision-free with F6/F7/F8/F9/F10/F11).
pub const DEFAULT_NOTIFICATION_INBOX_KEY: &str = "F1";
/// Default Win32 VK code matching [`DEFAULT_NOTIFICATION_INBOX_KEY`] (`F1`).
pub const DEFAULT_NOTIFICATION_INBOX_VK: u32 = 0x70;

/// Visual category of a notification, paired with a flat Design #2 badge token and accent color.
#[derive(Copy, Clone, Debug, Default, Eq, Hash, PartialEq)]
pub enum NotificationCategory {
    System,
    Success,
    Warning,
    Error,
    Economy,
    Job,
    Server,
    #[default]
    Resource,
}

impl NotificationCategory {
    /// Parses a category string from Lua/JS scripting payloads.
    ///
    /// Returns `None` for excluded private-chat / voice channels or unrecognized values.
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        if is_excluded_channel(&norm) {
            return None;
        }
        match norm.as_str() {
            "system" | "sys" | "info" => Some(Self::System),
            "success" | "ok" | "confirm" => Some(Self::Success),
            "warning" | "warn" | "alert" => Some(Self::Warning),
            "error" | "err" | "danger" | "critical" => Some(Self::Error),
            "economy" | "money" | "bank" | "cash" => Some(Self::Economy),
            "job" | "dispatch" | "mission" => Some(Self::Job),
            "server" | "admin" | "announcement" => Some(Self::Server),
            "resource" | "mod" | "general" => Some(Self::Resource),
            _ => None,
        }
    }

    /// Human-readable English label for UI filter pills and documentation.
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Success => "Success",
            Self::Warning => "Warning",
            Self::Error => "Error",
            Self::Economy => "Economy",
            Self::Job => "Job",
            Self::Server => "Server",
            Self::Resource => "Resource",
        }
    }

    /// Flat crisp ASCII icon badge token rendered inside a solid Design #2 icon well.
    pub const fn icon_badge(self) -> &'static str {
        match self {
            Self::System => "SYS",
            Self::Success => "OK",
            Self::Warning => "WARN",
            Self::Error => "ERR",
            Self::Economy => "$",
            Self::Job => "JOB",
            Self::Server => "SRV",
            Self::Resource => "MOD",
        }
    }

    /// Design #2 flat RGBA8 accent token (always opaque, zero gradients).
    pub const fn accent_rgba(self) -> [u8; 4] {
        match self {
            Self::System | Self::Job => [0x4C, 0xA3, 0xE8, 0xFF], // --accent-blue #4CA3E8
            Self::Success | Self::Economy => [0x38, 0xB2, 0x61, 0xFF], // --status-ok #38B261
            Self::Warning => [0xE0, 0xA3, 0x26, 0xFF],            // --status-warn #E0A326
            Self::Error => [0xD9, 0x44, 0x44, 0xFF],              // --status-danger #D94444
            Self::Server => [0x5B, 0x8E, 0x1C, 0xFF],             // --accent-brand #5B8E1C
            Self::Resource => [0x9A, 0xB0, 0xC4, 0xFF],           // --text-secondary #9AB0C4
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Economy => "economy",
            Self::Job => "job",
            Self::Server => "server",
            Self::Resource => "resource",
        }
    }
}

/// Priority level governing toast slot reservation and history ring eviction protection.
#[derive(Copy, Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum NotificationPriority {
    Low = 0,
    #[default]
    Normal = 1,
    Important = 2,
    Critical = 3,
}

impl NotificationPriority {
    pub const fn is_important(self) -> bool {
        matches!(self, Self::Important | Self::Critical)
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Self::Low,
            "important" | "high" => Self::Important,
            "critical" | "urgent" => Self::Critical,
            _ => Self::Normal,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Normal => "Normal",
            Self::Important => "Important",
            Self::Critical => "Critical",
        }
    }
}

/// Lifetime scope of a notification entry.
#[derive(Copy, Clone, Debug, Default, Eq, Hash, PartialEq)]
pub enum NotificationScope {
    /// Tied to the active server session; automatically cleared on disconnect.
    #[default]
    ServerSession,
    /// Client-local system notice (e.g. diagnostics, settings); survives server disconnect.
    ClientLocal,
}

/// Per-resource notification delivery policy configured by the player.
#[derive(Copy, Clone, Debug, Default, Eq, Hash, PartialEq)]
pub enum ResourceNotificationMode {
    /// Deliver live HUD toasts and store in inbox history.
    #[default]
    Enabled,
    /// Suppress HUD toast popups while recording notices silently in inbox history.
    SilentInboxOnly,
    /// Pop HUD toasts only for `Important`/`Critical` notices; store lower priorities silently.
    ImportantOnly,
    /// Fully muted: drop all notifications from this resource.
    Muted,
}

impl ResourceNotificationMode {
    pub const fn next(self) -> Self {
        match self {
            Self::Enabled => Self::SilentInboxOnly,
            Self::SilentInboxOnly => Self::ImportantOnly,
            Self::ImportantOnly => Self::Muted,
            Self::Muted => Self::Enabled,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Enabled => "All",
            Self::SilentInboxOnly => "Silent",
            Self::ImportantOnly => "Important Only",
            Self::Muted => "Muted",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::SilentInboxOnly => "silent",
            Self::ImportantOnly => "important_only",
            Self::Muted => "muted",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "enabled" | "all" | "on" | "allow" => Some(Self::Enabled),
            "silent" | "silent_inbox_only" | "inbox_only" | "quiet" => Some(Self::SilentInboxOnly),
            "important_only" | "important" | "priority" => Some(Self::ImportantOnly),
            "muted" | "mute" | "off" | "blocked" => Some(Self::Muted),
            _ => None,
        }
    }
}

/// Per-resource control settings (mute mode + optional custom expiration).
#[derive(Copy, Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct ResourceNotificationControl {
    pub mode: ResourceNotificationMode,
    pub toast_duration_override_ms: Option<u64>,
}

/// Global configurable settings for [`NotificationCenter`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NotificationConfig {
    pub default_toast_ms: u64,
    pub important_toast_ms: u64,
    pub history_cap: usize,
    pub dedup_window_ms: u64,
    pub max_visible_toasts: usize,
    pub important_reserved_slots: usize,
    pub suppress_toasts_in_creator: bool,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            default_toast_ms: DEFAULT_EXPIRATION_MS,
            important_toast_ms: IMPORTANT_EXPIRATION_MS,
            history_cap: MAX_NOTIFICATION_HISTORY,
            dedup_window_ms: DEFAULT_DEDUP_WINDOW_MS,
            max_visible_toasts: MAX_ACTIVE_TOASTS,
            important_reserved_slots: IMPORTANT_RESERVED_TOAST_SLOTS,
            suppress_toasts_in_creator: true,
        }
    }
}

impl NotificationConfig {
    /// Clamps every configuration parameter into safe, bounded limits.
    #[must_use]
    pub fn sanitized(self) -> Self {
        let max_visible_toasts = self.max_visible_toasts.clamp(1, MAX_ACTIVE_TOASTS);
        let important_reserved_slots = self.important_reserved_slots.clamp(1, max_visible_toasts);
        Self {
            default_toast_ms: self
                .default_toast_ms
                .clamp(MIN_EXPIRATION_MS, MAX_EXPIRATION_MS),
            important_toast_ms: self
                .important_toast_ms
                .clamp(MIN_EXPIRATION_MS, MAX_EXPIRATION_MS),
            history_cap: self
                .history_cap
                .clamp(MIN_NOTIFICATION_HISTORY, MAX_NOTIFICATION_HISTORY),
            dedup_window_ms: self.dedup_window_ms.min(MAX_DEDUP_WINDOW_MS),
            max_visible_toasts,
            important_reserved_slots,
            suppress_toasts_in_creator: self.suppress_toasts_in_creator,
        }
    }
}

/// Incoming notification submission from client resources, legacy `ShowNotification`, or core UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationRequest {
    pub resource: String,
    pub title: String,
    pub body: String,
    pub category: NotificationCategory,
    /// Optional channel hint; private chat and voice channels are strictly rejected.
    pub channel_hint: Option<String>,
    pub priority: NotificationPriority,
    pub scope: NotificationScope,
    /// Marks content that may expose private data (suppressed when Streamer Mode is active).
    pub sensitive: bool,
    /// Optional explicit grouping key; defaults to `(category, title, body)` deduplication.
    pub group_key: Option<String>,
    /// Optional per-notification toast expiration override (clamped to valid bounds).
    pub duration_ms: Option<u64>,
    /// True when the notification arrived while the player was in Creator or another blocking view.
    pub missed_while_busy: bool,
}

/// Stored notification record inside [`NotificationCenter`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationEntry {
    pub id: u64,
    pub resource: String,
    pub title: String,
    pub body: String,
    pub category: NotificationCategory,
    pub priority: NotificationPriority,
    pub scope: NotificationScope,
    pub sensitive: bool,
    pub dedup_key: String,
    pub count: u32,
    pub read: bool,
    pub created_mono_ms: u64,
    pub updated_mono_ms: u64,
    pub created_utc_secs: u64,
    pub toast_expires_at_ms: u64,
    pub toast_suppressed: bool,
    pub missed_while_busy: bool,
}

impl NotificationEntry {
    /// Formats the UTC wall-clock timestamp as `HH:MM` into `out` without allocating.
    pub fn format_utc_hhmm(&self, out: &mut String) {
        out.clear();
        let day_secs = self.created_utc_secs % 86_400;
        let hours = day_secs / 3_600;
        let minutes = (day_secs % 3_600) / 60;
        let _ = write!(out, "{hours:02}:{minutes:02}");
    }

    /// Returns true if this entry should currently be shown in the live HUD toast stack.
    pub fn is_toast_active(&self, now_ms: u64) -> bool {
        !self.toast_suppressed && !self.read && now_ms < self.toast_expires_at_ms
    }
}

/// Result of submitting a notification to [`NotificationCenter::push`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PushOutcome {
    Inserted {
        id: u64,
        show_toast: bool,
    },
    Grouped {
        id: u64,
        count: u32,
        show_toast: bool,
    },
    MutedByResource,
    ExcludedChannel,
    RejectedEmpty,
}

/// Filter predicate for listing entries inside the Notification Inbox.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum InboxFilter {
    #[default]
    All,
    Unread,
    Important,
    Missed,
    Category(NotificationCategory),
    Resource(String),
}

/// Structured scripting API error returned for invalid Lua/JS payloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NotificationApiError {
    ExcludedChannel(String),
    InvalidPayload(String),
    UnknownAction(String),
}

impl std::fmt::Display for NotificationApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExcludedChannel(ch) => {
                write!(f, "channel '{ch}' is excluded from the Notification Center")
            }
            Self::InvalidPayload(msg) => write!(f, "invalid notification payload: {msg}"),
            Self::UnknownAction(act) => write!(f, "unknown notification action '{act}'"),
        }
    }
}

impl std::error::Error for NotificationApiError {}

/// Validated command parsed from Lua or JS resource scripting API calls.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScriptNotificationCommand {
    Push(NotificationRequest),
    SetResourceMode {
        resource: String,
        mode: ResourceNotificationMode,
    },
    SetResourceDuration {
        resource: String,
        duration_ms: Option<u64>,
    },
    MarkRead(u64),
    MarkAllRead,
    Dismiss(u64),
    SetInboxOpen(bool),
    ToggleInbox,
    ClearServerNotifications,
}

/// Outcome of executing a [`ScriptNotificationCommand`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ScriptCommandResult {
    Push(PushOutcome),
    Updated(bool),
    Cleared(usize),
    InboxOpen(bool),
    ToggleInbox,
}

/// Returns `true` if `raw` identifies a private chat or voice channel that MUST NOT enter the
/// Notification Center.
pub fn is_excluded_channel(raw: &str) -> bool {
    let norm = raw.trim().to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "private_chat"
            | "private-chat"
            | "privatechat"
            | "chat:private"
            | "dm"
            | "direct_message"
            | "whisper"
            | "pm"
            | "voice"
            | "voice_ptt"
            | "voice_proximity"
            | "proximity_voice"
            | "radio_voice"
            | "voip"
    )
}

/// Returns current UTC Unix timestamp in seconds (fallback `0` if system clock is pre-epoch).
pub fn current_utc_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Bounded in-memory Notification Center store.
///
/// Entries are maintained in newest-first order (`entries[0]` is the most recently inserted or
/// grouped notification), capped strictly at `config.history_cap <= MAX_NOTIFICATION_HISTORY`.
#[derive(Clone, Debug)]
pub struct NotificationCenter {
    config: NotificationConfig,
    entries: Vec<NotificationEntry>,
    resource_controls: BTreeMap<String, ResourceNotificationControl>,
    next_id: u64,
    revision: u64,
}

impl Default for NotificationCenter {
    fn default() -> Self {
        Self::new(NotificationConfig::default())
    }
}

impl NotificationCenter {
    pub fn new(config: NotificationConfig) -> Self {
        let config = config.sanitized();
        Self {
            entries: Vec::with_capacity(config.history_cap),
            resource_controls: BTreeMap::new(),
            config,
            next_id: 1,
            revision: 0,
        }
    }

    pub const fn config(&self) -> &NotificationConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: NotificationConfig) {
        self.config = config.sanitized();
        while self.entries.len() > self.config.history_cap {
            self.evict_one_for_capacity();
        }
        self.bump_revision();
    }

    pub fn entries(&self) -> &[NotificationEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub fn get(&self, id: u64) -> Option<&NotificationEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn unread_count(&self) -> usize {
        self.entries.iter().filter(|e| !e.read).count()
    }

    pub fn unread_important_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| !e.read && e.priority.is_important())
            .count()
    }

    pub fn missed_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| !e.read && e.missed_while_busy)
            .count()
    }

    /// Submits a structured notification request into the inbox and (when allowed) live toast stack.
    pub fn push(&mut self, req: NotificationRequest, now_ms: u64, utc_secs: u64) -> PushOutcome {
        if let Some(ref hint) = req.channel_hint
            && is_excluded_channel(hint)
        {
            return PushOutcome::ExcludedChannel;
        }

        let resource = sanitize_resource_name(&req.resource);
        let mut title = sanitize_text(&req.title, MAX_TITLE_CHARS);
        let mut body = sanitize_text(&req.body, MAX_BODY_CHARS);
        if title.is_empty() && body.is_empty() {
            return PushOutcome::RejectedEmpty;
        }
        if crate::streamer_mode::is_private_chat_line(&title)
            || crate::streamer_mode::is_private_chat_line(&body)
        {
            return PushOutcome::ExcludedChannel;
        }
        if title.is_empty() {
            title = req.category.label().to_owned();
        } else if body.is_empty() {
            std::mem::swap(&mut title, &mut body);
            title = req.category.label().to_owned();
        }

        let control = self.resource_control(&resource);
        if control.mode == ResourceNotificationMode::Muted {
            return PushOutcome::MutedByResource;
        }

        let show_toast = match control.mode {
            ResourceNotificationMode::Muted => false,
            ResourceNotificationMode::SilentInboxOnly => false,
            ResourceNotificationMode::ImportantOnly => req.priority.is_important(),
            ResourceNotificationMode::Enabled => true,
        } && !(req.missed_while_busy && self.config.suppress_toasts_in_creator);

        let duration_ms = req
            .duration_ms
            .or(control.toast_duration_override_ms)
            .unwrap_or_else(|| {
                if req.priority.is_important() {
                    self.config.important_toast_ms
                } else {
                    self.config.default_toast_ms
                }
            })
            .clamp(MIN_EXPIRATION_MS, MAX_EXPIRATION_MS);

        let toast_expires_at_ms = if show_toast {
            now_ms.saturating_add(duration_ms)
        } else {
            now_ms
        };

        let explicit_group = req
            .group_key
            .as_deref()
            .map(|k| sanitize_text(k, MAX_DEDUP_KEY_CHARS))
            .filter(|k| !k.is_empty());

        let dedup_key = match explicit_group {
            Some(ref key) => format!("g:{key}"),
            None => format!("m:{}:{title}\x1f{body}", req.category.as_str()),
        };

        // Ensure the resource appears in known resource controls once it emits a notice.
        if !self.resource_controls.contains_key(&resource)
            && self.resource_controls.len() < MAX_RESOURCE_CONTROLS
        {
            self.resource_controls
                .insert(resource.clone(), ResourceNotificationControl::default());
        }

        // Deduplicate & group within the configured rolling window.
        if self.config.dedup_window_ms > 0
            && let Some(pos) = self.entries.iter().position(|e| {
                e.resource == resource
                    && e.dedup_key == dedup_key
                    && e.scope == req.scope
                    && now_ms.saturating_sub(e.updated_mono_ms) <= self.config.dedup_window_ms
            })
        {
            let mut entry = self.entries.remove(pos);
            entry.count = entry.count.saturating_add(1);
            entry.title = title;
            entry.body = body;
            entry.category = req.category;
            entry.priority = entry.priority.max(req.priority);
            entry.sensitive |= req.sensitive;
            entry.read = false;
            entry.updated_mono_ms = now_ms;
            entry.created_utc_secs = utc_secs;
            entry.toast_suppressed = !show_toast;
            entry.toast_expires_at_ms = toast_expires_at_ms;
            entry.missed_while_busy |= req.missed_while_busy;
            let id = entry.id;
            let count = entry.count;
            self.entries.insert(0, entry);
            self.bump_revision();
            return PushOutcome::Grouped {
                id,
                count,
                show_toast,
            };
        }

        // Bounded ring eviction with priority reservation for unread Important/Critical notices.
        while self.entries.len() >= self.config.history_cap {
            self.evict_one_for_capacity();
        }

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let entry = NotificationEntry {
            id,
            resource,
            title,
            body,
            category: req.category,
            priority: req.priority,
            scope: req.scope,
            sensitive: req.sensitive,
            dedup_key,
            count: 1,
            read: false,
            created_mono_ms: now_ms,
            updated_mono_ms: now_ms,
            created_utc_secs: utc_secs,
            toast_expires_at_ms,
            toast_suppressed: !show_toast,
            missed_while_busy: req.missed_while_busy,
        };
        self.entries.insert(0, entry);
        self.bump_revision();
        PushOutcome::Inserted { id, show_toast }
    }

    /// Records a `HudNotice` that was already displayed by the game's native feed ticker into the
    /// F03 Notification Center inbox history without showing a duplicate live overlay toast.
    pub fn push_hud_notice_inbox_only(
        &mut self,
        notice: &americasm_scripting::HudNotice,
        in_creator: bool,
        now_ms: u64,
        utc_secs: u64,
    ) -> PushOutcome {
        let outcome = self.push_hud_notice(notice, in_creator, now_ms, utc_secs);
        let id = match outcome {
            PushOutcome::Inserted { id, .. } | PushOutcome::Grouped { id, .. } => Some(id),
            _ => None,
        };
        if let Some(id) = id
            && let Some(entry) = self.entries.iter_mut().find(|e| e.id == id)
        {
            entry.toast_suppressed = true;
            self.bump_revision();
        }
        outcome
    }

    /// Bridge for structured `Notify` / `NotifyPlayer` notices (`HudNotice`), feeding them into
    /// the F03 Notification Center inbox with full title, severity/category, and duration fidelity
    /// while preserving PM exclusion, deduplication, and Streamer Mode redaction.
    pub fn push_hud_notice(
        &mut self,
        notice: &americasm_scripting::HudNotice,
        in_creator: bool,
        now_ms: u64,
        utc_secs: u64,
    ) -> PushOutcome {
        if notice.is_empty() {
            return PushOutcome::RejectedEmpty;
        }
        // Plain untitled default-info notices (e.g. legacy `ShowNotification`) use the
        // `title: body` heuristic so legacy callers behave identically.
        if notice.title.is_empty()
            && notice.kind == americasm_scripting::NoticeKind::Info
            && notice.duration_ms == americasm_scripting::notice::DEFAULT_NOTICE_MS
        {
            return self.push_legacy_toast(&notice.body, in_creator, now_ms, utc_secs);
        }
        if crate::streamer_mode::is_private_chat_line(&notice.title)
            || crate::streamer_mode::is_private_chat_line(&notice.body)
        {
            return PushOutcome::ExcludedChannel;
        }
        let title = if notice.title.is_empty() {
            "Notice".to_owned()
        } else {
            notice.title.clone()
        };
        let body = if notice.body.is_empty() {
            title.clone()
        } else {
            notice.body.clone()
        };
        let lower_body = body.to_ascii_lowercase();
        let lower_title = title.to_ascii_lowercase();
        let is_econ = lower_body.contains('$')
            || lower_body.contains("bank")
            || lower_body.contains("paid")
            || lower_title.contains("bank");
        let (category, priority) = match notice.kind {
            americasm_scripting::NoticeKind::Error => {
                (NotificationCategory::Error, NotificationPriority::Important)
            }
            americasm_scripting::NoticeKind::Warning => (
                NotificationCategory::Warning,
                NotificationPriority::Important,
            ),
            americasm_scripting::NoticeKind::Success | americasm_scripting::NoticeKind::Info => {
                if is_econ {
                    (NotificationCategory::Economy, NotificationPriority::Normal)
                } else {
                    (NotificationCategory::Resource, NotificationPriority::Normal)
                }
            }
        };
        self.push(
            NotificationRequest {
                resource: "server-script".to_owned(),
                title,
                body,
                category,
                channel_hint: None,
                priority,
                scope: NotificationScope::ServerSession,
                sensitive: false,
                group_key: None,
                duration_ms: Some(u64::from(notice.duration_ms)),
                missed_while_busy: in_creator,
            },
            now_ms,
            utc_secs,
        )
    }

    /// Convenience bridge for legacy `ShowNotification(text)` calls so they seamlessly appear in
    /// the Notification Center history while preserving existing `title: body` conventions.
    pub fn push_legacy_toast(
        &mut self,
        text: &str,
        in_creator: bool,
        now_ms: u64,
        utc_secs: u64,
    ) -> PushOutcome {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return PushOutcome::RejectedEmpty;
        }
        if crate::streamer_mode::is_private_chat_line(trimmed) {
            return PushOutcome::ExcludedChannel;
        }
        let (title, body) = match trimmed.split_once(": ") {
            Some((prefix, rest))
                if !prefix.is_empty()
                    && prefix.chars().count() <= 32
                    && !rest.trim().is_empty() =>
            {
                (prefix.trim().to_owned(), rest.trim().to_owned())
            }
            _ => ("Notice".to_owned(), trimmed.to_owned()),
        };
        let lower = trimmed.to_ascii_lowercase();
        let (category, priority) = if lower.contains("error") || lower.contains("failed") {
            (NotificationCategory::Error, NotificationPriority::Important)
        } else if lower.contains("warn") || lower.contains("[rp-lock]") {
            (
                NotificationCategory::Warning,
                NotificationPriority::Important,
            )
        } else if lower.contains('$') || lower.contains("bank") || lower.contains("paid") {
            (NotificationCategory::Economy, NotificationPriority::Normal)
        } else {
            (NotificationCategory::Resource, NotificationPriority::Normal)
        };
        self.push(
            NotificationRequest {
                resource: "server-script".to_owned(),
                title,
                body,
                category,
                channel_hint: None,
                priority,
                scope: NotificationScope::ServerSession,
                sensitive: false,
                group_key: None,
                duration_ms: None,
                missed_while_busy: in_creator,
            },
            now_ms,
            utc_secs,
        )
    }

    /// Fills `out` with indices into `self.entries()` for currently visible HUD toasts in display
    /// order, reserving at least `config.important_reserved_slots` for `Important`/`Critical`
    /// alerts so low/normal spam can never push critical notices off screen.
    pub fn active_toast_indices_into(
        &self,
        now_ms: u64,
        suppress_sensitive: bool,
        out: &mut Vec<usize>,
    ) {
        out.clear();
        let max_slots = self.config.max_visible_toasts;
        if max_slots == 0 {
            return;
        }

        let mut important_count = 0usize;
        let mut standard_count = 0usize;
        for entry in &self.entries {
            if !entry.is_toast_active(now_ms) {
                continue;
            }
            if suppress_sensitive && entry.sensitive {
                continue;
            }
            if entry.priority.is_important() {
                important_count += 1;
            } else {
                standard_count += 1;
            }
        }

        let reserved_for_important = important_count.min(self.config.important_reserved_slots);
        let standard_budget = max_slots.saturating_sub(reserved_for_important);
        let standard_take = standard_count.min(standard_budget);
        let important_take = important_count.min(max_slots.saturating_sub(standard_take));

        let mut taken_imp = 0usize;
        let mut taken_std = 0usize;
        for (idx, entry) in self.entries.iter().enumerate() {
            if out.len() >= max_slots {
                break;
            }
            if !entry.is_toast_active(now_ms) {
                continue;
            }
            if suppress_sensitive && entry.sensitive {
                continue;
            }
            if entry.priority.is_important() {
                if taken_imp < important_take {
                    out.push(idx);
                    taken_imp += 1;
                }
            } else if taken_std < standard_take {
                out.push(idx);
                taken_std += 1;
            }
        }
    }

    /// Fills `out` with currently visible HUD toasts in display order (newest/highest priority),
    /// reserving at least `config.important_reserved_slots` for `Important`/`Critical` alerts so
    /// low/normal notification spam can never push critical notices off screen.
    pub fn active_toasts_into<'a>(
        &'a self,
        now_ms: u64,
        suppress_sensitive: bool,
        out: &mut Vec<&'a NotificationEntry>,
    ) {
        out.clear();
        let mut indices = [0usize; MAX_ACTIVE_TOASTS];
        let mut len = 0usize;
        let max_slots = self.config.max_visible_toasts.min(MAX_ACTIVE_TOASTS);
        if max_slots == 0 {
            return;
        }
        let mut imp_count = 0usize;
        let mut std_count = 0usize;
        for entry in &self.entries {
            if !entry.is_toast_active(now_ms) || (suppress_sensitive && entry.sensitive) {
                continue;
            }
            if entry.priority.is_important() {
                imp_count += 1;
            } else {
                std_count += 1;
            }
        }
        let reserved_imp = imp_count.min(self.config.important_reserved_slots);
        let std_take = std_count.min(max_slots.saturating_sub(reserved_imp));
        let imp_take = imp_count.min(max_slots.saturating_sub(std_take));
        let mut taken_imp = 0usize;
        let mut taken_std = 0usize;
        for (idx, entry) in self.entries.iter().enumerate() {
            if len >= max_slots {
                break;
            }
            if !entry.is_toast_active(now_ms) || (suppress_sensitive && entry.sensitive) {
                continue;
            }
            if entry.priority.is_important() {
                if taken_imp < imp_take {
                    indices[len] = idx;
                    len += 1;
                    taken_imp += 1;
                }
            } else if taken_std < std_take {
                indices[len] = idx;
                len += 1;
                taken_std += 1;
            }
        }
        for &idx in &indices[..len] {
            out.push(&self.entries[idx]);
        }
    }

    /// Fills `out` with indices into `self.entries()` matching `filter` (zero-alloc reuse).
    pub fn filtered_entries_into(
        &self,
        filter: &InboxFilter,
        suppress_sensitive: bool,
        out: &mut Vec<usize>,
    ) {
        out.clear();
        for (idx, entry) in self.entries.iter().enumerate() {
            if suppress_sensitive && entry.sensitive {
                continue;
            }
            let matches = match filter {
                InboxFilter::All => true,
                InboxFilter::Unread => !entry.read,
                InboxFilter::Important => entry.priority.is_important(),
                InboxFilter::Missed => entry.missed_while_busy,
                InboxFilter::Category(cat) => entry.category == *cat,
                InboxFilter::Resource(res) => entry.resource.eq_ignore_ascii_case(res),
            };
            if matches {
                out.push(idx);
            }
        }
    }

    /// Returns the earliest future toast expiration timestamp (for dirty-flag scheduling).
    pub fn next_toast_expiry_ms(&self, now_ms: u64) -> Option<u64> {
        self.entries
            .iter()
            .filter(|e| e.is_toast_active(now_ms))
            .map(|e| e.toast_expires_at_ms)
            .min()
    }

    pub fn mark_read(&mut self, id: u64) -> bool {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.id == id)
            && !entry.read
        {
            entry.read = true;
            self.bump_revision();
            return true;
        }
        false
    }

    pub fn mark_unread(&mut self, id: u64) -> bool {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.id == id)
            && entry.read
        {
            entry.read = false;
            self.bump_revision();
            return true;
        }
        false
    }

    pub fn mark_all_read(&mut self) -> usize {
        let mut changed = 0usize;
        for entry in &mut self.entries {
            if !entry.read {
                entry.read = true;
                changed += 1;
            }
        }
        if changed > 0 {
            self.bump_revision();
        }
        changed
    }

    pub fn dismiss(&mut self, id: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.id != id);
        if self.entries.len() != before {
            self.bump_revision();
            true
        } else {
            false
        }
    }

    /// Clears all notifications belonging to the disconnecting server session while preserving
    /// `ClientLocal` notifications.
    pub fn clear_server_notifications(&mut self) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|e| e.scope == NotificationScope::ClientLocal);
        let removed = before - self.entries.len();
        if removed > 0 {
            self.bump_revision();
        }
        removed
    }

    pub fn clear_all(&mut self) -> usize {
        let removed = self.entries.len();
        if removed > 0 {
            self.entries.clear();
            self.bump_revision();
        }
        removed
    }

    /// Configures per-resource mute / toast policy. Returns `false` if resource cap is full for a
    /// brand-new resource key.
    pub fn set_resource_mode(&mut self, resource: &str, mode: ResourceNotificationMode) -> bool {
        let key = sanitize_resource_name(resource);
        if !self.resource_controls.contains_key(&key)
            && self.resource_controls.len() >= MAX_RESOURCE_CONTROLS
        {
            return false;
        }
        let ctrl = self.resource_controls.entry(key).or_default();
        ctrl.mode = mode;
        self.bump_revision();
        true
    }

    /// Sets or clears a per-resource toast expiration override (clamped to valid bounds).
    pub fn set_resource_duration_override(
        &mut self,
        resource: &str,
        duration_ms: Option<u64>,
    ) -> bool {
        let key = sanitize_resource_name(resource);
        if !self.resource_controls.contains_key(&key)
            && self.resource_controls.len() >= MAX_RESOURCE_CONTROLS
        {
            return false;
        }
        let ctrl = self.resource_controls.entry(key).or_default();
        ctrl.toast_duration_override_ms =
            duration_ms.map(|ms| ms.clamp(MIN_EXPIRATION_MS, MAX_EXPIRATION_MS));
        self.bump_revision();
        true
    }

    pub fn resource_control(&self, resource: &str) -> ResourceNotificationControl {
        // Fast path for already-sanitized keys (e.g. `entry.resource` during HUD rendering):
        // zero heap allocations per rendered row.
        if let Some(ctrl) = self.resource_controls.get(resource) {
            return *ctrl;
        }
        let key = sanitize_resource_name(resource);
        self.resource_controls
            .get(&key)
            .copied()
            .unwrap_or_default()
    }

    /// Zero-allocation count of tracked resource controls.
    pub fn resource_controls_len(&self) -> usize {
        self.resource_controls.len()
    }

    /// Zero-allocation sorted iterator over `(resource_name, ResourceNotificationControl)`.
    pub fn resource_controls_iter(
        &self,
    ) -> impl Iterator<Item = (&str, ResourceNotificationControl)> {
        self.resource_controls.iter().map(|(k, v)| (k.as_str(), *v))
    }

    /// Returns the `idx`-th sorted `(resource_name, control)` entry without allocating a `Vec`.
    pub fn resource_control_at(&self, idx: usize) -> Option<(&str, ResourceNotificationControl)> {
        self.resource_controls
            .iter()
            .nth(idx)
            .map(|(k, v)| (k.as_str(), *v))
    }

    /// Returns a deterministic sorted snapshot of all known resources and their controls.
    pub fn known_resources(&self) -> Vec<(String, ResourceNotificationControl)> {
        self.resource_controls
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    }

    /// Applies a validated Lua/JS scripting command to this Notification Center.
    pub fn apply_script_command(
        &mut self,
        cmd: ScriptNotificationCommand,
        now_ms: u64,
        utc_secs: u64,
    ) -> ScriptCommandResult {
        match cmd {
            ScriptNotificationCommand::Push(req) => {
                ScriptCommandResult::Push(self.push(req, now_ms, utc_secs))
            }
            ScriptNotificationCommand::SetResourceMode { resource, mode } => {
                ScriptCommandResult::Updated(self.set_resource_mode(&resource, mode))
            }
            ScriptNotificationCommand::SetResourceDuration {
                resource,
                duration_ms,
            } => ScriptCommandResult::Updated(
                self.set_resource_duration_override(&resource, duration_ms),
            ),
            ScriptNotificationCommand::MarkRead(id) => {
                ScriptCommandResult::Updated(self.mark_read(id))
            }
            ScriptNotificationCommand::MarkAllRead => {
                ScriptCommandResult::Cleared(self.mark_all_read())
            }
            ScriptNotificationCommand::Dismiss(id) => {
                ScriptCommandResult::Updated(self.dismiss(id))
            }
            ScriptNotificationCommand::SetInboxOpen(open) => ScriptCommandResult::InboxOpen(open),
            ScriptNotificationCommand::ToggleInbox => ScriptCommandResult::ToggleInbox,
            ScriptNotificationCommand::ClearServerNotifications => {
                ScriptCommandResult::Cleared(self.clear_server_notifications())
            }
        }
    }

    /// Builds a structured `ScriptValue` summary for Lua & JS resource queries.
    pub fn inbox_summary_script_value(&self) -> ScriptValue {
        let mut root = BTreeMap::new();
        root.insert("total".to_owned(), ScriptValue::Int(self.len() as i64));
        root.insert(
            "unread".to_owned(),
            ScriptValue::Int(self.unread_count() as i64),
        );
        root.insert(
            "unreadImportant".to_owned(),
            ScriptValue::Int(self.unread_important_count() as i64),
        );
        root.insert(
            "missed".to_owned(),
            ScriptValue::Int(self.missed_count() as i64),
        );
        let mut controls = BTreeMap::new();
        for (res, ctrl) in &self.resource_controls {
            let mut m = BTreeMap::new();
            m.insert(
                "mode".to_owned(),
                ScriptValue::Str(ctrl.mode.as_str().to_owned()),
            );
            if let Some(ms) = ctrl.toast_duration_override_ms {
                m.insert("durationMs".to_owned(), ScriptValue::Int(ms as i64));
            }
            controls.insert(res.clone(), ScriptValue::Map(m));
        }
        root.insert("resources".to_owned(), ScriptValue::Map(controls));
        ScriptValue::Map(root)
    }

    /// Serializes configurable settings and per-resource notification controls to JSON.
    pub fn to_persisted_json(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert("version".to_owned(), ScriptValue::Int(1));
        root.insert(
            "default_toast_ms".to_owned(),
            ScriptValue::Int(self.config.default_toast_ms as i64),
        );
        root.insert(
            "important_toast_ms".to_owned(),
            ScriptValue::Int(self.config.important_toast_ms as i64),
        );
        root.insert(
            "history_cap".to_owned(),
            ScriptValue::Int(self.config.history_cap as i64),
        );
        root.insert(
            "dedup_window_ms".to_owned(),
            ScriptValue::Int(self.config.dedup_window_ms as i64),
        );
        root.insert(
            "suppress_toasts_in_creator".to_owned(),
            ScriptValue::Bool(self.config.suppress_toasts_in_creator),
        );
        let mut resources = BTreeMap::new();
        for (name, ctrl) in &self.resource_controls {
            if ctrl.mode == ResourceNotificationMode::Enabled
                && ctrl.toast_duration_override_ms.is_none()
            {
                continue;
            }
            let mut entry = BTreeMap::new();
            entry.insert(
                "mode".to_owned(),
                ScriptValue::Str(ctrl.mode.as_str().to_owned()),
            );
            if let Some(ms) = ctrl.toast_duration_override_ms {
                entry.insert("duration_ms".to_owned(), ScriptValue::Int(ms as i64));
            }
            resources.insert(name.clone(), ScriptValue::Map(entry));
        }
        root.insert("resources".to_owned(), ScriptValue::Map(resources));
        ScriptValue::Map(root)
            .to_json()
            .unwrap_or_else(|_| "{}".to_owned())
    }

    /// Restores persisted settings and per-resource controls from JSON safely (ignores corrupt fields).
    pub fn load_persisted_json(&mut self, raw: &str) {
        let Ok(ScriptValue::Map(root)) = ScriptValue::from_json(raw) else {
            return;
        };
        let mut cfg = self.config;
        if let Some(v) = map_u64(&root, "default_toast_ms") {
            cfg.default_toast_ms = v;
        }
        if let Some(v) = map_u64(&root, "important_toast_ms") {
            cfg.important_toast_ms = v;
        }
        if let Some(v) = map_u64(&root, "history_cap") {
            cfg.history_cap = v as usize;
        }
        if let Some(v) = map_u64(&root, "dedup_window_ms") {
            cfg.dedup_window_ms = v;
        }
        if let Some(ScriptValue::Bool(b)) = root.get("suppress_toasts_in_creator") {
            cfg.suppress_toasts_in_creator = *b;
        }
        self.set_config(cfg);

        if let Some(ScriptValue::Map(resources)) = root.get("resources") {
            for (name, val) in resources.iter().take(MAX_RESOURCE_CONTROLS) {
                let ScriptValue::Map(entry) = val else {
                    continue;
                };
                if let Some(ScriptValue::Str(mode_str)) = entry.get("mode")
                    && let Some(mode) = ResourceNotificationMode::parse(mode_str)
                {
                    let _ = self.set_resource_mode(name, mode);
                }
                if let Some(ms) = map_u64(entry, "duration_ms") {
                    let _ = self.set_resource_duration_override(name, Some(ms));
                }
            }
        }
    }

    fn evict_one_for_capacity(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        // Eviction priority (oldest first, searching from back of newest-first Vec):
        // 1. Oldest read non-important entry
        // 2. Oldest unread non-important entry (protecting unread Important/Critical up to reserve)
        // 3. Oldest read entry of any priority
        // 4. Oldest entry overall
        let unread_important = self.unread_important_count();
        let victim = self
            .entries
            .iter()
            .rposition(|e| e.read && !e.priority.is_important())
            .or_else(|| {
                if unread_important <= IMPORTANT_HISTORY_RESERVE {
                    self.entries
                        .iter()
                        .rposition(|e| !e.priority.is_important())
                } else {
                    self.entries.iter().rposition(|e| e.read)
                }
            })
            .or_else(|| {
                self.entries
                    .iter()
                    .rposition(|e| !e.priority.is_important())
            })
            .or_else(|| self.entries.iter().rposition(|e| e.read))
            .unwrap_or(self.entries.len() - 1);
        self.entries.remove(victim);
    }

    fn bump_revision(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }
}

/// Parses a Lua `ScriptValue` (string or table) into a validated [`NotificationRequest`].
pub fn parse_lua_notification_value(
    resource: &str,
    value: &ScriptValue,
    in_creator: bool,
) -> Result<NotificationRequest, NotificationApiError> {
    match value {
        ScriptValue::Str(text) => {
            let body = sanitize_text(text, MAX_BODY_CHARS);
            if body.is_empty() {
                return Err(NotificationApiError::InvalidPayload(
                    "empty notification message".to_owned(),
                ));
            }
            Ok(NotificationRequest {
                resource: sanitize_resource_name(resource),
                title: "Notice".to_owned(),
                body,
                category: NotificationCategory::Resource,
                channel_hint: None,
                priority: NotificationPriority::Normal,
                scope: NotificationScope::ServerSession,
                sensitive: false,
                group_key: None,
                duration_ms: None,
                missed_while_busy: in_creator,
            })
        }
        ScriptValue::Map(map) => parse_notification_map(resource, map, in_creator),
        _ => Err(NotificationApiError::InvalidPayload(
            "expected notification string or object/table".to_owned(),
        )),
    }
}

/// Parses a JS resource JSON payload into a validated [`NotificationRequest`].
pub fn parse_js_notification_json(
    resource: &str,
    json: &str,
    in_creator: bool,
) -> Result<NotificationRequest, NotificationApiError> {
    let parsed = ScriptValue::from_json(json)
        .map_err(|e| NotificationApiError::InvalidPayload(e.to_string()))?;
    parse_lua_notification_value(resource, &parsed, in_creator)
}

/// Parses a structured Lua/JS scripting command (push, mute, markRead, open/close, etc.).
pub fn parse_script_command(
    resource: &str,
    action: &str,
    payload: &ScriptValue,
    in_creator: bool,
) -> Result<ScriptNotificationCommand, NotificationApiError> {
    match action.trim() {
        "push" | "notify" | "send" => {
            let req = parse_lua_notification_value(resource, payload, in_creator)?;
            Ok(ScriptNotificationCommand::Push(req))
        }
        "setResourceMode" | "setMute" => {
            let ScriptValue::Map(map) = payload else {
                return Err(NotificationApiError::InvalidPayload(
                    "setResourceMode requires map { resource, mode }".to_owned(),
                ));
            };
            let target = map_str(map, "resource")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(resource);
            let mode = if let Some(m) = map_str(map, "mode") {
                ResourceNotificationMode::parse(m).ok_or_else(|| {
                    NotificationApiError::InvalidPayload(format!("invalid mode '{m}'"))
                })?
            } else if let Some(ScriptValue::Bool(muted)) = map.get("muted") {
                if *muted {
                    ResourceNotificationMode::Muted
                } else {
                    ResourceNotificationMode::Enabled
                }
            } else {
                return Err(NotificationApiError::InvalidPayload(
                    "missing 'mode' or 'muted' field".to_owned(),
                ));
            };
            Ok(ScriptNotificationCommand::SetResourceMode {
                resource: sanitize_resource_name(target),
                mode,
            })
        }
        "setResourceDuration" => {
            let ScriptValue::Map(map) = payload else {
                return Err(NotificationApiError::InvalidPayload(
                    "setResourceDuration requires map".to_owned(),
                ));
            };
            let target = map_str(map, "resource")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(resource);
            let duration_ms = map_u64(map, "durationMs").or_else(|| map_u64(map, "duration_ms"));
            Ok(ScriptNotificationCommand::SetResourceDuration {
                resource: sanitize_resource_name(target),
                duration_ms,
            })
        }
        "markRead" => {
            let id = extract_id(payload)?;
            Ok(ScriptNotificationCommand::MarkRead(id))
        }
        "markAllRead" => Ok(ScriptNotificationCommand::MarkAllRead),
        "dismiss" => {
            let id = extract_id(payload)?;
            Ok(ScriptNotificationCommand::Dismiss(id))
        }
        "open" => Ok(ScriptNotificationCommand::SetInboxOpen(true)),
        "close" => Ok(ScriptNotificationCommand::SetInboxOpen(false)),
        "toggle" => Ok(ScriptNotificationCommand::ToggleInbox),
        "clearServer" => Ok(ScriptNotificationCommand::ClearServerNotifications),
        other => Err(NotificationApiError::UnknownAction(other.to_owned())),
    }
}

fn parse_notification_map(
    resource: &str,
    map: &BTreeMap<String, ScriptValue>,
    in_creator: bool,
) -> Result<NotificationRequest, NotificationApiError> {
    if let Some(ch) = map_str(map, "channel")
        && is_excluded_channel(ch)
    {
        return Err(NotificationApiError::ExcludedChannel(ch.to_owned()));
    }
    let raw_cat = map_str(map, "category").or_else(|| map_str(map, "type"));
    if let Some(cat_str) = raw_cat
        && is_excluded_channel(cat_str)
    {
        return Err(NotificationApiError::ExcludedChannel(cat_str.to_owned()));
    }
    let category = raw_cat
        .and_then(NotificationCategory::parse)
        .unwrap_or(NotificationCategory::Resource);

    let title = map_str(map, "title").unwrap_or("").to_owned();
    let body = map_str(map, "body")
        .or_else(|| map_str(map, "description"))
        .or_else(|| map_str(map, "message"))
        .or_else(|| map_str(map, "text"))
        .unwrap_or("")
        .to_owned();
    if title.trim().is_empty() && body.trim().is_empty() {
        return Err(NotificationApiError::InvalidPayload(
            "notification requires non-empty title or body".to_owned(),
        ));
    }

    let priority = map_str(map, "priority")
        .map(NotificationPriority::parse)
        .unwrap_or_else(|| {
            if matches!(
                category,
                NotificationCategory::Error | NotificationCategory::Warning
            ) {
                NotificationPriority::Important
            } else {
                NotificationPriority::Normal
            }
        });

    let scope = match map_str(map, "scope").map(|s| s.to_ascii_lowercase()) {
        Some(ref s) if s == "client" || s == "local" => NotificationScope::ClientLocal,
        _ => NotificationScope::ServerSession,
    };

    let sensitive = matches!(map.get("sensitive"), Some(ScriptValue::Bool(true)));
    let group_key = map_str(map, "groupKey")
        .or_else(|| map_str(map, "group_key"))
        .or_else(|| map_str(map, "dedupKey"))
        .map(ToOwned::to_owned);
    let duration_ms = map_u64(map, "durationMs")
        .or_else(|| map_u64(map, "duration_ms"))
        .or_else(|| map_u64(map, "duration"));

    Ok(NotificationRequest {
        resource: sanitize_resource_name(resource),
        title,
        body,
        category,
        channel_hint: map_str(map, "channel").map(ToOwned::to_owned),
        priority,
        scope,
        sensitive,
        group_key,
        duration_ms,
        missed_while_busy: in_creator,
    })
}

fn extract_id(payload: &ScriptValue) -> Result<u64, NotificationApiError> {
    match payload {
        ScriptValue::Int(v) if *v > 0 => Ok(*v as u64),
        ScriptValue::Map(map) => map_u64(map, "id").filter(|id| *id > 0).ok_or_else(|| {
            NotificationApiError::InvalidPayload("missing positive 'id'".to_owned())
        }),
        _ => Err(NotificationApiError::InvalidPayload(
            "expected positive notification id".to_owned(),
        )),
    }
}

fn map_str<'a>(map: &'a BTreeMap<String, ScriptValue>, key: &str) -> Option<&'a str> {
    match map.get(key) {
        Some(ScriptValue::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn map_u64(map: &BTreeMap<String, ScriptValue>, key: &str) -> Option<u64> {
    match map.get(key) {
        Some(ScriptValue::Int(v)) if *v >= 0 => Some(*v as u64),
        Some(ScriptValue::Float(v)) if v.is_finite() && *v >= 0.0 => Some(*v as u64),
        _ => None,
    }
}

fn sanitize_resource_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_RESOURCE_NAME_CHARS));
    for ch in raw.trim().chars() {
        if out.chars().count() >= MAX_RESOURCE_NAME_CHARS {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch.to_ascii_lowercase());
        }
    }
    if out.is_empty() {
        "core".to_owned()
    } else {
        out
    }
}

fn sanitize_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut prev_space = false;
    for ch in raw.trim().chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        let mapped = if ch.is_control() { ' ' } else { ch };
        if mapped == ' ' {
            if prev_space {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        out.push(mapped);
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

// Creates the client-local warning shown when entering a world with a prerelease build.
pub fn prerelease_build_notification(version: &str) -> Option<NotificationRequest> {
    if !americasm_proto::compat::is_prerelease_version(version) {
        return None;
    }

    Some(NotificationRequest {
        resource: "americasm-client".to_owned(),
        title: "Prerelease build".to_owned(),
        body: format!(
            "You are running prerelease build {version}. It may be unstable and is not intended for production."
        ),
        category: NotificationCategory::Warning,
        channel_hint: None,
        priority: NotificationPriority::Important,
        scope: NotificationScope::ClientLocal,
        sensitive: false,
        group_key: Some("client-prerelease-build".to_owned()),
        duration_ms: None,
        missed_while_busy: false,
    })
}

#[cfg(test)]
mod prerelease_notification_tests {
    use super::*;

    #[test]
    fn stable_versions_do_not_create_prerelease_notifications() {
        assert!(prerelease_build_notification("3.6.0").is_none());
        assert!(prerelease_build_notification("3.6.0+build.12").is_none());
    }

    #[test]
    fn prerelease_versions_create_important_client_local_warnings() {
        let request = prerelease_build_notification("3.6.1-exp.42")
            .expect("prerelease notification should be created");

        assert_eq!(request.resource, "americasm-client");
        assert_eq!(request.title, "Prerelease build");
        assert!(request.body.contains("3.6.1-exp.42"));
        assert_eq!(request.category, NotificationCategory::Warning);
        assert_eq!(request.priority, NotificationPriority::Important);
        assert_eq!(request.scope, NotificationScope::ClientLocal);
        assert_eq!(
            request.group_key.as_deref(),
            Some("client-prerelease-build")
        );
    }
}
