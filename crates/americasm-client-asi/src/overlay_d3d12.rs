//! Standalone cross-fork D3D12 `IDXGISwapChain::Present` & `ResizeBuffers` overlay hook.
//!
//! - Completely dormant in Singleplayer (`!enabled`) and whenever the host emulator fork sets
//!   `CTA_MP_HOST_UI_ACTIVE=1` / `cta_mp_set_host_ui_active(true)` (zero double-draw!).
//! - Resolves `IDXGISwapChain::Present`, `IDXGISwapChain::ResizeBuffers`, and
//!   `ID3D12CommandQueue::ExecuteCommandLists` dynamically via a temporary dummy D3D12 swapchain
//!   (0 hardcoded RVAs) and installs panic-safe [`americasm_hook::EntryDetour::install_safe`] detours.
//! - Composites the flat Design #2 RGBA8 [`OverlayCanvas`] onto the live swapchain backbuffer
//!   right before `Present` with resize-safe RTV teardown and zero-leak cleanup on detach.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use americasm_hook::{EntryDetour, HookRegs};
use americasm_nui::{
    FallbackRenderMode, ProtonFallbackBridge, detect_host_runtime_env,
};

use crate::discovery::{ResolvedWorld3dSync, is_readable_range};
use crate::host_abi::is_host_ui_active;
use crate::overlay_input::{
    InputTracker, NuiInputGate, ensure_wndproc_hooked, process_window_message_with_nui,
    read_clipboard_text, sync_cursor_visibility, uninstall_wndproc_hook,
};
use crate::overlay_ui::{
    CameraProjectionSnapshot, InWorldHudSnapshot, LoadingScreenTheme, LoadingStage, OverlayCanvas,
    OverlayCommand, StandaloneOverlayUi,
};

/// Embedded HLSL shader compositing the RGBA8 Design #2 overlay texture over the D3D12 backbuffer.
#[cfg(all(windows, target_arch = "x86_64"))]
const OVERLAY_HLSL: &str = r#"
Texture2D<float4> g_overlay : register(t0);
SamplerState g_samp : register(s0);

struct VsOut {
    float4 pos : SV_Position;
    float2 uv  : TEXCOORD0;
};

VsOut VSMain(uint id : SV_VertexID) {
    VsOut o;
    float2 uv = float2((id << 1) & 2, id & 2);
    o.uv = uv;
    o.pos = float4(uv.x * 2.0 - 1.0, 1.0 - uv.y * 2.0, 0.0, 1.0);
    return o;
}

float4 PSMain(VsOut i) : SV_Target {
    return g_overlay.Sample(g_samp, i.uv);
}
"#;

static OVERLAY_HOOKS_INSTALLED: AtomicBool = AtomicBool::new(false);
static OVERLAY_FRAME_RENDERED: AtomicBool = AtomicBool::new(false);
static OVERLAY_CAPTURES_INPUT: AtomicBool = AtomicBool::new(false);
static OVERLAY_CREATOR_OPEN: AtomicBool = AtomicBool::new(false);
static STREAMER_MODE_ENABLED: AtomicBool = AtomicBool::new(false);
static STREAMER_HIDE_UNCLASSIFIED_NUI: AtomicBool = AtomicBool::new(true);
static STREAMER_MUTE_CAR_RADIO: AtomicBool = AtomicBool::new(true);
static NUI_HAS_FOCUS: AtomicBool = AtomicBool::new(false);
static NUI_HAS_CURSOR: AtomicBool = AtomicBool::new(false);
static NUI_KEEP_INPUT: AtomicBool = AtomicBool::new(false);
/// Set when a `Shift+Esc` release could not be queued under a lock; [`drain_pending_commands`]
/// turns it into [`OverlayCommand::EmergencyReleaseNuiFocus`].
static NUI_EMERGENCY_RELEASE_PENDING: AtomicBool = AtomicBool::new(false);
static GAME_PAUSED: AtomicBool = AtomicBool::new(false);
static MEASURED_FPS: AtomicU32 = AtomicU32::new(0);
static CAPTURED_GAME_HWND: AtomicIsize = AtomicIsize::new(0);
static LIVE_CAMERA_SOURCE: OnceLock<Mutex<Option<(usize, ResolvedWorld3dSync)>>> = OnceLock::new();
/// The swapchain's size in pixels (`width << 32 | height`; 0 before the first `Present`).
static SWAPCHAIN_SIZE: AtomicU64 = AtomicU64::new(0);

/// The game's back buffer size in pixels, once the overlay has seen a `Present`.
pub fn swapchain_size() -> Option<(u32, u32)> {
    let v = SWAPCHAIN_SIZE.load(Ordering::Relaxed);
    let (w, h) = ((v >> 32) as u32, v as u32);
    (w > 0 && h > 0).then_some((w, h))
}

/// The live game camera (see [`read_live_camera_snapshot`]), from any thread; `None` before
/// the camera source is set or when it cannot be read.
pub fn live_camera_snapshot(prefer_render_thread: bool) -> Option<CameraProjectionSnapshot> {
    let (base, w3d) = LIVE_CAMERA_SOURCE.get()?.lock().ok().and_then(|g| *g)?;
    read_live_camera_snapshot(base, &w3d, prefer_render_thread)
}

/// Size in bytes of a single `grcViewport` entry in the render-thread double-buffered array.
pub const GRC_VIEWPORT_STRIDE: usize = 0x730;
/// Offset of `grcViewport` inside `CViewportGame` (verified via `viewport_get_grc`: `lea rax, [rcx+0x10]`).
pub const CVIEWPORT_GRC_OFF: usize = 0x10;
/// Offset of column-major 4x4 `m_View` matrix inside `grcViewport`.
pub const GRC_VP_VIEW_OFF: usize = 0x040;
/// Offset of column-major 4x4 `m_Projection` matrix inside `grcViewport`.
pub const GRC_VP_PROJ_OFF: usize = 0x080;
/// Offset of column-major 4x4 `m_CameraMtx` inside `grcViewport` (`+0x0f0` = world camera pos).
pub const GRC_VP_CAMERA_MTX_OFF: usize = 0x0C0;
/// Offset of world camera position `[x, y, z, 1.0]` inside `grcViewport`.
pub const GRC_VP_CAMERA_POS_OFF: usize = 0x0F0;

/// Multiplies two column-major 4x4 matrices `p * v` (matching `grcViewport::RegenerateMatrices`).
#[inline]
pub fn mul_mat4_col_major(p: &[[f32; 4]; 4], v: &[[f32; 4]; 4]) -> [[f32; 4]; 4] {
    let mut out = [[0.0f32; 4]; 4];
    for col in 0..4 {
        for row in 0..4 {
            out[col][row] = p[0][row] * v[col][0]
                + p[1][row] * v[col][1]
                + p[2][row] * v[col][2]
                + p[3][row] * v[col][3];
        }
    }
    out
}

/// Pure 3D-to-2D screen projection for column-major `ViewProj = P * V`.
///
/// - Rejects points on or behind the near plane (`w <= 0.01`) or with non-finite coordinates.
/// - Maps clip coordinates through perspective divide to NDC `[-1, 1]` and scales to viewport
///   pixels `(sx, sy)` (`+Y` downward) plus NDC depth `ndc_z`.
#[inline]
pub fn world_to_screen(
    world_pos: [f32; 3],
    view_proj: &[[f32; 4]; 4],
    vp_w: f32,
    vp_h: f32,
) -> Option<(f32, f32, f32)> {
    if !vp_w.is_finite()
        || !vp_h.is_finite()
        || vp_w <= 0.0
        || vp_h <= 0.0
        || !world_pos[0].is_finite()
        || !world_pos[1].is_finite()
        || !world_pos[2].is_finite()
    {
        return None;
    }
    let wx = world_pos[0];
    let wy = world_pos[1];
    let wz = world_pos[2];

    let cx = view_proj[0][0] * wx + view_proj[1][0] * wy + view_proj[2][0] * wz + view_proj[3][0];
    let cy = view_proj[0][1] * wx + view_proj[1][1] * wy + view_proj[2][1] * wz + view_proj[3][1];
    let cz = view_proj[0][2] * wx + view_proj[1][2] * wy + view_proj[2][2] * wz + view_proj[3][2];
    let cw = view_proj[0][3] * wx + view_proj[1][3] * wy + view_proj[2][3] * wz + view_proj[3][3];

    if !cw.is_finite() || cw <= 0.01 {
        return None;
    }

    let inv_w = 1.0 / cw;
    let ndc_x = cx * inv_w;
    let ndc_y = cy * inv_w;
    let ndc_z = cz * inv_w;
    if !ndc_x.is_finite() || !ndc_y.is_finite() || !ndc_z.is_finite() {
        return None;
    }

    let sx = (ndc_x * 0.5 + 0.5) * vp_w;
    let sy = (0.5 - ndc_y * 0.5) * vp_h;
    if !sx.is_finite() || !sy.is_finite() {
        return None;
    }
    Some((sx, sy, ndc_z))
}

/// Registers the live PE base and AOB-resolved V2.3 camera symbols so DX12 `Present` can sample
/// `grcViewport` directly at native framerate. Pass `None` on detach.
pub fn set_live_camera_source(source: Option<(usize, ResolvedWorld3dSync)>) {
    let cell = LIVE_CAMERA_SOURCE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = source;
    }
}

/// Reads a live `grcViewport` snapshot (`ViewProj = P * V`, `cam_pos`, `cam_fwd`) using only
/// AOB-resolved RVAs from [`ResolvedWorld3dSync`]. Returns `None` gracefully if unavailable.
pub fn read_live_camera_snapshot(
    base: usize,
    w3d: &ResolvedWorld3dSync,
    prefer_render_thread: bool,
) -> Option<CameraProjectionSnapshot> {
    if base == 0 {
        return None;
    }
    let vp_ptr = if prefer_render_thread {
        resolve_render_thread_viewport_ptr(base, w3d)
            .or_else(|| resolve_primary_game_viewport_ptr(base, w3d))
    } else {
        resolve_primary_game_viewport_ptr(base, w3d)
            .or_else(|| resolve_render_thread_viewport_ptr(base, w3d))
    }?;
    read_grc_viewport_at(vp_ptr)
}

fn resolve_render_thread_viewport_ptr(base: usize, w3d: &ResolvedWorld3dSync) -> Option<usize> {
    let arr_rva = w3d.render_thread_viewports?;
    let idx_rva = w3d.render_thread_buf_idx?;
    let idx_addr = base.checked_add(idx_rva)?;
    if !is_readable_range(idx_addr, 4) {
        return None;
    }
    // SAFETY: verified committed readable 4-byte `i32` buffer index via `is_readable_range`.
    let idx = unsafe { std::ptr::read_unaligned(idx_addr as *const i32) };
    if !(0..4).contains(&idx) {
        return None;
    }
    let vp_addr = base
        .checked_add(arr_rva)?
        .checked_add((idx as usize).checked_mul(GRC_VIEWPORT_STRIDE)?)?;
    Some(vp_addr)
}

fn resolve_primary_game_viewport_ptr(base: usize, w3d: &ResolvedWorld3dSync) -> Option<usize> {
    let ptr_rva = w3d.primary_game_viewport?;
    let slot_addr = base.checked_add(ptr_rva)?;
    if !is_readable_range(slot_addr, 8) {
        return None;
    }
    // SAFETY: verified committed readable pointer slot via `is_readable_range`.
    let cvp = unsafe { std::ptr::read_unaligned(slot_addr as *const usize) };
    if cvp < 0x10000 {
        return None;
    }
    cvp.checked_add(CVIEWPORT_GRC_OFF)
}

fn read_grc_viewport_at(vp_addr: usize) -> Option<CameraProjectionSnapshot> {
    if !is_readable_range(vp_addr, GRC_VP_CAMERA_POS_OFF + 16) {
        return None;
    }
    // SAFETY: verified committed readable `[vp_addr, vp_addr + 0x100)` via `is_readable_range`.
    unsafe {
        let view = std::ptr::read_unaligned((vp_addr + GRC_VP_VIEW_OFF) as *const [[f32; 4]; 4]);
        let proj = std::ptr::read_unaligned((vp_addr + GRC_VP_PROJ_OFF) as *const [[f32; 4]; 4]);
        let cam_mtx =
            std::ptr::read_unaligned((vp_addr + GRC_VP_CAMERA_MTX_OFF) as *const [[f32; 4]; 4]);
        let cam_pos = [cam_mtx[3][0], cam_mtx[3][1], cam_mtx[3][2]];
        if !cam_pos.iter().all(|v| v.is_finite()) {
            return None;
        }
        // RAGE camera looks along -Z in camera local space -> forward is `-cam_mtx[2]`.
        let mut cam_fwd = [-cam_mtx[2][0], -cam_mtx[2][1], -cam_mtx[2][2]];
        let len =
            (cam_fwd[0] * cam_fwd[0] + cam_fwd[1] * cam_fwd[1] + cam_fwd[2] * cam_fwd[2]).sqrt();
        if len > 1e-4 && len.is_finite() {
            cam_fwd[0] /= len;
            cam_fwd[1] /= len;
            cam_fwd[2] /= len;
        } else {
            cam_fwd = [0.0, 1.0, 0.0];
        }
        let view_proj = mul_mat4_col_major(&proj, &view);
        if !view_proj
            .iter()
            .flat_map(|c| c.iter())
            .all(|v| v.is_finite())
        {
            return None;
        }
        Some(CameraProjectionSnapshot {
            view_proj,
            cam_pos,
            cam_fwd,
        })
    }
}

/// Returns `true` when gameplay controls (such as Lua `IsControlJustPressed` or weapon fire)
/// must be suppressed because chat, `F8` console, character creator, startup browser, pause menu,
/// or focused NUI is active.
/// Why gameplay input is suppressed, for diagnostics: `(paused, nui_focus, overlay_capture)`.
pub fn gameplay_input_suppression_reasons() -> (bool, bool, bool) {
    (
        GAME_PAUSED.load(Ordering::Acquire),
        NUI_HAS_FOCUS.load(Ordering::Acquire) && !NUI_KEEP_INPUT.load(Ordering::Acquire),
        is_overlay_capturing_input(),
    )
}

pub fn is_gameplay_input_suppressed() -> bool {
    if GAME_PAUSED.load(Ordering::Acquire) {
        return true;
    }
    if NUI_HAS_FOCUS.load(Ordering::Acquire) && !NUI_KEEP_INPUT.load(Ordering::Acquire) {
        return true;
    }
    is_overlay_capturing_input()
}

#[inline]
fn sync_overlay_ui_flags(ui: &StandaloneOverlayUi) {
    OVERLAY_CAPTURES_INPUT.store(ui.captures_input(), Ordering::Release);
    OVERLAY_CREATOR_OPEN.store(ui.creator_open, Ordering::Release);
    STREAMER_MODE_ENABLED.store(ui.streamer_mode.is_enabled(), Ordering::Release);
    STREAMER_HIDE_UNCLASSIFIED_NUI.store(
        ui.streamer_mode.config().hide_unclassified_nui,
        Ordering::Release,
    );
    STREAMER_MUTE_CAR_RADIO.store(ui.streamer_mode.config().mute_car_radio, Ordering::Release);
}

/// Returns `true` when the standalone D3D12 overlay itself is capturing mouse/keyboard input
/// (Startup Browser, Loading, Chat, F8 Console, or Character Creator).
///
/// Lock-free atomic mirror so D3D12 `Present()` lock contention never leaks gameplay input
/// or causes false negatives during rasterization.
pub fn is_overlay_capturing_input() -> bool {
    let _ = overlay_state_lock();
    OVERLAY_CAPTURES_INPUT.load(Ordering::Acquire)
}

/// Returns `true` while the standalone RP Character Creator modal is open.
///
/// Lock-free atomic mirror so D3D12 `Present()` lock contention never causes the script tick
/// to see false `creator_closed` / `creator_opened` flaps or unfreeze the player mid-creation.
pub fn is_creator_open() -> bool {
    let _ = overlay_state_lock();
    OVERLAY_CREATOR_OPEN.load(Ordering::Acquire)
}

static PHOTO_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
static PHOTO_MODE_HINT: AtomicBool = AtomicBool::new(false);

/// Photo mode hides our in-world HUD; `hint` shows the short key legend.
pub fn set_photo_mode(active: bool, hint: bool) {
    PHOTO_MODE_ACTIVE.store(active, Ordering::Release);
    PHOTO_MODE_HINT.store(active && hint, Ordering::Release);
}

/// `(active, hint_visible)` for the HUD renderer.
pub fn photo_mode_state() -> (bool, bool) {
    (
        PHOTO_MODE_ACTIVE.load(Ordering::Acquire),
        PHOTO_MODE_HINT.load(Ordering::Acquire),
    )
}

/// Returns `true` while the game's native frontend / pause menu is active.
pub fn is_game_paused() -> bool {
    GAME_PAUSED.load(Ordering::Acquire)
}

/// Updates whether the game's native frontend / pause menu is currently active.
pub fn set_game_paused(paused: bool) {
    GAME_PAUSED.store(paused, Ordering::Release);
}

/// Returns the latest measured D3D12 `Present()` FPS (0 before hooks run).
pub fn current_fps() -> u32 {
    MEASURED_FPS.load(Ordering::Relaxed)
}

/// Synchronizes live WebView2 NUI focus/cursor/keep-input flags consulted by `WndProc` and cursor visibility.
pub fn set_nui_focus_state(has_focus: bool, has_cursor: bool, keep_input: bool) {
    NUI_HAS_FOCUS.store(has_focus, Ordering::Release);
    NUI_HAS_CURSOR.store(has_cursor, Ordering::Release);
    NUI_KEEP_INPUT.store(keep_input, Ordering::Release);
}

/// Lock-free `Shift+Esc` path: stops routing input to the NUI at once and queues the full release
/// for the next [`drain_pending_commands`], even while `overlay_state_lock()` or `runtime_lock()`
/// is busy.
pub fn request_emergency_nui_release() {
    set_nui_focus_state(false, false, false);
    NUI_EMERGENCY_RELEASE_PENDING.store(true, Ordering::Release);
}

/// Returns the live game window `HWND` captured from D3D12 `IDXGISwapChain::GetDesc`, or `0`.
pub fn captured_game_hwnd() -> usize {
    let raw = CAPTURED_GAME_HWND.load(Ordering::Acquire);
    if raw > 0 { raw as usize } else { 0 }
}

/// Returns `true` when the standalone D3D12 overlay hooks are installed and active.
pub fn is_overlay_active() -> bool {
    OVERLAY_HOOKS_INSTALLED.load(Ordering::Acquire)
}

/// Returns `true` only after the D3D12 overlay compositor has actually submitted at least one
/// overlay frame to the live swapchain (`ExecuteCommandLists` ran on the resolved present queue).
///
/// Unlike [`is_overlay_active`] (which flips `true` as soon as DXGI/D3D12 detours are installed),
/// this remains `false` if the host presents through an unhooked path or queue resolution is still
/// waiting, preventing callers such as Character Creator gating from freezing the player behind an
/// unrendered overlay (`M3-35-01`).
pub fn has_rendered_overlay_frame() -> bool {
    OVERLAY_FRAME_RENDERED.load(Ordering::Acquire)
}

/// Returns `true` when standalone D3D12 overlay hooks are installed AND at least one composited
/// overlay frame has been submitted to the live swapchain.
pub fn is_overlay_rendering_ready() -> bool {
    is_overlay_active() && has_rendered_overlay_frame()
}

#[inline]
fn mark_overlay_frame_rendered() {
    OVERLAY_FRAME_RENDERED.store(true, Ordering::Release);
}

#[inline]
fn clear_overlay_frame_rendered() {
    OVERLAY_FRAME_RENDERED.store(false, Ordering::Release);
}

/// Evaluates whether the standalone overlay is permitted to activate (requires MP enabled AND
/// host built-in UI NOT active AND not detaching).
pub fn should_activate_overlay(mp_enabled: bool, host_ui_active: bool, detaching: bool) -> bool {
    mp_enabled && !host_ui_active && !detaching
}

struct SharedOverlayState {
    ui: StandaloneOverlayUi,
    input: InputTracker,
    pending_commands: Vec<OverlayCommand>,
    proton_bridge: ProtonFallbackBridge,
}

const MAX_PENDING_SCRIPT_COMMANDS: usize = 128;

// Dedicated uncontended privacy-class map (never locked by D3D12 `Present()`), so
// `should_hide_nui_resource` never fails open under overlay lock contention.
static NUI_PRIVACY_CLASSES: OnceLock<
    Mutex<std::collections::BTreeMap<String, americasm_resources::manifest::NuiPrivacyClass>>,
> = OnceLock::new();

fn nui_privacy_map() -> std::sync::MutexGuard<
    'static,
    std::collections::BTreeMap<String, americasm_resources::manifest::NuiPrivacyClass>,
> {
    NUI_PRIVACY_CLASSES
        .get_or_init(|| Mutex::new(std::collections::BTreeMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

enum PendingUiBridgeCmd {
    ChatSuggestion(crate::command_palette::CommandKey, Option<String>),
    ToggleCommandPalette,
    SyncPaletteResourceCommands {
        resource: String,
        commands: Vec<americasm_scripting::ScriptCommand>,
    },
    StopPaletteResource(String),
    ApplyPaletteMetadata {
        resource: String,
        command: String,
        patch: crate::command_palette::CommandMetadataPatch,
    },
    SetHudEditorOpen(Option<bool>),
    RegisterManifestHudWidgets {
        resource: String,
        widgets: Vec<americasm_resources::manifest::HudWidgetManifest>,
    },
    RegisterDynamicHudWidget(crate::hud_layout::HudWidgetSpec),
    UnregisterDynamicHudWidget(String),
    UnregisterResourceHudWidgets(String),
}

// Producers never wait for the renderer. Only the consumer locks both
// mutexes, always taking the overlay first. Keep the same bounds as the HUD.
struct PendingMessages {
    chat: std::collections::VecDeque<String>,
    toasts: std::collections::VecDeque<americasm_scripting::HudNotice>,
    inbox_notices: std::collections::VecDeque<americasm_scripting::HudNotice>,
    notification_commands:
        std::collections::VecDeque<crate::notification_center::ScriptNotificationCommand>,
    streamer_commands: std::collections::VecDeque<crate::streamer_mode::StreamerScriptCommand>,
    nui_privacy_updates:
        std::collections::VecDeque<(String, americasm_resources::manifest::NuiPrivacyClass)>,
    ui_bridge_cmds: std::collections::VecDeque<PendingUiBridgeCmd>,
}

static PENDING_MESSAGES: Mutex<PendingMessages> = Mutex::new(PendingMessages {
    chat: std::collections::VecDeque::new(),
    toasts: std::collections::VecDeque::new(),
    inbox_notices: std::collections::VecDeque::new(),
    notification_commands: std::collections::VecDeque::new(),
    streamer_commands: std::collections::VecDeque::new(),
    nui_privacy_updates: std::collections::VecDeque::new(),
    ui_bridge_cmds: std::collections::VecDeque::new(),
});

fn pending_messages() -> std::sync::MutexGuard<'static, PendingMessages> {
    PENDING_MESSAGES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl SharedOverlayState {
    fn drain_messages(&mut self) {
        let mut pending = pending_messages();
        // Both platforms already draw these in the native HUD. Feeding them
        // into the Proton command list too would render another copy.
        for line in pending.chat.drain(..) {
            self.ui.push_chat_line(line);
        }
        for notice in pending.toasts.drain(..) {
            if self.proton_bridge.is_proton_dx12_fallback() {
                let severity = match notice.kind {
                    americasm_scripting::NoticeKind::Info => {
                        americasm_nui::NotificationSeverity::Info
                    }
                    americasm_scripting::NoticeKind::Success => {
                        americasm_nui::NotificationSeverity::Success
                    }
                    americasm_scripting::NoticeKind::Warning => {
                        americasm_nui::NotificationSeverity::Warning
                    }
                    americasm_scripting::NoticeKind::Error => {
                        americasm_nui::NotificationSeverity::Error
                    }
                };
                let title = if notice.title.is_empty() {
                    "Notification"
                } else {
                    notice.title.as_str()
                };
                self.proton_bridge.push_toast(
                    severity,
                    title,
                    &notice.body,
                    now_unix_ms(),
                    u64::from(notice.duration_ms),
                );
            }
            self.ui.push_notice(notice);
        }
        for notice in pending.inbox_notices.drain(..) {
            let now_ms = self.ui.monotonic_ms();
            let utc_secs = crate::notification_center::current_utc_secs();
            let busy = self.ui.creator_open || is_game_paused();
            self.ui
                .notification_center
                .push_hud_notice_inbox_only(&notice, busy, now_ms, utc_secs);
        }
        let mut flags_dirty = false;
        for (resource, class) in pending.nui_privacy_updates.drain(..) {
            self.ui
                .streamer_mode
                .register_nui_resource_privacy(&resource, class);
            flags_dirty = true;
        }
        for cmd in pending.notification_commands.drain(..) {
            let now_ms = self.ui.monotonic_ms();
            let utc = crate::notification_center::current_utc_secs();
            match self
                .ui
                .notification_center
                .apply_script_command(cmd, now_ms, utc)
            {
                crate::notification_center::ScriptCommandResult::InboxOpen(open) => {
                    self.ui.set_notification_inbox_open(open);
                }
                crate::notification_center::ScriptCommandResult::ToggleInbox => {
                    self.ui.toggle_notification_inbox();
                }
                _ => {}
            }
            flags_dirty = true;
        }
        for cmd in pending.streamer_commands.drain(..) {
            self.ui.streamer_mode.apply_script_command(cmd);
            if !self.ui.streamer_mode.is_enabled() {
                self.ui.streamer_ui.panel_open = false;
            }
            flags_dirty = true;
        }
        for cmd in pending.ui_bridge_cmds.drain(..) {
            match cmd {
                PendingUiBridgeCmd::ChatSuggestion(key, help) => {
                    self.ui.command_catalog.update_chat_suggestion(key, help);
                }
                PendingUiBridgeCmd::ToggleCommandPalette => {
                    self.ui.toggle_command_palette();
                    flags_dirty = true;
                }
                PendingUiBridgeCmd::SyncPaletteResourceCommands { resource, commands } => {
                    let generation = self
                        .ui
                        .command_catalog
                        .resource_generation(&resource)
                        .unwrap_or_else(|| self.ui.command_catalog.begin_resource_start(&resource));
                    self.ui.command_catalog.sync_script_commands(
                        &resource,
                        generation,
                        crate::command_palette::CommandScope::Client,
                        &commands,
                    );
                    if !self
                        .ui
                        .completion_context
                        .resources
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(&resource))
                    {
                        self.ui.completion_context.resources.push(resource);
                    }
                }
                PendingUiBridgeCmd::StopPaletteResource(resource) => {
                    self.ui.command_catalog.on_resource_stop(&resource);
                    self.ui
                        .completion_context
                        .resources
                        .retain(|r| !r.eq_ignore_ascii_case(&resource));
                }
                PendingUiBridgeCmd::ApplyPaletteMetadata {
                    resource,
                    command,
                    patch,
                } => {
                    if let Some(generation) = self.ui.command_catalog.resource_generation(&resource) {
                        let _ = self
                            .ui
                            .command_catalog
                            .apply_metadata(&resource, &command, generation, patch);
                    }
                }
                PendingUiBridgeCmd::SetHudEditorOpen(explicit) => {
                    self.ui.set_hud_editor_open(explicit);
                    flags_dirty = true;
                }
                PendingUiBridgeCmd::RegisterManifestHudWidgets { resource, widgets } => {
                    let _ = self
                        .ui
                        .hud_layout
                        .register_manifest_widgets(&resource, &widgets);
                }
                PendingUiBridgeCmd::RegisterDynamicHudWidget(spec) => {
                    let _ = self.ui.hud_layout.register_widget(spec);
                }
                PendingUiBridgeCmd::UnregisterDynamicHudWidget(id) => {
                    let _ = self.ui.hud_layout.unregister_widget(&id);
                }
                PendingUiBridgeCmd::UnregisterResourceHudWidgets(resource) => {
                    let _ = self.ui.hud_layout.unregister_resource_widgets(&resource);
                }
            }
        }
        if flags_dirty {
            sync_overlay_ui_flags(&self.ui);
        }
    }
}

static OVERLAY_STATE: OnceLock<Mutex<SharedOverlayState>> = OnceLock::new();

/// Immutable, revisioned HUD snapshot store (U07): producers publish `Arc<InWorldHudSnapshot>`
/// without blocking on UI rasterization, and the Present thread borrows or cheaply shares it.
static HUD_SNAPSHOT: OnceLock<Mutex<std::sync::Arc<InWorldHudSnapshot>>> = OnceLock::new();
static HUD_SNAPSHOT_REV: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Packed `(logical_width << 32) | logical_height` updated by the Present thread's canvas.
static CANVAS_LOGICAL_SIZE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new((1280u64 << 32) | 720u64);

fn hud_snapshot_lock() -> &'static Mutex<std::sync::Arc<InWorldHudSnapshot>> {
    HUD_SNAPSHOT.get_or_init(|| Mutex::new(std::sync::Arc::new(InWorldHudSnapshot::default())))
}

fn publish_hud_snapshot(snapshot: InWorldHudSnapshot) -> u64 {
    let arc = std::sync::Arc::new(snapshot);
    let mut guard = hud_snapshot_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = arc;
    HUD_SNAPSHOT_REV.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
}

fn latest_hud_snapshot() -> std::sync::Arc<InWorldHudSnapshot> {
    let guard = hud_snapshot_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::sync::Arc::clone(&guard)
}

fn store_canvas_logical_size(width: u32, height: u32) {
    let packed = (u64::from(width) << 32) | u64::from(height);
    CANVAS_LOGICAL_SIZE.store(packed, Ordering::Release);
}

fn load_canvas_logical_size() -> (u32, u32) {
    let packed = CANVAS_LOGICAL_SIZE.load(Ordering::Acquire);
    ((packed >> 32) as u32, packed as u32)
}

fn overlay_state_lock() -> &'static Mutex<SharedOverlayState> {
    OVERLAY_STATE.get_or_init(|| {
        let host_env = detect_host_runtime_env();
        let bridge = ProtonFallbackBridge::new(host_env, false);
        let ui = StandaloneOverlayUi::new(crate::discovery::default_masterlist_url());
        sync_overlay_ui_flags(&ui);
        Mutex::new(SharedOverlayState {
            ui,
            input: InputTracker::default(),
            pending_commands: Vec::new(),
            proton_bridge: bridge,
        })
    })
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64)
}

/// Updates the `ProtonFallbackBridge` WebView2 availability flag so that under Wine/Proton
/// when WebView2 is absent (`mode=ProtonNativeDx12Fallback`), NUI banners/chat/toasts/focus
/// render automatically through the native DX12 overlay.
pub fn sync_proton_fallback_webview2(webview2_available: bool) {
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        update_webview_mode(&mut st.proton_bridge, webview2_available);
    }
}

fn update_webview_mode(bridge: &mut ProtonFallbackBridge, webview2_available: bool) {
    // The host is fixed at overlay creation. Re-probing ntdll here would
    // enter the Windows loader on the script thread with the overlay locked.
    let host_env = bridge.host_env();
    let desired = americasm_nui::select_fallback_render_mode(host_env, webview2_available);
    if bridge.mode() != desired {
        *bridge = ProtonFallbackBridge::new(host_env, webview2_available);
        if bridge.is_proton_dx12_fallback() {
            bridge.set_banner(
                "proton_mode",
                "Proton Native DX12 NUI Fallback",
                "WebView2 absent — rendering NUI overlays via DX12",
                0x2F80_EDFF,
            );
        }
        crate::diag_log::log(
            "nui_proton_fallback",
            &format!("env={host_env} webview2={webview2_available} mode={desired}"),
        );
    }
}

/// Returns the active [`FallbackRenderMode`] tracked by the DX12 overlay's [`ProtonFallbackBridge`].
pub fn proton_fallback_mode() -> FallbackRenderMode {
    overlay_state_lock()
        .try_lock()
        .map_or(FallbackRenderMode::HeadlessFallback, |st| {
            st.proton_bridge.mode()
        })
}

/// Updates the in-world HUD snapshot pushed from the script tick thread, automatically attaching
/// native DX12 [`ProtonFallbackBridge::build_render_commands`] when `ProtonNativeDx12Fallback`
/// is active.
pub fn update_hud_snapshot(mut snapshot: InWorldHudSnapshot) {
    snapshot.fps = MEASURED_FPS.load(Ordering::Relaxed);
    snapshot.pause_logo_slot_active = crate::pause_ui::is_pause_logo_slot_active();
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.drain_messages();
        if st.proton_bridge.is_proton_dx12_fallback()
            && snapshot.proton_fallback_commands.is_empty()
        {
            snapshot.proton_fallback_commands =
                st.proton_bridge.build_render_commands(now_unix_ms());
        }
    }
    let _ = publish_hud_snapshot(snapshot);
}

/// Transitions the standalone overlay into Loading state for `endpoint` / `server_name`
/// (used by Quick-Play Hub / `AMERICASM_SERVER` auto-connect and programmatic connects).
pub fn notify_begin_loading(endpoint: &str, server_name: &str) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.drain_messages();
        st.ui.begin_loading(endpoint, server_name);
        sync_overlay_ui_flags(&st.ui);
    }
}

/// Transitions the standalone overlay into Loading state with a specific stage.
pub fn notify_loading_stage(stage: LoadingStage) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.set_loading_stage(stage);
        sync_overlay_ui_flags(&st.ui);
    }
}

/// Updates resource sync `(synced, total)` counters displayed on the Loading screen.
pub fn notify_loading_resource_progress(synced: usize, total: usize) {
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.ui.set_loading_resource_progress(synced, total);
    }
}

/// Updates the running resource download shown on the Loading screen (`None` when none runs).
pub fn notify_loading_download(download: Option<crate::join_gate::LoadingDownload>) {
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.ui.set_loading_download(download);
    }
}

/// Shows (`Some`) or clears the Loading screen's question about the server's own game files.
pub fn notify_stream_consent(prompt: Option<crate::stream_consent::Prompt>) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.set_loading_stream_consent(prompt);
        sync_overlay_ui_flags(&st.ui);
    }
}

/// Shows (`Some(other server)`) or clears the Loading screen's "restart the game" notice.
pub fn notify_stream_restart(other_server: Option<String>) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.set_loading_stream_restart(other_server);
        sync_overlay_ui_flags(&st.ui);
    }
}

/// Shows (non-empty) or clears the Loading screen's "resources did not load" panel.
pub fn notify_loading_failures(failures: Vec<(String, String)>) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.set_loading_failures(failures);
        sync_overlay_ui_flags(&st.ui);
    }
}

/// Applies a parsed server-authoritative [`LoadingScreenTheme`] from `GlobalState["americasm:loading_screen"]`.
pub fn notify_loading_theme(theme: Option<LoadingScreenTheme>) {
    if let Ok(mut st) = overlay_state_lock().lock()
        && st.ui.loading_theme != theme
    {
        st.ui.set_loading_theme(theme);
    }
}

/// Transitions the standalone overlay into InWorld HUD mode.
pub fn notify_entered_world() {
    crate::process_audio::set_muted(false);
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.enter_world();
        sync_overlay_ui_flags(&st.ui);
    }
}

/// Transitions the standalone overlay back to the Startup Server Browser.
pub fn notify_disconnected(reason: Option<String>) {
    crate::process_audio::set_muted(true);
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.drain_messages();
        st.ui.return_to_browser(reason);
        sync_overlay_ui_flags(&st.ui);
    }
}

/// Shows the Flat Industrial **Reconnect / Back to Browser** card after an unexpected disconnect or server restart.
pub fn notify_unexpected_disconnect(endpoint: String, server_name: String, reason: String) {
    notify_unexpected_disconnect_with_audio(endpoint, server_name, reason, true);
}

/// Shows the Flat Industrial **Reconnect / Back to Browser** card, muting process audio only when
/// `mute_audio` is `true` (so failed initial connects from the Startup Server Browser never mute
/// Windows Volume Mixer before any world session has started — Issue #49 / SND-03).
pub fn notify_unexpected_disconnect_with_audio(
    endpoint: String,
    server_name: String,
    reason: String,
    mute_audio: bool,
) {
    if mute_audio {
        crate::process_audio::set_muted(true);
    }
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.drain_messages();
        st.ui.show_disconnect_card(endpoint, server_name, reason);
        sync_overlay_ui_flags(&st.ui);
    }
}

/// Configures the isolated `<data-mp>\known_servers.json` persistence path for browser favorites & recents.
pub fn configure_known_servers_path(path: &Path) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.configure_known_servers_path(path);
    }
}

/// Configures `<data-mp>\` persistence for F04 HUD layouts (`hud_layouts.json`) and
/// F01 Command Palette preferences (`command_palette.json`).
pub fn configure_ui_storage_dir(data_mp_dir: &Path) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.configure_ui_storage_dir(data_mp_dir);
    }
}

/// Binds F04 HUD layout profiles to the currently connected server key (or `None` on disconnect).
pub fn set_active_server_key(server_key: Option<&str>) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.hud_layout.set_active_server(server_key);
    }
}

pub(crate) fn update_chat_suggestion(resource: &str, command: &str, help: Option<&str>) {
    let key = crate::command_palette::CommandKey::new(resource, command);
    if !key.name.is_empty() {
        enqueue_ui_bridge_cmd(PendingUiBridgeCmd::ChatSuggestion(
            key,
            help.map(|text| text.chars().take(256).collect()),
        ));
    }
}

fn enqueue_ui_bridge_cmd(cmd: PendingUiBridgeCmd) {
    {
        let mut queue = pending_messages();
        if queue.ui_bridge_cmds.len() >= MAX_PENDING_SCRIPT_COMMANDS {
            queue.ui_bridge_cmds.pop_front();
        }
        queue.ui_bridge_cmds.push_back(cmd);
    }
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.drain_messages();
    }
}

/// Toggles the native F01 Command Palette (e.g. from `/palette` or `am:palette:toggle`).
pub fn toggle_command_palette() {
    enqueue_ui_bridge_cmd(PendingUiBridgeCmd::ToggleCommandPalette);
}

/// Syncs client Lua `RegisterCommand` entries for `resource` into the live F01 Command Palette.
pub fn sync_palette_resource_commands(
    resource: &str,
    commands: Vec<americasm_scripting::ScriptCommand>,
) {
    enqueue_ui_bridge_cmd(PendingUiBridgeCmd::SyncPaletteResourceCommands {
        resource: resource.to_owned(),
        commands,
    });
}

/// Removes stopped/restarted `resource`'s commands from the live F01 Command Palette and advances
/// its generation so pinned stale selections fail closed.
pub fn on_palette_resource_stopped(resource: &str) {
    enqueue_ui_bridge_cmd(PendingUiBridgeCmd::StopPaletteResource(resource.to_owned()));
}

/// Applies F01 `RegisterCommandMetadata` enrichment to an active resource command.
pub fn apply_palette_command_metadata(
    resource: &str,
    command: &str,
    patch: crate::command_palette::CommandMetadataPatch,
) {
    enqueue_ui_bridge_cmd(PendingUiBridgeCmd::ApplyPaletteMetadata {
        resource: resource.to_owned(),
        command: command.to_owned(),
        patch,
    });
}

/// Opens, closes, or toggles the native F04 HUD Layout Editor (e.g. from `/hudedit`).
pub fn set_hud_editor_open(explicit: Option<bool>) {
    enqueue_ui_bridge_cmd(PendingUiBridgeCmd::SetHudEditorOpen(explicit));
}

/// Returns `true` when the native F04 HUD Layout Editor is currently open.
pub fn is_hud_editor_open() -> bool {
    overlay_state_lock()
        .lock()
        .is_ok_and(|st| st.ui.hud_editor.is_open())
}

/// Returns a cloned snapshot of a live F01 Command Palette entry, if registered.
pub fn palette_command_entry(
    resource: &str,
    command: &str,
) -> Option<crate::command_palette::CommandEntry> {
    overlay_state_lock()
        .lock()
        .ok()
        .and_then(|st| st.ui.command_catalog.get(resource, command).cloned())
}

/// Registers manifest `[hud].widgets` declarations owned by `resource` into live F04 `hud_layout`.
pub fn register_manifest_hud_widgets(
    resource: &str,
    widgets: &[americasm_resources::manifest::HudWidgetManifest],
) {
    if widgets.is_empty() {
        return;
    }
    enqueue_ui_bridge_cmd(PendingUiBridgeCmd::RegisterManifestHudWidgets {
        resource: resource.to_owned(),
        widgets: widgets.to_vec(),
    });
}

/// Registers a dynamic Lua `RegisterHudWidget` spec into live F04 `hud_layout`.
pub fn register_dynamic_hud_widget(spec: crate::hud_layout::HudWidgetSpec) {
    enqueue_ui_bridge_cmd(PendingUiBridgeCmd::RegisterDynamicHudWidget(spec));
}

/// Unregisters a dynamic Lua HUD widget by id from live F04 `hud_layout`.
pub fn unregister_dynamic_hud_widget(id: &str) {
    enqueue_ui_bridge_cmd(PendingUiBridgeCmd::UnregisterDynamicHudWidget(id.to_owned()));
}

/// Unregisters all HUD widgets owned by stopped `resource` from live F04 `hud_layout`.
pub fn unregister_resource_hud_widgets(resource: &str) {
    enqueue_ui_bridge_cmd(PendingUiBridgeCmd::UnregisterResourceHudWidgets(
        resource.to_owned(),
    ));
}

/// Hands the F8 console the runtime's latest numbers (dropped while the overlay is busy; the
/// next ones come a quarter second later).
pub fn update_dev_stats(stats: crate::dev_console::DevStats) {
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.ui.apply_dev_stats(stats);
    }
}

/// The session ended: the server's console variables (developer mode included) go away.
pub fn reset_dev_stats() {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.apply_dev_stats(crate::dev_console::DevStats::default());
    }
}

/// Appends a whole report the player asked for to the `F8` console. Waits for the overlay, so no
/// line is missing; not for a caller that holds the overlay.
pub fn push_console_report(lines: Vec<String>) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        for line in lines {
            st.ui.push_console_log(line);
        }
    }
}

/// Appends a line to the `F8` client console log buffer.
pub fn push_console_log(line: String) {
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.ui.push_console_log(line);
    }
}

/// Appends a chat line received from the server into the standalone overlay chat box.
pub fn push_incoming_chat(line: String) {
    if !line.is_empty() {
        let mut queue = pending_messages();
        if queue.chat.len() >= crate::overlay_ui::MAX_CHAT_HISTORY {
            queue.chat.pop_front();
        }
        queue.chat.push_back(line);
    }
}

/// Opens the standalone Design #2 RP Character Creator modal on first login.
pub fn notify_character_required(default_name: &str) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.open_character_creator(default_name);
        st.ui.apply_default_starter_outfit();
        sync_overlay_ui_flags(&st.ui);
        let draft = st.ui.creator_appearance;
        st.pending_commands
            .push(OverlayCommand::PreviewCharacterAppearance(draft));
    }
}

/// Closes the standalone RP Character Creator modal once character creation succeeds or loads.
pub fn notify_character_ready() {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.close_character_creator();
        sync_overlay_ui_flags(&st.ui);
    }
}

/// Shows an error banner inside the RP Character Creator modal.
pub fn notify_character_error(msg: String) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.set_creator_error(msg);
    }
}

/// The outfit the Creator's new ped wears (a game character's look), read back after a swap.
pub fn notify_creator_outfit(model: u64, outfit: u32) {
    if let Ok(mut st) = overlay_state_lock().lock() {
        st.ui.note_creator_outfit(model, outfit);
    }
}

/// The server's `[characters]` rules for the Creator's character list.
pub fn set_creator_character_rules(
    game_characters: bool,
    locked: Vec<americasm_proto::ped_catalog::PedGroup>,
) {
    if let Ok(mut st) = overlay_state_lock().try_lock()
        && (st.ui.creator_game_characters != game_characters
            || st.ui.creator_locked_groups != locked)
    {
        st.ui.set_creator_character_rules(game_characters, locked);
    }
}

/// Pushes a client Lua `ShowNotification` toast to the in-world HUD.
pub fn push_toast(text: String) {
    push_notice(americasm_scripting::HudNotice::text(&text));
}

/// Records a notice already displayed on the game's native feed ticker into the F03 Session
/// Notification Inbox without showing a duplicate overlay toast.
pub fn record_native_notice_in_inbox(notice: americasm_scripting::HudNotice) {
    if notice.is_empty() {
        return;
    }
    {
        let mut queue = pending_messages();
        if queue.inbox_notices.len() >= crate::overlay_ui::MAX_TOASTS * 4 {
            queue.inbox_notices.pop_front();
        }
        queue.inbox_notices.push_back(notice);
    }
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.drain_messages();
    }
}

/// Pushes a script notice (`Notify`, `NotifyPlayer`, `ShowNotification`) to the in-world HUD
/// (never dropped under D3D12 `Present()` lock contention).
pub fn push_notice(notice: americasm_scripting::HudNotice) {
    if notice.is_empty() {
        return;
    }
    {
        let mut queue = pending_messages();
        if queue.toasts.len() >= crate::overlay_ui::MAX_TOASTS {
            queue.toasts.pop_front();
        }
        queue.toasts.push_back(notice);
    }
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.drain_messages();
    }
}

/// Queues a validated F03 Notification Center scripting command for delivery to the overlay UI
/// (never dropped under D3D12 `Present()` lock contention).
pub fn apply_notification_command(cmd: crate::notification_center::ScriptNotificationCommand) {
    {
        let mut queue = pending_messages();
        if queue.notification_commands.len() >= MAX_PENDING_SCRIPT_COMMANDS {
            queue.notification_commands.pop_front();
        }
        queue.notification_commands.push_back(cmd);
    }
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.drain_messages();
    }
}

/// Queues a validated F07 Streamer Mode scripting command for delivery to the overlay UI
/// (never dropped under D3D12 `Present()` lock contention; enabling takes effect fail-closed at once).
pub fn apply_streamer_command(cmd: crate::streamer_mode::StreamerScriptCommand) {
    if matches!(cmd, crate::streamer_mode::StreamerScriptCommand::SetEnabled(true)) {
        STREAMER_MODE_ENABLED.store(true, Ordering::Release);
    }
    {
        let mut queue = pending_messages();
        if queue.streamer_commands.len() >= MAX_PENDING_SCRIPT_COMMANDS {
            queue.streamer_commands.pop_front();
        }
        queue.streamer_commands.push_back(cmd);
    }
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.drain_messages();
    }
}

/// Registers a resource's `[nui].privacy` class with the single-owner F07 Streamer Mode controller
/// and the uncontended NUI privacy lookup table.
pub fn register_nui_resource_privacy(
    resource: &str,
    class: americasm_resources::manifest::NuiPrivacyClass,
) {
    let key = resource.trim().to_ascii_lowercase();
    if key.is_empty() {
        return;
    }
    {
        let mut map = nui_privacy_map();
        if map.len() < crate::streamer_mode::MAX_SENSITIVE_UI_REGISTRATIONS
            || map.contains_key(&key)
        {
            map.insert(key.clone(), class);
        }
    }
    {
        let mut queue = pending_messages();
        if queue.nui_privacy_updates.len() >= MAX_PENDING_SCRIPT_COMMANDS {
            queue.nui_privacy_updates.pop_front();
        }
        queue.nui_privacy_updates.push_back((key, class));
    }
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.drain_messages();
    }
}

/// Returns `true` if F07 Streamer Mode is currently active.
///
/// Lock-free atomic mirror so D3D12 `Present()` lock contention never fails open.
pub fn is_streamer_mode_enabled() -> bool {
    let _ = overlay_state_lock();
    STREAMER_MODE_ENABLED.load(Ordering::Acquire)
}

/// Returns `true` when `L9` Streamer Mode car-radio suppression is active (`Page Down` enabled
/// AND `mute_car_radio` configured true). Leaves game SFX and `americasm-voice` 100% live.
pub fn should_suppress_car_radio() -> bool {
    let _ = overlay_state_lock();
    STREAMER_MODE_ENABLED.load(Ordering::Acquire) && STREAMER_MUTE_CAR_RADIO.load(Ordering::Acquire)
}

/// Returns `true` if `resource`'s normal WebView2/NUI frame should be hidden under active
/// F07 Streamer Mode (hiding `Sensitive` and, by default, `Unclassified` NUI frames).
///
/// Reads lock-free atomics and an uncontended privacy map so D3D12 `Present()` lock contention
/// never fails open or exposes sensitive/unclassified NUI frames on stream.
pub fn should_hide_nui_resource(resource: &str) -> bool {
    let _ = overlay_state_lock();
    if !STREAMER_MODE_ENABLED.load(Ordering::Acquire) {
        return false;
    }
    let key = resource.trim().to_ascii_lowercase();
    let class = nui_privacy_map()
        .get(&key)
        .copied()
        .unwrap_or(americasm_resources::manifest::NuiPrivacyClass::Unclassified);
    match class {
        americasm_resources::manifest::NuiPrivacyClass::Safe => false,
        americasm_resources::manifest::NuiPrivacyClass::Sensitive => true,
        americasm_resources::manifest::NuiPrivacyClass::Unclassified => {
            STREAMER_HIDE_UNCLASSIFIED_NUI.load(Ordering::Acquire)
        }
    }
}

/// Updates the client Lua `ShowHelpText` prompt on the in-world HUD.
pub fn set_help_text(text: String) {
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.ui.set_help_text(text);
    }
}

/// Flashes the crisp Flat Industrial combat hitmarker on the in-world HUD.
pub fn notify_hitmarker(lethal: bool) {
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.ui.trigger_hitmarker(lethal);
    }
}

/// Triggers a non-blocking refresh of the masterlist + LAN server directory.
pub fn trigger_directory_refresh() {
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.ui.trigger_directory_refresh();
    }
}

/// Enters the graceful server-restart holding screen on the overlay UI.
/// Returns `true` if the overlay lock was acquired and the holding screen was entered.
pub fn enter_restart_hold(
    server_name: String,
    server_addr: String,
    reason: String,
    countdown: Duration,
    priority_token: Option<crate::restart_hold::ReconnectPriorityToken>,
    now: Instant,
) -> bool {
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.ui
            .restart_hold
            .enter_hold(server_name, server_addr, reason, countdown, priority_token, now);
        st.ui.invalidate_render_cache();
        true
    } else {
        false
    }
}

/// Clears any active server-restart holding screen on the overlay UI.
pub fn clear_restart_hold() {
    if let Ok(mut st) = overlay_state_lock().try_lock()
        && st.ui.restart_hold.is_active()
    {
        st.ui.restart_hold.clear();
        st.ui.invalidate_render_cache();
    }
}

/// Advances the server-restart holding screen timer and returns any triggered auto-reconnect action.
pub fn tick_restart_hold(now: Instant) -> crate::restart_hold::RestartHoldAction {
    if let Ok(mut st) = overlay_state_lock().try_lock() {
        st.ui.restart_hold.tick(now)
    } else {
        crate::restart_hold::RestartHoldAction::None
    }
}

/// Drains queued [`OverlayCommand`]s produced by mouse/keyboard input for execution in `runtime`.
pub fn drain_pending_commands() -> Vec<OverlayCommand> {
    let mut out = match overlay_state_lock().try_lock() {
        Ok(mut st) => std::mem::take(&mut st.pending_commands),
        Err(_) => Vec::new(),
    };
    if NUI_EMERGENCY_RELEASE_PENDING.swap(false, Ordering::AcqRel)
        && !out.contains(&OverlayCommand::EmergencyReleaseNuiFocus)
    {
        out.push(OverlayCommand::EmergencyReleaseNuiFocus);
    }
    out
}

/// Computes the capped logical software-canvas resolution for the D3D12 overlay.
///
/// Layouts and fonts in `overlay_ui.rs` are designed for 1080p logical coordinates. On 1440p/4K
/// displays (`physical_h > 1080`), capping logical height to `1080` while preserving exact aspect
/// ratio makes the UI scale cleanly (2.0x at 4K `3840x2160` -> `1920x1080`) and cuts CPU software
/// rasterization + GPU upload bandwidth by 4x while the D3D12 hardware sampler stretches crisply
/// to the full swapchain viewport.
#[inline]
pub fn logical_overlay_size(physical_w: u32, physical_h: u32) -> (u32, u32) {
    let pw = physical_w.max(1);
    let ph = physical_h.max(1);
    if ph <= 1080 {
        return (pw, ph);
    }
    let log_h = 1080u32;
    let log_w = ((pw as f64 * 1080.0 / ph as f64).round() as u32).clamp(640, 2560);
    (log_w, log_h)
}

/// Invoked from [`crate::overlay_input`]'s Win32 `WndProc` hook. Returns `true` if consumed.
pub fn handle_live_wndproc_message(
    msg: u32,
    wparam: usize,
    lparam: isize,
    client_size: Option<(i32, i32)>,
) -> bool {
    if !is_overlay_active() || is_host_ui_active() || crate::runtime::is_detaching() {
        return false;
    }
    let is_discrete_input = matches!(
        msg,
        0x0100 | 0x0101 | 0x0102 | 0x0201 | 0x0202 | 0x0204 | 0x0205 | 0x020A
    );
    let mut guard = overlay_state_lock().try_lock();
    if guard.is_err() && is_discrete_input {
        // Bounded 4 ms retry so discrete hotkeys (T/F8/Z/N) and clicks/typing in Browser/Creator/Chat
        // are never dropped when D3D12 `Present()` is briefly rasterizing a dirty overlay frame.
        for _ in 0..16 {
            std::thread::sleep(std::time::Duration::from_micros(250));
            guard = overlay_state_lock().try_lock();
            if guard.is_ok() {
                break;
            }
        }
    }
    let Ok(mut st) = guard else {
        // The Present thread holds the lock while rasterizing: never drop the escape hatch,
        // and never leak discrete gameplay keys/clicks into the game while the overlay captures input.
        if msg == crate::overlay_input::WM_APP_NUI_SHIFT_ESC {
            request_emergency_nui_release();
            return true;
        }
        return is_discrete_input && is_overlay_capturing_input();
    };
    let canvas_size = load_canvas_logical_size();
    let nui_gate = NuiInputGate {
        has_focus: NUI_HAS_FOCUS.load(Ordering::Acquire),
        has_cursor: NUI_HAS_CURSOR.load(Ordering::Acquire),
        keep_input: NUI_KEEP_INPUT.load(Ordering::Acquire),
        game_paused: GAME_PAUSED.load(Ordering::Acquire),
    };
    let SharedOverlayState {
        ui,
        input,
        pending_commands,
        ..
    } = &mut *st;
    let res = process_window_message_with_nui(
        ui,
        input,
        nui_gate,
        msg,
        wparam,
        lparam,
        client_size,
        canvas_size,
        Instant::now(),
        read_clipboard_text,
    );
    sync_overlay_ui_flags(ui);
    if let Some(cmd) = res.command {
        if matches!(cmd, OverlayCommand::EmergencyReleaseNuiFocus) {
            set_nui_focus_state(false, false, false);
        }
        pending_commands.push(cmd);
    }
    res.consumed
}

// ---------------------------------------------------------------------------
// D3D12 hook manager + GPU compositing pipeline (Windows x86_64)
// ---------------------------------------------------------------------------

struct OverlayHooks {
    _present: EntryDetour,
    _present1: Option<EntryDetour>,
    _resize_buffers: EntryDetour,
    _execute_cmd_lists: EntryDetour,
}

static HOOKS: OnceLock<Mutex<Option<OverlayHooks>>> = OnceLock::new();

#[cfg(all(windows, target_arch = "x86_64"))]
mod d3d12_backend {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::{Mutex, OnceLock};

    use windows::Win32::Foundation::{CloseHandle, HANDLE, RECT};
    use windows::Win32::Graphics::Direct3D::Fxc::D3DCompile;
    use windows::Win32::Graphics::Direct3D::{
        D3D_FEATURE_LEVEL_11_0, D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST, ID3DBlob,
    };
    use windows::Win32::Graphics::Direct3D12::{
        D3D_ROOT_SIGNATURE_VERSION_1, D3D12_BLEND_DESC, D3D12_BLEND_INV_SRC_ALPHA, D3D12_BLEND_ONE,
        D3D12_BLEND_OP_ADD, D3D12_BLEND_SRC_ALPHA, D3D12_BOX, D3D12_COLOR_WRITE_ENABLE_ALL,
        D3D12_COMMAND_LIST_TYPE_DIRECT, D3D12_COMMAND_QUEUE_DESC, D3D12_COMPARISON_FUNC_NEVER,
        D3D12_CPU_DESCRIPTOR_HANDLE, D3D12_CULL_MODE_NONE,
        D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING, D3D12_DESCRIPTOR_HEAP_DESC,
        D3D12_DESCRIPTOR_HEAP_FLAG_NONE, D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE,
        D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV, D3D12_DESCRIPTOR_HEAP_TYPE_RTV,
        D3D12_DESCRIPTOR_RANGE, D3D12_DESCRIPTOR_RANGE_TYPE_SRV, D3D12_FENCE_FLAG_NONE,
        D3D12_FILL_MODE_SOLID, D3D12_FILTER_MIN_MAG_MIP_POINT, D3D12_GRAPHICS_PIPELINE_STATE_DESC,
        D3D12_HEAP_FLAG_NONE, D3D12_HEAP_PROPERTIES, D3D12_HEAP_TYPE_DEFAULT,
        D3D12_HEAP_TYPE_READBACK, D3D12_HEAP_TYPE_UPLOAD, D3D12_PLACED_SUBRESOURCE_FOOTPRINT,
        D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE, D3D12_RASTERIZER_DESC,
        D3D12_RENDER_TARGET_BLEND_DESC, D3D12_RESOURCE_BARRIER, D3D12_RESOURCE_BARRIER_0,
        D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES, D3D12_RESOURCE_BARRIER_FLAG_NONE,
        D3D12_RESOURCE_BARRIER_TYPE_TRANSITION, D3D12_RESOURCE_DESC,
        D3D12_RESOURCE_DIMENSION_BUFFER, D3D12_RESOURCE_DIMENSION_TEXTURE2D,
        D3D12_RESOURCE_FLAG_NONE, D3D12_RESOURCE_STATE_COMMON, D3D12_RESOURCE_STATE_COPY_DEST,
        D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_GENERIC_READ,
        D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, D3D12_RESOURCE_STATE_PRESENT,
        D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATES,
        D3D12_RESOURCE_TRANSITION_BARRIER, D3D12_ROOT_DESCRIPTOR_TABLE, D3D12_ROOT_PARAMETER,
        D3D12_ROOT_PARAMETER_0, D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE,
        D3D12_ROOT_SIGNATURE_DESC, D3D12_ROOT_SIGNATURE_FLAG_NONE, D3D12_SHADER_BYTECODE,
        D3D12_SHADER_RESOURCE_VIEW_DESC, D3D12_SHADER_RESOURCE_VIEW_DESC_0,
        D3D12_SHADER_VISIBILITY_PIXEL, D3D12_SRV_DIMENSION_TEXTURE2D,
        D3D12_STATIC_BORDER_COLOR_TRANSPARENT_BLACK, D3D12_STATIC_SAMPLER_DESC,
        D3D12_SUBRESOURCE_FOOTPRINT, D3D12_TEX2D_SRV, D3D12_TEXTURE_ADDRESS_MODE_CLAMP,
        D3D12_TEXTURE_COPY_LOCATION, D3D12_TEXTURE_COPY_LOCATION_0,
        D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT, D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX,
        D3D12_TEXTURE_LAYOUT_ROW_MAJOR, D3D12_TEXTURE_LAYOUT_UNKNOWN, D3D12_VIEWPORT,
        D3D12CreateDevice, D3D12SerializeRootSignature, ID3D12CommandAllocator, ID3D12CommandList,
        ID3D12CommandQueue, ID3D12DescriptorHeap, ID3D12Device, ID3D12Fence,
        ID3D12GraphicsCommandList, ID3D12PipelineState, ID3D12Resource, ID3D12RootSignature,
    };
    use windows::Win32::Graphics::Dxgi::Common::{
        DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_B8G8R8A8_UNORM_SRGB,
        DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_FORMAT_R8G8B8A8_UNORM_SRGB, DXGI_FORMAT_R10G10B10A2_UNORM,
        DXGI_SAMPLE_DESC,
    };
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, DXGI_SCALING_STRETCH, DXGI_SWAP_CHAIN_DESC1,
        DXGI_SWAP_EFFECT_FLIP_DISCARD, DXGI_USAGE_RENDER_TARGET_OUTPUT, IDXGIFactory4,
        IDXGISwapChain, IDXGISwapChain3,
    };
    use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, IsWindow, WS_OVERLAPPEDWINDOW,
    };
    use windows::core::{Interface, PCSTR, PCWSTR};

    use super::{
        OVERLAY_HLSL, OverlayCanvas, ensure_wndproc_hooked, is_host_ui_active,
        overlay_state_lock, sync_cursor_visibility,
    };

    pub(super) const VTABLE_SWAPCHAIN_PRESENT: usize = 8;
    const VTABLE_SWAPCHAIN_RESIZE_BUFFERS: usize = 13;
    /// `IDXGISwapChain1::Present1` COM vtable slot (IUnknown 0..2, IDXGIObject 3..6,
    /// IDXGIDeviceSubObject 7, IDXGISwapChain 8..17, IDXGISwapChain1 18..21, Present1 = 22).
    pub(super) const VTABLE_SWAPCHAIN1_PRESENT1: usize = 22;
    const VTABLE_CMDQUEUE_EXECUTE: usize = 10;

    /// Resolved D3D12 / DXGI vtable method addresses obtained via temporary dummy swapchain.
    #[derive(Copy, Clone, Debug)]
    pub struct ResolvedD3d12Vtable {
        pub present: usize,
        pub present1: Option<usize>,
        pub resize_buffers: usize,
        pub execute_command_lists: usize,
    }

    /// Creates a temporary dummy D3D12 device, queue, hidden window, and swapchain solely to
    /// inspect the live OS `IDXGISwapChain` & `ID3D12CommandQueue` vtables, then destroys them.
    pub fn resolve_vtable_targets() -> Option<ResolvedD3d12Vtable> {
        // SAFETY: creating temporary isolated D3D12/DXGI objects and releasing them immediately.
        unsafe {
            let class_name: Vec<u16> = "STATIC\0".encode_utf16().collect();
            let title: Vec<u16> = "cta_asi_dummy\0".encode_utf16().collect();
            let hwnd = CreateWindowExW(
                Default::default(),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(title.as_ptr()),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                64,
                64,
                None,
                None,
                None,
                None,
            )
            .ok()?;

            let res = (|| -> Option<ResolvedD3d12Vtable> {
                let factory: IDXGIFactory4 = CreateDXGIFactory1().ok()?;
                let mut device: Option<ID3D12Device> = None;
                D3D12CreateDevice(None, D3D_FEATURE_LEVEL_11_0, &mut device).ok()?;
                let device = device?;
                let qdesc = D3D12_COMMAND_QUEUE_DESC {
                    Type: D3D12_COMMAND_LIST_TYPE_DIRECT,
                    ..Default::default()
                };
                let queue: ID3D12CommandQueue = device.CreateCommandQueue(&qdesc).ok()?;
                let sc_desc = DXGI_SWAP_CHAIN_DESC1 {
                    Width: 64,
                    Height: 64,
                    Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                    BufferCount: 2,
                    Scaling: DXGI_SCALING_STRETCH,
                    SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                    ..Default::default()
                };
                let sc1 = factory
                    .CreateSwapChainForHwnd(&queue, hwnd, &sc_desc, None, None)
                    .ok()?;
                let sc: IDXGISwapChain = sc1.cast().ok()?;

                let sc1_vtable = *(sc1.as_raw() as *const *const usize);
                let sc_vtable = *(sc.as_raw() as *const *const usize);
                let q_vtable = *(queue.as_raw() as *const *const usize);
                if sc_vtable.is_null() || q_vtable.is_null() {
                    return None;
                }
                let present = *sc_vtable.add(VTABLE_SWAPCHAIN_PRESENT);
                let present1 = if !sc1_vtable.is_null() {
                    let addr = *sc1_vtable.add(VTABLE_SWAPCHAIN1_PRESENT1);
                    (addr != 0 && addr != present).then_some(addr)
                } else {
                    None
                };
                let resize_buffers = *sc_vtable.add(VTABLE_SWAPCHAIN_RESIZE_BUFFERS);
                let execute_command_lists = *q_vtable.add(VTABLE_CMDQUEUE_EXECUTE);
                if present == 0 || resize_buffers == 0 || execute_command_lists == 0 {
                    return None;
                }
                Some(ResolvedD3d12Vtable {
                    present,
                    present1,
                    resize_buffers,
                    execute_command_lists,
                })
            })();

            let _ = DestroyWindow(hwnd);
            res
        }
    }

    struct RetiredOverlayBatch {
        _overlay_tex: Option<ID3D12Resource>,
        upload_bufs: Vec<ID3D12Resource>,
        upload_mapped: Vec<*mut u8>,
        _srv_heap: Option<ID3D12DescriptorHeap>,
    }

    impl Drop for RetiredOverlayBatch {
        fn drop(&mut self) {
            for (up, mapped) in self.upload_bufs.iter().zip(self.upload_mapped.iter_mut()) {
                if !mapped.is_null() {
                    // SAFETY: `RetiredOverlayBatch` is only dropped after GPU fence completion
                    // or confirmed device loss, so unmapping its upload buffers is safe.
                    unsafe { up.Unmap(0, None) };
                    *mapped = ptr::null_mut();
                }
            }
        }
    }

    struct GpuCompositor {
        device_raw: usize,
        device: ID3D12Device,
        cmd_allocs: Vec<ID3D12CommandAllocator>,
        /// Fences of `cmd_allocs`, slot by slot.
        slots: super::GpuSlotTracker<RetiredOverlayBatch>,
        /// Overlay submits so far: picks the command allocator (see [`super::alloc_slot`]).
        submits: usize,
        /// Fences of `upload_bufs`, walked only on frames that upload.
        upload_fences: super::FenceRing,
        /// Boxes holding pixels in `overlay_tex`: the canvas content at its last upload.
        uploaded_content: crate::overlay_ui::RectSet,
        last_inworld_upload_at: Option<std::time::Instant>,
        cmd_list: ID3D12GraphicsCommandList,
        fence: ID3D12Fence,
        fence_event: HANDLE,
        root_sig: ID3D12RootSignature,
        pso: ID3D12PipelineState,
        rtv_format: DXGI_FORMAT,
        rtv_heap: ID3D12DescriptorHeap,
        rtv_stride: usize,
        backbuffers: Vec<ID3D12Resource>,
        srv_heap: ID3D12DescriptorHeap,
        overlay_tex: Option<ID3D12Resource>,
        upload_bufs: Vec<ID3D12Resource>,
        upload_mapped: Vec<*mut u8>,
        tex_width: u32,
        tex_height: u32,
        upload_row_pitch: u32,
        tex_in_srv_state: bool,
    }

    // SAFETY: `GpuCompositor` is synchronized strictly behind `RENDERER` mutex.
    unsafe impl Send for GpuCompositor {}

    impl Drop for GpuCompositor {
        fn drop(&mut self) {
            // Shutdown path (handled separately from normal nonblocking Present): wait boundedly
            // unless device loss is already confirmed.
            let device_removed = unsafe { self.device.GetDeviceRemovedReason().is_err() };
            let last_fence = self.slots.last_submitted_fence();
            let idle = device_removed
                || (!self.slots.unsignaled_submit()
                    && (last_fence == 0
                        || unsafe {
                            wait_for_fence_value(&self.fence, self.fence_event, last_fence)
                        }));
            if !idle {
                // The GPU may still read our active or retired upload buffers/textures and record
                // from our allocators. Releasing them now is a use-after-free on the GPU; a
                // one-off leak of a stalled compositor is the safe trade.
                crate::diag_log::log(
                    "overlay_gpu_drop",
                    "GPU did not finish our last frame: leaking overlay buffers instead of freeing them",
                );
                self.slots.forget_retired();
                std::mem::forget(std::mem::take(&mut self.upload_bufs));
                std::mem::forget(self.overlay_tex.take());
                std::mem::forget(std::mem::take(&mut self.cmd_allocs));
                std::mem::forget(self.cmd_list.clone());
                // Everything the in-flight list binds must outlive it as well.
                std::mem::forget(self.fence.clone());
                std::mem::forget(self.root_sig.clone());
                std::mem::forget(self.pso.clone());
                std::mem::forget(self.rtv_heap.clone());
                std::mem::forget(self.srv_heap.clone());
                self.upload_mapped.clear();
                self.backbuffers.clear();
                // The event may still be signalled by the driver later: keep the handle open.
                return;
            }
            let _ = self.slots.reap_retired(u64::MAX, true);
            for (up, mapped) in self.upload_bufs.iter().zip(self.upload_mapped.iter_mut()) {
                if !mapped.is_null() {
                    // SAFETY: matching Unmap for mapped per-backbuffer upload buffer before release.
                    unsafe { up.Unmap(0, None) };
                    *mapped = ptr::null_mut();
                }
            }
            self.backbuffers.clear();
            self.overlay_tex = None;
            self.upload_bufs.clear();
            self.upload_mapped.clear();
            if !self.fence_event.is_invalid() {
                // SAFETY: closing Win32 event handle created by CreateEventW.
                unsafe {
                    let _ = CloseHandle(self.fence_event);
                }
                self.fence_event = HANDLE::default();
            }
        }
    }

    struct RendererSlot {
        /// DIRECT queues the game submitted on (device raw, queue) while the present queue is unknown.
        candidate_queues: Vec<(usize, ID3D12CommandQueue)>,
        /// The queue the game presents on: (swapchain raw, device raw, queue).
        present_queue: Option<(usize, usize, ID3D12CommandQueue)>,
        unresolved_presents: u32,
        /// Device last seen removed (TDR), so the reason is logged once.
        lost_device_raw: usize,
        /// Swapchain + window identity bound to the compositor (U05).
        swapchain_binding: super::SwapchainBindingTracker,
        /// Present-thread-owned software canvas so 4K CPU upload copies never hold `OVERLAY_STATE` (U07).
        render_canvas: OverlayCanvas,
        compositor: Option<GpuCompositor>,
        fps_window_start: Option<std::time::Instant>,
        fps_frames: u32,
    }

    impl Default for RendererSlot {
        fn default() -> Self {
            Self {
                candidate_queues: Vec::new(),
                present_queue: None,
                unresolved_presents: 0,
                lost_device_raw: 0,
                swapchain_binding: super::SwapchainBindingTracker::default(),
                render_canvas: OverlayCanvas::new(1280, 720),
                compositor: None,
                fps_window_start: None,
                fps_frames: 0,
            }
        }
    }

    // SAFETY: `RendererSlot` is synchronized strictly behind `RENDERER` mutex.
    unsafe impl Send for RendererSlot {}

    static RENDERER: OnceLock<Mutex<RendererSlot>> = OnceLock::new();

    /// Set once the present queue is known, so `ExecuteCommandLists` stops looking at queues.
    static PRESENT_QUEUE_KNOWN: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// Most recent confirmed `D3D12_COMMAND_LIST_TYPE_DIRECT` queue that executed a command list
    /// on any thread while the present queue is still being resolved. Used as a fallback when a
    /// multi-queue host (e.g. `larp-amd` FSR3) calls `Present`/`Present1` from a dedicated present
    /// thread that never submits command lists itself (`LAST_SUBMIT_QUEUE == 0`).
    static LAST_GLOBAL_DIRECT_QUEUE: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub(super) enum PresentEntryKind {
        Present,
        Present1,
    }

    #[derive(Copy, Clone, Debug)]
    struct LastPresentFrame {
        entry: PresentEntryKind,
        swapchain_raw: usize,
        bb_idx: u32,
        stack_addr: usize,
        at: std::time::Instant,
    }

    const PRESENT_DELEGATION_WINDOW: std::time::Duration = std::time::Duration::from_millis(5);

    thread_local! {
        /// Last queue this thread submitted on. Fallback only: games usually submit the frame's
        /// final work on the present queue from the presenting thread.
        static LAST_SUBMIT_QUEUE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// Re-entrancy guard preventing nested compositing while `on_present_entry` is running.
        static IN_PRESENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Tracks the most recent outer `Present`/`Present1` entry on this thread so pre-entry
        /// `EntryDetour` hooks do not double-composite when `Present` delegates to `Present1`
        /// (or vice versa) on the same swapchain and backbuffer before the flip completes.
        static LAST_PRESENT_FRAME: std::cell::Cell<Option<LastPresentFrame>> =
            const { std::cell::Cell::new(None) };
    }

    pub(super) struct PresentReentrancyGuard;

    impl Drop for PresentReentrancyGuard {
        fn drop(&mut self) {
            IN_PRESENT.with(|c| c.set(false));
        }
    }

    pub(super) fn try_enter_present_guard() -> Option<PresentReentrancyGuard> {
        IN_PRESENT.with(|c| {
            if c.get() {
                None
            } else {
                c.set(true);
                Some(PresentReentrancyGuard)
            }
        })
    }

    pub(super) fn is_delegated_present_call(
        prev: Option<(PresentEntryKind, usize, u32, usize, std::time::Instant)>,
        entry: PresentEntryKind,
        swapchain_raw: usize,
        bb_idx: u32,
        stack_addr: usize,
        now: std::time::Instant,
    ) -> bool {
        let Some((prev_entry, prev_sc, prev_bb, prev_stack, prev_at)) = prev else {
            return false;
        };
        prev_entry != entry
            && prev_sc == swapchain_raw
            && prev_bb == bb_idx
            && stack_addr <= prev_stack
            && now.saturating_duration_since(prev_at) < PRESENT_DELEGATION_WINDOW
    }

    /// Bytes of the DXGI swapchain object searched for the D3D12 queue it presents on. DXGI
    /// keeps that pointer inside the object (0x140 on Windows 11 26300, deeper offsets on
    /// wrapped/frame-gen swapchains like FSR3) and no API returns it: `GetDevice` refuses
    /// `ID3D12CommandQueue`.
    pub(super) const SWAPCHAIN_QUEUE_SCAN_BYTES: usize = 0x600;
    const SWAPCHAIN_QUEUE_SCAN_MIN_BYTES: usize = 0x300;
    /// Distinct DIRECT queues remembered while looking for the present queue.
    const MAX_CANDIDATE_QUEUES: usize = 8;
    /// Presents to wait for a swapchain match before falling back to a heuristic.
    const PRESENT_QUEUE_FALLBACK_AFTER: u32 = 120;
    /// Longest wait on our own fence. Windows resets a hung GPU (TDR) after about 2 s, which
    /// completes the fence; never block the game's render thread forever.
    const FENCE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
    /// Command allocators beyond the swapchain's buffer count. The overlay walks its allocators
    /// in its own order, so with two spare ones a frame finds its allocator busy only when the
    /// GPU is more frames behind than the swapchain itself lets the game get ahead.
    const EXTRA_ALLOCATORS: usize = 2;

    fn renderer_lock() -> &'static Mutex<RendererSlot> {
        RENDERER.get_or_init(|| Mutex::new(RendererSlot::default()))
    }

    fn forget_present_queue(slot: &mut RendererSlot) {
        slot.present_queue = None;
        slot.candidate_queues.clear();
        slot.unresolved_presents = 0;
        PRESENT_QUEUE_KNOWN.store(false, std::sync::atomic::Ordering::Release);
        LAST_GLOBAL_DIRECT_QUEUE.store(0, std::sync::atomic::Ordering::Release);
    }

    pub fn shutdown_gpu_resources() {
        super::clear_overlay_frame_rendered();
        if let Ok(mut slot) = renderer_lock().lock() {
            slot.compositor = None;
            slot.swapchain_binding.clear();
            forget_present_queue(&mut slot);
        }
    }

    /// True when the DXGI swapchain object at `swapchain_raw` holds the pointer `queue_raw`.
    unsafe fn swapchain_holds_queue(swapchain_raw: usize, queue_raw: usize) -> bool {
        if queue_raw == 0 || swapchain_raw == 0 {
            return false;
        }
        let scan_bytes =
            if crate::discovery::is_readable_range(swapchain_raw, SWAPCHAIN_QUEUE_SCAN_BYTES) {
                SWAPCHAIN_QUEUE_SCAN_BYTES
            } else if crate::discovery::is_readable_range(
                swapchain_raw,
                SWAPCHAIN_QUEUE_SCAN_MIN_BYTES,
            ) {
                SWAPCHAIN_QUEUE_SCAN_MIN_BYTES
            } else {
                return false;
            };
        let words = swapchain_raw as *const usize;
        // SAFETY: the whole `scan_bytes` range was just checked committed and readable.
        (0..scan_bytes / std::mem::size_of::<usize>())
            .any(|i| unsafe { ptr::read_volatile(words.add(i)) } == queue_raw)
    }

    /// Pure fallback queue selection once `PRESENT_QUEUE_FALLBACK_AFTER` frames pass without a
    /// direct swapchain-object pointer match.
    pub(super) fn select_fallback_present_queue(
        candidates: &[usize],
        thread_last: usize,
        global_last: usize,
    ) -> Option<(usize, &'static str)> {
        if candidates.is_empty() {
            return None;
        }
        if candidates.len() == 1 {
            return Some((candidates[0], "only_direct_queue"));
        }
        if thread_last != 0 && candidates.contains(&thread_last) {
            return Some((thread_last, "presenting_thread"));
        }
        if global_last != 0 && candidates.contains(&global_last) {
            return Some((global_last, "last_global_direct_queue"));
        }
        None
    }

    /// Finds the queue `swapchain_raw` presents on among the DIRECT queues the game submitted
    /// on. The overlay must draw on that queue: on any other queue it writes the backbuffer
    /// with no ordering against the game's own frame, which AMD drivers can turn into a GPU hang.
    unsafe fn resolve_present_queue(
        slot: &mut RendererSlot,
        swapchain_raw: usize,
        dev_raw: usize,
    ) -> Option<ID3D12CommandQueue> {
        if let Some((sc, dev, ref queue)) = slot.present_queue {
            let queue = queue.clone();
            if sc == swapchain_raw && dev == dev_raw {
                return Some(queue);
            }
            // A new swapchain keeps the queue only when it presents on it too.
            if dev == dev_raw
                && unsafe { swapchain_holds_queue(swapchain_raw, queue.as_raw() as usize) }
            {
                slot.present_queue = Some((swapchain_raw, dev_raw, queue.clone()));
                return Some(queue);
            }
            forget_present_queue(slot);
            return None;
        }
        let candidates: Vec<ID3D12CommandQueue> = slot
            .candidate_queues
            .iter()
            .filter(|(dev, _)| *dev == dev_raw)
            .map(|(_, q)| q.clone())
            .collect();
        let mut method = "swapchain";
        let mut found = candidates
            .iter()
            .find(|q| unsafe { swapchain_holds_queue(swapchain_raw, q.as_raw() as usize) })
            .cloned();
        if found.is_none() {
            slot.unresolved_presents = slot.unresolved_presents.saturating_add(1);
            if slot.unresolved_presents < PRESENT_QUEUE_FALLBACK_AFTER {
                return None;
            }
            let candidate_raws: Vec<usize> =
                candidates.iter().map(|q| q.as_raw() as usize).collect();
            let thread_last = LAST_SUBMIT_QUEUE.with(std::cell::Cell::get);
            let global_last = LAST_GLOBAL_DIRECT_QUEUE.load(std::sync::atomic::Ordering::Acquire);
            if let Some((picked_raw, picked_method)) =
                select_fallback_present_queue(&candidate_raws, thread_last, global_last)
            {
                method = picked_method;
                found = candidates
                    .iter()
                    .find(|q| q.as_raw() as usize == picked_raw)
                    .cloned();
            }
            if found.is_none() {
                if slot.unresolved_presents == PRESENT_QUEUE_FALLBACK_AFTER {
                    crate::diag_log::log(
                        "present_queue",
                        &format!(
                            "unresolved direct_queues={} overlay=waiting",
                            candidates.len()
                        ),
                    );
                }
                return None;
            }
        }
        let queue = found?;
        crate::diag_log::log(
            "present_queue",
            &format!(
                "method={method} direct_queues={} queue=0x{:x}",
                candidates.len(),
                queue.as_raw() as usize
            ),
        );
        slot.present_queue = Some((swapchain_raw, dev_raw, queue.clone()));
        slot.candidate_queues.clear();
        slot.unresolved_presents = 0;
        PRESENT_QUEUE_KNOWN.store(true, std::sync::atomic::Ordering::Release);
        Some(queue)
    }

    pub fn on_execute_command_lists(queue_raw: usize) {
        if queue_raw == 0 {
            return;
        }
        LAST_SUBMIT_QUEUE.with(|c| c.set(queue_raw));
        if PRESENT_QUEUE_KNOWN.load(std::sync::atomic::Ordering::Acquire)
            || is_host_ui_active()
            || crate::runtime::is_detaching()
        {
            return;
        }
        let Ok(mut slot) = renderer_lock().try_lock() else {
            return;
        };
        if slot.present_queue.is_some() {
            return;
        }
        if slot
            .candidate_queues
            .iter()
            .any(|(_, q)| q.as_raw() as usize == queue_raw)
        {
            // Already confirmed as a DIRECT queue: keep the global fallback pointing at the most
            // recently active DIRECT queue for dedicated-present-thread hosts (M3-35-01).
            LAST_GLOBAL_DIRECT_QUEUE.store(queue_raw, std::sync::atomic::Ordering::Release);
            return;
        }
        if slot.candidate_queues.len() >= MAX_CANDIDATE_QUEUES {
            return;
        }
        // SAFETY: `queue_raw` is the live `this` pointer (`ID3D12CommandQueue*`) from `ExecuteCommandLists`.
        unsafe {
            let raw_ptr = queue_raw as *mut c_void;
            let Some(q_ref) = ID3D12CommandQueue::from_raw_borrowed(&raw_ptr) else {
                return;
            };
            if q_ref.GetDesc().Type != D3D12_COMMAND_LIST_TYPE_DIRECT {
                return;
            }
            let mut dev: Option<ID3D12Device> = None;
            if q_ref.GetDevice(&mut dev).is_err() {
                return;
            }
            let Some(dev) = dev else {
                return;
            };
            slot.candidate_queues
                .push((dev.as_raw() as usize, q_ref.clone()));
            LAST_GLOBAL_DIRECT_QUEUE.store(queue_raw, std::sync::atomic::Ordering::Release);
        }
    }

    pub fn on_resize_buffers(swapchain_raw: usize) {
        if let Ok(mut slot) = renderer_lock().lock() {
            // Ignore unrelated secondary swapchain resizes (U05).
            if swapchain_raw != 0 && !slot.swapchain_binding.should_handle_resize(swapchain_raw) {
                return;
            }
            if let Some(ref mut comp) = slot.compositor {
                // Nonblocking resize check: backbuffers must always be released for `ResizeBuffers`,
                // while any in-flight command allocators / upload buffers keep their fence tracking
                // until GPU completion or confirmed device loss (never zeroed early!).
                let device_removed = unsafe { comp.device.GetDeviceRemovedReason().is_err() };
                let completed = unsafe { comp.fence.GetCompletedValue() };
                let idle = comp.slots.on_resize(completed, device_removed);
                if !idle {
                    crate::diag_log::log(
                        "overlay_gpu_resize",
                        "GPU still in flight on swapchain resize: preserving slot fences and retiring old uploads until completion",
                    );
                }
                comp.backbuffers.clear();
                comp.last_inworld_upload_at = None;
            }
        }
    }

    pub(super) fn on_present_entry(
        swapchain_raw: usize,
        entry: PresentEntryKind,
        stack_addr: usize,
    ) -> bool {
        use crate::perf_stats::{PresentPart, record_present_part};
        let hook_started = std::time::Instant::now();
        let Some(_reentrancy) = try_enter_present_guard() else {
            return false;
        };
        if swapchain_raw == 0 || is_host_ui_active() || crate::runtime::is_detaching() {
            return true;
        }
        let Ok(mut slot) = renderer_lock().try_lock() else {
            return true;
        };
        // SAFETY: `swapchain_raw` is the live `this` pointer (`IDXGISwapChain*`/`IDXGISwapChain1*`)
        // from `Present` or `Present1` (single-inheritance COM layout at offset 0).
        unsafe {
            let raw_ptr = swapchain_raw as *mut c_void;
            let Some(sc_base) = IDXGISwapChain::from_raw_borrowed(&raw_ptr) else {
                return true;
            };
            let Ok(sc3): Result<IDXGISwapChain3, _> = sc_base.cast() else {
                return true;
            };
            let Ok(desc) = sc3.GetDesc1() else {
                return true;
            };
            if desc.Width == 0 || desc.Height == 0 {
                return true;
            }
            let bb_idx_u32 = sc3.GetCurrentBackBufferIndex();
            let now_present = std::time::Instant::now();
            let prev_frame = LAST_PRESENT_FRAME.with(std::cell::Cell::get);
            if is_delegated_present_call(
                prev_frame.map(|f| (f.entry, f.swapchain_raw, f.bb_idx, f.stack_addr, f.at)),
                entry,
                swapchain_raw,
                bb_idx_u32,
                stack_addr,
                now_present,
            ) {
                LAST_PRESENT_FRAME.with(|c| c.set(None));
                return false;
            }
            LAST_PRESENT_FRAME.with(|c| {
                c.set(Some(LastPresentFrame {
                    entry,
                    swapchain_raw,
                    bb_idx: bb_idx_u32,
                    stack_addr,
                    at: now_present,
                }))
            });
            let Ok(full_desc) = sc3.GetDesc() else {
                return true;
            };
            let hwnd_val = full_desc.OutputWindow.0 as isize;
            if hwnd_val == 0 {
                return true;
            }

            let Ok(device): Result<ID3D12Device, _> = sc3.GetDevice() else {
                return true;
            };
            let dev_raw = device.as_raw() as usize;
            // After a GPU reset (TDR) the device is gone: record why once and stop drawing.
            if let Err(e) = device.GetDeviceRemovedReason() {
                if slot.lost_device_raw != dev_raw {
                    slot.lost_device_raw = dev_raw;
                    crate::diag_log::log(
                        "gpu_device_removed",
                        &format!("reason=0x{:08X} overlay=stopped", e.code().0 as u32),
                    );
                }
                super::clear_overlay_frame_rendered();
                super::MEASURED_FPS.store(0, std::sync::atomic::Ordering::Relaxed);
                slot.compositor = None;
                slot.swapchain_binding.clear();
                forget_present_queue(&mut slot);
                return true;
            }

            // Bind compositor strictly to the game's swapchain and window (U05).
            // Secondary equal-format swapchains on other live windows are ignored completely;
            // recreating the main swapchain on the same window invalidates retained resources.
            let chain_id = super::SwapchainIdentity {
                swapchain_raw,
                hwnd: hwnd_val,
                device_raw: dev_raw,
                rtv_format: desc.Format.0 as u32,
                buffer_count: desc.BufferCount,
            };
            let chain_action = slot
                .swapchain_binding
                .on_present(chain_id, |prev_hwnd| {
                    IsWindow(Some(windows::Win32::Foundation::HWND(
                        prev_hwnd as *mut c_void,
                    )))
                    .as_bool()
                });
            if chain_action == super::PresentChainAction::IgnoreSecondary {
                return true;
            }
            super::CAPTURED_GAME_HWND.store(hwnd_val, std::sync::atomic::Ordering::Release);
            let _ = ensure_wndproc_hooked(hwnd_val);

            let Some(queue) = resolve_present_queue(&mut slot, swapchain_raw, dev_raw) else {
                return true;
            };

            // Measure smoothed D3D12 Present() FPS for `F8 netgraph`.
            let now_frame = std::time::Instant::now();
            slot.fps_frames = slot.fps_frames.saturating_add(1);
            match slot.fps_window_start {
                None => slot.fps_window_start = Some(now_frame),
                Some(start) => {
                    let elapsed = now_frame.saturating_duration_since(start);
                    if elapsed >= super::Duration::from_millis(500) {
                        let fps = ((slot.fps_frames as f64) / elapsed.as_secs_f64())
                            .round()
                            .clamp(0.0, 9999.0) as u32;
                        super::MEASURED_FPS.store(fps, std::sync::atomic::Ordering::Relaxed);
                        slot.fps_frames = 0;
                        slot.fps_window_start = Some(now_frame);
                    }
                }
            }

            // Ensure compositor, backbuffer RTVs, and overlay texture are initialized first so we
            // know whether an initial GPU upload is required before checking the UI fingerprint.
            let need_init = chain_action == super::PresentChainAction::RebuildCompositor
                || slot
                    .compositor
                    .as_ref()
                    .is_none_or(|c| c.device_raw != dev_raw || c.rtv_format != desc.Format);
            if need_init {
                slot.compositor =
                    create_compositor(&device, dev_raw, desc.Format, desc.BufferCount);
            }
            let RendererSlot {
                compositor,
                render_canvas,
                ..
            } = &mut *slot;
            let Some(ref mut comp) = *compositor else {
                return true;
            };
            if comp.backbuffers.len() != desc.BufferCount as usize
                && !rebuild_backbuffer_rtvs(comp, &sc3, desc.BufferCount)
            {
                return true;
            }
            // As many full-canvas upload buffers as before the allocator ring grew: at 4K each
            // one is 33 MB, and frames that upload nothing never wait on them.
            let upload_slots = (desc.BufferCount as usize).max(2);
            if (comp.tex_width != desc.Width
                || comp.tex_height != desc.Height
                || comp.overlay_tex.is_none()
                || comp.upload_bufs.len() < upload_slots)
                && !rebuild_overlay_texture(comp, desc.Width, desc.Height, upload_slots)
            {
                return true;
            }

            let bb_idx = bb_idx_u32 as usize;
            // The command allocator and the upload buffer follow the overlay's own counters,
            // not the backbuffer index: the backbuffer index repeats every `BufferCount` frames,
            // so a GPU running that far behind made every such frame skip the overlay.
            let Some(alloc_idx) = super::alloc_slot(comp.submits, comp.cmd_allocs.len()) else {
                return true;
            };
            let upload_idx = comp.upload_fences.current();
            if bb_idx >= comp.backbuffers.len()
                || comp.slots.slot_fence(alloc_idx).is_none()
                || upload_idx >= comp.upload_bufs.len()
                || upload_idx >= comp.upload_mapped.len()
            {
                return true;
            }
            let upload_ptr = comp.upload_mapped[upload_idx];
            if upload_ptr.is_null() {
                return true;
            }

            // Nonblocking allocator slot check (U06): NEVER stall `Present()` on a 5-second
            // fence wait! Reap retired uploads whose fences have completed, recover any failed
            // prior signal, and immediately skip occupied slots until the GPU finishes them.
            record_present_part(PresentPart::Setup, hook_started.elapsed());
            let completed_fence = comp.fence.GetCompletedValue();
            match comp
                .slots
                .poll_slot_nonblocking(alloc_idx, completed_fence, false)
            {
                super::SlotPollDecision::Ready => {}
                super::SlotPollDecision::NeedsSignalRecovery => {
                    let recovery_fence = comp.slots.next_fence_value();
                    if queue.Signal(&comp.fence, recovery_fence).is_err() {
                        return true;
                    }
                    comp.slots.record_signal_recovered(recovery_fence);
                    comp.upload_fences.fill(recovery_fence);
                    crate::diag_log::log(
                        "overlay_gpu_signal",
                        "recovered after a failed fence signal",
                    );
                    if comp.slots.poll_slot_nonblocking(
                        alloc_idx,
                        comp.fence.GetCompletedValue(),
                        false,
                    ) != super::SlotPollDecision::Ready
                    {
                        crate::perf_stats::record_busy_skip();
                        return true;
                    }
                }
                super::SlotPollDecision::BusySkip => {
                    crate::perf_stats::record_busy_skip();
                    return true;
                }
                super::SlotPollDecision::InvalidSlot => {
                    return true;
                }
            }

            let need_initial_upload = !comp.tex_in_srv_state;
            let live_cam = super::LIVE_CAMERA_SOURCE
                .get()
                .and_then(|m| m.try_lock().ok().and_then(|g| *g))
                .and_then(|(base, w3d)| super::read_live_camera_snapshot(base, &w3d, true));

            // Acquire the latest immutable HUD snapshot (O(1) Arc clone) and resize the
            // Present-thread-owned canvas BEFORE taking `overlay_state_lock()` (U07).
            let hud_arc = super::latest_hud_snapshot();
            let measured_fps = super::MEASURED_FPS.load(std::sync::atomic::Ordering::Relaxed);
            let full_upload = overlay_full_upload_fallback();
            let prev_phys = (render_canvas.phys_width, render_canvas.phys_height);
            render_canvas.resize_physical(desc.Width, desc.Height);
            super::SWAPCHAIN_SIZE.store(
                (u64::from(desc.Width) << 32) | u64::from(desc.Height),
                std::sync::atomic::Ordering::Relaxed,
            );
            if prev_phys != (render_canvas.phys_width, render_canvas.phys_height) {
                super::store_canvas_logical_size(render_canvas.width, render_canvas.height);
                crate::diag_log::log(
                    "swapchain_ready",
                    &format!(
                        "physical={}x{} logical={}x{} dpi_scale={:.2}",
                        render_canvas.phys_width,
                        render_canvas.phys_height,
                        render_canvas.width,
                        render_canvas.height,
                        render_canvas.dpi_scale
                    ),
                );
            }
            render_canvas.set_always_full_clear(full_upload);
            if need_initial_upload {
                // A new texture holds nothing yet: its first upload carries the whole canvas.
                render_canvas.mark_all_pending();
            }

            // Render Design #2 software canvas ONLY when eligible and the UI dirty-fingerprint
            // changed; check eligibility BEFORE cloning any HUD text/arrays, and keep CPU-to-GPU
            // upload copies completely OUTSIDE `overlay_state_lock()` (U07).
            let ui_started = std::time::Instant::now();
            let (want_cursor, is_inworld) = {
                let Ok(mut st) = overlay_state_lock().try_lock() else {
                    crate::perf_stats::record_state_lock_miss();
                    return true;
                };
                st.drain_messages();
                st.ui.poll_directory_results();
                // F8 console: sequences whose `wait` ended and commands binds produced.
                let console_cmds = st.ui.tick_dev_console(std::time::Instant::now());
                st.pending_commands.extend(console_cmds);
                let ui = &mut st.ui;
                let passive_inworld_throttled = !need_initial_upload
                    && ui.screen == crate::overlay_ui::OverlayScreen::InWorld
                    && !ui.captures_input()
                    && !ui.scoreboard_open
                    && !crate::pause_ui::is_pause_logo_slot_active()
                    && !crate::overlay_ui::world_3d_overlay_in_range(&hud_arc)
                    && comp
                        .last_inworld_upload_at
                        .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(50));
                let dirty = if let Some(render_hud) = super::select_render_hud(
                    &hud_arc,
                    measured_fps,
                    live_cam,
                    passive_inworld_throttled,
                ) {
                    let raster_started = std::time::Instant::now();
                    let rendered =
                        ui.render_if_dirty(render_canvas, render_hud.as_ref(), need_initial_upload);
                    if rendered {
                        crate::perf_stats::record_overlay_raster(raster_started.elapsed());
                    }
                    rendered
                } else {
                    false
                };
                if dirty && full_upload {
                    render_canvas.mark_all_pending();
                }
                super::sync_overlay_ui_flags(ui);
                (
                    ui.captures_input(),
                    ui.screen == crate::overlay_ui::OverlayScreen::InWorld,
                )
            };
            record_present_part(PresentPart::Ui, ui_started.elapsed());

            // CPU-to-upload-buffer copy runs strictly OUTSIDE `overlay_state_lock()` (U07).
            let mut upload_rect = None;
            let pending = render_canvas.pending_upload_rects();
            let upload_free = comp
                .upload_fences
                .current_free(comp.fence.GetCompletedValue());
            if pending.bounds().is_some() && !upload_free {
                // The GPU still reads the next upload buffer: keep the changes pending for the
                // next frame and blend what the texture already holds, instead of dropping the
                // whole overlay from this frame.
                crate::perf_stats::record_upload_deferred();
            } else if let Some(bounds) = pending.bounds() {
                let w = render_canvas.phys_width as usize;
                let h = render_canvas.phys_height as usize;
                let src_stride = w * 4;
                let dst_stride = comp.upload_row_pitch as usize;
                // The copy footprint must fit the texture and upload buffer exactly, or the
                // GPU reads/writes out of bounds.
                if render_canvas.pixels.len() >= w * h * 4
                    && dst_stride >= src_stride
                    && render_canvas.phys_width == comp.tex_width
                    && render_canvas.phys_height == comp.tex_height
                    && bounds.x1 as usize <= w
                    && bounds.y1 as usize <= h
                {
                    // Only the changed boxes, at the same place in the buffer, so the GPU
                    // copies below can take each box out of the full footprint.
                    let copy_started = std::time::Instant::now();
                    for r in pending.as_slice() {
                        let col_off = r.x0 as usize * 4;
                        let span = r.width() as usize * 4;
                        for row in r.y0 as usize..r.y1 as usize {
                            ptr::copy_nonoverlapping(
                                render_canvas.pixels.as_ptr().add(row * src_stride + col_off),
                                upload_ptr.add(row * dst_stride + col_off),
                                span,
                            );
                        }
                    }
                    record_present_part(PresentPart::Copy, copy_started.elapsed());
                    render_canvas.ack_upload();
                    crate::perf_stats::record_overlay_upload(pending.area() * 4);
                    upload_rect = Some(pending);
                    if is_inworld {
                        comp.last_inworld_upload_at = Some(std::time::Instant::now());
                    }
                }
            }
            let (width, height) = (render_canvas.phys_width, render_canvas.phys_height);
            let content_rect = if full_upload {
                crate::overlay_ui::RectSet::single(render_canvas.full_rect())
            } else {
                render_canvas.content_rects()
            };
            if upload_rect.is_some() {
                comp.uploaded_content = content_rect;
            }
            sync_cursor_visibility(
                want_cursor
                    || super::NUI_HAS_CURSOR.load(std::sync::atomic::Ordering::Acquire)
                    || crate::pad_input::wants_cursor(),
            );
            let do_gpu_upload = upload_rect.is_some();
            if !do_gpu_upload && !comp.tex_in_srv_state {
                // Nothing uploaded yet: the texture holds no pixels and is not in a readable state.
                return true;
            }
            // Clip the blend to the boxes the texture holds (and to the swapchain): the canvas
            // content, or the content of the last upload while a deferred one waits.
            let draw_rects = comp.uploaded_content.clipped(desc.Width, desc.Height);
            let qa_capture_req = poll_qa_capture_request();
            if !do_gpu_upload && draw_rects.is_empty() && qa_capture_req.is_none() {
                // A fully transparent overlay with nothing new: no GPU work at all this frame.
                crate::perf_stats::record_overlay_idle_frame();
                return true;
            }
            crate::perf_stats::record_overlay_blend(draw_rects.area());
            let gpu_started = std::time::Instant::now();

            let bb = &comp.backbuffers[bb_idx];
            let cmd_alloc = &comp.cmd_allocs[alloc_idx];
            let Some(ref tex) = comp.overlay_tex else {
                return true;
            };
            let upload = &comp.upload_bufs[upload_idx];

            if cmd_alloc.Reset().is_err() {
                return true;
            }
            if comp.cmd_list.Reset(cmd_alloc, Some(&comp.pso)).is_err() {
                return true;
            }

            // The backbuffer is only touched when something is blended or captured.
            let touch_bb = !draw_rects.is_empty() || qa_capture_req.is_some();
            if let Some(ups) = upload_rect {
                let tex_before = if comp.tex_in_srv_state {
                    D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE
                } else {
                    D3D12_RESOURCE_STATE_COMMON
                };
                let b_tex_copy =
                    transition_barrier(tex, tex_before, D3D12_RESOURCE_STATE_COPY_DEST);
                record_transition_barriers(&comp.cmd_list, [b_tex_copy]);

                let dst_loc = D3D12_TEXTURE_COPY_LOCATION {
                    pResource: std::mem::ManuallyDrop::new(Some(tex.clone())),
                    Type: D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX,
                    Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 {
                        SubresourceIndex: 0,
                    },
                };
                let src_loc = D3D12_TEXTURE_COPY_LOCATION {
                    pResource: std::mem::ManuallyDrop::new(Some(upload.clone())),
                    Type: D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT,
                    Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 {
                        PlacedFootprint: D3D12_PLACED_SUBRESOURCE_FOOTPRINT {
                            Offset: 0,
                            Footprint: D3D12_SUBRESOURCE_FOOTPRINT {
                                Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                                Width: width,
                                Height: height,
                                Depth: 1,
                                RowPitch: comp.upload_row_pitch,
                            },
                        },
                    },
                };
                // Only the changed boxes leave the (full-footprint) upload buffer.
                for up in ups.as_slice() {
                    let src_box = D3D12_BOX {
                        left: up.x0,
                        top: up.y0,
                        front: 0,
                        right: up.x1,
                        bottom: up.y1,
                        back: 1,
                    };
                    comp.cmd_list.CopyTextureRegion(
                        &dst_loc,
                        up.x0,
                        up.y0,
                        0,
                        &src_loc,
                        Some(&src_box),
                    );
                }
                // Release ManuallyDrop clones after CopyTextureRegion.
                let _ = std::mem::ManuallyDrop::into_inner(dst_loc.pResource);
                let _ = std::mem::ManuallyDrop::into_inner(src_loc.pResource);

                let b_tex_srv = transition_barrier(
                    tex,
                    D3D12_RESOURCE_STATE_COPY_DEST,
                    D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE,
                );
                if touch_bb {
                    let b_bb_rtv = transition_barrier(
                        bb,
                        D3D12_RESOURCE_STATE_PRESENT,
                        D3D12_RESOURCE_STATE_RENDER_TARGET,
                    );
                    record_transition_barriers(&comp.cmd_list, [b_tex_srv, b_bb_rtv]);
                } else {
                    record_transition_barriers(&comp.cmd_list, [b_tex_srv]);
                }
                comp.tex_in_srv_state = true;
            } else if touch_bb {
                // Idle frame fast-path: `overlay_tex` is already in PIXEL_SHADER_RESOURCE with
                // identical pixels — skip CPU raster, memcpy, and CopyTextureRegion completely!
                let b_bb_rtv = transition_barrier(
                    bb,
                    D3D12_RESOURCE_STATE_PRESENT,
                    D3D12_RESOURCE_STATE_RENDER_TARGET,
                );
                record_transition_barriers(&comp.cmd_list, [b_bb_rtv]);
            }

            if !draw_rects.is_empty() {
                let rtv_start = comp.rtv_heap.GetCPUDescriptorHandleForHeapStart();
                let rtv = D3D12_CPU_DESCRIPTOR_HANDLE {
                    ptr: rtv_start.ptr + bb_idx * comp.rtv_stride,
                };
                comp.cmd_list.OMSetRenderTargets(1, Some(&rtv), false, None);

                let vp = D3D12_VIEWPORT {
                    TopLeftX: 0.0,
                    TopLeftY: 0.0,
                    Width: desc.Width as f32,
                    Height: desc.Height as f32,
                    MinDepth: 0.0,
                    MaxDepth: 1.0,
                };
                comp.cmd_list.RSSetViewports(&[vp]);
                comp.cmd_list.SetGraphicsRootSignature(&comp.root_sig);
                comp.cmd_list
                    .SetDescriptorHeaps(&[Some(comp.srv_heap.clone())]);
                comp.cmd_list.SetGraphicsRootDescriptorTable(
                    0,
                    comp.srv_heap.GetGPUDescriptorHandleForHeapStart(),
                );
                comp.cmd_list
                    .IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
                // The full-screen triangle is clipped to each box the overlay holds, so a
                // nametag costs its own box of blending instead of the whole 4K screen. The
                // boxes never overlap, so no pixel is blended twice.
                for dr in draw_rects.as_slice() {
                    let sc_rect = RECT {
                        left: dr.x0 as i32,
                        top: dr.y0 as i32,
                        right: dr.x1 as i32,
                        bottom: dr.y1 as i32,
                    };
                    comp.cmd_list.RSSetScissorRects(&[sc_rect]);
                    comp.cmd_list.DrawInstanced(3, 1, 0, 0);
                }
            }

            let mut qa_readback: Option<(
                ID3D12Resource,
                u32,
                u32,
                u32,
                DXGI_FORMAT,
                std::path::PathBuf,
            )> = None;
            if !touch_bb {
                // Upload only: the backbuffer stays untouched in PRESENT.
            } else if let Some(out_path) = qa_capture_req {
                let row_pitch = (desc.Width * 4).div_ceil(256) * 256;
                let total_bytes = u64::from(row_pitch) * u64::from(desc.Height);
                if let Ok(rb) = create_readback_buffer(&comp.device, total_bytes) {
                    let b_bb_src = transition_barrier(
                        bb,
                        D3D12_RESOURCE_STATE_RENDER_TARGET,
                        D3D12_RESOURCE_STATE_COPY_SOURCE,
                    );
                    record_transition_barriers(&comp.cmd_list, [b_bb_src]);
                    let dst_loc = D3D12_TEXTURE_COPY_LOCATION {
                        pResource: std::mem::ManuallyDrop::new(Some(rb.clone())),
                        Type: D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT,
                        Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 {
                            PlacedFootprint: D3D12_PLACED_SUBRESOURCE_FOOTPRINT {
                                Offset: 0,
                                Footprint: D3D12_SUBRESOURCE_FOOTPRINT {
                                    Format: desc.Format,
                                    Width: desc.Width,
                                    Height: desc.Height,
                                    Depth: 1,
                                    RowPitch: row_pitch,
                                },
                            },
                        },
                    };
                    let src_loc = D3D12_TEXTURE_COPY_LOCATION {
                        pResource: std::mem::ManuallyDrop::new(Some(bb.clone())),
                        Type: D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX,
                        Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 {
                            SubresourceIndex: 0,
                        },
                    };
                    comp.cmd_list
                        .CopyTextureRegion(&dst_loc, 0, 0, 0, &src_loc, None);
                    let _ = std::mem::ManuallyDrop::into_inner(dst_loc.pResource);
                    let _ = std::mem::ManuallyDrop::into_inner(src_loc.pResource);
                    let b_bb_pres = transition_barrier(
                        bb,
                        D3D12_RESOURCE_STATE_COPY_SOURCE,
                        D3D12_RESOURCE_STATE_PRESENT,
                    );
                    record_transition_barriers(&comp.cmd_list, [b_bb_pres]);
                    qa_readback = Some((
                        rb,
                        desc.Width,
                        desc.Height,
                        row_pitch,
                        desc.Format,
                        out_path,
                    ));
                } else {
                    let b_bb_pres = transition_barrier(
                        bb,
                        D3D12_RESOURCE_STATE_RENDER_TARGET,
                        D3D12_RESOURCE_STATE_PRESENT,
                    );
                    record_transition_barriers(&comp.cmd_list, [b_bb_pres]);
                }
            } else {
                let b_bb_pres = transition_barrier(
                    bb,
                    D3D12_RESOURCE_STATE_RENDER_TARGET,
                    D3D12_RESOURCE_STATE_PRESENT,
                );
                record_transition_barriers(&comp.cmd_list, [b_bb_pres]);
            }
            if comp.cmd_list.Close().is_err() {
                return true;
            }

            let list_base: ID3D12CommandList = comp.cmd_list.clone().into();
            queue.ExecuteCommandLists(&[Some(list_base)]);
            // Honest rendered-frame readiness signal (M3-35-01) + crash-loop guard (lock-free).
            super::mark_overlay_frame_rendered();
            crate::boot_guard::note_first_overlay_frame();

            // Signal per-backbuffer fence asynchronously (zero synchronous pipeline drain!).
            let fence_val = comp.slots.next_fence_value();
            let signalled = queue.Signal(&comp.fence, fence_val).is_ok();
            record_present_part(PresentPart::Gpu, gpu_started.elapsed());
            // Both rings move on even when the signal failed: no new work is submitted until
            // a recovery signal (the same fence value) covers every slot.
            comp.submits = comp.submits.wrapping_add(1);
            if do_gpu_upload {
                comp.upload_fences.commit(fence_val);
            }
            if !signalled {
                comp.slots.record_submit_signal_failed();
                crate::diag_log::log(
                    "overlay_gpu_signal",
                    "fence signal failed after submit: holding new overlay work",
                );
            } else {
                comp.slots.record_submit_signaled(alloc_idx, fence_val);
                if let Some((rb, rw, rh, pitch, fmt, out_path)) = qa_readback
                    && wait_for_fence_value(&comp.fence, comp.fence_event, fence_val)
                {
                    save_readback_bmp(&rb, rw, rh, pitch, fmt, &out_path);
                }
            }
        }
        true
    }

    /// `AMERICASM_OVERLAY_FULL_UPLOAD=1`: re-upload and blend the whole canvas on every change,
    /// as before partial uploads (a fallback for a driver that mishandles boxed copies, and an
    /// A/B switch for measuring).
    fn overlay_full_upload_fallback() -> bool {
        static ON: OnceLock<bool> = OnceLock::new();
        *ON.get_or_init(|| {
            let on = std::env::var("AMERICASM_OVERLAY_FULL_UPLOAD").is_ok_and(|v| v.trim() == "1");
            if on {
                crate::diag_log::log(
                    "overlay_upload_mode",
                    "full (AMERICASM_OVERLAY_FULL_UPLOAD=1)",
                );
            }
            on
        })
    }

    /// Waits until our fence reaches `target_value`, at most [`FENCE_WAIT`]. Returns false when
    /// the GPU has not finished, so the caller must not reuse that frame's memory.
    unsafe fn wait_for_fence_value(
        fence: &ID3D12Fence,
        fence_event: HANDLE,
        target_value: u64,
    ) -> bool {
        if target_value == 0 {
            return true;
        }
        let deadline = std::time::Instant::now() + FENCE_WAIT;
        // SAFETY: `fence` and `fence_event` are valid D3D12/Win32 handles owned by `GpuCompositor`.
        unsafe {
            loop {
                // A removed device reports u64::MAX here, so a GPU reset never blocks.
                if fence.GetCompletedValue() >= target_value {
                    return true;
                }
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero()
                    || fence
                        .SetEventOnCompletion(target_value, fence_event)
                        .is_err()
                {
                    return false;
                }
                // The event may still be set from an older target; the loop re-checks the value.
                let _ = WaitForSingleObject(fence_event, left.as_millis().max(1) as u32);
            }
        }
    }

    fn qa_capture_dir() -> Option<&'static std::path::PathBuf> {
        static DIR: OnceLock<Option<std::path::PathBuf>> = OnceLock::new();
        DIR.get_or_init(|| {
            let raw = std::env::var_os("AMERICASM_QA_CAPTURE_DIR")?;
            if raw.is_empty() {
                return None;
            }
            let p = std::path::PathBuf::from(raw);
            let safe = crate::sp_isolation::guard_mp_write_path(&p.join("probe.bmp")).ok()?;
            safe.parent().map(std::path::Path::to_path_buf)
        })
        .as_ref()
    }

    fn poll_qa_capture_request() -> Option<std::path::PathBuf> {
        let dir = qa_capture_dir()?;
        static LAST_POLL: OnceLock<Mutex<std::time::Instant>> = OnceLock::new();
        let now = std::time::Instant::now();
        let mut last = LAST_POLL
            .get_or_init(|| Mutex::new(now - std::time::Duration::from_secs(1)))
            .try_lock()
            .ok()?;
        if now.duration_since(*last) < std::time::Duration::from_millis(150) {
            return None;
        }
        *last = now;
        drop(last);

        let req_path = dir.join("capture.req");
        let raw_label = std::fs::read_to_string(&req_path).ok()?;
        let _ = std::fs::remove_file(&req_path);
        let label: String = raw_label
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(64)
            .collect();
        if label.is_empty() {
            return None;
        }
        let out = dir.join(format!("{label}.bmp"));
        crate::sp_isolation::guard_mp_write_path(&out).ok()
    }

    unsafe fn create_readback_buffer(
        device: &ID3D12Device,
        byte_size: u64,
    ) -> windows::core::Result<ID3D12Resource> {
        let heap_props = D3D12_HEAP_PROPERTIES {
            Type: D3D12_HEAP_TYPE_READBACK,
            ..Default::default()
        };
        let buf_desc = D3D12_RESOURCE_DESC {
            Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
            Width: byte_size,
            Height: 1,
            DepthOrArraySize: 1,
            MipLevels: 1,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
            ..Default::default()
        };
        let mut out: Option<ID3D12Resource> = None;
        // SAFETY: `device` is a valid D3D12 device and `buf_desc` describes a linear readback buffer.
        unsafe {
            device.CreateCommittedResource(
                &heap_props,
                D3D12_HEAP_FLAG_NONE,
                &buf_desc,
                D3D12_RESOURCE_STATE_COPY_DEST,
                None,
                &mut out,
            )?;
        }
        out.ok_or_else(|| windows::core::Error::from(windows::Win32::Foundation::E_FAIL))
    }

    unsafe fn save_readback_bmp(
        rb: &ID3D12Resource,
        width: u32,
        height: u32,
        row_pitch: u32,
        fmt: DXGI_FORMAT,
        out_path: &std::path::Path,
    ) {
        let mut mapped: *mut c_void = ptr::null_mut();
        // SAFETY: `rb` is a committed READBACK buffer whose GPU copy fence has completed.
        if unsafe { rb.Map(0, None, Some(&mut mapped)) }.is_err() || mapped.is_null() {
            return;
        }
        let w = width as usize;
        let h = height as usize;
        let pitch = row_pitch as usize;
        let bmp_row_stride = (w * 3).div_ceil(4) * 4;
        let img_bytes = bmp_row_stride * h;
        let file_size = 54 + img_bytes;
        let mut bmp = Vec::with_capacity(file_size);
        // 14-byte BITMAPFILEHEADER
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&(file_size as u32).to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        // 40-byte BITMAPINFOHEADER (negative height = top-down scanlines)
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&(width as i32).to_le_bytes());
        bmp.extend_from_slice(&(-(height as i32)).to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
        bmp.extend_from_slice(&24u16.to_le_bytes()); // 24bpp BGR
        bmp.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
        bmp.extend_from_slice(&(img_bytes as u32).to_le_bytes());
        bmp.extend_from_slice(&2835i32.to_le_bytes());
        bmp.extend_from_slice(&2835i32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());

        let is_bgra = fmt == DXGI_FORMAT_B8G8R8A8_UNORM || fmt == DXGI_FORMAT_B8G8R8A8_UNORM_SRGB;
        let is_r10g10b10a2 = fmt == DXGI_FORMAT_R10G10B10A2_UNORM;
        let _is_rgba = fmt == DXGI_FORMAT_R8G8B8A8_UNORM || fmt == DXGI_FORMAT_R8G8B8A8_UNORM_SRGB;
        let pad = bmp_row_stride - w * 3;
        let src_base = mapped.cast::<u8>();
        for y in 0..h {
            // SAFETY: `y * pitch + w * 4 <= total_bytes` of mapped readback buffer.
            let row = unsafe { std::slice::from_raw_parts(src_base.add(y * pitch), w * 4) };
            for x in 0..w {
                let p = x * 4;
                let (b, g, r) = if is_bgra {
                    (row[p], row[p + 1], row[p + 2])
                } else if is_r10g10b10a2 {
                    let v = u32::from_le_bytes([row[p], row[p + 1], row[p + 2], row[p + 3]]);
                    let r10 = ((v & 0x3FF) * 255 / 1023) as u8;
                    let g10 = (((v >> 10) & 0x3FF) * 255 / 1023) as u8;
                    let b10 = (((v >> 20) & 0x3FF) * 255 / 1023) as u8;
                    (b10, g10, r10)
                } else {
                    (row[p + 2], row[p + 1], row[p])
                };
                bmp.push(b);
                bmp.push(g);
                bmp.push(r);
            }
            if pad > 0 {
                bmp.resize(bmp.len() + pad, 0);
            }
        }
        unsafe { rb.Unmap(0, None) };
        if let Some(parent) = out_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let ok = std::fs::write(out_path, &bmp).is_ok();
        crate::diag_log::log(
            "qa_capture",
            &format!(
                "ok={ok} path={} size={width}x{height} fmt={}",
                out_path.display(),
                fmt.0
            ),
        );
    }

    unsafe fn release_transition_barrier(barrier: D3D12_RESOURCE_BARRIER) {
        debug_assert_eq!(barrier.Type, D3D12_RESOURCE_BARRIER_TYPE_TRANSITION);
        // SAFETY: `barrier` was created by `transition_barrier` with the `Transition` union variant.
        let trans = std::mem::ManuallyDrop::into_inner(unsafe { barrier.Anonymous.Transition });
        let _ = std::mem::ManuallyDrop::into_inner(trans.pResource);
    }

    unsafe fn record_transition_barriers<const N: usize>(
        cmd_list: &ID3D12GraphicsCommandList,
        barriers: [D3D12_RESOURCE_BARRIER; N],
    ) {
        // SAFETY: `cmd_list` is open and every barrier was created by `transition_barrier`.
        unsafe { cmd_list.ResourceBarrier(&barriers) };
        for barrier in barriers {
            unsafe { release_transition_barrier(barrier) };
        }
    }

    unsafe fn transition_barrier(
        res: &ID3D12Resource,
        before: D3D12_RESOURCE_STATES,
        after: D3D12_RESOURCE_STATES,
    ) -> D3D12_RESOURCE_BARRIER {
        D3D12_RESOURCE_BARRIER {
            Type: D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
            Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
            Anonymous: D3D12_RESOURCE_BARRIER_0 {
                Transition: std::mem::ManuallyDrop::new(D3D12_RESOURCE_TRANSITION_BARRIER {
                    pResource: std::mem::ManuallyDrop::new(Some(res.clone())),
                    Subresource: D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
                    StateBefore: before,
                    StateAfter: after,
                }),
            },
        }
    }

    unsafe fn compile_shader(entry: &str, target: &str) -> Option<ID3DBlob> {
        let entry_c = format!("{entry}\0");
        let target_c = format!("{target}\0");
        let mut blob: Option<ID3DBlob> = None;
        let mut err: Option<ID3DBlob> = None;
        let hr = unsafe {
            D3DCompile(
                OVERLAY_HLSL.as_ptr() as *const c_void,
                OVERLAY_HLSL.len(),
                PCSTR::null(),
                None,
                None,
                PCSTR(entry_c.as_ptr()),
                PCSTR(target_c.as_ptr()),
                0,
                0,
                &mut blob,
                Some(&mut err),
            )
        };
        if hr.is_ok() { blob } else { None }
    }

    unsafe fn create_compositor(
        device: &ID3D12Device,
        device_raw: usize,
        rtv_format: DXGI_FORMAT,
        buffer_count: u32,
    ) -> Option<GpuCompositor> {
        let alloc_count = buffer_count.max(2) as usize + EXTRA_ALLOCATORS;
        let mut cmd_allocs = Vec::with_capacity(alloc_count);
        for _ in 0..alloc_count {
            let alloc: ID3D12CommandAllocator = unsafe {
                device
                    .CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT)
                    .ok()?
            };
            cmd_allocs.push(alloc);
        }
        let cmd_list: ID3D12GraphicsCommandList = unsafe {
            device
                .CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, &cmd_allocs[0], None)
                .ok()?
        };
        unsafe {
            let _ = cmd_list.Close();
        }

        let fence: ID3D12Fence = unsafe { device.CreateFence(0, D3D12_FENCE_FLAG_NONE).ok()? };
        let fence_event = unsafe { CreateEventW(None, false, false, PCWSTR::null()).ok()? };

        let range = D3D12_DESCRIPTOR_RANGE {
            RangeType: D3D12_DESCRIPTOR_RANGE_TYPE_SRV,
            NumDescriptors: 1,
            BaseShaderRegister: 0,
            RegisterSpace: 0,
            OffsetInDescriptorsFromTableStart: 0,
        };
        let param = D3D12_ROOT_PARAMETER {
            ParameterType: D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE,
            Anonymous: D3D12_ROOT_PARAMETER_0 {
                DescriptorTable: D3D12_ROOT_DESCRIPTOR_TABLE {
                    NumDescriptorRanges: 1,
                    pDescriptorRanges: &range,
                },
            },
            ShaderVisibility: D3D12_SHADER_VISIBILITY_PIXEL,
        };
        let sampler = D3D12_STATIC_SAMPLER_DESC {
            Filter: D3D12_FILTER_MIN_MAG_MIP_POINT,
            AddressU: D3D12_TEXTURE_ADDRESS_MODE_CLAMP,
            AddressV: D3D12_TEXTURE_ADDRESS_MODE_CLAMP,
            AddressW: D3D12_TEXTURE_ADDRESS_MODE_CLAMP,
            ComparisonFunc: D3D12_COMPARISON_FUNC_NEVER,
            BorderColor: D3D12_STATIC_BORDER_COLOR_TRANSPARENT_BLACK,
            MaxLOD: f32::MAX,
            ShaderVisibility: D3D12_SHADER_VISIBILITY_PIXEL,
            ..Default::default()
        };
        let rs_desc = D3D12_ROOT_SIGNATURE_DESC {
            NumParameters: 1,
            pParameters: &param,
            NumStaticSamplers: 1,
            pStaticSamplers: &sampler,
            Flags: D3D12_ROOT_SIGNATURE_FLAG_NONE,
        };
        let mut sig_blob: Option<ID3DBlob> = None;
        let mut sig_err: Option<ID3DBlob> = None;
        if unsafe {
            D3D12SerializeRootSignature(
                &rs_desc,
                D3D_ROOT_SIGNATURE_VERSION_1,
                &mut sig_blob,
                Some(&mut sig_err),
            )
        }
        .is_err()
        {
            return None;
        }
        let sig_blob = sig_blob?;
        let sig_slice = unsafe {
            std::slice::from_raw_parts(
                sig_blob.GetBufferPointer() as *const u8,
                sig_blob.GetBufferSize(),
            )
        };
        let root_sig: ID3D12RootSignature =
            unsafe { device.CreateRootSignature(0, sig_slice).ok()? };

        let vs = unsafe { compile_shader("VSMain", "vs_5_0")? };
        let ps = unsafe { compile_shader("PSMain", "ps_5_0")? };

        let mut rt_blends = [D3D12_RENDER_TARGET_BLEND_DESC::default(); 8];
        rt_blends[0] = D3D12_RENDER_TARGET_BLEND_DESC {
            BlendEnable: true.into(),
            LogicOpEnable: false.into(),
            SrcBlend: D3D12_BLEND_SRC_ALPHA,
            DestBlend: D3D12_BLEND_INV_SRC_ALPHA,
            BlendOp: D3D12_BLEND_OP_ADD,
            SrcBlendAlpha: D3D12_BLEND_ONE,
            DestBlendAlpha: D3D12_BLEND_INV_SRC_ALPHA,
            BlendOpAlpha: D3D12_BLEND_OP_ADD,
            RenderTargetWriteMask: D3D12_COLOR_WRITE_ENABLE_ALL.0 as u8,
            ..Default::default()
        };
        let mut rtv_formats = [DXGI_FORMAT::default(); 8];
        rtv_formats[0] = rtv_format;

        let pso_desc = D3D12_GRAPHICS_PIPELINE_STATE_DESC {
            pRootSignature: std::mem::ManuallyDrop::new(Some(root_sig.clone())),
            VS: D3D12_SHADER_BYTECODE {
                pShaderBytecode: unsafe { vs.GetBufferPointer() },
                BytecodeLength: unsafe { vs.GetBufferSize() },
            },
            PS: D3D12_SHADER_BYTECODE {
                pShaderBytecode: unsafe { ps.GetBufferPointer() },
                BytecodeLength: unsafe { ps.GetBufferSize() },
            },
            BlendState: D3D12_BLEND_DESC {
                AlphaToCoverageEnable: false.into(),
                IndependentBlendEnable: false.into(),
                RenderTarget: rt_blends,
            },
            SampleMask: u32::MAX,
            RasterizerState: D3D12_RASTERIZER_DESC {
                FillMode: D3D12_FILL_MODE_SOLID,
                CullMode: D3D12_CULL_MODE_NONE,
                ..Default::default()
            },
            PrimitiveTopologyType: D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE,
            NumRenderTargets: 1,
            RTVFormats: rtv_formats,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            ..Default::default()
        };
        let pso_res = unsafe { device.CreateGraphicsPipelineState(&pso_desc) };
        let _ = std::mem::ManuallyDrop::into_inner(pso_desc.pRootSignature);
        let pso: ID3D12PipelineState = pso_res.ok()?;

        let rtv_heap: ID3D12DescriptorHeap = unsafe {
            device
                .CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                    Type: D3D12_DESCRIPTOR_HEAP_TYPE_RTV,
                    NumDescriptors: buffer_count.max(2),
                    Flags: D3D12_DESCRIPTOR_HEAP_FLAG_NONE,
                    NodeMask: 0,
                })
                .ok()?
        };
        let rtv_stride =
            unsafe { device.GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_RTV) }
                as usize;

        let srv_heap: ID3D12DescriptorHeap = unsafe {
            device
                .CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                    Type: D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV,
                    NumDescriptors: 1,
                    Flags: D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE,
                    NodeMask: 0,
                })
                .ok()?
        };

        Some(GpuCompositor {
            device_raw,
            device: device.clone(),
            cmd_allocs,
            slots: super::GpuSlotTracker::new(alloc_count),
            submits: 0,
            upload_fences: super::FenceRing::new(0),
            uploaded_content: crate::overlay_ui::RectSet::default(),
            last_inworld_upload_at: None,
            cmd_list,
            fence,
            fence_event,
            root_sig,
            pso,
            rtv_format,
            rtv_heap,
            rtv_stride,
            backbuffers: Vec::new(),
            srv_heap,
            overlay_tex: None,
            upload_bufs: Vec::new(),
            upload_mapped: Vec::new(),
            tex_width: 0,
            tex_height: 0,
            upload_row_pitch: 0,
            tex_in_srv_state: false,
        })
    }

    unsafe fn rebuild_backbuffer_rtvs(
        comp: &mut GpuCompositor,
        sc3: &IDXGISwapChain3,
        buffer_count: u32,
    ) -> bool {
        comp.backbuffers.clear();
        let needed = buffer_count as usize + EXTRA_ALLOCATORS;
        while comp.cmd_allocs.len() < needed {
            let Ok(alloc): Result<ID3D12CommandAllocator, _> = (unsafe {
                comp.device
                    .CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT)
            }) else {
                return false;
            };
            comp.cmd_allocs.push(alloc);
        }
        comp.slots.ensure_slots(comp.cmd_allocs.len());
        // The heap was sized for the swapchain seen at creation; grow it before writing past it
        // (d3d12-01). RTV heaps are CPU-only, so dropping the old one is safe once recorded.
        if unsafe { comp.rtv_heap.GetDesc() }.NumDescriptors < buffer_count {
            let Ok(heap) = (unsafe {
                comp.device.CreateDescriptorHeap::<ID3D12DescriptorHeap>(
                    &D3D12_DESCRIPTOR_HEAP_DESC {
                        Type: D3D12_DESCRIPTOR_HEAP_TYPE_RTV,
                        NumDescriptors: buffer_count,
                        Flags: D3D12_DESCRIPTOR_HEAP_FLAG_NONE,
                        NodeMask: 0,
                    },
                )
            }) else {
                return false;
            };
            comp.rtv_heap = heap;
        }
        let start = unsafe { comp.rtv_heap.GetCPUDescriptorHandleForHeapStart() };
        for i in 0..buffer_count {
            let Ok(bb): Result<ID3D12Resource, _> = (unsafe { sc3.GetBuffer(i) }) else {
                comp.backbuffers.clear();
                return false;
            };
            let handle = D3D12_CPU_DESCRIPTOR_HANDLE {
                ptr: start.ptr + (i as usize) * comp.rtv_stride,
            };
            unsafe { comp.device.CreateRenderTargetView(&bb, None, handle) };
            comp.backbuffers.push(bb);
        }
        true
    }

    unsafe fn rebuild_overlay_texture(
        comp: &mut GpuCompositor,
        width: u32,
        height: u32,
        upload_slots: usize,
    ) -> bool {
        // Retire any in-flight overlay texture, upload buffers, and SRV heap nonblockingly until
        // GPU completion or confirmed device loss — never stall `Present()` for 5 seconds and
        // never drop/unmap resources the GPU may still be reading.
        let device_removed = unsafe { comp.device.GetDeviceRemovedReason().is_err() };
        let completed = unsafe { comp.fence.GetCompletedValue() };
        let _ = comp.slots.reap_retired(completed, device_removed);
        let in_flight = !device_removed && comp.slots.has_in_flight_work(completed);
        let has_prev = comp.overlay_tex.is_some() || !comp.upload_bufs.is_empty();
        if has_prev {
            let prev_srv = if in_flight {
                let Ok(new_srv_heap): Result<ID3D12DescriptorHeap, _> = (unsafe {
                    comp.device.CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                        Type: D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV,
                        NumDescriptors: 1,
                        Flags: D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE,
                        NodeMask: 0,
                    })
                }) else {
                    return false;
                };
                Some(std::mem::replace(&mut comp.srv_heap, new_srv_heap))
            } else {
                None
            };
            let retired_batch = RetiredOverlayBatch {
                _overlay_tex: comp.overlay_tex.take(),
                upload_bufs: std::mem::take(&mut comp.upload_bufs),
                upload_mapped: std::mem::take(&mut comp.upload_mapped),
                _srv_heap: prev_srv,
            };
            comp.slots
                .retire_resources(retired_batch, completed, device_removed);
        }
        comp.tex_in_srv_state = false;
        comp.last_inworld_upload_at = None;

        let default_heap = D3D12_HEAP_PROPERTIES {
            Type: D3D12_HEAP_TYPE_DEFAULT,
            ..Default::default()
        };
        let tex_desc = D3D12_RESOURCE_DESC {
            Dimension: D3D12_RESOURCE_DIMENSION_TEXTURE2D,
            Width: u64::from(width),
            Height: height,
            DepthOrArraySize: 1,
            MipLevels: 1,
            Format: DXGI_FORMAT_R8G8B8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Layout: D3D12_TEXTURE_LAYOUT_UNKNOWN,
            Flags: D3D12_RESOURCE_FLAG_NONE,
            ..Default::default()
        };
        let mut tex: Option<ID3D12Resource> = None;
        if unsafe {
            comp.device.CreateCommittedResource(
                &default_heap,
                D3D12_HEAP_FLAG_NONE,
                &tex_desc,
                D3D12_RESOURCE_STATE_COMMON,
                None,
                &mut tex,
            )
        }
        .is_err()
        {
            return false;
        }
        let Some(tex) = tex else {
            return false;
        };

        let raw_pitch = width.saturating_mul(4);
        let row_pitch = (raw_pitch.saturating_add(255)) & !255;
        let upload_bytes = u64::from(row_pitch).saturating_mul(u64::from(height));

        let upload_heap = D3D12_HEAP_PROPERTIES {
            Type: D3D12_HEAP_TYPE_UPLOAD,
            ..Default::default()
        };
        let buf_desc = D3D12_RESOURCE_DESC {
            Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
            Width: upload_bytes,
            Height: 1,
            DepthOrArraySize: 1,
            MipLevels: 1,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
            Flags: D3D12_RESOURCE_FLAG_NONE,
            ..Default::default()
        };
        let mut upload_bufs: Vec<ID3D12Resource> = Vec::with_capacity(upload_slots);
        let mut upload_mapped: Vec<*mut u8> = Vec::with_capacity(upload_slots);
        for _ in 0..upload_slots {
            let mut upload: Option<ID3D12Resource> = None;
            if unsafe {
                comp.device.CreateCommittedResource(
                    &upload_heap,
                    D3D12_HEAP_FLAG_NONE,
                    &buf_desc,
                    D3D12_RESOURCE_STATE_GENERIC_READ,
                    None,
                    &mut upload,
                )
            }
            .is_err()
            {
                for (up, mapped) in upload_bufs.iter().zip(upload_mapped.iter_mut()) {
                    if !mapped.is_null() {
                        unsafe { up.Unmap(0, None) };
                        *mapped = ptr::null_mut();
                    }
                }
                return false;
            }
            let Some(upload) = upload else {
                for (up, mapped) in upload_bufs.iter().zip(upload_mapped.iter_mut()) {
                    if !mapped.is_null() {
                        unsafe { up.Unmap(0, None) };
                        *mapped = ptr::null_mut();
                    }
                }
                return false;
            };
            let mut mapped: *mut c_void = ptr::null_mut();
            if unsafe { upload.Map(0, None, Some(&mut mapped)) }.is_err() || mapped.is_null() {
                for (up, prev) in upload_bufs.iter().zip(upload_mapped.iter_mut()) {
                    if !prev.is_null() {
                        unsafe { up.Unmap(0, None) };
                        *prev = ptr::null_mut();
                    }
                }
                return false;
            }
            upload_bufs.push(upload);
            upload_mapped.push(mapped as *mut u8);
        }

        let srv_desc = D3D12_SHADER_RESOURCE_VIEW_DESC {
            Format: DXGI_FORMAT_R8G8B8A8_UNORM,
            ViewDimension: D3D12_SRV_DIMENSION_TEXTURE2D,
            Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
            Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                Texture2D: D3D12_TEX2D_SRV {
                    MostDetailedMip: 0,
                    MipLevels: 1,
                    PlaneSlice: 0,
                    ResourceMinLODClamp: 0.0,
                },
            },
        };
        unsafe {
            comp.device.CreateShaderResourceView(
                &tex,
                Some(&srv_desc),
                comp.srv_heap.GetCPUDescriptorHandleForHeapStart(),
            );
        }

        comp.overlay_tex = Some(tex);
        // New buffers: no GPU work uses them yet, and the new texture holds nothing.
        comp.upload_fences = super::FenceRing::new(upload_bufs.len());
        comp.uploaded_content = crate::overlay_ui::RectSet::default();
        comp.upload_bufs = upload_bufs;
        comp.upload_mapped = upload_mapped;
        comp.tex_width = width;
        comp.tex_height = height;
        comp.upload_row_pitch = row_pitch;
        true
    }

    /// The overlay finds the queue a swapchain presents on by scanning the swapchain object for a
    /// queue the game submitted on. Checks that on this Windows build, with a decoy queue that
    /// submitted first (the old "first DIRECT queue" pick would take the decoy).
    #[cfg(test)]
    pub fn assert_swapchain_scan_finds_present_queue() {
        // SAFETY: temporary isolated D3D12/DXGI objects, released before returning.
        let res = unsafe {
            let class_name: Vec<u16> = "STATIC\0".encode_utf16().collect();
            let Ok(hwnd) = CreateWindowExW(
                Default::default(),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(class_name.as_ptr()),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                64,
                64,
                None,
                None,
                None,
                None,
            ) else {
                return;
            };
            let found = (|| -> Option<(bool, bool)> {
                let factory: IDXGIFactory4 = CreateDXGIFactory1().ok()?;
                let mut device: Option<ID3D12Device> = None;
                D3D12CreateDevice(None, D3D_FEATURE_LEVEL_11_0, &mut device).ok()?;
                let device = device?;
                let qdesc = D3D12_COMMAND_QUEUE_DESC {
                    Type: D3D12_COMMAND_LIST_TYPE_DIRECT,
                    ..Default::default()
                };
                let decoy: ID3D12CommandQueue = device.CreateCommandQueue(&qdesc).ok()?;
                let queue: ID3D12CommandQueue = device.CreateCommandQueue(&qdesc).ok()?;
                let sc_desc = DXGI_SWAP_CHAIN_DESC1 {
                    Width: 64,
                    Height: 64,
                    Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                    BufferCount: 2,
                    Scaling: DXGI_SCALING_STRETCH,
                    SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                    ..Default::default()
                };
                let sc = factory
                    .CreateSwapChainForHwnd(&queue, hwnd, &sc_desc, None, None)
                    .ok()?;
                let sc_raw = sc.as_raw() as usize;
                Some((
                    swapchain_holds_queue(sc_raw, queue.as_raw() as usize),
                    swapchain_holds_queue(sc_raw, decoy.as_raw() as usize),
                ))
            })();
            let _ = DestroyWindow(hwnd);
            found
        };
        // No D3D12 adapter (headless CI): nothing to check.
        let Some((present_found, decoy_found)) = res else {
            return;
        };
        assert!(
            present_found,
            "swapchain scan did not find its present queue"
        );
        assert!(
            !decoy_found,
            "swapchain scan matched a queue it does not present on"
        );
    }

    #[cfg(test)]
    pub fn assert_transition_barrier_zero_com_leak() {
        // SAFETY: creates a temporary D3D12 device and 256-byte upload buffer solely to verify
        // that `transition_barrier` + `release_transition_barrier` preserves exact COM refcount.
        unsafe {
            let mut device: Option<ID3D12Device> = None;
            if D3D12CreateDevice(None, D3D_FEATURE_LEVEL_11_0, &mut device).is_err() {
                return;
            }
            let Some(device) = device else {
                return;
            };
            let heap = D3D12_HEAP_PROPERTIES {
                Type: D3D12_HEAP_TYPE_UPLOAD,
                ..Default::default()
            };
            let desc = D3D12_RESOURCE_DESC {
                Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
                Width: 256,
                Height: 1,
                DepthOrArraySize: 1,
                MipLevels: 1,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
                Flags: D3D12_RESOURCE_FLAG_NONE,
                ..Default::default()
            };
            let mut res: Option<ID3D12Resource> = None;
            if device
                .CreateCommittedResource(
                    &heap,
                    D3D12_HEAP_FLAG_NONE,
                    &desc,
                    D3D12_RESOURCE_STATE_GENERIC_READ,
                    None,
                    &mut res,
                )
                .is_err()
            {
                return;
            }
            let Some(res) = res else {
                return;
            };

            let measure_refcount = |r: &ID3D12Resource| -> u32 {
                let raw = r.as_raw();
                let vtbl = *(raw as *const *const usize);
                let add_ref: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*vtbl.add(1));
                let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*vtbl.add(2));
                let _ = add_ref(raw);
                release(raw)
            };

            let rc_before = measure_refcount(&res);
            for _ in 0..64 {
                let b = transition_barrier(
                    &res,
                    D3D12_RESOURCE_STATE_GENERIC_READ,
                    D3D12_RESOURCE_STATE_COPY_DEST,
                );
                release_transition_barrier(b);
            }
            let rc_after = measure_refcount(&res);
            assert_eq!(
                rc_after, rc_before,
                "transition_barrier leaked COM refcounts: before={rc_before}, after={rc_after}"
            );
        }
    }
}

fn on_present_detour(regs: &mut HookRegs, _user: usize) {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let entered = Instant::now();
        let stack_addr = (regs as *const HookRegs) as usize;
        if d3d12_backend::on_present_entry(
            regs.rcx as usize,
            d3d12_backend::PresentEntryKind::Present,
            stack_addr,
        ) {
            crate::perf_stats::record_present_hook(entered, entered.elapsed());
        }
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    let _ = regs;
}

fn on_present1_detour(regs: &mut HookRegs, _user: usize) {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let entered = Instant::now();
        let stack_addr = (regs as *const HookRegs) as usize;
        if d3d12_backend::on_present_entry(
            regs.rcx as usize,
            d3d12_backend::PresentEntryKind::Present1,
            stack_addr,
        ) {
            crate::perf_stats::record_present_hook(entered, entered.elapsed());
        }
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    let _ = regs;
}

fn on_resize_buffers_detour(regs: &mut HookRegs, _user: usize) {
    #[cfg(all(windows, target_arch = "x86_64"))]
    d3d12_backend::on_resize_buffers(regs.rcx as usize);
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    let _ = regs;
}

fn on_execute_cmd_lists_detour(regs: &mut HookRegs, _user: usize) {
    #[cfg(all(windows, target_arch = "x86_64"))]
    d3d12_backend::on_execute_command_lists(regs.rcx as usize);
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    let _ = regs;
}

/// Installs the standalone D3D12 `Present` / `ResizeBuffers` / `ExecuteCommandLists` hooks
/// ONLY when MP is enabled, NOT detaching, and the host fork has NOT marked its own built-in UI
/// active (`CTA_MP_HOST_UI_ACTIVE` / `cta_mp_set_host_ui_active`).
pub fn try_install_overlay_hooks(mp_enabled: bool) -> bool {
    if !should_activate_overlay(
        mp_enabled,
        is_host_ui_active(),
        crate::runtime::is_detaching(),
    ) {
        return false;
    }
    let cell = HOOKS.get_or_init(|| Mutex::new(None));
    let Ok(mut guard) = cell.lock() else {
        return false;
    };
    if guard.is_some() {
        return true;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let Some(vt) = d3d12_backend::resolve_vtable_targets() else {
            return false;
        };
        // SAFETY: `vt` addresses were resolved from live OS `IDXGISwapChain`/`IDXGISwapChain1`/`ID3D12CommandQueue` vtables.
        let Ok(present) = (unsafe {
            EntryDetour::install_safe(vt.present, "asi::dxgi_present", on_present_detour, 0)
        }) else {
            return false;
        };
        let (present1, present1_log) = match vt.present1 {
            Some(addr) => match unsafe {
                EntryDetour::install_safe(addr, "asi::dxgi_present1", on_present1_detour, 0)
            } {
                Ok(detour) => (Some(detour), format!("0x{addr:x}")),
                Err(_) => (None, format!("failed(0x{addr:x})")),
            },
            None => (None, "aliased_or_unavailable".to_owned()),
        };
        let Ok(resize_buffers) = (unsafe {
            EntryDetour::install_safe(
                vt.resize_buffers,
                "asi::dxgi_resize_buffers",
                on_resize_buffers_detour,
                0,
            )
        }) else {
            return false;
        };
        let Ok(execute_cmd_lists) = (unsafe {
            EntryDetour::install_safe(
                vt.execute_command_lists,
                "asi::d3d12_execute_command_lists",
                on_execute_cmd_lists_detour,
                0,
            )
        }) else {
            return false;
        };
        clear_overlay_frame_rendered();
        *guard = Some(OverlayHooks {
            _present: present,
            _present1: present1,
            _resize_buffers: resize_buffers,
            _execute_cmd_lists: execute_cmd_lists,
        });
        OVERLAY_HOOKS_INSTALLED.store(true, Ordering::Release);
        crate::diag_log::log(
            "overlay_init",
            &format!(
                "d3d12_hooks=installed present=0x{:x} present1={} resize=0x{:x} exec=0x{:x}",
                vt.present, present1_log, vt.resize_buffers, vt.execute_command_lists
            ),
        );
        if let Ok(mut st) = overlay_state_lock().lock() {
            st.ui.trigger_directory_refresh();
        }
        true
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = (
            &mut *guard,
            on_present_detour,
            on_present1_detour,
            on_resize_buffers_detour,
            on_execute_cmd_lists_detour,
        );
        false
    }
}

/// Unhooks D3D12 Present/Present1/ResizeBuffers/ExecuteCommandLists, releases GPU COM resources,
/// and restores the original Win32 `WndProc` cleanly on detach/shutdown.
pub fn uninstall_overlay_hooks() {
    OVERLAY_HOOKS_INSTALLED.store(false, Ordering::Release);
    clear_overlay_frame_rendered();
    uninstall_wndproc_hook();
    if let Some(cell) = HOOKS.get()
        && let Ok(mut guard) = cell.lock()
    {
        *guard = None;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    d3d12_backend::shutdown_gpu_resources();
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
mod d3d12_regression_tests {
    use super::d3d12_backend;

    #[test]
    fn transition_barrier_release_does_not_leak_com_refcount() {
        d3d12_backend::assert_transition_barrier_zero_com_leak();
    }

    #[test]
    fn overlay_draws_on_the_queue_the_swapchain_presents_on() {
        d3d12_backend::assert_swapchain_scan_finds_present_queue();
    }

    #[test]
    fn m3_35_01_present1_vtable_slot_reentrancy_and_delegation_dedup() {
        use std::time::{Duration, Instant};

        assert_eq!(d3d12_backend::VTABLE_SWAPCHAIN_PRESENT, 8);
        assert_eq!(d3d12_backend::VTABLE_SWAPCHAIN1_PRESENT1, 22);
        assert_eq!(d3d12_backend::SWAPCHAIN_QUEUE_SCAN_BYTES, 0x600);

        // Synchronous re-entrancy guard blocks nested calls and releases cleanly on Drop.
        {
            let guard = d3d12_backend::try_enter_present_guard();
            assert!(guard.is_some(), "outer present entry must acquire guard");
            assert!(
                d3d12_backend::try_enter_present_guard().is_none(),
                "nested present entry must be suppressed"
            );
        }
        assert!(
            d3d12_backend::try_enter_present_guard().is_some(),
            "re-entrancy guard must release on Drop"
        );

        // Pre-entry EntryDetour delegation deduplication (`Present` <-> `Present1`).
        let t0 = Instant::now();
        let sc = 0x1234_5678usize;
        let prev = Some((d3d12_backend::PresentEntryKind::Present, sc, 0, 0x7FF0_1000, t0));
        assert!(
            d3d12_backend::is_delegated_present_call(
                prev,
                d3d12_backend::PresentEntryKind::Present1,
                sc,
                0,
                0x7FF0_0F80,
                t0 + Duration::from_micros(40),
            ),
            "Present -> Present1 on same swapchain/backbuffer/deeper stack must deduplicate"
        );
        assert!(
            d3d12_backend::is_delegated_present_call(
                Some((
                    d3d12_backend::PresentEntryKind::Present1,
                    sc,
                    1,
                    0x7FF0_1000,
                    t0,
                )),
                d3d12_backend::PresentEntryKind::Present,
                sc,
                1,
                0x7FF0_1000, // tail-call equal stack pointer
                t0 + Duration::from_micros(10),
            ),
            "Present1 -> Present tail-call delegation must deduplicate"
        );
        assert!(
            !d3d12_backend::is_delegated_present_call(
                prev,
                d3d12_backend::PresentEntryKind::Present,
                sc,
                0,
                0x7FF0_0F80,
                t0 + Duration::from_micros(40),
            ),
            "same entry kind must not be treated as cross-entry delegation"
        );
        assert!(
            !d3d12_backend::is_delegated_present_call(
                prev,
                d3d12_backend::PresentEntryKind::Present1,
                sc,
                1,
                0x7FF0_0F80,
                t0 + Duration::from_micros(40),
            ),
            "advanced backbuffer index (next frame) must not be suppressed"
        );
        assert!(
            !d3d12_backend::is_delegated_present_call(
                prev,
                d3d12_backend::PresentEntryKind::Present1,
                sc + 0x100,
                0,
                0x7FF0_0F80,
                t0 + Duration::from_micros(40),
            ),
            "different swapchain must not be suppressed"
        );
        assert!(
            !d3d12_backend::is_delegated_present_call(
                prev,
                d3d12_backend::PresentEntryKind::Present1,
                sc,
                0,
                0x7FF0_1080,
                t0 + Duration::from_micros(40),
            ),
            "unwound higher stack address is not a nested delegation"
        );
        assert!(
            !d3d12_backend::is_delegated_present_call(
                prev,
                d3d12_backend::PresentEntryKind::Present1,
                sc,
                0,
                0x7FF0_0F80,
                t0 + Duration::from_millis(10),
            ),
            "expired delegation window must not suppress later frames"
        );

        // Live OS DXGI vtable check when a D3D12 adapter is available on this host.
        if let Some(vt) = d3d12_backend::resolve_vtable_targets() {
            assert_ne!(vt.present, 0);
            assert_ne!(vt.resize_buffers, 0);
            assert_ne!(vt.execute_command_lists, 0);
            if let Some(p1) = vt.present1 {
                assert_ne!(p1, 0);
                assert_ne!(p1, vt.present);
            }
        }
    }

    #[test]
    fn m3_35_01_multi_queue_dedicated_present_thread_resolves_via_global_direct_queue() {
        let q1 = 0x1000_0001usize;
        let q2 = 0x2000_0002usize;

        assert_eq!(d3d12_backend::select_fallback_present_queue(&[], q1, q2), None);
        assert_eq!(
            d3d12_backend::select_fallback_present_queue(&[q1], 0, 0),
            Some((q1, "only_direct_queue"))
        );
        assert_eq!(
            d3d12_backend::select_fallback_present_queue(&[q1, q2], q1, q2),
            Some((q1, "presenting_thread")),
            "presenting thread queue takes precedence over global queue when available"
        );
        // Dedicated present thread (e.g. larp-amd FSR3): thread_last == 0, >=2 DIRECT queues.
        assert_eq!(
            d3d12_backend::select_fallback_present_queue(&[q1, q2], 0, q2),
            Some((q2, "last_global_direct_queue")),
            "multi-queue dedicated present thread must fall back to last confirmed DIRECT queue"
        );
        // Presenting thread last submitted on a non-DIRECT (COPY/COMPUTE) queue.
        assert_eq!(
            d3d12_backend::select_fallback_present_queue(&[q1, q2], 0xDEAD_BEEF, q1),
            Some((q1, "last_global_direct_queue")),
            "non-DIRECT submit on presenting thread must fall back to last confirmed DIRECT queue"
        );
        assert_eq!(
            d3d12_backend::select_fallback_present_queue(&[q1, q2], 0, 0xDEAD_BEEF),
            None,
            "unknown global queue not in device DIRECT candidates must not be selected"
        );
    }
}

#[cfg(test)]
mod nui_emergency_release_tests {
    use std::sync::atomic::Ordering;

    use super::{
        NUI_HAS_FOCUS, drain_pending_commands, overlay_state_lock, request_emergency_nui_release,
        set_nui_focus_state,
    };
    use crate::overlay_ui::OverlayCommand;

    #[test]
    fn repeated_frame_updates_keep_the_selected_host_when_webview_changes() {
        use americasm_nui::{FallbackRenderMode, HostRuntimeEnv, ProtonFallbackBridge};
        // An environment re-probe here would choose the process hosting
        // the tests instead of the host selected at overlay initialisation.
        let other = match super::detect_host_runtime_env() {
            HostRuntimeEnv::NativeWindows => HostRuntimeEnv::ProtonSteamDeck,
            _ => HostRuntimeEnv::NativeWindows,
        };
        let mut bridge = ProtonFallbackBridge::new(other, false);
        super::update_webview_mode(&mut bridge, true);
        assert_eq!(bridge.mode(), FallbackRenderMode::WebView2DirectComposition);
        assert_eq!(bridge.host_env(), other);
        super::update_webview_mode(&mut bridge, false);
        assert_eq!(bridge.host_env(), other);
        assert_eq!(
            bridge.mode(),
            americasm_nui::select_fallback_render_mode(other, false)
        );
    }

    static OVERLAY_TEST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn fivem_chat_messages_and_suggestions_use_the_overlay() {
        use americasm_proto::PlayerId;
        use americasm_scripting::{ScriptValue, encode_script_args};
        use crate::command_palette::{PermissionSnapshot, suggest_for_chat_input};

        let _serial = OVERLAY_TEST_SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        let mut manager = crate::client_resources::ClientResourceManager::new();
        let message = ScriptValue::Map([("args".into(), ScriptValue::Array(vec![
            ScriptValue::Str("Guide".into()), ScriptValue::Str("Welcome".into()),
        ]))].into());
        let payload = encode_script_args(&[message]).unwrap();
        manager.dispatch_server_net_event(PlayerId(3), "chat:addMessage", &payload);
        manager.dispatch_server_net_event(PlayerId::SERVER, "chat:addMessage", &payload);
        let command = ScriptValue::Str("/example36".into());
        manager.dispatch_server_net_event(PlayerId::SERVER, "chat:addSuggestion",
            &encode_script_args(&[command.clone(), ScriptValue::Str("Test help".into())]).unwrap());
        let suggestions = || {
            let mut state = overlay_state_lock().lock().unwrap();
            state.drain_messages();
            suggest_for_chat_input(&state.ui.command_catalog, &PermissionSnapshot::player(),
                &Default::default(), &Default::default(), "/example36", 5)
        };
        let shown = suggestions();
        let lines = {
            let mut state = overlay_state_lock().lock().unwrap();
            let history = &mut state.ui.chat_history;
            let previous = history.len();
            history.retain(|line| line != "Guide: Welcome");
            previous - history.len()
        };
        manager.dispatch_server_net_event(PlayerId::SERVER, "chat:removeSuggestion",
            &encode_script_args(&[command]).unwrap());
        assert_eq!(lines, 1);
        assert!(shown.iter().any(|entry| entry.detail == "Test help"));
        assert!(suggestions().is_empty());
    }

    #[test]
    fn chat_and_toast_survive_a_busy_present_thread_once() {
        let _serial = OVERLAY_TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let held = overlay_state_lock().lock().expect("overlay lock");
        super::push_incoming_chat("test chat during rasterization".into());
        super::push_toast("test toast during rasterization".into());
        drop(held);
        for _ in 0..2 {
            super::update_hud_snapshot(Default::default());
        }
        let mut st = overlay_state_lock().lock().expect("overlay lock");
        let before = (st.ui.chat_history.len(), st.ui.toasts.len());
        st.ui
            .chat_history
            .retain(|line| line != "test chat during rasterization");
        st.ui
            .toasts
            .retain(|(notice, _)| notice.body != "test toast during rasterization");
        let delivered = (
            before.0 - st.ui.chat_history.len(),
            before.1 - st.ui.toasts.len(),
        );
        drop(st);
        assert_eq!(delivered, (1, 1));
    }

    #[test]
    fn nui_05_shift_esc_survives_overlay_lock_contention() {
        let _serial = OVERLAY_TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        set_nui_focus_state(true, true, false);
        // Simulate the Present thread rasterizing while Shift+Esc arrives.
        let held = overlay_state_lock().lock().expect("overlay lock");
        request_emergency_nui_release();
        assert!(!NUI_HAS_FOCUS.load(Ordering::Acquire));
        let cmds = drain_pending_commands(); // try_lock fails: this thread holds the lock
        drop(held);
        assert!(cmds.contains(&OverlayCommand::EmergencyReleaseNuiFocus));
        // Delivered exactly once.
        assert!(!drain_pending_commands().contains(&OverlayCommand::EmergencyReleaseNuiFocus));
    }

    #[test]
    fn creator_open_and_input_capture_flags_never_flap_under_present_lock_contention() {
        let _serial = OVERLAY_TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        super::notify_entered_world();
        super::notify_character_required("TestChar");
        assert!(super::is_creator_open());
        assert!(super::is_overlay_capturing_input());

        // Hold `overlay_state_lock()` like the D3D12 Present thread rasterizing a dirty frame.
        let held = overlay_state_lock().lock().expect("overlay lock");
        assert!(
            super::is_creator_open(),
            "is_creator_open must stay true under Present lock contention"
        );
        assert!(
            super::is_overlay_capturing_input(),
            "is_overlay_capturing_input must stay true under Present lock contention"
        );
        drop(held);

        super::notify_character_ready();
        assert!(!super::is_creator_open());
    }

    #[test]
    fn f03_f07_streamer_privacy_never_fails_open_and_commands_survive_present_lock_contention() {
        use crate::notification_center::{NotificationRequest, ScriptNotificationCommand};
        use crate::streamer_mode::{SensitiveUiKind, StreamerScriptCommand};
        use americasm_resources::manifest::NuiPrivacyClass;

        let _serial = OVERLAY_TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        super::notify_entered_world();

        // Register Safe, Unclassified, and Sensitive NUI resources.
        super::register_nui_resource_privacy("hud-speedo-locktest", NuiPrivacyClass::Safe);
        super::register_nui_resource_privacy("legacy-phone-locktest", NuiPrivacyClass::Unclassified);
        super::register_nui_resource_privacy("bank-panel-locktest", NuiPrivacyClass::Sensitive);

        // Hold `overlay_state_lock()` like D3D12 `Present()` rasterizing a dirty frame!
        let held = overlay_state_lock().lock().expect("overlay lock");

        // 1. Enable Streamer Mode + register sensitive UI + push F03 notice WHILE lock is held.
        super::apply_streamer_command(StreamerScriptCommand::SetEnabled(true));
        super::apply_streamer_command(StreamerScriptCommand::RegisterSensitiveUi {
            resource: "bank-panel-locktest".to_owned(),
            element_id: "account-number".to_owned(),
            kind: SensitiveUiKind::PersonalIdentifier,
            fallback_label: "Hidden Account".to_owned(),
        });
        super::apply_notification_command(ScriptNotificationCommand::Push(NotificationRequest {
            resource: "jobs-locktest".to_owned(),
            title: "Dispatch".to_owned(),
            body: "Contention-safe notification delivery".to_owned(),
            category: crate::notification_center::NotificationCategory::default(),
            channel_hint: None,
            priority: crate::notification_center::NotificationPriority::Normal,
            scope: crate::notification_center::NotificationScope::ServerSession,
            sensitive: false,
            group_key: None,
            duration_ms: None,
            missed_while_busy: false,
        }));

        // 2. While `overlay_state_lock()` is STILL held, privacy MUST NOT fail open!
        assert!(
            super::is_streamer_mode_enabled(),
            "is_streamer_mode_enabled must stay true under Present lock contention"
        );
        assert!(
            !super::should_hide_nui_resource("hud-speedo-locktest"),
            "Safe NUI remains visible under contention"
        );
        assert!(
            super::should_hide_nui_resource("legacy-phone-locktest"),
            "Unclassified NUI must stay hidden (fail-closed) under Present lock contention"
        );
        assert!(
            super::should_hide_nui_resource("bank-panel-locktest"),
            "Sensitive NUI must stay hidden (fail-closed) under Present lock contention"
        );
        assert!(
            super::should_hide_nui_resource("unknown-res-locktest"),
            "Unknown NUI must stay hidden (fail-closed) under Present lock contention"
        );
        drop(held);

        // 3. Next HUD update drains queued F03 + F07 commands without dropping any!
        super::update_hud_snapshot(Default::default());
        {
            let st = overlay_state_lock().lock().expect("overlay lock");
            assert!(st.ui.streamer_mode.is_enabled());
            assert!(
                st.ui.streamer_mode.sensitive_ui_count() >= 1,
                "queued RegisterSensitiveUi command must survive Present lock contention"
            );
            assert!(
                st.ui
                    .notification_center
                    .entries()
                    .iter()
                    .any(|e| e.body == "Contention-safe notification delivery"),
                "queued F03 notification command must survive Present lock contention"
            );
        }

        // 4. Turning Streamer Mode off restores normal visibility cleanly (clean up global state).
        super::apply_streamer_command(StreamerScriptCommand::SetEnabled(false));
        assert!(!super::is_streamer_mode_enabled());
        assert!(!super::should_hide_nui_resource("legacy-phone-locktest"));
        assert!(!super::should_hide_nui_resource("bank-panel-locktest"));
    }

    #[test]
    fn m3_35_01_rendered_frame_readiness_stays_false_until_composited_and_resets_on_uninstall() {
        let _serial = OVERLAY_TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let prev_hooks = super::OVERLAY_HOOKS_INSTALLED.load(Ordering::Acquire);
        let prev_rendered = super::OVERLAY_FRAME_RENDERED.load(Ordering::Acquire);

        // Hooks installed alone MUST NOT claim an overlay frame has rendered (Issue #35 root cause).
        super::clear_overlay_frame_rendered();
        super::OVERLAY_HOOKS_INSTALLED.store(true, Ordering::Release);
        assert!(super::is_overlay_active());
        assert!(!super::has_rendered_overlay_frame());
        assert!(!super::is_overlay_rendering_ready());

        // First real composited frame flips readiness true.
        super::mark_overlay_frame_rendered();
        assert!(super::has_rendered_overlay_frame());
        assert!(super::is_overlay_rendering_ready());

        // Teardown resets both hook state and rendered-frame readiness cleanly.
        super::uninstall_overlay_hooks();
        assert!(!super::is_overlay_active());
        assert!(!super::has_rendered_overlay_frame());
        assert!(!super::is_overlay_rendering_ready());

        super::OVERLAY_HOOKS_INSTALLED.store(prev_hooks, Ordering::Release);
        super::OVERLAY_FRAME_RENDERED.store(prev_rendered, Ordering::Release);
    }
}

/// Pure, deterministic GPU frame-slot and retired-resource lifecycle tracker (U06).
///
/// Decoupled from Win32/COM handles so nonblocking Present slot skips, failed fence signals,
/// resize-under-load slot preservation, retired upload/texture/allocator lifetime, and confirmed
/// device-loss reclamation are thoroughly unit-tested without a live GPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotPollDecision {
    /// Slot's previous GPU work has completed; safe to reset allocator & overwrite upload buffer.
    Ready,
    /// Slot is still in flight on the GPU; skip this Present nonblockingly (zero blocking wait).
    BusySkip,
    /// A prior submission failed `queue.Signal`; recover by signaling a new fence first.
    NeedsSignalRecovery,
    /// Slot index out of range.
    InvalidSlot,
}

struct GpuSlotTracker<T> {
    slot_fences: Vec<u64>,
    last_submitted_fence: u64,
    unsignaled_submit: bool,
    retired: Vec<(Option<u64>, T)>,
    skipped_busy_frames: u64,
}

impl<T> GpuSlotTracker<T> {
    fn new(slot_count: usize) -> Self {
        Self {
            slot_fences: vec![0; slot_count],
            last_submitted_fence: 0,
            unsignaled_submit: false,
            retired: Vec::new(),
            skipped_busy_frames: 0,
        }
    }

    fn ensure_slots(&mut self, slot_count: usize) {
        if self.slot_fences.len() < slot_count {
            self.slot_fences.resize(slot_count, 0);
        }
    }

    fn slot_fence(&self, slot_idx: usize) -> Option<u64> {
        self.slot_fences.get(slot_idx).copied()
    }

    fn last_submitted_fence(&self) -> u64 {
        self.last_submitted_fence
    }

    fn unsignaled_submit(&self) -> bool {
        self.unsignaled_submit
    }

    #[cfg(test)]
    fn retired_len(&self) -> usize {
        self.retired.len()
    }

    #[cfg(test)]
    fn skipped_busy_frames(&self) -> u64 {
        self.skipped_busy_frames
    }

    fn next_fence_value(&mut self) -> u64 {
        let next = self.last_submitted_fence.wrapping_add(1);
        if next == 0 { 1 } else { next }
    }

    fn record_submit_signaled(&mut self, slot_idx: usize, fence_val: u64) {
        self.last_submitted_fence = fence_val;
        if let Some(slot) = self.slot_fences.get_mut(slot_idx) {
            *slot = fence_val;
        }
    }

    fn record_submit_signal_failed(&mut self) {
        self.unsignaled_submit = true;
    }

    fn record_signal_recovered(&mut self, recovery_fence: u64) {
        self.last_submitted_fence = recovery_fence;
        self.slot_fences.fill(recovery_fence);
        for (fence_opt, _) in &mut self.retired {
            if fence_opt.is_none() {
                *fence_opt = Some(recovery_fence);
            }
        }
        self.unsignaled_submit = false;
    }

    fn reap_retired(&mut self, completed_fence: u64, device_removed: bool) -> usize {
        let before = self.retired.len();
        if device_removed || completed_fence == u64::MAX {
            self.retired.clear();
            self.slot_fences.fill(0);
            self.unsignaled_submit = false;
            return before;
        }
        self.retired
            .retain(|(fence_opt, _)| fence_opt.is_none_or(|f| completed_fence < f));
        before.saturating_sub(self.retired.len())
    }

    fn forget_retired(&mut self) {
        std::mem::forget(std::mem::take(&mut self.retired));
    }

    fn poll_slot_nonblocking(
        &mut self,
        slot_idx: usize,
        completed_fence: u64,
        device_removed: bool,
    ) -> SlotPollDecision {
        let _ = self.reap_retired(completed_fence, device_removed);
        if self.unsignaled_submit {
            return SlotPollDecision::NeedsSignalRecovery;
        }
        let Some(&pending) = self.slot_fences.get(slot_idx) else {
            return SlotPollDecision::InvalidSlot;
        };
        if completed_fence < pending {
            self.skipped_busy_frames = self.skipped_busy_frames.saturating_add(1);
            return SlotPollDecision::BusySkip;
        }
        SlotPollDecision::Ready
    }

    fn on_resize(&mut self, completed_fence: u64, device_removed: bool) -> bool {
        let _ = self.reap_retired(completed_fence, device_removed);
        let idle = device_removed
            || completed_fence == u64::MAX
            || (!self.unsignaled_submit && completed_fence >= self.last_submitted_fence);
        if idle {
            self.slot_fences.fill(0);
        }
        idle
    }

    fn retire_resources(&mut self, res: T, completed_fence: u64, device_removed: bool) {
        let _ = self.reap_retired(completed_fence, device_removed);
        let idle = device_removed
            || completed_fence == u64::MAX
            || (!self.unsignaled_submit && completed_fence >= self.last_submitted_fence);
        if idle {
            drop(res);
        } else if self.unsignaled_submit {
            self.retired.push((None, res));
        } else {
            self.retired.push((Some(self.last_submitted_fence), res));
        }
    }

    fn has_in_flight_work(&self, completed_fence: u64) -> bool {
        self.unsignaled_submit || completed_fence < self.last_submitted_fence || !self.retired.is_empty()
    }
}

#[cfg(test)]
mod u06_gpu_slot_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{GpuSlotTracker, SlotPollDecision};

    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn u06_failed_resize_drain_must_not_clear_in_flight_slot_fences() {
        let mut tracker: GpuSlotTracker<()> = GpuSlotTracker::new(3);
        let f1 = tracker.next_fence_value();
        tracker.record_submit_signaled(0, f1);
        let f2 = tracker.next_fence_value();
        tracker.record_submit_signaled(1, f2);

        // GPU has not completed f1 or f2 when ResizeBuffers fires.
        let idle = tracker.on_resize(0, false);
        assert!(!idle);
        // Slot 0 and 1 MUST stay protected (nonblocking skip) until GPU completes their fences!
        assert_eq!(tracker.slot_fence(0), Some(f1));
        assert_eq!(tracker.slot_fence(1), Some(f2));
        assert_eq!(
            tracker.poll_slot_nonblocking(0, 0, false),
            SlotPollDecision::BusySkip
        );
        assert_eq!(tracker.skipped_busy_frames(), 1);
        // Once GPU reaches f1, slot 0 becomes ready while slot 1 stays busy.
        assert_eq!(
            tracker.poll_slot_nonblocking(0, f1, false),
            SlotPollDecision::Ready
        );
        assert_eq!(
            tracker.poll_slot_nonblocking(1, f1, false),
            SlotPollDecision::BusySkip
        );
    }

    #[test]
    fn u06_retired_uploads_and_textures_wait_until_gpu_completion_or_device_loss() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut tracker = GpuSlotTracker::new(2);
        let f1 = tracker.next_fence_value();
        tracker.record_submit_signaled(0, f1);

        // Resize while GPU is still at fence 0: old upload/texture batch MUST stay alive!
        tracker.retire_resources(DropCounter(Arc::clone(&drops)), 0, false);
        assert_eq!(drops.load(Ordering::SeqCst), 0, "must not drop while GPU still reading");
        assert_eq!(tracker.retired_len(), 1);

        // Still at fence 0: stays retired.
        assert_eq!(tracker.reap_retired(0, false), 0);
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        // GPU completes f1: retired batch is now safely reclaimed!
        assert_eq!(tracker.reap_retired(f1, false), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(tracker.retired_len(), 0);
    }

    #[test]
    fn u06_failed_signal_keeps_retired_resources_alive_until_recovery_fence_completes() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut tracker = GpuSlotTracker::new(2);
        let f1 = tracker.next_fence_value();
        tracker.record_submit_signaled(0, f1);
        // Next frame executed on GPU, but queue.Signal failed!
        tracker.record_submit_signal_failed();

        // Resize happens while unsignaled submit is pending.
        assert!(!tracker.on_resize(f1, false));
        tracker.retire_resources(DropCounter(Arc::clone(&drops)), f1, false);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert_eq!(
            tracker.poll_slot_nonblocking(0, f1, false),
            SlotPollDecision::NeedsSignalRecovery
        );

        // Recovery signals f2: retired batch becomes bound to f2 and STILL cannot drop at f1!
        let f2 = tracker.next_fence_value();
        tracker.record_signal_recovered(f2);
        assert_eq!(tracker.reap_retired(f1, false), 0);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert_eq!(
            tracker.poll_slot_nonblocking(0, f1, false),
            SlotPollDecision::BusySkip
        );

        // Once GPU reaches f2, retired batch is reclaimed and slot 0 is ready!
        assert_eq!(
            tracker.poll_slot_nonblocking(0, f2, false),
            SlotPollDecision::Ready
        );
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn u06_confirmed_device_loss_reclaims_retired_resources_immediately() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut tracker = GpuSlotTracker::new(2);
        let f1 = tracker.next_fence_value();
        tracker.record_submit_signaled(0, f1);
        tracker.record_submit_signal_failed();
        tracker.retire_resources(DropCounter(Arc::clone(&drops)), 0, false);
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        // Confirmed device loss (TDR / DXGI_ERROR_DEVICE_REMOVED) frees retired resources.
        assert_eq!(tracker.reap_retired(0, true), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(!tracker.unsignaled_submit());
    }
}

/// The overlay's upload buffers, used in turn, each with the fence value the GPU must pass
/// before the CPU may write it again (`0`: free).
///
/// The ring moves only on frames that upload, so the many frames that only blend never touch
/// it, and it is independent of the swapchain's backbuffer index.
#[derive(Debug, Default)]
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
struct FenceRing {
    values: Vec<u64>,
    next: usize,
}

#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
impl FenceRing {
    fn new(len: usize) -> Self {
        Self {
            values: vec![0; len],
            next: 0,
        }
    }

    /// The slot the next upload writes.
    fn current(&self) -> usize {
        self.next.checked_rem(self.values.len()).unwrap_or(0)
    }

    /// `true` when the current slot may be written: the GPU passed its last fence.
    fn current_free(&self, completed_fence: u64) -> bool {
        self.values
            .get(self.current())
            .is_some_and(|&pending| completed_fence >= pending)
    }

    /// The current slot was submitted with `fence_value`: move on to the next one.
    fn commit(&mut self, fence_value: u64) {
        let cur = self.current();
        if let Some(v) = self.values.get_mut(cur) {
            *v = fence_value;
            self.next = (cur + 1) % self.values.len();
        }
    }

    /// Every slot waits for `fence_value` (after a recovered fence signal).
    fn fill(&mut self, fence_value: u64) {
        self.values.fill(fence_value);
    }
}

/// Command allocator slot for the `submit`-th overlay submit: the overlay's own counter, not
/// the backbuffer index, so a slot comes back only after `alloc_count` submits.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
fn alloc_slot(submit: usize, alloc_count: usize) -> Option<usize> {
    submit.checked_rem(alloc_count)
}

#[cfg(test)]
mod fence_ring_tests {
    use super::{FenceRing, alloc_slot};

    #[test]
    fn upload_ring_walks_only_on_commit_and_wraps() {
        let mut ring = FenceRing::new(3);
        assert_eq!(ring.current(), 0);
        assert!(ring.current_free(0));
        // A frame that uploads nothing does not move the ring.
        assert_eq!(ring.current(), 0);
        ring.commit(5);
        assert_eq!(ring.current(), 1);
        ring.commit(6);
        ring.commit(7);
        // Back at slot 0, which waits for fence 5.
        assert_eq!(ring.current(), 0);
        assert!(!ring.current_free(4));
        assert!(ring.current_free(5));
        ring.commit(8);
        assert_eq!(ring.current(), 1);
        assert!(!ring.current_free(5));
        assert!(ring.current_free(6));
    }

    #[test]
    fn recovered_signal_makes_every_upload_slot_wait_for_it() {
        let mut ring = FenceRing::new(2);
        ring.commit(3);
        ring.fill(9);
        assert!(!ring.current_free(8));
        assert!(ring.current_free(9));
    }

    #[test]
    fn empty_ring_is_never_free_and_never_panics() {
        let mut ring = FenceRing::new(0);
        assert_eq!(ring.current(), 0);
        assert!(!ring.current_free(u64::MAX));
        ring.commit(1);
        assert_eq!(ring.current(), 0);
    }

    #[test]
    fn alloc_slots_cycle_through_the_whole_ring() {
        let slots: Vec<_> = (0..7).filter_map(|i| alloc_slot(i, 5)).collect();
        assert_eq!(slots, [0, 1, 2, 3, 4, 0, 1]);
        assert_eq!(alloc_slot(3, 0), None);
    }
}

/// Swapchain + window identity used to bind the compositor to the actual game chain (U05).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SwapchainIdentity {
    swapchain_raw: usize,
    hwnd: isize,
    device_raw: usize,
    rtv_format: u32,
    buffer_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PresentChainAction {
    /// Same bound swapchain and compatible format/device/buffer count.
    KeepCompositor,
    /// Initial bind, format/buffer-count change, or main chain replacement -> rebuild compositor.
    RebuildCompositor,
    /// Unrelated secondary swapchain on another live window -> ignore completely.
    IgnoreSecondary,
}

#[derive(Default)]
struct SwapchainBindingTracker {
    bound: Option<SwapchainIdentity>,
}

impl SwapchainBindingTracker {
    #[cfg(test)]
    fn bound(&self) -> Option<SwapchainIdentity> {
        self.bound
    }

    fn clear(&mut self) {
        self.bound = None;
    }

    fn on_present(
        &mut self,
        id: SwapchainIdentity,
        bound_hwnd_still_valid: impl FnOnce(isize) -> bool,
    ) -> PresentChainAction {
        if id.swapchain_raw == 0 || id.hwnd == 0 {
            return PresentChainAction::IgnoreSecondary;
        }
        match self.bound {
            None => {
                self.bound = Some(id);
                PresentChainAction::RebuildCompositor
            }
            Some(prev) if prev.swapchain_raw == id.swapchain_raw && prev.hwnd == id.hwnd => {
                if prev == id {
                    PresentChainAction::KeepCompositor
                } else {
                    self.bound = Some(id);
                    PresentChainAction::RebuildCompositor
                }
            }
            Some(prev) if prev.hwnd == id.hwnd => {
                // Main swapchain replaced on the same game window: rebind & rebuild compositor.
                self.bound = Some(id);
                PresentChainAction::RebuildCompositor
            }
            Some(prev) => {
                if bound_hwnd_still_valid(prev.hwnd) {
                    PresentChainAction::IgnoreSecondary
                } else {
                    self.bound = Some(id);
                    PresentChainAction::RebuildCompositor
                }
            }
        }
    }

    fn should_handle_resize(&self, swapchain_raw: usize) -> bool {
        self.bound
            .is_some_and(|b| b.swapchain_raw == swapchain_raw)
    }
}

/// Immutable, revisioned HUD snapshot selector (U07).
enum RenderHudRef<'a> {
    Borrowed(&'a InWorldHudSnapshot),
    Owned(Box<InWorldHudSnapshot>),
}

impl RenderHudRef<'_> {
    fn as_ref(&self) -> &InWorldHudSnapshot {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s,
        }
    }

    #[cfg(test)]
    fn is_borrowed(&self) -> bool {
        matches!(self, Self::Borrowed(_))
    }
}

fn select_render_hud<'a>(
    snapshot: &'a InWorldHudSnapshot,
    measured_fps: u32,
    live_cam: Option<CameraProjectionSnapshot>,
    passive_throttled: bool,
) -> Option<RenderHudRef<'a>> {
    if passive_throttled {
        return None;
    }
    if snapshot.fps == measured_fps && live_cam.is_none() {
        return Some(RenderHudRef::Borrowed(snapshot));
    }
    let mut owned = snapshot.clone();
    owned.fps = measured_fps;
    if let Some(cam) = live_cam {
        owned.camera = Some(cam);
    }
    Some(RenderHudRef::Owned(Box::new(owned)))
}

#[cfg(test)]
mod u05_u07_tests {
    use super::{
        InWorldHudSnapshot, PresentChainAction, SwapchainBindingTracker, SwapchainIdentity,
        overlay_state_lock, select_render_hud, update_hud_snapshot,
    };

    #[test]
    fn u05_secondary_equal_format_swapchain_is_ignored_while_main_window_live() {
        let mut tracker = SwapchainBindingTracker::default();
        let main_chain = SwapchainIdentity {
            swapchain_raw: 0x1000,
            hwnd: 0xA001,
            device_raw: 0xDEAD,
            rtv_format: 28,
            buffer_count: 3,
        };
        assert_eq!(
            tracker.on_present(main_chain, |_| true),
            PresentChainAction::RebuildCompositor
        );
        assert_eq!(tracker.bound(), Some(main_chain));

        // Secondary equal-device, equal-format, equal-buffer-count swapchain on another window.
        let secondary = SwapchainIdentity {
            swapchain_raw: 0x2000,
            hwnd: 0xB002,
            device_raw: 0xDEAD,
            rtv_format: 28,
            buffer_count: 3,
        };
        assert_eq!(
            tracker.on_present(secondary, |h| h == 0xA001),
            PresentChainAction::IgnoreSecondary
        );
        assert_eq!(tracker.bound(), Some(main_chain));
        assert!(!tracker.should_handle_resize(secondary.swapchain_raw));
        assert!(tracker.should_handle_resize(main_chain.swapchain_raw));
    }

    #[test]
    fn u05_recreating_main_swapchain_on_same_window_rebuilds_compositor() {
        let mut tracker = SwapchainBindingTracker::default();
        let main1 = SwapchainIdentity {
            swapchain_raw: 0x1000,
            hwnd: 0xA001,
            device_raw: 0xDEAD,
            rtv_format: 28,
            buffer_count: 3,
        };
        assert_eq!(
            tracker.on_present(main1, |_| true),
            PresentChainAction::RebuildCompositor
        );
        assert_eq!(
            tracker.on_present(main1, |_| true),
            PresentChainAction::KeepCompositor
        );

        // Recreated main swapchain on the SAME HWND with identical device/format/buffer count!
        let main2 = SwapchainIdentity {
            swapchain_raw: 0x3000,
            ..main1
        };
        assert_eq!(
            tracker.on_present(main2, |_| true),
            PresentChainAction::RebuildCompositor
        );
        assert_eq!(tracker.bound(), Some(main2));
        assert!(!tracker.should_handle_resize(main1.swapchain_raw));
        assert!(tracker.should_handle_resize(main2.swapchain_raw));
    }

    #[test]
    fn u05_dead_main_window_allows_rebinding_to_new_game_window() {
        let mut tracker = SwapchainBindingTracker::default();
        let old = SwapchainIdentity {
            swapchain_raw: 0x1000,
            hwnd: 0xA001,
            device_raw: 0xDEAD,
            rtv_format: 28,
            buffer_count: 3,
        };
        assert_eq!(
            tracker.on_present(old, |_| true),
            PresentChainAction::RebuildCompositor
        );
        let replacement = SwapchainIdentity {
            swapchain_raw: 0x4000,
            hwnd: 0xC003,
            device_raw: 0xDEAD,
            rtv_format: 28,
            buffer_count: 3,
        };
        // Previous HWND is no longer valid -> rebind to the new window's chain.
        assert_eq!(
            tracker.on_present(replacement, |_| false),
            PresentChainAction::RebuildCompositor
        );
        assert_eq!(tracker.bound(), Some(replacement));
    }

    #[test]
    fn u07_passive_throttled_and_static_frames_avoid_cloning_hud_snapshot() {
        let snap = InWorldHudSnapshot {
            fps: 60,
            server_name: "Leonida RP".to_owned(),
            ..Default::default()
        };

        // Throttled passive frame must skip before copying anything.
        assert!(select_render_hud(&snap, 60, None, true).is_none());

        // Static unthrottled frame with unchanged fps & no live_cam must borrow with zero clone!
        let selected = select_render_hud(&snap, 60, None, false).expect("render hud");
        assert!(
            selected.is_borrowed(),
            "static HUD snapshot should be borrowed without deep cloning"
        );
        assert_eq!(selected.as_ref().server_name, "Leonida RP");
    }

    #[test]
    fn u07_hud_snapshot_publish_survives_overlay_state_lock_contention() {
        let held = overlay_state_lock().lock().expect("overlay lock");
        let snap = InWorldHudSnapshot {
            server_name: "u07-contention-test".to_owned(),
            rtt_ms: 42,
            ..Default::default()
        };
        update_hud_snapshot(snap);
        let published = super::latest_hud_snapshot();
        drop(held);
        assert_eq!(published.server_name, "u07-contention-test");
        assert_eq!(published.rtt_ms, 42);
    }
}
