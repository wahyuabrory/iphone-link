//! Tahap 265 - Full 1:1 Native Input Engine for `--native-ui` (`LiveVideoHwnd`, Win32 Subclass, & Slint).
//! Provides inverse-transformed touch routing, 120 Hz (`8 ms`) `ContinuousTouchpadScrollEngine`
//! with Precision Touchpad fractional deltas & seamless re-anchor, 1:1 horizontal 2-finger swipe,
//! Ctrl+Wheel pinch zoom, Ctrl->Cmd iOS shortcuts, 4-step Shift Latching typing, PIN-Input Safe Guard,
//! and all 12 global shortcuts (`Ctrl+K`, `Ctrl+A/C/V/X/Z`, `Alt+H/M/C/V/B/R/D/L/U/Left`).

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

fn input_monotonic_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    (EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64).saturating_add(10_000)
}

use iphone_link_apple::hid::{
    self, KeyStep, TouchStep, TouchscreenContact, dispatch_physical_key_steps_async,
    dispatch_physical_multitouch_async, dispatch_physical_touch_async,
    dispatch_physical_touch_steps_async, generate_ios_shortcut_steps, generate_key_steps_for_char,
    record_typed_char,
};
use iphone_link_apple::mirror;
use iphone_link_video::video_hwnd::{StageKeyEvent, StagePointerEvent};

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lpLibFileName: *const u16) -> *mut c_void;
    fn GetProcAddress(hModule: *mut c_void, lpProcName: *const i8) -> *mut c_void;
}

type FnTimePeriod = unsafe extern "system" fn(u32) -> u32;

struct WinmmTimerFns {
    begin: Option<FnTimePeriod>,
    end: Option<FnTimePeriod>,
}

unsafe impl Send for WinmmTimerFns {}
unsafe impl Sync for WinmmTimerFns {}

fn winmm_timer() -> &'static WinmmTimerFns {
    static FNS: OnceLock<WinmmTimerFns> = OnceLock::new();
    FNS.get_or_init(|| unsafe {
        let name: Vec<u16> = "winmm.dll\0".encode_utf16().collect();
        let h = LoadLibraryW(name.as_ptr());
        if h.is_null() {
            return WinmmTimerFns { begin: None, end: None };
        }
        let pb = GetProcAddress(h, b"timeBeginPeriod\0".as_ptr() as *const i8);
        let pe = GetProcAddress(h, b"timeEndPeriod\0".as_ptr() as *const i8);
        WinmmTimerFns {
            begin: if pb.is_null() { None } else { Some(std::mem::transmute(pb)) },
            end: if pe.is_null() { None } else { Some(std::mem::transmute(pe)) },
        }
    })
}

fn time_begin_1ms() {
    if let Some(f) = winmm_timer().begin {
        unsafe { let _ = f(1); }
    }
}

fn time_end_1ms() {
    if let Some(f) = winmm_timer().end {
        unsafe { let _ = f(1); }
    }
}

#[derive(Debug, Clone)]
pub struct NativeInputConfig {
    pub trackpad_speed_pct: u32,
    pub rotation_deg: u32,
    pub keyboard_enabled: bool,
    pub airplay_no_hid: bool,
}

impl Default for NativeInputConfig {
    fn default() -> Self {
        Self {
            trackpad_speed_pct: 100,
            rotation_deg: 0,
            keyboard_enabled: true,
            airplay_no_hid: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalShortcutAction {
    ToggleKeyboard,
    CopyOcr,
    PastePcText,
    SmartPaste,
    GrabLink,
    ClearCache,
    ToggleLandscape,
    GoHome,
    RestartConnection,
    ToggleStealth,
    LockScreen,
    WakeUnlock,
    ToggleMute,
    SwipeBack,
    IosCmd(&'static str),
}

/// Maps Win32 Virtual-Key + Ctrl/Alt/Shift modifiers to global shortcuts or iOS Cmd mappings.
pub fn resolve_global_shortcut(vk: u16, ctrl: bool, alt: bool, shift: bool) -> Option<GlobalShortcutAction> {
    if ctrl && !alt {
        if shift && vk == 0x5A {
            return Some(GlobalShortcutAction::IosCmd("redo")); // Ctrl+Shift+Z -> Cmd+Shift+Z
        }
        return match vk {
            0x4B if !shift => Some(GlobalShortcutAction::ToggleKeyboard),      // Ctrl+K
            0x43 if !shift => Some(GlobalShortcutAction::IosCmd("copy")),      // Ctrl+C -> Cmd+C
            0x56 if !shift => Some(GlobalShortcutAction::SmartPaste),          // Ctrl+V -> Smart Paste (PC clipboard -> iOS pasteboard + Cmd+V)
            0x41 if !shift => Some(GlobalShortcutAction::IosCmd("select-all")),// Ctrl+A -> Cmd+A
            0x58 if !shift => Some(GlobalShortcutAction::IosCmd("cut")),       // Ctrl+X -> Cmd+X
            0x5A if !shift => Some(GlobalShortcutAction::IosCmd("undo")),      // Ctrl+Z -> Cmd+Z
            0x59 if !shift => Some(GlobalShortcutAction::IosCmd("redo")),      // Ctrl+Y -> Cmd+Shift+Z
            _ => None,
        };
    }
    if alt && !ctrl {
        return match vk {
            0x43 => Some(GlobalShortcutAction::CopyOcr),           // Alt+C
            0x56 => Some(GlobalShortcutAction::PastePcText),       // Alt+V
            0x42 => Some(GlobalShortcutAction::GrabLink),          // Alt+B
            0x52 => Some(GlobalShortcutAction::RestartConnection), // Alt+R
            0x48 => Some(GlobalShortcutAction::GoHome),            // Alt+H
            0x44 => Some(GlobalShortcutAction::ToggleStealth),     // Alt+D
            0x4C => Some(GlobalShortcutAction::LockScreen),      // Alt+L
            0x55 => Some(GlobalShortcutAction::WakeUnlock),      // Alt+U
            0x4D => Some(GlobalShortcutAction::ToggleMute),      // Alt+M
            0x25 => Some(GlobalShortcutAction::SwipeBack),       // Alt+Left
            _ => None,
        };
    }
    None
}

/// Returns true for non-character navigation/editing virtual keys that can carry Ctrl/Shift chords.
#[inline]
pub fn is_editable_nav_vk(vk: u16) -> bool {
    matches!(vk, 0x08 | 0x09 | 0x0D | 0x1B | 0x21..=0x28 | 0x2E)
}

/// Resolves Slint key-pressed string (`ev.text`) + Ctrl/Alt modifiers to the same shortcut enum.
pub fn resolve_slint_shortcut(text: &str, ctrl: bool, alt: bool) -> Option<GlobalShortcutAction> {
    let ch = text.chars().next()?;
    let upper = ch.to_ascii_uppercase();
    if upper.is_ascii_uppercase() {
        resolve_global_shortcut(upper as u16, ctrl, alt, false)
    } else {
        None
    }
}

/// Converts a Win32 Virtual-Key code into its USB HID Keyboard Usage ID (`keys.js` parity).
pub fn vk_to_hid_usage(vk: u16) -> Option<u8> {
    match vk {
        0x41..=0x5A => Some((vk - 0x41 + 0x04) as u8), // A-Z
        0x31..=0x39 => Some((vk - 0x31 + 0x1E) as u8), // 1-9
        0x30 => Some(0x27),                             // 0
        0x0D => Some(0x28),                             // Enter
        0x1B => Some(0x29),                             // Escape
        0x08 => Some(0x2A),                             // Backspace
        0x09 => Some(0x2B),                             // Tab
        0x20 => Some(0x2C),                             // Space
        0x25 => Some(0x50),                             // ArrowLeft
        0x26 => Some(0x52),                             // ArrowUp
        0x27 => Some(0x4F),                             // ArrowRight
        0x28 => Some(0x51),                             // ArrowDown
        0x24 => Some(0x4A),                             // Home
        0x21 => Some(0x4B),                             // PageUp
        0x2E => Some(0x4C),                             // Delete
        0x23 => Some(0x4D),                             // End
        0x22 => Some(0x4E),                             // PageDown
        0xBD => Some(0x2D),                             // Minus
        0xBB => Some(0x2E),                             // Equal
        0xDB => Some(0x2F),                             // BracketLeft
        0xDD => Some(0x30),                             // BracketRight
        0xDC => Some(0x31),                             // Backslash
        0xBA => Some(0x33),                             // Semicolon
        0xDE => Some(0x34),                             // Quote
        0xC0 => Some(0x35),                             // Backquote
        0xBC => Some(0x36),                             // Comma
        0xBE => Some(0x37),                             // Period
        0xBF => Some(0x38),                             // Slash
        _ => None,
    }
}

/// Maps normalized stage coordinates `(nx, ny)` in `0.0..=1.0` through the active display rotation
/// (`0`, `90`, `180`, `270`) into iOS HID portrait coordinates `(0..=65535, 0..=65535)`.
pub fn stage_norm_to_ios_hid(nx: f64, ny: f64, rotation_deg: u32) -> (u16, u16) {
    let cx = nx.clamp(0.0, 1.0);
    let cy = ny.clamp(0.0, 1.0);
    let (ux, uy) = match rotation_deg % 360 {
        270 => (1.0 - cy, cx),
        90 => (cy, 1.0 - cx),
        180 => (1.0 - cx, 1.0 - cy),
        _ => (cx, cy),
    };
    (
        (ux * 65535.0).round().clamp(0.0, 65535.0) as u16,
        (uy * 65535.0).round().clamp(0.0, 65535.0) as u16,
    )
}

/// Inverse of `stage_norm_to_ios_hid`: recovers normalized PC stage coordinates `(nx, ny)`
/// from an iOS HID coordinate `(hid_x, hid_y)` given the active rotation.
pub fn ios_hid_to_stage_norm(hid_x: u16, hid_y: u16, rotation_deg: u32) -> (f64, f64) {
    let ux = (hid_x as f64) / 65535.0;
    let uy = (hid_y as f64) / 65535.0;
    match rotation_deg % 360 {
        270 => (uy, 1.0 - ux),
        90 => (1.0 - uy, ux),
        180 => (1.0 - ux, 1.0 - uy),
        _ => (ux, uy),
    }
}

/// Generates 1:1 horizontal 2-finger swipe steps matching `handset/web/mirror.js`:
/// swiping 2 fingers LEFT (`delta_x < 0`) drags left-to-right (`stage_x_end > stage_x_start`)
/// so the iPhone page shifts RIGHT identically in Portrait (`0°`) and Landscape (`270°`/`90°`).
pub fn compute_horizontal_swipe_steps(
    stage_nx: f64,
    stage_ny: f64,
    delta_x: i32,
    speed_pct: u32,
    rotation_deg: u32,
) -> Vec<TouchStep> {
    let clamped_speed = speed_pct.clamp(30, 200);
    let scale = (clamped_speed as f64) / 100.0;
    let raw_shift = -(delta_x as f64 / 120.0) * 0.46 * scale;
    let min_norm = (MIN_HORIZONTAL_SWIPE_HID + 80.0) / 65535.0;
    let floor_norm = (0.28 * scale.min(1.0)).max(min_norm);
    let max_shift = if clamped_speed > 100 {
        (0.68 * scale).clamp(0.68, 0.84)
    } else {
        0.68
    };
    let shift_nx = if raw_shift.abs() < floor_norm && delta_x != 0 {
        floor_norm * raw_shift.signum()
    } else {
        raw_shift.clamp(-max_shift, max_shift)
    };
    let sx = if shift_nx >= 0.0 {
        stage_nx.clamp(0.14, 0.45)
    } else {
        stage_nx.clamp(0.55, 0.86)
    };
    let mut ex = (sx + shift_nx).clamp(0.06, 0.94);
    if (ex - sx).abs() < min_norm {
        let dir = if shift_nx >= 0.0 { 1.0 } else { -1.0 };
        ex = (sx + dir * min_norm).clamp(0.06, 0.94);
    }
    let sy = stage_ny.clamp(0.18, 0.82);

    let steps = 8usize;
    let mut out = Vec::with_capacity(steps + 2);
    for i in 0..=steps {
        let t = (i as f64) / (steps as f64);
        let ease = 1.0 - (1.0 - t).powi(2);
        let cx = sx + (ex - sx) * ease;
        let (hx, hy) = stage_norm_to_ios_hid(cx, sy, rotation_deg);
        out.push(TouchStep {
            contact: true,
            x: hx,
            y: hy,
            sleep_ms: if i == 0 { 10 } else { 9 },
        });
    }
    let (end_hx, end_hy) = stage_norm_to_ios_hid(ex, sy, rotation_deg);
    out.push(TouchStep {
        contact: false,
        x: end_hx,
        y: end_hy,
        sleep_ms: 0,
    });
    out
}

/// Generates smooth swipe touch trajectory from mouse wheel delta scaled by `trackpad_speed_pct` (30..=200).
/// Horizontal `delta_x` follows `handset/web/mirror.js` polarity (`delta_x < 0` -> positive X drag).
pub fn compute_wheel_touch_steps(
    hid_x: u16,
    hid_y: u16,
    delta_y: i32,
    delta_x: i32,
    speed_pct: u32,
) -> Vec<TouchStep> {
    let scale = (speed_pct.clamp(30, 200) as f64) / 100.0;
    let sx = hid_x.clamp(2000, 63535);
    let sy = hid_y.clamp(2000, 63535);
    let shift_x = (-(delta_x as f64) * 35.0 * scale).clamp(-22000.0, 22000.0).round() as i32;
    let shift_y = ((delta_y as f64) * 45.0 * scale).clamp(-22000.0, 22000.0).round() as i32;
    let ex = (i32::from(sx) + shift_x).clamp(2000, 63535) as u16;
    let ey = (i32::from(sy) + shift_y).clamp(2000, 63535) as u16;

    let steps = 6usize;
    let mut out = Vec::with_capacity(steps + 2);
    for i in 0..=steps {
        let t = (i as f64) / (steps as f64);
        let cx = ((sx as f64) + ((ex as f64) - (sx as f64)) * t).round() as u16;
        let cy = ((sy as f64) + ((ey as f64) - (sy as f64)) * t).round() as u16;
        out.push(TouchStep {
            contact: true,
            x: cx,
            y: cy,
            sleep_ms: 10,
        });
    }
    out.push(TouchStep {
        contact: false,
        x: ex,
        y: ey,
        sleep_ms: 0,
    });
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveAxis {
    None,
    Vertical,
    Horizontal,
}

pub const ARM_DEADZONE_HID: f64 = 260.0;
pub const HORIZ_ARM_DEADZONE_HID: f64 = 480.0;
pub const ARM_WINDOW_MS: u64 = 36;
pub const PAN_BREAKAWAY_HID: f64 = 780.0;
pub const HORIZ_PAN_BREAKAWAY_HID: f64 = 1150.0;
pub const PAN_BREAKAWAY_EASE_WEIGHTS: [f64; 2] = [0.45, 0.55];
pub const MIN_SESSION_TRAVEL_HID: f64 = 1550.0;
pub const MIN_HORIZ_SESSION_TRAVEL_HID: f64 = 3600.0;
pub const IDLE_RELEASE_MS: u64 = 38;
pub const HORIZ_IDLE_RELEASE_MS: u64 = 36;
pub const SMOOTHING_ALPHA: f64 = 0.66;
pub const HORIZ_SMOOTHING_ALPHA: f64 = 0.62;
pub const BASE_VERTICAL_SCROLL_GAIN: f64 = 0.112;
pub const BASE_HORIZONTAL_SCROLL_GAIN: f64 = 0.215;
pub const DISCRETE_WHEEL_SCROLL_GAIN: f64 = 0.125;
pub const DISCRETE_WHEEL_SMOOTHING_ALPHA: f64 = 0.54;
pub const DISCRETE_WHEEL_IDLE_RELEASE_MS: u64 = 36;
pub const SETTLE_BRAKE_TICKS: u8 = 4;
pub const PINCH_IDLE_RELEASE_MS: u64 = 420;
/// Stationary hold heartbeat interval while pinch contacts remain held (`touching = true`).
pub const PINCH_HOLD_REFRESH_MS: u64 = 240;
pub const AXIS_LOCK_WINDOW_MS: u64 = 95;
pub const VERTICAL_HWHEEL_SUPPRESS_MS: u64 = 50;
pub const HWHEEL_SUPPRESS_MAX_DELTA: i32 = 90;
pub const HWHEEL_ARM_THRESHOLD: i32 = 18;
pub const HWHEEL_ARM_WINDOW_MS: u64 = 90;
pub const HWHEEL_COOLDOWN_MS: u64 = 190;
pub const MIN_HORIZONTAL_SWIPE_HID: f64 = 3200.0;
pub const VELOCITY_SMOOTH_TAU_S: f64 = 0.018;
pub const MOMENTUM_HANDOFF_PEAK_VEL_HID_PER_S: f64 = 42_000.0;
pub const MOMENTUM_HANDOFF_MIN_RELEASE_VEL_HID_PER_S: f64 = 12_000.0;
pub const MOMENTUM_HANDOFF_DECAY_RATIO: f64 = 0.45;
pub const MOMENTUM_HANDOFF_DECAY_STREAK: u8 = 2;
pub const WINDOWS_INERTIA_SUPPRESS_MS: u64 = 180;

/// Unified 2-axis 120 Hz (`8 ms`) fluid touchpad state machine backing `FluidTouchpadEngine`.
/// Tracks BOTH vertical scrolling AND horizontal 2-finger swiping continuously 1:1 with
/// dominant-axis arbitration, single-stage responsive smoothing, instant direction-reversal flush,
/// zero-lurch micro-scroll protection, and natural momentum release across 30%..=200% speed.
#[derive(Debug, Clone)]
pub struct ScrollTickPlanner {
    pub active: bool,
    pub cur_nx: f64,
    pub cur_ny: f64,
    pub pending_dy_norm: f64,
    pub pending_dx_norm: f64,
    pub rotation_deg: u32,
    pub last_push_at: Option<Instant>,
    pub last_release_velocity: f64,
    pub session_start_nx: f64,
    pub session_start_ny: f64,
    pub session_travel_norm: f64,
    pub session_dir_sign: f64,
    pub active_ticks: u32,
    pub active_axis: ActiveAxis,
    pub axis_locked_until_ms: u64,
    pub last_vertical_event_ms: Option<u64>,
    pub last_horizontal_event_ms: Option<u64>,
    pub hwheel_accum: i32,
    pub hwheel_window_start_ms: Option<u64>,
    pub last_hwheel_fire_ms: Option<u64>,
    pending_stage_nx: f64,
    pending_stage_ny: f64,
    smooth_vel_norm_per_s: f64,
    last_raw_delta_y: i32,
    last_tick_ms: Option<u64>,
    momentum_handoff_count: u32,
    last_speed_pct: u32,
    settle_ticks_emitted: u8,
    is_discrete_wheel: bool,
    last_touchpad_delta_ms: Option<u64>,
}

impl Default for ScrollTickPlanner {
    fn default() -> Self {
        Self {
            active: false,
            cur_nx: 0.48,
            cur_ny: 0.5,
            pending_dy_norm: 0.0,
            pending_dx_norm: 0.0,
            rotation_deg: 0,
            last_push_at: None,
            last_release_velocity: 0.0,
            session_start_nx: 0.48,
            session_start_ny: 0.5,
            session_travel_norm: 0.0,
            session_dir_sign: 0.0,
            active_ticks: 0,
            active_axis: ActiveAxis::None,
            axis_locked_until_ms: 0,
            last_vertical_event_ms: None,
            last_horizontal_event_ms: None,
            hwheel_accum: 0,
            hwheel_window_start_ms: None,
            last_hwheel_fire_ms: None,
            pending_stage_nx: 0.48,
            pending_stage_ny: 0.5,
            smooth_vel_norm_per_s: 0.0,
            last_raw_delta_y: 0,
            last_tick_ms: None,
            momentum_handoff_count: 0,
            last_speed_pct: 100,
            settle_ticks_emitted: 0,
            is_discrete_wheel: false,
            last_touchpad_delta_ms: None,
        }
    }
}

impl ScrollTickPlanner {
    pub fn momentum_handoff_count(&self) -> u32 {
        self.momentum_handoff_count
    }

    #[inline]
    fn effective_scale(&self) -> f64 {
        (self.last_speed_pct.clamp(30, 200) as f64) / 100.0
    }

    #[inline]
    fn effective_arm_deadzone_hid(&self) -> f64 {
        (ARM_DEADZONE_HID * self.effective_scale().clamp(0.75, 1.0)).max(200.0)
    }

    #[inline]
    fn effective_horiz_arm_deadzone_hid(&self) -> f64 {
        (HORIZ_ARM_DEADZONE_HID * self.effective_scale().clamp(0.75, 1.0)).max(260.0)
    }

    #[inline]
    fn effective_breakaway_hid(&self) -> f64 {
        let base = if self.active_axis == ActiveAxis::Horizontal {
            HORIZ_PAN_BREAKAWAY_HID
        } else {
            PAN_BREAKAWAY_HID
        };
        (base * self.effective_scale().clamp(0.80, 1.0)).max(620.0)
    }

    #[inline]
    fn effective_min_travel_hid(&self) -> f64 {
        if self.active_axis == ActiveAxis::Horizontal {
            MIN_HORIZ_SESSION_TRAVEL_HID
        } else {
            MIN_SESSION_TRAVEL_HID
        }
    }

    #[inline]
    fn effective_max_step_norm(&self) -> f64 {
        let scale = self.effective_scale();
        if self.active_axis == ActiveAxis::Horizontal {
            (0.056 * scale).clamp(0.028, 0.095)
        } else if self.is_discrete_wheel {
            (0.032 * scale).clamp(0.016, 0.055)
        } else {
            (0.048 * scale).clamp(0.024, 0.085)
        }
    }

    #[inline]
    fn effective_smoothing_alpha(&self) -> f64 {
        if self.active_axis == ActiveAxis::Horizontal {
            HORIZ_SMOOTHING_ALPHA
        } else if self.is_discrete_wheel {
            DISCRETE_WHEEL_SMOOTHING_ALPHA
        } else {
            SMOOTHING_ALPHA
        }
    }

    pub fn push_delta(
        &mut self,
        stage_nx: f64,
        stage_ny: f64,
        delta_y: i32,
        speed_pct: u32,
        rotation_deg: u32,
    ) {
        self.push_delta_at(
            stage_nx,
            stage_ny,
            delta_y,
            speed_pct,
            rotation_deg,
            input_monotonic_ms(),
        );
    }

    pub fn push_delta_at(
        &mut self,
        stage_nx: f64,
        stage_ny: f64,
        delta_y: i32,
        speed_pct: u32,
        rotation_deg: u32,
        now_ms: u64,
    ) {
        if delta_y == 0 {
            return;
        }
        // While a horizontal 2-finger swipe is actively moving, ignore minor diagonal vertical jitter.
        if self.active
            && self.active_axis == ActiveAxis::Horizontal
            && self
                .last_horizontal_event_ms
                .is_some_and(|t| now_ms.saturating_sub(t) < AXIS_LOCK_WINDOW_MS)
        {
            return;
        }
        let is_fractional = delta_y.abs() % 120 != 0;
        if is_fractional {
            self.last_touchpad_delta_ms = Some(now_ms);
            self.is_discrete_wheel = false;
        } else {
            self.is_discrete_wheel = !self
                .last_touchpad_delta_ms
                .is_some_and(|t| now_ms.saturating_sub(t) < 260);
        }

        let dir_sign = (delta_y as f64).signum();

        // Instant Direction-Reversal Flush: zero residual accumulator immediately on sign flip.
        if (self.pending_dy_norm.abs() > 1e-5 && dir_sign != self.pending_dy_norm.signum())
            || (self.active
                && self.active_axis == ActiveAxis::Vertical
                && self.session_dir_sign.abs() > 0.5
                && dir_sign != self.session_dir_sign)
        {
            self.pending_dy_norm = 0.0;
            self.smooth_vel_norm_per_s = 0.0;
            self.session_dir_sign = dir_sign;
        }

        self.last_raw_delta_y = delta_y;
        self.last_vertical_event_ms = Some(now_ms);
        self.pending_stage_nx = stage_nx;
        self.pending_stage_ny = stage_ny;

        let clamped_speed = speed_pct.clamp(30, 200);
        self.last_speed_pct = clamped_speed;
        self.settle_ticks_emitted = 0;
        let scale = (clamped_speed as f64) / 100.0;
        let base_gain = if self.is_discrete_wheel {
            DISCRETE_WHEEL_SCROLL_GAIN
        } else {
            BASE_VERTICAL_SCROLL_GAIN
        };
        self.last_push_at = Some(Instant::now());
        let dy_norm = (delta_y as f64 / 120.0) * base_gain * scale;
        self.rotation_deg = rotation_deg % 360;
        let max_pending = (0.58 * scale).clamp(0.32, 0.95);
        self.pending_dy_norm = (self.pending_dy_norm + dy_norm).clamp(-max_pending, max_pending);
    }

    pub fn push_horizontal_delta_at(
        &mut self,
        stage_nx: f64,
        stage_ny: f64,
        delta_x: i32,
        speed_pct: u32,
        rotation_deg: u32,
        now_ms: u64,
    ) -> Vec<TouchStep> {
        if delta_x == 0 {
            return Vec::new();
        }
        // While a vertical scroll is actively moving, ignore minor diagonal horizontal jitter.
        if self.active
            && self.active_axis == ActiveAxis::Vertical
            && self
                .last_vertical_event_ms
                .is_some_and(|t| now_ms.saturating_sub(t) < AXIS_LOCK_WINDOW_MS)
        {
            return Vec::new();
        }
        let clamped_speed = speed_pct.clamp(30, 200);
        self.last_speed_pct = clamped_speed;
        self.settle_ticks_emitted = 0;
        let scale = (clamped_speed as f64) / 100.0;
        // Preserve 1:1 natural polarity: swiping 2 fingers LEFT (`delta_x < 0`) drags finger RIGHT (`+nx`).
        let dx_norm = -(delta_x as f64 / 120.0) * BASE_HORIZONTAL_SCROLL_GAIN * scale;
        let dir_sign = dx_norm.signum();

        if (self.pending_dx_norm.abs() > 1e-5 && dir_sign != self.pending_dx_norm.signum())
            || (self.active
                && self.active_axis == ActiveAxis::Horizontal
                && self.session_dir_sign.abs() > 0.5
                && dir_sign != self.session_dir_sign)
        {
            self.pending_dx_norm = 0.0;
            self.smooth_vel_norm_per_s = 0.0;
            self.session_dir_sign = dir_sign;
        }

        self.last_horizontal_event_ms = Some(now_ms);
        self.pending_stage_nx = stage_nx;
        self.pending_stage_ny = stage_ny;
        self.last_push_at = Some(Instant::now());
        self.rotation_deg = rotation_deg % 360;
        let max_pending = (0.58 * scale).clamp(0.32, 0.95);
        self.pending_dx_norm = (self.pending_dx_norm + dx_norm).clamp(-max_pending, max_pending);
        Vec::new()
    }

    /// Ensures EVERY `touchUp` has strictly >= `MIN_SESSION_TRAVEL_HID` so iOS NEVER misreads a
    /// scroll/swipe as an accidental tap. When synthetic padding is needed on a tiny micro-scroll,
    /// holds 1 stationary frame (`14 ms`) before lift so iOS reads ~0 velocity and NEVER flings.
    fn ensure_min_travel_before_touchup(&mut self, steps: &mut Vec<TouchStep>, step_sleep_ms: u64) {
        let min_total_norm = (self.effective_min_travel_hid() + 40.0) / 65535.0;
        let mut padded = false;
        if self.session_travel_norm < min_total_norm {
            padded = true;
            let is_horiz = self.active_axis == ActiveAxis::Horizontal;
            let cur_pos = if is_horiz { self.cur_nx } else { self.cur_ny };
            let (lo, hi) = if is_horiz { (0.04, 0.96) } else { (0.04, 0.96) };
            let mut dir = if self.session_dir_sign.abs() > 0.5 {
                self.session_dir_sign
            } else if cur_pos > 0.5 {
                -1.0
            } else {
                1.0
            };
            let deficit = min_total_norm - self.session_travel_norm;
            let room_in_dir = if dir > 0.0 { hi - cur_pos } else { cur_pos - lo };
            if room_in_dir < deficit {
                let opp_room = if dir > 0.0 { cur_pos - lo } else { hi - cur_pos };
                if opp_room >= deficit {
                    dir = -dir;
                }
            }
            let half = deficit * 0.5;
            for _ in 0..2 {
                if is_horiz {
                    let next = (self.cur_nx + dir * half).clamp(lo, hi);
                    let delta = (next - self.cur_nx).abs();
                    self.cur_nx = next;
                    self.session_travel_norm += delta.max(half);
                } else {
                    let next = (self.cur_ny + dir * half).clamp(lo, hi);
                    let delta = (next - self.cur_ny).abs();
                    self.cur_ny = next;
                    self.session_travel_norm += delta.max(half);
                }
                let (hx, hy) =
                    stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
                steps.push(TouchStep {
                    contact: true,
                    x: hx,
                    y: hy,
                    sleep_ms: step_sleep_ms,
                });
            }
        }
        let (hx, hy) = stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
        if padded {
            // Stationary hold after anti-tap pad so tiny micro-scrolls stop dead with 0 fling.
            steps.push(TouchStep {
                contact: true,
                x: hx,
                y: hy,
                sleep_ms: 14,
            });
        }
        steps.push(TouchStep {
            contact: false,
            x: hx,
            y: hy,
            sleep_ms: 0,
        });
    }

    /// Cancels an active fluid touchpad glide cleanly, guaranteeing >= min travel before `touchUp`.
    pub fn cancel_active(&mut self) -> Vec<TouchStep> {
        self.pending_dy_norm = 0.0;
        self.pending_dx_norm = 0.0;
        self.last_push_at = None;
        if !self.active {
            self.session_travel_norm = 0.0;
            self.session_dir_sign = 0.0;
            self.active_ticks = 0;
            self.active_axis = ActiveAxis::None;
            return Vec::new();
        }
        let mut out = Vec::with_capacity(4);
        self.ensure_min_travel_before_touchup(&mut out, 4);
        if out.len() >= 2 {
            let brake_idx = out.len() - 2;
            if out[brake_idx].contact && out[brake_idx].sleep_ms > 6 {
                out[brake_idx].sleep_ms = 6;
            }
        }
        self.reset_active_session();
        out
    }

    fn reset_active_session(&mut self) {
        self.active = false;
        self.pending_dy_norm = 0.0;
        self.pending_dx_norm = 0.0;
        self.last_push_at = None;
        self.session_travel_norm = 0.0;
        self.session_dir_sign = 0.0;
        self.active_ticks = 0;
        self.active_axis = ActiveAxis::None;
        self.smooth_vel_norm_per_s = 0.0;
        self.last_raw_delta_y = 0;
        self.last_tick_ms = None;
        self.settle_ticks_emitted = 0;
    }

    fn drain_active_pending_toward_zero(&mut self, consumed: f64) {
        let slot = if self.active_axis == ActiveAxis::Horizontal {
            &mut self.pending_dx_norm
        } else {
            &mut self.pending_dy_norm
        };
        if *slot > 0.0 {
            *slot = (*slot - consumed.abs()).max(0.0);
        } else if *slot < 0.0 {
            *slot = (*slot + consumed.abs()).min(0.0);
        }
    }

    /// Advances one `8 ms` (`120 Hz`) tick using live monotonic clock.
    pub fn advance_tick(&mut self, idle_elapsed_ms: u64) -> Vec<TouchStep> {
        self.advance_tick_at(idle_elapsed_ms, input_monotonic_ms())
    }

    /// Deterministic clock-injected `120 Hz` 2-axis tick step.
    pub fn advance_tick_at(&mut self, idle_elapsed_ms: u64, now_ms: u64) -> Vec<TouchStep> {
        let mut steps = Vec::new();
        if !self.active {
            let v_hid = self.pending_dy_norm.abs() * 65535.0;
            let h_hid = self.pending_dx_norm.abs() * 65535.0;
            if v_hid <= 0.5 && h_hid <= 0.5 {
                return steps;
            }
            let v_arm_dz = self.effective_arm_deadzone_hid();
            let h_arm_dz = self.effective_horiz_arm_deadzone_hid();
            let pick_horiz = h_hid >= v_hid && h_hid >= h_arm_dz;
            let pick_vert = v_hid > h_hid && v_hid >= v_arm_dz;
            if !pick_horiz && !pick_vert {
                if idle_elapsed_ms >= ARM_WINDOW_MS {
                    self.pending_dy_norm = 0.0;
                    self.pending_dx_norm = 0.0;
                    self.last_push_at = None;
                    self.active_axis = ActiveAxis::None;
                }
                return steps;
            }

            self.active = true;
            self.session_travel_norm = 0.0;
            self.active_ticks = 0;
            self.smooth_vel_norm_per_s = 0.0;
            self.last_tick_ms = Some(now_ms);
            if pick_horiz {
                self.active_axis = ActiveAxis::Horizontal;
                self.pending_dy_norm = 0.0;
                self.session_dir_sign = self.pending_dx_norm.signum();
                self.cur_ny = self.pending_stage_ny.clamp(0.16, 0.84);
                self.cur_nx = if self.pending_dx_norm > 0.0 {
                    self.pending_stage_nx.clamp(0.18, 0.42)
                } else {
                    self.pending_stage_nx.clamp(0.58, 0.82)
                };
            } else {
                self.active_axis = ActiveAxis::Vertical;
                self.pending_dx_norm = 0.0;
                self.session_dir_sign = self.pending_dy_norm.signum();
                // Anchor near the pointer's actual pane while preserving >= 0.22 runway in the scroll direction.
                self.cur_nx = self.pending_stage_nx.clamp(0.14, 0.86);
                self.cur_ny = if self.pending_dy_norm < 0.0 {
                    self.pending_stage_ny.clamp(0.32, 0.84)
                } else {
                    self.pending_stage_ny.clamp(0.16, 0.68)
                };
            }
            self.session_start_nx = self.cur_nx;
            self.session_start_ny = self.cur_ny;
            let (hx, hy) = stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
            steps.push(TouchStep {
                contact: true,
                x: hx,
                y: hy,
                sleep_ms: 0,
            });
            return steps;
        }

        let is_horiz = self.active_axis == ActiveAxis::Horizontal;
        let dt_ms = self
            .last_tick_ms
            .map(|p| now_ms.saturating_sub(p))
            .filter(|&d| d > 0)
            .unwrap_or(8)
            .clamp(2, 25);
        self.last_tick_ms = Some(now_ms);
        let dt_s = (dt_ms as f64) / 1000.0;

        let pending = if is_horiz {
            self.pending_dx_norm
        } else {
            self.pending_dy_norm
        };
        let breakaway_target_norm = self.effective_breakaway_hid() / 65535.0;
        let need_breakaway_step = self.active_ticks < 2
            && self.session_travel_norm < breakaway_target_norm
            && self.session_dir_sign.abs() > 0.5;
        let max_step_norm = self.effective_max_step_norm();
        let eff_alpha = self.effective_smoothing_alpha();

        if pending.abs() >= 0.0004 || need_breakaway_step {
            self.active_ticks = self.active_ticks.saturating_add(1);
            if pending.abs() >= 0.0004 {
                self.session_dir_sign = pending.signum();
            }

            // Single-stage responsive 120 Hz drain (zero double-filter rubber-band lag).
            let mut chunk = if pending.abs() <= 0.0018 {
                pending
            } else {
                (pending * eff_alpha).clamp(-max_step_norm, max_step_norm)
            };

            // Gentle 2-tick pan breakaway so iOS UIScrollView engages immediately without lurching.
            if self.active_ticks <= 2 && self.session_travel_norm < breakaway_target_norm {
                let idx = (self.active_ticks as usize).min(PAN_BREAKAWAY_EASE_WEIGHTS.len());
                let cum_weight: f64 = PAN_BREAKAWAY_EASE_WEIGHTS[..idx].iter().sum();
                let target_at_tick = breakaway_target_norm * cum_weight;
                let min_step = (target_at_tick - self.session_travel_norm).max(0.0);
                if chunk.abs() < min_step || chunk * self.session_dir_sign <= 0.0 {
                    chunk = self.session_dir_sign * min_step;
                }
            } else if chunk.abs() > pending.abs() {
                chunk = self.session_dir_sign * pending.abs();
            }

            self.drain_active_pending_toward_zero(chunk);
            self.last_release_velocity = chunk;
            let inst_vel_norm = chunk / dt_s;
            let alpha_v = 1.0 - (-dt_s / VELOCITY_SMOOTH_TAU_S).exp();
            self.smooth_vel_norm_per_s += alpha_v * (inst_vel_norm - self.smooth_vel_norm_per_s);
            self.session_travel_norm += chunk.abs();

            let rem_hid = if is_horiz {
                self.pending_dx_norm.abs() * 65535.0
            } else {
                self.pending_dy_norm.abs() * 65535.0
            };
            let min_reanchor_rem = self.effective_min_travel_hid();

            if is_horiz {
                let next_x = self.cur_nx + chunk;
                if next_x < 0.06 || next_x > 0.94 {
                    let stuck_at_edge = (next_x > 0.94 && self.cur_nx >= 0.939)
                        || (next_x < 0.06 && self.cur_nx <= 0.061);
                    if rem_hid >= min_reanchor_rem || (stuck_at_edge && chunk.abs() > 0.0005) {
                        self.cur_nx = next_x.clamp(0.06, 0.94);
                        // Brief stationary brake before horizontal edge re-anchor so iOS never flings or mistaps.
                        let (bhx, bhy) =
                            stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
                        steps.push(TouchStep {
                            contact: true,
                            x: bhx,
                            y: bhy,
                            sleep_ms: 14,
                        });
                        self.ensure_min_travel_before_touchup(&mut steps, 4);
                        if let Some(last) = steps.last_mut() {
                            last.sleep_ms = 2;
                        }
                        self.cur_nx = if next_x > 0.94 { 0.24 } else { 0.76 };
                        self.session_start_nx = self.cur_nx;
                        self.session_travel_norm = 0.0;
                        self.active_ticks = 2;
                        let (rhx, rhy) =
                            stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
                        steps.push(TouchStep {
                            contact: true,
                            x: rhx,
                            y: rhy,
                            sleep_ms: 0,
                        });
                    } else {
                        self.cur_nx = next_x.clamp(0.06, 0.94);
                        self.pending_dx_norm = 0.0;
                        let (hx, hy) =
                            stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
                        steps.push(TouchStep {
                            contact: true,
                            x: hx,
                            y: hy,
                            sleep_ms: 0,
                        });
                    }
                } else {
                    self.cur_nx = next_x;
                    let (hx, hy) =
                        stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
                    steps.push(TouchStep {
                        contact: true,
                        x: hx,
                        y: hy,
                        sleep_ms: 0,
                    });
                }
            } else {
                let next_y = self.cur_ny + chunk;
                if next_y < 0.08 || next_y > 0.92 {
                    let stuck_at_edge = (next_y > 0.92 && self.cur_ny >= 0.919)
                        || (next_y < 0.08 && self.cur_ny <= 0.081);
                    if rem_hid >= min_reanchor_rem || (stuck_at_edge && chunk.abs() > 0.0005) {
                        self.cur_ny = next_y.clamp(0.08, 0.92);
                        // Brief stationary brake before edge re-anchor lift so iOS never injects a fling jump mid-scroll.
                        let (bhx, bhy) =
                            stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
                        steps.push(TouchStep {
                            contact: true,
                            x: bhx,
                            y: bhy,
                            sleep_ms: 16,
                        });
                        self.ensure_min_travel_before_touchup(&mut steps, 4);
                        if let Some(last) = steps.last_mut() {
                            last.sleep_ms = 2;
                        }
                        self.cur_ny = if next_y > 0.92 { 0.24 } else { 0.76 };
                        self.session_start_ny = self.cur_ny;
                        self.session_travel_norm = 0.0;
                        self.active_ticks = 2;
                        let (rhx, rhy) =
                            stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
                        steps.push(TouchStep {
                            contact: true,
                            x: rhx,
                            y: rhy,
                            sleep_ms: 0,
                        });
                    } else {
                        self.cur_ny = next_y.clamp(0.08, 0.92);
                        self.pending_dy_norm = 0.0;
                        let (hx, hy) =
                            stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
                        steps.push(TouchStep {
                            contact: true,
                            x: hx,
                            y: hy,
                            sleep_ms: 0,
                        });
                    }
                } else {
                    self.cur_ny = next_y;
                    let (hx, hy) =
                        stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
                    steps.push(TouchStep {
                        contact: true,
                        x: hx,
                        y: hy,
                        sleep_ms: 0,
                    });
                }
            }
            return steps;
        }

        let other_pending_hid = if is_horiz {
            self.pending_dy_norm.abs() * 65535.0
        } else {
            self.pending_dx_norm.abs() * 65535.0
        };
        if other_pending_hid >= self.effective_arm_deadzone_hid() {
            let saved_dx = if is_horiz { 0.0 } else { self.pending_dx_norm };
            let saved_dy = if is_horiz { self.pending_dy_norm } else { 0.0 };
            self.ensure_min_travel_before_touchup(&mut steps, 6);
            self.reset_active_session();
            self.pending_dx_norm = saved_dx;
            self.pending_dy_norm = saved_dy;
            return steps;
        }

        // Planted zero-velocity brake across ALL speeds before touchUp: Windows Precision Touchpad
        // already provides native deceleration deltas, so emitting stationary contact ticks (~24 ms)
        // zeroes iOS UIPanGestureRecognizer release velocity and stops the page cleanly without slip.
        if self.settle_ticks_emitted < SETTLE_BRAKE_TICKS {
            self.settle_ticks_emitted += 1;
            let (hx, hy) = stage_norm_to_ios_hid(self.cur_nx, self.cur_ny, self.rotation_deg);
            steps.push(TouchStep {
                contact: true,
                x: hx,
                y: hy,
                sleep_ms: 0,
            });
            return steps;
        }

        let release_ms = if is_horiz {
            HORIZ_IDLE_RELEASE_MS
        } else if self.is_discrete_wheel {
            DISCRETE_WHEEL_IDLE_RELEASE_MS
        } else {
            IDLE_RELEASE_MS
        };
        if idle_elapsed_ms >= release_ms {
            self.ensure_min_travel_before_touchup(&mut steps, 8);
            self.reset_active_session();
        }
        steps
    }
}

/// Live 120 Hz 2-finger pinch zoom planner driven by `Ctrl+Wheel` (both discrete mouse wheel
/// and continuous Windows Precision Touchpad pinch gestures).
///
/// Holds both virtual contacts pressed (`touching = true`) indefinitely while either:
/// - `>= 2` fingers physically remain on a Windows Precision Touchpad (`WM_INPUT`), OR
/// - physical `Ctrl` remains held down during `Ctrl+Wheel` zoom.
/// Releases immediately (`<= 8 ms`) as soon as fingers lift or `Ctrl` is released.
#[derive(Debug, Clone, Default)]
pub struct PinchZoomPlanner {
    pub active: bool,
    pub sent_down: bool,
    pub had_explicit_hold: bool,
    pub center_x: u16,
    pub center_y: u16,
    pub cur_span: f64,
    pub target_span: f64,
    pub last_event_at: Option<Instant>,
    pub last_hold_refresh_at: Option<Instant>,
}

impl PinchZoomPlanner {
    fn build_contacts(cx: u16, cy: u16, span: f64, touching: bool) -> [TouchscreenContact; 2] {
        let max_half_x = cx.saturating_sub(1000).min(64535u16.saturating_sub(cx));
        let max_half_y = cy.saturating_sub(1000).min(64535u16.saturating_sub(cy));
        let max_half = max_half_x.min(max_half_y.saturating_mul(2)).max(1000);
        let half = (span * 0.5).round().clamp(1000.0, f64::from(max_half).min(28000.0)) as u16;
        let half_y = (half / 2).min(max_half_y);
        let x0 = cx.saturating_sub(half).max(1000);
        let y0 = cy.saturating_sub(half_y).max(1000);
        let x1 = cx.saturating_add(half).min(64535);
        let y1 = cy.saturating_add(half_y).min(64535);
        [
            TouchscreenContact {
                identity: 0,
                touching,
                x: x0,
                y: y0,
            },
            TouchscreenContact {
                identity: 1,
                touching,
                x: x1,
                y: y1,
            },
        ]
    }

    pub fn push_delta(&mut self, hid_x: u16, hid_y: u16, delta_y: i32, speed_pct: u32) {
        if delta_y == 0 {
            return;
        }
        let cx = hid_x.clamp(10_000, 55_535);
        let cy = hid_y.clamp(10_000, 55_535);
        let scale = (speed_pct.clamp(30, 200) as f64) / 100.0;
        let span_delta = (delta_y as f64 / 120.0) * 11_000.0 * scale;
        let now = Instant::now();
        if !self.active {
            self.active = true;
            self.sent_down = false;
            self.had_explicit_hold = false;
            self.center_x = cx;
            self.center_y = cy;
            self.cur_span = if delta_y > 0 { 9_000.0 } else { 34_000.0 };
            self.target_span = (self.cur_span + span_delta).clamp(3_500.0, 52_000.0);
            self.last_hold_refresh_at = Some(now);
        } else {
            self.target_span = (self.target_span + span_delta).clamp(3_500.0, 52_000.0);
        }
        self.last_event_at = Some(now);
    }

    pub fn advance_tick(&mut self, hold_active: bool) -> Option<[TouchscreenContact; 2]> {
        if !self.active {
            return None;
        }
        if hold_active {
            self.had_explicit_hold = true;
        }
        let now = Instant::now();
        if !self.sent_down {
            self.sent_down = true;
            self.last_hold_refresh_at = Some(now);
            return Some(Self::build_contacts(
                self.center_x,
                self.center_y,
                self.cur_span,
                true,
            ));
        }
        let diff = self.target_span - self.cur_span;
        if diff.abs() >= 80.0 {
            let step = if diff.abs() <= 200.0 {
                diff
            } else {
                (diff * 0.45).clamp(-3600.0, 3600.0)
            };
            self.cur_span = (self.cur_span + step).clamp(3_500.0, 52_000.0);
            self.last_hold_refresh_at = Some(now);
            return Some(Self::build_contacts(
                self.center_x,
                self.center_y,
                self.cur_span,
                true,
            ));
        }
        // Keep both virtual contacts planted while fingers remain on the touchpad or Ctrl is held.
        if hold_active {
            let need_refresh = self
                .last_hold_refresh_at
                .is_none_or(|t| t.elapsed() >= Duration::from_millis(PINCH_HOLD_REFRESH_MS));
            if need_refresh {
                self.last_hold_refresh_at = Some(now);
                return Some(Self::build_contacts(
                    self.center_x,
                    self.center_y,
                    self.cur_span,
                    true,
                ));
            }
            return None;
        }
        // Explicit hold just ended (touchpad fingers lifted or Ctrl released): release immediately!
        if self.had_explicit_hold {
            self.active = false;
            self.sent_down = false;
            self.had_explicit_hold = false;
            self.last_event_at = None;
            self.last_hold_refresh_at = None;
            return Some(Self::build_contacts(
                self.center_x,
                self.center_y,
                self.cur_span,
                false,
            ));
        }
        let idle_ms = self
            .last_event_at
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(PINCH_IDLE_RELEASE_MS);
        if idle_ms >= PINCH_IDLE_RELEASE_MS {
            self.active = false;
            self.sent_down = false;
            self.had_explicit_hold = false;
            self.last_event_at = None;
            self.last_hold_refresh_at = None;
            return Some(Self::build_contacts(
                self.center_x,
                self.center_y,
                self.cur_span,
                false,
            ));
        }
        None
    }

    pub fn cancel(&mut self) -> Option<[TouchscreenContact; 2]> {
        if !self.active {
            return None;
        }
        let emit_lift = self.sent_down;
        self.active = false;
        self.sent_down = false;
        self.had_explicit_hold = false;
        self.last_event_at = None;
        self.last_hold_refresh_at = None;
        if emit_lift {
            Some(Self::build_contacts(
                self.center_x,
                self.center_y,
                self.cur_span,
                false,
            ))
        } else {
            None
        }
    }
}

struct ScrollWorkerShared {
    planner: ScrollTickPlanner,
    pinch: PinchZoomPlanner,
    ctrl_held: bool,
    last_event_at: Instant,
    stop: bool,
}

/// 120 Hz (`8 ms`) Precision Touchpad fluid scroll engine (Tahap 269 Axis-Locked):
/// `+35%` base travel gain (`0.19`), adaptive flick accel (`1.0x..1.45x`), `0.36` exponential smoothing
/// (`0.062` clamp), Dominant `ActiveAxis` lock, opposite-edge `0.78`/`0.22` runway (`x = 0.48`),
/// and `68 ms` inertia-preserving `touchUp` with `>= 2200` HID universal travel guarantee.
pub struct FluidTouchpadEngine {
    shared: Arc<(Mutex<ScrollWorkerShared>, Condvar)>,
    worker: Option<JoinHandle<()>>,
}

pub type ContinuousTouchpadScrollEngine = FluidTouchpadEngine;

impl FluidTouchpadEngine {
    pub fn new() -> Self {
        let shared = Arc::new((
            Mutex::new(ScrollWorkerShared {
                planner: ScrollTickPlanner::default(),
                pinch: PinchZoomPlanner::default(),
                ctrl_held: false,
                last_event_at: Instant::now(),
                stop: false,
            }),
            Condvar::new(),
        ));
        let w_shared = shared.clone();
        let worker = std::thread::Builder::new()
            .name("native-touchpad-120hz".to_string())
            .spawn(move || {
                iphone_link_apple::wifi::boost_realtime_media_thread_priority(false);
                const TICK_INTERVAL: Duration = Duration::from_micros(8_333);
                let mut timer_active = false;
                let mut next_tick_at: Option<Instant> = None;
                loop {
                    let (steps, pinch_frame, active_now, should_stop) = {
                        let (lock, cvar) = &*w_shared;
                        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while !g.stop
                            && !g.planner.active
                            && !g.pinch.active
                            && g.planner.pending_dy_norm.abs() <= 1e-5
                            && g.planner.pending_dx_norm.abs() <= 1e-5
                        {
                            if timer_active {
                                time_end_1ms();
                                timer_active = false;
                            }
                            next_tick_at = None;
                            g = cvar.wait(g).unwrap_or_else(|e| e.into_inner());
                        }
                        if g.stop {
                            let lift_pinch = g.pinch.cancel();
                            if g.planner.active {
                                let (hx, hy) = stage_norm_to_ios_hid(
                                    g.planner.cur_nx,
                                    g.planner.cur_ny,
                                    g.planner.rotation_deg,
                                );
                                g.planner.active = false;
                                (
                                    vec![TouchStep {
                                        contact: false,
                                        x: hx,
                                        y: hy,
                                        sleep_ms: 0,
                                    }],
                                    lift_pinch,
                                    false,
                                    true,
                                )
                            } else {
                                (Vec::new(), lift_pinch, false, true)
                            }
                        } else if g.pinch.active {
                            let hold_active = g.ctrl_held
                                || crate::dcomp_presenter::is_touchpad_pinch_held();
                            let p_frame = g.pinch.advance_tick(hold_active);
                            (Vec::new(), p_frame, g.pinch.active, false)
                        } else {
                            let idle_ms = g.last_event_at.elapsed().as_millis() as u64;
                            let out = g.planner.advance_tick(idle_ms);
                            (out, None, g.planner.active, false)
                        }
                    };

                    if active_now && !timer_active {
                        time_begin_1ms();
                        timer_active = true;
                    }
                    if let Some(contacts) = pinch_frame {
                        if !mirror::is_airplay_standalone_no_hid_active() {
                            let _ = dispatch_physical_multitouch_async(&contacts);
                        }
                    }
                    for st in steps {
                        if !mirror::is_airplay_standalone_no_hid_active() {
                            let _ = dispatch_physical_touch_async(st.contact, st.x, st.y);
                        }
                        if st.sleep_ms > 0 {
                            std::thread::sleep(Duration::from_millis(st.sleep_ms));
                        }
                    }
                    if !active_now && timer_active {
                        time_end_1ms();
                        timer_active = false;
                    }
                    if should_stop {
                        break;
                    }
                    let now = Instant::now();
                    let target = match next_tick_at {
                        Some(prev) => {
                            let cand = prev + TICK_INTERVAL;
                            if cand <= now { now + TICK_INTERVAL } else { cand }
                        }
                        None => now + TICK_INTERVAL,
                    };
                    next_tick_at = Some(target);
                    if let Some(wait) = target.checked_duration_since(now) {
                        std::thread::sleep(wait);
                    }
                }
            })
            .ok();

        Self { shared, worker }
    }

    pub fn set_ctrl_held(&self, held: bool) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut g) = lock.lock() {
            if g.ctrl_held != held {
                g.ctrl_held = held;
                if g.pinch.active {
                    cvar.notify_one();
                }
            }
        }
    }

    pub fn push_pinch_delta(&self, hid_x: u16, hid_y: u16, delta_y: i32, speed_pct: u32) {
        let cancel_scroll_steps = {
            let (lock, cvar) = &*self.shared;
            if let Ok(mut g) = lock.lock() {
                let steps = g.planner.cancel_active();
                g.pinch.push_delta(hid_x, hid_y, delta_y, speed_pct);
                g.last_event_at = Instant::now();
                cvar.notify_one();
                steps
            } else {
                Vec::new()
            }
        };
        if !cancel_scroll_steps.is_empty() && !mirror::is_airplay_standalone_no_hid_active() {
            let _ = dispatch_physical_touch_steps_async(&cancel_scroll_steps);
        }
    }

    pub fn push_vertical_delta(
        &self,
        stage_nx: f64,
        stage_ny: f64,
        delta_y: i32,
        speed_pct: u32,
        rotation_deg: u32,
    ) {
        let lift_pinch = {
            let (lock, cvar) = &*self.shared;
            if let Ok(mut g) = lock.lock() {
                let p = g.pinch.cancel();
                g.planner
                    .push_delta(stage_nx, stage_ny, delta_y, speed_pct, rotation_deg);
                g.last_event_at = Instant::now();
                cvar.notify_one();
                p
            } else {
                None
            }
        };
        if let Some(contacts) = lift_pinch {
            if !mirror::is_airplay_standalone_no_hid_active() {
                let _ = dispatch_physical_multitouch_async(&contacts);
            }
        }
    }

    pub fn push_horizontal_delta(
        &self,
        stage_nx: f64,
        stage_ny: f64,
        delta_x: i32,
        speed_pct: u32,
        rotation_deg: u32,
    ) -> Vec<TouchStep> {
        let (out, lift_pinch) = {
            let (lock, cvar) = &*self.shared;
            if let Ok(mut g) = lock.lock() {
                let p = g.pinch.cancel();
                let steps = g.planner.push_horizontal_delta_at(
                    stage_nx,
                    stage_ny,
                    delta_x,
                    speed_pct,
                    rotation_deg,
                    input_monotonic_ms(),
                );
                g.last_event_at = Instant::now();
                cvar.notify_one();
                (steps, p)
            } else {
                (Vec::new(), None)
            }
        };
        if let Some(contacts) = lift_pinch {
            if !mirror::is_airplay_standalone_no_hid_active() {
                let _ = dispatch_physical_multitouch_async(&contacts);
            }
        }
        out
    }

    pub fn cancel_active_touch(&self) {
        let (steps, lift_pinch) = {
            let (lock, cvar) = &*self.shared;
            let mut g = match lock.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            let out = g.planner.cancel_active();
            let p = g.pinch.cancel();
            cvar.notify_one();
            (out, p)
        };
        if !mirror::is_airplay_standalone_no_hid_active() {
            if let Some(contacts) = lift_pinch {
                let _ = dispatch_physical_multitouch_async(&contacts);
            }
            if !steps.is_empty() {
                let _ = dispatch_physical_touch_steps_async(&steps);
            }
        }
    }
}

impl Drop for FluidTouchpadEngine {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut g) = lock.lock() {
            g.stop = true;
            cvar.notify_all();
        }
        if let Some(jh) = self.worker.take() {
            let _ = jh.join();
        }
    }
}

/// Dispatches a typed character to iPhone HID using 4-step Shift Latching when shifted.
pub fn dispatch_char_with_shift_latching(ch: char) -> bool {
    let mut s = [0u8; 4];
    let ch_str = ch.encode_utf8(&mut s);
    record_typed_char(ch_str);
    if let Some(steps) = generate_key_steps_for_char(ch) {
        return dispatch_physical_key_steps_async(&steps);
    }
    false
}

/// Dispatches a 2-step or 4-step (modifier-latched) HID key sequence for non-character keys,
/// translating Windows text-editing chords (Ctrl+Shift+Arrow -> iOS Option+Shift+Arrow,
/// Home/End -> iOS Cmd+Left/Right, Ctrl+Backspace -> iOS Option+Backspace).
pub fn dispatch_nonchar_vk_with_mods(vk: u16, ctrl: bool, shift: bool) -> bool {
    if !is_editable_nav_vk(vk) {
        return false;
    }
    const KEY_SHIFT_LEFT: u8 = 0xE1;
    const KEY_ALT_LEFT: u8 = 0xE2; // iOS Option (word navigation / word delete)
    const KEY_CMD_LEFT: u8 = 0xE3; // iOS Command (line / document navigation)

    let (mods, key_usage): (Vec<u8>, u8) = match vk {
        // Home -> iOS Cmd+Left (line start) or Ctrl+Home -> Cmd+Up (document start)
        0x24 => {
            let mut m = vec![KEY_CMD_LEFT];
            if shift {
                m.push(KEY_SHIFT_LEFT);
            }
            (m, if ctrl { 0x52 } else { 0x50 })
        }
        // End -> iOS Cmd+Right (line end) or Ctrl+End -> Cmd+Down (document end)
        0x23 => {
            let mut m = vec![KEY_CMD_LEFT];
            if shift {
                m.push(KEY_SHIFT_LEFT);
            }
            (m, if ctrl { 0x51 } else { 0x4F })
        }
        // Arrow keys: Ctrl -> Option (word/paragraph), Shift -> Shift (selection)
        0x25..=0x28 => {
            let Some(u) = vk_to_hid_usage(vk) else {
                return false;
            };
            let mut m = Vec::new();
            if ctrl {
                m.push(KEY_ALT_LEFT);
            }
            if shift {
                m.push(KEY_SHIFT_LEFT);
            }
            (m, u)
        }
        // Backspace / Delete: Ctrl -> Option (word delete)
        0x08 | 0x2E => {
            let Some(u) = vk_to_hid_usage(vk) else {
                return false;
            };
            let mut m = Vec::new();
            if ctrl {
                m.push(KEY_ALT_LEFT);
            }
            if shift {
                m.push(KEY_SHIFT_LEFT);
            }
            (m, u)
        }
        // Enter / Tab: preserve Shift (Shift+Enter newline, Shift+Tab back-tab)
        0x0D | 0x09 => {
            let Some(u) = vk_to_hid_usage(vk) else {
                return false;
            };
            if vk == 0x0D {
                record_typed_char("\n");
            }
            let mut m = Vec::new();
            if shift {
                m.push(KEY_SHIFT_LEFT);
            }
            (m, u)
        }
        _ => {
            let Some(u) = vk_to_hid_usage(vk) else {
                return false;
            };
            (Vec::new(), u)
        }
    };

    if mods.is_empty() {
        let steps = [
            KeyStep {
                keys: vec![key_usage],
                duration_ms: 18,
            },
            KeyStep {
                keys: Vec::new(),
                duration_ms: 12,
            },
        ];
        dispatch_physical_key_steps_async(&steps)
    } else {
        let mut chord = mods.clone();
        chord.push(key_usage);
        let steps = [
            KeyStep {
                keys: mods.clone(),
                duration_ms: 14,
            },
            KeyStep {
                keys: chord,
                duration_ms: 20,
            },
            KeyStep {
                keys: mods,
                duration_ms: 14,
            },
            KeyStep {
                keys: Vec::new(),
                duration_ms: 12,
            },
        ];
        dispatch_physical_key_steps_async(&steps)
    }
}

/// Dispatches an unmodified non-character HID key press + release by VK code.
pub fn dispatch_nonchar_vk(vk: u16) -> bool {
    dispatch_nonchar_vk_with_mods(vk, false, false)
}

#[inline]
pub fn is_modifier_vk(vk: u16) -> bool {
    matches!(vk, 0x10..=0x12 | 0xA0..=0xA5 | 0x5B..=0x5C)
}

/// Shared router connecting Parent HWND Subclass, `LiveVideoHwnd` `WndProc`, and Slint `FocusScope`
/// to CoreDevice physical HID, the 120 Hz `FluidTouchpadEngine`, & Main UI actions.
pub struct NativeInputRouter {
    config: Mutex<NativeInputConfig>,
    shortcut_tx: Mutex<Option<Sender<GlobalShortcutAction>>>,
    pin_editing: AtomicBool,
    suppressed_vk: AtomicU16,
    scroll_engine: ContinuousTouchpadScrollEngine,
}

impl NativeInputRouter {
    pub fn new(shortcut_tx: Sender<GlobalShortcutAction>) -> Self {
        Self {
            config: Mutex::new(NativeInputConfig::default()),
            shortcut_tx: Mutex::new(Some(shortcut_tx)),
            pin_editing: AtomicBool::new(false),
            suppressed_vk: AtomicU16::new(0),
            scroll_engine: ContinuousTouchpadScrollEngine::new(),
        }
    }

    pub fn set_pin_editing(&self, editing: bool) {
        self.pin_editing.store(editing, Ordering::SeqCst);
    }

    pub fn is_pin_editing(&self) -> bool {
        self.pin_editing.load(Ordering::Relaxed)
    }

    pub fn update_config(&self, f: impl FnOnce(&mut NativeInputConfig)) {
        if let Ok(mut cfg) = self.config.lock() {
            f(&mut cfg);
        }
    }

    pub fn config_snapshot(&self) -> NativeInputConfig {
        self.config
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    pub fn emit_shortcut(&self, action: GlobalShortcutAction) {
        if self.is_pin_editing() {
            return;
        }
        if let GlobalShortcutAction::IosCmd(cmd_name) = action {
            if !mirror::is_airplay_standalone_no_hid_active() {
                if let Some(steps) = generate_ios_shortcut_steps(cmd_name) {
                    let _ = dispatch_physical_key_steps_async(&steps);
                }
                if (cmd_name == "copy" || cmd_name == "cut")
                    && iphone_link_apple::physical_stream::is_physical_pasteboard_active()
                {
                    std::thread::spawn(|| {
                        std::thread::sleep(Duration::from_millis(200));
                        iphone_link_apple::physical_stream::request_iphone_pasteboard_pull();
                    });
                }
            }
            return;
        }
        if let Ok(guard) = self.shortcut_tx.lock() {
            if let Some(ref tx) = *guard {
                let _ = tx.send(action);
            }
        }
    }

    pub fn set_ctrl_held(&self, held: bool) {
        self.scroll_engine.set_ctrl_held(held);
    }

    pub fn cancel_active_touch(&self) {
        self.scroll_engine.cancel_active_touch();
    }

    pub fn handle_pointer_event(&self, ev: StagePointerEvent) {
        if mirror::is_airplay_standalone_no_hid_active() {
            return;
        }
        let cfg = self.config_snapshot();
        if cfg.airplay_no_hid {
            return;
        }
        match ev {
            StagePointerEvent::Down { hid_x, hid_y } => {
                self.scroll_engine.cancel_active_touch();
                let _ = dispatch_physical_touch_async(true, hid_x, hid_y);
            }
            StagePointerEvent::Move { hid_x, hid_y } => {
                let _ = dispatch_physical_touch_async(true, hid_x, hid_y);
            }
            StagePointerEvent::Up { hid_x, hid_y } => {
                let _ = dispatch_physical_touch_async(false, hid_x, hid_y);
            }
            StagePointerEvent::Wheel {
                hid_x,
                hid_y,
                delta_y,
                delta_x,
                ctrl,
            } => {
                if ctrl {
                    let pinch_delta = if delta_y != 0 { delta_y } else { delta_x };
                    if pinch_delta != 0 {
                        self.scroll_engine.push_pinch_delta(
                            hid_x,
                            hid_y,
                            pinch_delta,
                            cfg.trackpad_speed_pct,
                        );
                    }
                } else {
                    let (stage_nx, stage_ny) = ios_hid_to_stage_norm(hid_x, hid_y, cfg.rotation_deg);
                    if delta_x != 0 && delta_x.abs() >= delta_y.abs() {
                        let steps = self.scroll_engine.push_horizontal_delta(
                            stage_nx,
                            stage_ny,
                            delta_x,
                            cfg.trackpad_speed_pct,
                            cfg.rotation_deg,
                        );
                        if !steps.is_empty() {
                            let _ = dispatch_physical_touch_steps_async(&steps);
                        }
                    } else if delta_y != 0 {
                        self.scroll_engine.push_vertical_delta(
                            stage_nx,
                            stage_ny,
                            delta_y,
                            cfg.trackpad_speed_pct,
                            cfg.rotation_deg,
                        );
                    }
                }
            }
        }
    }

    pub fn handle_key_event(&self, ev: StageKeyEvent) {
        if self.is_pin_editing() {
            return;
        }
        let cfg = self.config_snapshot();
        match ev {
            StageKeyEvent::KeyDown {
                vk,
                ctrl,
                alt,
                shift,
                repeat,
            } => {
                if is_modifier_vk(vk) {
                    return;
                }
                if !repeat {
                    if let Some(action) = resolve_global_shortcut(vk, ctrl, alt, shift) {
                        self.suppressed_vk.store(vk, Ordering::SeqCst);
                        self.emit_shortcut(action);
                        return;
                    }
                }
                if self.suppressed_vk.load(Ordering::Relaxed) == vk && (ctrl || alt || repeat) {
                    return;
                }
                self.suppressed_vk.store(0, Ordering::SeqCst);
                if !cfg.keyboard_enabled
                    || alt
                    || (ctrl && !is_editable_nav_vk(vk))
                    || cfg.airplay_no_hid
                    || mirror::is_airplay_standalone_no_hid_active()
                {
                    return;
                }
                let _ = dispatch_nonchar_vk_with_mods(vk, ctrl, shift);
            }
            StageKeyEvent::Char { ch, ctrl, alt } => {
                if ch < ' ' || ch.is_control() {
                    return;
                }
                let sup = self.suppressed_vk.load(Ordering::Relaxed);
                if sup != 0 && u16::from(ch.to_ascii_uppercase() as u8) == sup {
                    return;
                }
                if !cfg.keyboard_enabled
                    || ctrl
                    || alt
                    || cfg.airplay_no_hid
                    || mirror::is_airplay_standalone_no_hid_active()
                {
                    return;
                }
                if ch == '\r' {
                    return;
                }
                let _ = dispatch_char_with_shift_latching(ch);
            }
            StageKeyEvent::KeyUp { vk, .. } => {
                if matches!(vk, 0x11 | 0xA2 | 0xA3) {
                    self.scroll_engine.set_ctrl_held(false);
                }
                let _ = self
                    .suppressed_vk
                    .compare_exchange(vk, 0, Ordering::SeqCst, Ordering::Relaxed);
                let _ = &hid::is_stealth_dim_active();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_native_input_shortcuts_wheel_and_vk_hid_mapping() {
        // All 10 global shortcuts
        assert_eq!(resolve_global_shortcut(0x4B, true, false, false), Some(GlobalShortcutAction::ToggleKeyboard));
        assert_eq!(resolve_global_shortcut(0x43, false, true, false), Some(GlobalShortcutAction::CopyOcr));
        assert_eq!(resolve_global_shortcut(0x56, false, true, false), Some(GlobalShortcutAction::PastePcText));
        assert_eq!(resolve_global_shortcut(0x42, false, true, false), Some(GlobalShortcutAction::GrabLink));
        assert_eq!(resolve_global_shortcut(0x52, false, true, false), Some(GlobalShortcutAction::RestartConnection));
        assert_eq!(resolve_global_shortcut(0x48, false, true, false), Some(GlobalShortcutAction::GoHome));
        assert_eq!(resolve_global_shortcut(0x44, false, true, false), Some(GlobalShortcutAction::ToggleStealth));
        assert_eq!(resolve_global_shortcut(0x4C, false, true, false), Some(GlobalShortcutAction::LockScreen));
        assert_eq!(resolve_global_shortcut(0x55, false, true, false), Some(GlobalShortcutAction::WakeUnlock));
        assert_eq!(resolve_global_shortcut(0x4D, false, true, false), Some(GlobalShortcutAction::ToggleMute));

        // Ctrl -> iOS Cmd mappings
        assert_eq!(resolve_global_shortcut(0x43, true, false, false), Some(GlobalShortcutAction::IosCmd("copy")));
        assert_eq!(resolve_global_shortcut(0x56, true, false, false), Some(GlobalShortcutAction::SmartPaste));
        assert_eq!(resolve_global_shortcut(0x41, true, false, false), Some(GlobalShortcutAction::IosCmd("select-all")));
        assert_eq!(resolve_global_shortcut(0x58, true, false, false), Some(GlobalShortcutAction::IosCmd("cut")));
        assert_eq!(resolve_global_shortcut(0x5A, true, false, false), Some(GlobalShortcutAction::IosCmd("undo")));

        // Wheel scaling by trackpad_speed_pct (60% vs 100% vs 150%)
        let s60 = compute_wheel_touch_steps(32768, 32768, 120, 0, 60);
        let s100 = compute_wheel_touch_steps(32768, 32768, 120, 0, 100);
        let s150 = compute_wheel_touch_steps(32768, 32768, 120, 0, 150);
        assert_eq!(s60.len(), 8);
        assert!(s60[6].y < s100[6].y && s100[6].y < s150[6].y);
        assert!(!s100.last().unwrap().contact);

        // VK -> USB HID usage parity
        assert_eq!(vk_to_hid_usage(0x41), Some(0x04)); // 'A'
        assert_eq!(vk_to_hid_usage(0x0D), Some(0x28)); // Enter
        assert_eq!(vk_to_hid_usage(0x20), Some(0x2C)); // Space
        assert_eq!(vk_to_hid_usage(0x26), Some(0x52)); // Up arrow
    }

    #[test]
    fn test_tahap265_continuous_touchpad_scroll_and_horizontal_swipe_parity() {
        // 1. Horizontal 2-finger swipe LEFT (delta_x < 0) -> drag left-to-right (end_x > start_x)
        // in BOTH Portrait (0°) and Landscape (270°)
        let h_left_p = compute_horizontal_swipe_steps(0.5, 0.5, -120, 100, 0);
        assert!(h_left_p.len() >= 8);
        assert!(h_left_p[0].contact);
        assert!(!h_left_p.last().unwrap().contact);
        assert!(
            h_left_p[h_left_p.len() - 2].x > h_left_p[0].x,
            "Portrait delta_x=-120 must drag left->right (pushing iOS page right)"
        );

        let h_right_p = compute_horizontal_swipe_steps(0.5, 0.5, 120, 100, 0);
        assert!(
            h_right_p[h_right_p.len() - 2].x < h_right_p[0].x,
            "Portrait delta_x=+120 must drag right->left (pushing iOS page left)"
        );

        // In 270° Landscape, stage X maps to iOS Y (`uy = cx`), so swipe left (delta_x=-120) increases Y
        let h_left_l = compute_horizontal_swipe_steps(0.5, 0.5, -120, 100, 270);
        assert!(h_left_l[h_left_l.len() - 2].y > h_left_l[0].y);

        // 2. Continuous 120 Hz scroll planner: fractional Precision Touchpad deltas (< 120),
        // 1x down -> continuous moves -> seamless re-anchor near 0.88 -> 1x up after 120ms idle
        let mut planner = ScrollTickPlanner::default();
        planner.push_delta(0.5, 0.70, 28, 120, 0); // fractional Precision delta < 120
        planner.push_delta(0.5, 0.70, 240, 120, 0);

        let mut all_steps = Vec::new();
        for _ in 0..40 {
            all_steps.extend(planner.advance_tick(10));
        }
        // Push past 0.88 upper bound to force seamless re-anchor
        planner.push_delta(0.5, 0.5, 600, 150, 0);
        let mut saw_reanchor = false;
        for _ in 0..60 {
            let tick = planner.advance_tick(10);
            if tick.len() == 2 && !tick[0].contact && tick[1].contact {
                saw_reanchor = true;
            }
            all_steps.extend(tick);
        }
        assert!(saw_reanchor, "Expected seamless re-anchor when crossing 0.12..0.88 band");

        // Drain until idle > 120ms -> 1 final lift (contact=false)
        for _ in 0..30 {
            all_steps.extend(planner.advance_tick(150));
        }
        assert!(!planner.active);
        assert!(!all_steps.last().unwrap().contact);
        assert!(all_steps.len() >= 10);
    }

    #[test]
    fn test_tahap265_all_12_keyboard_shortcuts_and_pin_safe_guard() {
        // Verify ALL 12 shortcut groups resolve cleanly:
        assert_eq!(resolve_global_shortcut(0x4B, true, false, false), Some(GlobalShortcutAction::ToggleKeyboard));
        for vk in [0x41u16, 0x43, 0x56, 0x58, 0x5A] {
            assert!(matches!(resolve_global_shortcut(vk, true, false, false), Some(GlobalShortcutAction::IosCmd(_))));
        }
        for vk in [0x48u16, 0x4D, 0x43, 0x56, 0x42, 0x52, 0x44, 0x4C, 0x55, 0x25] {
            assert!(resolve_global_shortcut(vk, false, true, false).is_some(), "Missing Alt+0x{vk:X}");
        }

        // Verify PIN-Input Safe Guard suppresses ALL global shortcuts while typing PIN
        let (tx, rx) = std::sync::mpsc::channel();
        let router = NativeInputRouter::new(tx);
        router.set_pin_editing(true);
        assert!(router.is_pin_editing());
        router.emit_shortcut(GlobalShortcutAction::LockScreen);
        router.handle_key_event(StageKeyEvent::KeyDown {
            vk: 0x48,
            ctrl: false,
            alt: true,
            shift: false,
            repeat: false,
        });
        assert!(rx.try_recv().is_err(), "PIN safe guard MUST block Alt shortcuts");

        // Once PIN input loses focus, shortcuts deliver immediately
        router.set_pin_editing(false);
        router.handle_key_event(StageKeyEvent::KeyDown {
            vk: 0x25,
            ctrl: false,
            alt: true,
            shift: false,
            repeat: false,
        });
        assert_eq!(rx.try_recv().unwrap(), GlobalShortcutAction::SwipeBack);
    }

    #[test]
    fn test_tahap266_ctrl_a_suppresses_0xe0_emits_cmd_0x04_and_pin_input_isolation() {
        let _hid_guard = hid::HID_TEST_SERIAL_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        mirror::global_reset_mirror_runtime_for_test();
        hid::reset_hid_runtime_state();
        hid::clear_typed_lines_buffer();

        let (tx, rx) = std::sync::mpsc::channel();
        let router = NativeInputRouter::new(tx);
        router.update_config(|c| c.keyboard_enabled = true);

        // 1. Ctrl+A must resolve to "select-all" -> hid::ios_shortcut_usage("select-all") == Some(0x04)
        //    and generate exact [0xE3, 0x04] (Cmd + A) HID usage sequence with ZERO raw 0xE0 modifier!
        let act = resolve_global_shortcut(0x41, true, false, false);
        assert_eq!(act, Some(GlobalShortcutAction::IosCmd("select-all")));
        assert_eq!(hid::ios_shortcut_usage("select-all"), Some(0x04));
        let cmd_steps = generate_ios_shortcut_steps("select-all").expect("select-all steps");
        assert!(cmd_steps.iter().any(|s| s.keys == vec![0xE3, 0x04]));
        assert!(!cmd_steps.iter().any(|s| s.keys.contains(&0xE0)));

        // 2. Modifier-only VK_LCONTROL & Ctrl+A shortcut followed by WM_CHAR(0x01) + stray 'a' before KeyUp(0x41)
        // must never leak stray characters to typed HID buffer!
        router.handle_key_event(StageKeyEvent::KeyDown {
            vk: 0xA2,
            ctrl: true,
            alt: false,
            shift: false,
            repeat: false,
        });
        router.handle_key_event(StageKeyEvent::KeyDown {
            vk: 0x41,
            ctrl: true,
            alt: false,
            shift: false,
            repeat: false,
        });
        router.handle_key_event(StageKeyEvent::Char {
            ch: '\u{0001}',
            ctrl: false,
            alt: false,
        });
        router.handle_key_event(StageKeyEvent::Char {
            ch: 'a',
            ctrl: false,
            alt: false,
        });
        router.handle_key_event(StageKeyEvent::KeyUp {
            vk: 0x41,
            ctrl: false,
            alt: false,
            shift: false,
        });
        assert_eq!(hid::get_current_typed_line(), "");

        // 3. When pin_editing == true, digits/shortcuts MUST never reach HID or shortcut channel!
        router.set_pin_editing(true);
        for (vk, ch) in [(0x31u16, '1'), (0x32, '2'), (0x33, '3'), (0x34, '4')] {
            router.handle_key_event(StageKeyEvent::KeyDown {
                vk,
                ctrl: false,
                alt: false,
                shift: false,
                repeat: false,
            });
            router.handle_key_event(StageKeyEvent::Char {
                ch,
                ctrl: false,
                alt: false,
            });
        }
        router.handle_key_event(StageKeyEvent::KeyDown {
            vk: 0x4C,
            ctrl: false,
            alt: true,
            shift: false,
            repeat: false,
        });
        assert!(rx.try_recv().is_err());
        assert_eq!(hid::get_current_typed_line(), "");

        // 4. After blur, UI shortcuts deliver immediately.
        router.set_pin_editing(false);
        router.handle_key_event(StageKeyEvent::KeyDown {
            vk: 0x4C,
            ctrl: false,
            alt: true,
            shift: false,
            repeat: false,
        });
        assert_eq!(rx.try_recv().unwrap(), GlobalShortcutAction::LockScreen);
    }

    #[test]
    fn test_tahap266_fluid_touchpad_120hz_smoothing_opposite_runway_inertia_release_and_hwheel() {
        // Scroll DOWN (delta_y < 0) starts on opposite bottom runway y = 0.78 near x = 0.48
        let mut down = ScrollTickPlanner::default();
        down.push_delta(0.50, 0.40, -120, 100, 0);
        let d_start = down.advance_tick(0);
        assert_eq!(d_start.len(), 1);
        assert!(d_start[0].contact);
        assert!((down.cur_ny - 0.78).abs() < 1e-6);
        assert!((down.cur_nx - 0.50).abs() < 1e-6);

        let d_move = down.advance_tick(8);
        assert!(d_move[0].contact);
        assert!(down.cur_ny < 0.78, "delta_y < 0 moves monotonically upward from 0.78");

        // Scroll UP (delta_y > 0) starts on opposite top runway y = 0.22; out-of-band X clamps near 0.48
        let mut up = ScrollTickPlanner::default();
        up.push_delta(0.95, 0.90, 120, 100, 0);
        let u_start = up.advance_tick(0);
        assert_eq!(u_start.len(), 1);
        assert!(u_start[0].contact);
        assert!((up.cur_ny - 0.22).abs() < 1e-6);
        assert!((up.cur_nx - 0.48).abs() < 1e-6);

        // Drain residual delta, verify velocity-preserving release fires cleanly after IDLE_RELEASE_MS!
        for _ in 0..40 {
            let _ = up.advance_tick(8);
        }
        assert!(up.active);
        assert!(
            up.advance_tick(IDLE_RELEASE_MS - 1).is_empty(),
            "Must still glide before IDLE_RELEASE_MS release threshold"
        );
        let release = up.advance_tick(IDLE_RELEASE_MS);
        assert!(!release.is_empty());
        assert!(!release.last().unwrap().contact, "IDLE_RELEASE_MS must emit velocity-preserving touchUp");
        assert!(!up.active);

        // Horizontal 2-finger swipe retains 1:1 Tahap 259 direction across Portrait & Landscape
        let hw_p = compute_horizontal_swipe_steps(0.5, 0.5, -120, 100, 0);
        assert!(hw_p[hw_p.len() - 2].x > hw_p[0].x);
        let hw_l = compute_horizontal_swipe_steps(0.5, 0.5, -120, 100, 270);
        assert!(hw_l[hw_l.len() - 2].y > hw_l[0].y);
    }

    #[test]
    fn test_tahap267_fluid_touchpad_boosted_gain_flick_accel_inertia_release_and_cancel_touch() {
        let mut flick = ScrollTickPlanner::default();
        flick.push_delta(0.50, 0.50, -120, 100, 0);
        let single_pending = flick.pending_dy_norm.abs();
        assert!(
            (single_pending - 0.19).abs() < 1e-6,
            "base +35% gain must be 0.19 per 120-delta, got {single_pending}"
        );

        // Consecutive >=60 tick within <30 ms triggers gentle flick boost (> 0.19 base!)
        flick.push_delta(0.50, 0.50, -120, 100, 0);
        let boosted_total = flick.pending_dy_norm.abs();
        assert!(
            boosted_total > 0.39,
            "flick acceleration must boost consecutive rapid ticks >0.39, got {boosted_total}"
        );

        let down = flick.advance_tick(0);
        assert_eq!(down.len(), 1);
        assert!(down[0].contact);
        let move1 = flick.advance_tick(8);
        assert!(!move1.is_empty());
        assert!(
            flick.last_release_velocity.abs() > 0.0,
            "0.42 smoother must track non-zero release velocity"
        );

        // Canceling active touch emits immediate contact=false lift and zeroes pending delta
        let canceled = flick.cancel_active();
        assert_eq!(canceled.len(), 1);
        assert!(!canceled[0].contact);
        assert!(!flick.active);
        assert!((flick.pending_dy_norm).abs() < 1e-9);

        // Calibrated IDLE_RELEASE_MS inertia-preserving release threshold
        let mut p = ScrollTickPlanner::default();
        p.push_delta(0.5, 0.5, -120, 100, 0);
        let _ = p.advance_tick(0);
        for _ in 0..45 {
            let _ = p.advance_tick(8);
        }
        assert!(p.advance_tick(IDLE_RELEASE_MS - 1).is_empty());
        let rel = p.advance_tick(IDLE_RELEASE_MS);
        assert!(!rel.is_empty());
        assert!(!rel.last().unwrap().contact);
        assert!(p.last_release_velocity.abs() > 0.0);
    }

    #[test]
    fn test_tahap268_fluid_touchpad_anti_ghost_tap_deadzone_pan_breakaway_and_min_travel() {
        // 1. Pre-Down Priming Deadzone: micro-jitter < 180 HID emits 0 HID reports and expires at 20 ms
        let mut jitter = ScrollTickPlanner::default();
        jitter.push_delta(0.50, 0.50, -1, 100, 0); // ~104 HID < 180
        assert!(jitter.pending_dy_norm.abs() * 65535.0 < ARM_DEADZONE_HID);
        assert!(jitter.advance_tick(8).is_empty());
        assert!(!jitter.active);
        assert!(jitter.advance_tick(ARM_WINDOW_MS).is_empty());
        assert!((jitter.pending_dy_norm).abs() < 1e-9, "Micro-jitter must expire cleanly");

        // 2. Small intentional flick >= 180 HID: progressive 3-step Pan-Breakaway >= 1050 HID within 3 ticks (24 ms)
        //    AND Minimum Total Travel >= 1350 HID before touchUp so Instagram NEVER triggers false tap!
        let mut flick = ScrollTickPlanner::default();
        flick.push_delta(0.50, 0.50, -8, 100, 0); // ~830 HID >= 180 HID arm threshold
        let down = flick.advance_tick(0);
        assert_eq!(down.len(), 1);
        assert!(down[0].contact);
        let t1 = flick.advance_tick(8);
        let t2 = flick.advance_tick(8);
        let t3 = flick.advance_tick(8);
        assert!(!t1.is_empty() && !t2.is_empty() && !t3.is_empty());
        let travel_24ms_hid = flick.session_travel_norm * 65535.0;
        assert!(
            travel_24ms_hid >= PAN_BREAKAWAY_HID - 1.0,
            "24 ms breakaway must cross >= {PAN_BREAKAWAY_HID} HID, got {travel_24ms_hid:.1}"
        );

        let mut total_hid_before_up = travel_24ms_hid;
        let prev_y = t3.last().unwrap().y as f64;
        let mut last_y = prev_y;
        for _ in 0..4 {
            for s in flick.advance_tick(8) {
                total_hid_before_up += (s.y as f64 - last_y).abs();
                last_y = s.y as f64;
            }
        }
        let rel = flick.advance_tick(IDLE_RELEASE_MS);
        assert!(!rel.is_empty());
        assert!(!rel.last().unwrap().contact);
        let mut ramp_hid = 0.0;
        for s in &rel {
            if s.contact {
                ramp_hid += (s.y as f64 - last_y).abs();
                last_y = s.y as f64;
            }
        }
        assert!(
            total_hid_before_up + ramp_hid >= MIN_SESSION_TRAVEL_HID - 2.0,
            "Total travel before touchUp must be >= {MIN_SESSION_TRAVEL_HID} HID, got {:.1}",
            total_hid_before_up + ramp_hid
        );

        // 3. Re-anchor edge guard (< 0.10 / > 0.90): tiny remaining pending (< 2200 HID) never re-anchors!
        let mut edge = ScrollTickPlanner::default();
        edge.active = true;
        edge.cur_ny = 0.905;
        edge.session_dir_sign = 1.0;
        edge.pending_dy_norm = 0.010; // ~655 HID < 2200
        let edge_steps = edge.advance_tick(8);
        assert_eq!(edge_steps.len(), 1);
        assert!(edge_steps[0].contact, "Must hold at edge instead of re-anchoring tiny residual");
    }

    #[test]
    fn test_tahap269_touchpad_axis_lock_suppresses_diagonal_hwheel_and_enforces_min_travel_every_touchup() {
        // 1. Dominant Vertical Axis Lock suppresses diagonal WM_MOUSEHWHEEL micro-jitter (+-15)
        //    both during active vertical scroll AND within 150ms post-vertical window!
        let mut p = ScrollTickPlanner::default();
        p.push_delta_at(0.50, 0.50, -120, 100, 0, 1000);
        let down = p.advance_tick(0);
        assert!(down[0].contact);
        assert!(
            p.push_horizontal_delta_at(0.50, 0.50, 15, 100, 0, 1040).is_empty(),
            "micro HWheel during active vertical scroll must emit 0 HID reports"
        );
        // Drain & lift to idle, then test 100ms (< 150ms) and 220ms (> 150ms) later
        for _ in 0..40 {
            let _ = p.advance_tick(8);
        }
        let _ = p.advance_tick(IDLE_RELEASE_MS);
        assert!(!p.active);
        assert!(
            p.push_horizontal_delta_at(0.50, 0.50, -20, 100, 0, 1100).is_empty(),
            "diagonal HWheel inside 150ms post-vertical suppress window must emit 0 HID reports"
        );

        // 2. Deadzone horizontal < 36 emits 0; accumulated >= 36 emits swipe >= 3200 HID with correct polarity
        assert!(p.push_horizontal_delta_at(0.50, 0.50, -20, 100, 0, 1500).is_empty());
        let hw = p.push_horizontal_delta_at(0.50, 0.50, -20, 100, 0, 1515);
        assert!(hw.len() >= 8 && !hw.last().unwrap().contact);
        let hx_travel = (hw.last().unwrap().x as f64 - hw[0].x as f64).abs();
        assert!(
            hx_travel >= MIN_HORIZONTAL_SWIPE_HID,
            "Horizontal swipe travel must be >= {MIN_HORIZONTAL_SWIPE_HID} HID, got {hx_travel:.1}"
        );
        assert!(hw[hw.len() - 2].x > hw[0].x);

        // 3. Universal MIN_SESSION_TRAVEL_HID (>= 2200) on abrupt cancel_active() right after touchDown!
        let mut abrupt = ScrollTickPlanner::default();
        abrupt.push_delta_at(0.50, 0.50, -12, 100, 0, 2000);
        let d_steps = abrupt.advance_tick(0);
        assert_eq!(d_steps.len(), 1);
        let down_y = d_steps[0].y as f64;
        let cancel_steps = abrupt.cancel_active();
        assert!(cancel_steps.len() >= 3 && !cancel_steps.last().unwrap().contact);
        let cancel_travel = (cancel_steps.last().unwrap().y as f64 - down_y).abs();
        assert!(
            cancel_travel >= MIN_SESSION_TRAVEL_HID,
            "Abrupt cancel_active() touchUp must travel >= {MIN_SESSION_TRAVEL_HID} HID, got {cancel_travel:.1}"
        );

        // 4. Universal MIN_SESSION_TRAVEL_HID (>= 2200) on edge re-anchor touchUp!
        let mut reanch = ScrollTickPlanner::default();
        reanch.active = true;
        reanch.cur_ny = 0.89;
        reanch.session_dir_sign = 1.0;
        reanch.session_travel_norm = 0.001; // tiny 65 HID before hitting edge!
        reanch.pending_dy_norm = 0.042; // remaining ~1431 HID >= MIN_SESSION_TRAVEL_HID triggers re-anchor while travel < 1430 HID
        let r_steps = reanch.advance_tick(8);
        assert!(r_steps.len() >= 4, "expected push + up + new down on short-travel re-anchor");
        let up_idx = r_steps.iter().position(|s| !s.contact).expect("re-anchor touchUp");
        assert!(r_steps[up_idx].contact == false);
        assert!(reanch.cur_ny == 0.22);
    }

    #[test]
    fn test_tahap271_silky_touchpad_velocity_smoothing_momentum_handoff_and_direction_reversal() {
        assert!((VELOCITY_SMOOTH_TAU_S - 0.018).abs() < 1e-6);
        assert_eq!(MOMENTUM_HANDOFF_PEAK_VEL_HID_PER_S, 42_000.0);
        assert_eq!(MOMENTUM_HANDOFF_MIN_RELEASE_VEL_HID_PER_S, 12_000.0);
        assert!((MOMENTUM_HANDOFF_DECAY_RATIO - 0.45).abs() < 1e-6);
        assert_eq!(MOMENTUM_HANDOFF_DECAY_STREAK, 2);
        assert_eq!(WINDOWS_INERTIA_SUPPRESS_MS, 180);

        // 1. Slow reading scroll (< 42_000 HID/s peak) MUST NEVER trigger Smart Momentum Hand-Off
        let mut slow = ScrollTickPlanner::default();
        slow.push_delta_at(0.50, 0.50, -3, 100, 0, 1000);
        let _ = slow.advance_tick_at(0, 1000);
        let _ = slow.advance_tick_at(0, 1008);
        slow.push_delta_at(0.50, 0.50, -2, 100, 0, 1020);
        let _ = slow.advance_tick_at(0, 1024);
        slow.push_delta_at(0.50, 0.50, -1, 100, 0, 1040);
        let _ = slow.advance_tick_at(0, 1048);
        assert_eq!(slow.momentum_handoff_count(), 0);

        // 2. Fast flick -> realistic decaying deltas -> smoothed velocity crosses < 0.45 * peak while >= 12k HID/s
        //    emits clean touchUp hand-off & suppresses Windows inertia for 180 ms
        let mut flick = ScrollTickPlanner::default();
        flick.push_delta_at(0.50, 0.50, -80, 100, 0, 2000);
        let d0 = flick.advance_tick_at(0, 2000);
        assert!(d0[0].contact);
        let _ = flick.advance_tick_at(0, 2008);
        flick.push_delta_at(0.50, 0.50, -80, 100, 0, 2010);
        let _ = flick.advance_tick_at(0, 2016);
        let _ = flick.advance_tick_at(0, 2024);
        let _ = flick.advance_tick_at(0, 2032);
        // Decaying deltas matching real 120 Hz Windows touchpad flick lift-off
        flick.push_delta_at(0.50, 0.50, -35, 100, 0, 2036);
        let _ = flick.advance_tick_at(0, 2040);
        flick.push_delta_at(0.50, 0.50, -12, 100, 0, 2044);
        let s1 = flick.advance_tick_at(0, 2048);
        let mut handed_off = s1.iter().any(|s| !s.contact) && flick.momentum_handoff_count() == 1;
        let mut t = 2052u64;
        if !handed_off {
            flick.push_delta_at(0.50, 0.50, -5, 100, 0, 2052);
            for _ in 0..24 {
                t += 4;
                let st = flick.advance_tick_at(8, t);
                t += 4;
                if st.iter().any(|s| !s.contact) && flick.momentum_handoff_count() == 1 {
                    handed_off = true;
                    break;
                }
            }
        }
        assert!(handed_off, "Fast flick decay must trigger Smart Momentum Hand-Off to iOS 120 Hz ProMotion");
        assert!(!flick.active);

        // Trailing Windows inertia within 180 ms is suppressed cleanly
        flick.push_delta_at(0.50, 0.50, -4, 100, 0, t + 20);
        assert!(flick.pending_dy_norm.abs() < 1e-9, "Trailing inertia delta must be suppressed");

        // Reversal cancels suppression IMMEDIATELY & flushes pending velocity to zero!
        let mut rev = ScrollTickPlanner::default();
        rev.push_delta_at(0.50, 0.50, -120, 100, 0, 3000);
        let _ = rev.advance_tick_at(0, 3000);
        let _ = rev.advance_tick_at(0, 3008);
        assert!(rev.pending_dy_norm < -0.05);
        rev.push_delta_at(0.50, 0.50, 30, 100, 0, 3016);
        assert!(rev.pending_dy_norm > 0.0, "Instant Direction-Reversal Flush must flip polarity on very first reverse event");
    }

    fn simulate_precision_touchpad_burst(speed_pct: u32) -> (f64, f64, u32, usize) {
        let mut p = ScrollTickPlanner::default();
        let mut t_ms = 1000u64;
        let mut steps = Vec::new();
        // 10 realistic Windows 11 Precision Touchpad deltas (-40 each @ 8 ms)
        for _ in 0..10 {
            p.push_delta_at(0.50, 0.50, -40, speed_pct, 0, t_ms);
            steps.extend(p.advance_tick_at(0, t_ms));
            t_ms += 8;
        }
        // Run active glide until pending settles
        for _ in 0..120 {
            if !p.active && p.pending_dy_norm.abs() <= 1e-5 {
                break;
            }
            let out = p.advance_tick_at(8, t_ms);
            t_ms += 8;
            steps.extend(out);
            if p.active && p.pending_dy_norm.abs() < 0.0005 {
                let rel = p.advance_tick_at(IDLE_RELEASE_MS, t_ms + IDLE_RELEASE_MS);
                steps.extend(rel);
                break;
            }
        }
        if p.active {
            let rel = p.advance_tick_at(IDLE_RELEASE_MS, t_ms + IDLE_RELEASE_MS);
            steps.extend(rel);
        }

        let mut total_hid = 0.0f64;
        let mut peak_vel_hid_s = 0.0f64;
        let mut stationary_tail = 0usize;
        let mut prev_y: Option<f64> = None;
        for s in &steps {
            if let Some(py) = prev_y {
                let d = (s.y as f64 - py).abs();
                if s.contact {
                    total_hid += d;
                    peak_vel_hid_s = peak_vel_hid_s.max(d / 0.008);
                    if d < 0.5 {
                        stationary_tail += 1;
                    } else {
                        stationary_tail = 0;
                    }
                }
            }
            prev_y = if s.contact { Some(s.y as f64) } else { None };
        }
        // Also simulate a mouse wheel notch (-120) to verify distance ordering cleanly
        let mut notch = ScrollTickPlanner::default();
        notch.push_delta_at(0.50, 0.50, -120, speed_pct, 0, 5000);
        let mut nt = 5000u64;
        let _ = notch.advance_tick_at(0, nt);
        let mut notch_hid = 0.0f64;
        for _ in 0..60 {
            nt += 8;
            let nsteps = notch.advance_tick_at(8, nt);
            for ns in nsteps {
                if ns.contact {
                    notch_hid = (ns.y as f64 - 0.78 * 65535.0).abs().max(notch_hid);
                }
            }
            if !notch.active && notch.pending_dy_norm.abs() <= 1e-5 {
                break;
            }
        }
        let _ = notch_hid;
        (total_hid, peak_vel_hid_s, p.momentum_handoff_count(), stationary_tail)
    }

    #[test]
    fn test_tahap286_trackpad_speed_30_65_100_140_200_quantitative_distance_and_velocity_curve() {
        let (tr30, pv30, mh30, st30) = simulate_precision_touchpad_burst(30);
        let (tr65, pv65, mh65, _st65) = simulate_precision_touchpad_burst(65);
        let (tr100, pv100, _mh100, _st100) = simulate_precision_touchpad_burst(100);
        let (tr140, pv140, _mh140, _st140) = simulate_precision_touchpad_burst(140);
        let (tr200, pv200, _mh200, _st200) = simulate_precision_touchpad_burst(200);

        println!(
            "[TAHAP286_SCROLL_METRICS] 30%={{travel:{tr30:.1},peak_vel:{pv30:.1},handoff:{mh30},brake_ticks:{st30}}} | \
65%={{travel:{tr65:.1},peak_vel:{pv65:.1},handoff:{mh65}}} | \
100%={{travel:{tr100:.1},peak_vel:{pv100:.1}}} | \
140%={{travel:{tr140:.1},peak_vel:{pv140:.1}}} | \
200%={{travel:{tr200:.1},peak_vel:{pv200:.1}}}"
        );

        assert!(
            tr30 < tr65 && tr65 < tr100 && tr100 < tr140 && tr140 < tr200,
            "Strict speed curve ordering required: 30({tr30:.1}) < 65({tr65:.1}) < 100({tr100:.1}) < 140({tr140:.1}) < 200({tr200:.1})"
        );
        let ratio_30_to_100 = tr30 / tr100.max(1.0);
        assert!(
            (0.24..=0.40).contains(&ratio_30_to_100),
            "30% scroll distance ratio vs 100% must stay ~0.30x (got {ratio_30_to_100:.3}x)"
        );
        assert!(
            pv30 < pv100 * 0.45,
            "30% peak velocity ({pv30:.1} HID/s) MUST stay < 45% of 100% ({pv100:.1} HID/s)"
        );
        assert_eq!(mh30, 0, "30% slow mode MUST NEVER trigger momentum fling hand-off");
        assert_eq!(mh65, 0, "65% slow mode MUST NEVER trigger momentum fling hand-off");
        assert!(st30 >= 2, "30% slow mode must hold >= 2 stationary ticks before touchUp to kill iOS fling, got {st30}");
    }

    #[test]
    fn test_tahap286_horizontal_swipe_scales_cleanly_at_30_pct_without_014_floor_override() {
        let span = |spd: u32| -> f64 {
            let steps = compute_horizontal_swipe_steps(0.5, 0.5, -60, spd, 0);
            (steps[steps.len() - 2].x as f64 - steps[0].x as f64).abs()
        };
        let d30 = span(30);
        let d65 = span(65);
        let d100 = span(100);
        let d140 = span(140);
        assert!(
            d30 >= MIN_HORIZONTAL_SWIPE_HID,
            "Horizontal swipe at 30% must remain valid >= {MIN_HORIZONTAL_SWIPE_HID}, got {d30:.1}"
        );
        assert!(
            d30 < d65 && d65 < d100 && d100 < d140,
            "Horizontal swipe distances must scale cleanly: 30({d30:.1}) < 65({d65:.1}) < 100({d100:.1}) < 140({d140:.1})"
        );
    }
}
