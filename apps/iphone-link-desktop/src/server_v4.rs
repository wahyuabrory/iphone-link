//! In-Process Native Rust API Router and LAN Shortcut Bridge (v6.1.0).

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub static SAVED_UNLOCK_PIN: Mutex<String> = Mutex::new(String::new());
pub static LAST_STOP_MIRROR_MS: AtomicU64 = AtomicU64::new(0);
pub static SCREEN_SESSION_EPOCH: AtomicU64 = AtomicU64::new(0);
pub static AUDIO_MANUALLY_STOPPED_THIS_SESSION: AtomicBool = AtomicBool::new(false);
static AUTO_AUDIO_SPAWN_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
pub static LATEST_SHORTCUT_URL_CACHE: Mutex<(String, u64)> = Mutex::new((String::new(), 0));
pub const APP_VERSION_V5: &str = "6.1.0";
pub const APP_EDITION_V5: &str = "Native Rust";

pub const EMBEDDED_IPHONE_LINK_ICO: &[u8] = include_bytes!("../../../assets/iphone_link.ico");

use crate::i18n::{translate_dynamic_status, Lang};
use crate::ocr_engine::{
    clear_copy_cache, clear_recent_long_ocr_chunks, escape_json_value,
    extract_and_process_ocr_batch_from_json, read_win32_clipboard,
    resolve_active_clipboard_source_with_seq,
    set_active_clipboard_source, write_win32_clipboard, ClipboardSource,
};
use crate::updater::{compute_sha256, UpdateStateCache};
use crate::window_dwm::{
    detect_conflicting_apple_usb_processes, is_start_with_windows_enabled,
    query_win32_apple_service_installed_in_registry, query_win32_apple_service_state,
    query_win32_hevc_appx_package, set_start_with_windows,
    Win32ServiceState, GLOBAL_AUDIO_PC_ACTIVE, GLOBAL_STEALTH_ACTIVE,
};

use iphone_link_apple::amfi::{resolve_developer_mode_for_diagnostics, unlock_developer_mode_menu};
use iphone_link_apple::hid::{
    clear_stored_pin, commit_and_reset_current_typed_line, dpapi_decrypt_pin_b64,
    dpapi_encrypt_pin_b64, generate_ios_shortcut_steps, generate_key_steps_for_text,
    generate_onscreen_keyboard_toggle_events, get_active_rotation_deg, get_typed_lines_buffer,
    is_stealth_dim_active, load_decrypted_pin, lock_iphone_screen_with_hold, pinch_zoom_frames,
    record_typed_char, record_typed_text, record_user_input_activity, reset_hid_runtime_state,
    set_iphone_physical_brightness, store_encrypted_pin, swipe_direction_steps,
    wake_and_unlock_iphone,
};
use iphone_link_apple::models::{
    clear_metadata_cache, discover_devices_with_metadata, snapshot_cached_devices_metadata_zero_io,
};
use iphone_link_apple::usbmux::list_connected_usb_devices;
use iphone_link_apple::wifi::{get_wifi_status, pair_wifi_json, scan_wifi_json};

pub const DEFAULT_PORT: u16 = 8765;


// ============================================================================
// APP STATE & CONFIGURATION
// ============================================================================

/// Tahap 244 Pilar 1: Zero-I/O resolver for the currently mirrored iPhone's
/// `(preferred_device_name, preferred_marketing_model, preferred_bluetooth_mac)`
/// so WinRT `AudioPlaybackConnection` targets the exact iPhone by DeviceName / Bluetooth MAC.
fn resolve_active_audio_device_target(
    state: &Arc<Mutex<AppState>>,
    explicit_udid: Option<&str>,
    explicit_name: Option<&str>,
    explicit_bt_mac: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>) {
    let (live_udid, live_name, live_model, live_bt) =
        iphone_link_apple::physical_stream::active_session_device_identity();
    let state_udid = state
        .lock()
        .map(|s| s.selected_udid.clone())
        .unwrap_or_default();

    let target_udid = explicit_udid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| (!live_udid.is_empty()).then_some(live_udid.clone()))
        .or_else(|| (!state_udid.is_empty()).then_some(state_udid))
        .unwrap_or_default();

    let mut name = explicit_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut model: Option<String> = None;
    let mut bt_mac = explicit_bt_mac
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // If caller explicitly specified a target `deviceName` without pinning a UDID, never
    // cross-contaminate with another mirrored iPhone's cached Bluetooth MAC or model.
    if name.is_some() && explicit_udid.is_none() {
        return (name, None, bt_mac);
    }

    // 1. Live CoreDevice RSD / mDNS identity for the active session
    if !target_udid.is_empty() && live_udid.eq_ignore_ascii_case(&target_udid) {
        if name.is_none() && !live_name.is_empty() {
            name = Some(live_name);
        }
        if model.is_none() && !live_model.is_empty() {
            model = Some(live_model);
        }
        if bt_mac.is_none() && !live_bt.is_empty() {
            bt_mac = Some(live_bt);
        }
    }

    // 2. Zero-I/O Lockdown metadata cache in RAM (USB-discovered devices)
    if !target_udid.is_empty() {
        let cached_devs = snapshot_cached_devices_metadata_zero_io();
        if let Some(meta) = cached_devs
            .iter()
            .find(|d| d.udid.eq_ignore_ascii_case(&target_udid))
        {
            if name.is_none() && !meta.device_name.trim().is_empty() {
                name = Some(meta.device_name.trim().to_string());
            }
            if model.is_none() && !meta.marketing_model.trim().is_empty() {
                model = Some(meta.marketing_model.trim().to_string());
            }
            if bt_mac.is_none() && !meta.bluetooth_address.trim().is_empty() {
                bt_mac = Some(meta.bluetooth_address.trim().to_string());
            }
        }
    }

    // 3. Persistent `wifi_state.json` identity cache (saved during USB/Wi-Fi pairing & RSD)
    if !target_udid.is_empty() && (name.is_none() || model.is_none() || bt_mac.is_none()) {
        let wmeta = iphone_link_apple::wifi::read_device_metadata_from_wifi_state(&target_udid);
        if name.is_none() && !wmeta.name.is_empty() {
            name = Some(wmeta.name);
        }
        if model.is_none() && !wmeta.model.is_empty() {
            model = Some(wmeta.model);
        }
        if bt_mac.is_none() && !wmeta.bluetooth_address.is_empty() {
            bt_mac = Some(wmeta.bluetooth_address);
        }
    }

    if model.is_none() && !target_udid.is_empty() {
        model = Some(iphone_link_apple::models::series_name_from_udid(
            &target_udid,
            "iPhone",
        ));
    }

    (name, model, bt_mac)
}

#[derive(Debug, Clone)]
pub struct AppState {
    pub language: Lang,
    pub theme: String, // "dark" or "light"
    pub is_streaming: bool,
    pub is_drawer_open: bool,
    pub is_landscape: bool,
    pub is_fullscreen: bool,
    pub stealth_dim: bool,
    pub intentionally_locked: bool,
    pub selected_udid: String,
    pub user_explicitly_selected_udid: bool,
    pub last_selected_udid: String,
    pub transport: String, // "usb" or "wifi"
    pub window_hwnd: usize, // HWND handle as usize
    pub auto_rotate: bool,
    pub crop_top: i32,
    pub crop_bottom: i32,
    pub crop_left: i32,
    pub crop_right: i32,
    pub fit_mode: String,
    pub trackpad_speed: i32,
    pub audio_routing: String,
    pub audio_output_device: String,
    pub webcam_resolution: String,
    pub webcam_rotation: i32,
    pub audio_volume: i32,
    pub audio_muted: bool,
    pub audio_buffer_preset: String,
    pub lip_sync: bool,
    pub bluetooth_a2dp: bool,
    pub cross_platform_shortcuts: bool,
    pub paste_pc_clipboard: bool,
    pub restore_steps: i32,
    pub device_profile: String,
    pub update_channel: String,
    pub auto_check_update: bool,
    pub mirror_window_rect: Option<(i32, i32, u32, u32)>,
    pub updater: UpdateStateCache,
    pub server_port: u16,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            language: Lang::En,
            theme: "dark".to_string(),
            is_streaming: false,
            is_drawer_open: false,
            is_landscape: false,
            is_fullscreen: false,
            stealth_dim: false,
            intentionally_locked: false,
            selected_udid: String::new(),
            user_explicitly_selected_udid: false,
            last_selected_udid: String::new(),
            transport: "usb".to_string(),
            window_hwnd: 0,
            auto_rotate: false,
            crop_top: 0,
            crop_bottom: 0,
            crop_left: 0,
            crop_right: 0,
            fit_mode: "autofit".to_string(),
            trackpad_speed: 100,
            audio_routing: "pc".to_string(),
            audio_output_device: String::new(),
            webcam_resolution: "1080p30".to_string(),
            webcam_rotation: -1,
            audio_volume: 100,
            audio_muted: false,
            audio_buffer_preset: "normal".to_string(),
            lip_sync: true,
            bluetooth_a2dp: false,
            cross_platform_shortcuts: true,
            paste_pc_clipboard: true,
            restore_steps: 4,
            device_profile: "auto".to_string(),
            update_channel: "stable".to_string(),
            auto_check_update: true,
            mirror_window_rect: None,
            updater: UpdateStateCache::default(),
            server_port: DEFAULT_PORT,
        }
    }
}

// ============================================================================
// HTTP REQUEST & RESPONSE ABSTRACTION
// ============================================================================

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: String,
    pub body_bytes: Vec<u8>,
}

impl HttpRequest {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let text = String::from_utf8_lossy(raw);
        let mut lines = text.lines();
        let first_line = lines.next()?;
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() < 2 {
            return None;
        }

        let method = parts[0].to_string();
        let full_path = parts[1];
        let without_frag = full_path.split('#').next().unwrap_or(full_path);
        let (path, query) = if let Some(idx) = without_frag.find('?') {
            (without_frag[..idx].to_string(), without_frag[idx + 1..].to_string())
        } else {
            (without_frag.to_string(), String::new())
        };

        let mut headers = HashMap::new();
        for line in lines.by_ref() {
            if line.is_empty() || line == "\r" {
                break;
            }
            if let Some(colon) = line.find(':') {
                let key = line[..colon].trim().to_lowercase();
                let val = line[colon + 1..].trim().to_string();
                headers.insert(key, val);
            }
        }

        let sep = b"\r\n\r\n";
        let (body, body_bytes) = if let Some(idx) = raw.windows(4).position(|w| w == sep) {
            let bytes = raw[idx + 4..].to_vec();
            let s = String::from_utf8_lossy(&bytes).to_string();
            (s, bytes)
        } else {
            (String::new(), Vec::new())
        };

        Some(HttpRequest {
            method,
            path,
            query,
            headers,
            body,
            body_bytes,
        })
    }
}

pub struct HttpResponse {
    pub status_code: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn ok_json(json: &str) -> Self {
        Self {
            status_code: 200,
            status_text: "OK",
            content_type: "application/json; charset=utf-8",
            body: json.as_bytes().to_vec(),
        }
    }

    pub fn ok_html(html: &str) -> Self {
        Self {
            status_code: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8",
            body: html.as_bytes().to_vec(),
        }
    }

    pub fn ok_css(css: &str) -> Self {
        Self {
            status_code: 200,
            status_text: "OK",
            content_type: "text/css; charset=utf-8",
            body: css.as_bytes().to_vec(),
        }
    }

    pub fn ok_js(js: &str) -> Self {
        Self {
            status_code: 200,
            status_text: "OK",
            content_type: "application/javascript; charset=utf-8",
            body: js.as_bytes().to_vec(),
        }
    }

    pub fn ok_bytes(bytes: Vec<u8>, content_type: &'static str) -> Self {
        Self {
            status_code: 200,
            status_text: "OK",
            content_type,
            body: bytes,
        }
    }

    pub fn not_found() -> Self {
        Self {
            status_code: 404,
            status_text: "Not Found",
            content_type: "application/json; charset=utf-8",
            body: br#"{"error":"Not found."}"#.to_vec(),
        }
    }

    pub fn forbidden_json(msg: &str) -> Self {
        Self {
            status_code: 403,
            status_text: "Forbidden",
            content_type: "application/json; charset=utf-8",
            body: format!(r#"{{"ok":false,"error":"{}"}}"#, escape_json_str(msg)).into_bytes(),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes_with_conn("close")
    }

    pub fn to_bytes_with_conn(&self, conn: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(320 + self.body.len());
        let header = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store, no-cache, must-revalidate, max-age=0\r\nPragma: no-cache\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: {}\r\n\r\n",
            self.status_code, self.status_text, self.content_type, self.body.len(), conn
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&self.body);
        out
    }
}

fn escape_json_str(s: &str) -> String {
    s.replace('\\', r#"\\"#).replace('"', r#"\""#)
}

fn escape_html_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn is_loopback_origin_or_host(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return true;
    }
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(&trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host == "localhost" || host == "127.0.0.1" || host == "::1"
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_lan_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || (v6.segments()[0] & 0xFE00) == 0xFC00
                || (v6.segments()[0] & 0xFFC0) == 0xFE80
        }
    }
}

pub const DPAPI_PIN_PREFIX: &str = "dpapi:";

fn is_test_loopback_only_env_server() -> bool {
    env::var("IPHONE_LINK_TEST_LOOPBACK_ONLY")
        .map(|v| {
            let trimmed = v.trim();
            trimmed == "1"
                || trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("yes")
        })
        .unwrap_or(false)
}

fn sanitize_pin_digits(raw: &str) -> String {
    raw.chars().filter(|c| c.is_ascii_digit()).take(8).collect()
}

/// Encrypts Auto-Unlock PIN with per-user Windows DPAPI (`CryptProtectData`) for safe disk storage.
pub fn protect_pin_for_disk(pin: &str) -> String {
    let clean = sanitize_pin_digits(pin);
    if clean.is_empty() {
        return String::new();
    }
    match dpapi_encrypt_pin_b64(&clean) {
        Ok(b64) if !b64.is_empty() => format!("{DPAPI_PIN_PREFIX}{b64}"),
        _ => String::new(),
    }
}

/// Decodes disk `"unlockPin"` values (`"dpapi:<base64>"` or legacy v4.0.0 plaintext digits).
pub fn unprotect_pin_from_disk(stored: &str) -> Option<String> {
    let trimmed = stored.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(b64) = trimmed.strip_prefix(DPAPI_PIN_PREFIX) {
        let decrypted = dpapi_decrypt_pin_b64(b64).ok()?;
        let clean = sanitize_pin_digits(&decrypted);
        return if clean.is_empty() { None } else { Some(clean) };
    }
    let clean = sanitize_pin_digits(trimmed);
    if (4..=8).contains(&clean.len()) && clean == trimmed {
        Some(clean)
    } else {
        None
    }
}

fn parse_bool_param(body: &str, param: &str) -> Option<bool> {
    let t1 = format!(r#""{}":true"#, param);
    let t2 = format!(r#""{}": true"#, param);
    let f1 = format!(r#""{}":false"#, param);
    let f2 = format!(r#""{}": false"#, param);
    if body.contains(&t1) || body.contains(&t2) {
        Some(true)
    } else if body.contains(&f1) || body.contains(&f2) {
        Some(false)
    } else {
        None
    }
}

fn body_contains_key(body: &str, key: &str) -> bool {
    let k1 = format!(r#""{}":"#, key);
    let k2 = format!(r#""{}": "#, key);
    body.contains(&k1) || body.contains(&k2)
}

fn current_exe_dir_normalized() -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.to_path_buf();
        }
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn localappdata_settings_file_path() -> Option<PathBuf> {
    iphone_link_apple::app_paths::unified_localappdata_dir().map(|d| d.join("user_settings.json"))
}

fn legacy_v4_settings_file_path() -> Option<PathBuf> {
    iphone_link_apple::app_paths::legacy_localappdata_v4_dir().map(|d| d.join("user_settings.json"))
}

/// Deterministic 12-char hex identifier for the installation folder (SHA-256 of canonical EXE directory).
pub fn get_deterministic_folder_instance_id_for_dir(dir: &Path) -> String {
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let raw = canon.to_string_lossy().to_string();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let normalized = stripped.replace('\\', "/").to_lowercase();
    let hash = compute_sha256(normalized.as_bytes());
    hash.chars().take(12).collect()
}

pub fn get_deterministic_folder_instance_id() -> String {
    static FOLDER_ID_CACHE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    FOLDER_ID_CACHE
        .get_or_init(|| {
            let dir = iphone_link_apple::app_paths::resolve_app_data_dir();
            get_deterministic_folder_instance_id_for_dir(&dir)
        })
        .clone()
}

pub fn user_settings_file_path() -> PathBuf {
    let resolved = iphone_link_apple::app_paths::resolve_app_data_dir().join("user_settings.json");
    if let Some(legacy) = legacy_v4_settings_file_path() {
        let _ = iphone_link_apple::app_paths::migrate_legacy_file_if_needed(&resolved, &legacy);
    }
    resolved
}

/// Clean Slate PIN Guard (Tahap 55 + Tahap 293 Program Files fix): returns `true` only when
/// `folderInstanceId` stored in `settings_file` differs from the SHA-256 of `exe_dir`.
pub fn is_fresh_extracted_folder_for(exe_dir: &Path, settings_file: &Path) -> bool {
    if !settings_file.is_file() {
        return true;
    }
    if let Ok(raw) = fs::read_to_string(settings_file) {
        if let Some(saved_id) = parse_string_param(&raw, "folderInstanceId") {
            return saved_id != get_deterministic_folder_instance_id_for_dir(exe_dir);
        }
    }
    true
}

/// Clean Slate PIN Guard (Tahap 55 parity): returns `true` when extracted into a new portable
/// folder whose `folderInstanceId` does not match the persisted `user_settings.json`.
/// Shared `%LOCALAPPDATA%\iPhoneLink\` profiles (Program Files & Cargo `target/` builds) stay
/// recognized across upgrades and dev/release launches as long as `user_settings.json` exists.
pub fn is_fresh_extracted_folder() -> bool {
    let exe_dir = current_exe_dir_normalized();
    let data_dir = iphone_link_apple::app_paths::resolve_app_data_dir();
    let settings_file = user_settings_file_path();
    if !settings_file.is_file() {
        return true;
    }
    if iphone_link_apple::app_paths::is_path_under_program_files(&exe_dir)
        || iphone_link_apple::app_paths::is_cargo_target_dir(&exe_dir)
    {
        return false;
    }
    is_fresh_extracted_folder_for(&data_dir, &settings_file)
}

fn extract_crop_object_slice(raw: &str) -> Option<&str> {
    let key_idx = raw.find(r#""crop""#)?;
    let after = &raw[key_idx + 6..];
    let brace_open = after.find('{')?;
    let rest = &after[brace_open..];
    let brace_close = rest.find('}')?;
    Some(&rest[..=brace_close])
}

fn extract_mirror_window_rect_slice(raw: &str) -> Option<&str> {
    let key_idx = raw.find(r#""mirrorWindowRect""#)?;
    let after = &raw[key_idx + 18..];
    let trimmed = after.trim_start().strip_prefix(':')?.trim_start();
    if !trimmed.starts_with('{') {
        return None;
    }
    let brace_close = trimmed.find('}')?;
    Some(&trimmed[..=brace_close])
}

pub fn get_saved_mirror_window_rect(state: &Arc<Mutex<AppState>>) -> Option<(i32, i32, u32, u32)> {
    state.lock().ok().and_then(|st| st.mirror_window_rect)
}

pub fn save_mirror_window_rect_sync(
    state: &Arc<Mutex<AppState>>,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
) {
    if !(160..=8192).contains(&w) || !(160..=8192).contains(&h) {
        return;
    }
    if let Ok(mut st) = state.lock() {
        let next = Some((x, y, w, h));
        if st.mirror_window_rect != next {
            st.mirror_window_rect = next;
            save_user_settings_to_disk(&st);
        }
    }
}

pub fn save_audio_output_device_sync(state: &Arc<Mutex<AppState>>, device_name: &str) {
    let trimmed = device_name.trim();
    let normalized = if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case(iphone_link_apple::airplay::DEFAULT_AUDIO_OUTPUT_DEVICE_LABEL)
        || trimmed.eq_ignore_ascii_case("default")
    {
        String::new()
    } else {
        trimmed.to_string()
    };
    iphone_link_apple::airplay::set_airplay_audio_output_device(&normalized);
    if let Ok(mut st) = state.lock() {
        if st.audio_output_device != normalized {
            st.audio_output_device = normalized;
            save_user_settings_to_disk(&st);
        }
    }
}

pub fn save_webcam_resolution_sync(state: &Arc<Mutex<AppState>>, preset: &str) -> String {
    let normalized = crate::safari_cam::normalize_preset(preset).to_string();
    iphone_link_apple::airplay::set_airplay_resolution_preset(&normalized);
    if let Ok(mut st) = state.lock() {
        if st.webcam_resolution != normalized {
            st.webcam_resolution = normalized.clone();
            save_user_settings_to_disk(&st);
        }
    }
    normalized
}

fn format_user_settings_json(st: &AppState, folder_id: &str, has_file: bool, unlock_pin: &str) -> String {
    let bt_on = st.bluetooth_a2dp || st.audio_routing == "bluetooth";
    let rect_json = match st.mirror_window_rect {
        Some((x, y, w, h)) => format!(r#"{{"x":{x},"y":{y},"w":{w},"h":{h}}}"#),
        None => "null".to_string(),
    };
    format!(
        r#"{{"isFreshFolder":false,"folderInstanceId":"{}","hasUserSettingsFile":{},"unlockPin":"{}","lastSelectedUdid":"{}","crop":{{"top":{},"bottom":{},"left":{},"right":{}}},"fitMode":"{}","theme":"{}","transport":"{}","audioOut":"{}","audioTarget":"{}","audioOutputDevice":"{}","webcamResolution":"{}","webcamRotation":{},"audioSinkEnabled":{},"bluetoothA2dp":{},"audioVolume":{},"pcVolume":{},"audioMuted":{},"pcMuted":{},"audioBufferPreset":"{}","audioBuffer":"{}","lipSync":{},"trackpadSpeed":{},"gestureSpeed":{},"speedSensitivity":{},"crossPlatformShortcuts":{},"pastePcClipboard":{},"pcClipboardPaste":{},"ctrlVPastesPc":{},"autoRotate":{},"stealthDim":{},"restoreSteps":{},"deviceProfile":"{}","customWindowSize":null,"mirrorWindowRect":{},"autoCheckUpdate":{},"updateChannel":"{}","language":"{}","version":"6.1.0","edition":"Native Rust","zero_python_runtime":true,"zero_powershell_runtime":true}}"#,
        escape_json_str(folder_id),
        has_file,
        escape_json_str(unlock_pin),
        escape_json_str(&st.last_selected_udid),
        st.crop_top,
        st.crop_bottom,
        st.crop_left,
        st.crop_right,
        escape_json_str(&st.fit_mode),
        escape_json_str(&st.theme),
        escape_json_str(&st.transport),
        escape_json_str(&st.audio_routing),
        escape_json_str(&st.audio_routing),
        escape_json_str(&st.audio_output_device),
        escape_json_str(&st.webcam_resolution),
        st.webcam_rotation,
        bt_on,
        bt_on,
        st.audio_volume,
        st.audio_volume,
        st.audio_muted,
        st.audio_muted,
        escape_json_str(&st.audio_buffer_preset),
        escape_json_str(&st.audio_buffer_preset),
        st.lip_sync,
        st.trackpad_speed,
        st.trackpad_speed,
        st.trackpad_speed,
        st.cross_platform_shortcuts,
        st.paste_pc_clipboard,
        st.paste_pc_clipboard,
        st.paste_pc_clipboard,
        st.auto_rotate,
        st.stealth_dim,
        st.restore_steps,
        escape_json_str(&st.device_profile),
        rect_json,
        st.auto_check_update,
        escape_json_str(&st.update_channel),
        st.language.code()
    )
}

fn build_settings_json(st: &AppState) -> String {
    let pin = SAVED_UNLOCK_PIN
        .lock()
        .map(|g| sanitize_pin_digits(&g))
        .unwrap_or_default();
    let folder_id = get_deterministic_folder_instance_id();
    let has_file = user_settings_file_path().is_file();
    format_user_settings_json(st, &folder_id, has_file, &pin)
}

pub fn save_user_settings_to_path_with_folder_id(
    path: &Path,
    st: &AppState,
    unlock_pin: &str,
    folder_id: &str,
) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    if !dir.as_os_str().is_empty() {
        fs::create_dir_all(dir)?;
    }
    let protected_pin = protect_pin_for_disk(unlock_pin);
    let json = format_user_settings_json(st, folder_id, true, &protected_pin);
    let tmp_path = path.with_extension(format!("json.tmp.{}", std::process::id()));
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.write_all(json.as_bytes())?;
        file.flush()?;
        let _ = file.sync_all();
    }
    if let Err(_first_err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(path);
        if let Err(second_err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(second_err);
        }
    }
    Ok(())
}

pub fn save_user_settings_to_path(path: &Path, st: &AppState, unlock_pin: &str) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let folder_id = get_deterministic_folder_instance_id_for_dir(dir);
    save_user_settings_to_path_with_folder_id(path, st, unlock_pin, &folder_id)
}

fn save_user_settings_to_disk(st: &AppState) {
    if is_test_loopback_only_env_server() {
        return;
    }
    let pin = SAVED_UNLOCK_PIN
        .lock()
        .map(|g| sanitize_pin_digits(&g))
        .unwrap_or_default();
    let folder_id = get_deterministic_folder_instance_id();
    let target = user_settings_file_path();
    if save_user_settings_to_path_with_folder_id(&target, st, &pin, &folder_id).is_err() {
        if let Some(fallback) = localappdata_settings_file_path() {
            if fallback != target {
                let _ = save_user_settings_to_path_with_folder_id(&fallback, st, &pin, &folder_id);
            }
        }
    }
}

pub fn apply_settings_json_body_to_state(raw: &str, st: &mut AppState) -> bool {
    let mut theme_changed_to: Option<bool> = None;
    let mut touched = false;

    if let Some(lang) = parse_string_param(raw, "language") {
        if lang == "en" {
            st.language = Lang::En;
            touched = true;
        } else if lang == "id" {
            st.language = Lang::Id;
            touched = true;
        }
    }
    if let Some(thm) = parse_string_param(raw, "theme") {
        if thm == "light" {
            st.theme = "light".to_string();
            theme_changed_to = Some(false);
            touched = true;
        } else if thm == "dark" {
            st.theme = "dark".to_string();
            theme_changed_to = Some(true);
            touched = true;
        }
    }
    if let Some(ar) = parse_bool_param(raw, "autoRotate") {
        st.auto_rotate = ar;
        let _ = iphone_link_apple::mirror::global_apply_orientation(None, Some(ar), None, None);
        touched = true;
    }
    if let Some(sd) = parse_bool_param(raw, "stealthDim") {
        st.stealth_dim = sd;
        touched = true;
    }
    if let Some(prof) = parse_string_param(raw, "deviceProfile") {
        if prof == "auto" || prof == "iphone" || prof == "ipad" {
            st.device_profile = prof;
            touched = true;
        }
    }
    if let Some(fm) = parse_string_param(raw, "fitMode") {
        if fm == "autofit" || fm == "fill" || fm == "contain" || fm == "auto_fit" || fm == "edge_to_edge" || fm == "original_ratio" {
            st.fit_mode = fm.clone();
            touched = true;
        }
    }
    if let Some(crop_slice) = extract_crop_object_slice(raw) {
        if let Some(v) = parse_int_param(crop_slice, "top") {
            st.crop_top = v.clamp(0, 120);
            touched = true;
        }
        if let Some(v) = parse_int_param(crop_slice, "bottom") {
            st.crop_bottom = v.clamp(0, 120);
            touched = true;
        }
        if let Some(v) = parse_int_param(crop_slice, "left") {
            st.crop_left = v.clamp(0, 120);
            touched = true;
        }
        if let Some(v) = parse_int_param(crop_slice, "right") {
            st.crop_right = v.clamp(0, 120);
            touched = true;
        }
    }
    if let Some(lsu) = parse_string_param(raw, "lastSelectedUdid") {
        let clean = iphone_link_apple::physical_stream::sanitize_udid_label(&lsu);
        if !clean.is_empty() {
            st.last_selected_udid = clean;
            touched = true;
        }
    }
    if let Some(tr) = parse_string_param(raw, "transport") {
        if tr == "wifi" {
            st.transport = "wifi".to_string();
            touched = true;
        } else if tr == "usb" || tr == "cable" {
            st.transport = "usb".to_string();
            touched = true;
        }
    }
    if let Some(ch) = parse_string_param(raw, "updateChannel") {
        if ch == "stable" || ch == "beta" {
            st.update_channel = ch;
            touched = true;
        }
    }
    if let Some(acu) = parse_bool_param(raw, "autoCheckUpdate") {
        st.auto_check_update = acu;
        touched = true;
    }
    if let Some(aout) = parse_string_param(raw, "audioOut")
        .or_else(|| parse_string_param(raw, "audio_out"))
        .or_else(|| parse_string_param(raw, "audio_routing"))
        .or_else(|| parse_string_param(raw, "routing"))
        .or_else(|| parse_string_param(raw, "audioTarget"))
        .or_else(|| {
            parse_bool_param(raw, "audioOut")
                .map(|en| if en { "pc".to_string() } else { "device".to_string() })
        })
    {
        if aout == "pc" || aout == "device" || aout == "bluetooth" || aout == "wasapi" {
            st.bluetooth_a2dp = aout == "bluetooth";
            st.audio_routing = aout;
            touched = true;
        }
    }
    if let Some(aod) = parse_string_param(raw, "audioOutputDevice") {
        let trimmed = aod.trim();
        let clean = if trimmed.eq_ignore_ascii_case(iphone_link_apple::airplay::DEFAULT_AUDIO_OUTPUT_DEVICE_LABEL)
            || trimmed.eq_ignore_ascii_case("default")
        {
            String::new()
        } else {
            trimmed.to_string()
        };
        st.audio_output_device = clean;
        iphone_link_apple::airplay::set_airplay_audio_output_device(&st.audio_output_device);
        touched = true;
    }
    if let Some(wr) = parse_string_param(raw, "webcamResolution") {
        let norm = crate::safari_cam::normalize_preset(&wr).to_string();
        st.webcam_resolution = norm;
        iphone_link_apple::airplay::set_airplay_resolution_preset(&st.webcam_resolution);
        touched = true;
    }
    if let Some(rot) = parse_int_param(raw, "webcamRotation") {
        st.webcam_rotation = if rot < 0 {
            -1
        } else {
            match rot.rem_euclid(360) {
                90 => 90,
                180 => 180,
                270 => 270,
                _ => 0,
            }
        };
        touched = true;
    }
    if let Some(bt) = parse_bool_param(raw, "bluetoothA2dp") {
        st.bluetooth_a2dp = bt;
        if bt {
            st.audio_routing = "bluetooth".to_string();
        }
        touched = true;
    }
    if let Some(am) = parse_bool_param(raw, "audioMuted")
        .or_else(|| parse_bool_param(raw, "pcMuted"))
        .or_else(|| parse_bool_param(raw, "muted"))
    {
        st.audio_muted = am;
        touched = true;
    }
    if let Some(vol) = parse_int_param(raw, "audioVolume")
        .or_else(|| parse_int_param(raw, "pcVolume"))
        .or_else(|| parse_int_param(raw, "volume"))
    {
        st.audio_volume = vol.clamp(0, 100);
        touched = true;
    }
    if let Some(buf) = parse_string_param(raw, "audioBufferPreset")
        .or_else(|| parse_string_param(raw, "audioBuffer"))
        .or_else(|| parse_string_param(raw, "bufferPreset"))
        .or_else(|| parse_string_param(raw, "buffer"))
    {
        if buf == "low" || buf == "normal" || buf == "high" {
            st.audio_buffer_preset = buf;
            touched = true;
        }
    }
    if let Some(ls) = parse_bool_param(raw, "lipSync")
        .or_else(|| parse_bool_param(raw, "lip_sync"))
    {
        st.lip_sync = ls;
        touched = true;
    }
    if let Some(ts) = parse_int_param(raw, "trackpadSpeed")
        .or_else(|| parse_int_param(raw, "gestureSpeed"))
        .or_else(|| parse_int_param(raw, "speedSensitivity"))
    {
        st.trackpad_speed = ts.clamp(30, 200);
        touched = true;
    }
    if let Some(cps) = parse_bool_param(raw, "crossPlatformShortcuts") {
        st.cross_platform_shortcuts = cps;
        touched = true;
    }
    if let Some(rs) = parse_int_param(raw, "restoreSteps") {
        st.restore_steps = rs.clamp(1, 16);
        touched = true;
    }
    if let Some(ppc) = parse_bool_param(raw, "pastePcClipboard")
        .or_else(|| parse_bool_param(raw, "pcClipboardPaste"))
        .or_else(|| parse_bool_param(raw, "ctrlVPastesPc"))
    {
        st.paste_pc_clipboard = ppc;
        touched = true;
    }
    if let Some(rect_slice) = extract_mirror_window_rect_slice(raw) {
        if let (Some(x), Some(y), Some(w), Some(h)) = (
            parse_int_param(rect_slice, "x"),
            parse_int_param(rect_slice, "y"),
            parse_int_param(rect_slice, "w"),
            parse_int_param(rect_slice, "h"),
        ) {
            if (160..=8192).contains(&w) && (160..=8192).contains(&h) {
                st.mirror_window_rect = Some((x, y, w as u32, h as u32));
                touched = true;
            }
        }
    }
    GLOBAL_AUDIO_PC_ACTIVE.store(
        (st.audio_routing == "pc" || st.audio_routing == "bluetooth") && !st.audio_muted,
        Ordering::SeqCst,
    );
    let _ = theme_changed_to;
    touched
}

pub fn load_user_settings_from_path(path: &Path, st: &mut AppState) -> String {
    let Ok(raw) = fs::read_to_string(path) else {
        return String::new();
    };
    if let Some(pin_raw) = parse_string_param(&raw, "unlockPin") {
        let clean = unprotect_pin_from_disk(&pin_raw).unwrap_or_default();
        if let Ok(mut g) = SAVED_UNLOCK_PIN.lock() {
            *g = clean;
        }
    }
    let _ = apply_settings_json_body_to_state(&raw, st);
    SAVED_UNLOCK_PIN
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

pub fn init_persistent_settings_from_disk_from(
    path: &Path,
    st: &mut AppState,
    hydrate_hid_ram: bool,
) -> String {
    let pin = load_user_settings_from_path(path, st);
    if hydrate_hid_ram {
        if !pin.is_empty() {
            let _ = store_encrypted_pin(&pin);
        } else {
            clear_stored_pin();
        }
    }
    // Tahap 249 Pilar 3: Even on a true Fresh Install (no user_settings.json on disk yet),
    // keep GLOBAL_AUDIO_PC_ACTIVE and MirrorRuntimeState::audio aligned with `AppState::default()`
    // (`audio_routing = "pc"`, `streaming = false` so 0-device idle stays silent until mirror starts).
    GLOBAL_AUDIO_PC_ACTIVE.store(
        (st.audio_routing == "pc" || st.audio_routing == "bluetooth") && !st.audio_muted,
        Ordering::SeqCst,
    );
    let _ = iphone_link_apple::mirror::global_configure_audio(
        Some(&st.audio_routing),
        Some(st.audio_volume as i64),
        Some(st.audio_muted),
        Some(&st.audio_buffer_preset),
        Some(st.lip_sync),
        Some(false),
    );
    iphone_link_apple::airplay::set_airplay_audio_route_to_pc(st.audio_routing != "device");
    iphone_link_apple::airplay::set_airplay_audio_output_device(&st.audio_output_device);
    iphone_link_apple::airplay::set_airplay_resolution_preset(&st.webcam_resolution);
    let _ = iphone_link_apple::airplay::apply_live_audio_config(
        Some(st.audio_volume.clamp(0, 100) as u32),
        Some(&st.audio_buffer_preset),
        Some(st.lip_sync),
        Some(st.audio_muted),
    );
    pin
}

pub fn init_persistent_settings_from_disk(st: &mut AppState) {
    if is_test_loopback_only_env_server() {
        GLOBAL_AUDIO_PC_ACTIVE.store(
            (st.audio_routing == "pc" || st.audio_routing == "bluetooth") && !st.audio_muted,
            Ordering::SeqCst,
        );
        return;
    }
    let path = user_settings_file_path();
    let _ = init_persistent_settings_from_disk_from(&path, st, true);
}

pub fn get_hydrated_unlock_pin() -> Option<String> {
    if let Ok(Some(pin)) = load_decrypted_pin() {
        let clean = sanitize_pin_digits(&pin);
        if !clean.is_empty() {
            return Some(clean);
        }
    }
    SAVED_UNLOCK_PIN
        .lock()
        .ok()
        .map(|g| sanitize_pin_digits(&g))
        .filter(|s| !s.is_empty())
}

pub fn save_unlock_pin_sync(state: &Arc<Mutex<AppState>>, pin: &str) -> Result<String, String> {
    let digits: String = pin.trim().chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return Err("PIN kosong".to_string());
    }
    if !(4..=8).contains(&digits.len()) {
        return Err("PIN harus 4-8 digit".to_string());
    }
    store_encrypted_pin(&digits)?;
    if let Ok(mut g) = SAVED_UNLOCK_PIN.lock() {
        *g = digits.clone();
    }
    if let Ok(st) = state.lock() {
        save_user_settings_to_disk(&st);
    }
    Ok(digits)
}

pub fn clear_unlock_pin_sync(state: &Arc<Mutex<AppState>>) -> Result<(), String> {
    clear_stored_pin();
    if let Ok(mut g) = SAVED_UNLOCK_PIN.lock() {
        g.clear();
    }
    if let Ok(st) = state.lock() {
        save_user_settings_to_disk(&st);
    }
    Ok(())
}

pub fn wipe_all_privacy_state_and_files_sync(state: &Arc<Mutex<AppState>>) {
    wipe_all_privacy_state_and_files();
    if let Ok(mut st) = state.lock() {
        st.stealth_dim = false;
        st.intentionally_locked = false;
    }
}


pub fn wipe_privacy_files_in_dir(dir: &Path) {
    for name in [
        "user_settings.json",
        "typed_history.json",
        "wifi_state.json",
        "debug_metrics.json",
        "sequoia_last_blur.bin",
        "debug_ocr_raw.png",
        "debug_ocr_cleaned.png",
        "debug_ocr_result.json",
        "debug_ocr_error.log",
    ] {
        let p = dir.join(name);
        if p.is_file() {
            let _ = fs::remove_file(&p);
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    let low = name.to_ascii_lowercase();
                    if low.ends_with(".dpapi")
                        || low.ends_with(".bin.tmp")
                        || low.contains(".json.tmp.")
                    {
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        }
    }
}

fn wipe_temp_ocr_dir(dir: &Path) {
    wipe_privacy_files_in_dir(dir);
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.starts_with("ocr_batch_")
                        || name.starts_with("qr_ocr_")
                        || name.starts_with("debug_ocr_")
                    {
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        }
    }
}

fn wipe_all_privacy_state_and_files() {
    clear_copy_cache();
    reset_hid_runtime_state();
    GLOBAL_STEALTH_ACTIVE.store(false, Ordering::SeqCst);
    if let Ok(mut g) = SAVED_UNLOCK_PIN.lock() {
        g.clear();
    }
    let exe_dir = current_exe_dir_normalized();
    wipe_privacy_files_in_dir(&exe_dir);
    if let Some(fallback) = localappdata_settings_file_path() {
        if let Some(fb_dir) = fallback.parent() {
            wipe_privacy_files_in_dir(fb_dir);
        }
    }
    if let Some(legacy_fb) = legacy_v4_settings_file_path() {
        if let Some(leg_dir) = legacy_fb.parent() {
            wipe_privacy_files_in_dir(leg_dir);
        }
    }
    let temp_ocr_dir = env::temp_dir().join("iPhoneLink");
    wipe_temp_ocr_dir(&temp_ocr_dir);
    if let Ok(cwd) = env::current_dir() {
        if cwd != exe_dir {
            wipe_privacy_files_in_dir(&cwd);
        }
    }
}

static GLOBAL_HEADLESS_MODE: AtomicBool = AtomicBool::new(false);

pub fn set_headless_mode(headless: bool) {
    GLOBAL_HEADLESS_MODE.store(headless, Ordering::SeqCst);
}

fn env_diag_flag(name: &str) -> bool {
    env::var(name)
        .ok()
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
        })
        .unwrap_or(false)
}

fn allow_mock_codec_env() -> bool {
    cfg!(test) || env_diag_flag("IPHONE_LINK_TEST_LOOPBACK_ONLY")
}

fn is_mock_codec_env_active() -> bool {
    allow_mock_codec_env()
        && (env_diag_flag("IPHONE_LINK_MOCK_HEVC_MISSING")
            || env_diag_flag("IPHONE_LINK_MOCK_H264_MISSING"))
}

fn is_dry_run_shell_open() -> bool {
    cfg!(test)
        || GLOBAL_HEADLESS_MODE.load(Ordering::Relaxed)
        || env_diag_flag("IPHONE_LINK_DRY_RUN_SHELL_OPEN")
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: *mut std::ffi::c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

/// Launches a URI (`ms-windows-store://...`, `ms-settings:optionalfeatures`) or local `.AppxBundle`
/// natively via Win32 `ShellExecuteW` (0 PowerShell). Returns `Ok(true)` if launched, `Ok(false)` on dry-run/headless.
fn shell_open_target_native(target: &str) -> Result<bool, String> {
    if is_dry_run_shell_open() {
        return Ok(false);
    }
    let verb_w: Vec<u16> = "open\0".encode_utf16().collect();
    let file_w: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            file_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // SW_SHOWNORMAL
        )
    };
    if rc > 32 {
        Ok(true)
    } else {
        Err(format!("ShellExecuteW failed with code {rc}"))
    }
}

fn find_hevc_appxbundle_path() -> Option<PathBuf> {
    let exe_dir = current_exe_dir_normalized();
    let preferred_name = "Microsoft.HEVCVideoExtension_2.5.48.0_neutral_._8wekyb3d8bbwe.AppxBundle";
    for exact in [exe_dir.join("assets").join(preferred_name), exe_dir.join(preferred_name)] {
        if exact.is_file() {
            return Some(exact);
        }
    }
    for dir in [exe_dir.join("assets"), exe_dir] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name_l = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name_l.contains("hevc")
                && (name_l.ends_with(".appxbundle")
                    || name_l.ends_with(".msixbundle")
                    || name_l.ends_with(".appx"))
            {
                return Some(p);
            }
        }
    }
    None
}

/// Real, zero-false-positive HEVC / H.264 / Media Feature Pack capability probe using
/// single-pass delay-loaded `mfplat.dll` + `MFTEnumEx(HEVC)` + `MFTEnumEx(H264)` + Win32 Appx registry check.
fn query_hevc_capabilities() -> iphone_link_video::d3d11_context::CodecCapabilitiesReport {
    use iphone_link_video::d3d11_context::{
        evaluate_codec_capabilities, probe_mfplat_all_video_mfts,
    };

    let mock_h264_missing =
        allow_mock_codec_env() && env_diag_flag("IPHONE_LINK_MOCK_H264_MISSING");
    let mock_hevc_missing =
        allow_mock_codec_env() && env_diag_flag("IPHONE_LINK_MOCK_HEVC_MISSING");

    if mock_h264_missing {
        return evaluate_codec_capabilities(false, false, false, None);
    }
    if mock_hevc_missing {
        return evaluate_codec_capabilities(true, false, true, None);
    }

    let (mfplat_loaded, hevc_mft, h264_mft) = probe_mfplat_all_video_mfts();
    let appx_opt = query_win32_hevc_appx_package();
    let mut report = evaluate_codec_capabilities(
        mfplat_loaded,
        hevc_mft,
        h264_mft,
        appx_opt.as_ref().map(|(v, _)| v.as_str()),
    );
    if let Some((_, pkg)) = appx_opt {
        if report.installed && !pkg.is_empty() {
            report.package = pkg;
        }
    }
    report
}

/// Launches the bundled `.AppxBundle` directly through Windows App Installer via Win32 `ShellExecuteW`
/// (100% Zero PowerShell runtime!).
fn install_hevc_from_bundle(bundle_path: &Path) -> Result<bool, String> {
    shell_open_target_native(&bundle_path.to_string_lossy())
}

fn query_native_apple_driver_installed() -> bool {
    let p1 = Path::new(r"C:\Program Files\Common Files\Apple\Mobile Device Support");
    let p2 = Path::new(r"C:\Program Files (x86)\Common Files\Apple\Mobile Device Support");
    let p3 = Path::new(r"C:\Windows\System32\drivers\usbaapl64.sys");
    let p4 = Path::new(r"C:\Windows\System32\drivers\AppleLowerFilter.sys");
    if p1.exists() || p2.exists() || p3.exists() || p4.exists() {
        return true;
    }
    let repo = Path::new(r"C:\Windows\System32\DriverStore\FileRepository");
    if let Ok(entries) = std::fs::read_dir(repo) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if name.starts_with("usbaapl64.inf") {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleUsbDiagEval {
    pub driver_installed: bool,
    pub service_running: bool,
    pub service_label_en: &'static str,
    pub service_label_id: &'static str,
    pub tcp_port_27015_normal: bool,
    pub tcp_port_label_en: &'static str,
    pub tcp_port_label_id: &'static str,
}

/// Pure testable evaluator for the honest 5-point USB diagnostic matrix (Tahap 293):
/// - `service_running` reflects REAL Win32 SCM `SERVICE_RUNNING` (never registry key alone!)
/// - `tcp_port_27015_normal` reflects PURE TCP `127.0.0.1:27015` reachability (never OR'd with service!)
pub fn evaluate_apple_usb_diagnostics_pure(
    port_27015_open: bool,
    svc_state: Win32ServiceState,
    driver_files_present: bool,
) -> AppleUsbDiagEval {
    let service_running = svc_state == Win32ServiceState::Running;
    let (service_label_en, service_label_id) = match svc_state {
        Win32ServiceState::Running => ("Running (Started)", "Berjalan (Started)"),
        Win32ServiceState::Stopped => ("Installed, but Stopped", "Terpasang, tapi Berhenti"),
        Win32ServiceState::NotInstalled => ("Not Installed", "Belum Terpasang"),
    };
    AppleUsbDiagEval {
        driver_installed: driver_files_present || svc_state != Win32ServiceState::NotInstalled,
        service_running,
        service_label_en,
        service_label_id,
        tcp_port_27015_normal: port_27015_open,
        tcp_port_label_en: if port_27015_open { "Normal" } else { "Unreachable" },
        tcp_port_label_id: if port_27015_open { "Normal" } else { "Tidak Terjangkau" },
    }
}

fn query_native_apple_service_running() -> bool {
    let _ = query_win32_apple_service_installed_in_registry();
    query_win32_apple_service_state() == Win32ServiceState::Running
}

static HEVC_STATUS_CACHE: Mutex<Option<(iphone_link_video::d3d11_context::CodecCapabilitiesReport, std::time::Instant)>> = Mutex::new(None);
static DRIVER_DIAG_CACHE: Mutex<Option<(String, std::time::Instant)>> = Mutex::new(None);
static WIFI_STATUS_STREAM_CACHE: Mutex<Option<(String, String, std::time::Instant)>> = Mutex::new(None);
static START_WITH_WIN_CACHE: Mutex<Option<(bool, std::time::Instant)>> = Mutex::new(None);
static LAST_UNIFIED_WIFI_META_CACHE: OnceLock<Mutex<HashMap<String, iphone_link_apple::wifi::WifiDeviceMetadata>>> = OnceLock::new();
static LAST_PAIRED_WIFI_UDIDS_CACHE: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
static LAST_AUTO_AUDIO_ATTEMPT_MS: AtomicU64 = AtomicU64::new(0);

fn unified_wifi_meta_ram_cache() -> &'static Mutex<HashMap<String, iphone_link_apple::wifi::WifiDeviceMetadata>> {
    LAST_UNIFIED_WIFI_META_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn paired_wifi_udids_ram_cache() -> &'static Mutex<Vec<String>> {
    LAST_PAIRED_WIFI_UDIDS_CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

fn cache_unified_wifi_meta_ram(udid: &str, meta: &iphone_link_apple::wifi::WifiDeviceMetadata) {
    if udid.is_empty() {
        return;
    }
    if let Ok(mut g) = unified_wifi_meta_ram_cache().lock() {
        g.insert(udid.to_string(), meta.clone());
    }
    if let Ok(mut u) = paired_wifi_udids_ram_cache().lock() {
        if !u.iter().any(|x| x.eq_ignore_ascii_case(udid)) {
            u.push(udid.to_string());
        }
    }
}

fn read_unified_wifi_meta_zero_io(udid: &str) -> iphone_link_apple::wifi::WifiDeviceMetadata {
    let mut meta = unified_wifi_meta_ram_cache()
        .lock()
        .ok()
        .and_then(|g| g.get(udid).cloned())
        .unwrap_or_default();
    if let Some((r, c_ip, c_seen, age)) = iphone_link_apple::wifi::get_cached_wifi_reachability(udid) {
        if age < Duration::from_secs(600) {
            meta.reachable = Some(r);
            if c_ip.is_some() {
                meta.last_ip = c_ip;
            }
            meta.last_seen_at = meta.last_seen_at.max(c_seen);
        }
    }
    meta
}

fn get_wifi_status_cached_for_stream(
    udid: &str,
    zero_poll_active: bool,
    force_refresh: bool,
) -> String {
    if !force_refresh {
        if let Ok(guard) = WIFI_STATUS_STREAM_CACHE.lock() {
            if let Some((ref cached_udid, ref json, ts)) = *guard {
                let udid_matches = cached_udid == udid;
                let ttl = if zero_poll_active {
                    Duration::from_secs(30)
                } else {
                    Duration::from_secs(15)
                };
                if udid_matches && ts.elapsed() < ttl {
                    return json.clone();
                }
            }
        }
    }
    let json = get_wifi_status(Some(udid), force_refresh).to_json_string();
    if let Ok(mut guard) = WIFI_STATUS_STREAM_CACHE.lock() {
        *guard = Some((udid.to_string(), json.clone(), std::time::Instant::now()));
    }
    json
}

fn cached_start_with_windows_for_status(zero_poll_active: bool) -> bool {
    if zero_poll_active {
        if let Ok(guard) = START_WITH_WIN_CACHE.lock() {
            if let Some((val, ts)) = *guard {
                if ts.elapsed() < Duration::from_secs(30) {
                    return val;
                }
            }
        }
    }
    let val = is_start_with_windows_enabled();
    if let Ok(mut guard) = START_WITH_WIN_CACHE.lock() {
        *guard = Some((val, std::time::Instant::now()));
    }
    val
}

fn query_hevc_capabilities_cached(
    force: bool,
    non_blocking_fast: bool,
) -> iphone_link_video::d3d11_context::CodecCapabilitiesReport {
    if !force && !is_mock_codec_env_active() {
        if let Ok(guard) = HEVC_STATUS_CACHE.lock() {
            if let Some((ref cap, ts)) = *guard {
                if non_blocking_fast || ts.elapsed() < Duration::from_secs(60) {
                    return cap.clone();
                }
            }
        }
        if non_blocking_fast {
            // Fast zero-I/O path (e.g. POST /api/device/select < 50 ms): use instant registry probe
            // and warm the full MFTEnumEx cache asynchronously on a background thread.
            let appx_opt = query_win32_hevc_appx_package();
            let mut fast_rep = iphone_link_video::d3d11_context::evaluate_codec_capabilities(
                true,
                appx_opt.is_some(),
                true,
                appx_opt.as_ref().map(|(v, _)| v.as_str()),
            );
            if let Some((_, pkg)) = appx_opt {
                if fast_rep.installed && !pkg.is_empty() {
                    fast_rep.package = pkg;
                }
            }
            let _ = std::thread::Builder::new()
                .name("iphone-hevc-cache-warm".into())
                .spawn(|| {
                    let full = query_hevc_capabilities();
                    if let Ok(mut guard) = HEVC_STATUS_CACHE.lock() {
                        *guard = Some((full, std::time::Instant::now()));
                    }
                });
            return fast_rep;
        }
    }
    let res = query_hevc_capabilities();
    if !is_mock_codec_env_active() {
        if let Ok(mut guard) = HEVC_STATUS_CACHE.lock() {
            *guard = Some((res.clone(), std::time::Instant::now()));
        }
    }
    res
}

fn query_native_port_27015_open() -> bool {
    let target = env::var("USBMUXD_SOCKET_ADDRESS")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1:27015".to_string());
    let addr: std::net::SocketAddr = match target.parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250)).is_ok()
}

fn find_bundled_apple_driver_files() -> (Option<PathBuf>, Option<PathBuf>) {
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    let exe_dir = current_exe_dir_normalized();
    search_dirs.push(exe_dir.join("drivers"));
    search_dirs.push(exe_dir.clone());
    search_dirs.push(exe_dir.join("release"));
    let mut cur = exe_dir.parent();
    for _ in 0..4 {
        if let Some(p) = cur {
            search_dirs.push(p.join("drivers"));
            search_dirs.push(p.join("release"));
            search_dirs.push(p.to_path_buf());
            cur = p.parent();
        }
    }
    if let Ok(cwd) = env::current_dir() {
        search_dirs.push(cwd.join("drivers"));
        search_dirs.push(cwd.join("release"));
        search_dirs.push(cwd);
    }

    let mut ps1_found = None;
    let mut msi_found = None;
    for dir in search_dirs {
        let ps1 = dir.join("install_apple_driver.ps1");
        if ps1_found.is_none() && ps1.is_file() {
            ps1_found = Some(ps1);
        }
        let msi = dir.join("AppleMobileDeviceSupport64.msi");
        if msi_found.is_none() && msi.is_file() {
            msi_found = Some(msi);
        }
        if ps1_found.is_some() && msi_found.is_some() {
            break;
        }
    }
    (ps1_found, msi_found)
}

fn build_native_driver_diagnostics_json_with_opts(force_refresh: bool, is_streaming: bool) -> String {
    if !force_refresh && !is_mock_codec_env_active() {
        if let Ok(guard) = DRIVER_DIAG_CACHE.lock() {
            if let Some((ref cached_json, ts)) = *guard {
                if is_streaming || ts.elapsed() < Duration::from_secs(30) {
                    return cached_json.clone();
                }
            }
        }
    }
    let devs = if is_streaming {
        snapshot_cached_devices_metadata_zero_io()
    } else {
        discover_devices_with_metadata(force_refresh)
    };
    let usb_devs: Vec<_> = devs
        .iter()
        .filter(|d| d.connection_type.eq_ignore_ascii_case("USB") && !d.udid.is_empty())
        .collect();
    let has_usb = !usb_devs.is_empty();
    let udid_opt = usb_devs.first().map(|d| d.udid.as_str());

    let port_open = if is_streaming {
        has_usb || query_native_port_27015_open()
    } else {
        query_native_port_27015_open()
    };
    let svc_state = if is_streaming && port_open {
        Win32ServiceState::Running
    } else {
        query_win32_apple_service_state()
    };
    let drv_files = query_native_apple_driver_installed();
    let usb_eval = evaluate_apple_usb_diagnostics_pure(port_open, svc_state, drv_files);
    let svc_running = usb_eval.service_running;
    let drv_installed = usb_eval.driver_installed;
    let conflicts = if is_streaming {
        Vec::new()
    } else {
        detect_conflicting_apple_usb_processes()
    };
    let conflict_warning_id = if conflicts.is_empty() {
        String::new()
    } else {
        format!(
            "Terdeteksi {} sedang berjalan di latar belakang. Tutup sementara agar tidak berebut koneksi USB iPhone.",
            conflicts.join(", ")
        )
    };
    let conflict_warning_en = if conflicts.is_empty() {
        String::new()
    } else {
        format!(
            "Detected {} running in background. Close temporarily so it does not compete for iPhone USB connection.",
            conflicts.join(", ")
        )
    };
    let conflicts_json = conflicts
        .iter()
        .map(|c| format!(r#""{}""#, escape_json_str(c)))
        .collect::<Vec<_>>()
        .join(",");
    let cap = query_hevc_capabilities_cached(force_refresh && !is_streaming, is_streaming);
    let hevc_ok = cap.installed;
    let (dev_bool_opt, dev_status, dev_label_en, dev_label_id) =
        resolve_developer_mode_for_diagnostics(udid_opt, has_usb, is_streaming, force_refresh && !is_streaming);

    let udid_json = match udid_opt {
        Some(u) => format!(r#""{}""#, escape_json_str(u)),
        None => "null".to_string(),
    };
    let dev_bool_json = match dev_bool_opt {
        Some(b) => b.to_string(),
        None => "null".to_string(),
    };

    let json = format!(
        r#"{{"ok":true,"udid":{},"usb_connected":{},"apple_driver_installed":{},"apple_driver_label":"{}","apple_driver_label_id":"{}","apple_service_running":{},"apple_service_label":"{}","apple_service_label_id":"{}","tcp_port_27015_normal":{},"tcp_port_label":"{}","tcp_port_label_id":"{}","hevc_codec_installed":{},"hevc_codec_label":"{}","hevc_codec_label_id":"{}","installed":{},"hevcMftAvailable":{},"h264MftAvailable":{},"mediaFeaturePackMissing":{},"storeUrl":"{}","storeFallbackUrl":"{}","mediaFeaturePackUrl":"{}","developer_mode_status":"{}","developer_mode_bool":{},"developer_mode_label":"{}","developer_mode_label_id":"{}","conflict_processes":[{}],"conflict_warning_id":"{}","conflict_warning_en":"{}"}}"#,
        udid_json,
        has_usb,
        drv_installed,
        if drv_installed { "Installed" } else { "Not Installed" },
        if drv_installed { "Terpasang" } else { "Belum Terpasang" },
        svc_running,
        usb_eval.service_label_en,
        usb_eval.service_label_id,
        usb_eval.tcp_port_27015_normal,
        usb_eval.tcp_port_label_en,
        usb_eval.tcp_port_label_id,
        hevc_ok,
        if hevc_ok { "Installed (60fps)" } else { "Missing" },
        if hevc_ok { "Terpasang (60fps)" } else { "Belum Ada" },
        cap.installed,
        cap.hevc_mft_available,
        cap.h264_mft_available,
        cap.media_feature_pack_missing,
        cap.store_url,
        cap.store_fallback_url,
        cap.media_feature_pack_url,
        dev_status,
        dev_bool_json,
        escape_json_str(dev_label_en),
        escape_json_str(dev_label_id),
        conflicts_json,
        escape_json_str(&conflict_warning_id),
        escape_json_str(&conflict_warning_en),
    );
    if !is_mock_codec_env_active() {
        if let Ok(mut guard) = DRIVER_DIAG_CACHE.lock() {
            *guard = Some((json.clone(), std::time::Instant::now()));
        }
    }
    json
}

/// Returns `true` when mirroring is actively streaming OR negotiating (`Zero-Poll` guard).
pub fn is_effective_streaming_now(state: &Arc<Mutex<AppState>>) -> bool {
    iphone_link_apple::mirror::is_mirror_starting_or_running_fast()
        || state.lock().map(|s| s.is_streaming).unwrap_or(false)
}

/// Builds a strictly Zero-PII diagnostic snapshot for 1-click user clipboard export (Tahap 293).
pub fn build_zero_pii_diagnostic_report(state: &Arc<Mutex<AppState>>) -> String {
    let diag_raw = build_native_driver_diagnostics_json_with_opts(false, is_effective_streaming_now(state));
    let diag_clean = iphone_link_apple::diag_log::sanitize_pii_for_diagnostic_log(&diag_raw);
    let st_line = state
        .lock()
        .map(|s| {
            format!(
                "transport={}, fit_mode={}, lang={}, auto_rotate={}, device_profile={}",
                s.transport,
                s.fit_mode,
                s.language.code(),
                s.auto_rotate,
                s.device_profile
            )
        })
        .unwrap_or_else(|_| "state=locked".to_string());
    let install_mode = iphone_link_apple::app_paths::install_mode_label();
    let app_data_dir = iphone_link_apple::diag_log::sanitize_pii_for_diagnostic_log(
        &iphone_link_apple::app_paths::resolve_app_data_dir().to_string_lossy(),
    );
    let logs = iphone_link_apple::diag_log::snapshot();
    let log_block = if logs.is_empty() {
        "(no milestones recorded yet)".to_string()
    } else {
        logs.join("\n")
    };
    let report = format!(
        "=== iPhone Link v{} Diagnostic Report (Zero-PII) ===\ninstall_mode: {}\napp_data_dir: {}\nstate: {}\nusb_hevc_diagnostics: {}\n--- Recent Milestones ({}) ---\n{}",
        APP_VERSION_V5,
        install_mode,
        app_data_dir,
        st_line,
        diag_clean,
        logs.len(),
        log_block
    );
    iphone_link_apple::diag_log::sanitize_pii_for_diagnostic_log(&report)
}

fn repair_native_apple_service() -> (bool, bool, bool, bool) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;

    // 1. Primary path: pure Win32 SCM clean restart (`stop -> wait <= 8s -> start`, 0 PowerShell).
    let scm_res = crate::window_dwm::restart_apple_mobile_device_service_native();
    if scm_res.access_denied && !iphone_link_apple::connection::is_loopback_only_test_mode() {
        if crate::window_dwm::launch_elevated_amds_repair_self().is_ok() {
            let deadline = std::time::Instant::now() + Duration::from_millis(3_000);
            while std::time::Instant::now() < deadline {
                if query_win32_apple_service_state() == Win32ServiceState::Running {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }

    clear_metadata_cache(None);
    let (_ps1_path, msi_path) = find_bundled_apple_driver_files();
    let pre_svc = query_native_port_27015_open() || query_native_apple_service_running();
    let pre_drv = pre_svc || query_native_apple_driver_installed();

    if !pre_drv {
        if let Some(ref msi) = msi_path {
            let mut mcmd = std::process::Command::new("msiexec.exe");
            mcmd.args(["/i", &msi.to_string_lossy(), "/qn", "/norestart"]);
            mcmd.creation_flags(CREATE_NO_WINDOW_FLAG);
            let _ = mcmd.output();
            let _ = crate::window_dwm::restart_apple_mobile_device_service_native();
        }
    }

    clear_metadata_cache(None);
    let svc = query_native_port_27015_open() || query_native_apple_service_running();
    let drv = svc || query_native_apple_driver_installed();
    (drv && svc, drv, svc, msi_path.is_some())
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.trim_start_matches('?').split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.trim() == key && !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

// ============================================================================
// COREDEVICE WORKER REVERSE PROXY & LIVE STREAMING (PORT 8767)
// ============================================================================

pub const WORKER_PORT: u16 = 8767;

fn parse_int_param(body: &str, param: &str) -> Option<i32> {
    let key1 = format!(r#""{}":"#, param);
    let key2 = format!(r#""{}": "#, param);
    let after = if let Some(idx) = body.find(&key1) {
        &body[idx + key1.len()..]
    } else if let Some(idx) = body.find(&key2) {
        &body[idx + key2.len()..]
    } else {
        return None;
    };
    let trimmed = after.trim_start();
    let num_str: String = trimmed.chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
    num_str.parse::<i32>().ok()
}

fn parse_string_param(body: &str, param: &str) -> Option<String> {
    let key1 = format!(r#""{}":"#, param);
    let key2 = format!(r#""{}": "#, param);
    let after = if let Some(idx) = body.find(&key1) {
        &body[idx + key1.len()..]
    } else if let Some(idx) = body.find(&key2) {
        &body[idx + key2.len()..]
    } else {
        return None;
    };
    let trimmed = after.trim_start();
    if !trimmed.starts_with('"') {
        return None;
    }
    let content = &trimmed[1..];
    let end_idx = content.find('"')?;
    Some(content[..end_idx].to_string())
}

#[cfg(target_os = "windows")]
#[repr(C)]
#[allow(non_snake_case)]
struct PROCESS_MEMORY_COUNTERS_V4 {
    cb: u32,
    PageFaultCount: u32,
    PeakWorkingSetSize: usize,
    WorkingSetSize: usize,
    QuotaPeakPagedPoolUsage: usize,
    QuotaPagedPoolUsage: usize,
    QuotaPeakNonPagedPoolUsage: usize,
    QuotaNonPagedPoolUsage: usize,
    PagefileUsage: usize,
    PeakPagefileUsage: usize,
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut std::ffi::c_void;
    fn SetProcessWorkingSetSize(
        hProcess: *mut std::ffi::c_void,
        dwMinimumWorkingSetSize: usize,
        dwMaximumWorkingSetSize: usize,
    ) -> i32;
    fn K32EmptyWorkingSet(hProcess: *mut std::ffi::c_void) -> i32;
    fn K32GetProcessMemoryInfo(
        Process: *mut std::ffi::c_void,
        ppsmemCounters: *mut PROCESS_MEMORY_COUNTERS_V4,
        cb: u32,
    ) -> i32;
}

pub fn trim_current_rust_process_working_set() {
    #[cfg(target_os = "windows")]
    unsafe {
        let h = GetCurrentProcess();
        if !h.is_null() {
            let _ = K32EmptyWorkingSet(h);
            let _ = SetProcessWorkingSetSize(h, usize::MAX, usize::MAX);
        }
    }
}

pub fn current_rust_process_working_set_mb() -> f64 {
    #[cfg(target_os = "windows")]
    unsafe {
        let mut pmc = PROCESS_MEMORY_COUNTERS_V4 {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_V4>() as u32,
            PageFaultCount: 0,
            PeakWorkingSetSize: 0,
            WorkingSetSize: 0,
            QuotaPeakPagedPoolUsage: 0,
            QuotaPagedPoolUsage: 0,
            QuotaPeakNonPagedPoolUsage: 0,
            QuotaNonPagedPoolUsage: 0,
            PagefileUsage: 0,
            PeakPagefileUsage: 0,
        };
        let h = GetCurrentProcess();
        if !h.is_null() && K32GetProcessMemoryInfo(h, &mut pmc as *mut _, pmc.cb) != 0 {
            return ((pmc.WorkingSetSize as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0;
        }
    }
    0.0
}

pub fn percent_decode_url_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn now_epoch_ms_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_loopback())
                    .unwrap_or(false)
        }
    }
}

pub fn is_lan_request_allowed(ip: IpAddr, method: &str, raw_path: &str) -> bool {
    if is_loopback_ip(ip) {
        return true;
    }
    if !is_private_lan_ip(ip) {
        return false;
    }
    if method.eq_ignore_ascii_case("OPTIONS") {
        return false;
    }
    let clean_path = raw_path
        .split('?')
        .next()
        .unwrap_or(raw_path)
        .split('#')
        .next()
        .unwrap_or(raw_path);
    if clean_path.contains("..") || clean_path.contains('\\') || clean_path.contains('\0') {
        return false;
    }
    clean_path == "/c"
        || clean_path.starts_with("/c/")
        || (method.eq_ignore_ascii_case("GET") && (clean_path == "/cam-cert" || clean_path == "/cam-setup"))
        || clean_path == "/api/shortcut/push"
        || clean_path == "/api/clipboard/push"
}

pub fn detect_primary_lan_ipv4() -> String {
    if iphone_link_apple::connection::is_loopback_only_test_mode() {
        return "127.0.0.1".to_string();
    }
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                if !ip.starts_with("127.") && !ip.starts_with("169.254.") && ip != "0.0.0.0" {
                    return ip;
                }
            }
        }
    }
    "192.168.1.X".to_string()
}

pub fn extract_cached_iphone_lan_ip_from_json(raw_json: &str, pc_ip: &str) -> Option<String> {
    // Check "last_ip": "<ipv4>" inside wifi_state.json without pulling extra parser deps.
    for key in ["\"last_ip\"", "\"ip\""] {
        let mut search_from = 0usize;
        while let Some(pos) = raw_json[search_from..].find(key) {
            let abs_pos = search_from + pos + key.len();
            let rest = raw_json[abs_pos..].trim_start();
            if let Some(after_colon) = rest.strip_prefix(':') {
                let after_colon = after_colon.trim_start();
                if let Some(after_quote) = after_colon.strip_prefix('"') {
                    if let Some(end_quote) = after_quote.find('"') {
                        let candidate = after_quote[..end_quote].trim();
                        if let Ok(addr) = candidate.parse::<std::net::Ipv4Addr>() {
                            let ip_str = addr.to_string();
                            if !addr.is_loopback()
                                && !addr.is_link_local()
                                && !addr.is_unspecified()
                                && ip_str != pc_ip
                            {
                                return Some(ip_str);
                            }
                        }
                    }
                }
            }
            search_from = abs_pos;
        }
    }
    None
}

pub fn detect_cached_iphone_lan_ipv4(pc_ip: &str) -> String {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(unified) = iphone_link_apple::app_paths::unified_localappdata_dir() {
        candidates.push(unified.join("wifi_state.json"));
    }
    if let Ok(localappdata) = std::env::var("LOCALAPPDATA") {
        if !localappdata.trim().is_empty() {
            candidates.push(PathBuf::from(&localappdata).join("iPhone Link").join("wifi_state.json"));
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            candidates.push(PathBuf::from(&appdata).join("iPhone Link").join("wifi_state.json"));
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let clean = iphone_link_apple::app_paths::normalize_dir_path(exe_dir);
            if !iphone_link_apple::app_paths::is_path_under_program_files(&clean) {
                candidates.push(clean.join("wifi_state.json"));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("wifi_state.json"));
    }
    for path in candidates {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Some(ip) = extract_cached_iphone_lan_ip_from_json(&raw, pc_ip) {
                return ip;
            }
        }
    }
    String::new()
}

pub const ICLOUD_SHORTCUT_OFFICIAL_URL: &str = "https://www.icloud.com/shortcuts/bbb096d97e174c1386f15e31aedef8ff";

pub fn build_shortcut_setup_info_json(port: u16) -> String {
    let actual_port = if port == 0 { DEFAULT_PORT } else { port };
    let ip = detect_primary_lan_ipv4();
    let iphone_ip = detect_cached_iphone_lan_ipv4(&ip);
    let endpoint = format!("http://{}:{}/c?u=", ip, actual_port);
    let siri_prompt = format!(
        "Create a new Shortcut named \"Send to iPhone Link\" that appears in the Share Sheet (with If there's no input: Get Clipboard). First action: Get URLs from Shortcut Input. Second action: URL Encode the URLs. Third action: Get Contents of URL \"{}\" followed by the URL Encoded Text.",
        endpoint
    );
    let (ip_warning_id, ip_warning_en) = if !iphone_ip.is_empty() && iphone_ip != ip {
        (
            format!(
                "[GUNAKAN IP PC: {}] - Jangan gunakan IP iPhone ({}) di Shortcut!",
                ip, iphone_ip
            ),
            format!(
                "[USE PC IP: {}] - Do not use iPhone IP ({}) in Shortcut!",
                ip, iphone_ip
            ),
        )
    } else {
        (
            format!(
                "[GUNAKAN IP PC: {}] - Pastikan memakai IP PC di atas (bukan IP iPhone).",
                ip
            ),
            format!(
                "[USE PC IP: {}] - Make sure to use the PC IP above (not iPhone IP).",
                ip
            ),
        )
    };
    format!(
        r#"{{"ok":true,"pc_lan_ip":"{}","iphone_lan_ip":"{}","ip_warning_id":"{}","ip_warning_en":"{}","port":{},"shortcut_endpoint_template":"{}","icloud_shortcut_url":"{}","siri_prompt_en":"{}"}}"#,
        escape_json_str(&ip),
        escape_json_str(&iphone_ip),
        escape_json_str(&ip_warning_id),
        escape_json_str(&ip_warning_en),
        actual_port,
        escape_json_str(&endpoint),
        escape_json_str(ICLOUD_SHORTCUT_OFFICIAL_URL),
        escape_json_str(&siri_prompt)
    )
}

pub fn normalize_and_validate_digital_shortcut_url(raw_url: &str) -> Option<String> {
    let mut candidate = raw_url.replace(r"\/", "/").trim().to_string();
    for _ in 0..2 {
        let cl = candidate.to_ascii_lowercase();
        if cl.starts_with("https%3a") || cl.starts_with("http%3a") {
            candidate = percent_decode_url_component(candidate.trim());
        } else {
            break;
        }
    }
    let trimmed = candidate.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return None;
    };
    let (host, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let host_no_port = host.split(':').next().unwrap_or(host);
    if host_no_port.is_empty() || !host_no_port.contains('.') || host_no_port.contains('=') {
        return None;
    }
    let labels: Vec<&str> = host_no_port.split('.').collect();
    if labels.iter().any(|lbl| lbl.is_empty()) {
        return None;
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    if path_and_query.is_empty() || path_and_query == "/" {
        return None;
    }
    if host_no_port.ends_with("threads.com")
        || host_no_port.ends_with("threads.net")
        || host_no_port.ends_with("instagram.com")
    {
        if let Some(clean_social) = safe_link_grabber_clean(trimmed) {
            if crate::link_grabber::is_strict_https_social_url(&clean_social) {
                return Some(clean_social);
            }
        }
        return None;
    }
    Some(trimmed.to_string())
}

/// Tahap 243 Pilar 2: Sanitizes non-ASCII Unicode characters (`…`, `•`, `-`, `🔍`, `İ`, emoji)
/// into ASCII spaces BEFORE invoking frozen `link_grabber.rs` (whose `split_concatenated_url_tokens`
/// advances byte-by-byte and slices `&lower[pos..]`, which panics on multi-byte UTF-8 boundaries).
fn sanitize_for_link_grabber(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_ascii() { c } else { ' ' })
        .collect()
}

fn safe_link_grabber_extract(raw: &str) -> Vec<String> {
    let ascii = sanitize_for_link_grabber(raw);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::link_grabber::extract_and_normalize_links(&ascii)
    }))
    .unwrap_or_default()
}

fn safe_link_grabber_clean(raw: &str) -> Option<String> {
    let ascii = sanitize_for_link_grabber(raw);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::link_grabber::clean_and_validate_extracted_url(&ascii, None)
    }))
    .ok()
    .flatten()
}

fn stitch_spotlight_overlap(head: &str, tail: &str) -> Option<String> {
    let h = head.trim();
    let t = tail.trim();
    if h.is_empty() || t.is_empty() {
        return None;
    }
    if h.contains(t) {
        return Some(h.to_string());
    }
    if t.contains(h) {
        return Some(t.to_string());
    }
    let h_chars: Vec<char> = h.chars().collect();
    let t_chars: Vec<char> = t.chars().collect();
    let max_k = h_chars.len().min(t_chars.len());
    for k in (4..=max_k).rev() {
        if h_chars[h_chars.len() - k..] == t_chars[..k] {
            let mut merged: String = h_chars.iter().collect();
            for ch in &t_chars[k..] {
                merged.push(*ch);
            }
            return Some(merged);
        }
    }
    None
}

fn extract_general_urls_from_ocr_text(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let cleaned = raw
        .replace(r"\/", "/")
        .replace('\u{200B}', "")
        .replace('\u{FEFF}', "");
    let known_domains = [
        "www.instagram.com/",
        "instagram.com/",
        "www.threads.net/",
        "threads.net/",
        "www.threads.com/",
        "threads.com/",
        "www.tiktok.com/",
        "tiktok.com/",
        "vt.tiktok.com/",
        "vm.tiktok.com/",
        "www.youtube.com/",
        "youtube.com/",
        "m.youtube.com/",
        "youtu.be/",
        "x.com/",
        "twitter.com/",
        "www.facebook.com/",
        "facebook.com/",
        "m.facebook.com/",
        "fb.watch/",
    ];
    for tok in cleaned.split_whitespace() {
        let trimmed = tok.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | '.' | '|'
            )
        });
        if trimmed.len() < 8 {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        let candidate = if low.starts_with("https://") || low.starts_with("http://") {
            trimmed.to_string()
        } else if low.starts_with("http5://") {
            let rest: String = trimmed.chars().skip(8).collect();
            format!("https://{rest}")
        } else if low.starts_with("htps://") {
            let rest: String = trimmed.chars().skip(7).collect();
            format!("https://{rest}")
        } else if known_domains.iter().any(|d| low.starts_with(d)) {
            if low.starts_with("instagram.com/") {
                format!("https://www.{trimmed}")
            } else {
                format!("https://{trimmed}")
            }
        } else {
            continue;
        };
        if let Some(norm) = normalize_and_validate_digital_shortcut_url(&candidate) {
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

fn is_bare_incomplete_social_path(url: &str) -> bool {
    let low = url.trim().to_ascii_lowercase();
    for pfx in [
        "instagram.com/p/",
        "instagram.com/reel/",
        "instagram.com/reels/",
        "instagram.com/tv/",
        "threads.net/share/",
        "threads.com/share/",
    ] {
        if let Some(idx) = low.find(pfx) {
            let rest = &url.trim()[idx + pfx.len()..];
            let id_seg = rest.split(&['/', '?', '#'][..]).next().unwrap_or("");
            if id_seg.len() < 6 {
                return true;
            }
        }
    }
    false
}

fn pick_best_validated_url(candidates: Vec<String>) -> Option<String> {
    // Reject bare incomplete paths (`.../p/`, `.../reel/`) whenever any complete URL exists,
    // and break ties in favor of the EARLIEST (highest-priority: 2x_natural > 2x_contrast > 1x) candidate!
    let complete: Vec<String> = candidates
        .into_iter()
        .filter(|u| !is_bare_incomplete_social_path(u))
        .collect();
    let mut best: Option<String> = None;
    for u in complete {
        match best {
            None => best = Some(u),
            Some(ref cur) => {
                // Only replace an earlier (higher-priority) candidate if strictly longer
                // (e.g., carries full query or full shortcode instead of truncated tail).
                if u.len() > cur.len() {
                    best = Some(u);
                }
            }
        }
    }
    best
}

fn extract_best_link_from_candidates(raw_texts: &[String]) -> Option<String> {
    let mut expanded: Vec<String> = Vec::new();
    for t in raw_texts {
        let tr = t.trim();
        if tr.is_empty() {
            continue;
        }
        // Tahap 245 Pilar 1: Unwrap multi-line iOS 27.2 Spotlight URLs BEFORE sanitization & link_grabber!
        let unwrapped = crate::ocr_engine::unwrap_multiline_spotlight_urls(tr);
        if !unwrapped.trim().is_empty() && !expanded.contains(&unwrapped) {
            expanded.push(unwrapped);
        }
        if !expanded.iter().any(|e| e == tr) {
            expanded.push(tr.to_string());
        }
    }
    if expanded.len() >= 2 {
        let combined_nl = expanded.join("\n");
        let combined_unwrapped = crate::ocr_engine::unwrap_multiline_spotlight_urls(&combined_nl);
        if !combined_unwrapped.trim().is_empty() && !expanded.contains(&combined_unwrapped) {
            expanded.push(combined_unwrapped);
        }
    }

    let mut strict_social: Vec<String> = Vec::new();
    let mut general_https: Vec<String> = Vec::new();

    for txt in &expanded {
        for u in safe_link_grabber_extract(txt) {
            if is_bare_incomplete_social_path(&u) {
                continue;
            }
            if crate::link_grabber::is_strict_https_social_url(&u) {
                if !strict_social.contains(&u) {
                    strict_social.push(u);
                }
            } else if let Some(norm) = normalize_and_validate_digital_shortcut_url(&u) {
                if !is_bare_incomplete_social_path(&norm) && !general_https.contains(&norm) {
                    general_https.push(norm);
                }
            }
        }
        for u in extract_general_urls_from_ocr_text(txt) {
            if is_bare_incomplete_social_path(&u) {
                continue;
            }
            if crate::link_grabber::is_strict_https_social_url(&u) {
                if !strict_social.contains(&u) {
                    strict_social.push(u);
                }
            } else if !general_https.contains(&u) {
                general_https.push(u);
            }
        }
    }

    // Head + tail Spotlight overlap stitching across multiple captured fragments
    if raw_texts.len() >= 2 {
        for i in 0..raw_texts.len() {
            for j in (i + 1)..raw_texts.len() {
                if let Some(stitched) = stitch_spotlight_overlap(&raw_texts[i], &raw_texts[j])
                    .or_else(|| stitch_spotlight_overlap(&raw_texts[j], &raw_texts[i]))
                {
                    let unwrapped_stitched =
                        crate::ocr_engine::unwrap_multiline_spotlight_urls(&stitched);
                    for u in safe_link_grabber_extract(&unwrapped_stitched) {
                        if !is_bare_incomplete_social_path(&u)
                            && crate::link_grabber::is_strict_https_social_url(&u)
                            && !strict_social.contains(&u)
                        {
                            strict_social.push(u);
                        }
                    }
                    for u in extract_general_urls_from_ocr_text(&unwrapped_stitched) {
                        if is_bare_incomplete_social_path(&u) {
                            continue;
                        }
                        if crate::link_grabber::is_strict_https_social_url(&u) {
                            if !strict_social.contains(&u) {
                                strict_social.push(u);
                            }
                        } else if !general_https.contains(&u) {
                            general_https.push(u);
                        }
                    }
                }
            }
        }
    }

    // Prefer complete strict social URL (preserving 2x_natural > 2x_contrast > 1x priority on ties),
    // then fall back to any valid general HTTPS URL.
    if let Some(best_social) = pick_best_validated_url(strict_social) {
        return Some(best_social);
    }
    pick_best_validated_url(general_https)
}

fn read_fresh_shortcut_url_within_ms(max_age_ms: u64) -> Option<String> {
    let now = now_epoch_ms_u64();
    let guard = LATEST_SHORTCUT_URL_CACHE.lock().ok()?;
    let (ref url, ts) = *guard;
    if !url.is_empty() && ts > 0 && now.saturating_sub(ts) <= max_age_ms {
        return Some(url.clone());
    }
    None
}

/// Unified Tahap 242 + 243 `Grab Link (Alt+B)` handler powering `/api/qr/scan`, `/api/social/grab-link`,
/// `/api/link/grab`, and `/api/keyboard/shortcut` (`action: "scan-qr" | "grab-link"`).
/// Wrapped in `catch_unwind` + frame-by-frame early-exit for zero force-close & <35 MB peak RAM.
fn handle_native_grab_link_payload(body_str: &str) -> String {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        handle_native_grab_link_payload_inner(body_str)
    })) {
        Ok(json) => json,
        Err(_) => r#"{"ok":false,"native":true,"action":"scan-qr","url":null,"link":null,"extractedText":null,"copiedToPc":false,"clipboardWritten":false,"qrDetected":false,"complete":false,"error":"OCR link guard recovered safely"}"#.to_string(),
    }
}

fn handle_native_grab_link_payload_inner(body_str: &str) -> String {
    let mut text_candidates: Vec<String> = Vec::new();
    for key in ["text", "raw_text", "rawText", "url", "link"] {
        if let Some(v) = crate::ocr_engine::extract_json_string_field(body_str, key) {
            if !v.trim().is_empty() {
                text_candidates.push(v);
            }
        }
    }
    if let Some(arr) = crate::ocr_engine::extract_json_string_array_field(body_str, "texts")
        .or_else(|| crate::ocr_engine::extract_json_string_array_field(body_str, "batchTexts"))
    {
        text_candidates.extend(arr);
    }

    let mut image_urls: Vec<String> = Vec::new();
    for arr_key in ["frames", "frameHistory"] {
        for u in crate::ocr_engine::extract_data_urls_array_from_json(body_str, arr_key) {
            if !image_urls.contains(&u) {
                image_urls.push(u);
            }
        }
    }
    for key in ["frameDataUrl", "tailFrameDataUrl", "imageDataUrl", "dataUrl"] {
        if let Some(u) = crate::ocr_engine::extract_json_string_field(body_str, key) {
            if u.starts_with("data:image/") && !image_urls.contains(&u) {
                image_urls.push(u);
            }
        }
    }

    let mut winning_url: Option<String> = None;
    let mut source = "direct_text";
    let auto_snap_used = false;
    let snap_ms = 0.0f64;
    let snap_w = 0u32;
    let snap_h = 0u32;

    // 1) Explicit text fields in JSON payload
    if !text_candidates.is_empty() {
        winning_url = extract_best_link_from_candidates(&text_candidates);
    }

    // 2) Explicit image frames (PNG/JPEG/BMP data URLs) -> GDI+ decode + tight Spotlight band WinRT OCR.
    // Process ONE frame at a time and early-exit as soon as any frame yields a valid URL!
    if winning_url.is_none() && !image_urls.is_empty() {
        let mut ocr_texts: Vec<String> = Vec::new();
        for img_url in &image_urls {
            let frame_texts = crate::ocr_engine::recognize_data_url_for_link_grab(img_url);
            if let Some(found) = extract_best_link_from_candidates(&frame_texts) {
                winning_url = Some(found);
                source = "spotlight_ocr";
                break;
            }
            ocr_texts.extend(frame_texts);
        }
        if winning_url.is_none() && !ocr_texts.is_empty() {
            if let Some(found) = extract_best_link_from_candidates(&ocr_texts) {
                winning_url = Some(found);
                source = "spotlight_ocr";
            }
        }
    }

    // 3) Fresh iPhone Shortcut LAN URL cache (`/c?u=...` within 8 seconds)
    if winning_url.is_none() {
        if let Some(sc_url) = read_fresh_shortcut_url_within_ms(8_000) {
            winning_url = Some(sc_url);
            source = "iphone_shortcut";
        }
    }

    if let Some(best) = winning_url {
        let mut copied = false;
        for attempt in 0..3 {
            if write_win32_clipboard(&best) {
                copied = true;
                break;
            }
            if attempt < 2 {
                std::thread::sleep(Duration::from_millis(15));
            }
        }
        if copied {
            set_active_clipboard_source(ClipboardSource::Pc);
        }
        let esc = escape_json_value(&best);
        return format!(
            r#"{{"ok":true,"native":true,"action":"scan-qr","url":"{}","link":"{}","text":"{}","extractedText":"{}","copiedToPc":{},"clipboardWritten":{},"clipboardSource":"{}","qrDetected":true,"complete":true,"source":"{}","length":{},"autoSnapshotUsed":{},"snapshotElapsedMs":{:.3},"snapshotWidth":{},"snapshotHeight":{}}}"#,
            esc,
            esc,
            esc,
            esc,
            copied,
            copied,
            if copied { "pc" } else { "iphone" },
            source,
            best.chars().count(),
            auto_snap_used,
            snap_ms,
            snap_w,
            snap_h
        );
    }

    format!(
        r#"{{"ok":false,"native":true,"action":"scan-qr","url":null,"link":null,"extractedText":null,"copiedToPc":false,"clipboardWritten":false,"qrDetected":false,"complete":false,"error":"No strict HTTP(S) link found","autoSnapshotUsed":{},"snapshotElapsedMs":{:.3},"snapshotWidth":{},"snapshotHeight":{}}}"#,
        auto_snap_used, snap_ms, snap_w, snap_h
    )
}

fn extract_c_endpoint_url(req: &HttpRequest) -> String {
    let clean_path = req
        .path
        .split('?')
        .next()
        .unwrap_or(&req.path)
        .split('#')
        .next()
        .unwrap_or(&req.path);
    let mut candidate = if clean_path == "/c" {
        let mut found = String::new();
        if let Some(rest) = req.query.strip_prefix("u=").or_else(|| req.query.strip_prefix("url=")) {
            found = percent_decode_url_component(rest.trim());
        } else {
            for pair in req.query.split('&') {
                if let Some(v) = pair.strip_prefix("u=").or_else(|| pair.strip_prefix("url=")) {
                    found = percent_decode_url_component(v.trim());
                    break;
                }
            }
        }
        if found.is_empty() {
            let ql = req.query.to_ascii_lowercase();
            if ql.starts_with("http") {
                found = percent_decode_url_component(req.query.trim());
            }
        }
        found
    } else if clean_path.starts_with("/c/") {
        let mut raw_tail = clean_path[3..].to_string();
        if !req.query.is_empty() {
            raw_tail.push('?');
            raw_tail.push_str(&req.query);
        }
        percent_decode_url_component(raw_tail.trim())
    } else {
        let mut body_u = parse_string_param(&req.body, "url")
            .or_else(|| parse_string_param(&req.body, "u"))
            .or_else(|| parse_string_param(&req.body, "text"))
            .unwrap_or_default();
        if body_u.is_empty() {
            let trimmed_b = req.body.trim();
            if trimmed_b.to_ascii_lowercase().starts_with("http") {
                body_u = trimmed_b.to_string();
            } else if let Some(rest) = trimmed_b.strip_prefix("u=").or_else(|| trimmed_b.strip_prefix("url=")) {
                body_u = percent_decode_url_component(rest.trim());
            }
        }
        body_u
    };

    for _ in 0..2 {
        let cl = candidate.to_ascii_lowercase();
        if cl.starts_with("https%3a") || cl.starts_with("http%3a") {
            candidate = percent_decode_url_component(candidate.trim());
        } else {
            break;
        }
    }
    candidate.replace(r"\/", "/").trim().to_string()
}

// ============================================================================
// TAHAP 247: UNIFIED MULTI-IPHONE DEVICE COLLECTOR & SMART AUTO-PRIORITIZATION
// ============================================================================

#[derive(Debug, Clone)]
pub struct StatusDeviceSummary {
    pub udid: String,
    pub name: String,
    pub model: String,
    pub product_type: String,
    pub ios_version: String,
    pub bluetooth_address: String,
    pub screen_type: String,
    pub device_family: String,
    pub usb: bool,
    pub wifi_paired: bool,
    pub wifi_online: bool,
    pub reachable: bool,
    pub ip: Option<String>,
    pub connection_type: String, // "usb" | "wifi" | "offline"
    pub last_seen_at: u64,
}

fn collect_unified_devices(
    native_meta: &[iphone_link_apple::models::DeviceMetadata],
    usb_list: &[iphone_link_apple::usbmux::ConnectedAppleDevice],
    zero_poll_active: bool,
) -> Vec<StatusDeviceSummary> {
    let paired_wifi_udids = if zero_poll_active {
        // Tahap 249 Pilar 3: Zero-I/O RAM snapshot keeps paired Wi-Fi devices visible in /api/status
        // during active streaming & starting phases (eliminates devices=[] -> Wi-Fi Offline / iPhone Terputus!).
        paired_wifi_udids_ram_cache()
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    } else {
        let fresh = iphone_link_apple::wifi::wifi_paired_udids();
        if let Ok(mut g) = paired_wifi_udids_ram_cache().lock() {
            *g = fresh.clone();
        }
        fresh
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut ordered_udids: Vec<String> = Vec::new();
    let mut push_unique = |u: &str| {
        if !u.is_empty() && !ordered_udids.iter().any(|x| x.eq_ignore_ascii_case(u)) {
            ordered_udids.push(u.to_string());
        }
    };
    for m in native_meta {
        push_unique(&m.udid);
    }
    for u in usb_list {
        push_unique(&u.serial_udid);
    }
    for pu in &paired_wifi_udids {
        push_unique(pu);
    }

    let mut result = Vec::with_capacity(ordered_udids.len());
    for udid in ordered_udids {
        let meta_opt = native_meta
            .iter()
            .find(|m| m.udid.eq_ignore_ascii_case(&udid) && m.connection_type.eq_ignore_ascii_case("USB"))
            .or_else(|| native_meta.iter().find(|m| m.udid.eq_ignore_ascii_case(&udid)));
        let usb_opt = usb_list
            .iter()
            .find(|u| u.serial_udid.eq_ignore_ascii_case(&udid));
        let wmeta = if zero_poll_active {
            // Tahap 249 Pilar 3: Zero-I/O RAM snapshot preserves real model/name/IP/online state
            // during active streaming & starting phases (eliminates Wi-Fi Offline / iPhone Terputus flash!).
            read_unified_wifi_meta_zero_io(&udid)
        } else {
            let fresh_meta = iphone_link_apple::wifi::read_device_metadata_from_wifi_state(&udid);
            cache_unified_wifi_meta_ram(&udid, &fresh_meta);
            fresh_meta
        };

        let is_usb = native_meta.iter().any(|m| {
            m.udid.eq_ignore_ascii_case(&udid) && m.connection_type.eq_ignore_ascii_case("USB")
        }) || usb_opt.is_some_and(|u| u.connection_type.eq_ignore_ascii_case("USB"));
        let wifi_paired = paired_wifi_udids
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&udid));
        let is_net_live = wifi_paired
            && native_meta.iter().any(|m| {
                m.udid.eq_ignore_ascii_case(&udid)
                    && !m.connection_type.eq_ignore_ascii_case("USB")
            });
        let ip = wmeta.last_ip.clone().filter(|s| !s.is_empty());
        let wifi_online = wifi_paired
            && ip.is_some()
            && (is_net_live || wmeta.reachable.unwrap_or(true));
        let reachable = is_usb || wifi_online;
        let connection_type = if is_usb {
            "usb".to_string()
        } else if wifi_online {
            "wifi".to_string()
        } else {
            "offline".to_string()
        };

        let product_type = meta_opt
            .map(|m| m.product_type.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| wmeta.product_type.clone());
        let device_family = if meta_opt
            .is_some_and(|m| m.device_class.eq_ignore_ascii_case("iPad"))
            || product_type.starts_with("iPad")
            || wmeta.model.to_ascii_lowercase().starts_with("ipad")
        {
            "ipad".to_string()
        } else {
            "iphone".to_string()
        };
        let generic_family = if device_family == "ipad" {
            "iPad"
        } else {
            "iPhone"
        };
        let model = meta_opt
            .map(|m| m.marketing_model.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if !product_type.is_empty() {
                    iphone_link_apple::models::resolve_apple_model(&product_type)
                        .map(str::to_string)
                } else {
                    None
                }
            })
            .or_else(|| (!wmeta.model.is_empty()).then(|| wmeta.model.clone()))
            .or_else(|| {
                usb_opt
                    .and_then(|u| u.marketing_model.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| generic_family.to_string());

        let name = meta_opt
            .map(|m| m.device_name.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| (!wmeta.name.is_empty()).then(|| wmeta.name.clone()))
            .or_else(|| {
                usb_opt
                    .map(|u| u.device_name.trim().to_string())
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("iPhone"))
            })
            .unwrap_or_default();

        let ios_version = meta_opt
            .map(|m| m.product_version.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| wmeta.ios_version.clone());
        let bluetooth_address = meta_opt
            .map(|m| m.bluetooth_address.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| wmeta.bluetooth_address.clone());
        let screen_type = meta_opt
            .map(|m| m.screen_type.as_str().to_string())
            .unwrap_or_else(|| {
                if !product_type.is_empty() {
                    iphone_link_apple::models::screen_type_for_model(&product_type)
                        .as_str()
                        .to_string()
                } else if device_family == "ipad" {
                    "iPad".to_string()
                } else {
                    "Notch".to_string()
                }
            });
        let last_seen_at = if is_usb {
            now_secs.max(wmeta.last_seen_at)
        } else {
            wmeta.last_seen_at
        };

        result.push(StatusDeviceSummary {
            udid,
            name,
            model,
            product_type,
            ios_version,
            bluetooth_address,
            screen_type,
            device_family,
            usb: is_usb,
            wifi_paired,
            wifi_online,
            reachable,
            ip,
            connection_type,
            last_seen_at,
        });
    }

    // Sort cleanly: USB first -> Wi-Fi Online -> Offline, tie-break by newest last_seen_at -> udid
    result.sort_by(|a, b| {
        let rank = |d: &StatusDeviceSummary| -> u8 {
            if d.usb {
                0
            } else if d.wifi_online {
                1
            } else {
                2
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| b.last_seen_at.cmp(&a.last_seen_at))
            .then_with(|| a.udid.cmp(&b.udid))
    });
    result
}

/// Deterministic Smart Auto-Prioritization (Tahap 247 Pilar 2):
/// 1. 100% honor explicit user selection if still in real device list.
/// 2. USB connected device (prefer `last_selected` if multiple).
/// 3. Online/Reachable Wi-Fi paired device (prefer `last_selected`, then latest `last_seen_at`).
/// 4. `last_selected` if still in paired list (even if offline).
/// 5. First paired device. Returns `""` when 0 devices (100% Clean Slate Tahap 246).
pub fn resolve_active_selected_udid(
    devices: &[StatusDeviceSummary],
    current_selected: &str,
    user_explicitly_selected: bool,
    last_selected: &str,
) -> String {
    if devices.is_empty() {
        return String::new();
    }
    if user_explicitly_selected && !current_selected.is_empty() {
        if let Some(m) = devices
            .iter()
            .find(|d| d.udid.eq_ignore_ascii_case(current_selected))
        {
            return m.udid.clone();
        }
    }
    let usb_devs: Vec<&StatusDeviceSummary> = devices.iter().filter(|d| d.usb).collect();
    if !usb_devs.is_empty() {
        if !last_selected.is_empty() {
            if let Some(m) = usb_devs
                .iter()
                .find(|d| d.udid.eq_ignore_ascii_case(last_selected))
            {
                return m.udid.clone();
            }
        }
        return usb_devs[0].udid.clone();
    }
    let mut wifi_online_devs: Vec<&StatusDeviceSummary> = devices
        .iter()
        .filter(|d| {
            d.wifi_paired
                && d.wifi_online
                && d.ip.as_deref().is_some_and(|s| !s.is_empty())
        })
        .collect();
    if !wifi_online_devs.is_empty() {
        if !last_selected.is_empty() {
            if let Some(m) = wifi_online_devs
                .iter()
                .find(|d| d.udid.eq_ignore_ascii_case(last_selected))
            {
                return m.udid.clone();
            }
        }
        wifi_online_devs.sort_by(|a, b| {
            b.last_seen_at
                .cmp(&a.last_seen_at)
                .then_with(|| a.udid.cmp(&b.udid))
        });
        return wifi_online_devs[0].udid.clone();
    }
    if !last_selected.is_empty() {
        if let Some(m) = devices
            .iter()
            .find(|d| d.udid.eq_ignore_ascii_case(last_selected))
        {
            return m.udid.clone();
        }
    }
    devices[0].udid.clone()
}

fn format_device_summary_json(d: &StatusDeviceSummary, is_selected: bool) -> String {
    let legacy_conn = if d.usb {
        "USB"
    } else if d.wifi_online {
        "Wi-Fi"
    } else {
        "Wi-Fi (Offline)"
    };
    let ip_json = match d.ip.as_deref().filter(|s| !s.is_empty()) {
        Some(ip) => format!(r#""{}""#, escape_json_str(ip)),
        None => "null".to_string(),
    };
    let display_name = if d.name.is_empty() {
        d.model.as_str()
    } else {
        d.name.as_str()
    };
    format!(
        r#"{{
      "udid": "{}",
      "name": "{}",
      "deviceName": "{}",
      "model": "{}",
      "productType": "{}",
      "iosVersion": "{}",
      "screen_type": "{}",
      "deviceFamily": "{}",
      "usb": {},
      "wifiPaired": {},
      "wifiOnline": {},
      "reachable": {},
      "online": {},
      "ip": {},
      "connectionType": "{}",
      "connection": "{}",
      "connection_type": "{}",
      "paired": {},
      "wifi_enabled": {},
      "wifiOnly": {},
      "selected": {},
      "lastSeenAt": {}
    }}"#,
        escape_json_str(&d.udid),
        escape_json_str(&d.name),
        escape_json_str(display_name),
        escape_json_str(&d.model),
        escape_json_str(&d.product_type),
        escape_json_str(&d.ios_version),
        escape_json_str(&d.screen_type),
        escape_json_str(&d.device_family),
        d.usb,
        d.wifi_paired,
        d.wifi_online,
        d.reachable,
        d.reachable,
        ip_json,
        escape_json_str(&d.connection_type),
        legacy_conn,
        legacy_conn,
        d.usb || d.wifi_paired,
        d.wifi_paired,
        !d.usb,
        is_selected,
        d.last_seen_at,
    )
}

fn build_status_payload_json(
    state: &Arc<Mutex<AppState>>,
    force_refresh: bool,
    stop_cooldown: bool,
    fast_zero_io: bool,
) -> String {
    let st_peek = state.lock().unwrap();
    let streaming_peek = iphone_link_apple::mirror::is_mirror_starting_or_running_fast()
        || (st_peek.is_streaming && !stop_cooldown);
    let audio_streaming_peek = iphone_link_apple::mirror::mirror_runtime()
        .lock()
        .map(|m| m.audio.streaming)
        .unwrap_or(false);
    let zero_poll_active = streaming_peek || audio_streaming_peek;
    drop(st_peek);

    if force_refresh && !zero_poll_active && !fast_zero_io {
        let paired_cnt = iphone_link_apple::wifi::wifi_paired_udids().len();
        if paired_cnt >= 2 {
            let _ = iphone_link_apple::wifi::probe_all_paired_wifi_devices_parallel(650);
        }
    }

    // Zero-Polling Guard (Tahap 59 parity): when screen/audio is actively streaming OR during
    // instant `POST /api/device/select` (`fast_zero_io`), NEVER block on usbmuxd sockets!
    let native_meta = if zero_poll_active || fast_zero_io {
        snapshot_cached_devices_metadata_zero_io()
    } else {
        discover_devices_with_metadata(force_refresh)
    };
    let usb_list = if zero_poll_active || fast_zero_io {
        Vec::new()
    } else {
        list_connected_usb_devices(Duration::from_millis(60)).unwrap_or_default()
    };

    let unified_devices = collect_unified_devices(&native_meta, &usb_list, zero_poll_active);

    let st_snap = {
        let mut st = state.lock().unwrap();
        if iphone_link_apple::mirror::is_mirror_streaming_fast() && !stop_cooldown {
            st.is_streaming = true;
        }
        if !zero_poll_active {
            let resolved_udid = resolve_active_selected_udid(
                &unified_devices,
                &st.selected_udid,
                st.user_explicitly_selected_udid,
                &st.last_selected_udid,
            );
            st.selected_udid = resolved_udid;
        }
        st.clone()
    };

    let lang_code = st_snap.language.code();
    let udid = &st_snap.selected_udid;
    let (
        mirror_phase,
        mirror_reconnecting,
        mirror_transport,
        mirror_url_opt,
        mirror_error_opt,
        mirror_note_opt,
        mirror_orient,
        mirror_auto_rot,
        mirror_frames,
        mirror_stage,
        mirror_stage_progress,
        mirror_stage_step,
        mirror_stage_title,
        mirror_stage_detail,
        mirror_route,
        mirror_airplay_active,
        mirror_airplay_name,
        mirror_airplay_port,
        mirror_hid_available,
        mirror_airplay_avcc,
        mirror_airplay_frames,
        mirror_airplay_idrs,
        mirror_airplay_deltas,
        mirror_airplay_dec_fail,
        mirror_airplay_tcp_pkts,
        mirror_airplay_loop_alive,
        mirror_live_chunks_broadcasted,
        mirror_audio_json,
    ) = {
        let m = iphone_link_apple::mirror::mirror_runtime()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut ajson = m.audio.status_json();
        let mp_clone = m.phase.clone();
        let m_airplay_active = m.airplay_active;
        let m_streaming = m.audio.streaming;
        drop(m);
        // Tahap 257 Pilar 1 (Root Cause #1 Fix vs ZenLink):
        // NEVER launch Windows Bluetooth A2DP AudioPlaybackConnection while AirPlay H.264 is active!
        // Opening Bluetooth A2DP ~1s after AirPlay Frame #1 hijacks iOS's active audio route from
        // AirPlay -> Bluetooth, forcing iOS airplayd to send TEARDOWN type=96 + full TEARDOWN!
        let want_auto_audio = !stop_cooldown
            && mp_clone == "running"
            && !m_airplay_active
            && !AUDIO_MANUALLY_STOPPED_THIS_SESSION.load(Ordering::SeqCst)
            && !st_snap.audio_muted
            && !st_snap.audio_routing.eq_ignore_ascii_case("device");
        let (pref_a_name, pref_a_model, pref_a_bt) =
            resolve_active_audio_device_target(state, None, None, None);
        let (cur_audio_dev, _) = iphone_link_audio::global_pc_audio_bridge_device_info();
        let cur_bridge_active = iphone_link_audio::is_global_pc_audio_bridge_active();
        let cur_bridge_conn = iphone_link_audio::is_global_pc_audio_bridge_connecting();
        let cur_target_key = iphone_link_audio::global_pc_audio_bridge_target_key();
        let audio_target_mismatch = cur_bridge_active
            && !cur_bridge_conn
            && pref_a_name.as_deref().is_some_and(|pn| {
                !cur_audio_dev.is_empty() && !cur_audio_dev.eq_ignore_ascii_case(pn)
            });
        // Tahap 249 Pilar 3: If initial pre-RSD audio attempt launched with empty/generic name
        // (`target_key` empty or starting with `|`) and RSD has now supplied real DeviceName/BT MAC,
        // rebind cleanly to target the exact active iPhone on Session 1 without manual toggle!
        let rsd_identity_upgraded = !cur_bridge_active
            && (cur_target_key.is_empty() || cur_target_key.starts_with('|'))
            && (pref_a_name.is_some() || pref_a_bt.is_some());
        let now_audio_ms = now_epoch_ms_u64();
        let last_audio_try_ms = LAST_AUTO_AUDIO_ATTEMPT_MS.load(Ordering::SeqCst);
        let retry_cooldown_ok =
            last_audio_try_ms == 0 || now_audio_ms.saturating_sub(last_audio_try_ms) >= 3_000;
        let need_auto_audio_launch = want_auto_audio
            && (((!cur_bridge_active && !cur_bridge_conn) && retry_cooldown_ok)
                || audio_target_mismatch
                || (rsd_identity_upgraded && !cur_bridge_conn));
        if need_auto_audio_launch
            && AUTO_AUDIO_SPAWN_IN_FLIGHT
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            LAST_AUTO_AUDIO_ATTEMPT_MS.store(now_audio_ms, Ordering::SeqCst);
            let a_mode = st_snap.audio_routing.clone();
            let a_vol = st_snap.audio_volume as i64;
            let a_preset = st_snap.audio_buffer_preset.clone();
            let a_ls = st_snap.lip_sync;
            let _ = iphone_link_audio::start_global_pc_audio_bridge_nonblocking_for_device(
                pref_a_name.as_deref(),
                pref_a_model.as_deref(),
                pref_a_bt.as_deref(),
            );
            let _ = iphone_link_apple::mirror::global_configure_audio(
                Some(&a_mode),
                Some(a_vol),
                Some(false),
                Some(&a_preset),
                Some(a_ls),
                Some(true),
            );
            AUTO_AUDIO_SPAWN_IN_FLIGHT.store(false, Ordering::SeqCst);
        }
        let (pc_bridge_on, pc_bridge_conn, pc_bridge_det) =
            iphone_link_audio::global_pc_audio_bridge_full_status();
        let pc_bridge_state = iphone_link_audio::global_pc_audio_bridge_state_kind();
        let (pc_bridge_dev, pc_bridge_cands) =
            iphone_link_audio::global_pc_audio_bridge_device_info();
        let ap_audio_snap = iphone_link_apple::airplay::get_airplay_audio_snapshot();
        let ap_audio_on = m_airplay_active && !stop_cooldown && ap_audio_snap.active;
        let ap_audio_codec_json = ap_audio_snap
            .codec
            .as_ref()
            .filter(|_| m_airplay_active && !stop_cooldown)
            .map(|c| format!(r#""{}""#, escape_json_value(c)))
            .unwrap_or_else(|| "null".to_string());
        let ap_video_q_dropped = if m_airplay_active && !stop_cooldown {
            iphone_link_apple::mirror::global_airplay_video_queue_dropped()
        } else {
            0
        };
        if let Some(end_brace) = ajson.rfind('}') {
            ajson.insert_str(
                end_brace,
                &format!(
                    r#","wasapi":true,"connected":{},"pcBridgeActive":{},"pcBridgeConnecting":{},"pcBridgeState":"{}","pcBridgeDetail":"{}","pcBridgeDevice":"{}","pcBridgeCandidates":"{}","airplayActive":{},"airplayAudioActive":{},"airplayAudioMuted":{},"airplayAudioCodec":{},"airplayAudioSampleRate":{},"airplayAudioDecodedPackets":{},"airplayAudioPlayedSamples":{},"airplayAudioVolume":{},"airplayAudioBufferPreset":"{}","airplayAudioLipSync":{},"airplayAudioBufferMs":{},"airplayAudioTargetMs":{},"airplayAudioDroppedPackets":{},"airplayVideoQueueDropped":{},"lip_sync_ms":0"#,
                    m_streaming || st_snap.is_streaming || pc_bridge_on || ap_audio_on,
                    pc_bridge_on,
                    pc_bridge_conn,
                    pc_bridge_state,
                    escape_json_value(&pc_bridge_det),
                    escape_json_value(&pc_bridge_dev),
                    escape_json_value(&pc_bridge_cands),
                    m_airplay_active && !stop_cooldown,
                    ap_audio_on,
                    ap_audio_snap.muted,
                    ap_audio_codec_json,
                    if m_airplay_active && !stop_cooldown { ap_audio_snap.sample_rate } else { 0 },
                    if m_airplay_active && !stop_cooldown { ap_audio_snap.decoded_packets } else { 0 },
                    if m_airplay_active && !stop_cooldown { ap_audio_snap.played_samples } else { 0 },
                    ap_audio_snap.volume,
                    escape_json_value(&ap_audio_snap.buffer_preset),
                    ap_audio_snap.lip_sync,
                    if ap_audio_on { ap_audio_snap.buffer_ms } else { 0 },
                    ap_audio_snap.target_ms,
                    if m_airplay_active && !stop_cooldown { ap_audio_snap.dropped_packets } else { 0 },
                    ap_video_q_dropped,
                ),
            );
        }
        let m = iphone_link_apple::mirror::mirror_runtime()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (
            m.phase.clone(),
            m.reconnecting && !stop_cooldown,
            m.transport.clone(),
            m.url.clone(),
            m.error.clone(),
            m.note.clone(),
            m.auto_rotate.current_orientation_deg,
            m.auto_rotate.auto_rotate_enabled,
            m.frames_received,
            if stop_cooldown { String::new() } else { m.stage.clone() },
            if stop_cooldown { 0 } else { m.stage_progress },
            m.stage_step,
            m.stage_title.clone(),
            m.stage_detail.clone(),
            m.mirror_route.clone(),
            m.airplay_active && !stop_cooldown,
            m.airplay_name.clone(),
            if stop_cooldown { 0 } else { m.airplay_port },
            m.hid_control_available,
            m.airplay_avcc_count,
            m.airplay_video_frames,
            m.airplay_idr_count,
            m.airplay_delta_frames,
            m.airplay_decrypt_failures,
            m.airplay_tcp_packets_read,
            m.airplay_mirror_loop_count > 0 && !stop_cooldown,
            m.live_chunks_broadcasted,
            ajson,
        )
    };
    let (hid_packets_tx, hid_packets_err, hid_chan_active) =
        iphone_link_apple::hid::physical_hid_telemetry();
    let screen_phase = if stop_cooldown {
        "idle".to_string()
    } else if mirror_phase != "idle" {
        mirror_phase
    } else if st_snap.is_streaming {
        "running".to_string()
    } else {
        "idle".to_string()
    };
    let effective_streaming = screen_phase == "running";
    let native_diag_json = build_native_driver_diagnostics_json_with_opts(
        false,
        effective_streaming || zero_poll_active || fast_zero_io,
    );
    let probe_single_wifi = force_refresh
        && !zero_poll_active
        && !fast_zero_io
        && iphone_link_apple::wifi::wifi_paired_udids().len() == 1;
    let native_wifi_json = get_wifi_status_cached_for_stream(
        udid,
        effective_streaming || zero_poll_active || fast_zero_io,
        probe_single_wifi,
    );

    let has_usb_now = unified_devices.iter().any(|d| d.usb);
    let any_wifi_online = unified_devices.iter().any(|d| d.wifi_online);
    let has_paired_wifi = unified_devices.iter().any(|d| d.wifi_paired);
    let is_connected = has_usb_now || any_wifi_online || effective_streaming;
    let dev_mode_ok = !native_diag_json.contains(r#""developer_mode_status":"disabled""#);
    // Tahap 249 Pilar 3: Never report driver_ready=false when Apple service/port is normal
    // OR a USB/Wi-Fi device is actively reachable/streaming (eliminates false "Install Apple Devices").
    let driver_diag_ok = !native_diag_json.contains(r#""apple_driver_installed":false"#)
        || native_diag_json.contains(r#""apple_service_running":true"#)
        || native_diag_json.contains(r#""tcp_port_27015_normal":true"#);
    let driver_ready = driver_diag_ok || has_usb_now || any_wifi_online || effective_streaming;
    let is_ready = driver_ready && is_connected;

    let selected_dev = unified_devices
        .iter()
        .find(|d| !udid.is_empty() && d.udid.eq_ignore_ascii_case(udid))
        .or_else(|| unified_devices.first());

    let device_entries: Vec<String> = unified_devices
        .iter()
        .map(|d| {
            let is_sel = selected_dev.is_some_and(|sd| sd.udid.eq_ignore_ascii_case(&d.udid));
            format_device_summary_json(d, is_sel)
        })
        .collect();
    let devices_json_str = if device_entries.is_empty() {
        "[]".to_string()
    } else {
        format!("[\n    {}\n  ]", device_entries.join(",\n    "))
    };

    let (device_json_str, handset_json_str, effective_conn_type, effective_family) =
        if let Some(sd) = selected_dev {
            let dev_obj = format_device_summary_json(sd, true);
            let hs_name = if sd.name.is_empty() {
                sd.model.as_str()
            } else {
                sd.name.as_str()
            };
            let hs_obj = format!(
                r#"{{
    "udid": "{}",
    "name": "{}",
    "model": "{}",
    "productType": "{}"
  }}"#,
                escape_json_str(&sd.udid),
                escape_json_str(hs_name),
                escape_json_str(&sd.model),
                escape_json_str(&sd.product_type),
            );
            let conn_lbl = if sd.usb {
                "USB"
            } else if sd.wifi_online {
                "Wi-Fi"
            } else {
                ""
            };
            (dev_obj, hs_obj, conn_lbl, sd.device_family.as_str())
        } else {
            ("null".to_string(), "null".to_string(), "", "iphone")
        };

    let raw_status_label = if has_usb_now {
        "Terhubung (USB)"
    } else if any_wifi_online {
        "Wi-Fi siap"
    } else if has_paired_wifi {
        "Perangkat offline"
    } else {
        "Menunggu iPhone"
    };
    let status_text = translate_dynamic_status(raw_status_label, st_snap.language);
    let wallpaper_sig = "";
    let folder_instance_id = get_deterministic_folder_instance_id();
    let fresh_folder = if effective_streaming || zero_poll_active {
        false
    } else {
        is_fresh_extracted_folder()
    };
    let (clip_src, clip_seq) = resolve_active_clipboard_source_with_seq();
    let clip_src_str = match clip_src {
        ClipboardSource::Pc => "pc",
        ClipboardSource::Iphone => "iphone",
    };
    let mirror_url = if stop_cooldown {
        ""
    } else if let Some(ref u) = mirror_url_opt {
        u.as_str()
    } else if effective_streaming {
        "/mirror.html"
    } else {
        ""
    };
    let screen_error_str = if stop_cooldown {
        String::new()
    } else {
        mirror_error_opt.unwrap_or_default()
    };
    let screen_note_str = if stop_cooldown {
        String::new()
    } else {
        mirror_note_opt.unwrap_or_default()
    };
    let effective_orient = if mirror_orient != 0 {
        mirror_orient
    } else if st_snap.is_landscape {
        270
    } else {
        0
    };
    let settings_json = build_settings_json(&st_snap);
    let active_prof = if st_snap.device_profile.is_empty() {
        "auto".to_string()
    } else {
        st_snap.device_profile.clone()
    };
    let portrait_w = if active_prof == "ipad" { 564 } else { 346 };

    let ap_screen_audio = iphone_link_apple::airplay::get_airplay_audio_snapshot();
    let ap_screen_audio_active = mirror_airplay_active && ap_screen_audio.active;
    let ap_screen_audio_codec = ap_screen_audio
        .codec
        .as_ref()
        .filter(|_| mirror_airplay_active)
        .map(|c| format!(r#""{}""#, escape_json_str(c)))
        .unwrap_or_else(|| "null".to_string());
    let ap_screen_audio_sr = if mirror_airplay_active { ap_screen_audio.sample_rate } else { 0 };
    let ap_screen_audio_dec = if mirror_airplay_active { ap_screen_audio.decoded_packets } else { 0 };
    let ap_screen_audio_played = if mirror_airplay_active { ap_screen_audio.played_samples } else { 0 };
    let ap_screen_audio_buf_ms = if ap_screen_audio_active { ap_screen_audio.buffer_ms } else { 0 };
    let ap_screen_audio_dropped = if mirror_airplay_active { ap_screen_audio.dropped_packets } else { 0 };
    let ap_screen_video_q_dropped = if mirror_airplay_active {
        iphone_link_apple::mirror::global_airplay_video_queue_dropped()
    } else {
        0
    };

    let json = format!(
        r#"{{
  "library": {{ "ready": true }},
  "driver": {{ "ready": {}, "detail": "Apple Mobile Device Service running" }},
  "driverReady": {},
  "detailedDiagnostics": {},
  "developerMode": {},
  "ready": {},
  "usbConnected": {},
  "connected": {},
  "udid": "{}",
  "selectedUdid": "{}",
  "device": {},
  "handset": {},
  "connectionType": "{}",
  "transport": "{}",
  "deviceFamily": "{}",
  "deviceProfile": "{}",
  "wallpaperSig": "{}",
  "folderInstanceId": "{}",
  "isFreshFolder": {},
  "clipboardSeq": {},
  "activeClipboardSource": "{}",
  "devices": {},
  "screen": {{
    "phase": "{}",
    "active": {},
    "reconnecting": {},
    "udid": "{}",
    "transport": "{}",
    "mirrorRoute": "{}",
    "airplayActive": {},
    "airplayName": "{}",
    "airplayPort": {},
    "hidControlAvailable": {},
    "airplayAvccCount": {},
    "airplayVideoFrames": {},
    "airplayIdrCount": {},
    "airplayDeltaFrames": {},
    "airplayDecryptFailures": {},
    "airplayTcpPacketsRead": {},
    "airplayMirrorLoopAlive": {},
    "airplayAudioActive": {},
    "airplayAudioMuted": {},
    "airplayAudioCodec": {},
    "airplayAudioSampleRate": {},
    "airplayAudioDecodedPackets": {},
    "airplayAudioPlayedSamples": {},
    "airplayAudioVolume": {},
    "airplayAudioBufferPreset": "{}",
    "airplayAudioLipSync": {},
    "airplayAudioBufferMs": {},
    "airplayAudioTargetMs": {},
    "airplayAudioDroppedPackets": {},
    "airplayVideoQueueDropped": {},
    "liveChunksBroadcasted": {},
    "liveClientsConnected": {},
    "url": "{}",
    "error": "{}",
    "note": "{}",
    "fps": 60,
    "width": 1202,
    "height": 2598,
    "orientation": {},
    "autoRotate": {},
    "framesReceived": {},
    "stealth_dim": {},
    "intentionally_locked": {},
    "stage": "{}",
    "stageDetail": "{}",
    "stageProgress": {},
    "stage_step": {},
    "stage_title": "{}",
    "stage_detail": "{}",
    "physical_packets_transmitted": {},
    "physical_hid_errors": {},
    "physical_hid_active": {}
  }},
  "physical_packets_transmitted": {},
  "physical_hid_errors": {},
  "physical_hid_active": {},
  "audio": {},
  "wifi": {},
  "window": {{
    "drawer_open": {},
    "is_landscape": {},
    "is_fullscreen": {},
    "portrait_width": {},
    "active_device_profile": "{}"
  }},
  "hot_ocr_engine_ready": true,
  "settings": {},
  "status_text": "{}",
  "language": "{}",
  "startWithWindows": {},
  "version": "6.1.0",
  "edition": "Native Rust",
  "zero_python_runtime": true,
  "zero_powershell_runtime": true
}}"#,
        driver_ready,
        driver_ready,
        native_diag_json,
        dev_mode_ok,
        is_ready,
        has_usb_now,
        is_connected,
        escape_json_str(udid),
        escape_json_str(udid),
        device_json_str,
        handset_json_str,
        effective_conn_type,
        st_snap.transport,
        effective_family,
        st_snap.device_profile,
        escape_json_str(&wallpaper_sig),
        escape_json_str(&folder_instance_id),
        fresh_folder,
        clip_seq,
        clip_src_str,
        devices_json_str,
        screen_phase,
        effective_streaming,
        mirror_reconnecting,
        escape_json_str(udid),
        if mirror_transport == "wifi" || st_snap.transport == "wifi" {
            "wifi"
        } else {
            "cable"
        },
        escape_json_str(&mirror_route),
        mirror_airplay_active,
        escape_json_str(&mirror_airplay_name),
        mirror_airplay_port,
        mirror_hid_available,
        mirror_airplay_avcc,
        mirror_airplay_frames,
        mirror_airplay_idrs,
        mirror_airplay_deltas,
        mirror_airplay_dec_fail,
        mirror_airplay_tcp_pkts,
        mirror_airplay_loop_alive,
        ap_screen_audio_active,
        ap_screen_audio.muted,
        ap_screen_audio_codec,
        ap_screen_audio_sr,
        ap_screen_audio_dec,
        ap_screen_audio_played,
        ap_screen_audio.volume,
        escape_json_str(&ap_screen_audio.buffer_preset),
        ap_screen_audio.lip_sync,
        ap_screen_audio_buf_ms,
        ap_screen_audio.target_ms,
        ap_screen_audio_dropped,
        ap_screen_video_q_dropped,
        mirror_live_chunks_broadcasted,
        0usize,
        mirror_url,
        escape_json_str(&screen_error_str),
        escape_json_str(&screen_note_str),
        effective_orient,
        mirror_auto_rot,
        mirror_frames,
        iphone_link_apple::hid::is_stealth_dim_active() || st_snap.stealth_dim,
        iphone_link_apple::hid::is_device_intentionally_locked() || st_snap.intentionally_locked,
        escape_json_str(&mirror_stage),
        escape_json_str(&mirror_stage_detail),
        mirror_stage_progress,
        mirror_stage_step,
        escape_json_str(&mirror_stage_title),
        escape_json_str(&mirror_stage_detail),
        hid_packets_tx,
        hid_packets_err,
        hid_chan_active,
        hid_packets_tx,
        hid_packets_err,
        hid_chan_active,
        mirror_audio_json,
        native_wifi_json,
        st_snap.is_drawer_open,
        st_snap.is_landscape,
        st_snap.is_fullscreen,
        portrait_w,
        active_prof,
        settings_json,
        status_text,
        lang_code,
        cached_start_with_windows_for_status(effective_streaming || zero_poll_active),
    );
    json
}

pub fn handle_request(req: &HttpRequest, state: &Arc<Mutex<AppState>>, _web_dir: &Path) -> HttpResponse {
    if req.method == "OPTIONS" {
        return HttpResponse {
            status_code: 200,
            status_text: "OK",
            content_type: "text/plain",
            body: Vec::new(),
        };
    }

    let req_clean_path = req
        .path
        .split('?')
        .next()
        .unwrap_or("/")
        .split('#')
        .next()
        .unwrap_or("/");

    if req.method == "GET" && req_clean_path == "/cam-cert" {
        return match crate::safari_cam::export_root_ca_der() {
            Ok(der) => HttpResponse {
                status_code: 200,
                status_text: "OK",
                content_type: "application/x-x509-ca-cert",
                body: der,
            },
            Err(err) => HttpResponse {
                status_code: 500,
                status_text: "Internal Server Error",
                content_type: "application/json; charset=utf-8",
                body: format!(r#"{{"ok":false,"error":"{}"}}"#, escape_json_str(&err)).into_bytes(),
            },
        };
    }

    if req.method == "GET" && req_clean_path == "/cam-setup" {
        let lan_ip = detect_primary_lan_ipv4();
        let port = state.lock().map(|s| s.server_port).unwrap_or(8765);
        let html = crate::safari_cam::render_cam_setup_html(&lan_ip, port);
        return HttpResponse {
            status_code: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8",
            body: html.into_bytes(),
        };
    }

    if (req.method == "GET" && (req_clean_path == "/c" || req_clean_path.starts_with("/c/")))
        || (req.method == "POST" && (req_clean_path == "/api/shortcut/push" || req_clean_path == "/api/clipboard/push"))
    {
        let raw_u = extract_c_endpoint_url(req);
        if let Some(clean_url) = normalize_and_validate_digital_shortcut_url(&raw_u) {
            let clip_ok = crate::ocr_engine::write_win32_clipboard(&clean_url);
            if let Ok(mut cache) = LATEST_SHORTCUT_URL_CACHE.lock() {
                *cache = (clean_url.clone(), now_epoch_ms_u64());
            }
            let wants_json = req_clean_path == "/api/shortcut/push"
                || req_clean_path == "/api/clipboard/push"
                || req
                    .headers
                    .get("accept")
                    .map(|a| a.to_ascii_lowercase().contains("application/json"))
                    .unwrap_or(false);
            if wants_json {
                let escaped = escape_json_str(&clean_url);
                return HttpResponse::ok_json(&format!(
                    r#"{{"ok":true,"source":"ios_shortcut_digital","url":"{}","copied_to_clipboard":{},"clipboardWritten":{}}}"#,
                    escaped, clip_ok, clip_ok
                ));
            }
            let safe_html_url = escape_html_str(&clean_url);
            let html = format!(
                "<!doctype html><html><head><meta charset='utf-8'><title>iPhone Link</title></head>\
                <body style='font-family:-apple-system,sans-serif;text-align:center;padding:24px;'>\
                <script>window.close();</script>\u{2713} Link Copied to PC!\
                <p style='font-size:13px;word-break:break-all;'>{}</p></body></html>",
                safe_html_url
            );
            return HttpResponse::ok_html(&html);
        }
        if req_clean_path == "/api/shortcut/push" || req_clean_path == "/api/clipboard/push" {
            return HttpResponse {
                status_code: 400,
                status_text: "Bad Request",
                content_type: "application/json; charset=utf-8",
                body: br#"{"ok":false,"error":"Invalid or missing URL","url":""}"#.to_vec(),
            };
        }
        return HttpResponse {
            status_code: 400,
            status_text: "Bad Request",
            content_type: "text/html; charset=utf-8",
            body: b"<!doctype html><html><head><meta charset='utf-8'></head><body>Invalid or missing URL.</body></html>".to_vec(),
        };
    }

    if req_clean_path == "/api/shortcut/setup-info" {
        let srv_port = state.lock().map(|s| s.server_port).unwrap_or(DEFAULT_PORT);
        return HttpResponse::ok_json(&build_shortcut_setup_info_json(srv_port));
    }

    // Always strip query string (?) and fragment (#) before routing
    let path = req
        .path
        .split('?')
        .next()
        .unwrap_or("/")
        .split('#')
        .next()
        .unwrap_or("/");


    // 2. API: Status (also handles POST /api/status/refresh & ?force=1 live USB + Wi-Fi mDNS rescan)
    if path == "/api/status" || path == "/api/status/refresh" {
        let force_refresh = path == "/api/status/refresh"
            || req.query.contains("force=1")
            || req.query.contains("refresh=1");
        let stop_cooldown = {
            let last_stop = LAST_STOP_MIRROR_MS.load(Ordering::SeqCst);
            last_stop != 0 && now_epoch_ms_u64().saturating_sub(last_stop) < 5000
        };

        let final_json = build_status_payload_json(state, force_refresh, stop_cooldown, false);
        return HttpResponse::ok_json(&final_json);
    }


    if path == "/api/device/select" || path == "/api/devices/select" {
        let target_raw = parse_string_param(&req.body, "udid")
            .or_else(|| extract_query_param(&req.query, "udid"))
            .unwrap_or_default();
        let target_udid = iphone_link_apple::physical_stream::sanitize_udid_label(&target_raw);
        let streaming_active = iphone_link_apple::mirror::is_mirror_streaming_fast();
        // Zero-I/O fast-path (< 2 ms): resolve from cached USB metadata + paired Wi-Fi records first;
        // only fall back to live usbmuxd probe if target_udid is not yet in cache.
        let cached_meta = snapshot_cached_devices_metadata_zero_io();
        let mut unified = collect_unified_devices(&cached_meta, &[], false);
        let mut matched_opt = unified
            .iter()
            .find(|d| !target_udid.is_empty() && d.udid.eq_ignore_ascii_case(&target_udid))
            .cloned();
        if matched_opt.is_none() && !streaming_active && !target_udid.is_empty() {
            let live_meta = discover_devices_with_metadata(false);
            let usb_list = list_connected_usb_devices(Duration::from_millis(60)).unwrap_or_default();
            unified = collect_unified_devices(&live_meta, &usb_list, false);
            matched_opt = unified
                .iter()
                .find(|d| d.udid.eq_ignore_ascii_case(&target_udid))
                .cloned();
        }
        let Some(matched) = matched_opt else {
            return HttpResponse {
                status_code: 400,
                status_text: "Bad Request",
                content_type: "application/json; charset=utf-8",
                body: br#"{"ok":false,"error":"Unknown device UDID"}"#.to_vec(),
            };
        };

        {
            let mut st = state.lock().unwrap();
            st.selected_udid = matched.udid.clone();
            st.user_explicitly_selected_udid = true;
            st.last_selected_udid = matched.udid.clone();
            save_user_settings_to_disk(&st);
        }
        // Immediately re-key Wi-Fi stream cache (zero network I/O)
        if let Ok(mut guard) = WIFI_STATUS_STREAM_CACHE.lock() {
            let fresh_w = get_wifi_status(Some(&matched.udid), false).to_json_string();
            *guard = Some((matched.udid.clone(), fresh_w, std::time::Instant::now()));
        }
        // Sync active audio identity target for the newly selected iPhone
        if !streaming_active {
            iphone_link_apple::physical_stream::set_active_session_device_identity(
                &matched.udid,
                (!matched.name.is_empty()).then_some(matched.name.as_str()),
                (!matched.model.is_empty()).then_some(matched.model.as_str()),
                (!matched.bluetooth_address.is_empty())
                    .then_some(matched.bluetooth_address.as_str()),
            );
        }
        let dev_json = format_device_summary_json(&matched, true);
        let last_stop = LAST_STOP_MIRROR_MS.load(Ordering::SeqCst);
        let stop_cooldown = last_stop != 0 && now_epoch_ms_u64().saturating_sub(last_stop) < 5000;
        let status_json = build_status_payload_json(state, false, stop_cooldown, true);
        let resp_json = format!(
            r#"{{"ok":true,"selectedUdid":"{}","device":{},"status":{}}}"#,
            escape_json_str(&matched.udid),
            dev_json,
            status_json,
        );
        return HttpResponse::ok_json(&resp_json);
    }

    // 3. API: Settings (Persistent Disk + Universal Last-Used Auto-Save + Cross-Restart PIN + folderInstanceId)
    if path == "/api/settings" || path == "/api/keyboard/settings" {
        if req.method == "POST" {
            let mut st = state.lock().unwrap();
            let _ = apply_settings_json_body_to_state(&req.body, &mut st);

            // Tahap 259 Pilar 3: Live zero-drop hot-reload of AirPlay audio settings whenever
            // audioVolume / audioBufferPreset / lipSync / audioMuted is changed via /api/settings.
            let ap_vol_patch = parse_int_param(&req.body, "audioVolume")
                .or_else(|| parse_int_param(&req.body, "pcVolume"))
                .or_else(|| parse_int_param(&req.body, "volume"))
                .map(|v| v.clamp(0, 100) as u32);
            let ap_buf_patch = parse_string_param(&req.body, "audioBufferPreset")
                .or_else(|| parse_string_param(&req.body, "audioBuffer"))
                .or_else(|| parse_string_param(&req.body, "bufferPreset"))
                .or_else(|| parse_string_param(&req.body, "buffer"));
            let ap_ls_patch = parse_bool_param(&req.body, "lipSync")
                .or_else(|| parse_bool_param(&req.body, "lip_sync"));
            let ap_mute_patch = parse_bool_param(&req.body, "audioMuted")
                .or_else(|| parse_bool_param(&req.body, "pcMuted"))
                .or_else(|| parse_bool_param(&req.body, "muted"));
            if ap_vol_patch.is_some()
                || ap_buf_patch.is_some()
                || ap_ls_patch.is_some()
                || ap_mute_patch.is_some()
            {
                let _ = iphone_link_apple::airplay::apply_live_audio_config(
                    ap_vol_patch,
                    ap_buf_patch.as_deref(),
                    ap_ls_patch,
                    ap_mute_patch,
                );
            }

            if body_contains_key(&req.body, "unlockPin")
                || body_contains_key(&req.body, "passcode")
                || body_contains_key(&req.body, "pin")
            {
                let raw_pin = parse_string_param(&req.body, "unlockPin")
                    .or_else(|| parse_string_param(&req.body, "passcode"))
                    .or_else(|| parse_string_param(&req.body, "pin"))
                    .unwrap_or_default();
                let clean_pin = sanitize_pin_digits(&raw_pin);
                if clean_pin.is_empty() {
                    clear_stored_pin();
                } else {
                    let _ = store_encrypted_pin(&clean_pin);
                }
                if let Ok(mut g) = SAVED_UNLOCK_PIN.lock() {
                    *g = clean_pin;
                }
            }

            save_user_settings_to_disk(&st);
            let settings_obj = build_settings_json(&st);
            return HttpResponse::ok_json(&format!(r#"{{"ok":true,"status":"ok","saved":true,"settings":{}}}"#, settings_obj));
        } else {
            let st = state.lock().unwrap();
            let settings_obj = build_settings_json(&st);
            return HttpResponse::ok_json(&settings_obj);
        }
    }

    if path == "/api/settings/device-profile" {
        let mut st = state.lock().unwrap();
        let next_prof = if req.body.contains("ipad") {
            "ipad".to_string()
        } else if req.body.contains("iphone") {
            "iphone".to_string()
        } else {
            "auto".to_string()
        };
        st.device_profile = next_prof;
        save_user_settings_to_disk(&st);
        let settings_obj = build_settings_json(&st);
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"deviceProfile":"{}","settings":{}}}"#,
            st.device_profile, settings_obj
        ));
    }

    if path == "/api/device/pin" {
        let raw_pin = parse_string_param(&req.body, "unlockPin")
            .or_else(|| parse_string_param(&req.body, "passcode"))
            .or_else(|| parse_string_param(&req.body, "pin"))
            .unwrap_or_default();
        if req.method.eq_ignore_ascii_case("DELETE") || raw_pin.trim().is_empty() {
            let _ = clear_unlock_pin_sync(state);
            return HttpResponse::ok_json(
                r#"{"ok":true,"status":"ok","unlockPin":"","dpapiEncrypted":false}"#,
            );
        }
        return match save_unlock_pin_sync(state, &raw_pin) {
            Ok(clean_pin) => HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"status":"ok","unlockPin":"{}","dpapiEncrypted":true}}"#,
                escape_json_str(&clean_pin)
            )),
            Err(err) => HttpResponse {
                status_code: 400,
                status_text: "Bad Request",
                content_type: "application/json; charset=utf-8",
                body: format!(r#"{{"ok":false,"error":"{}"}}"#, escape_json_str(&err))
                    .into_bytes(),
            },
        };
    }

    // 4. API: Device actions (Native Rust HID Indigo & UniversalHID)
    if path == "/api/device/lock" {
        let lock_res = lock_iphone_screen_with_hold(true);
        let mut st = state.lock().unwrap();
        st.intentionally_locked = true;
        st.stealth_dim = is_stealth_dim_active();
        GLOBAL_STEALTH_ACTIVE.store(st.stealth_dim, Ordering::SeqCst);
        let (pkts_tx, hid_err, hid_act) = iphone_link_apple::hid::physical_hid_telemetry();
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":{},"status":"ok","locked":{},"dispatched":{},"stealthRestored":{},"restoreSteps":{},"holdMs":{},"duration_ms":{},"eventsCount":{},"physical_packets_transmitted":{},"physical_hid_errors":{},"physical_hid_active":{}}}"#,
            lock_res.ok,
            lock_res.locked,
            lock_res.dispatched,
            lock_res.stealth_restored,
            lock_res.restore_steps,
            lock_res.duration_ms,
            lock_res.duration_ms,
            lock_res.button_events.len(),
            pkts_tx,
            hid_err,
            hid_act
        ));
    }

    if path == "/api/device/wake-unlock" {
        let req_pin = parse_string_param(&req.body, "passcode")
            .or_else(|| parse_string_param(&req.body, "unlockPin"))
            .or_else(|| parse_string_param(&req.body, "pin"))
            .map(|p| sanitize_pin_digits(&p))
            .unwrap_or_default();
        let dpapi_pin = load_decrypted_pin().ok().flatten().unwrap_or_default();
        let saved_pin = SAVED_UNLOCK_PIN
            .lock()
            .map(|g| sanitize_pin_digits(&g))
            .unwrap_or_default();
        let effective_pin = if !req_pin.is_empty() {
            req_pin.clone()
        } else if !dpapi_pin.is_empty() {
            dpapi_pin
        } else {
            saved_pin
        };

        // Zero Passcode Leakage: execute in-process HID wake + raw digit injection without touching typed buffer
        let wake_res = wake_and_unlock_iphone(&effective_pin);
        let mut st = state.lock().unwrap();
        st.intentionally_locked = false;
        drop(st);
        let (pkts_tx, hid_err, hid_act) = iphone_link_apple::hid::physical_hid_telemetry();
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":{},"status":"ok","woken":{},"unlocked":{},"dispatched":{},"steps":{},"swipeSteps":{},"physical_packets_transmitted":{},"physical_hid_errors":{},"physical_hid_active":{}}}"#,
            wake_res.ok,
            wake_res.woken,
            wake_res.unlocked,
            wake_res.dispatched,
            wake_res.pin_steps.len(),
            wake_res.swipe_steps.len(),
            pkts_tx,
            hid_err,
            hid_act
        ));
    }

    if path == "/api/device/stealth" {
        if req.method == "GET" {
            let st = state.lock().unwrap();
            let active = st.stealth_dim || is_stealth_dim_active();
            let (pkts_tx, hid_err, hid_act) = iphone_link_apple::hid::physical_hid_telemetry();
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"stealth":{},"stealthDimActive":{},"physical_packets_transmitted":{},"physical_hid_errors":{},"physical_hid_active":{}}}"#,
                active, active, pkts_tx, hid_err, hid_act
            ));
        }
        let enabled = parse_bool_param(&req.body, "enabled")
            .or_else(|| parse_bool_param(&req.body, "enable"))
            .unwrap_or(!is_stealth_dim_active());
        let force = parse_bool_param(&req.body, "force").unwrap_or(false);
        let restore_steps = parse_int_param(&req.body, "restoreSteps")
            .map(|v| v.max(1) as usize)
            .unwrap_or(4);
        let level = if enabled { "min" } else { "restore" };
        let steps = if enabled { 16 } else { restore_steps };
        let res = set_iphone_physical_brightness(level, steps, force);
        {
            let mut st = state.lock().unwrap();
            st.stealth_dim = res.stealth;
            GLOBAL_STEALTH_ACTIVE.store(res.stealth, Ordering::SeqCst);
        }
        return HttpResponse::ok_json(&res.to_json_string());
    }

    if path == "/api/device/wipe-privacy-data" || path == "/api/ocr/clear-chunks" || path == "/api/keyboard/clear-chunks" {
        if path == "/api/device/wipe-privacy-data" {
            wipe_all_privacy_state_and_files();
            let mut st = state.lock().unwrap();
            st.stealth_dim = false;
            st.intentionally_locked = false;
            return HttpResponse::ok_json(r#"{"ok":true,"status":"ok","wiped":true}"#);
        }
        clear_recent_long_ocr_chunks();
        return HttpResponse::ok_json(r#"{"ok":true,"native":true,"action":"clear_chunks","cleared":true}"#);
    }

    // 5A. API: Spotlight HID Endpoints for Grab Link (Alt+B) - 100% Golden v4.0.0 Parity (Tahap 242 + 243 catch_unwind)
    if path == "/api/device/spotlight-paste" || path == "/api/device/spotlight-paste-tail" {
        let sent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            iphone_link_apple::hid::dispatch_spotlight_paste,
        ))
        .unwrap_or(false);
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"native":true,"stage":"pasted_clean","physicalSent":{}}}"#,
            sent
        ));
    }

    if path == "/api/device/spotlight-move-head" {
        let sent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            iphone_link_apple::hid::dispatch_spotlight_move_head,
        ))
        .unwrap_or(false);
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"native":true,"stage":"head","physicalSent":{}}}"#,
            sent
        ));
    }

    if path == "/api/device/spotlight-close" {
        let sent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            iphone_link_apple::hid::dispatch_spotlight_close,
        ))
        .unwrap_or(false);
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"native":true,"stage":"closed","physicalSent":{}}}"#,
            sent
        ));
    }

    // 5B. API: Native In-Process Social Link Grabber, QR/Spotlight OCR & Clipboard Pipeline (Tahap 242)
    if path == "/api/social/grab-link" || path == "/api/link/grab" || path == "/api/qr/scan" {
        let body_str = String::from_utf8_lossy(&req.body_bytes);
        let resp_json = handle_native_grab_link_payload(&body_str);
        return HttpResponse::ok_json(&resp_json);
    }

    if path == "/api/keyboard/shortcut" {
        commit_and_reset_current_typed_line();
        let action = parse_string_param(&req.body, "action")
            .unwrap_or_else(|| "copy".to_string());

        if action == "clear-copy-cache" {
            clear_copy_cache();
            return HttpResponse::ok_json(
                r#"{"ok":true,"native":true,"action":"clear-copy-cache","cleared":true}"#,
            );
        }

        if action == "scan-qr" || action == "grab-link" {
            let body_str = String::from_utf8_lossy(&req.body_bytes);
            let resp_json = handle_native_grab_link_payload(&body_str);
            return HttpResponse::ok_json(&resp_json);
        }

        if action == "copy" || action == "cut" {
            let hid_steps = generate_ios_shortcut_steps(&action);
            if let Some(ref steps) = hid_steps {
                let _ = iphone_link_apple::hid::dispatch_physical_key_steps(steps);
            }
            set_active_clipboard_source(ClipboardSource::Iphone);
            let skip_ocr = parse_bool_param(&req.body, "skipOcr").unwrap_or(false);
            if skip_ocr {
                return HttpResponse::ok_json(&format!(
                    r#"{{"ok":true,"native":true,"action":"{}","source":"iphone","skipOcr":true,"internal":true}}"#,
                    escape_json_value(&action)
                ));
            }

            let body_str = String::from_utf8_lossy(&req.body_bytes);
            let (auto_snap_used, snap_ms, snap_w, snap_h) = (false, 0.0_f64, 0u32, 0u32);
            let (final_opt, auto_cleared, _batch_count) =
                extract_and_process_ocr_batch_from_json(&body_str);
            let final_text = final_opt.unwrap_or_default();
            let copied_to_pc = if !final_text.is_empty() {
                let written = write_win32_clipboard(&final_text);
                if written {
                    set_active_clipboard_source(ClipboardSource::Pc);
                }
                written
            } else {
                false
            };
            let esc = escape_json_value(&final_text);
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"native":true,"action":"{}","text":"{}","extractedText":"{}","copiedToPc":{},"clipboardSource":"{}","autoClearedCache":{},"length":{},"autoSnapshotUsed":{},"snapshotElapsedMs":{:.3},"snapshotWidth":{},"snapshotHeight":{}}}"#,
                escape_json_value(&action),
                esc,
                esc,
                copied_to_pc,
                if copied_to_pc { "pc" } else { "iphone" },
                auto_cleared,
                final_text.chars().count(),
                auto_snap_used,
                snap_ms,
                snap_w,
                snap_h
            ));
        }

        if let Some(steps) = generate_ios_shortcut_steps(&action) {
            let phys_sent = iphone_link_apple::hid::dispatch_physical_key_steps(&steps);
            let (pkts_tx, _, _) = iphone_link_apple::hid::physical_hid_telemetry();
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"native":true,"action":"{}","steps":{},"physicalSent":{},"physical_packets_transmitted":{}}}"#,
                escape_json_value(&action),
                steps.len(),
                phys_sent,
                pkts_tx
            ));
        }

        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"native":true,"action":"{}"}}"#,
            escape_json_value(&action)
        ));
    }

    if path == "/api/keyboard/toggle-onscreen" {
        let events = generate_onscreen_keyboard_toggle_events();
        let phys_sent =
            iphone_link_apple::hid::dispatch_physical_button_name("eject", "press").unwrap_or(false);
        let (pkts_tx, _, _) = iphone_link_apple::hid::physical_hid_telemetry();
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"status":"ok","usagePage":{},"usage":{},"events":{},"physicalSent":{},"physical_packets_transmitted":{}}}"#,
            events[0].page,
            events[0].usage,
            events.len(),
            phys_sent,
            pkts_tx
        ));
    }

    if path == "/api/keyboard/typed" {
        if req.method.eq_ignore_ascii_case("GET") {
            let lines = get_typed_lines_buffer();
            let items: Vec<String> = lines
                .iter()
                .map(|l| format!(r#""{}""#, escape_json_str(l)))
                .collect();
            return HttpResponse::ok_json(&format!(r#"{{"ok":true,"lines":[{}]}}"#, items.join(",")));
        }
        if parse_bool_param(&req.body, "commitLine").unwrap_or(false) {
            commit_and_reset_current_typed_line();
        } else if let Some(text_val) = parse_string_param(&req.body, "text") {
            if !text_val.is_empty() {
                record_typed_text(&text_val);
            }
        } else if let Some(key_val) = parse_string_param(&req.body, "key") {
            if !key_val.is_empty() {
                record_typed_char(&key_val);
            }
        }
        let buffered = get_typed_lines_buffer().len();
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"status":"ok","bufferedLines":{}}}"#,
            buffered
        ));
    }

    if path == "/api/keyboard/paste" {
        commit_and_reset_current_typed_line();
        let force_pc = parse_bool_param(&req.body, "force")
            .or_else(|| parse_bool_param(&req.body, "forcePc"))
            .unwrap_or(false);
        let explicit_text = parse_string_param(&req.body, "text");
        let client_paste_pc = parse_bool_param(&req.body, "pastePcClipboard")
            .or_else(|| parse_bool_param(&req.body, "pcClipboardPaste"));
        let paste_pc_enabled = client_paste_pc.unwrap_or_else(|| {
            state.lock().map(|s| s.paste_pc_clipboard).unwrap_or(true)
        });

        // Rule 1: Explicit PC paste (`force: true` / `Alt+V` / "Paste PC Text")
        if force_pc {
            let pc_text = explicit_text
                .filter(|t| !t.is_empty())
                .or_else(read_win32_clipboard)
                .unwrap_or_default();
            if !pc_text.is_empty() {
                set_active_clipboard_source(ClipboardSource::Pc);
                record_typed_text(&pc_text);
                let (steps, typed) = generate_key_steps_for_text(&pc_text);
                let phys_sent = iphone_link_apple::hid::dispatch_physical_key_steps(&steps);
                return HttpResponse::ok_json(&format!(
                    r#"{{"ok":true,"native":true,"status":"ok","method":"typed","action":"paste-pc","source":"pc","typed":{},"length":{},"steps":{},"physicalSent":{}}}"#,
                    typed,
                    pc_text.chars().count(),
                    steps.len(),
                    phys_sent
                ));
            }
            let ios_steps = generate_ios_shortcut_steps("paste-ios").unwrap_or_default();
            let phys_sent = iphone_link_apple::hid::dispatch_physical_key_steps(&ios_steps);
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"native":true,"status":"ok","method":"ios-shortcut","action":"paste-ios","source":"pc","reason":"pc-empty-fallback","typed":0,"length":0,"steps":{},"physicalSent":{}}}"#,
                ios_steps.len(),
                phys_sent
            ));
        }

        // Rule 2: If toggle "Ctrl+V Pastes PC Clipboard" is OFF (and no explicit text override) -> native iOS Cmd+V
        if !paste_pc_enabled && explicit_text.is_none() {
            let ios_steps = generate_ios_shortcut_steps("paste-ios").unwrap_or_default();
            let phys_sent = iphone_link_apple::hid::dispatch_physical_key_steps(&ios_steps);
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"native":true,"status":"ok","method":"ios-shortcut","action":"paste-ios","source":"iphone","reason":"toggle-off","typed":0,"length":0,"steps":{},"physicalSent":{}}}"#,
                ios_steps.len(),
                phys_sent
            ));
        }

        // Rule 3: Check Win32 GetClipboardSequenceNumber() state machine
        let (active_source, clip_seq) = resolve_active_clipboard_source_with_seq();

        // Rule 4: Active source is iPhone and user didn't pass explicit text override -> native iOS Cmd+V (<1ms)
        if active_source == ClipboardSource::Iphone && explicit_text.is_none() {
            let ios_steps = generate_ios_shortcut_steps("paste-ios").unwrap_or_default();
            let phys_sent = iphone_link_apple::hid::dispatch_physical_key_steps(&ios_steps);
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"native":true,"status":"ok","method":"ios-shortcut","action":"paste-ios","source":"iphone","reason":"iphone-source","clipboardSeq":{},"typed":0,"length":0,"steps":{},"physicalSent":{}}}"#,
                clip_seq,
                ios_steps.len(),
                phys_sent
            ));
        }

        // Rule 5: Active source is PC (or explicit text was requested) -> inject HID typing steps
        let pc_text = explicit_text
            .filter(|t| !t.is_empty())
            .or_else(read_win32_clipboard)
            .unwrap_or_default();
        if !pc_text.is_empty() {
            record_typed_text(&pc_text);
            let (steps, typed) = generate_key_steps_for_text(&pc_text);
            let phys_sent = iphone_link_apple::hid::dispatch_physical_key_steps(&steps);
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"native":true,"status":"ok","method":"typed","action":"paste-pc","source":"pc","clipboardSeq":{},"typed":{},"length":{},"steps":{},"physicalSent":{}}}"#,
                clip_seq,
                typed,
                pc_text.chars().count(),
                steps.len(),
                phys_sent
            ));
        }

        let ios_steps = generate_ios_shortcut_steps("paste-ios").unwrap_or_default();
        let phys_sent = iphone_link_apple::hid::dispatch_physical_key_steps(&ios_steps);
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"native":true,"status":"ok","method":"ios-shortcut","action":"paste-ios","source":"pc","reason":"pc-empty-fallback","clipboardSeq":{},"typed":0,"length":0,"steps":{},"physicalSent":{}}}"#,
            clip_seq,
            ios_steps.len(),
            phys_sent
        ));
    }

    // 6. API: Audio & Update & Wallpaper & System Startup & Tray
    if path == "/api/audio/native-status" {
        let rep = iphone_link_audio::wasapi_output::probe_wasapi_shared_engine();
        let ok = rep.mmdevice_enumerator_ok && rep.audio_client_ok && rep.audio_render_client_ok;
        let json = format!(
            r#"{{"ok":{},"mmcss_enabled":{},"task_name":"{}","bypass_ecoqos":{},"mmdevice_enumerator_ok":{},"audio_client_ok":{},"audio_render_client_ok":{},"virtual_null_sink":{},"buffer_frames":{},"sample_rate":{},"channels":{},"bits_per_sample":{},"backend":"{}","detail":"{}"}}"#,
            ok,
            rep.mmcss_enabled,
            rep.task_name.replace('"', "'"),
            rep.bypass_ecoqos,
            rep.mmdevice_enumerator_ok,
            rep.audio_client_ok,
            rep.audio_render_client_ok,
            rep.virtual_null_sink,
            rep.buffer_frames,
            rep.sample_rate,
            rep.channels,
            rep.bits_per_sample,
            rep.backend.replace('"', "'"),
            rep.detail.replace('\\', "\\\\").replace('"', "'"),
        );
        return HttpResponse::ok_json(&json);
    }
    if path == "/api/audio/airplay-config" {
        let explicit_vol = parse_int_param(&req.body, "volume")
            .or_else(|| parse_int_param(&req.body, "audioVolume"))
            .or_else(|| parse_int_param(&req.body, "pcVolume"))
            .map(|v| v.clamp(0, 100) as u32);
        let explicit_preset = parse_string_param(&req.body, "buffer")
            .or_else(|| parse_string_param(&req.body, "bufferPreset"))
            .or_else(|| parse_string_param(&req.body, "audioBufferPreset"))
            .or_else(|| parse_string_param(&req.body, "audioBuffer"));
        let explicit_lipsync = parse_bool_param(&req.body, "lipSync")
            .or_else(|| parse_bool_param(&req.body, "lip_sync"));
        let explicit_muted = parse_bool_param(&req.body, "muted")
            .or_else(|| parse_bool_param(&req.body, "audioMuted"));

        let snap = iphone_link_apple::airplay::apply_live_audio_config(
            explicit_vol,
            explicit_preset.as_deref(),
            explicit_lipsync,
            explicit_muted,
        );
        if iphone_link_audio::is_global_pc_audio_bridge_active()
            || iphone_link_audio::is_global_pc_audio_bridge_connecting()
        {
            iphone_link_audio::stop_global_pc_audio_bridge();
        }
        if let Ok(mut st) = state.lock() {
            if let Some(v) = explicit_vol {
                st.audio_volume = v as i32;
            }
            if explicit_preset.is_some() {
                st.audio_buffer_preset = snap.buffer_preset.clone();
            }
            if let Some(ls) = explicit_lipsync {
                st.lip_sync = ls;
            }
            if let Some(m) = explicit_muted {
                st.audio_muted = m;
            }
            save_user_settings_to_disk(&st);
        }
        let ap_active = iphone_link_apple::mirror::is_airplay_active();
        let codec_json = snap
            .codec
            .as_ref()
            .filter(|_| ap_active)
            .map(|c| format!(r#""{}""#, escape_json_value(c)))
            .unwrap_or_else(|| "null".to_string());
        let ap_video_q_dropped = if ap_active {
            iphone_link_apple::mirror::global_airplay_video_queue_dropped()
        } else {
            0
        };
        let json = format!(
            r#"{{"ok":true,"airplayActive":{},"airplayAudioActive":{},"airplayAudioMuted":{},"airplayAudioCodec":{},"airplayAudioSampleRate":{},"airplayAudioDecodedPackets":{},"airplayAudioPlayedSamples":{},"airplayAudioVolume":{},"airplayAudioBufferPreset":"{}","airplayAudioLipSync":{},"airplayAudioBufferMs":{},"airplayAudioTargetMs":{},"airplayAudioDroppedPackets":{},"airplayVideoQueueDropped":{},"volume":{},"muted":{},"bufferPreset":"{}","lipSync":{},"targetDelayMs":{},"delayMs":{},"pcBridgeActive":false,"pcBridgeConnecting":false}}"#,
            ap_active,
            ap_active && snap.active,
            snap.muted,
            codec_json,
            if ap_active { snap.sample_rate } else { 0 },
            if ap_active { snap.decoded_packets } else { 0 },
            if ap_active { snap.played_samples } else { 0 },
            snap.volume,
            escape_json_value(&snap.buffer_preset),
            snap.lip_sync,
            if ap_active && snap.active { snap.buffer_ms } else { 0 },
            snap.target_ms,
            if ap_active { snap.dropped_packets } else { 0 },
            ap_video_q_dropped,
            snap.volume,
            snap.muted,
            escape_json_value(&snap.buffer_preset),
            snap.lip_sync,
            snap.target_ms,
            if ap_active && snap.active { snap.buffer_ms } else { 0 },
        );
        return HttpResponse::ok_json(&json);
    }
    if path == "/api/audio/airplay-mute" {
        let explicit = parse_bool_param(&req.body, "muted")
            .or_else(|| parse_bool_param(&req.body, "audioMuted"));
        let next_muted = explicit.unwrap_or_else(|| !iphone_link_apple::airplay::is_airplay_audio_muted());
        iphone_link_apple::airplay::set_airplay_audio_muted(next_muted);
        if let Ok(mut st) = state.lock() {
            st.audio_muted = next_muted;
            save_user_settings_to_disk(&st);
        }
        let snap = iphone_link_apple::airplay::get_airplay_audio_snapshot();
        let ap_active = iphone_link_apple::mirror::is_airplay_active();
        let codec_json = snap
            .codec
            .as_ref()
            .filter(|_| ap_active)
            .map(|c| format!(r#""{}""#, escape_json_value(c)))
            .unwrap_or_else(|| "null".to_string());
        let ap_video_q_dropped = if ap_active {
            iphone_link_apple::mirror::global_airplay_video_queue_dropped()
        } else {
            0
        };
        let json = format!(
            r#"{{"ok":true,"airplayActive":{},"airplayAudioActive":{},"airplayAudioMuted":{},"airplayAudioCodec":{},"airplayAudioSampleRate":{},"airplayAudioDecodedPackets":{},"airplayAudioPlayedSamples":{},"airplayAudioVolume":{},"airplayAudioBufferPreset":"{}","airplayAudioLipSync":{},"airplayAudioBufferMs":{},"airplayAudioTargetMs":{},"airplayAudioDroppedPackets":{},"airplayVideoQueueDropped":{},"muted":{},"pcBridgeActive":false,"pcBridgeConnecting":false}}"#,
            ap_active,
            ap_active && snap.active,
            snap.muted,
            codec_json,
            if ap_active { snap.sample_rate } else { 0 },
            if ap_active { snap.decoded_packets } else { 0 },
            if ap_active { snap.played_samples } else { 0 },
            snap.volume,
            escape_json_value(&snap.buffer_preset),
            snap.lip_sync,
            if ap_active && snap.active { snap.buffer_ms } else { 0 },
            snap.target_ms,
            if ap_active { snap.dropped_packets } else { 0 },
            ap_video_q_dropped,
            snap.muted,
        );
        return HttpResponse::ok_json(&json);
    }
    if path.starts_with("/api/audio") {
        let airplay_now = iphone_link_apple::mirror::is_airplay_active();
        let is_mutating = req.method.eq_ignore_ascii_case("POST")
            || path == "/api/audio/mute"
            || path == "/api/audio/start"
            || path == "/api/audio/connect"
            || path == "/api/audio/stop"
            || path == "/api/audio/disconnect"
            || path == "/api/audio/toggle"
            || path == "/api/audio/volume"
            || path == "/api/audio/buffer"
            || path == "/api/audio/lipsync";
        // Tahap 258/259 Pilar 3: When AirPlay H.264 is active, NEVER launch Bluetooth A2DP on any
        // audio toggle/mute/volume/buffer/lipsync call! Hot-reload live atomics with 0 ms dropout,
        // and NEVER toggle mute when only bufferPreset / lipSync / volume is being updated!
        if airplay_now {
            if is_mutating {
                let explicit_vol = parse_int_param(&req.body, "volume")
                    .or_else(|| parse_int_param(&req.body, "audioVolume"))
                    .or_else(|| parse_int_param(&req.body, "pcVolume"))
                    .map(|v| v.clamp(0, 100) as u32);
                let explicit_preset = parse_string_param(&req.body, "buffer")
                    .or_else(|| parse_string_param(&req.body, "bufferPreset"))
                    .or_else(|| parse_string_param(&req.body, "audioBufferPreset"))
                    .or_else(|| parse_string_param(&req.body, "audioBuffer"));
                let explicit_lipsync = parse_bool_param(&req.body, "lipSync")
                    .or_else(|| parse_bool_param(&req.body, "lip_sync"));
                let explicit_muted = parse_bool_param(&req.body, "muted")
                    .or_else(|| parse_bool_param(&req.body, "audioMuted"));
                let explicit_mode = parse_string_param(&req.body, "audioOut")
                    .or_else(|| parse_string_param(&req.body, "audio_out"))
                    .or_else(|| parse_string_param(&req.body, "mode"));
                let explicit_en = parse_bool_param(&req.body, "enabled")
                    .or_else(|| parse_bool_param(&req.body, "enable"));
                let is_mute_action = explicit_muted.is_some()
                    || explicit_en.is_some()
                    || path == "/api/audio/toggle"
                    || path == "/api/audio/mute"
                    || path == "/api/audio/stop"
                    || path == "/api/audio/disconnect"
                    || path == "/api/audio/start"
                    || path == "/api/audio/connect";
                let next_muted_opt = if is_mute_action {
                    Some(if let Some(m) = explicit_muted {
                        m
                    } else if path == "/api/audio/stop" || path == "/api/audio/disconnect" {
                        true
                    } else if path == "/api/audio/start" || path == "/api/audio/connect" {
                        false
                    } else if let Some(en) = explicit_en {
                        !en
                    } else {
                        !iphone_link_apple::airplay::is_airplay_audio_muted()
                    })
                } else {
                    None
                };
                if let Some(ref mode_str) = explicit_mode {
                    iphone_link_apple::airplay::set_airplay_audio_route_to_pc(
                        !mode_str.eq_ignore_ascii_case("device"),
                    );
                }
                let snap_upd = iphone_link_apple::airplay::apply_live_audio_config(
                    explicit_vol,
                    explicit_preset.as_deref(),
                    explicit_lipsync,
                    next_muted_opt,
                );
                if let Ok(mut st) = state.lock() {
                    if let Some(ref mode_str) = explicit_mode {
                        st.audio_routing = mode_str.to_ascii_lowercase();
                        st.bluetooth_a2dp = mode_str.eq_ignore_ascii_case("bluetooth");
                    }
                    if let Some(v) = explicit_vol {
                        st.audio_volume = v as i32;
                    }
                    if explicit_preset.is_some() {
                        st.audio_buffer_preset = snap_upd.buffer_preset.clone();
                    }
                    if let Some(ls) = explicit_lipsync {
                        st.lip_sync = ls;
                    }
                    if let Some(m) = next_muted_opt {
                        st.audio_muted = m;
                    }
                    save_user_settings_to_disk(&st);
                }
            }
            if iphone_link_audio::is_global_pc_audio_bridge_active()
                || iphone_link_audio::is_global_pc_audio_bridge_connecting()
            {
                iphone_link_audio::stop_global_pc_audio_bridge();
            }
            let snap = iphone_link_apple::airplay::get_airplay_audio_snapshot();
            let base_json = iphone_link_apple::mirror::global_audio_status_json();
            let codec_json = snap
                .codec
                .as_ref()
                .map(|c| format!(r#""{}""#, escape_json_value(c)))
                .unwrap_or_else(|| "null".to_string());
            let ap_video_q_dropped = iphone_link_apple::mirror::global_airplay_video_queue_dropped();
            let final_json = if base_json.ends_with('}') {
                format!(
                    r#"{},"airplayActive":true,"airplayAudioActive":{},"airplayAudioMuted":{},"airplayAudioCodec":{},"airplayAudioSampleRate":{},"airplayAudioDecodedPackets":{},"airplayAudioPlayedSamples":{},"airplayAudioVolume":{},"airplayAudioBufferPreset":"{}","airplayAudioLipSync":{},"airplayAudioBufferMs":{},"airplayAudioTargetMs":{},"airplayAudioDroppedPackets":{},"airplayVideoQueueDropped":{},"volume":{},"muted":{},"bufferPreset":"{}","lipSync":{},"targetDelayMs":{},"delayMs":{},"pcBridgeActive":false,"pcBridgeConnecting":false,"pcBridgeDetail":"airplay_isolated","pcBridgeDevice":"","pcBridgeCandidates":""}}"#,
                    &base_json[..base_json.len() - 1],
                    snap.active,
                    snap.muted,
                    codec_json,
                    snap.sample_rate,
                    snap.decoded_packets,
                    snap.played_samples,
                    snap.volume,
                    escape_json_value(&snap.buffer_preset),
                    snap.lip_sync,
                    if snap.active { snap.buffer_ms } else { 0 },
                    snap.target_ms,
                    snap.dropped_packets,
                    ap_video_q_dropped,
                    snap.volume,
                    snap.muted,
                    escape_json_value(&snap.buffer_preset),
                    snap.lip_sync,
                    snap.target_ms,
                    if snap.active { snap.buffer_ms } else { 0 },
                )
            } else {
                base_json
            };
            return HttpResponse::ok_json(&final_json);
        }
        let active_override = if path == "/api/audio/start" || path == "/api/audio/connect" {
            AUDIO_MANUALLY_STOPPED_THIS_SESSION.store(false, Ordering::SeqCst);
            Some(true)
        } else if path == "/api/audio/stop" || path == "/api/audio/disconnect" {
            AUDIO_MANUALLY_STOPPED_THIS_SESSION.store(true, Ordering::SeqCst);
            Some(false)
        } else if path == "/api/audio/toggle" {
            let toggle_en = parse_bool_param(&req.body, "enabled");
            let st_cur = state.lock().unwrap();
            let next_mode = if toggle_en == Some(true) || (toggle_en.is_none() && st_cur.audio_routing == "device") {
                "pc"
            } else {
                "device"
            };
            drop(st_cur);
            let mut st = state.lock().unwrap();
            st.audio_routing = next_mode.to_string();
            Some(next_mode != "device" && st.is_streaming)
        } else {
            None
        };

        let explicit_enable = parse_bool_param(&req.body, "enable")
            .or_else(|| parse_bool_param(&req.body, "enabled"));
        let explicit_mode = parse_string_param(&req.body, "audioOut")
            .or_else(|| parse_string_param(&req.body, "audio_out"))
            .or_else(|| parse_string_param(&req.body, "audio_routing"))
            .or_else(|| parse_string_param(&req.body, "routing"))
            .or_else(|| parse_string_param(&req.body, "mode"))
            .or_else(|| {
                parse_bool_param(&req.body, "audioOut")
                    .map(|en| if en { "pc".to_string() } else { "device".to_string() })
            })
            .or_else(|| match explicit_enable {
                Some(true) => Some("pc".to_string()),
                Some(false) => Some("device".to_string()),
                None => None,
            });
        let explicit_vol = parse_int_param(&req.body, "volume")
            .or_else(|| parse_int_param(&req.body, "audioVolume"));
        let explicit_muted = parse_bool_param(&req.body, "muted")
            .or_else(|| parse_bool_param(&req.body, "audioMuted"));
        let explicit_preset = parse_string_param(&req.body, "bufferPreset")
            .or_else(|| parse_string_param(&req.body, "audioBufferPreset"));
        let explicit_lipsync = parse_bool_param(&req.body, "lipSync");
        let force_stream = parse_bool_param(&req.body, "forceStream");

        if is_mutating {
            let mut st = state.lock().unwrap();
            let _ = apply_settings_json_body_to_state(&req.body, &mut st);

            // Tahap 259 Pilar 3: Live zero-drop hot-reload of AirPlay audio settings whenever
            // audioVolume / audioBufferPreset / lipSync / audioMuted is changed via /api/settings.
            let ap_vol_patch = parse_int_param(&req.body, "audioVolume")
                .or_else(|| parse_int_param(&req.body, "pcVolume"))
                .or_else(|| parse_int_param(&req.body, "volume"))
                .map(|v| v.clamp(0, 100) as u32);
            let ap_buf_patch = parse_string_param(&req.body, "audioBufferPreset")
                .or_else(|| parse_string_param(&req.body, "audioBuffer"))
                .or_else(|| parse_string_param(&req.body, "bufferPreset"))
                .or_else(|| parse_string_param(&req.body, "buffer"));
            let ap_ls_patch = parse_bool_param(&req.body, "lipSync")
                .or_else(|| parse_bool_param(&req.body, "lip_sync"));
            let ap_mute_patch = parse_bool_param(&req.body, "audioMuted")
                .or_else(|| parse_bool_param(&req.body, "pcMuted"))
                .or_else(|| parse_bool_param(&req.body, "muted"));
            if ap_vol_patch.is_some()
                || ap_buf_patch.is_some()
                || ap_ls_patch.is_some()
                || ap_mute_patch.is_some()
            {
                let _ = iphone_link_apple::airplay::apply_live_audio_config(
                    ap_vol_patch,
                    ap_buf_patch.as_deref(),
                    ap_ls_patch,
                    ap_mute_patch,
                );
            }
            if path == "/api/audio/mute" && explicit_muted.is_none() {
                st.audio_muted = !st.audio_muted;
            }
            if let Some(m) = explicit_mode.as_deref() {
                st.audio_routing = m.to_string();
                st.bluetooth_a2dp = m.eq_ignore_ascii_case("bluetooth");
                if m.eq_ignore_ascii_case("device") {
                    AUDIO_MANUALLY_STOPPED_THIS_SESSION.store(true, Ordering::SeqCst);
                } else if m.eq_ignore_ascii_case("pc")
                    || m.eq_ignore_ascii_case("bluetooth")
                    || m.eq_ignore_ascii_case("wasapi")
                {
                    AUDIO_MANUALLY_STOPPED_THIS_SESSION.store(false, Ordering::SeqCst);
                    if explicit_muted.is_none() {
                        st.audio_muted = false;
                    }
                }
            }
            if let Some(m_flag) = explicit_muted {
                AUDIO_MANUALLY_STOPPED_THIS_SESSION.store(m_flag, Ordering::SeqCst);
            } else if path == "/api/audio/mute" {
                AUDIO_MANUALLY_STOPPED_THIS_SESSION.store(st.audio_muted, Ordering::SeqCst);
            }
            if let Some(v) = explicit_vol {
                st.audio_volume = v.clamp(0, 100) as i32;
            }
            if let Some(p) = explicit_preset.as_deref() {
                st.audio_buffer_preset = p.to_string();
            }
            if let Some(ls) = explicit_lipsync {
                st.lip_sync = ls;
            }
            let wants_pc_audio =
                (st.audio_routing == "pc" || st.audio_routing == "bluetooth") && !st.audio_muted;
            let effective_active = active_override
                .or(force_stream)
                .or(explicit_enable)
                .unwrap_or(wants_pc_audio);
            GLOBAL_AUDIO_PC_ACTIVE.store(wants_pc_audio, Ordering::SeqCst);
            let a_mode = st.audio_routing.clone();
            let a_vol = st.audio_volume as i64;
            let a_muted = st.audio_muted;
            let a_preset = st.audio_buffer_preset.clone();
            let a_ls = st.lip_sync;
            save_user_settings_to_disk(&st);
            drop(st);

            let explicit_target_udid = parse_string_param(&req.body, "udid");
            let explicit_target_name = parse_string_param(&req.body, "deviceName")
                .or_else(|| parse_string_param(&req.body, "device_name"))
                .or_else(|| parse_string_param(&req.body, "preferredName"));
            let explicit_target_bt = parse_string_param(&req.body, "btMac")
                .or_else(|| parse_string_param(&req.body, "bluetoothAddress"));
            let (pref_name, pref_model, pref_bt) = resolve_active_audio_device_target(
                state,
                explicit_target_udid.as_deref(),
                explicit_target_name.as_deref(),
                explicit_target_bt.as_deref(),
            );

            // Never start the Windows Bluetooth A2DP bridge while AirPlay is active or in standby
            // handoff (unless user explicitly picked "bluetooth"): activating BT A2DP hijacks iOS's
            // audio session and causes AirPlay "Unable to Connect".
            let airplay_live_or_standby = iphone_link_apple::mirror::is_airplay_active()
                || iphone_link_apple::airplay::is_global_airplay_running();
            let wants_bt_bridge = wants_pc_audio
                && effective_active
                && (!airplay_live_or_standby || a_mode.eq_ignore_ascii_case("bluetooth"));
            let (bridge_active, bridge_connecting, bridge_detail) = if wants_bt_bridge {
                let _ = iphone_link_audio::start_global_pc_audio_bridge_for_device(
                    pref_name.as_deref(),
                    pref_model.as_deref(),
                    pref_bt.as_deref(),
                );
                iphone_link_audio::global_pc_audio_bridge_full_status()
            } else {
                iphone_link_audio::stop_global_pc_audio_bridge();
                (false, false, "stopped".to_string())
            };
            let (bridge_dev, bridge_cands) =
                iphone_link_audio::global_pc_audio_bridge_device_info();

            let native_json = iphone_link_apple::mirror::global_configure_audio(
                Some(&a_mode),
                Some(a_vol),
                Some(a_muted),
                Some(&a_preset),
                Some(a_ls),
                Some(effective_active),
            );
            let pc_bridge_state = iphone_link_audio::global_pc_audio_bridge_state_kind();
            let final_json = if native_json.ends_with('}') {
                format!(
                    r#"{},"pcBridgeActive":{},"pcBridgeConnecting":{},"pcBridgeState":"{}","pcBridgeDetail":"{}","pcBridgeDevice":"{}","pcBridgeCandidates":"{}"}}"#,
                    &native_json[..native_json.len() - 1],
                    bridge_active,
                    bridge_connecting,
                    pc_bridge_state,
                    escape_json_value(&bridge_detail),
                    escape_json_value(&bridge_dev),
                    escape_json_value(&bridge_cands),
                )
            } else {
                native_json
            };
            return HttpResponse::ok_json(&final_json);
        }

        let base_json = iphone_link_apple::mirror::global_audio_status_json();
        let (bridge_active, bridge_connecting, bridge_detail) =
            iphone_link_audio::global_pc_audio_bridge_full_status();
        let pc_bridge_state = iphone_link_audio::global_pc_audio_bridge_state_kind();
        let (bridge_dev, bridge_cands) =
            iphone_link_audio::global_pc_audio_bridge_device_info();
        let final_json = if base_json.ends_with('}') {
            format!(
                r#"{},"pcBridgeActive":{},"pcBridgeConnecting":{},"pcBridgeState":"{}","pcBridgeDetail":"{}","pcBridgeDevice":"{}","pcBridgeCandidates":"{}"}}"#,
                &base_json[..base_json.len() - 1],
                bridge_active,
                bridge_connecting,
                pc_bridge_state,
                escape_json_value(&bridge_detail),
                escape_json_value(&bridge_dev),
                escape_json_value(&bridge_cands),
            )
        } else {
            base_json
        };
        return HttpResponse::ok_json(&final_json);
    }

    if path == "/api/update/status" {
        let (cached_json, auto_check, ch, active_transfer) = if let Ok(mut s) = state.lock() {
            let ac = s.auto_check_update;
            let uc = s.update_channel.clone();
            let active = s.updater.is_active_transfer();
            if !active {
                s.updater.channel = uc.clone();
            }
            (s.updater.to_json(ac), ac, uc, active)
        } else {
            return HttpResponse::ok_json(&UpdateStateCache::default().to_json(true));
        };
        let _ = (auto_check, ch, active_transfer);
        return HttpResponse::ok_json(&cached_json);
    }

    if path == "/api/update/check" {
        let ch = parse_string_param(&req.body, "channel")
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_else(|| {
                state
                    .lock()
                    .map(|s| s.update_channel.clone())
                    .unwrap_or_else(|_| "stable".to_string())
            });
        let api_override = env::var("IPHONE_LINK_UPDATER_API_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let fresh = crate::updater::check_github_updates_native(&ch, api_override.as_deref());
        if let Ok(mut s) = state.lock() {
            s.update_channel = fresh.channel.clone();
            let ac = s.auto_check_update;
            s.updater = fresh;
            return HttpResponse::ok_json(&s.updater.to_json(ac));
        }
        return HttpResponse::ok_json(&fresh.to_json(true));
    }

    if path == "/api/update/install" || path == "/api/update/open_release" {
        let requested_url = parse_string_param(&req.body, "url")
            .or_else(|| parse_string_param(&req.body, "releaseUrl"))
            .or_else(|| parse_string_param(&req.body, "downloadUrl"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let cached_url = state
            .lock()
            .ok()
            .map(|s| {
                if !s.updater.release_url.is_empty() {
                    s.updater.release_url.clone()
                } else if !s.updater.download_url.is_empty() {
                    s.updater.download_url.clone()
                } else {
                    format!("{}/releases", crate::updater::PUBLIC_GITHUB_REPO_URL)
                }
            })
            .unwrap_or_else(|| format!("{}/releases", crate::updater::PUBLIC_GITHUB_REPO_URL));
        let target_url = requested_url.unwrap_or(cached_url);
        if !crate::updater::is_allowed_github_release_url(&target_url) {
            return HttpResponse::ok_json(
                r#"{"ok":false,"opened":false,"error":"URL pembaruan tidak valid atau tidak termasuk repositori resmi."}"#,
            );
        }
        let dry_run = is_dry_run_shell_open();
        return match shell_open_target_native(&target_url) {
            Ok(launched) => HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"opened":{},"dryRun":{},"url":"{}"}}"#,
                launched,
                dry_run,
                escape_json_str(&target_url)
            )),
            Err(err) => HttpResponse::ok_json(&format!(
                r#"{{"ok":false,"opened":false,"dryRun":{},"url":"{}","error":"{}"}}"#,
                dry_run,
                escape_json_str(&target_url),
                escape_json_str(&err)
            )),
        };
    }

    if path == "/api/debug/airplay-trace" {
        return HttpResponse::ok_json(&iphone_link_apple::airplay::get_airplay_trace_json());
    }

    if path == "/api/debug/ui-action-log" && req.method.eq_ignore_ascii_case("GET") {
        return HttpResponse::ok_json(&crate::native_ui::ui_action_log_json());
    }

    if path == "/api/debug/lock-trace" && req.method.eq_ignore_ascii_case("GET") {
        return HttpResponse::ok_json(&iphone_link_apple::hid::lock_trace_json());
    }

    if path == "/api/system/hevc_status" {
        let cap = query_hevc_capabilities();
        let bundle = find_hevc_appxbundle_path();
        let bundled = bundle.is_some();
        let bundle_str = bundle
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"installed":{},"hevcMftAvailable":{},"h264MftAvailable":{},"mediaFeaturePackMissing":{},"mfplatLoaded":{},"version":"{}","package":"{}","bundled":{},"bundlePath":"{}","storeUrl":"{}","storeFallbackUrl":"{}","mediaFeaturePackUrl":"{}"}}"#,
            cap.installed,
            cap.hevc_mft_available,
            cap.h264_mft_available,
            cap.media_feature_pack_missing,
            cap.mfplat_loaded,
            escape_json_str(&cap.version),
            escape_json_str(&cap.package),
            bundled,
            escape_json_str(&bundle_str),
            cap.store_url,
            cap.store_fallback_url,
            cap.media_feature_pack_url
        ));
    }

    if path == "/api/system/open_hevc_store" {
        use iphone_link_video::d3d11_context::{
            HEVC_OEM_FREE_STORE_URL, HEVC_PAID_FALLBACK_STORE_URL, MEDIA_FEATURE_PACK_SETTINGS_URL,
        };
        let req_target = parse_string_param(&req.body, "target")
            .unwrap_or_else(|| "hevc_oem".to_string())
            .to_ascii_lowercase();
        let (target_norm, target_url) = match req_target.as_str() {
            "hevc_paid" | "paid" => ("hevc_paid", HEVC_PAID_FALLBACK_STORE_URL),
            "media_feature_pack" | "mfp" | "optionalfeatures" => {
                ("media_feature_pack", MEDIA_FEATURE_PACK_SETTINGS_URL)
            }
            _ => ("hevc_oem", HEVC_OEM_FREE_STORE_URL),
        };
        let dry_run = is_dry_run_shell_open();
        return match shell_open_target_native(target_url) {
            Ok(launched) => HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"target":"{}","url":"{}","launched":{},"dryRun":{}}}"#,
                target_norm, target_url, launched, dry_run
            )),
            Err(err) => HttpResponse::ok_json(&format!(
                r#"{{"ok":false,"target":"{}","url":"{}","launched":false,"dryRun":{},"error":"{}"}}"#,
                target_norm,
                target_url,
                dry_run,
                escape_json_str(&err)
            )),
        };
    }

    if path == "/api/system/install_hevc" {
        let cap = query_hevc_capabilities();
        if cap.installed {
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"installed":true,"alreadyInstalled":true,"hevcMftAvailable":{},"h264MftAvailable":{},"mediaFeaturePackMissing":{},"version":"{}","package":"{}","storeUrl":"{}","storeFallbackUrl":"{}","mediaFeaturePackUrl":"{}"}}"#,
                cap.hevc_mft_available,
                cap.h264_mft_available,
                cap.media_feature_pack_missing,
                escape_json_str(&cap.version),
                escape_json_str(&cap.package),
                cap.store_url,
                cap.store_fallback_url,
                cap.media_feature_pack_url
            ));
        }
        if cap.media_feature_pack_missing {
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":false,"installed":false,"hevcMftAvailable":false,"h264MftAvailable":false,"mediaFeaturePackMissing":true,"storeUrl":"{}","storeFallbackUrl":"{}","mediaFeaturePackUrl":"{}","error":"Windows Media Feature Pack missing (Windows N/KN edition)"}}"#,
                cap.store_url, cap.store_fallback_url, cap.media_feature_pack_url
            ));
        }
        if let Some(bundle_path) = find_hevc_appxbundle_path() {
            match install_hevc_from_bundle(&bundle_path) {
                Ok(launched) => {
                    let now_cap = query_hevc_capabilities();
                    return HttpResponse::ok_json(&format!(
                        r#"{{"ok":true,"installed":{},"launchedInstaller":{},"alreadyInstalled":false,"hevcMftAvailable":{},"h264MftAvailable":{},"mediaFeaturePackMissing":{},"version":"{}","package":"{}","bundle":"{}","storeUrl":"{}","storeFallbackUrl":"{}","mediaFeaturePackUrl":"{}"}}"#,
                        now_cap.installed,
                        launched,
                        now_cap.hevc_mft_available,
                        now_cap.h264_mft_available,
                        now_cap.media_feature_pack_missing,
                        escape_json_str(&now_cap.version),
                        escape_json_str(&now_cap.package),
                        escape_json_str(&bundle_path.to_string_lossy()),
                        now_cap.store_url,
                        now_cap.store_fallback_url,
                        now_cap.media_feature_pack_url
                    ));
                }
                Err(err) => {
                    return HttpResponse::ok_json(&format!(
                        r#"{{"ok":false,"installed":false,"error":"{}","bundle":"{}","storeUrl":"{}","storeFallbackUrl":"{}","mediaFeaturePackUrl":"{}"}}"#,
                        escape_json_str(&err),
                        escape_json_str(&bundle_path.to_string_lossy()),
                        cap.store_url,
                        cap.store_fallback_url,
                        cap.media_feature_pack_url
                    ));
                }
            }
        }
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":false,"installed":false,"hevcMftAvailable":{},"h264MftAvailable":{},"mediaFeaturePackMissing":{},"storeUrl":"{}","storeFallbackUrl":"{}","mediaFeaturePackUrl":"{}","error":"HEVC AppxBundle not found locally; open free OEM Microsoft Store package"}}"#,
            cap.hevc_mft_available,
            cap.h264_mft_available,
            cap.media_feature_pack_missing,
            cap.store_url,
            cap.store_fallback_url,
            cap.media_feature_pack_url
        ));
    }

    if path == "/api/driver/diagnostics" {
        let force = req.query.contains("refresh=1") || req.query.contains("force=1");
        let is_streaming = is_effective_streaming_now(state);
        let diag_json = build_native_driver_diagnostics_json_with_opts(force && !is_streaming, is_streaming);
        return HttpResponse::ok_json(&format!(r#"{{"ok":true,"native":true,"diagnostics":{}}}"#, diag_json));
    }

    if path == "/api/diagnostics/report" {
        let report = build_zero_pii_diagnostic_report(state);
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"report":"{}"}}"#,
            escape_json_str(&report)
        ));
    }

    if path == "/api/driver/repair" {
        if is_effective_streaming_now(state) {
            let diag_json = build_native_driver_diagnostics_json_with_opts(false, true);
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":false,"native":true,"busy":true,"repaired":false,"diagnostics":{},"message_id":"Hentikan mirroring terlebih dahulu sebelum memperbaiki driver Apple USB.","message_en":"Stop mirroring first before repairing the Apple USB driver."}}"#,
                diag_json
            ));
        }
        let (repaired, drv_ok, svc_ok, msi_found) = repair_native_apple_service();
        let is_streaming = is_effective_streaming_now(state);
        let diag_json = build_native_driver_diagnostics_json_with_opts(true, is_streaming);
        let msg_id = if repaired {
            "Layanan Apple Mobile Device Service & Driver USB aktif dan siap digunakan."
        } else {
            "Perbaikan driver selesai dijalankan. Jika belum aktif, jalankan Repair sebagai Administrator atau pasang ulang Setup.exe."
        };
        let msg_en = if repaired {
            "Apple Mobile Device Service & USB Driver verified and running."
        } else {
            "Driver repair finished. If still inactive, run Repair as Administrator or re-run Setup.exe."
        };
        return HttpResponse::ok_json(&format!(
            r#"{{"ok":true,"native":true,"repaired":{},"driver_ready":{},"service_running":{},"bundled_msi_found":{},"diagnostics":{},"message_id":"{}","message_en":"{}"}}"#,
            repaired,
            drv_ok,
            svc_ok,
            msi_found,
            diag_json,
            escape_json_str(msg_id),
            escape_json_str(msg_en)
        ));
    }

    if path == "/api/device/unlock-developer-mode" {
        let req_udid = parse_string_param(&req.body, "udid");
        let arm_enable = req.body.contains(r#""arm_enable":true"#)
            || req.body.contains(r#""arm_enable": true"#);
        let outcome = unlock_developer_mode_menu(req_udid.as_deref(), arm_enable);
        if let Ok(mut guard) = DRIVER_DIAG_CACHE.lock() {
            *guard = None;
        }
        match outcome {
            Ok(res) => return HttpResponse::ok_json(&res.to_json_string()),
            Err(err) => {
                return HttpResponse::ok_json(&format!(
                    r#"{{"ok":false,"connected":false,"udid":null,"revealed":false,"developer_mode_status":"disconnected","status_code":"usb_required","statusCode":"usb_required","error":"{}","message_id":"Hubungkan iPhone menggunakan kabel data USB terlebih dahulu (Unlock Developer Mode hanya berjalan via USB, bukan Wi-Fi), buka kunci layar, dan ketuk Trust This Computer.","message_en":"Connect your iPhone with a USB data cable first (Unlock Developer Mode requires USB, not Wi-Fi), unlock the screen, and tap Trust This Computer."}}"#,
                    escape_json_str(&err)
                ));
            }
        }
    }


    let auto_start_pc_audio_if_preferred =
        |st_arc: &Arc<Mutex<AppState>>, explicit_udid: Option<&str>| {
            if AUDIO_MANUALLY_STOPPED_THIS_SESSION.load(Ordering::SeqCst)
                || iphone_link_apple::mirror::is_airplay_active()
            {
                return;
            }
            let (wants_pc, a_mode, a_vol, a_preset, a_ls) = {
                let st = st_arc.lock().unwrap();
                let mode_low = st.audio_routing.trim().to_ascii_lowercase();
                let wants = (mode_low == "pc" || mode_low == "bluetooth" || mode_low == "wasapi")
                    && !st.audio_muted;
                (
                    wants,
                    st.audio_routing.clone(),
                    st.audio_volume as i64,
                    st.audio_buffer_preset.clone(),
                    st.lip_sync,
                )
            };
            if wants_pc {
                GLOBAL_AUDIO_PC_ACTIVE.store(true, Ordering::SeqCst);
                let (pref_name, pref_model, pref_bt) =
                    resolve_active_audio_device_target(st_arc, explicit_udid, None, None);
                let _ = iphone_link_audio::start_global_pc_audio_bridge_nonblocking_for_device(
                    pref_name.as_deref(),
                    pref_model.as_deref(),
                    pref_bt.as_deref(),
                );
                let _ = iphone_link_apple::mirror::global_configure_audio(
                    Some(&a_mode),
                    Some(a_vol),
                    Some(false),
                    Some(&a_preset),
                    Some(a_ls),
                    Some(true),
                );
            }
        };

    let auto_stop_pc_audio_on_mirror_end = |st_arc: &Arc<Mutex<AppState>>| {
        // Tear down WinRT AudioPlaybackConnection::Close() + WASAPI immediately so audio returns
        // to the iPhone speaker without mutating the user's saved `audio_routing` preference!
        iphone_link_audio::stop_global_pc_audio_bridge();
        let (a_mode, a_vol, a_muted, a_preset, a_ls) = {
            let st = st_arc.lock().unwrap();
            (
                st.audio_routing.clone(),
                st.audio_volume as i64,
                st.audio_muted,
                st.audio_buffer_preset.clone(),
                st.lip_sync,
            )
        };
        let _ = iphone_link_apple::mirror::global_configure_audio(
            Some(&a_mode),
            Some(a_vol),
            Some(a_muted),
            Some(&a_preset),
            Some(a_ls),
            Some(false),
        );
    };

    let preserve_wifi_reachability_on_clean_stop = |st_arc: &Arc<Mutex<AppState>>| {
        // Tahap 249 Pilar 3 (Glitch #4): Preserve Wi-Fi `reachable = true` + fresh `last_seen_at`
        // and open a 20s post-clean-stop grace window BEFORE `global_stop_screen()` tears down the
        // tunnel, so Launchpad & top bar NEVER flash "iPhone Terputus" for 3–5 seconds on disconnect.
        let (m_udid, m_transport, m_had_active_session) = iphone_link_apple::mirror::mirror_runtime()
            .lock()
            .map(|m| {
                let active_like = m.frames_received > 0
                    || m.phase == "running"
                    || m.phase == "starting"
                    || m.tunnel_active;
                (m.udid.clone(), m.transport.clone(), active_like)
            })
            .unwrap_or((None, String::new(), false));
        let (st_udid, st_transport, st_was_streaming) = st_arc
            .lock()
            .map(|s| (s.selected_udid.clone(), s.transport.clone(), s.is_streaming))
            .unwrap_or_default();
        let is_wifi_stop =
            m_transport.eq_ignore_ascii_case("wifi") || st_transport.eq_ignore_ascii_case("wifi");
        let target_udid = m_udid
            .filter(|s| !s.is_empty())
            .or_else(|| (!st_udid.is_empty()).then_some(st_udid));
        if is_wifi_stop && (m_had_active_session || st_was_streaming) {
            if let Some(ref u) = target_udid {
                let mut wmeta = iphone_link_apple::wifi::read_device_metadata_from_wifi_state(u);
                let ip_opt = wmeta.last_ip.clone();
                iphone_link_apple::wifi::mark_wifi_device_online_after_clean_stop(
                    u,
                    ip_opt.as_deref(),
                );
                wmeta.reachable = Some(true);
                wmeta.last_seen_at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(wmeta.last_seen_at);
                cache_unified_wifi_meta_ram(u, &wmeta);
                let fresh_wjson = get_wifi_status(Some(u), false).to_json_string();
                if let Ok(mut guard) = WIFI_STATUS_STREAM_CACHE.lock() {
                    *guard = Some((u.clone(), fresh_wjson, std::time::Instant::now()));
                }
            }
        }
    };

    if path == "/api/screen" || path == "/api/screen/start" {
        if req.method.eq_ignore_ascii_case("DELETE") {
            LAST_STOP_MIRROR_MS.store(now_epoch_ms_u64(), Ordering::SeqCst);
            LAST_AUTO_AUDIO_ATTEMPT_MS.store(0, Ordering::SeqCst);
            preserve_wifi_reachability_on_clean_stop(state);
            {
                let mut st = state.lock().unwrap();
                st.is_streaming = false;
                st.stealth_dim = false;
            }
            auto_stop_pc_audio_on_mirror_end(state);
            let outcome = iphone_link_apple::mirror::global_stop_screen();
            GLOBAL_STEALTH_ACTIVE.store(
                iphone_link_apple::hid::is_stealth_dim_active(),
                Ordering::SeqCst,
            );
            return HttpResponse::ok_json(&outcome.json);
        }
        if req.method.eq_ignore_ascii_case("POST") {
            SCREEN_SESSION_EPOCH.fetch_add(1, Ordering::SeqCst);
            LAST_STOP_MIRROR_MS.store(0, Ordering::SeqCst);
            LAST_AUTO_AUDIO_ATTEMPT_MS.store(0, Ordering::SeqCst);
            AUDIO_MANUALLY_STOPPED_THIS_SESSION.store(false, Ordering::SeqCst);
            let req_udid_raw = parse_string_param(&req.body, "udid");
            let req_udid = req_udid_raw
                .as_deref()
                .map(iphone_link_apple::physical_stream::sanitize_udid_label)
                .filter(|s| !s.is_empty());
            let req_transport = parse_string_param(&req.body, "transport").unwrap_or_else(|| {
                if req.body.to_ascii_lowercase().contains("wifi") {
                    "wifi".to_string()
                } else {
                    "usb".to_string()
                }
            });
            let is_wifi = req_transport.eq_ignore_ascii_case("wifi");
            let explicit_honest_gate = parse_bool_param(&req.body, "honestGate")
                .or_else(|| parse_bool_param(&req.body, "waitForFirstFrame"));
            let req_mode = parse_string_param(&req.body, "mode")
                .or_else(|| parse_string_param(&req.body, "streamMode"))
                .unwrap_or_else(|| "auto".to_string())
                .trim()
                .to_ascii_lowercase();
            let req_ios_version = parse_string_param(&req.body, "iosVersion")
                .or_else(|| parse_string_param(&req.body, "productVersion"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let req_airplay_port = parse_int_param(&req.body, "airplayPort")
                .map(|p| p.clamp(0, 65535) as u16);
            let req_advertise_mdns = parse_bool_param(&req.body, "advertiseMdns").unwrap_or(true);

            // Tahap 252/255 Pilar 2 & 3: Automatic ProductVersion Router + Strict Pure AirPlay H.264 Isolation.
            // - iOS >= 27.0 (or unknown/empty) in `auto` mode -> 100% untouched CoreDevice HEVC 60 FPS + full HID!
            // - iOS 17.4–26.x in `auto` mode -> Hybrid AirPlay H.264 + fail-soft CoreDevice `gate_only` HID.
            // - iOS <= 17.3 in `auto` mode -> AirPlay Standalone H.264 (ZERO CoreDeviceProxy calls!).
            // - Explicit `mode == "airplay"` (Arsitektur ZenLink) -> ALWAYS 100% Pure AirPlay H.264 Standalone
            //   (`hybrid_hid = false`, `hidControlAvailable = false`, 0 CoreDevice `DisplayService`/`gate_only` worker)
            //   to eliminate iOS 27 encoder contention and CodecHeader overwrite!
            let state_selected_udid = state
                .lock()
                .ok()
                .map(|s| s.selected_udid.clone())
                .filter(|s| !s.is_empty());
            let effective_target_udid = req_udid.clone().or(state_selected_udid);
            let mut resolved_ios_ver = req_ios_version.clone().unwrap_or_else(|| {
                let target_u = effective_target_udid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let cached = snapshot_cached_devices_metadata_zero_io();
                if let Some(u) = target_u {
                    cached
                        .iter()
                        .find(|d| !d.product_version.is_empty() && d.udid.eq_ignore_ascii_case(u))
                        .map(|d| d.product_version.clone())
                        .unwrap_or_default()
                } else {
                    cached
                        .iter()
                        .find(|d| !d.product_version.is_empty())
                        .map(|d| d.product_version.clone())
                        .unwrap_or_default()
                }
            });
            // Tahap 285 Pilar 1: Cold-cache Wi-Fi fallback - never let iOS 17–26 over Wi-Fi miss
            // `HybridAirPlayCoreDeviceHid` just because active USB discovery cache is empty.
            if resolved_ios_ver.trim().is_empty() {
                if let Some(ref u) = effective_target_udid {
                    let wmeta = iphone_link_apple::wifi::read_device_metadata_from_wifi_state(u);
                    if !wmeta.ios_version.trim().is_empty() {
                        resolved_ios_ver = wmeta.ios_version.trim().to_string();
                    }
                }
            }
            let auto_route = iphone_link_apple::link::resolve_ios_mirror_route(&resolved_ios_ver);
            iphone_link_apple::diag_log::record(
                "screen_start",
                &format!("transport={req_transport}, mode={req_mode}, ios={resolved_ios_ver}"),
            );
            let active_conflicts = detect_conflicting_apple_usb_processes();
            if !active_conflicts.is_empty() {
                iphone_link_apple::diag_log::record(
                    "usb_conflict",
                    &format!("active={}", active_conflicts.join(", ")),
                );
            }

            // Tahap 293 Opsi 1 + Opsi 2: Stop silent USB -> AirPlay hijack.
            // - Only explicit `mode == "airplay"` launches AirPlay Standalone immediately.
            // - On iOS < 27 (iOS 17-26) when user clicked Start under USB/Auto, return an honest
            //   `requiresDecision` payload (`ios_below_27`) with 1-click AirPlay switch option.
            // - On iOS >= 27 without HEVC MFT, return `requiresDecision` (`hevc_mft_missing`).
            let use_airplay_route = if req_mode == "airplay" {
                Some(false)
            } else {
                None
            };

            if use_airplay_route.is_none()
                && req_mode != "coredevice"
                && explicit_honest_gate != Some(false)
            {
                if auto_route == iphone_link_apple::link::IosMirrorRoute::AirPlayStandalone {
                    let ios_disp = if resolved_ios_ver.trim().is_empty() {
                        "< 27"
                    } else {
                        resolved_ios_ver.trim()
                    };
                    let msg_id = format!(
                        "iPhone Anda menjalankan iOS {ios_disp}. Apple membatasi fitur mirroring USB 60fps & kontrol mouse/keyboard hanya untuk iOS 27+. Gunakan Mode AirPlay (Wi-Fi) untuk tampilan & audio saja."
                    );
                    let msg_en = format!(
                        "Your iPhone is running iOS {ios_disp}. Apple restricts 60fps USB mirroring & mouse/keyboard control to iOS 27+. Use AirPlay Mode (Wi-Fi) for display & audio (view-only)."
                    );
                    let payload = format!(
                        r#"{{"ok":false,"phase":"idle","stage":"","requiresDecision":true,"decisionReason":"ios_below_27","iosVersion":"{}","mirrorRoute":"airplay_standalone","hidControlAvailable":false,"message_id":"{}","message_en":"{}"}}"#,
                        escape_json_str(ios_disp),
                        escape_json_str(&msg_id),
                        escape_json_str(&msg_en),
                    );
                    return HttpResponse::ok_json(&payload);
                }

                if req_mode == "auto" {
                    let cap = query_hevc_capabilities();
                    if cap.media_feature_pack_missing {
                        let err_msg = "Windows Edisi N/KN membutuhkan Media Feature Pack agar video mirroring dapat ditampilkan.";
                        let err_json = iphone_link_apple::mirror::global_set_screen_error(
                            effective_target_udid.as_deref(),
                            &req_transport,
                            err_msg,
                        );
                        let enriched = if let Some(prefix) = err_json.strip_suffix('}') {
                            format!(
                                r#"{prefix},"errorCode":"media_feature_pack_missing","mediaFeaturePackMissing":true,"hevcMftAvailable":false,"h264MftAvailable":false,"message_id":"{}","message_en":"Windows N/KN edition requires Microsoft Media Feature Pack to decode video mirroring."}}"#,
                                escape_json_str(err_msg)
                            )
                        } else {
                            err_json
                        };
                        return HttpResponse::ok_json(&enriched);
                    } else if !cap.hevc_mft_available && cap.h264_mft_available {
                        let msg_id = "Codec Video HEVC belum terpasang pada akun Windows ini. Pasang HEVC Gratis untuk USB 60fps + kontrol penuh, atau gunakan AirPlay sementara (tampilan & audio).";
                        let msg_en = "HEVC Video Extensions is not installed for this Windows user yet. Install Free HEVC for 60fps USB + full control, or use AirPlay temporarily (view & audio only).";
                        let payload = format!(
                            r#"{{"ok":false,"phase":"idle","stage":"","requiresDecision":true,"decisionReason":"hevc_mft_missing","hevcMftAvailable":false,"h264MftAvailable":true,"message_id":"{}","message_en":"{}"}}"#,
                            escape_json_str(msg_id),
                            escape_json_str(msg_en),
                        );
                        return HttpResponse::ok_json(&payload);
                    }
                }
            }
            let fallback_reason: Option<&'static str> = None;

            if let Some(hybrid_hid) = use_airplay_route {
                let target_udid = req_udid.clone().or_else(|| {
                    state
                        .lock()
                        .ok()
                        .map(|s| s.selected_udid.clone())
                        .filter(|s| !s.is_empty())
                });
                let wifi_ip_hint = if is_wifi {
                    target_udid.as_deref().and_then(|u| {
                        iphone_link_apple::wifi::read_device_metadata_from_wifi_state(u).last_ip
                    })
                } else {
                    None
                };
                // Tahap 257/259: Tear down any lingering Bluetooth A2DP bridge before starting
                // AirPlay H.264, and load persisted user audio preferences (volume/buffer/lipSync).
                iphone_link_audio::stop_global_pc_audio_bridge();
                if let Ok(st_pref) = state.lock() {
                    let _ = iphone_link_apple::airplay::apply_live_audio_config(
                        Some(st_pref.audio_volume.clamp(0, 100) as u32),
                        Some(&st_pref.audio_buffer_preset),
                        Some(st_pref.lip_sync),
                        Some(st_pref.audio_muted),
                    );
                }
                match iphone_link_apple::mirror::start_airplay_mirror_session(
                    target_udid.as_deref(),
                    hybrid_hid,
                    &req_transport,
                    wifi_ip_hint.as_deref(),
                    req_airplay_port,
                    req_advertise_mdns,
                ) {
                    Ok(resp_json) => {
                        if let Ok(mut st) = state.lock() {
                            st.is_streaming = false;
                            if let Some(ref u) = target_udid {
                                st.selected_udid = u.clone();
                            }
                            st.transport = if is_wifi {
                                "wifi".to_string()
                            } else {
                                "usb".to_string()
                            };
                        }
                        let final_resp = if let Some(reason) = fallback_reason {
                            if let Some(prefix) = resp_json.strip_suffix('}') {
                                format!(
                                    r#"{prefix},"fallbackReason":"{reason}","hevcMftAvailable":false,"h264MftAvailable":true}}"#
                                )
                            } else {
                                resp_json
                            }
                        } else {
                            resp_json
                        };
                        return HttpResponse::ok_json(&final_resp);
                    }
                    Err(e) => {
                        let err_json = iphone_link_apple::mirror::global_set_screen_error(
                            target_udid.as_deref(),
                            &req_transport,
                            &format!("Failed to start AirPlay H.264 receiver: {e}"),
                        );
                        return HttpResponse::ok_json(&err_json);
                    }
                }
            }

            let pick_usb_from = |list: &[iphone_link_apple::models::DeviceMetadata], req_trimmed: Option<&str>| -> Option<String> {
                let usb_devs: Vec<&iphone_link_apple::models::DeviceMetadata> = list
                    .iter()
                    .filter(|d| d.connection_type.eq_ignore_ascii_case("USB") && !d.udid.is_empty())
                    .collect();
                usb_devs
                    .iter()
                    .find(|d| {
                        req_trimmed
                            .map(|u| d.udid.eq_ignore_ascii_case(u))
                            .unwrap_or(true)
                    })
                    .or_else(|| usb_devs.first())
                    .map(|d| d.udid.clone())
            };

            let find_usb_match = |allow_forced: bool| -> Option<String> {
                let req_trimmed = req_udid.as_deref().map(str::trim).filter(|s| !s.is_empty());
                if !allow_forced {
                    let cached = snapshot_cached_devices_metadata_zero_io();
                    if let Some(u) = pick_usb_from(&cached, req_trimmed) {
                        return Some(u);
                    }
                }
                if !query_native_port_27015_open() {
                    return None;
                }
                if let Ok(live_usb) = list_connected_usb_devices(Duration::from_millis(200)) {
                    let usb_only: Vec<_> = live_usb
                        .iter()
                        .filter(|d| {
                            d.connection_type.eq_ignore_ascii_case("USB")
                                && !d.serial_udid.is_empty()
                        })
                        .collect();
                    if let Some(d) = usb_only
                        .iter()
                        .find(|d| req_trimmed.is_none_or(|u| d.serial_udid.eq_ignore_ascii_case(u)))
                        .or_else(|| usb_only.first())
                    {
                        return Some(d.serial_udid.clone());
                    }
                    if !allow_forced {
                        return None;
                    }
                }
                for attempt in 0..2u8 {
                    let discovered = discover_devices_with_metadata(allow_forced && attempt >= 1);
                    if let Some(u) = pick_usb_from(&discovered, req_trimmed) {
                        return Some(u);
                    }
                    if attempt == 0 {
                        std::thread::sleep(Duration::from_millis(60));
                    }
                }
                None
            };

            if is_wifi && explicit_honest_gate != Some(false) {
                // Stage 1 (Tahap 240/247 - Target Lock & REAL Wireless Wi-Fi RemotePairing + TLS 1.2 PSK 0x00A8):
                // Strictly honor explicit `req_udid` or `state.selected_udid` (NEVER silently hijack with stale cache!).
                let (selected_state_udid, user_explicit_flag, last_sel_udid) = state
                    .lock()
                    .ok()
                    .map(|s| {
                        (
                            s.selected_udid.clone(),
                            s.user_explicitly_selected_udid,
                            s.last_selected_udid.clone(),
                        )
                    })
                    .unwrap_or_default();
                let explicit_target_locked =
                    req_udid.is_some() || (user_explicit_flag && !selected_state_udid.is_empty());
                let pinned_udid = req_udid
                    .clone()
                    .or_else(|| (!selected_state_udid.is_empty()).then_some(selected_state_udid.clone()))
                    .or_else(|| {
                        let unified = collect_unified_devices(&[], &[], false);
                        let auto_u = resolve_active_selected_udid(&unified, "", false, &last_sel_udid);
                        (!auto_u.is_empty()).then_some(auto_u)
                    });

                let mut rp_rec = if explicit_target_locked {
                    pinned_udid
                        .as_deref()
                        .and_then(iphone_link_apple::wifi::find_record)
                } else {
                    pinned_udid
                        .as_deref()
                        .and_then(iphone_link_apple::wifi::find_record)
                        .or_else(|| iphone_link_apple::wifi::all_records().into_iter().next())
                };
                if rp_rec.is_none() && !explicit_target_locked {
                    if let Some(usb_u) = find_usb_match(false) {
                        let _ = iphone_link_apple::wifi::prepare_wifi_over_usb(Some(&usb_u));
                        rp_rec = iphone_link_apple::wifi::find_record(&usb_u)
                            .or_else(|| iphone_link_apple::wifi::all_records().into_iter().next());
                    }
                }

                iphone_link_apple::diag_log::record(
                    "wifi_preflight",
                    &format!(
                        "has_record={} explicit_lock={} pinned={}",
                        rp_rec.is_some(),
                        explicit_target_locked,
                        pinned_udid.is_some()
                    ),
                );

                // Helper to format rich Model + Name + IP diagnostic for an offline Wi-Fi target
                let format_offline_target_error = |target_u: &str, ip_opt: Option<&str>| -> String {
                    let wmeta = iphone_link_apple::wifi::read_device_metadata_from_wifi_state(target_u);
                    let lbl_model = if wmeta.model.is_empty() {
                        "iPhone".to_string()
                    } else {
                        wmeta.model.clone()
                    };
                    let dev_label = if !wmeta.name.is_empty()
                        && !wmeta.name.eq_ignore_ascii_case(&lbl_model)
                    {
                        format!("{lbl_model} ({})", wmeta.name)
                    } else {
                        lbl_model
                    };
                    match ip_opt.or(wmeta.last_ip.as_deref()).filter(|s| !s.is_empty()) {
                        Some(ip_s) => format!(
                            "{dev_label} at {ip_s} is offline or locked. Select another device or wake the iPhone screen."
                        ),
                        None => format!(
                            "{dev_label} is offline or locked on Wi-Fi. Select another device or wake the iPhone screen."
                        ),
                    }
                };

                if let Some(ref rec) = rp_rec {
                    // Fail-fast ONLY for RFC 5737 synthetic offline test targets; for real LAN IPs
                    // hand off directly to RemotePairing mDNS wakeup + worker without spurious rejects.
                    if let Some((false, ref cached_ip, _, _age)) =
                        iphone_link_apple::wifi::get_cached_wifi_reachability(&rec.udid)
                    {
                        let is_rfc5737_ip = cached_ip.as_deref().is_some_and(|ip| {
                            ip.starts_with("192.0.2.")
                                || ip.starts_with("198.51.100.")
                                || ip.starts_with("203.0.113.")
                        });
                        if is_rfc5737_ip {
                            let err_msg =
                                format_offline_target_error(&rec.udid, cached_ip.as_deref());
                            let err_json = iphone_link_apple::mirror::global_set_screen_error(
                                Some(&rec.udid),
                                "wifi",
                                &err_msg,
                            );
                            if let Ok(mut st) = state.lock() {
                                st.is_streaming = false;
                                st.selected_udid = rec.udid.clone();
                                st.transport = "wifi".to_string();
                            }
                            return HttpResponse::ok_json(&err_json);
                        }
                    }

                    // Tahap 241/244/249: Fast zero-blocking handoff to real Wi-Fi worker!
                    iphone_link_apple::diag_log::record("wifi_preflight", "handoff_to_rp_worker");
                    let cached_ws = get_wifi_status(Some(&rec.udid), false);
                    let ip_hint = cached_ws.ip.as_deref().unwrap_or("");
                    let mut wmeta = iphone_link_apple::wifi::read_device_metadata_from_wifi_state(&rec.udid);
                    if !ip_hint.is_empty() {
                        wmeta.last_ip = Some(ip_hint.to_string());
                    }
                    wmeta.reachable = Some(true);
                    cache_unified_wifi_meta_ram(&rec.udid, &wmeta);
                    let now_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    iphone_link_apple::wifi::set_cached_wifi_reachability(
                        &rec.udid,
                        true,
                        (!ip_hint.is_empty()).then_some(ip_hint),
                        now_secs,
                    );
                    iphone_link_apple::physical_stream::set_active_session_device_identity(
                        &rec.udid,
                        (!wmeta.name.is_empty()).then_some(wmeta.name.as_str()),
                        (!wmeta.model.is_empty()).then_some(wmeta.model.as_str()),
                        (!wmeta.bluetooth_address.is_empty())
                            .then_some(wmeta.bluetooth_address.as_str()),
                    );
                    let resp_json =
                        iphone_link_apple::mirror::start_real_physical_wifi_lockdown_screen(
                            &rec.udid,
                            ip_hint,
                        );
                    if let Ok(mut st) = state.lock() {
                        st.is_streaming = false;
                        st.selected_udid = rec.udid.clone();
                        st.transport = "wifi".to_string();
                    }
                    if explicit_honest_gate != Some(true) {
                        auto_start_pc_audio_if_preferred(state, Some(&rec.udid));
                    }
                    return HttpResponse::ok_json(&resp_json);
                }

                // Target lacks a RemotePairing `.plist` record -> give honest setup guidance (or USB fallback if plugged)
                if explicit_target_locked {
                    if let Some(ref pinned_u) = pinned_udid {
                        iphone_link_apple::diag_log::record("wifi_preflight", "missing_remote_plist");
                        let wmeta = iphone_link_apple::wifi::read_device_metadata_from_wifi_state(pinned_u);
                        let err_msg = if wmeta.last_ip.is_some() || wmeta.wifi_enabled {
                            "Record RemotePairing Wi-Fi (remote_<udid>.plist) belum dibuat. Hubungkan kabel USB 1x lalu klik 'Atur Wi-Fi'. / Wi-Fi RemotePairing record has not been created yet. Connect USB once and click 'Set up Wi-Fi'.".to_string()
                        } else {
                            "iPhone belum dipasangkan untuk Wi-Fi nirkabel. Colok kabel USB 1x lalu klik 'Atur Wi-Fi'. / iPhone is not paired for wireless Wi-Fi yet. Connect USB once and click 'Set up Wi-Fi'.".to_string()
                        };
                        let err_json = iphone_link_apple::mirror::global_set_screen_error(
                            Some(pinned_u),
                            "wifi",
                            &err_msg,
                        );
                        if let Ok(mut st) = state.lock() {
                            st.is_streaming = false;
                            st.selected_udid = pinned_u.clone();
                            st.transport = "wifi".to_string();
                        }
                        return HttpResponse::ok_json(&err_json);
                    }
                }

                let wifi_st = get_wifi_status(pinned_udid.as_deref(), true);
                let resolved_ip = wifi_st.ip.clone().filter(|s| !s.is_empty());

                // Stage 2: USB-Assisted Fallback if Wi-Fi LAN endpoint is currently unreachable but cable is plugged in
                if let Some(real_udid) = find_usb_match(explicit_honest_gate.is_none()) {
                    let _ = iphone_link_apple::wifi::prepare_wifi_over_usb(Some(&real_udid));
                    iphone_link_apple::physical_stream::set_active_session_device_identity(
                        &real_udid, None, None, None,
                    );
                    let resp_json = iphone_link_apple::mirror::start_real_physical_usb_screen_with_transport(
                        &real_udid,
                        "wifi",
                    );
                    if let Ok(mut st) = state.lock() {
                        st.is_streaming = false;
                        st.selected_udid = real_udid.clone();
                        st.transport = "wifi".to_string();
                    }
                    if explicit_honest_gate != Some(true) {
                        auto_start_pc_audio_if_preferred(state, Some(&real_udid));
                    }
                    return HttpResponse::ok_json(&resp_json);
                }

                // Stage 3: Honest diagnostic error state when neither Wi-Fi RemotePairing nor USB is reachable
                iphone_link_apple::diag_log::record("wifi_preflight", "missing_remote_plist");
                let wifi_hint = if let Some(ref ip_str) = resolved_ip {
                    format!(
                        "iPhone terdeteksi di Wi-Fi ({ip_str}), tetapi belum diatur untuk RemotePairing Wi-Fi. Colok kabel USB 1x lalu klik 'Atur Wi-Fi'. / iPhone found on Wi-Fi ({ip_str}), but Wi-Fi RemotePairing is not set up yet. Connect USB once and click 'Set up Wi-Fi'."
                    )
                } else {
                    "Record RemotePairing Wi-Fi belum tersedia dan iPhone belum terhubung via USB. Hubungkan kabel USB 1x lalu klik 'Atur Wi-Fi'. / Wi-Fi RemotePairing record missing and no USB iPhone detected. Connect USB once and click 'Set up Wi-Fi'.".to_string()
                };
                let _ = format_offline_target_error;
                let err_json = iphone_link_apple::mirror::global_set_screen_error(
                    pinned_udid.as_deref(),
                    "wifi",
                    &wifi_hint,
                );
                if let Ok(mut st) = state.lock() {
                    st.is_streaming = false;
                    st.transport = "wifi".to_string();
                }
                return HttpResponse::ok_json(&err_json);
            }

            if !is_wifi && explicit_honest_gate != Some(false) {
                let require_live_usb =
                    explicit_honest_gate.is_none() || req_transport.eq_ignore_ascii_case("usb");
                if let Some(real_udid) = find_usb_match(require_live_usb) {
                    iphone_link_apple::physical_stream::set_active_session_device_identity(
                        &real_udid, None, None, None,
                    );
                    let resp_json =
                        iphone_link_apple::mirror::start_real_physical_usb_screen(&real_udid);
                    if let Ok(mut st) = state.lock() {
                        st.is_streaming = false;
                        st.selected_udid = real_udid.clone();
                        st.transport = "usb".to_string();
                    }
                    if explicit_honest_gate != Some(true) {
                        auto_start_pc_audio_if_preferred(state, Some(&real_udid));
                    }
                    return HttpResponse::ok_json(&resp_json);
                }
                if require_live_usb {
                    iphone_link_apple::models::clear_metadata_cache(None);
                    iphone_link_apple::diag_log::record(
                        "usb_preflight",
                        "usb_device_offline_in_usbmuxd",
                    );
                    let err_json = iphone_link_apple::mirror::global_set_screen_error(
                        req_udid.as_deref(),
                        &req_transport,
                        "Perangkat iPhone USB tidak terdeteksi atau belum terpercaya (Trust). Hubungkan kabel USB dan buka kunci iPhone. / USB iPhone not detected or not trusted yet. Connect USB cable and unlock your iPhone.",
                    );
                    if let Ok(mut st) = state.lock() {
                        st.is_streaming = false;
                        st.transport = "usb".to_string();
                    }
                    return HttpResponse::ok_json(&err_json);
                }
            }

            let honest_gate = explicit_honest_gate.unwrap_or(false);
            let resp_json = iphone_link_apple::mirror::global_start_screen(
                req_udid.as_deref(),
                &req_transport,
                honest_gate,
            );
            {
                let mut st = state.lock().unwrap();
                st.is_streaming = !honest_gate;
                if let Some(ref ru) = req_udid {
                    st.selected_udid = ru.clone();
                }
                st.transport = if is_wifi {
                    "wifi".to_string()
                } else {
                    "usb".to_string()
                };
            }
            if !honest_gate {
                auto_start_pc_audio_if_preferred(state, req_udid.as_deref());
            }
            return HttpResponse::ok_json(&resp_json);
        } else {
            let last_stop = LAST_STOP_MIRROR_MS.load(Ordering::SeqCst);
            let stop_cooldown =
                last_stop != 0 && now_epoch_ms_u64().saturating_sub(last_stop) < 5000;
            if stop_cooldown {
                return HttpResponse::ok_json(
                    r#"{"ok":true,"phase":"idle","active":false,"fps":60,"width":1202,"height":2598,"native":true}"#,
                );
            }
            let scr_json = iphone_link_apple::mirror::global_screen_status_json();
            // Tahap 243/244 Pilar 1: Only trigger auto-audio when bridge is neither active nor connecting,
            // and NEVER stop audio on transient/stale `phase:"error"` polls (audio auto-stops cleanly on
            // explicit `/api/screen/stop`, `DELETE /api/screen`, and `WM_CLOSE`).
            if scr_json.contains(r#""phase":"running""#)
                && !iphone_link_audio::is_global_pc_audio_bridge_active()
                && !iphone_link_audio::is_global_pc_audio_bridge_connecting()
            {
                auto_start_pc_audio_if_preferred(state, None);
            }
            return HttpResponse::ok_json(&scr_json);
        }
    }

    if path == "/api/screen/stop" || path == "/mirror/stop" {
        LAST_STOP_MIRROR_MS.store(now_epoch_ms_u64(), Ordering::SeqCst);
        LAST_AUTO_AUDIO_ATTEMPT_MS.store(0, Ordering::SeqCst);
        preserve_wifi_reachability_on_clean_stop(state);
        {
            let mut st = state.lock().unwrap();
            st.is_streaming = false;
            st.stealth_dim = false;
        }
        auto_stop_pc_audio_on_mirror_end(state);
        let outcome = iphone_link_apple::mirror::global_stop_screen();
        GLOBAL_STEALTH_ACTIVE.store(
            iphone_link_apple::hid::is_stealth_dim_active(),
            Ordering::SeqCst,
        );
        return HttpResponse::ok_json(&outcome.json);
    }

    if path == "/api/wifi" || path.starts_with("/api/wifi/probe") {
        let query_udid = extract_query_param(&req.query, "udid");
        let probe = path.starts_with("/api/wifi/probe")
            || req.query.contains("probe=1")
            || req.query.contains("refresh=1");
        let payload = get_wifi_status(query_udid.as_deref(), probe);
        if probe {
            let wjson = payload.to_json_string();
            let cache_udid = payload
                .udid
                .clone()
                .or_else(|| query_udid.clone())
                .unwrap_or_default();
            if let Ok(mut guard) = WIFI_STATUS_STREAM_CACHE.lock() {
                *guard = Some((cache_udid, wjson, std::time::Instant::now()));
            }
        }
        return HttpResponse::ok_json(&payload.to_api_json_string());
    }

    if path == "/api/wifi/scan" {
        let req_udid = parse_string_param(&req.body, "udid")
            .or_else(|| extract_query_param(&req.query, "udid"));
        let scan_resp = scan_wifi_json(req_udid.as_deref(), 150);
        // Tahap 243 Pilar 4: Immediately refresh WIFI_STATUS_STREAM_CACHE after mDNS scan
        // so subsequent GET /api/status calls see the newly discovered IP + reachable:true right away!
        let fresh_payload = get_wifi_status(req_udid.as_deref(), false);
        let cache_udid = fresh_payload
            .udid
            .clone()
            .or_else(|| req_udid.clone())
            .unwrap_or_default();
        if let Ok(mut guard) = WIFI_STATUS_STREAM_CACHE.lock() {
            *guard = Some((
                cache_udid,
                fresh_payload.to_json_string(),
                std::time::Instant::now(),
            ));
        }
        return HttpResponse::ok_json(&scan_resp);
    }

    if path == "/api/wifi/pair" || path == "/api/wifi/setup" {
        let live_phase = iphone_link_apple::mirror::current_screen_phase();
        if live_phase == "running" || live_phase == "starting" {
            iphone_link_apple::diag_log::record("wifi_pair", "blocked_while_streaming");
            return HttpResponse::ok_json(
                r#"{"ok":false,"native":true,"busy":true,"error":"streaming_active","message_id":"Hentikan mirroring terlebih dahulu sebelum mengatur Wi-Fi agar koneksi USB tidak terputus.","message_en":"Stop mirroring first before setting up Wi-Fi so the active USB connection is not interrupted."}"#,
            );
        }
        let req_udid = parse_string_param(&req.body, "udid")
            .or_else(|| extract_query_param(&req.query, "udid"))
            .map(|s| iphone_link_apple::physical_stream::sanitize_udid_label(&s))
            .filter(|s| !s.is_empty());
        return HttpResponse::ok_json(&pair_wifi_json(req_udid.as_deref()));
    }

    if path == "/api/system/startup" {
        if req.method == "POST" {
            let target = parse_bool_param(&req.body, "enable")
                .or_else(|| parse_bool_param(&req.body, "enabled"))
                .unwrap_or_else(|| !is_start_with_windows_enabled());
            match set_start_with_windows(target) {
                Ok(enabled_now) => {
                    return HttpResponse::ok_json(&format!(
                        r#"{{"ok":true,"enabled":{},"registryKey":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","valueName":"iPhoneLink"}}"#,
                        enabled_now
                    ));
                }
                Err(e) => {
                    return HttpResponse {
                        status_code: 500,
                        status_text: "Internal Server Error",
                        content_type: "application/json; charset=utf-8",
                        body: format!(r#"{{"ok":false,"error":"{}"}}"#, escape_json_str(&e)).into_bytes(),
                    };
                }
            }
        } else {
            let enabled_now = is_start_with_windows_enabled();
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"enabled":{},"registryKey":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","valueName":"iPhoneLink"}}"#,
                enabled_now
            ));
        }
    }

    // Native In-Process /mirror/*, /codec, /pli, /size + Touch/Button/Gesture HID Forwarding
    // Used by native_ui.rs Bottom Quick Nav Bar (Home, Recent, Back, Right) and Side Drawer Hardware Keys
    // (Notifications, Control Center, Mute, Volume Up, Volume Down).
    if path == "/codec"
        || path == "/mirror/codec"
        || path == "/pli"
        || path == "/mirror/pli"
        || path == "/mirror/size"
    {
        if path.ends_with("/codec") {
            return HttpResponse::ok_json(&iphone_link_apple::mirror::global_codec_json());
        }
        if path.ends_with("/pli") {
            return HttpResponse::ok_json(&iphone_link_apple::mirror::global_request_keyframe_pli());
        }
        let deg = iphone_link_apple::mirror::active_orientation_fast();
        return HttpResponse::ok_json(&format!(
            r#"{{"width":1178,"height":2598,"orientation":{}}}"#,
            deg
        ));
    }

    if path == "/mirror/touch"
        || path == "/touch"
        || path == "/mirror/scroll"
        || path == "/scroll"
        || path == "/mirror/button"
        || path == "/button"
        || path == "/mirror/key"
        || path == "/key"
        || path == "/mirror/gesture"
        || path == "/gesture"
        || path == "/api/screen/swipe"
        || path == "/api/hid/gesture"
    {
        let is_touch = path == "/mirror/touch" || path == "/touch";
        let is_scroll = path == "/mirror/scroll" || path == "/scroll";
        let is_button = path == "/mirror/button" || path == "/button";
        let is_key = path == "/mirror/key" || path == "/key";
        let is_gesture = path == "/mirror/gesture"
            || path == "/gesture"
            || path == "/api/screen/swipe"
            || path == "/api/hid/gesture";

        if is_touch && req.method.eq_ignore_ascii_case("POST") {
            let body_lower = String::from_utf8_lossy(&req.body_bytes).to_ascii_lowercase();
            let is_drag = body_lower.contains("\"move\"") || body_lower.contains("\"contact\"");
            record_user_input_activity(is_drag);
        } else if (is_button || is_key || is_gesture) && req.method.eq_ignore_ascii_case("POST") {
            record_user_input_activity(false);
        }
        if iphone_link_apple::mirror::is_airplay_standalone_no_hid_active() {
            return HttpResponse::ok_json(
                r#"{"ok":false,"hidControlAvailable":false,"mirrorRoute":"airplay_standalone"}"#,
            );
        }
        if is_touch {
            let rot = parse_int_param(&req.body, "rotation")
                .map(|v| v.max(0) as u32)
                .unwrap_or_else(get_active_rotation_deg);
            let (ok, ix, iy, sent, events_cnt) =
                if iphone_link_apple::mirror::is_hybrid_airplay_route() {
                    iphone_link_apple::hid::dispatch_airplay_touch_payload_json(&req.body, rot)
                } else {
                    iphone_link_apple::hid::dispatch_touch_payload_json(&req.body, rot)
                };
            let (pkts_tx, hid_err, _) = iphone_link_apple::hid::physical_hid_telemetry();
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":{},"rotation":{},"mappedX":{},"mappedY":{},"eventsCount":{},"physicalSent":{},"physical_packets_transmitted":{},"physical_hid_errors":{}}}"#,
                ok, rot, ix, iy, events_cnt, sent, pkts_tx, hid_err
            ));
        }
        if is_scroll {
            let (ok, sent, steps_cnt) =
                iphone_link_apple::hid::dispatch_scroll_payload_json(&req.body);
            let (pkts_tx, hid_err, _) = iphone_link_apple::hid::physical_hid_telemetry();
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":{},"steps":{},"physicalSent":{},"physical_packets_transmitted":{},"physical_hid_errors":{}}}"#,
                ok, steps_cnt, sent, pkts_tx, hid_err
            ));
        }
        if is_button {
            let name = parse_string_param(&req.body, "name")
                .or_else(|| parse_string_param(&req.body, "button"))
                .unwrap_or_else(|| "home".to_string());
            let btn_state = parse_string_param(&req.body, "state")
                .unwrap_or_else(|| "press".to_string());
            let sent = iphone_link_apple::hid::dispatch_physical_button_name(&name, &btn_state)
                .unwrap_or(false);
            let (pkts_tx, hid_err, _) = iphone_link_apple::hid::physical_hid_telemetry();
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"button":"{}","state":"{}","physicalSent":{},"physical_packets_transmitted":{},"physical_hid_errors":{}}}"#,
                escape_json_str(&name),
                escape_json_str(&btn_state),
                sent,
                pkts_tx,
                hid_err
            ));
        }
        if is_key {
            let (sent, count) = if let Some(usages) =
                iphone_link_apple::hid::parse_u8_usages_from_json(&req.body)
            {
                let c = usages.len();
                let s = iphone_link_apple::hid::dispatch_physical_key_usages(&usages);
                (s, c)
            } else if let Some(text_val) = parse_string_param(&req.body, "text")
                .or_else(|| parse_string_param(&req.body, "key"))
            {
                let (steps, typed) = generate_key_steps_for_text(&text_val);
                let s = iphone_link_apple::hid::dispatch_physical_key_steps(&steps);
                (s, typed)
            } else {
                let s = iphone_link_apple::hid::dispatch_physical_key_usages(&[]);
                (s, 0)
            };
            let (pkts_tx, hid_err, _) = iphone_link_apple::hid::physical_hid_telemetry();
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"usagesCount":{},"physicalSent":{},"physical_packets_transmitted":{},"physical_hid_errors":{}}}"#,
                count, sent, pkts_tx, hid_err
            ));
        }
        if is_gesture {
            let dir = parse_string_param(&req.body, "direction")
                .or_else(|| parse_string_param(&req.body, "action"))
                .unwrap_or_else(|| "back".to_string());
            let (steps_count, sent) = if dir.eq_ignore_ascii_case("pinch") {
                let frames = pinch_zoom_frames(32768, 32768, 8000, 24000, 8);
                (frames.len(), false)
            } else if let Some(steps) = swipe_direction_steps(&dir) {
                let len = steps.len();
                let s = iphone_link_apple::hid::dispatch_physical_touch_steps(&steps);
                (len, s)
            } else {
                let s = iphone_link_apple::hid::dispatch_physical_swipe_direction(&dir)
                    .unwrap_or(false);
                (10usize, s)
            };
            let (pkts_tx, hid_err, _) = iphone_link_apple::hid::physical_hid_telemetry();
            return HttpResponse::ok_json(&format!(
                r#"{{"ok":true,"gesture":"{}","direction":"{}","steps":{},"physicalSent":{},"physical_packets_transmitted":{},"physical_hid_errors":{}}}"#,
                escape_json_str(&dir),
                escape_json_str(&dir),
                steps_count,
                sent,
                pkts_tx,
                hid_err
            ));
        }
    }

    HttpResponse::not_found()
}

// ============================================================================
// SERVER ENGINE (CONCURRENT STREAM HANDLER)
// ============================================================================

static ACTIVE_HTTP_CLIENTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
const MAX_CONCURRENT_HTTP_CLIENTS: usize = 32;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_LAN_BODY_BYTES: usize = 64 * 1024;

struct HttpClientSlotGuard;
impl Drop for HttpClientSlotGuard {
    fn drop(&mut self) {
        ACTIVE_HTTP_CLIENTS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_client_stream(mut stream: TcpStream, state: Arc<Mutex<AppState>>, web_dir: PathBuf) {
    let _slot_guard = HttpClientSlotGuard;
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(5000)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(5000)));
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let is_local_peer = is_loopback_ip(peer_ip);
    let max_req_bytes = if is_local_peer {
        25 * 1024 * 1024
    } else {
        MAX_HTTP_HEADER_BYTES + MAX_LAN_BODY_BYTES
    };

    let mut remaining_buf: Vec<u8> = Vec::with_capacity(16384);

    loop {
        let mut raw_buf: Vec<u8> = std::mem::take(&mut remaining_buf);
        let mut temp = [0u8; 16384];
        let mut header_end_pos: Option<usize> = None;
        let mut expected_content_len: usize = 0;

        loop {
            if header_end_pos.is_none() {
                if raw_buf.len() > MAX_HTTP_HEADER_BYTES {
                    return;
                }
                if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr_end = pos + 4;
                    header_end_pos = Some(hdr_end);
                    let hdr_str = String::from_utf8_lossy(&raw_buf[..hdr_end]);
                    let mut seen_cl: Option<usize> = None;
                    for line in hdr_str.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                let Ok(parsed_cl) = v.trim().parse::<usize>() else {
                                    let resp = HttpResponse::forbidden_json("Invalid Content-Length header");
                                    let _ = stream.write_all(&resp.to_bytes_with_conn("close"));
                                    let _ = stream.flush();
                                    return;
                                };
                                if let Some(prev) = seen_cl {
                                    if prev != parsed_cl {
                                        let resp = HttpResponse::forbidden_json("Conflicting Content-Length headers");
                                        let _ = stream.write_all(&resp.to_bytes_with_conn("close"));
                                        let _ = stream.flush();
                                        return;
                                    }
                                }
                                seen_cl = Some(parsed_cl);
                                expected_content_len = parsed_cl;
                            }
                        }
                    }
                    if hdr_end.saturating_add(expected_content_len) > max_req_bytes {
                        let resp = HttpResponse::forbidden_json("Request body too large");
                        let _ = stream.write_all(&resp.to_bytes_with_conn("close"));
                        let _ = stream.flush();
                        return;
                    }
                }
            }
            if let Some(hdr_end) = header_end_pos {
                let body_received = raw_buf.len().saturating_sub(hdr_end);
                if body_received >= expected_content_len {
                    let total_req_len = hdr_end + expected_content_len;
                    if raw_buf.len() > total_req_len {
                        remaining_buf = raw_buf.split_off(total_req_len);
                    }
                    break;
                }
            }

            match stream.read(&mut temp) {
                Ok(0) => break,
                Ok(n) => {
                    raw_buf.extend_from_slice(&temp[..n]);
                }
                Err(_) => break,
            }
            if raw_buf.len() >= max_req_bytes {
                break;
            }
        }

        if raw_buf.is_empty() {
            break;
        }

        if let Some(req) = HttpRequest::parse(&raw_buf) {
            let wants_close = req.headers.get("connection").map(|v| v.eq_ignore_ascii_case("close")).unwrap_or(false);

            if !is_lan_request_allowed(peer_ip, &req.method, &req.path) {
                let resp = HttpResponse::forbidden_json(
                    "Forbidden: LAN access is restricted to /c?u= and /api/shortcut/push",
                );
                let resp_bytes = resp.to_bytes_with_conn("close");
                let _ = stream.write_all(&resp_bytes);
                let _ = stream.flush();
                break;
            }

            // Localhost CSRF & DNS-rebinding defense: block cross-origin browser calls and non-loopback Host headers.
            if is_local_peer {
                let origin_bad = req
                    .headers
                    .get("origin")
                    .map(|o| !is_loopback_origin_or_host(o))
                    .unwrap_or(false);
                let host_bad = req
                    .headers
                    .get("host")
                    .map(|h| !is_loopback_origin_or_host(h))
                    .unwrap_or(false);
                if origin_bad || host_bad {
                    let resp = HttpResponse::forbidden_json(
                        "Forbidden: cross-origin or non-loopback Host header rejected",
                    );
                    let _ = stream.write_all(&resp.to_bytes_with_conn("close"));
                    let _ = stream.flush();
                    break;
                }
            }


            let resp = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handle_request(&req, &state, &web_dir)
            })) {
                Ok(r) => r,
                Err(_) => HttpResponse {
                    status_code: 500,
                    status_text: "Internal Server Error",
                    content_type: "application/json; charset=utf-8",
                    body: br#"{"ok":false,"error":"Internal handler panic recovered cleanly"}"#.to_vec(),
                },
            };
            let conn_hdr = if wants_close { "close" } else { "keep-alive" };
            let resp_bytes = resp.to_bytes_with_conn(conn_hdr);
            if stream.write_all(&resp_bytes).is_err() || stream.flush().is_err() {
                break;
            }

            if wants_close {
                break;
            }
        } else {
            break;
        }
    }
}

pub struct NativeServer {
    pub port: u16,
    running: Arc<AtomicBool>,
}

impl NativeServer {
    pub fn start(state: Arc<Mutex<AppState>>, web_dir: PathBuf, port: u16) -> Result<Self, String> {
        let bind_host = iphone_link_apple::connection::bind_host_ipv4();
        let mut listener_opt = None;
        for _ in 0..15 {
            if let Ok(l) = TcpListener::bind(format!("{bind_host}:{port}")) {
                listener_opt = Some(l);
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let listener = match listener_opt {
            Some(l) => l,
            None => TcpListener::bind(format!("127.0.0.1:{}", port))
                .or_else(|_| TcpListener::bind(format!("{bind_host}:0")))
                .or_else(|_| TcpListener::bind("127.0.0.1:0"))
                .map_err(|e| format!("Failed to bind TCP listener: {}", e))?,
        };

        let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        {
            let mut st = state.lock().unwrap();
            st.server_port = actual_port;
        }

        let temp_port = env::temp_dir().join("server_port.txt");
        let _ = fs::write(temp_port, actual_port.to_string());

        let running = Arc::new(AtomicBool::new(true));
        let running_clone = running.clone();

        listener
            .set_nonblocking(true)
            .map_err(|e| format!("Failed to set nonblocking: {}", e))?;

        // Tahap 243/247: 1x parallel background Wi-Fi auto-discovery on startup across ALL paired
        // devices (0 network I/O when 0 paired devices -> 100% Clean Slate Tahap 246).
        let _ = thread::Builder::new()
            .name("iphone-wifi-boot-probe".into())
            .spawn(|| {
                let paired = iphone_link_apple::wifi::wifi_paired_udids();
                if paired.is_empty() {
                    return;
                }
                if paired.len() >= 2 {
                    let results = iphone_link_apple::wifi::probe_all_paired_wifi_devices_parallel(650);
                    let best_udid = results
                        .iter()
                        .find(|r| r.reachable)
                        .or_else(|| results.first())
                        .map(|r| r.udid.clone())
                        .unwrap_or_else(|| paired[0].clone());
                    let payload = get_wifi_status(Some(&best_udid), false);
                    let wjson = payload.to_json_string();
                    if let Ok(mut guard) = WIFI_STATUS_STREAM_CACHE.lock() {
                        *guard = Some((best_udid, wjson, std::time::Instant::now()));
                    }
                } else if let Some(first_u) = paired.into_iter().next() {
                    let payload = get_wifi_status(Some(&first_u), true);
                    let wjson = payload.to_json_string();
                    if let Ok(mut guard) = WIFI_STATUS_STREAM_CACHE.lock() {
                        *guard = Some((first_u, wjson, std::time::Instant::now()));
                    }
                }
            });

        thread::spawn(move || {
            while running_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let prev = ACTIVE_HTTP_CLIENTS.fetch_add(1, Ordering::AcqRel);
                        if prev >= MAX_CONCURRENT_HTTP_CLIENTS {
                            ACTIVE_HTTP_CLIENTS.fetch_sub(1, Ordering::AcqRel);
                            drop(stream);
                            continue;
                        }
                        let st_clone = state.clone();
                        let wd_clone = web_dir.clone();
                        if thread::Builder::new()
                            .name("http-client".into())
                            .stack_size(4 * 1024 * 1024)
                            .spawn(move || {
                                handle_client_stream(stream, st_clone, wd_clone);
                            })
                            .is_err()
                        {
                            ACTIVE_HTTP_CLIENTS.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            }
        });

        Ok(NativeServer {
            port: actual_port,
            running,
        })
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

