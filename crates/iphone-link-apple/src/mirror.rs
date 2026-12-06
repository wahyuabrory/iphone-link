//! Native Rust CoreDevice Display Streaming Engine (`com.apple.coredevice.displayservice`),
//! RFC 7798 HEVC Depacketizer integration, iOS 27 Multi-SSRC Filter, RTCP PLI/FIR + RR/SDES Keep-Alive,
//! Latest-Frame-Wins `SubscriberQueue` (`24` frames), Clean Stop & Stealth Dim Auto-Restore,
//! AAC-ELD -> `zlaac.dll` -> `JitterBuffer` -> WASAPI Audio Routing, and 32-Scenario Smart Auto-Rotate Controller.

use idevice::RsdService as _;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use idevice::core_device::{
    build_keyframe_request, build_rtcp_receiver_report_sdes, build_screen_audio_offer,
    build_screen_video_offer, build_start_audio_parameters, build_start_video_parameters, is_rtcp,
    CallInfoBlob, DisplayServiceClient, FrameTrim, HevcDepacketizer, ReportBlock, RtpPacket,
};
use iphone_link_audio::{
    patch_aac_eld_cookie, wasapi_output::probe_wasapi_shared_engine, AdaptiveAudioBuffer,
    AudioBufferPreset, ZeroDoubleAudioController,
};
use iphone_link_video::autorotate::{
    analyze_frame_grid, evaluate_auto_rotate, AppProfile, OrientationMode, ProbeGrid120x260,
};
use iphone_link_video::video_hwnd::decode_base64_fast;

use crate::hid;
use crate::link::Link;

/// Controller capability mask expected by CoreDevice DisplayService.
pub const CLIENT_SUPPORTED_FEATURES: u64 = 140;
/// Silence watchdog duration before ending a stalled video session.
pub const SILENCE: Duration = Duration::from_secs(8);
/// Consecutive packets required before switching main video SSRC on iOS 27.
pub const SWITCH_AFTER: usize = 30;
/// AudioSpecificConfig: AAC-ELD, 48 kHz stereo, 480-sample frames (`frameLengthFlag` bit `0x10`).
pub const AUDIO_ASC: [u8; 4] = [0xF8, 0xE6, 0x50, 0x00];
/// Bounded subscriber queue capacity for Latest-Frame-Wins policy.
pub const MAX_SUBSCRIBER_QUEUE: usize = 24;
/// Stop cooldown window in milliseconds so polling returns deterministic `idle`.
pub const STOP_COOLDOWN_MS: u64 = 5_000;
/// Manual rotation cooldown window (30 seconds) before Smart Auto-Rotate resumes.
pub const MANUAL_OVERRIDE_COOLDOWN_MS: u64 = 30_000;
/// Instant portrait return hold duration after Home swipe/button press (2.8 seconds).
pub const HOME_FORCE_PORTRAIT_MS: u64 = 2_800;
/// Fast Home transition animation budget (350 ms).
pub const HOME_TRANSITION_BUDGET_MS: u64 = 350;
/// Portrait hold duration after Recent/App-Switcher gesture (5.0 seconds).
pub const RECENT_FORCE_PORTRAIT_MS: u64 = 5_000;

/// Error returned by CoreDevice (9022) when a call is active on the iPhone/iPad.
pub const IN_CALL: &str =
    "The iPhone or iPad is in a phone or video call. End the call, then try again.";

/// Clear bilingual diagnostics when iOS 27.0.1 terminates cable-free Wi-Fi CoreDevice mirroring.
pub const WIFI_COREDEVICE_IOS27_DIAGNOSTIC_ID: &str =
    "Koneksi CoreDevice Wi-Fi gagal: iOS 27.0.1 menutup sesi wireless tanpa kabel (ConnectionTerminated). Pastikan iPhone menyala, layar tidak terkunci, dan terhubung ke Wi-Fi yang sama dengan PC, atau hubungkan kabel USB.";
pub const WIFI_COREDEVICE_IOS27_DIAGNOSTIC_EN: &str =
    "CoreDevice Wi-Fi connection failed: iOS 27.0.1 closed the cable-free wireless session (ConnectionTerminated). Ensure your iPhone is awake, unlocked, and on the same Wi-Fi network as your PC, or use USB Cable mode.";

/// One held RTP packet: `(sequence_number, timestamp, payload, marker)`.
pub type HeldPacket = (u16, u32, Vec<u8>, bool);

/// Generates an uppercase RFC 4122-style pseudo-UUID without external dependencies.
fn new_uuid_upper() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let a = (nanos >> 16) as u32;
    let b = ((nanos ^ seq) & 0xFFFF) as u16;
    let c = (0x4000u16) | (((nanos >> 8) ^ seq) as u16 & 0x0FFF);
    let d = (0x8000u16) | ((seq.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 48) as u16 & 0x3FFF);
    let e = nanos.wrapping_mul(6364136223846793005).wrapping_add(seq) & 0x0000_FFFF_FFFF_FFFF;
    format!("{a:08X}-{b:04X}-{c:04X}-{d:04X}-{e:012X}")
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str(r#"\\"#),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r#"\n"#),
            '\r' => out.push_str(r#"\r"#),
            '\t' => out.push_str(r#"\t"#),
            _ => out.push(c),
        }
    }
    out
}

/// Filters RTP streams by SSRC so iOS 27's once-per-second rogue `seq 12` SSRC packet
/// never shifts the depacketizer cursor away from the live screen stream.
#[derive(Debug, Default)]
pub struct SsrcPicker {
    pub main: Option<u32>,
    pub held: HashMap<u32, Vec<HeldPacket>>,
}

impl SsrcPicker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn main_ssrc(&self) -> Option<u32> {
        self.main
    }

    /// Returns `None` while buffering unconfirmed SSRCs, or `Some((fresh_stream, packets))`.
    pub fn push(&mut self, ssrc: u32, pkt: HeldPacket) -> Option<(bool, Vec<HeldPacket>)> {
        if self.main == Some(ssrc) {
            return Some((false, vec![pkt]));
        }
        let need = if self.main.is_some() { SWITCH_AFTER } else { 2 };
        let entry = self.held.entry(ssrc).or_default();
        entry.push(pkt);
        if entry.len() >= need {
            let promoted = self.held.remove(&ssrc).unwrap_or_default();
            self.held.clear();
            self.main = Some(ssrc);
            return Some((true, promoted));
        }
        if self.held.len() > 8 {
            self.held.retain(|_, v| v.len() > 1);
        }
        None
    }
}

/// Backwards-compatible alias matching `zenlink-apple::mirror::Picker`.
pub type Picker = SsrcPicker;

/// RTCP target discovered from `start_media_stream` plist answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcpTarget {
    pub port: u16,
    pub ours: u32,
    pub theirs: u32,
}

/// Extracts `SourcePort`, `RemoteSSRC` (`ours`), and `LocalSSRC` (`theirs`) from `streamConfig`.
pub fn rtcp_of(answer: &plist::Value) -> Option<RtcpTarget> {
    fn find<'a>(v: &'a plist::Value, key: &str) -> Option<&'a plist::Value> {
        match v {
            plist::Value::Dictionary(d) => {
                d.get(key).or_else(|| d.values().find_map(|x| find(x, key)))
            }
            plist::Value::Array(a) => a.iter().find_map(|x| find(x, key)),
            _ => None,
        }
    }
    let cfg = find(answer, "streamConfig")?;
    let num = |k: &str| {
        let v = find(cfg, k)?;
        v.as_unsigned_integer()
            .or_else(|| v.as_signed_integer().map(|i| i as u64))
    };
    Some(RtcpTarget {
        port: num("SourcePort")? as u16,
        ours: num("RemoteSSRC")? as u32,
        theirs: num("LocalSSRC")? as u32,
    })
}

/// Extended highest RTP sequence number (RFC 3550).
/// Uses exact signed 16-bit modular difference so late pre-wraparound packets
/// (e.g. `seq = 65535` after `highest = 65536`) never advance `highest` forward.
pub fn extend_seq(highest: u32, seq: u16) -> u32 {
    if highest == 0 {
        return u32::from(seq);
    }
    let last = (highest & 0xFFFF) as u16;
    let diff = seq.wrapping_sub(last) as i16;
    if diff > 0 {
        highest.wrapping_add(diff as u32)
    } else {
        highest
    }
}

/// Normalizes verbose CoreDevice plist errors to short user-friendly diagnostics.
pub fn device_error(dump: &str) -> String {
    if dump.contains("Integer(9022)") || dump.contains("call is currently in progress") {
        return IN_CALL.into();
    }
    if let Some(i) = dump.find("NSLocalizedDescription") {
        if let Some(text) = dump[i..]
            .split("String(\\\"")
            .nth(1)
            .and_then(|t| t.split("\\\"").next())
        {
            return text.into();
        }
    }
    dump.chars().take(200).collect()
}

/// Unified stream output event emitted by native mirror sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Video {
        data: Vec<u8>,
        is_keyframe: bool,
        width: u32,
        height: u32,
        trim: [u32; 4],
    },
    Audio {
        aac_au: Vec<u8>,
        sample_rate: u32,
        channels: u8,
    },
    Ready,
    Stopped(String),
}

/// `/mirror/codec` & `/codec` wire metadata matching `mirror.js` expectations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecHeader {
    pub ok: bool,
    pub codec: String,
    pub description_b64: Option<String>,
    pub width: u32,
    pub height: u32,
    pub display_width: u32,
    pub display_height: u32,
    pub fps: u32,
    pub trim: FrameTrim,
    pub is_airplay: bool,
}

impl Default for CodecHeader {
    fn default() -> Self {
        Self {
            ok: true,
            codec: "hvc1.1.6.L150.B0".to_string(),
            description_b64: None,
            width: 1216,
            height: 2656,
            display_width: 1178,
            display_height: 2598,
            fps: 60,
            trim: FrameTrim::default(),
            is_airplay: false,
        }
    }
}

impl CodecHeader {
    pub fn to_json_string(&self) -> String {
        let desc_part = match &self.description_b64 {
            Some(d) if !d.is_empty() => format!(r#","description":"{}""#, escape_json(d)),
            _ => String::new(),
        };
        format!(
            r#"{{"ok":{},"codec":"{}"{},"width":{},"height":{},"displayWidth":{},"displayHeight":{},"fps":{},"isAirplay":{},"is_airplay":{},"trim":{{"top":{},"left":{},"bottom":{},"right":{}}}}}"#,
            self.ok,
            escape_json(&self.codec),
            desc_part,
            self.width,
            self.height,
            self.display_width,
            self.display_height,
            self.fps,
            self.is_airplay,
            self.is_airplay,
            self.trim.top,
            self.trim.left,
            self.trim.bottom,
            self.trim.right
        )
    }
}

/// Zero-dependency RFC 4648 base64 encoder for `hvcC` / PNG payloads.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) & 0x3F] as char);
        out.push(TABLE[(n >> 12) & 0x3F] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) & 0x3F] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[n & 0x3F] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Streams HEVC Annex-B access units and AAC-ELD audio packets over a CoreDevice `Link`.
pub async fn stream(
    link: &mut Link,
    key: &AtomicBool,
    gate_only: bool,
    mut on_frame: impl FnMut(Vec<u8>) -> bool,
    mut on_audio: impl FnMut(&[u8]),
) -> Result<(), String> {
    let mut client = DisplayServiceClient::connect_rsd(&mut link.adapter, &mut link.rsd)
        .await
        .map_err(|e| format!("display service: {e:?}"))?;
    let udp = |e| format!("udp: {e:?}");
    let audio_udp = link.adapter.bind_udp(0).await.map_err(udp)?;
    let video_udp = link.adapter.bind_udp(0).await.map_err(udp)?;
    let host = link.adapter.host_ip().to_string();
    let peer = link.adapter.peer_ip().to_string();
    let call_info = CallInfoBlob::default();
    let session = new_uuid_upper();

    let audio_offer = build_screen_audio_offer(&new_uuid_upper(), &call_info)
        .map_err(|e| format!("audio offer: {e:?}"))?;
    let audio_rtcp = match client
        .start_media_stream(build_start_audio_parameters(
            &host,
            audio_udp.local_port(),
            &peer,
            50000,
            audio_offer,
            CLIENT_SUPPORTED_FEATURES,
            &session,
        ))
        .await
    {
        Ok(answer) => {
            let rtcp = rtcp_of(&answer);
            if rtcp.is_none() {
                tracing::warn!(
                    "sound: no RTCP target in answer; device may stop audio after ~20s"
                );
            }
            rtcp
        }
        Err(e) => {
            tracing::warn!(
                "sound: not started, mirroring without sound: {}",
                device_error(&format!("{e:?}"))
            );
            None
        }
    };

    let video_ssrc = (now_epoch_ms() & 0xFFFF_FFFF) as u32;
    let video_offer = build_screen_video_offer(&new_uuid_upper(), &call_info, video_ssrc)
        .map_err(|e| format!("video offer: {e:?}"))?;
    let video_answer = client
        .start_media_stream(build_start_video_parameters(
            &host,
            video_udp.local_port(),
            &peer,
            50001,
            video_offer,
            CLIENT_SUPPORTED_FEATURES,
            1,
            &session,
        ))
        .await
        .map_err(|e| match device_error(&format!("{e:?}")) {
            m if m == IN_CALL => m,
            m => format!("start video: {m}"),
        })?;

    let video_rtcp = rtcp_of(&video_answer);
    if video_rtcp.is_none() {
        tracing::warn!("screen: no RTCP target in answer; keyframes cannot be requested");
    }

    let mut depack = HevcDepacketizer::new();
    let mut au = Vec::new();
    let mut picker = SsrcPicker::new();
    let mut frame_at = Instant::now();
    let mut video_at = Instant::now();
    let mut last_ask = Instant::now();
    let mut last_tick = Instant::now();
    let mut audio_seq = 0u32;
    let mut fir_seq = 0u8;
    let mut video_seq = 0u32;

    let result = loop {
        enum Ev {
            Video(Vec<u8>),
            Audio(Vec<u8>),
            VideoErr(String),
            Tick,
        }
        let ev = tokio::select! {
            res = video_udp.recv() => match res {
                Ok(dg) if !dg.data.is_empty() => Ev::Video(dg.data),
                Ok(_) => Ev::Tick,
                Err(e) => Ev::VideoErr(format!("video: {e:?}")),
            },
            res = audio_udp.recv() => match res {
                Ok(dg) if !dg.data.is_empty() => Ev::Audio(dg.data),
                _ => Ev::Tick,
            },
            _ = tokio::time::sleep(Duration::from_millis(50)) => Ev::Tick,
        };
        match ev {
            Ev::VideoErr(e) => break Err(e),
            Ev::Video(dg) => {
                video_at = Instant::now();
                if is_rtcp(&dg) {
                    continue;
                }
                let Some(pkt) = RtpPacket::parse(&dg) else {
                    continue;
                };
                if picker.main == Some(pkt.ssrc) {
                    video_seq = extend_seq(video_seq, pkt.sequence_number);
                }
                let held = (
                    pkt.sequence_number,
                    pkt.timestamp,
                    pkt.payload.to_vec(),
                    pkt.marker,
                );
                let Some((fresh, packets)) = picker.push(pkt.ssrc, held) else {
                    continue;
                };
                if fresh {
                    tracing::info!("screen: RTP stream {:08x}", pkt.ssrc);
                    depack = HevcDepacketizer::new();
                    au.clear();
                }
                let mut done = false;
                for (seq, ts, payload, marker) in packets {
                    depack.push_rtp(seq, ts, &payload);
                    au.extend_from_slice(&depack.take_output());
                    if marker && !au.is_empty() {
                        frame_at = Instant::now();
                        if !on_frame(std::mem::take(&mut au)) {
                            done = true;
                            break;
                        }
                    }
                }
                if done {
                    break Ok(());
                }
                if frame_at.elapsed() > Duration::from_secs(3) {
                    frame_at = Instant::now();
                    tracing::info!(
                        "screen: packets but no frame for 3s (ssrc {:08x}, seq {}, pt {})",
                        pkt.ssrc,
                        pkt.sequence_number,
                        pkt.payload_type
                    );
                }
            }
            Ev::Audio(dg) => {
                if is_rtcp(&dg) {
                    continue;
                }
                if let Some(pkt) = RtpPacket::parse(&dg) {
                    audio_seq = extend_seq(audio_seq, pkt.sequence_number);
                    if !pkt.payload.is_empty() {
                        on_audio(pkt.payload);
                    }
                }
            }
            Ev::Tick => {}
        }

        if last_ask.elapsed() >= Duration::from_millis(200) {
            last_ask = Instant::now();
            if let (true, Some(r)) = (key.load(Ordering::Relaxed), video_rtcp) {
                let media = picker.main.unwrap_or(r.theirs);
                let block = ReportBlock {
                    source_ssrc: media,
                    highest_seq: video_seq,
                    ..ReportBlock::default()
                };
                fir_seq = fir_seq.wrapping_add(1);
                let req = build_keyframe_request(r.ours, "iphonelink", media, &[block], fir_seq);
                let _ = video_udp.send_to(r.port, req).await;
            }
        }

        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            if !gate_only && video_at.elapsed() > SILENCE {
                break Err("the device stopped sending the screen".into());
            }
            if let Some(r) = audio_rtcp {
                let rr = build_rtcp_receiver_report_sdes(r.ours, r.theirs, audio_seq, "iphonelink");
                let _ = audio_udp.send_to(r.port, rr).await;
            }
        }
    };

    let _ = tokio::time::timeout(Duration::from_secs(3), client.stop_media_stream()).await;
    result
}

/// 32-Scenario Smart Auto-Rotate Controller with Manual Cooldown (`30s`), Home (`350ms`/`2.8s`) & Recent (`5.0s`)
/// Instant Portrait Return, and Zero-Allocation Sleep Mode when disabled.
#[derive(Debug, Clone)]
pub struct AutoRotateController {
    pub auto_rotate_enabled: bool,
    pub current_orientation_deg: u32,
    pub is_landscape: bool,
    pub manual_override_until_ms: u64,
    pub home_force_portrait_until_ms: u64,
    pub recent_force_portrait_until_ms: u64,
    pub probe_allocations: u64,
    pub evaluations_count: u64,
    pub last_transition_reason: &'static str,
}

impl Default for AutoRotateController {
    fn default() -> Self {
        Self {
            auto_rotate_enabled: true,
            current_orientation_deg: 0,
            is_landscape: false,
            manual_override_until_ms: 0,
            home_force_portrait_until_ms: 0,
            recent_force_portrait_until_ms: 0,
            probe_allocations: 0,
            evaluations_count: 0,
            last_transition_reason: "Initial portrait",
        }
    }
}

impl AutoRotateController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.auto_rotate_enabled = enabled;
        self.last_transition_reason = if enabled {
            "Auto-rotate active"
        } else {
            "Zero-allocation sleep mode"
        };
    }

    /// Manual rotation button overrides Auto-Rotate for 30 seconds (`30_000ms`).
    pub fn apply_manual_rotation(&mut self, angle_deg: u32, now_ms: u64) -> u32 {
        let normalized = match angle_deg % 360 {
            90 => 90,
            270 => 270,
            180 => 180,
            _ => 0,
        };
        self.current_orientation_deg = normalized;
        self.is_landscape = normalized == 90 || normalized == 270;
        self.manual_override_until_ms = now_ms.saturating_add(MANUAL_OVERRIDE_COOLDOWN_MS);
        self.last_transition_reason = "Manual rotation 30s cooldown";
        normalized
    }

    /// Home swipe/button forces instant return to `0°` (`350ms` budget / `2.8s` hold).
    pub fn notify_home_button(&mut self, now_ms: u64) -> u32 {
        self.current_orientation_deg = 0;
        self.is_landscape = false;
        self.home_force_portrait_until_ms = now_ms.saturating_add(HOME_FORCE_PORTRAIT_MS);
        self.last_transition_reason = "Home instant 0° portrait return";
        0
    }

    /// Recent / App Switcher gesture forces immediate `0°` hold for `5.0s`.
    pub fn notify_recent_apps(&mut self, now_ms: u64) -> u32 {
        self.current_orientation_deg = 0;
        self.is_landscape = false;
        self.recent_force_portrait_until_ms = now_ms.saturating_add(RECENT_FORCE_PORTRAIT_MS);
        self.last_transition_reason = "Recent/Switcher 5s 0° portrait return";
        0
    }

    /// Evaluates one frame grid unless in Zero-Allocation Sleep Mode (`auto_rotate_enabled == false`).
    pub fn evaluate_frame(
        &mut self,
        grid: Option<&ProbeGrid120x260>,
        app_profile: Option<AppProfile>,
        width: u32,
        height: u32,
        now_ms: u64,
    ) -> u32 {
        if !self.auto_rotate_enabled {
            // Zero-Allocation Sleep Mode: zero probe grids inspected or allocated.
            return self.current_orientation_deg;
        }
        if now_ms < self.home_force_portrait_until_ms
            || now_ms < self.recent_force_portrait_until_ms
        {
            self.current_orientation_deg = 0;
            self.is_landscape = false;
            self.last_transition_reason = "Home/Recent portrait lock";
            return 0;
        }
        if now_ms < self.manual_override_until_ms {
            self.last_transition_reason = "Manual override cooldown active";
            return self.current_orientation_deg;
        }

        if let Some(g) = grid {
            self.probe_allocations = self.probe_allocations.saturating_add(1);
            self.evaluations_count = self.evaluations_count.saturating_add(1);
            let res = analyze_frame_grid(g, self.is_landscape);
            let next_deg = match res.suggested_orientation {
                OrientationMode::Portrait0 => 0,
                OrientationMode::Landscape90 => 90,
                OrientationMode::Landscape270 => 270,
            };
            self.current_orientation_deg = next_deg;
            self.is_landscape = next_deg == 90 || next_deg == 270;
            self.last_transition_reason = match res.suggested_orientation {
                OrientationMode::Portrait0 => "Portrait guard / Portrait screen",
                OrientationMode::Landscape90 => "Auto-rotate landscape 90°",
                OrientationMode::Landscape270 => "Auto-rotate landscape 270°",
            };
            return next_deg;
        }

        if let Some(profile) = app_profile {
            let decision = evaluate_auto_rotate(profile, width, height, 270);
            let next_deg = match decision.orientation {
                OrientationMode::Portrait0 => 0,
                OrientationMode::Landscape90 => 90,
                OrientationMode::Landscape270 => 270,
            };
            self.current_orientation_deg = next_deg;
            self.is_landscape = next_deg == 90 || next_deg == 270;
            self.last_transition_reason = decision.reason;
        }
        self.current_orientation_deg
    }
}

/// Validates Apple Bluetooth Audio Endpoint Hardware IDs (`VID&0001004c`, `VID_05AC`, `VID&000205ac`),
/// matching ONLY a single iPhone endpoint cleanly (excluding AirPods/Watch/non-Apple devices).
pub fn is_apple_iphone_bt_endpoint(device_id: &str, friendly_name: &str) -> bool {
    let id_upper = device_id.to_ascii_uppercase();
    let is_apple_vid = id_upper.contains("VID&0001004C")
        || id_upper.contains("VID_05AC")
        || id_upper.contains("VID&000205AC");
    if !is_apple_vid {
        return false;
    }
    let name_lower = friendly_name.to_ascii_lowercase();
    if name_lower.contains("airpods")
        || name_lower.contains("watch")
        || name_lower.contains("macbook")
    {
        return false;
    }
    true
}

/// Filters candidate Bluetooth/WASAPI endpoints down to at most 1 matching Apple iPhone endpoint.
pub fn select_single_iphone_bt_endpoint<'a>(
    candidates: &'a [(&'a str, &'a str)],
) -> Vec<(&'a str, &'a str)> {
    candidates
        .iter()
        .copied()
        .filter(|(id, name)| is_apple_iphone_bt_endpoint(id, name))
        .take(1)
        .collect()
}

/// Suspends wireless Lockdown probing when active Bluetooth A2DP or Cable audio/mirroring runs,
/// avoiding 2.4 GHz radio congestion and audio dropouts.
pub fn should_suspend_wireless_lockdown(audio_out: &str, screen_transport: &str) -> bool {
    audio_out.eq_ignore_ascii_case("bluetooth")
        || screen_transport.eq_ignore_ascii_case("cable")
        || screen_transport.eq_ignore_ascii_case("usb")
}

/// Native Audio Mirroring Controller bridging AAC-ELD (`AUDIO_ASC`), `zlaac.dll`, `AdaptiveAudioBuffer`,
/// `WASAPI` shared-mode engine, and Bluetooth A2DP coexistence.
pub struct AudioMirrorController {
    pub audio_out: String,
    pub volume: u8,
    pub muted: bool,
    pub buffer_preset: String,
    pub lip_sync: bool,
    pub streaming: bool,
    pub screen_phase: String,
    pub screen_transport: String,
    pub wasapi_device: String,
    pub rms_dbfs: f32,
    pub jitter: AdaptiveAudioBuffer,
    pub empty_working_set_calls_during_audio: u64,
    pub aac_packets_in: u64,
}

impl std::fmt::Debug for AudioMirrorController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudioMirrorController")
            .field("audio_out", &self.audio_out)
            .field("volume", &self.volume)
            .field("muted", &self.muted)
            .field("buffer_preset", &self.buffer_preset)
            .field("streaming", &self.streaming)
            .field("underruns", &self.jitter.underrun_count())
            .finish()
    }
}

impl Default for AudioMirrorController {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioMirrorController {
    pub fn new() -> Self {
        Self {
            audio_out: "pc".to_string(),
            volume: 100,
            muted: false,
            buffer_preset: "normal".to_string(),
            lip_sync: true,
            streaming: false,
            screen_phase: "idle".to_string(),
            screen_transport: "cable".to_string(),
            wasapi_device: "Windows WASAPI (48 kHz)".to_string(),
            rms_dbfs: -60.0,
            jitter: AdaptiveAudioBuffer::new(AudioBufferPreset::Normal),
            empty_working_set_calls_during_audio: 0,
            aac_packets_in: 0,
        }
    }

    pub fn preset_enum(&self) -> AudioBufferPreset {
        match self.buffer_preset.to_ascii_lowercase().as_str() {
            "low" => AudioBufferPreset::Low,
            "high" => AudioBufferPreset::High,
            _ => AudioBufferPreset::Normal,
        }
    }

    pub fn configure(
        &mut self,
        audio_out: Option<&str>,
        volume: Option<i64>,
        muted: Option<bool>,
        buffer_preset: Option<&str>,
        lip_sync: Option<bool>,
        active_override: Option<bool>,
    ) {
        if let Some(mode) = audio_out {
            let norm = match mode.trim().to_ascii_lowercase().as_str() {
                "bluetooth" | "bt" => "bluetooth",
                "device" | "iphone" | "off" => "device",
                _ => "pc",
            };
            self.audio_out = norm.to_string();
        }
        if let Some(vol) = volume {
            let clamped = vol.clamp(0, 100) as u8;
            self.volume = clamped;
            if !self.muted {
                self.jitter.set_volume(u32::from(clamped));
            }
        }
        if let Some(m) = muted {
            self.muted = m;
            self.jitter
                .set_volume(if m { 0 } else { u32::from(self.volume) });
        }
        if let Some(preset) = buffer_preset {
            let norm_p = match preset.trim().to_ascii_lowercase().as_str() {
                "low" => "low",
                "high" => "high",
                _ => "normal",
            };
            self.buffer_preset = norm_p.to_string();
            let p_enum = self.preset_enum();
            self.jitter.set_preset(p_enum);
        }
        if let Some(ls) = lip_sync {
            self.lip_sync = ls;
        }
        if let Some(act) = active_override {
            self.streaming = act && self.audio_out != "device";
        }
    }

    /// Patched AAC-ELD AudioSpecificConfig cookie with bit `0x10` set (`0xF8, 0xE6, 0x50, 0x00`).
    pub fn patched_asc_cookie(&self) -> Vec<u8> {
        patch_aac_eld_cookie(&AUDIO_ASC)
    }

    pub fn zero_double_audio_mute_sequence(&self) -> Vec<u16> {
        ZeroDoubleAudioController::on_stream_start()
    }

    pub fn zero_double_audio_restore_sequence(&self) -> Vec<u16> {
        ZeroDoubleAudioController::on_stream_stop()
    }

    /// Guarantee: `EmptyWorkingSet` is never invoked during active audio streaming.
    pub fn calls_empty_working_set_during_audio(&self) -> bool {
        self.empty_working_set_calls_during_audio > 0
    }

    pub fn wireless_lockdown_suspended(&self) -> bool {
        should_suspend_wireless_lockdown(&self.audio_out, &self.screen_transport)
    }

    pub fn push_audio_access_unit(&mut self, aac_au: &[u8]) {
        if aac_au.is_empty() {
            return;
        }
        self.aac_packets_in = self.aac_packets_in.saturating_add(1);
        self.streaming = self.audio_out != "device";
        self.rms_dbfs = if self.muted || self.volume == 0 {
            -60.0
        } else {
            -18.0
        };
    }

    pub fn stop(&mut self) {
        self.streaming = false;
        self.rms_dbfs = -60.0;
    }

    pub fn status_json(&self) -> String {
        let usb_streaming = self.audio_out == "pc" && self.streaming;
        let bt_active = self.audio_out == "bluetooth" && self.streaming;
        let delay_ms = if bt_active {
            140.0
        } else if self.audio_out == "pc" {
            self.preset_enum().latency_ms() as f64
        } else {
            0.0
        };
        let live_delay_ms = if usb_streaming || bt_active {
            delay_ms
        } else {
            0.0
        };
        let enabled = match self.audio_out.as_str() {
            "pc" => true,
            "bluetooth" => bt_active,
            _ => false,
        };
        let active = self.streaming && !self.muted && self.audio_out != "device";
        let state_label = match self.audio_out.as_str() {
            "pc" => {
                if usb_streaming {
                    "Streaming"
                } else if self.screen_phase != "running" {
                    "Ready"
                } else {
                    "Connecting"
                }
            }
            "bluetooth" => {
                if bt_active {
                    "Connected"
                } else {
                    "Off"
                }
            }
            _ => "DeviceOnly",
        };
        let dev_label = match self.audio_out.as_str() {
            "pc" => self.wasapi_device.as_str(),
            "bluetooth" => "iPhone Bluetooth A2DP",
            _ => "iPhone Speaker",
        };
        let underruns = self.jitter.underrun_count();
        format!(
            r#"{{"ok":true,"audioOut":"{}","volume":{},"muted":{},"bufferPreset":"{}","lipSync":{},"streaming":{},"delayMs":{:.1},"targetDelayMs":{:.1},"underruns":{},"wasapiDevice":"{}","iphoneSpeakerMuted":{},"audioRouteTap":"pre_fader_coredevice","rmsDbfs":{:.1},"enabled":{},"active":{},"device":"{}","state":"{}","bluetoothA2dp":{},"wirelessLockdownSuspended":{}}}"#,
            escape_json(&self.audio_out),
            self.volume,
            self.muted,
            escape_json(&self.buffer_preset),
            self.lip_sync,
            self.streaming,
            live_delay_ms,
            delay_ms,
            underruns,
            escape_json(&self.wasapi_device),
            usb_streaming,
            self.rms_dbfs,
            enabled,
            active,
            escape_json(dev_label),
            state_label,
            self.audio_out == "bluetooth",
            self.wireless_lockdown_suspended()
        )
    }
}

/// Outcome returned from `global_stop_screen` for telemetry & unit tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopScreenOutcome {
    pub json: String,
    pub stealth_restored: bool,
    pub restored_steps: usize,
    pub tunnel_reset_count: u64,
}

/// Minimum interval between GPU 120x260 Auto-Rotate probes (1000 ms).
pub const AUTO_ROTATE_PROBE_INTERVAL_MS: u64 = 1_000;

/// Unified in-process Mirror Session & Screen/Audio/GPU Video Runtime State for `server_v4.rs`.
#[derive(Debug)]
pub struct MirrorRuntimeState {
    pub phase: String,
    pub udid: Option<String>,
    pub url: Option<String>,
    pub error: Option<String>,
    pub note: Option<String>,
    pub transport: String,
    pub stage: String,
    pub stage_progress: u8,
    pub stage_step: u8,
    pub stage_title: String,
    pub stage_detail: String,
    pub reconnecting: bool,
    pub stop_cooldown_until_ms: u64,
    pub wait_for_first_frame: bool,
    pub frames_received: u64,
    pub last_keyframe: Option<Vec<u8>>,
    pub pli_requests_sent: u64,
    pub fir_seq: u8,
    pub tunnel_active: bool,
    pub tunnel_reset_count: u64,
    pub codec: CodecHeader,
    pub auto_rotate: AutoRotateController,
    pub audio: AudioMirrorController,
    pub mirror_route: String,
    pub airplay_active: bool,
    pub airplay_name: String,
    pub airplay_port: u16,
    pub hid_control_available: bool,
    pub airplay_avcc_count: u64,
    pub airplay_video_frames: u64,
    pub airplay_idr_count: u64,
    pub airplay_delta_frames: u64,
    pub airplay_decrypt_failures: u64,
    pub airplay_tcp_packets_read: u64,
    pub airplay_mirror_loop_count: usize,
    pub live_chunks_broadcasted: u64,
}

impl Default for MirrorRuntimeState {
    fn default() -> Self {
        Self {
            phase: "idle".to_string(),
            udid: None,
            url: None,
            error: None,
            note: None,
            transport: "cable".to_string(),
            stage: String::new(),
            stage_progress: 0,
            stage_step: 0,
            stage_title: String::new(),
            stage_detail: String::new(),
            reconnecting: false,
            stop_cooldown_until_ms: 0,
            wait_for_first_frame: false,
            frames_received: 0,
            last_keyframe: None,
            pli_requests_sent: 0,
            fir_seq: 0,
            tunnel_active: false,
            tunnel_reset_count: 0,
            codec: CodecHeader::default(),
            auto_rotate: AutoRotateController::new(),
            audio: AudioMirrorController::new(),
            mirror_route: "coredevice_hevc".to_string(),
            airplay_active: false,
            airplay_name: crate::airplay::DEFAULT_RECEIVER_NAME.to_string(),
            airplay_port: 0,
            hid_control_available: true,
            airplay_avcc_count: 0,
            airplay_video_frames: 0,
            airplay_idr_count: 0,
            airplay_delta_frames: 0,
            airplay_decrypt_failures: 0,
            airplay_tcp_packets_read: 0,
            airplay_mirror_loop_count: 0,
            live_chunks_broadcasted: 0,
        }
    }
}

impl MirrorRuntimeState {
    pub fn screen_status_json(&self, now_ms: u64) -> String {
        let in_cooldown = now_ms < self.stop_cooldown_until_ms;
        let phase = if in_cooldown {
            "idle"
        } else {
            self.phase.as_str()
        };
        let active = phase == "running";
        let udid_json = if in_cooldown {
            "null".to_string()
        } else {
            self.udid
                .as_ref()
                .map(|u| format!(r#""{}""#, escape_json(u)))
                .unwrap_or_else(|| "null".to_string())
        };
        let url_json = if in_cooldown {
            "null".to_string()
        } else {
            self.url
                .as_ref()
                .map(|u| format!(r#""{}""#, escape_json(u)))
                .unwrap_or_else(|| "null".to_string())
        };
        let error_json = if in_cooldown {
            "null".to_string()
        } else {
            self.error
                .as_ref()
                .map(|e| format!(r#""{}""#, escape_json(e)))
                .unwrap_or_else(|| "null".to_string())
        };
        let note_json = self
            .note
            .as_ref()
            .map(|n| format!(r#""{}""#, escape_json(n)))
            .unwrap_or_else(|| "null".to_string());
        let (h2_ping_acks, h2_win_updates) = crate::physical_stream::physical_h2_telemetry();
        let tcp_acks_sent = crate::physical_stream::physical_tcp_acks_sent();
        let (rtcp_sr_rx, rtcp_rr_lsr, rtcp_bw_fb) = crate::physical_stream::physical_rtcp_telemetry();
        let (indigo_reconn, uhid_cons) = crate::physical_stream::physical_consumer_telemetry();
        let display_xpc_pings = crate::physical_stream::physical_display_xpc_pings_sent();
        let auto_reconnect_count = crate::physical_stream::physical_auto_reconnect_count();
        let keep_awake_pulses = crate::physical_stream::physical_keep_awake_pulses_sent();
        let last_disconnect_reason_json = crate::physical_stream::last_disconnect_reason()
            .map(|r| format!(r#""{}""#, escape_json(&r)))
            .unwrap_or_else(|| "null".to_string());
        let stage_escaped = if in_cooldown {
            String::new()
        } else {
            escape_json(&self.stage)
        };
        let stage_detail_escaped = if in_cooldown {
            String::new()
        } else {
            escape_json(&self.stage_detail)
        };
        let live_clients = 0usize;
        let airplay_loop_alive = self.airplay_mirror_loop_count > 0 && !in_cooldown;
        let ap_audio = crate::airplay::get_airplay_audio_snapshot();
        let ap_audio_active = self.airplay_active && !in_cooldown && ap_audio.active;
        let ap_audio_codec_json = ap_audio
            .codec
            .as_ref()
            .filter(|_| self.airplay_active && !in_cooldown)
            .map(|c| format!(r#""{}""#, escape_json(c)))
            .unwrap_or_else(|| "null".to_string());
        let ap_video_q_dropped = if self.airplay_active && !in_cooldown {
            global_airplay_video_queue_dropped()
        } else {
            0
        };
        let (
            hevc_bitrate_kbps,
            hevc_avg_frame_bytes,
            hevc_max_frame_bytes,
            hevc_drops_per_sec,
            hevc_queue_overflows,
            hevc_rtp_seq_gaps,
        ) = if in_cooldown {
            (0, 0, 0, 0, 0, 0)
        } else {
            snapshot_hevc_bitrate_telemetry(now_ms)
        };
        format!(
            r#"{{"ok":true,"phase":"{}","active":{},"reconnecting":{},"udid":{},"url":{},"error":{},"note":{},"transport":"{}","mirrorRoute":"{}","airplayActive":{},"airplayName":"{}","airplayPort":{},"hidControlAvailable":{},"airplayAvccCount":{},"airplayVideoFrames":{},"airplayIdrCount":{},"airplayDeltaFrames":{},"airplayDecryptFailures":{},"airplayTcpPacketsRead":{},"airplayMirrorLoopAlive":{},"airplayAudioActive":{},"airplayAudioMuted":{},"airplayAudioCodec":{},"airplayAudioSampleRate":{},"airplayAudioDecodedPackets":{},"airplayAudioPlayedSamples":{},"airplayAudioVolume":{},"airplayAudioBufferPreset":"{}","airplayAudioLipSync":{},"airplayAudioBufferMs":{},"airplayAudioTargetMs":{},"airplayAudioDroppedPackets":{},"airplayVideoQueueDropped":{},"liveChunksBroadcasted":{},"liveClientsConnected":{},"fps":{},"width":{},"height":{},"orientation":{},"autoRotate":{},"stealth_dim":{},"intentionally_locked":{},"stage":"{}","stageDetail":"{}","stageProgress":{},"stage_step":{},"stage_title":"{}","stage_detail":"{}","frames_received":{},"pli_requests":{},"h2_ping_acks":{},"h2_window_updates":{},"tcp_acks_sent":{},"rtcp_sr_received":{},"rtcp_rr_with_lsr_sent":{},"rtcp_bw_feedback_sent":{},"indigo_ping_reconnects":{},"uhid_consumer_reports":{},"display_xpc_pings":{},"auto_reconnect_count":{},"keep_awake_pulses":{},"last_disconnect_reason":{},"hevcBitrateKbps":{},"hevcAvgFrameBytes":{},"hevcMaxFrameBytes":{},"hevcDropsPerSec":{},"hevcQueueOverflows":{},"hevcRtpSeqGaps":{},"native":true}}"#,
            escape_json(phase),
            active,
            self.reconnecting && !in_cooldown,
            udid_json,
            url_json,
            error_json,
            note_json,
            escape_json(&self.transport),
            escape_json(&self.mirror_route),
            self.airplay_active && !in_cooldown,
            escape_json(&self.airplay_name),
            if in_cooldown { 0 } else { self.airplay_port },
            self.hid_control_available,
            self.airplay_avcc_count,
            self.airplay_video_frames,
            self.airplay_idr_count,
            self.airplay_delta_frames,
            self.airplay_decrypt_failures,
            self.airplay_tcp_packets_read,
            airplay_loop_alive,
            ap_audio_active,
            ap_audio.muted,
            ap_audio_codec_json,
            if self.airplay_active && !in_cooldown { ap_audio.sample_rate } else { 0 },
            if self.airplay_active && !in_cooldown { ap_audio.decoded_packets } else { 0 },
            if self.airplay_active && !in_cooldown { ap_audio.played_samples } else { 0 },
            ap_audio.volume,
            escape_json(&ap_audio.buffer_preset),
            ap_audio.lip_sync,
            if ap_audio_active { ap_audio.buffer_ms } else { 0 },
            ap_audio.target_ms,
            if self.airplay_active && !in_cooldown { ap_audio.dropped_packets } else { 0 },
            ap_video_q_dropped,
            self.live_chunks_broadcasted,
            live_clients,
            self.codec.fps,
            self.codec.display_width,
            self.codec.display_height,
            self.auto_rotate.current_orientation_deg,
            self.auto_rotate.auto_rotate_enabled,
            hid::is_stealth_dim_active(),
            hid::is_device_intentionally_locked(),
            stage_escaped,
            stage_detail_escaped,
            if in_cooldown { 0 } else { self.stage_progress },
            self.stage_step,
            escape_json(&self.stage_title),
            escape_json(&self.stage_detail),
            self.frames_received,
            self.pli_requests_sent,
            h2_ping_acks,
            h2_win_updates,
            tcp_acks_sent,
            rtcp_sr_rx,
            rtcp_rr_lsr,
            rtcp_bw_fb,
            indigo_reconn,
            uhid_cons,
            display_xpc_pings,
            auto_reconnect_count,
            keep_awake_pulses,
            last_disconnect_reason_json,
            hevc_bitrate_kbps,
            hevc_avg_frame_bytes,
            hevc_max_frame_bytes,
            hevc_drops_per_sec,
            hevc_queue_overflows,
            hevc_rtp_seq_gaps,
        )
    }
}

static MIRROR_RUNTIME_STATE: OnceLock<Mutex<MirrorRuntimeState>> = OnceLock::new();
static MIRROR_STREAM_ACTIVE: AtomicBool = AtomicBool::new(false);
static MIRROR_ACTIVE_ORIENTATION: AtomicU32 = AtomicU32::new(0);
static LIVE_SESSION_GEN: AtomicU64 = AtomicU64::new(0);
static LIVE_PLI_REQUESTED: AtomicBool = AtomicBool::new(false);
static HEVC_QUEUE_OVERFLOWS: AtomicU64 = AtomicU64::new(0);
static HEVC_RTP_SEQ_GAPS: AtomicU64 = AtomicU64::new(0);
static HEVC_BITRATE_TELEMETRY: OnceLock<Mutex<HevcBitrateTelemetryWindow>> = OnceLock::new();

#[derive(Debug, Default)]
struct HevcBitrateTelemetryWindow {
    samples: VecDeque<(u64, usize)>,
    drop_timestamps_ms: VecDeque<u64>,
}

impl HevcBitrateTelemetryWindow {
    fn prune(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(1000);
        while let Some(&(ts, _)) = self.samples.front() {
            if ts < cutoff {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        while let Some(&ts) = self.drop_timestamps_ms.front() {
            if ts < cutoff {
                self.drop_timestamps_ms.pop_front();
            } else {
                break;
            }
        }
    }
}

fn hevc_bitrate_window() -> &'static Mutex<HevcBitrateTelemetryWindow> {
    HEVC_BITRATE_TELEMETRY.get_or_init(|| Mutex::new(HevcBitrateTelemetryWindow::default()))
}

pub fn record_hevc_video_frame_telemetry(frame_bytes: usize, now_ms: u64) {
    if let Ok(mut g) = hevc_bitrate_window().lock() {
        g.samples.push_back((now_ms, frame_bytes));
        g.prune(now_ms);
    }
}

pub fn record_hevc_queue_overflow_drop(now_ms: u64, count_overflow_event: bool) {
    if count_overflow_event {
        HEVC_QUEUE_OVERFLOWS.fetch_add(1, Ordering::Relaxed);
    }
    if let Ok(mut g) = hevc_bitrate_window().lock() {
        g.drop_timestamps_ms.push_back(now_ms);
        g.prune(now_ms);
    }
}

pub fn record_hevc_rtp_seq_gap() {
    HEVC_RTP_SEQ_GAPS.fetch_add(1, Ordering::Relaxed);
}

pub fn reset_hevc_bitrate_telemetry() {
    HEVC_QUEUE_OVERFLOWS.store(0, Ordering::Relaxed);
    HEVC_RTP_SEQ_GAPS.store(0, Ordering::Relaxed);
    if let Ok(mut g) = hevc_bitrate_window().lock() {
        g.samples.clear();
        g.drop_timestamps_ms.clear();
    }
}

pub fn snapshot_hevc_bitrate_telemetry(now_ms: u64) -> (u64, u64, u64, u64, u64, u64) {
    let overflows = HEVC_QUEUE_OVERFLOWS.load(Ordering::Relaxed);
    let seq_gaps = HEVC_RTP_SEQ_GAPS.load(Ordering::Relaxed);
    if let Ok(mut g) = hevc_bitrate_window().lock() {
        g.prune(now_ms);
        let mut total_bytes = 0u64;
        let mut max_frame_bytes = 0u64;
        for &(_, b) in &g.samples {
            let bu = b as u64;
            total_bytes = total_bytes.saturating_add(bu);
            if bu > max_frame_bytes {
                max_frame_bytes = bu;
            }
        }
        let count = g.samples.len() as u64;
        let bitrate_kbps = total_bytes.saturating_mul(8) / 1000;
        let avg_frame_bytes = if count > 0 { total_bytes / count } else { 0 };
        let drops_per_sec = g.drop_timestamps_ms.len() as u64;
        return (
            bitrate_kbps,
            avg_frame_bytes,
            max_frame_bytes,
            drops_per_sec,
            overflows,
            seq_gaps,
        );
    }
    (0, 0, 0, 0, overflows, seq_gaps)
}
static LIVE_WORKER_STOP: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();
static PHYSICAL_SESSION_ACTIVE: AtomicBool = AtomicBool::new(false);
static PHYSICAL_SESSION_ACTIVE_GEN: AtomicU64 = AtomicU64::new(0);
/// Tahap 250 Pilar 2: Active physical worker lifecycle barrier so a newly started Wi-Fi/USB
/// session waits cleanly (<= 350 ms) for the previous worker to send best-effort `stopmediastream`
/// and close `TlsPskStream`/`rp_control`, preventing double-session collisions on iOS `remoted`.
static PHYSICAL_WORKER_LIFECYCLE: OnceLock<(Mutex<usize>, Condvar)> = OnceLock::new();

fn physical_worker_lifecycle() -> &'static (Mutex<usize>, Condvar) {
    PHYSICAL_WORKER_LIFECYCLE.get_or_init(|| (Mutex::new(0usize), Condvar::new()))
}

pub fn register_physical_worker_started() {
    let (mtx, _) = physical_worker_lifecycle();
    let mut cnt = mtx.lock().unwrap_or_else(|e| e.into_inner());
    *cnt = cnt.saturating_add(1);
}

pub fn mark_physical_worker_exited() {
    let (mtx, cv) = physical_worker_lifecycle();
    let mut cnt = mtx.lock().unwrap_or_else(|e| e.into_inner());
    *cnt = cnt.saturating_sub(1);
    if *cnt == 0 {
        cv.notify_all();
    }
}

/// Waits up to `max_wait_ms` for any previously active physical worker thread to finish teardown.
/// Returns `true` if all previous workers exited cleanly within the budget, `false` on timeout.
pub fn wait_previous_physical_worker_exit(max_wait_ms: u64) -> bool {
    let (mtx, cv) = physical_worker_lifecycle();
    let mut cnt = mtx.lock().unwrap_or_else(|e| e.into_inner());
    if *cnt == 0 {
        return true;
    }
    let deadline = Instant::now() + Duration::from_millis(max_wait_ms);
    while *cnt > 0 {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let (guard, _) = cv
            .wait_timeout(cnt, deadline.saturating_duration_since(now))
            .unwrap_or_else(|e| e.into_inner());
        cnt = guard;
    }
    true
}

/// RAII guard paired with physical USB/Wi-Fi display workers so `mark_physical_worker_exited()`
/// always fires on normal return, error return, or unwind.
pub struct PhysicalWorkerExitGuard;

impl PhysicalWorkerExitGuard {
    pub fn enter() -> Self {
        register_physical_worker_started();
        Self
    }
}

impl Drop for PhysicalWorkerExitGuard {
    fn drop(&mut self) {
        mark_physical_worker_exited();
    }
}

static AIRPLAY_VIDEO_QUEUE_DROPPED: AtomicU64 = AtomicU64::new(0);

pub fn global_airplay_video_queue_dropped() -> u64 {
    AIRPLAY_VIDEO_QUEUE_DROPPED.load(Ordering::Relaxed)
}

pub fn inc_airplay_video_queue_dropped(n: u64) {
    if n > 0 {
        AIRPLAY_VIDEO_QUEUE_DROPPED.fetch_add(n, Ordering::Relaxed);
    }
}

pub fn reset_airplay_video_queue_dropped() {
    AIRPLAY_VIDEO_QUEUE_DROPPED.store(0, Ordering::SeqCst);
}

fn live_worker_stop_slot() -> &'static Mutex<Option<Arc<AtomicBool>>> {
    LIVE_WORKER_STOP.get_or_init(|| Mutex::new(None))
}

// ============================================================================
// TAHAP 262 - PILAR 4: Direct In-Process Native Video Sink (Zero HTTP Overhead)
// ============================================================================

/// Default bounded capacity of `BoundedNativeVideoQueue` for HEVC (`cap = 6`).
pub const NATIVE_VIDEO_QUEUE_CAPACITY: usize = 6;

/// Deep AirPlay H.264 native sink queue capacity (4 seconds at 60 FPS) to absorb MFT
/// cold-start & `MF_E_TRANSFORM_STREAM_CHANGE` without dropping delta frames mid-GOP.
pub const NATIVE_AIRPLAY_VIDEO_QUEUE_CAPACITY: usize = 240;

fn has_annex_b_prefix(sample: &[u8]) -> bool {
    (sample.len() >= 4
        && sample[0] == 0
        && sample[1] == 0
        && sample[2] == 0
        && sample[3] == 1)
        || (sample.len() >= 3 && sample[0] == 0 && sample[1] == 0 && sample[2] == 1)
}

fn split_annex_b_nalus_local(data: &[u8]) -> Vec<&[u8]> {
    let mut nalus = Vec::new();
    let mut i = 0usize;
    let mut cur_start: Option<usize> = None;
    while i < data.len() {
        let sc_len = if i + 4 <= data.len()
            && data[i] == 0
            && data[i + 1] == 0
            && data[i + 2] == 0
            && data[i + 3] == 1
        {
            4
        } else if i + 3 <= data.len() && data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            3
        } else {
            0
        };
        if sc_len > 0 {
            if let Some(s) = cur_start {
                if s < i {
                    nalus.push(&data[s..i]);
                }
            }
            i += sc_len;
            cur_start = Some(i);
        } else {
            i += 1;
        }
    }
    if let Some(s) = cur_start {
        if s < data.len() {
            nalus.push(&data[s..]);
        }
    }
    nalus
}

/// Walks an ISO/IEC 14496-15 length-prefixed H.264 AVCC access unit strictly.
/// Prevents `256..=511 B` (`00 00 01 xx`) and `1 B` (`00 00 00 01`) length-prefix collisions
/// with Annex-B start codes.
pub fn try_walk_strict_avcc_nalus<'a>(sample: &'a [u8], len_size: usize) -> Option<Vec<&'a [u8]>> {
    if sample.is_empty() {
        return None;
    }
    let ls = len_size.clamp(1, 4);
    let mut pos = 0usize;
    let mut nalus = Vec::new();
    while pos < sample.len() {
        if pos + ls > sample.len() {
            return None;
        }
        let mut nal_len = 0usize;
        for &b in &sample[pos..pos + ls] {
            nal_len = (nal_len << 8) | usize::from(b);
        }
        pos += ls;
        if nal_len == 0 || pos + nal_len > sample.len() {
            return None;
        }
        let nal = &sample[pos..pos + nal_len];
        let hdr = nal[0];
        if (hdr & 0x80) != 0 || (hdr & 0x1F) == 0 {
            return None;
        }
        nalus.push(nal);
        pos += nal_len;
    }
    if pos == sample.len() && !nalus.is_empty() {
        Some(nalus)
    } else {
        None
    }
}

fn strip_h264_epb_prefix(bytes: &[u8], max_bytes: usize) -> Vec<u8> {
    let mut rbsp = Vec::with_capacity(bytes.len().min(max_bytes));
    let mut zeros = 0u8;
    for &b in bytes.iter().take(max_bytes) {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        rbsp.push(b);
    }
    rbsp
}

fn h264_sei_has_recovery_point(nal: &[u8]) -> bool {
    if nal.len() < 3 || (nal[0] & 0x1F) != 6 {
        return false;
    }
    let rbsp = strip_h264_epb_prefix(&nal[1..], nal.len());
    let mut pos = 0usize;
    while pos < rbsp.len() && rbsp[pos] != 0x80 {
        let mut payload_type = 0usize;
        while pos < rbsp.len() && rbsp[pos] == 0xFF {
            payload_type = payload_type.saturating_add(255);
            pos += 1;
        }
        if pos >= rbsp.len() {
            break;
        }
        payload_type = payload_type.saturating_add(rbsp[pos] as usize);
        pos += 1;

        let mut payload_size = 0usize;
        while pos < rbsp.len() && rbsp[pos] == 0xFF {
            payload_size = payload_size.saturating_add(255);
            pos += 1;
        }
        if pos >= rbsp.len() {
            break;
        }
        payload_size = payload_size.saturating_add(rbsp[pos] as usize);
        pos += 1;

        if payload_type == 6 && pos < rbsp.len() {
            return true;
        }
        pos = pos.saturating_add(payload_size);
    }
    false
}

/// Scans ALL length-prefixed NAL units inside an H.264 AVCC Access Unit strictly FIRST (Annex-B
/// fallback only when strict AVCC fails AND prefix matches Annex-B start code), skipping `AUD=9`,
/// `SPS=7`, `PPS=8`, `Filler=12` and returning `true` for IDR (`5`), SEI Recovery (`6/6`), or
/// Open-GOP I/All-I slice (`nal=1, slice_type == 2 || 7`).
pub fn h264_avcc_payload_is_clean_random_access(avcc: &[u8], nal_len_size: usize) -> bool {
    struct MiniBits<'a> {
        data: &'a [u8],
        pos: usize,
    }
    impl<'a> MiniBits<'a> {
        fn bit(&mut self) -> Option<u32> {
            let b = (self.data.get(self.pos / 8)? >> (7 - (self.pos % 8))) & 1;
            self.pos += 1;
            Some(u32::from(b))
        }
        fn u(&mut self, n: usize) -> Option<u32> {
            let mut v = 0u32;
            for _ in 0..n {
                v = (v << 1) | self.bit()?;
            }
            Some(v)
        }
        fn ue(&mut self) -> Option<u32> {
            let mut zeros = 0usize;
            while self.bit()? == 0 {
                zeros += 1;
                if zeros > 31 {
                    return None;
                }
            }
            if zeros == 0 {
                Some(0)
            } else {
                Some(((1u32 << zeros) - 1).checked_add(self.u(zeros)?)?)
            }
        }
    }

    let check_nal = |nal: &[u8]| -> bool {
        if nal.is_empty() || (nal[0] & 0x80) != 0 {
            return false;
        }
        let nal_type = nal[0] & 0x1F;
        match nal_type {
            9 | 7 | 8 | 12 => false,
            5 => true,
            6 => h264_sei_has_recovery_point(nal),
            1 if nal.len() >= 2 => {
                let rbsp = strip_h264_epb_prefix(&nal[1..], 32);
                let mut br = MiniBits { data: &rbsp, pos: 0 };
                br.ue().is_some() && matches!(br.ue(), Some(2) | Some(7))
            }
            _ => false,
        }
    };

    if let Some(nalus) = try_walk_strict_avcc_nalus(avcc, nal_len_size) {
        return nalus.into_iter().any(check_nal);
    }
    if has_annex_b_prefix(avcc) {
        return split_annex_b_nalus_local(avcc).into_iter().any(check_nal);
    }
    false
}

pub fn h264_avcc_payload_is_idr_or_i_slice(avcc: &[u8]) -> bool {
    h264_avcc_payload_is_clean_random_access(avcc, 4)
}

/// Direct in-process video event delivered straight from CoreDevice HEVC / AirPlay H.264
/// receivers to `LiveMfVideoDecoder`, bypassing HTTP `/mirror/live` serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeVideoEvent {
    HevcConfig {
        codec: String,
        width: u32,
        height: u32,
        trim: [u32; 4],
    },
    HevcFrame {
        annex_b: Vec<u8>,
        is_keyframe: bool,
        pts_us: u64,
        trim: [u32; 4],
    },
    H264Avcc {
        avcc: Vec<u8>,
        width: u32,
        height: u32,
    },
    H264Frame {
        avcc_payload: Vec<u8>,
        is_keyframe: bool,
        pts_us: u64,
    },
    Stopped,
}

impl NativeVideoEvent {
    fn is_video_frame(&self) -> bool {
        matches!(
            self,
            NativeVideoEvent::HevcFrame { .. } | NativeVideoEvent::H264Frame { .. }
        )
    }

    fn is_keyframe(&self) -> bool {
        match self {
            NativeVideoEvent::HevcFrame { is_keyframe, .. }
            | NativeVideoEvent::H264Frame { is_keyframe, .. } => *is_keyframe,
            _ => false,
        }
    }
}

/// Non-blocking in-process sink registered by native GPU video consumers (`--native-video-preview`
/// or Tahap 263+ native GUI). When unregistered (default WebView2 mode), cost is a single relaxed atomic read.
pub trait NativeVideoSink: Send + Sync + 'static {
    fn on_video_event(&self, event: NativeVideoEvent);
}

#[derive(Debug)]
struct NativeQueueInner {
    queue: VecDeque<NativeVideoEvent>,
    video_count: usize,
    capacity: usize,
    h264_capacity: usize,
    awaiting_idr: bool,
    dropped_deltas: u64,
    idr_catchups: u64,
    pushed_total: u64,
    closed: bool,
}

/// Bounded non-blocking video queue (`cap = 6` HEVC / `240` H.264) with strict **IDR-Safe Catch-Up**:
/// - `H264Avcc` pushes FIFO without draining queue or latching `awaiting_idr` in producer (`decode_thread`
///   is the single source of truth).
/// - On overflow without IDR: drops deltas cleanly and waits strictly for the next clean keyframe
///   (ZERO mid-GOP force-unlatch).
#[derive(Clone)]
pub struct BoundedNativeVideoQueue {
    inner: Arc<(Mutex<NativeQueueInner>, Condvar)>,
}

impl Default for BoundedNativeVideoQueue {
    fn default() -> Self {
        Self::new(NATIVE_VIDEO_QUEUE_CAPACITY)
    }
}

impl BoundedNativeVideoQueue {
    pub fn new(capacity: usize) -> Self {
        Self::new_with_h264_capacity(capacity, capacity)
    }

    pub fn new_with_h264_capacity(hevc_capacity: usize, h264_capacity: usize) -> Self {
        let cap = hevc_capacity.max(1);
        let h264_cap = h264_capacity.max(cap);
        Self {
            inner: Arc::new((
                Mutex::new(NativeQueueInner {
                    queue: VecDeque::with_capacity(cap + 4),
                    video_count: 0,
                    capacity: cap,
                    h264_capacity: h264_cap,
                    awaiting_idr: false,
                    dropped_deltas: 0,
                    idr_catchups: 0,
                    pushed_total: 0,
                    closed: false,
                }),
                Condvar::new(),
            )),
        }
    }

    pub fn try_push(&self, event: NativeVideoEvent) {
        let mut g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed {
            return;
        }
        g.pushed_total = g.pushed_total.saturating_add(1);

        match &event {
            NativeVideoEvent::Stopped => {
                g.queue.clear();
                g.video_count = 0;
                g.awaiting_idr = false;
                g.queue.push_back(event);
            }
            NativeVideoEvent::HevcConfig { .. } | NativeVideoEvent::H264Avcc { .. } => {
                // FIFO single-source-of-truth delivery to decode_thread (0 producer-side drain/latch).
                g.queue.push_back(event);
            }
            NativeVideoEvent::HevcFrame { .. } | NativeVideoEvent::H264Frame { .. } => {
                let is_h264 = matches!(event, NativeVideoEvent::H264Frame { .. });
                let is_clean_keyframe = match &event {
                    NativeVideoEvent::H264Frame {
                        is_keyframe,
                        avcc_payload,
                        ..
                    } => {
                        *is_keyframe
                            || (g.h264_capacity >= NATIVE_AIRPLAY_VIDEO_QUEUE_CAPACITY
                                && h264_avcc_payload_is_clean_random_access(avcc_payload, 4))
                    }
                    _ => event.is_keyframe(),
                };
                let active_cap = if is_h264 { g.h264_capacity } else { g.capacity };
                let video_count = g.video_count;
                if is_clean_keyframe {
                    if video_count >= active_cap || g.awaiting_idr {
                        let evicted = g.video_count as u64;
                        g.queue.retain(|e| !e.is_video_frame());
                        g.video_count = 0;
                        if evicted > 0 {
                            g.dropped_deltas = g.dropped_deltas.saturating_add(evicted);
                        }
                        g.idr_catchups = g.idr_catchups.saturating_add(1);
                    }
                    g.awaiting_idr = false;
                    g.queue.push_back(event);
                    g.video_count = g.video_count.saturating_add(1);
                } else {
                    // GOP-Boundary Safe Catch-Up when deep AirPlay queue overflows:
                    // NEVER evict a single P-frame mid-GOP (which breaks H.264 references)!
                    if is_h264
                        && !g.awaiting_idr
                        && g.h264_capacity >= NATIVE_AIRPLAY_VIDEO_QUEUE_CAPACITY
                        && video_count >= active_cap
                    {
                        let latest_idr_pos = g.queue.iter().rposition(|e| match e {
                            NativeVideoEvent::H264Frame {
                                is_keyframe,
                                avcc_payload,
                                ..
                            } => *is_keyframe || h264_avcc_payload_is_clean_random_access(avcc_payload, 4),
                            _ => false,
                        });
                        let preceding_video = latest_idr_pos
                            .map(|pos| g.queue.iter().take(pos).filter(|e| e.is_video_frame()).count())
                            .unwrap_or(0);
                        if let Some(idr_idx) = latest_idr_pos.filter(|_| preceding_video > 0) {
                            let mut cur = 0usize;
                            let mut dropped_now = 0u64;
                            g.queue.retain(|e| {
                                let i = cur;
                                cur += 1;
                                if i < idr_idx && e.is_video_frame() {
                                    dropped_now = dropped_now.saturating_add(1);
                                    false
                                } else {
                                    true
                                }
                            });
                            g.video_count = g.video_count.saturating_sub(dropped_now as usize);
                            g.dropped_deltas = g.dropped_deltas.saturating_add(dropped_now);
                            g.idr_catchups = g.idr_catchups.saturating_add(1);
                            g.queue.push_back(event);
                            g.video_count = g.video_count.saturating_add(1);
                            self.inner.1.notify_one();
                            return;
                        } else {
                            let evicted = g.video_count as u64;
                            g.queue.retain(|e| !e.is_video_frame());
                            g.video_count = 0;
                            g.dropped_deltas = g.dropped_deltas.saturating_add(evicted + 1);
                            g.awaiting_idr = true;
                            return;
                        }
                    }
                    // Delta P-frame: while awaiting_idr or overflowing, wait strictly for next clean keyframe!
                    if g.awaiting_idr || video_count >= active_cap {
                        let was_awaiting_idr = g.awaiting_idr;
                        let is_overflow = video_count >= active_cap;
                        g.awaiting_idr = true;
                        g.dropped_deltas = g.dropped_deltas.saturating_add(1);
                        if is_h264 && was_awaiting_idr {
                            crate::airplay::inc_trace_pre_decoder_dropped_awaiting_idr();
                        }
                        if !is_h264 {
                            drop(g);
                            record_hevc_queue_overflow_drop(now_epoch_ms(), is_overflow || !was_awaiting_idr);
                            request_live_pli();
                        }
                        return;
                    }
                    g.queue.push_back(event);
                    g.video_count = g.video_count.saturating_add(1);
                }
            }
        }
        self.inner.1.notify_one();
    }

    pub fn try_pop(&self) -> Option<NativeVideoEvent> {
        let mut g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        let ev = g.queue.pop_front()?;
        if ev.is_video_frame() {
            g.video_count = g.video_count.saturating_sub(1);
        }
        Some(ev)
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Option<NativeVideoEvent> {
        let mut g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(ev) = g.queue.pop_front() {
                if ev.is_video_frame() {
                    g.video_count = g.video_count.saturating_sub(1);
                }
                return Some(ev);
            }
            if g.closed {
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (guard, _) = self
                .inner
                .1
                .wait_timeout(g, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            g = guard;
        }
    }

    pub fn close(&self) {
        let mut g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        self.inner.1.notify_all();
    }

    pub fn reset_stats(&self) {
        let mut g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        g.dropped_deltas = 0;
        g.idr_catchups = 0;
        g.pushed_total = 0;
    }

    /// Returns `(queued_len, awaiting_idr, dropped_deltas, idr_catchups, pushed_total)`.
    pub fn stats(&self) -> (usize, bool, u64, u64, u64) {
        let g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        (
            g.queue.len(),
            g.awaiting_idr,
            g.dropped_deltas,
            g.idr_catchups,
            g.pushed_total,
        )
    }
}

impl NativeVideoSink for BoundedNativeVideoQueue {
    fn on_video_event(&self, event: NativeVideoEvent) {
        self.try_push(event);
    }
}

static NATIVE_VIDEO_SINK_REGISTERED: AtomicBool = AtomicBool::new(false);
static NATIVE_VIDEO_SINK: OnceLock<Mutex<Option<Arc<dyn NativeVideoSink>>>> = OnceLock::new();
static LATEST_AIRPLAY_AVCC_SNAPSHOT: OnceLock<Mutex<Option<(u64, Vec<u8>, u32, u32)>>> =
    OnceLock::new();
static AIRPLAY_STREAM_INSTANCE_ID: AtomicU64 = AtomicU64::new(0);

fn latest_airplay_avcc_slot() -> &'static Mutex<Option<(u64, Vec<u8>, u32, u32)>> {
    LATEST_AIRPLAY_AVCC_SNAPSHOT.get_or_init(|| Mutex::new(None))
}

pub fn clear_latest_airplay_avcc_snapshot() {
    if let Ok(mut g) = latest_airplay_avcc_slot().lock() {
        *g = None;
    }
}

pub fn latest_airplay_avcc_snapshot() -> Option<(u64, Vec<u8>, u32, u32)> {
    let cur_gen = LIVE_SESSION_GEN.load(Ordering::SeqCst);
    latest_airplay_avcc_slot()
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .filter(|(sgen, bytes, _, _)| *sgen == cur_gen && !bytes.is_empty())
}

fn native_video_sink_slot() -> &'static Mutex<Option<Arc<dyn NativeVideoSink>>> {
    NATIVE_VIDEO_SINK.get_or_init(|| Mutex::new(None))
}

/// Registers (or clears with `None`) the global direct in-process native video sink.
/// Default WebView2 mode leaves this `None` (0 allocation / 0 overhead).
pub fn register_native_video_sink(sink: Option<Arc<dyn NativeVideoSink>>) {
    let has_sink = sink.is_some();
    *native_video_sink_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = sink;
    NATIVE_VIDEO_SINK_REGISTERED.store(has_sink, Ordering::SeqCst);
}

pub fn is_native_video_sink_registered() -> bool {
    NATIVE_VIDEO_SINK_REGISTERED.load(Ordering::Relaxed)
}

#[inline]
fn emit_native_video_event(build: impl FnOnce() -> NativeVideoEvent) {
    if !NATIVE_VIDEO_SINK_REGISTERED.load(Ordering::Relaxed) {
        return;
    }
    let sink_opt = native_video_sink_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(sink) = sink_opt {
        sink.on_video_event(build());
    }
}

fn stop_physical_worker_keep_airplay() {
    if let Some(old_stop) = live_worker_stop_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        old_stop.store(true, Ordering::SeqCst);
        crate::rp_wifi_tls::mark_wifi_session_ended();
    }
    LIVE_PLI_REQUESTED.store(false, Ordering::SeqCst);
    PHYSICAL_SESSION_ACTIVE.store(false, Ordering::SeqCst);
}

fn stop_active_physical_worker() {
    crate::airplay::stop_global_airplay_receiver();
    stop_physical_worker_keep_airplay();
    emit_native_video_event(|| NativeVideoEvent::Stopped);
}

pub fn current_live_session_gen() -> u64 {
    LIVE_SESSION_GEN.load(Ordering::SeqCst)
}

pub fn is_live_pli_requested() -> bool {
    LIVE_PLI_REQUESTED.load(Ordering::SeqCst)
}

pub fn request_live_pli() {
    LIVE_PLI_REQUESTED.store(true, Ordering::SeqCst);
}

pub fn record_live_pli_sent() {
    if let Ok(mut g) = mirror_runtime().try_lock() {
        g.pli_requests_sent = g.pli_requests_sent.saturating_add(1);
    }
}

pub fn clear_live_pli_request() {
    LIVE_PLI_REQUESTED.store(false, Ordering::SeqCst);
}

pub fn is_physical_stream_session_active() -> bool {
    PHYSICAL_SESSION_ACTIVE.load(Ordering::Relaxed)
}

pub fn update_stage_status(session_gen: u64, step: u8, title: &str, detail: &str) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    if g.phase == "starting" || g.phase == "waiting_airplay" {
        g.stage_step = step;
        g.stage_title = title.to_string();
        g.stage_detail = detail.to_string();
        if g.stage.is_empty() || g.stage == "connecting" || g.stage == "reconnecting_rsd" {
            g.stage = if step >= 4 {
                "waiting_frame".to_string()
            } else {
                "connecting".to_string()
            };
        }
        if !detail.is_empty() {
            g.note = Some(detail.to_string());
        }
    }
}

/// Tahap 251 Pilar 4: Emits structured DDI / connection progress stage (`connecting`,
/// `downloading_ddi`, `mounting_ddi`, `reconnecting_rsd`, `waiting_frame`, `streaming`)
/// so `/api/screen` and `/api/status` expose live progress to the UI overlay.
pub fn update_stage_code(
    session_gen: u64,
    stage: &str,
    progress: u8,
    title: &str,
    detail: &str,
) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    if g.phase == "starting" || g.phase == "waiting_airplay" {
        g.stage = stage.to_string();
        g.stage_progress = progress.min(100);
        g.stage_step = match stage {
            "downloading_ddi" | "mounting_ddi" => 2,
            "reconnecting_rsd" => 3,
            "waiting_frame" | "streaming" => 4,
            _ => 1,
        };
        g.stage_title = title.to_string();
        g.stage_detail = detail.to_string();
        if !detail.is_empty() {
            g.note = Some(detail.to_string());
        }
    }
}

pub fn update_live_codec_from_sps(
    session_gen: u64,
    codec_str: &str,
    hvcc: Option<&[u8]>,
    width: u32,
    height: u32,
) {
    update_live_codec_from_sps_with_trim(session_gen, codec_str, hvcc, width, height, None);
}

pub fn update_live_codec_from_sps_with_trim(
    session_gen: u64,
    codec_str: &str,
    hvcc: Option<&[u8]>,
    width: u32,
    height: u32,
    trim_override: Option<FrameTrim>,
) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let (emit_codec, emit_w, emit_h, emit_trim) = {
        let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
            return;
        }
        g.codec.ok = true;
        if !codec_str.is_empty() {
            g.codec.codec = codec_str.to_string();
        }
        if let Some(h) = hvcc {
            if !h.is_empty() {
                g.codec.description_b64 = Some(base64_encode(h));
            }
        }
        if let Some(t) = trim_override {
            g.codec.trim = t;
        }
        if width > 0 && height > 0 {
            g.codec.width = width;
            g.codec.height = height;
            let dw = width.saturating_sub(g.codec.trim.left.saturating_add(g.codec.trim.right));
            let dh = height.saturating_sub(g.codec.trim.top.saturating_add(g.codec.trim.bottom));
            if dw > 0 && dh > 0 {
                g.codec.display_width = dw;
                g.codec.display_height = dh;
            } else {
                g.codec.display_width = width;
                g.codec.display_height = height;
            }
        }
        (
            g.codec.codec.clone(),
            g.codec.width,
            g.codec.height,
            [
                g.codec.trim.top,
                g.codec.trim.left,
                g.codec.trim.bottom,
                g.codec.trim.right,
            ],
        )
    };
    emit_native_video_event(|| NativeVideoEvent::HevcConfig {
        codec: emit_codec,
        width: emit_w,
        height: emit_h,
        trim: emit_trim,
    });
}

pub fn update_live_codec_h264_avcc(
    session_gen: u64,
    codec_str: &str,
    avcc_b64: &str,
    width: u32,
    height: u32,
) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let (emit_w, emit_h) = {
        let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
            return;
        }
        g.codec.ok = true;
        g.codec.is_airplay = true;
        g.airplay_avcc_count = g.airplay_avcc_count.saturating_add(1);
        if !codec_str.is_empty() {
            g.codec.codec = codec_str.to_string();
        }
        if !avcc_b64.is_empty() {
            g.codec.description_b64 = Some(avcc_b64.to_string());
        }
        g.codec.trim = FrameTrim {
            top: 0,
            left: 0,
            bottom: 0,
            right: 0,
        };
        if width > 0 && height > 0 {
            g.codec.width = width;
            g.codec.height = height;
            g.codec.display_width = width;
            g.codec.display_height = height;
        }
        (g.codec.width, g.codec.height)
    };
    if !avcc_b64.is_empty() {
        if let Some(avcc) = decode_base64_fast(avcc_b64) {
            if !avcc.is_empty() {
                if let Ok(mut slot) = latest_airplay_avcc_slot().lock() {
                    *slot = Some((session_gen, avcc.clone(), emit_w, emit_h));
                }
                AIRPLAY_STREAM_INSTANCE_ID.fetch_add(1, Ordering::SeqCst);
                if is_native_video_sink_registered() {
                    emit_native_video_event(|| NativeVideoEvent::H264Avcc {
                        avcc,
                        width: emit_w,
                        height: emit_h,
                    });
                }
            }
        }
    }
}

/// Returns decoded raw `avcC` bytes for the current AirPlay H.264 session if cached.
pub fn current_live_h264_avcc_bytes() -> Option<Vec<u8>> {
    let b64 = {
        let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        if g.codec.ok && g.codec.is_airplay {
            g.codec.description_b64.clone()
        } else {
            None
        }
    };
    b64.and_then(|s| decode_base64_fast(&s))
        .filter(|v| !v.is_empty())
        .or_else(|| latest_airplay_avcc_snapshot().map(|(_, avcc, _, _)| avcc))
}

/// Pushes a decrypted AirPlay H.264 AVCC access unit straight into `/mirror/live` WebCodecs
/// broadcast and advances the Honest Gate (`starting` -> `running`) upon the first valid frame.
pub fn global_on_physical_h264_avcc_frame(
    session_gen: u64,
    avcc_payload: Vec<u8>,
    is_keyframe: bool,
) -> bool {
    if avcc_payload.is_empty() || LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return false;
    }
    static LAST_AIRPLAY_PTS_US: AtomicU64 = AtomicU64::new(0);
    let wall_us = now_epoch_ms().saturating_mul(1000);
    let mono_pts_us = loop {
        let prev = LAST_AIRPLAY_PTS_US.load(Ordering::Relaxed);
        let next = if wall_us > prev {
            wall_us
        } else {
            prev.saturating_add(1)
        };
        if LAST_AIRPLAY_PTS_US
            .compare_exchange_weak(prev, next, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
        {
            break next;
        }
    };
    let pushed_live = is_native_video_sink_registered();
    emit_native_video_event(move || NativeVideoEvent::H264Frame {
        avcc_payload,
        is_keyframe,
        pts_us: mono_pts_us,
    });

    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return false;
    }
    g.frames_received = g.frames_received.saturating_add(1);
    g.airplay_video_frames = g.airplay_video_frames.saturating_add(1);
    if is_keyframe {
        g.airplay_idr_count = g.airplay_idr_count.saturating_add(1);
    } else {
        g.airplay_delta_frames = g.airplay_delta_frames.saturating_add(1);
    }
    if pushed_live {
        g.live_chunks_broadcasted = g.live_chunks_broadcasted.saturating_add(1);
    }
    if g.phase == "starting" || g.phase == "waiting_airplay" || g.phase == "running" {
        if g.phase != "running" || g.stage != "streaming" || g.wait_for_first_frame {
            g.phase = "running".to_string();
            g.reconnecting = false;
            g.wait_for_first_frame = false;
            g.url = Some("/mirror.html".to_string());
            g.stage = "streaming".to_string();
            g.stage_progress = 100;
            g.stage_step = 4;
            g.stage_title = "Streaming AirPlay H.264".to_string();
            g.stage_detail = "Receiving H.264 (AirPlay) 60fps frames.".to_string();
            g.note = Some("Streaming AirPlay H.264 (60fps)".to_string());
            g.error = None;
            g.audio.screen_phase = "running".to_string();
            MIRROR_STREAM_ACTIVE.store(true, Ordering::SeqCst);
        }
        true
    } else {
        false
    }
}

pub fn global_on_airplay_decrypt_failure(session_gen: u64) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    g.airplay_decrypt_failures = g.airplay_decrypt_failures.saturating_add(1);
}

pub fn global_on_airplay_tcp_packet(session_gen: u64) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    g.airplay_tcp_packets_read = g.airplay_tcp_packets_read.saturating_add(1);
}

/// Tahap 275 Pilar 1: Immediately drops AirPlay out of stale `running` state when the last active
/// mirror TCP video socket exits while still streaming, emitting `NativeVideoEvent::Stopped`
/// so Top Bar + Canvas never hang for ~23s on a dead RTSP connection.
pub fn mark_airplay_stream_disconnected(session_gen: u64) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let should_reset = {
        let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        LIVE_SESSION_GEN.load(Ordering::SeqCst) == session_gen
            && g.airplay_active
            && g.phase == "running"
    };
    if should_reset {
        crate::airplay::record_airplay_trace(
            "mirror_tcp_disconnect",
            format!("gen={session_gen} phase=running->waiting"),
        );
        reset_airplay_to_waiting(session_gen);
    }
}

pub fn global_on_airplay_mirror_loop_state(session_gen: u64, alive: bool) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let dropped_to_zero = {
        let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
            return;
        }
        if alive {
            g.airplay_mirror_loop_count = g.airplay_mirror_loop_count.saturating_add(1);
            AIRPLAY_STREAM_INSTANCE_ID.fetch_add(1, Ordering::SeqCst);
            false
        } else {
            let was_nonzero = g.airplay_mirror_loop_count > 0;
            g.airplay_mirror_loop_count = g.airplay_mirror_loop_count.saturating_sub(1);
            was_nonzero
                && g.airplay_mirror_loop_count == 0
                && g.airplay_active
                && g.phase == "running"
        }
    };
    if dropped_to_zero {
        mark_airplay_stream_disconnected(session_gen);
    }
}

pub fn set_hybrid_hid_available(session_gen: u64, available: bool) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    g.hid_control_available = available;
    if !available && g.mirror_route == "hybrid_airplay_h264" {
        g.note = Some(
            "AirPlay H.264 view mode active (touch control unavailable; enable Developer Mode or connect USB for control)."
                .to_string(),
        );
    }
}

pub fn active_mirror_route() -> String {
    let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.mirror_route.clone()
}

pub fn is_hybrid_airplay_route() -> bool {
    let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.mirror_route == "hybrid_airplay_h264"
}

/// Returns `true` when an AirPlay session is active WITHOUT CoreDevice HID control
/// (e.g. Pure AirPlay H.264 standalone mode or fail-soft degraded Hybrid mode).
pub fn is_airplay_standalone_no_hid_active() -> bool {
    let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.airplay_active && !g.hid_control_available && !crate::hid::is_physical_hid_active()
}

/// Returns `true` whenever an AirPlay H.264 session (Standalone or Hybrid) is currently active
/// (`phase != "idle"`), used to prevent Windows Bluetooth A2DP from hijacking iOS AirPlay audio.
pub fn is_airplay_active() -> bool {
    let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.airplay_active && g.phase != "idle"
}

pub fn global_on_physical_video_frame(annex_b_au: Vec<u8>, is_keyframe: bool) {
    global_on_physical_video_frame_inner(None, annex_b_au, is_keyframe);
}

pub fn global_on_physical_video_frame_for_gen(
    session_gen: u64,
    annex_b_au: Vec<u8>,
    is_keyframe: bool,
) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    global_on_physical_video_frame_inner(Some(session_gen), annex_b_au, is_keyframe);
}

fn global_on_physical_video_frame_inner(
    expected_gen: Option<u64>,
    annex_b_au: Vec<u8>,
    is_keyframe: bool,
) {
    if annex_b_au.is_empty() {
        return;
    }
    let now_ms = now_epoch_ms();
    let trim = {
        let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sgen) = expected_gen {
            if LIVE_SESSION_GEN.load(Ordering::SeqCst) != sgen {
                return;
            }
        }
        // Invariant: Never allow a stopping CoreDevice HEVC worker to clobber an active AirPlay H.264 session.
        if g.airplay_active {
            return;
        }
        g.frames_received = g.frames_received.saturating_add(1);
        if g.phase == "starting" || g.phase == "waiting_airplay" {
            g.phase = "running".to_string();
            g.reconnecting = false;
            g.url = Some("/mirror.html".to_string());
            g.stage = "streaming".to_string();
            g.stage_progress = 100;
            g.stage_step = 4;
            g.stage_title = "Streaming live".to_string();
            g.stage_detail = "Receiving H.265/HEVC 60fps frames.".to_string();
            g.note = None;
            g.error = None;
            g.audio.screen_phase = "running".to_string();
            MIRROR_STREAM_ACTIVE.store(true, Ordering::SeqCst);
        }
        [
            g.codec.trim.top,
            g.codec.trim.left,
            g.codec.trim.bottom,
            g.codec.trim.right,
        ]
    };
    record_hevc_video_frame_telemetry(annex_b_au.len(), now_ms);
    emit_native_video_event(move || NativeVideoEvent::HevcFrame {
        annex_b: annex_b_au,
        is_keyframe,
        pts_us: now_ms.saturating_mul(1000),
        trim,
    });
}

/// Zero-JSON typed snapshot of screen status for high-frequency in-process UI timers.
#[derive(Debug, Clone)]
pub struct ScreenStatusSnapshot {
    pub phase: String,
    pub stage: String,
    pub stage_progress: i32,
    pub stage_title: String,
    pub stage_detail: String,
    pub error: String,
    pub note: String,
    pub airplay_active: bool,
    pub airplay_standalone_no_hid: bool,
}

pub fn global_screen_status_snapshot() -> ScreenStatusSnapshot {
    let now_ms = now_epoch_ms();
    let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    let in_cooldown = now_ms < g.stop_cooldown_until_ms;
    let phase = if in_cooldown {
        "idle".to_string()
    } else {
        g.phase.clone()
    };
    let airplay_active = g.airplay_active && !in_cooldown;
    ScreenStatusSnapshot {
        phase,
        stage: if in_cooldown { String::new() } else { g.stage.clone() },
        stage_progress: if in_cooldown { 0 } else { i32::from(g.stage_progress).clamp(0, 100) },
        stage_title: if in_cooldown { String::new() } else { g.stage_title.clone() },
        stage_detail: if in_cooldown { String::new() } else { g.stage_detail.clone() },
        error: if in_cooldown { String::new() } else { g.error.clone().unwrap_or_default() },
        note: g.note.clone().unwrap_or_default(),
        airplay_active,
        airplay_standalone_no_hid: airplay_active && !g.hid_control_available,
    }
}

pub fn has_ever_received_frame_for_session(session_gen: u64) -> bool {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return false;
    }
    let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.frames_received > 0
}

/// Marks transparent auto-reconnect state while keeping `phase == "running"` and
/// `LIVE_BROADCAST.active == true` so WebView2 keeps the last video frame without a gray blank flash.
pub fn set_reconnecting_state(session_gen: u64, reconnecting: bool, attempt: u32, _reason: &str) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    g.reconnecting = reconnecting;
    if reconnecting {
        // Tahap 244 Pilar 2: Keep UI reconnect note strictly compact (1-line pill) - never dump raw IO errors.
        g.note = Some(format!("Reconnecting ({attempt}/3)…"));
        g.stage_title = "Reconnecting".to_string();
        g.stage_detail = format!("Attempt {attempt}/3...");
    } else {
        g.note = None;
    }
}

pub fn global_on_physical_stream_error(session_gen: u64, err_msg: &str) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let clean_err = crate::diag_log::sanitize_ui_no_raw_udid(err_msg);
    crate::models::clear_metadata_cache(None);
    {
        let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
            return;
        }
        g.phase = "error".to_string();
        g.reconnecting = false;
        g.url = None;
        g.error = Some(clean_err.clone());
        g.note = Some(clean_err.clone());
        g.stage.clear();
        g.stage_progress = 0;
        g.stage_step = 0;
        g.stage_title = "Stream disconnected".to_string();
        g.stage_detail = clean_err;
        g.tunnel_active = false;
        g.audio.screen_phase = "error".to_string();
        MIRROR_STREAM_ACTIVE.store(false, Ordering::SeqCst);
    }
    if PHYSICAL_SESSION_ACTIVE_GEN.load(Ordering::SeqCst) == session_gen {
        PHYSICAL_SESSION_ACTIVE.store(false, Ordering::SeqCst);
    }
}

fn prepare_physical_stream_session(udid: &str, transport_label: &str) -> (String, u64, Arc<AtomicBool>) {
    stop_active_physical_worker();
    clear_latest_airplay_avcc_snapshot();
    // Tahap 250 Pilar 2: Wait up to 350 ms for the previous worker to complete `stopmediastream`
    // and close `TlsPskStream`/`rp_control` cleanly before launching a new session.
    let _ = wait_previous_physical_worker_exit(350);
    crate::physical_stream::reset_physical_session_diagnostics();
    reset_airplay_video_queue_dropped();
    reset_hevc_bitrate_telemetry();
    let new_gen = LIVE_SESSION_GEN.fetch_add(1, Ordering::SeqCst).saturating_add(1);
    let tr = if transport_label.trim().is_empty() {
        "usb"
    } else {
        transport_label.trim()
    };
    let status_json = global_start_screen_inner(Some(udid), tr, true);
    {
        let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        g.codec = CodecHeader::default();
        g.mirror_route = "coredevice_hevc".to_string();
        g.airplay_active = false;
        g.airplay_port = 0;
        g.hid_control_available = true;
        g.airplay_avcc_count = 0;
        g.airplay_video_frames = 0;
        g.airplay_idr_count = 0;
        g.airplay_delta_frames = 0;
        g.airplay_decrypt_failures = 0;
        g.airplay_tcp_packets_read = 0;
        g.airplay_mirror_loop_count = 0;
        g.live_chunks_broadcasted = 0;
        g.last_keyframe = None;
        g.frames_received = 0;
        g.reconnecting = false;
    }
    PHYSICAL_SESSION_ACTIVE_GEN.store(new_gen, Ordering::SeqCst);
    PHYSICAL_SESSION_ACTIVE.store(true, Ordering::SeqCst);
    let stop = Arc::new(AtomicBool::new(false));
    {
        let mut slot = live_worker_stop_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *slot = Some(stop.clone());
    }
    (status_json, new_gen, stop)
}

pub fn start_real_physical_usb_screen_with_transport(
    udid: &str,
    transport_label: &str,
) -> String {
    let (status_json, new_gen, stop) = prepare_physical_stream_session(udid, transport_label);
    crate::physical_stream::spawn_physical_usb_display_worker(udid.to_string(), new_gen, stop);
    status_json
}

pub fn start_real_physical_usb_screen(udid: &str) -> String {
    start_real_physical_usb_screen_with_transport(udid, "usb")
}

/// Stage 2 pure cable-free Wi-Fi worker: tries Lockdown Wi-Fi `CoreDeviceProxy` (`:62078`)
/// and `RemotePairing TLS-PSK` (`<ip>:49152` -> `CdTunnelRouter` -> 60fps H.265 + RemoteXPC HID).
pub fn start_real_physical_wifi_lockdown_screen(udid: &str, ip: &str) -> String {
    let (status_json, new_gen, stop) = prepare_physical_stream_session(udid, "wifi");
    crate::physical_stream::spawn_physical_wifi_display_worker(
        udid.to_string(),
        ip.to_string(),
        new_gen,
        stop,
    );
    status_json
}

/// Tahap 256 Pilar 3: Honest state transition back to `waiting_airplay` when iPhone sends a full
/// `TEARDOWN` (or closes the primary RTSP session), clearing stale frames & `init_keyframe` while
/// keeping RTSP port 7100 + mDNS active so the user can reconnect in 1 click from Control Center.
pub fn reset_airplay_to_waiting(session_gen: u64) {
    if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        return;
    }
    let (was_airplay_active, inst_snapshot) = {
        let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        if LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen
            || !g.airplay_active
            || g.phase == "idle"
        {
            (false, 0)
        } else {
            g.phase = "starting".to_string();
            g.url = None;
            g.reconnecting = false;
            g.wait_for_first_frame = true;
            g.last_keyframe = None;
            g.stage = "waiting_airplay".to_string();
            g.stage_progress = 20;
            g.stage_step = 2;
            g.stage_title = "Waiting for iPhone Screen Mirroring".to_string();
            g.stage_detail =
                "Open Control Center on iPhone → Screen Mirroring → select 'iPhone Link'"
                    .to_string();
            g.note = Some(g.stage_detail.clone());
            g.audio.screen_phase = "starting".to_string();
            MIRROR_STREAM_ACTIVE.store(false, Ordering::SeqCst);
            (true, AIRPLAY_STREAM_INSTANCE_ID.load(Ordering::SeqCst))
        }
    };
    if was_airplay_active {
        crate::airplay::mark_airplay_audio_inactive();
        if AIRPLAY_STREAM_INSTANCE_ID.load(Ordering::SeqCst) == inst_snapshot {
            emit_native_video_event(|| NativeVideoEvent::Stopped);
        }
    }
}

fn spawn_deferred_airplay_hid_companion(
    udid: String,
    transport_label: String,
    wifi_ip: String,
    session_gen: u64,
    stop: Arc<AtomicBool>,
) {
    let loopback_skip = std::env::var("IPHONE_LINK_TEST_LOOPBACK_ONLY")
        .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"));
    if loopback_skip {
        return;
    }
    let tr = if transport_label.trim().is_empty() {
        "wifi"
    } else {
        transport_label.trim()
    };
    let is_wifi = !tr.eq_ignore_ascii_case("usb");
    let resolved_udid = if !udid.trim().is_empty() {
        udid.trim().to_string()
    } else if is_wifi {
        crate::wifi::all_records()
            .into_iter()
            .next()
            .map(|r| r.udid)
            .unwrap_or_default()
    } else {
        String::new()
    };
    let resolved_ip = if !wifi_ip.trim().is_empty() {
        wifi_ip.trim().to_string()
    } else if !resolved_udid.is_empty() {
        crate::wifi::read_device_metadata_from_wifi_state(&resolved_udid)
            .last_ip
            .unwrap_or_default()
    } else {
        String::new()
    };
    if resolved_udid.is_empty() && is_wifi {
        return;
    }
    // Wait briefly after AirPlay first video frame so CoreDevice TLS-PSK never competes
    // with iOS AirPlay RTSP/FairPlay handshake or initial H.264 IDR keyframe delivery.
    let _ = std::thread::Builder::new()
        .name("airplay-hid-defer".into())
        .spawn(move || {
            for _ in 0..4 {
                if stop.load(Ordering::Relaxed) || LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            if stop.load(Ordering::Relaxed) || LIVE_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
                return;
            }
            crate::physical_stream::spawn_physical_hid_only_worker(
                resolved_udid,
                resolved_ip,
                is_wifi,
                session_gen,
                stop,
            );
        });
}

struct MirrorAirPlaySink {
    session_gen: u64,
    hid_spawned: AtomicBool,
    udid: String,
    transport_label: String,
    wifi_ip: String,
    advertise_mdns: bool,
    stop: Arc<AtomicBool>,
}

impl crate::airplay::AirPlaySink for MirrorAirPlaySink {
    fn on_state(&self, state: crate::airplay::AirPlayState) {
        if LIVE_SESSION_GEN.load(Ordering::SeqCst) != self.session_gen {
            return;
        }
        match state {
            crate::airplay::AirPlayState::Waiting => {
                reset_airplay_to_waiting(self.session_gen);
            }
            crate::airplay::AirPlayState::Connected => {
                // Tahap 254 FIX: Never regress stage back to `waiting_frame` when iOS opens a
                // 2nd concurrent video TCP socket while stream is already `running`!
                let already_running = mirror_runtime()
                    .lock()
                    .map(|g| g.phase == "running")
                    .unwrap_or(false);
                if !already_running {
                    update_stage_code(
                        self.session_gen,
                        "waiting_frame",
                        75,
                        "iPhone connected via AirPlay",
                        "Waiting for first H.264 frame (AirPlay)...",
                    );
                }
            }
            crate::airplay::AirPlayState::Streaming => {
                if self.advertise_mdns && !self.hid_spawned.swap(true, Ordering::SeqCst) {
                    spawn_deferred_airplay_hid_companion(
                        self.udid.clone(),
                        self.transport_label.clone(),
                        self.wifi_ip.clone(),
                        self.session_gen,
                        self.stop.clone(),
                    );
                }
            }
            crate::airplay::AirPlayState::Stopped => {}
        }
    }

    fn on_codec(&self, codec: &str, avcc_b64: &str, width: u32, height: u32) {
        update_live_codec_h264_avcc(self.session_gen, codec, avcc_b64, width, height);
    }

    fn on_frame(&self, avcc_payload: Vec<u8>, is_keyframe: bool) {
        let _ = global_on_physical_h264_avcc_frame(self.session_gen, avcc_payload, is_keyframe);
    }

    fn on_decrypt_failure(&self) {
        global_on_airplay_decrypt_failure(self.session_gen);
    }

    fn on_tcp_packet(&self, _kind: u8) {
        global_on_airplay_tcp_packet(self.session_gen);
    }

    fn on_mirror_loop_state(&self, alive: bool) {
        global_on_airplay_mirror_loop_state(self.session_gen, alive);
    }
}

struct HandoffAirPlaySink {
    target_gen: AtomicU64,
    handed_off: AtomicBool,
    hid_spawned: AtomicBool,
    hid_stop: Mutex<Option<Arc<AtomicBool>>>,
    effective_meta: Mutex<(String, String, String)>,
    udid: String,
    transport_label: String,
    wifi_ip: String,
    airplay_name: String,
    airplay_port: AtomicU32,
}

impl HandoffAirPlaySink {
    fn ensure_handoff(&self) -> u64 {
        if !self.handed_off.swap(true, Ordering::SeqCst) {
            crate::diag_log::record("airplay", "seamless_handoff_triggered coredevice->airplay");
            // 1. Prefer zero-teardown downgrade of the already-open CoreDevice tunnel into
            //    HID-only mode (sends `stopmediastream` to unlock Camera while keeping HID,
            //    keyboard, pasteboard, and file transfer 100% live with 0 ms dropout!).
            let reused_tunnel = crate::physical_stream::begin_live_tunnel_handoff_to_airplay_hid();
            let reused_hid_ready = reused_tunnel.as_ref().map(|(_, _, h)| *h).unwrap_or(false);
            if reused_tunnel.is_none() {
                stop_physical_worker_keep_airplay();
            }
            clear_latest_airplay_avcc_snapshot();
            crate::airplay::reset_airplay_audio_stats();
            reset_airplay_video_queue_dropped();
            reset_hevc_bitrate_telemetry();

            // 2. Advance generation FIRST so any in-flight CoreDevice HEVC frame is rejected before
            //    H264Avcc prewarm is enqueued (preserves strict H.264/HEVC ordering invariant).
            let new_gen = LIVE_SESSION_GEN
                .fetch_add(1, Ordering::SeqCst)
                .saturating_add(1);
            PHYSICAL_SESSION_ACTIVE_GEN.store(new_gen, Ordering::SeqCst);
            PHYSICAL_SESSION_ACTIVE.store(true, Ordering::SeqCst);

            let port = self.airplay_port.load(Ordering::Relaxed) as u16;
            let (eff_udid, eff_tr, eff_ip) = {
                let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
                let live_udid = if !self.udid.is_empty() {
                    self.udid.clone()
                } else {
                    g.udid.clone().unwrap_or_default()
                };
                let live_tr = if g.transport.eq_ignore_ascii_case("usb")
                    || g.transport.eq_ignore_ascii_case("cable")
                {
                    "usb".to_string()
                } else if self.transport_label.eq_ignore_ascii_case("usb")
                    || self.transport_label.eq_ignore_ascii_case("cable")
                {
                    "usb".to_string()
                } else {
                    "wifi".to_string()
                };
                let live_ip = if !self.wifi_ip.is_empty() {
                    self.wifi_ip.clone()
                } else if !live_udid.is_empty() {
                    crate::wifi::read_device_metadata_from_wifi_state(&live_udid)
                        .last_ip
                        .unwrap_or_default()
                } else {
                    String::new()
                };

                g.stop_cooldown_until_ms = 0;
                g.transport = live_tr.clone();
                if !live_udid.is_empty() {
                    g.udid = Some(live_udid.clone());
                }
                g.phase = "running".to_string();
                g.error = None;
                g.reconnecting = false;
                g.wait_for_first_frame = true;
                g.last_keyframe = None;
                g.mirror_route = "airplay_standalone".to_string();
                g.airplay_active = true;
                g.airplay_name = self.airplay_name.clone();
                g.airplay_port = port;
                g.hid_control_available = reused_hid_ready;
                g.airplay_avcc_count = 0;
                g.airplay_video_frames = 0;
                g.airplay_idr_count = 0;
                g.airplay_delta_frames = 0;
                g.airplay_decrypt_failures = 0;
                g.airplay_tcp_packets_read = 0;
                g.airplay_mirror_loop_count = 0;
                g.stage = "waiting_frame".to_string();
                g.stage_progress = 80;
                g.stage_step = 3;
                g.stage_title = "Switching to AirPlay...".to_string();
                g.stage_detail = "Receiving AirPlay H.264 stream...".to_string();
                g.audio.screen_transport = live_tr.clone();
                g.audio.screen_phase = "running".to_string();
                g.codec = CodecHeader {
                    ok: true,
                    codec: "avc1.640028".to_string(),
                    description_b64: None,
                    width: crate::airplay::info::DISPLAY_SIZE.0,
                    height: crate::airplay::info::DISPLAY_SIZE.1,
                    display_width: crate::airplay::info::DISPLAY_SIZE.0,
                    display_height: crate::airplay::info::DISPLAY_SIZE.1,
                    fps: 60,
                    trim: FrameTrim {
                        top: 0,
                        left: 0,
                        bottom: 0,
                        right: 0,
                    },
                    is_airplay: true,
                };
                (live_udid, live_tr, live_ip)
            };
            if let Ok(mut meta) = self.effective_meta.lock() {
                *meta = (eff_udid, eff_tr, eff_ip);
            }

            // 3. Prewarm hardware H.264 MFT AFTER airplay_active + new_gen are committed.
            if is_native_video_sink_registered() {
                emit_native_video_event(|| NativeVideoEvent::H264Avcc {
                    avcc: Vec::new(),
                    width: 0,
                    height: 0,
                });
            }

            let stop = if let Some((owner_token, reused_stop, _)) = reused_tunnel {
                crate::physical_stream::commit_live_tunnel_handoff_to_airplay_hid(
                    owner_token,
                    new_gen,
                );
                self.hid_spawned.store(true, Ordering::SeqCst);
                reused_stop
            } else {
                Arc::new(AtomicBool::new(false))
            };
            {
                let mut slot = live_worker_stop_slot()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *slot = Some(stop.clone());
            }
            if let Ok(mut hs) = self.hid_stop.lock() {
                *hs = Some(stop);
            }
            self.target_gen.store(new_gen, Ordering::SeqCst);
            return new_gen;
        }
        // Wait briefly if another thread is finishing the one-time handoff setup
        for _ in 0..50 {
            let g = self.target_gen.load(Ordering::SeqCst);
            if g != 0 {
                return g;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        self.target_gen.load(Ordering::SeqCst)
    }
}

impl crate::airplay::AirPlaySink for HandoffAirPlaySink {
    fn on_state(&self, state: crate::airplay::AirPlayState) {
        match state {
            crate::airplay::AirPlayState::Connected => {
                let gen = self.ensure_handoff();
                if gen != 0 && LIVE_SESSION_GEN.load(Ordering::SeqCst) == gen {
                    let already_streaming = mirror_runtime()
                        .lock()
                        .map(|g| g.airplay_video_frames > 0 && g.phase == "running")
                        .unwrap_or(false);
                    if !already_streaming {
                        update_stage_code(
                            gen,
                            "waiting_frame",
                            80,
                            "iPhone connected via AirPlay",
                            "Waiting for first AirPlay H.264 frame...",
                        );
                    }
                }
            }
            crate::airplay::AirPlayState::Waiting => {
                let gen = self.target_gen.load(Ordering::SeqCst);
                if gen != 0 && LIVE_SESSION_GEN.load(Ordering::SeqCst) == gen {
                    if !crate::physical_stream::is_physical_hid_active() {
                        self.hid_spawned.store(false, Ordering::SeqCst);
                    }
                    reset_airplay_to_waiting(gen);
                }
            }
            crate::airplay::AirPlayState::Streaming => {
                let gen = {
                    let g = self.target_gen.load(Ordering::Acquire);
                    if g != 0 { g } else { self.ensure_handoff() }
                };
                if gen != 0
                    && LIVE_SESSION_GEN.load(Ordering::SeqCst) == gen
                    && !self.hid_spawned.swap(true, Ordering::SeqCst)
                {
                    let (eff_udid, eff_tr, eff_ip) = self
                        .effective_meta
                        .lock()
                        .map(|m| m.clone())
                        .unwrap_or_else(|_| {
                            (
                                self.udid.clone(),
                                self.transport_label.clone(),
                                self.wifi_ip.clone(),
                            )
                        });
                    if let Some(stop) = self.hid_stop.lock().ok().and_then(|g| g.clone()) {
                        spawn_deferred_airplay_hid_companion(
                            eff_udid,
                            eff_tr,
                            eff_ip,
                            gen,
                            stop,
                        );
                    }
                }
            }
            crate::airplay::AirPlayState::Stopped => {}
        }
    }

    fn on_codec(&self, codec: &str, avcc_b64: &str, width: u32, height: u32) {
        let gen = self.ensure_handoff();
        if gen != 0 {
            update_live_codec_h264_avcc(gen, codec, avcc_b64, width, height);
        }
    }

    fn on_frame(&self, avcc_payload: Vec<u8>, is_keyframe: bool) {
        let gen = self.target_gen.load(Ordering::Acquire);
        let gen = if gen != 0 { gen } else { self.ensure_handoff() };
        if gen != 0 {
            let _ = global_on_physical_h264_avcc_frame(gen, avcc_payload, is_keyframe);
        }
    }

    fn on_decrypt_failure(&self) {
        let gen = self.target_gen.load(Ordering::Acquire);
        if gen != 0 {
            global_on_airplay_decrypt_failure(gen);
        }
    }

    fn on_tcp_packet(&self, _kind: u8) {
        let gen = self.target_gen.load(Ordering::Acquire);
        if gen != 0 {
            global_on_airplay_tcp_packet(gen);
        }
    }

    fn on_mirror_loop_state(&self, alive: bool) {
        let gen = self.target_gen.load(Ordering::Acquire);
        if gen != 0 {
            global_on_airplay_mirror_loop_state(gen, alive);
        }
    }
}

/// Starts the AirPlay receiver + mDNS advertisement in standby WHILE keeping the live CoreDevice
/// video and touch session 100% active and controllable on PC. The moment the user clicks
/// `"iPhone Link"` inside Control Center from PC, `HandoffAirPlaySink` atomically hands off
/// from CoreDevice HEVC to AirPlay H.264 + HID-only companion.
pub fn start_airplay_handoff_standby(
    udid: Option<&str>,
    transport_label: &str,
    wifi_ip: Option<&str>,
) -> Result<(u16, String), String> {
    // Always construct a fresh HandoffAirPlaySink and AirPlayServer so any prior stalled
    // or half-handed-off attempt is cleanly replaced and mDNS immediately re-bursts on LAN.
    let udid_s = udid.unwrap_or("").trim().to_string();
    let tr_s = transport_label.trim().to_string();
    let ip_s = wifi_ip.unwrap_or("").trim().to_string();
    let sink = Arc::new(HandoffAirPlaySink {
        target_gen: AtomicU64::new(0),
        handed_off: AtomicBool::new(false),
        hid_spawned: AtomicBool::new(false),
        hid_stop: Mutex::new(None),
        effective_meta: Mutex::new((udid_s.clone(), tr_s.clone(), ip_s.clone())),
        udid: udid_s,
        transport_label: tr_s,
        wifi_ip: ip_s,
        airplay_name: crate::airplay::DEFAULT_RECEIVER_NAME.to_string(),
        airplay_port: AtomicU32::new(0),
    });
    let (port, name) = crate::airplay::start_global_airplay_receiver_with_peer_hint(
        Some(crate::airplay::DEFAULT_RECEIVER_NAME),
        None,
        sink.clone(),
        true,
        wifi_ip,
    )?;
    sink.airplay_port.store(u32::from(port), Ordering::Relaxed);
    crate::diag_log::record(
        "airplay",
        &format!("start_airplay_handoff_standby port={port} (coredevice stays controllable)"),
    );
    Ok((port, name))
}

/// Cancels background AirPlay handoff standby without disturbing an active CoreDevice session.
pub fn cancel_airplay_handoff_standby() {
    if !is_airplay_active() {
        crate::airplay::stop_global_airplay_receiver();
    }
}

/// Instantly switches an active AirPlay session back to CoreDevice HEVC (`Auto` mode) by
/// tearing down the AirPlay RTSP server (releasing iOS audio back to iPhone speaker immediately)
/// and resuming `DisplayService` over the ALREADY-OPEN CoreDevice HID tunnel (~250 ms, 0 ms HID
/// dropout, 0 Virtual Camera disconnect). Returns `None` if no reusable CoreDevice tunnel is live.
pub fn switch_airplay_to_coredevice_seamless() -> Option<String> {
    if !crate::physical_stream::can_resume_live_tunnel_display() {
        return None;
    }
    crate::airplay::stop_global_airplay_receiver();
    let (owner_token, reused_stop, is_wifi) =
        crate::physical_stream::begin_live_tunnel_handoff_to_display()?;
    clear_latest_airplay_avcc_snapshot();
    reset_airplay_video_queue_dropped();
    reset_hevc_bitrate_telemetry();

    let new_gen = LIVE_SESSION_GEN
        .fetch_add(1, Ordering::SeqCst)
        .saturating_add(1);
    PHYSICAL_SESSION_ACTIVE_GEN.store(new_gen, Ordering::SeqCst);
    PHYSICAL_SESSION_ACTIVE.store(true, Ordering::SeqCst);

    let status_json = {
        let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        g.stop_cooldown_until_ms = 0;
        g.transport = if is_wifi { "wifi".to_string() } else { "usb".to_string() };
        g.phase = "running".to_string();
        g.error = None;
        g.reconnecting = false;
        g.wait_for_first_frame = true;
        g.tunnel_active = true;
        g.frames_received = 0;
        g.last_keyframe = None;
        g.mirror_route = "coredevice_hevc".to_string();
        g.airplay_active = false;
        g.airplay_port = 0;
        g.hid_control_available = true;
        g.airplay_avcc_count = 0;
        g.airplay_video_frames = 0;
        g.airplay_idr_count = 0;
        g.airplay_delta_frames = 0;
        g.airplay_decrypt_failures = 0;
        g.airplay_tcp_packets_read = 0;
        g.airplay_mirror_loop_count = 0;
        g.live_chunks_broadcasted = 0;
        g.stage = "connecting".to_string();
        g.stage_progress = 75;
        g.stage_step = 4;
        g.stage_title = "Switching to Auto...".to_string();
        g.stage_detail = "Resuming H.265/HEVC stream (iPhone audio active)...".to_string();
        g.note = None;
        g.audio.screen_transport = g.transport.clone();
        g.audio.screen_phase = "running".to_string();
        g.codec = CodecHeader::default();
        g.screen_status_json(now_epoch_ms())
    };
    {
        let mut slot = live_worker_stop_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *slot = Some(reused_stop);
    }
    crate::physical_stream::commit_live_tunnel_handoff_to_display(owner_token, new_gen);
    crate::diag_log::record("airplay", "seamless_handoff_triggered airplay->coredevice");
    Some(status_json)
}

/// Starts a native Pure-Rust AirPlay H.264 receiver session (`hybrid_airplay_h264` for iOS 17.4–26.x
/// or `airplay_standalone` for iOS <= 17.3 / PC fallback without HEVC).
///
/// When `hybrid_hid == true`, spawns a strictly fail-soft CoreDevice `gate_only` HID background
/// worker alongside AirPlay so touch/keyboard work without ever risking AirPlay video delivery.
pub fn start_airplay_mirror_session(
    udid: Option<&str>,
    _hybrid_hid: bool,
    transport_label: &str,
    wifi_ip: Option<&str>,
    bind_port: Option<u16>,
    advertise_mdns: bool,
) -> Result<String, String> {
    // Tahap 293 Opsi 2: iOS < 27 runs strictly as pure AirPlay Standalone (View & Audio Only)
    // with zero unverified `gate_only` background USB/Wi-Fi workers.
    let effective_hybrid_hid = false;
    stop_active_physical_worker();
    clear_latest_airplay_avcc_snapshot();
    let _ = wait_previous_physical_worker_exit(350);
    crate::physical_stream::reset_physical_session_diagnostics();
    crate::airplay::reset_airplay_trace();
    crate::airplay::reset_airplay_audio_stats();
    reset_airplay_video_queue_dropped();
    reset_hevc_bitrate_telemetry();
    crate::diag_log::record("airplay", "start_airplay_mirror_session (airplay_standalone)");
    crate::airplay::record_airplay_trace(
        "session_start",
        format!("hybrid_hid={effective_hybrid_hid}"),
    );

    let new_gen = LIVE_SESSION_GEN.fetch_add(1, Ordering::SeqCst).saturating_add(1);
    let tr = if transport_label.trim().is_empty() {
        "wifi"
    } else {
        transport_label.trim()
    };

    PHYSICAL_SESSION_ACTIVE_GEN.store(new_gen, Ordering::SeqCst);
    PHYSICAL_SESSION_ACTIVE.store(true, Ordering::SeqCst);

    let stop = Arc::new(AtomicBool::new(false));
    {
        let mut slot = live_worker_stop_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *slot = Some(stop.clone());
    }

    let sink: Arc<dyn crate::airplay::AirPlaySink> = Arc::new(MirrorAirPlaySink {
        session_gen: new_gen,
        hid_spawned: AtomicBool::new(false),
        udid: udid.unwrap_or("").trim().to_string(),
        transport_label: tr.to_string(),
        wifi_ip: wifi_ip.unwrap_or("").trim().to_string(),
        advertise_mdns,
        stop,
    });
    let (port, airplay_name) = crate::airplay::start_global_airplay_receiver_with_peer_hint(
        Some(crate::airplay::DEFAULT_RECEIVER_NAME),
        bind_port,
        sink,
        advertise_mdns,
        wifi_ip,
    )?;

    let route_str = "airplay_standalone";

    let status_json = {
        let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
        g.stop_cooldown_until_ms = 0;
        g.transport = tr.to_string();
        g.udid = udid.map(|s| s.to_string());
        g.phase = "starting".to_string();
        g.url = None;
        g.error = None;
        g.reconnecting = false;
        g.wait_for_first_frame = true;
        g.tunnel_active = effective_hybrid_hid;
        g.frames_received = 0;
        g.last_keyframe = None;
        g.mirror_route = route_str.to_string();
        g.airplay_active = true;
        g.airplay_name = airplay_name;
        g.airplay_port = port;
        g.hid_control_available = effective_hybrid_hid;
        g.airplay_avcc_count = 0;
        g.airplay_video_frames = 0;
        g.airplay_idr_count = 0;
        g.airplay_delta_frames = 0;
        g.airplay_decrypt_failures = 0;
        g.airplay_tcp_packets_read = 0;
        g.airplay_mirror_loop_count = 0;
        g.live_chunks_broadcasted = 0;
        g.stage = "waiting_airplay".to_string();
        g.stage_progress = 20;
        g.stage_step = 2;
        g.stage_title = "Waiting for iPhone Screen Mirroring".to_string();
        g.stage_detail =
            "Open Control Center on iPhone → Screen Mirroring → select 'iPhone Link'".to_string();
        g.note = Some(g.stage_detail.clone());
        g.audio.screen_transport = tr.to_string();
        g.audio.screen_phase = "starting".to_string();
        g.codec = CodecHeader {
            ok: true,
            codec: "avc1.640028".to_string(),
            description_b64: None,
            width: crate::airplay::info::DISPLAY_SIZE.0,
            height: crate::airplay::info::DISPLAY_SIZE.1,
            display_width: crate::airplay::info::DISPLAY_SIZE.0,
            display_height: crate::airplay::info::DISPLAY_SIZE.1,
            fps: 60,
            trim: FrameTrim {
                top: 0,
                left: 0,
                bottom: 0,
                right: 0,
            },
            is_airplay: true,
        };
        MIRROR_STREAM_ACTIVE.store(false, Ordering::SeqCst);
        g.screen_status_json(now_epoch_ms())
    };

    Ok(status_json)
}

pub fn mirror_runtime() -> &'static Mutex<MirrorRuntimeState> {
    MIRROR_RUNTIME_STATE.get_or_init(|| Mutex::new(MirrorRuntimeState::default()))
}

pub fn is_mirror_streaming_fast() -> bool {
    MIRROR_STREAM_ACTIVE.load(Ordering::Relaxed)
}

/// Returns `"idle"`, `"starting"`, `"waiting_airplay"`, `"running"`, or `"error"`.
pub fn current_screen_phase() -> String {
    mirror_runtime()
        .lock()
        .map(|g| g.phase.clone())
        .unwrap_or_else(|_| "idle".to_string())
}

/// Returns `true` when mirroring is currently active OR negotiating/starting (`Zero-Poll` guard).
pub fn is_mirror_starting_or_running_fast() -> bool {
    if MIRROR_STREAM_ACTIVE.load(Ordering::Relaxed) {
        return true;
    }
    mirror_runtime()
        .lock()
        .map(|g| g.phase == "running" || g.phase == "starting")
        .unwrap_or(false)
}

pub fn active_orientation_fast() -> u32 {
    MIRROR_ACTIVE_ORIENTATION.load(Ordering::Relaxed)
}

/// Starts or prepares an in-process screen mirroring session.
/// When `honest_gate == true`, transitions cleanly to `"starting"` (`url = null`) and only
/// advances to `"running"` (`url = "/mirror.html"`) once `global_on_first_valid_frame` receives a real frame.
pub fn global_start_screen(
    udid: Option<&str>,
    transport: &str,
    honest_gate: bool,
) -> String {
    stop_active_physical_worker();
    LIVE_SESSION_GEN.fetch_add(1, Ordering::SeqCst);
    global_start_screen_inner(udid, transport, honest_gate)
}

fn global_start_screen_inner(
    udid: Option<&str>,
    transport: &str,
    honest_gate: bool,
) -> String {
    let norm_transport = if transport.eq_ignore_ascii_case("wifi") {
        "wifi"
    } else if transport.eq_ignore_ascii_case("usb") {
        "usb"
    } else {
        "cable"
    };
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.stop_cooldown_until_ms = 0;
    g.transport = norm_transport.to_string();
    g.udid = udid.map(|s| s.to_string());
    g.error = None;
    g.wait_for_first_frame = honest_gate;
    g.tunnel_active = true;
    g.audio.screen_transport = norm_transport.to_string();

    if honest_gate {
        g.phase = "starting".to_string();
        g.url = None;
        g.frames_received = 0;
        g.stage = "connecting".to_string();
        g.stage_progress = 5;
        g.stage_step = 4;
        g.stage_title = "Starting stream".to_string();
        g.stage_detail = "Waiting for first H.265/HEVC 60fps frame...".to_string();
        g.note = Some("Waiting for first video frame...".to_string());
        g.audio.screen_phase = "starting".to_string();
        MIRROR_STREAM_ACTIVE.store(false, Ordering::SeqCst);
    } else {
        g.phase = "running".to_string();
        g.url = Some("/mirror.html".to_string());
        g.stage = "streaming".to_string();
        g.stage_progress = 100;
        g.stage_step = 4;
        g.stage_title = "Streaming".to_string();
        g.stage_detail = "Receiving H.265/HEVC 60fps frames.".to_string();
        g.note = None;
        g.audio.screen_phase = "running".to_string();
        MIRROR_STREAM_ACTIVE.store(true, Ordering::SeqCst);
    }
    g.screen_status_json(now_epoch_ms())
}

/// Converts a Wi-Fi `ConnectionTerminatedError` (or tunnel termination on iOS 27.0.1) into an
/// actionable bilingual error status instead of leaving the UI stuck in `"starting"`.
pub fn global_on_wifi_coredevice_error(raw_err: &str, lang_is_en: bool) -> String {
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    let is_term = raw_err.contains("ConnectionTerminated")
        || raw_err.contains("terminated")
        || raw_err.contains("27.0.1");
    let diag = if is_term {
        if lang_is_en {
            WIFI_COREDEVICE_IOS27_DIAGNOSTIC_EN.to_string()
        } else {
            WIFI_COREDEVICE_IOS27_DIAGNOSTIC_ID.to_string()
        }
    } else if lang_is_en {
        format!(
            "CoreDevice Wi-Fi connection failed: {}. Ensure your iPhone is unlocked on the same Wi-Fi.",
            device_error(raw_err)
        )
    } else {
        format!(
            "Koneksi CoreDevice Wi-Fi gagal: {}. Pastikan iPhone menyala dan terhubung ke Wi-Fi yang sama dengan PC.",
            device_error(raw_err)
        )
    };
    g.stop_cooldown_until_ms = 0;
    g.phase = "error".to_string();
    g.url = None;
    g.error = Some(diag);
    g.tunnel_active = false;
    g.tunnel_reset_count = g.tunnel_reset_count.saturating_add(1);
    g.audio.screen_phase = "error".to_string();
    MIRROR_STREAM_ACTIVE.store(false, Ordering::SeqCst);
    g.screen_status_json(now_epoch_ms())
}

/// Cleanly stops mirroring:
/// 1. Transitions atomically to `phase = "idle"` with a `5s` stop cooldown.
/// 2. Restores 4 bars (`~25%`, `0x006F`) ONLY if `is_stealth_dim_active()` was `true` (0 signals otherwise).
/// 3. Stops audio & resets speaker mute state.
pub fn global_set_screen_error(udid: Option<&str>, transport: &str, err_msg: &str) -> String {
    stop_active_physical_worker();
    LIVE_SESSION_GEN.fetch_add(1, Ordering::SeqCst);
    let clean_err = crate::diag_log::sanitize_ui_no_raw_udid(err_msg);
    let now_ms = now_epoch_ms();
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.stop_cooldown_until_ms = 0;
    g.transport = if transport.eq_ignore_ascii_case("wifi") {
        "wifi".to_string()
    } else {
        "usb".to_string()
    };
    g.udid = udid.map(|s| s.to_string());
    g.phase = "error".to_string();
    g.url = None;
    g.error = Some(clean_err.clone());
    g.note = Some(clean_err.clone());
    g.stage_step = 0;
    g.stage_title = "Connection failed".to_string();
    g.stage_detail = clean_err;
    g.tunnel_active = false;
    g.audio.screen_phase = "error".to_string();
    MIRROR_STREAM_ACTIVE.store(false, Ordering::SeqCst);
    g.screen_status_json(now_ms)
}

/// 4. Resets userspace tunnel cleanly so `Cable -> Stop -> Wi-Fi -> Stop -> Cable` never collides.
pub fn global_stop_screen() -> StopScreenOutcome {
    stop_active_physical_worker();
    clear_latest_airplay_avcc_snapshot();
    reset_hevc_bitrate_telemetry();
    LIVE_SESSION_GEN.fetch_add(1, Ordering::SeqCst);

    let mut stealth_restored = false;
    let mut restored_steps = 0usize;

    if hid::is_stealth_dim_active() {
        let br = hid::set_iphone_physical_brightness(
            "restore",
            hid::STEALTH_RESTORE_DEFAULT_STEPS,
            false,
        );
        stealth_restored = !br.skipped && !br.stealth;
        restored_steps = br.steps;
    }

    let now_ms = now_epoch_ms();
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.phase = "idle".to_string();
    g.udid = None;
    g.url = None;
    g.error = None;
    g.note = Some("Mirroring stopped.".to_string());
    g.stage.clear();
    g.stage_progress = 0;
    g.stage_step = 0;
    g.stage_title.clear();
    g.stage_detail.clear();
    g.stop_cooldown_until_ms = now_ms.saturating_add(STOP_COOLDOWN_MS);
    g.tunnel_active = false;
    g.tunnel_reset_count = g.tunnel_reset_count.saturating_add(1);
    g.mirror_route = "coredevice_hevc".to_string();
    g.airplay_active = false;
    g.airplay_port = 0;
    g.hid_control_available = true;
    g.airplay_avcc_count = 0;
    g.airplay_video_frames = 0;
    g.airplay_idr_count = 0;
    g.airplay_delta_frames = 0;
    g.airplay_decrypt_failures = 0;
    g.airplay_tcp_packets_read = 0;
    g.airplay_mirror_loop_count = 0;
    g.live_chunks_broadcasted = 0;
    g.codec.is_airplay = false;
    g.audio.stop();
    g.audio.screen_phase = "idle".to_string();
    crate::airplay::mark_airplay_audio_inactive();
    MIRROR_STREAM_ACTIVE.store(false, Ordering::SeqCst);

    StopScreenOutcome {
        json: g.screen_status_json(now_ms),
        stealth_restored,
        restored_steps,
        tunnel_reset_count: g.tunnel_reset_count,
    }
}

/// Triggers an immediate RTCP PLI+FIR keyframe request (used by `/api/screen/restart` and `/mirror/pli`).
pub fn global_request_keyframe_pli() -> String {
    LIVE_PLI_REQUESTED.store(true, Ordering::SeqCst);
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.pli_requests_sent = g.pli_requests_sent.saturating_add(1);
    g.fir_seq = g.fir_seq.wrapping_add(1);
    let count = g.pli_requests_sent;
    let fir = g.fir_seq;
    let phase = g.phase.clone();
    format!(
        r#"{{"ok":true,"phase":"{}","status":"restarted","pliSent":true,"pliCount":{},"firSeq":{}}}"#,
        escape_json(&phase),
        count,
        fir
    )
}

pub fn global_screen_status_json() -> String {
    let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.screen_status_json(now_epoch_ms())
}

pub fn global_codec_json() -> String {
    let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.codec.to_json_string()
}

pub fn global_apply_orientation(
    angle_deg: Option<u32>,
    auto_rotate: Option<bool>,
    action: Option<&str>,
    now_ms: Option<u64>,
) -> (u32, String) {
    let ts = now_ms.unwrap_or_else(now_epoch_ms);
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ar) = auto_rotate {
        g.auto_rotate.set_enabled(ar);
    }
    if let Some(act) = action {
        match act.trim().to_ascii_lowercase().as_str() {
            "home" => {
                g.auto_rotate.notify_home_button(ts);
            }
            "recent" | "switcher" | "appswitcher" => {
                g.auto_rotate.notify_recent_apps(ts);
            }
            _ => {
                if let Some(deg) = angle_deg {
                    g.auto_rotate.apply_manual_rotation(deg, ts);
                }
            }
        }
    } else if let Some(deg) = angle_deg {
        g.auto_rotate.apply_manual_rotation(deg, ts);
    }

    let deg = g.auto_rotate.current_orientation_deg;
    let is_land = g.auto_rotate.is_landscape;
    let ar_on = g.auto_rotate.auto_rotate_enabled;
    let reason = g.auto_rotate.last_transition_reason;
    let cooldown_ms = g.auto_rotate.manual_override_until_ms.saturating_sub(ts);
    drop(g);

    MIRROR_ACTIVE_ORIENTATION.store(deg, Ordering::SeqCst);
    hid::set_active_rotation_deg(deg);
    LIVE_PLI_REQUESTED.store(true, Ordering::SeqCst);
    let json = format!(
        r#"{{"ok":true,"orientation":{},"isLandscape":{},"autoRotate":{},"cooldownRemainingMs":{},"reason":"{}"}}"#,
        deg,
        is_land,
        ar_on,
        cooldown_ms,
        escape_json(reason)
    );
    (deg, json)
}

pub fn global_configure_audio(
    audio_out: Option<&str>,
    volume: Option<i64>,
    muted: Option<bool>,
    buffer_preset: Option<&str>,
    lip_sync: Option<bool>,
    active_override: Option<bool>,
) -> String {
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.audio
        .configure(audio_out, volume, muted, buffer_preset, lip_sync, active_override);
    g.audio.status_json()
}

pub fn global_audio_status_json() -> String {
    let g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    g.audio.status_json()
}

/// Probes WASAPI Shared-Mode engine (forwarding `iphone_link_audio::wasapi_output`).
pub fn probe_native_audio_wasapi() -> iphone_link_audio::WasapiProbeReport {
    probe_wasapi_shared_engine()
}

/// Clears global mirror runtime state cleanly for isolated unit tests.
pub fn global_reset_mirror_runtime_for_test() {
    stop_active_physical_worker();
    clear_latest_airplay_avcc_snapshot();
    crate::physical_stream::reset_physical_session_diagnostics();
    reset_hevc_bitrate_telemetry();
    LIVE_SESSION_GEN.fetch_add(1, Ordering::SeqCst);
    let mut g = mirror_runtime().lock().unwrap_or_else(|e| e.into_inner());
    *g = MirrorRuntimeState::default();
    MIRROR_STREAM_ACTIVE.store(false, Ordering::SeqCst);
    MIRROR_ACTIVE_ORIENTATION.store(0, Ordering::SeqCst);
}

