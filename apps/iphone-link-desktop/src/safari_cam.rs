//! 100% Wireless Safari LAN Camera + Studio Microphone server (`https://<pc-lan-ip>:8766/cam?t=<token>`).
//!
//! Architecture:
//! - Video channel (`/ws` or HTTP/1.1 Keep-Alive `POST /push`):
//!   iPhone Safari blits `<video>` onto a GPU-backed 16:9 canvas (eliminating WebKit's raw-sensor
//!   90-degree sideways `VideoFrame(video)` bug and applying automatic gravity orientation), wraps
//!   the GPU surface zero-copy into `VideoFrame(canvas)`, encodes hardware H.264 via Apple
//!   VideoToolbox (`VideoEncoder` Annex-B), and Windows decodes via `LiveMfVideoDecoder` directly
//!   into 1:1 NV12 `VirtualCameraHost`.
//! - Dedicated Audio channel (`/ws-audio` or `POST /push-audio`):
//!   Completely isolated from video traffic! Captures 48 kHz mono voice via an off-main-thread
//!   `AudioWorkletNode` in 20 ms frames and feeds a 60 ms jitter-buffered WinMM pacer thread
//!   targeting `CABLE Input` (VB-Cable) -> `CABLE Output` in Google Meet / Zoom / Discord.
//! - Supports **Audio-Only (Mic Only)** mode (camera hardware completely off, near-zero heat).

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iphone_link_apple::app_paths;
use iphone_link_video::d3d11_context::LiveD3d11Gpu;
use iphone_link_video::mf_decoder::{LiveMfVideoDecoder, VideoCodecKind};
use iphone_link_video::vcam_host::parse_vcam_resolution_preset;
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

pub const SAFARI_CAM_HTTPS_PORT: u16 = 8766;
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const WS_MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const PKT_H264_KEYFRAME: u8 = 0x01;
const PKT_H264_DELTA: u8 = 0x02;
const PKT_JPEG_FALLBACK: u8 = 0x03;
const PKT_AUDIO_PCM: u8 = 0x04;
const PKT_PC_AUDIO_PCM: u8 = 0x05;

#[derive(Debug, Clone)]
pub struct SafariCamStatus {
    pub running: bool,
    pub connected: bool,
    pub video_live: bool,
    pub mic_live: bool,
    pub mic_level_pct: u32,
    pub virtual_cable_name: String,
    pub cam_url: String,
    pub setup_url: String,
    pub cert_url: String,
    pub live_width: u32,
    pub live_height: u32,
    pub live_fps: u32,
    pub codec_label: String,
    pub preset: String,
    pub last_error: String,
}

impl Default for SafariCamStatus {
    fn default() -> Self {
        Self {
            running: false,
            connected: false,
            video_live: false,
            mic_live: false,
            mic_level_pct: 0,
            virtual_cable_name: String::new(),
            cam_url: String::new(),
            setup_url: String::new(),
            cert_url: String::new(),
            live_width: 0,
            live_height: 0,
            live_fps: 0,
            codec_label: String::new(),
            preset: "1080p30".to_string(),
            last_error: String::new(),
        }
    }
}

struct EncodedCamPacket {
    kind: u8,
    mirror_x: bool,
    rot_deg: u16,
    payload: Vec<u8>,
}

struct SharedCamState {
    stop_flag: AtomicBool,
    connected: AtomicBool,
    last_video_epoch_ms: AtomicU64,
    last_mic_epoch_ms: AtomicU64,
    active_video_session_id: AtomicU64,
    active_audio_session_id: AtomicU64,
    active_pc_audio_session_id: AtomicU64,
    config_gen: AtomicU64,
    keyframe_requested: AtomicBool,
    target_w: AtomicU32,
    target_h: AtomicU32,
    target_fps: AtomicU32,
    live_w: AtomicU32,
    live_h: AtomicU32,
    live_fps: AtomicU32,
    mic_level_pct: AtomicU32,
    codec_label: Mutex<String>,
    preset: Mutex<String>,
    token: String,
    cam_url: String,
    setup_url: String,
    cert_url: String,
    last_error: Mutex<String>,
    virtual_cable_name: Mutex<String>,
    audio_sink: Mutex<Option<iphone_link_apple::airplay::VirtualCableAudioSink>>,
    pc_audio_ring: Mutex<VecDeque<(u64, Vec<u8>)>>,
    pc_audio_cv: Condvar,
    pc_audio_seq: AtomicU64,
    pc_audio_listeners: AtomicU32,
    airplay_muted_by_guard: AtomicBool,
    loopback_capturer: Mutex<Option<iphone_link_audio::WasapiLoopbackCapturer>>,
    decode_tx: Mutex<Option<SyncSender<EncodedCamPacket>>>,
}

struct PcAudioListenerGuard {
    state: Arc<SharedCamState>,
}

impl PcAudioListenerGuard {
    fn acquire(state: Arc<SharedCamState>) -> Self {
        let prev = state.pc_audio_listeners.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            if !iphone_link_apple::airplay::is_airplay_audio_muted() {
                iphone_link_apple::airplay::set_airplay_audio_muted(true);
                state.airplay_muted_by_guard.store(true, Ordering::Release);
            }
            state.start_pc_audio_loopback();
        }
        Self { state }
    }
}

impl Drop for PcAudioListenerGuard {
    fn drop(&mut self) {
        let prev = self.state.pc_audio_listeners.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            if let Ok(mut g) = self.state.loopback_capturer.lock() {
                if let Some(mut cap) = g.take() {
                    cap.stop();
                }
            }
            if self
                .state
                .airplay_muted_by_guard
                .swap(false, Ordering::AcqRel)
            {
                iphone_link_apple::airplay::set_airplay_audio_muted(false);
            }
        }
    }
}

impl SharedCamState {
    fn config_json(&self) -> String {
        let w = self.target_w.load(Ordering::Acquire);
        let h = self.target_h.load(Ordering::Acquire);
        let fps = self.target_fps.load(Ordering::Acquire);
        let gen = self.config_gen.load(Ordering::Acquire);
        let kr = if self.keyframe_requested.swap(false, Ordering::AcqRel) {
            1
        } else {
            0
        };
        let airplay_hijack = iphone_link_apple::airplay::get_airplay_audio_snapshot().active;
        let lb_mode = iphone_link_audio::wasapi_output::last_loopback_diag();
        format!(
            r#"{{"cmd":"config","w":{w},"h":{h},"fps":{fps},"gen":{gen},"kr":{kr},"airplayAudioHijack":{airplay_hijack},"loopbackMode":"{lb_mode}"}}"#
        )
    }

    fn enqueue_video_packet(&self, pkt: EncodedCamPacket) {
        self.connected.store(true, Ordering::Release);
        self.last_video_epoch_ms
            .store(unix_now_ms(), Ordering::Release);
        if let Ok(g) = self.decode_tx.lock() {
            if let Some(ref tx) = *g {
                match tx.try_send(pkt) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full(p)) => {
                        if p.kind == PKT_H264_KEYFRAME || p.kind == PKT_H264_DELTA {
                            self.keyframe_requested.store(true, Ordering::Release);
                        }
                    }
                    Err(mpsc::TrySendError::Disconnected(_)) => {}
                }
            }
        }
    }

    fn push_audio_packet(&self, raw: &[u8]) {
        // Payload: [kind=0x04][flags][sample_rate_u32_be][mono i16 LE PCM samples...]
        if raw.len() < 8 {
            return;
        }
        let sample_rate = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]).clamp(8000, 96000);
        let pcm_bytes = &raw[6..];
        let count = pcm_bytes.len() / 2;
        if count == 0 {
            return;
        }
        let mut samples = Vec::with_capacity(count);
        for chunk in pcm_bytes.chunks_exact(2) {
            samples.push(i16::from_le_bytes([chunk[0], chunk[1]]));
        }
        self.connected.store(true, Ordering::Release);
        if let Ok(mut sink_guard) = self.audio_sink.lock() {
            let need_open = match sink_guard.as_ref() {
                Some(s) => s.sample_rate() != sample_rate,
                None => true,
            };
            if need_open {
                match iphone_link_apple::airplay::VirtualCableAudioSink::open_virtual_cable(
                    sample_rate,
                ) {
                    Ok(sink) => {
                        if let Ok(mut vc) = self.virtual_cable_name.lock() {
                            *vc = sink.device_name().to_string();
                        }
                        *sink_guard = Some(sink);
                    }
                    Err(_) => {
                        *sink_guard = None;
                    }
                }
            }
            if let Some(ref mut sink) = *sink_guard {
                sink.push_mono_i16(&samples);
                self.mic_level_pct
                    .store(sink.level_pct(), Ordering::Release);
                self.last_mic_epoch_ms
                    .store(unix_now_ms(), Ordering::Release);
            }
        }
    }

    fn start_pc_audio_loopback(self: &Arc<Self>) {
        if let Ok(mut g) = self.loopback_capturer.lock() {
            if g.is_some() {
                return;
            }
            let st_cb = self.clone();
            if let Ok(cap) = iphone_link_audio::WasapiLoopbackCapturer::start(move |sr, pcm_bytes| {
                if st_cb.stop_flag.load(Ordering::Acquire)
                    || st_cb.pc_audio_listeners.load(Ordering::Acquire) == 0
                {
                    return;
                }
                let mut pkt = Vec::with_capacity(7 + pcm_bytes.len());
                pkt.push(PKT_PC_AUDIO_PCM);
                pkt.push(0);
                pkt.extend_from_slice(&sr.to_be_bytes());
                pkt.push(2); // stereo 16-bit LE PCM
                pkt.extend_from_slice(pcm_bytes);
                let seq = st_cb.pc_audio_seq.fetch_add(1, Ordering::AcqRel) + 1;
                if let Ok(mut q) = st_cb.pc_audio_ring.lock() {
                    q.push_back((seq, pkt));
                    while q.len() > 64 {
                        q.pop_front();
                    }
                    st_cb.pc_audio_cv.notify_all();
                }
            }) {
                *g = Some(cap);
            }
        }
    }

    fn wait_drain_pc_audio_after(&self, last_seq: &mut u64, timeout: Duration) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if let Ok(guard) = self.pc_audio_ring.lock() {
            let guard = match self.pc_audio_cv.wait_timeout_while(guard, timeout, |q| {
                !self.stop_flag.load(Ordering::Acquire)
                    && q.back().map(|(s, _)| *s <= *last_seq).unwrap_or(true)
            }) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
            for (seq, pkt) in guard.iter() {
                if *seq > *last_seq {
                    out.push(pkt.clone());
                    *last_seq = *seq;
                }
            }
        }
        out
    }
}

pub struct SafariCamServer {
    state: Arc<SharedCamState>,
    accept_thread: Option<JoinHandle<()>>,
    decode_thread: Option<JoinHandle<()>>,
}

impl SafariCamServer {
    pub fn start(
        lan_ip: &str,
        http_port: u16,
        preset: &str,
        gpu: Arc<LiveD3d11Gpu>,
        on_nv12: Arc<dyn Fn(&[u8], u32, u32, bool, u16) + Send + Sync>,
        on_rgb: Arc<dyn Fn(&[u8], u32, u32) + Send + Sync>,
    ) -> Result<Self, String> {
        let lan_v4: Ipv4Addr = lan_ip
            .parse()
            .unwrap_or_else(|_| Ipv4Addr::new(127, 0, 0, 1));
        let (target_w, target_h, target_fps) = parse_vcam_resolution_preset(preset);
        let tls_cfg = build_tls_server_config(lan_v4)?;
        let token = generate_session_token()?;

        let bind_addr = SocketAddr::from(([0, 0, 0, 0], SAFARI_CAM_HTTPS_PORT));
        let listener = TcpListener::bind(bind_addr).map_err(|e| {
            format!("Cannot bind Wireless Camera HTTPS port {SAFARI_CAM_HTTPS_PORT}: {e}")
        })?;
        let _ = listener.set_nonblocking(true);

        let host = lan_v4.to_string();
        let cam_url = format!("https://{host}:{SAFARI_CAM_HTTPS_PORT}/cam?t={token}");
        let setup_url = format!("http://{host}:{http_port}/cam-setup");
        let cert_url = format!("http://{host}:{http_port}/cam-cert");

        let (decode_tx, decode_rx) = mpsc::sync_channel::<EncodedCamPacket>(12);
        let vc_name = iphone_link_apple::airplay::find_virtual_cable_device()
            .map(|(_, n)| n)
            .unwrap_or_default();

        let state = Arc::new(SharedCamState {
            stop_flag: AtomicBool::new(false),
            connected: AtomicBool::new(false),
            last_video_epoch_ms: AtomicU64::new(0),
            last_mic_epoch_ms: AtomicU64::new(0),
            active_video_session_id: AtomicU64::new(0),
            active_audio_session_id: AtomicU64::new(0),
            active_pc_audio_session_id: AtomicU64::new(0),
            config_gen: AtomicU64::new(1),
            keyframe_requested: AtomicBool::new(true),
            target_w: AtomicU32::new(target_w),
            target_h: AtomicU32::new(target_h),
            target_fps: AtomicU32::new(target_fps),
            live_w: AtomicU32::new(0),
            live_h: AtomicU32::new(0),
            live_fps: AtomicU32::new(0),
            mic_level_pct: AtomicU32::new(0),
            codec_label: Mutex::new(String::new()),
            preset: Mutex::new(normalize_preset(preset).to_string()),
            token,
            cam_url,
            setup_url,
            cert_url,
            last_error: Mutex::new(String::new()),
            virtual_cable_name: Mutex::new(vc_name),
            audio_sink: Mutex::new(None),
            pc_audio_ring: Mutex::new(VecDeque::with_capacity(64)),
            pc_audio_cv: Condvar::new(),
            pc_audio_seq: AtomicU64::new(0),
            pc_audio_listeners: AtomicU32::new(0),
            airplay_muted_by_guard: AtomicBool::new(false),
            loopback_capturer: Mutex::new(None),
            decode_tx: Mutex::new(Some(decode_tx)),
        });

        let st_dec = state.clone();
        let decode_thread = std::thread::Builder::new()
            .name("safari-cam-decode".to_string())
            .spawn(move || {
                decode_worker_loop(decode_rx, st_dec, gpu, on_nv12, on_rgb);
            })
            .map_err(|e| format!("Failed to spawn Safari Camera decode thread: {e}"))?;

        let st_accept = state.clone();
        let accept_thread = std::thread::Builder::new()
            .name("safari-cam-accept".to_string())
            .spawn(move || {
                accept_loop(listener, tls_cfg, st_accept);
            })
            .map_err(|e| format!("Failed to spawn Safari Camera accept thread: {e}"))?;

        Ok(Self {
            state,
            accept_thread: Some(accept_thread),
            decode_thread: Some(decode_thread),
        })
    }

    pub fn set_resolution_preset(&self, preset: &str) {
        let (w, h, fps) = parse_vcam_resolution_preset(preset);
        self.state.target_w.store(w, Ordering::Release);
        self.state.target_h.store(h, Ordering::Release);
        self.state.target_fps.store(fps, Ordering::Release);
        if let Ok(mut g) = self.state.preset.lock() {
            *g = normalize_preset(preset).to_string();
        }
        self.state.config_gen.fetch_add(1, Ordering::AcqRel);
    }

    pub fn status(&self) -> SafariCamStatus {
        let now_ms = unix_now_ms();
        let last_vid = self.state.last_video_epoch_ms.load(Ordering::Acquire);
        let last_mic = self.state.last_mic_epoch_ms.load(Ordering::Acquire);
        let video_live = last_vid > 0 && now_ms.saturating_sub(last_vid) < 3000;
        let mic_live = last_mic > 0 && now_ms.saturating_sub(last_mic) < 1800;
        if !video_live && last_vid > 0 {
            self.state.live_fps.store(0, Ordering::Release);
        }
        if !mic_live && last_mic > 0 {
            self.state.mic_level_pct.store(0, Ordering::Release);
        }
        let connected = self.state.connected.load(Ordering::Acquire) && (video_live || mic_live);
        let preset = self
            .state
            .preset
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "1080p30".to_string());
        let codec_label = self
            .state
            .codec_label
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let last_error = self
            .state
            .last_error
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let virtual_cable_name = self
            .state
            .virtual_cable_name
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        SafariCamStatus {
            running: !self.state.stop_flag.load(Ordering::Acquire),
            connected,
            video_live,
            mic_live,
            mic_level_pct: if mic_live {
                self.state.mic_level_pct.load(Ordering::Acquire)
            } else {
                0
            },
            virtual_cable_name,
            cam_url: self.state.cam_url.clone(),
            setup_url: self.state.setup_url.clone(),
            cert_url: self.state.cert_url.clone(),
            live_width: self.state.live_w.load(Ordering::Acquire),
            live_height: self.state.live_h.load(Ordering::Acquire),
            live_fps: self.state.live_fps.load(Ordering::Acquire),
            codec_label,
            preset,
            last_error,
        }
    }

    pub fn stop(&mut self) {
        self.state.stop_flag.store(true, Ordering::Release);
        self.state.connected.store(false, Ordering::Release);
        self.state.live_fps.store(0, Ordering::Release);
        self.state.mic_level_pct.store(0, Ordering::Release);
        if let Ok(mut g) = self.state.decode_tx.lock() {
            *g = None;
        }
        if let Ok(mut a) = self.state.audio_sink.lock() {
            *a = None;
        }
        if let Ok(mut lb) = self.state.loopback_capturer.lock() {
            if let Some(mut cap) = lb.take() {
                cap.stop();
            }
        }
        self.state.pc_audio_cv.notify_all();
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], SAFARI_CAM_HTTPS_PORT)),
            Duration::from_millis(80),
        );
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.decode_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for SafariCamServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn decode_worker_loop(
    rx: mpsc::Receiver<EncodedCamPacket>,
    state: Arc<SharedCamState>,
    gpu: Arc<LiveD3d11Gpu>,
    on_nv12: Arc<dyn Fn(&[u8], u32, u32, bool, u16) + Send + Sync>,
    on_rgb: Arc<dyn Fn(&[u8], u32, u32) + Send + Sync>,
) {
    let mut h264_dec: Option<LiveMfVideoDecoder> = None;
    let mut nv12_buf: Vec<u8> = Vec::with_capacity(1920 * 1080 * 3 / 2);
    let mut pts_us: u64 = 0;
    let mut awaiting_idr = true;
    let mut fps_start = Instant::now();
    let mut fps_frames: u32 = 0;

    while let Ok(pkt) = rx.recv() {
        if state.stop_flag.load(Ordering::Acquire) {
            break;
        }
        let mut emitted = false;
        match pkt.kind {
            PKT_H264_KEYFRAME | PKT_H264_DELTA => {
                let is_key = pkt.kind == PKT_H264_KEYFRAME;
                if awaiting_idr && !is_key {
                    state.keyframe_requested.store(true, Ordering::Release);
                    continue;
                }
                if h264_dec.is_none() {
                    match LiveMfVideoDecoder::new_with_d3d11_option(
                        gpu.clone(),
                        VideoCodecKind::H264,
                        false,
                    ) {
                        Ok(d) => h264_dec = Some(d),
                        Err(e) => {
                            if let Ok(mut err) = state.last_error.lock() {
                                *err = format!("H.264 decoder init: {e:?}");
                            }
                            continue;
                        }
                    }
                }
                if let Some(ref mut dec) = h264_dec {
                    pts_us = pts_us.saturating_add(16_666);
                    match dec.feed_annex_b_to_cpu_nv12(&pkt.payload, pts_us, is_key, &mut nv12_buf) {
                        Ok(Some((w, h))) => {
                            awaiting_idr = false;
                            state.live_w.store(w, Ordering::Release);
                            state.live_h.store(h, Ordering::Release);
                            if let Ok(mut c) = state.codec_label.lock() {
                                if c.as_str() != "H.264" {
                                    *c = "H.264".to_string();
                                }
                            }
                            on_nv12(&nv12_buf, w, h, pkt.mirror_x, pkt.rot_deg % 360);
                            emitted = true;
                        }
                        Ok(None) => {
                            if is_key {
                                awaiting_idr = false;
                            }
                        }
                        Err(_) => {
                            dec.clean_teardown();
                            h264_dec = None;
                            awaiting_idr = true;
                            state.keyframe_requested.store(true, Ordering::Release);
                        }
                    }
                }
            }
            PKT_JPEG_FALLBACK => {
                let mut decoder = zune_jpeg::JpegDecoder::new(std::io::Cursor::new(&pkt.payload));
                if let Ok(pixels) = decoder.decode() {
                    if let Some(info) = decoder.info() {
                        let w = u32::from(info.width);
                        let h = u32::from(info.height);
                        let expected = (w as usize).saturating_mul(h as usize).saturating_mul(3);
                        if w > 0 && h > 0 && pixels.len() == expected {
                            state.live_w.store(w, Ordering::Release);
                            state.live_h.store(h, Ordering::Release);
                            if let Ok(mut c) = state.codec_label.lock() {
                                if c.as_str() != "JPEG" {
                                    *c = "JPEG".to_string();
                                }
                            }
                            on_rgb(&pixels, w, h);
                            emitted = true;
                        }
                    }
                }
            }
            _ => {}
        }

        if emitted {
            fps_frames = fps_frames.saturating_add(1);
            let elapsed = fps_start.elapsed();
            if elapsed >= Duration::from_secs(1) {
                let fps_now =
                    ((fps_frames as f64) / elapsed.as_secs_f64().max(0.001)).round() as u32;
                state.live_fps.store(fps_now, Ordering::Release);
                fps_frames = 0;
                fps_start = Instant::now();
            }
        }
    }

    if let Some(mut dec) = h264_dec {
        dec.clean_teardown();
    }
}

/// Global handle so `server_v4` can query active `/cam-setup` link without tight coupling.
static ACTIVE_CAM_URL: Mutex<Option<String>> = Mutex::new(None);

pub fn set_active_cam_url_for_setup(url: Option<String>) {
    if let Ok(mut g) = ACTIVE_CAM_URL.lock() {
        *g = url;
    }
}

pub fn get_active_cam_url_for_setup() -> Option<String> {
    ACTIVE_CAM_URL.lock().ok().and_then(|g| g.clone())
}

pub fn normalize_preset(preset: &str) -> &'static str {
    match preset.trim().to_ascii_lowercase().as_str() {
        "720p30" | "720p" => "720p30",
        "720p60" => "720p60",
        "1080p60" => "1080p60",
        "2k60" | "2160p60" | "native" => "2k60",
        _ => "1080p30",
    }
}

/// Exports the persistent per-PC Root CA certificate in DER format for optional one-time iOS trust.
pub fn export_root_ca_der() -> Result<Vec<u8>, String> {
    let ca = load_or_create_root_ca()?;
    Ok(ca.cert_der)
}

/// Optional mobile page served over plain HTTP (`/cam-setup`) for users who want to remove
/// the Safari "Visit this website" prompt permanently.
pub fn render_cam_setup_html(lan_ip: &str, http_port: u16) -> String {
    let cert_url = format!("http://{lan_ip}:{http_port}/cam-cert");
    let live_url = get_active_cam_url_for_setup();
    let open_btn = match live_url {
        Some(url) => format!(
            r#"<a class="btn primary" href="{url}">Open Wireless Camera &amp; Mic</a>"#
        ),
        None => r#"<div class="notice">Turn ON <b>iPhone Webcam</b> in iPhone Link Settings on your PC first, then refresh this page.</div>"#.to_string(),
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>iPhone Link Wireless Camera</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ margin:0; padding:24px 18px 40px; background:#0b0c10; color:#f4f6fa; font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text",sans-serif; }}
  .card {{ max-width:440px; margin:0 auto; background:#151821; border:1px solid rgba(255,255,255,.10); border-radius:20px; padding:22px; }}
  h1 {{ margin:0 0 8px; font-size:21px; font-weight:700; }}
  p {{ margin:0 0 16px; font-size:14px; line-height:1.5; color:#b8c0d4; }}
  .step {{ background:#1d212d; border-radius:14px; padding:14px 16px; margin-bottom:14px; }}
  .step h2 {{ margin:0 0 6px; font-size:14px; font-weight:700; color:#fff; }}
  .step ol {{ margin:6px 0 0 18px; padding:0; font-size:13px; line-height:1.55; color:#c8d0e0; }}
  .btn {{ display:block; text-align:center; text-decoration:none; padding:14px 16px; border-radius:12px; font-weight:600; font-size:15px; margin-top:10px; }}
  .btn.secondary {{ background:#273145; color:#e9f0ff; border:1px solid rgba(110,168,255,.35); }}
  .btn.primary {{ background:#2f7cf6; color:#fff; }}
  .notice {{ background:#2a2216; border:1px solid #6b4e1e; color:#ffd699; border-radius:12px; padding:12px 14px; font-size:13px; line-height:1.45; margin-top:10px; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Skip Safari SSL Prompt (Optional)</h1>
    <p>You do not need this certificate to use the camera or mic - tapping "Show Details &rarr; Visit this website" already works. Install this once only if you want zero warnings on future sessions.</p>
    <div class="step">
      <h2>Optional 1-Time Certificate</h2>
      <a class="btn secondary" href="{cert_url}">Download Local CA Certificate</a>
      <ol>
        <li>Tap <b>Allow</b> when Safari downloads the profile.</li>
        <li>Open <b>Settings &gt; General &gt; VPN &amp; Device Management</b> and install <b>iPhone Link Local Camera CA</b>.</li>
        <li>Open <b>Settings &gt; General &gt; About &gt; Certificate Trust Settings</b> and enable <b>iPhone Link Local Camera CA</b>.</li>
      </ol>
    </div>
    <div class="step">
      <h2>Start Camera &amp; Mic</h2>
      {open_btn}
    </div>
  </div>
</body>
</html>"#
    )
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_private() || v4.is_link_local() {
                return true;
            }
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xC0) == 64
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_lan_ip(IpAddr::V4(v4));
            }
            v6.is_loopback() || ((v6.segments()[0] & 0xfe00) == 0xfc00)
        }
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_session_token() -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 10];
    rng.fill(&mut bytes)
        .map_err(|_| "CSPRNG failure generating Safari Camera token".to_string())?;
    Ok(hex_encode(&bytes))
}

fn accept_loop(
    listener: TcpListener,
    tls_cfg: Arc<rustls::ServerConfig>,
    state: Arc<SharedCamState>,
) {
    while !state.stop_flag.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                if state.stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if !is_private_lan_ip(peer_addr.ip()) {
                    continue;
                }
                let cfg = tls_cfg.clone();
                let st = state.clone();
                let _ = std::thread::Builder::new()
                    .name("safari-cam-conn".to_string())
                    .spawn(move || {
                        handle_client_connection(stream, cfg, st);
                    });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(12));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(40));
            }
        }
    }
}

#[cfg(windows)]
fn set_tcp_voice_qos(stream: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }
    const IPPROTO_IP: i32 = 0;
    const IP_TOS: i32 = 3;
    let dscp_ef: i32 = 0xB8; // DSCP EF (46) -> Wi-Fi WMM AC_VO Voice Hardware Priority Queue!
    unsafe {
        let _ = setsockopt(
            stream.as_raw_socket() as usize,
            IPPROTO_IP,
            IP_TOS,
            (&dscp_ef as *const i32) as *const u8,
            std::mem::size_of::<i32>() as i32,
        );
    }
}

#[cfg(not(windows))]
fn set_tcp_voice_qos(_stream: &TcpStream) {}

fn handle_client_connection(
    stream: TcpStream,
    tls_cfg: Arc<rustls::ServerConfig>,
    state: Arc<SharedCamState>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    set_tcp_voice_qos(&stream);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(12)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let conn = match rustls::ServerConnection::new(tls_cfg) {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut tls = rustls::StreamOwned::new(conn, stream);
    let mut rx_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut chunk = [0u8; 32 * 1024];

    while !state.stop_flag.load(Ordering::Acquire) {
        let hdr_end = loop {
            if let Some(pos) = rx_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if rx_buf.len() > 16384 {
                return;
            }
            match tls.read(&mut chunk) {
                Ok(0) => return,
                Ok(n) => rx_buf.extend_from_slice(&chunk[..n]),
                Err(_) => return,
            }
        };

        let header_str = String::from_utf8_lossy(&rx_buf[..hdr_end]).into_owned();
        let mut lines = header_str.lines();
        let request_line = match lines.next() {
            Some(l) => l,
            None => return,
        };
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");

        let mut content_len: usize = 0;
        let mut ws_key = String::new();
        let mut wants_close = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim();
                if kl == "content-length" {
                    content_len = vt.parse::<usize>().unwrap_or(0);
                } else if kl == "sec-websocket-key" {
                    ws_key = vt.to_string();
                } else if kl == "connection" && vt.to_ascii_lowercase().contains("close") {
                    wants_close = true;
                }
            }
        }

        if content_len > MAX_FRAME_BYTES {
            let _ = write_http_response(
                &mut tls,
                "413 Payload Too Large",
                "text/plain",
                b"Payload too large",
                false,
            );
            return;
        }

        let total_req_bytes = hdr_end + content_len;
        while rx_buf.len() < total_req_bytes {
            match tls.read(&mut chunk) {
                Ok(0) => return,
                Ok(n) => rx_buf.extend_from_slice(&chunk[..n]),
                Err(_) => return,
            }
        }
        let body = if content_len > 0 {
            rx_buf[hdr_end..total_req_bytes].to_vec()
        } else {
            Vec::new()
        };
        rx_buf.drain(..total_req_bytes);

        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target, ""),
        };

        let provided_token = extract_query_param(query, "t").unwrap_or_default();
        if !ct_eq(provided_token.as_bytes(), state.token.as_bytes()) {
            let _ = write_http_response(
                &mut tls,
                "403 Forbidden",
                "text/plain",
                b"Invalid or expired session token. Scan the latest QR code in iPhone Link.",
                false,
            );
            return;
        }

        if method == "GET" && (path == "/cam" || path == "/") {
            let w = state.target_w.load(Ordering::Acquire);
            let h = state.target_h.load(Ordering::Acquire);
            let fps = state.target_fps.load(Ordering::Acquire);
            let preset = state
                .preset
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "1080p30".to_string());
            let html = render_safari_camera_html(&state.token, w, h, fps, &preset);
            if write_http_response(
                &mut tls,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
                !wants_close,
            )
            .is_err()
                || wants_close
            {
                return;
            }
            continue;
        }

        if method == "POST" && (path == "/push" || path == "/push-audio") {
            let mut off = 0usize;
            while off + 4 <= body.len() {
                let pkt_len = u32::from_be_bytes([
                    body[off],
                    body[off + 1],
                    body[off + 2],
                    body[off + 3],
                ]) as usize;
                off += 4;
                if pkt_len < 3 || off + pkt_len > body.len() {
                    break;
                }
                let slice = &body[off..off + pkt_len];
                off += pkt_len;
                dispatch_wire_packet(slice, &state);
            }
            let resp_body = if path == "/push-audio" {
                r#"{"ok":1}"#.to_string()
            } else {
                state.config_json()
            };
            if write_http_response(
                &mut tls,
                "200 OK",
                "application/json",
                resp_body.as_bytes(),
                !wants_close,
            )
            .is_err()
                || wants_close
            {
                return;
            }
            continue;
        }

        if method == "GET" && path == "/cfg" {
            let cfg_json = state.config_json();
            if write_http_response(
                &mut tls,
                "200 OK",
                "application/json",
                cfg_json.as_bytes(),
                !wants_close,
            )
            .is_err()
                || wants_close
            {
                return;
            }
            continue;
        }

        if method == "GET" && path == "/stream-pc-audio" {
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            if tls.write_all(hdr.as_bytes()).is_err() || tls.flush().is_err() {
                return;
            }
            let session_id = state.active_pc_audio_session_id.fetch_add(1, Ordering::AcqRel) + 1;
            let _guard = PcAudioListenerGuard::acquire(state.clone());
            let mut last_seq = state.pc_audio_seq.load(Ordering::Acquire);
            let _ = tls.sock.set_write_timeout(Some(Duration::from_secs(2)));
            while !state.stop_flag.load(Ordering::Acquire)
                && state.active_pc_audio_session_id.load(Ordering::Acquire) == session_id
            {
                let chunks = state.wait_drain_pc_audio_after(&mut last_seq, Duration::from_millis(80));
                if chunks.is_empty() {
                    continue;
                }
                let mut frame_buf = Vec::new();
                for pkt in chunks {
                    let len_b = (pkt.len() as u32).to_be_bytes();
                    frame_buf.extend_from_slice(&len_b);
                    frame_buf.extend_from_slice(&pkt);
                }
                let prefix = format!("{:x}\r\n", frame_buf.len());
                if tls.write_all(prefix.as_bytes()).is_err()
                    || tls.write_all(&frame_buf).is_err()
                    || tls.write_all(b"\r\n").is_err()
                    || tls.flush().is_err()
                {
                    return;
                }
            }
            let _ = tls.write_all(b"0\r\n\r\n");
            let _ = tls.flush();
            return;
        }

        if method == "GET" && (path == "/ws" || path == "/ws-audio" || path == "/ws-pc-audio") {
            if ws_key.is_empty() {
                let _ = write_http_response(
                    &mut tls,
                    "400 Bad Request",
                    "text/plain",
                    b"Missing Sec-WebSocket-Key",
                    false,
                );
                return;
            }
            let accept = compute_ws_accept(&ws_key);
            let upgrade = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if tls.write_all(upgrade.as_bytes()).is_err() || tls.flush().is_err() {
                return;
            }
            if path == "/ws-pc-audio" {
                run_pc_audio_ws_session(tls, state);
            } else {
                let is_audio_only_ws = path == "/ws-audio";
                run_websocket_session(tls, rx_buf, state, is_audio_only_ws);
            }
            return;
        }

        let _ = write_http_response(&mut tls, "404 Not Found", "text/plain", b"Not found", false);
        return;
    }
}

fn dispatch_wire_packet(raw: &[u8], state: &SharedCamState) {
    if raw.len() < 3 {
        return;
    }
    let kind = raw[0];
    if kind == PKT_AUDIO_PCM {
        state.push_audio_packet(raw);
        return;
    }
    let flags = raw[1];
    let mirror_x = (flags & 0x01) != 0;
    let rot_deg = match (flags >> 1) & 0x03 {
        1 => 90u16,
        2 => 180u16,
        3 => 270u16,
        _ => 0u16,
    };
    let payload = raw[2..].to_vec();
    state.enqueue_video_packet(EncodedCamPacket {
        kind,
        mirror_x,
        rot_deg,
        payload,
    });
}

fn write_http_response(
    tls: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    status: &str,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: {conn_hdr}\r\n\r\n",
        body.len()
    );
    tls.write_all(header.as_bytes())?;
    tls.write_all(body)?;
    tls.flush()
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn compute_ws_accept(client_key: &str) -> String {
    let mut input = String::with_capacity(client_key.len() + WS_MAGIC_GUID.len());
    input.push_str(client_key);
    input.push_str(WS_MAGIC_GUID);
    let sha1 = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes());
    base64_encode(sha1.as_ref())
}

/// Dedicated send-only WebSocket session for PC Speaker -> iPhone TWS audio (`/ws-pc-audio`).
/// Never interleaves TLS reads with writes, eliminating socket-timeout races and stalls.
fn run_pc_audio_ws_session(
    mut tls: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    state: Arc<SharedCamState>,
) {
    let session_id = state.active_pc_audio_session_id.fetch_add(1, Ordering::AcqRel) + 1;
    state.connected.store(true, Ordering::Release);
    let _guard = PcAudioListenerGuard::acquire(state.clone());
    let mut last_seq = state.pc_audio_seq.load(Ordering::Acquire);
    let _ = tls.sock.set_write_timeout(Some(Duration::from_secs(2)));

    while !state.stop_flag.load(Ordering::Acquire)
        && state.active_pc_audio_session_id.load(Ordering::Acquire) == session_id
    {
        let chunks = state.wait_drain_pc_audio_after(&mut last_seq, Duration::from_millis(80));
        for pkt in chunks {
            if write_ws_frame(&mut tls, 0x2, &pkt).is_err() {
                return;
            }
        }
    }
    let _ = write_ws_frame(&mut tls, 0x8, &[]);
}

fn run_websocket_session(
    mut tls: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    mut rx_buf: Vec<u8>,
    state: Arc<SharedCamState>,
    is_audio_channel: bool,
) {
    let session_id = if is_audio_channel {
        state.active_audio_session_id.fetch_add(1, Ordering::AcqRel) + 1
    } else {
        state.keyframe_requested.store(true, Ordering::Release);
        state.active_video_session_id.fetch_add(1, Ordering::AcqRel) + 1
    };
    state.connected.store(true, Ordering::Release);

    let _ = tls
        .sock
        .set_read_timeout(Some(Duration::from_millis(if is_audio_channel { 150 } else { 40 })));
    let _ = tls.sock.set_write_timeout(Some(Duration::from_secs(2)));

    let mut last_sent_gen = 0u64;
    let mut tmp = [0u8; 32 * 1024];
    let mut frag_opcode: u8 = 0;
    let mut frag_payload: Vec<u8> = Vec::new();

    while !state.stop_flag.load(Ordering::Acquire) {
        let still_owner = if is_audio_channel {
            state.active_audio_session_id.load(Ordering::Acquire) == session_id
        } else {
            state.active_video_session_id.load(Ordering::Acquire) == session_id
        };
        if !still_owner {
            break;
        }

        if !is_audio_channel {
            let cur_gen = state.config_gen.load(Ordering::Acquire);
            let need_kr = state.keyframe_requested.load(Ordering::Acquire);
            if cur_gen != last_sent_gen || need_kr {
                let msg = state.config_json();
                if write_ws_frame(&mut tls, 0x1, msg.as_bytes()).is_err() {
                    break;
                }
                last_sent_gen = cur_gen;
            }
        }

        match tls.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                rx_buf.extend_from_slice(&tmp[..n]);
                if rx_buf.len() > MAX_FRAME_BYTES + 1024 {
                    break;
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }

        while let Some(frame) = try_parse_ws_frame(&mut rx_buf) {
            match frame {
                Err(()) => {
                    let _ = write_ws_frame(&mut tls, 0x8, &[]);
                    return;
                }
                Ok(WsFrame {
                    fin,
                    opcode,
                    payload,
                }) => match opcode {
                    0x8 => {
                        let _ = write_ws_frame(&mut tls, 0x8, &[]);
                        return;
                    }
                    0x9 => {
                        let _ = write_ws_frame(&mut tls, 0xA, &payload);
                    }
                    0xA => {}
                    0x0 | 0x1 | 0x2 => {
                        let effective_opcode = if opcode == 0x0 {
                            frag_opcode
                        } else {
                            frag_opcode = opcode;
                            frag_payload.clear();
                            opcode
                        };
                        if !fin {
                            if frag_payload.len() + payload.len() <= MAX_FRAME_BYTES {
                                frag_payload.extend_from_slice(&payload);
                            } else {
                                frag_payload.clear();
                                break;
                            }
                            continue;
                        }
                        let full_data: Vec<u8> = if frag_payload.is_empty() {
                            payload
                        } else {
                            frag_payload.extend_from_slice(&payload);
                            std::mem::take(&mut frag_payload)
                        };
                        if effective_opcode == 0x2 && full_data.len() >= 3 {
                            dispatch_wire_packet(&full_data, &state);
                        }
                    }
                    _ => {}
                },
            }
        }
    }
}

struct WsFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

fn try_parse_ws_frame(buf: &mut Vec<u8>) -> Option<Result<WsFrame, ()>> {
    if buf.len() < 2 {
        return None;
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    let len7 = (b1 & 0x7F) as usize;

    let mut pos = 2usize;
    let payload_len = if len7 < 126 {
        len7
    } else if len7 == 126 {
        if buf.len() < 4 {
            return None;
        }
        pos = 4;
        u16::from_be_bytes([buf[2], buf[3]]) as usize
    } else {
        if buf.len() < 10 {
            return None;
        }
        pos = 10;
        let len64 = u64::from_be_bytes([
            buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
        ]);
        if len64 > MAX_FRAME_BYTES as u64 {
            return Some(Err(()));
        }
        len64 as usize
    };

    if payload_len > MAX_FRAME_BYTES {
        return Some(Err(()));
    }

    let mask_len = if masked { 4 } else { 0 };
    let total_len = pos + mask_len + payload_len;
    if buf.len() < total_len {
        return None;
    }

    let mut payload = buf[pos + mask_len..total_len].to_vec();
    if masked {
        let mask = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i & 3];
        }
    }
    buf.drain(..total_len);
    Some(Ok(WsFrame {
        fin,
        opcode,
        payload,
    }))
}

fn write_ws_frame(
    tls: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    // Single TLS record + single TCP packet per audio frame (eliminates 2-record Wi-Fi jitter!)
    tls.write_all(&frame)?;
    tls.flush()
}

fn render_safari_camera_html(
    token: &str,
    init_w: u32,
    init_h: u32,
    init_fps: u32,
    init_preset: &str,
) -> String {
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<title>iPhone Link Studio</title>
<style>
  * {{ box-sizing:border-box; -webkit-tap-highlight-color:transparent; }}
  html,body {{ margin:0; padding:0; width:100%; height:100%; overflow:hidden; background:#000; color:#f5f5f7; font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text",sans-serif; -webkit-font-smoothing:antialiased; }}
  #video {{ position:fixed; inset:0; width:100%; height:100%; object-fit:cover; background:#000; }}
  #video.mirrored {{ transform:scaleX(-1); }}
  #video.cool-hidden {{ opacity:0.01; width:4px; height:4px; pointer-events:none; }}

  /* Subtle top & bottom optical scrims (no bordered pills, no slop dots) */
  .hud {{ position:fixed; inset:0; display:flex; flex-direction:column; justify-content:space-between; padding:calc(env(safe-area-inset-top, 14px) + 12px) 20px calc(env(safe-area-inset-bottom, 16px) + 18px); pointer-events:none; z-index:20; background:linear-gradient(to bottom, rgba(0,0,0,.46) 0%, rgba(0,0,0,0) 18%, rgba(0,0,0,0) 76%, rgba(0,0,0,.58) 100%); }}
  .hud.hidden-blur .glass-dock {{ backdrop-filter:none; -webkit-backdrop-filter:none; }}
  .topbar {{ display:flex; align-items:baseline; justify-content:space-between; gap:12px; pointer-events:none; }}
  .status-label {{ font-size:14px; font-weight:600; letter-spacing:-0.01em; color:rgba(255,255,255,.94); text-shadow:0 1px 10px rgba(0,0,0,.55); }}
  .status-label.err {{ color:#ff6961; }}
  .telemetry-label {{ font-size:12px; font-weight:500; font-variant-numeric:tabular-nums; color:rgba(255,255,255,.68); text-shadow:0 1px 8px rgba(0,0,0,.55); }}

  /* Hairline Apple-style live audio bars (white = mic TX, blue = PC sound RX) */
  .mic-track {{ width:100%; max-width:140px; height:2.5px; margin-top:7px; border-radius:999px; background:rgba(255,255,255,.16); overflow:hidden; opacity:0; transition:opacity 180ms ease; }}
  .mic-track.on {{ opacity:1; }}
  .mic-bar-fill {{ width:0%; height:100%; background:#ffffff; border-radius:999px; transition:width 55ms linear; }}
  .pc-bar-fill {{ width:0%; height:100%; background:#0a84ff; border-radius:999px; transition:width 55ms linear; }}
  #routeWarn {{ margin-top:10px; max-width:320px; padding:10px 14px; border-radius:16px; background:rgba(255,159,10,.18); backdrop-filter:blur(18px); -webkit-backdrop-filter:blur(18px); box-shadow:inset 0 0.5px 0 rgba(255,214,102,.32); color:#ffd88a; font-size:12px; line-height:1.4; display:none; }}
  #routeWarn.on {{ display:block; }}

  /* True Apple Liquid Glass floating control dock */
  .glass-dock {{ align-self:center; display:flex; align-items:center; justify-content:center; gap:8px; padding:8px 12px; border-radius:32px; background:rgba(30,32,38,.44); backdrop-filter:saturate(180%) blur(24px); -webkit-backdrop-filter:saturate(180%) blur(24px); box-shadow:inset 0 0.5px 0 rgba(255,255,255,.32), inset 0 -0.5px 0 rgba(255,255,255,.08), 0 14px 36px rgba(0,0,0,.42); pointer-events:auto; max-width:100%; overflow-x:auto; }}
  .hud.audio-only .cam-only {{ display:none; }}
  .dock-item {{ display:flex; flex-direction:column; align-items:center; gap:4px; min-width:42px; }}
  .dock-btn {{ appearance:none; border:none; width:42px; height:42px; border-radius:50%; display:flex; align-items:center; justify-content:center; background:rgba(255,255,255,.14); color:rgba(255,255,255,.92); box-shadow:inset 0 0.5px 0 rgba(255,255,255,.26); cursor:pointer; transition:transform 120ms ease, background 160ms ease, color 160ms ease; padding:0; }}
  .dock-btn svg {{ width:20px; height:20px; stroke:currentColor; fill:none; stroke-width:1.9; stroke-linecap:round; stroke-linejoin:round; }}
  .dock-btn.active {{ background:rgba(255,255,255,.94); color:#0b0c10; box-shadow:0 4px 14px rgba(0,0,0,.22); }}
  .dock-btn.accent {{ background:#0a84ff; color:#fff; box-shadow:inset 0 0.5px 0 rgba(255,255,255,.38), 0 4px 14px rgba(10,132,255,.35); }}
  .dock-btn:active {{ transform:scale(.92); }}
  .dock-lbl {{ font-size:10px; font-weight:500; letter-spacing:0.01em; color:rgba(255,255,255,.76); white-space:nowrap; }}

  /* Audio-Only studio surface (pure Apple minimal) */
  #audioOnlyView {{ position:fixed; inset:0; background:radial-gradient(circle at 50% 44%, #141822 0%, #000000 72%); z-index:10; display:none; flex-direction:column; align-items:center; justify-content:center; gap:18px; padding:28px; text-align:center; }}
  #audioOnlyView.on {{ display:flex; }}
  .ao-orb {{ width:112px; height:112px; border-radius:50%; background:rgba(255,255,255,.08); box-shadow:inset 0 1px 0 rgba(255,255,255,.28), 0 16px 40px rgba(0,0,0,.5); backdrop-filter:blur(20px); -webkit-backdrop-filter:blur(20px); display:flex; align-items:center; justify-content:center; color:rgba(255,255,255,.92); transition:transform 70ms linear; }}
  .ao-orb svg {{ width:34px; height:34px; stroke:currentColor; fill:none; stroke-width:1.8; stroke-linecap:round; stroke-linejoin:round; }}
  .ao-title {{ font-size:19px; font-weight:600; letter-spacing:-0.02em; color:#f5f5f7; margin:0; }}
  .ao-sub {{ margin:0; font-size:13px; color:rgba(255,255,255,.54); max-width:250px; line-height:1.4; }}

  /* Pure OLED Blackout */
  #blackout {{ position:fixed; inset:0; background:#000; z-index:99; display:none; align-items:flex-end; justify-content:center; padding-bottom:calc(env(safe-area-inset-bottom, 16px) + 28px); }}
  #blackout.on {{ display:flex; }}
  #blackout span {{ font-size:12px; font-weight:500; color:rgba(255,255,255,.16); letter-spacing:0.01em; }}

  /* Apple Liquid Glass Start Sheet */
  #startGate {{ position:fixed; inset:0; background:radial-gradient(circle at 50% 24%, #171c28 0%, #000000 74%); z-index:90; display:flex; flex-direction:column; align-items:center; justify-content:center; padding:28px; text-align:center; }}
  #startGate.hidden {{ display:none; }}
  .gate-card {{ width:100%; max-width:330px; padding:28px 22px 22px; border-radius:32px; background:rgba(32,34,42,.52); backdrop-filter:saturate(180%) blur(28px); -webkit-backdrop-filter:saturate(180%) blur(28px); box-shadow:inset 0 0.5px 0 rgba(255,255,255,.30), 0 24px 60px rgba(0,0,0,.55); display:flex; flex-direction:column; align-items:center; gap:8px; }}
  .gate-card h2 {{ margin:0; font-size:24px; font-weight:700; letter-spacing:-0.025em; color:#fff; }}
  .gate-card p {{ margin:0 0 14px; font-size:13px; color:rgba(255,255,255,.62); line-height:1.45; max-width:260px; }}
  .gate-btns {{ display:flex; flex-direction:column; gap:10px; width:100%; }}
  .gate-btn {{ appearance:none; border:none; width:100%; padding:14px 18px; border-radius:18px; font-size:15px; font-weight:600; letter-spacing:-0.01em; cursor:pointer; display:flex; flex-direction:column; align-items:center; gap:2px; transition:transform 120ms ease, opacity 140ms ease; }}
  .gate-btn:active {{ transform:scale(.97); }}
  .gate-btn small {{ font-size:11px; font-weight:500; opacity:.74; }}
  .gate-btn.primary {{ background:#0a84ff; color:#fff; box-shadow:inset 0 0.5px 0 rgba(255,255,255,.38), 0 8px 20px rgba(10,132,255,.32); }}
  .gate-btn.glass {{ background:rgba(255,255,255,.12); color:#f5f5f7; box-shadow:inset 0 0.5px 0 rgba(255,255,255,.22); }}
  .gate-btn.subtle {{ background:transparent; color:rgba(255,255,255,.68); padding:10px; font-size:13px; font-weight:500; }}

  #errBox {{ position:fixed; left:20px; right:20px; top:50%; transform:translateY(-50%); background:rgba(42,18,20,.88); backdrop-filter:blur(20px); -webkit-backdrop-filter:blur(20px); box-shadow:inset 0 0.5px 0 rgba(255,140,140,.35), 0 18px 40px rgba(0,0,0,.5); border-radius:22px; padding:18px; font-size:13px; line-height:1.5; color:#ffd6d6; display:none; z-index:95; text-align:center; }}
</style>
</head>
<body>
  <video id="video" playsinline autoplay muted></video>
  <canvas id="encCanvas" style="display:none"></canvas>
  <div id="audioOnlyView">
    <div id="aoRing" class="ao-orb">
      <svg viewBox="0 0 24 24"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="22"/></svg>
    </div>
    <h3 class="ao-title">Audio Only</h3>
    <p class="ao-sub">Camera hardware is off to keep your iPhone cool.</p>
  </div>
  <div id="errBox"></div>
  <div id="startGate">
    <div class="gate-card">
      <h2>iPhone Link</h2>
      <p>Wireless camera, microphone, and Windows audio over Wi-Fi.</p>
      <div class="gate-btns">
        <button id="btnStartBoth" class="gate-btn primary">
          <span>Full Meeting</span>
          <small>Camera + Mic + PC Audio</small>
        </button>
        <button id="btnStartAudioOnly" class="gate-btn glass">
          <span>Audio Only</span>
          <small>Mic + PC Audio, Camera Off</small>
        </button>
        <button id="btnStartCam" class="gate-btn subtle">Camera Only</button>
      </div>
    </div>
  </div>
  <div class="hud" id="hud">
    <div>
      <div class="topbar">
        <span id="statusText" class="status-label">Ready</span>
        <span id="resBadge" class="telemetry-label">{init_preset}</span>
      </div>
      <div class="mic-track" id="micMeterWrap"><div id="micBarFill" class="mic-bar-fill"></div></div>
      <div class="mic-track" id="pcMeterWrap"><div id="pcBarFill" class="pc-bar-fill"></div></div>
      <div id="routeWarn">AirPlay Screen Mirroring is sending iPhone audio to PC instead of your TWS. Open iPhone Control Center &rarr; Screen Mirroring &rarr; Stop Mirroring to hear PC Sound in your earbuds.</div>
    </div>
    <div class="glass-dock">
      <div class="dock-item">
        <button id="btnCamToggle" class="dock-btn active" aria-label="Camera">
          <svg viewBox="0 0 24 24"><rect x="2" y="6" width="14" height="12" rx="3"/><path d="m16 10 5-3v10l-5-3z"/></svg>
        </button>
        <span id="lblCam" class="dock-lbl">Cam</span>
      </div>
      <div class="dock-item">
        <button id="btnMic" class="dock-btn" aria-label="Microphone">
          <svg viewBox="0 0 24 24"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="22"/></svg>
        </button>
        <span id="lblMic" class="dock-lbl">Mic</span>
      </div>
      <div class="dock-item">
        <button id="btnPcSound" class="dock-btn" aria-label="PC Audio">
          <svg viewBox="0 0 24 24"><path d="M3 14v-3a9 9 0 0 1 18 0v3"/><path d="M21 15a2 2 0 0 1-2 2h-1a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2h3zM3 15a2 2 0 0 0 2 2h1a2 2 0 0 0 2-2v-3a2 2 0 0 0-2-2H3z"/></svg>
        </button>
        <span id="lblPcSound" class="dock-lbl">PC Sound</span>
      </div>
      <div class="dock-item cam-only">
        <button id="btnFlip" class="dock-btn" aria-label="Flip Camera">
          <svg viewBox="0 0 24 24"><path d="M17 2l4 4-4 4"/><path d="M3 11v-1a4 4 0 0 1 4-4h14"/><path d="M7 22l-4-4 4-4"/><path d="M21 13v1a4 4 0 0 1-4 4H3"/></svg>
        </button>
        <span class="dock-lbl">Flip</span>
      </div>
      <div class="dock-item cam-only">
        <button id="btnFit" class="dock-btn active" aria-label="Frame Fill">
          <svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M8 9H6v2M16 9h2v2M8 15H6v-2M16 15h2v-2"/></svg>
        </button>
        <span id="lblFit" class="dock-lbl">Fill</span>
      </div>
      <div class="dock-item cam-only">
        <button id="btnMirror" class="dock-btn" aria-label="Mirror">
          <svg viewBox="0 0 24 24"><line x1="12" y1="3" x2="12" y2="21"/><path d="M8 7l-4 5 4 5V7z"/><path d="M16 7l4 5-4 5V7z"/></svg>
        </button>
        <span class="dock-lbl">Mirror</span>
      </div>
      <div class="dock-item">
        <button id="btnBlackout" class="dock-btn" aria-label="Screen Off">
          <svg viewBox="0 0 24 24"><path d="M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8z"/></svg>
        </button>
        <span class="dock-lbl">Sleep</span>
      </div>
    </div>
  </div>
  <div id="blackout"><span>Tap anywhere to wake</span></div>
<script>
(() => {{
  const TOKEN = "{token}";
  const video = document.getElementById("video");
  const encCanvas = document.getElementById("encCanvas");
  const encCtx = encCanvas.getContext("2d", {{ alpha: false, desynchronized: true }});
  const hud = document.getElementById("hud");
  const statusText = document.getElementById("statusText");
  const resBadge = document.getElementById("resBadge");
  const errBox = document.getElementById("errBox");
  const blackout = document.getElementById("blackout");
  const startGate = document.getElementById("startGate");
  const audioOnlyView = document.getElementById("audioOnlyView");
  const aoRing = document.getElementById("aoRing");
  const micMeterWrap = document.getElementById("micMeterWrap");
  const micBarFill = document.getElementById("micBarFill");
  const pcMeterWrap = document.getElementById("pcMeterWrap");
  const pcBarFill = document.getElementById("pcBarFill");
  const routeWarn = document.getElementById("routeWarn");

  const btnStartBoth = document.getElementById("btnStartBoth");
  const btnStartCam = document.getElementById("btnStartCam");
  const btnStartAudioOnly = document.getElementById("btnStartAudioOnly");
  const btnCamToggle = document.getElementById("btnCamToggle");
  const btnMic = document.getElementById("btnMic");
  const btnPcSound = document.getElementById("btnPcSound");
  const btnFlip = document.getElementById("btnFlip");
  const btnFit = document.getElementById("btnFit");
  const btnMirror = document.getElementById("btnMirror");
  const btnBlackout = document.getElementById("btnBlackout");
  const lblCam = document.getElementById("lblCam");
  const lblMic = document.getElementById("lblMic");
  const lblPcSound = document.getElementById("lblPcSound");
  const lblFit = document.getElementById("lblFit");

  let targetW = {init_w};
  let targetH = {init_h};
  let targetFps = {init_fps};
  let lastConfigGen = 0;
  let facingMode = "user";
  let mirrorFrame = false;
  let fillMode = true; // true = Auto 16:9 Fill (face-centered), false = Uncropped Fit
  let camEnabled = false;
  let stream = null;
  let wakeLock = null;

  // Separate dedicated transports: Video (/ws), Mic Upload (/ws-audio), PC Speaker Download (/ws-pc-audio)
  let vidWs = null, vidWsReady = false, vidUseHttp = false, vidTxQueue = [], vidTxBusy = false;
  let audWs = null, audWsReady = false, audUseHttp = false, audTransportStarted = false, audTxQueue = [], audTxBusy = false;
  let pcWs = null, pcWsReady = false, pcStreamAbort = null;

  // Automatic gravity orientation (works even when iPhone Portrait Lock is ON)
  let autoGravityRotDeg = 0;
  let motionListening = false;
  let pendingGravityRot = 0;
  let pendingGravitySince = 0;

  // Hardware WebCodecs H.264 encoder (fed from GPU-oriented 16:9 canvas -> eliminates WebKit sideways bug!)
  let encoder = null;
  let encW = 0, encH = 0, encFps = 0;
  let hwReady = false;
  let useJpegFallback = false;
  let frameIndex = 0;
  let forceNextKey = true;
  let videoSentCount = 0;
  let shownFps = 0;
  let fpsTimer = performance.now();
  let lastCapAt = 0;
  let jpegInFlight = 0;
  let autoBlackoutTimer = null;

  // Unified AudioContext created AFTER getUserMedia so iOS adopts native Bluetooth TWS HFP sample rate!
  let sharedAudioCtx = null;
  let micEnabled = false;
  let micStream = null;
  let micNode = null;
  let micTrackLabel = "";
  let senderWorkletLoaded = false;
  let pcSoundEnabled = false;
  let pcPlayerNode = null;
  let pcPlayerReady = false;
  let pcNextPlayTime = 0;
  let pcCfgPollTimer = null;

  function setAudioSessionType(mode) {{
    try {{
      if (navigator.audioSession && "type" in navigator.audioSession) {{
        navigator.audioSession.type = mode;
      }}
    }} catch (_) {{}}
  }}

  function unlockAudioContextSync(wantMic) {{
    setAudioSessionType(wantMic || micEnabled ? "play-and-record" : "playback");
    if (!sharedAudioCtx) {{
      const AC = window.AudioContext || window.webkitAudioContext;
      // Created SYNCHRONOUSLY inside user tap gesture (NEVER after await!) so iOS Safari never locks it suspended.
      sharedAudioCtx = new AC({{ latencyHint: "interactive" }});
      sharedAudioCtx.onstatechange = () => {{
        if (sharedAudioCtx && sharedAudioCtx.state === "suspended" && (micEnabled || pcSoundEnabled)) {{
          sharedAudioCtx.resume().catch(() => {{}});
        }}
        updateBadge();
      }};
    }}
    if (sharedAudioCtx.state !== "running") {{
      try {{ sharedAudioCtx.resume(); }} catch (_) {{}}
    }}
    try {{
      const b = sharedAudioCtx.createBuffer(1, 1, sharedAudioCtx.sampleRate || 48000);
      const s = sharedAudioCtx.createBufferSource();
      s.buffer = b;
      s.connect(sharedAudioCtx.destination);
      s.start(0);
    }} catch (_) {{}}
    return sharedAudioCtx;
  }}

  async function ensureSharedAudioContext(wantMic) {{
    const ctx = unlockAudioContextSync(!!wantMic);
    if (ctx.state === "suspended") {{
      try {{ await ctx.resume(); }} catch (_) {{}}
    }}
    return ctx;
  }}

  function setStatus(kind, msg) {{
    statusText.className = "status-label" + (kind === "err" ? " err" : "");
    statusText.textContent = msg;
  }}

  function showErr(msg) {{
    errBox.textContent = msg;
    errBox.style.display = msg ? "block" : "none";
  }}

  function updateBadge() {{
    if (!camEnabled) {{
      if (micEnabled) {{
        const khz = sharedAudioCtx ? (Math.round(sharedAudioCtx.sampleRate / 100) / 10) + "kHz" : "Live";
        const st = (sharedAudioCtx && sharedAudioCtx.state !== "running") ? " · Tap" : "";
        const route = micTrackLabel ? (micTrackLabel.length > 18 ? micTrackLabel.slice(0, 18) : micTrackLabel) : "Audio";
        resBadge.textContent = route + " · " + khz + st;
      }} else if (pcSoundEnabled) {{
        resBadge.textContent = "PC Sound Only";
      }} else {{
        resBadge.textContent = "Paused";
      }}
      return;
    }}
    const mode = hwReady ? "HW H.264" : "JPEG";
    resBadge.textContent = (encW || targetW) + "x" + (encH || targetH) + " · " + (shownFps || targetFps) + " fps · " + mode;
  }}

  function setBlackout(on) {{
    blackout.classList.toggle("on", on);
    video.classList.toggle("cool-hidden", on);
    hud.classList.toggle("hidden-blur", on);
    if (!on) scheduleAutoBlackout();
  }}

  function scheduleAutoBlackout() {{
    if (autoBlackoutTimer) clearTimeout(autoBlackoutTimer);
    autoBlackoutTimer = setTimeout(() => {{
      if ((camEnabled || micEnabled) && !blackout.classList.contains("on")) setBlackout(true);
    }}, 25000);
  }}

  async function requestWakeLock() {{
    try {{
      if ("wakeLock" in navigator) wakeLock = await navigator.wakeLock.request("screen");
    }} catch (_) {{}}
  }}

  function onDeviceMotion(ev) {{
    const acc = ev && ev.accelerationIncludingGravity;
    if (!acc || acc.x == null || acc.y == null) return;
    const vw = video.videoWidth || 0;
    const vh = video.videoHeight || 0;
    let cand = autoGravityRotDeg;
    if (vw > vh && vw > 0) {{
      cand = 0;
    }} else {{
      const gx = acc.x, gy = acc.y;
      const ax = Math.abs(gx), ay = Math.abs(gy);
      if (ax > 5.2 && ax > ay * 1.3) {{
        // Dynamic Island on left (gx < 0) => rotate 270 CW (90 CCW); right (gx > 0) => 90 CW
        cand = gx < 0 ? 270 : 90;
      }} else if (ay > 5.2 && ay > ax * 1.3) {{
        cand = gy > 0 ? 180 : 0;
      }}
    }}
    const now = performance.now();
    if (cand !== pendingGravityRot) {{
      pendingGravityRot = cand;
      pendingGravitySince = now;
    }} else if (cand !== autoGravityRotDeg && (now - pendingGravitySince) >= 350) {{
      autoGravityRotDeg = cand;
    }}
  }}

  async function enableAutoRotateSensor() {{
    if (motionListening) return;
    try {{
      if (typeof DeviceMotionEvent !== "undefined" && typeof DeviceMotionEvent.requestPermission === "function") {{
        const res = await DeviceMotionEvent.requestPermission();
        if (res !== "granted") return;
      }}
      window.addEventListener("devicemotion", onDeviceMotion, {{ passive: true }});
      motionListening = true;
    }} catch (_) {{}}
  }}

  function handlePcConfig(cfg) {{
    if (!cfg) return;
    if (typeof cfg.airplayAudioHijack === "boolean") {{
      routeWarn.classList.toggle("on", pcSoundEnabled && cfg.airplayAudioHijack);
    }}
    if (cfg.kr) forceNextKey = true;
    if (cfg.gen && cfg.gen !== lastConfigGen && cfg.w && cfg.h && cfg.fps) {{
      lastConfigGen = cfg.gen;
      applyLiveConfig(cfg.w, cfg.h, cfg.fps);
    }}
  }}

  async function pollAirplayHijackWarning() {{
    if (!pcSoundEnabled) {{
      routeWarn.classList.remove("on");
      return;
    }}
    try {{
      const r = await fetch("/cfg?t=" + encodeURIComponent(TOKEN), {{ cache: "no-store" }});
      if (r.ok) handlePcConfig(await r.json());
    }} catch (_) {{}}
  }}

  // ---- Dedicated Video Transport (/ws + HTTP Keep-Alive /push fallback) ----
  function startVideoTransport() {{
    if (vidWsReady || vidUseHttp) return;
    let settled = false;
    const fb = setTimeout(() => {{
      if (!settled) {{
        settled = true;
        vidUseHttp = true;
        vidWsReady = false;
        try {{ if (vidWs) vidWs.close(); }} catch (_) {{}}
        setStatus("live", camEnabled ? "Live (HTTPS HW)" : "Mic Live");
        drainVideoHttp();
      }}
    }}, 650);
    try {{
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      vidWs = new WebSocket(proto + "//" + location.host + "/ws?t=" + encodeURIComponent(TOKEN));
      vidWs.binaryType = "arraybuffer";
      vidWs.onopen = () => {{
        if (settled) {{ try {{ vidWs.close(); }} catch (_) {{}} return; }}
        settled = true; clearTimeout(fb);
        vidWsReady = true; vidUseHttp = false; forceNextKey = true;
        setStatus("live", camEnabled ? "Live (WSS HW)" : "Mic Live");
      }};
      vidWs.onmessage = (ev) => {{
        if (typeof ev.data === "string") {{
          try {{ handlePcConfig(JSON.parse(ev.data)); }} catch (_) {{}}
        }}
      }};
      vidWs.onerror = () => {{
        if (!settled) {{
          settled = true; clearTimeout(fb);
          vidUseHttp = true; vidWsReady = false;
          setStatus("live", camEnabled ? "Live (HTTPS HW)" : "Mic Live");
          drainVideoHttp();
        }}
      }};
      vidWs.onclose = () => {{
        vidWsReady = false;
        if (!vidUseHttp) {{ vidUseHttp = true; drainVideoHttp(); }}
      }};
    }} catch (_) {{
      clearTimeout(fb); vidUseHttp = true;
    }}
  }}

  function sendVideoPacket(kind, payloadBytes) {{
    const pkt = new Uint8Array(2 + payloadBytes.length);
    pkt[0] = kind;
    pkt[1] = 0; // orientation & mirror already applied cleanly on GPU 16:9 canvas!
    pkt.set(payloadBytes, 2);

    if (vidWsReady && vidWs && vidWs.readyState === WebSocket.OPEN) {{
      if (vidWs.bufferedAmount < 260000) {{
        vidWs.send(pkt);
        recordVideoFrame();
      }} else {{
        forceNextKey = true;
      }}
      return;
    }}
    if (vidUseHttp) {{
      if (vidTxQueue.length >= 4) {{
        vidTxQueue.length = 0;
        forceNextKey = true;
      }}
      vidTxQueue.push(pkt);
      drainVideoHttp();
    }}
  }}

  async function drainVideoHttp() {{
    if (vidTxBusy || vidTxQueue.length === 0) return;
    vidTxBusy = true;
    try {{
      while (vidTxQueue.length > 0) {{
        const batch = vidTxQueue.splice(0, vidTxQueue.length);
        let total = 0;
        for (const p of batch) total += 4 + p.byteLength;
        const body = new Uint8Array(total);
        const dv = new DataView(body.buffer);
        let off = 0;
        for (const p of batch) {{
          dv.setUint32(off, p.byteLength, false); off += 4;
          body.set(p, off); off += p.byteLength;
        }}
        const resp = await fetch("/push?t=" + encodeURIComponent(TOKEN), {{
          method: "POST", body, cache: "no-store"
        }});
        if (resp.ok) {{
          for (let i = 0; i < batch.length; i++) recordVideoFrame();
          const cfg = await resp.json().catch(() => null);
          handlePcConfig(cfg);
        }} else {{
          break;
        }}
      }}
    }} catch (_) {{
      await new Promise(r => setTimeout(r, 200));
    }} finally {{
      vidTxBusy = false;
      if (vidTxQueue.length > 0) drainVideoHttp();
    }}
  }}

  function recordVideoFrame() {{
    videoSentCount++;
    const now = performance.now();
    const dt = now - fpsTimer;
    if (dt >= 1000) {{
      shownFps = Math.round((videoSentCount * 1000) / dt);
      videoSentCount = 0;
      fpsTimer = now;
      updateBadge();
    }}
  }}

  // ---- Dedicated Mic Upload Transport (/ws-audio + HTTP Keep-Alive /push-audio) ----
  function startAudioTransport() {{
    if (audWsReady || audUseHttp || audTransportStarted) return;
    audTransportStarted = true;
    let settled = false;
    const fb = setTimeout(() => {{
      if (!settled) {{
        settled = true; audUseHttp = true; audWsReady = false;
        try {{ if (audWs) audWs.close(); }} catch (_) {{}}
        if (!camEnabled) setStatus("live", pcSoundEnabled ? "Audio Live (HTTPS)" : "Mic Live (HTTPS)");
        drainAudioHttp();
      }}
    }}, 400);
    try {{
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      audWs = new WebSocket(proto + "//" + location.host + "/ws-audio?t=" + encodeURIComponent(TOKEN));
      audWs.binaryType = "arraybuffer";
      audWs.onopen = () => {{
        if (settled) {{ try {{ audWs.close(); }} catch (_) {{}} return; }}
        settled = true; clearTimeout(fb);
        audWsReady = true; audUseHttp = false;
        if (!camEnabled) setStatus("live", pcSoundEnabled ? "Audio Live (WSS)" : "Mic Live (WSS)");
        // Flush any mic packets captured while WebSocket handshake was in flight
        while (audTxQueue.length > 0 && audWs.readyState === WebSocket.OPEN) {{
          audWs.send(audTxQueue.shift());
        }}
      }};
      audWs.onerror = () => {{
        if (!settled) {{
          settled = true; clearTimeout(fb);
          audUseHttp = true; audWsReady = false;
          if (!camEnabled) setStatus("live", pcSoundEnabled ? "Audio Live (HTTPS)" : "Mic Live (HTTPS)");
          drainAudioHttp();
        }}
      }};
      audWs.onclose = () => {{
        audWsReady = false;
        if (!audUseHttp) {{
          audUseHttp = true;
          drainAudioHttp();
        }}
      }};
    }} catch (_) {{
      clearTimeout(fb); audUseHttp = true;
      drainAudioHttp();
    }}
  }}

  function sendAudioPacket(payloadBytes) {{
    const pkt = new Uint8Array(2 + payloadBytes.length);
    pkt[0] = 4; // PKT_AUDIO_PCM
    pkt[1] = 0;
    pkt.set(payloadBytes, 2);

    if (audWsReady && audWs && audWs.readyState === WebSocket.OPEN) {{
      if (audWs.bufferedAmount < 64000) audWs.send(pkt);
      return;
    }}
    // Always queue packets from frame #1 (even during WS handshake) so zero speech is lost
    if (audTxQueue.length >= 8) audTxQueue.splice(0, audTxQueue.length - 4);
    audTxQueue.push(pkt);
    if (audUseHttp) drainAudioHttp();
  }}

  async function drainAudioHttp() {{
    if (audTxBusy || audTxQueue.length === 0) return;
    audTxBusy = true;
    try {{
      while (audTxQueue.length > 0) {{
        const batch = audTxQueue.splice(0, audTxQueue.length);
        let total = 0;
        for (const p of batch) total += 4 + p.byteLength;
        const body = new Uint8Array(total);
        const dv = new DataView(body.buffer);
        let off = 0;
        for (const p of batch) {{
          dv.setUint32(off, p.byteLength, false); off += 4;
          body.set(p, off); off += p.byteLength;
        }}
        await fetch("/push-audio?t=" + encodeURIComponent(TOKEN), {{
          method: "POST", body, cache: "no-store"
        }});
      }}
    }} catch (_) {{
      await new Promise(r => setTimeout(r, 40));
    }} finally {{
      audTxBusy = false;
      if (audTxQueue.length > 0 && audUseHttp) drainAudioHttp();
    }}
  }}

  // ---- Hardware VideoToolbox H.264 Encoder (ALWAYS true 16:9 landscape!) ----
  async function initHardwareEncoder(w, h, fps) {{
    if (typeof VideoEncoder === "undefined" || typeof VideoFrame === "undefined") {{
      useJpegFallback = true; hwReady = false; return;
    }}
    const ew = Math.max(2, w & ~1);
    const eh = Math.max(2, h & ~1);
    if (encCanvas.width !== ew || encCanvas.height !== eh) {{
      encCanvas.width = ew;
      encCanvas.height = eh;
    }}
    const bitrate = (ew >= 1920)
      ? (fps >= 50 ? 6000000 : 4000000)
      : (fps >= 50 ? 3600000 : 2400000);

    const codecs = ["avc1.42E02A", "avc1.42E028", "avc1.420028", "avc1.42E01F", "avc1.42001F", "avc1.640028"];
    let chosenCfg = null;
    for (const codec of codecs) {{
      const cfg = {{
        codec, width: ew, height: eh, bitrate, framerate: fps,
        hardwareAcceleration: "prefer-hardware",
        latencyMode: "realtime",
        avc: {{ format: "annexb" }}
      }};
      try {{
        const sup = await VideoEncoder.isConfigSupported(cfg);
        if (sup && sup.supported) {{ chosenCfg = sup.config || cfg; break; }}
      }} catch (_) {{}}
    }}
    if (!chosenCfg) {{ useJpegFallback = true; hwReady = false; return; }}
    try {{
      if (encoder) {{ try {{ encoder.close(); }} catch (_) {{}} encoder = null; }}
      encoder = new VideoEncoder({{
        output: (chunk) => {{
          const data = new Uint8Array(chunk.byteLength);
          chunk.copyTo(data);
          sendVideoPacket(chunk.type === "key" ? 1 : 2, data);
        }},
        error: () => {{ hwReady = false; useJpegFallback = true; }}
      }});
      encoder.configure(chosenCfg);
      encW = ew; encH = eh; encFps = fps;
      hwReady = true; useJpegFallback = false; forceNextKey = true;
      updateBadge();
    }} catch (_) {{
      hwReady = false; useJpegFallback = true;
    }}
  }}

  // GPU-accelerated orientation-corrected 16:9 blit (completely eliminates WebKit sideways bug!)
  function renderOriented16x9ToCanvas() {{
    const vw = video.videoWidth;
    const vh = video.videoHeight;
    const cw = encCanvas.width;
    const ch = encCanvas.height;
    const rot = (vw < vh) ? autoGravityRotDeg : 0; // rotate only when Portrait Lock kept video vertical

    encCtx.save();
    encCtx.fillStyle = "#080a0f";
    encCtx.fillRect(0, 0, cw, ch);

    // Move origin to center of output 16:9 canvas, apply optional mirror & gravity rotation
    encCtx.translate(cw / 2, ch / 2);
    if (mirrorFrame) encCtx.scale(-1, 1);
    if (rot !== 0) encCtx.rotate((rot * Math.PI) / 180);

    // Effective source dimensions in the rotated canvas coordinate space
    const effW = (rot === 90 || rot === 270) ? vh : vw;
    const effH = (rot === 90 || rot === 270) ? vw : vh;

    // Scale to Fill (aspect-cover) or Fit (aspect-contain) the 16:9 canvas cleanly
    const scale = fillMode
      ? Math.max(cw / effW, ch / effH)
      : Math.min(cw / effW, ch / effH);

    // Draw dimensions in unrotated video axes (note: after canvas rotation, video axes align with eff axes)
    const drawW = vw * scale;
    const drawH = vh * scale;

    // Gentle upward face bias (+10% toward top of portrait frame) when center-cropping upright portrait to 16:9
    let offsetY = 0;
    if (fillMode && rot === 0 && vh > vw && drawH > ch) {{
      offsetY = (drawH - ch) * 0.14;
    }}
    encCtx.drawImage(video, -drawW / 2, -drawH / 2 + offsetY, drawW, drawH);
    encCtx.restore();
  }}

  async function startCamera() {{
    try {{
      showErr("");
      stopCameraTracksOnly();
      const wantLong = Math.max(targetW, targetH);
      const wantShort = Math.min(targetW, targetH);
      const isPort = window.innerHeight > window.innerWidth;
      stream = await navigator.mediaDevices.getUserMedia({{
        audio: false,
        video: {{
          facingMode: {{ ideal: facingMode }},
          width: {{ ideal: isPort ? wantShort : wantLong }},
          height: {{ ideal: isPort ? wantLong : wantShort }},
          frameRate: {{ ideal: targetFps, max: targetFps }}
        }}
      }});
      video.srcObject = stream;
      await video.play();
      camEnabled = true;
      hud.classList.remove("audio-only");
      audioOnlyView.classList.remove("on");
      btnCamToggle.classList.add("active");
      lblCam.textContent = "Cam";
      startVideoTransport();
      await initHardwareEncoder(targetW, targetH, targetFps);
      updateBadge();
      requestWakeLock();
      scheduleAutoBlackout();
      armNextFrameCallback();
    }} catch (e) {{
      setStatus("err", "Camera blocked");
      showErr("Tap Allow for Camera access. Details: " + (e && e.message ? e.message : e));
    }}
  }}

  function stopCameraTracksOnly() {{
    if (stream) {{
      stream.getTracks().forEach(t => t.stop());
      stream = null;
    }}
    video.srcObject = null;
    if (encoder) {{
      try {{ encoder.close(); }} catch (_) {{}}
      encoder = null;
    }}
    hwReady = false;
  }}

  function enterAudioOnlyMode() {{
    camEnabled = false;
    stopCameraTracksOnly();
    hud.classList.add("audio-only");
    audioOnlyView.classList.add("on");
    btnCamToggle.classList.remove("active");
    lblCam.textContent = "Cam Off";
    updateBadge();
  }}

  async function applyLiveConfig(w, h, fps) {{
    targetW = w; targetH = h; targetFps = fps;
    updateBadge();
    if (!camEnabled || !stream) return;
    await initHardwareEncoder(targetW, targetH, targetFps);
    const track = stream.getVideoTracks()[0];
    if (track && track.applyConstraints) {{
      try {{
        await track.applyConstraints({{
          width: {{ ideal: targetW }},
          height: {{ ideal: targetH }},
          frameRate: {{ ideal: targetFps, max: targetFps }}
        }});
      }} catch (_) {{}}
    }}
  }}

  function onCameraFrame(now) {{
    if (!camEnabled) return;
    armNextFrameCallback();
    if (!video.videoWidth || !video.videoHeight || video.readyState < 2) return;
    if (!vidWsReady && !vidUseHttp) return;

    const minInterval = 1000 / Math.max(10, Math.min(60, targetFps));
    if ((now - lastCapAt) < (minInterval * 0.94)) return;
    lastCapAt = now;

    if (hwReady && encoder && encoder.state === "configured") {{
      if (encoder.encodeQueueSize > 2) return;
      try {{
        renderOriented16x9ToCanvas();
        const vf = new VideoFrame(encCanvas, {{ timestamp: Math.round(now * 1000) }});
        const isKey = forceNextKey || (frameIndex % Math.max(30, targetFps * 2) === 0);
        forceNextKey = false;
        frameIndex++;
        encoder.encode(vf, {{ keyFrame: isKey }});
        vf.close();
      }} catch (_) {{}}
      return;
    }}

    if (useJpegFallback && jpegInFlight < 2) {{
      if (encCanvas.width !== 1280 || encCanvas.height !== 720) {{
        encCanvas.width = 1280; encCanvas.height = 720;
      }}
      renderOriented16x9ToCanvas();
      jpegInFlight++;
      encCanvas.toBlob((blob) => {{
        if (!blob) {{ jpegInFlight--; return; }}
        blob.arrayBuffer().then((buf) => {{
          sendVideoPacket(3, new Uint8Array(buf));
          jpegInFlight--;
        }}).catch(() => {{ jpegInFlight--; }});
      }}, "image/jpeg", 0.72);
    }}
  }}

  function armNextFrameCallback() {{
    if (!camEnabled) return;
    if (video.requestVideoFrameCallback) {{
      video.requestVideoFrameCallback((now) => onCameraFrame(now));
    }} else {{
      requestAnimationFrame(onCameraFrame);
    }}
  }}

  // ---- Broadcast-Smooth Studio Mic via AudioWorklet (20 ms frames off main thread!) ----
  function updateMicMeterUi(pct) {{
    micBarFill.style.width = pct + "%";
    if (!camEnabled && micEnabled) {{
      const s = 1.0 + (pct / 500);
      aoRing.style.transform = "scale(" + s.toFixed(3) + ")";
    }}
  }}

  async function startMic() {{
    if (micEnabled) return;
    try {{
      showErr("");
      // Create/unlock AudioContext synchronously before any await so iOS Safari keeps it running!
      const micCtx = unlockAudioContextSync(true);
      startAudioTransport();
      micStream = await navigator.mediaDevices.getUserMedia({{
        video: false,
        audio: {{
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
          channelCount: 1
        }}
      }});
      // Kick iOS AVAudioSession into play-and-record right after getUserMedia to reclaim Bluetooth TWS routing!
      setAudioSessionType("play-and-record");
      if (micCtx.state !== "running") {{
        try {{ await micCtx.resume(); }} catch (_) {{}}
      }}
      const aTrack = micStream.getAudioTracks()[0];
      micTrackLabel = (aTrack && aTrack.label) ? aTrack.label.trim() : "Mic";

      const sr = Math.round(micCtx.sampleRate || 48000);
      const src = micCtx.createMediaStreamSource(micStream);
      const silentGain = micCtx.createGain();
      silentGain.gain.value = 0;

      // Prefer real-time AudioWorkletProcessor (iOS Safari 14.5+) so UI/video never stutters audio!
      let usedWorklet = false;
      if (micCtx.audioWorklet) {{
        try {{
          const frameSamples = Math.max(120, Math.round(sr / 100)); // ultra-low-latency 10 ms mic frames (1 TCP packet!)
          if (!senderWorkletLoaded) {{
            const workletCode = `
            class PcmSender extends AudioWorkletProcessor {{
              constructor() {{
                super();
                this.buf = new Int16Array(${{frameSamples}});
                this.pos = 0;
              }}
              process(inputs) {{
                const inp = inputs[0];
                if (!inp || !inp[0]) return true;
                const ch = inp[0];
                for (let i = 0; i < ch.length; i++) {{
                  let s = ch[i];
                  if (s > 1) s = 1; else if (s < -1) s = -1;
                  this.buf[this.pos++] = s < 0 ? (s * 32768) | 0 : (s * 32767) | 0;
                  if (this.pos >= this.buf.length) {{
                    const copy = this.buf.slice(0);
                    this.port.postMessage(copy.buffer, [copy.buffer]);
                    this.pos = 0;
                  }}
                }}
                return true;
              }}
            }}
            registerProcessor("il-pcm-sender", PcmSender);
          `;
            const blobUrl = URL.createObjectURL(new Blob([workletCode], {{ type: "application/javascript" }}));
            await micCtx.audioWorklet.addModule(blobUrl);
            URL.revokeObjectURL(blobUrl);
            senderWorkletLoaded = true;
          }}
          const wn = new AudioWorkletNode(micCtx, "il-pcm-sender", {{ numberOfInputs: 1, numberOfOutputs: 1, channelCount: 1 }});
          wn.port.onmessage = (ev) => {{
            if (!micEnabled) return;
            const pcm = new Int16Array(ev.data);
            const out = new Uint8Array(4 + pcm.byteLength);
            const dv = new DataView(out.buffer);
            dv.setUint32(0, sr, false);
            out.set(new Uint8Array(ev.data), 4);
            sendAudioPacket(out);
            let sum = 0;
            for (let i = 0; i < pcm.length; i += 4) {{ const v = pcm[i] / 32768; sum += v * v; }}
            const rms = Math.sqrt(sum / (pcm.length / 4));
            updateMicMeterUi(Math.min(100, Math.round(rms * 320)));
          }};
          src.connect(wn);
          wn.connect(silentGain);
          silentGain.connect(micCtx.destination);
          micNode = wn;
          usedWorklet = true;
        }} catch (_) {{}}
      }}

      if (!usedWorklet) {{
        const sp = micCtx.createScriptProcessor(1024, 1, 1);
        sp.onaudioprocess = (ev) => {{
          if (!micEnabled) return;
          const ch = ev.inputBuffer.getChannelData(0);
          const out = new Uint8Array(4 + ch.length * 2);
          const dv = new DataView(out.buffer);
          dv.setUint32(0, sr, false);
          let sum = 0;
          for (let i = 0; i < ch.length; i++) {{
            const s = Math.max(-1, Math.min(1, ch[i]));
            sum += s * s;
            dv.setInt16(4 + i * 2, s < 0 ? s * 32768 : s * 32767, true);
          }}
          sendAudioPacket(out);
          updateMicMeterUi(Math.min(100, Math.round(Math.sqrt(sum / ch.length) * 320)));
        }};
        src.connect(sp);
        sp.connect(silentGain);
        silentGain.connect(micCtx.destination);
        micNode = sp;
      }}

      micEnabled = true;
      btnMic.classList.add("active");
      lblMic.textContent = "Mic On";
      micMeterWrap.classList.add("on");
      updateBadge();
      requestWakeLock();
    }} catch (e) {{
      showErr("Microphone permission failed: " + (e && e.message ? e.message : e));
    }}
  }}

  function stopMic() {{
    micEnabled = false;
    micTrackLabel = "";
    btnMic.classList.remove("active");
    lblMic.textContent = "Mic";
    micMeterWrap.classList.remove("on");
    updateMicMeterUi(0);
    try {{ if (micNode) micNode.disconnect(); }} catch (_) {{}}
    try {{ if (micStream) micStream.getTracks().forEach(t => t.stop()); }} catch (_) {{}}
    micNode = null; micStream = null;
    setAudioSessionType(pcSoundEnabled ? "playback" : "auto");
    updateBadge();
  }}

  // ---- Ultra-Low-Latency PC Speaker -> iPhone TWS Player (28 ms Self-Adapting Jitter Ring) ----
  async function initPcAudioPlayer() {{
    const ctx = await ensureSharedAudioContext(false);
    if (pcPlayerReady && pcPlayerNode) return;
    if (ctx.audioWorklet) {{
      try {{
        const playerCode = `
          class PcmPlayer extends AudioWorkletProcessor {{
            constructor() {{
              super();
              this.cap = 65536;
              this.mask = 65535;
              this.lBuf = new Float32Array(this.cap);
              this.rBuf = new Float32Array(this.cap);
              this.rIdx = 0;
              this.wIdx = 0;
              this.count = 0;
              this.frac = 0;
              this.primed = false;
              this.fadeInLeft = 0;
              this.fadeInTotal = 96;
              // Self-adapting Wi-Fi cushion: starts ultra-tight at 28 ms (~5x lower latency!),
              // auto-widens only on real Wi-Fi underrun and heals back down to 28 ms after 12s clean.
              this.targetMs = 28;
              this.cleanQuanta = 0;
              this.recalcBounds();
              this.lastL = 0;
              this.lastR = 0;
              this.port.onmessage = (ev) => {{
                const d = ev.data;
                const lIn = d.l, rIn = d.r;
                const n = lIn.length;
                for (let i = 0; i < n; i++) {{
                  this.lBuf[this.wIdx] = lIn[i];
                  this.rBuf[this.wIdx] = rIn[i];
                  this.wIdx = (this.wIdx + 1) & this.mask;
                  if (this.count < this.cap - 2) {{
                    this.count++;
                  }} else {{
                    this.rIdx = (this.rIdx + 1) & this.mask;
                  }}
                }}
                if (this.count > this.maxLag) {{
                  const drop = this.count - this.prefill;
                  this.rIdx = (this.rIdx + drop) & this.mask;
                  this.count -= drop;
                  this.frac = 0;
                  this.fadeInLeft = this.fadeInTotal;
                }}
              }};
            }}
            recalcBounds() {{
              const ms = this.targetMs;
              this.prefill = Math.max(256, Math.round(sampleRate * (ms / 1000)));
              this.lowWater = Math.max(160, Math.round(sampleRate * (Math.max(12, ms - 12) / 1000)));
              this.highWater = Math.max(512, Math.round(sampleRate * ((ms + 22) / 1000)));
              this.maxLag = Math.max(1024, Math.round(sampleRate * ((ms + 85) / 1000)));
            }}
            process(_inputs, outputs) {{
              const out = outputs[0];
              if (!out || out.length === 0) return true;
              const outL = out[0];
              const outR = out.length > 1 ? out[1] : null;
              const n = outL.length;
              if (!this.primed) {{
                if (this.count >= this.prefill) {{
                  this.primed = true;
                  this.frac = 0;
                  this.fadeInLeft = this.fadeInTotal;
                }} else {{
                  outL.fill(0);
                  if (outR) outR.fill(0);
                  return true;
                }}
              }}
              // Smooth drift control keeps latency locked to targetMs (~28 ms) without ever dropping audio
              let step = 1.0;
              if (this.count > this.highWater) {{
                step = (this.count > this.highWater + this.prefill) ? 1.012 : 1.006;
              }} else if (this.count < this.lowWater) {{
                step = 0.994;
              }}
              const need = Math.ceil(n * step) + 2;
              if (this.count >= need) {{
                this.cleanQuanta++;
                if (this.targetMs > 28 && this.cleanQuanta > Math.round((sampleRate / n) * 12)) {{
                  this.targetMs = Math.max(28, this.targetMs - 4);
                  this.cleanQuanta = 0;
                  this.recalcBounds();
                }}
                for (let i = 0; i < n; i++) {{
                  const i0 = this.rIdx;
                  const i1 = (i0 + 1) & this.mask;
                  const f = this.frac;
                  let lv = this.lBuf[i0] + (this.lBuf[i1] - this.lBuf[i0]) * f;
                  let rv = this.rBuf[i0] + (this.rBuf[i1] - this.rBuf[i0]) * f;
                  if (this.fadeInLeft > 0) {{
                    const g = 1.0 - (this.fadeInLeft / this.fadeInTotal);
                    lv *= g;
                    rv *= g;
                    this.fadeInLeft--;
                  }}
                  outL[i] = lv;
                  if (outR) outR[i] = rv;
                  this.frac += step;
                  const adv = this.frac | 0;
                  if (adv > 0) {{
                    this.rIdx = (this.rIdx + adv) & this.mask;
                    this.count -= adv;
                    this.frac -= adv;
                  }}
                }}
                this.lastL = outL[n - 1];
                this.lastR = outR ? outR[n - 1] : this.lastL;
              }} else {{
                // Clickless fade-out on Wi-Fi spike and smoothly widen target by +10 ms (max 90 ms)
                this.primed = false;
                this.cleanQuanta = 0;
                if (this.targetMs < 90) {{
                  this.targetMs = Math.min(90, this.targetMs + 10);
                  this.recalcBounds();
                }}
                const fadeN = Math.min(64, n);
                for (let i = 0; i < n; i++) {{
                  const g = i < fadeN ? (fadeN - 1 - i) / fadeN : 0;
                  outL[i] = this.lastL * g;
                  if (outR) outR[i] = this.lastR * g;
                }}
                this.lastL = 0;
                this.lastR = 0;
              }}
              return true;
            }}
          }}
          registerProcessor("il-pcm-player", PcmPlayer);
        `;
        const blobUrl = URL.createObjectURL(new Blob([playerCode], {{ type: "application/javascript" }}));
        await ctx.audioWorklet.addModule(blobUrl);
        URL.revokeObjectURL(blobUrl);
        pcPlayerNode = new AudioWorkletNode(ctx, "il-pcm-player", {{ numberOfInputs: 0, numberOfOutputs: 1, outputChannelCount: [2] }});
        // Connect directly to ctx.destination (avoids iOS WebKit's silent createMediaStreamDestination -> <audio> bug!)
        pcPlayerNode.connect(ctx.destination);
        pcPlayerReady = true;
      }} catch (_) {{
        pcPlayerReady = false;
      }}
    }}
  }}

  function handleIncomingPcAudioPacket(bytes) {{
    if (!pcSoundEnabled || bytes.length < 11 || bytes[0] !== 5) return;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const srcRate = dv.getUint32(2, false) || 48000;
    const pcmOff = 7;
    const frames = Math.floor((bytes.byteLength - pcmOff) / 4);
    if (frames <= 0) return;

    const ctx = sharedAudioCtx;
    if (!ctx) return;
    const dstRate = Math.round(ctx.sampleRate || 48000);
    const outFrames = (srcRate === dstRate) ? frames : Math.max(1, Math.round(frames * dstRate / srcRate));
    const lOut = new Float32Array(outFrames);
    const rOut = new Float32Array(outFrames);
    if (srcRate === dstRate) {{
      for (let i = 0; i < frames; i++) {{
        const off = pcmOff + i * 4;
        lOut[i] = dv.getInt16(off, true) / 32768;
        rOut[i] = dv.getInt16(off + 2, true) / 32768;
      }}
    }} else if (srcRate > dstRate) {{
      // Anti-aliased boxcar downsampling (e.g. Windows 48 kHz -> iPhone TWS HFP 16/24 kHz)
      const ratio = srcRate / dstRate;
      for (let i = 0; i < outFrames; i++) {{
        const s0 = Math.floor(i * ratio);
        const s1 = Math.min(frames, Math.max(s0 + 1, Math.floor((i + 1) * ratio)));
        let sumL = 0, sumR = 0;
        for (let k = s0; k < s1; k++) {{
          const off = pcmOff + k * 4;
          sumL += dv.getInt16(off, true);
          sumR += dv.getInt16(off + 2, true);
        }}
        const inv = 1 / ((s1 - s0) * 32768);
        lOut[i] = sumL * inv;
        rOut[i] = sumR * inv;
      }}
    }} else {{
      // Smooth linear interpolation when upsampling
      const ratio = srcRate / dstRate;
      for (let i = 0; i < outFrames; i++) {{
        const pos = i * ratio;
        const i0 = Math.min(frames - 1, Math.floor(pos));
        const i1 = Math.min(frames - 1, i0 + 1);
        const frac = pos - i0;
        const off0 = pcmOff + i0 * 4;
        const off1 = pcmOff + i1 * 4;
        const l0 = dv.getInt16(off0, true), l1 = dv.getInt16(off1, true);
        const r0 = dv.getInt16(off0 + 2, true), r1 = dv.getInt16(off1 + 2, true);
        lOut[i] = (l0 + (l1 - l0) * frac) / 32768;
        rOut[i] = (r0 + (r1 - r0) * frac) / 32768;
      }}
    }}

    // Update live blue PC Sound RX bar so user can confirm Windows audio frames are arriving
    let rxSum = 0;
    const rxStep = Math.max(1, Math.floor(outFrames / 32));
    let rxCnt = 0;
    for (let i = 0; i < outFrames; i += rxStep) {{
      const v = (lOut[i] + rOut[i]) * 0.5;
      rxSum += v * v;
      rxCnt++;
    }}
    const rxRms = rxCnt > 0 ? Math.sqrt(rxSum / rxCnt) : 0;
    pcBarFill.style.width = Math.min(100, Math.round(rxRms * 340)) + "%";

    if (pcPlayerReady && pcPlayerNode) {{
      pcPlayerNode.port.postMessage({{ l: lOut, r: rOut }}, [lOut.buffer, rOut.buffer]);
    }} else {{
      // Fallback BufferSource scheduler if AudioWorklet unavailable
      const ab = ctx.createBuffer(2, outFrames, dstRate);
      ab.copyToChannel(lOut, 0);
      ab.copyToChannel(rOut, 1);
      const src = ctx.createBufferSource();
      src.buffer = ab;
      src.connect(ctx.destination);
      const now = ctx.currentTime;
      if (pcNextPlayTime < now || pcNextPlayTime > now + 0.22) pcNextPlayTime = now + 0.05;
      src.start(pcNextPlayTime);
      pcNextPlayTime += ab.duration;
    }}
  }}

  // ---- Dedicated Send-Only PC Speaker Transport (/ws-pc-audio + /stream-pc-audio fallback) ----
  function startPcAudioTransport() {{
    if (!pcSoundEnabled || pcWsReady || pcStreamAbort) return;
    let settled = false;
    const fb = setTimeout(() => {{
      if (!settled && pcSoundEnabled) {{
        settled = true; pcWsReady = false;
        try {{ if (pcWs) pcWs.close(); }} catch (_) {{}}
        pcWs = null;
        startPcAudioHttpStream();
      }}
    }}, 450);
    try {{
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      pcWs = new WebSocket(proto + "//" + location.host + "/ws-pc-audio?t=" + encodeURIComponent(TOKEN));
      pcWs.binaryType = "arraybuffer";
      pcWs.onopen = () => {{
        if (settled || !pcSoundEnabled) {{ try {{ pcWs.close(); }} catch (_) {{}} return; }}
        settled = true; clearTimeout(fb);
        pcWsReady = true;
      }};
      pcWs.onmessage = (ev) => {{
        if (ev.data instanceof ArrayBuffer) {{
          handleIncomingPcAudioPacket(new Uint8Array(ev.data));
        }}
      }};
      pcWs.onerror = () => {{
        if (!settled && pcSoundEnabled) {{
          settled = true; clearTimeout(fb);
          pcWsReady = false;
          startPcAudioHttpStream();
        }}
      }};
      pcWs.onclose = () => {{
        pcWsReady = false;
        pcWs = null;
        if (pcSoundEnabled && !pcStreamAbort) {{
          startPcAudioHttpStream();
        }}
      }};
    }} catch (_) {{
      clearTimeout(fb);
      if (pcSoundEnabled) startPcAudioHttpStream();
    }}
  }}

  async function startPcAudioHttpStream() {{
    if (!pcSoundEnabled || pcStreamAbort) return;
    pcStreamAbort = new AbortController();
    const sig = pcStreamAbort.signal;
    try {{
      const resp = await fetch("/stream-pc-audio?t=" + encodeURIComponent(TOKEN), {{
        signal: sig, cache: "no-store"
      }});
      if (!resp.ok || !resp.body) return;
      const reader = resp.body.getReader();
      let buf = new Uint8Array(0);
      while (pcSoundEnabled && !sig.aborted) {{
        const {{ done, value }} = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        const merged = new Uint8Array(buf.byteLength + value.byteLength);
        merged.set(buf, 0);
        merged.set(value, buf.byteLength);
        buf = merged;
        let off = 0;
        while (off + 4 <= buf.byteLength) {{
          const dv = new DataView(buf.buffer, buf.byteOffset + off, 4);
          const pktLen = dv.getUint32(0, false);
          if (pktLen < 7 || pktLen > 262144) {{ off = buf.byteLength; break; }}
          if (off + 4 + pktLen > buf.byteLength) break;
          handleIncomingPcAudioPacket(buf.subarray(off + 4, off + 4 + pktLen));
          off += 4 + pktLen;
        }}
        if (off > 0) buf = buf.slice(off);
      }}
    }} catch (_) {{}}
    pcStreamAbort = null;
    if (pcSoundEnabled && !pcWsReady) {{
      setTimeout(() => {{ if (pcSoundEnabled && !pcWsReady) startPcAudioHttpStream(); }}, 450);
    }}
  }}

  async function startPcSound() {{
    if (pcSoundEnabled) return;
    pcSoundEnabled = true;
    btnPcSound.classList.add("accent");
    lblPcSound.textContent = "PC On";
    pcMeterWrap.classList.add("on");
    if (!micEnabled) setAudioSessionType("playback");
    await initPcAudioPlayer();
    startPcAudioTransport();
    pollAirplayHijackWarning();
    if (pcCfgPollTimer) clearInterval(pcCfgPollTimer);
    pcCfgPollTimer = setInterval(pollAirplayHijackWarning, 3500);
    updateBadge();
    requestWakeLock();
  }}

  function stopPcSound() {{
    pcSoundEnabled = false;
    btnPcSound.classList.remove("accent");
    lblPcSound.textContent = "PC Sound";
    pcMeterWrap.classList.remove("on");
    pcBarFill.style.width = "0%";
    routeWarn.classList.remove("on");
    if (pcCfgPollTimer) {{ clearInterval(pcCfgPollTimer); pcCfgPollTimer = null; }}
    pcWsReady = false;
    if (pcWs) {{
      try {{ pcWs.close(); }} catch (_) {{}}
      pcWs = null;
    }}
    if (pcStreamAbort) {{
      try {{ pcStreamAbort.abort(); }} catch (_) {{}}
      pcStreamAbort = null;
    }}
    if (!micEnabled) setAudioSessionType("auto");
    updateBadge();
  }}

  // ---- Start Gate + Controls ----
  btnStartBoth.onclick = async () => {{
    // Unlock AudioContext SYNCHRONOUSLY as the very first action inside the tap gesture!
    unlockAudioContextSync(true);
    startGate.classList.add("hidden");
    await enableAutoRotateSensor();
    await startCamera();
    await startMic();
    await startPcSound();
  }};
  btnStartCam.onclick = async () => {{
    startGate.classList.add("hidden");
    await enableAutoRotateSensor();
    await startCamera();
  }};
  btnStartAudioOnly.onclick = async () => {{
    // Unlock AudioContext SYNCHRONOUSLY as the very first action inside the tap gesture!
    unlockAudioContextSync(true);
    startGate.classList.add("hidden");
    enterAudioOnlyMode();
    await startMic();
    await startPcSound();
    setStatus("live", "Audio Only (Mic + PC Sound)");
  }};

  // Safety net: any tap anywhere resumes a suspended iOS Safari AudioContext immediately
  document.addEventListener("touchend", () => {{
    if (sharedAudioCtx && sharedAudioCtx.state !== "running" && (micEnabled || pcSoundEnabled)) {{
      sharedAudioCtx.resume().catch(() => {{}});
    }}
  }}, {{ passive: true }});
  document.addEventListener("click", () => {{
    if (sharedAudioCtx && sharedAudioCtx.state !== "running" && (micEnabled || pcSoundEnabled)) {{
      sharedAudioCtx.resume().catch(() => {{}});
    }}
  }}, {{ passive: true }});

  btnCamToggle.onclick = () => {{
    if (camEnabled) {{
      enterAudioOnlyMode();
    }} else {{
      startCamera();
    }}
    scheduleAutoBlackout();
  }};
  btnMic.onclick = () => {{
    if (micEnabled) stopMic(); else startMic();
    scheduleAutoBlackout();
  }};
  btnPcSound.onclick = () => {{
    if (pcSoundEnabled) stopPcSound(); else startPcSound();
    scheduleAutoBlackout();
  }};
  btnFlip.onclick = () => {{
    facingMode = (facingMode === "user") ? "environment" : "user";
    if (camEnabled) startCamera();
    scheduleAutoBlackout();
  }};
  btnFit.onclick = () => {{
    fillMode = !fillMode;
    btnFit.classList.toggle("active", fillMode);
    lblFit.textContent = fillMode ? "Fill" : "Fit";
    scheduleAutoBlackout();
  }};
  btnMirror.onclick = () => {{
    mirrorFrame = !mirrorFrame;
    btnMirror.classList.toggle("active", mirrorFrame);
    video.classList.toggle("mirrored", mirrorFrame);
    scheduleAutoBlackout();
  }};
  btnBlackout.onclick = () => setBlackout(true);
  blackout.onclick = () => setBlackout(false);
  document.addEventListener("visibilitychange", () => {{
    if (document.visibilityState === "visible") {{
      requestWakeLock();
      if (sharedAudioCtx && sharedAudioCtx.state === "suspended") sharedAudioCtx.resume().catch(() => {{}});
    }}
  }});
}})();
</script>
</body>
</html>"##
    )
}

// ============================================================================
// Pure-Rust X.509 v3 Local CA & Leaf Server Certificate Generator (ECDSA P-256)
// ============================================================================

struct StoredRootCa {
    pkcs8_der: Vec<u8>,
    cert_der: Vec<u8>,
    ski: [u8; 20],
}

fn pki_dir() -> PathBuf {
    app_paths::resolve_app_data_dir().join("safari_cam_pki")
}

fn build_tls_server_config(lan_ip: Ipv4Addr) -> Result<Arc<rustls::ServerConfig>, String> {
    let ca = load_or_create_root_ca()?;
    let (leaf_pkcs8, leaf_cert_der) = issue_leaf_server_cert(&ca, lan_ip)?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert_chain = vec![
        CertificateDer::from(leaf_cert_der),
        CertificateDer::from(ca.cert_der),
    ];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8));

    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config error: {e}"))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .map_err(|e| format!("TLS cert config error: {e}"))?;
    Ok(Arc::new(cfg))
}

fn load_or_create_root_ca() -> Result<StoredRootCa, String> {
    let dir = pki_dir();
    let path = dir.join("root_ca.json");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let (Some(k_hex), Some(c_hex)) = (
                v.get("pkcs8_hex").and_then(|x| x.as_str()),
                v.get("cert_hex").and_then(|x| x.as_str()),
            ) {
                if let (Some(pkcs8_der), Some(cert_der)) = (hex_decode(k_hex), hex_decode(c_hex)) {
                    let rng = SystemRandom::new();
                    if let Ok(kp) = EcdsaKeyPair::from_pkcs8(
                        &ECDSA_P256_SHA256_ASN1_SIGNING,
                        &pkcs8_der,
                        &rng,
                    ) {
                        let ski = sha1_20(kp.public_key().as_ref());
                        return Ok(StoredRootCa {
                            pkcs8_der,
                            cert_der,
                            ski,
                        });
                    }
                }
            }
        }
    }

    let rng = SystemRandom::new();
    let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "Failed to generate P-256 Root CA keypair".to_string())?;
    let pkcs8_der = pkcs8_doc.as_ref().to_vec();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der, &rng)
        .map_err(|_| "Failed to load generated P-256 Root CA keypair".to_string())?;
    let pub_bytes = kp.public_key().as_ref();
    let ski = sha1_20(pub_bytes);

    let now = unix_now_secs();
    let not_before = now.saturating_sub(86_400);
    let not_after = now.saturating_add(3650 * 86_400);
    let ca_name = der_name("iPhone Link Local Camera CA", "iPhone Link");

    let mut exts = Vec::new();
    exts.push(der_extension(
        &[0x55, 0x1D, 0x13],
        true,
        &der_sequence(&[der_boolean(true)]),
    ));
    exts.push(der_extension(
        &[0x55, 0x1D, 0x0F],
        true,
        &[0x03, 0x02, 0x01, 0x06],
    ));
    exts.push(der_extension(
        &[0x55, 0x1D, 0x0E],
        false,
        &der_octet_string(&ski),
    ));

    let cert_der = build_and_sign_x509_v3(
        &kp,
        &rng,
        &ca_name,
        &ca_name,
        not_before,
        not_after,
        pub_bytes,
        &exts,
    )?;

    let _ = std::fs::create_dir_all(&dir);
    let json = serde_json::json!({
        "pkcs8_hex": hex_encode(&pkcs8_der),
        "cert_hex": hex_encode(&cert_der),
    });
    if let Ok(s) = serde_json::to_string_pretty(&json) {
        let _ = std::fs::write(&path, s);
    }

    Ok(StoredRootCa {
        pkcs8_der,
        cert_der,
        ski,
    })
}

fn issue_leaf_server_cert(
    ca: &StoredRootCa,
    lan_ip: Ipv4Addr,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let rng = SystemRandom::new();
    let ca_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &ca.pkcs8_der, &rng)
        .map_err(|_| "Failed to load Root CA signing key".to_string())?;

    let leaf_pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "Failed to generate leaf P-256 keypair".to_string())?;
    let leaf_pkcs8 = leaf_pkcs8_doc.as_ref().to_vec();
    let leaf_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &leaf_pkcs8, &rng)
        .map_err(|_| "Failed to parse generated leaf P-256 keypair".to_string())?;
    let leaf_pub = leaf_kp.public_key().as_ref();
    let leaf_ski = sha1_20(leaf_pub);

    let now = unix_now_secs();
    let not_before = now.saturating_sub(86_400);
    let not_after = now.saturating_add(365 * 86_400);

    let issuer_name = der_name("iPhone Link Local Camera CA", "iPhone Link");
    let subject_name = der_name(&lan_ip.to_string(), "iPhone Link");

    let mut exts = Vec::new();
    exts.push(der_extension(&[0x55, 0x1D, 0x13], true, &der_sequence(&[])));
    exts.push(der_extension(
        &[0x55, 0x1D, 0x0F],
        true,
        &[0x03, 0x02, 0x07, 0x80],
    ));
    let eku_val = der_sequence(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
    exts.push(der_extension(&[0x55, 0x1D, 0x25], false, &eku_val));
    let mut san_items = vec![der_tlv(0x87, &lan_ip.octets())];
    if lan_ip != Ipv4Addr::LOCALHOST {
        san_items.push(der_tlv(0x87, &[127, 0, 0, 1]));
    }
    exts.push(der_extension(
        &[0x55, 0x1D, 0x11],
        false,
        &der_sequence(&san_items),
    ));
    exts.push(der_extension(
        &[0x55, 0x1D, 0x0E],
        false,
        &der_octet_string(&leaf_ski),
    ));
    exts.push(der_extension(
        &[0x55, 0x1D, 0x23],
        false,
        &der_sequence(&[der_tlv(0x80, &ca.ski)]),
    ));

    let leaf_cert = build_and_sign_x509_v3(
        &ca_kp,
        &rng,
        &issuer_name,
        &subject_name,
        not_before,
        not_after,
        leaf_pub,
        &exts,
    )?;
    Ok((leaf_pkcs8, leaf_cert))
}

#[allow(clippy::too_many_arguments)]
fn build_and_sign_x509_v3(
    signer: &EcdsaKeyPair,
    rng: &SystemRandom,
    issuer_der: &[u8],
    subject_der: &[u8],
    not_before_unix: u64,
    not_after_unix: u64,
    subject_pub_key_uncompressed: &[u8],
    extensions: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    let mut serial = [0u8; 16];
    rng.fill(&mut serial)
        .map_err(|_| "CSPRNG failure generating X.509 serial".to_string())?;
    serial[0] = (serial[0] & 0x7F) | 0x01;

    let version = der_tlv(0xA0, &der_integer(&[0x02]));
    let serial_der = der_integer(&serial);
    let sig_alg = der_sequence(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let validity = der_sequence(&[
        der_x509_time(not_before_unix),
        der_x509_time(not_after_unix),
    ]);

    let spki_alg = der_sequence(&[
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    let spki = der_sequence(&[spki_alg, der_bit_string(subject_pub_key_uncompressed)]);

    let exts_seq = der_sequence(extensions);
    let exts_field = der_tlv(0xA3, &exts_seq);

    let tbs = der_sequence(&[
        version,
        serial_der,
        sig_alg.clone(),
        issuer_der.to_vec(),
        validity,
        subject_der.to_vec(),
        spki,
        exts_field,
    ]);

    let sig = signer
        .sign(rng, &tbs)
        .map_err(|_| "ECDSA P-256 signing failure".to_string())?;
    let cert = der_sequence(&[tbs, sig_alg, der_bit_string(sig.as_ref())]);
    Ok(cert)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(|v| v.len()).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(|v| v.len()).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(encoded_oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded_oid)
}

fn der_boolean(v: bool) -> Vec<u8> {
    der_tlv(0x01, &[if v { 0xFF } else { 0x00 }])
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 && (trimmed[1] & 0x80) == 0 {
        trimmed = &trimmed[1..];
    }
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.is_empty() || (trimmed[0] & 0x80) != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    der_tlv(0x02, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

fn der_name(cn: &str, org: &str) -> Vec<u8> {
    let rdn_o = der_set(&[der_sequence(&[
        der_oid(&[0x55, 0x04, 0x0A]),
        der_utf8_string(org),
    ])]);
    let rdn_cn = der_set(&[der_sequence(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_utf8_string(cn),
    ])]);
    der_sequence(&[rdn_o, rdn_cn])
}

fn der_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut fields = Vec::with_capacity(3);
    fields.push(der_oid(oid_bytes));
    if critical {
        fields.push(der_boolean(true));
    }
    fields.push(der_octet_string(value_der));
    der_sequence(&fields)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_760_000_000)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn der_x509_time(unix_secs: u64) -> Vec<u8> {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }

    if (1950..2050).contains(&y) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            y % 100,
            m,
            d,
            hour,
            min,
            sec
        );
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = format!("{:04}{:02}{:02}{:02}{:02}{:02}Z", y, m, d, hour, min, sec);
        der_tlv(0x18, s.as_bytes())
    }
}

fn sha1_20(data: &[u8]) -> [u8; 20] {
    let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    let mut out = [0u8; 20];
    out.copy_from_slice(&d.as_ref()[..20]);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn base64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if i + 1 < input.len() {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < input.len() {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}
