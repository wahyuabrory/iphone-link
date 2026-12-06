//! Native Pure-Rust AirPlay H.264 Receiver Engine (`_airplay._tcp` / `_raop._tcp`) for:
//! - **Hybrid Mode (`iOS 17.4 – 26.x`)**: AirPlay H.264 (`avc1`) video + CoreDevice `gate_only` HID touch/keys
//! - **AirPlay Standalone (`iOS <= 17.3` & PC fallback without HEVC)**: H.264 video without CoreDevice/DDI
//!
//! Zero external crates (`LoadLibraryW` FFI to `playfair.dll` + Windows CNG `Aes128Ctr`/`SHA-512` +
//! pure-Rust `X25519`/`Ed25519` + pure-Rust mDNS responder + pure-std RTSP/1.0 server).

pub mod audio;
pub mod fairplay;
pub mod identity;
pub mod info;
pub mod mdns;
pub mod mirror;
pub mod pair;
pub mod rtsp;
pub mod server;

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::win_cng::sha512_chunks;

/// Securely overwrites sensitive key/secret material with zeros using volatile writes
/// plus a compiler fence so the optimizer cannot elide scrubbing on Drop.
#[inline]
pub(crate) fn secure_zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Returns `true` only for loopback, RFC 1918 private LAN, link-local, CGNAT, or IPv6 ULA peers.
#[inline]
pub(crate) fn is_private_lan_ip(ip: IpAddr) -> bool {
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

pub use audio::{
    apply_live_audio_config, compute_airplay_audio_targets, find_virtual_cable_device,
    get_airplay_audio_buffer_preset, get_airplay_audio_output_device, get_airplay_audio_snapshot,
    get_airplay_audio_volume, is_airplay_audio_lipsync_enabled, is_airplay_audio_muted,
    is_airplay_audio_route_to_pc, list_windows_audio_output_devices, mark_airplay_audio_inactive,
    reset_airplay_audio_stats, set_airplay_audio_muted, set_airplay_audio_output_device,
    set_airplay_audio_route_to_pc, AirPlayAudioJitterQueue, AirPlayAudioSnapshot, SmoothGainRamp,
    VirtualCableAudioSink, DEFAULT_AUDIO_OUTPUT_DEVICE_LABEL,
};
pub use identity::{AirPlayIdentity, DEFAULT_RECEIVER_NAME};
pub use info::{get_airplay_display_preset, set_airplay_resolution_preset, DEFAULT_PORT};
pub use server::AirPlayServer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AirPlayState {
    Waiting,
    Connected,
    Streaming,
    Stopped,
}

/// Sink receiving decoded AirPlay H.264 `avcC` codec headers, decrypted AVCC frames, and state events.
pub trait AirPlaySink: Send + Sync + 'static {
    fn on_state(&self, state: AirPlayState);
    fn on_codec(&self, codec: &str, avcc_b64: &str, width: u32, height: u32);
    fn on_frame(&self, avcc_payload: Vec<u8>, is_keyframe: bool);
    fn on_decrypt_failure(&self) {}
    fn on_tcp_packet(&self, _kind: u8) {}
    fn on_mirror_loop_state(&self, _alive: bool) {}
}

/// Win64 `WSAPOLLFD` layout (`sizeof == 16` bytes: `usize fd` + `i16 events` + `i16 revents` + 4B pad).
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsaPollFd {
    pub fd: usize,
    pub events: i16,
    pub revents: i16,
}

#[cfg(windows)]
pub const POLLRDNORM: i16 = 0x0100;
#[cfg(windows)]
pub const POLLERR: i16 = 0x0001;
#[cfg(windows)]
pub const POLLHUP: i16 = 0x0002;
#[cfg(windows)]
pub const POLLNVAL: i16 = 0x0004;

/// Waits up to `timeout_ms` for `stream` to become readable using native Win32 `WSAPoll`
/// on a non-blocking TCP socket.
///
/// Tahap 255 Hardening: Immune to `SO_RCVTIMEO` IRP cancellations, immune to `FD_SETSIZE = 64`,
/// immune to Win64 `fd_set` alignment quirks, wakes instantly when bytes arrive, and uses
/// 0% idle CPU while honoring `stop` within `<= 50 ms`.
#[cfg(windows)]
pub(crate) fn wait_tcp_readable(stream: &std::net::TcpStream, timeout_ms: u64) -> bool {
    use std::os::windows::io::AsRawSocket;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAPoll(fdarray: *mut WsaPollFd, fds: u32, timeout: i32) -> i32;
    }

    let mut pfd = WsaPollFd {
        fd: stream.as_raw_socket() as usize,
        events: POLLRDNORM,
        revents: 0,
    };
    let rc = unsafe { WSAPoll(&mut pfd, 1, timeout_ms.min(i32::MAX as u64) as i32) };
    rc > 0 && (pfd.revents & (POLLRDNORM | POLLERR | POLLHUP | POLLNVAL)) != 0
}

#[cfg(not(windows))]
pub(crate) fn wait_tcp_readable(_stream: &std::net::TcpStream, timeout_ms: u64) -> bool {
    std::thread::sleep(std::time::Duration::from_millis(timeout_ms.min(10)));
    true
}

/// Waits up to `timeout_ms` for a non-blocking `UdpSocket` to become readable using Win32 `WSAPoll`.
#[cfg(windows)]
pub(crate) fn wait_udp_readable(sock: &std::net::UdpSocket, timeout_ms: u64) -> bool {
    use std::os::windows::io::AsRawSocket;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAPoll(fdarray: *mut WsaPollFd, fds: u32, timeout: i32) -> i32;
    }

    let mut pfd = WsaPollFd {
        fd: sock.as_raw_socket() as usize,
        events: POLLRDNORM,
        revents: 0,
    };
    let rc = unsafe { WSAPoll(&mut pfd, 1, timeout_ms.min(i32::MAX as u64) as i32) };
    rc > 0 && (pfd.revents & (POLLRDNORM | POLLERR | POLLHUP | POLLNVAL)) != 0
}

#[cfg(not(windows))]
pub(crate) fn wait_udp_readable(_sock: &std::net::UdpSocket, timeout_ms: u64) -> bool {
    std::thread::sleep(std::time::Duration::from_millis(timeout_ms.min(10)));
    true
}

/// Waits up to `timeout_ms` for EITHER of two non-blocking `UdpSocket`s (e.g. AirPlay audio
/// `dataPort` + `controlPort`) to become readable in a single Win32 `WSAPoll` call (`< 1 ms` wake,
/// 0% idle CPU, zero 20ms latency stall on RTCP Sync `0xD4` when audio data is silent!).
#[cfg(windows)]
pub(crate) fn wait_two_udps_readable(
    sock_a: &std::net::UdpSocket,
    sock_b: &std::net::UdpSocket,
    timeout_ms: u64,
) -> bool {
    use std::os::windows::io::AsRawSocket;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAPoll(fdarray: *mut WsaPollFd, fds: u32, timeout: i32) -> i32;
    }

    let mut pfds = [
        WsaPollFd {
            fd: sock_a.as_raw_socket() as usize,
            events: POLLRDNORM,
            revents: 0,
        },
        WsaPollFd {
            fd: sock_b.as_raw_socket() as usize,
            events: POLLRDNORM,
            revents: 0,
        },
    ];
    let rc = unsafe { WSAPoll(pfds.as_mut_ptr(), 2, timeout_ms.min(i32::MAX as u64) as i32) };
    rc > 0
        && pfds
            .iter()
            .any(|p| (p.revents & (POLLRDNORM | POLLERR | POLLHUP | POLLNVAL)) != 0)
}

#[cfg(not(windows))]
pub(crate) fn wait_two_udps_readable(
    _sock_a: &std::net::UdpSocket,
    _sock_b: &std::net::UdpSocket,
    timeout_ms: u64,
) -> bool {
    std::thread::sleep(std::time::Duration::from_millis(timeout_ms.min(10)));
    true
}

/// Disables WinSock2 `SIO_UDP_CONNRESET` (`0x9800_000C`, `WSAECONNRESET = 10054`) so an ICMP Port
/// Unreachable on any AirPlay UDP socket (`timingPort`, audio `dataPort`, audio `controlPort`)
/// NEVER poisons or aborts subsequent `recv_from()` calls on Windows!
#[cfg(windows)]
pub(crate) fn disable_udp_connreset(sock: &std::net::UdpSocket) -> bool {
    use std::os::windows::io::AsRawSocket;

    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const std::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut std::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
            lp_completion_routine: *mut std::ffi::c_void,
        ) -> i32;
    }

    let enable: i32 = 0; // FALSE -> disable WSAECONNRESET reporting on UDP
    let mut bytes_returned: u32 = 0;
    let rc = unsafe {
        WSAIoctl(
            sock.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            (&enable as *const i32).cast::<std::ffi::c_void>(),
            std::mem::size_of::<i32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    rc == 0
}

#[cfg(not(windows))]
pub(crate) fn disable_udp_connreset(_sock: &std::net::UdpSocket) -> bool {
    true
}

/// Tunes an AirPlay UDP socket for Wi-Fi stability: large kernel receive/send buffers
/// (absorbing Wi-Fi micro-bursts without silent OS drops) and DSCP WMM QoS (`IP_TOS`).
#[cfg(windows)]
pub(crate) fn configure_low_latency_udp(
    sock: &std::net::UdpSocket,
    rcv_buf_bytes: i32,
    snd_buf_bytes: i32,
    dscp_tos: i32,
) {
    use std::os::windows::io::AsRawSocket;

    const IPPROTO_IP: i32 = 0;
    const IP_TOS: i32 = 3;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;

    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }

    let raw = sock.as_raw_socket() as usize;
    unsafe {
        let _ = setsockopt(
            raw,
            SOL_SOCKET,
            SO_RCVBUF,
            (&rcv_buf_bytes as *const i32).cast(),
            4,
        );
        let _ = setsockopt(
            raw,
            SOL_SOCKET,
            SO_SNDBUF,
            (&snd_buf_bytes as *const i32).cast(),
            4,
        );
        if dscp_tos > 0 {
            let _ = setsockopt(raw, IPPROTO_IP, IP_TOS, (&dscp_tos as *const i32).cast(), 4);
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn configure_low_latency_udp(
    _sock: &std::net::UdpSocket,
    _rcv_buf_bytes: i32,
    _snd_buf_bytes: i32,
    _dscp_tos: i32,
) {
}

// ============================================================================
// Tahap 255 Pilar 3: In-Memory PII-Free AirPlay Flight Recorder (80 entries)
// Zero disk files, zero IP/UDID/device-name/PIN strings!
// ============================================================================

const MAX_FLIGHT_RECORDER_EVENTS: usize = 80;

#[derive(Clone, Debug)]
struct AirPlayTraceEvent {
    t_ms: u64,
    event: String,
    detail: String,
}

/// Tahap 257/258/259 Pilar 3: Strict PII-free numeric protocol counters exposed alongside `events[]`
/// in `GET /api/debug/airplay-trace` (100% in-memory, 0 disk files, 0 IPs/names/UDIDs).
#[derive(Clone, Debug)]
pub struct AirPlayTraceCounters {
    pub ntp_tx: u64,
    pub ntp_rx: u64,
    pub ntp_last_err: Option<String>,
    pub event_accepts: u64,
    pub event_rx: u64,
    pub audio_data_rx: u64,
    pub audio_ctrl_rx: u64,
    pub audio_decoded: u64,
    pub audio_played_samples: u64,
    pub audio_decode_errors: u64,
    pub audio_dropped_packets: u64,
    pub video_queue_dropped: u64,
    pub tcp_video_packets: u64,
    pub avcc_updates: u64,
    pub queue_dropped: u64,
    pub native_video_sink_packets: u64,
    pub decoder_fed: u64,
    pub mf_decoded_frames: u64,
    pub mf_stream_changes: u64,
    pub mf_not_accepting_drains: u64,
    pub stale_dim_dropped: u64,
    pub vram_published: u64,
    pub dcomp_presented_frames: u64,
    pub present_calls: u64,
    pub present_errors: u64,
    pub last_decoder_hresult: i32,
    pub last_mft_dims: String,
    pub expected_coded_dims: String,
    pub audio_codec: String,
    pub feedback_count: u64,
    pub teardown_count: u64,
    pub airplay_watchdog_recoveries: u64,
    pub mid_stream_black_clears: u64,
    pub dual_buffer_overwrites: u64,
    pub ctr_resync_count: u64,
    pub ctr_decrypt_rejects: u64,
    pub ctr_keystream_bytes: u64,
    pub tcp_disconnects: u64,
    pub layout_rect_clamps: u64,
    pub mft_dim_changes: u64,
    pub last_active_video_rect: String,
    pub mf_low_latency_enabled: bool,
    pub dcomp_commits: u64,
    pub d3d11_multithread_protected: bool,
    pub dpb_preserved_flushes_skipped: u64,
    pub idr_keyframes_detected: u64,
    pub fullscreen_landscape_resyncs: u64,
    pub pre_decoder_dropped_awaiting_avcc: u64,
    pub pre_decoder_dropped_awaiting_idr: u64,
    pub pre_decoder_dropped_stale_epoch: u64,
    pub cached_idr_replays: u64,
    pub last_presented_dest_rect: String,
    pub last_presented_rotation_deg: u32,
    pub avcc_small_256_511_frames: u64,
    pub mft_reconfigs: u64,
    pub hd_shader_active: bool,
    pub hd_shader_presents: u64,
}

impl Default for AirPlayTraceCounters {
    fn default() -> Self {
        Self {
            ntp_tx: 0,
            ntp_rx: 0,
            ntp_last_err: None,
            event_accepts: 0,
            event_rx: 0,
            audio_data_rx: 0,
            audio_ctrl_rx: 0,
            audio_decoded: 0,
            audio_played_samples: 0,
            audio_decode_errors: 0,
            audio_dropped_packets: 0,
            video_queue_dropped: 0,
            tcp_video_packets: 0,
            avcc_updates: 0,
            queue_dropped: 0,
            native_video_sink_packets: 0,
            decoder_fed: 0,
            mf_decoded_frames: 0,
            mf_stream_changes: 0,
            mf_not_accepting_drains: 0,
            stale_dim_dropped: 0,
            vram_published: 0,
            dcomp_presented_frames: 0,
            present_calls: 0,
            present_errors: 0,
            last_decoder_hresult: 0,
            last_mft_dims: "0x0".to_string(),
            expected_coded_dims: "0x0".to_string(),
            audio_codec: "none".to_string(),
            feedback_count: 0,
            teardown_count: 0,
            airplay_watchdog_recoveries: 0,
            mid_stream_black_clears: 0,
            dual_buffer_overwrites: 0,
            ctr_resync_count: 0,
            ctr_decrypt_rejects: 0,
            ctr_keystream_bytes: 0,
            tcp_disconnects: 0,
            layout_rect_clamps: 0,
            mft_dim_changes: 0,
            last_active_video_rect: String::from("0,0,0,0"),
            mf_low_latency_enabled: false,
            dcomp_commits: 0,
            d3d11_multithread_protected: false,
            dpb_preserved_flushes_skipped: 0,
            idr_keyframes_detected: 0,
            fullscreen_landscape_resyncs: 0,
            pre_decoder_dropped_awaiting_avcc: 0,
            pre_decoder_dropped_awaiting_idr: 0,
            pre_decoder_dropped_stale_epoch: 0,
            cached_idr_replays: 0,
            last_presented_dest_rect: String::from("0,0,0,0"),
            last_presented_rotation_deg: 0,
            avcc_small_256_511_frames: 0,
            mft_reconfigs: 0,
            hd_shader_active: false,
            hd_shader_presents: 0,
        }
    }
}

static TRACE_WATCHDOG_RECOVERIES: AtomicU64 = AtomicU64::new(0);
static TRACE_TCP_VIDEO_PACKETS: AtomicU64 = AtomicU64::new(0);
static TRACE_AVCC_UPDATES: AtomicU64 = AtomicU64::new(0);
static TRACE_MID_STREAM_BLACK_CLEARS: AtomicU64 = AtomicU64::new(0);
static TRACE_DUAL_BUFFER_OVERWRITES: AtomicU64 = AtomicU64::new(0);
static TRACE_CTR_RESYNC_COUNT: AtomicU64 = AtomicU64::new(0);
static TRACE_CTR_DECRYPT_REJECTS: AtomicU64 = AtomicU64::new(0);
static TRACE_CTR_KEYSTREAM_BYTES: AtomicU64 = AtomicU64::new(0);
static TRACE_TCP_DISCONNECTS: AtomicU64 = AtomicU64::new(0);
static TRACE_LAYOUT_RECT_CLAMPS: AtomicU64 = AtomicU64::new(0);
static TRACE_MFT_DIM_CHANGES: AtomicU64 = AtomicU64::new(0);
static TRACE_LAST_ACTIVE_VIDEO_RECT: OnceLock<Mutex<String>> = OnceLock::new();
static TRACE_MF_LOW_LATENCY_ENABLED: AtomicBool = AtomicBool::new(false);
static TRACE_DCOMP_COMMITS: AtomicU64 = AtomicU64::new(0);
static TRACE_D3D11_MULTITHREAD_PROTECTED: AtomicBool = AtomicBool::new(false);
static TRACE_DPB_PRESERVED_FLUSHES_SKIPPED: AtomicU64 = AtomicU64::new(0);
static TRACE_IDR_KEYFRAMES_DETECTED: AtomicU64 = AtomicU64::new(0);
static TRACE_FULLSCREEN_LANDSCAPE_RESYNCS: AtomicU64 = AtomicU64::new(0);
static TRACE_PRE_DECODER_DROPPED_AWAITING_AVCC: AtomicU64 = AtomicU64::new(0);
static TRACE_PRE_DECODER_DROPPED_AWAITING_IDR: AtomicU64 = AtomicU64::new(0);
static TRACE_PRE_DECODER_DROPPED_STALE_EPOCH: AtomicU64 = AtomicU64::new(0);
static TRACE_CACHED_IDR_REPLAYS: AtomicU64 = AtomicU64::new(0);
static TRACE_LAST_PRESENTED_DEST_RECT: OnceLock<Mutex<String>> = OnceLock::new();
static TRACE_LAST_PRESENTED_ROTATION_DEG: AtomicU32 = AtomicU32::new(0);
static TRACE_AVCC_SMALL_256_511_FRAMES: AtomicU64 = AtomicU64::new(0);
static TRACE_MFT_RECONFIGS: AtomicU64 = AtomicU64::new(0);
static TRACE_HD_SHADER_ACTIVE: AtomicBool = AtomicBool::new(false);
static TRACE_HD_SHADER_PRESENTS: AtomicU64 = AtomicU64::new(0);

pub fn inc_trace_watchdog_recoveries() {
    TRACE_WATCHDOG_RECOVERIES.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_watchdog_recoveries() -> u64 {
    TRACE_WATCHDOG_RECOVERIES.load(Ordering::Relaxed)
}

pub fn inc_trace_tcp_video_packets() {
    TRACE_TCP_VIDEO_PACKETS.fetch_add(1, Ordering::Relaxed);
}

pub fn inc_trace_avcc_updates() {
    TRACE_AVCC_UPDATES.fetch_add(1, Ordering::Relaxed);
}

pub fn set_trace_mid_stream_black_clears(v: u64) {
    TRACE_MID_STREAM_BLACK_CLEARS.store(v, Ordering::Relaxed);
}

pub fn trace_mid_stream_black_clears() -> u64 {
    TRACE_MID_STREAM_BLACK_CLEARS.load(Ordering::Relaxed)
}

pub fn set_trace_dual_buffer_overwrites(v: u64) {
    TRACE_DUAL_BUFFER_OVERWRITES.store(v, Ordering::Relaxed);
}

pub fn inc_trace_dual_buffer_overwrites() {
    TRACE_DUAL_BUFFER_OVERWRITES.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_dual_buffer_overwrites() -> u64 {
    TRACE_DUAL_BUFFER_OVERWRITES.load(Ordering::Relaxed)
}

pub fn inc_trace_ctr_resync_count() {
    TRACE_CTR_RESYNC_COUNT.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_ctr_resync_count() -> u64 {
    TRACE_CTR_RESYNC_COUNT.load(Ordering::Relaxed)
}

pub fn inc_trace_ctr_decrypt_rejects() {
    TRACE_CTR_DECRYPT_REJECTS.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_ctr_decrypt_rejects() -> u64 {
    TRACE_CTR_DECRYPT_REJECTS.load(Ordering::Relaxed)
}

pub fn add_trace_ctr_keystream_bytes(bytes: u64) {
    TRACE_CTR_KEYSTREAM_BYTES.fetch_add(bytes, Ordering::Relaxed);
}

pub fn trace_ctr_keystream_bytes() -> u64 {
    TRACE_CTR_KEYSTREAM_BYTES.load(Ordering::Relaxed)
}

pub fn inc_trace_tcp_disconnects() {
    TRACE_TCP_DISCONNECTS.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_tcp_disconnects() -> u64 {
    TRACE_TCP_DISCONNECTS.load(Ordering::Relaxed)
}

pub fn inc_trace_layout_rect_clamps() {
    TRACE_LAYOUT_RECT_CLAMPS.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_layout_rect_clamps() -> u64 {
    TRACE_LAYOUT_RECT_CLAMPS.load(Ordering::Relaxed)
}

pub fn inc_trace_mft_dim_changes() {
    TRACE_MFT_DIM_CHANGES.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_mft_dim_changes() -> u64 {
    TRACE_MFT_DIM_CHANGES.load(Ordering::Relaxed)
}

fn last_active_video_rect_lock() -> &'static Mutex<String> {
    TRACE_LAST_ACTIVE_VIDEO_RECT.get_or_init(|| Mutex::new(String::from("0,0,0,0")))
}

pub fn set_trace_last_active_video_rect(x: i32, y: i32, w: i32, h: i32) {
    if let Ok(mut g) = last_active_video_rect_lock().lock() {
        *g = format!("{x},{y},{w},{h}");
    }
}

pub fn trace_last_active_video_rect() -> String {
    last_active_video_rect_lock()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| String::from("0,0,0,0"))
}

pub fn set_trace_mf_low_latency_enabled(enabled: bool) {
    TRACE_MF_LOW_LATENCY_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn trace_mf_low_latency_enabled() -> bool {
    TRACE_MF_LOW_LATENCY_ENABLED.load(Ordering::Relaxed)
}

pub fn inc_trace_dcomp_commits() {
    TRACE_DCOMP_COMMITS.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_dcomp_commits() -> u64 {
    TRACE_DCOMP_COMMITS.load(Ordering::Relaxed)
}

pub fn set_trace_d3d11_multithread_protected(enabled: bool) {
    TRACE_D3D11_MULTITHREAD_PROTECTED.store(enabled, Ordering::Relaxed);
}

pub fn trace_d3d11_multithread_protected() -> bool {
    TRACE_D3D11_MULTITHREAD_PROTECTED.load(Ordering::Relaxed)
}

pub fn set_trace_dpb_preserved_flushes_skipped(v: u64) {
    TRACE_DPB_PRESERVED_FLUSHES_SKIPPED.store(v, Ordering::Relaxed);
}

pub fn inc_trace_dpb_preserved_flushes_skipped() {
    TRACE_DPB_PRESERVED_FLUSHES_SKIPPED.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_dpb_preserved_flushes_skipped() -> u64 {
    TRACE_DPB_PRESERVED_FLUSHES_SKIPPED.load(Ordering::Relaxed)
}

pub fn set_trace_idr_keyframes_detected(v: u64) {
    TRACE_IDR_KEYFRAMES_DETECTED.store(v, Ordering::Relaxed);
}

pub fn inc_trace_idr_keyframes_detected() {
    TRACE_IDR_KEYFRAMES_DETECTED.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_idr_keyframes_detected() -> u64 {
    TRACE_IDR_KEYFRAMES_DETECTED.load(Ordering::Relaxed)
}

pub fn inc_trace_fullscreen_landscape_resyncs() {
    TRACE_FULLSCREEN_LANDSCAPE_RESYNCS.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_fullscreen_landscape_resyncs() -> u64 {
    TRACE_FULLSCREEN_LANDSCAPE_RESYNCS.load(Ordering::Relaxed)
}

pub fn inc_trace_pre_decoder_dropped_awaiting_avcc() {
    TRACE_PRE_DECODER_DROPPED_AWAITING_AVCC.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_pre_decoder_dropped_awaiting_avcc() -> u64 {
    TRACE_PRE_DECODER_DROPPED_AWAITING_AVCC.load(Ordering::Relaxed)
}

pub fn inc_trace_pre_decoder_dropped_awaiting_idr() {
    TRACE_PRE_DECODER_DROPPED_AWAITING_IDR.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_pre_decoder_dropped_awaiting_idr() -> u64 {
    TRACE_PRE_DECODER_DROPPED_AWAITING_IDR.load(Ordering::Relaxed)
}

pub fn inc_trace_pre_decoder_dropped_stale_epoch() {
    TRACE_PRE_DECODER_DROPPED_STALE_EPOCH.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_pre_decoder_dropped_stale_epoch() -> u64 {
    TRACE_PRE_DECODER_DROPPED_STALE_EPOCH.load(Ordering::Relaxed)
}

pub fn inc_trace_cached_idr_replays() {
    TRACE_CACHED_IDR_REPLAYS.fetch_add(1, Ordering::Relaxed);
}

pub fn trace_cached_idr_replays() -> u64 {
    TRACE_CACHED_IDR_REPLAYS.load(Ordering::Relaxed)
}

fn last_presented_dest_rect_lock() -> &'static Mutex<String> {
    TRACE_LAST_PRESENTED_DEST_RECT.get_or_init(|| Mutex::new(String::from("0,0,0,0")))
}

pub fn set_trace_last_presented_dest_rect(x: i32, y: i32, w: i32, h: i32) {
    if let Ok(mut g) = last_presented_dest_rect_lock().lock() {
        *g = format!("{x},{y},{w},{h}");
    }
}

pub fn trace_last_presented_dest_rect() -> String {
    last_presented_dest_rect_lock()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| String::from("0,0,0,0"))
}

pub fn set_trace_last_presented_rotation_deg(deg: u32) {
    TRACE_LAST_PRESENTED_ROTATION_DEG.store(deg % 360, Ordering::Relaxed);
}

pub fn trace_last_presented_rotation_deg() -> u32 {
    TRACE_LAST_PRESENTED_ROTATION_DEG.load(Ordering::Relaxed)
}

pub fn add_trace_avcc_small_256_511_frames(n: u64) {
    if n > 0 {
        TRACE_AVCC_SMALL_256_511_FRAMES.fetch_add(n, Ordering::Relaxed);
    }
}

pub fn set_trace_avcc_small_256_511_frames(v: u64) {
    TRACE_AVCC_SMALL_256_511_FRAMES.store(v, Ordering::Relaxed);
}

pub fn trace_avcc_small_256_511_frames() -> u64 {
    TRACE_AVCC_SMALL_256_511_FRAMES.load(Ordering::Relaxed)
}

pub fn inc_trace_mft_reconfigs() {
    TRACE_MFT_RECONFIGS.fetch_add(1, Ordering::Relaxed);
}

pub fn add_trace_mft_reconfigs(n: u64) {
    if n > 0 {
        TRACE_MFT_RECONFIGS.fetch_add(n, Ordering::Relaxed);
    }
}

pub fn set_trace_mft_reconfigs(v: u64) {
    TRACE_MFT_RECONFIGS.store(v, Ordering::Relaxed);
}

pub fn trace_mft_reconfigs() -> u64 {
    TRACE_MFT_RECONFIGS.load(Ordering::Relaxed)
}

pub fn set_trace_hd_shader_active(active: bool) {
    TRACE_HD_SHADER_ACTIVE.store(active, Ordering::Relaxed);
}

pub fn trace_hd_shader_active() -> bool {
    TRACE_HD_SHADER_ACTIVE.load(Ordering::Relaxed)
        || iphone_link_video::video_hwnd::hd_shader_trace_active()
}

pub fn add_trace_hd_shader_presents(n: u64) {
    if n > 0 {
        TRACE_HD_SHADER_PRESENTS.fetch_add(n, Ordering::Relaxed);
    }
}

pub fn set_trace_hd_shader_presents(v: u64) {
    TRACE_HD_SHADER_PRESENTS.store(v, Ordering::Relaxed);
}

pub fn trace_hd_shader_presents() -> u64 {
    TRACE_HD_SHADER_PRESENTS
        .load(Ordering::Relaxed)
        .max(iphone_link_video::video_hwnd::hd_shader_trace_presents())
}

struct AirPlayFlightRecorder {
    started_at: std::time::Instant,
    events: std::collections::VecDeque<AirPlayTraceEvent>,
    counters: AirPlayTraceCounters,
}

static AIRPLAY_FLIGHT_RECORDER: OnceLock<Mutex<AirPlayFlightRecorder>> = OnceLock::new();

fn flight_recorder() -> &'static Mutex<AirPlayFlightRecorder> {
    AIRPLAY_FLIGHT_RECORDER.get_or_init(|| {
        Mutex::new(AirPlayFlightRecorder {
            started_at: std::time::Instant::now(),
            events: std::collections::VecDeque::with_capacity(MAX_FLIGHT_RECORDER_EVENTS),
            counters: AirPlayTraceCounters::default(),
        })
    })
}

fn escape_trace_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Resets the in-memory AirPlay Flight Recorder (events + counters) for a fresh session.
pub fn reset_airplay_trace() {
    TRACE_WATCHDOG_RECOVERIES.store(0, Ordering::Relaxed);
    TRACE_TCP_VIDEO_PACKETS.store(0, Ordering::Relaxed);
    TRACE_AVCC_UPDATES.store(0, Ordering::Relaxed);
    TRACE_MID_STREAM_BLACK_CLEARS.store(0, Ordering::Relaxed);
    TRACE_DUAL_BUFFER_OVERWRITES.store(0, Ordering::Relaxed);
    TRACE_CTR_RESYNC_COUNT.store(0, Ordering::Relaxed);
    TRACE_CTR_DECRYPT_REJECTS.store(0, Ordering::Relaxed);
    TRACE_CTR_KEYSTREAM_BYTES.store(0, Ordering::Relaxed);
    TRACE_TCP_DISCONNECTS.store(0, Ordering::Relaxed);
    TRACE_LAYOUT_RECT_CLAMPS.store(0, Ordering::Relaxed);
    TRACE_MFT_DIM_CHANGES.store(0, Ordering::Relaxed);
    TRACE_MF_LOW_LATENCY_ENABLED.store(false, Ordering::Relaxed);
    TRACE_DCOMP_COMMITS.store(0, Ordering::Relaxed);
    TRACE_D3D11_MULTITHREAD_PROTECTED.store(false, Ordering::Relaxed);
    TRACE_DPB_PRESERVED_FLUSHES_SKIPPED.store(0, Ordering::Relaxed);
    TRACE_IDR_KEYFRAMES_DETECTED.store(0, Ordering::Relaxed);
    TRACE_FULLSCREEN_LANDSCAPE_RESYNCS.store(0, Ordering::Relaxed);
    TRACE_PRE_DECODER_DROPPED_AWAITING_AVCC.store(0, Ordering::Relaxed);
    TRACE_PRE_DECODER_DROPPED_AWAITING_IDR.store(0, Ordering::Relaxed);
    TRACE_PRE_DECODER_DROPPED_STALE_EPOCH.store(0, Ordering::Relaxed);
    TRACE_CACHED_IDR_REPLAYS.store(0, Ordering::Relaxed);
    TRACE_LAST_PRESENTED_ROTATION_DEG.store(0, Ordering::Relaxed);
    TRACE_AVCC_SMALL_256_511_FRAMES.store(0, Ordering::Relaxed);
    TRACE_MFT_RECONFIGS.store(0, Ordering::Relaxed);
    TRACE_HD_SHADER_ACTIVE.store(false, Ordering::Relaxed);
    TRACE_HD_SHADER_PRESENTS.store(0, Ordering::Relaxed);
    iphone_link_video::video_hwnd::reset_hd_shader_trace_all();
    if let Ok(mut rect_g) = last_active_video_rect_lock().lock() {
        *rect_g = String::from("0,0,0,0");
    }
    if let Ok(mut drect_g) = last_presented_dest_rect_lock().lock() {
        *drect_g = String::from("0,0,0,0");
    }
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.started_at = std::time::Instant::now();
        rec.events.clear();
        rec.counters = AirPlayTraceCounters::default();
    }
}

pub(crate) fn inc_trace_ntp_tx() {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.ntp_tx = rec.counters.ntp_tx.saturating_add(1);
    }
}

pub(crate) fn inc_trace_ntp_rx() {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.ntp_rx = rec.counters.ntp_rx.saturating_add(1);
    }
}

pub(crate) fn set_trace_ntp_err(err: impl Into<String>) {
    if let Ok(mut rec) = flight_recorder().lock() {
        let s: String = err
            .into()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
            .take(40)
            .collect();
        if !s.is_empty() {
            rec.counters.ntp_last_err = Some(s);
        }
    }
}

pub(crate) fn inc_trace_event_accept() {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.event_accepts = rec.counters.event_accepts.saturating_add(1);
    }
}

pub(crate) fn inc_trace_event_rx() {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.event_rx = rec.counters.event_rx.saturating_add(1);
    }
}

pub(crate) fn inc_trace_audio_data_rx() {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.audio_data_rx = rec.counters.audio_data_rx.saturating_add(1);
    }
}

pub(crate) fn inc_trace_audio_ctrl_rx() {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.audio_ctrl_rx = rec.counters.audio_ctrl_rx.saturating_add(1);
    }
}

pub(crate) fn inc_trace_audio_decoded() {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.audio_decoded = rec.counters.audio_decoded.saturating_add(1);
    }
}

pub(crate) fn add_trace_audio_played_samples(n: u64) {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.audio_played_samples = rec.counters.audio_played_samples.saturating_add(n);
    }
}

pub(crate) fn inc_trace_audio_decode_error() {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.audio_decode_errors = rec.counters.audio_decode_errors.saturating_add(1);
    }
}

pub(crate) fn add_trace_audio_dropped_packets(n: u64) {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.audio_dropped_packets = rec.counters.audio_dropped_packets.saturating_add(n);
    }
}

/// Syncs in-process `LiveVideoPipeline` + DComp presentation metrics into `/api/debug/airplay-trace`.
pub fn update_native_video_trace(
    sink_packets: u64,
    mf_decoded: u64,
    stream_changes: u64,
    not_accepting_drains: u64,
    dcomp_presented: u64,
    last_decoder_hresult: i32,
) {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.native_video_sink_packets = sink_packets;
        rec.counters.mf_decoded_frames = mf_decoded;
        rec.counters.mf_stream_changes = stream_changes;
        rec.counters.mf_not_accepting_drains = not_accepting_drains;
        rec.counters.dcomp_presented_frames = dcomp_presented;
        rec.counters.last_decoder_hresult = last_decoder_hresult;
    }
}

/// Syncs full stage-by-stage native AirPlay H.264 pipeline telemetry into `/api/debug/airplay-trace`.
#[allow(clippy::too_many_arguments)]
pub fn update_native_video_stage_trace(
    sink_packets: u64,
    queue_dropped: u64,
    decoder_fed: u64,
    mf_decoded: u64,
    stream_changes: u64,
    not_accepting_drains: u64,
    stale_dim_dropped: u64,
    vram_published: u64,
    dcomp_presented: u64,
    present_calls: u64,
    present_errors: u64,
    last_decoder_hresult: i32,
    last_mft_dims: Option<(u32, u32)>,
    expected_coded_dims: Option<(u32, u32)>,
) {
    fn format_dims(dims: Option<(u32, u32)>) -> String {
        match dims {
            Some((w, h)) => format!("{w}x{h}"),
            None => "0x0".to_string(),
        }
    }
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.tcp_video_packets = TRACE_TCP_VIDEO_PACKETS.load(Ordering::Relaxed);
        rec.counters.avcc_updates = TRACE_AVCC_UPDATES.load(Ordering::Relaxed);
        rec.counters.queue_dropped = queue_dropped;
        rec.counters.native_video_sink_packets = sink_packets;
        rec.counters.decoder_fed = decoder_fed;
        rec.counters.mf_decoded_frames = mf_decoded;
        rec.counters.mf_stream_changes = stream_changes;
        rec.counters.mf_not_accepting_drains = not_accepting_drains;
        rec.counters.stale_dim_dropped = stale_dim_dropped;
        rec.counters.vram_published = vram_published;
        rec.counters.dcomp_presented_frames = dcomp_presented;
        rec.counters.present_calls = present_calls;
        rec.counters.present_errors = present_errors;
        rec.counters.last_decoder_hresult = last_decoder_hresult;
        rec.counters.last_mft_dims = format_dims(last_mft_dims);
        rec.counters.expected_coded_dims = format_dims(expected_coded_dims);
    }
}

pub(crate) fn set_trace_audio_codec(codec: &str) {
    if let Ok(mut rec) = flight_recorder().lock() {
        let safe: String = codec
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(16)
            .collect();
        rec.counters.audio_codec = if safe.is_empty() {
            "none".to_string()
        } else {
            safe
        };
    }
}

pub(crate) fn inc_trace_feedback() {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.feedback_count = rec.counters.feedback_count.saturating_add(1);
    }
}

pub(crate) fn inc_trace_teardown() {
    if let Ok(mut rec) = flight_recorder().lock() {
        rec.counters.teardown_count = rec.counters.teardown_count.saturating_add(1);
    }
}

pub fn get_airplay_trace_counters() -> AirPlayTraceCounters {
    let mut c = flight_recorder()
        .lock()
        .map(|r| r.counters.clone())
        .unwrap_or_default();
    c.airplay_watchdog_recoveries = trace_watchdog_recoveries();
    c.mid_stream_black_clears = trace_mid_stream_black_clears();
    c.dual_buffer_overwrites = trace_dual_buffer_overwrites();
    c.ctr_resync_count = trace_ctr_resync_count();
    c.ctr_decrypt_rejects = trace_ctr_decrypt_rejects();
    c.ctr_keystream_bytes = trace_ctr_keystream_bytes();
    c.tcp_disconnects = trace_tcp_disconnects();
    c.layout_rect_clamps = trace_layout_rect_clamps();
    c.mft_dim_changes = trace_mft_dim_changes();
    c.last_active_video_rect = trace_last_active_video_rect();
    c.mf_low_latency_enabled = trace_mf_low_latency_enabled();
    c.dcomp_commits = trace_dcomp_commits();
    c.d3d11_multithread_protected = trace_d3d11_multithread_protected();
    c.dpb_preserved_flushes_skipped = trace_dpb_preserved_flushes_skipped();
    c.idr_keyframes_detected = trace_idr_keyframes_detected();
    c.fullscreen_landscape_resyncs = trace_fullscreen_landscape_resyncs();
    c.pre_decoder_dropped_awaiting_avcc = trace_pre_decoder_dropped_awaiting_avcc();
    c.pre_decoder_dropped_awaiting_idr = trace_pre_decoder_dropped_awaiting_idr();
    c.pre_decoder_dropped_stale_epoch = trace_pre_decoder_dropped_stale_epoch();
    c.cached_idr_replays = trace_cached_idr_replays();
    c.last_presented_dest_rect = trace_last_presented_dest_rect();
    c.last_presented_rotation_deg = trace_last_presented_rotation_deg();
    c.avcc_small_256_511_frames = trace_avcc_small_256_511_frames();
    c.mft_reconfigs = trace_mft_reconfigs();
    c.hd_shader_active = trace_hd_shader_active();
    c.hd_shader_presents = trace_hd_shader_presents();
    c
}

/// Appends one sanitized, PII-free technical event to the 80-entry AirPlay Flight Recorder.
pub fn record_airplay_trace(event: &str, detail: impl Into<String>) {
    if let Ok(mut rec) = flight_recorder().lock() {
        let t_ms = rec.started_at.elapsed().as_millis() as u64;
        if rec.events.len() >= MAX_FLIGHT_RECORDER_EVENTS {
            rec.events.pop_front();
        }
        rec.events.push_back(AirPlayTraceEvent {
            t_ms,
            event: event.to_string(),
            detail: detail.into(),
        });
    }
}

/// Returns the in-memory AirPlay Flight Recorder trace as clean PII-free JSON (`GET /api/debug/airplay-trace`).
pub fn get_airplay_trace_json() -> String {
    let (events, c) = flight_recorder()
        .lock()
        .map(|r| (r.events.iter().cloned().collect::<Vec<_>>(), r.counters.clone()))
        .unwrap_or_default();
    let mut items = String::new();
    for (idx, ev) in events.iter().enumerate() {
        if idx > 0 {
            items.push(',');
        }
        items.push_str(&format!(
            r#"{{"tMs":{},"event":"{}","detail":"{}"}}"#,
            ev.t_ms,
            escape_trace_json(&ev.event),
            escape_trace_json(&ev.detail),
        ));
    }
    let ntp_err_json = match c.ntp_last_err {
        Some(ref e) => format!(r#""{}""#, escape_trace_json(e)),
        None => "null".to_string(),
    };
    let ap_audio = get_airplay_audio_snapshot();
    let watchdog_recoveries = trace_watchdog_recoveries();
    let mid_stream_black_clears = trace_mid_stream_black_clears();
    let dual_buffer_overwrites = trace_dual_buffer_overwrites();
    let ctr_resync_count = trace_ctr_resync_count();
    let ctr_decrypt_rejects = trace_ctr_decrypt_rejects();
    let tcp_video_packets = c
        .tcp_video_packets
        .max(TRACE_TCP_VIDEO_PACKETS.load(Ordering::Relaxed));
    let avcc_updates = c
        .avcc_updates
        .max(TRACE_AVCC_UPDATES.load(Ordering::Relaxed));
    format!(
        r#"{{"ok":true,"count":{},"maxEntries":{},"counters":{{"ntpTx":{},"ntpRx":{},"ntpLastErr":{},"eventAccepts":{},"eventRx":{},"audioDataRx":{},"audioCtrlRx":{},"audioDecoded":{},"audioPlayedSamples":{},"audioDecodeErrors":{},"audioDroppedPackets":{},"videoQueueDropped":{},"tcpVideoPackets":{},"avccUpdates":{},"queueDropped":{},"nativeVideoSinkPackets":{},"decoderFed":{},"mfDecodedFrames":{},"mfStreamChanges":{},"mfNotAcceptingDrains":{},"staleDimDropped":{},"vramPublished":{},"dcompPresentedFrames":{},"presentCalls":{},"presentErrors":{},"lastDecoderHresult":{},"lastMftDims":"{}","expectedCodedDims":"{}","audioVolume":{},"audioBufferPreset":"{}","audioLipSync":{},"audioBufferMs":{},"audioTargetMs":{},"audioCodec":"{}","feedbackCount":{},"teardownCount":{},"airplayWatchdogRecoveries":{},"midStreamBlackClears":{},"dualBufferOverwrites":{},"ctrResyncCount":{},"ctrDecryptRejects":{},"ctrKeystreamBytes":{},"tcpDisconnects":{},"layoutRectClamps":{},"mftDimChanges":{},"lastActiveVideoRect":"{}","mfLowLatencyEnabled":{},"dcompCommits":{},"d3d11MultithreadProtected":{},"dpbPreservedFlushesSkipped":{},"idrKeyframesDetected":{},"fullscreenLandscapeResyncs":{},"preDecoderDroppedAwaitingAvcc":{},"preDecoderDroppedAwaitingIdr":{},"preDecoderDroppedStaleEpoch":{},"cachedIdrReplays":{},"lastPresentedDestRect":"{}","lastPresentedRotationDeg":{},"avccSmall256To511Frames":{},"mftReconfigs":{},"hdShaderActive":{},"hdShaderPresents":{}}},"events":[{}]}}"#,
        events.len(),
        MAX_FLIGHT_RECORDER_EVENTS,
        c.ntp_tx,
        c.ntp_rx,
        ntp_err_json,
        c.event_accepts,
        c.event_rx,
        c.audio_data_rx,
        c.audio_ctrl_rx,
        c.audio_decoded,
        c.audio_played_samples,
        c.audio_decode_errors,
        c.audio_dropped_packets.max(ap_audio.dropped_packets),
        c.video_queue_dropped,
        tcp_video_packets,
        avcc_updates,
        c.queue_dropped,
        c.native_video_sink_packets,
        c.decoder_fed,
        c.mf_decoded_frames,
        c.mf_stream_changes,
        c.mf_not_accepting_drains,
        c.stale_dim_dropped,
        c.vram_published,
        c.dcomp_presented_frames,
        c.present_calls,
        c.present_errors,
        c.last_decoder_hresult,
        escape_trace_json(&c.last_mft_dims),
        escape_trace_json(&c.expected_coded_dims),
        ap_audio.volume,
        escape_trace_json(&ap_audio.buffer_preset),
        ap_audio.lip_sync,
        ap_audio.buffer_ms,
        ap_audio.target_ms,
        escape_trace_json(&c.audio_codec),
        c.feedback_count,
        c.teardown_count,
        watchdog_recoveries,
        mid_stream_black_clears,
        dual_buffer_overwrites,
        ctr_resync_count,
        ctr_decrypt_rejects,
        trace_ctr_keystream_bytes(),
        trace_tcp_disconnects(),
        trace_layout_rect_clamps(),
        trace_mft_dim_changes(),
        escape_trace_json(&trace_last_active_video_rect()),
        trace_mf_low_latency_enabled(),
        trace_dcomp_commits(),
        trace_d3d11_multithread_protected(),
        trace_dpb_preserved_flushes_skipped(),
        trace_idr_keyframes_detected(),
        trace_fullscreen_landscape_resyncs(),
        trace_pre_decoder_dropped_awaiting_avcc(),
        trace_pre_decoder_dropped_awaiting_idr(),
        trace_pre_decoder_dropped_stale_epoch(),
        trace_cached_idr_replays(),
        escape_trace_json(&trace_last_presented_dest_rect()),
        trace_last_presented_rotation_deg(),
        trace_avcc_small_256_511_frames(),
        trace_mft_reconfigs(),
        trace_hd_shader_active(),
        trace_hd_shader_presents(),
        items
    )
}

/// Returns the last `limit` sanitized trace entries formatted as short one-line strings.
pub fn get_airplay_trace_tail_lines(limit: usize) -> Vec<String> {
    flight_recorder()
        .lock()
        .map(|r| {
            let skip = r.events.len().saturating_sub(limit);
            r.events
                .iter()
                .skip(skip)
                .map(|e| format!("+{}ms {} {}", e.t_ms, e.event, e.detail))
                .collect()
        })
        .unwrap_or_default()
}

pub fn hex_decode(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = hex_nibble(bytes[i]);
        let lo = hex_nibble(bytes[i + 1]);
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// First 16 bytes of SHA-512 over concatenated chunks (Apple AirPlay KDF primitive).
pub fn sha512_16(parts: &[&[u8]]) -> [u8; 16] {
    let digest = sha512_chunks(parts);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Derives the 16-byte AirPlay session AES key from FairPlay decrypted key + optional Pair-Verify ECDH secret.
pub fn session_key(fp_key: &[u8; 16], ecdh_secret: Option<&[u8; 32]>) -> [u8; 16] {
    match ecdh_secret {
        Some(secret) => sha512_16(&[fp_key, secret]),
        None => *fp_key,
    }
}

/// Derives the per-mirror-stream AES-128-CTR `(key, iv)` from session AES key and `streamConnectionID`.
pub fn stream_key_iv(aeskey: &[u8; 16], stream_conn_id: u64) -> ([u8; 16], [u8; 16]) {
    let k_prefix = format!("AirPlayStreamKey{stream_conn_id}");
    let iv_prefix = format!("AirPlayStreamIV{stream_conn_id}");
    (
        sha512_16(&[k_prefix.as_bytes(), aeskey]),
        sha512_16(&[iv_prefix.as_bytes(), aeskey]),
    )
}

static GLOBAL_AIRPLAY: OnceLock<Mutex<Option<AirPlayServer>>> = OnceLock::new();

fn global_slot() -> &'static Mutex<Option<AirPlayServer>> {
    GLOBAL_AIRPLAY.get_or_init(|| Mutex::new(None))
}

/// Starts (or cleanly replaces) the singleton global AirPlay receiver.
/// Returns `(actual_port, receiver_name)`.
pub fn start_global_airplay_receiver(
    name: Option<&str>,
    bind_port: Option<u16>,
    sink: Arc<dyn AirPlaySink>,
    advertise_mdns: bool,
) -> Result<(u16, String), String> {
    start_global_airplay_receiver_with_peer_hint(name, bind_port, sink, advertise_mdns, None)
}

/// Starts (or cleanly replaces) the singleton global AirPlay receiver, optionally unicasting
/// initial mDNS announcements directly to `peer_hint_ip:5353` for fast iOS discovery.
pub fn start_global_airplay_receiver_with_peer_hint(
    name: Option<&str>,
    bind_port: Option<u16>,
    sink: Arc<dyn AirPlaySink>,
    advertise_mdns: bool,
    peer_hint_ip: Option<&str>,
) -> Result<(u16, String), String> {
    stop_global_airplay_receiver();
    fairplay::ensure_loaded()?;

    let id = AirPlayIdentity::load_default();
    let receiver_name = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_RECEIVER_NAME)
        .to_string();
    let peer_v4 = peer_hint_ip
        .map(str::trim)
        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());

    // Try requested port first (default 7100); if occupied by another receiver on PC, fall back to
    // 7101..=7110 or OS ephemeral port so mirroring never hard-fails on port conflict.
    let srv = if let Some(explicit) = bind_port {
        AirPlayServer::start_with_peer_hint(&receiver_name, explicit, id, sink, advertise_mdns, peer_v4)?
    } else {
        let mut last_err = String::new();
        let mut started = None;
        for candidate in [DEFAULT_PORT, 7101, 7102, 7103, 0] {
            match AirPlayServer::start_with_peer_hint(
                &receiver_name,
                candidate,
                id.clone(),
                sink.clone(),
                advertise_mdns,
                peer_v4,
            ) {
                Ok(s) => {
                    started = Some(s);
                    break;
                }
                Err(e) => last_err = e,
            }
        }
        started.ok_or_else(|| last_err)?
    };

    let port = srv.port();
    let final_name = srv.name().to_string();
    if let Ok(mut guard) = global_slot().lock() {
        *guard = Some(srv);
    }
    Ok((port, final_name))
}

/// Stops the singleton global AirPlay receiver and joins all RTSP/Mirror/mDNS threads cleanly.
pub fn stop_global_airplay_receiver() {
    let taken = global_slot().lock().ok().and_then(|mut g| g.take());
    if let Some(mut srv) = taken {
        srv.stop();
    }
}

pub fn active_airplay_port() -> u16 {
    global_slot()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.port()))
        .unwrap_or(0)
}

pub fn is_global_airplay_running() -> bool {
    global_slot()
        .lock()
        .ok()
        .map(|g| g.is_some())
        .unwrap_or(false)
}

