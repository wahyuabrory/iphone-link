//! Pure-Rust physical iPhone USB CoreDevice DisplayService streamer (`00008150-...`).
//!
//! Opens `CoreDeviceProxy` -> `CDTunnel` -> in-process IPv6 TCP/UDP demuxer ->
//! HTTP/2 + binary RemoteXPC `DisplayService` (`startmediastream` / `stopmediastream`)
//! -> RFC 7798 HEVC RTP depacketizer + RTCP RCTL/RR/PLI feedback loop.

use idevice::IdeviceService as _;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::c_void;
use std::net::{Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::time::{Duration, Instant};

use idevice::core_device::{
    build_hvcc_record, build_keyframe_request, build_rtcp_rr_sdes_remb,
    hevc_codec_string_from_sps, is_rtcp, parse_hevc_sps_dimensions_and_trim,
    parse_rtcp_sender_report, split_annexb_nalus, FrameTrim, HevcDepacketizer, ReportBlock,
    RtpPacket,
};
use idevice::core_device_proxy::CoreDeviceProxy;
use idevice::lockdown::LockdownClient;
use idevice::provider::UsbmuxdProvider;
use idevice::usbmuxd::{Connection, UsbmuxdAddr};
use idevice::Idevice;

use crate::link::{runtime, usbmux};
use crate::mirror::{extend_seq, Picker};

const RECEIVER_VIDEO_PORT: u16 = 50001;
const XPC_WRAPPER_MAGIC: u32 = 0x29B0_0B92;
const XPC_PAYLOAD_MAGIC: u32 = 0x4213_3742;
const XPC_PAYLOAD_PROTOCOL_VERSION: u32 = 5;

const XPC_FLAG_ALWAYS_SET: u32 = 0x0000_0001;
const XPC_FLAG_DATA_PRESENT: u32 = 0x0000_0100;
const XPC_FLAG_WANTING_REPLY: u32 = 0x0001_0000;
const XPC_FLAG_INIT_HANDSHAKE: u32 = 0x0040_0000;

const XPC_TYPE_NULL: u32 = 0x0000_1000;
const XPC_TYPE_BOOL: u32 = 0x0000_2000;
const XPC_TYPE_INT64: u32 = 0x0000_3000;
const XPC_TYPE_UINT64: u32 = 0x0000_4000;
const XPC_TYPE_DOUBLE: u32 = 0x0000_5000;
const XPC_TYPE_DATE: u32 = 0x0000_7000;
const XPC_TYPE_DATA: u32 = 0x0000_8000;
const XPC_TYPE_STRING: u32 = 0x0000_9000;
const XPC_TYPE_UUID: u32 = 0x0000_A000;
const XPC_TYPE_ARRAY: u32 = 0x0000_E000;
const XPC_TYPE_DICT: u32 = 0x0000_F000;

const TEMPLATE_CALL_UUID: &[u8] = b"11111111-2222-4333-8444-555555555555";

/// Decompressed protobuf template for `avcMediaStreamNegotiatorMediaBlob` (273 bytes).
/// Field 5 (offset 4: tag `0x2a`, len `0x7a` = 122) starts with Field 1 (`0x08` + 5-byte varint `session_id` at `pb[7..12]`).
const OFFER_MEDIA_BLOB_PROTOBUF_HEX: &str = concat!(
    "080110012a7a088182bae90810001a3f087b120a0801100118c387032000120a0801100218c387032000",
    "120a0801100118c387032000120a0801100218c3870320001a09464c533b53573a313b20011a27086412",
    "0a0801100118c387032000120a0801100218c3870320001a09464c533b53573a313b200e3800403f5001",
    "6001320d56696365726f7920312e372e3040004a0908ea1f1000188080014a0b080010c0d1e123188080",
    "204a0a08001080b489131880604a0508101084204a0b08001080dac409188080064a05080410e4324a0b",
    "080010809bee02188080084a0b08001080c2d72f188080404a0b080010808ece1c188080104a05080110",
    "ab026880c0dd87d2a0c0e9ed017002800100900101"
);

const OFFER_REMOTE_ENDPOINT_INFO_HEX: &str =
    "080010011a074d616331352c392208323230352e332e312a053235463830";

fn hex_decode(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn new_random_uuid_bytes_and_str() -> ([u8; 16], String) {
    static SEQ: AtomicU64 = AtomicU64::new(0x1357_2468_9ABC_DEF0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let s = SEQ.fetch_add(1, Ordering::Relaxed);
    let a = nanos.wrapping_mul(6364136223846793005).wrapping_add(s);
    let b = a.rotate_left(23) ^ s.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut raw = [0u8; 16];
    raw[..8].copy_from_slice(&a.to_be_bytes());
    raw[8..].copy_from_slice(&b.to_be_bytes());
    raw[6] = (raw[6] & 0x0F) | 0x40;
    raw[8] = (raw[8] & 0x3F) | 0x80;
    let uuid_str = format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[0], raw[1], raw[2], raw[3],
        raw[4], raw[5],
        raw[6], raw[7],
        raw[8], raw[9],
        raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    );
    (raw, uuid_str)
}

/// Generates a cryptographically fresh non-zero per-session SSRC (`session_id`)
/// using Windows CNG (`BCryptGenRandom`) mixed with monotonic entropy.
pub fn generate_random_session_id() -> u32 {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let mut rng_bytes = [0u8; 4];
    #[cfg(windows)]
    let _ = crate::win_cng::fill_random(&mut rng_bytes);
    let cng_val = u32::from_ne_bytes(rng_bytes);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mixed = cng_val
        ^ (nanos as u32)
        ^ ((nanos >> 32) as u32).rotate_left(13)
        ^ (seq as u32).wrapping_mul(0x9E37_79B1);
    let candidate = if mixed == 0 || mixed == OFFER_TEMPLATE_LOCAL_SSRC {
        mixed.wrapping_add(0x1357_2469) | 0x1000_0001
    } else {
        mixed
    };
    if candidate == 0 { 0x2468_ACE1 } else { candidate }
}

fn encode_protobuf_varint_u32(mut v: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
    out
}

/// Computes RFC 1950 Adler-32 checksum.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// Wraps `raw` payload in a standard RFC 1950 zlib stream using DEFLATE stored blocks
/// (`CMF=0x78`, `FLG=0x01`, `BTYPE=00`, big-endian `Adler-32`) with zero external crates.
pub fn zlib_wrap_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    out.push(0x78); // CM=8 (deflate), CINFO=7 (32K window)
    out.push(0x01); // FCHECK valid: (0x78*256 + 0x01) % 31 == 0
    if raw.is_empty() {
        out.push(0x01); // BFINAL=1, BTYPE=00
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        let chunks: Vec<&[u8]> = raw.chunks(65535).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let is_final = idx + 1 == chunks.len();
            out.push(if is_final { 0x01 } else { 0x00 });
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

/// Decompresses a stored-block RFC 1950 zlib stream and validates its Adler-32 checksum.
pub fn zlib_unwrap_stored(zlib_data: &[u8]) -> Result<Vec<u8>, String> {
    if zlib_data.len() < 11 {
        return Err("zlib stream too short".into());
    }
    let cmf = zlib_data[0];
    let flg = zlib_data[1];
    if (cmf & 0x0F) != 8 || (((u16::from(cmf) << 8) | u16::from(flg)) % 31) != 0 {
        return Err("invalid zlib header".into());
    }
    let mut pos = 2usize;
    let mut out = Vec::new();
    loop {
        if pos + 5 > zlib_data.len().saturating_sub(4) {
            return Err("truncated deflate stored block header".into());
        }
        let hdr = zlib_data[pos];
        let bfinal = (hdr & 0x01) != 0;
        let btype = (hdr >> 1) & 0x03;
        if btype != 0 {
            return Err(format!("unsupported deflate block type {btype}"));
        }
        let len = u16::from_le_bytes([zlib_data[pos + 1], zlib_data[pos + 2]]) as usize;
        let nlen = u16::from_le_bytes([zlib_data[pos + 3], zlib_data[pos + 4]]);
        if (len as u16) != !nlen {
            return Err("corrupt deflate stored block NLEN".into());
        }
        pos += 5;
        if pos + len > zlib_data.len().saturating_sub(4) {
            return Err("truncated deflate stored block payload".into());
        }
        out.extend_from_slice(&zlib_data[pos..pos + len]);
        pos += len;
        if bfinal {
            break;
        }
    }
    if pos + 4 != zlib_data.len() {
        return Err("trailing bytes after zlib Adler-32".into());
    }
    let expected = u32::from_be_bytes([
        zlib_data[pos],
        zlib_data[pos + 1],
        zlib_data[pos + 2],
        zlib_data[pos + 3],
    ]);
    let actual = adler32(&out);
    if actual != expected {
        return Err(format!(
            "Adler-32 mismatch: expected 0x{expected:08x}, got 0x{actual:08x}"
        ));
    }
    Ok(out)
}

fn patch_offer_media_blob_session_id(session_id: u32) -> Vec<u8> {
    let base = hex_decode(OFFER_MEDIA_BLOB_PROTOBUF_HEX);
    // Template structure:
    // base[0..4] = 08 01 10 01 (fields 1 & 2)
    // base[4]    = 0x2a (field 5, wire type 2)
    // base[5]    = 0x7a (length = 122 bytes, base[6..128])
    // base[6]    = 0x08 (inner field 1 = session_id)
    // base[7..12]= 81 82 ba e9 08 (5-byte varint for 0x8D2E8101)
    let new_varint = encode_protobuf_varint_u32(session_id);
    let orig_sub_len = base[5] as usize; // 122
    let new_sub_len = orig_sub_len - 5 + new_varint.len();
    let mut patched = Vec::with_capacity(base.len() - 5 + new_varint.len());
    patched.extend_from_slice(&base[0..5]);
    // new_sub_len is in 118..=122 (< 128), always a 1-byte varint
    patched.push(new_sub_len as u8);
    patched.push(base[6]); // 0x08
    patched.extend_from_slice(&new_varint);
    patched.extend_from_slice(&base[12..]);
    patched
}

fn write_bplist_length_marker(out: &mut Vec<u8>, high_nibble: u8, len: usize) {
    if len < 15 {
        out.push(high_nibble | (len as u8));
    } else if len <= 0xFF {
        out.push(high_nibble | 0x0F);
        out.push(0x10);
        out.push(len as u8);
    } else {
        out.push(high_nibble | 0x0F);
        out.push(0x11);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

/// Builds a valid Apple `bplist00` `negotiatorOffer` carrying a specific `session_id`
/// inside a zlib-wrapped `avcMediaStreamNegotiatorMediaBlob` and `call_uuid_str`.
pub fn build_video_offer_bplist_with_session_id(call_uuid_str: &str, session_id: u32) -> Vec<u8> {
    let patched_pb = patch_offer_media_blob_session_id(session_id);
    let media_blob_zlib = zlib_wrap_stored(&patched_pb);
    let remote_ep_info = hex_decode(OFFER_REMOTE_ENDPOINT_INFO_HEX);
    let call_id_bytes = if call_uuid_str.is_empty() {
        TEMPLATE_CALL_UUID
    } else {
        call_uuid_str.as_bytes()
    };

    let keys: [&[u8]; 4] = [
        b"avcMediaStreamNegotiatorMediaBlob",
        b"avcMediaStreamNegotiatorMode",
        b"avcMediaStreamOptionCallID",
        b"avcMediaStreamOptionRemoteEndpointInfo",
    ];

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(b"bplist00");
    let mut offsets: Vec<u16> = Vec::with_capacity(9);

    // Obj 0: Root dictionary with 4 entries (keys 1..=4, values 5..=8)
    offsets.push(out.len() as u16);
    out.extend_from_slice(&[0xD4, 1, 2, 3, 4, 5, 6, 7, 8]);

    // Obj 1..=4: ASCII keys
    for k in keys {
        offsets.push(out.len() as u16);
        write_bplist_length_marker(&mut out, 0x50, k.len());
        out.extend_from_slice(k);
    }

    // Obj 5: Data (zlib-wrapped avcMediaStreamNegotiatorMediaBlob)
    offsets.push(out.len() as u16);
    write_bplist_length_marker(&mut out, 0x40, media_blob_zlib.len());
    out.extend_from_slice(&media_blob_zlib);

    // Obj 6: Int (avcMediaStreamNegotiatorMode = 5)
    offsets.push(out.len() as u16);
    out.extend_from_slice(&[0x10, 0x05]);

    // Obj 7: ASCII string (avcMediaStreamOptionCallID)
    offsets.push(out.len() as u16);
    write_bplist_length_marker(&mut out, 0x50, call_id_bytes.len());
    out.extend_from_slice(call_id_bytes);

    // Obj 8: Data (avcMediaStreamOptionRemoteEndpointInfo)
    offsets.push(out.len() as u16);
    write_bplist_length_marker(&mut out, 0x40, remote_ep_info.len());
    out.extend_from_slice(&remote_ep_info);

    // Offset table (2-byte big-endian offsets)
    let offset_table_offset = out.len() as u64;
    for off in &offsets {
        out.extend_from_slice(&off.to_be_bytes());
    }

    // 32-byte bplist00 trailer
    out.extend_from_slice(&[0u8; 6]);
    out.push(2); // offset_int_size = 2 bytes
    out.push(1); // object_ref_size = 1 byte
    out.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes()); // top_object = 0
    out.extend_from_slice(&offset_table_offset.to_be_bytes());
    out
}

/// Builds a `negotiatorOffer` `bplist00` with a freshly generated random `session_id` per session.
/// Returns `(bplist_bytes, session_id)`.
pub fn build_video_offer_bplist(call_uuid_str: &str) -> (Vec<u8>, u32) {
    let session_id = generate_random_session_id();
    let bplist = build_video_offer_bplist_with_session_id(call_uuid_str, session_id);
    (bplist, session_id)
}

/// Translates CoreDevice DisplayService errors (notably code `9022` when iPhone is busy
/// in a Phone/FaceTime/VoIP call, Camera, or Voice Memos) into a clear user-friendly message.
pub fn translate_coredevice_display_error_bilingual(
    code: Option<u32>,
    raw_msg: &str,
    lang: &str,
) -> String {
    let lower = raw_msg.to_ascii_lowercase();
    let is_9022 = code == Some(9022)
        || raw_msg.contains("9022")
        || (lower.contains("media stream") && (lower.contains("in use") || lower.contains("busy")));
    if is_9022 {
        if lang.eq_ignore_ascii_case("en") {
            return "iPhone is currently busy with a Phone/FaceTime call, Camera, or Voice Memos (code 9022). End the call or close that app, then try again.".to_string();
        }
        return "iPhone sedang digunakan oleh panggilan (Telepon/FaceTime), Kamera, atau Voice Memos (kode 9022). Akhiri panggilan/tutup aplikasi tersebut lalu coba lagi.".to_string();
    }
    let clean = raw_msg.trim();
    if clean.is_empty() {
        if lang.eq_ignore_ascii_case("en") {
            "DisplayService startmediastream was rejected by the iPhone.".to_string()
        } else {
            "DisplayService startmediastream ditolak perangkat.".to_string()
        }
    } else if let Some(c) = code {
        if clean.contains(&c.to_string()) {
            clean.to_string()
        } else {
            format!("{clean} (kode {c})")
        }
    } else {
        clean.to_string()
    }
}

pub fn translate_coredevice_display_error(code: Option<u32>, raw_msg: &str) -> String {
    translate_coredevice_display_error_bilingual(code, raw_msg, "id")
}

#[derive(Debug, Clone)]
enum XpcVal {
    Null,
    Bool(bool),
    Int64(i64),
    Uint64(u64),
    Double(f64),
    Date(i64),
    Data(Vec<u8>),
    Str(String),
    Uuid([u8; 16]),
    Array(Vec<XpcVal>),
    Dict(Vec<(String, XpcVal)>),
}

impl XpcVal {
    fn dict_get(&self, key: &str) -> Option<&XpcVal> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint64(u) => Some(*u),
            Self::Int64(i) if *i >= 0 => Some(*i as u64),
            Self::Str(s) => s.parse::<u64>().ok(),
            _ => None,
        }
    }

    /// Lossless 32-bit integer extraction for XPC fields like `RemoteSSRC` / `LocalSSRC` / `SourcePort`
    /// where Apple's XPC encoder may serialize values with bit 31 set as negative `Int64`, `Uint64`,
    /// `Double`, or wrapped inside `{"int": ...}` / `{"uint": ...}`.
    fn as_u32_lossless(&self) -> Option<u32> {
        match self {
            Self::Uint64(u) => Some(*u as u32),
            Self::Int64(i) => Some((*i as u64) as u32),
            Self::Double(d) if d.is_finite() => Some((*d as i64) as u32),
            Self::Str(s) => s
                .parse::<u64>()
                .ok()
                .map(|v| v as u32)
                .or_else(|| s.parse::<i64>().ok().map(|v| v as u32)),
            Self::Dict(_) => self
                .dict_get("uint")
                .or_else(|| self.dict_get("int"))
                .or_else(|| self.dict_get("unsignedInteger"))
                .or_else(|| self.dict_get("integer"))
                .and_then(XpcVal::as_u32_lossless),
            _ => None,
        }
    }

    fn find_key_recursive<'a>(&'a self, target: &str) -> Option<&'a XpcVal> {
        match self {
            Self::Dict(entries) => {
                if let Some((_, v)) = entries.iter().find(|(k, _)| k == target) {
                    return Some(v);
                }
                for (_, v) in entries {
                    if let Some(found) = v.find_key_recursive(target) {
                        return Some(found);
                    }
                }
                None
            }
            Self::Array(items) => {
                for item in items {
                    if let Some(found) = item.find_key_recursive(target) {
                        return Some(found);
                    }
                }
                None
            }
            _ => None,
        }
    }
}

fn pad4(out: &mut Vec<u8>, len: usize) {
    let rem = len % 4;
    if rem != 0 {
        for _ in 0..(4 - rem) {
            out.push(0);
        }
    }
}

fn write_cstring_aligned(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(b);
    out.push(0);
    pad4(out, b.len() + 1);
}

fn encode_xpc_object(out: &mut Vec<u8>, val: &XpcVal) {
    match val {
        XpcVal::Null => out.extend_from_slice(&XPC_TYPE_NULL.to_le_bytes()),
        XpcVal::Bool(b) => {
            out.extend_from_slice(&XPC_TYPE_BOOL.to_le_bytes());
            out.extend_from_slice(&(if *b { 1u32 } else { 0u32 }).to_le_bytes());
        }
        XpcVal::Int64(v) => {
            out.extend_from_slice(&XPC_TYPE_INT64.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XpcVal::Uint64(v) => {
            out.extend_from_slice(&XPC_TYPE_UINT64.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XpcVal::Double(v) => {
            out.extend_from_slice(&XPC_TYPE_DOUBLE.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XpcVal::Date(v) => {
            out.extend_from_slice(&XPC_TYPE_DATE.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XpcVal::Data(bytes) => {
            out.extend_from_slice(&XPC_TYPE_DATA.to_le_bytes());
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
            pad4(out, bytes.len());
        }
        XpcVal::Str(s) => {
            out.extend_from_slice(&XPC_TYPE_STRING.to_le_bytes());
            let b = s.as_bytes();
            let with_nul = b.len() + 1;
            out.extend_from_slice(&(with_nul as u32).to_le_bytes());
            out.extend_from_slice(b);
            out.push(0);
            pad4(out, with_nul);
        }
        XpcVal::Uuid(raw) => {
            out.extend_from_slice(&XPC_TYPE_UUID.to_le_bytes());
            out.extend_from_slice(raw);
        }
        XpcVal::Array(items) => {
            out.extend_from_slice(&XPC_TYPE_ARRAY.to_le_bytes());
            let mut body = Vec::new();
            body.extend_from_slice(&(items.len() as u32).to_le_bytes());
            for item in items {
                encode_xpc_object(&mut body, item);
            }
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&body);
        }
        XpcVal::Dict(entries) => {
            out.extend_from_slice(&XPC_TYPE_DICT.to_le_bytes());
            let mut body = Vec::new();
            body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for (k, v) in entries {
                write_cstring_aligned(&mut body, k);
                encode_xpc_object(&mut body, v);
            }
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&body);
        }
    }
}

fn build_xpc_wrapper(flags: u32, message_id: u64, payload: Option<&XpcVal>) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(obj) = payload {
        body.extend_from_slice(&XPC_PAYLOAD_MAGIC.to_le_bytes());
        body.extend_from_slice(&XPC_PAYLOAD_PROTOCOL_VERSION.to_le_bytes());
        encode_xpc_object(&mut body, obj);
    }
    let mut out = Vec::with_capacity(24 + body.len());
    out.extend_from_slice(&XPC_WRAPPER_MAGIC.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(&message_id.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn read_u32_le(data: &[u8], off: &mut usize) -> Option<u32> {
    let b = data.get(*off..*off + 4)?;
    *off += 4;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(data: &[u8], off: &mut usize) -> Option<u64> {
    let b = data.get(*off..*off + 8)?;
    *off += 8;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_cstring_aligned(data: &[u8], off: &mut usize) -> Option<String> {
    let start = *off;
    let rel_nul = data.get(start..)?.iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&data[start..start + rel_nul]).to_string();
    let raw_len = rel_nul + 1;
    let aligned = (raw_len + 3) & !3;
    *off = start + aligned.min(data.len().saturating_sub(start));
    Some(s)
}

fn decode_xpc_object(data: &[u8], off: &mut usize) -> Option<XpcVal> {
    let ty = read_u32_le(data, off)?;
    match ty {
        XPC_TYPE_NULL => Some(XpcVal::Null),
        XPC_TYPE_BOOL => {
            let v = read_u32_le(data, off)?;
            Some(XpcVal::Bool(v != 0))
        }
        XPC_TYPE_INT64 => {
            let v = read_u64_le(data, off)? as i64;
            Some(XpcVal::Int64(v))
        }
        XPC_TYPE_UINT64 => {
            let v = read_u64_le(data, off)?;
            Some(XpcVal::Uint64(v))
        }
        XPC_TYPE_DOUBLE => {
            let v = f64::from_bits(read_u64_le(data, off)?);
            Some(XpcVal::Double(v))
        }
        XPC_TYPE_DATE => {
            let v = read_u64_le(data, off)? as i64;
            Some(XpcVal::Date(v))
        }
        XPC_TYPE_DATA => {
            let len = read_u32_le(data, off)? as usize;
            let bytes = data.get(*off..*off + len)?.to_vec();
            let aligned = (len + 3) & !3;
            *off += aligned.min(data.len().saturating_sub(*off));
            Some(XpcVal::Data(bytes))
        }
        XPC_TYPE_STRING => {
            let len = read_u32_le(data, off)? as usize;
            let slice = data.get(*off..*off + len)?;
            let trimmed = slice.strip_suffix(&[0]).unwrap_or(slice);
            let s = String::from_utf8_lossy(trimmed).to_string();
            let aligned = (len + 3) & !3;
            *off += aligned.min(data.len().saturating_sub(*off));
            Some(XpcVal::Str(s))
        }
        XPC_TYPE_UUID => {
            let b = data.get(*off..*off + 16)?;
            let mut arr = [0u8; 16];
            arr.copy_from_slice(b);
            *off += 16;
            Some(XpcVal::Uuid(arr))
        }
        XPC_TYPE_ARRAY => {
            let byte_len = read_u32_le(data, off)? as usize;
            let end = (*off).checked_add(byte_len)?;
            let count = read_u32_le(data, off)? as usize;
            let mut items = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                if *off >= end {
                    break;
                }
                items.push(decode_xpc_object(data, off)?);
            }
            *off = end;
            Some(XpcVal::Array(items))
        }
        XPC_TYPE_DICT => {
            let byte_len = read_u32_le(data, off)? as usize;
            let end = (*off).checked_add(byte_len)?;
            let count = read_u32_le(data, off)? as usize;
            let mut entries = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                if *off >= end {
                    break;
                }
                let k = read_cstring_aligned(data, off)?;
                let v = decode_xpc_object(data, off)?;
                entries.push((k, v));
            }
            *off = end;
            Some(XpcVal::Dict(entries))
        }
        _ => Some(XpcVal::Null),
    }
}

fn ipv6_checksum(src: &[u8; 16], dst: &[u8; 16], next_hdr: u8, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    let plen = payload.len() as u32;
    sum += (plen >> 16) + (plen & 0xFFFF);
    sum += u32::from(next_hdr);

    let mut i = 0usize;
    while i + 1 < payload.len() {
        sum += u32::from(u16::from_be_bytes([payload[i], payload[i + 1]]));
        i += 2;
    }
    if i < payload.len() {
        sum += u32::from(payload[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = (!sum) as u16;
    if next_hdr == 17 && csum == 0 {
        0xFFFF
    } else {
        csum
    }
}

pub(crate) fn build_ipv6_tcp(
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    opts: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let hdr_len = 20 + opts.len();
    let doff = (((hdr_len / 4) as u8) & 0x0F) << 4;
    let tcp_len = hdr_len + payload.len();
    let mut pkt = Vec::with_capacity(40 + tcp_len);
    // IPv6 header (40 bytes)
    pkt.extend_from_slice(&(6u32 << 28).to_be_bytes());
    pkt.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt.push(6);
    pkt.push(64);
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
    // TCP header + options + payload directly in place (single allocation)
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(doff);
    pkt.push(flags);
    pkt.extend_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder at [56..58]
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(opts);
    pkt.extend_from_slice(payload);

    let csum = ipv6_checksum(&src, &dst, 6, &pkt[40..]);
    pkt[56..58].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn build_ipv6_udp(
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = Vec::with_capacity(udp_len as usize);
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(payload);

    let csum = ipv6_checksum(&src, &dst, 17, &udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());

    let mut pkt = Vec::with_capacity(40 + udp.len());
    pkt.extend_from_slice(&(6u32 << 28).to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.push(17);
    pkt.push(64);
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
    pkt.extend_from_slice(&udp);
    pkt
}

#[derive(Debug)]
struct TcpSeg {
    seq: u32,
    ack_num: u32,
    window: u16,
    flags: u8,
    win_scale: Option<u8>,
    payload: Vec<u8>,
}

/// Parses RFC 7323 Window Scale option (Kind=3, Length=3) from TCP header options.
fn parse_tcp_win_scale(opts: &[u8]) -> Option<u8> {
    let mut i = 0usize;
    while i < opts.len() {
        let kind = opts[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        let len = *opts.get(i + 1)? as usize;
        if len < 2 || i + len > opts.len() {
            break;
        }
        if kind == 3 && len == 3 {
            return Some(opts[i + 2].min(14));
        }
        i += len;
    }
    None
}

struct TcpRouteEntry {
    tx: mpsc::Sender<TcpSeg>,
    read_waker: Arc<Mutex<Option<std::task::Waker>>>,
    write_waker: Arc<Mutex<Option<std::task::Waker>>>,
}

type TcpRoutes = Arc<Mutex<HashMap<(u16, u16), TcpRouteEntry>>>;

fn wake_route_reader(slot: &Arc<Mutex<Option<std::task::Waker>>>) {
    let w = slot.lock().ok().and_then(|mut g| g.take());
    if let Some(waker) = w {
        waker.wake();
    }
}

fn noop_waker() -> Waker {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VT)
    }
    fn no_op(_: *const ()) {}
    static VT: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VT)) }
}

/// Power/Lock (`0x0C, 0x0030`) hold duration clamp (`60..=140 ms`): crisp physical Side Button
/// click that locks Face ID iPhones cleanly without entering the 500 ms+ Siri hold window.
pub fn clamp_power_lock_hold_ms(hold_ms: u64) -> u64 {
    hold_ms.clamp(60, 140)
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
}

#[derive(Clone, Copy)]
struct WinmmTimerApi {
    begin: Option<unsafe extern "system" fn(u32) -> u32>,
    end: Option<unsafe extern "system" fn(u32) -> u32>,
}

unsafe impl Send for WinmmTimerApi {}
unsafe impl Sync for WinmmTimerApi {}

fn winmm_timer_api() -> &'static WinmmTimerApi {
    static API: OnceLock<WinmmTimerApi> = OnceLock::new();
    API.get_or_init(|| {
        #[cfg(windows)]
        unsafe {
            let name: Vec<u16> = "winmm.dll\0".encode_utf16().collect();
            let h = LoadLibraryW(name.as_ptr());
            if h.is_null() {
                return WinmmTimerApi {
                    begin: None,
                    end: None,
                };
            }
            let pb = GetProcAddress(h, b"timeBeginPeriod\0".as_ptr());
            let pe = GetProcAddress(h, b"timeEndPeriod\0".as_ptr());
            WinmmTimerApi {
                begin: if pb.is_null() {
                    None
                } else {
                    Some(std::mem::transmute(pb))
                },
                end: if pe.is_null() {
                    None
                } else {
                    Some(std::mem::transmute(pe))
                },
            }
        }
        #[cfg(not(windows))]
        WinmmTimerApi {
            begin: None,
            end: None,
        }
    })
}

/// RAII Win32 `timeBeginPeriod(1)` guard active during physical tunnel I/O so scheduler wakes stay ~1 ms
/// even after touchpad lift during high-velocity iOS inertia scroll.
pub(crate) struct TunnelTimerPeriod1msGuard {
    active: bool,
}

impl TunnelTimerPeriod1msGuard {
    pub(crate) fn acquire_1ms() -> Self {
        let mut active = false;
        if let Some(begin_fn) = winmm_timer_api().begin {
            if unsafe { begin_fn(1) } == 0 {
                active = true;
            }
        }
        Self { active }
    }
}

impl Drop for TunnelTimerPeriod1msGuard {
    fn drop(&mut self) {
        if self.active {
            if let Some(end_fn) = winmm_timer_api().end {
                unsafe {
                    let _ = end_fn(1);
                }
            }
            self.active = false;
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WsaPollFd {
    pub fd: usize,
    pub events: i16,
    pub revents: i16,
}

#[cfg(all(windows, target_pointer_width = "64"))]
const _: () = assert!(std::mem::size_of::<WsaPollFd>() == 16);

const WSAPOLL_RDNORM: i16 = 0x0100;
const WSAPOLL_WRNORM: i16 = 0x0010;
const WSAPOLL_ERR: i16 = 0x0001;
const WSAPOLL_HUP: i16 = 0x0002;
const WSAPOLL_NVAL: i16 = 0x0004;

type FnWsaPoll = unsafe extern "system" fn(*mut WsaPollFd, u32, i32) -> i32;

fn wsapoll_fn() -> Option<FnWsaPoll> {
    static API: OnceLock<Option<FnWsaPoll>> = OnceLock::new();
    *API.get_or_init(|| {
        #[cfg(windows)]
        unsafe {
            let name: Vec<u16> = "ws2_32.dll\0".encode_utf16().collect();
            let h = LoadLibraryW(name.as_ptr());
            if h.is_null() {
                return None;
            }
            let p = GetProcAddress(h, b"WSAPoll\0".as_ptr());
            if p.is_null() {
                None
            } else {
                Some(std::mem::transmute(p))
            }
        }
        #[cfg(not(windows))]
        None
    })
}

/// Event-driven WinSock2 `WSAPoll` wait (`< 0.05 ms` wakeup on Wi-Fi TCP arrival OR local TX wake)
/// with safe `sleep` fallback for USB adapters or poll errors.
pub(crate) fn wait_tunnel_socket_or_wake_ready(
    raw_sock: Option<usize>,
    wake_sock: Option<usize>,
    need_write: bool,
    timeout_ms: i32,
) -> (i32, i16, bool) {
    if let (Some(fd), Some(poll_fn)) = (raw_sock, wsapoll_fn()) {
        let mut pfds = [
            WsaPollFd {
                fd,
                events: if need_write {
                    WSAPOLL_RDNORM | WSAPOLL_WRNORM
                } else {
                    WSAPOLL_RDNORM
                },
                revents: 0,
            },
            WsaPollFd {
                fd: wake_sock.unwrap_or(0),
                events: WSAPOLL_RDNORM,
                revents: 0,
            },
        ];
        let nfds = if wake_sock.is_some() { 2 } else { 1 };
        let res = unsafe { poll_fn(pfds.as_mut_ptr(), nfds, timeout_ms.max(1)) };
        if res < 0 {
            std::thread::sleep(Duration::from_millis(timeout_ms.clamp(1, 2) as u64));
            return (res, 0, false);
        }
        let woke_by_tx = nfds == 2 && (pfds[1].revents & WSAPOLL_RDNORM) != 0;
        if res > 0
            && !woke_by_tx
            && (pfds[0].revents & WSAPOLL_NVAL) != 0
            && (pfds[0].revents & (WSAPOLL_RDNORM | WSAPOLL_WRNORM)) == 0
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        return (res, pfds[0].revents, woke_by_tx);
    }
    std::thread::sleep(Duration::from_millis(timeout_ms.clamp(1, 2) as u64));
    (0, 0, false)
}

/// Opportunistically coalesces already-queued whole IPv6 packets from `tx_pending` into `tx_in_flight`
/// up to `16384 B` (one TLS 1.2 record payload, `0 ms` wait!).
pub(crate) fn coalesce_tx_batch(tx_pending: &mut VecDeque<Vec<u8>>, tx_in_flight: &mut Vec<u8>) {
    tx_in_flight.clear();
    while let Some(front) = tx_pending.front() {
        if !tx_in_flight.is_empty() && tx_in_flight.len() + front.len() > 16384 {
            break;
        }
        if let Some(pkt) = tx_pending.pop_front() {
            tx_in_flight.extend_from_slice(&pkt);
        }
        if tx_in_flight.len() >= 16384 {
            break;
        }
    }
}

#[inline]
fn compact_tunnel_rx_cursor(buf: &mut Vec<u8>, pos: &mut usize) {
    if *pos >= buf.len() {
        buf.clear();
        *pos = 0;
    } else if *pos >= 32768 {
        let rem = buf.len() - *pos;
        buf.copy_within(*pos.., 0);
        buf.truncate(rem);
        *pos = 0;
    }
}

struct TunnelTxWaker {
    tx_sock: std::net::UdpSocket,
    io_sleeping: AtomicBool,
}

impl TunnelTxWaker {
    #[inline]
    fn wake_if_sleeping(&self) {
        if self.io_sleeping.swap(false, Ordering::AcqRel) {
            let _ = self.tx_sock.send(&[1u8]);
        }
    }
}

#[derive(Clone)]
struct TunnelTxSender {
    tx: mpsc::Sender<Vec<u8>>,
    waker: Option<Arc<TunnelTxWaker>>,
}

impl TunnelTxSender {
    #[inline]
    fn send(&self, pkt: Vec<u8>) -> Result<(), mpsc::SendError<Vec<u8>>> {
        let res = self.tx.send(pkt);
        if res.is_ok() {
            if let Some(ref w) = self.waker {
                w.wake_if_sleeping();
            }
        }
        res
    }
}

fn create_tunnel_wake_pair() -> Option<(std::net::UdpSocket, Option<usize>, Arc<TunnelTxWaker>)> {
    let rx = std::net::UdpSocket::bind("127.0.0.1:0").ok()?;
    let addr = rx.local_addr().ok()?;
    let _ = rx.set_nonblocking(true);
    let tx = std::net::UdpSocket::bind("127.0.0.1:0").ok()?;
    let _ = tx.set_nonblocking(true);
    tx.connect(addr).ok()?;
    #[cfg(windows)]
    let raw_rx = {
        use std::os::windows::io::AsRawSocket;
        Some(rx.as_raw_socket() as usize)
    };
    #[cfg(not(windows))]
    let raw_rx = None;
    let waker = Arc::new(TunnelTxWaker {
        tx_sock: tx,
        io_sleeping: AtomicBool::new(false),
    });
    Some((rx, raw_rx, waker))
}

struct CdTunnelRouter {
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_str: String,
    dst_str: String,
    rsd_port: u16,
    tx_pkt: TunnelTxSender,
    tx_flush_req: Arc<AtomicU64>,
    tx_flush_ack: Arc<AtomicU64>,
    tcp_routes: TcpRoutes,
    next_ephemeral: AtomicU16,
    stop_pump: Arc<AtomicBool>,
    exit_reason: Arc<Mutex<Option<String>>>,
}

impl Drop for CdTunnelRouter {
    fn drop(&mut self) {
        self.stop_pump.store(true, Ordering::SeqCst);
        if let Some(ref w) = self.tx_pkt.waker {
            w.wake_if_sleeping();
        }
        let drained: Vec<TcpRouteEntry> = self
            .tcp_routes
            .lock()
            .map(|mut g| g.drain().map(|(_, v)| v).collect())
            .unwrap_or_default();
        for entry in drained {
            wake_route_reader(&entry.read_waker);
            wake_route_reader(&entry.write_waker);
        }
    }
}

impl CdTunnelRouter {
    fn exit_reason(&self) -> Option<String> {
        self.exit_reason
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    async fn flush_tx(&self) {
        let ticket = self.tx_flush_req.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(ref w) = self.tx_pkt.waker {
            w.wake_if_sleeping();
        }
        let deadline = Instant::now() + Duration::from_millis(80);
        while self.tx_flush_ack.load(Ordering::Acquire) < ticket {
            if self.stop_pump.load(Ordering::Relaxed) || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    fn new_with_raw_socket(
        mut stream: Box<dyn idevice::ReadWrite>,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        rsd_port: u16,
        raw_data_socket: Option<usize>,
    ) -> (Arc<Self>, mpsc::Receiver<(u16, u16, Vec<u8>)>) {
        let src_bytes = src_ip.octets();
        let dst_bytes = dst_ip.octets();
        let (tx_raw, rx_pkt) = mpsc::channel::<Vec<u8>>();
        let (wake_rx_sock, wake_rx_raw, tx_waker) = match create_tunnel_wake_pair() {
            Some((rx, raw, w)) => (Some(rx), raw, Some(w)),
            None => (None, None, None),
        };
        let tx_waker_io = tx_waker.clone();
        let tx_pkt = TunnelTxSender {
            tx: tx_raw,
            waker: tx_waker,
        };
        let tx_flush_req = Arc::new(AtomicU64::new(0));
        let tx_flush_ack = Arc::new(AtomicU64::new(0));
        let tx_flush_req_io = tx_flush_req.clone();
        let tx_flush_ack_io = tx_flush_ack.clone();
        let (udp_tx, udp_rx) = mpsc::channel::<(u16, u16, Vec<u8>)>();
        let tcp_routes: TcpRoutes = Arc::new(Mutex::new(HashMap::new()));
        let routes_rd = tcp_routes.clone();
        let stop_pump = Arc::new(AtomicBool::new(false));
        let stop_io = stop_pump.clone();
        let exit_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let exit_reason_io = exit_reason.clone();

        let _ = std::thread::Builder::new()
            .name("iphone-cdtunnel-io".into())
            .spawn(move || {
                crate::wifi::boost_realtime_media_thread_priority(false);
                let _timer_guard = TunnelTimerPeriod1msGuard::acquire_1ms();
                let record_exit = |msg: String| {
                    if let Ok(mut g) = exit_reason_io.lock() {
                        if g.is_none() {
                            *g = Some(msg);
                        }
                    }
                };
                // tokio streams are already non-blocking
                let waker = noop_waker();
                let mut cx = Context::from_waker(&waker);
                let mut rx_acc: Vec<u8> = Vec::with_capacity(131072);
                let mut rx_acc_pos: usize = 0;
                let mut tmp_buf = [0u8; 65536];
                let mut tx_pending: VecDeque<Vec<u8>> = VecDeque::new();
                let mut tx_in_flight: Vec<u8> = Vec::with_capacity(16384);
                let mut tx_in_flight_pos: usize = 0;
                let mut consecutive_poll_err_wake: u8 = 0;
                let mut last_work_at = Instant::now();
                let mut wake_drain = [0u8; 64];

                'pump: while !stop_io.load(Ordering::Relaxed) {
                    let flush_req_snap = tx_flush_req_io.load(Ordering::Acquire);
                    loop {
                        match rx_pkt.try_recv() {
                            Ok(pkt) => tx_pending.push_back(pkt),
                            Err(mpsc::TryRecvError::Empty) => break,
                            Err(mpsc::TryRecvError::Disconnected) => break 'pump,
                        }
                    }

                    let mut tx_blocked = false;
                    let mut tx_did_work = false;
                    let mut tx_batches = 0usize;
                    loop {
                        if tx_in_flight_pos >= tx_in_flight.len() {
                            if tx_batches >= 4 || tx_pending.is_empty() {
                                break;
                            }
                            coalesce_tx_batch(&mut tx_pending, &mut tx_in_flight);
                            tx_in_flight_pos = 0;
                            tx_batches += 1;
                        }
                        if tx_in_flight_pos >= tx_in_flight.len() {
                            break;
                        }
                        match Pin::new(&mut *stream)
                            .poll_write(&mut cx, &tx_in_flight[tx_in_flight_pos..])
                        {
                            Poll::Ready(Ok(0)) => {
                                record_exit("CDTunnel write returned 0 (peer closed)".into());
                                break 'pump;
                            }
                            Poll::Ready(Err(e))
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::Interrupted
                                ) =>
                            {
                                tx_blocked = true;
                                break;
                            }
                            Poll::Ready(Err(e)) => {
                                record_exit(format!("CDTunnel write error: {e}"));
                                break 'pump;
                            }
                            Poll::Ready(Ok(n)) => {
                                tx_in_flight_pos += n;
                                tx_did_work = true;
                                if tx_in_flight_pos >= tx_in_flight.len() {
                                    tx_in_flight.clear();
                                    tx_in_flight_pos = 0;
                                }
                            }
                            Poll::Pending => {
                                tx_blocked = true;
                                break;
                            }
                        }
                    }

                    // Always flush any buffered TLS ciphertext record inside TlsPskStream / SchannelTlsStream
                    // whenever tx_pending & tx_in_flight are drained, preserving atomic ciphertext across WouldBlock.
                    let mut flush_pending = false;
                    if tx_pending.is_empty()
                        && tx_in_flight_pos >= tx_in_flight.len()
                        && !tx_blocked
                    {
                        match Pin::new(&mut *stream).poll_flush(&mut cx) {
                            Poll::Ready(Ok(())) => {
                                tx_flush_ack_io.fetch_max(flush_req_snap, Ordering::Release);
                            }
                            Poll::Pending => {
                                flush_pending = true;
                            }
                            Poll::Ready(Err(e))
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::Interrupted
                                ) =>
                            {
                                flush_pending = true;
                            }
                            Poll::Ready(Err(e)) => {
                                record_exit(format!("CDTunnel flush error: {e}"));
                                break 'pump;
                            }
                        }
                    }

                    let mut read_would_block = false;
                    let mut read_did_work = false;
                    for _ in 0..64 {
                        let mut rbuf = tokio::io::ReadBuf::new(&mut tmp_buf);
                        match Pin::new(&mut *stream).poll_read(&mut cx, &mut rbuf) {
                            Poll::Ready(Ok(())) => {
                                let filled = rbuf.filled();
                                if filled.is_empty() {
                                    record_exit("CDTunnel read EOF (peer closed tunnel)".into());
                                    break 'pump;
                                }
                                read_did_work = true;
                                consecutive_poll_err_wake = 0;
                                rx_acc.extend_from_slice(filled);
                                while rx_acc.len().saturating_sub(rx_acc_pos) >= 40 {
                                    let ver = rx_acc[rx_acc_pos] >> 4;
                                    if ver != 6 {
                                        record_exit(format!(
                                            "CDTunnel IPv6 framing desync (version nibble={ver})"
                                        ));
                                        break 'pump;
                                    }
                                    let plen = u16::from_be_bytes([
                                        rx_acc[rx_acc_pos + 4],
                                        rx_acc[rx_acc_pos + 5],
                                    ]) as usize;
                                    let total_len = 40 + plen;
                                    if rx_acc.len().saturating_sub(rx_acc_pos) < total_len {
                                        break;
                                    }
                                    let next_hdr = rx_acc[rx_acc_pos + 6];
                                    let body = &rx_acc[rx_acc_pos + 40..rx_acc_pos + total_len];
                                    if next_hdr == 6 && body.len() >= 20 {
                                        let sport = u16::from_be_bytes([body[0], body[1]]);
                                        let dport = u16::from_be_bytes([body[2], body[3]]);
                                        let seq = u32::from_be_bytes([
                                            body[4], body[5], body[6], body[7],
                                        ]);
                                        let ack_num = u32::from_be_bytes([
                                            body[8], body[9], body[10], body[11],
                                        ]);
                                        let doff = ((body[12] >> 4) as usize) * 4;
                                        let flags = body[13];
                                        let window = u16::from_be_bytes([body[14], body[15]]);
                                        if doff >= 20 && doff <= body.len() {
                                            let win_scale = if (flags & 0x02) != 0 && doff > 20 {
                                                parse_tcp_win_scale(&body[20..doff])
                                            } else {
                                                None
                                            };
                                            let pay = body[doff..].to_vec();
                                            let wakers_opt = routes_rd.lock().ok().and_then(|guard| {
                                                guard.get(&(dport, sport)).and_then(|entry| {
                                                    if entry
                                                        .tx
                                                        .send(TcpSeg {
                                                            seq,
                                                            ack_num,
                                                            window,
                                                            flags,
                                                            win_scale,
                                                            payload: pay,
                                                        })
                                                        .is_ok()
                                                    {
                                                        Some((
                                                            Arc::clone(&entry.read_waker),
                                                            Arc::clone(&entry.write_waker),
                                                        ))
                                                    } else {
                                                        None
                                                    }
                                                })
                                            });
                                            if let Some((r_slot, w_slot)) = wakers_opt {
                                                wake_route_reader(&r_slot);
                                                wake_route_reader(&w_slot);
                                            }
                                        }
                                    } else if next_hdr == 17 && body.len() >= 8 {
                                        let sport = u16::from_be_bytes([body[0], body[1]]);
                                        let dport = u16::from_be_bytes([body[2], body[3]]);
                                        let _ = udp_tx.send((sport, dport, body[8..].to_vec()));
                                    }
                                    rx_acc_pos += total_len;
                                }
                                compact_tunnel_rx_cursor(&mut rx_acc, &mut rx_acc_pos);
                            }
                            Poll::Ready(Err(e))
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::Interrupted
                                        | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                read_would_block = true;
                                break;
                            }
                            Poll::Ready(Err(e)) => {
                                record_exit(format!("CDTunnel read error: {e}"));
                                break 'pump;
                            }
                            Poll::Pending => {
                                read_would_block = true;
                                break;
                            }
                        }
                    }

                    let tx_idle_or_blocked =
                        (tx_pending.is_empty() && tx_in_flight_pos >= tx_in_flight.len())
                            || tx_blocked;
                    if read_would_block
                        && !read_did_work
                        && !tx_did_work
                        && (tx_idle_or_blocked || flush_pending)
                    {
                        if let Some(ref w) = tx_waker_io {
                            w.io_sleeping.store(true, Ordering::Release);
                        }
                        let mut arrived_before_sleep = false;
                        if let Ok(pkt) = rx_pkt.try_recv() {
                            tx_pending.push_back(pkt);
                            arrived_before_sleep = true;
                        }
                        if arrived_before_sleep || tx_flush_req_io.load(Ordering::Acquire) > flush_req_snap {
                            if let Some(ref w) = tx_waker_io {
                                w.io_sleeping.store(false, Ordering::Release);
                            }
                            last_work_at = Instant::now();
                            continue;
                        }
                        let poll_timeout_ms = if wake_rx_raw.is_some() {
                            if last_work_at.elapsed() >= Duration::from_millis(50) {
                                15
                            } else {
                                3
                            }
                        } else {
                            1
                        };
                        let (poll_res, revents, woke_by_tx) = wait_tunnel_socket_or_wake_ready(
                            raw_data_socket,
                            wake_rx_raw,
                            tx_blocked || flush_pending,
                            poll_timeout_ms,
                        );
                        if let Some(ref w) = tx_waker_io {
                            w.io_sleeping.store(false, Ordering::Release);
                        }
                        if woke_by_tx {
                            if let Some(ref wrx) = wake_rx_sock {
                                while wrx.recv(&mut wake_drain).is_ok() {}
                            }
                            consecutive_poll_err_wake = 0;
                            last_work_at = Instant::now();
                        } else if poll_res > 0
                            && (revents & (WSAPOLL_ERR | WSAPOLL_HUP | WSAPOLL_NVAL)) != 0
                            && (revents & (WSAPOLL_RDNORM | WSAPOLL_WRNORM)) == 0
                        {
                            consecutive_poll_err_wake = consecutive_poll_err_wake.saturating_add(1);
                            if consecutive_poll_err_wake >= 2 {
                                std::thread::sleep(Duration::from_millis(1));
                            }
                        } else {
                            consecutive_poll_err_wake = 0;
                        }
                    } else if read_did_work || tx_did_work {
                        consecutive_poll_err_wake = 0;
                        last_work_at = Instant::now();
                    }
                }
                stop_io.store(true, Ordering::Release);
                let drained_routes: Vec<TcpRouteEntry> = routes_rd
                    .lock()
                    .map(|mut g| g.drain().map(|(_, v)| v).collect())
                    .unwrap_or_default();
                for entry in drained_routes {
                    wake_route_reader(&entry.read_waker);
                    wake_route_reader(&entry.write_waker);
                }
            });

        (
            Arc::new(Self {
                src_ip: src_bytes,
                dst_ip: dst_bytes,
                src_str: src_ip.to_string(),
                dst_str: dst_ip.to_string(),
                rsd_port,
                tx_pkt,
                tx_flush_req,
                tx_flush_ack,
                tcp_routes,
                next_ephemeral: AtomicU16::new(49200),
                stop_pump,
                exit_reason,
            }),
            udp_rx,
        )
    }
}

/// TCP SYN options isolated by tunnel channel:
/// - `enable_wscale = true`: DDI bulk upload channels (`CdTcpRw`) use `MSS=1340 + NOP + WScale=6` (256 KB+ window).
/// - `enable_wscale = false`: `XpcH2Session` control/DisplayService channels use standard `MSS=1340` only.
pub fn build_syn_options_for_channel(enable_wscale: bool) -> &'static [u8] {
    if enable_wscale {
        &[0x02, 0x04, 0x05, 0x3C, 0x01, 0x03, 0x03, 0x06]
    } else {
        &[0x02, 0x04, 0x05, 0x3C]
    }
}

impl CdTunnelRouter {
    async fn connect_tcp(&self, dport: u16) -> Result<CdTcpConn, String> {
        self.connect_tcp_with_wscale(dport, true).await
    }

    async fn connect_tcp_with_wscale(
        &self,
        dport: u16,
        enable_wscale: bool,
    ) -> Result<CdTcpConn, String> {
        let sport = self.next_ephemeral.fetch_add(1, Ordering::Relaxed);
        let (seg_tx, seg_rx) = mpsc::channel();
        let read_waker = Arc::new(Mutex::new(None));
        let write_waker = Arc::new(Mutex::new(None));
        if let Ok(mut g) = self.tcp_routes.lock() {
            g.insert(
                (sport, dport),
                TcpRouteEntry {
                    tx: seg_tx,
                    read_waker: Arc::clone(&read_waker),
                    write_waker: Arc::clone(&write_waker),
                },
            );
        }

        let mut seq = 1000u32;
        let syn_opts = build_syn_options_for_channel(enable_wscale);
        let syn = build_ipv6_tcp(
            self.src_ip,
            self.dst_ip,
            sport,
            dport,
            seq,
            0,
            0x02,
            syn_opts,
            &[],
        );
        self.tx_pkt
            .send(syn)
            .map_err(|_| "tunnel writer closed".to_string())?;
        seq = seq.wrapping_add(1);

        let deadline = Instant::now() + Duration::from_secs(6);
        let (ack, syn_ack_win, peer_wscale) = loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!("TCP SYN-ACK timeout on port {dport}"));
            }
            match seg_rx.recv_timeout(rem.min(Duration::from_millis(200))) {
                Ok(seg) => {
                    if (seg.flags & 0x12) == 0x12 {
                        let wscale = if enable_wscale {
                            seg.win_scale.unwrap_or(0).min(14)
                        } else {
                            0
                        };
                        break (seg.seq.wrapping_add(1), u32::from(seg.window), wscale);
                    }
                    if (seg.flags & 0x04) != 0 {
                        return Err(format!("TCP RST on port {dport}"));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(format!("TCP channel closed before SYN-ACK on port {dport}"));
                }
            }
        };

        let ack_pkt = build_ipv6_tcp(self.src_ip, self.dst_ip, sport, dport, seq, ack, 0x10, &[], &[]);
        let _ = self.tx_pkt.send(ack_pkt);

        Ok(CdTcpConn {
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            sport,
            dport,
            seq,
            snd_una: seq,
            ack,
            peer_window_bytes: syn_ack_win.max(1300),
            peer_wscale,
            unacked: VecDeque::new(),
            dup_ack_seq: seq,
            dup_ack_count: 0,
            rto: Duration::from_millis(250),
            zwp_last_at: None,
            zwp_probes: 0,
            tx_pkt: self.tx_pkt.clone(),
            tx_flush_barrier: Some((self.tx_flush_req.clone(), self.tx_flush_ack.clone())),
            seg_rx,
            rx_buf: VecDeque::new(),
            ooo: BTreeMap::new(),
            routes: self.tcp_routes.clone(),
            read_timeout: Duration::from_secs(10),
            read_waker,
            write_waker,
            peer_closed: false,
            router_stopped: self.stop_pump.clone(),
        })
    }

    fn send_udp(&self, sport: u16, dport: u16, payload: &[u8]) {
        let pkt = build_ipv6_udp(self.src_ip, self.dst_ip, sport, dport, payload);
        let _ = self.tx_pkt.send(pkt);
    }
}

#[derive(Debug, Clone)]
struct UnackedTcpSeg {
    seq: u32,
    payload: Vec<u8>,
    sent_at: Instant,
    retransmits: u8,
}

struct CdTcpConn {
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    sport: u16,
    dport: u16,
    seq: u32,
    snd_una: u32,
    ack: u32,
    peer_window_bytes: u32,
    peer_wscale: u8,
    unacked: VecDeque<UnackedTcpSeg>,
    dup_ack_seq: u32,
    dup_ack_count: u8,
    rto: Duration,
    zwp_last_at: Option<Instant>,
    zwp_probes: u8,
    tx_pkt: TunnelTxSender,
    tx_flush_barrier: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    seg_rx: mpsc::Receiver<TcpSeg>,
    rx_buf: VecDeque<u8>,
    ooo: BTreeMap<u32, Vec<u8>>,
    routes: TcpRoutes,
    read_timeout: Duration,
    read_waker: Arc<Mutex<Option<std::task::Waker>>>,
    write_waker: Arc<Mutex<Option<std::task::Waker>>>,
    peer_closed: bool,
    router_stopped: Arc<AtomicBool>,
}

/// Panic-free TCP stream reassembly with signed 32-bit wraparound (`i32::MIN`-safe via
/// `unsigned_abs()`), longest-segment preservation on same-seq retransmit, and full
/// overlapping out-of-order draining.
pub(crate) fn reassemble_tcp_segment(
    ack: &mut u32,
    rx_buf: &mut VecDeque<u8>,
    ooo: &mut BTreeMap<u32, Vec<u8>>,
    seq: u32,
    payload: Vec<u8>,
) {
    if payload.is_empty() {
        return;
    }
    if seq == *ack {
        *ack = ack.wrapping_add(payload.len() as u32);
        rx_buf.extend(payload.iter().copied());
    } else {
        let delta = seq.wrapping_sub(*ack) as i32;
        if delta > 0 {
            let replace = ooo
                .get(&seq)
                .map(|existing| payload.len() > existing.len())
                .unwrap_or(true);
            if replace {
                ooo.insert(seq, payload);
            }
            return;
        } else if delta < 0 {
            let skip = delta.unsigned_abs() as usize;
            if skip < payload.len() {
                let tail = &payload[skip..];
                *ack = ack.wrapping_add(tail.len() as u32);
                rx_buf.extend(tail.iter().copied());
            } else {
                return;
            }
        }
    }
    loop {
        let next_key = ooo
            .keys()
            .copied()
            .find(|&k| (k.wrapping_sub(*ack) as i32) <= 0);
        let Some(k) = next_key else {
            break;
        };
        let Some(next_pay) = ooo.remove(&k) else {
            break;
        };
        let skip = ack.wrapping_sub(k) as usize;
        if skip < next_pay.len() {
            let tail = &next_pay[skip..];
            *ack = ack.wrapping_add(tail.len() as u32);
            rx_buf.extend(tail.iter().copied());
        }
    }
}

impl Drop for CdTcpConn {
    fn drop(&mut self) {
        let fin = build_ipv6_tcp(
            self.src_ip,
            self.dst_ip,
            self.sport,
            self.dport,
            self.seq,
            self.ack,
            0x11,
            &[],
            &[],
        );
        let _ = self.tx_pkt.send(fin);
        if let Ok(mut g) = self.routes.lock() {
            g.remove(&(self.sport, self.dport));
        }
    }
}

impl CdTcpConn {
    fn apply_peer_ack(&mut self, seg: &TcpSeg) {
        if (seg.flags & 0x10) == 0 {
            return;
        }
        let prev_win = self.peer_window_bytes;
        let new_win = if (seg.flags & 0x02) != 0 {
            u32::from(seg.window)
        } else {
            u32::from(seg.window) << self.peer_wscale
        };
        self.peer_window_bytes = new_win;
        if new_win > 0 {
            self.zwp_last_at = None;
            self.zwp_probes = 0;
        }

        let adv = seg.ack_num.wrapping_sub(self.snd_una) as i32;
        let not_future = seg.ack_num.wrapping_sub(self.seq) as i32;
        if adv > 0 && not_future <= 0 {
            self.snd_una = seg.ack_num;
            self.dup_ack_seq = seg.ack_num;
            self.dup_ack_count = 0;
            self.rto = Duration::from_millis(250);
            while let Some(front) = self.unacked.front_mut() {
                let end_seq = front.seq.wrapping_add(front.payload.len() as u32);
                if (end_seq.wrapping_sub(self.snd_una) as i32) <= 0 {
                    self.unacked.pop_front();
                } else {
                    let partial = self.snd_una.wrapping_sub(front.seq) as i32;
                    if partial > 0 {
                        let drop_n = (partial as usize).min(front.payload.len());
                        front.payload.drain(..drop_n);
                        front.seq = front.seq.wrapping_add(drop_n as u32);
                        front.retransmits = 0;
                        front.sent_at = Instant::now();
                    }
                    break;
                }
            }
        } else if adv == 0
            && !self.unacked.is_empty()
            && seg.payload.is_empty()
            && new_win == prev_win
            && new_win > 0
        {
            if self.dup_ack_seq == seg.ack_num {
                self.dup_ack_count = self.dup_ack_count.saturating_add(1);
            } else {
                self.dup_ack_seq = seg.ack_num;
                self.dup_ack_count = 1;
            }
            if self.dup_ack_count == 3 {
                if let Some(front) = self.unacked.front_mut() {
                    let pkt = build_ipv6_tcp(
                        self.src_ip,
                        self.dst_ip,
                        self.sport,
                        self.dport,
                        front.seq,
                        self.ack,
                        0x18,
                        &[],
                        &front.payload,
                    );
                    if self.tx_pkt.send(pkt).is_ok() {
                        front.sent_at = Instant::now();
                        front.retransmits = front.retransmits.saturating_add(1);
                    }
                }
            }
        }
    }

    fn send_windowed_slice(&mut self, data: &[u8]) -> Result<usize, String> {
        if self.peer_window_bytes == 0 {
            return Ok(0);
        }
        let in_flight = self.seq.wrapping_sub(self.snd_una);
        let effective_cap = self.peer_window_bytes.min(256 * 1024);
        let avail = effective_cap.saturating_sub(in_flight) as usize;
        if avail == 0 {
            return Ok(0);
        }
        let slice = &data[..data.len().min(avail)];
        let now = Instant::now();
        let mut sent = 0usize;
        for chunk in slice.chunks(1300) {
            let pkt = build_ipv6_tcp(
                self.src_ip,
                self.dst_ip,
                self.sport,
                self.dport,
                self.seq,
                self.ack,
                0x18,
                &[],
                chunk,
            );
            self.tx_pkt
                .send(pkt)
                .map_err(|_| "tunnel writer closed".to_string())?;
            self.unacked.push_back(UnackedTcpSeg {
                seq: self.seq,
                payload: chunk.to_vec(),
                sent_at: now,
                retransmits: 0,
            });
            self.seq = self.seq.wrapping_add(chunk.len() as u32);
            sent += chunk.len();
        }
        Ok(sent)
    }

    fn check_retransmit_or_zwp(
        &mut self,
        now: Instant,
        has_pending_write: bool,
    ) -> Result<Option<Duration>, std::io::Error> {
        if let Some(front) = self.unacked.front_mut() {
            let elapsed = now.saturating_duration_since(front.sent_at);
            if elapsed >= self.rto {
                if front.retransmits >= 8 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "TCP retransmit limit exceeded on port {} at seq {}",
                            self.dport, front.seq
                        ),
                    ));
                }
                let pkt = build_ipv6_tcp(
                    self.src_ip,
                    self.dst_ip,
                    self.sport,
                    self.dport,
                    front.seq,
                    self.ack,
                    0x18,
                    &[],
                    &front.payload,
                );
                self.tx_pkt.send(pkt).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "tunnel writer closed")
                })?;
                front.sent_at = now;
                front.retransmits = front.retransmits.saturating_add(1);
                self.rto = (self.rto * 2).min(Duration::from_millis(2000));
                return Ok(Some(self.rto));
            }
            return Ok(Some(
                self.rto
                    .saturating_sub(elapsed)
                    .max(Duration::from_millis(10)),
            ));
        }

        if has_pending_write && self.peer_window_bytes == 0 {
            let zwp_interval = Duration::from_millis(250);
            match self.zwp_last_at {
                None => {
                    self.zwp_last_at = Some(now);
                    return Ok(Some(zwp_interval));
                }
                Some(last) => {
                    let elapsed = now.saturating_duration_since(last);
                    if elapsed >= zwp_interval {
                        if self.zwp_probes >= 40 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!("TCP zero-window stall timeout on port {}", self.dport),
                            ));
                        }
                        let probe = build_ipv6_tcp(
                            self.src_ip,
                            self.dst_ip,
                            self.sport,
                            self.dport,
                            self.seq.wrapping_sub(1),
                            self.ack,
                            0x10,
                            &[],
                            &[],
                        );
                        self.tx_pkt.send(probe).map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "tunnel writer closed",
                            )
                        })?;
                        self.zwp_probes = self.zwp_probes.saturating_add(1);
                        self.zwp_last_at = Some(now);
                        return Ok(Some(zwp_interval));
                    }
                    return Ok(Some(zwp_interval.saturating_sub(elapsed).max(Duration::from_millis(10))));
                }
            }
        }

        Ok(None)
    }

    fn drain_nonblocking_for_async(&mut self) -> Result<bool, String> {
        let mut ack_needed = false;
        let mut peer_fin = false;
        loop {
            match self.seg_rx.try_recv() {
                Ok(seg) => {
                    if (seg.flags & 0x04) != 0 {
                        return Err(format!("TCP connection reset on port {}", self.dport));
                    }
                    self.apply_peer_ack(&seg);
                    if !seg.payload.is_empty() {
                        reassemble_tcp_segment(&mut self.ack, &mut self.rx_buf, &mut self.ooo, seg.seq, seg.payload);
                        ack_needed = true;
                    } else if (seg.flags & 0x10) != 0 && seg.seq != self.ack {
                        ack_needed = true;
                    }
                    if (seg.flags & 0x01) != 0 {
                        self.ack = self.ack.wrapping_add(1);
                        ack_needed = true;
                        peer_fin = true;
                        break;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.peer_closed = true;
                    break;
                }
            }
        }
        if ack_needed {
            let ack_pkt = build_ipv6_tcp(
                self.src_ip,
                self.dst_ip,
                self.sport,
                self.dport,
                self.seq,
                self.ack,
                0x10,
                &[],
                &[],
            );
            let _ = self.tx_pkt.send(ack_pkt);
            TCP_ACKS_SENT.fetch_add(1, Ordering::SeqCst);
        }
        if peer_fin {
            self.peer_closed = true;
        }
        if self.router_stopped.load(Ordering::Acquire) {
            self.peer_closed = true;
        }
        Ok(ack_needed)
    }

    async fn flush(&mut self) {
        if let Some((ref req, ref ack)) = self.tx_flush_barrier {
            let ticket = req.fetch_add(1, Ordering::SeqCst) + 1;
            let deadline = Instant::now() + Duration::from_millis(80);
            while ack.load(Ordering::Acquire) < ticket && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }

    fn send_all(&mut self, data: &[u8]) -> Result<(), String> {
        for chunk in data.chunks(1300) {
            let pkt = build_ipv6_tcp(
                self.src_ip,
                self.dst_ip,
                self.sport,
                self.dport,
                self.seq,
                self.ack,
                0x18,
                &[],
                chunk,
            );
            self.tx_pkt
                .send(pkt)
                .map_err(|_| "tunnel writer closed".to_string())?;
            self.seq = self.seq.wrapping_add(chunk.len() as u32);
        }
        Ok(())
    }

    fn take_rx_front_vec(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        let (s1, s2) = self.rx_buf.as_slices();
        let take1 = n.min(s1.len());
        out.extend_from_slice(&s1[..take1]);
        let take2 = n - take1;
        if take2 > 0 {
            out.extend_from_slice(&s2[..take2]);
        }
        self.rx_buf.drain(..n);
        out
    }

    fn take_rx_front_into_read_buf(&mut self, buf: &mut tokio::io::ReadBuf<'_>) {
        let n = self.rx_buf.len().min(buf.remaining());
        let (s1, s2) = self.rx_buf.as_slices();
        let take1 = n.min(s1.len());
        buf.put_slice(&s1[..take1]);
        let take2 = n - take1;
        if take2 > 0 {
            buf.put_slice(&s2[..take2]);
        }
        self.rx_buf.drain(..n);
    }

    async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + self.read_timeout;
        while self.rx_buf.len() < n {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!("TCP read timeout on port {}", self.dport));
            }
            let seg = match self.seg_rx.recv_timeout(rem.min(Duration::from_millis(200))) {
                Ok(seg) => seg,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(format!("TCP stream closed on port {}", self.dport));
                }
            };
            if (seg.flags & 0x04) != 0 {
                return Err(format!("TCP connection reset on port {}", self.dport));
            }
            self.apply_peer_ack(&seg);
            if !seg.payload.is_empty() {
                reassemble_tcp_segment(&mut self.ack, &mut self.rx_buf, &mut self.ooo, seg.seq, seg.payload);
                let ack_pkt = build_ipv6_tcp(
                    self.src_ip,
                    self.dst_ip,
                    self.sport,
                    self.dport,
                    self.seq,
                    self.ack,
                    0x10,
                    &[],
                    &[],
                );
                let _ = self.tx_pkt.send(ack_pkt);
                TCP_ACKS_SENT.fetch_add(1, Ordering::SeqCst);
            } else if (seg.flags & 0x01) != 0 {
                self.ack = self.ack.wrapping_add(1);
                let fin_ack = build_ipv6_tcp(
                    self.src_ip,
                    self.dst_ip,
                    self.sport,
                    self.dport,
                    self.seq,
                    self.ack,
                    0x10,
                    &[],
                    &[],
                );
                let _ = self.tx_pkt.send(fin_ack);
                TCP_ACKS_SENT.fetch_add(1, Ordering::SeqCst);
                return Err(format!("TCP FIN from peer on port {}", self.dport));
            }
        }
        Ok(self.take_rx_front_vec(n))
    }

    fn drain_nonblocking(&mut self) -> Result<bool, String> {
        let mut ack_needed = false;
        let mut peer_fin = false;
        while let Ok(seg) = self.seg_rx.try_recv() {
            if (seg.flags & 0x04) != 0 {
                return Err(format!("TCP connection reset on port {}", self.dport));
            }
            self.apply_peer_ack(&seg);
            if !seg.payload.is_empty() {
                reassemble_tcp_segment(&mut self.ack, &mut self.rx_buf, &mut self.ooo, seg.seq, seg.payload);
                ack_needed = true;
            } else if (seg.flags & 0x10) != 0 && seg.seq != self.ack {
                // Zero-payload keepalive probe or duplicate seq from iOS: answer with immediate ACK
                ack_needed = true;
            }
            if (seg.flags & 0x01) != 0 {
                // Peer closed TCP stream cleanly (FIN): advance ack and drop zombie session immediately
                self.ack = self.ack.wrapping_add(1);
                ack_needed = true;
                peer_fin = true;
                break;
            }
        }
        if ack_needed {
            let ack_pkt = build_ipv6_tcp(
                self.src_ip,
                self.dst_ip,
                self.sport,
                self.dport,
                self.seq,
                self.ack,
                0x10,
                &[],
                &[],
            );
            let _ = self.tx_pkt.send(ack_pkt);
            TCP_ACKS_SENT.fetch_add(1, Ordering::SeqCst);
        }
        if peer_fin {
            return Err(format!("TCP FIN from peer on port {}", self.dport));
        }
        Ok(ack_needed)
    }
}

/// AsyncRead + AsyncWrite adapter over `CdTcpConn` so `idevice::cryptexd` and other
/// RemoteXPC services can run natively inside the active CDTunnel router.
struct CdTcpRw {
    conn: Mutex<CdTcpConn>,
}

impl std::fmt::Debug for CdTcpRw {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdTcpRw").finish()
    }
}

impl CdTcpRw {
    fn new(conn: CdTcpConn) -> Self {
        Self {
            conn: Mutex::new(conn),
        }
    }
}

impl tokio::io::AsyncRead for CdTcpRw {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = guard.drain_nonblocking_for_async() {
            if guard.rx_buf.is_empty() {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    e,
                )));
            }
        }
        if !guard.unacked.is_empty() {
            let _ = guard.check_retransmit_or_zwp(Instant::now(), false)?;
        }
        if !guard.rx_buf.is_empty() {
            guard.take_rx_front_into_read_buf(buf);
            return Poll::Ready(Ok(()));
        }
        if guard.peer_closed || guard.router_stopped.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }

        // Register Tokio waker, then re-drain to guarantee zero lost-wakeup race.
        if let Ok(mut wslot) = guard.read_waker.lock() {
            *wslot = Some(cx.waker().clone());
        }
        if let Err(e) = guard.drain_nonblocking_for_async() {
            if guard.rx_buf.is_empty() {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    e,
                )));
            }
        }
        if !guard.rx_buf.is_empty() {
            if let Ok(mut wslot) = guard.read_waker.lock() {
                *wslot = None;
            }
            guard.take_rx_front_into_read_buf(buf);
            return Poll::Ready(Ok(()));
        }
        if guard.peer_closed || guard.router_stopped.load(Ordering::Acquire) {
            if let Ok(mut wslot) = guard.read_waker.lock() {
                *wslot = None;
            }
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

impl tokio::io::AsyncWrite for CdTcpRw {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .drain_nonblocking_for_async()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionReset, e))?;
        if guard.peer_closed || guard.router_stopped.load(Ordering::Acquire) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "TCP peer closed",
            )));
        }
        let _ = guard.check_retransmit_or_zwp(Instant::now(), true)?;
        let sent = guard
            .send_windowed_slice(buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
        if sent > 0 {
            return Poll::Ready(Ok(sent));
        }

        // Window saturated or Zero-Window: register waker, re-drain, retry.
        if let Ok(mut wslot) = guard.write_waker.lock() {
            *wslot = Some(cx.waker().clone());
        }
        guard
            .drain_nonblocking_for_async()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionReset, e))?;
        if guard.peer_closed || guard.router_stopped.load(Ordering::Acquire) {
            if let Ok(mut wslot) = guard.write_waker.lock() {
                *wslot = None;
            }
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "TCP peer closed",
            )));
        }
        let sent_retry = guard
            .send_windowed_slice(buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
        if sent_retry > 0 {
            if let Ok(mut wslot) = guard.write_waker.lock() {
                *wslot = None;
            }
            return Poll::Ready(Ok(sent_retry));
        }
        let _ = guard.check_retransmit_or_zwp(Instant::now(), true)?;
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .drain_nonblocking_for_async()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionReset, e))?;
        let _ = guard.check_retransmit_or_zwp(Instant::now(), false)?;
        if guard.unacked.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if guard.peer_closed || guard.router_stopped.load(Ordering::Acquire) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "TCP peer closed before ACK flush completed",
            )));
        }
        if let Ok(mut wslot) = guard.write_waker.lock() {
            *wslot = Some(cx.waker().clone());
        }
        guard
            .drain_nonblocking_for_async()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionReset, e))?;
        if guard.unacked.is_empty() {
            if let Ok(mut wslot) = guard.write_waker.lock() {
                *wslot = None;
            }
            return Poll::Ready(Ok(()));
        }
        if guard.peer_closed || guard.router_stopped.load(Ordering::Acquire) {
            if let Ok(mut wslot) = guard.write_waker.lock() {
                *wslot = None;
            }
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "TCP peer closed before ACK flush completed",
            )));
        }
        let _ = guard.check_retransmit_or_zwp(Instant::now(), false)?;
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }
}

struct CdTunnelRsdProvider {
    router: Arc<CdTunnelRouter>,
}

impl std::fmt::Debug for CdTunnelRsdProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CdTunnelRsdProvider")
    }
}

impl idevice::provider::RsdProvider for CdTunnelRsdProvider {
    async fn connect_to_service_port(
        &mut self,
        port: u16,
    ) -> Result<Box<dyn idevice::ReadWrite>, idevice::IdeviceError> {
        let conn = self
            .router
            .connect_tcp(port)
            .await
            .map_err(|e| idevice::IdeviceError::Socket(std::io::Error::other(e)))?;
        Ok(Box::new(CdTcpRw::new(conn)))
    }
}

fn rsd_handshake_from_peer_info(peer_info: &XpcVal) -> idevice::rsd::RsdHandshake {
    let mut services = HashMap::new();
    if let Some(XpcVal::Dict(entries)) = peer_info.dict_get("Services") {
        for (name, svc_val) in entries {
            let port = svc_val
                .dict_get("Port")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(0) as u16;
            if port == 0 {
                continue;
            }
            let entitlement = svc_val
                .dict_get("Entitlement")
                .and_then(XpcVal::as_str)
                .unwrap_or("")
                .to_string();
            let uses_remote_xpc = svc_val
                .dict_get("Properties")
                .and_then(|p| p.dict_get("UsesRemoteXPC"))
                .and_then(|v| match v {
                    XpcVal::Bool(b) => Some(*b),
                    _ => None,
                })
                .unwrap_or(false);
            services.insert(
                name.clone(),
                idevice::rsd::RsdService {
                    entitlement,
                    port,
                    uses_remote_xpc,
                    features: None,
                    service_version: None,
                },
            );
        }
    }
    let uuid = peer_info
        .dict_get("UUID")
        .and_then(XpcVal::as_str)
        .unwrap_or("00000000-0000-0000-0000-000000000000")
        .to_string();
    idevice::rsd::RsdHandshake {
        services,
        protocol_version: 7,
        uuid,
        properties: Default::default(),
    }
}

fn h2_frame(ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let l = payload.len();
    let mut out = Vec::with_capacity(9 + l);
    out.push(((l >> 16) & 0xFF) as u8);
    out.push(((l >> 8) & 0xFF) as u8);
    out.push((l & 0xFF) as u8);
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

struct XpcH2Session {
    conn: CdTcpConn,
    next_msg_id: u64,
    xpc_acc: Vec<u8>,
    bytes_sent_since_win_update: usize,
    pkts_sent_since_win_update: u64,
    pending_ping_sent_at: Option<Instant>,
    last_activity_at: Instant,
}

impl XpcH2Session {
    async fn open(router: &CdTunnelRouter, port: u16) -> Result<Self, String> {
        tokio::time::timeout(Duration::from_secs(8), async move {
            let mut conn = router.connect_tcp_with_wscale(port, false).await?;

            let mut init = Vec::new();
            init.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            let mut settings = Vec::with_capacity(12);
            settings.extend_from_slice(&3u16.to_be_bytes());
            settings.extend_from_slice(&100u32.to_be_bytes());
            settings.extend_from_slice(&4u16.to_be_bytes());
            settings.extend_from_slice(&(16u32 * 1024 * 1024).to_be_bytes());
            init.extend_from_slice(&h2_frame(4, 0, 0, &settings));
            init.extend_from_slice(&h2_frame(
                8,
                0,
                0,
                &(16u32 * 1024 * 1024 - 65535).to_be_bytes(),
            ));
            init.extend_from_slice(&h2_frame(1, 4, 1, &[]));
            let empty_dict = XpcVal::Dict(Vec::new());
            init.extend_from_slice(&h2_frame(
                0,
                0,
                1,
                &build_xpc_wrapper(XPC_FLAG_ALWAYS_SET, 0, Some(&empty_dict)),
            ));
            init.extend_from_slice(&h2_frame(1, 4, 3, &[]));
            init.extend_from_slice(&h2_frame(0, 0, 1, &build_xpc_wrapper(0x0201, 0, None)));
            init.extend_from_slice(&h2_frame(
                0,
                0,
                3,
                &build_xpc_wrapper(XPC_FLAG_ALWAYS_SET | XPC_FLAG_INIT_HANDSHAKE, 0, None),
            ));
            conn.send_all(&init)?;

            loop {
                let fh = conn.read_exact(9).await?;
                let flen = ((fh[0] as usize) << 16) | ((fh[1] as usize) << 8) | (fh[2] as usize);
                let ftype = fh[3];
                let fflags = fh[4];
                if flen > 0 {
                    let _ = conn.read_exact(flen).await?;
                }
                if ftype == 4 && (fflags & 1) == 0 {
                    conn.send_all(&h2_frame(4, 1, 0, &[]))?;
                    break;
                }
            }

            Ok(Self {
                conn,
                next_msg_id: 1,
                xpc_acc: Vec::new(),
                bytes_sent_since_win_update: 0,
                pkts_sent_since_win_update: 0,
                pending_ping_sent_at: None,
                last_activity_at: Instant::now(),
            })
        })
        .await
        .map_err(|_| format!("Timeout XpcH2Session::open ke port {port} (> 8 detik)"))?
    }

    async fn rpc_with_timeout(
        &mut self,
        req: &XpcVal,
        wanting_reply: bool,
        timeout: Duration,
    ) -> Result<XpcVal, String> {
        tokio::time::timeout(timeout, self.rpc(req, wanting_reply))
            .await
            .map_err(|_| {
                format!(
                    "Timeout RemoteXPC RPC di port {} (> {} detik)",
                    self.conn.dport,
                    timeout.as_secs()
                )
            })?
    }

    async fn rpc(&mut self, req: &XpcVal, wanting_reply: bool) -> Result<XpcVal, String> {
        let mut flags = XPC_FLAG_ALWAYS_SET | XPC_FLAG_DATA_PRESENT;
        if wanting_reply {
            flags |= XPC_FLAG_WANTING_REPLY;
        }
        let w = build_xpc_wrapper(flags, self.next_msg_id, Some(req));
        self.next_msg_id += 2;
        for chunk in w.chunks(16384) {
            self.conn.send_all(&h2_frame(0, 0, 1, chunk))?;
        }

        loop {
            let fh = self.conn.read_exact(9).await?;
            let flen = ((fh[0] as usize) << 16) | ((fh[1] as usize) << 8) | (fh[2] as usize);
            let ftype = fh[3];
            let fflags = fh[4];
            let fbody = if flen > 0 {
                self.conn.read_exact(flen).await?
            } else {
                Vec::new()
            };
            if ftype == 6 && (fflags & 1) == 0 && fbody.len() == 8 {
                let _ = self.conn.send_all(&h2_frame(6, 1, 0, &fbody));
            } else if ftype == 0 && !fbody.is_empty() {
                self.xpc_acc.extend_from_slice(&fbody);
                while self.xpc_acc.len() >= 24 {
                    let magic = u32::from_le_bytes([
                        self.xpc_acc[0],
                        self.xpc_acc[1],
                        self.xpc_acc[2],
                        self.xpc_acc[3],
                    ]);
                    if magic != XPC_WRAPPER_MAGIC {
                        return Err(format!("invalid XpcWrapper magic: 0x{magic:08x}"));
                    }
                    let size = u64::from_le_bytes([
                        self.xpc_acc[8],
                        self.xpc_acc[9],
                        self.xpc_acc[10],
                        self.xpc_acc[11],
                        self.xpc_acc[12],
                        self.xpc_acc[13],
                        self.xpc_acc[14],
                        self.xpc_acc[15],
                    ]) as usize;
                    if self.xpc_acc.len() < 24 + size {
                        break;
                    }
                    let frame = self.xpc_acc[..24 + size].to_vec();
                    self.xpc_acc.drain(..24 + size);
                    if size >= 12 {
                        let mut off = 32usize; // 24 wrapper + 8 payload header
                        if let Some(val) = decode_xpc_object(&frame, &mut off) {
                            if let XpcVal::Dict(ref d) = val {
                                if !d.is_empty() {
                                    return Ok(val);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn drain_incoming_h2_nonblocking(&mut self) -> Result<(), String> {
        let _ = self.conn.drain_nonblocking()?;
        while self.conn.rx_buf.len() >= 9 {
            let flen = ((self.conn.rx_buf[0] as usize) << 16)
                | ((self.conn.rx_buf[1] as usize) << 8)
                | (self.conn.rx_buf[2] as usize);
            if self.conn.rx_buf.len() < 9 + flen {
                break;
            }
            let ftype = self.conn.rx_buf[3];
            let fflags = self.conn.rx_buf[4];
            let sid = u32::from_be_bytes([
                self.conn.rx_buf[5] & 0x7F,
                self.conn.rx_buf[6],
                self.conn.rx_buf[7],
                self.conn.rx_buf[8],
            ]);
            self.conn.rx_buf.drain(..9);
            let fbody: Vec<u8> = self.conn.rx_buf.drain(..flen).collect();
            if ftype == 6 && (fflags & 1) == 0 && fbody.len() == 8 {
                let _ = self.conn.send_all(&h2_frame(6, 1, 0, &fbody));
                H2_PING_ACKS_SENT.fetch_add(1, Ordering::SeqCst);
                self.last_activity_at = Instant::now();
            } else if ftype == 6 && (fflags & 1) == 1 {
                // Peer ACKed our proactive keepalive PING: connection is genuinely alive!
                self.pending_ping_sent_at = None;
                self.last_activity_at = Instant::now();
            } else if ftype == 4 && (fflags & 1) == 0 {
                let _ = self.conn.send_all(&h2_frame(4, 1, 0, &[]));
                self.last_activity_at = Instant::now();
            } else if ftype == 7 || ftype == 3 {
                return Err(format!("HTTP/2 peer closed stream (ftype={ftype}, sid={sid})"));
            } else if ftype == 0 && flen > 0 {
                let _ = self
                    .conn
                    .send_all(&h2_frame(8, 0, 0, &0x007F_FFFFu32.to_be_bytes()));
                let target_sid = if sid != 0 { sid } else { 1 };
                let _ = self
                    .conn
                    .send_all(&h2_frame(8, 0, target_sid, &0x007F_FFFFu32.to_be_bytes()));
                H2_WINDOW_UPDATES_SENT.fetch_add(2, Ordering::SeqCst);
                self.last_activity_at = Instant::now();
            }
        }
        Ok(())
    }

    #[allow(dead_code)]
    fn send_ping(&mut self, opaque: [u8; 8]) -> Result<(), String> {
        if self.pending_ping_sent_at.is_none() {
            self.pending_ping_sent_at = Some(Instant::now());
        }
        self.conn.send_all(&h2_frame(6, 0, 0, &opaque))
    }

    #[allow(dead_code)]
    fn is_ping_timed_out(&self) -> bool {
        self.pending_ping_sent_at
            .is_some_and(|sent| sent.elapsed() >= Duration::from_secs(5))
    }

    async fn flush(&mut self) {
        self.conn.flush().await;
    }

    fn send_oneway(&mut self, req: &XpcVal) -> Result<(), String> {
        self.drain_incoming_h2_nonblocking()?;
        let flags = XPC_FLAG_ALWAYS_SET | XPC_FLAG_DATA_PRESENT;
        let w = build_xpc_wrapper(flags, self.next_msg_id, Some(req));
        self.next_msg_id += 2;
        for chunk in w.chunks(16384) {
            self.conn.send_all(&h2_frame(0, 0, 1, chunk))?;
        }
        self.bytes_sent_since_win_update = self.bytes_sent_since_win_update.saturating_add(w.len());
        self.pkts_sent_since_win_update = self.pkts_sent_since_win_update.saturating_add(1);
        if self.bytes_sent_since_win_update >= 16_384 || self.pkts_sent_since_win_update >= 100 {
            let _ = self
                .conn
                .send_all(&h2_frame(8, 0, 0, &0x007F_FFFFu32.to_be_bytes()));
            let _ = self
                .conn
                .send_all(&h2_frame(8, 0, 1, &0x007F_FFFFu32.to_be_bytes()));
            H2_WINDOW_UPDATES_SENT.fetch_add(2, Ordering::SeqCst);
            self.bytes_sent_since_win_update = 0;
            self.pkts_sent_since_win_update = 0;
        }
        self.last_activity_at = Instant::now();
        Ok(())
    }
}

/// Drains incoming HTTP/2 server handshake frames on a newly opened `indigo_xpc` session
/// for up to `INDIGO_XPC_FRESH_OPEN_SETTLE_MS` (180 ms) so iOS completes stream-3
/// `XPC_FLAG_INIT_HANDSHAKE` before the first `IndigoButtonEvent` hits the wire.
async fn settle_fresh_indigo_xpc(sess: &mut XpcH2Session) {
    let deadline = Instant::now() + Duration::from_millis(INDIGO_XPC_FRESH_OPEN_SETTLE_MS);
    loop {
        if sess.drain_incoming_h2_nonblocking().is_err() {
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

pub const UHID_TOUCHSCREEN_SERVICE_ID: u64 = 257;
pub const UHID_KEYBOARD_DEFAULT_SERVICE_ID: u64 = 0x1_0000_2001;
pub const UHID_CONSUMER_DEFAULT_SERVICE_ID: u64 = 0x1_0000_2002;
pub const INDIGO_XPC_FRESH_OPEN_SETTLE_MS: u64 = 180;
const KEYBOARD_ATTACH_SETTLE_MS: u64 = 300;
const CONSUMER_ATTACH_SETTLE_MS: u64 = 120;
const TOUCH_AUTH_SETTLE_MS: u64 = 250;

/// Standard USB HID Consumer Control Report Descriptor (`Usage Page 0x0C`: Power `0x0030`,
/// Home `0x0040`, Brightness `0x006F`/`0x0070`, Volume `0x00E9`/`0x00EA`, Eject `0x00B8`).
pub const CONSUMER_CONTROL_REPORT_DESCRIPTOR_25B: [u8; 25] = [
    0x05, 0x0C, // Usage Page (Consumer Devices)
    0x09, 0x01, // Usage (Consumer Control)
    0xA1, 0x01, // Collection (Application)
    0x85, 0x02, //   Report ID (2)
    0x19, 0x00, //   Usage Minimum (0x00)
    0x2A, 0xFF, 0x02, // Usage Maximum (0x02FF)
    0x15, 0x00, //   Logical Minimum (0x00)
    0x26, 0xFF, 0x02, // Logical Maximum (0x02FF)
    0x75, 0x10, //   Report Size (16)
    0x95, 0x01, //   Report Count (1)
    0x81, 0x00, //   Input (Data, Array, Abs)
    0xC0, // End Collection
];

pub fn build_consumer_report_3b(usage: u16) -> Vec<u8> {
    vec![0x02, (usage & 0xFF) as u8, (usage >> 8) as u8]
}

/// UniversalHID `mainKeyboard` 56-byte Report Descriptor matching `build_keyboard_report_39b`:
/// Report ID `0x01`, 232 usage bits (`0x01..=0xE7` -> 29 bytes), 1 constant byte, and 8 bytes
/// of monotonic timestamp + vendor padding (`1 + 29 + 1 + 8 = 39` bytes).
pub const MAIN_KEYBOARD_REPORT_DESCRIPTOR_56B: [u8; 56] = [
    0x85, 0x01, 0x05, 0x07, 0x19, 0x01, 0x29, 0xE7, 0x96, 0xE8, 0x00, 0x75, 0x01, 0x15, 0x01, 0x26,
    0xE7, 0x00, 0x81, 0x02, 0xA1, 0x02, 0x06, 0x1A, 0xFF, 0x0A, 0xF1, 0xE0, 0x19, 0x00, 0x29, 0x00,
    0x75, 0x08, 0x95, 0x01, 0x81, 0x01, 0xC0, 0x06, 0x00, 0xFF, 0x0A, 0x02, 0x01, 0x15, 0x00, 0x26,
    0xFF, 0x00, 0x75, 0x08, 0x95, 0x08, 0x81, 0x02,
];

pub const KEYBOARD_REPORT_DESCRIPTOR_67B: [u8; 67] = [
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01,
    0x95, 0x08, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x05, 0x07, 0x19, 0x00,
    0x29, 0xFF, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x95, 0x06, 0x75, 0x08, 0x81, 0x00, 0x05, 0x08, 0x19,
    0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x91, 0x02, 0x95, 0x01, 0x75,
    0x03, 0x91, 0x01,
];

#[derive(Debug, Clone)]
pub enum PhysicalHidCommand {
    Touch {
        contact: bool,
        x: u16,
        y: u16,
    },
    TouchSequence {
        /// `(contact, x, y, delay_after_ms)`
        steps: Vec<(bool, u16, u16, u64)>,
    },
    MultiTouch {
        /// Up to 5 contacts: `(identity 0..5, touching, x, y)`
        contacts: Vec<(u8, bool, u16, u16)>,
    },
    MultiTouchSequence {
        /// `(contacts, delay_after_ms)`
        frames: Vec<(Vec<(u8, bool, u16, u16)>, u64)>,
    },
    Button {
        page: u16,
        usage: u16,
        is_down: bool,
    },
    ButtonPress {
        page: u16,
        usage: u16,
        hold_ms: u64,
    },
    HomeCombo,
    ButtonSequence {
        /// `(page, usage, is_down, delay_after_ms)`
        events: Vec<(u16, u16, bool, u64)>,
    },
    KeyboardUsages {
        usages: Vec<u8>,
    },
    KeyboardSequence {
        /// `(usages, delay_after_ms)`
        steps: Vec<(Vec<u8>, u64)>,
    },
}

struct PhysicalHidEnvelope {
    cmd: PhysicalHidCommand,
    ack: Option<mpsc::Sender<Result<u64, String>>>,
}

static PHYSICAL_HID_TX: OnceLock<Mutex<Option<mpsc::Sender<PhysicalHidEnvelope>>>> = OnceLock::new();
static PHYSICAL_HID_ACTIVE: AtomicBool = AtomicBool::new(false);
static PHYSICAL_HID_PACKETS_SENT: AtomicU64 = AtomicU64::new(0);
static PHYSICAL_HID_ERRORS: AtomicU64 = AtomicU64::new(0);
static H2_PING_ACKS_SENT: AtomicU64 = AtomicU64::new(0);
static H2_WINDOW_UPDATES_SENT: AtomicU64 = AtomicU64::new(0);
static TCP_ACKS_SENT: AtomicU64 = AtomicU64::new(0);
static RTCP_SR_RECEIVED: AtomicU64 = AtomicU64::new(0);
static RTCP_RR_WITH_LSR_SENT: AtomicU64 = AtomicU64::new(0);
static RTCP_BW_FEEDBACK_SENT: AtomicU64 = AtomicU64::new(0);
static INDIGO_PING_TIMEOUT_RECONNECTS: AtomicU64 = AtomicU64::new(0);
static UHID_CONSUMER_REPORTS_SENT: AtomicU64 = AtomicU64::new(0);
static DISPLAY_XPC_PINGS_SENT: AtomicU64 = AtomicU64::new(0);
static AUTO_RECONNECT_COUNT: AtomicU64 = AtomicU64::new(0);
static KEEP_AWAKE_PULSES_SENT: AtomicU64 = AtomicU64::new(0);
static LAST_HID_TX_EPOCH_MS: AtomicU64 = AtomicU64::new(0);
static TOUCH_CONTACT_DOWN: AtomicBool = AtomicBool::new(false);
static LAST_DISCONNECT_REASON: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static ACTIVE_SESSION_DEVICE_IDENTITY: OnceLock<Mutex<(String, String, String, String)>> =
    OnceLock::new();
static MONO_EPOCH: OnceLock<Instant> = OnceLock::new();

fn last_disconnect_reason_slot() -> &'static Mutex<Option<String>> {
    LAST_DISCONNECT_REASON.get_or_init(|| Mutex::new(None))
}

fn active_identity_slot() -> &'static Mutex<(String, String, String, String)> {
    ACTIVE_SESSION_DEVICE_IDENTITY
        .get_or_init(|| Mutex::new((String::new(), String::new(), String::new(), String::new())))
}

fn now_epoch_ms_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Updates the active mirrored session's live device identity `(udid, device_name, marketing_model, bt_mac)`
/// discovered via Lockdown, mDNS Bonjour SRV host, or CoreDevice RSD Handshake properties.
pub fn set_active_session_device_identity(
    udid: &str,
    device_name: Option<&str>,
    marketing_model: Option<&str>,
    bt_mac: Option<&str>,
) {
    if let Ok(mut g) = active_identity_slot().lock() {
        let same_udid = !udid.is_empty() && g.0.eq_ignore_ascii_case(udid);
        if !udid.is_empty() && !same_udid {
            g.0 = udid.to_string();
            g.1.clear();
            g.2.clear();
            g.3.clear();
        }
        if let Some(n) = device_name.map(str::trim).filter(|s| !s.is_empty()) {
            g.1 = n.to_string();
        }
        if let Some(m) = marketing_model.map(str::trim).filter(|s| !s.is_empty()) {
            g.2 = m.to_string();
        }
        if let Some(b) = bt_mac.map(str::trim).filter(|s| !s.is_empty()) {
            g.3 = b.to_ascii_uppercase();
        }
    }
}

/// Returns `(udid, device_name, marketing_model, bluetooth_address)` for the active mirrored session.
pub fn active_session_device_identity() -> (String, String, String, String) {
    active_identity_slot()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Tahap 244 Pilar 2: Pure stream liveness decision separating RTP video pauses (VFR static screens
/// like Apple Notes where `RTCP SR` keeps arriving every ~1 s) from true dead tunnels (`>= 12 s`
/// total silence across ALL RTP + RTCP packets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamLivenessAction {
    Healthy,
    SendSoftPli,
    HardReconnect,
}

pub fn evaluate_stream_liveness(
    rtp_silence: Duration,
    tunnel_rx_silence: Duration,
    since_last_hid: Option<Duration>,
    intentionally_locked: bool,
    sent_first_key: bool,
    soft_pli_already_sent: bool,
) -> StreamLivenessAction {
    if tunnel_rx_silence >= Duration::from_secs(12) {
        return StreamLivenessAction::HardReconnect;
    }
    if sent_first_key
        && !intentionally_locked
        && !soft_pli_already_sent
        && rtp_silence >= Duration::from_millis(1_500)
        && since_last_hid
            .is_some_and(|d| d >= Duration::from_millis(1_500) && d <= Duration::from_secs(10))
    {
        return StreamLivenessAction::SendSoftPli;
    }
    StreamLivenessAction::Healthy
}

/// Tahap 255 Pilar 2: Pure helper proving `gate_only` RTP packets are strictly silent-drained
/// and NEVER touch `CodecHeader`, `LIVE_BROADCAST`, or `global_on_physical_video_frame()`.
pub fn process_rtp_video_packet_guarded(
    gate_only: bool,
    session_gen: u64,
    depack: &mut HevcDepacketizer,
    au: &mut Vec<u8>,
    codec_ready: &mut bool,
    sent_first_key: &mut bool,
    seq: u16,
    ts: u32,
    payload: &[u8],
    marker: bool,
) -> bool {
    if gate_only {
        // Silent drain-only: NEVER depacketize, NEVER update CodecHeader, NEVER push video frames!
        return false;
    }
    depack.push_rtp(seq, ts, payload);
    let chunk = depack.take_output();
    if !chunk.is_empty() {
        au.extend_from_slice(&chunk);
    }
    if marker && !au.is_empty() {
        let complete_au = std::mem::take(au);
        if !*codec_ready {
            if let (Some(vps), Some(sps), Some(pps)) = (
                depack.vps.as_deref(),
                depack.sps.as_deref(),
                depack.pps.as_deref(),
            ) {
                let codec_str = hevc_codec_string_from_sps(sps)
                    .unwrap_or_else(|| "hev1.1.6.L150.B0".to_string());
                let hvcc = build_hvcc_record(vps, sps, pps);
                let (cw, ch, trim) = parse_hevc_sps_dimensions_and_trim(sps)
                    .unwrap_or((1216, 2656, FrameTrim::zero()));
                crate::mirror::update_live_codec_from_sps_with_trim(
                    session_gen,
                    &codec_str,
                    hvcc.as_deref(),
                    cw,
                    ch,
                    Some(trim),
                );
                *codec_ready = true;
            }
        }
        let has_key = split_annexb_nalus(&complete_au)
            .into_iter()
            .any(|n| !n.is_empty() && matches!((n[0] >> 1) & 0x3F, 16..=21));
        if *codec_ready && (*sent_first_key || has_key) {
            *sent_first_key = true;
            crate::mirror::global_on_physical_video_frame_for_gen(
                session_gen,
                complete_au,
                has_key,
            );
            if has_key {
                crate::mirror::clear_live_pli_request();
            }
            return true;
        }
    }
    false
}

/// Mode-aware wrapper over `evaluate_stream_liveness`.
/// When `gate_only == true` (Hybrid AirPlay H.264 on `iOS 17.4–26.x`), Apple `DisplayService`
/// operates strictly as a HID permission gate and intentionally emits **0 RTP video frames**;
/// video silence MUST NEVER trigger `HardReconnect` or unsolicited PLI spam.
pub fn evaluate_stream_liveness_for_mode(
    rtp_silence: Duration,
    tunnel_rx_silence: Duration,
    since_last_hid: Option<Duration>,
    intentionally_locked: bool,
    sent_first_key: bool,
    soft_pli_already_sent: bool,
    gate_only: bool,
) -> StreamLivenessAction {
    if gate_only {
        return StreamLivenessAction::Healthy;
    }
    evaluate_stream_liveness(
        rtp_silence,
        tunnel_rx_silence,
        since_last_hid,
        intentionally_locked,
        sent_first_key,
        soft_pli_already_sent,
    )
}

fn monotonic_ns_48() -> u64 {
    let start = MONO_EPOCH.get_or_init(Instant::now);
    (start.elapsed().as_nanos() as u64) & 0x0000_FFFF_FFFF_FFFF
}

pub fn build_touchscreen_report_58b(contact: bool, x: u16, y: u16, mono_ns: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(58);
    out.push(0x09); // TOUCHSCREEN_REPORT_ID
    out.push(0x01);
    out.push(0x05);
    out.push(if contact { 0xC2 } else { 0x02 });
    out.extend_from_slice(&x.to_le_bytes());
    out.extend_from_slice(&y.to_le_bytes());
    out.extend_from_slice(&[0u8; 32]);
    out.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);
    let ts_le = mono_ns.to_le_bytes();
    out.extend_from_slice(&ts_le[..6]);
    out.extend_from_slice(&[0u8; 8]);
    out
}

/// Builds a 58-byte `mainTouchscreen` HID report (report ID `0x09`) containing up to 5
/// simultaneous contacts. Each contact is `(identity 0..5, touching, x, y)`.
pub fn build_multitouch_report_58b(contacts: &[(u8, bool, u16, u16)], mono_ns: u64) -> Vec<u8> {
    let count = contacts.len().min(5);
    let mut out = vec![0u8; 58];
    out[0] = 0x09; // TOUCHSCREEN_REPORT_ID
    out[1] = count as u8;
    out[2] = 0x05; // TOUCHSCREEN_CONTACT_COUNT_MAXIMUM
    for (slot, &(identity, touching, x, y)) in contacts.iter().take(5).enumerate() {
        let off = 3 + slot * 5;
        let id = identity.min(4);
        out[off] = (if touching { 0xC0 } else { 0x00 }) | id;
        out[off + 1..off + 3].copy_from_slice(&x.to_le_bytes());
        out[off + 3..off + 5].copy_from_slice(&y.to_le_bytes());
    }
    out[40..44].copy_from_slice(&[0x02, 0x00, 0x00, 0x00]);
    let ts_le = mono_ns.to_le_bytes();
    out[44..50].copy_from_slice(&ts_le[..6]);
    out
}

pub fn build_keyboard_report_39b(usages: &[u8], mono_ns: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(39);
    out.push(0x01); // KEYBOARD_REPORT_ID
    let mut bitmap = [0u8; 29];
    for &u in usages {
        if (0x01..=0xE7).contains(&u) {
            bitmap[(u as usize) / 8] |= 1u8 << ((u as usize) % 8);
        }
    }
    out.extend_from_slice(&bitmap);
    out.push(0x00); // constant byte
    let ts_le = mono_ns.to_le_bytes();
    out.extend_from_slice(&ts_le[..6]);
    out.extend_from_slice(&[0x00, 0x00]);
    out
}

fn build_indigo_button_xpc(usage_page: u16, usage_code: u16, is_down: bool) -> XpcVal {
    XpcVal::Dict(vec![
        (
            "featureIdentifier".into(),
            XpcVal::Str("com.apple.coredevice.feature.remote.hid.button".into()),
        ),
        ("messageType".into(), XpcVal::Str("IndigoButtonEvent".into())),
        (
            "payload".into(),
            XpcVal::Dict(vec![
                ("state".into(), XpcVal::Uint64(if is_down { 1 } else { 2 })),
                ("usageCode".into(), XpcVal::Uint64(u64::from(usage_code))),
                ("usagePage".into(), XpcVal::Uint64(u64::from(usage_page))),
            ]),
        ),
    ])
}

/// CoreDevice native Indigo keyboard key state event (`IndigoKeyboardButtonEvent`),
/// routed by `dtuhidd` directly to the device's built-in `mainKeyboard` surface.
fn build_indigo_keyboard_xpc(usage_code: u8, is_down: bool) -> XpcVal {
    XpcVal::Dict(vec![
        (
            "featureIdentifier".into(),
            XpcVal::Str("com.apple.coredevice.feature.remote.hid.keyboard".into()),
        ),
        (
            "messageType".into(),
            XpcVal::Str("IndigoKeyboardButtonEvent".into()),
        ),
        (
            "payload".into(),
            XpcVal::Dict(vec![
                ("state".into(), XpcVal::Uint64(if is_down { 1 } else { 2 })),
                ("usageCode".into(), XpcVal::Uint64(u64::from(usage_code))),
            ]),
        ),
    ])
}

fn build_uhid_send_xpc(report: Vec<u8>, service_id: u64) -> XpcVal {
    XpcVal::Dict(vec![
        (
            "featureIdentifier".into(),
            XpcVal::Str("com.apple.coredevice.feature.remote.universalhidservice".into()),
        ),
        ("messageType".into(), XpcVal::Str("Request".into())),
        (
            "payload".into(),
            XpcVal::Dict(vec![(
                "send".into(),
                XpcVal::Dict(vec![
                    ("_0".into(), XpcVal::Data(report)),
                    ("_1".into(), XpcVal::Uint64(service_id)),
                ]),
            )]),
        ),
    ])
}

fn build_uhid_create_keyboard_xpc() -> XpcVal {
    let usage_page = XpcVal::Int64(1);
    let usage = XpcVal::Int64(6);
    let vendor = XpcVal::Int64(0x05AC);
    let prod = XpcVal::Int64(0x0250);
    let svc_id = XpcVal::Uint64(UHID_KEYBOARD_DEFAULT_SERVICE_ID);

    let storage = XpcVal::Dict(vec![
        (
            "Manufacturer".into(),
            XpcVal::Dict(vec![("string".into(), XpcVal::Str("Apple Inc.".into()))]),
        ),
        (
            "Product".into(),
            XpcVal::Dict(vec![("string".into(), XpcVal::Str("Magic Keyboard".into()))]),
        ),
        ("ProductID".into(), XpcVal::Dict(vec![("int".into(), prod.clone())])),
        ("VendorID".into(), XpcVal::Dict(vec![("int".into(), vendor.clone())])),
        ("PrimaryUsage".into(), XpcVal::Dict(vec![("int".into(), usage.clone())])),
        (
            "PrimaryUsagePage".into(),
            XpcVal::Dict(vec![("int".into(), usage_page.clone())]),
        ),
        (
            "DeviceUsagePairs".into(),
            XpcVal::Dict(vec![(
                "array".into(),
                XpcVal::Array(vec![XpcVal::Dict(vec![(
                    "dictionary".into(),
                    XpcVal::Dict(vec![
                        ("DeviceUsage".into(), XpcVal::Dict(vec![("int".into(), usage.clone())])),
                        (
                            "DeviceUsagePage".into(),
                            XpcVal::Dict(vec![("int".into(), usage_page.clone())]),
                        ),
                    ]),
                )])]),
            )]),
        ),
        (
            "Transport".into(),
            XpcVal::Dict(vec![("string".into(), XpcVal::Str("USB".into()))]),
        ),
        (
            "ReportDescriptor".into(),
            XpcVal::Dict(vec![(
                "data".into(),
                XpcVal::Data(MAIN_KEYBOARD_REPORT_DESCRIPTOR_56B.to_vec()),
            )]),
        ),
        (
            "UniversalControlVirtualService".into(),
            XpcVal::Dict(vec![("bool".into(), XpcVal::Bool(true))]),
        ),
        ("_ServiceID".into(), XpcVal::Dict(vec![("uint".into(), svc_id.clone())])),
    ]);

    let top_pair = XpcVal::Dict(vec![
        ("DeviceUsage".into(), usage),
        ("DeviceUsagePage".into(), usage_page),
    ]);

    XpcVal::Dict(vec![
        (
            "featureIdentifier".into(),
            XpcVal::Str("com.apple.coredevice.feature.remote.universalhidservice".into()),
        ),
        ("messageType".into(), XpcVal::Str("Request".into())),
        (
            "payload".into(),
            XpcVal::Dict(vec![(
                "createService".into(),
                XpcVal::Dict(vec![(
                    "_0".into(),
                    XpcVal::Dict(vec![
                        ("DeviceUsagePairs".into(), XpcVal::Array(vec![top_pair])),
                        ("PrimaryUsage".into(), XpcVal::Uint64(6)),
                        ("PrimaryUsagePage".into(), XpcVal::Uint64(1)),
                        ("Product".into(), XpcVal::Str("Magic Keyboard".into())),
                        ("ProductID".into(), prod),
                        ("VendorID".into(), vendor),
                        ("_CoreDevice_codablePropertyStorage".into(), storage),
                        ("_ServiceID".into(), svc_id),
                    ]),
                )]),
            )]),
        ),
    ])
}

fn build_uhid_create_consumer_xpc() -> XpcVal {
    let usage_page = XpcVal::Int64(0x0C);
    let usage = XpcVal::Int64(0x01);
    let vendor = XpcVal::Int64(0x05AC);
    let prod = XpcVal::Int64(0x0251);
    let svc_id = XpcVal::Uint64(UHID_CONSUMER_DEFAULT_SERVICE_ID);

    let storage = XpcVal::Dict(vec![
        (
            "Manufacturer".into(),
            XpcVal::Dict(vec![("string".into(), XpcVal::Str("Apple Inc.".into()))]),
        ),
        (
            "Product".into(),
            XpcVal::Dict(vec![("string".into(), XpcVal::Str("Apple Consumer Control".into()))]),
        ),
        ("ProductID".into(), XpcVal::Dict(vec![("int".into(), prod.clone())])),
        ("VendorID".into(), XpcVal::Dict(vec![("int".into(), vendor.clone())])),
        ("PrimaryUsage".into(), XpcVal::Dict(vec![("int".into(), usage.clone())])),
        (
            "PrimaryUsagePage".into(),
            XpcVal::Dict(vec![("int".into(), usage_page.clone())]),
        ),
        (
            "DeviceUsagePairs".into(),
            XpcVal::Dict(vec![(
                "array".into(),
                XpcVal::Array(vec![XpcVal::Dict(vec![(
                    "dictionary".into(),
                    XpcVal::Dict(vec![
                        ("DeviceUsage".into(), XpcVal::Dict(vec![("int".into(), usage.clone())])),
                        (
                            "DeviceUsagePage".into(),
                            XpcVal::Dict(vec![("int".into(), usage_page.clone())]),
                        ),
                    ]),
                )])]),
            )]),
        ),
        (
            "Transport".into(),
            XpcVal::Dict(vec![("string".into(), XpcVal::Str("USB".into()))]),
        ),
        (
            "ReportDescriptor".into(),
            XpcVal::Dict(vec![(
                "data".into(),
                XpcVal::Data(CONSUMER_CONTROL_REPORT_DESCRIPTOR_25B.to_vec()),
            )]),
        ),
        (
            "UniversalControlVirtualService".into(),
            XpcVal::Dict(vec![("bool".into(), XpcVal::Bool(true))]),
        ),
        ("_ServiceID".into(), XpcVal::Dict(vec![("uint".into(), svc_id.clone())])),
    ]);

    let top_pair = XpcVal::Dict(vec![
        ("DeviceUsage".into(), usage),
        ("DeviceUsagePage".into(), usage_page),
    ]);

    XpcVal::Dict(vec![
        (
            "featureIdentifier".into(),
            XpcVal::Str("com.apple.coredevice.feature.remote.universalhidservice".into()),
        ),
        ("messageType".into(), XpcVal::Str("Request".into())),
        (
            "payload".into(),
            XpcVal::Dict(vec![(
                "createService".into(),
                XpcVal::Dict(vec![(
                    "_0".into(),
                    XpcVal::Dict(vec![
                        ("DeviceUsagePairs".into(), XpcVal::Array(vec![top_pair])),
                        ("PrimaryUsage".into(), XpcVal::Uint64(0x01)),
                        ("PrimaryUsagePage".into(), XpcVal::Uint64(0x0C)),
                        ("Product".into(), XpcVal::Str("Apple Consumer Control".into())),
                        ("ProductID".into(), prod),
                        ("VendorID".into(), vendor),
                        ("_CoreDevice_codablePropertyStorage".into(), storage),
                        ("_ServiceID".into(), svc_id),
                    ]),
                )]),
            )]),
        ),
    ])
}

fn hid_tx_slot() -> &'static Mutex<Option<mpsc::Sender<PhysicalHidEnvelope>>> {
    PHYSICAL_HID_TX.get_or_init(|| Mutex::new(None))
}

pub fn is_physical_hid_active() -> bool {
    PHYSICAL_HID_ACTIVE.load(Ordering::SeqCst)
}

pub fn physical_hid_telemetry() -> (u64, u64, bool) {
    (
        PHYSICAL_HID_PACKETS_SENT.load(Ordering::SeqCst),
        PHYSICAL_HID_ERRORS.load(Ordering::SeqCst),
        PHYSICAL_HID_ACTIVE.load(Ordering::SeqCst),
    )
}

pub fn physical_h2_telemetry() -> (u64, u64) {
    (
        H2_PING_ACKS_SENT.load(Ordering::SeqCst),
        H2_WINDOW_UPDATES_SENT.load(Ordering::SeqCst),
    )
}

pub fn physical_tcp_acks_sent() -> u64 {
    TCP_ACKS_SENT.load(Ordering::SeqCst)
}

pub fn physical_rtcp_telemetry() -> (u64, u64, u64) {
    (
        RTCP_SR_RECEIVED.load(Ordering::SeqCst),
        RTCP_RR_WITH_LSR_SENT.load(Ordering::SeqCst),
        RTCP_BW_FEEDBACK_SENT.load(Ordering::SeqCst),
    )
}

pub fn physical_consumer_telemetry() -> (u64, u64) {
    (
        INDIGO_PING_TIMEOUT_RECONNECTS.load(Ordering::SeqCst),
        UHID_CONSUMER_REPORTS_SENT.load(Ordering::SeqCst),
    )
}

pub fn physical_display_xpc_pings_sent() -> u64 {
    DISPLAY_XPC_PINGS_SENT.load(Ordering::SeqCst)
}

pub fn physical_auto_reconnect_count() -> u64 {
    AUTO_RECONNECT_COUNT.load(Ordering::SeqCst)
}

pub fn physical_keep_awake_pulses_sent() -> u64 {
    KEEP_AWAKE_PULSES_SENT.load(Ordering::SeqCst)
}

pub fn set_last_disconnect_reason(reason: Option<String>) {
    if let Ok(mut g) = last_disconnect_reason_slot().lock() {
        *g = reason;
    }
}

pub fn last_disconnect_reason() -> Option<String> {
    last_disconnect_reason_slot()
        .lock()
        .ok()
        .and_then(|g| g.clone())
}

pub fn reset_physical_session_diagnostics() {
    DISPLAY_XPC_PINGS_SENT.store(0, Ordering::SeqCst);
    AUTO_RECONNECT_COUNT.store(0, Ordering::SeqCst);
    KEEP_AWAKE_PULSES_SENT.store(0, Ordering::SeqCst);
    LAST_HID_TX_EPOCH_MS.store(0, Ordering::SeqCst);
    TOUCH_CONTACT_DOWN.store(false, Ordering::SeqCst);
    set_last_disconnect_reason(None);
}

pub fn reset_physical_hid_counters_for_test() {
    PHYSICAL_HID_PACKETS_SENT.store(0, Ordering::SeqCst);
    PHYSICAL_HID_ERRORS.store(0, Ordering::SeqCst);
    H2_PING_ACKS_SENT.store(0, Ordering::SeqCst);
    H2_WINDOW_UPDATES_SENT.store(0, Ordering::SeqCst);
    TCP_ACKS_SENT.store(0, Ordering::SeqCst);
    RTCP_SR_RECEIVED.store(0, Ordering::SeqCst);
    RTCP_RR_WITH_LSR_SENT.store(0, Ordering::SeqCst);
    RTCP_BW_FEEDBACK_SENT.store(0, Ordering::SeqCst);
    INDIGO_PING_TIMEOUT_RECONNECTS.store(0, Ordering::SeqCst);
    UHID_CONSUMER_REPORTS_SENT.store(0, Ordering::SeqCst);
    reset_physical_session_diagnostics();
}

#[cfg(test)]
pub(crate) fn set_physical_hid_active_for_test(active: bool) {
    PHYSICAL_HID_ACTIVE.store(active, Ordering::SeqCst);
}

pub fn enqueue_physical_hid_command(cmd: PhysicalHidCommand) -> bool {
    let tx_opt = {
        let guard = hid_tx_slot().lock().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    };
    let tx = match tx_opt {
        Some(t) => t,
        None => {
            // Brief retry if display stream is right at stage 4 transition
            let mut found = None;
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(50));
                if let Some(t) = hid_tx_slot().lock().unwrap_or_else(|e| e.into_inner()).clone() {
                    found = Some(t);
                    break;
                }
            }
            match found {
                Some(t) => t,
                None => return false,
            }
        }
    };
    let (ack_tx, ack_rx) = mpsc::channel();
    if tx.send(PhysicalHidEnvelope { cmd, ack: Some(ack_tx) }).is_err() {
        return false;
    }
    match ack_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(_)) => true,
        Ok(Err(_)) => false,
        Err(_) => false,
    }
}

/// Non-blocking enqueue for interactive UI-thread HID events (live typing and touch drags).
/// Preserves FIFO order on the HID worker without stalling Win32 `WndProc`.
pub fn enqueue_physical_hid_command_nowait(cmd: PhysicalHidCommand) -> bool {
    let tx_opt = {
        let guard = hid_tx_slot().lock().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    };
    let Some(tx) = tx_opt else {
        return false;
    };
    tx.send(PhysicalHidEnvelope { cmd, ack: None }).is_ok()
}

static HID_SLOT_OWNER: AtomicU64 = AtomicU64::new(0);

struct HidSlotGuard(u64);
impl HidSlotGuard {
    fn acquire(tx: mpsc::Sender<PhysicalHidEnvelope>, ready: bool) -> Self {
        let token = HID_SLOT_OWNER.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        if let Ok(mut g) = hid_tx_slot().lock() {
            *g = Some(tx);
        }
        PHYSICAL_HID_ACTIVE.store(ready, Ordering::SeqCst);
        Self(token)
    }
}
impl Drop for HidSlotGuard {
    fn drop(&mut self) {
        if HID_SLOT_OWNER.load(Ordering::SeqCst) == self.0 {
            PHYSICAL_HID_ACTIVE.store(false, Ordering::SeqCst);
            if let Ok(mut g) = hid_tx_slot().lock() {
                if HID_SLOT_OWNER.load(Ordering::SeqCst) == self.0 {
                    *g = None;
                }
            }
        }
    }
}

// ============================================================================
// CoreDevice Native Pasteboard Service (`com.apple.coredevice.pasteboardservice`)
// ============================================================================

#[derive(Debug, Clone)]
pub enum PasteboardIncoming {
    Text(String),
    Image { uti: String, bytes: Vec<u8> },
}

enum PasteboardCmd {
    SetText(String),
    SetItem {
        utis: Vec<String>,
        bytes: Vec<u8>,
        filename: Option<String>,
    },
    PullNow,
}

struct PasteboardEnvelope {
    cmd: PasteboardCmd,
    ack: Option<mpsc::Sender<Result<(), String>>>,
}

static PHYSICAL_PASTEBOARD_TX: OnceLock<Mutex<Option<mpsc::Sender<PasteboardEnvelope>>>> =
    OnceLock::new();
static PHYSICAL_PASTEBOARD_ACTIVE: AtomicBool = AtomicBool::new(false);
static PENDING_IPHONE_CLIPBOARD: OnceLock<Mutex<VecDeque<PasteboardIncoming>>> = OnceLock::new();
static LAST_PC_PUSHED_TEXT: OnceLock<Mutex<Option<(String, Instant)>>> = OnceLock::new();
static LAST_PC_PUSHED_BYTES: OnceLock<Mutex<Option<(u64, Instant)>>> = OnceLock::new();
static LAST_EMITTED_IPHONE_CC: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(-1);
static LAST_EMITTED_IPHONE_HASH: AtomicU64 = AtomicU64::new(0);

fn pb_tx_slot() -> &'static Mutex<Option<mpsc::Sender<PasteboardEnvelope>>> {
    PHYSICAL_PASTEBOARD_TX.get_or_init(|| Mutex::new(None))
}

fn pb_incoming_queue() -> &'static Mutex<VecDeque<PasteboardIncoming>> {
    PENDING_IPHONE_CLIPBOARD.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn pb_last_pc_text() -> &'static Mutex<Option<(String, Instant)>> {
    LAST_PC_PUSHED_TEXT.get_or_init(|| Mutex::new(None))
}

fn pb_last_pc_bytes() -> &'static Mutex<Option<(u64, Instant)>> {
    LAST_PC_PUSHED_BYTES.get_or_init(|| Mutex::new(None))
}

fn record_pc_pushed_text(text: &str) {
    if let Ok(mut g) = pb_last_pc_text().lock() {
        *g = Some((text.to_string(), Instant::now()));
    }
    if let Ok(mut g) = pb_last_pc_bytes().lock() {
        *g = None;
    }
}

fn record_pc_pushed_bytes(bytes: &[u8]) {
    if let Ok(mut g) = pb_last_pc_bytes().lock() {
        *g = Some((pb_fnv1a64(bytes), Instant::now()));
    }
    if let Ok(mut g) = pb_last_pc_text().lock() {
        *g = None;
    }
}

fn is_recent_pc_text_echo(txt: &str) -> bool {
    pb_last_pc_text()
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .is_some_and(|(prev, at)| prev == txt && at.elapsed() < Duration::from_secs(8))
}

fn is_recent_pc_bytes_echo(hash: u64) -> bool {
    pb_last_pc_bytes()
        .lock()
        .ok()
        .and_then(|g| *g)
        .is_some_and(|(prev, at)| prev == hash && at.elapsed() < Duration::from_secs(8))
}

fn pb_fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn is_physical_pasteboard_active() -> bool {
    PHYSICAL_PASTEBOARD_ACTIVE.load(Ordering::Relaxed)
}

pub fn set_iphone_pasteboard_text(text: &str) -> Result<(), String> {
    let tx = pb_tx_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| "pasteboard service inactive".to_string())?;
    let (ack_tx, ack_rx) = mpsc::channel();
    tx.send(PasteboardEnvelope {
        cmd: PasteboardCmd::SetText(text.to_string()),
        ack: Some(ack_tx),
    })
    .map_err(|_| "pasteboard worker closed".to_string())?;
    ack_rx
        .recv_timeout(Duration::from_secs(4))
        .map_err(|_| "pasteboard set_text timeout".to_string())?
}

pub fn set_iphone_pasteboard_item(uti: &str, bytes: &[u8]) -> Result<(), String> {
    set_iphone_pasteboard_named_item(&[uti], bytes, None)
}

pub fn set_iphone_pasteboard_named_item(
    utis: &[&str],
    bytes: &[u8],
    filename: Option<&str>,
) -> Result<(), String> {
    if utis.is_empty() {
        return Err("no UTI provided".into());
    }
    let tx = pb_tx_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| "pasteboard service inactive".to_string())?;
    let (ack_tx, ack_rx) = mpsc::channel();
    tx.send(PasteboardEnvelope {
        cmd: PasteboardCmd::SetItem {
            utis: utis.iter().map(|s| (*s).to_string()).collect(),
            bytes: bytes.to_vec(),
            filename: filename.map(|s| s.to_string()),
        },
        ack: Some(ack_tx),
    })
    .map_err(|_| "pasteboard worker closed".to_string())?;
    ack_rx
        .recv_timeout(Duration::from_secs(20))
        .map_err(|_| "pasteboard set_item timeout".to_string())?
}

pub fn request_iphone_pasteboard_pull() {
    if let Some(tx) = pb_tx_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        let _ = tx.send(PasteboardEnvelope {
            cmd: PasteboardCmd::PullNow,
            ack: None,
        });
    }
}

pub fn take_pending_iphone_clipboard_updates() -> Vec<PasteboardIncoming> {
    let mut out = Vec::new();
    if let Ok(mut q) = pb_incoming_queue().lock() {
        while let Some(item) = q.pop_front() {
            out.push(item);
        }
    }
    out
}

static PB_SLOT_OWNER: AtomicU64 = AtomicU64::new(0);

// ============================================================================
// Zero-Teardown CoreDevice Tunnel Handoff (`Auto <-> AirPlay`)
// Keeps `CdTunnelRouter`, `Indigo` HID, `UHID` keyboard, `Pasteboard`, and
// `FileXfer` alive across `Auto <-> AirPlay` switches (0 ms HID dropout,
// immediate `stopmediastream` to unlock iPhone Camera, and ~250 ms Display resume).
// ============================================================================

const TUNNEL_MODE_DISPLAY: u8 = 0;
const TUNNEL_MODE_AIRPLAY_HID: u8 = 1;
const TUNNEL_MODE_RESUME_DISPLAY: u8 = 2;

static TUNNEL_HANDOFF_OWNER: AtomicU64 = AtomicU64::new(0);
static ACTIVE_TUNNEL_HANDOFF: OnceLock<Mutex<Option<ActiveTunnelHandoff>>> = OnceLock::new();

#[derive(Clone)]
struct ActiveTunnelHandoff {
    owner_token: u64,
    active_gen: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    mode: Arc<AtomicU8>,
    tunnel_ready: Arc<AtomicBool>,
    can_resume_display: Arc<AtomicBool>,
    hid_ready: Arc<AtomicBool>,
    is_wifi: bool,
}

fn active_tunnel_handoff_slot() -> &'static Mutex<Option<ActiveTunnelHandoff>> {
    ACTIVE_TUNNEL_HANDOFF.get_or_init(|| Mutex::new(None))
}

#[inline]
fn tunnel_gen_matches(active_gen: &AtomicU64) -> bool {
    let my_gen = active_gen.load(Ordering::Acquire);
    let live = crate::mirror::current_live_session_gen();
    my_gen == live || my_gen == u64::MAX
}

struct ActiveTunnelHandoffGuard {
    owner_token: u64,
    handoff: ActiveTunnelHandoff,
}

impl ActiveTunnelHandoffGuard {
    fn register(
        active_gen: Arc<AtomicU64>,
        stop: Arc<AtomicBool>,
        mode: Arc<AtomicU8>,
        hid_ready: bool,
        can_resume_display: bool,
        is_wifi: bool,
    ) -> Self {
        let owner_token = TUNNEL_HANDOFF_OWNER
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let handoff = ActiveTunnelHandoff {
            owner_token,
            active_gen,
            stop,
            mode,
            tunnel_ready: Arc::new(AtomicBool::new(true)),
            can_resume_display: Arc::new(AtomicBool::new(can_resume_display)),
            hid_ready: Arc::new(AtomicBool::new(hid_ready)),
            is_wifi,
        };
        if let Ok(mut slot) = active_tunnel_handoff_slot().lock() {
            *slot = Some(handoff.clone());
        }
        Self {
            owner_token,
            handoff,
        }
    }
}

impl Drop for ActiveTunnelHandoffGuard {
    fn drop(&mut self) {
        self.handoff.tunnel_ready.store(false, Ordering::SeqCst);
        self.handoff.can_resume_display.store(false, Ordering::SeqCst);
        if let Ok(mut slot) = active_tunnel_handoff_slot().lock() {
            if slot.as_ref().is_some_and(|h| h.owner_token == self.owner_token) {
                *slot = None;
            }
        }
    }
}

/// Begins a zero-teardown downgrade of the live CoreDevice DisplayService tunnel into
/// AirPlay HID-only mode. Must be paired with `commit_live_tunnel_handoff_to_airplay_hid`
/// right after `LIVE_SESSION_GEN` is bumped.
pub fn begin_live_tunnel_handoff_to_airplay_hid() -> Option<(u64, Arc<AtomicBool>, bool)> {
    let slot = active_tunnel_handoff_slot().lock().ok()?;
    let h = slot.as_ref()?;
    if h.stop.load(Ordering::Relaxed) || !h.tunnel_ready.load(Ordering::Acquire) {
        return None;
    }
    h.active_gen.store(u64::MAX, Ordering::SeqCst);
    h.mode.store(TUNNEL_MODE_AIRPLAY_HID, Ordering::SeqCst);
    Some((h.owner_token, h.stop.clone(), h.hid_ready.load(Ordering::Acquire)))
}

/// Commits the new AirPlay `session_gen` onto the reused CoreDevice HID-only tunnel.
pub fn commit_live_tunnel_handoff_to_airplay_hid(owner_token: u64, new_gen: u64) {
    if let Ok(slot) = active_tunnel_handoff_slot().lock() {
        if let Some(h) = slot.as_ref().filter(|h| h.owner_token == owner_token) {
            h.active_gen.store(new_gen, Ordering::SeqCst);
        }
    }
}

/// Returns `true` when an already-open CoreDevice tunnel (from Auto or AirPlay HID companion)
/// can immediately resume `DisplayService` in place without mDNS or TLS-PSK reconnect.
pub fn can_resume_live_tunnel_display() -> bool {
    active_tunnel_handoff_slot()
        .lock()
        .ok()
        .and_then(|s| s.as_ref().map(|h| {
            !h.stop.load(Ordering::Relaxed)
                && h.tunnel_ready.load(Ordering::Acquire)
                && h.can_resume_display.load(Ordering::Acquire)
        }))
        .unwrap_or(false)
}

/// Begins an in-place upgrade of the live AirPlay HID-only CoreDevice tunnel back into
/// `DisplayService` HEVC streaming (`AirPlay -> Auto` in ~250 ms with 0 ms HID dropout).
pub fn begin_live_tunnel_handoff_to_display() -> Option<(u64, Arc<AtomicBool>, bool)> {
    let slot = active_tunnel_handoff_slot().lock().ok()?;
    let h = slot.as_ref()?;
    if h.stop.load(Ordering::Relaxed)
        || !h.tunnel_ready.load(Ordering::Acquire)
        || !h.can_resume_display.load(Ordering::Acquire)
    {
        return None;
    }
    h.active_gen.store(u64::MAX, Ordering::SeqCst);
    Some((h.owner_token, h.stop.clone(), h.is_wifi))
}

/// Commits the new Auto `session_gen` and wakes the reused CoreDevice tunnel to call `startmediastream`.
pub fn commit_live_tunnel_handoff_to_display(owner_token: u64, new_gen: u64) {
    if let Ok(slot) = active_tunnel_handoff_slot().lock() {
        if let Some(h) = slot.as_ref().filter(|h| h.owner_token == owner_token) {
            h.active_gen.store(new_gen, Ordering::SeqCst);
            h.mode.store(TUNNEL_MODE_RESUME_DISPLAY, Ordering::SeqCst);
        }
    }
}

struct PasteboardSlotGuard(Option<u64>);
impl PasteboardSlotGuard {
    fn empty() -> Self {
        Self(None)
    }
    fn install(&mut self, tx: mpsc::Sender<PasteboardEnvelope>) {
        let token = PB_SLOT_OWNER.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        if let Ok(mut g) = pb_tx_slot().lock() {
            *g = Some(tx);
        }
        PHYSICAL_PASTEBOARD_ACTIVE.store(true, Ordering::SeqCst);
        self.0 = Some(token);
    }
}
impl Drop for PasteboardSlotGuard {
    fn drop(&mut self) {
        if let Some(tok) = self.0 {
            if PB_SLOT_OWNER.load(Ordering::SeqCst) == tok {
                PHYSICAL_PASTEBOARD_ACTIVE.store(false, Ordering::SeqCst);
                if let Ok(mut g) = pb_tx_slot().lock() {
                    if PB_SLOT_OWNER.load(Ordering::SeqCst) == tok {
                        *g = None;
                    }
                }
            }
        }
    }
}

async fn open_pasteboard_raw_xpc(
    router: &CdTunnelRouter,
    port: u16,
) -> Result<idevice::RemoteXpcClient<CdTcpRw>, String> {
    let conn = tokio::time::timeout(Duration::from_secs(4), router.connect_tcp(port))
        .await
        .map_err(|_| "pasteboard connect timeout".to_string())??;
    let stream = CdTcpRw::new(conn);
    let mut rxpc = tokio::time::timeout(
        Duration::from_secs(4),
        idevice::RemoteXpcClient::new(stream),
    )
    .await
    .map_err(|_| "pasteboard xpc init timeout".to_string())?
    .map_err(|e| format!("pasteboard xpc init failed: {e}"))?;
    tokio::time::timeout(Duration::from_secs(4), rxpc.do_handshake())
        .await
        .map_err(|_| "pasteboard xpc handshake timeout".to_string())?
        .map_err(|e| format!("pasteboard xpc handshake failed: {e}"))?;
    Ok(rxpc)
}

async fn open_pasteboard_client(
    router: &CdTunnelRouter,
    port: u16,
) -> Result<idevice::services::core_device::PasteboardServiceClient<CdTcpRw>, String> {
    let rxpc = open_pasteboard_raw_xpc(router, port).await?;
    Ok(idevice::services::core_device::PasteboardServiceClient::new(rxpc))
}

fn build_pasteboard_set_msg(
    utis: &[String],
    bytes: &[u8],
    _filename: Option<&str>,
    _include_item_metadata: bool,
) -> idevice::xpc::XPCObject {
    use idevice::xpc::{Dictionary, XPCObject};
    let mut types_arr: Vec<XPCObject> = Vec::new();
    let mut data_dict = Dictionary::new();
    for u in utis {
        types_arr.push(XPCObject::String(u.clone()));
        let mut entry = Dictionary::new();
        entry.insert("data".to_string(), XPCObject::Data(bytes.to_vec()));
        data_dict.insert(u.clone(), XPCObject::Dictionary(entry));
    }
    let mut item_dict = Dictionary::new();
    item_dict.insert("types".to_string(), XPCObject::Array(types_arr));
    item_dict.insert("data".to_string(), XPCObject::Dictionary(data_dict));
    let mut root = Dictionary::new();
    root.insert("command".to_string(), XPCObject::String("SET".to_string()));
    root.insert(
        "pasteboardName".to_string(),
        XPCObject::String(idevice::services::core_device::GENERAL_PASTEBOARD.to_string()),
    );
    root.insert(
        "items".to_string(),
        XPCObject::Array(vec![XPCObject::Dictionary(item_dict)]),
    );
    root.insert("sourceMetadata".to_string(), XPCObject::Null);
    XPCObject::Dictionary(root)
}

async fn send_pasteboard_named_item_xpc(
    router: &CdTunnelRouter,
    port: u16,
    utis: &[String],
    bytes: &[u8],
    filename: Option<&str>,
) -> Result<&'static str, String> {
    let mut rxpc = open_pasteboard_raw_xpc(router, port).await?;
    let try_modes: &[(bool, &'static str)] = if filename.is_some() {
        &[(true, "meta"), (false, "promised")]
    } else {
        &[(false, "multi")]
    };
    let mut last_err = String::new();
    for &(with_meta, mode_label) in try_modes {
        let msg = build_pasteboard_set_msg(utis, bytes, filename, with_meta);
        match tokio::time::timeout(Duration::from_secs(14), async {
            rxpc.send_object(msg, true).await?;
            rxpc.recv().await
        })
        .await
        {
            Ok(Ok(reply)) => {
                let has_err = reply
                    .as_dictionary()
                    .and_then(|d| d.get("error").or_else(|| d.get("errorMessage")))
                    .is_some();
                if !has_err {
                    return Ok(mode_label);
                }
                last_err = format!("pasteboard SET {mode_label} returned error");
                // Reopen fresh XPC stream for cleaner retry
                if let Ok(fresh) = open_pasteboard_raw_xpc(router, port).await {
                    rxpc = fresh;
                }
            }
            Ok(Err(e)) => {
                last_err = format!("pasteboard SET {mode_label} xpc err: {e}");
                if let Ok(fresh) = open_pasteboard_raw_xpc(router, port).await {
                    rxpc = fresh;
                }
            }
            Err(_) => {
                last_err = format!("pasteboard SET {mode_label} timeout");
                break;
            }
        }
    }
    Err(last_err)
}

fn decode_utf16_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let (be, slice) = if bytes.starts_with(&[0xFE, 0xFF]) {
        (true, &bytes[2..])
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        (false, &bytes[2..])
    } else {
        (false, bytes)
    };
    let units: Vec<u16> = slice
        .chunks_exact(2)
        .map(|c| {
            if be {
                u16::from_be_bytes([c[0], c[1]])
            } else {
                u16::from_le_bytes([c[0], c[1]])
            }
        })
        .collect();
    let s = String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn decode_text_for_uti(uti: &str, bytes: &[u8]) -> Option<String> {
    match uti {
        "public.utf8-plain-text" | "public.plain-text" | "public.text" | "public.url" => {
            let s = String::from_utf8(bytes.to_vec())
                .ok()
                .map(|v| v.trim_end_matches('\0').to_string())?;
            if s.is_empty() { None } else { Some(s) }
        }
        "public.utf16-external-plain-text" | "public.utf16-plain-text" => {
            decode_utf16_bytes(bytes)
        }
        _ => None,
    }
}

fn extract_text_from_snapshot(
    snap: &idevice::services::core_device::PasteboardSnapshot,
) -> Option<String> {
    if let Some(txt) = snap.text() {
        if !txt.is_empty() {
            return Some(txt);
        }
    }
    const EXTRA_TEXT_UTIS: [&str; 3] = [
        "public.url",
        "public.utf16-external-plain-text",
        "public.utf16-plain-text",
    ];
    for item in &snap.items {
        for uti in EXTRA_TEXT_UTIS {
            if let Some(entry) = item.data.iter().find(|e| e.uti == uti) {
                if let idevice::services::core_device::PasteboardPayload::Inline(bytes) =
                    &entry.payload
                {
                    if let Some(txt) = decode_text_for_uti(uti, bytes) {
                        return Some(txt);
                    }
                }
            }
        }
    }
    None
}

fn enqueue_incoming_text(txt: String, cc: Option<i64>, source: &str) -> bool {
    if txt.is_empty() || is_recent_pc_text_echo(&txt) {
        return false;
    }
    let h = pb_fnv1a64(txt.as_bytes());
    if let Some(c) = cc {
        if LAST_EMITTED_IPHONE_CC.load(Ordering::Relaxed) == c
            && LAST_EMITTED_IPHONE_HASH.load(Ordering::Relaxed) == h
        {
            return true;
        }
        LAST_EMITTED_IPHONE_CC.store(c, Ordering::SeqCst);
    } else if LAST_EMITTED_IPHONE_HASH.load(Ordering::Relaxed) == h {
        return true;
    }
    LAST_EMITTED_IPHONE_HASH.store(h, Ordering::SeqCst);
    let byte_len = txt.len();
    if let Ok(mut q) = pb_incoming_queue().lock() {
        if q.len() >= 8 {
            q.pop_front();
        }
        q.push_back(PasteboardIncoming::Text(txt));
    }
    crate::diag_log::record(
        "pasteboard",
        &format!("{source} kind=text len={byte_len} cc={}", cc.unwrap_or(-1)),
    );
    true
}

fn enqueue_incoming_image(uti: &str, bytes: Vec<u8>, cc: Option<i64>, source: &str) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let h = pb_fnv1a64(&bytes);
    if is_recent_pc_bytes_echo(h) {
        return false;
    }
    if let Some(c) = cc {
        if LAST_EMITTED_IPHONE_CC.load(Ordering::Relaxed) == c
            && LAST_EMITTED_IPHONE_HASH.load(Ordering::Relaxed) == h
        {
            return true;
        }
        LAST_EMITTED_IPHONE_CC.store(c, Ordering::SeqCst);
    } else if LAST_EMITTED_IPHONE_HASH.load(Ordering::Relaxed) == h {
        return true;
    }
    LAST_EMITTED_IPHONE_HASH.store(h, Ordering::SeqCst);
    let byte_len = bytes.len();
    if let Ok(mut q) = pb_incoming_queue().lock() {
        if q.len() >= 4 {
            q.pop_front();
        }
        q.push_back(PasteboardIncoming::Image {
            uti: uti.to_string(),
            bytes,
        });
    }
    crate::diag_log::record(
        "pasteboard",
        &format!(
            "{source} kind=image uti={uti} len={byte_len} cc={}",
            cc.unwrap_or(-1)
        ),
    );
    true
}

fn emit_incoming_pasteboard_snapshot(
    snap: &idevice::services::core_device::PasteboardSnapshot,
    source: &str,
) -> bool {
    if let Some(txt) = extract_text_from_snapshot(snap) {
        return enqueue_incoming_text(txt, snap.change_count, source);
    }
    if let Some((uti, bytes)) = snap.image() {
        return enqueue_incoming_image(uti, bytes, snap.change_count, source);
    }
    false
}

async fn resolve_and_emit_pasteboard_snapshot(
    client: &mut idevice::services::core_device::PasteboardServiceClient<CdTcpRw>,
    snap: &idevice::services::core_device::PasteboardSnapshot,
    source: &str,
) {
    use idevice::services::core_device::GENERAL_PASTEBOARD;
    if emit_incoming_pasteboard_snapshot(snap, source) {
        return;
    }
    let promised = snap.promised_items();
    if promised.is_empty() {
        if !snap.items.is_empty() {
            let utis: Vec<&str> = snap
                .items
                .iter()
                .flat_map(|it| it.types.iter().map(String::as_str))
                .take(6)
                .collect();
            crate::diag_log::record(
                "pasteboard",
                &format!(
                    "{source} unhandled cc={} utis={}",
                    snap.change_count.unwrap_or(-1),
                    utis.join(",")
                ),
            );
        }
        return;
    }
    const RESOLVE_TEXT_ORDER: [&str; 6] = [
        "public.utf8-plain-text",
        "public.plain-text",
        "public.text",
        "public.url",
        "public.utf16-external-plain-text",
        "public.utf16-plain-text",
    ];
    for uti in RESOLVE_TEXT_ORDER {
        if let Some(p) = promised.iter().find(|p| p.uti == uti) {
            if let Ok(Some(bytes)) = client.resolve(GENERAL_PASTEBOARD, p.item_index, &p.uti).await {
                if let Some(txt) = decode_text_for_uti(uti, &bytes) {
                    let _ = enqueue_incoming_text(txt, snap.change_count, source);
                    return;
                }
            }
        }
    }
    const RESOLVE_IMG_ORDER: [&str; 2] = ["public.png", "public.jpeg"];
    for uti in RESOLVE_IMG_ORDER {
        if let Some(p) = promised.iter().find(|p| p.uti == uti) {
            if p.size.unwrap_or(0) <= 16 * 1024 * 1024 {
                if let Ok(Some(bytes)) = client.resolve(GENERAL_PASTEBOARD, p.item_index, &p.uti).await {
                    let _ = enqueue_incoming_image(uti, bytes, snap.change_count, source);
                    return;
                }
            }
        }
    }
}

fn spawn_physical_pasteboard_worker(
    router: Arc<CdTunnelRouter>,
    pasteboard_port: u16,
    active_gen: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    rx: mpsc::Receiver<PasteboardEnvelope>,
) {
    LAST_EMITTED_IPHONE_CC.store(-1, Ordering::SeqCst);
    LAST_EMITTED_IPHONE_HASH.store(0, Ordering::SeqCst);

    // 1. Command + reliable changeCount poll worker (PC -> iPhone SET + iPhone -> PC PULL/RESOLVE)
    let router_cmd = router.clone();
    let stop_cmd = stop.clone();
    let gen_cmd = active_gen.clone();
    let _ = std::thread::Builder::new()
        .name("iphone-pasteboard-cmd".into())
        .spawn(move || {
            runtime().block_on(async move {
                use idevice::services::core_device::{DataInclusionPolicy, GENERAL_PASTEBOARD};
                let mut client_opt = open_pasteboard_client(&router_cmd, pasteboard_port).await.ok();
                let mut last_seen_change_count: Option<i64> = None;
                let mut last_poll_at = Instant::now();
                let mut last_full_fallback_at = Instant::now();
                let mut last_err_log_at = Instant::now() - Duration::from_secs(30);
                if let Some(ref mut c) = client_opt {
                    crate::diag_log::record("pasteboard", "cmd_connected=true");
                    match c
                        .get_with_policy(GENERAL_PASTEBOARD, DataInclusionPolicy::AllPromised)
                        .await
                    {
                        Ok(init_snap) => {
                            last_seen_change_count = init_snap.change_count;
                            if let Some(cc) = init_snap.change_count {
                                LAST_EMITTED_IPHONE_CC.store(cc, Ordering::SeqCst);
                            }
                            crate::diag_log::record(
                                "pasteboard",
                                &format!("init_cc={:?} items={}", init_snap.change_count, init_snap.items.len()),
                            );
                        }
                        Err(e) => {
                            crate::diag_log::record("pasteboard", &format!("init_err={e}"));
                        }
                    }
                }
                while !stop_cmd.load(Ordering::Relaxed)
                    && tunnel_gen_matches(&gen_cmd)
                {
                    let env_opt = match rx.recv_timeout(Duration::from_millis(120)) {
                        Ok(e) => Some(e),
                        Err(mpsc::RecvTimeoutError::Timeout) => None,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };

                    if let Some(env) = env_opt {
                        let res: Result<(), String> = async {
                            if client_opt.is_none() {
                                client_opt =
                                    Some(open_pasteboard_client(&router_cmd, pasteboard_port).await?);
                            }
                            match &env.cmd {
                                PasteboardCmd::SetText(text) => {
                                    record_pc_pushed_text(text);
                                    let r = if let Some(ref mut c) = client_opt {
                                        c.set_text(text, GENERAL_PASTEBOARD).await
                                    } else {
                                        Err(idevice::IdeviceError::InternalError("no client".into()))
                                    };
                                    if r.is_err() {
                                        client_opt = Some(
                                            open_pasteboard_client(&router_cmd, pasteboard_port)
                                                .await?,
                                        );
                                        client_opt
                                            .as_mut()
                                            .unwrap()
                                            .set_text(text, GENERAL_PASTEBOARD)
                                            .await
                                            .map_err(|e| format!("set_text failed: {e}"))?;
                                    }
                                    tokio::time::sleep(Duration::from_millis(60)).await;
                                    if let Some(ref mut c) = client_opt {
                                        if let Ok(s) = c
                                            .get_with_policy(
                                                GENERAL_PASTEBOARD,
                                                DataInclusionPolicy::AllPromised,
                                            )
                                            .await
                                        {
                                            if s.change_count.is_some() {
                                                last_seen_change_count = s.change_count;
                                            }
                                        }
                                    }
                                    Ok(())
                                }
                                PasteboardCmd::SetItem {
                                    utis,
                                    bytes,
                                    filename,
                                } => {
                                    record_pc_pushed_bytes(bytes);
                                    let primary_uti = utis
                                        .first()
                                        .map(String::as_str)
                                        .unwrap_or("public.data");
                                    let used_named = if filename.is_some() || utis.len() > 1 {
                                        match send_pasteboard_named_item_xpc(
                                            &router_cmd,
                                            pasteboard_port,
                                            utis,
                                            bytes,
                                            filename.as_deref(),
                                        )
                                        .await
                                        {
                                            Ok(mode) => {
                                                crate::diag_log::record(
                                                    "pasteboard",
                                                    &format!(
                                                        "set_named mode={mode} utis={} has_name={}",
                                                        utis.join(","),
                                                        filename.is_some()
                                                    ),
                                                );
                                                true
                                            }
                                            Err(e) => {
                                                crate::diag_log::record(
                                                    "pasteboard",
                                                    &format!("set_named_fallback err={e}"),
                                                );
                                                false
                                            }
                                        }
                                    } else {
                                        false
                                    };
                                    if !used_named {
                                        let r = if let Some(ref mut c) = client_opt {
                                            c.set_image(bytes, primary_uti, GENERAL_PASTEBOARD)
                                                .await
                                        } else {
                                            Err(idevice::IdeviceError::InternalError(
                                                "no client".into(),
                                            ))
                                        };
                                        if r.is_err() {
                                            client_opt = Some(
                                                open_pasteboard_client(
                                                    &router_cmd,
                                                    pasteboard_port,
                                                )
                                                .await?,
                                            );
                                            client_opt
                                                .as_mut()
                                                .unwrap()
                                                .set_image(bytes, primary_uti, GENERAL_PASTEBOARD)
                                                .await
                                                .map_err(|e| format!("set_item failed: {e}"))?;
                                        }
                                    }
                                    tokio::time::sleep(Duration::from_millis(60)).await;
                                    if let Some(ref mut c) = client_opt {
                                        if let Ok(s) = c
                                            .get_with_policy(
                                                GENERAL_PASTEBOARD,
                                                DataInclusionPolicy::AllPromised,
                                            )
                                            .await
                                        {
                                            if s.change_count.is_some() {
                                                last_seen_change_count = s.change_count;
                                            }
                                        }
                                    }
                                    Ok(())
                                }
                                PasteboardCmd::PullNow => {
                                    if let Some(ref mut c) = client_opt {
                                        match c.get(GENERAL_PASTEBOARD).await {
                                            Ok(snap) => {
                                                if snap.change_count.is_some() {
                                                    last_seen_change_count = snap.change_count;
                                                }
                                                resolve_and_emit_pasteboard_snapshot(c, &snap, "pull_now").await;
                                            }
                                            Err(e) => {
                                                crate::diag_log::record("pasteboard", &format!("pull_now_err={e}"));
                                                client_opt = None;
                                            }
                                        }
                                    }
                                    last_poll_at = Instant::now();
                                    Ok(())
                                }
                            }
                        }
                        .await;
                        if let Some(ack) = env.ack {
                            let _ = ack.send(res);
                        }
                        continue;
                    }

                    // Periodic lightweight changeCount poll (every 650 ms): works even when iOS
                    // throttles AUTONOTIFY pushes, syncing mouse "Copy" taps and Cmd+C reliably.
                    if last_poll_at.elapsed() >= Duration::from_millis(650) {
                        last_poll_at = Instant::now();
                        if client_opt.is_none() {
                            client_opt =
                                open_pasteboard_client(&router_cmd, pasteboard_port).await.ok();
                        }
                        if let Some(ref mut c) = client_opt {
                            match c
                                .get_with_policy(
                                    GENERAL_PASTEBOARD,
                                    DataInclusionPolicy::AllPromised,
                                )
                                .await
                            {
                                Ok(meta_snap) => {
                                    let changed = match (meta_snap.change_count, last_seen_change_count) {
                                        (Some(cur), Some(prev)) => cur != prev,
                                        (Some(_), None) => {
                                            last_seen_change_count = meta_snap.change_count;
                                            false
                                        }
                                        (None, _) => {
                                            last_full_fallback_at.elapsed() >= Duration::from_millis(1300)
                                        }
                                    };
                                    if changed {
                                        if meta_snap.change_count.is_some() {
                                            last_seen_change_count = meta_snap.change_count;
                                        } else {
                                            last_full_fallback_at = Instant::now();
                                        }
                                        match c.get(GENERAL_PASTEBOARD).await {
                                            Ok(full_snap) => {
                                                resolve_and_emit_pasteboard_snapshot(c, &full_snap, "pull_poll").await;
                                            }
                                            Err(e) => {
                                                if last_err_log_at.elapsed() >= Duration::from_secs(5) {
                                                    last_err_log_at = Instant::now();
                                                    crate::diag_log::record("pasteboard", &format!("poll_full_err={e}"));
                                                }
                                                client_opt = None;
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    if last_err_log_at.elapsed() >= Duration::from_secs(5) {
                                        last_err_log_at = Instant::now();
                                        crate::diag_log::record("pasteboard", &format!("poll_err={e}"));
                                    }
                                    client_opt = None;
                                }
                            }
                        }
                    }
                }
            });
        });

    // 2. Inbound auto-notify push worker (never cancels recv_push mid-frame!)
    let _ = std::thread::Builder::new()
        .name("iphone-pasteboard-push".into())
        .spawn(move || {
            runtime().block_on(async move {
                use idevice::services::core_device::{DataInclusionPolicy, GENERAL_PASTEBOARD};
                let mut last_push_err_at = Instant::now() - Duration::from_secs(30);
                while !stop.load(Ordering::Relaxed)
                    && tunnel_gen_matches(&active_gen)
                {
                    let mut client = match open_pasteboard_client(&router, pasteboard_port).await {
                        Ok(c) => c,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            continue;
                        }
                    };
                    if client
                        .set_change_notifications(
                            true,
                            GENERAL_PASTEBOARD,
                            Some(DataInclusionPolicy::AllResolved),
                        )
                        .await
                        .is_err()
                    {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        continue;
                    }
                    crate::diag_log::record("pasteboard", "autonotify=enabled");
                    loop {
                        if stop.load(Ordering::Relaxed)
                            || !tunnel_gen_matches(&active_gen)
                        {
                            return;
                        }
                        match client.recv_push().await {
                            Ok(snap) => {
                                let handled = emit_incoming_pasteboard_snapshot(&snap, "push");
                                if !handled && !snap.items.is_empty() {
                                    // Promised or non-inline item in push -> pull & resolve on cmd channel
                                    request_iphone_pasteboard_pull();
                                }
                            }
                            Err(e) => {
                                if last_push_err_at.elapsed() >= Duration::from_secs(5) {
                                    last_push_err_at = Instant::now();
                                    crate::diag_log::record("pasteboard", &format!("push_err={e}"));
                                }
                                break;
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
            });
        });
}

// ============================================================================
// CoreDevice Native File Transfer (`installation_proxy` + `house_arrest` / `afc`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct UploadedFileDestination {
    pub app_name: String,
    pub filename: String,
    pub location_label: String,
    pub in_files_app: bool,
}

struct FileXferRequest {
    filename: String,
    bytes: Vec<u8>,
    on_progress: Option<Arc<dyn Fn(usize, usize) + Send + Sync>>,
    ack: mpsc::Sender<Result<UploadedFileDestination, String>>,
}

static PHYSICAL_FILE_XFER_TX: OnceLock<Mutex<Option<mpsc::Sender<FileXferRequest>>>> =
    OnceLock::new();
static PHYSICAL_FILE_XFER_ACTIVE: AtomicBool = AtomicBool::new(false);

fn file_xfer_tx_slot() -> &'static Mutex<Option<mpsc::Sender<FileXferRequest>>> {
    PHYSICAL_FILE_XFER_TX.get_or_init(|| Mutex::new(None))
}

static FX_SLOT_OWNER: AtomicU64 = AtomicU64::new(0);

struct FileXferSlotGuard(Option<u64>);
impl FileXferSlotGuard {
    fn empty() -> Self {
        Self(None)
    }
    fn install(&mut self, tx: mpsc::Sender<FileXferRequest>) {
        let token = FX_SLOT_OWNER.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        if let Ok(mut g) = file_xfer_tx_slot().lock() {
            *g = Some(tx);
        }
        PHYSICAL_FILE_XFER_ACTIVE.store(true, Ordering::SeqCst);
        self.0 = Some(token);
    }
}
impl Drop for FileXferSlotGuard {
    fn drop(&mut self) {
        if let Some(tok) = self.0 {
            if FX_SLOT_OWNER.load(Ordering::SeqCst) == tok {
                PHYSICAL_FILE_XFER_ACTIVE.store(false, Ordering::SeqCst);
                if let Ok(mut g) = file_xfer_tx_slot().lock() {
                    if FX_SLOT_OWNER.load(Ordering::SeqCst) == tok {
                        *g = None;
                    }
                }
            }
        }
    }
}

pub fn is_physical_file_xfer_active() -> bool {
    PHYSICAL_FILE_XFER_ACTIVE.load(Ordering::Relaxed)
}

pub fn upload_file_to_iphone(
    filename: &str,
    bytes: Vec<u8>,
) -> Result<UploadedFileDestination, String> {
    upload_file_to_iphone_with_progress(filename, bytes, None)
}

pub fn upload_file_to_iphone_with_progress(
    filename: &str,
    bytes: Vec<u8>,
    on_progress: Option<Arc<dyn Fn(usize, usize) + Send + Sync>>,
) -> Result<UploadedFileDestination, String> {
    let tx = file_xfer_tx_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| "iPhone file transfer service inactive".to_string())?;
    let total_len = bytes.len();
    let (ack_tx, ack_rx) = mpsc::channel();
    tx.send(FileXferRequest {
        filename: filename.to_string(),
        bytes,
        on_progress,
        ack: ack_tx,
    })
    .map_err(|_| "file transfer worker closed".to_string())?;
    // Scale timeout generously for large files (up to 200 MB over USB or Wi-Fi).
    let timeout_secs = (60u64 + (total_len as u64 / (1024 * 1024)) * 2).min(300);
    ack_rx
        .recv_timeout(Duration::from_secs(timeout_secs))
        .map_err(|_| "file transfer timeout".to_string())?
}

fn sanitize_ios_filename(raw: &str) -> String {
    let base = std::path::Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "file.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

async fn open_rsd_idevice(
    router: &CdTunnelRouter,
    port: u16,
    label: &str,
) -> Result<idevice::Idevice, String> {
    let conn = tokio::time::timeout(Duration::from_secs(6), router.connect_tcp(port))
        .await
        .map_err(|_| format!("{label} TCP connect timeout"))??;
    let stream: Box<dyn idevice::ReadWrite> = Box::new(CdTcpRw::new(conn));
    let mut dev = idevice::Idevice::new(stream, "");
    tokio::time::timeout(Duration::from_secs(6), dev.rsd_checkin())
        .await
        .map_err(|_| format!("{label} rsd_checkin timeout"))?
        .map_err(|e| format!("{label} rsd_checkin failed: {e}"))?;
    Ok(dev)
}

fn file_sharing_app_rank(bundle_id: &str, display_name: &str) -> usize {
    let bid_l = bundle_id.to_ascii_lowercase();
    let name_l = display_name.to_ascii_lowercase();
    if name_l == "blip" || bid_l.contains("blip") {
        return 0;
    }
    const PREFERRED: [&str; 26] = [
        "com.google.chrome.ios",
        "com.brave.ios.browser",
        "com.microsoft.msedge",
        "org.mozilla.ios.Firefox",
        "com.readdle.ReaddleDocsIPad",
        "com.apple.Pages",
        "com.apple.Keynote",
        "com.apple.Numbers",
        "com.openai.chat",
        "md.obsidian",
        "notion.id",
        "com.goodnotesapp.x",
        "com.gingerlabs.Notability",
        "com.adobe.Adobe-Reader",
        "com.microsoft.Office.Word",
        "com.microsoft.Office.Excel",
        "com.microsoft.Office.Powerpoint",
        "com.kingsoft.www.office.wpsoffice",
        "com.google.Drive",
        "com.getdropbox.Dropbox",
        "com.microsoft.skydrive",
        "org.videolan.vlc-ios",
        "ph.telegra.Telegraph",
        "com.apple.mobilegarageband",
        "com.apple.iMovie",
        "com.lemon.lvoverseas",
    ];
    if let Some(pos) = PREFERRED.iter().position(|p| p.eq_ignore_ascii_case(bundle_id)) {
        return pos + 1;
    }
    // Strongly deprioritize shopping, retail, delivery, banking, wallet, VPN, and numeric-prefixed apps
    const DEPRIORITIZE: [&str; 28] = [
        "alfagift",
        "alfa",
        "indomaret",
        "shopee",
        "tokopedia",
        "lazada",
        "blibli",
        "bukalapak",
        "grab",
        "gojek",
        "traveloka",
        "tiket",
        "bca",
        "mandiri",
        "livin",
        "brimo",
        "dana",
        "ovo",
        "gopay",
        "linkaja",
        "seabank",
        "jago",
        "cloudflare",
        "vpn",
        "shop",
        "mart",
        "bank",
        "gift",
    ];
    if display_name.chars().next().is_some_and(|c| c.is_ascii_digit())
        || DEPRIORITIZE
            .iter()
            .any(|k| bid_l.contains(k) || name_l.contains(k))
    {
        return PREFERRED.len() + 20;
    }
    // Prefer document, browser, cloud, file, media, and transfer apps over arbitrary user apps
    const CLEAN_KEYWORDS: [&str; 24] = [
        "blip",
        "localsend",
        "download",
        "file",
        "doc",
        "pdf",
        "office",
        "browser",
        "drive",
        "cloud",
        "note",
        "book",
        "reader",
        "media",
        "video",
        "audio",
        "zip",
        "archive",
        "code",
        "git",
        "terminal",
        "transfer",
        "share",
        "send",
    ];
    if CLEAN_KEYWORDS
        .iter()
        .any(|k| bid_l.contains(k) || name_l.contains(k))
    {
        return PREFERRED.len() + 1;
    }
    PREFERRED.len() + 5
}

async fn discover_file_sharing_target(
    router: &CdTunnelRouter,
    inst_port: u16,
    ha_port: u16,
) -> Result<(String, String), String> {
    if inst_port == 0 || ha_port == 0 {
        return Err("installation_proxy or house_arrest port unavailable".into());
    }
    // Probe Apple Files / Safari first in case iOS exposes them (stock iOS usually restricts system apps)
    for (sys_bid, sys_name) in [
        ("com.apple.DocumentsApp", "Downloads"),
        ("com.apple.mobilesafari", "Downloads"),
    ] {
        if let Ok(ha_dev) = open_rsd_idevice(router, ha_port, "house_arrest").await {
            let ha = idevice::house_arrest::HouseArrestClient::new(ha_dev);
            if let Ok(Ok(_afc)) = tokio::time::timeout(
                Duration::from_secs(3),
                ha.vend_documents(sys_bid),
            )
            .await
            {
                crate::diag_log::record("file_xfer", &format!("target_app={sys_name} sys=true"));
                return Ok((sys_bid.to_string(), sys_name.to_string()));
            }
        }
    }

    let dev = open_rsd_idevice(router, inst_port, "installation_proxy").await?;
    let mut inst = idevice::installation_proxy::InstallationProxyClient::new(dev);
    let apps = tokio::time::timeout(Duration::from_secs(12), inst.get_apps(Some("User"), None))
        .await
        .map_err(|_| "installation_proxy get_apps timeout".to_string())?
        .map_err(|e| format!("installation_proxy get_apps failed: {e}"))?;

    let mut candidates: Vec<(usize, String, String)> = Vec::new();
    for (bundle_id, val) in apps {
        let Some(dict) = val.as_dictionary() else {
            continue;
        };
        let sharing = dict
            .get("UIFileSharingEnabled")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
        if !sharing {
            continue;
        }
        let display_name = dict
            .get("CFBundleDisplayName")
            .and_then(|v| v.as_string())
            .or_else(|| dict.get("CFBundleName").and_then(|v| v.as_string()))
            .unwrap_or(&bundle_id)
            .to_string();
        candidates.push((
            file_sharing_app_rank(&bundle_id, &display_name),
            display_name,
            bundle_id,
        ));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let total_candidates = candidates.len();
    let top_preview: Vec<String> = candidates
        .iter()
        .take(5)
        .map(|(_, name, _)| name.clone())
        .collect();

    for (_rank, display_name, bundle_id) in candidates.into_iter().take(8) {
        if let Ok(ha_dev) = open_rsd_idevice(router, ha_port, "house_arrest").await {
            let ha = idevice::house_arrest::HouseArrestClient::new(ha_dev);
            if let Ok(Ok(_afc)) = tokio::time::timeout(
                Duration::from_secs(6),
                ha.vend_documents(&bundle_id),
            )
            .await
            {
                crate::diag_log::record(
                    "file_xfer",
                    &format!(
                        "target_app={display_name} candidates={total_candidates} top=[{}]",
                        top_preview.join(",")
                    ),
                );
                return Ok((bundle_id, display_name));
            }
        }
    }
    Err(format!(
        "no writable Files-sharing app found on iPhone (candidates={total_candidates})"
    ))
}

async fn write_afc_chunked_with_progress(
    fd: &mut idevice::services::afc::file::FileDescriptor<'_>,
    bytes: &[u8],
    on_progress: Option<&Arc<dyn Fn(usize, usize) + Send + Sync>>,
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    const CHUNK_SIZE: usize = 256 * 1024;
    let total = bytes.len();
    if let Some(cb) = on_progress {
        cb(0, total);
    }
    let mut written = 0usize;
    for chunk in bytes.chunks(CHUNK_SIZE) {
        tokio::time::timeout(Duration::from_secs(20), fd.write_all(chunk))
            .await
            .map_err(|_| "afc write timeout".to_string())?
            .map_err(|e| format!("afc write failed: {e}"))?;
        written += chunk.len();
        if let Some(cb) = on_progress {
            cb(written, total);
        }
    }
    Ok(())
}

async fn upload_via_house_arrest(
    router: &CdTunnelRouter,
    ha_port: u16,
    bundle_id: &str,
    app_name: &str,
    safe_name: &str,
    bytes: &[u8],
    on_progress: Option<&Arc<dyn Fn(usize, usize) + Send + Sync>>,
) -> Result<UploadedFileDestination, String> {
    use idevice::services::afc::opcode::AfcFopenMode;
    let dev = open_rsd_idevice(router, ha_port, "house_arrest").await?;
    let ha = idevice::house_arrest::HouseArrestClient::new(dev);
    let mut afc = tokio::time::timeout(Duration::from_secs(8), ha.vend_documents(bundle_id))
        .await
        .map_err(|_| "house_arrest vend_documents timeout".to_string())?
        .map_err(|e| format!("house_arrest vend_documents failed: {e}"))?;
    let remote_path = format!("/Documents/{safe_name}");
    let mut fd = tokio::time::timeout(
        Duration::from_secs(8),
        afc.open(&remote_path, AfcFopenMode::WrOnly),
    )
    .await
    .map_err(|_| "afc open timeout".to_string())?
    .map_err(|e| format!("afc open failed: {e}"))?;
    write_afc_chunked_with_progress(&mut fd, bytes, on_progress).await?;
    let _ = tokio::time::timeout(Duration::from_secs(5), fd.close()).await;
    Ok(UploadedFileDestination {
        app_name: app_name.to_string(),
        filename: safe_name.to_string(),
        location_label: format!("Files -> On My iPhone -> {app_name}"),
        in_files_app: true,
    })
}

async fn upload_via_media_afc(
    router: &CdTunnelRouter,
    afc_port: u16,
    safe_name: &str,
    bytes: &[u8],
    on_progress: Option<&Arc<dyn Fn(usize, usize) + Send + Sync>>,
) -> Result<UploadedFileDestination, String> {
    use idevice::services::afc::{AfcClient, opcode::AfcFopenMode};
    let dev = open_rsd_idevice(router, afc_port, "afc").await?;
    let mut afc = AfcClient::new(dev);
    let _ = afc.mk_dir("/Downloads").await;
    let remote_path = format!("/Downloads/{safe_name}");
    let mut fd = tokio::time::timeout(
        Duration::from_secs(8),
        afc.open(&remote_path, AfcFopenMode::WrOnly),
    )
    .await
    .map_err(|_| "afc open timeout".to_string())?
    .map_err(|e| format!("afc open failed: {e}"))?;
    write_afc_chunked_with_progress(&mut fd, bytes, on_progress).await?;
    let _ = tokio::time::timeout(Duration::from_secs(5), fd.close()).await;
    Ok(UploadedFileDestination {
        app_name: "Downloads".to_string(),
        filename: safe_name.to_string(),
        location_label: "iPhone Media /Downloads".to_string(),
        in_files_app: false,
    })
}

fn spawn_physical_file_xfer_worker(
    router: Arc<CdTunnelRouter>,
    inst_port: u16,
    ha_port: u16,
    afc_port: u16,
    active_gen: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    rx: mpsc::Receiver<FileXferRequest>,
) {
    let _ = std::thread::Builder::new()
        .name("iphone-file-xfer".into())
        .spawn(move || {
            runtime().block_on(async move {
                let mut cached_target: Option<(String, String)> = None;
                while !stop.load(Ordering::Relaxed)
                    && tunnel_gen_matches(&active_gen)
                {
                    let req = match rx.recv_timeout(Duration::from_millis(250)) {
                        Ok(r) => r,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    let safe_name = sanitize_ios_filename(&req.filename);
                    let ext = std::path::Path::new(&safe_name)
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let byte_len = req.bytes.len();
                    let res: Result<UploadedFileDestination, String> = async {
                        if ha_port > 0 && inst_port > 0 {
                            if cached_target.is_none() {
                                match discover_file_sharing_target(&router, inst_port, ha_port).await {
                                    Ok(t) => cached_target = Some(t),
                                    Err(e) => {
                                        crate::diag_log::record(
                                            "file_xfer",
                                            &format!("discover_err={e}"),
                                        );
                                    }
                                }
                            }
                            if let Some((ref bundle_id, ref app_name)) = cached_target {
                                match upload_via_house_arrest(
                                    &router,
                                    ha_port,
                                    bundle_id,
                                    app_name,
                                    &safe_name,
                                    &req.bytes,
                                    req.on_progress.as_ref(),
                                )
                                .await
                                {
                                    Ok(dest) => return Ok(dest),
                                    Err(e) => {
                                        crate::diag_log::record(
                                            "file_xfer",
                                            &format!("ha_upload_err={e}"),
                                        );
                                        cached_target = None;
                                    }
                                }
                            }
                        }
                        if afc_port > 0 {
                            return upload_via_media_afc(
                                &router,
                                afc_port,
                                &safe_name,
                                &req.bytes,
                                req.on_progress.as_ref(),
                            )
                            .await;
                        }
                        Err("no file transfer target available on iPhone".into())
                    }
                    .await;
                    match &res {
                        Ok(dest) => {
                            crate::diag_log::record(
                                "file_xfer",
                                &format!(
                                    "uploaded ext={ext} bytes={byte_len} in_files={} app={}",
                                    dest.in_files_app, dest.app_name
                                ),
                            );
                        }
                        Err(e) => {
                            crate::diag_log::record(
                                "file_xfer",
                                &format!("upload_err ext={ext} err={e}"),
                            );
                        }
                    }
                    let _ = req.ack.send(res);
                }
            });
        });
}

async fn ensure_keyboard_surface_async(
    router: &CdTunnelRouter,
    uhid_port: u16,
    uhid_opt: &mut Option<XpcH2Session>,
    kb_id_opt: &mut Option<u64>,
    auth_ready_at: Instant,
) -> Result<u64, String> {
    if let Some(id) = *kb_id_opt {
        return Ok(id);
    }
    let now = Instant::now();
    if now < auth_ready_at {
        std::thread::sleep(auth_ready_at - now);
    }
    let uhid = match uhid_opt.as_mut() {
        Some(u) => u,
        None => {
            if uhid_port == 0 {
                return Err("universalhidservice port unavailable".into());
            }
            let opened = XpcH2Session::open(router, uhid_port).await?;
            *uhid_opt = Some(opened);
            uhid_opt.as_mut().unwrap()
        }
    };
    uhid.conn.read_timeout = Duration::from_millis(2500);
    let req = build_uhid_create_keyboard_xpc();
    let resp = uhid.rpc(&req, true).await?;
    let assigned = resp
        .dict_get("serviceID")
        .and_then(XpcVal::as_u64)
        .unwrap_or(UHID_KEYBOARD_DEFAULT_SERVICE_ID);
    crate::diag_log::record("uhid_kbd", &format!("created service_id={assigned}"));
    std::thread::sleep(Duration::from_millis(KEYBOARD_ATTACH_SETTLE_MS));
    *kb_id_opt = Some(assigned);
    Ok(assigned)
}

async fn ensure_consumer_surface_async(
    router: &CdTunnelRouter,
    uhid_port: u16,
    uhid_opt: &mut Option<XpcH2Session>,
    consumer_id_opt: &mut Option<u64>,
    auth_ready_at: Instant,
) -> Result<u64, String> {
    if let Some(id) = *consumer_id_opt {
        return Ok(id);
    }
    let now = Instant::now();
    if now < auth_ready_at {
        std::thread::sleep(auth_ready_at - now);
    }
    let uhid = match uhid_opt.as_mut() {
        Some(u) => u,
        None => {
            if uhid_port == 0 {
                return Err("universalhidservice port unavailable".into());
            }
            let opened = tokio::time::timeout(
                Duration::from_millis(1200),
                XpcH2Session::open(router, uhid_port),
            )
            .await
            .map_err(|_| "universalhidservice consumer connect timeout".to_string())??;
            *uhid_opt = Some(opened);
            uhid_opt.as_mut().unwrap()
        }
    };
    uhid.conn.read_timeout = Duration::from_millis(1500);
    let req = build_uhid_create_consumer_xpc();
    let resp = uhid.rpc(&req, true).await?;
    let assigned = resp
        .dict_get("serviceID")
        .and_then(XpcVal::as_u64)
        .unwrap_or(UHID_CONSUMER_DEFAULT_SERVICE_ID);
    std::thread::sleep(Duration::from_millis(CONSUMER_ATTACH_SETTLE_MS));
    *consumer_id_opt = Some(assigned);
    Ok(assigned)
}

async fn send_consumer_uhid_event(
    router: &CdTunnelRouter,
    uhid_port: u16,
    uhid_opt: &mut Option<XpcH2Session>,
    consumer_id_opt: &mut Option<u64>,
    kb_id_opt: &mut Option<u64>,
    auth_ready_at: Instant,
    usage: u16,
    is_down: bool,
) -> Result<(), String> {
    let svc_id = ensure_consumer_surface_async(
        router,
        uhid_port,
        uhid_opt,
        consumer_id_opt,
        auth_ready_at,
    )
    .await?;
    let rep = build_consumer_report_3b(if is_down { usage } else { 0 });
    let req = build_uhid_send_xpc(rep, svc_id);
    send_xpc_oneway_auto_heal(
        router,
        uhid_port,
        uhid_opt,
        &req,
        Some(kb_id_opt),
        "universalhidservice-consumer",
    )
    .await?;
    UHID_CONSUMER_REPORTS_SENT.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

async fn send_xpc_oneway_auto_heal(
    router: &CdTunnelRouter,
    port: u16,
    session_opt: &mut Option<XpcH2Session>,
    req: &XpcVal,
    kb_id_opt: Option<&mut Option<u64>>,
    label: &str,
) -> Result<(), String> {
    if session_opt.is_none() && port > 0 {
        let mut opened = tokio::time::timeout(
            Duration::from_millis(1200),
            XpcH2Session::open(router, port),
        )
        .await
        .ok()
        .and_then(|r| r.ok());
        if let Some(ref mut s) = opened {
            if label.contains("indigo") {
                settle_fresh_indigo_xpc(s).await;
            }
        }
        *session_opt = opened;
    }
    if let Some(sess) = session_opt.as_mut() {
        if sess.send_oneway(req).is_ok() {
            return Ok(());
        }
    }
    // Auto-heal HTTP/2 XPC sub-stream once after TCP reset/FIN/stall (bounded to 1200 ms)
    *session_opt = None;
    if let Some(kb) = kb_id_opt {
        *kb = None;
    }
    if port == 0 {
        return Err(format!("{label} port unavailable"));
    }
    let mut reopened = tokio::time::timeout(
        Duration::from_millis(1200),
        XpcH2Session::open(router, port),
    )
    .await
    .map_err(|_| format!("{label} reconnect timeout"))??;
    if label.contains("indigo") {
        settle_fresh_indigo_xpc(&mut reopened).await;
    }
    reopened.send_oneway(req)?;
    *session_opt = Some(reopened);
    Ok(())
}

fn spawn_physical_hid_worker(
    router: Arc<CdTunnelRouter>,
    indigo_port: u16,
    uhid_port: u16,
    active_gen: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    rx: mpsc::Receiver<PhysicalHidEnvelope>,
) {
    let _ = std::thread::Builder::new()
        .name("iphone-physical-hid".into())
        .spawn(move || {
            crate::wifi::boost_realtime_media_thread_priority(false);
            runtime().block_on(async move {
                let auth_ready_at = Instant::now() + Duration::from_millis(TOUCH_AUTH_SETTLE_MS);
                let mut indigo_xpc: Option<XpcH2Session> = if indigo_port > 0 {
                    let mut opened = tokio::time::timeout(
                        Duration::from_millis(1500),
                        XpcH2Session::open(&router, indigo_port),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok());
                    if let Some(ref mut s) = opened {
                        settle_fresh_indigo_xpc(s).await;
                    }
                    opened
                } else {
                    None
                };
                let mut uhid_xpc: Option<XpcH2Session> = if uhid_port > 0 {
                    tokio::time::timeout(
                        Duration::from_millis(1500),
                        XpcH2Session::open(&router, uhid_port),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                } else {
                    None
                };
                let mut kb_service_id: Option<u64> = None;
                let mut consumer_service_id: Option<u64> = None;
                let mut indigo_keys_down: Vec<u8> = Vec::new();
                let mut logged_indigo_kbd = false;
                let mut pending_next: Option<PhysicalHidEnvelope> = None;
                let mut last_real_hid_at = Instant::now();
                // Track keyboard/consumer UHID activity separately from digitizer touch/scroll.
                // During AirPlay (no DisplayService wake assertion), synthetic touch events do not
                // reliably reset iOS SpringBoard's auto-lock timer, so we must pulse UHID Left Ctrl
                // every 15s (and ~3s after AirPlay attach) to beat iOS's 30s Auto-Lock / Low Power Mode.
                let mut last_kbd_keepawake_at = if crate::mirror::is_airplay_active() {
                    Instant::now()
                        .checked_sub(Duration::from_secs(12))
                        .unwrap_or_else(Instant::now)
                } else {
                    Instant::now()
                };

                let ensure_auth_settle = || {
                    let now = Instant::now();
                    if now < auth_ready_at {
                        std::thread::sleep(auth_ready_at - now);
                    }
                };

                while !stop.load(Ordering::Relaxed)
                    && tunnel_gen_matches(&active_gen)
                {
                    // Tahap 243 Pilar 1 (1:1 ZenLink Parity): Keep indigo_xpc & uhid_xpc 100% passive-calm
                    // (drain-only) during live streaming - answer every iOS TCP ACK, HTTP/2 PING ACK, and
                    // WINDOW_UPDATE, and NEVER send unsolicited HTTP/2 PING or force-reopen idle indigo_xpc
                    // at t=30..35s (which previously destabilized iOS remoted/RTP for 20 seconds!).
                    let drain_both = |ind_opt: &mut Option<XpcH2Session>,
                                      uh_opt: &mut Option<XpcH2Session>,
                                      kb_opt: &mut Option<u64>,
                                      cons_opt: &mut Option<u64>| {
                        if let Some(ref mut ind) = ind_opt {
                            if ind.drain_incoming_h2_nonblocking().is_err() {
                                INDIGO_PING_TIMEOUT_RECONNECTS.fetch_add(1, Ordering::SeqCst);
                                *ind_opt = None;
                            }
                        }
                        if let Some(ref mut uhid) = uh_opt {
                            if uhid.drain_incoming_h2_nonblocking().is_err() {
                                *uh_opt = None;
                                *kb_opt = None;
                                *cons_opt = None;
                            }
                        }
                    };

                    // Safe Keep-Awake: prevents iOS auto-lock (including 30s Auto-Lock / Low Power Mode)
                    // without touching brightness, volume, or active touch drags.
                    // In AirPlay mode, pulse every 15s of no UHID keyboard activity (independent of
                    // digitizer touch/scroll) after a 350ms touch quiet gap (or forced at >=22s on next release).
                    // In CoreDevice Auto mode, pulse every 18s of idle.
                    let airplay_now = crate::mirror::is_airplay_active();
                    let keepawake_due = if airplay_now {
                        let kbd_elapsed = last_kbd_keepawake_at.elapsed();
                        kbd_elapsed >= Duration::from_secs(15)
                            && (last_real_hid_at.elapsed() >= Duration::from_millis(350)
                                || kbd_elapsed >= Duration::from_secs(22))
                    } else {
                        last_real_hid_at.elapsed() >= Duration::from_secs(18)
                    };
                    if keepawake_due
                        && !crate::hid::is_device_intentionally_locked()
                        && !TOUCH_CONTACT_DOWN.load(Ordering::Relaxed)
                        && indigo_keys_down.is_empty()
                        && uhid_port > 0
                    {
                        last_kbd_keepawake_at = Instant::now();
                        if !airplay_now {
                            last_real_hid_at = Instant::now();
                        }
                        if let Ok(svc_id) = ensure_keyboard_surface_async(
                            &router,
                            uhid_port,
                            &mut uhid_xpc,
                            &mut kb_service_id,
                            auth_ready_at,
                        )
                        .await
                        {
                            let down_rep = build_keyboard_report_39b(&[0xE0], monotonic_ns_48());
                            let down_req = build_uhid_send_xpc(down_rep, svc_id);
                            if send_xpc_oneway_auto_heal(
                                &router,
                                uhid_port,
                                &mut uhid_xpc,
                                &down_req,
                                Some(&mut kb_service_id),
                                "universalhidservice-keepawake",
                            )
                            .await
                            .is_ok()
                            {
                                tokio::time::sleep(Duration::from_millis(12)).await;
                                let up_rep = build_keyboard_report_39b(&[], monotonic_ns_48());
                                let up_req = build_uhid_send_xpc(up_rep, svc_id);
                                let _ = send_xpc_oneway_auto_heal(
                                    &router,
                                    uhid_port,
                                    &mut uhid_xpc,
                                    &up_req,
                                    Some(&mut kb_service_id),
                                    "universalhidservice-keepawake",
                                )
                                .await;
                                KEEP_AWAKE_PULSES_SENT.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                    }

                    let mut env = if let Some(next_env) = pending_next.take() {
                        next_env
                    } else {
                        match rx.recv_timeout(Duration::from_millis(20)) {
                            Ok(env) => env,
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                drain_both(
                                    &mut indigo_xpc,
                                    &mut uhid_xpc,
                                    &mut kb_service_id,
                                    &mut consumer_service_id,
                                );
                                continue;
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    };
                    last_real_hid_at = Instant::now();
                    if matches!(
                        env.cmd,
                        PhysicalHidCommand::KeyboardUsages { .. }
                            | PhysicalHidCommand::KeyboardSequence { .. }
                            | PhysicalHidCommand::Button { .. }
                            | PhysicalHidCommand::ButtonPress { .. }
                            | PhysicalHidCommand::ButtonSequence { .. }
                            | PhysicalHidCommand::HomeCombo
                    ) {
                        last_kbd_keepawake_at = Instant::now();
                    }
                    LAST_HID_TX_EPOCH_MS.store(now_epoch_ms_u64(), Ordering::Relaxed);
                    // Never delay a Touch(contact=false) lift behind incoming H2 drain; send Up first so
                    // short-threshold apps (e.g., TikTok ~250 ms hold) never misread a tap as a long press.
                    let is_release_touch =
                        matches!(env.cmd, PhysicalHidCommand::Touch { contact: false, .. });
                    if !is_release_touch {
                        drain_both(
                            &mut indigo_xpc,
                            &mut uhid_xpc,
                            &mut kb_service_id,
                            &mut consumer_service_id,
                        );
                    }

                    // Touch Move Coalescing: drain back-to-back intermediate Touch(contact=true) moves
                    // (or all-touching MultiTouch moves) while preserving releases, gestures, buttons, and keyboard ordering.
                    let mut paired_release_env: Option<PhysicalHidEnvelope> = None;
                    if matches!(env.cmd, PhysicalHidCommand::Touch { contact: true, .. }) {
                        while let Ok(peek_env) = rx.try_recv() {
                            if matches!(peek_env.cmd, PhysicalHidCommand::Touch { contact: true, .. })
                            {
                                PHYSICAL_HID_PACKETS_SENT.fetch_add(1, Ordering::SeqCst);
                                if let Some(old_ack) = env.ack.take() {
                                    let _ = old_ack.send(Ok(1));
                                }
                                env = peek_env;
                            } else if matches!(
                                peek_env.cmd,
                                PhysicalHidCommand::Touch { contact: false, .. }
                            ) {
                                // Fast-path paired Down+Up already queued together: dispatch both with
                                // deterministic 22 ms HID timestamp delta and zero intermediate drain stall.
                                paired_release_env = Some(peek_env);
                                break;
                            } else {
                                pending_next = Some(peek_env);
                                break;
                            }
                        }
                    } else if matches!(
                        &env.cmd,
                        PhysicalHidCommand::MultiTouch { contacts }
                            if !contacts.is_empty() && contacts.iter().all(|c| c.1)
                    ) {
                        while let Ok(peek_env) = rx.try_recv() {
                            if matches!(
                                &peek_env.cmd,
                                PhysicalHidCommand::MultiTouch { contacts }
                                    if !contacts.is_empty() && contacts.iter().all(|c| c.1)
                            ) {
                                PHYSICAL_HID_PACKETS_SENT.fetch_add(1, Ordering::SeqCst);
                                if let Some(old_ack) = env.ack.take() {
                                    let _ = old_ack.send(Ok(1));
                                }
                                env = peek_env;
                            } else {
                                pending_next = Some(peek_env);
                                break;
                            }
                        }
                    }

                    match &env.cmd {
                        PhysicalHidCommand::Touch { contact, .. } => {
                            TOUCH_CONTACT_DOWN.store(*contact, Ordering::SeqCst);
                        }
                        PhysicalHidCommand::TouchSequence { .. }
                        | PhysicalHidCommand::MultiTouchSequence { .. } => {
                            TOUCH_CONTACT_DOWN.store(false, Ordering::SeqCst);
                        }
                        PhysicalHidCommand::MultiTouch { contacts } => {
                            let any_down = contacts.iter().any(|c| c.1);
                            TOUCH_CONTACT_DOWN.store(any_down, Ordering::SeqCst);
                        }
                        _ => {}
                    }

                    let mut sent_this_cmd = 0u64;
                    let res: Result<u64, String> = async {
                        match env.cmd {
                            PhysicalHidCommand::Touch { contact, x, y } => {
                                ensure_auth_settle();
                                let t0 = monotonic_ns_48();
                                let report = build_touchscreen_report_58b(contact, x, y, t0);
                                let req = build_uhid_send_xpc(report, UHID_TOUCHSCREEN_SERVICE_ID);
                                send_xpc_oneway_auto_heal(
                                    &router,
                                    uhid_port,
                                    &mut uhid_xpc,
                                    &req,
                                    Some(&mut kb_service_id),
                                    "universalhidservice",
                                )
                                .await?;
                                sent_this_cmd += 1;
                                if let Some(rel_env) = paired_release_env.take() {
                                    if let PhysicalHidCommand::Touch {
                                        contact: false,
                                        x: ux,
                                        y: uy,
                                    } = rel_env.cmd
                                    {
                                        // Hold 18 ms real wall-clock gap so iOS never drops a 0 ms
                                        // Down+Up burst while staying well below TikTok's hold threshold.
                                        tokio::time::sleep(Duration::from_millis(18)).await;
                                        TOUCH_CONTACT_DOWN.store(false, Ordering::SeqCst);
                                        let t_up = monotonic_ns_48();
                                        let up_report = build_touchscreen_report_58b(false, ux, uy, t_up);
                                        let up_req = build_uhid_send_xpc(
                                            up_report,
                                            UHID_TOUCHSCREEN_SERVICE_ID,
                                        );
                                        let up_res = send_xpc_oneway_auto_heal(
                                            &router,
                                            uhid_port,
                                            &mut uhid_xpc,
                                            &up_req,
                                            Some(&mut kb_service_id),
                                            "universalhidservice",
                                        )
                                        .await;
                                        if let Some(ack) = rel_env.ack {
                                            let _ = ack.send(up_res.as_ref().map(|_| 1).map_err(|e| e.clone()));
                                        }
                                        up_res?;
                                        sent_this_cmd += 1;
                                    }
                                }
                                if is_release_touch {
                                    drain_both(
                                        &mut indigo_xpc,
                                        &mut uhid_xpc,
                                        &mut kb_service_id,
                                        &mut consumer_service_id,
                                    );
                                }
                                Ok(sent_this_cmd)
                            }
                            PhysicalHidCommand::TouchSequence { steps } => {
                                ensure_auth_settle();
                                for (contact, x, y, delay_ms) in steps {
                                    let report = build_touchscreen_report_58b(
                                        contact,
                                        x,
                                        y,
                                        monotonic_ns_48(),
                                    );
                                    let req =
                                        build_uhid_send_xpc(report, UHID_TOUCHSCREEN_SERVICE_ID);
                                    send_xpc_oneway_auto_heal(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &req,
                                        Some(&mut kb_service_id),
                                        "universalhidservice",
                                    )
                                    .await?;
                                    sent_this_cmd += 1;
                                    if delay_ms > 0 {
                                        std::thread::sleep(Duration::from_millis(delay_ms));
                                        if let Some(ref mut ind) = indigo_xpc {
                                            if ind.drain_incoming_h2_nonblocking().is_err() {
                                                indigo_xpc = None;
                                            }
                                        }
                                    }
                                }
                                Ok(sent_this_cmd)
                            }
                            PhysicalHidCommand::MultiTouch { contacts } => {
                                if contacts.is_empty() {
                                    return Ok(0);
                                }
                                ensure_auth_settle();
                                let report =
                                    build_multitouch_report_58b(&contacts, monotonic_ns_48());
                                let req =
                                    build_uhid_send_xpc(report, UHID_TOUCHSCREEN_SERVICE_ID);
                                send_xpc_oneway_auto_heal(
                                    &router,
                                    uhid_port,
                                    &mut uhid_xpc,
                                    &req,
                                    Some(&mut kb_service_id),
                                    "universalhidservice",
                                )
                                .await?;
                                sent_this_cmd += 1;
                                Ok(sent_this_cmd)
                            }
                            PhysicalHidCommand::MultiTouchSequence { frames } => {
                                ensure_auth_settle();
                                for (contacts, delay_ms) in frames {
                                    if contacts.is_empty() {
                                        continue;
                                    }
                                    let report =
                                        build_multitouch_report_58b(&contacts, monotonic_ns_48());
                                    let req =
                                        build_uhid_send_xpc(report, UHID_TOUCHSCREEN_SERVICE_ID);
                                    send_xpc_oneway_auto_heal(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &req,
                                        Some(&mut kb_service_id),
                                        "universalhidservice",
                                    )
                                    .await?;
                                    sent_this_cmd += 1;
                                    if delay_ms > 0 {
                                        std::thread::sleep(Duration::from_millis(delay_ms));
                                        if let Some(ref mut ind) = indigo_xpc {
                                            if ind.drain_incoming_h2_nonblocking().is_err() {
                                                indigo_xpc = None;
                                            }
                                        }
                                    }
                                }
                                Ok(sent_this_cmd)
                            }
                            PhysicalHidCommand::Button { page, usage, is_down } => {
                                // Keep healthy passive-calm indigo_xpc warm (Tahap 271: 0 idle timer kill;
                                // drain_incoming_h2_nonblocking detects any true peer close/GOAWAY).
                                if let Some(ref mut ind) = indigo_xpc {
                                    if ind.drain_incoming_h2_nonblocking().is_err() {
                                        indigo_xpc = None;
                                    }
                                }
                                let req = build_indigo_button_xpc(page, usage, is_down);
                                let ind_res = send_xpc_oneway_auto_heal(
                                    &router,
                                    indigo_port,
                                    &mut indigo_xpc,
                                    &req,
                                    None,
                                    "indigo HID service",
                                )
                                .await;
                                if ind_res.is_ok() {
                                    sent_this_cmd += 1;
                                    Ok(sent_this_cmd)
                                } else if page == 0x0C && uhid_port > 0 {
                                    send_consumer_uhid_event(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &mut consumer_service_id,
                                        &mut kb_service_id,
                                        auth_ready_at,
                                        usage,
                                        is_down,
                                    )
                                    .await?;
                                    sent_this_cmd += 1;
                                    Ok(sent_this_cmd)
                                } else {
                                    Err(ind_res.unwrap_err())
                                }
                            }
                            PhysicalHidCommand::ButtonPress { page, usage, hold_ms } => {
                                // Release any lingering touch contact before Power/Lock or Wake button dispatch
                                if TOUCH_CONTACT_DOWN.swap(false, Ordering::SeqCst) && uhid_port > 0 {
                                    let rel = build_touchscreen_report_58b(
                                        false,
                                        32768,
                                        32768,
                                        monotonic_ns_48(),
                                    );
                                    let rel_req = build_uhid_send_xpc(rel, UHID_TOUCHSCREEN_SERVICE_ID);
                                    let _ = send_xpc_oneway_auto_heal(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &rel_req,
                                        Some(&mut kb_service_id),
                                        "universalhidservice",
                                    )
                                    .await;
                                }
                                let effective_hold = if usage == 0x0030 {
                                    clamp_power_lock_hold_ms(hold_ms)
                                } else {
                                    hold_ms
                                };
                                // Exact Tahap 259 Warm-Session Parity: NEVER kill healthy indigo_xpc on an idle
                                // timer; only reopen if drain_incoming_h2_nonblocking() detects peer FIN/GOAWAY.
                                if let Some(ref mut ind) = indigo_xpc {
                                    if ind.drain_incoming_h2_nonblocking().is_err() {
                                        indigo_xpc = None;
                                    }
                                }
                                if indigo_xpc.is_none() && indigo_port > 0 {
                                    let mut opened = tokio::time::timeout(
                                        Duration::from_millis(1200),
                                        XpcH2Session::open(&router, indigo_port),
                                    )
                                    .await
                                    .ok()
                                    .and_then(|r| r.ok());
                                    if let Some(ref mut s) = opened {
                                        settle_fresh_indigo_xpc(s).await;
                                    }
                                    indigo_xpc = opened;
                                }

                                // Atomic down + flush + router flush barrier + hold + up + flush on the SAME indigo_xpc session
                                // (with Anti-Siri Up-Retry Guard: never resend Down if Up fails after Down was transmitted).
                                let mut wire_channel = "indigo_xpc";
                                let mut indigo_pair_ok = false;
                                let down = build_indigo_button_xpc(page, usage, true);
                                let mut down_ok = false;
                                if let Some(ref mut sess) = indigo_xpc {
                                    if sess.send_oneway(&down).is_ok() {
                                        down_ok = true;
                                    } else {
                                        indigo_xpc = None;
                                    }
                                }
                                if !down_ok && indigo_xpc.is_none() && indigo_port > 0 {
                                    let mut reopened = tokio::time::timeout(
                                        Duration::from_millis(1200),
                                        XpcH2Session::open(&router, indigo_port),
                                    )
                                    .await
                                    .ok()
                                    .and_then(|r| r.ok());
                                    if let Some(ref mut s) = reopened {
                                        settle_fresh_indigo_xpc(s).await;
                                        if s.send_oneway(&down).is_ok() {
                                            down_ok = true;
                                            indigo_xpc = reopened;
                                        }
                                    }
                                }
                                if down_ok {
                                    if let Some(ref mut sess) = indigo_xpc {
                                        sess.flush().await;
                                        router.flush_tx().await;
                                        sent_this_cmd += 1;
                                        if effective_hold > 0 {
                                            tokio::time::sleep(Duration::from_millis(effective_hold)).await;
                                        }
                                        let up = build_indigo_button_xpc(page, usage, false);
                                        if sess.send_oneway(&up).is_ok() {
                                            sess.flush().await;
                                            router.flush_tx().await;
                                            sent_this_cmd += 1;
                                            indigo_pair_ok = true;
                                        } else {
                                            // Down ALREADY landed on iOS! Drop dead stream and retry Up ONLY once.
                                            indigo_xpc = None;
                                            if indigo_port > 0 {
                                                let mut rel_sess = tokio::time::timeout(
                                                    Duration::from_millis(600),
                                                    XpcH2Session::open(&router, indigo_port),
                                                )
                                                .await
                                                .ok()
                                                .and_then(|r| r.ok());
                                                if let Some(ref mut rs) = rel_sess {
                                                    settle_fresh_indigo_xpc(rs).await;
                                                    if rs.send_oneway(&up).is_ok() {
                                                        rs.flush().await;
                                                        router.flush_tx().await;
                                                        sent_this_cmd += 1;
                                                        indigo_pair_ok = true;
                                                        wire_channel = "indigo_xpc_up_retry";
                                                        indigo_xpc = rel_sess;
                                                    }
                                                }
                                            }
                                            if !indigo_pair_ok && page == 0x0C && uhid_port > 0 {
                                                if send_consumer_uhid_event(
                                                    &router,
                                                    uhid_port,
                                                    &mut uhid_xpc,
                                                    &mut consumer_service_id,
                                                    &mut kb_service_id,
                                                    auth_ready_at,
                                                    usage,
                                                    false,
                                                )
                                                .await
                                                .is_ok()
                                                {
                                                    router.flush_tx().await;
                                                    sent_this_cmd += 1;
                                                    wire_channel = "uhid_up_recovery";
                                                    indigo_pair_ok = true;
                                                }
                                            }
                                            if !indigo_pair_ok {
                                                if page == 0x0C && usage == 0x0030 {
                                                    crate::hid::record_lock_wire_outcome(
                                                        wire_channel,
                                                        false,
                                                        Some("indigo Up retry failed after Down"),
                                                    );
                                                }
                                                return Err("indigo HID Up retry failed after Down".into());
                                            }
                                        }
                                    }
                                }

                                if indigo_pair_ok {
                                    if page == 0x0C && usage == 0x0030 {
                                        crate::hid::record_lock_wire_outcome(wire_channel, true, None);
                                        crate::diag_log::record(
                                            "hid_lock",
                                            &format!("ch={wire_channel} hold={effective_hold}ms ok=true"),
                                        );
                                    }
                                    Ok(sent_this_cmd)
                                } else if page == 0x0C && uhid_port > 0 {
                                    // Only run Consumer Control Down+hold+Up fallback when Indigo Down never went out!
                                    send_consumer_uhid_event(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &mut consumer_service_id,
                                        &mut kb_service_id,
                                        auth_ready_at,
                                        usage,
                                        true,
                                    )
                                    .await?;
                                    router.flush_tx().await;
                                    sent_this_cmd += 1;
                                    if effective_hold > 0 {
                                        tokio::time::sleep(Duration::from_millis(effective_hold)).await;
                                    }
                                    send_consumer_uhid_event(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &mut consumer_service_id,
                                        &mut kb_service_id,
                                        auth_ready_at,
                                        usage,
                                        false,
                                    )
                                    .await?;
                                    router.flush_tx().await;
                                    sent_this_cmd += 1;
                                    if usage == 0x0030 {
                                        crate::hid::record_lock_wire_outcome("uhid_consumer", true, None);
                                    }
                                    Ok(sent_this_cmd)
                                } else {
                                    if page == 0x0C && usage == 0x0030 {
                                        crate::hid::record_lock_wire_outcome(
                                            "indigo_xpc",
                                            false,
                                            Some("indigo HID service atomic button pair failed"),
                                        );
                                    }
                                    Err("indigo HID service atomic button pair failed".into())
                                }
                            }
                            PhysicalHidCommand::HomeCombo => {
                                // 1) Release any lingering touch contact first so no drag stays active.
                                if TOUCH_CONTACT_DOWN.swap(false, Ordering::SeqCst) && uhid_port > 0 {
                                    let rel = build_touchscreen_report_58b(
                                        false,
                                        32768,
                                        32768,
                                        monotonic_ns_48(),
                                    );
                                    let rel_req = build_uhid_send_xpc(
                                        rel,
                                        UHID_TOUCHSCREEN_SERVICE_ID,
                                    );
                                    let _ = send_xpc_oneway_auto_heal(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &rel_req,
                                        Some(&mut kb_service_id),
                                        "universalhidservice",
                                    )
                                    .await;
                                }
                                // 2) Native Consumer Home (0x0C, 0x0040) FIRST via Indigo (capped at 150 ms)
                                // so going Home NEVER scrolls the active app before dismissing it.
                                let mut native_home_sent = false;
                                if indigo_port > 0 {
                                    let down = build_indigo_button_xpc(0x0C, 0x0040, true);
                                    let ind_ok = tokio::time::timeout(
                                        Duration::from_millis(150),
                                        send_xpc_oneway_auto_heal(
                                            &router,
                                            indigo_port,
                                            &mut indigo_xpc,
                                            &down,
                                            None,
                                            "indigo HID service",
                                        ),
                                    )
                                    .await
                                    .ok()
                                    .and_then(|r| r.ok())
                                    .is_some();
                                    if ind_ok {
                                        sent_this_cmd += 1;
                                        std::thread::sleep(Duration::from_millis(25));
                                        let up = build_indigo_button_xpc(0x0C, 0x0040, false);
                                        if tokio::time::timeout(
                                            Duration::from_millis(150),
                                            send_xpc_oneway_auto_heal(
                                                &router,
                                                indigo_port,
                                                &mut indigo_xpc,
                                                &up,
                                                None,
                                                "indigo HID service",
                                            ),
                                        )
                                        .await
                                        .ok()
                                        .and_then(|r| r.ok())
                                        .is_some()
                                        {
                                            sent_this_cmd += 1;
                                            native_home_sent = true;
                                        }
                                    }
                                }
                                // 3) Fallback to UHID Consumer Home (0x0C, 0x0040) if Indigo was unavailable.
                                if !native_home_sent && uhid_port > 0 {
                                    if send_consumer_uhid_event(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &mut consumer_service_id,
                                        &mut kb_service_id,
                                        auth_ready_at,
                                        0x0040,
                                        true,
                                    )
                                    .await
                                    .is_ok()
                                    {
                                        sent_this_cmd += 1;
                                        std::thread::sleep(Duration::from_millis(25));
                                        if send_consumer_uhid_event(
                                            &router,
                                            uhid_port,
                                            &mut uhid_xpc,
                                            &mut consumer_service_id,
                                            &mut kb_service_id,
                                            auth_ready_at,
                                            0x0040,
                                            false,
                                        )
                                        .await
                                        .is_ok()
                                        {
                                            sent_this_cmd += 1;
                                            native_home_sent = true;
                                        }
                                    }
                                }
                                // 4) Last-resort fallback: true bottom-edge swipe (y=65535 -> 26000) only if Consumer Home failed.
                                if !native_home_sent {
                                    ensure_auth_settle();
                                    let swipe_steps: [(bool, u16, u16, u64); 8] = [
                                        (true, 32768, 65535, 10),
                                        (true, 32768, 59000, 10),
                                        (true, 32768, 52500, 10),
                                        (true, 32768, 46000, 10),
                                        (true, 32768, 39500, 10),
                                        (true, 32768, 32500, 10),
                                        (true, 32768, 26000, 10),
                                        (false, 32768, 26000, 0),
                                    ];
                                    for (contact, x, y, delay_ms) in swipe_steps {
                                        let report = build_touchscreen_report_58b(
                                            contact,
                                            x,
                                            y,
                                            monotonic_ns_48(),
                                        );
                                        let req = build_uhid_send_xpc(
                                            report,
                                            UHID_TOUCHSCREEN_SERVICE_ID,
                                        );
                                        send_xpc_oneway_auto_heal(
                                            &router,
                                            uhid_port,
                                            &mut uhid_xpc,
                                            &req,
                                            Some(&mut kb_service_id),
                                            "universalhidservice",
                                        )
                                        .await?;
                                        sent_this_cmd += 1;
                                        if delay_ms > 0 {
                                            std::thread::sleep(Duration::from_millis(delay_ms));
                                        }
                                    }
                                }
                                Ok(sent_this_cmd)
                            }
                            PhysicalHidCommand::ButtonSequence { events } => {
                                // Keep healthy warm indigo_xpc alive (0 idle timer force-kill;
                                // only reopen when drain_incoming_h2_nonblocking detects peer FIN/GOAWAY).
                                if let Some(ref mut ind) = indigo_xpc {
                                    if ind.drain_incoming_h2_nonblocking().is_err() {
                                        indigo_xpc = None;
                                    }
                                }
                                let is_brightness_seq = !events.is_empty()
                                    && events.iter().all(|(p, u, _, _)| {
                                        *p == 0x0C && (*u == 0x0070 || *u == 0x006F)
                                    });
                                let mut use_uhid_consumer = indigo_port == 0;
                                let mut indigo_sent: u64 = 0;
                                let mut uhid_sent: u64 = 0;
                                for &(page, usage, is_down, delay_ms) in &events {
                                    if !use_uhid_consumer {
                                        let req = build_indigo_button_xpc(page, usage, is_down);
                                        if send_xpc_oneway_auto_heal(
                                            &router,
                                            indigo_port,
                                            &mut indigo_xpc,
                                            &req,
                                            None,
                                            "indigo HID service",
                                        )
                                        .await
                                        .is_ok()
                                        {
                                            if let Some(ref mut sess) = indigo_xpc {
                                                sess.flush().await;
                                            }
                                            router.flush_tx().await;
                                            indigo_sent += 1;
                                        } else if page == 0x0C && uhid_port > 0 {
                                            use_uhid_consumer = true;
                                        } else {
                                            return Err("indigo HID service failed".into());
                                        }
                                    }
                                    if use_uhid_consumer && page == 0x0C && uhid_port > 0 {
                                        send_consumer_uhid_event(
                                            &router,
                                            uhid_port,
                                            &mut uhid_xpc,
                                            &mut consumer_service_id,
                                            &mut kb_service_id,
                                            auth_ready_at,
                                            usage,
                                            is_down,
                                        )
                                        .await?;
                                        router.flush_tx().await;
                                        uhid_sent += 1;
                                    }
                                    sent_this_cmd += 1;
                                    if delay_ms > 0 {
                                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                    }
                                }
                                // Dual-channel reliability for Display Brightness (0x0C / 0x0070 & 0x006F):
                                // On some iOS 17-26 builds Indigo silently drops consumer brightness while
                                // UniversalHIDService Consumer Control processes it (or vice versa). Mirroring
                                // brightness steps onto UHID Consumer Control guarantees true 0% dim every time.
                                if is_brightness_seq && !use_uhid_consumer && uhid_port > 0 {
                                    for &(page, usage, is_down, delay_ms) in &events {
                                        if page == 0x0C {
                                            if send_consumer_uhid_event(
                                                &router,
                                                uhid_port,
                                                &mut uhid_xpc,
                                                &mut consumer_service_id,
                                                &mut kb_service_id,
                                                auth_ready_at,
                                                usage,
                                                is_down,
                                            )
                                            .await
                                            .is_ok()
                                            {
                                                router.flush_tx().await;
                                                uhid_sent += 1;
                                                sent_this_cmd += 1;
                                            } else {
                                                break;
                                            }
                                            if delay_ms > 0 {
                                                tokio::time::sleep(Duration::from_millis(delay_ms))
                                                    .await;
                                            }
                                        }
                                    }
                                }
                                // When dimming to 0% (0x0070), finish with a 650 ms continuous hold on both
                                // Indigo and UHID Consumer Control so iOS hits absolute 0.0% whether it
                                // responds to discrete taps or hardware key-repeat.
                                let is_brightness_down_seq = !events.is_empty()
                                    && events.iter().all(|(p, u, _, _)| *p == 0x0C && *u == 0x0070);
                                if is_brightness_down_seq {
                                    if indigo_port > 0 {
                                        let down_req = build_indigo_button_xpc(0x0C, 0x0070, true);
                                        if send_xpc_oneway_auto_heal(
                                            &router,
                                            indigo_port,
                                            &mut indigo_xpc,
                                            &down_req,
                                            None,
                                            "indigo HID service",
                                        )
                                        .await
                                        .is_ok()
                                        {
                                            if let Some(ref mut sess) = indigo_xpc {
                                                sess.flush().await;
                                            }
                                            router.flush_tx().await;
                                            tokio::time::sleep(Duration::from_millis(650)).await;
                                            let up_req =
                                                build_indigo_button_xpc(0x0C, 0x0070, false);
                                            if send_xpc_oneway_auto_heal(
                                                &router,
                                                indigo_port,
                                                &mut indigo_xpc,
                                                &up_req,
                                                None,
                                                "indigo HID service",
                                            )
                                            .await
                                            .is_ok()
                                            {
                                                if let Some(ref mut sess) = indigo_xpc {
                                                    sess.flush().await;
                                                }
                                                router.flush_tx().await;
                                                indigo_sent += 2;
                                                sent_this_cmd += 2;
                                            }
                                        }
                                    }
                                    if uhid_port > 0 {
                                        if send_consumer_uhid_event(
                                            &router,
                                            uhid_port,
                                            &mut uhid_xpc,
                                            &mut consumer_service_id,
                                            &mut kb_service_id,
                                            auth_ready_at,
                                            0x0070,
                                            true,
                                        )
                                        .await
                                        .is_ok()
                                        {
                                            router.flush_tx().await;
                                            tokio::time::sleep(Duration::from_millis(650)).await;
                                            if send_consumer_uhid_event(
                                                &router,
                                                uhid_port,
                                                &mut uhid_xpc,
                                                &mut consumer_service_id,
                                                &mut kb_service_id,
                                                auth_ready_at,
                                                0x0070,
                                                false,
                                            )
                                            .await
                                            .is_ok()
                                            {
                                                router.flush_tx().await;
                                                uhid_sent += 2;
                                                sent_this_cmd += 2;
                                            }
                                        }
                                    }
                                }
                                if is_brightness_seq {
                                    crate::diag_log::record(
                                        "hid_stealth",
                                        &format!(
                                            "brightness_seq events={} indigo_sent={} uhid_sent={}",
                                            events.len(),
                                            indigo_sent,
                                            uhid_sent
                                        ),
                                    );
                                }
                                Ok(sent_this_cmd)
                            }
                            PhysicalHidCommand::KeyboardUsages { usages } => {
                                ensure_auth_settle();
                                let mut sent_via_indigo = false;
                                if indigo_port > 0 {
                                    if let Some(ref mut ind) = indigo_xpc {
                                        if ind.drain_incoming_h2_nonblocking().is_err() {
                                            indigo_xpc = None;
                                        }
                                    }
                                    let mut ok = true;
                                    for &u in &usages {
                                        if !indigo_keys_down.contains(&u) {
                                            let req = build_indigo_keyboard_xpc(u, true);
                                            if send_xpc_oneway_auto_heal(
                                                &router,
                                                indigo_port,
                                                &mut indigo_xpc,
                                                &req,
                                                None,
                                                "indigo HID keyboard",
                                            )
                                            .await
                                            .is_ok()
                                            {
                                                sent_this_cmd += 1;
                                            } else {
                                                ok = false;
                                                break;
                                            }
                                        }
                                    }
                                    if ok {
                                        for &u in &indigo_keys_down {
                                            if !usages.contains(&u) {
                                                let req = build_indigo_keyboard_xpc(u, false);
                                                if send_xpc_oneway_auto_heal(
                                                    &router,
                                                    indigo_port,
                                                    &mut indigo_xpc,
                                                    &req,
                                                    None,
                                                    "indigo HID keyboard",
                                                )
                                                .await
                                                .is_ok()
                                                {
                                                    sent_this_cmd += 1;
                                                } else {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    if ok {
                                        indigo_keys_down = usages.clone();
                                        sent_via_indigo = true;
                                        if !logged_indigo_kbd {
                                            logged_indigo_kbd = true;
                                            crate::diag_log::record("indigo_kbd", "active=true");
                                        }
                                    } else {
                                        indigo_keys_down.clear();
                                    }
                                }
                                if !sent_via_indigo {
                                    let svc_id = ensure_keyboard_surface_async(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &mut kb_service_id,
                                        auth_ready_at,
                                    )
                                    .await?;
                                    let report =
                                        build_keyboard_report_39b(&usages, monotonic_ns_48());
                                    let req = build_uhid_send_xpc(report, svc_id);
                                    if send_xpc_oneway_auto_heal(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &req,
                                        Some(&mut kb_service_id),
                                        "universalhidservice",
                                    )
                                    .await
                                    .is_err()
                                    {
                                        let new_svc = ensure_keyboard_surface_async(
                                            &router,
                                            uhid_port,
                                            &mut uhid_xpc,
                                            &mut kb_service_id,
                                            auth_ready_at,
                                        )
                                        .await?;
                                        let report2 =
                                            build_keyboard_report_39b(&usages, monotonic_ns_48());
                                        let req2 = build_uhid_send_xpc(report2, new_svc);
                                        uhid_xpc
                                            .as_mut()
                                            .ok_or_else(|| "universalhidservice unavailable".to_string())?
                                            .send_oneway(&req2)?;
                                    }
                                    sent_this_cmd += 1;
                                }
                                Ok(sent_this_cmd)
                            }
                            PhysicalHidCommand::KeyboardSequence { steps } => {
                                ensure_auth_settle();
                                let mut sent_via_indigo = false;
                                if indigo_port > 0 {
                                    if let Some(ref mut ind) = indigo_xpc {
                                        if ind.drain_incoming_h2_nonblocking().is_err() {
                                            indigo_xpc = None;
                                        }
                                    }
                                    let mut ok = true;
                                    for (step_idx, (usages, delay_ms)) in steps.iter().enumerate() {
                                        for &u in usages {
                                            if !indigo_keys_down.contains(&u) {
                                                let req = build_indigo_keyboard_xpc(u, true);
                                                if send_xpc_oneway_auto_heal(
                                                    &router,
                                                    indigo_port,
                                                    &mut indigo_xpc,
                                                    &req,
                                                    None,
                                                    "indigo HID keyboard",
                                                )
                                                .await
                                                .is_ok()
                                                {
                                                    sent_this_cmd += 1;
                                                } else {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                        if !ok {
                                            break;
                                        }
                                        for &u in &indigo_keys_down {
                                            if !usages.contains(&u) {
                                                let req = build_indigo_keyboard_xpc(u, false);
                                                if send_xpc_oneway_auto_heal(
                                                    &router,
                                                    indigo_port,
                                                    &mut indigo_xpc,
                                                    &req,
                                                    None,
                                                    "indigo HID keyboard",
                                                )
                                                .await
                                                .is_ok()
                                                {
                                                    sent_this_cmd += 1;
                                                } else {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                        if !ok {
                                            break;
                                        }
                                        indigo_keys_down = usages.clone();
                                        if let Some(ref mut ind) = indigo_xpc {
                                            ind.flush().await;
                                        }
                                        router.flush_tx().await;
                                        if step_idx % 8 == 7 {
                                            if let Some(ref mut ind) = indigo_xpc {
                                                if ind.drain_incoming_h2_nonblocking().is_err() {
                                                    indigo_xpc = None;
                                                }
                                            }
                                        }
                                        if *delay_ms > 0 {
                                            tokio::time::sleep(Duration::from_millis(*delay_ms)).await;
                                        }
                                    }
                                    if ok {
                                        // Release any lingering keys at end of sequence so iOS never holds a stuck modifier
                                        for u in indigo_keys_down.drain(..) {
                                            let req = build_indigo_keyboard_xpc(u, false);
                                            let _ = send_xpc_oneway_auto_heal(
                                                &router,
                                                indigo_port,
                                                &mut indigo_xpc,
                                                &req,
                                                None,
                                                "indigo HID keyboard",
                                            )
                                            .await;
                                            sent_this_cmd += 1;
                                        }
                                        sent_via_indigo = true;
                                        if !logged_indigo_kbd {
                                            logged_indigo_kbd = true;
                                            crate::diag_log::record("indigo_kbd", "active=true");
                                        }
                                    } else {
                                        indigo_keys_down.clear();
                                    }
                                }
                                if !sent_via_indigo {
                                    let mut svc_id = ensure_keyboard_surface_async(
                                        &router,
                                        uhid_port,
                                        &mut uhid_xpc,
                                        &mut kb_service_id,
                                        auth_ready_at,
                                    )
                                    .await?;
                                    let mut last_was_empty = false;
                                    for (step_idx, (usages, delay_ms)) in steps.into_iter().enumerate() {
                                        last_was_empty = usages.is_empty();
                                        let report = build_keyboard_report_39b(
                                            &usages,
                                            monotonic_ns_48(),
                                        );
                                        let req = build_uhid_send_xpc(report, svc_id);
                                        if send_xpc_oneway_auto_heal(
                                            &router,
                                            uhid_port,
                                            &mut uhid_xpc,
                                            &req,
                                            Some(&mut kb_service_id),
                                            "universalhidservice",
                                        )
                                        .await
                                        .is_err()
                                        {
                                            svc_id = ensure_keyboard_surface_async(
                                                &router,
                                                uhid_port,
                                                &mut uhid_xpc,
                                                &mut kb_service_id,
                                                auth_ready_at,
                                            )
                                            .await?;
                                            let report2 = build_keyboard_report_39b(
                                                &usages,
                                                monotonic_ns_48(),
                                            );
                                            let req2 = build_uhid_send_xpc(report2, svc_id);
                                            uhid_xpc
                                                .as_mut()
                                                .ok_or_else(|| "universalhidservice unavailable".to_string())?
                                                .send_oneway(&req2)?;
                                        }
                                        sent_this_cmd += 1;
                                        // Keep Indigo + UHID TCP/H2 ACK windows fresh during long paste bursts
                                        if step_idx % 8 == 7 {
                                            if let Some(ref mut ind) = indigo_xpc {
                                                if ind.drain_incoming_h2_nonblocking().is_err() {
                                                    indigo_xpc = None;
                                                }
                                            }
                                            if let Some(ref mut uh) = uhid_xpc {
                                                if uh.drain_incoming_h2_nonblocking().is_err() {
                                                    uhid_xpc = None;
                                                    kb_service_id = None;
                                                }
                                            }
                                        }
                                        if delay_ms > 0 {
                                            std::thread::sleep(Duration::from_millis(delay_ms));
                                        }
                                    }
                                    // Always guarantee an all-keys-released trailing report so iOS never holds a stuck modifier
                                    if !last_was_empty {
                                        let release_rep = build_keyboard_report_39b(&[], monotonic_ns_48());
                                        let release_req = build_uhid_send_xpc(release_rep, svc_id);
                                        let _ = send_xpc_oneway_auto_heal(
                                            &router,
                                            uhid_port,
                                            &mut uhid_xpc,
                                            &release_req,
                                            Some(&mut kb_service_id),
                                            "universalhidservice",
                                        )
                                        .await;
                                        sent_this_cmd += 1;
                                    }
                                }
                                Ok(sent_this_cmd)
                            }
                        }
                    }
                    .await;

                    match &res {
                        Ok(n) => {
                            PHYSICAL_HID_PACKETS_SENT.fetch_add(*n, Ordering::SeqCst);
                        }
                        Err(_) => {
                            PHYSICAL_HID_ERRORS.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    if let Some(ack) = env.ack {
                        let _ = ack.send(res);
                    }
                }
            });
        });
}

/// Legacy default `session_id` (our SSRC) embedded inside the original Xcode offer template (`0x8D2E8101`).
const OFFER_TEMPLATE_LOCAL_SSRC: u32 = 0x8D2E_8101;

fn extract_rtcp_from_xpc_answer_with_default(
    ans: &XpcVal,
    default_local_ssrc: u32,
) -> (u16, u32, u32) {
    let sc = ans
        .dict_get("CoreDevice.output")
        .and_then(|o| o.dict_get("connection"))
        .and_then(|c| c.dict_get("streamConfig"))
        .or_else(|| ans.find_key_recursive("streamConfig"));
    let port = sc
        .and_then(|s| s.find_key_recursive("SourcePort"))
        .and_then(XpcVal::as_u32_lossless)
        .unwrap_or(0) as u16;
    let fallback_ours = if default_local_ssrc != 0 {
        default_local_ssrc
    } else {
        OFFER_TEMPLATE_LOCAL_SSRC
    };
    let ours = sc
        .and_then(|s| s.find_key_recursive("RemoteSSRC"))
        .and_then(XpcVal::as_u32_lossless)
        .filter(|&v| v != 0)
        .unwrap_or(fallback_ours);
    let theirs = sc
        .and_then(|s| s.find_key_recursive("LocalSSRC"))
        .and_then(XpcVal::as_u32_lossless)
        .unwrap_or(0);
    (port, ours, theirs)
}

#[allow(dead_code)]
fn extract_rtcp_from_xpc_answer(ans: &XpcVal) -> (u16, u32, u32) {
    extract_rtcp_from_xpc_answer_with_default(ans, OFFER_TEMPLATE_LOCAL_SSRC)
}

pub fn sanitize_udid_label(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    for suffix in [
        " (Wi-Fi)",
        " (WiFi)",
        " (USB)",
        " (Cable)",
        " (Offline)",
        " (Online)",
    ] {
        if let Some(pos) = s.to_ascii_lowercase().find(&suffix.to_ascii_lowercase()) {
            s.truncate(pos);
        }
    }
    s.trim().to_string()
}

async fn run_physical_usb_display_async(
    udid: String,
    session_gen: u64,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    run_physical_usb_display_async_ex(udid, session_gen, stop, false).await
}

async fn run_physical_usb_display_async_ex(
    udid: String,
    session_gen: u64,
    stop: Arc<AtomicBool>,
    gate_only: bool,
) -> Result<(), String> {
    let clean_udid = sanitize_udid_label(&udid);
    let mut matched_dev = None;
    let mut last_err = String::new();
    for attempt in 0..5u8 {
        match usbmux().await {
            Ok(mut mux) => match mux.get_devices().await {
                Ok(devs) => {
                    let exact_usb = devs.iter().find(|d| {
                        d.connection_type == Connection::Usb
                            && (clean_udid.is_empty()
                                || d.udid.eq_ignore_ascii_case(&clean_udid))
                    });
                    if let Some(found) = exact_usb {
                        matched_dev = Some(found.clone());
                        break;
                    }
                    if let Some(any_usb) =
                        devs.iter().find(|d| d.connection_type == Connection::Usb)
                    {
                        matched_dev = Some(any_usb.clone());
                        break;
                    }
                    // Also accept Network usbmuxd entries (Wi-Fi synced devices) as fallback
                    let exact_net = devs.iter().find(|d| {
                        matches!(d.connection_type, Connection::Network(_))
                            && (clean_udid.is_empty()
                                || d.udid.eq_ignore_ascii_case(&clean_udid))
                    });
                    if let Some(found_net) = exact_net {
                        matched_dev = Some(found_net.clone());
                        break;
                    }
                    if let Some(any_net) = devs
                        .iter()
                        .find(|d| matches!(d.connection_type, Connection::Network(_)))
                    {
                        matched_dev = Some(any_net.clone());
                        break;
                    }
                }
                Err(e) => {
                    last_err = format!("usbmuxd list: {e}");
                }
            },
            Err(e) => {
                last_err = e;
            }
        }
        if attempt < 4 {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }
    let dev = matched_dev.ok_or_else(|| {
        if last_err.is_empty() {
            "USB iPhone not found in usbmuxd. Make sure the cable is connected and the iPhone is unlocked.".to_string()
        } else {
            crate::diag_log::sanitize_ui_no_raw_udid(&last_err)
        }
    })?;
    let _udid = dev.udid.clone();
    let addr = UsbmuxdAddr::from_env_var().unwrap_or_default();
    let provider = dev.to_provider(addr, "iphone-link");

    if !gate_only {
        crate::diag_log::record("usb_tunnel", "CoreDeviceProxy connecting...");
        crate::mirror::update_stage_status(
            session_gen,
            2,
            "Secure connection",
            "Opening USB CoreDeviceProxy TLS tunnel to iPhone...",
        );
    }

    let proxy = tokio::time::timeout(
        Duration::from_secs(10),
        CoreDeviceProxy::connect(&provider),
    )
    .await
    .map_err(|_| {
        crate::diag_log::record("usb_tunnel", "CoreDeviceProxy connect timeout (>10s)");
        "USB tunnel connection timed out (>10s). Ensure your iPhone is unlocked, 'Trust This Computer' is accepted, and Apple Mobile Device Service (27015) is running.".to_string()
    })?
    .map_err(|e| {
        let es = format!("{e}");
        crate::diag_log::record("usb_tunnel", &format!("CoreDeviceProxy error: {es}"));
        let low = es.to_ascii_lowercase();
        if low.contains("pairing") || low.contains("trust") || low.contains("password") || low.contains("locked") {
            format!("iPhone is locked or not trusted yet: {es}")
        } else if low.contains("27015") || low.contains("connection refused") || low.contains("timed out") {
            format!("Apple USB Service (port 27015) did not respond ({es}). Click 'Repair Driver' or close conflicting tools like 3uTools/iTunes.")
        } else {
            format!("CoreDeviceProxy failed: {es}")
        }
    })?;
    let info = proxy.tunnel_info().clone();
    let src_ip: Ipv6Addr = info
        .client_address
        .parse()
        .map_err(|_| format!("invalid client IPv6: {}", info.client_address))?;
    let dst_ip: Ipv6Addr = info
        .server_address
        .parse()
        .map_err(|_| format!("invalid server IPv6: {}", info.server_address))?;
    let raw_tunnel = proxy.into_tunnel().into_inner();

    run_physical_tunnel_display_async(
        raw_tunnel,
        src_ip,
        dst_ip,
        info.server_rsd_port,
        None,
        session_gen,
        stop,
        None,
        false,
        Some(provider),
        gate_only,
    )
    .await
}

async fn run_physical_wifi_lockdown_proxy(
    udid: &str,
    ip: &str,
) -> Result<(Box<dyn idevice::ReadWrite>, Ipv6Addr, Ipv6Addr, u16, Option<usize>), String> {
    let addr: SocketAddr = format!("{ip}:62078")
        .parse()
        .map_err(|e| format!("Invalid Wi-Fi IP address ({ip}): {e}"))?;
    let stream = tokio::time::timeout(
        Duration::from_millis(3000),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .map_err(|_| format!("Wi-Fi lockdown timed out connecting to {ip}:62078"))?
    .map_err(|e| format!("Wi-Fi lockdown connect failed {ip}:62078: {e}"))?;
    let _ = stream.set_nodelay(true);
    crate::wifi::configure_low_latency_tokio_tcp(&stream);

    let mut lockdown = LockdownClient::new(Idevice::new(Box::new(stream), "iphone-link"));
    let pairing_opt = idevice::provider::load_from_lockdown_dir(udid);
    if let Some(ref pf) = pairing_opt {
        lockdown
            .start_session(pf)
            .await
            .map_err(|e| format!("Wi-Fi lockdown TLS session failed: {e}"))?;
    }
    let (svc_port, ssl) = lockdown
        .start_service("com.apple.internal.devicecompute.CoreDeviceProxy")
        .await
        .map_err(|e| format!("Wi-Fi CoreDeviceProxy StartService rejected: {e}"))?;

    let svc_addr: SocketAddr = format!("{ip}:{svc_port}")
        .parse()
        .map_err(|e| format!("Invalid service addr: {e}"))?;
    let svc_tcp = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(svc_addr),
    )
    .await
    .map_err(|_| format!("Wi-Fi CoreDeviceProxy connect timed out {svc_addr}"))?
    .map_err(|e| format!("Wi-Fi CoreDeviceProxy connect failed {svc_addr}: {e}"))?;
    let _ = svc_tcp.set_nodelay(true);
    crate::wifi::configure_low_latency_tokio_tcp(&svc_tcp);
    #[cfg(windows)]
    let raw_sock = {
        use std::os::windows::io::AsRawSocket;
        Some(svc_tcp.as_raw_socket() as usize)
    };
    #[cfg(not(windows))]
    let raw_sock: Option<usize> = None;

    let svc_rw: Box<dyn idevice::ReadWrite> = if ssl {
        let pf = pairing_opt.ok_or_else(|| {
            "Lockdown PairingFile for iPhone not found. Connect via USB once and tap Trust.".to_string()
        })?;
        idevice::tls::upgrade_client_tls(Box::new(svc_tcp), &pf)
            .await
            .map_err(|e| format!("Wi-Fi CoreDeviceProxy TLS failed: {e}"))?
    } else {
        Box::new(svc_tcp)
    };

    let proxy = CoreDeviceProxy::new(Idevice::new(svc_rw, "iphone-link"))
        .await
        .map_err(|e| format!("Wi-Fi CoreDeviceProxy handshake failed: {e}"))?;
    let info = proxy.tunnel_info().clone();
    let src_ip: Ipv6Addr = info
        .client_address
        .parse()
        .map_err(|_| format!("invalid client IPv6: {}", info.client_address))?;
    let dst_ip: Ipv6Addr = info
        .server_address
        .parse()
        .map_err(|_| format!("invalid server IPv6: {}", info.server_address))?;
    let raw_tunnel = proxy.into_tunnel().into_inner();
    Ok((raw_tunnel, src_ip, dst_ip, info.server_rsd_port, raw_sock))
}

async fn run_physical_wifi_display_async(
    udid: String,
    ip: String,
    session_gen: u64,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    run_physical_wifi_display_async_ex(udid, ip, session_gen, stop, false).await
}

/// Formats a localized RemotePairing Wi-Fi error message without empty parentheses (Tahap 293).
pub fn format_wifi_remote_pairing_error(ip: &str, detail: Option<&str>, lang_en: bool) -> String {
    let trimmed_ip = ip.trim();
    if trimmed_ip.is_empty() {
        return if lang_en {
            "Wi-Fi is not set up for this iPhone yet (Wi-Fi IP is empty). Connect via USB cable once and click 'Set up Wi-Fi'.".to_string()
        } else {
            "Wi-Fi belum diatur untuk iPhone ini (IP Wi-Fi kosong). Hubungkan kabel USB sekali lalu klik 'Atur Wi-Fi'.".to_string()
        };
    }
    let d_part = detail
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!(" ({s})"))
        .unwrap_or_default();
    if lang_en {
        format!(
            "Wi-Fi RemotePairing connection to {trimmed_ip} failed{d_part}. Make sure your iPhone is on the same Wi-Fi network and 'Set up Wi-Fi' was completed once via USB."
        )
    } else {
        format!(
            "Koneksi RemotePairing Wi-Fi ke {trimmed_ip} gagal{d_part}. Pastikan iPhone berada di Wi-Fi yang sama dan sudah pernah klik 'Atur Wi-Fi' sekali via USB."
        )
    }
}

async fn run_physical_wifi_display_async_ex(
    udid: String,
    ip: String,
    session_gen: u64,
    stop: Arc<AtomicBool>,
    gate_only: bool,
) -> Result<(), String> {
    if !crate::wifi::has_remote_record(&udid) && crate::wifi::all_records().is_empty() {
        crate::diag_log::record("wifi_err", "missing_remote_plist");
        return Err(format_wifi_remote_pairing_error(
            &ip,
            Some("RemotePairing record (remote_<udid>.plist) not found"),
            true,
        ));
    }
    let stage_target = if ip.trim().is_empty() {
        "mDNS LAN".to_string()
    } else {
        ip.clone()
    };
    if !gate_only {
        crate::mirror::update_stage_status(
            session_gen,
            2,
            "Secure connection",
            &format!("Opening Wi-Fi RemotePairing TLS-PSK tunnel to {stage_target}..."),
        );
    }

    // Path A (Primary - Tahap 240): Real Apple RemotePairing over Wi-Fi (_remotepairing._tcp.local.
    // + Pair-Verify X25519/Ed25519/ChaCha20-Poly1305 + createListener + TLS 1.2 PSK 0x00A8 + CDTunnel)
    let path_a_err = match crate::rp_wifi_tls::connect_real_apple_rp_wifi_tunnel(&udid, &ip).await {
        Ok(raw_rp) => {
            if !gate_only {
                crate::mirror::update_stage_status(
                    session_gen,
                    3,
                    "Preparing device",
                    &format!(
                        "Wi-Fi RemotePairing TLS-PSK tunnel active ({}:{}) - starting DisplayService...",
                        raw_rp.resolved_ip, raw_rp.resolved_port
                    ),
                );
            }
            match run_physical_tunnel_display_async(
                raw_rp.stream,
                raw_rp.client_ip,
                raw_rp.server_ip,
                raw_rp.rsd_port,
                raw_rp.raw_data_socket,
                session_gen,
                stop.clone(),
                Some(raw_rp.control),
                true,
                None,
                gate_only,
            )
            .await
            {
                Ok(()) => return Ok(()),
                Err(e) => e,
            }
        }
        Err(e) => e,
    };

    if stop.load(Ordering::Relaxed) || crate::mirror::current_live_session_gen() != session_gen {
        return Ok(());
    }

    // Path B (Fallback): Direct Wireless Lockdown CoreDeviceProxy (<ip>:62078)
    let path_b_err = if !ip.trim().is_empty() {
        crate::diag_log::record("wifi_lockdown_fallback", "trying port 62078 CoreDeviceProxy");
        match run_physical_wifi_lockdown_proxy(&udid, &ip).await {
            Ok((raw_tunnel, src_ip, dst_ip, rsd_port, raw_sock)) => {
                crate::diag_log::record("wifi_lockdown_fallback", &format!("connected rsd_port={rsd_port}"));
                match run_physical_tunnel_display_async(
                    raw_tunnel,
                    src_ip,
                    dst_ip,
                    rsd_port,
                    raw_sock,
                    session_gen,
                    stop.clone(),
                    None,
                    true,
                    None,
                    gate_only,
                )
                .await
                {
                    Ok(()) => return Ok(()),
                    Err(e) => e,
                }
            }
            Err(e) => {
                crate::diag_log::record("wifi_lockdown_fallback", &format!("failed: {e}"));
                e
            }
        }
    } else {
        crate::diag_log::record("wifi_lockdown_fallback", "skipped empty last_ip");
        "IP Wi-Fi belum terresolusi via mDNS".to_string()
    };

    let merged_err = format!("{path_a_err} | {path_b_err}");
    crate::diag_log::record("wifi_err", &format!("RemotePairing failed: {merged_err}"));
    Err(format_wifi_remote_pairing_error(&ip, Some(&merged_err), false))
}

async fn run_physical_tunnel_display_async(
    raw_tunnel: Box<dyn idevice::ReadWrite>,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    rsd_port: u16,
    raw_data_socket: Option<usize>,
    session_gen: u64,
    stop: Arc<AtomicBool>,
    mut rp_control: Option<tokio::net::TcpStream>,
    is_wifi_transport: bool,
    usb_provider: Option<UsbmuxdProvider>,
    gate_only: bool,
) -> Result<(), String> {
    let (router, udp_rx) =
        CdTunnelRouter::new_with_raw_socket(raw_tunnel, src_ip, dst_ip, rsd_port, raw_data_socket);

    // Keep RSD RemoteXPC alive for the entire mirroring session.
    let mut rsd_xpc = XpcH2Session::open(&router, router.rsd_port).await?;
    let rsd_uuid_bytes: [u8; 16] = [
        0x44, 0x96, 0xDB, 0x8D, 0x47, 0x80, 0x3F, 0xC8, 0xAE, 0xB9, 0xF2, 0xA9, 0x31, 0x9E, 0xB8,
        0x6A,
    ];
    let rsd_handshake = XpcVal::Dict(vec![
        ("MessageType".into(), XpcVal::Str("Handshake".into())),
        ("MessagingProtocolVersion".into(), XpcVal::Uint64(7)),
        ("UUID".into(), XpcVal::Uuid(rsd_uuid_bytes)),
        (
            "Properties".into(),
            XpcVal::Dict(vec![
                (
                    "RemoteXPCVersionFlags".into(),
                    XpcVal::Uint64(0x0100_0000_0000_0006),
                ),
                ("SensitivePropertiesVisible".into(), XpcVal::Bool(true)),
            ]),
        ),
        ("Services".into(), XpcVal::Dict(Vec::new())),
    ]);
    let mut peer_info = rsd_xpc
        .rpc_with_timeout(&rsd_handshake, false, Duration::from_secs(8))
        .await?;
    let stream_diag_cat = if is_wifi_transport { "wifi_rsd" } else { "usb_tunnel" };
    crate::diag_log::record(stream_diag_cat, "RSD handshake completed");
    let mut rsd_product_version = String::new();
    if let Some(props) = peer_info.dict_get("Properties") {
        let rsd_udid = props
            .dict_get("UniqueDeviceID")
            .and_then(XpcVal::as_str)
            .unwrap_or("");
        let rsd_name = props
            .dict_get("DeviceName")
            .and_then(XpcVal::as_str)
            .or_else(|| props.dict_get("BonjourHostName").and_then(XpcVal::as_str));
        let rsd_ptype = props
            .dict_get("ProductType")
            .and_then(XpcVal::as_str)
            .unwrap_or("");
        if let Some(pv) = props.dict_get("ProductVersion").and_then(XpcVal::as_str) {
            rsd_product_version = pv.to_string();
        }
        let rsd_model = crate::models::resolve_apple_model(rsd_ptype);
        let rsd_bt = props
            .dict_get("BluetoothAddress")
            .and_then(XpcVal::as_str);
        if !rsd_udid.is_empty() || rsd_name.is_some() || rsd_bt.is_some() {
            set_active_session_device_identity(rsd_udid, rsd_name, rsd_model, rsd_bt);
            if !rsd_udid.is_empty() {
                crate::wifi::update_device_identity_cache(rsd_udid, rsd_name, rsd_model, rsd_bt);
            }
        }
    }
    #[derive(Clone, Copy)]
    struct RsdServicePorts {
        disp: u16,
        indigo: u16,
        uhid: u16,
        pasteboard: u16,
        inst_proxy: u16,
        house_arrest: u16,
        afc: u16,
    }
    let extract_ports = |info: &XpcVal| -> RsdServicePorts {
        let svc_port = |svc: &str| -> u16 {
            info.dict_get("Services")
                .and_then(|s| s.dict_get(svc))
                .and_then(|d| d.dict_get("Port"))
                .and_then(XpcVal::as_u64)
                .unwrap_or(0) as u16
        };
        RsdServicePorts {
            disp: svc_port("com.apple.coredevice.displayservice"),
            indigo: svc_port("com.apple.coredevice.hid.indigo"),
            uhid: svc_port("com.apple.coredevice.hid.universalhidservice"),
            pasteboard: svc_port("com.apple.coredevice.pasteboardservice"),
            inst_proxy: svc_port("com.apple.mobile.installation_proxy.shim.remote"),
            house_arrest: svc_port("com.apple.mobile.house_arrest.shim.remote"),
            afc: svc_port("com.apple.afc.shim.remote"),
        }
    };
    let mut ports = extract_ports(&peer_info);
    let mut disp_port = ports.disp;
    let mut indigo_port = ports.indigo;
    let mut uhid_port = ports.uhid;
    let mut pasteboard_port = ports.pasteboard;

    // Tahap 251 Pilar 4: Auto-mount real DDI (Cryptex1 iOS 27+ / Personalized iOS 17–26) +
    // RSD reconnect (up to 3x @ 400 ms) whenever fresh-reboot iPhone omits DisplayService.
    if disp_port == 0 {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut rsd_hs = rsd_handshake_from_peer_info(&peer_info);
        let mut tunnel_provider = CdTunnelRsdProvider {
            router: router.clone(),
        };
        crate::link::ensure_ddi_with_rsd(
            &mut tunnel_provider,
            &mut rsd_hs,
            usb_provider.as_ref(),
            &rsd_product_version,
            |stage, pct, detail| {
                if !gate_only {
                    crate::mirror::update_stage_code(
                        session_gen,
                        stage.as_str(),
                        pct,
                        "Menyiapkan iPhone",
                        detail,
                    );
                }
            },
        )
        .await?;

        // Drop previous RSD connection and reconnect up to 3x @ 400 ms until DisplayService appears.
        drop(rsd_xpc);
        let mut refreshed_xpc: Option<XpcH2Session> = None;
        for attempt in 0..3u8 {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
            if !gate_only {
                crate::mirror::update_stage_code(
                    session_gen,
                    "reconnecting_rsd",
                    90u8.saturating_add(attempt * 3),
                    "Menyambung ulang layanan iPhone",
                    &format!(
                        "Menyambungkan ulang layanan tampilan iPhone ({}/3)...",
                        attempt + 1
                    ),
                );
            }
            if let Ok(Ok(mut next_xpc)) = tokio::time::timeout(
                Duration::from_secs(5),
                XpcH2Session::open(&router, router.rsd_port),
            )
            .await
            {
                if let Ok(next_info) = next_xpc
                    .rpc_with_timeout(&rsd_handshake, false, Duration::from_secs(5))
                    .await
                {
                    let next_ports = extract_ports(&next_info);
                    if next_ports.disp != 0 {
                        ports = next_ports;
                        disp_port = next_ports.disp;
                        indigo_port = next_ports.indigo;
                        uhid_port = next_ports.uhid;
                        pasteboard_port = next_ports.pasteboard;
                        peer_info = next_info;
                        refreshed_xpc = Some(next_xpc);
                        break;
                    }
                    refreshed_xpc = Some(next_xpc);
                }
            }
        }
        if let Some(xpc) = refreshed_xpc {
            rsd_xpc = xpc;
        } else {
            rsd_xpc = XpcH2Session::open(&router, router.rsd_port).await?;
        }
        let _ = &peer_info;
        if disp_port == 0 {
            if is_wifi_transport {
                return Err(crate::link::WIFI_DDI_POST_REBOOT_BILINGUAL.into());
            }
            return Err(
                "Developer Disk Image sudah terpasang, tetapi layanan DisplayService belum aktif. Buka kunci layar iPhone lalu coba lagi. / Developer Disk Image mounted, but DisplayService is not active yet. Unlock your iPhone and retry."
                    .into(),
            );
        }
    }

    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }

    if !gate_only {
        crate::diag_log::record(stream_diag_cat, &format!("DisplayService starting on port {disp_port}"));
        crate::mirror::update_stage_status(
            session_gen,
            3,
            "Preparing device",
            "Starting iPhone DisplayService stream...",
        );
    }

    let (disp_xpc, mut dev_id_str, mut rtcp_port, mut ours_ssrc, mut theirs_ssrc) =
        open_display_media_stream(&router, disp_port).await?;

    let active_gen = Arc::new(AtomicU64::new(session_gen));
    let tunnel_mode = Arc::new(AtomicU8::new(TUNNEL_MODE_DISPLAY));
    let (hid_tx, hid_rx) = mpsc::channel::<PhysicalHidEnvelope>();
    let hid_ready = indigo_port > 0 || uhid_port > 0;
    let _hid_guard = HidSlotGuard::acquire(hid_tx, hid_ready);
    let _handoff_guard = ActiveTunnelHandoffGuard::register(
        active_gen.clone(),
        stop.clone(),
        tunnel_mode.clone(),
        hid_ready,
        disp_port > 0,
        is_wifi_transport,
    );
    if gate_only {
        crate::mirror::set_hybrid_hid_available(session_gen, hid_ready);
    }
    if hid_ready {
        spawn_physical_hid_worker(
            router.clone(),
            indigo_port,
            uhid_port,
            active_gen.clone(),
            stop.clone(),
            hid_rx,
        );
    }
    let mut _pb_guard = PasteboardSlotGuard::empty();
    crate::diag_log::record("pasteboard", &format!("port={pasteboard_port}"));
    if pasteboard_port > 0 {
        let (pb_tx, pb_rx) = mpsc::channel::<PasteboardEnvelope>();
        _pb_guard.install(pb_tx);
        spawn_physical_pasteboard_worker(
            router.clone(),
            pasteboard_port,
            active_gen.clone(),
            stop.clone(),
            pb_rx,
        );
    }
    let mut _fx_guard = FileXferSlotGuard::empty();
    crate::diag_log::record(
        "file_xfer",
        &format!(
            "inst={} ha={} afc={}",
            ports.inst_proxy, ports.house_arrest, ports.afc
        ),
    );
    if ports.house_arrest > 0 || ports.afc > 0 {
        let (fx_tx, fx_rx) = mpsc::channel::<FileXferRequest>();
        _fx_guard.install(fx_tx);
        spawn_physical_file_xfer_worker(
            router.clone(),
            ports.inst_proxy,
            ports.house_arrest,
            ports.afc,
            active_gen.clone(),
            stop.clone(),
            fx_rx,
        );
    }

    if !gate_only {
        crate::mirror::update_stage_status(
            session_gen,
            4,
            "Starting stream",
            &format!(
                "Receiving H.265/HEVC video stream (RTCP port={rtcp_port}, ours=0x{ours_ssrc:08x}, theirs=0x{theirs_ssrc:08x})..."
            ),
        );
    }

    let mut picker = Picker::new();
    let mut depack = HevcDepacketizer::new();
    let mut au = Vec::new();
    let mut codec_ready = false;
    let mut last_applied_sps: Option<Vec<u8>> = None;
    let mut sent_first_key = false;
    let mut fir_seq = 1u8;
    let mut highest_seq = 0u32;
    let mut last_sr_ntp_mid = 0u32;
    let mut last_sr_recv_at: Option<Instant> = None;
    let mut last_pkt_at = Instant::now();
    let mut last_any_tunnel_rx_at = Instant::now();
    let mut last_rtcp_at = Instant::now();
    let mut last_pli_at = Instant::now() - Duration::from_secs(1);
    let mut last_ctrl_drain_at = Instant::now();
    let mut soft_pli_sent_for_silence = false;
    let mut disp_xpc_opt = Some(disp_xpc);
    let mut rsd_xpc_opt = Some(rsd_xpc);
    let mut prev_pkt_seq: Option<u16> = None;
    let mut fu_in_progress = false;
    let mut au_in_progress = false;
    let mut last_gap_pli_at = Instant::now() - Duration::from_secs(5);
    let stream_started_at = Instant::now();
    let mut video_frames_count: u64 = 0;
    let mut rtcp_sr_count: u64 = 0;

    // Tahap 243 ROOT-CAUSE FIX (Xcode / Golden v4.0.0 Byte-Exact RTCP RR + Empty-CNAME SDES):
    // Apple AVConference enables `RTCPTimeoutEnabled=True, RTCPTimeoutInterval=20s` and negotiates
    // `allowRTCPFB=0`. Previously, appending unnegotiated Google REMB (`PT=206 FMT=15`) and/or a
    // mismatched fallback `ours_ssrc` (`0x41424344` when negative Int64 failed `as_u64()`) caused
    // iOS 27.2 AVConference to reject every RR and kill the video stream at EXACTLY t = 20.0 s!
    // Sending exact 44-byte `RR (PT=201, LSR/DLSR) + SDES (PT=202, empty CNAME "")` with lossless
    // `RemoteSSRC` satisfies AVConference's RTCP keepalive watchdog indefinitely.
    let send_rtcp_rr_xcode = |router_ref: &CdTunnelRouter,
                              rtcp_p: u16,
                              ours: u32,
                              theirs: u32,
                              ext_seq: u32,
                              sr_mid: u32,
                              sr_at: Option<Instant>| {
        if rtcp_p == 0 || theirs == 0 || ours == 0 {
            return;
        }
        let dlsr = sr_at
            .map(|t| (t.elapsed().as_secs_f64() * 65536.0).min(u32::MAX as f64) as u32)
            .unwrap_or(0);
        let block = ReportBlock {
            source_ssrc: theirs,
            fraction_lost: 0,
            cumulative_lost: 0,
            highest_seq: ext_seq,
            jitter: 0,
            lsr: sr_mid,
            dlsr,
        };
        let pkt = build_rtcp_rr_sdes_remb(ours, block, "", 0);
        router_ref.send_udp(RECEIVER_VIDEO_PORT, rtcp_p, &pkt);
        if sr_mid != 0 {
            RTCP_RR_WITH_LSR_SENT.fetch_add(1, Ordering::SeqCst);
        }
        RTCP_BW_FEEDBACK_SENT.fetch_add(1, Ordering::SeqCst);
    };

    while !stop.load(Ordering::Relaxed) && tunnel_gen_matches(&active_gen) {
        let cur_mode = tunnel_mode.load(Ordering::Acquire);
        if cur_mode == TUNNEL_MODE_AIRPLAY_HID {
            if disp_xpc_opt.is_some() {
                stop_display_media_stream(&mut disp_xpc_opt, &dev_id_str).await;
                au.clear();
                picker = Picker::new();
                depack = HevcDepacketizer::new();
                codec_ready = false;
                last_applied_sps = None;
                sent_first_key = false;
                let g_now = active_gen.load(Ordering::Acquire);
                if g_now != u64::MAX {
                    crate::mirror::set_hybrid_hid_available(g_now, hid_ready);
                }
                crate::diag_log::record("airplay_hid", "zero_teardown_tunnel_reused_from_coredevice");
            }
            while udp_rx.try_recv().is_ok() {}
            if router.stop_pump.load(Ordering::Relaxed) {
                let g_now = active_gen.load(Ordering::Acquire);
                if g_now != u64::MAX {
                    crate::mirror::set_hybrid_hid_available(g_now, false);
                }
                return Ok(());
            }
            if let Some(ref mut rx_s) = rsd_xpc_opt {
                if rx_s.drain_incoming_h2_nonblocking().is_err() {
                    rsd_xpc_opt = None;
                }
            }
            if let Some(ref mut ctrl) = rp_control {
                if crate::rp_wifi_tls::drain_rp_control_nonblocking(ctrl).is_err() {
                    let g_now = active_gen.load(Ordering::Acquire);
                    if g_now != u64::MAX {
                        crate::mirror::set_hybrid_hid_available(g_now, false);
                    }
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        }
        if cur_mode == TUNNEL_MODE_RESUME_DISPLAY {
            tunnel_mode.store(TUNNEL_MODE_DISPLAY, Ordering::SeqCst);
            while udp_rx.try_recv().is_ok() {}
            match open_display_media_stream(&router, disp_port).await {
                Ok((dx, new_dev, new_rtcp, new_ours, new_theirs)) => {
                    disp_xpc_opt = Some(dx);
                    dev_id_str = new_dev;
                    rtcp_port = new_rtcp;
                    ours_ssrc = new_ours;
                    theirs_ssrc = new_theirs;
                    picker = Picker::new();
                    depack = HevcDepacketizer::new();
                    au.clear();
                    codec_ready = false;
                    last_applied_sps = None;
                    sent_first_key = false;
                    fir_seq = 1;
                    highest_seq = 0;
                    last_sr_ntp_mid = 0;
                    last_sr_recv_at = None;
                    prev_pkt_seq = None;
                    fu_in_progress = false;
                    au_in_progress = false;
                    soft_pli_sent_for_silence = false;
                    last_pkt_at = Instant::now();
                    last_any_tunnel_rx_at = Instant::now();
                    last_rtcp_at = Instant::now();
                    last_pli_at = Instant::now() - Duration::from_secs(1);
                    crate::diag_log::record("auto_resume", "zero_teardown_display_resumed_in_place");
                }
                Err(e) => {
                    crate::diag_log::record("auto_resume", &format!("resume_err={e}"));
                    return Err(e);
                }
            }
        }
        let cur_gen = active_gen.load(Ordering::Acquire);
        if cur_gen == u64::MAX {
            tokio::time::sleep(Duration::from_millis(2)).await;
            continue;
        }
        match udp_rx.recv_timeout(Duration::from_millis(40)) {
            Ok((sport, dport, data)) => {
                if dport != RECEIVER_VIDEO_PORT {
                    continue;
                }
                if rtcp_port == 0 && sport != 0 {
                    rtcp_port = sport;
                }
                if is_rtcp(&data) {
                    // Tahap 244 Pilar 2: Any incoming RTCP packet (especially RFC 3550 SR PT=200
                    // sent every ~1 s on static screens like Apple Notes) proves the tunnel is 100% ALIVE!
                    last_any_tunnel_rx_at = Instant::now();
                    // Parse incoming RFC 3550 Sender Report (PT=200) -> extract LSR and echo
                    // exact Xcode 44-byte RR (LSR + DLSR ≈ 0) + empty-CNAME SDES immediately!
                    if let Some((sr_ssrc, ntp_mid)) = parse_rtcp_sender_report(&data) {
                        last_sr_ntp_mid = ntp_mid;
                        last_sr_recv_at = Some(Instant::now());
                        if sport != 0 && rtcp_port == 0 {
                            rtcp_port = sport;
                        }
                        if theirs_ssrc == 0 && sr_ssrc != 0 {
                            theirs_ssrc = sr_ssrc;
                        }
                        rtcp_sr_count = rtcp_sr_count.saturating_add(1);
                        RTCP_SR_RECEIVED.fetch_add(1, Ordering::SeqCst);
                        let media = picker.main.unwrap_or(theirs_ssrc);
                        send_rtcp_rr_xcode(
                            &router,
                            rtcp_port,
                            ours_ssrc,
                            media,
                            highest_seq,
                            last_sr_ntp_mid,
                            last_sr_recv_at,
                        );
                        last_rtcp_at = Instant::now();
                    }
                    continue;
                }
                let Some(pkt) = RtpPacket::parse(&data) else {
                    continue;
                };
                last_pkt_at = Instant::now();
                last_any_tunnel_rx_at = Instant::now();
                // Tahap 255 Pilar 2: Absolute `gate_only` isolation! If any RTP video packet arrives
                // while running as a Hybrid HID gate, perform silent drain-only - NEVER request PLI,
                // NEVER update CodecHeader (would overwrite AirPlay `avc1` -> `hev1`!), and NEVER
                // push frames into `LIVE_BROADCAST`.
                if gate_only {
                    continue;
                }
                soft_pli_sent_for_silence = false;
                if theirs_ssrc == 0 {
                    theirs_ssrc = pkt.ssrc;
                }
                if picker.main == Some(pkt.ssrc) {
                    highest_seq = extend_seq(highest_seq, pkt.sequence_number);
                    if let Some(prev_s) = prev_pkt_seq {
                        let forward_gap = pkt.sequence_number.wrapping_sub(prev_s);
                        // Record non-PII RTP sequence gap; request PLI ONLY if an in-flight FU/AU
                        // assembly was actually interrupted or >=3 packets were lost (1.5s cooldown)
                        // so benign 2-step gaps never spike IDR keyframes & crush Wi-Fi ABR QP!
                        if forward_gap > 1 && forward_gap < 500 {
                            crate::mirror::record_hevc_rtp_seq_gap();
                            if (fu_in_progress || au_in_progress || forward_gap >= 3)
                                && last_gap_pli_at.elapsed() >= Duration::from_millis(800)
                            {
                                fu_in_progress = false;
                                last_gap_pli_at = Instant::now();
                                crate::mirror::request_live_pli();
                            }
                        }
                    }
                    prev_pkt_seq = Some(pkt.sequence_number);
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
                    depack = HevcDepacketizer::new();
                    au.clear();
                    fu_in_progress = false;
                    au_in_progress = false;
                    theirs_ssrc = pkt.ssrc;
                }

                for (seq, ts, payload, marker) in packets {
                    if payload.len() >= 3 && ((payload[0] >> 1) & 0x3F) == 49 {
                        let fu_hdr = payload[2];
                        if (fu_hdr & 0x80) != 0 {
                            fu_in_progress = true;
                        } else if (fu_hdr & 0x40) != 0 {
                            fu_in_progress = false;
                        }
                    }
                    depack.push_rtp(seq, ts, &payload);
                    let chunk = depack.take_output();
                    if !chunk.is_empty() {
                        au.extend_from_slice(&chunk);
                    }
                    if marker {
                        fu_in_progress = false;
                        au_in_progress = false;
                    } else {
                        au_in_progress = true;
                    }
                    if marker && !au.is_empty() {
                        let complete_au = std::mem::take(&mut au);
                        let sps_changed = depack.sps.as_deref() != last_applied_sps.as_deref();
                        if !codec_ready || sps_changed {
                            if let (Some(vps), Some(sps), Some(pps)) =
                                (depack.vps.as_deref(), depack.sps.as_deref(), depack.pps.as_deref())
                            {
                                let codec_str = hevc_codec_string_from_sps(sps)
                                    .unwrap_or_else(|| "hev1.1.6.L150.B0".to_string());
                                let hvcc = build_hvcc_record(vps, sps, pps);
                                let (cw, ch, trim) = parse_hevc_sps_dimensions_and_trim(sps)
                                    .unwrap_or((1216, 2656, FrameTrim::zero()));
                                crate::mirror::update_live_codec_from_sps_with_trim(
                                    cur_gen,
                                    &codec_str,
                                    hvcc.as_deref(),
                                    cw,
                                    ch,
                                    Some(trim),
                                );
                                last_applied_sps = Some(sps.to_vec());
                                codec_ready = true;
                            }
                        }

                        let nalus = split_annexb_nalus(&complete_au);
                        let has_key = nalus.iter().any(|n| {
                            !n.is_empty() && matches!((n[0] >> 1) & 0x3F, 16..=21)
                        });
                        // Ensure every HEVC keyframe carries inline VPS/SPS/PPS so a freshly flushed
                        // hardware MFT decodes recovery keyframes immediately on the first try.
                        let complete_au = if has_key {
                            let has_vps = nalus.iter().any(|n| !n.is_empty() && ((n[0] >> 1) & 0x3F) == 32);
                            let has_sps = nalus.iter().any(|n| !n.is_empty() && ((n[0] >> 1) & 0x3F) == 33);
                            let has_pps = nalus.iter().any(|n| !n.is_empty() && ((n[0] >> 1) & 0x3F) == 34);
                            if !(has_vps && has_sps && has_pps) {
                                if let (Some(vps), Some(sps), Some(pps)) = (
                                    depack.vps.as_deref(),
                                    depack.sps.as_deref(),
                                    depack.pps.as_deref(),
                                ) {
                                    let mut prefixed = Vec::with_capacity(
                                        12 + vps.len() + sps.len() + pps.len() + complete_au.len(),
                                    );
                                    if !has_vps {
                                        prefixed.extend_from_slice(&[0, 0, 0, 1]);
                                        prefixed.extend_from_slice(vps);
                                    }
                                    if !has_sps {
                                        prefixed.extend_from_slice(&[0, 0, 0, 1]);
                                        prefixed.extend_from_slice(sps);
                                    }
                                    if !has_pps {
                                        prefixed.extend_from_slice(&[0, 0, 0, 1]);
                                        prefixed.extend_from_slice(pps);
                                    }
                                    prefixed.extend_from_slice(&complete_au);
                                    prefixed
                                } else {
                                    complete_au
                                }
                            } else {
                                complete_au
                            }
                        } else {
                            complete_au
                        };
                        if codec_ready && (sent_first_key || has_key) {
                            if !sent_first_key {
                                set_last_disconnect_reason(None);
                                // Tahap 249 Pilar 2: On Wi-Fi cold-start first IDR, immediately send 1x exact
                                // 44-byte Xcode RTCP RR+SDES (ZERO REMB/RCTL) so AVConference ramps cleanly.
                                if is_wifi_transport && rtcp_port != 0 {
                                    let media = picker.main.unwrap_or(theirs_ssrc);
                                    send_rtcp_rr_xcode(
                                        &router,
                                        rtcp_port,
                                        ours_ssrc,
                                        media,
                                        highest_seq,
                                        last_sr_ntp_mid,
                                        last_sr_recv_at,
                                    );
                                    last_rtcp_at = Instant::now();
                                }
                            }
                            sent_first_key = true;
                            video_frames_count = video_frames_count.saturating_add(1);
                            if !gate_only {
                                crate::mirror::global_on_physical_video_frame_for_gen(
                                    cur_gen,
                                    complete_au,
                                    has_key,
                                );
                            }
                            if has_key {
                                crate::mirror::clear_live_pli_request();
                            }
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                crate::rp_wifi_tls::mark_wifi_session_ended();
                if stop.load(Ordering::Relaxed) || !tunnel_gen_matches(&active_gen) {
                    return Ok(());
                }
                let cause = router
                    .exit_reason()
                    .unwrap_or_else(|| "CDTunnel router disconnected unexpectedly".to_string());
                let disc_cat = if is_wifi_transport { "wifi_stream" } else { "usb_stream" };
                crate::diag_log::record(
                    disc_cat,
                    &format!(
                        "tunnel_disconnected cause={cause} frames={video_frames_count} rtcp={rtcp_sr_count} elapsed_ms={}",
                        stream_started_at.elapsed().as_millis()
                    ),
                );
                set_last_disconnect_reason(Some(cause.clone()));
                return Err(cause);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }

        // Tahap 243 Pilar 1 (1:1 ZenLink Parity): Passive drain-only every <= 80 ms on display_xpc,
        // rsd_xpc, and RPPairing control TCP to answer every iOS TCP ACK / HTTP/2 PING ACK /
        // WINDOW_UPDATE without sending unsolicited PINGs that upset iOS 27.2 DisplayService!
        if last_ctrl_drain_at.elapsed() >= Duration::from_millis(80) {
            last_ctrl_drain_at = Instant::now();
            if let Some(ref mut dx) = disp_xpc_opt {
                if dx.drain_incoming_h2_nonblocking().is_err() {
                    disp_xpc_opt = None;
                }
            }
            if let Some(ref mut rx_s) = rsd_xpc_opt {
                if rx_s.drain_incoming_h2_nonblocking().is_err() {
                    rsd_xpc_opt = None;
                }
            }
            if let Some(ref mut ctrl) = rp_control {
                let _ = crate::rp_wifi_tls::drain_rp_control_nonblocking(ctrl);
            }
        }

        // Tahap 243: Exact 44-byte Xcode RTCP RR (LSR/DLSR, 0% loss) + empty-CNAME SDES every 1000 ms
        // (matching `screen_stream.py` 1:1 - zero unnegotiated REMB/RCTL packets!).
        if rtcp_port > 0 && last_rtcp_at.elapsed() >= Duration::from_millis(1000) {
            last_rtcp_at = Instant::now();
            let media = picker.main.unwrap_or(theirs_ssrc);
            send_rtcp_rr_xcode(
                &router,
                rtcp_port,
                ours_ssrc,
                media,
                highest_seq,
                last_sr_ntp_mid,
                last_sr_recv_at,
            );
        }

        // Tahap 244 Pilar 2 - RTCP SR Liveness Guard for Static Screens (e.g. Apple Notes):
        // Separate RTP video silence (normal when iOS H.265 VFR pauses on a static screen while
        // RTCP SR keeps arriving every ~1 s) from true total tunnel silence (RTP + RTCP SR dead >= 12 s).
        let last_hid_ms = LAST_HID_TX_EPOCH_MS.load(Ordering::Relaxed);
        let since_last_hid = if last_hid_ms > 0 {
            Some(Duration::from_millis(
                now_epoch_ms_u64().saturating_sub(last_hid_ms),
            ))
        } else {
            None
        };
        let liveness = evaluate_stream_liveness_for_mode(
            last_pkt_at.elapsed(),
            last_any_tunnel_rx_at.elapsed(),
            since_last_hid,
            crate::hid::is_device_intentionally_locked(),
            sent_first_key,
            soft_pli_sent_for_silence,
            gate_only,
        );
        let need_soft_recovery_pli = liveness == StreamLivenessAction::SendSoftPli;

        // Tahap 241/244: Match ZenLink clean PLI policy - send PLI ONLY at startup (!sent_first_key),
        // genuine loss/rotation/wake request, or post-HID silent refresh (never unsolicited periodic PLI!).
        // In Hybrid `gate_only` mode (iOS 17.4–26.x), DisplayService carries 0 video frames so skip PLI.
        let urgent_cooldown = if sent_first_key {
            Duration::from_millis(450)
        } else {
            Duration::from_millis(200)
        };
        let need_urgent = !gate_only
            && (((!sent_first_key || crate::mirror::is_live_pli_requested())
                && last_pli_at.elapsed() >= urgent_cooldown)
                || need_soft_recovery_pli);
        if rtcp_port > 0 && theirs_ssrc != 0 && need_urgent {
            if need_soft_recovery_pli {
                soft_pli_sent_for_silence = true;
            }
            last_pli_at = Instant::now();
            crate::mirror::clear_live_pli_request();
            crate::mirror::record_live_pli_sent();
            let media = picker.main.unwrap_or(theirs_ssrc);
            let dlsr = last_sr_recv_at
                .map(|t| (t.elapsed().as_secs_f64() * 65536.0).min(u32::MAX as f64) as u32)
                .unwrap_or(0);
            let block = ReportBlock {
                source_ssrc: media,
                fraction_lost: 0,
                cumulative_lost: 0,
                highest_seq,
                jitter: 0,
                lsr: last_sr_ntp_mid,
                dlsr,
            };
            let pli = build_keyframe_request(ours_ssrc, "", media, &[block], fir_seq);
            fir_seq = fir_seq.wrapping_add(1);
            router.send_udp(RECEIVER_VIDEO_PORT, rtcp_port, &pli);
        }

        if liveness == StreamLivenessAction::HardReconnect {
            crate::rp_wifi_tls::mark_wifi_session_ended();
            let reason = if let Some(cause) = router.exit_reason() {
                format!("Tunnel RX silence 12s ({cause})")
            } else {
                "Koneksi tunnel iPhone terhenti selama 12 detik (tidak ada RTP/RTCP).".to_string()
            };
            let disc_cat = if is_wifi_transport { "wifi_stream" } else { "usb_stream" };
            crate::diag_log::record(
                disc_cat,
                &format!(
                    "rx_silence_12s cause={reason} frames={video_frames_count} rtcp={rtcp_sr_count} elapsed_ms={}",
                    stream_started_at.elapsed().as_millis()
                ),
            );
            set_last_disconnect_reason(Some(reason.clone()));
            return Err(reason);
        }
    }

    // Tahap 250 Pilar 2: Gracefully stop CoreDevice DisplayService with bounded <= 120 ms best-effort
    // timeout (non-blocking) and explicitly drop XPC, RPPairing control TCP, and CDTunnel router so
    // `remoted`/`dtremotedisplayd` release the session immediately for fast back-to-back reconnects.
    stop_display_media_stream(&mut disp_xpc_opt, &dev_id_str).await;
    drop(rsd_xpc_opt);
    drop(rp_control);
    drop(router);
    crate::rp_wifi_tls::mark_wifi_session_ended();
    Ok(())
}

async fn open_display_media_stream(
    router: &Arc<CdTunnelRouter>,
    disp_port: u16,
) -> Result<(XpcH2Session, String, u16, u32, u32), String> {
    let mut disp_xpc = XpcH2Session::open(router, disp_port).await?;
    let (_, dev_id_str) = new_random_uuid_bytes_and_str();
    let (_, inv_id_str) = new_random_uuid_bytes_and_str();
    let (_, call_uuid_str) = new_random_uuid_bytes_and_str();
    let (sess_uuid_bytes, _) = new_random_uuid_bytes_and_str();
    let (offer_bplist, offer_session_id) = build_video_offer_bplist(&call_uuid_str);

    let start_req = XpcVal::Dict(vec![
        (
            "CoreDevice.CoreDeviceDDIProtocolVersion".into(),
            XpcVal::Int64(2),
        ),
        (
            "CoreDevice.coreDeviceVersion".into(),
            XpcVal::Dict(vec![
                (
                    "components".into(),
                    XpcVal::Array(vec![XpcVal::Uint64(629), XpcVal::Uint64(3)]),
                ),
                ("originalComponentsCount".into(), XpcVal::Int64(2)),
                ("stringValue".into(), XpcVal::Str("629.3".into())),
            ]),
        ),
        ("CoreDevice.deviceIdentifier".into(), XpcVal::Str(dev_id_str.clone())),
        (
            "CoreDevice.featureIdentifier".into(),
            XpcVal::Str("com.apple.coredevice.feature.startmediastream".into()),
        ),
        ("CoreDevice.action".into(), XpcVal::Dict(Vec::new())),
        (
            "CoreDevice.actionIdentifier".into(),
            XpcVal::Str("com.apple.coredevice.action.mediastreamstart".into()),
        ),
        (
            "CoreDevice.input".into(),
            XpcVal::Dict(vec![
                ("clientSupportedFeatures".into(), XpcVal::Uint64(140)),
                ("direction".into(), XpcVal::Str("output".into())),
                ("negotiatorOffer".into(), XpcVal::Data(offer_bplist)),
                (
                    "options".into(),
                    XpcVal::Dict(vec![
                        (
                            "AVCMediaStreamNegotiatorAccessNetworkType".into(),
                            XpcVal::Dict(vec![("int".into(), XpcVal::Int64(1))]),
                        ),
                        (
                            "AVCMediaStreamNegotiatorTransportProtocolType".into(),
                            XpcVal::Dict(vec![("int".into(), XpcVal::Int64(2))]),
                        ),
                        (
                            "CoreDeviceVideoDisplayMode".into(),
                            XpcVal::Dict(vec![("string".into(), XpcVal::Str("DisplayByID".into()))]),
                        ),
                        (
                            "VideoStreamForDisplayID".into(),
                            XpcVal::Dict(vec![("int".into(), XpcVal::Int64(1))]),
                        ),
                        (
                            "avcMediaStreamOptionClientSessionID".into(),
                            XpcVal::Dict(vec![("uuid".into(), XpcVal::Uuid(sess_uuid_bytes))]),
                        ),
                    ]),
                ),
                ("receiverIP".into(), XpcVal::Str(router.src_str.clone())),
                ("receiverPort".into(), XpcVal::Uint64(u64::from(RECEIVER_VIDEO_PORT))),
                ("senderIP".into(), XpcVal::Str(router.dst_str.clone())),
                ("timeout".into(), XpcVal::Uint64(20)),
                ("type".into(), XpcVal::Str("video".into())),
            ]),
        ),
        ("CoreDevice.invocationIdentifier".into(), XpcVal::Str(inv_id_str)),
    ]);

    let ans = disp_xpc
        .rpc_with_timeout(&start_req, true, Duration::from_secs(12))
        .await?;
    crate::diag_log::record("usb_tunnel", "DisplayService startmediastream reply OK");
    if let Some(err_obj) = ans.dict_get("CoreDevice.error") {
        let code = err_obj.dict_get("code").and_then(XpcVal::as_u32_lossless);
        let msg = err_obj
            .dict_get("userInfo")
            .and_then(|u| u.dict_get("NSLocalizedDescription"))
            .and_then(XpcVal::as_str)
            .unwrap_or("DisplayService startmediastream was rejected by the device");
        return Err(translate_coredevice_display_error(code, msg));
    }
    let (rtcp_port, ours_ssrc, theirs_ssrc) =
        extract_rtcp_from_xpc_answer_with_default(&ans, offer_session_id);
    Ok((disp_xpc, dev_id_str, rtcp_port, ours_ssrc, theirs_ssrc))
}

async fn stop_display_media_stream(disp_xpc_opt: &mut Option<XpcH2Session>, dev_id_str: &str) {
    if let Some(mut disp_xpc) = disp_xpc_opt.take() {
        let (_, stop_inv) = new_random_uuid_bytes_and_str();
        let stop_req = XpcVal::Dict(vec![
            (
                "CoreDevice.CoreDeviceDDIProtocolVersion".into(),
                XpcVal::Int64(2),
            ),
            (
                "CoreDevice.coreDeviceVersion".into(),
                XpcVal::Dict(vec![
                    (
                        "components".into(),
                        XpcVal::Array(vec![XpcVal::Uint64(629), XpcVal::Uint64(3)]),
                    ),
                    ("originalComponentsCount".into(), XpcVal::Int64(2)),
                    ("stringValue".into(), XpcVal::Str("629.3".into())),
                ]),
            ),
            ("CoreDevice.deviceIdentifier".into(), XpcVal::Str(dev_id_str.to_string())),
            (
                "CoreDevice.featureIdentifier".into(),
                XpcVal::Str("com.apple.coredevice.feature.stopmediastream".into()),
            ),
            ("CoreDevice.action".into(), XpcVal::Dict(Vec::new())),
            (
                "CoreDevice.actionIdentifier".into(),
                XpcVal::Str("com.apple.coredevice.action.mediastreamstop".into()),
            ),
            (
                "CoreDevice.input".into(),
                XpcVal::Dict(vec![("stopAll".into(), XpcVal::Bool(true))]),
            ),
            ("CoreDevice.invocationIdentifier".into(), XpcVal::Str(stop_inv)),
        ]);
        disp_xpc.conn.read_timeout = Duration::from_millis(120);
        let _ = tokio::time::timeout(Duration::from_millis(120), disp_xpc.rpc(&stop_req, true)).await;
        drop(disp_xpc);
    }
}

/// Sleeps up to `total_ms` in 40 ms slices, returning `false` immediately (< 100 ms) if user stops mirroring.
fn sleep_interruptible(stop: &AtomicBool, session_gen: u64, total_ms: u64) -> bool {
    let start = Instant::now();
    let target = Duration::from_millis(total_ms);
    while start.elapsed() < target {
        if stop.load(Ordering::Relaxed)
            || crate::mirror::current_live_session_gen() != session_gen
        {
            return false;
        }
        let rem = target.saturating_sub(start.elapsed());
        std::thread::sleep(rem.min(Duration::from_millis(40)));
    }
    !stop.load(Ordering::Relaxed) && crate::mirror::current_live_session_gen() == session_gen
}

/// Preserves the true `attempt=0` disconnect cause when auto-retries fail after active frames,
/// ensuring later retry failures (e.g. `usbmuxd` device gone) never overwrite the root cause.
pub fn compose_preserved_stream_disconnect_error(
    initial_err: Option<&str>,
    last_err: &str,
    had_frames: bool,
) -> String {
    let clean_last = crate::diag_log::sanitize_ui_no_raw_udid(last_err.trim());
    if had_frames {
        if let Some(init) = initial_err.map(str::trim).filter(|s| !s.is_empty()) {
            let clean_init = crate::diag_log::sanitize_ui_no_raw_udid(init);
            if !clean_init.is_empty() && clean_init != clean_last {
                return format!("{clean_init} (Sambung ulang gagal: {clean_last})");
            }
            if !clean_init.is_empty() {
                return clean_init;
            }
        }
    }
    clean_last
}

pub fn spawn_physical_usb_display_worker(
    udid: String,
    session_gen: u64,
    stop: Arc<AtomicBool>,
) {
    let worker_guard = crate::mirror::PhysicalWorkerExitGuard::enter();
    let _ = std::thread::Builder::new()
        .name("iphone-physical-stream".into())
        .spawn(move || {
            let _worker_guard = worker_guard;
            let mut initial_err: Option<String> = None;
            let mut last_err = String::new();
            let mut had_frames_ever = false;
            for attempt in 0..=3u32 {
                if stop.load(Ordering::Relaxed)
                    || crate::mirror::current_live_session_gen() != session_gen
                {
                    return;
                }
                let res = runtime().block_on(run_physical_usb_display_async(
                    udid.clone(),
                    session_gen,
                    stop.clone(),
                ));
                if stop.load(Ordering::Relaxed)
                    || crate::mirror::current_live_session_gen() != session_gen
                {
                    return;
                }
                match res {
                    Ok(()) => return,
                    Err(err_msg) => {
                        let had_frames = crate::mirror::has_ever_received_frame_for_session(session_gen);
                        had_frames_ever |= had_frames;
                        if attempt == 0 && initial_err.is_none() {
                            initial_err = Some(err_msg.clone());
                            crate::diag_log::record(
                                "usb_stream",
                                &format!("attempt=0 error={err_msg} had_frames={had_frames}"),
                            );
                        } else {
                            crate::diag_log::record(
                                "usb_retry",
                                &format!("attempt={attempt} error={err_msg} had_frames={had_frames}"),
                            );
                        }
                        last_err = err_msg.clone();
                        let preserved_now = compose_preserved_stream_disconnect_error(
                            initial_err.as_deref(),
                            &last_err,
                            had_frames_ever,
                        );
                        set_last_disconnect_reason(Some(preserved_now));
                        let max_retries = if had_frames { 3 } else { 1 };
                        if attempt < max_retries {
                            if had_frames {
                                AUTO_RECONNECT_COUNT.fetch_add(1, Ordering::SeqCst);
                                crate::mirror::set_reconnecting_state(
                                    session_gen,
                                    true,
                                    attempt + 1,
                                    &err_msg,
                                );
                            }
                            if !sleep_interruptible(&stop, session_gen, 250) {
                                return;
                            }
                            crate::mirror::request_live_pli();
                            continue;
                        }
                        break;
                    }
                }
            }
            if !stop.load(Ordering::Relaxed)
                && crate::mirror::current_live_session_gen() == session_gen
            {
                let final_err = compose_preserved_stream_disconnect_error(
                    initial_err.as_deref(),
                    &last_err,
                    had_frames_ever,
                );
                set_last_disconnect_reason(Some(final_err.clone()));
                crate::mirror::global_on_physical_stream_error(session_gen, &final_err);
            }
        });
}

pub fn spawn_physical_wifi_display_worker(
    udid: String,
    ip: String,
    session_gen: u64,
    stop: Arc<AtomicBool>,
) {
    let worker_guard = crate::mirror::PhysicalWorkerExitGuard::enter();
    let _ = std::thread::Builder::new()
        .name("iphone-wifi-stream".into())
        .spawn(move || {
            let _worker_guard = worker_guard;
            let mut initial_err: Option<String> = None;
            let mut last_err = String::new();
            let mut had_frames_ever = false;
            for attempt in 0..=5u32 {
                if stop.load(Ordering::Relaxed)
                    || crate::mirror::current_live_session_gen() != session_gen
                {
                    return;
                }
                let res = runtime().block_on(run_physical_wifi_display_async(
                    udid.clone(),
                    ip.clone(),
                    session_gen,
                    stop.clone(),
                ));
                if stop.load(Ordering::Relaxed)
                    || crate::mirror::current_live_session_gen() != session_gen
                {
                    return;
                }
                match res {
                    Ok(()) => return,
                    Err(err_msg) => {
                        let had_frames = crate::mirror::has_ever_received_frame_for_session(session_gen);
                        had_frames_ever |= had_frames;
                        if attempt == 0 && initial_err.is_none() {
                            initial_err = Some(err_msg.clone());
                            crate::diag_log::record(
                                "wifi_stream",
                                &format!("attempt=0 error={err_msg} had_frames={had_frames}"),
                            );
                        } else {
                            crate::diag_log::record(
                                "wifi_retry",
                                &format!("attempt={attempt} error={err_msg} had_frames={had_frames}"),
                            );
                        }
                        last_err = err_msg.clone();
                        let preserved_now = compose_preserved_stream_disconnect_error(
                            initial_err.as_deref(),
                            &last_err,
                            had_frames_ever,
                        );
                        set_last_disconnect_reason(Some(preserved_now));
                        // Allow 1 automatic cold-start retry when iOS `remoted` drops on first wake,
                        // and up to 5 transparent fast reconnects once streaming (survives brief Wi-Fi blips).
                        let max_retries = if had_frames { 5 } else { 1 };
                        if attempt < max_retries {
                            if had_frames {
                                AUTO_RECONNECT_COUNT.fetch_add(1, Ordering::SeqCst);
                                crate::mirror::set_reconnecting_state(
                                    session_gen,
                                    true,
                                    attempt + 1,
                                    &err_msg,
                                );
                            } else {
                                crate::mirror::update_stage_status(
                                    session_gen,
                                    2,
                                    "Connecting Wi-Fi",
                                    "Retrying Wi-Fi DisplayService connection...",
                                );
                            }
                            let retry_delay_ms = match attempt {
                                0 => 120,
                                1 => 220,
                                2 => 380,
                                3 => 600,
                                _ => 900,
                            };
                            if !sleep_interruptible(&stop, session_gen, retry_delay_ms) {
                                return;
                            }
                            crate::mirror::request_live_pli();
                            continue;
                        }
                        break;
                    }
                }
            }
            if !stop.load(Ordering::Relaxed)
                && crate::mirror::current_live_session_gen() == session_gen
            {
                let final_err = compose_preserved_stream_disconnect_error(
                    initial_err.as_deref(),
                    &last_err,
                    had_frames_ever,
                );
                set_last_disconnect_reason(Some(final_err.clone()));
                crate::mirror::global_on_physical_stream_error(session_gen, &final_err);
            }
        });
}

/// Opens a CoreDevice tunnel (`Wi-Fi RemotePairing TLS-PSK` or `USB CoreDeviceProxy`) for
/// HID (`UniversalHIDService` + `Indigo`), Pasteboard, and File Transfer ONLY - NEVER calling
/// `DisplayService startmediastream`. This allows AirPlay / Webcam Mode to keep the iPhone
/// Camera unlocked and avoid H.264/HEVC encoder contention while enabling Windows touch/mouse/keyboard
/// control whenever iOS accepts `UniversalHIDService` without `DisplayService`.
async fn run_physical_hid_only_session_async(
    udid: String,
    ip: String,
    is_wifi_transport: bool,
    session_gen: u64,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    let (raw_tunnel, src_ip, dst_ip, rsd_port, raw_data_socket, mut rp_control): (
        Box<dyn idevice::ReadWrite>,
        Ipv6Addr,
        Ipv6Addr,
        u16,
        Option<usize>,
        Option<tokio::net::TcpStream>,
    ) = if is_wifi_transport {
        match crate::rp_wifi_tls::connect_real_apple_rp_wifi_tunnel(&udid, &ip).await {
            Ok(raw_rp) => (
                raw_rp.stream,
                raw_rp.client_ip,
                raw_rp.server_ip,
                raw_rp.rsd_port,
                raw_rp.raw_data_socket,
                Some(raw_rp.control),
            ),
            Err(e) if !ip.trim().is_empty() => {
                let (t, s, d, p, raw_s) = run_physical_wifi_lockdown_proxy(&udid, &ip)
                    .await
                    .map_err(|e2| format!("{e} | {e2}"))?;
                (t, s, d, p, raw_s, None)
            }
            Err(e) => return Err(e),
        }
    } else {
        let mut usbmuxd = idevice::usbmuxd::UsbmuxdConnection::default()
            .await
            .map_err(|e| format!("usbmuxd connect: {e}"))?;
        let devs = usbmuxd
            .get_devices()
            .await
            .map_err(|e| format!("usbmuxd get_devices: {e}"))?;
        let dev = devs
            .into_iter()
            .find(|d| udid.is_empty() || d.udid.eq_ignore_ascii_case(&udid))
            .ok_or_else(|| "USB iPhone not found for AirPlay HID".to_string())?;
        let provider = dev.to_provider(UsbmuxdAddr::from_env_var().unwrap_or_default(), "iphone-link-hid-only");
        let proxy = CoreDeviceProxy::connect(&provider)
            .await
            .map_err(|e| format!("CoreDeviceProxy connect: {e}"))?;
        let info = proxy.tunnel_info().clone();
        let src_ip: Ipv6Addr = info
            .client_address
            .parse()
            .map_err(|e| format!("client_ip parse: {e}"))?;
        let dst_ip: Ipv6Addr = info
            .server_address
            .parse()
            .map_err(|e| format!("server_ip parse: {e}"))?;
        let rsd_port = info.server_rsd_port;
        (proxy.into_tunnel().into_inner(), src_ip, dst_ip, rsd_port, None, None)
    };

    if stop.load(Ordering::Relaxed) || crate::mirror::current_live_session_gen() != session_gen {
        return Ok(());
    }

    let (router, udp_rx) =
        CdTunnelRouter::new_with_raw_socket(raw_tunnel, src_ip, dst_ip, rsd_port, raw_data_socket);
    let mut rsd_xpc = XpcH2Session::open(&router, router.rsd_port).await?;
    let rsd_uuid_bytes: [u8; 16] = [
        0x44, 0x96, 0xDB, 0x8D, 0x47, 0x80, 0x3F, 0xC8, 0xAE, 0xB9, 0xF2, 0xA9, 0x31, 0x9E, 0xB8,
        0x6A,
    ];
    let rsd_handshake = XpcVal::Dict(vec![
        ("MessageType".into(), XpcVal::Str("Handshake".into())),
        ("MessagingProtocolVersion".into(), XpcVal::Uint64(7)),
        ("UUID".into(), XpcVal::Uuid(rsd_uuid_bytes)),
        (
            "Properties".into(),
            XpcVal::Dict(vec![
                (
                    "RemoteXPCVersionFlags".into(),
                    XpcVal::Uint64(0x0100_0000_0000_0006),
                ),
                ("SensitivePropertiesVisible".into(), XpcVal::Bool(true)),
            ]),
        ),
        ("Services".into(), XpcVal::Dict(Vec::new())),
    ]);
    let peer_info = rsd_xpc
        .rpc_with_timeout(&rsd_handshake, false, Duration::from_secs(8))
        .await?;

    let svc_port = |svc: &str| -> u16 {
        peer_info
            .dict_get("Services")
            .and_then(|s| s.dict_get(svc))
            .and_then(|d| d.dict_get("Port"))
            .and_then(XpcVal::as_u64)
            .unwrap_or(0) as u16
    };
    let disp_port = svc_port("com.apple.coredevice.displayservice");
    let indigo_port = svc_port("com.apple.coredevice.hid.indigo");
    let uhid_port = svc_port("com.apple.coredevice.hid.universalhidservice");
    let pasteboard_port = svc_port("com.apple.coredevice.pasteboardservice");
    let inst_proxy = svc_port("com.apple.mobile.installation_proxy.shim.remote");
    let house_arrest = svc_port("com.apple.mobile.house_arrest.shim.remote");
    let afc = svc_port("com.apple.afc.shim.remote");

    let hid_ready = indigo_port > 0 || uhid_port > 0;
    crate::diag_log::record(
        "airplay_hid",
        &format!("connected_no_display indigo={indigo_port} uhid={uhid_port} pb={pasteboard_port} disp={disp_port}"),
    );
    if !hid_ready {
        return Err("RSD advertised no HID services (indigo=0, uhid=0)".into());
    }

    let active_gen = Arc::new(AtomicU64::new(session_gen));
    let tunnel_mode = Arc::new(AtomicU8::new(TUNNEL_MODE_AIRPLAY_HID));
    let _handoff_guard = ActiveTunnelHandoffGuard::register(
        active_gen.clone(),
        stop.clone(),
        tunnel_mode.clone(),
        true,
        disp_port > 0,
        is_wifi_transport,
    );

    let (hid_tx, hid_rx) = mpsc::channel::<PhysicalHidEnvelope>();
    let _hid_guard = HidSlotGuard::acquire(hid_tx, true);
    crate::mirror::set_hybrid_hid_available(session_gen, true);
    spawn_physical_hid_worker(
        router.clone(),
        indigo_port,
        uhid_port,
        active_gen.clone(),
        stop.clone(),
        hid_rx,
    );

    let mut _pb_guard = PasteboardSlotGuard::empty();
    if pasteboard_port > 0 {
        let (pb_tx, pb_rx) = mpsc::channel::<PasteboardEnvelope>();
        _pb_guard.install(pb_tx);
        spawn_physical_pasteboard_worker(
            router.clone(),
            pasteboard_port,
            active_gen.clone(),
            stop.clone(),
            pb_rx,
        );
    }

    let mut _fx_guard = FileXferSlotGuard::empty();
    if house_arrest > 0 || afc > 0 {
        let (fx_tx, fx_rx) = mpsc::channel::<FileXferRequest>();
        _fx_guard.install(fx_tx);
        spawn_physical_file_xfer_worker(
            router.clone(),
            inst_proxy,
            house_arrest,
            afc,
            active_gen.clone(),
            stop.clone(),
            fx_rx,
        );
    }

    let mut rsd_xpc_opt = Some(rsd_xpc);
    let mut disp_xpc_opt: Option<XpcH2Session> = None;
    let mut dev_id_str = String::new();
    let mut rtcp_port: u16 = 0;
    let mut ours_ssrc: u32 = 0;
    let mut theirs_ssrc: u32 = 0;
    let mut picker = Picker::new();
    let mut depack = HevcDepacketizer::new();
    let mut au = Vec::new();
    let mut codec_ready = false;
    let mut last_applied_sps: Option<Vec<u8>> = None;
    let mut sent_first_key = false;
    let mut fir_seq = 1u8;
    let mut highest_seq = 0u32;
    let mut last_sr_ntp_mid = 0u32;
    let mut last_sr_recv_at: Option<Instant> = None;
    let mut last_rtcp_at = Instant::now();
    let mut last_pli_at = Instant::now() - Duration::from_secs(1);
    let mut last_ctrl_drain_at = Instant::now();

    while !stop.load(Ordering::Relaxed) && tunnel_gen_matches(&active_gen) {
        let cur_mode = tunnel_mode.load(Ordering::Acquire);
        if cur_mode == TUNNEL_MODE_RESUME_DISPLAY && disp_port > 0 {
            tunnel_mode.store(TUNNEL_MODE_DISPLAY, Ordering::SeqCst);
            while udp_rx.try_recv().is_ok() {}
            match open_display_media_stream(&router, disp_port).await {
                Ok((dx, new_dev, new_rtcp, new_ours, new_theirs)) => {
                    disp_xpc_opt = Some(dx);
                    dev_id_str = new_dev;
                    rtcp_port = new_rtcp;
                    ours_ssrc = new_ours;
                    theirs_ssrc = new_theirs;
                    picker = Picker::new();
                    depack = HevcDepacketizer::new();
                    au.clear();
                    codec_ready = false;
                    last_applied_sps = None;
                    sent_first_key = false;
                    fir_seq = 1;
                    highest_seq = 0;
                    last_sr_ntp_mid = 0;
                    last_sr_recv_at = None;
                    last_rtcp_at = Instant::now();
                    last_pli_at = Instant::now() - Duration::from_secs(1);
                    crate::diag_log::record("auto_resume", "cold_airplay_hid_upgraded_to_display");
                }
                Err(e) => {
                    crate::diag_log::record("auto_resume", &format!("upgrade_err={e}"));
                    return Err(e);
                }
            }
        } else if cur_mode == TUNNEL_MODE_AIRPLAY_HID && disp_xpc_opt.is_some() {
            stop_display_media_stream(&mut disp_xpc_opt, &dev_id_str).await;
            au.clear();
            codec_ready = false;
            sent_first_key = false;
        }

        if disp_xpc_opt.is_some() {
            let cur_gen = active_gen.load(Ordering::Acquire);
            if cur_gen == u64::MAX {
                tokio::time::sleep(Duration::from_millis(2)).await;
                continue;
            }
            match udp_rx.recv_timeout(Duration::from_millis(40)) {
                Ok((sport, dport, data)) if dport == RECEIVER_VIDEO_PORT => {
                    if rtcp_port == 0 && sport != 0 {
                        rtcp_port = sport;
                    }
                    if is_rtcp(&data) {
                        if data.len() >= 20 && data[1] == 200 {
                            let sr_ssrc = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                            if sr_ssrc != 0 {
                                theirs_ssrc = sr_ssrc;
                            }
                            last_sr_ntp_mid = u32::from_be_bytes([data[10], data[11], data[12], data[13]]);
                            last_sr_recv_at = Some(Instant::now());
                            if rtcp_port != 0 && ours_ssrc != 0 {
                                let media = picker.main.unwrap_or(theirs_ssrc);
                                let block = ReportBlock {
                                    source_ssrc: media,
                                    fraction_lost: 0,
                                    cumulative_lost: 0,
                                    highest_seq,
                                    jitter: 0,
                                    lsr: last_sr_ntp_mid,
                                    dlsr: 0,
                                };
                                let pkt = build_rtcp_rr_sdes_remb(ours_ssrc, block, "", 0);
                                router.send_udp(RECEIVER_VIDEO_PORT, rtcp_port, &pkt);
                                last_rtcp_at = Instant::now();
                            }
                        }
                    } else if let Some(pkt) = RtpPacket::parse(&data) {
                        if theirs_ssrc == 0 {
                            theirs_ssrc = pkt.ssrc;
                        }
                        if picker.main == Some(pkt.ssrc) {
                            highest_seq = extend_seq(highest_seq, pkt.sequence_number);
                        }
                        let held = (
                            pkt.sequence_number,
                            pkt.timestamp,
                            pkt.payload.to_vec(),
                            pkt.marker,
                        );
                        if let Some((fresh, packets)) = picker.push(pkt.ssrc, held) {
                            if fresh {
                                depack = HevcDepacketizer::new();
                                au.clear();
                                theirs_ssrc = pkt.ssrc;
                            }
                            for (seq, ts, payload, marker) in packets {
                                depack.push_rtp(seq, ts, &payload);
                                let chunk = depack.take_output();
                                if !chunk.is_empty() {
                                    au.extend_from_slice(&chunk);
                                }
                                if marker && !au.is_empty() {
                                    let complete_au = std::mem::take(&mut au);
                                    let sps_changed = depack.sps.as_deref() != last_applied_sps.as_deref();
                                    if !codec_ready || sps_changed {
                                        if let (Some(vps), Some(sps), Some(pps)) = (
                                            depack.vps.as_deref(),
                                            depack.sps.as_deref(),
                                            depack.pps.as_deref(),
                                        ) {
                                            let codec_str = hevc_codec_string_from_sps(sps)
                                                .unwrap_or_else(|| "hev1.1.6.L150.B0".to_string());
                                            let hvcc = build_hvcc_record(vps, sps, pps);
                                            let (cw, ch, trim) = parse_hevc_sps_dimensions_and_trim(sps)
                                                .unwrap_or((1216, 2656, FrameTrim::zero()));
                                            crate::mirror::update_live_codec_from_sps_with_trim(
                                                cur_gen,
                                                &codec_str,
                                                hvcc.as_deref(),
                                                cw,
                                                ch,
                                                Some(trim),
                                            );
                                            last_applied_sps = Some(sps.to_vec());
                                            codec_ready = true;
                                        }
                                    }
                                    let nalus = split_annexb_nalus(&complete_au);
                                    let has_key = nalus.iter().any(|n| {
                                        !n.is_empty() && matches!((n[0] >> 1) & 0x3F, 16..=21)
                                    });
                                    if codec_ready && (sent_first_key || has_key) {
                                        sent_first_key = true;
                                        crate::mirror::global_on_physical_video_frame_for_gen(
                                            cur_gen,
                                            complete_au,
                                            has_key,
                                        );
                                        if has_key {
                                            crate::mirror::clear_live_pli_request();
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            if last_ctrl_drain_at.elapsed() >= Duration::from_millis(80) {
                last_ctrl_drain_at = Instant::now();
                if let Some(ref mut dx) = disp_xpc_opt {
                    if dx.drain_incoming_h2_nonblocking().is_err() {
                        disp_xpc_opt = None;
                    }
                }
                if let Some(ref mut rx_s) = rsd_xpc_opt {
                    if rx_s.drain_incoming_h2_nonblocking().is_err() {
                        rsd_xpc_opt = None;
                    }
                }
                if let Some(ref mut ctrl) = rp_control {
                    let _ = crate::rp_wifi_tls::drain_rp_control_nonblocking(ctrl);
                }
            }
            if rtcp_port > 0 && theirs_ssrc != 0 && last_rtcp_at.elapsed() >= Duration::from_secs(1) {
                last_rtcp_at = Instant::now();
                let media = picker.main.unwrap_or(theirs_ssrc);
                let dlsr = last_sr_recv_at
                    .map(|t| (t.elapsed().as_secs_f64() * 65536.0).min(u32::MAX as f64) as u32)
                    .unwrap_or(0);
                let block = ReportBlock {
                    source_ssrc: media,
                    fraction_lost: 0,
                    cumulative_lost: 0,
                    highest_seq,
                    jitter: 0,
                    lsr: last_sr_ntp_mid,
                    dlsr,
                };
                let pkt = build_rtcp_rr_sdes_remb(ours_ssrc, block, "", 0);
                router.send_udp(RECEIVER_VIDEO_PORT, rtcp_port, &pkt);
            }
            if rtcp_port > 0
                && theirs_ssrc != 0
                && (!sent_first_key || crate::mirror::is_live_pli_requested())
                && last_pli_at.elapsed() >= Duration::from_millis(200)
            {
                last_pli_at = Instant::now();
                crate::mirror::clear_live_pli_request();
                let media = picker.main.unwrap_or(theirs_ssrc);
                let block = ReportBlock {
                    source_ssrc: media,
                    fraction_lost: 0,
                    cumulative_lost: 0,
                    highest_seq,
                    jitter: 0,
                    lsr: last_sr_ntp_mid,
                    dlsr: 0,
                };
                let pli = build_keyframe_request(ours_ssrc, "", media, &[block], fir_seq);
                fir_seq = fir_seq.wrapping_add(1);
                router.send_udp(RECEIVER_VIDEO_PORT, rtcp_port, &pli);
            }
            continue;
        }

        tokio::time::sleep(Duration::from_millis(20)).await;
        if router.stop_pump.load(Ordering::Relaxed) {
            let cause = router
                .exit_reason()
                .unwrap_or_else(|| "HID-only CDTunnel closed".to_string());
            let g_now = active_gen.load(Ordering::Acquire);
            if g_now != u64::MAX {
                crate::mirror::set_hybrid_hid_available(g_now, false);
            }
            return Err(cause);
        }
        if let Some(ref mut rx_s) = rsd_xpc_opt {
            if rx_s.drain_incoming_h2_nonblocking().is_err() {
                rsd_xpc_opt = None;
            }
        }
        if let Some(ref mut ctrl) = rp_control {
            if crate::rp_wifi_tls::drain_rp_control_nonblocking(ctrl).is_err() {
                let g_now = active_gen.load(Ordering::Acquire);
                if g_now != u64::MAX {
                    crate::mirror::set_hybrid_hid_available(g_now, false);
                }
                return Err("HID-only RPPairing control closed".into());
            }
        }
    }
    stop_display_media_stream(&mut disp_xpc_opt, &dev_id_str).await;
    let g_now = active_gen.load(Ordering::Acquire);
    if g_now != u64::MAX {
        crate::mirror::set_hybrid_hid_available(g_now, false);
    }
    Ok(())
}

/// Fail-soft background HID-only CoreDevice companion for AirPlay / Webcam Mode.
/// Never starts `DisplayService` (keeps iPhone Camera unlocked & zero encoder contention),
/// and silently exits without disturbing AirPlay video/audio if HID cannot connect.
pub fn spawn_physical_hid_only_worker(
    udid: String,
    ip: String,
    is_wifi: bool,
    session_gen: u64,
    stop: Arc<AtomicBool>,
) {
    let worker_guard = crate::mirror::PhysicalWorkerExitGuard::enter();
    let _ = std::thread::Builder::new()
        .name("iphone-airplay-hid-only".into())
        .spawn(move || {
            let _worker_guard = worker_guard;
            for attempt in 0..=5u32 {
                if stop.load(Ordering::Relaxed)
                    || crate::mirror::current_live_session_gen() != session_gen
                {
                    return;
                }
                let res = runtime().block_on(run_physical_hid_only_session_async(
                    udid.clone(),
                    ip.clone(),
                    is_wifi,
                    session_gen,
                    stop.clone(),
                ));
                if stop.load(Ordering::Relaxed)
                    || crate::mirror::current_live_session_gen() != session_gen
                {
                    return;
                }
                match res {
                    Ok(()) => return,
                    Err(e) => {
                        crate::diag_log::record(
                            "airplay_hid",
                            &format!("attempt={attempt} fail_soft={e}"),
                        );
                        crate::mirror::set_hybrid_hid_available(session_gen, false);
                        if attempt >= 5 {
                            return;
                        }
                        let wait_ms = 250u64.saturating_mul(u64::from(attempt + 1));
                        if !sleep_interruptible(&stop, session_gen, wait_ms) {
                            return;
                        }
                    }
                }
            }
        });
}

/// Tahap 293 (Opsi 2): Hybrid AirPlay+HID background `gate_only` worker is disabled for iOS < 27
/// so iOS 17-26 runs cleanly as pure View & Audio Only AirPlay without unverified USB HID background tasks.
pub fn spawn_physical_hybrid_hid_gate_worker(
    _udid: String,
    _wifi_ip: Option<String>,
    _transport: String,
    session_gen: u64,
    _stop: Arc<AtomicBool>,
) {
    crate::diag_log::record("airplay", "gate_only disabled for iOS < 27 (View & Audio Only)");
    crate::mirror::set_hybrid_hid_available(session_gen, false);
}

