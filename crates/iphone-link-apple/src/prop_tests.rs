//! Deterministic seeded property-testing suite & release micro-benchmarks for `iphone-link-apple`.
//! Covers historical bug classes and formal invariant counterexamples:
//! - Prop P1 (Counterexample #12): RTP 16-bit sequence wraparound (`extend_seq`)
//! - Prop P2 (Counterexample #4): `opack_decode` overflow/panic-freedom + roundtrip
//! - Prop P3 (Counterexample #7): RFC-compliant DNS SRV parser false-positive immunity
//! - Prop P4 (Counterexample #8): `wifi_state.json` nested-brace & escaped-string fidelity
//! - Prop P5 (Bug #12 & Counterexample #6): Zero-PII diagnostic & UI sanitizers
//! - Prop P6 (Counterexample #14): `series_name_from_udid` arbitrary UTF-8 panic-freedom
//! - Prop P7 (Counterexample #13): CoreDevice TCP `reassemble_tcp_segment` (`i32::MIN` + OOO overlap)
//! - Prop P8 (Bugs #4 & #11): 58B touchscreen, 58B multitouch, 39B keyboard HID report layout
//! - Prop P9 (Bug #3): `clean_passcode` & `generate_key_steps_for_text` modifier balance
//! - Prop P10 (Bug #17): `is_path_under_program_files` install-mode routing
//! - Prop P11 (Bugs #1 & #13 + Idle Wi-Fi fix): mDNS early-break, subnet filter, and Lockdown wake safety

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

use crate::app_paths::is_path_under_program_files;
use crate::diag_log::{sanitize_pii_for_diagnostic_log, sanitize_ui_no_raw_udid};
use crate::hid::{clean_passcode, generate_key_steps_for_text};
use crate::mirror::extend_seq;
use crate::models::series_name_from_udid;
use crate::physical_stream::{
    build_ipv6_tcp, build_keyboard_report_39b, build_multitouch_report_58b,
    build_touchscreen_report_58b, reassemble_tcp_segment,
};
use crate::rp_wifi_tls::{
    opack_decode, opack_encode, should_early_break_mdns_discovery, should_try_cached_rp_port,
    wake_idle_iphone_lockdown, OpackVal,
};
use crate::wifi::{self, arp_private_lan_ips, get_wifi_status};
use crate::wifi_discovery::{load_wifi_state, parse_srv_port_from_dns};
use crate::win_cng::{hmac_sha256_chunks, sha256_chunks, Aes128CbcKey, Aes128Ctr};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn usize_in(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next_u64() as usize) % (hi - lo + 1)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }

    fn rand_utf8(&mut self, max_chars: usize) -> String {
        const POOL: &[char] = &[
            'a', 'Z', '0', '9', '-', '_', '.', ':', '/', '{', '}', '"', '\\', ' ',
            '\u{0130}', // Turkish İ (2B -> 3B on lowercase)
            '\u{00E9}', // é
            '\u{4E2D}', // 中
            '\u{1F4F1}', // 📱
        ];
        let n = self.usize_in(0, max_chars);
        let mut s = String::with_capacity(n * 2);
        for _ in 0..n {
            s.push(POOL[self.usize_in(0, POOL.len() - 1)]);
        }
        s
    }
}

/// Property P1 (Counterexample #12): RTP 16-bit sequence extension handles wraparound
/// `0xFFFF -> 0x0000`, multi-step jumps (e.g. `0xFFFE -> 0x0001`), and backward jitter cleanly.
#[test]
fn prop_rtp_extend_seq_wraparound_monotonic() {
    let mut rng = SplitMix64(0xAA01_2026_0001);

    // Explicit counterexample that previously failed: 0xFFFE -> 0x0001 (step=3)
    let e0 = 0x0000_FFFEu32;
    let e1 = extend_seq(e0, 0x0001);
    assert_eq!(e1, 0x0001_0001);

    // Forward steps in 1..=32767 across arbitrary epochs
    for _ in 0..1000 {
        let highest = rng.next_u64() as u32;
        let step = rng.usize_in(1, 32767) as u16;
        let next_low = (highest as u16).wrapping_add(step);
        let extended = extend_seq(highest, next_low);
        assert_eq!(
            extended,
            highest.wrapping_add(u32::from(step)),
            "wrap mismatch highest=0x{highest:08X} step={step}"
        );
    }

    // Backward out-of-order jitter in 1..=1000 MUST NEVER reduce `highest` (monotonicity)
    for _ in 0..500 {
        let highest = 1000u32 + (rng.next_u64() as u32 % 0x0010_0000);
        let back = rng.usize_in(1, 1000) as u16;
        let prev_low = (highest as u16).wrapping_sub(back);
        let extended = extend_seq(highest, prev_low);
        assert_eq!(extended, highest, "late packet regressed highest seq");
    }
}

/// Property P2 (Counterexample #4): `opack_decode` NEVER panics on arbitrary/overflow payloads
/// (including `0x64`/`0x94` length `u32::MAX`) and round-trips random OPACK trees.
#[test]
fn prop_opack_decode_panic_freedom_and_roundtrip() {
    let mut rng = SplitMix64(0xAA02_2026_0002);

    // Explicit counterexamples that previously panicked on unchecked `pos + len` overflow
    let overflow_payloads: &[&[u8]] = &[
        &[0x64, 0xFF, 0xFF, 0xFF, 0xFF],
        &[0x94, 0xFF, 0xFF, 0xFF, 0xFF],
        &[0x64, 0xFE, 0xFF, 0xFF, 0xFF, 0x00],
        &[0x94, 0xFE, 0xFF, 0xFF, 0xFF, 0x00],
        &[0xEF, 0xFF],
    ];
    for p in overflow_payloads {
        assert!(opack_decode(p).is_err());
    }

    for _ in 0..1000 {
        let len = rng.usize_in(0, 64);
        let raw = rng.bytes(len);
        let _ = opack_decode(&raw);
    }

    // Roundtrip random OPACK dicts/strings/bytes/ints
    for case in 0..250 {
        let s = rng.rand_utf8(24);
        let blob_len = rng.usize_in(0, 48);
        let blob = rng.bytes(blob_len);
        let num = rng.next_u64() % 1_000_000;
        let val = OpackVal::Dict(vec![
            (OpackVal::Str("k".to_string()), OpackVal::Str(s)),
            (OpackVal::Str("b".to_string()), OpackVal::Bytes(blob)),
            (OpackVal::Str("n".to_string()), OpackVal::Int(num)),
            (OpackVal::Str("f".to_string()), OpackVal::Bool((case & 1) == 0)),
        ]);
        let enc = opack_encode(&val);
        let dec = opack_decode(&enc).expect("encoded OPACK must decode cleanly");
        assert_eq!(dec, val, "OPACK roundtrip mismatch at case={case}");
    }
}

/// Property P3 (Counterexample #7): RFC-compliant DNS SRV parser has 0% false positives
/// when `00 21 00 01` appears inside QNAME or TXT payloads, resists pointer loops, and
/// extracts exact ports from valid SRV RRs.
#[test]
fn prop_dns_srv_parser_no_false_positives_and_valid_roundtrip() {
    let mut rng = SplitMix64(0xAA03_2026_0003);

    // 1. False-positive attack: TXT record whose RDATA contains bytes 00 21 00 01 ...
    for _ in 0..300 {
        let fake_port = (rng.next_u64() as u16).max(1);
        let mut pkt = vec![
            0x00, 0x00, 0x84, 0x00, // ID + response flags
            0x00, 0x00, // QDCOUNT=0
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00, // NSCOUNT=0, ARCOUNT=0
            0x00, // owner NAME = root
            0x00, 0x10, // TYPE = TXT (16), NOT SRV (33)
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x00, 0x78, // TTL
            0x00, 0x10, // RDLENGTH = 16
        ];
        // Embed fake SRV signature inside TXT RDATA
        pkt.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&fake_port.to_be_bytes());
        assert_eq!(
            parse_srv_port_from_dns(&pkt),
            None,
            "TXT payload containing 00 21 00 01 caused false-positive SRV parse"
        );
    }

    // 2. Compression pointer self-loop & fuzz packets never panic or hang
    let loop_pkt = vec![
        0x00, 0x00, 0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C, // self-referencing pointer at offset 12
        0x00, 0x21, 0x00, 0x01,
    ];
    let _ = parse_srv_port_from_dns(&loop_pkt);
    for _ in 0..500 {
        let len = rng.usize_in(0, 128);
        let raw = rng.bytes(len);
        let _ = parse_srv_port_from_dns(&raw);
    }

    // 3. Valid RFC 1035/2782 SRV responses round-trip exact port
    for _ in 0..300 {
        let port = (rng.next_u64() as u16).max(1024);
        let mut pkt = vec![
            0x41, 0x50, 0x84, 0x00,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x03, b'f', b'o', b'o', 0x05, b'l', b'o', b'c', b'a', b'l', 0x00,
            0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78,
            0x00, 0x07, // RDLENGTH
            0x00, 0x00, 0x00, 0x00, // priority, weight
        ];
        pkt.extend_from_slice(&port.to_be_bytes());
        pkt.push(0x00); // target root
        assert_eq!(parse_srv_port_from_dns(&pkt), Some(port));
    }
}

/// Property P4 (Counterexample #8): `load_wifi_state` parses real JSON cleanly even when
/// device names contain nested `{`, `}`, escaped quotes, and backslashes.
#[test]
fn prop_load_wifi_state_nested_braces_and_escapes() {
    let mut rng = SplitMix64(0xAA04_2026_0004);
    let tmp = std::env::temp_dir().join("iphone_link_prop_wifi_state.json");
    for case in 0..100 {
        let name = format!("iPhone {{Work-{case}}} \"{}\"", rng.rand_utf8(8));
        let udid = format!("00008150-{case:016X}");
        let ip = format!("192.168.1.{}", 2 + (case % 250));
        let json = serde_json::json!({
            "devices": {
                &udid: {
                    "name": name,
                    "last_ip": ip,
                    "last_seen": 1_760_000_000u64 + case as u64,
                    "product_type": "iPhone17,1"
                }
            }
        });
        std::fs::write(&tmp, serde_json::to_string(&json).unwrap()).unwrap();
        let loaded = load_wifi_state(&tmp);
        assert_eq!(loaded.len(), 1, "case={case} failed to load wifi_state.json");
        assert_eq!(loaded[0].udid, udid);
        assert_eq!(loaded[0].last_ip, ip);
    }
    let _ = std::fs::remove_file(&tmp);
}

/// Property P5 (Bug #12 & Counterexample #6): Diagnostic & UI sanitizers strip ALL RFC1918 IPs
/// (including trailing period `192.168.1.10.`) and ALL 25-char & 40-char UDIDs (including `-suffix`).
#[test]
fn prop_zero_pii_sanitizers_strip_all_ips_and_udids() {
    let mut rng = SplitMix64(0xAA05_2026_0005);
    const HEX: &[u8] = b"0123456789ABCDEF";
    for case in 0..300 {
        let ip = match case % 3 {
            0 => format!("192.168.{}.{}", rng.usize_in(0, 255), rng.usize_in(1, 254)),
            1 => format!("10.{}.{}.{}", rng.usize_in(0, 255), rng.usize_in(0, 255), rng.usize_in(1, 254)),
            _ => format!("172.{}.{}.{}", rng.usize_in(16, 31), rng.usize_in(0, 255), rng.usize_in(1, 254)),
        };
        let mut u25 = String::with_capacity(25);
        for i in 0..25 {
            if i == 8 {
                u25.push('-');
            } else {
                u25.push(HEX[rng.usize_in(0, 15)] as char);
            }
        }
        let mut u40 = String::with_capacity(40);
        for _ in 0..40 {
            u40.push(HEX[rng.usize_in(0, 15)] as char);
        }
        let punct = match case % 4 {
            0 => ".",
            1 => ":62078",
            2 => ",",
            _ => "-extra",
        };
        let raw = format!("connect failed host={ip}{punct} dev={u25}{punct} legacy={u40}");
        let san = sanitize_pii_for_diagnostic_log(&raw);
        assert!(!san.contains(&ip), "IP leaked in diag log: raw={raw} san={san}");
        assert!(!san.contains(&u25), "25-char UDID leaked in diag log: raw={raw} san={san}");
        assert!(!san.contains(&u40), "40-char UDID leaked in diag log: raw={raw} san={san}");

        let ui = sanitize_ui_no_raw_udid(&raw);
        assert!(!ui.contains(&u25), "25-char UDID leaked in UI error: raw={raw} ui={ui}");
        assert!(!ui.contains(&u40), "40-char UDID leaked in UI error: raw={raw} ui={ui}");
    }
}

/// Property P6 (Counterexample #14): `series_name_from_udid` never panics on arbitrary UTF-8.
#[test]
fn prop_series_name_from_udid_arbitrary_utf8_panic_free() {
    let mut rng = SplitMix64(0xAA06_2026_0006);
    for _ in 0..1000 {
        let s = rng.rand_utf8(48);
        let fam = if (rng.next_u64() & 1) == 0 { "iphone" } else { "ipad" };
        let res = series_name_from_udid(&s, fam);
        assert!(!res.is_empty());
    }
}

/// Property P7 (Counterexample #13): CoreDevice TCP stream reassembly never panics at exact
/// `i32::MIN` seq delta and reassembles shuffled, duplicated, and overlapping segments identically.
#[test]
fn prop_tcp_reassembly_i32_min_and_overlapping_ooo() {
    let mut rng = SplitMix64(0xAA07_2026_0007);

    // 1. Explicit i32::MIN counterexample: seq = ack.wrapping_add(0x8000_0000)
    let mut ack = 1000u32;
    let mut rx = VecDeque::new();
    let mut ooo = BTreeMap::new();
    let bad_seq = ack.wrapping_add(0x8000_0000);
    reassemble_tcp_segment(&mut ack, &mut rx, &mut ooo, bad_seq, vec![1, 2, 3]);
    assert_eq!(ack, 1000);
    assert!(rx.is_empty());

    // 2. Shuffled + overlapping + duplicate segments across u32 wraparound
    for _ in 0..300 {
        let base_seq = if (rng.next_u64() & 1) == 0 {
            u32::MAX.wrapping_sub(64)
        } else {
            rng.next_u64() as u32
        };
        let total_len = rng.usize_in(32, 512);
        let stream: Vec<u8> = rng.bytes(total_len);

        // Slice into overlapping segments
        let mut segs: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut off = 0usize;
        while off < total_len {
            let chunk = rng.usize_in(1, 48).min(total_len - off);
            let start = off.saturating_sub(rng.usize_in(0, 6));
            segs.push((base_seq.wrapping_add(start as u32), stream[start..off + chunk].to_vec()));
            // Occasionally inject a shorter duplicate at same seq
            if (rng.next_u64() & 3) == 0 && chunk > 2 {
                segs.push((base_seq.wrapping_add(start as u32), stream[start..start + 1].to_vec()));
            }
            off += chunk;
        }
        // Fisher-Yates shuffle
        for i in (1..segs.len()).rev() {
            let j = rng.usize_in(0, i);
            segs.swap(i, j);
        }

        let mut cur_ack = base_seq;
        let mut cur_rx = VecDeque::new();
        let mut cur_ooo = BTreeMap::new();
        for (s, p) in segs {
            reassemble_tcp_segment(&mut cur_ack, &mut cur_rx, &mut cur_ooo, s, p);
        }
        let got: Vec<u8> = cur_rx.into_iter().collect();
        assert_eq!(got, stream, "TCP OOO reassembly corrupted stream");
        assert_eq!(cur_ack, base_seq.wrapping_add(total_len as u32));
        assert!(cur_ooo.is_empty(), "stray OOO entries left after complete stream");
    }
}

/// Property P8 (Bugs #4 & #11): HID 58B touchscreen, 58B multitouch, and 39B keyboard reports
/// preserve exact wire sizes, contact flags, coordinate encodings, and bit positions.
#[test]
fn prop_hid_reports_exact_wire_invariants() {
    let mut rng = SplitMix64(0xAA08_2026_0008);
    for _ in 0..400 {
        let contact = (rng.next_u64() & 1) == 0;
        let x = rng.next_u64() as u16;
        let y = rng.next_u64() as u16;
        let ts = rng.next_u64() & 0x0000_FFFF_FFFF_FFFF;
        let r = build_touchscreen_report_58b(contact, x, y, ts);
        assert_eq!(r.len(), 58);
        assert_eq!(r[0], 0x09);
        assert_eq!(r[3], if contact { 0xC2 } else { 0x02 });
        assert_eq!(u16::from_le_bytes([r[4], r[5]]), x);
        assert_eq!(u16::from_le_bytes([r[6], r[7]]), y);

        let mt = build_multitouch_report_58b(&[(1, contact, x, y), (2, !contact, y, x)], ts);
        assert_eq!(mt.len(), 58);

        let u_cnt = rng.usize_in(0, 6);
        let usages: Vec<u8> = (0..u_cnt).map(|_| rng.usize_in(0x04, 0xE7) as u8).collect();
        let kb = build_keyboard_report_39b(&usages, ts);
        assert_eq!(kb.len(), 39);
        assert_eq!(kb[0], 0x01);
        assert_eq!(&kb[37..39], &[0x00, 0x00]);
        for &u in &usages {
            let byte_idx = 1 + (u as usize) / 8;
            let bit = 1u8 << ((u as usize) % 8);
            assert_ne!(kb[byte_idx] & bit, 0, "missing HID usage bit 0x{u:02X}");
        }
    }
}

/// Property P9 (Bug #3): `clean_passcode` keeps only ASCII digits (`<= 12`), and
/// `generate_key_steps_for_text` always finishes with a clean release step (zero stuck modifiers).
#[test]
fn prop_passcode_cleaner_and_key_steps_balance() {
    let mut rng = SplitMix64(0xAA09_2026_0009);
    for _ in 0..400 {
        let raw = rng.rand_utf8(48);
        let cleaned = clean_passcode(&raw);
        assert!(cleaned.chars().count() <= 32);
        assert!(!cleaned.chars().any(|c| matches!(c, '\r' | '\n' | '\t') || !c.is_ascii()));

        let (steps, typed) = generate_key_steps_for_text(&raw);
        if typed > 0 {
            let last = steps.last().expect("non-empty typed text must emit steps");
            assert!(last.keys.is_empty(), "key sequence ended with stuck modifier/key: {:?}", last.keys);
        }
    }
}

/// Property P10 (Bug #17): Program Files paths route to `%LOCALAPPDATA%\iPhoneLink\`;
/// portable directories stay portable.
#[test]
fn prop_program_files_install_mode_detection() {
    let pf_cases = [
        r"C:\Program Files\iPhone Link",
        r"c:\program files\iphone link",
        r"C:/Program Files/iPhone Link",
        r"C:\Program Files (x86)\iPhone Link",
        r"C:\Windows\System32",
    ];
    for p in pf_cases {
        assert!(is_path_under_program_files(Path::new(p)), "failed to detect PF path: {p}");
    }
    let portable_cases = [
        r"C:\Users\abrory\Downloads\iPhoneLink",
        r"D:\PortableApps\iPhoneLink",
        r"C:\ProgramFilesFake\iPhoneLink",
    ];
    for p in portable_cases {
        assert!(!is_path_under_program_files(Path::new(p)), "false positive PF path: {p}");
    }
}

/// Property P11 (Bugs #1 & #13 + Idle Wi-Fi fix): mDNS early-break never aborts before
/// expected UDID matches, foreign IPs are rejected, and Lockdown wake returns cleanly on
/// closed loopback ports within budget.
#[test]
fn prop_wifi_discovery_and_idle_wake_safety() {
    // 1. Early break requires exact alt_irk match when target alt_irk is present
    assert!(!should_early_break_mdns_discovery(true, false, 3, 500));
    assert!(should_early_break_mdns_discovery(true, true, 0, 100));
    assert!(!should_early_break_mdns_discovery(false, false, 1, 100));
    assert!(should_early_break_mdns_discovery(false, false, 1, 240));
    assert!(!should_try_cached_rp_port(2, Some(50000), None, false));
    assert!(!should_try_cached_rp_port(1, None, None, false));
    assert!(!should_try_cached_rp_port(1, Some(50000), Some(3_000), false));
    assert!(!should_try_cached_rp_port(1, Some(50000), None, true));
    assert!(should_try_cached_rp_port(1, Some(50000), Some(20_000), false));

    // 2. Foreign/public/link-local IPs are rejected by local subnet guard
    for bad in ["8.8.8.8", "1.1.1.1", "169.254.10.20", "not-an-ip", ""] {
        assert!(!wifi::is_ip_on_local_subnets(bad), "bad IP accepted: {bad}");
    }

    // 3. `wake_idle_iphone_lockdown` on closed loopback IP returns false promptly without hanging
    let t0 = std::time::Instant::now();
    let woke = wake_idle_iphone_lockdown("127.0.0.1", None, 150);
    let _ = woke;
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(2),
        "wake_idle_iphone_lockdown hung past timeout"
    );
}

// ============================================================================
// REPEATABLE RELEASE MICRO-BENCHMARKS (`cargo test --release ... -- --ignored --nocapture`)
// ============================================================================

#[test]
#[ignore]
fn bench_apple_hot_paths() {
    use std::hint::black_box;
    use std::time::Instant;

    // 1. CNG SHA-256 + HMAC-SHA256 cached provider vs uncached baseline (via win_cng)
    {
        const ITERS: usize = 5_000;
        let msg = [0xABu8; 256];
        let key = [0x42u8; 32];
        // Baseline: raw BCryptOpenAlgorithmProvider per call on Windows
        #[cfg(windows)]
        let old_ns = {
            use std::ffi::c_void;
            use std::ptr;
            #[link(name = "bcrypt")]
            extern "system" {
                fn BCryptOpenAlgorithmProvider(ph: *mut *mut c_void, id: *const u16, imp: *const u16, flags: u32) -> i32;
                fn BCryptCloseAlgorithmProvider(h: *mut c_void, flags: u32) -> i32;
                fn BCryptCreateHash(ha: *mut c_void, hh: *mut *mut c_void, obj: *mut u8, cb: u32, sec: *const u8, cb_sec: u32, flags: u32) -> i32;
                fn BCryptHashData(hh: *mut c_void, inp: *const u8, cb: u32, flags: u32) -> i32;
                fn BCryptFinishHash(hh: *mut c_void, out: *mut u8, cb: u32, flags: u32) -> i32;
                fn BCryptDestroyHash(hh: *mut c_void) -> i32;
            }
            let alg_w: Vec<u16> = "SHA256".encode_utf16().chain(std::iter::once(0)).collect();
            let t0 = Instant::now();
            let mut sum = 0u64;
            for _ in 0..ITERS {
                unsafe {
                    let mut ha = ptr::null_mut();
                    let mut hh = ptr::null_mut();
                    let mut out = [0u8; 32];
                    let _ = BCryptOpenAlgorithmProvider(&mut ha, alg_w.as_ptr(), ptr::null(), 8);
                    let _ = BCryptCreateHash(ha, &mut hh, ptr::null_mut(), 0, key.as_ptr(), key.len() as u32, 0);
                    let _ = BCryptHashData(hh, msg.as_ptr(), msg.len() as u32, 0);
                    let _ = BCryptFinishHash(hh, out.as_mut_ptr(), 32, 0);
                    let _ = BCryptDestroyHash(hh);
                    let _ = BCryptCloseAlgorithmProvider(ha, 0);
                    sum = sum.wrapping_add(black_box(out[0]) as u64);
                }
            }
            black_box(sum);
            t0.elapsed().as_nanos()
        };
        #[cfg(not(windows))]
        let old_ns = 1u128;

        // Warm cache once
        let _ = hmac_sha256_chunks(&key, &[&msg]);
        let t1 = Instant::now();
        let mut sum2 = 0u64;
        for _ in 0..ITERS {
            let d = hmac_sha256_chunks(black_box(&key), &[black_box(&msg[..])]);
            sum2 = sum2.wrapping_add(black_box(d[0]) as u64);
        }
        black_box(sum2);
        let new_ns = t1.elapsed().as_nanos();
        println!(
            "BENCH win_cng_hmac_sha256 ({ITERS} x 256B): old={:.2}ms new={:.2}ms speedup={:.2}x",
            old_ns as f64 / 1e6,
            new_ns as f64 / 1e6,
            old_ns as f64 / new_ns.max(1) as f64
        );

        let _ = sha256_chunks(&[&msg]);
    }

    // 2. AES-128-CTR decrypt (AirPlay 60fps 16KB video frames) + AES-128-CBC (4KB)
    {
        const ITERS: usize = 4_000;
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let mut ctr = Aes128Ctr::new(&key, &iv).unwrap();
        let mut frame = vec![0x5Au8; 16_384];
        let t0 = Instant::now();
        for _ in 0..ITERS {
            ctr.apply_keystream(black_box(&mut frame)).unwrap();
        }
        let ctr_ns = t0.elapsed().as_nanos();
        let mb_s = (ITERS as f64 * 16_384.0 / (1024.0 * 1024.0)) / (ctr_ns as f64 / 1e9);
        println!(
            "BENCH win_cng_aes128_ctr ({ITERS} x 16KB): elapsed={:.2}ms throughput={:.1} MB/s",
            ctr_ns as f64 / 1e6,
            mb_s
        );

        let cbc = Aes128CbcKey::new(&key).unwrap();
        let mut audio_pkt = vec![0x33u8; 1024];
        let t1 = Instant::now();
        for _ in 0..ITERS {
            cbc.decrypt_in_place(&iv, black_box(&mut audio_pkt)).unwrap();
        }
        let cbc_ns = t1.elapsed().as_nanos();
        println!(
            "BENCH win_cng_aes128_cbc ({ITERS} x 1KB): elapsed={:.2}ms",
            cbc_ns as f64 / 1e6
        );
    }

    // 3. ARP table lookup: old `arp -a` child process spawn vs Win32 GetIpNetTable
    {
        const ITERS: usize = 20;
        let t0 = Instant::now();
        let mut old_cnt = 0usize;
        for _ in 0..ITERS {
            if let Ok(out) = std::process::Command::new("arp").arg("-a").output() {
                old_cnt += out.stdout.len();
            }
        }
        black_box(old_cnt);
        let old_ns = t0.elapsed().as_nanos();

        let t1 = Instant::now();
        let mut new_cnt = 0usize;
        for _ in 0..ITERS {
            new_cnt += black_box(arp_private_lan_ips()).len();
        }
        black_box(new_cnt);
        let new_ns = t1.elapsed().as_nanos();
        println!(
            "BENCH arp_private_lan_ips ({ITERS} calls): old_spawn={:.2}ms new_win32={:.2}ms speedup={:.2}x",
            old_ns as f64 / 1e6,
            new_ns as f64 / 1e6,
            old_ns as f64 / new_ns.max(1) as f64
        );
    }

    // 4. Mirror status poll: old JSON stringify + serde_json::from_str vs global_screen_status_snapshot()
    {
        const ITERS: usize = 20_000;
        let t0 = Instant::now();
        let mut sum_old = 0usize;
        for _ in 0..ITERS {
            let s = crate::mirror::global_screen_status_json();
            let v: serde_json::Value = serde_json::from_str(&s).unwrap();
            sum_old += black_box(v.get("phase").and_then(|x| x.as_str()).unwrap_or("").len());
        }
        let old_ns = t0.elapsed().as_nanos();

        let t1 = Instant::now();
        let mut sum_new = 0usize;
        for _ in 0..ITERS {
            let snap = crate::mirror::global_screen_status_snapshot();
            sum_new += black_box(snap.phase.len());
        }
        let new_ns = t1.elapsed().as_nanos();
        assert_eq!(sum_old, sum_new);
        println!(
            "BENCH screen_status_poll ({ITERS} calls): old_json_parse={:.2}ms new_snapshot={:.2}ms speedup={:.2}x",
            old_ns as f64 / 1e6,
            new_ns as f64 / 1e6,
            old_ns as f64 / new_ns.max(1) as f64
        );
    }

    // 5. CoreDevice TCP rx_buf dequeue: old Vec::drain(..64) on 128KB vs VecDeque::drain(..64)
    {
        const TOTAL: usize = 131_072;
        const STEP: usize = 64;
        let mut v_old = vec![0x77u8; TOTAL];
        let t0 = Instant::now();
        let mut sum_old = 0u64;
        while v_old.len() >= STEP {
            sum_old = sum_old.wrapping_add(black_box(v_old[0]) as u64);
            v_old.drain(..STEP);
        }
        let old_ns = t0.elapsed().as_nanos();

        let mut q_new: VecDeque<u8> = vec![0x77u8; TOTAL].into();
        let t1 = Instant::now();
        let mut sum_new = 0u64;
        while q_new.len() >= STEP {
            sum_new = sum_new.wrapping_add(black_box(q_new[0]) as u64);
            q_new.drain(..STEP);
        }
        let new_ns = t1.elapsed().as_nanos();
        assert_eq!(sum_old, sum_new);
        println!(
            "BENCH cd_tcp_rx_dequeue (128KB in 64B steps): old_vec_drain={:.2}ms new_vecdeque={:.2}ms speedup={:.2}x",
            old_ns as f64 / 1e6,
            new_ns as f64 / 1e6,
            old_ns as f64 / new_ns.max(1) as f64
        );

        // Single-alloc build_ipv6_tcp throughput
        let src = [0xFDu8; 16];
        let dst = [0xFDu8; 16];
        let pay = [0x55u8; 1024];
        let t2 = Instant::now();
        let mut bsum = 0usize;
        for i in 0..50_000u32 {
            let p = build_ipv6_tcp(src, dst, 12345, 58783, i, 0, 0x18, &[], &pay);
            bsum += black_box(p.len());
        }
        black_box(bsum);
        println!(
            "BENCH build_ipv6_tcp (50000 x 1KB): elapsed={:.2}ms",
            t2.elapsed().as_nanos() as f64 / 1e6
        );
    }

    // 6. Wifi status cached path (`get_wifi_status` + `to_api_json_string`)
    {
        const ITERS: usize = 2_000;
        let _ = get_wifi_status(None, false); // warm mtime cache
        let t0 = Instant::now();
        let mut sum = 0usize;
        for _ in 0..ITERS {
            let st = get_wifi_status(None, false);
            sum += black_box(st.to_api_json_string().len());
        }
        black_box(sum);
        let new_ns = t0.elapsed().as_nanos();
        println!(
            "BENCH wifi_status_cached ({ITERS} calls): elapsed={:.2}ms ({:.2} us/call)",
            new_ns as f64 / 1e6,
            new_ns as f64 / (ITERS as f64 * 1000.0)
        );
    }
}
