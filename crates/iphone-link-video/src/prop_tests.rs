//! Deterministic seeded property-testing suite for `iphone-link-video`.
//! Covers historical bugs and formal invariant counterexamples:
//! - Prop V1 (Counterexample #10): `parse_hevc_sps_dimensions` overflow & panic freedom
//! - Prop V2 (Bug #9): `resolve_reconciled_aperture_rect` single-crop & bounds invariant
//! - Prop V3 (Bug #10): `try_walk_strict_avcc_nalus` small-frame (1B, 256..511B) & malformed roundtrip
//! - Prop V4 (Bug #15): `SharedFrameRing` non-aliasing & monotonic sequence invariant
//! - Prop V5 (Bugs #7 & #16): `AutoRotateController` portrait lock, cooldown, and discrete angle invariants

use crate::autorotate::{HevcAutoRotateTracker, ProbeGrid120x260};
use crate::d3d11_context::{Rect, SharedFrameRing, RING_CAPACITY};
use crate::mf_decoder::{
    parse_hevc_sps_dimensions, resolve_reconciled_aperture_rect, try_walk_strict_avcc_nalus,
    VideoCodecKind,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn u32_in(&mut self, lo: u32, hi: u32) -> u32 {
        lo + (self.next_u64() as u32) % (hi - lo + 1)
    }

    fn usize_in(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next_u64() as usize) % (hi - lo + 1)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }
}

/// Property V1 (Counterexample #10): Arbitrary & adversarial HEVC SPS bitstreams
/// (including huge Exp-Golomb conformance window offsets that previously overflowed u32)
/// NEVER panic and any returned dimensions are strictly positive.
#[test]
fn prop_hevc_sps_parser_overflow_and_panic_freedom() {
    let mut rng = SplitMix64(0x5649_4401_2026_0001);

    // Explicit adversarial conformance-window overflow payload:
    // Annex-B start code + HEVC SPS NAL header (type 33 -> 0x42, 0x01) + crafted RBSP
    let mut adv = vec![0x00, 0x00, 0x00, 0x01, 0x42, 0x01];
    adv.extend_from_slice(&[0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78]);
    // Flood trailing bytes with zeros and ones to trigger extreme Exp-Golomb values
    for pattern in [0xFFu8, 0x00u8, 0x80u8, 0x01u8, 0x55u8, 0xAAu8] {
        let mut buf = adv.clone();
        buf.extend(std::iter::repeat_n(pattern, 32));
        if let Some((w, h, _trim)) = parse_hevc_sps_dimensions(&buf) {
            assert!(w > 0 && h > 0);
        }
    }

    for _ in 0..1000 {
        let body_len = rng.usize_in(0, 96);
        let mut buf = vec![0x00, 0x00, 0x00, 0x01, 0x42, 0x01];
        buf.extend(rng.bytes(body_len));
        if let Some((w, h, (tt, tl, tb, tr))) = parse_hevc_sps_dimensions(&buf) {
            assert!(w > 0 && h > 0, "returned zero dimension: {w}x{h}");
            assert!(tl.saturating_add(tr) < w, "horizontal trim exceeded width");
            assert!(tt.saturating_add(tb) < h, "vertical trim exceeded height");
        }
    }
}

/// Property V2 (Bug #9): Reconciled aperture rect is ALWAYS strictly inside coded bounds,
/// non-empty, and never double-crops when MFT already provides a trimmed aperture.
#[test]
fn prop_reconciled_aperture_single_crop_and_bounds() {
    let mut rng = SplitMix64(0x5649_4402_2026_0002);
    for case in 0..500 {
        let coded_w = rng.u32_in(64, 4096) & !1;
        let coded_h = rng.u32_in(64, 4096) & !1;
        let is_airplay = (rng.next_u64() & 1) == 0;
        let codec = if is_airplay {
            VideoCodecKind::H264
        } else {
            VideoCodecKind::Hevc
        };
        let trim_t = rng.u32_in(0, 32);
        let trim_l = rng.u32_in(0, 32);
        let trim_b = rng.u32_in(0, 64);
        let trim_r = rng.u32_in(0, 64);
        let mft_ap = if case % 2 == 0 {
            let l = rng.u32_in(0, 16) as i32;
            let t = rng.u32_in(0, 16) as i32;
            let r = (coded_w.saturating_sub(rng.u32_in(0, 32))).max(l as u32 + 2) as i32;
            let b = (coded_h.saturating_sub(rng.u32_in(0, 32))).max(t as u32 + 2) as i32;
            Some(Rect {
                left: l,
                top: t,
                right: r,
                bottom: b,
            })
        } else {
            None
        };
        let expected_coded = if case % 3 == 0 {
            Some((coded_w, coded_h))
        } else {
            None
        };

        let (rect, _used_mft) = resolve_reconciled_aperture_rect(
            coded_w,
            coded_h,
            mft_ap,
            codec,
            (trim_t, trim_l, trim_b, trim_r),
            expected_coded,
            is_airplay,
        );
        assert!(rect.left >= 0 && rect.top >= 0, "negative rect origin at case={case}");
        assert!(
            rect.right > rect.left && rect.bottom > rect.top,
            "degenerate rect {rect:?} at case={case}"
        );
        assert!(
            (rect.right as u32) <= coded_w && (rect.bottom as u32) <= coded_h,
            "rect {rect:?} exceeded coded {coded_w}x{coded_h} at case={case}"
        );
        // Single-crop invariant: if MFT already supplied a valid trimmed aperture,
        // the reconciled width/height must NOT shrink further by expected_trim.
        if let Some(ap) = mft_ap {
            if !is_airplay && ap.left >= 0 && ap.top >= 0 && (ap.right as u32) <= coded_w && (ap.bottom as u32) <= coded_h {
                assert_eq!(rect, ap, "double-crop detected when MFT aperture was present");
            }
        }
    }
}

/// Property V3 (Bug #10): Strict AVCC NALU walker handles 1B, 256..511B small frames,
/// arbitrary multi-NALU frames, and hostile truncated/overflow length prefixes without panic.
#[test]
fn prop_strict_avcc_nalu_walker_roundtrip_and_adversarial() {
    let mut rng = SplitMix64(0x5649_4403_2026_0003);

    // 1. Valid AVCC roundtrip across len_size = 1, 2, 4 including 1-byte and 256..511-byte NALUs
    for case in 0..400 {
        let len_size = match case % 3 {
            0 => 4,
            1 => 2,
            _ => 1,
        };
        let nalu_count = rng.usize_in(1, 5);
        let mut expected: Vec<Vec<u8>> = Vec::with_capacity(nalu_count);
        let mut wire = Vec::new();
        for n in 0..nalu_count {
            let nlen = if len_size == 1 {
                rng.usize_in(1, 200)
            } else if case % 5 == 0 && n == 0 {
                // Critical Tahap 281 small-frame band [256..511]
                rng.usize_in(256, 511)
            } else if case % 7 == 0 && n == 0 {
                1
            } else {
                rng.usize_in(1, 1024)
            };
            let mut body = rng.bytes(nlen);
            let nal_type = 1 + (body[0] % 31); // H.264 NAL types 1..=31, forbidden_zero_bit=0
            body[0] = (body[0] & 0x60) | nal_type;
            match len_size {
                4 => wire.extend_from_slice(&(nlen as u32).to_be_bytes()),
                2 => wire.extend_from_slice(&(nlen as u16).to_be_bytes()),
                1 => wire.push(nlen as u8),
                _ => unreachable!(),
            }
            wire.extend_from_slice(&body);
            expected.push(body);
        }
        let parsed = try_walk_strict_avcc_nalus(&wire, len_size)
            .expect("valid AVCC payload must walk cleanly");
        assert_eq!(parsed.len(), expected.len());
        for (got, exp) in parsed.iter().zip(expected.iter()) {
            assert_eq!(*got, exp.as_slice());
        }
    }

    // 2. Hostile / fuzz inputs: zero-length NALU, u32::MAX length, truncated tail
    let hostile: &[&[u8]] = &[
        &[],
        &[0x00, 0x00, 0x00],
        &[0x00, 0x00, 0x00, 0x00],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0x65],
        &[0x00, 0x00, 0x01, 0x00, 0x65, 0x88], // truncated
    ];
    for h in hostile {
        assert!(try_walk_strict_avcc_nalus(h, 4).is_none());
    }
    for _ in 0..300 {
        let len = rng.usize_in(0, 64);
        let raw = rng.bytes(len);
        let _ = try_walk_strict_avcc_nalus(&raw, 4);
    }
}

/// Property V4 (Bug #15): SharedFrameRing always publishes strictly monotonic sequence numbers
/// within `[0, RING_CAPACITY)` and `latest_ready_slot` always holds the newest written frame.
#[test]
fn prop_shared_frame_ring_non_aliasing_and_monotonic() {
    let mut rng = SplitMix64(0x5649_4404_2026_0004);
    let ring = SharedFrameRing::new();
    let mut expected_seq = 0u64;

    for step in 0..200u64 {
        let w = 64u32;
        let h = 64u32;
        let tag = (rng.next_u64() & 0xFF) as u8;
        let (slot_idx, seq, _dropped) = ring.push_nv12_slot(
            w,
            h,
            (0, 0, 0, 0),
            step * 16_666,
            0,
            |buf| {
                buf.clear();
                buf.resize((w * h * 3 / 2) as usize, tag);
            },
        );
        expected_seq += 1;
        assert_eq!(seq, expected_seq);
        assert!(slot_idx < RING_CAPACITY);
        let (decoded, _dropped, latest_slot, latest_seq) = ring.stats_snapshot();
        assert_eq!(decoded, expected_seq);
        assert_eq!(latest_slot, Some(slot_idx));
        assert_eq!(latest_seq, expected_seq);
        let seen_tag = ring
            .with_latest_slot(|s| {
                assert_eq!(s.frame_seq, expected_seq);
                s.nv12_data[0]
            })
            .expect("latest slot must exist");
        assert_eq!(seen_tag, tag);
    }
}

/// Property V5 (Bugs #7 & #16): HevcAutoRotateTracker ALWAYS respects iPad guard,
/// native-landscape frame guard, manual override cooldown, and home-exit re-entry grace.
#[test]
fn prop_autorotate_invariants() {
    let mut rng = SplitMix64(0x5649_4405_2026_0005);
    let mut tracker = HevcAutoRotateTracker::new();
    let mut grid = ProbeGrid120x260::new();
    grid.fill_all(120, 130, 140);
    grid.fill_rect(0, 0, 119, 14, 4, 4, 4);
    grid.fill_rect(0, 240, 119, 259, 4, 4, 4);

    // 1. iPad guard & native-landscape guard MUST NEVER emit a software rotation
    for i in 0..200u64 {
        let w = rng.u32_in(100, 3000);
        let h = rng.u32_in(100, 3000);
        assert!(
            tracker.update_sample(&grid, w, h, 10_000 + i * 500, true).is_none(),
            "iPad must never auto-rotate"
        );
        if w > h {
            assert!(
                tracker.update_sample(&grid, w, h, 10_000 + i * 500, false).is_none(),
                "native landscape frame {w}x{h} must never trigger software rotation"
            );
        }
    }

    // 2. Manual override cooldown MUST block transitions for 30s
    tracker.notify_manual_override(200_000, true);
    assert!(tracker.is_landscape());
    for i in 0..50u64 {
        let t = 200_000 + i * 500; // <= 224_500 < 230_000
        assert!(
            tracker.update_sample(&grid, 1202, 2598, t, false).is_none(),
            "violated manual override cooldown at t={t}"
        );
    }

    // 3. Home/recent nav snaps to portrait and blocks re-entry during grace window
    tracker.notify_nav_home_recent(500_000);
    assert!(!tracker.is_landscape());
    for i in 0..10u64 {
        let t = 500_000 + i * 200; // <= 501_800 < 502_800
        assert!(
            tracker.update_sample(&grid, 1202, 2598, t, false).is_none(),
            "violated home-exit re-entry grace at t={t}"
        );
    }
}
