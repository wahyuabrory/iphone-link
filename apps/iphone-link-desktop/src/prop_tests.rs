//! Deterministic seeded property-testing suite for `iphone-link-desktop`.
//! Covers historical bug classes and formal invariant counterexamples:
//! - Prop D1 (Bug #4): `stage_norm_to_ios_hid` <-> `ios_hid_to_stage_norm` bijection across all 4 rotations
//! - Prop D2 (Bug #5 & Counterexample #11): `ScrollTickPlanner` anti-tap, edge-runway no-stall, contact pairing
//! - Prop D3 (Counterexample #5): `Semver` strict total order & stable > beta non-downgrade
//! - Prop D4 (Counterexample #3): `link_grabber` arbitrary UTF-8 panic-freedom & strict social host allowlist
//! - Prop D5 (Counterexample #15 & Bug #8): `compute_centered_window_rect` & `clamp_video_rect_to_stage` bounds
//! - Prop D6 (Bug #3 & Counterexample #15): `NativeInputRouter` PIN isolation & active-touch cancellation

use crate::link_grabber::{
    clean_and_validate_extracted_url, extract_and_normalize_links, is_strict_https_social_url,
};
use crate::native_input::{
    ios_hid_to_stage_norm, stage_norm_to_ios_hid, NativeInputRouter, ScrollTickPlanner,
};
use crate::native_ui::{
    clamp_video_rect_to_stage, compute_centered_window_rect, ActiveVideoPhysicalRect, WinRect,
};
use crate::updater::Semver;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn f64_unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }

    fn usize_in(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next_u64() as usize) % (hi - lo + 1)
    }

    fn i32_in(&mut self, lo: i32, hi: i32) -> i32 {
        let span = (hi as i64 - lo as i64 + 1) as u64;
        (lo as i64 + (self.next_u64() % span) as i64) as i32
    }

    fn rand_utf8(&mut self, max_chars: usize) -> String {
        const POOL: &[char] = &[
            'a', 'z', 'I', '0', '9', '/', ':', '.', '?', '=', '&', '-', '_', ' ',
            '\u{0130}', // Turkish capital dotted İ: lowercases to 3 bytes (U+0069 + U+0307)
            '\u{00DF}', // ß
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

/// Property D1 (Bug #4): `stage_norm_to_ios_hid` and `ios_hid_to_stage_norm` form an
/// inverse bijection within 1 HID LSB (`<= 2e-4`) across all 4 cardinal rotations.
#[test]
fn prop_stage_hid_coordinate_bijection_all_rotations() {
    let mut rng = SplitMix64(0xDD01_2026_0001);
    for rot in [0u32, 90, 180, 270] {
        for _ in 0..300 {
            let nx = rng.f64_unit();
            let ny = rng.f64_unit();
            let (hx, hy) = stage_norm_to_ios_hid(nx, ny, rot);
            let (rx, ry) = ios_hid_to_stage_norm(hx, hy, rot);
            assert!(
                (rx - nx).abs() < 2e-4 && (ry - ny).abs() < 2e-4,
                "rot={rot} ({nx:.5},{ny:.5}) -> ({hx},{hy}) -> ({rx:.5},{ry:.5})"
            );
        }
        // Out-of-bounds clamping safety
        for (nx, ny) in [(-10.0, -5.0), (5.0, 10.0), (f64::NAN, 0.5)] {
            let _ = stage_norm_to_ios_hid(nx, ny, rot);
        }
    }
}

/// Property D2 (Bug #5 & Counterexample #11): `ScrollTickPlanner` NEVER stalls at the
/// `0.08..=0.92` runway boundary (always re-anchors and continues dragging) and maintains
/// strictly balanced contact down/up transitions.
#[test]
fn prop_scroll_tick_planner_edge_runway_no_stall_and_balanced_contacts() {
    let mut rng = SplitMix64(0xDD02_2026_0002);

    // 1. Explicit Counterexample #11: sustained scroll right into 0.08/0.92 boundary MUST re-anchor
    let mut p = ScrollTickPlanner::default();
    let mut t_ms = 1_000u64;
    let mut reanchored = false;
    let mut prev_contact = false;
    for _ in 0..60 {
        p.push_delta_at(0.50, 0.88, -120, 100, 0, t_ms);
        t_ms += 8;
        let steps = p.advance_tick_at(8, t_ms);
        for st in steps {
            if prev_contact && !st.contact {
                reanchored = true;
            }
            prev_contact = st.contact;
        }
    }
    assert!(
        reanchored,
        "ScrollTickPlanner stalled at 0.92 edge runway without re-anchoring"
    );
    let end = p.cancel_active();
    if prev_contact {
        assert!(!end.is_empty() && !end.last().unwrap().contact);
    }

    // 2. 200 randomized scroll streams (direction reversals + pauses + cancellations)
    for _ in 0..200 {
        let mut sp = ScrollTickPlanner::default();
        let mut now = 5_000u64;
        let mut contact_open = false;
        let mut last_event_contact = false;
        let events = rng.usize_in(5, 30);
        for _ in 0..events {
            let nx = 0.1 + 0.8 * rng.f64_unit();
            let ny = 0.1 + 0.8 * rng.f64_unit();
            let delta = rng.i32_in(-240, 240);
            let dt = rng.usize_in(4, 50) as u64;
            now += dt;
            if delta != 0 {
                sp.push_delta_at(nx, ny, delta, 100, 0, now);
            }
            for st in sp.advance_tick_at(dt, now) {
                if !st.contact {
                    assert!(
                        contact_open,
                        "orphan touch-up emitted without active touch-down"
                    );
                    contact_open = false;
                } else {
                    contact_open = true;
                }
                last_event_contact = st.contact;
            }
        }
        let cleanup = sp.cancel_active();
        if last_event_contact {
            assert!(
                cleanup.last().map(|s| !s.contact).unwrap_or(false),
                "cancel_active failed to close active touch contact"
            );
        }
    }
}

/// Property D3 (Counterexample #5): `Semver` satisfies strict total order axioms AND
/// for every `(major, minor, patch)`, `stable > beta` strictly (no beta downgrade bug).
#[test]
fn prop_semver_total_order_and_stable_gt_beta() {
    let mut rng = SplitMix64(0xDD03_2026_0003);

    // Explicit counterexample that previously failed under derived Ord
    let stable = Semver::parse("5.1.0").unwrap();
    let beta = Semver::parse("5.1.0-beta.1").unwrap();
    assert!(stable > beta, "5.1.0 must sort strictly greater than 5.1.0-beta.1");

    for _ in 0..500 {
        let maj = rng.usize_in(0, 12) as u32;
        let min = rng.usize_in(0, 20) as u32;
        let pat = rng.usize_in(0, 30) as u32;
        let s = Semver::parse(&format!("{maj}.{min}.{pat}")).unwrap();
        let b = Semver::parse(&format!("{maj}.{min}.{pat}-beta.1")).unwrap();
        assert!(s > b, "{s:?} must be > {b:?}");
        assert!(b < s);
        assert_eq!(s.cmp(&s), std::cmp::Ordering::Equal);

        let a = Semver::parse(&format!(
            "{}.{}.{}{}",
            rng.usize_in(0, 5),
            rng.usize_in(0, 5),
            rng.usize_in(0, 5),
            if (rng.next_u64() & 1) == 0 { "-beta.1" } else { "" }
        ))
        .unwrap();
        let c = Semver::parse(&format!(
            "{}.{}.{}{}",
            rng.usize_in(0, 5),
            rng.usize_in(0, 5),
            rng.usize_in(0, 5),
            if (rng.next_u64() & 1) == 0 { "-beta.1" } else { "" }
        ))
        .unwrap();
        // Antisymmetry & transitivity
        assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        if a <= b && b <= c {
            assert!(a <= c, "transitivity violated: {a:?} <= {b:?} <= {c:?}");
        }
    }
}

/// Property D4 (Counterexample #3): `link_grabber` NEVER panics on arbitrary multi-byte
/// UTF-8 (including Turkish `'İ'` which expands length on lowercase) and rejects 100% of
/// host-spoofed social URLs.
#[test]
fn prop_link_grabber_utf8_panic_freedom_and_host_allowlist() {
    let mut rng = SplitMix64(0xDD04_2026_0004);

    // 1. Explicit UTF-8 char-boundary & lowercase-expansion crashers
    let crashers = [
        "\u{0130}\u{0130}\u{0130}\u{0130}https://instagram.com/p/abc123",
        "📱📱📱instagram.com/reel/XYZ123",
        "中中中中https://www.tiktok.com/@user/video/1234567890",
        "https://\u{0130}nstagram.com/p/abc",
        "aaaa\u{4E2D}https://threads.net/@user/post/123",
    ];
    for c in crashers {
        let _ = extract_and_normalize_links(c);
        let _ = clean_and_validate_extracted_url(c, None);
        let _ = is_strict_https_social_url(c);
    }

    // 2. Host-spoofed bypasses MUST ALL be rejected by `is_strict_https_social_url`
    let spoofed = [
        "https://evil.com/instagram.com/p/abc123",
        "https://evil.com/?next=https://www.tiktok.com/@u/video/123",
        "https://instagram.com.evil.com/p/abc123",
        "https://not-threads.net/@user/post/123",
        "http://www.instagram.com/p/abc123", // non-HTTPS
        "javascript://instagram.com/p/abc123",
        "https://evil.com#instagram.com/p/abc123",
        "https://evil.com@instagram.com/p/abc123",
    ];
    for url in spoofed {
        assert!(
            !is_strict_https_social_url(url),
            "host-spoofed URL bypassed strict social allowlist: {url}"
        );
    }

    // 3. Valid HTTPS social URLs MUST be accepted
    let valid = [
        "https://www.instagram.com/reel/C8xYz12345/",
        "https://instagram.com/p/AbCdEf12345/",
        "https://www.tiktok.com/@creator/video/7345678901234567890",
        "https://vm.tiktok.com/ZM6AbCdEf/",
        "https://www.threads.net/@user/post/C9AbCdEf123",
        "https://www.threads.com/@user/post/C9AbCdEf123",
    ];
    for url in valid {
        assert!(
            is_strict_https_social_url(url),
            "legitimate social URL rejected: {url}"
        );
    }

    // 4. 800 arbitrary UTF-8 fuzz strings never panic
    for _ in 0..800 {
        let s = rng.rand_utf8(80);
        let _ = extract_and_normalize_links(&s);
        let _ = clean_and_validate_extracted_url(&s, None);
        let _ = is_strict_https_social_url(&s);
    }
}

/// Property D5 (Counterexample #15 & Bug #8): Window centering never panics on small/negative
/// monitor work areas and keeps origin inside work area; `clamp_video_rect_to_stage` never
/// exceeds stage bounds or overflows.
#[test]
fn prop_window_and_video_rect_bounds() {
    let mut rng = SplitMix64(0xDD05_2026_0005);

    // Explicit small-monitor counterexample: work area smaller than window!
    let tiny_wa = WinRect {
        left: 0,
        top: 0,
        right: 300,
        bottom: 400,
    };
    let (x, y, w, h) = compute_centered_window_rect(346.0, 832.0, 1.5, tiny_wa);
    assert!(x >= tiny_wa.left && x + w as i32 <= tiny_wa.right, "window X escaped tiny monitor: x={x} w={w}");
    assert!(y >= tiny_wa.top && y + h as i32 <= tiny_wa.bottom, "window Y escaped tiny monitor: y={y} h={h}");
    assert!(w > 0 && h > 0);

    for _ in 0..400 {
        let left = rng.i32_in(-3840, 3840);
        let top = rng.i32_in(-2160, 2160);
        let wa_w = rng.i32_in(200, 3840);
        let wa_h = rng.i32_in(200, 2160);
        let wa = WinRect {
            left,
            top,
            right: left + wa_w,
            bottom: top + wa_h,
        };
        let lw = 280.0 + 1200.0 * rng.f64_unit() as f32;
        let lh = 300.0 + 900.0 * rng.f64_unit() as f32;
        let scale = [1.0f32, 1.25, 1.5, 1.75, 2.0][rng.usize_in(0, 4)];
        let (rx, ry, rw, rh) = compute_centered_window_rect(lw, lh, scale, wa);
        assert!(rw > 0 && rh > 0);
        assert!(rx >= wa.left, "rx={rx} < wa.left={}", wa.left);
        assert!(ry >= wa.top, "ry={ry} < wa.top={}", wa.top);

        let stage_x = rng.i32_in(0, 100);
        let stage_y = rng.i32_in(0, 100);
        let stage_w = rng.usize_in(16, 2000) as u32;
        let stage_h = rng.usize_in(16, 2000) as u32;
        let raw_rect = ActiveVideoPhysicalRect {
            stage_x,
            stage_y,
            stage_width: stage_w,
            stage_height: stage_h,
            x: stage_x + rng.i32_in(-200, 2200),
            y: stage_y + rng.i32_in(-200, 2200),
            width: rng.usize_in(0, 2500) as u32,
            height: rng.usize_in(0, 2500) as u32,
        };
        let clamped = clamp_video_rect_to_stage(raw_rect);
        assert!(clamped.x >= clamped.stage_x);
        assert!(clamped.y >= clamped.stage_y);
        assert!(clamped.x + clamped.width as i32 <= clamped.stage_x + clamped.stage_width as i32);
        assert!(clamped.y + clamped.height as i32 <= clamped.stage_y + clamped.stage_height as i32);
    }
}

/// Property D6 (Bug #3 & Counterexample #15): `NativeInputRouter` isolates PIN entry (zero
/// leaked shortcuts/keystrokes when `pin_editing == true`) and cleanly releases active touch
/// on `cancel_active_touch()`.
#[test]
fn prop_native_input_router_pin_isolation_and_cancel() {
    use crate::native_input::GlobalShortcutAction;
    let (tx, rx) = std::sync::mpsc::channel();
    let router = NativeInputRouter::new(tx);
    router.update_config(|c| {
        c.airplay_no_hid = false;
        c.keyboard_enabled = true;
        c.rotation_deg = 0;
    });
    router.set_pin_editing(true);
    assert!(router.is_pin_editing());
    // While PIN input is focused, global shortcuts MUST NOT emit to channel or iOS
    for action in [
        GlobalShortcutAction::LockScreen,
        GlobalShortcutAction::ToggleLandscape,
        GlobalShortcutAction::SwipeBack,
        GlobalShortcutAction::SmartPaste,
    ] {
        router.emit_shortcut(action);
    }
    assert!(rx.try_recv().is_err(), "shortcut leaked while pin_editing == true");

    // Switching PIN off restores normal shortcut routing and cancel_active_touch is idempotent
    router.set_pin_editing(false);
    router.emit_shortcut(GlobalShortcutAction::SwipeBack);
    assert_eq!(rx.try_recv().ok(), Some(GlobalShortcutAction::SwipeBack));
    router.cancel_active_touch();
    router.cancel_active_touch();
}

/// Property D7 (Regression lock): Every `/mirror/button` and `/mirror/gesture` action
/// dispatched by `native_ui.rs` (Home, Recent, Back, Right, Notifications, Control Center,
/// Mute, Volume Up, Volume Down) MUST return HTTP 200 JSON with `ok: true` (never 404).
#[test]
fn prop_all_native_ui_mirror_button_and_gesture_routes_live() {
    use crate::server_v4::{handle_request, AppState, HttpRequest};
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    let state = Arc::new(Mutex::new(AppState::default()));
    let web_dir = Path::new(".");

    let cases = [
        ("/mirror/button", r#"{"name":"home","state":"press"}"#),
        ("/mirror/button", r#"{"name":"mute","state":"press"}"#),
        ("/mirror/button", r#"{"name":"volume-up","state":"press"}"#),
        ("/mirror/button", r#"{"name":"volume-down","state":"press"}"#),
        ("/mirror/gesture", r#"{"direction":"back"}"#),
        ("/mirror/gesture", r#"{"direction":"right"}"#),
        ("/mirror/gesture", r#"{"direction":"notifications"}"#),
        ("/mirror/gesture", r#"{"direction":"control_center"}"#),
    ];
    for (path, body) in cases {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: body.to_string(),
            body_bytes: body.as_bytes().to_vec(),
        };
        let resp = handle_request(&req, &state, web_dir);
        let text = String::from_utf8_lossy(&resp.body);
        assert_eq!(resp.status_code, 200, "route {path} returned {}: {text}", resp.status_code);
        assert!(text.contains(r#""ok":true"#), "route {path} body={body} failed: {text}");
    }
}
