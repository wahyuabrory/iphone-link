# AGENTS.md

Repository instructions for agents working in this fork of `iphone-link`.

## Scope and layout

The repository root is a 5-crate Rust workspace (`Cargo.toml`) producing the Windows desktop binary (`iphone-link.exe`) and the native Windows Media Foundation virtual camera DLL (`iphone_link_vcam.dll`).

## Build, run, and verify

Run Cargo from the repository root:

```powershell
cargo check --workspace
$env:IPHONE_LINK_TEST_LOOPBACK_ONLY='1'; cargo test --workspace prop_
cargo build --release -p iphone-link-desktop -p iphone-link-vcam
```

- **Zero-warning gate:** Every Rust or Slint change must pass `cargo check --workspace` with zero warnings and zero errors before completion.
- **Process lock:** Stop any running `iphone-link.exe` or `iPhone Link.exe` before building or replacing binaries.
- **Untracked local build files:** `.gitignore` excludes `.cargo/` (local GNU toolchain wrapper) and `vendor/` (local `idevice` shim wrapping `upstream_idevice = "=0.1.68"`). Keep `Cargo.toml` compatible with `vendor/idevice` and avoid committing `.cargo/` or `vendor/`.
- **Runtime DLLs:** `bins/playfair.dll` and `bins/zlaac.dll` are required at runtime and stay tracked.

## Architecture pointers

Load only the module matching your task branch:

- **Host window, DWM acrylic, resize hit-test, OLE drag-and-drop:** `apps/iphone-link-desktop/src/dcomp_presenter.rs` (`DcompPresenter`, `create_single_dcomp_host`, `DcompHostHooks`, `create_hover_bar_host`, `create_settings_win_host`, `register_ole_drop_target`, `OleDropTarget`). Always release pointer capture and emit touch-up on `WM_CAPTURECHANGED_MSG`.
- **Scroll/swipe physics, pinch zoom, shortcuts:** `apps/iphone-link-desktop/src/native_input.rs` (`ScrollTickPlanner`, `FluidTouchpadEngine`, `NativeInputRouter`, `resolve_global_shortcut`, `stage_norm_to_ios_hid`). Keep discrete mouse wheel ticks (`|delta| % 120 == 0`) separate from Precision Touchpad fractional deltas.
- **UI wiring, touch gestures, Face ID/PIN autofill, file drop handling:** `apps/iphone-link-desktop/src/native_ui.rs` (`run_native_ui`, `HomeBarGestureState`, `RightHoldState`, `map_client_px_to_ios_hid_from_rect_with_crop`) and `apps/iphone-link-desktop/ui/main_window.slint`.
- **Local HTTP router and settings store:** `apps/iphone-link-desktop/src/server_v4.rs`.
- **CoreDevice tunnel, HID reports, pasteboard, AFC file upload:** `crates/iphone-link-apple/src/physical_stream.rs` (`PhysicalHidCommand`, `build_touchscreen_report_58b`, `build_multitouch_report_58b`, `set_iphone_pasteboard_named_item`, `upload_file_to_iphone_with_progress`) and `crates/iphone-link-apple/src/hid.rs` (`dispatch_physical_swipe_direction`, `get_active_rotation_deg`). Rotate viewport-relative swipes through `get_active_rotation_deg()`.
- **AirPlay receiver, H.264 mirror, and AAC audio playback:** `crates/iphone-link-apple/src/airplay/` (`server.rs`, `mirror.rs`, `audio.rs`, `mdns.rs`, `fairplay.rs`) and `crates/iphone-link-apple/src/mirror.rs` (`HandoffAirPlaySink`, `start_airplay_handoff_standby`).
- **App data paths and install modes:** `crates/iphone-link-apple/src/app_paths.rs` (`resolve_app_data_dir_for_exe_dir`). Binaries under `Program Files` store state (`user_settings.json`, `wifi_state.json`, `pairing/`, `ddi/`) in `%LOCALAPPDATA%\iPhoneLink\`; binaries in writable directories run in portable mode next to the executable.
- **Video decode, D3D11 presentation, autorotate, virtual camera host:** `crates/iphone-link-video/src/` (`mf_decoder.rs`, `video_hwnd.rs`, `nv12_hd_shader.rs`, `autorotate.rs`, `vcam_host.rs`).
- **Windows Virtual Camera COM DLL:** `crates/iphone-link-vcam/src/lib.rs`.
- **Audio decode and WASAPI output:** `crates/iphone-link-audio/src/` (`aac_decoder.rs`, `jitter_buffer.rs`, `wasapi_output.rs`).

## Invariants

- **Zero PII in logs and git:** Sanitize diagnostic strings with `diag_log::sanitize_pii_for_diagnostic_log`. Keep `*.plist`, `*.dpapi`, `user_settings.json`, and `wifi_state.json` untracked.
- **Preserve installed user data:** Replacing `C:\Program Files\iPhone Link\iPhone Link.exe` must leave `%LOCALAPPDATA%\iPhoneLink\` untouched so Wi-Fi pairing survives upgrades.
- **Git remotes and commits:** `origin` is the private fork (`wahyuabrory/iphone-link`); `upstream` is `kelvindaniyar/iphone-link`. Use conventional commits (`feat(desktop): ...`, `fix(apple): ...`, `docs: ...`). Push only when explicitly asked.
- **GPL-3.0 attribution:** Keep `LICENSE` intact and preserve attribution to original author Kelvin Daniyar (`@kelvindaniyar`) in `README.md`.
