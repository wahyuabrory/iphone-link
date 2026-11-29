# AGENTS.md

Repository instructions for agents working in this fork of `iphone-link`.

## Scope and layout

- Target `rust-v4/` for all product work (`iphone-link-v4` desktop binary and its three workspace crates).
- Treat `handset/` (legacy Python/WebView2) and `docs/` (upstream marketing site) as read-only reference unless a task explicitly names them.

## Build, run, and verify

Run Cargo from the repository root:

```powershell
cargo check --manifest-path rust-v4/Cargo.toml --bin iphone-link-v4
cargo build --release --manifest-path rust-v4/Cargo.toml --bin iphone-link-v4
```

- **Zero-warning gate:** Every Rust or Slint change must pass `cargo check` with zero warnings and zero errors before completion.
- **Process lock:** Stop any running `iphone-link-v4.exe` or `iPhone Link.exe` before building or replacing binaries.
- **Untracked local build files:** `.gitignore` excludes `rust-v4/.cargo/` (local GNU toolchain wrapper) and `rust-v4/vendor/` (local `idevice` shim wrapping `upstream_idevice = "=0.1.68"`). Keep `rust-v4/Cargo.toml` compatible with `vendor/idevice` and avoid committing `.cargo/` or `vendor/`.
- **Runtime DLLs:** `rust-v4/bins/playfair.dll` and `rust-v4/bins/zlaac.dll` are required at runtime and stay tracked.

## Architecture pointers

Load only the module matching your task branch:

- **Host window, DWM acrylic, resize hit-test, OLE drag-and-drop:** `rust-v4/apps/iphone-link-desktop/src/dcomp_presenter.rs` (`DcompPresenter`, `create_single_dcomp_host`, `DcompHostHooks`, `create_hover_bar_host`, `create_settings_win_host`, `register_ole_drop_target`, `OleDropTarget`). Always release pointer capture and emit touch-up on `WM_CAPTURECHANGED_MSG`.
- **Scroll/swipe physics, pinch zoom, shortcuts:** `rust-v4/apps/iphone-link-desktop/src/native_input.rs` (`ScrollTickPlanner`, `FluidTouchpadEngine`, `NativeInputRouter`, `resolve_global_shortcut`, `stage_norm_to_ios_hid`). Keep discrete mouse wheel ticks (`|delta| % 120 == 0`) separate from Precision Touchpad fractional deltas.
- **UI wiring, touch gestures, Face ID/PIN autofill, file drop handling:** `rust-v4/apps/iphone-link-desktop/src/native_ui.rs` (`run_native_ui`, `HomeBarGestureState`, `RightHoldState`, `map_client_px_to_ios_hid_from_rect_with_crop`) and `rust-v4/apps/iphone-link-desktop/ui/main_window.slint`.
- **CoreDevice tunnel, HID reports, pasteboard, AFC file upload:** `rust-v4/crates/iphone-link-apple/src/physical_stream.rs` (`PhysicalHidCommand`, `build_touchscreen_report_58b`, `build_multitouch_report_58b`, `set_iphone_pasteboard_named_item`, `upload_file_to_iphone_with_progress`) and `rust-v4/crates/iphone-link-apple/src/hid.rs` (`dispatch_physical_swipe_direction`, `get_active_rotation_deg`). Rotate viewport-relative swipes through `get_active_rotation_deg()`.
- **App data paths and install modes:** `rust-v4/crates/iphone-link-apple/src/app_paths.rs` (`resolve_app_data_dir_for_exe_dir`). Binaries under `Program Files` store state (`user_settings.json`, `wifi_state.json`, `pairing/`, `ddi/`) in `%LOCALAPPDATA%\iPhoneLink\`; binaries in writable directories run in portable mode next to the executable.
- **Video decode, D3D11 presentation, autorotate:** `rust-v4/crates/iphone-link-video/src/` (`mf_decoder.rs`, `video_hwnd.rs`, `autorotate.rs`).
- **Audio decode and WASAPI output:** `rust-v4/crates/iphone-link-audio/src/` (`aac_decoder.rs`, `jitter_buffer.rs`, `wasapi_output.rs`).

## Invariants

- **Zero PII in logs and git:** Sanitize diagnostic strings with `diag_log::sanitize_pii_for_diagnostic_log`. Keep `*.plist`, `*.dpapi`, `user_settings.json`, and `wifi_state.json` untracked.
- **Preserve installed user data:** Replacing `C:\Program Files\iPhone Link\iPhone Link.exe` must leave `%LOCALAPPDATA%\iPhoneLink\` untouched so Wi-Fi pairing survives upgrades.
- **Git remotes and commits:** `origin` is the private fork (`wahyuabrory/iphone-link`); `upstream` is `kelvindaniyar/iphone-link`. Use conventional commits (`feat(desktop): ...`, `fix(apple): ...`, `docs: ...`). Push only when explicitly asked.
- **GPL-3.0 attribution:** Keep `LICENSE` intact and preserve attribution to original author Kelvin Daniyar (`@kelvindaniyar`) in `README.md`.
