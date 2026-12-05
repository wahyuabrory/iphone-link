# Changelog

All notable changes to this fork of iPhone Link are documented in this file.

## v6.0.0

### Repository and build
- Promoted the Rust workspace from `rust-v4/` to the repository root (`Cargo.toml`, `apps/`, `crates/`, `bins/`, `tools/`, `scripts/`).
- Removed legacy Python, WebView2, `.bat`, and v2 packaging files.
- Renamed the desktop binary target from `iphone-link-v4` to `iphone-link` and embedded the Windows PE icon resource (`RT_GROUP_ICON` ID 1) directly from `apps/iphone-link-desktop/build.rs`.
- Added `scripts/build-release.ps1` to build a single self-contained standalone executable (`iPhone-Link-v6.0.0.exe`) with embedded `playfair.dll`, `zlaac.dll`, and `iphone_link_vcam.dll`, plus SHA-256 checksums.
- Added built-in `--install` and in-app `--apply-update` self-install/self-update modes that register the virtual camera DLL, refresh shortcuts and Windows Explorer icon cache, and preserve all pairings, PINs, and settings in `%LOCALAPPDATA%\iPhoneLink\`.
- Replaced app and repository icon assets (`assets/iphone_link.ico`, `assets/logo.png`, `assets/logo.svg`, `apps/iphone-link-desktop/ui/assets/logo.png`), set the host `WNDCLASSEXW` icon before `ShowWindow`, and bumped AUMID to `iPhoneLink.NativeRust.6`.
- Added `CONTRIBUTING.md`, `CHANGELOG.md`, and updated `README.md` and `AGENTS.md` for `v6.0.0`.

### Performance
- Removed redundant 60 Hz UI-thread `IDCompositionDevice::Commit()` calls during steady-state DXGI swapchain presentation.
- Replaced the 16-tap bicubic NV12 chroma shader pass with 1-tap hardware bilinear left-cosited chroma sampling.
- Replaced 1 kHz idle polling in `iphone-cdtunnel-io` with a loopback UDP wake socket inside 2-fd `WSAPoll`.
- Eliminated per-packet heap allocations in Wi-Fi TLS-PSK AES-GCM encryption and read directly into the RX cipher buffer.
- Added a 64 KB buffered TCP reader for AirPlay mirror framing and registered MMCSS `Pro Audio` with 24 `waveOut` slots for AirPlay audio.
- Removed 4 Hz Windows Registry reads from the UI timer and stopped pinning decode/render threads to `THREAD_PRIORITY_HIGHEST`.

### AirPlay, audio, and virtual camera
- Added live Auto-to-AirPlay handoff standby with fresh sink startup, LAN-only mDNS advertising (excluding Tailscale/CGNAT `100.64.0.0/10` and APIPA `169.254.0.0/16`), and automatic Control Center swipe when switching to AirPlay.
- Added a fail-soft HID-only CoreDevice companion alongside AirPlay without starting `DisplayService`, keeping the iPhone camera unlocked.
- Prevented iPhone auto-lock during active AirPlay sessions by pulsing UHID keep-awake every 15 s (decoupled from digitizer touch/scroll) and lowering CoreDevice idle keep-awake to 18 s.
- Fixed AirPlay "Unable to Connect" when changing audio routing mid-session by keeping `SETUP type=96` active and preventing Bluetooth A2DP from starting while AirPlay is active or in standby.
- Added a Windows playback device selector in Settings with live zero-disconnect hot-swap.
- Unified virtual camera controls into a single `Webcam Mode` switch that streams the active mirror without disconnecting.

### Windowing, stealth, and UX
- Persisted active mirror window position and size in `user_settings.json` while keeping the idle launch window centered.
- Fixed `Alt+D` Stealth Mode HID delivery by settling fresh `Indigo` sessions, flushing every brightness step, sending dual-channel (`Indigo` + `UniversalHIDService` Consumer Control) steps plus a 650 ms hold, and keeping Windows clicks from waking stealth brightness.
- Separated `Alt+D` (Stealth) and `Alt+U` (Wake/Unlock) cleanly, cleaned up the Settings footer, and removed toast clutter on Stealth, Stream Mode, Webcam, and Audio setting changes.
- Defaulted the app interface and Windows system tray menu to English, added an English/Indonesia Language switcher in Settings, and completed localization across MainWindow, HoverBarWindow, SettingsWindow, and system tray.
- Bound `Alt+H` to Home and `Alt+R` to Restart Connection (always reconnecting in Auto mode for fast, seamless recovery).

### Security
- Fixed reflected HTML escaping on `/c?u=` in the local HTTP router.
- Removed wildcard CORS and added `Origin`/`Host` loopback validation, LAN private-IP checks, body/header size caps, and a 32-thread concurrency cap.
- Restricted the Windows virtual camera shared-memory file (`vcam_frame.bin`) DACL to `SYSTEM`, `Administrators`, the current user, and read-only `LOCAL SERVICE`.
