<div align="center">

<img src="assets/logo.png" alt="iPhone Link Logo" width="108" height="108">

<h1>iPhone Link (Personal Fork)</h1>

<p>Native Windows 10/11 iPhone and iPad screen mirroring and remote control in pure Rust (Slint + DirectComposition).<br>Zero WebView2, zero Python, zero PowerShell.</p>

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-2563EB?style=flat-square" alt="License GPL-3.0"></a>
  <img src="https://img.shields.io/badge/Platform-Windows_10_%26_11_x64-0078D4?style=flat-square" alt="Windows 10 and 11 x64">
  <img src="https://img.shields.io/badge/Stack-Pure_Rust_Slint_DComp-10B981?style=flat-square" alt="Pure Rust Slint DirectComposition">
</p>

</div>

---

This repository is a personal fork and modification of **[iPhone Link](https://github.com/kelvindaniyar/iphone-link)**, originally created by **Kelvin Daniyar (`@kelvindaniyar`)**.

> [!NOTE]
> **Modification notice (GPL-3.0):** Modified from upstream `kelvindaniyar/iphone-link` on 2026-11-29 by `@wahyuabrory`. All original copyright notices and GNU GPL v3.0 terms remain intact in [LICENSE](LICENSE).

## Tribute and attribution

Full credit for the core application, pure-Rust DirectComposition architecture, CoreDevice USB/Wi-Fi streaming, AirPlay receiver, and design foundation belongs to the original creator:

- **Original author:** [Kelvin Daniyar (`@kelvindaniyar`)](https://github.com/kelvindaniyar)
- **Upstream repository:** [kelvindaniyar/iphone-link](https://github.com/kelvindaniyar/iphone-link)
- **Official website:** [kelvindaniyar.github.io/iphone-link](https://kelvindaniyar.github.io/iphone-link/)
- **Support the original author:** [Saweria](https://saweria.co/kelvindaniyar)

Upstream open-source references credited under GPL-3.0:
- [teyboxv1/pane-iphone-mirror-windows](https://github.com/teyboxv1/pane-iphone-mirror-windows) for initial Windows mirroring architecture.
- [jkcoxson/idevice](https://github.com/jkcoxson/idevice) for Rust iOS RemoteXPC, USBMuxD, and CoreDevice HID protocol references.
- [doronz88/pymobiledevice3](https://github.com/doronz88/pymobiledevice3) for RemoteXPC, Lockdown, and iOS HID protocol references.

## What this fork changes

Built on top of upstream's pure-Rust desktop engine (`rust-v4/`), this fork focuses on daily interaction feel, drag-and-drop ergonomics, and desktop reliability:

- **Touch, scroll, and pinch-zoom overhaul:**
  - Drag-slop filtering so micro-movements during clicks stay crisp taps, double-taps, and long presses.
  - Planted zero-velocity scroll stops and anti-tap travel guards so 2-finger trackpad swipes do not launch app icons.
  - Separate handling for discrete mouse wheels and Windows Precision Touchpads.
  - True 2-finger multitouch pinch zoom via `Ctrl+Wheel` using the 5-contact HID touchscreen report.
  - Right-click long press with drag support, wider and easier bottom Home swipe-up, and rotation-aware directional swipes.
  - Proper pointer capture cleanup on focus loss (`WM_CAPTURECHANGED`) so touches never stay stuck down.
- **COM OLE drag-and-drop (`IDropTarget`):**
  - Accepts Explorer files, browser images, URLs, and text directly onto the mirrored iPhone window.
  - Live Apple HIG dotted hover overlay while dragging over the window.
  - Inline pasteboard delivery for images and chunked HouseArrest AFC uploads with progress reporting for documents and large files.
- **Unlock and Settings reliability:**
  - Improved Face ID to passcode auto-fill flow, secure-layer fallback, and clear missing-PIN feedback.
  - Deduplicated Settings slider events, debounced config writes, and zero Rust/Slint compiler warnings.

## Platform support

| Target | Mode | Notes |
|---|---|---|
| iPhone / iPad on iOS 27+ | USB and Wi-Fi HEVC (60 fps) + full control | Full mouse, trackpad, keyboard, pinch zoom, clipboard/OLE drop, OCR, Stealth Dim, and DPAPI-encrypted PIN unlock. |
| iPhone / iPad on iOS 17 to 26 | AirPlay H.264 + AAC (view and audio only) | Local Wi-Fi screen and audio receiver. Input control requires iOS 27+ due to Apple's CoreDevice `DisplayService` restriction. |
| Windows 10 / 11 (64-bit) | Native desktop app | DirectComposition UI with hardware HEVC decode (`Microsoft HEVC Video Extension` + Apple USB Driver required on Windows 10). |

## Controls and shortcuts

| Input | Action |
|---|---|
| Left click / drag | Tap or drag on iPhone |
| Right click / hold + drag | iOS long press (hold to lift and drag) |
| Mouse wheel / 2-finger scroll | Vertical and horizontal iOS scrolling |
| `Ctrl` + Wheel | 2-finger pinch zoom centered at cursor |
| Bottom bar swipe up | Return to Home Screen |
| `Ctrl+A / C / V / X / Z / Y` | iOS `Cmd` select all, copy, smart paste, cut, undo, redo |
| `Ctrl+K` | Toggle keyboard forwarding |
| `Alt+Left` | iOS Swipe Back |
| `Alt+H` / `Alt+M` | Toggle landscape / mute audio |
| `Alt+C` / `Alt+V` / `Alt+B` | Copy OCR / paste PC text / grab link |
| `Alt+D` / `Alt+L` / `Alt+U` | Stealth Dim / lock screen / wake and unlock PIN |
| `F11` | Toggle borderless fullscreen |

## Build and run from source

The active Rust workspace lives in `rust-v4/`. Runtime DLLs (`playfair.dll`, `zlaac.dll`) are in `rust-v4/bins/`.

```powershell
# Type-check the desktop binary
cargo check --manifest-path rust-v4/Cargo.toml --bin iphone-link-v4

# Run debug build
cargo run --manifest-path rust-v4/Cargo.toml --bin iphone-link-v4

# Build optimized release binary
cargo build --release --manifest-path rust-v4/Cargo.toml --bin iphone-link-v4
```

Output binary path: `rust-v4/target/release/iphone-link-v4.exe`.

> [!NOTE]
> `rust-v4/Cargo.toml` points `idevice` at a local shim crate under `rust-v4/vendor/idevice` (gitignored by upstream `.gitignore`). If building from a fresh clone without that directory, restore the local shim or point `idevice` directly at crates.io `idevice = "=0.1.68"`.

## Upgrading an existing install without losing pairing

When installed under `C:\Program Files\iPhone Link\`, persistent data is stored outside the install directory in `%LOCALAPPDATA%\iPhoneLink\` (`pairing/`, `wifi_state.json`, `user_settings.json`, `ddi/`). Replacing the executable preserves your Wi-Fi pairing and settings with no cable re-pairing needed:

1. Close any running `iPhone Link.exe` or `iphone-link-v4.exe`.
2. In an Administrator PowerShell window, overwrite the installed binary:
   ```powershell
   Copy-Item -Force "rust-v4\target\release\iphone-link-v4.exe" "C:\Program Files\iPhone Link\iPhone Link.exe"
   ```
3. Launch `iPhone Link` from your normal shortcut.

When running directly from a writable folder (such as `rust-v4\target\debug\`), the app runs in portable mode and stores config files next to the executable.

## Repository layout

- `rust-v4/apps/iphone-link-desktop/`: Native Slint + DirectComposition desktop shell, input engine, OLE drag-and-drop, OCR, and local HTTP bridge.
- `rust-v4/crates/iphone-link-apple/`: CoreDevice USB/Wi-Fi tunnel, RemotePairing, DisplayService, UniversalHID/Indigo HID, pasteboard, HouseArrest AFC, and AirPlay receiver.
- `rust-v4/crates/iphone-link-video/`: Media Foundation HEVC decoder, D3D11 NV12 shaders, and autorotate logic.
- `rust-v4/crates/iphone-link-audio/`: Adaptive jitter buffer, AAC (`zlaac.dll`), and WASAPI audio output.
- `handset/`: Legacy Python/WebView2 implementation kept for reference.

## License

Released under the **GNU General Public License v3.0**. See [LICENSE](LICENSE).
