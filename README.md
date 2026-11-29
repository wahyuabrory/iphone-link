<div align="center">

<img src="assets/logo.png" alt="iPhone Link logo" width="104" height="104">

<h1>iPhone Link</h1>

<p>Use your iPhone or iPad right from your Windows PC, over USB or Wi-Fi.</p>

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-2563EB?style=flat-square" alt="License GPL-3.0"></a>
  <img src="https://img.shields.io/badge/Windows-10_%26_11_(64--bit)-0078D4?style=flat-square" alt="Windows 10 and 11 64-bit">
</p>

</div>

---

iPhone Link puts your iPhone screen in a lightweight Windows window. You can click, scroll, type, copy-paste, and drop files onto your phone without jailbreaking it.

This is a personal fork of [iPhone Link](https://github.com/kelvindaniyar/iphone-link) by **Kelvin Daniyar (`@kelvindaniyar`)**, with tweaks focused on smoother daily control and drag-and-drop.

## What works on your device

- **iPhone or iPad on iOS 27+:** Full screen mirroring and full remote control over USB or Wi-Fi (mouse, touchpad, keyboard, pinch zoom, clipboard sync, file drop, and PIN unlock).
- **iPhone or iPad on iOS 17 to 26:** Screen and audio mirroring over Wi-Fi via built-in AirPlay. Mouse and keyboard control are not available on iOS 17 to 26 because Apple restricts remote input to iOS 27+.
- **PC:** Windows 10 or Windows 11 (64-bit). On Windows 10, you need the Apple USB driver and Microsoft HEVC Video Extension for USB/Wi-Fi HEVC mode.

## What this fork improves

Compared to upstream `kelvindaniyar/iphone-link`, this fork focuses on how the app feels when you use it all day:

- **Cleaner taps and drags.** Small mouse slips during a click no longer turn into accidental drags, so double-tapping to like posts or hitting small buttons works reliably. If you Alt-Tab away mid-drag, the touch releases cleanly instead of getting stuck.
- **Better scrolling and swiping.** Scrolling stops where you let go instead of sliding past. Two-finger touchpad swipes no longer open apps by accident, and swiping up from the bottom bar to go Home takes much less effort.
- **Pinch to zoom and right-click drag.** Hold `Ctrl` and scroll to pinch-zoom in Photos or Maps. Right-click and hold to long-press, then move the mouse to drag app icons or photos.
- **Drag and drop from anywhere.** Drop files from File Explorer, or drag images, links, and text straight from Chrome or other apps onto the iPhone window. A dotted border appears while you hover, images paste straight into chats or notes, and larger files show upload progress as they transfer.
- **Smoother unlock and settings.** Face ID fallback to PIN unlock handles the keypad more reliably and warns you if no PIN is saved. Sliders in Settings stay responsive instead of freezing while dragged.

## Everyday controls

| Action | How to do it |
|---|---|
| Tap or drag | Left-click or left-click and drag |
| Long press (and drag) | Right-click and hold, then move to drag |
| Scroll | Mouse wheel or two-finger touchpad scroll |
| Pinch to zoom | Hold `Ctrl` + scroll wheel |
| Go Home | Swipe up from the bottom bar |
| Go back | `Alt + Left` |
| Copy, paste, undo, redo | `Ctrl + C`, `Ctrl + V`, `Ctrl + Z`, `Ctrl + Y` |
| Lock / wake and unlock | `Alt + L` / `Alt + U` |
| Dim iPhone screen (Stealth Dim) | `Alt + D` |
| Copy text from screen (OCR) | `Alt + C` |
| Toggle landscape / mute audio | `Alt + H` / `Alt + M` |
| Toggle keyboard forwarding | `Ctrl + K` |
| Fullscreen | `F11` |

## Updating without losing your Wi-Fi pairing

If iPhone Link is already installed in `C:\Program Files\iPhone Link\`, your Wi-Fi pairing, settings, and device cache live separately in `%LOCALAPPDATA%\iPhoneLink\`. You can swap in a newer build without plugging in a cable to pair again:

1. Close any running `iPhone Link.exe` or `iphone-link-v4.exe`.
2. Open PowerShell as Administrator and replace the executable:
   ```powershell
   Copy-Item -Force "rust-v4\target\release\iphone-link-v4.exe" "C:\Program Files\iPhone Link\iPhone Link.exe"
   ```
3. Open iPhone Link from your usual shortcut. Your paired iPhone and settings load automatically.

If you run the executable from a normal writable folder (such as `rust-v4\target\debug\`), it runs in portable mode and stores its config files next to the `.exe`.

---

## For developers

### Architecture at a glance

The active app lives in `rust-v4/` and builds into a single native Windows binary (`iphone-link-v4.exe`) with no WebView2, no Python, and no PowerShell runtime.

- **UI and windowing:** Slint software renderer composited onto a single Win32 DirectComposition HWND, with DWM acrylic backdrop, floating hover bar, standalone Settings window, and an in-process COM `IDropTarget` for OLE drag-and-drop.
- **Apple protocol stack:** Native Rust CoreDevice USB and Wi-Fi RemotePairing tunnel, `DisplayService` HEVC streaming, `UniversalHID` 5-contact multitouch and keyboard reports, `Indigo` hardware buttons, pasteboard sync, HouseArrest AFC file transfer, and an AirPlay H.264/AAC receiver.
- **Media:** Windows Media Foundation HEVC hardware decode, D3D11 NV12 shaders, automatic orientation detection, and WASAPI audio output (`playfair.dll` and `zlaac.dll` live in `rust-v4/bins/`).

### Build from source

Run Cargo from the repository root:

```powershell
# Fast compile check (must pass with zero warnings)
cargo check --manifest-path rust-v4/Cargo.toml --bin iphone-link-v4

# Run debug build
cargo run --manifest-path rust-v4/Cargo.toml --bin iphone-link-v4

# Build release binary -> rust-v4/target/release/iphone-link-v4.exe
cargo build --release --manifest-path rust-v4/Cargo.toml --bin iphone-link-v4
```

Note on dependencies: `rust-v4/Cargo.toml` resolves `idevice` from a local gitignored shim at `rust-v4/vendor/idevice` (wrapping `idevice = "=0.1.68"`). On a fresh clone without that folder, restore the local shim or point `idevice` directly at crates.io `idevice = "=0.1.68"`.

### Repository layout

- `rust-v4/apps/iphone-link-desktop/`: Desktop shell, DirectComposition host, input physics, OLE drag-and-drop, OCR, and Slint UI.
- `rust-v4/crates/iphone-link-apple/`: CoreDevice tunnel, RemotePairing, HID, pasteboard, AFC upload, and AirPlay server.
- `rust-v4/crates/iphone-link-video/`: Media Foundation HEVC decoder, D3D11 presentation, and autorotate.
- `rust-v4/crates/iphone-link-audio/`: Jitter buffer, AAC decode (`zlaac.dll`), and WASAPI output.
- `handset/`: Legacy Python/WebView2 codebase kept as read-only reference.
- `AGENTS.md`: Working instructions and symbol pointers for coding agents.

---

## Credits and license

Big thanks to **[Kelvin Daniyar (`@kelvindaniyar`)](https://github.com/kelvindaniyar)** for building the original iPhone Link and sharing it under GPL-3.0. Almost all of the heavy lifting behind the pure-Rust CoreDevice, DirectComposition, and AirPlay stack is his work.

- Original repository: [kelvindaniyar/iphone-link](https://github.com/kelvindaniyar/iphone-link)
- Official website: [kelvindaniyar.github.io/iphone-link](https://kelvindaniyar.github.io/iphone-link/)
- Support Kelvin Daniyar: [Saweria](https://saweria.co/kelvindaniyar)

Upstream open-source projects credited under GPL-3.0:
- [teyboxv1/pane-iphone-mirror-windows](https://github.com/teyboxv1/pane-iphone-mirror-windows)
- [jkcoxson/idevice](https://github.com/jkcoxson/idevice)
- [doronz88/pymobiledevice3](https://github.com/doronz88/pymobiledevice3)

Modified from upstream on 2026-11-29 by `@wahyuabrory`. Released under the **GNU General Public License v3.0** ([LICENSE](LICENSE)).
