<div align="center">

<img src="assets/logo.png" alt="iPhone Link logo" width="104" height="104">

<h1>iPhone Link</h1>

<p>Mirror and control your iPhone or iPad from Windows over USB or Wi-Fi.</p>

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-2563EB?style=flat-square" alt="License GPL-3.0"></a>
  <img src="https://img.shields.io/badge/Version-v6.0.0-111827?style=flat-square" alt="Version 6.0.0">
  <img src="https://img.shields.io/badge/Windows-10_%26_11_(64--bit)-0078D4?style=flat-square" alt="Windows 10 and 11 64-bit">
</p>

</div>

---

iPhone Link runs your iPhone screen in a native Windows window. Click, scroll, type, copy-paste, drop files, stream AirPlay audio, or publish your phone as a Windows virtual camera without jailbreaking.

This is a fork of [iPhone Link](https://github.com/kelvindaniyar/iphone-link) by **Kelvin Daniyar (`@kelvindaniyar`)**. See [CHANGELOG.md](CHANGELOG.md) for v6.0.0 changes.

## Install and update

iPhone Link ships as a single self-contained executable (`iPhone-Link-v6.0.0.exe`) with all runtime DLLs embedded.

- **Run directly:** Download `iPhone-Link-v6.0.0.exe` and open it.
- **Install or update in one step:** Run `iPhone-Link-v6.0.0.exe --install` (or click **Check for Updates > Install Update** in Settings). It installs to `C:\Program Files\iPhone Link\`, registers the virtual camera driver automatically, and preserves all Wi-Fi pairings, PINs, and settings.

## Compatibility

- **iPhone or iPad on iOS 27+:** Full HEVC mirroring and remote input over USB or Wi-Fi (mouse, touchpad, keyboard, pinch zoom, clipboard sync, file drop, PIN unlock, and AirPlay).
- **iPhone or iPad on iOS 17 to 26:** Wi-Fi AirPlay H.264 video and AAC audio mirroring, plus optional HID-only CoreDevice control when iOS accepts `UniversalHIDService` without `DisplayService`.
- **Windows:** Windows 10 or Windows 11 (64-bit). Windows 10 requires the Apple USB driver and the Microsoft HEVC Video Extension for CoreDevice HEVC mode.

## Everyday controls

| Action | Shortcut or gesture |
|---|---|
| Tap or drag | Left-click or left-click and drag |
| Long press and drag | Right-click and hold, then move |
| Scroll | Mouse wheel or two-finger touchpad scroll |
| Pinch to zoom | Hold `Ctrl` + scroll wheel |
| Go Home | `Alt + H` or swipe up from the bottom bar |
| Go back | `Alt + Left` |
| Restart connection (Auto mode) | `Alt + R` |
| Copy, paste, undo, redo | `Ctrl + C`, `Ctrl + V`, `Ctrl + Z`, `Ctrl + Y` |
| Lock / wake and unlock | `Alt + L` / `Alt + U` |
| Dim iPhone screen (Stealth) | `Alt + D` |
| Copy text from screen (OCR) | `Alt + C` |
| Mute audio | `Alt + M` |
| Toggle keyboard forwarding | `Ctrl + K` |
| Fullscreen | `F11` |

## Build from source

Run Cargo from the repository root:

```powershell
# Compile check (zero warnings)
cargo check --workspace

# Property tests (loopback only)
$env:IPHONE_LINK_TEST_LOOPBACK_ONLY='1'
cargo test --workspace prop_

# Build single standalone release executable -> dist/iPhone-Link-v6.0.0.exe
.\scripts\build-release.ps1 -Version v6.0.0
```

`Cargo.toml` resolves `idevice` from the local gitignored shim at `vendor/idevice` (wrapping `idevice = "=0.1.68"`). On a fresh clone without that folder, point `idevice` in `Cargo.toml` directly to crates.io `idevice = "=0.1.68"`.

## Repository layout

- `apps/iphone-link-desktop/`: Slint UI, DirectComposition host, input router, OLE drag-and-drop, OCR, and local HTTP router.
- `crates/iphone-link-apple/`: CoreDevice USB and Wi-Fi RemotePairing tunnel, HID reports, pasteboard, AFC file upload, and AirPlay server.
- `crates/iphone-link-video/`: Media Foundation HEVC/H.264 decoder, D3D11 NV12 presentation, autorotate, and virtual camera shared-memory host.
- `crates/iphone-link-audio/`: Jitter buffer, AAC decode (`zlaac.dll`), and WASAPI output.
- `crates/iphone-link-vcam/`: Windows Media Foundation virtual camera COM DLL (`iphone_link_vcam.dll`).
- `bins/`: Runtime DLLs (`playfair.dll`, `zlaac.dll`).
- `scripts/`: Release build and packaging scripts (`build-release.ps1`).
- `tools/`: Pure-Rust Windows GNU toolchain wrapper (`rustc_wrap.rs`, `coff_dlltool.rs`).
- `assets/`: Application icon and logos.
- `AGENTS.md`: Coding agent instructions and module pointers.
- `CONTRIBUTING.md`: Contribution guide for local builds, issue reports, and pull requests.

## Credits and license

Created originally by **[Kelvin Daniyar (`@kelvindaniyar`)](https://github.com/kelvindaniyar)** and released under GPL-3.0.

- Original repository: [kelvindaniyar/iphone-link](https://github.com/kelvindaniyar/iphone-link)
- Project site: [kelvindaniyar.github.io/iphone-link](https://kelvindaniyar.github.io/iphone-link/)
- Support Kelvin Daniyar: [Saweria](https://saweria.co/kelvindaniyar)

Upstream open-source projects credited under GPL-3.0:
- [teyboxv1/pane-iphone-mirror-windows](https://github.com/teyboxv1/pane-iphone-mirror-windows)
- [jkcoxson/idevice](https://github.com/jkcoxson/idevice)
- [doronz88/pymobiledevice3](https://github.com/doronz88/pymobiledevice3)

Fork maintained by `@wahyuabrory`. Licensed under the **GNU General Public License v3.0** ([LICENSE](LICENSE)).
