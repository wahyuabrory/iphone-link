# Contributing to iPhone Link

Thank you for contributing to this fork of **iPhone Link**. Keep changes focused, verified, and free of personal device data.

## Prerequisites

- Windows 10 or Windows 11 (64-bit)
- Rust stable toolchain (`x86_64-pc-windows-msvc`)
- Git

## Local setup and build

Clone the repository and run Cargo from the repository root:

```powershell
# Compile check (must pass with 0 warnings and 0 errors)
cargo check --workspace

# Run loopback-safe property tests
$env:IPHONE_LINK_TEST_LOOPBACK_ONLY='1'
cargo test --workspace prop_

# Build the standalone release executable -> dist/iPhone-Link-v6.0.0.exe
.\scripts\build-release.ps1 -Version v6.0.0
```

Stop any running `iPhone Link.exe` or `iphone-link.exe` process before rebuilding or installing over an existing binary.

`Cargo.toml` resolves `idevice` from a local gitignored shim at `vendor/idevice` (wrapping `idevice = "=0.1.68"`). On a fresh clone without `vendor/idevice`, remove `path = "vendor/idevice"` in `Cargo.toml` so Cargo resolves `idevice = "=0.1.68"` directly from crates.io. Do not commit that local change unless requested.

## Reporting issues

Before opening an issue, check existing issues to avoid duplicates. Include:

1. **App version** (for example `v6.0.0`) and install mode (`Program Files` or portable).
2. **Environment:** Windows version/build, iPhone/iPad model, and iOS version.
3. **Connection mode:** USB, Wi-Fi Auto (CoreDevice), or AirPlay.
4. **Steps to reproduce** and what you expected vs. what happened.
5. **Sanitized diagnostic log:** Use **Settings > Device > Copy Diagnostic Log**. Never attach raw UDIDs, IP addresses, PINs, `*.plist`, `*.dpapi`, `user_settings.json`, or `wifi_state.json`.

## Opening a pull request

1. Fork the repository and create a branch from `main` (for example `fix/airplay-mdns` or `feat/settings-language`).
2. Keep each PR focused on one bug fix, feature, or documentation update.
3. Follow [Conventional Commits](https://www.conventionalcommits.org/):
   - `feat(desktop): ...`
   - `fix(apple): ...`
   - `perf(video): ...`
   - `docs: ...`
4. Run all checks before pushing:
   - `cargo check --workspace` must pass with **0 warnings and 0 errors**.
   - `$env:IPHONE_LINK_TEST_LOOPBACK_ONLY='1'; cargo test --workspace prop_` must pass.
5. Confirm `git status` does not include untracked local files (`.cargo/`, `vendor/`, `dist/`, `target/`, `*.plist`, `*.dpapi`, `user_settings.json`, `wifi_state.json`).
6. In the PR description, explain what changed, why, and how you tested it. Attach screenshots or screen recordings for UI changes.

## Project guidelines

- **Zero PII in logs and commits:** Sanitize diagnostic strings with `diag_log::sanitize_pii_for_diagnostic_log`.
- **Preserve installed user data:** Never break upgrades that store Wi-Fi pairing data, encrypted PINs, and settings under `%LOCALAPPDATA%\iPhoneLink\`.
- **Architecture map:** See [AGENTS.md](AGENTS.md) for crate boundaries and key invariants.
- **License:** All contributions are licensed under the **GNU General Public License v3.0** ([LICENSE](LICENSE)). Preserve attribution to original author Kelvin Daniyar (`@kelvindaniyar`) in [README.md](README.md).
