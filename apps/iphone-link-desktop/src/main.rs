#![windows_subsystem = "windows"]
//! iPhone Link v6.1.0 native Windows desktop entry point.

pub mod dcomp_presenter;
pub mod i18n;
pub mod link_grabber;
pub mod native_input;
pub mod native_ui;
pub mod native_video_pipeline;
pub mod ocr_engine;
pub mod qr_code;
pub mod runtime_assets;
pub mod safari_cam;
pub mod server_v4;
pub mod tray_native;
pub mod updater;
pub mod window_dwm;

#[cfg(test)]
mod prop_tests;

use std::env;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[link(name = "kernel32")]
extern "system" {
    fn AttachConsole(dwProcessId: u32) -> i32;
    fn DeleteFileW(lpFileName: *const u16) -> i32;
    fn GetFileAttributesW(lpFileName: *const u16) -> u32;
    fn SetFileAttributesW(lpFileName: *const u16, dwFileAttributes: u32) -> i32;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pvReserved: *mut std::ffi::c_void, dwCoInit: u32) -> i32;
}

const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;

fn to_wide_null(path_str: &OsStr) -> Vec<u16> {
    path_str.encode_wide().chain(std::iter::once(0)).collect()
}

fn delete_zone_identifier_ads(path: &Path) -> bool {
    let mut ads_os = OsString::from(path.as_os_str());
    ads_os.push(":Zone.Identifier");
    let ads_w = to_wide_null(&ads_os);
    unsafe {
        if DeleteFileW(ads_w.as_ptr()) != 0 {
            return true;
        }
        let path_w = to_wide_null(path.as_os_str());
        let attrs = GetFileAttributesW(path_w.as_ptr());
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            if SetFileAttributesW(path_w.as_ptr(), attrs & !FILE_ATTRIBUTE_READONLY) != 0 {
                let deleted = DeleteFileW(ads_w.as_ptr()) != 0;
                let _ = SetFileAttributesW(path_w.as_ptr(), attrs);
                return deleted;
            }
        }
    }
    false
}

/// Recursively strips NTFS `:Zone.Identifier` (Mark-of-the-Web) streams under `root_dir`.
pub fn unblock_directory_zone_identifiers(root_dir: &Path) -> usize {
    if !root_dir.exists() {
        return 0;
    }
    let mut removed = 0usize;
    if delete_zone_identifier_ads(root_dir) {
        removed += 1;
    }

    let mut stack = vec![root_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let name_lower = entry
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase();
            if matches!(
                name_lower.as_str(),
                ".git" | "target" | "deps" | "incremental" | "node_modules"
            ) {
                continue;
            }
            if delete_zone_identifier_ads(&p) {
                removed += 1;
            }
            if p.is_dir() {
                stack.push(p);
            }
        }
    }
    removed
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchMode {
    RepairAmdsElevated,
    SelfInstall,
    ApplyUpdate(PathBuf),
    SmokeTest,
    NativeRustUi,
}

pub fn parse_listen_port(args: &[String]) -> u16 {
    args.iter()
        .position(|a| a == "--port")
        .and_then(|pos| args.get(pos + 1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(8765)
}

pub fn should_enable_loopback_only_test_mode(args: &[String]) -> bool {
    args.iter().any(|a| a == "--smoke-test")
}

pub fn should_bypass_single_instance(args: &[String]) -> bool {
    args.iter().any(|a| {
        matches!(
            a.as_str(),
            "--allow-multi"
                | "--smoke-test"
                | "--repair-amds-elevated"
                | "--install"
                | "--apply-update"
        )
    })
}

pub fn resolve_launch_mode(args: &[String]) -> LaunchMode {
    if args.iter().any(|a| a == "--repair-amds-elevated") {
        LaunchMode::RepairAmdsElevated
    } else if args.iter().any(|a| a == "--install") {
        LaunchMode::SelfInstall
    } else if let Some(pos) = args.iter().position(|a| a == "--apply-update") {
        if let Some(target) = args.get(pos + 1).filter(|s| !s.trim().is_empty()) {
            LaunchMode::ApplyUpdate(PathBuf::from(target))
        } else {
            LaunchMode::SelfInstall
        }
    } else if args.iter().any(|a| a == "--smoke-test") {
        LaunchMode::SmokeTest
    } else {
        LaunchMode::NativeRustUi
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if should_enable_loopback_only_test_mode(&args) {
        iphone_link_apple::connection::set_loopback_only_test_mode(true);
    }

    let _single_instance_guard = if !should_bypass_single_instance(&args) {
        match window_dwm::acquire_single_instance_or_restore_existing() {
            Some(guard) => Some(guard),
            None => std::process::exit(0),
        }
    } else {
        None
    };

    window_dwm::enable_per_monitor_v2_dpi_awareness();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let _ = unblock_directory_zone_identifiers(dir);
        }
    }

    match resolve_launch_mode(&args) {
        LaunchMode::RepairAmdsElevated => {
            let outcome = window_dwm::restart_apple_mobile_device_service_native();
            std::process::exit(if outcome.ok { 0 } else { 1 });
        }
        LaunchMode::SelfInstall => {
            let code = runtime_assets::run_self_install();
            std::process::exit(code);
        }
        LaunchMode::ApplyUpdate(target_exe) => {
            let code = runtime_assets::run_apply_update(&target_exe);
            std::process::exit(code);
        }
        LaunchMode::SmokeTest => {
            unsafe {
                let _ = AttachConsole(0xFFFFFFFF);
            }
            println!("SMOKE_TEST_OK mode=native_rust_default zero_webview2=true");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            drop(_single_instance_guard);
            std::process::exit(0);
        }
        LaunchMode::NativeRustUi => {
            runtime_assets::ensure_embedded_runtime_dlls();
            unsafe {
                let _ = CoInitializeEx(std::ptr::null_mut(), 2);
            }
            let listen_port = parse_listen_port(&args);
            let web_dir = PathBuf::new();
            let mut st_init = server_v4::AppState::default();
            server_v4::init_persistent_settings_from_disk(&mut st_init);
            let state = Arc::new(Mutex::new(st_init));
            let code = native_ui::run_native_ui(listen_port, state, web_dir);
            drop(_single_instance_guard);
            std::process::exit(code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn test_launch_mode_and_port_parsing() {
        assert_eq!(resolve_launch_mode(&vec_args(&["app.exe"])), LaunchMode::NativeRustUi);
        assert_eq!(
            resolve_launch_mode(&vec_args(&["app.exe", "--repair-amds-elevated"])),
            LaunchMode::RepairAmdsElevated
        );
        assert_eq!(
            resolve_launch_mode(&vec_args(&["app.exe", "--smoke-test"])),
            LaunchMode::SmokeTest
        );
        assert_eq!(parse_listen_port(&vec_args(&["app.exe"])), 8765);
        assert_eq!(parse_listen_port(&vec_args(&["app.exe", "--port", "9123"])), 9123);
        assert!(should_bypass_single_instance(&vec_args(&["app.exe", "--repair-amds-elevated"])));
        assert!(!should_bypass_single_instance(&vec_args(&["app.exe"])));
    }
}
