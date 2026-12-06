//! Self-contained runtime DLL materialization, 1-click `--install`, and atomic `--apply-update`.
//!
//! Embeds `playfair.dll`, `zlaac.dll`, and (when built) `iphone_link_vcam.dll` directly inside
//! `iphone-link.exe` so users only ever need a single `.exe` file to install or update while
//! keeping all Wi-Fi pairings, PINs, and settings in `%LOCALAPPDATA%\iPhoneLink\` intact.

use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const EMBEDDED_PLAYFAIR_DLL: &[u8] = include_bytes!("../../../bins/playfair.dll");
const EMBEDDED_ZLAAC_DLL: &[u8] = include_bytes!("../../../bins/zlaac.dll");
const EMBEDDED_VCAM_DLL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/embedded_vcam.dll"));

const INSTALL_DIR: &str = r"C:\Program Files\iPhone Link";
const INSTALLED_EXE_NAME: &str = "iPhone Link.exe";

fn write_blob_if_changed(dst: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    if let Ok(meta) = fs::metadata(dst) {
        if meta.len() as usize == bytes.len() {
            if let Ok(existing) = fs::read(dst) {
                if existing.as_slice() == bytes {
                    return Ok(());
                }
            }
        }
    }
    if let Some(parent) = dst.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = dst.with_extension("dll.tmp");
    fs::write(&tmp, bytes)?;
    if fs::rename(&tmp, dst).is_err() {
        let _ = fs::copy(&tmp, dst);
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

/// Ensures `playfair.dll` and `zlaac.dll` exist in the app runtime directory so a single
/// standalone `iPhone Link.exe` works from any folder without sidecar DLL files.
pub fn ensure_embedded_runtime_dlls() {
    let runtime_dir = iphone_link_apple::app_paths::resolve_app_data_dir().join("runtime");
    let _ = write_blob_if_changed(&runtime_dir.join("playfair.dll"), EMBEDDED_PLAYFAIR_DLL);
    let _ = write_blob_if_changed(&runtime_dir.join("zlaac.dll"), EMBEDDED_ZLAAC_DLL);
}

#[cfg(windows)]
fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn is_process_elevated() -> bool {
    use std::ffi::c_void;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elev = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            (&mut elev as *mut TokenElevation).cast::<c_void>(),
            std::mem::size_of::<TokenElevation>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elev.token_is_elevated != 0
    }
}

#[cfg(windows)]
fn relaunch_self_elevated(args: &str) -> bool {
    use std::ffi::c_void;

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb_w = to_wide_null(OsStr::new("runas"));
    let file_w = to_wide_null(exe.as_os_str());
    let params_w = to_wide_null(OsStr::new(args));
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            file_w.as_ptr(),
            params_w.as_ptr(),
            std::ptr::null(),
            1, // SW_SHOWNORMAL
        )
    };
    rc > 32
}

fn stop_other_instances_except_self() {
    let my_pid = std::process::id();
    for img in ["iPhone Link.exe", "iphone-link.exe", "iphone-link-v4.exe"] {
        let filter = format!("IMAGENAME eq {img}");
        let pid_filter = format!("PID ne {my_pid}");
        let _ = Command::new("taskkill")
            .args(["/F", "/FI", &filter, "/FI", &pid_filter])
            .output();
    }
}

fn copy_exe_with_retry(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let backup = dst.with_extension("exe.old");
    loop {
        let _ = fs::remove_file(&backup);
        if dst.exists() {
            let _ = fs::rename(dst, &backup);
        }
        match fs::copy(src, dst) {
            Ok(_) => {
                let _ = fs::remove_file(&backup);
                return Ok(());
            }
            Err(e) => {
                if backup.exists() && !dst.exists() {
                    let _ = fs::rename(&backup, dst);
                }
                if Instant::now() >= deadline {
                    return Err(format!("copy to {} failed: {e}", dst.display()));
                }
                std::thread::sleep(Duration::from_millis(120));
            }
        }
    }
}

#[cfg(windows)]
#[link(name = "shell32")]
extern "system" {
    fn SHChangeNotify(
        wEventId: i32,
        uFlags: u32,
        dwItem1: *const std::ffi::c_void,
        dwItem2: *const std::ffi::c_void,
    );
}

#[cfg(windows)]
fn notify_shell_icon_cache_refresh() {
    const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
    const SHCNF_IDLIST: u32 = 0x0000;
    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, std::ptr::null(), std::ptr::null());
    }
}

#[cfg(not(windows))]
fn notify_shell_icon_cache_refresh() {}

fn sync_install_dir_dlls_and_register(install_dir: &Path) {
    let _ = write_blob_if_changed(&install_dir.join("playfair.dll"), EMBEDDED_PLAYFAIR_DLL);
    let _ = write_blob_if_changed(&install_dir.join("zlaac.dll"), EMBEDDED_ZLAAC_DLL);
    if !EMBEDDED_VCAM_DLL.is_empty() {
        let vcam_dst = install_dir.join("iphone_link_vcam.dll");
        if write_blob_if_changed(&vcam_dst, EMBEDDED_VCAM_DLL).is_ok() {
            let _ = Command::new("regsvr32").args(["/s"]).arg(&vcam_dst).status();
        }
    }
    // Refresh legacy install_dir\assets\iphone_link.ico and %TEMP%\iPhoneLink\iphone_link.ico
    // so Windows Explorer and fallback loaders never show a stale icon from older versions.
    let legacy_ico = install_dir.join("assets").join("iphone_link.ico");
    if legacy_ico.exists() {
        let _ = write_blob_if_changed(&legacy_ico, crate::server_v4::EMBEDDED_IPHONE_LINK_ICO);
    }
    let temp_ico = std::env::temp_dir().join("iPhoneLink").join("iphone_link.ico");
    if temp_ico.exists() {
        let _ = fs::remove_file(&temp_ico);
    }
}

fn create_start_menu_and_desktop_shortcuts(exe_path: &Path) {
    let exe_str = exe_path.to_string_lossy().replace('\'', "''");
    let dir_str = exe_path
        .parent()
        .map(|p| p.to_string_lossy().replace('\'', "''"))
        .unwrap_or_default();
    let ps_cmd = format!(
        "$ws = New-Object -ComObject WScript.Shell; \
         $locs = @(\"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\iPhone Link.lnk\", \"$env:PUBLIC\\Desktop\\iPhone Link.lnk\"); \
         $legacy = \"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\iPhone Link\\iPhone Link.lnk\"; \
         if (Test-Path $legacy) {{ $locs += $legacy }}; \
         foreach ($l in $locs) {{ try {{ $s = $ws.CreateShortcut($l); $s.TargetPath = '{exe_str}'; $s.WorkingDirectory = '{dir_str}'; $s.IconLocation = '{exe_str},0'; $s.Save() }} catch {{}} }}"
    );
    let _ = Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_cmd])
        .status();
    notify_shell_icon_cache_refresh();
}

/// Ensures Windows Defender Firewall allows inbound LAN-only AirPlay/mDNS traffic for `exe_path`
/// across all network profiles (`Private`, `Public`, `Domain`) while blocking routed/WAN peers
/// (`remoteip=localsubnet`) during elevated install/update.
#[cfg(windows)]
fn ensure_windows_firewall_rule(exe_path: &Path) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if !is_process_elevated() {
        return;
    }
    let prog = exe_path.to_string_lossy().to_string();
    let _ = Command::new("netsh")
        .args(["advfirewall", "firewall", "delete", "rule", "name=iPhone Link"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    let _ = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=iPhone Link",
            "dir=in",
            "action=allow",
            &format!("program={prog}"),
            "remoteip=localsubnet",
            "enable=yes",
            "profile=any",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[cfg(not(windows))]
fn ensure_windows_firewall_rule(_exe_path: &Path) {}

/// Self-installs or upgrades `C:\Program Files\iPhone Link\iPhone Link.exe` + virtual camera DLL
/// in one step while keeping `%LOCALAPPDATA%\iPhoneLink\` (Wi-Fi pairing & settings) untouched.
pub fn run_self_install() -> i32 {
    #[cfg(windows)]
    {
        if !is_process_elevated() {
            return if relaunch_self_elevated("--install") { 0 } else { 1 };
        }
    }
    let Ok(self_exe) = std::env::current_exe() else {
        return 1;
    };
    let install_dir = PathBuf::from(INSTALL_DIR);
    let dst_exe = install_dir.join(INSTALLED_EXE_NAME);

    stop_other_instances_except_self();
    std::thread::sleep(Duration::from_millis(200));

    let same_path = self_exe
        .to_string_lossy()
        .eq_ignore_ascii_case(&dst_exe.to_string_lossy());
    if !same_path {
        if copy_exe_with_retry(&self_exe, &dst_exe).is_err() {
            return 1;
        }
    }
    sync_install_dir_dlls_and_register(&install_dir);
    ensure_windows_firewall_rule(&dst_exe);
    create_start_menu_and_desktop_shortcuts(&dst_exe);

    let _ = Command::new(&dst_exe).spawn();
    0
}

/// Replaces `target_exe` with the current executable (used by in-app 1-click self-update),
/// preserving all user pairings and settings, then relaunches `target_exe`.
pub fn run_apply_update(target_exe: &Path) -> i32 {
    let needs_admin = target_exe
        .to_string_lossy()
        .to_ascii_lowercase()
        .contains("program files");
    #[cfg(windows)]
    {
        if needs_admin && !is_process_elevated() {
            let arg = format!("--apply-update \"{}\"", target_exe.display());
            return if relaunch_self_elevated(&arg) { 0 } else { 1 };
        }
    }
    let Ok(self_exe) = std::env::current_exe() else {
        return 1;
    };

    // Wait briefly for the previous process to exit cleanly, then force-stop if still lingering.
    std::thread::sleep(Duration::from_millis(450));
    stop_other_instances_except_self();
    std::thread::sleep(Duration::from_millis(150));

    if copy_exe_with_retry(&self_exe, target_exe).is_err() {
        return 1;
    }
    if let Some(dir) = target_exe.parent() {
        sync_install_dir_dlls_and_register(dir);
    }
    ensure_windows_firewall_rule(target_exe);
    notify_shell_icon_cache_refresh();
    let _ = Command::new(target_exe).spawn();
    0
}
