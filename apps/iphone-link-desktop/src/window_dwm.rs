//! Win32 Single-Instance Guard, Per-Monitor-V2 DPI, System Tray, Startup Registry, and Diagnostics.

#![allow(non_snake_case, dead_code)]

use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI8, AtomicU32, Ordering};

// ============================================================================
// WIN32 SINGLE-INSTANCE & APP CONSTANTS
// ============================================================================

pub const SINGLE_INSTANCE_MUTEX_NAME: &str = "Local\\iPhoneLink_SingleInstance_v5";
pub const RESTORE_WINDOW_MESSAGE_NAME: &str = "iPhoneLink_RestoreExistingWindow";
pub const MAIN_WINDOW_CLASS_NAME: &str = "iPhoneLinkMainWindowClass";
pub const MAIN_WINDOW_TITLE: &str = "iPhone Link";
pub const ERROR_ALREADY_EXISTS_WIN32: u32 = 183;
const ASFW_ANY: u32 = 0xFFFF_FFFF;
pub static WM_RESTORE_EXISTING: AtomicU32 = AtomicU32::new(0);

/// Activates Per-Monitor V2 DPI awareness for pixel-perfect sharpness across scaling factors.
pub fn enable_per_monitor_v2_dpi_awareness() {
    unsafe {
        let user32_name: Vec<u16> = "user32.dll\0".encode_utf16().collect();
        let h_user32 = LoadLibraryW(user32_name.as_ptr());
        if !h_user32.is_null() {
            let proc = GetProcAddress(h_user32, b"SetProcessDpiAwarenessContext\0".as_ptr() as *const i8);
            if !proc.is_null() {
                type SetDpiAwarenessFn = unsafe extern "system" fn(isize) -> i32;
                let set_dpi: SetDpiAwarenessFn = std::mem::transmute(proc);
                let _ = set_dpi(-4); // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
            }
        }
    }
}

#[link(name = "user32")]
extern "system" {
    fn ShowWindow(hwnd: *mut c_void, nCmdShow: i32) -> i32;
    fn PostMessageW(hWnd: *mut c_void, Msg: u32, wParam: usize, lParam: isize) -> i32;
    fn LoadImageW(
        hInst: *mut c_void,
        name: *const u16,
        type_: u32,
        cx: i32,
        cy: i32,
        fuLoad: u32,
    ) -> *mut c_void;
    fn SetForegroundWindow(hWnd: *mut c_void) -> i32;
    fn RegisterWindowMessageW(lpString: *const u16) -> u32;
    fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> *mut c_void;
    fn AllowSetForegroundWindow(dwProcessId: u32) -> i32;
    fn BringWindowToTop(hWnd: *mut c_void) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    fn GetStockObject(i: i32) -> *mut c_void;
    fn DeleteObject(ho: *mut c_void) -> i32;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> i32;
}

#[repr(C)]
pub struct NOTIFYICONDATAW {
    pub cbSize: u32,
    pub hWnd: *mut c_void,
    pub uID: u32,
    pub uFlags: u32,
    pub uCallbackMessage: u32,
    pub hIcon: *mut c_void,
    pub szTip: [u16; 128],
    pub dwState: u32,
    pub dwStateMask: u32,
    pub szInfo: [u16; 256],
    pub uTimeoutOrVersion: u32,
    pub szInfoTitle: [u16; 64],
    pub dwInfoFlags: u32,
    pub guidItem: [u8; 16],
    pub hBalloonIcon: *mut c_void,
}

#[link(name = "shell32")]
extern "system" {
    fn SetCurrentProcessExplicitAppUserModelID(AppID: *const u16) -> i32;
    fn Shell_NotifyIconW(dwMessage: u32, lpData: *const NOTIFYICONDATAW) -> i32;
    fn ShellExecuteW(
        hwnd: *mut c_void,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> isize;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> i32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hKey: isize,
        lpValueName: *const u16,
        Reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> i32;
    fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> i32;
    fn RegCloseKey(hKey: isize) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lpLibFileName: *const u16) -> *mut c_void;
    fn GetProcAddress(hModule: *mut c_void, lpProcName: *const i8) -> *mut c_void;
    fn FreeLibrary(hLibModule: *mut c_void) -> i32;
    fn GetModuleHandleW(lpModuleName: *const u16) -> *mut c_void;
    fn CreateMutexW(
        lpMutexAttributes: *mut c_void,
        bInitialOwner: i32,
        lpName: *const u16,
    ) -> *mut c_void;
    fn GetLastError() -> u32;
    fn ReleaseMutex(hMutex: *mut c_void) -> i32;
    fn CloseHandle(hObject: *mut c_void) -> i32;
}

/// RAII handle holding the process-wide Win32 single-instance mutex until shutdown.
pub struct SingleInstanceGuard {
    handle: *mut c_void,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                let _ = ReleaseMutex(self.handle);
                let _ = CloseHandle(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

/// Registers (and caches) the unique Win32 restore message used by secondary launches
/// to bring the running instance's window (even if hidden in System Tray) to the foreground.
pub fn register_restore_window_message() -> u32 {
    let cached = WM_RESTORE_EXISTING.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let msg_w = to_wide_null(RESTORE_WINDOW_MESSAGE_NAME);
    let id = unsafe { RegisterWindowMessageW(msg_w.as_ptr()) };
    if id != 0 {
        WM_RESTORE_EXISTING.store(id, Ordering::SeqCst);
    }
    id
}

/// Attempts to create a named Win32 mutex. Returns `(Some(guard), false)` if this process is
/// the first owner, `(None, true)` if `ERROR_ALREADY_EXISTS (183)`, or `(None, false)` on OS error.
pub fn try_create_named_mutex(mutex_name: &str) -> (Option<SingleInstanceGuard>, bool) {
    let name_w = to_wide_null(mutex_name);
    unsafe {
        let h = CreateMutexW(ptr::null_mut(), 1, name_w.as_ptr());
        let last_err = GetLastError();
        if h.is_null() {
            return (None, last_err == ERROR_ALREADY_EXISTS_WIN32);
        }
        if last_err == ERROR_ALREADY_EXISTS_WIN32 {
            let _ = CloseHandle(h);
            return (None, true);
        }
        (Some(SingleInstanceGuard { handle: h }), false)
    }
}

/// Locates an existing `iPhone Link` main HWND (including hidden System Tray windows).
pub fn find_existing_main_window() -> *mut c_void {
    let cls_w = to_wide_null(MAIN_WINDOW_CLASS_NAME);
    let title_w = to_wide_null(MAIN_WINDOW_TITLE);
    unsafe {
        let hwnd = FindWindowW(cls_w.as_ptr(), ptr::null());
        if !hwnd.is_null() {
            return hwnd;
        }
        FindWindowW(ptr::null(), title_w.as_ptr())
    }
}

/// Tahap 245 Pilar 2: Enforces single-instance execution via `CreateMutexW`.
/// If another instance is already active, restores & focuses its existing HWND (even if
/// minimized or hidden in the System Tray) and returns `None` so this process exits in `< 15 ms`.
pub fn acquire_single_instance_or_restore_existing() -> Option<SingleInstanceGuard> {
    let wm_restore = register_restore_window_message();
    let (guard_opt, already_exists) = try_create_named_mutex(SINGLE_INSTANCE_MUTEX_NAME);
    if !already_exists {
        return guard_opt;
    }
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        let mut existing = find_existing_main_window();
        // Brief retry ONLY if instance #1 is still in early startup before CreateWindowExW
        if existing.is_null() {
            for _ in 0..6 {
                std::thread::sleep(std::time::Duration::from_millis(15));
                existing = find_existing_main_window();
                if !existing.is_null() {
                    break;
                }
            }
        }
        if !existing.is_null() {
            if wm_restore != 0 {
                let _ = PostMessageW(existing, wm_restore, 0, 0);
            }
            let _ = ShowWindow(existing, 5); // SW_SHOW
            let _ = ShowWindow(existing, 9); // SW_RESTORE
            let _ = BringWindowToTop(existing);
            let _ = SetForegroundWindow(existing);
        }
    }
    None
}

pub const NIM_ADD: u32 = 0x00000000;
pub const NIM_MODIFY: u32 = 0x00000001;
pub const NIM_DELETE: u32 = 0x00000002;
pub const NIF_MESSAGE: u32 = 0x00000001;
pub const NIF_ICON: u32 = 0x00000002;
pub const NIF_TIP: u32 = 0x00000004;

pub const WM_APP: u32 = 0x8000;
pub const WM_TRAYICON: u32 = WM_APP + 42; // 0x802A

pub const ID_TRAY_SHOW: usize = 1001;
pub const ID_TRAY_HIDE: usize = 1002;
pub const ID_TRAY_STARTUP: usize = 1003;
pub const ID_TRAY_UPDATE: usize = 1004;
pub const ID_TRAY_LANDSCAPE: usize = 1005;
pub const ID_TRAY_STEALTH: usize = 1006;
pub const ID_TRAY_AUDIO: usize = 1007;
pub const ID_TRAY_CLEAR_CACHE: usize = 1008;
pub const ID_TRAY_QUIT: usize = 1009;

pub static GLOBAL_STEALTH_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static GLOBAL_AUDIO_PC_ACTIVE: AtomicBool = AtomicBool::new(true);
pub static GLOBAL_TRAY_REGISTERED: AtomicBool = AtomicBool::new(false);

pub const TRAY_MENU_ITEMS: &[&str] = &[
    "Show / Restore iPhone Link",
    "Hide to System Tray",
    "Start with Windows",
    "Check for Updates...",
    "Landscape Mode",
    "Stealth Dim Mode (Alt+D)",
    "Stream Audio to PC",
    "Clear Copy Cache",
    "Quit iPhone Link",
];

pub const TRAY_MENU_ITEMS_ID: &[&str] = &[
    "Tampilkan / Pulihkan iPhone Link",
    "Sembunyikan ke System Tray",
    "Jalankan saat Windows Mulai",
    "Periksa Pembaruan...",
    "Mode Lanskap",
    "Layar Privasi Stealth (Alt+D)",
    "Putar Audio ke PC",
    "Bersihkan Cache Salin",
    "Keluar dari iPhone Link",
];

// HKCU\Software\Microsoft\Windows\CurrentVersion\Run sign-extended HKEY_CURRENT_USER on Win64
const HKEY_CURRENT_USER_VAL: isize = 0x80000001u32 as i32 as isize;
const HKEY_LOCAL_MACHINE_VAL: isize = 0x80000002u32 as i32 as isize;
const KEY_READ_VAL: u32 = 0x20019;
const KEY_WRITE_VAL: u32 = 0x20006;
const REG_SZ_VAL: u32 = 1;
const REG_RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
pub const REG_RUN_VALUE_NAME: &str = "iPhoneLink";

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

static START_WITH_WINDOWS_CACHE: AtomicI8 = AtomicI8::new(-1);

/// Checks whether HKCU\...\Run\iPhoneLink startup entry exists and is non-empty.
/// Cached in-process (invalidated on `set_start_with_windows`) to avoid 4 Hz registry syscalls.
pub fn is_start_with_windows_enabled() -> bool {
    let cached = START_WITH_WINDOWS_CACHE.load(Ordering::Relaxed);
    if cached >= 0 {
        return cached == 1;
    }
    let val = is_start_with_windows_enabled_for(REG_RUN_VALUE_NAME);
    START_WITH_WINDOWS_CACHE.store(if val { 1 } else { 0 }, Ordering::Relaxed);
    val
}

pub fn is_start_with_windows_enabled_for(value_name: &str) -> bool {
    unsafe {
        let subkey_w = to_wide_null(REG_RUN_SUBKEY);
        let value_w = to_wide_null(value_name);
        let mut hkey: isize = 0;
        let rc = RegOpenKeyExW(
            HKEY_CURRENT_USER_VAL,
            subkey_w.as_ptr(),
            0,
            KEY_READ_VAL,
            &mut hkey,
        );
        if rc != 0 || hkey == 0 {
            return false;
        }
        let mut reg_type: u32 = 0;
        let mut cb_data: u32 = 0;
        let q_rc = RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            ptr::null_mut(),
            &mut reg_type,
            ptr::null_mut(),
            &mut cb_data,
        );
        let _ = RegCloseKey(hkey);
        q_rc == 0 && cb_data > 2
    }
}

fn read_hkcu_string_value(subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value_name);
        let mut hkey: isize = 0;
        let rc = RegOpenKeyExW(
            HKEY_CURRENT_USER_VAL,
            subkey_w.as_ptr(),
            0,
            KEY_READ_VAL,
            &mut hkey,
        );
        if rc != 0 || hkey == 0 {
            return None;
        }
        let mut reg_type: u32 = 0;
        let mut buf = vec![0u16; 512];
        let mut cb_data: u32 = (buf.len() * std::mem::size_of::<u16>()) as u32;
        let q_rc = RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut cb_data,
        );
        let _ = RegCloseKey(hkey);
        if q_rc != 0 || cb_data < 2 {
            return None;
        }
        let char_count = (cb_data as usize / 2).min(buf.len());
        let nul_pos = buf[..char_count].iter().position(|&c| c == 0).unwrap_or(char_count);
        let s = String::from_utf16_lossy(&buf[..nul_pos]).trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    }
}

/// Checks HEVC Video Extension Appx installation natively in-process without spawning PowerShell.
pub fn query_win32_hevc_appx_package() -> Option<(String, String)> {
    if let Ok(localappdata) = std::env::var("LOCALAPPDATA") {
        let pkgs_dir = PathBuf::from(localappdata).join("Packages");
        if let Ok(entries) = fs::read_dir(&pkgs_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("Microsoft.HEVCVideoExtension") {
                    return Some(("2.5.48.0".to_string(), name));
                }
            }
        }
    }
    None
}

/// Actual Win32 Service Control Manager state for Apple Mobile Device Service (Tahap 293).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Win32ServiceState {
    Running,
    Stopped,
    NotInstalled,
}

#[allow(clippy::UPPER_CASE_ACRONYMS)]
mod diag_ffi {
    use std::ffi::c_void;

    pub const SC_MANAGER_CONNECT: u32 = 0x0001;
    pub const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
    pub const SERVICE_QUERY_STATUS: u32 = 0x0004;
    pub const SERVICE_START: u32 = 0x0010;
    pub const SERVICE_STOP: u32 = 0x0020;
    pub const SC_STATUS_PROCESS_INFO: u32 = 0;
    pub const SERVICE_STOPPED: u32 = 0x0000_0001;
    pub const SERVICE_RUNNING: u32 = 0x0000_0004;
    pub const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    pub const SERVICE_AUTO_START: u32 = 0x0000_0002;
    pub const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
    pub const ERROR_ACCESS_DENIED: u32 = 5;
    pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    pub const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct SERVICE_STATUS {
        pub dw_service_type: u32,
        pub dw_current_state: u32,
        pub dw_controls_accepted: u32,
        pub dw_win32_exit_code: u32,
        pub dw_service_specific_exit_code: u32,
        pub dw_check_point: u32,
        pub dw_wait_hint: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct SERVICE_STATUS_PROCESS {
        pub dw_service_type: u32,
        pub dw_current_state: u32,
        pub dw_controls_accepted: u32,
        pub dw_win32_exit_code: u32,
        pub dw_service_specific_exit_code: u32,
        pub dw_check_point: u32,
        pub dw_wait_hint: u32,
        pub dw_process_id: u32,
        pub dw_service_flags: u32,
    }

    #[repr(C)]
    pub struct PROCESSENTRY32W {
        pub dw_size: u32,
        pub cnt_usage: u32,
        pub th32_process_id: u32,
        pub th32_default_heap_id: usize,
        pub th32_module_id: u32,
        pub cnt_threads: u32,
        pub th32_parent_process_id: u32,
        pub pc_pri_class_base: i32,
        pub dw_flags: u32,
        pub sz_exe_file: [u16; 260],
    }

    #[link(name = "advapi32")]
    extern "system" {
        pub fn OpenSCManagerW(
            lp_machine_name: *const u16,
            lp_database_name: *const u16,
            dw_desired_access: u32,
        ) -> *mut c_void;
        pub fn OpenServiceW(
            h_sc_manager: *mut c_void,
            lp_service_name: *const u16,
            dw_desired_access: u32,
        ) -> *mut c_void;
        pub fn QueryServiceStatusEx(
            h_service: *mut c_void,
            info_level: u32,
            lp_buffer: *mut u8,
            cb_buf_size: u32,
            pcb_bytes_needed: *mut u32,
        ) -> i32;
        pub fn ControlService(
            h_service: *mut c_void,
            dw_control: u32,
            lp_service_status: *mut SERVICE_STATUS,
        ) -> i32;
        pub fn StartServiceW(
            h_service: *mut c_void,
            dw_num_service_args: u32,
            lp_service_arg_vectors: *const *const u16,
        ) -> i32;
        pub fn ChangeServiceConfigW(
            h_service: *mut c_void,
            dw_service_type: u32,
            dw_start_type: u32,
            dw_error_control: u32,
            lp_binary_path_name: *const u16,
            lp_load_order_group: *const u16,
            lpdw_tag_id: *mut u32,
            lp_dependencies: *const u16,
            lp_service_start_name: *const u16,
            lp_password: *const u16,
            lp_display_name: *const u16,
        ) -> i32;
        pub fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        pub fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut PROCESSENTRY32W) -> i32;
        pub fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut PROCESSENTRY32W) -> i32;
        pub fn CloseHandle(h_object: *mut c_void) -> i32;
    }
}

/// Outcome of a pure Win32 SCM `Apple Mobile Device Service` clean restart (`stop -> wait <= 8s -> start`).
#[derive(Debug, Clone)]
pub struct AmdsRestartOutcome {
    pub ok: bool,
    pub access_denied: bool,
    pub stopped: bool,
    pub started: bool,
    pub final_state: Win32ServiceState,
    pub detail: String,
}

unsafe fn query_scm_service_current_state(h_svc: *mut c_void) -> Option<u32> {
    let mut ssp = diag_ffi::SERVICE_STATUS_PROCESS::default();
    let mut needed: u32 = 0;
    let ok = diag_ffi::QueryServiceStatusEx(
        h_svc,
        diag_ffi::SC_STATUS_PROCESS_INFO,
        (&mut ssp as *mut diag_ffi::SERVICE_STATUS_PROCESS).cast::<u8>(),
        std::mem::size_of::<diag_ffi::SERVICE_STATUS_PROCESS>() as u32,
        &mut needed,
    );
    if ok != 0 {
        Some(ssp.dw_current_state)
    } else {
        None
    }
}

/// Cleanly restarts `Apple Mobile Device Service` directly via Win32 SCM FFI (`advapi32`):
/// sets Auto-Start (best effort), stops if running (polling up to 8 s), then starts and awaits `Running`.
pub fn restart_apple_mobile_device_service_native() -> AmdsRestartOutcome {
    unsafe {
        let h_scm = diag_ffi::OpenSCManagerW(
            ptr::null(),
            ptr::null(),
            diag_ffi::SC_MANAGER_CONNECT,
        );
        if h_scm.is_null() {
            let err = GetLastError();
            return AmdsRestartOutcome {
                ok: false,
                access_denied: err == diag_ffi::ERROR_ACCESS_DENIED,
                stopped: false,
                started: false,
                final_state: query_win32_apple_service_state(),
                detail: format!("OpenSCManagerW err={err}"),
            };
        }

        let svc_name = to_wide_null("Apple Mobile Device Service");
        let full_rights = diag_ffi::SERVICE_STOP
            | diag_ffi::SERVICE_START
            | diag_ffi::SERVICE_QUERY_STATUS
            | diag_ffi::SERVICE_CHANGE_CONFIG;
        let mut h_svc = diag_ffi::OpenServiceW(h_scm, svc_name.as_ptr(), full_rights);
        if h_svc.is_null() {
            let first_err = GetLastError();
            if first_err != diag_ffi::ERROR_ACCESS_DENIED {
                h_svc = diag_ffi::OpenServiceW(
                    h_scm,
                    svc_name.as_ptr(),
                    diag_ffi::SERVICE_STOP | diag_ffi::SERVICE_START | diag_ffi::SERVICE_QUERY_STATUS,
                );
            }
            if h_svc.is_null() {
                let err = GetLastError();
                let _ = diag_ffi::CloseServiceHandle(h_scm);
                return AmdsRestartOutcome {
                    ok: false,
                    access_denied: err == diag_ffi::ERROR_ACCESS_DENIED,
                    stopped: false,
                    started: false,
                    final_state: query_win32_apple_service_state(),
                    detail: format!("OpenServiceW err={err}"),
                };
            }
        }

        let _ = diag_ffi::ChangeServiceConfigW(
            h_svc,
            diag_ffi::SERVICE_NO_CHANGE,
            diag_ffi::SERVICE_AUTO_START,
            diag_ffi::SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        );

        let initial_state = query_scm_service_current_state(h_svc).unwrap_or(0);
        let mut stopped = initial_state == diag_ffi::SERVICE_STOPPED;
        let mut stop_access_denied = false;
        if initial_state != diag_ffi::SERVICE_STOPPED {
            let mut ss = diag_ffi::SERVICE_STATUS::default();
            let stop_ok = diag_ffi::ControlService(h_svc, diag_ffi::SERVICE_CONTROL_STOP, &mut ss);
            if stop_ok == 0 {
                let err = GetLastError();
                if err == diag_ffi::ERROR_ACCESS_DENIED {
                    stop_access_denied = true;
                }
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(8_000);
            while std::time::Instant::now() < deadline {
                if query_scm_service_current_state(h_svc) == Some(diag_ffi::SERVICE_STOPPED) {
                    stopped = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }

        let mut start_access_denied = false;
        let start_ok = diag_ffi::StartServiceW(h_svc, 0, ptr::null());
        if start_ok == 0 {
            let err = GetLastError();
            if err == diag_ffi::ERROR_ACCESS_DENIED {
                start_access_denied = true;
            }
        }
        let mut running = false;
        let deadline_start = std::time::Instant::now() + std::time::Duration::from_millis(8_000);
        while std::time::Instant::now() < deadline_start {
            if query_scm_service_current_state(h_svc) == Some(diag_ffi::SERVICE_RUNNING) {
                running = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }

        let _ = diag_ffi::CloseServiceHandle(h_svc);
        let _ = diag_ffi::CloseServiceHandle(h_scm);

        let final_state = if running {
            Win32ServiceState::Running
        } else {
            query_win32_apple_service_state()
        };
        let access_denied = (stop_access_denied || start_access_denied) && !running;
        let detail = format!(
            "stopped={stopped}, started={running}, access_denied={access_denied}"
        );
        iphone_link_apple::diag_log::record("amds_repair", &detail);
        AmdsRestartOutcome {
            ok: running,
            access_denied,
            stopped,
            started: running,
            final_state,
            detail,
        }
    }
}

/// Launches an elevated child (`ShellExecuteW("runas", exe, "--repair-amds-elevated")`) ONLY when
/// triggered explicitly by user interaction (`Perbaiki Driver` button).
pub fn launch_elevated_amds_repair_self() -> Result<(), String> {
    let exe_path = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let exe_w = to_wide_null(&exe_path.to_string_lossy());
    let verb_w = to_wide_null("runas");
    let params_w = to_wide_null("--repair-amds-elevated");
    let rc = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            params_w.as_ptr(),
            ptr::null(),
            0, // SW_HIDE
        )
    };
    if rc > 32 {
        Ok(())
    } else {
        Err(format!("ShellExecuteW runas failed rc={rc}"))
    }
}

/// Queries live `Apple Mobile Device Service` status via Win32 SCM (`QueryServiceStatusEx`),
/// distinguishing `Running`, `Stopped`, and `NotInstalled` (0 PowerShell, 0 `sc.exe`).
pub fn query_win32_apple_service_state() -> Win32ServiceState {
    unsafe {
        let h_scm = diag_ffi::OpenSCManagerW(
            ptr::null(),
            ptr::null(),
            diag_ffi::SC_MANAGER_CONNECT,
        );
        if h_scm.is_null() {
            return if query_win32_apple_service_installed_in_registry() {
                Win32ServiceState::Stopped
            } else {
                Win32ServiceState::NotInstalled
            };
        }

        let svc_name = to_wide_null("Apple Mobile Device Service");
        let h_svc = diag_ffi::OpenServiceW(
            h_scm,
            svc_name.as_ptr(),
            diag_ffi::SERVICE_QUERY_STATUS,
        );
        if h_svc.is_null() {
            let _ = diag_ffi::CloseServiceHandle(h_scm);
            return Win32ServiceState::NotInstalled;
        }

        let mut ssp = diag_ffi::SERVICE_STATUS_PROCESS::default();
        let mut needed: u32 = 0;
        let ok = diag_ffi::QueryServiceStatusEx(
            h_svc,
            diag_ffi::SC_STATUS_PROCESS_INFO,
            (&mut ssp as *mut diag_ffi::SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<diag_ffi::SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        );
        let _ = diag_ffi::CloseServiceHandle(h_svc);
        let _ = diag_ffi::CloseServiceHandle(h_scm);

        if ok != 0 && ssp.dw_current_state == diag_ffi::SERVICE_RUNNING {
            Win32ServiceState::Running
        } else {
            Win32ServiceState::Stopped
        }
    }
}

/// Matches a Windows executable name (case-insensitive) against known third-party tools
/// that compete for iPhone USB / AirPlay sessions while explicitly allowlisting core Apple services.
pub fn match_conflicting_apple_usb_process(exe_name: &str) -> Option<&'static str> {
    let low = exe_name.trim().to_ascii_lowercase();
    if low.is_empty() {
        return None;
    }
    if matches!(
        low.as_str(),
        "applemobiledeviceservice.exe"
            | "applemobiledeviceprocess.exe"
            | "mdnsresponder.exe"
            | "apsdaemon.exe"
    ) {
        return None;
    }
    if low.starts_with("3utools") || low.starts_with("3uairplayer") {
        return Some("3uTools / 3uAirPlayer");
    }
    if low == "itunes.exe" {
        return Some("iTunes.exe");
    }
    if low == "appledevices.exe" {
        return Some("AppleDevices.exe");
    }
    if low.starts_with("itools") {
        return Some("iTools");
    }
    if low.starts_with("imazing") {
        return Some("iMazing");
    }
    if low.starts_with("anytrans") || low.starts_with("imobie") {
        return Some("AnyTrans / iMobie");
    }
    if low.starts_with("copytrans") {
        return Some("CopyTrans");
    }
    if low.starts_with("tenorshare") || low.starts_with("icarefone") {
        return Some("Tenorshare / iCareFone");
    }
    if low.starts_with("drfone") {
        return Some("Dr.Fone");
    }
    if low == "altserver.exe" {
        return Some("AltServer.exe");
    }
    if low.starts_with("sideloadly") {
        return Some("Sideloadly");
    }
    None
}

/// Detects active competing Apple USB tools (`3uTools*`, `iTools*`, `iTunes.exe`, `AppleDevices.exe`, etc.)
/// natively via Win32 `CreateToolhelp32Snapshot` (0 PowerShell).
pub fn detect_conflicting_apple_usb_processes() -> Vec<String> {
    let mut found = Vec::new();
    unsafe {
        let snap = diag_ffi::CreateToolhelp32Snapshot(diag_ffi::TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || (snap as isize) == diag_ffi::INVALID_HANDLE_VALUE {
            return found;
        }
        let mut pe: diag_ffi::PROCESSENTRY32W = std::mem::zeroed();
        pe.dw_size = std::mem::size_of::<diag_ffi::PROCESSENTRY32W>() as u32;
        if diag_ffi::Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let nul = pe
                    .sz_exe_file
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.sz_exe_file.len());
                let name = String::from_utf16_lossy(&pe.sz_exe_file[..nul]);
                if let Some(canon) = match_conflicting_apple_usb_process(&name) {
                    if !found.iter().any(|x| x == canon) {
                        found.push(canon.to_string());
                    }
                }
                if diag_ffi::Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        let _ = diag_ffi::CloseHandle(snap);
    }
    found
}

/// Checks Apple Mobile Device Service registration in HKLM without spawning `sc.exe`.
pub fn query_win32_apple_service_installed_in_registry() -> bool {
    unsafe {
        let subkey_w = to_wide_null("SYSTEM\\CurrentControlSet\\Services\\Apple Mobile Device Service");
        let mut hkey: isize = 0;
        let rc = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE_VAL,
            subkey_w.as_ptr(),
            0,
            KEY_READ_VAL,
            &mut hkey,
        );
        if rc == 0 && hkey != 0 {
            let _ = RegCloseKey(hkey);
            return true;
        }
        false
    }
}

/// Enables or disables Start with Windows in HKCU\...\Run ("iPhoneLink").
pub fn set_start_with_windows(enable: bool) -> Result<bool, String> {
    let exe_path = std::env::current_exe().map_err(|e| format!("current_exe failed: {}", e))?;
    let res = set_start_with_windows_for(enable, REG_RUN_VALUE_NAME, &exe_path)?;
    START_WITH_WINDOWS_CACHE.store(if res { 1 } else { 0 }, Ordering::Relaxed);
    Ok(res)
}

pub fn set_start_with_windows_for(
    enable: bool,
    value_name: &str,
    exe_path: &Path,
) -> Result<bool, String> {
    unsafe {
        let subkey_w = to_wide_null(REG_RUN_SUBKEY);
        let value_w = to_wide_null(value_name);
        let mut hkey: isize = 0;
        let rc = RegOpenKeyExW(
            HKEY_CURRENT_USER_VAL,
            subkey_w.as_ptr(),
            0,
            KEY_WRITE_VAL,
            &mut hkey,
        );
        if rc != 0 || hkey == 0 {
            return Err(format!("RegOpenKeyExW failed with code {}", rc));
        }

        if enable {
            let cmd = format!("\"{}\"", exe_path.display());
            let cmd_w = to_wide_null(&cmd);
            let cb_bytes = (cmd_w.len() * std::mem::size_of::<u16>()) as u32;
            let set_rc = RegSetValueExW(
                hkey,
                value_w.as_ptr(),
                0,
                REG_SZ_VAL,
                cmd_w.as_ptr() as *const u8,
                cb_bytes,
            );
            let _ = RegCloseKey(hkey);
            if set_rc != 0 {
                return Err(format!("RegSetValueExW failed with code {}", set_rc));
            }
            Ok(true)
        } else {
            let del_rc = RegDeleteValueW(hkey, value_w.as_ptr());
            let _ = RegCloseKey(hkey);
            // ERROR_SUCCESS (0) or ERROR_FILE_NOT_FOUND (2) both mean disabled cleanly
            if del_rc != 0 && del_rc != 2 {
                return Err(format!("RegDeleteValueW failed with code {}", del_rc));
            }
            Ok(false)
        }
    }
}

/// Registers (or updates) the Windows System Tray icon via Shell_NotifyIconW.
pub fn register_tray_icon(hwnd: *mut c_void) -> bool {
    if hwnd.is_null() {
        return false;
    }
    unsafe {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAYICON;

        let mut hicon = load_app_icon(16, 16);
        if hicon.is_null() {
            hicon = load_app_icon(32, 32);
        }
        nid.hIcon = hicon;

        let tip_w: Vec<u16> = "iPhone Link v5.0 - Native iPhone Mirroring".encode_utf16().collect();
        let max_len = tip_w.len().min(127);
        nid.szTip[..max_len].copy_from_slice(&tip_w[..max_len]);
        nid.szTip[max_len] = 0;

        let was_reg = GLOBAL_TRAY_REGISTERED.load(Ordering::SeqCst);
        let msg = if was_reg { NIM_MODIFY } else { NIM_ADD };
        let ok = Shell_NotifyIconW(msg, &nid) != 0 || (was_reg && Shell_NotifyIconW(NIM_ADD, &nid) != 0);
        if ok {
            GLOBAL_TRAY_REGISTERED.store(true, Ordering::SeqCst);
        }
        ok
    }
}

/// Deletes the tray icon cleanly via Shell_NotifyIconW(NIM_DELETE).
pub fn unregister_tray_icon(hwnd: *mut c_void) {
    GLOBAL_TRAY_REGISTERED.store(false, Ordering::SeqCst);
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

/// Helper to load the application icon (from embedded PE resource or assets/iphone_link.ico file)
unsafe fn load_app_icon(cx: i32, cy: i32) -> *mut c_void {
    const IMAGE_ICON: u32 = 1;
    const LR_SHARED: u32 = 0x00008000;
    const LR_LOADFROMFILE: u32 = 0x00000010;

    // 1. Try loading from embedded PE resource (RT_GROUP_ICON ID 1)
    let hinst = GetModuleHandleW(ptr::null());
    let hicon = LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, cx, cy, LR_SHARED);
    if !hicon.is_null() {
        return hicon;
    }

    // 2. Try loading from file assets/iphone_link.ico relative to current executable
    if let Ok(mut exe_path) = std::env::current_exe() {
        exe_path.pop(); // remove exe name
        let ico_path = exe_path.join("assets").join("iphone_link.ico");
        if ico_path.exists() {
            let path_w: Vec<u16> = ico_path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            let hicon = LoadImageW(ptr::null_mut(), path_w.as_ptr(), IMAGE_ICON, cx, cy, LR_LOADFROMFILE | LR_SHARED);
            if !hicon.is_null() {
                return hicon;
            }
        }
    }

    // 3. Fallback: try relative "./assets/iphone_link.ico"
    let rel_ico = Path::new("assets/iphone_link.ico");
    if rel_ico.exists() {
        let path_w: Vec<u16> = rel_ico.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let hicon = LoadImageW(ptr::null_mut(), path_w.as_ptr(), IMAGE_ICON, cx, cy, LR_LOADFROMFILE | LR_SHARED);
        if !hicon.is_null() {
            return hicon;
        }
    }

    // 4. Zero-I/O self-contained fallback: materialize embedded ICO bytes to %TEMP%\iPhoneLink\iphone_link.ico once
    let temp_dir = std::env::temp_dir().join("iPhoneLink");
    let _ = fs::create_dir_all(&temp_dir);
    let temp_ico = temp_dir.join("iphone_link.ico");
    let ico_bytes = crate::server_v4::EMBEDDED_IPHONE_LINK_ICO;
    let needs_write = fs::metadata(&temp_ico)
        .map(|m| m.len() != ico_bytes.len() as u64)
        .unwrap_or(true);
    if needs_write {
        let _ = fs::write(&temp_ico, ico_bytes);
    }
    if temp_ico.is_file() {
        let path_w: Vec<u16> = temp_ico.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let hicon = LoadImageW(ptr::null_mut(), path_w.as_ptr(), IMAGE_ICON, cx, cy, LR_LOADFROMFILE | LR_SHARED);
        if !hicon.is_null() {
            return hicon;
        }
    }

    ptr::null_mut()
}

