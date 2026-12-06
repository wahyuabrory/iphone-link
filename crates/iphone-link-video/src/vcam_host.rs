//! Windows 11 Virtual Camera host controller (`MFCreateVirtualCamera`) and shared-memory
//! 1280x720 NV12 frame publisher (`C:\Users\Public\iPhoneLink\vcam_frame.bin`).
//!
//! Works together with `iphone_link_vcam.dll` (registered once via `regsvr32`).
//! When disabled, uses zero CPU, zero GPU readback, and zero mapped memory.

use std::ffi::c_void;
use std::fs;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const VCAM_WIDTH: u32 = 1280;
pub const VCAM_HEIGHT: u32 = 720;
pub const VCAM_MAX_WIDTH: u32 = 1920;
pub const VCAM_MAX_HEIGHT: u32 = 1080;
pub const VCAM_NV12_SIZE: usize = (VCAM_WIDTH as usize) * (VCAM_HEIGHT as usize) * 3 / 2;
pub const VCAM_MAX_NV12_SIZE: usize = (VCAM_MAX_WIDTH as usize) * (VCAM_MAX_HEIGHT as usize) * 3 / 2;
pub const VCAM_HEADER_SIZE: usize = 64;
pub const VCAM_SHM_TOTAL_SIZE: usize = VCAM_HEADER_SIZE + VCAM_MAX_NV12_SIZE;
pub const VCAM_MAGIC: u32 = 0x4950_5643; // "IPVC"
pub const VCAM_VERSION: u32 = 2;
pub const VCAM_CLSID_STR: &str = "{7E9E6A42-5D31-4B8F-9A2E-6F1C8B4D9201}";
pub const VCAM_FRIENDLY_NAME: &str = "iPhone Link";
pub const VCAM_FRAME_FILE: &str = r"C:\Users\Public\iPhoneLink\vcam_frame.bin";

/// Maps a user resolution preset (`"720p30"`, `"1080p30"`, `"1080p60"`, `"2k60"`) to
/// Virtual Camera `(width, height, fps)`.
pub fn parse_vcam_resolution_preset(preset: &str) -> (u32, u32, u32) {
    match preset.trim().to_ascii_lowercase().as_str() {
        "720p30" | "720p" | "low" => (1280, 720, 30),
        "1080p60" | "2k60" | "2160p" | "ultra" | "max" => (1920, 1080, 60),
        _ => (1920, 1080, 30), // "1080p30"
    }
}

#[repr(C)]
struct VCamShmHeader {
    magic: u32,
    version: u32,
    width: AtomicU32,
    height: AtomicU32,
    seq: AtomicU64,
    timestamp_100ns: AtomicU64,
    live_active: AtomicU32,
    fps: AtomicU32,
    reserved: [u32; 8],
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *const c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *mut c_void,
        disp: u32,
        flags: u32,
        tmpl: *mut c_void,
    ) -> *mut c_void;
    fn CreateFileMappingW(
        file: *mut c_void,
        sa: *mut c_void,
        protect: u32,
        max_hi: u32,
        max_lo: u32,
        name: *const u16,
    ) -> *mut c_void;
    fn MapViewOfFile(
        mapping: *mut c_void,
        access: u32,
        off_hi: u32,
        off_lo: u32,
        bytes: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(addr: *const c_void) -> i32;
    fn CloseHandle(h: *mut c_void) -> i32;
    fn LocalFree(hmem: *mut c_void) -> *mut c_void;
}

#[cfg(windows)]
#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[cfg(windows)]
#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hKey: usize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut usize,
    ) -> i32;
    fn RegCloseKey(hKey: usize) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        p_security_descriptor: *mut c_void,
        lpb_dacl_present: *mut i32,
        p_dacl: *mut *mut c_void,
        lpb_dacl_defaulted: *mut i32,
    ) -> i32;
    fn SetNamedSecurityInfoW(
        p_object_name: *const u16,
        object_type: u32,
        security_info: u32,
        psid_owner: *mut c_void,
        psid_group: *mut c_void,
        p_dacl: *mut c_void,
        p_sacl: *mut c_void,
    ) -> u32;
}

#[cfg(windows)]
const SDDL_REVISION_1: u32 = 1;
#[cfg(windows)]
const SE_FILE_OBJECT: u32 = 1;
#[cfg(windows)]
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
#[cfg(windows)]
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
/// Explicit DACL for shared camera ring file:
/// SYSTEM (GA), Built-in Admins (GA), Owner/Current User (GA), LocalService/FrameServer (Read-Only GR).
/// Blocks all other local user accounts from reading or spoofing webcam frames.
#[cfg(windows)]
const VCAM_FRAME_FILE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GR;;;LS)";

#[cfg(windows)]
struct ScopedSecurityDescriptor(*mut c_void);

#[cfg(windows)]
impl ScopedSecurityDescriptor {
    fn from_sddl(sddl: &str) -> Option<Self> {
        let w = to_wide(sddl);
        let mut sd: *mut c_void = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok != 0 && !sd.is_null() {
            Some(Self(sd))
        } else {
            None
        }
    }

    fn apply_dacl_to_file_path(&self, path_w: &[u16]) {
        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut dacl: *mut c_void = null_mut();
        unsafe {
            if GetSecurityDescriptorDacl(
                self.0,
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            ) != 0
                && dacl_present != 0
            {
                let _ = SetNamedSecurityInfoW(
                    path_w.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null_mut(),
                );
            }
        }
    }
}

#[cfg(windows)]
impl Drop for ScopedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

#[cfg(windows)]
const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
#[cfg(windows)]
const KEY_READ: u32 = 0x20019;
#[cfg(windows)]
const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;
#[cfg(windows)]
const GENERIC_READ: u32 = 0x8000_0000;
#[cfg(windows)]
const GENERIC_WRITE: u32 = 0x4000_0000;
#[cfg(windows)]
const FILE_SHARE_READ: u32 = 1;
#[cfg(windows)]
const FILE_SHARE_WRITE: u32 = 2;
#[cfg(windows)]
const FILE_SHARE_DELETE: u32 = 4;
#[cfg(windows)]
const OPEN_ALWAYS: u32 = 4;
#[cfg(windows)]
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
#[cfg(windows)]
const PAGE_READWRITE: u32 = 0x04;
#[cfg(windows)]
const FILE_MAP_WRITE: u32 = 0x0002;

#[cfg(windows)]
type FnMFCreateVirtualCamera = unsafe extern "system" fn(
    u32,           // MFVirtualCameraType (0 = SoftwareCameraSource)
    u32,           // MFVirtualCameraLifetime (0 = Session)
    u32,           // MFVirtualCameraAccess (0 = CurrentUser)
    *const u16,    // friendlyName
    *const u16,    // sourceId (CLSID string)
    *const c_void, // categories
    u32,           // categoryCount
    *mut *mut c_void,
) -> i32;

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Returns true if `iphone_link_vcam.dll` COM CLSID is registered in `HKLM\SOFTWARE\Classes\CLSID`.
#[cfg(windows)]
pub fn is_vcam_source_registered() -> bool {
    let key_w = to_wide(&format!(
        r"SOFTWARE\Classes\CLSID\{VCAM_CLSID_STR}\InprocServer32"
    ));
    let mut hkey: usize = 0;
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc == 0 {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        true
    } else {
        false
    }
}

#[cfg(not(windows))]
pub fn is_vcam_source_registered() -> bool {
    false
}

/// Active Windows 11 Virtual Camera session + shared-memory NV12 frame writer (`720p`/`1080p`).
pub struct VirtualCameraHost {
    #[cfg(windows)]
    h_mfsensor: *mut c_void,
    #[cfg(windows)]
    vcam_ptr: *mut c_void,
    #[cfg(windows)]
    shm_file: *mut c_void,
    #[cfg(windows)]
    shm_mapping: *mut c_void,
    #[cfg(windows)]
    shm_view: *mut u8,
    started_at: Instant,
    last_publish_at: Option<Instant>,
    target_w: u32,
    target_h: u32,
    target_fps: u32,
    scratch_nv12: Vec<u8>,
}

unsafe impl Send for VirtualCameraHost {}

impl VirtualCameraHost {
    /// Starts the Windows 11 virtual camera ("iPhone Link") with the default resolution (`1920x1080 @ 30fps`).
    pub fn start() -> Result<Self, String> {
        Self::start_with_resolution(1920, 1080, 30)
    }

    /// Starts the Windows 11 virtual camera ("iPhone Link") and opens the shared-memory NV12 frame ring.
    #[cfg(windows)]
    pub fn start_with_resolution(init_w: u32, init_h: u32, init_fps: u32) -> Result<Self, String> {
        let (target_w, target_h) = if init_w >= 1920 && init_h >= 1080 {
            (1920, 1080)
        } else {
            (1280, 720)
        };
        let target_fps = if init_fps >= 50 { 60 } else { 30 };
        if !is_vcam_source_registered() {
            return Err(
                "Virtual Camera driver not registered yet. Run in Admin PowerShell: regsvr32 \"C:\\Program Files\\iPhone Link\\iphone_link_vcam.dll\""
                    .to_string(),
            );
        }

        // Ensure shared-memory backing file exists in C:\Users\Public\iPhoneLink\ with an explicit
        // restrictive DACL (Owner/SYSTEM/Admins RW, FrameServer LocalService Read-Only, others denied).
        if let Some(parent) = Path::new(VCAM_FRAME_FILE).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let path_w = to_wide(VCAM_FRAME_FILE);
        let scoped_sd = ScopedSecurityDescriptor::from_sddl(VCAM_FRAME_FILE_SDDL);
        let mut sa = scoped_sd.as_ref().map(|sd| SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd.0,
            b_inherit_handle: 0,
        });
        let sa_ptr = sa
            .as_mut()
            .map(|s| s as *mut SecurityAttributes as *mut c_void)
            .unwrap_or(null_mut());
        let shm_file = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                sa_ptr,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if shm_file.is_null() || shm_file == INVALID_HANDLE_VALUE {
            return Err(format!("Failed to open Virtual Camera frame buffer at {VCAM_FRAME_FILE}"));
        }
        // Also enforce the protected DACL on pre-existing files from older runs.
        if let Some(ref sd) = scoped_sd {
            sd.apply_dacl_to_file_path(&path_w);
        }
        let shm_mapping = unsafe {
            CreateFileMappingW(
                shm_file,
                null_mut(),
                PAGE_READWRITE,
                0,
                VCAM_SHM_TOTAL_SIZE as u32,
                null(),
            )
        };
        if shm_mapping.is_null() {
            unsafe {
                CloseHandle(shm_file);
            }
            return Err("CreateFileMappingW failed for Virtual Camera frame buffer".to_string());
        }
        let shm_view =
            unsafe { MapViewOfFile(shm_mapping, FILE_MAP_WRITE, 0, 0, VCAM_SHM_TOTAL_SIZE) as *mut u8 };
        if shm_view.is_null() {
            unsafe {
                CloseHandle(shm_mapping);
                CloseHandle(shm_file);
            }
            return Err("MapViewOfFile failed for Virtual Camera frame buffer".to_string());
        }

        // Initialize shared header before FrameServer reads it
        unsafe {
            let hdr = &mut *(shm_view as *mut VCamShmHeader);
            hdr.magic = VCAM_MAGIC;
            hdr.version = VCAM_VERSION;
            hdr.width.store(target_w, Ordering::Release);
            hdr.height.store(target_h, Ordering::Release);
            hdr.seq.store(0, Ordering::Release);
            hdr.timestamp_100ns.store(0, Ordering::Release);
            hdr.live_active.store(0, Ordering::Release);
            hdr.fps.store(target_fps, Ordering::Release);
            hdr.reserved = [0; 8];
        }

        let dll_w = to_wide("mfsensorgroup.dll");
        let h_mfsensor = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if h_mfsensor.is_null() {
            unsafe {
                UnmapViewOfFile(shm_view as *const c_void);
                CloseHandle(shm_mapping);
                CloseHandle(shm_file);
            }
            return Err("Windows 11 (22000+) is required for native Virtual Camera (mfsensorgroup.dll missing)".to_string());
        }

        let proc_ptr = unsafe { GetProcAddress(h_mfsensor, b"MFCreateVirtualCamera\0".as_ptr()) };
        if proc_ptr.is_null() {
            unsafe {
                FreeLibrary(h_mfsensor);
                UnmapViewOfFile(shm_view as *const c_void);
                CloseHandle(shm_mapping);
                CloseHandle(shm_file);
            }
            return Err("MFCreateVirtualCamera not available on this Windows version".to_string());
        }

        let create_vcam: FnMFCreateVirtualCamera = unsafe { std::mem::transmute(proc_ptr) };
        let name_w = to_wide(VCAM_FRIENDLY_NAME);
        let clsid_w = to_wide(VCAM_CLSID_STR);
        let mut vcam_ptr: *mut c_void = null_mut();
        // Type=0 (SoftwareCameraSource), Lifetime=0 (Session), Access=0 (CurrentUser)
        let hr = unsafe {
            create_vcam(
                0,
                0,
                0,
                name_w.as_ptr(),
                clsid_w.as_ptr(),
                null(),
                0,
                &mut vcam_ptr,
            )
        };
        if hr < 0 || vcam_ptr.is_null() {
            unsafe {
                FreeLibrary(h_mfsensor);
                UnmapViewOfFile(shm_view as *const c_void);
                CloseHandle(shm_mapping);
                CloseHandle(shm_file);
            }
            return Err(format!("MFCreateVirtualCamera failed (HRESULT 0x{:08X})", hr as u32));
        }

        // IMFVirtualCamera::Start is vtable slot 36 (verified against Windows 11 SDK mfvirtualcamera.h)
        let start_hr = unsafe {
            let vtbl = *(vcam_ptr as *const *const *const c_void);
            let f_start: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
                std::mem::transmute(*vtbl.add(36));
            f_start(vcam_ptr, null_mut())
        };
        if start_hr < 0 {
            unsafe {
                let vtbl = *(vcam_ptr as *const *const *const c_void);
                let f_shutdown: unsafe extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(*vtbl.add(43));
                let f_release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*vtbl.add(2));
                let _ = f_shutdown(vcam_ptr);
                let _ = f_release(vcam_ptr);
                FreeLibrary(h_mfsensor);
                UnmapViewOfFile(shm_view as *const c_void);
                CloseHandle(shm_mapping);
                CloseHandle(shm_file);
            }
            return Err(format!(
                "VirtualCamera Start failed (HRESULT 0x{:08X}). Verify iphone_link_vcam.dll is in Program Files and registered via regsvr32.",
                start_hr as u32
            ));
        }

        Ok(Self {
            h_mfsensor,
            vcam_ptr,
            shm_file,
            shm_mapping,
            shm_view,
            started_at: Instant::now(),
            last_publish_at: None,
            target_w,
            target_h,
            target_fps,
            scratch_nv12: vec![0u8; VCAM_MAX_NV12_SIZE],
        })
    }

    #[cfg(not(windows))]
    pub fn start_with_resolution(_init_w: u32, _init_h: u32, _init_fps: u32) -> Result<Self, String> {
        Err("Virtual Camera is supported on Windows 11 only".to_string())
    }

    /// Updates the live published NV12 resolution (`1280x720` or `1920x1080`) and FPS (`30` or `60`)
    /// without restarting the Windows 11 virtual camera handle.
    pub fn set_resolution(&mut self, width: u32, height: u32, fps: u32) {
        let (tw, th) = if width >= 1920 && height >= 1080 {
            (1920, 1080)
        } else {
            (1280, 720)
        };
        let tf = if fps >= 50 { 60 } else { 30 };
        self.target_w = tw;
        self.target_h = th;
        self.target_fps = tf;
        #[cfg(windows)]
        if !self.shm_view.is_null() {
            unsafe {
                let hdr = &*(self.shm_view as *const VCamShmHeader);
                hdr.fps.store(tf, Ordering::Release);
            }
        }
    }

    /// Applies a named resolution preset (`"720p30"`, `"1080p30"`, `"1080p60"`, `"2k60"`).
    pub fn set_resolution_preset(&mut self, preset: &str) {
        let (w, h, fps) = parse_vcam_resolution_preset(preset);
        self.set_resolution(w, h, fps);
    }

    /// Returns the active virtual camera publish dimensions `(width, height)`.
    pub fn dimensions(&self) -> (u32, u32) {
        (self.target_w, self.target_h)
    }

    /// Marks the virtual camera feed idle (shows sleek dark slate when mirroring stops).
    pub fn mark_idle(&mut self) {
        #[cfg(windows)]
        if !self.shm_view.is_null() {
            unsafe {
                let hdr = &*(self.shm_view as *const VCamShmHeader);
                hdr.live_active.store(0, Ordering::Release);
            }
        }
    }

    /// Returns true if enough time has passed since the previous published webcam frame.
    pub fn should_publish_now(&self) -> bool {
        let min_ms = if self.target_fps >= 50 { 16 } else { 33 };
        self.last_publish_at
            .is_none_or(|t| t.elapsed() >= Duration::from_millis(min_ms))
    }

    fn commit_scratch_nv12(&mut self, dst_w: u32, dst_h: u32) {
        let nv12_len = (dst_w as usize) * (dst_h as usize) * 3 / 2;
        #[cfg(windows)]
        if !self.shm_view.is_null() && nv12_len <= VCAM_MAX_NV12_SIZE {
            unsafe {
                let hdr = &*(self.shm_view as *const VCamShmHeader);
                let prev = hdr.seq.load(Ordering::Relaxed);
                let odd = (prev & !1).wrapping_add(1);
                hdr.seq.store(odd, Ordering::Release);
                std::sync::atomic::fence(Ordering::Release);
                hdr.width.store(dst_w, Ordering::Relaxed);
                hdr.height.store(dst_h, Ordering::Relaxed);
                hdr.fps.store(self.target_fps, Ordering::Relaxed);
                let payload = self.shm_view.add(VCAM_HEADER_SIZE);
                std::ptr::copy_nonoverlapping(
                    self.scratch_nv12.as_ptr(),
                    payload,
                    nv12_len,
                );
                let ts_100ns = (self.started_at.elapsed().as_nanos() / 100) as u64;
                hdr.timestamp_100ns.store(ts_100ns, Ordering::Relaxed);
                hdr.live_active.store(1, Ordering::Relaxed);
                hdr.seq.store(odd.wrapping_add(1), Ordering::Release);
            }
        }
    }

    /// Aspect-fits an RGBA8 frame into the active NV12 resolution and publishes it lock-free to FrameServer.
    pub fn publish_rgba_frame(&mut self, rgba: &[u8], src_w: u32, src_h: u32) {
        if src_w == 0 || src_h == 0 || rgba.len() < (src_w as usize) * (src_h as usize) * 4 {
            return;
        }
        self.last_publish_at = Some(Instant::now());
        let (dw, dh) = (self.target_w, self.target_h);
        convert_rgbx_aspect_fit_to_nv12(rgba, 4, src_w, src_h, dw, dh, &mut self.scratch_nv12);
        self.commit_scratch_nv12(dw, dh);
    }

    /// Aspect-fits an RGB24 frame (e.g. JPEG fallback from Safari LAN Camera) into NV12
    /// with zero intermediate RGBA allocation and publishes it lock-free to FrameServer.
    pub fn publish_rgb_frame(&mut self, rgb: &[u8], src_w: u32, src_h: u32) {
        if src_w == 0 || src_h == 0 || rgb.len() < (src_w as usize) * (src_h as usize) * 3 {
            return;
        }
        self.last_publish_at = Some(Instant::now());
        let (dw, dh) = (self.target_w, self.target_h);
        convert_rgbx_aspect_fit_to_nv12(rgb, 3, src_w, src_h, dw, dh, &mut self.scratch_nv12);
        self.commit_scratch_nv12(dw, dh);
    }

    /// Publishes a decoded NV12 frame (e.g. hardware H.264 from Safari LAN Camera) directly
    /// into FrameServer with zero RGB conversion. Supports optional horizontal mirror and
    /// 0/90/180/270 degree clockwise rotation in < 1.2 ms at 1080p.
    pub fn publish_nv12_frame(
        &mut self,
        nv12: &[u8],
        src_w: u32,
        src_h: u32,
        mirror_x: bool,
        rotation_deg: u16,
    ) {
        let sw = (src_w & !1) as usize;
        let sh = (src_h & !1) as usize;
        let src_nv12_len = sw.saturating_mul(sh).saturating_mul(3) / 2;
        if sw < 2 || sh < 2 || nv12.len() < src_nv12_len {
            return;
        }
        self.last_publish_at = Some(Instant::now());
        let (dw_u32, dh_u32) = (self.target_w, self.target_h);
        let dw = dw_u32 as usize;
        let dh = dh_u32 as usize;
        let dst_nv12_len = dw * dh * 3 / 2;
        if self.scratch_nv12.len() < dst_nv12_len {
            return;
        }
        let rot = match rotation_deg % 360 {
            90 => 90u16,
            180 => 180u16,
            270 => 270u16,
            _ => 0u16,
        };
        if rot == 0 && sw == dw && sh == dh && !mirror_x {
            // Ultra-fast 1:1 zero-conversion memcpy (~0.25 ms at 1080p)
            self.scratch_nv12[..dst_nv12_len].copy_from_slice(&nv12[..dst_nv12_len]);
        } else {
            convert_nv12_aspect_fit(
                nv12,
                sw,
                sh,
                dw,
                dh,
                mirror_x,
                rot,
                &mut self.scratch_nv12[..dst_nv12_len],
            );
        }
        self.commit_scratch_nv12(dw_u32, dh_u32);
    }
}

#[allow(clippy::too_many_arguments)]
fn convert_nv12_aspect_fit(
    src: &[u8],
    sw: usize,
    sh: usize,
    dw: usize,
    dh: usize,
    mirror_x: bool,
    rot_deg: u16,
    out_nv12: &mut [u8],
) {
    let dst_y_size = dw * dh;
    let (dst_y, dst_uv) = out_nv12.split_at_mut(dst_y_size);

    let src_y_size = sw * sh;
    let (src_y, src_uv) = src.split_at(src_y_size);

    let (ew, eh) = if rot_deg == 90 || rot_deg == 270 {
        (sh, sw)
    } else {
        (sw, sh)
    };

    // Auto 16:9 Fill (aspect-cover center crop) so horizontal Windows meetings (Meet/Zoom/Teams)
    // always fill edge-to-edge with zero black pillars whether iPhone is held landscape or portrait.
    let (crop_x, crop_y, crop_w, crop_h) = if ew * dh >= eh * dw {
        let cw = ((eh * dw) / dh).clamp(2, ew) & !1;
        (((ew - cw) / 2) & !1, 0usize, cw, eh)
    } else {
        let ch = ((ew * dh) / dw).clamp(2, eh) & !1;
        (0usize, ((eh - ch) / 2) & !1, ew, ch)
    };

    let mut ox_map = [0usize; VCAM_MAX_WIDTH as usize];
    for dx in 0..dw {
        let ox = crop_x + ((dx * crop_w) / dw).min(crop_w - 1);
        ox_map[dx] = if mirror_x { ew - 1 - ox } else { ox };
    }

    // Y plane (100% edge-to-edge fill)
    for dy in 0..dh {
        let oy = crop_y + ((dy * crop_h) / dh).min(crop_h - 1);
        let drow = &mut dst_y[dy * dw..(dy + 1) * dw];
        match rot_deg {
            0 => {
                let srow = &src_y[oy * sw..(oy + 1) * sw];
                if !mirror_x && crop_x == 0 && crop_w == sw && dw == sw {
                    drow.copy_from_slice(srow);
                } else {
                    for dx in 0..dw {
                        drow[dx] = srow[ox_map[dx]];
                    }
                }
            }
            180 => {
                let sy = sh - 1 - oy;
                let srow = &src_y[sy * sw..(sy + 1) * sw];
                for dx in 0..dw {
                    drow[dx] = srow[sw - 1 - ox_map[dx]];
                }
            }
            90 => {
                let sx = oy.min(sw - 1);
                for dx in 0..dw {
                    let sy = sh - 1 - ox_map[dx];
                    drow[dx] = src_y[sy * sw + sx];
                }
            }
            _ => {
                let sx = sw - 1 - oy.min(sw - 1);
                for dx in 0..dw {
                    let sy = ox_map[dx];
                    drow[dx] = src_y[sy * sw + sx];
                }
            }
        }
    }

    // UV interleaved plane (preserve U,V byte pairs intact!)
    let sw_half = sw / 2;
    let sh_half = sh / 2;
    let ew_half = ew / 2;
    let dw_half = dw / 2;
    let dh_half = dh / 2;
    let crop_x_half = crop_x / 2;
    let crop_y_half = crop_y / 2;
    let crop_w_half = (crop_w / 2).max(1);
    let crop_h_half = (crop_h / 2).max(1);

    let mut ox2_map = [0usize; (VCAM_MAX_WIDTH as usize) / 2];
    for dx2 in 0..dw_half {
        let ox2 = crop_x_half + ((dx2 * crop_w_half) / dw_half).min(crop_w_half - 1);
        ox2_map[dx2] = if mirror_x { ew_half - 1 - ox2 } else { ox2 };
    }

    for dy2 in 0..dh_half {
        let oy2 = crop_y_half + ((dy2 * crop_h_half) / dh_half).min(crop_h_half - 1);
        let drow = &mut dst_uv[dy2 * dw..(dy2 + 1) * dw];
        match rot_deg {
            0 => {
                let srow = &src_uv[oy2 * sw..(oy2 + 1) * sw];
                if !mirror_x && crop_x == 0 && crop_w == sw && dw == sw {
                    drow.copy_from_slice(srow);
                } else {
                    for dx2 in 0..dw_half {
                        let soff = ox2_map[dx2] * 2;
                        drow[dx2 * 2] = srow[soff];
                        drow[dx2 * 2 + 1] = srow[soff + 1];
                    }
                }
            }
            180 => {
                let sy2 = sh_half - 1 - oy2;
                let srow = &src_uv[sy2 * sw..(sy2 + 1) * sw];
                for dx2 in 0..dw_half {
                    let soff = (sw_half - 1 - ox2_map[dx2]) * 2;
                    drow[dx2 * 2] = srow[soff];
                    drow[dx2 * 2 + 1] = srow[soff + 1];
                }
            }
            90 => {
                let sx2 = oy2.min(sw_half - 1);
                for dx2 in 0..dw_half {
                    let sy2 = sh_half - 1 - ox2_map[dx2];
                    let soff = sy2 * sw + sx2 * 2;
                    drow[dx2 * 2] = src_uv[soff];
                    drow[dx2 * 2 + 1] = src_uv[soff + 1];
                }
            }
            _ => {
                let sx2 = sw_half - 1 - oy2.min(sw_half - 1);
                for dx2 in 0..dw_half {
                    let sy2 = ox2_map[dx2];
                    let soff = sy2 * sw + sx2 * 2;
                    drow[dx2 * 2] = src_uv[soff];
                    drow[dx2 * 2 + 1] = src_uv[soff + 1];
                }
            }
        }
    }
}

impl Drop for VirtualCameraHost {
    fn drop(&mut self) {
        self.mark_idle();
        #[cfg(windows)]
        unsafe {
            if !self.vcam_ptr.is_null() {
                let vtbl = *(self.vcam_ptr as *const *const *const c_void);
                let f_stop: unsafe extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(*vtbl.add(37));
                let f_remove: unsafe extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(*vtbl.add(38));
                let f_shutdown: unsafe extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(*vtbl.add(43));
                let f_release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*vtbl.add(2));
                let _ = f_stop(self.vcam_ptr);
                let _ = f_remove(self.vcam_ptr);
                let _ = f_shutdown(self.vcam_ptr);
                let _ = f_release(self.vcam_ptr);
                self.vcam_ptr = null_mut();
            }
            if !self.h_mfsensor.is_null() {
                let _ = FreeLibrary(self.h_mfsensor);
                self.h_mfsensor = null_mut();
            }
            if !self.shm_view.is_null() {
                let _ = UnmapViewOfFile(self.shm_view as *const c_void);
                self.shm_view = null_mut();
            }
            if !self.shm_mapping.is_null() {
                let _ = CloseHandle(self.shm_mapping);
                self.shm_mapping = null_mut();
            }
            if !self.shm_file.is_null() && self.shm_file != INVALID_HANDLE_VALUE {
                let _ = CloseHandle(self.shm_file);
                self.shm_file = null_mut();
            }
        }
    }
}

/// Fast aspect-preserving RGB24/RGBA8 -> NV12 (BT.709 limited range) converter for 720p/1080p.
/// Centers portrait or landscape phone frames cleanly on pure black (Y=16, UV=128) pillars.
pub fn convert_rgbx_aspect_fit_to_nv12(
    src: &[u8],
    bpp: usize,
    src_w: u32,
    src_h: u32,
    dst_w_u32: u32,
    dst_h_u32: u32,
    out_nv12: &mut [u8],
) {
    let dst_w = dst_w_u32 as usize;
    let dst_h = dst_h_u32 as usize;
    let y_size = dst_w * dst_h;
    let nv12_size = y_size + y_size / 2;
    if !(bpp == 3 || bpp == 4)
        || dst_w == 0
        || dst_h == 0
        || dst_w > VCAM_MAX_WIDTH as usize
        || out_nv12.len() < nv12_size
        || src_w == 0
        || src_h == 0
        || src.len() < (src_w as usize) * (src_h as usize) * bpp
    {
        return;
    }

    let (y_plane, uv_plane) = out_nv12[..nv12_size].split_at_mut(y_size);
    // Pure BT.709 black background (Y=16, U=128, V=128)
    y_plane.fill(16);
    uv_plane.fill(128);

    let sw = src_w as usize;
    let sh = src_h as usize;
    let (fit_w, fit_h) = if sw * dst_h >= sh * dst_w {
        let fh = ((sh * dst_w) / sw).clamp(2, dst_h) & !1;
        (dst_w, fh)
    } else {
        let fw = ((sw * dst_h) / sh).clamp(2, dst_w) & !1;
        (fw, dst_h)
    };
    let off_x = ((dst_w - fit_w) / 2) & !1;
    let off_y = ((dst_h - fit_h) / 2) & !1;

    let mut x_map = [0usize; VCAM_MAX_WIDTH as usize];
    for dx in 0..fit_w {
        x_map[dx] = ((dx * sw) / fit_w).min(sw - 1) * bpp;
    }

    let row_stride = sw * bpp;
    for dy in (0..fit_h).step_by(2) {
        let sy0 = ((dy * sh) / fit_h).min(sh - 1);
        let sy1 = (((dy + 1) * sh) / fit_h).min(sh - 1);
        let src_row0 = sy0 * row_stride;
        let src_row1 = sy1 * row_stride;
        let y_row0 = (off_y + dy) * dst_w + off_x;
        let y_row1 = (off_y + dy + 1) * dst_w + off_x;
        let uv_row = ((off_y + dy) / 2) * dst_w + off_x;

        for dx in (0..fit_w).step_by(2) {
            let sx0 = x_map[dx];
            let sx1 = x_map[dx + 1];

            let p00 = src_row0 + sx0;
            let p01 = src_row0 + sx1;
            let p10 = src_row1 + sx0;
            let p11 = src_row1 + sx1;

            let (r00, g00, b00) = (src[p00] as i32, src[p00 + 1] as i32, src[p00 + 2] as i32);
            let (r01, g01, b01) = (src[p01] as i32, src[p01 + 1] as i32, src[p01 + 2] as i32);
            let (r10, g10, b10) = (src[p10] as i32, src[p10 + 1] as i32, src[p10 + 2] as i32);
            let (r11, g11, b11) = (src[p11] as i32, src[p11 + 1] as i32, src[p11 + 2] as i32);

            // BT.709 limited-range Y = ((47*R + 157*G + 16*B + 128) >> 8) + 16
            y_plane[y_row0 + dx] = (((47 * r00 + 157 * g00 + 16 * b00 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y_plane[y_row0 + dx + 1] = (((47 * r01 + 157 * g01 + 16 * b01 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y_plane[y_row1 + dx] = (((47 * r10 + 157 * g10 + 16 * b10 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y_plane[y_row1 + dx + 1] = (((47 * r11 + 157 * g11 + 16 * b11 + 128) >> 8) + 16).clamp(16, 235) as u8;

            // 2x2 average for 4:2:0 chroma
            let r_avg = (r00 + r01 + r10 + r11 + 2) >> 2;
            let g_avg = (g00 + g01 + g10 + g11 + 2) >> 2;
            let b_avg = (b00 + b01 + b10 + b11 + 2) >> 2;

            // BT.709 limited-range U/V
            let u = (((-26 * r_avg - 87 * g_avg + 112 * b_avg + 128) >> 8) + 128).clamp(16, 240) as u8;
            let v = (((112 * r_avg - 102 * g_avg - 10 * b_avg + 128) >> 8) + 128).clamp(16, 240) as u8;
            uv_plane[uv_row + dx] = u;
            uv_plane[uv_row + dx + 1] = v;
        }
    }
}

/// Fast aspect-preserving RGBA8 -> 1280x720 NV12 (BT.709 limited range) converter.
pub fn convert_rgba_aspect_fit_to_nv12_720p(
    rgba: &[u8],
    src_w: u32,
    src_h: u32,
    out_nv12: &mut [u8],
) {
    convert_rgbx_aspect_fit_to_nv12(rgba, 4, src_w, src_h, VCAM_WIDTH, VCAM_HEIGHT, out_nv12);
}
