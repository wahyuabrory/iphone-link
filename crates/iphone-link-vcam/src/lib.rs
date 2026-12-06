//! Native Windows 11 Media Foundation Virtual Camera COM Server (`iphone_link_vcam.dll`).
//!
//! Registered via `regsvr32 iphone_link_vcam.dll` (HKLM InprocServer32) and activated on demand
//! by `iphone-link.exe` through `MFCreateVirtualCamera` (`mfsensorgroup.dll`).
//! Reads live 1280x720 NV12 frames from `C:\Users\Public\iPhoneLink\vcam_frame.bin` (memory-mapped
//! lock-free seqlock shared between the desktop app and Windows FrameServer `LocalService`).

#![cfg(windows)]
#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

// ============================================================================
// Constants & GUIDs (Verified against Windows 11 SDK 10.0.26100.0)
// ============================================================================

pub const VCAM_WIDTH: u32 = 1280;
pub const VCAM_HEIGHT: u32 = 720;
pub const VCAM_MAX_WIDTH: u32 = 1920;
pub const VCAM_MAX_HEIGHT: u32 = 1080;
pub const VCAM_FPS_NUM: u32 = 30;
pub const VCAM_FPS_DEN: u32 = 1;
pub const VCAM_NV12_SIZE: u32 = VCAM_WIDTH * VCAM_HEIGHT * 3 / 2; // 1_382_400
pub const VCAM_MAX_NV12_SIZE: u32 = VCAM_MAX_WIDTH * VCAM_MAX_HEIGHT * 3 / 2; // 3_110_400
pub const VCAM_HEADER_SIZE: usize = 64;
pub const VCAM_SHM_MIN_TOTAL_SIZE: usize = VCAM_HEADER_SIZE + (VCAM_NV12_SIZE as usize);
pub const VCAM_SHM_TOTAL_SIZE: usize = VCAM_HEADER_SIZE + (VCAM_MAX_NV12_SIZE as usize);
pub const VCAM_MAGIC: u32 = 0x4950_5643; // "IPVC"
pub const VCAM_VERSION: u32 = 2;
pub const VCAM_FRAME_FILE: &str = r"C:\Users\Public\iPhoneLink\vcam_frame.bin";
pub const VCAM_CLSID_STR: &str = "{7E9E6A42-5D31-4B8F-9A2E-6F1C8B4D9201}";

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    const fn new(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        Self {
            data1: d1,
            data2: d2,
            data3: d3,
            data4: d4,
        }
    }
}

// {7E9E6A42-5D31-4B8F-9A2E-6F1C8B4D9201}
const CLSID_IPHONE_LINK_VCAM: Guid =
    Guid::new(0x7E9E_6A42, 0x5D31, 0x4B8F, [0x9A, 0x2E, 0x6F, 0x1C, 0x8B, 0x4D, 0x92, 0x01]);

const GUID_NULL: Guid = Guid::new(0, 0, 0, [0; 8]);
const IID_IUNKNOWN: Guid =
    Guid::new(0x0000_0000, 0x0000, 0x0000, [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);
const IID_ICLASS_FACTORY: Guid =
    Guid::new(0x0000_0001, 0x0000, 0x0000, [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);
const IID_IMF_ATTRIBUTES: Guid =
    Guid::new(0x2CD2_D921, 0xC447, 0x44A7, [0xA1, 0x3C, 0x4A, 0xDA, 0xBF, 0xC2, 0x47, 0xE3]);
const IID_IMF_ACTIVATE: Guid =
    Guid::new(0x7FEE_9E9A, 0x4A89, 0x47A6, [0x89, 0x9C, 0xB6, 0xA5, 0x3A, 0x70, 0xFB, 0x67]);
const IID_IMF_MEDIA_EVENT_GENERATOR: Guid =
    Guid::new(0x2CD0_BD52, 0xBCD5, 0x4B89, [0xB6, 0x2C, 0xEA, 0xDC, 0x0C, 0x03, 0x1E, 0x7D]);
const IID_IMF_MEDIA_SOURCE: Guid =
    Guid::new(0x279A_808D, 0xAEC7, 0x40C8, [0x9C, 0x6B, 0xA6, 0xB4, 0x92, 0xC7, 0x8A, 0x66]);
const IID_IMF_MEDIA_SOURCE_EX: Guid =
    Guid::new(0x3C9B_2EB9, 0x86D5, 0x4514, [0xA3, 0x94, 0xF5, 0x66, 0x64, 0xF9, 0xF0, 0xD8]);
const IID_IMF_MEDIA_STREAM: Guid =
    Guid::new(0xD182_108F, 0x4EC6, 0x443F, [0xAA, 0x42, 0xA7, 0x11, 0x06, 0xEC, 0x82, 0x5F]);
const IID_IMF_MEDIA_STREAM2: Guid =
    Guid::new(0xC5BC_37D6, 0x75C7, 0x46A1, [0xA1, 0x32, 0x81, 0xB5, 0xF7, 0x23, 0xC2, 0x0F]);
const IID_IMF_GET_SERVICE: Guid =
    Guid::new(0xFA99_3888, 0x4383, 0x415A, [0xA9, 0x30, 0xDD, 0x47, 0x2A, 0x8C, 0xF6, 0xF7]);
const IID_IKS_CONTROL: Guid =
    Guid::new(0x28F5_4685, 0x06FD, 0x11D2, [0xB2, 0x7A, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96]);

// Media Foundation Attribute & Format GUIDs
const MF_DEVICESTREAM_STREAM_CATEGORY: Guid =
    Guid::new(0x2939_E7B8, 0xA62E, 0x4579, [0xB6, 0x74, 0xD4, 0x07, 0x3D, 0xFA, 0xBB, 0xBA]);
const MF_DEVICESTREAM_STREAM_ID: Guid =
    Guid::new(0x11BD_5120, 0xD124, 0x446B, [0x88, 0xE6, 0x17, 0x06, 0x02, 0x57, 0xFF, 0xF9]);
const MF_DEVICESTREAM_FRAMESERVER_SHARED: Guid =
    Guid::new(0x1CB3_78E9, 0xB279, 0x41D4, [0xAF, 0x97, 0x34, 0xA2, 0x43, 0xE6, 0x83, 0x20]);
const MF_DEVICESTREAM_MAX_FRAME_BUFFERS: Guid =
    Guid::new(0x1684_CEBE, 0x3175, 0x4985, [0x88, 0x2C, 0x0E, 0xFD, 0x3E, 0x8A, 0xC1, 0x1E]);
const MF_DEVICESTREAM_ATTRIBUTE_FRAMESOURCE_TYPES: Guid =
    Guid::new(0x1714_5FD1, 0x1B2B, 0x423C, [0x80, 0x01, 0x2B, 0x68, 0x33, 0xED, 0x35, 0x88]);
const MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME: Guid =
    Guid::new(0x60D0_E559, 0x52F8, 0x4FA2, [0xBB, 0xCE, 0xAC, 0xDB, 0x34, 0xA8, 0xEC, 0x01]);
const PINNAME_VIDEO_CAPTURE: Guid =
    Guid::new(0xFB6C_4281, 0x0353, 0x11D1, [0x90, 0x5F, 0x00, 0x00, 0xC0, 0xCC, 0x16, 0xBA]);

const MF_MT_MAJOR_TYPE: Guid =
    Guid::new(0x48EB_A18E, 0xF8C9, 0x4687, [0xBF, 0x11, 0x0A, 0x74, 0xC9, 0xF9, 0x6A, 0x8F]);
const MF_MT_SUBTYPE: Guid =
    Guid::new(0xF7E3_4C9A, 0x42E8, 0x4714, [0xB7, 0x4B, 0xCB, 0x29, 0xD7, 0x2C, 0x35, 0xE5]);
const MF_MT_FRAME_SIZE: Guid =
    Guid::new(0x1652_C33D, 0xD6B2, 0x4012, [0xB8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xA3, 0x7D]);
const MF_MT_FRAME_RATE: Guid =
    Guid::new(0xC459_A2E8, 0x3D2C, 0x4E44, [0xB1, 0x32, 0xFE, 0xE5, 0x15, 0x6C, 0x7B, 0xB0]);
const MF_MT_PIXEL_ASPECT_RATIO: Guid =
    Guid::new(0xC637_6A1E, 0x8D0A, 0x4027, [0xBE, 0x45, 0x6D, 0x9A, 0x0A, 0xD3, 0x9B, 0xB6]);
const MF_MT_INTERLACE_MODE: Guid =
    Guid::new(0xE272_4BB8, 0xE676, 0x4806, [0xB4, 0xB2, 0xA8, 0xD6, 0xEF, 0xB4, 0x4C, 0xCD]);
const MF_MT_DEFAULT_STRIDE: Guid =
    Guid::new(0x644B_4E48, 0x1E02, 0x4516, [0xB0, 0xEB, 0xC0, 0x1C, 0xA9, 0xD4, 0x9A, 0xC6]);
const MF_MT_ALL_SAMPLES_INDEPENDENT: Guid =
    Guid::new(0xC917_3739, 0x5E56, 0x461C, [0xB7, 0x13, 0x46, 0xFB, 0x99, 0x5C, 0xB9, 0x5F]);
const MF_MT_FIXED_SIZE_SAMPLES: Guid =
    Guid::new(0xB8EB_EFAF, 0xB718, 0x4E04, [0xB0, 0xA9, 0x11, 0x67, 0x75, 0xE3, 0x32, 0x1B]);
const MF_MT_SAMPLE_SIZE: Guid =
    Guid::new(0xDAD3_AB78, 0x1990, 0x408B, [0xBC, 0xE2, 0xEB, 0xA6, 0x73, 0xDA, 0xCC, 0x10]);
const MF_SAMPLE_EXTENSION_TOKEN: Guid =
    Guid::new(0x8294_DA66, 0xF328, 0x4805, [0xB5, 0x51, 0x00, 0xDE, 0xB4, 0xC5, 0x7A, 0x61]);

const MF_MEDIA_TYPE_VIDEO: Guid =
    Guid::new(0x7364_6976, 0x0000, 0x0010, [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71]);
const MF_VIDEO_FORMAT_NV12: Guid =
    Guid::new(0x3231_564E, 0x0000, 0x0010, [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71]);

// HRESULTs
const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const E_POINTER: i32 = 0x8000_4003u32 as i32;
const E_FAIL: i32 = 0x8000_4005u32 as i32;
const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;
const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const E_PROP_SET_UNSUPPORTED: i32 = 0x8007_0492u32 as i32;
const CLASS_E_NOAGGREGATION: i32 = 0x8004_0110u32 as i32;
const CLASS_E_CLASSNOTAVAILABLE: i32 = 0x8004_0111u32 as i32;
const MF_E_SHUTDOWN: i32 = 0xC00D_3E85u32 as i32;
const MF_E_INVALIDSTREAMNUMBER: i32 = 0xC00D_36B3u32 as i32;
const MF_E_UNSUPPORTED_SERVICE: i32 = 0xC00D_36BAu32 as i32;
const MF_E_INVALIDREQUEST: i32 = 0xC00D_36B2u32 as i32;

// Media Event Types
const ME_SOURCE_STARTED: u32 = 201;
const ME_STREAM_STARTED: u32 = 202;
const ME_NEW_STREAM: u32 = 205;
const ME_UPDATED_STREAM: u32 = 206;
const ME_SOURCE_STOPPED: u32 = 207;
const ME_STREAM_STOPPED: u32 = 208;
const ME_SOURCE_PAUSED: u32 = 209;
const ME_STREAM_PAUSED: u32 = 210;
const ME_MEDIA_SAMPLE: u32 = 213;

const MFMEDIASOURCE_IS_LIVE: u32 = 0x1;
const MF_STREAM_STATE_STOPPED: u32 = 0;
const MF_STREAM_STATE_PAUSED: u32 = 1;
const MF_STREAM_STATE_RUNNING: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct PropVariant {
    vt: u16,
    w1: u16,
    w2: u16,
    w3: u16,
    val1: u64,
    val2: u64,
}

impl PropVariant {
    const fn empty() -> Self {
        Self {
            vt: 0,
            w1: 0,
            w2: 0,
            w3: 0,
            val1: 0,
            val2: 0,
        }
    }
}

// ============================================================================
// Win32 / Media Foundation Dynamic FFI
// ============================================================================

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *const c_void;
    fn GetModuleFileNameW(hModule: *mut c_void, buf: *mut u16, size: u32) -> u32;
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
    fn GetFileSizeEx(h: *mut c_void, size: *mut i64) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegCreateKeyExW(
        hKey: usize,
        lpSubKey: *const u16,
        reserved: u32,
        lpClass: *const u16,
        dwOptions: u32,
        samDesired: u32,
        lpSecurityAttributes: *mut c_void,
        phkResult: *mut usize,
        lpdwDisposition: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hKey: usize,
        lpValueName: *const u16,
        reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> i32;
    fn RegDeleteTreeW(hKey: usize, lpSubKey: *const u16) -> i32;
    fn RegCloseKey(hKey: usize) -> i32;
}

const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
const KEY_WRITE: u32 = 0x20006;
const REG_SZ: u32 = 1;
const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const FILE_SHARE_DELETE: u32 = 4;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const PAGE_READONLY: u32 = 0x02;
const FILE_MAP_READ: u32 = 0x0004;

type FnMFCreateAttributes = unsafe extern "system" fn(*mut *mut c_void, u32) -> i32;
type FnMFCreateEventQueue = unsafe extern "system" fn(*mut *mut c_void) -> i32;
type FnMFCreateMediaType = unsafe extern "system" fn(*mut *mut c_void) -> i32;
type FnMFCreateStreamDescriptor =
    unsafe extern "system" fn(u32, u32, *const *mut c_void, *mut *mut c_void) -> i32;
type FnMFCreatePresentationDescriptor =
    unsafe extern "system" fn(u32, *const *mut c_void, *mut *mut c_void) -> i32;
type FnMFCreateSample = unsafe extern "system" fn(*mut *mut c_void) -> i32;
type FnMFCreateMemoryBuffer = unsafe extern "system" fn(u32, *mut *mut c_void) -> i32;
type FnMFGetSystemTime = unsafe extern "system" fn() -> i64;

struct MfFns {
    create_attributes: FnMFCreateAttributes,
    create_event_queue: FnMFCreateEventQueue,
    create_media_type: FnMFCreateMediaType,
    create_stream_descriptor: FnMFCreateStreamDescriptor,
    create_presentation_descriptor: FnMFCreatePresentationDescriptor,
    create_sample: FnMFCreateSample,
    create_memory_buffer: FnMFCreateMemoryBuffer,
    get_system_time: FnMFGetSystemTime,
}

unsafe impl Send for MfFns {}
unsafe impl Sync for MfFns {}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn mf() -> Option<&'static MfFns> {
    static MF: OnceLock<Option<MfFns>> = OnceLock::new();
    MF.get_or_init(|| unsafe {
        let w = to_wide("mfplat.dll");
        let h = LoadLibraryW(w.as_ptr());
        if h.is_null() {
            return None;
        }
        let get = |n: &[u8]| GetProcAddress(h, n.as_ptr());
        let p_attr = get(b"MFCreateAttributes\0");
        let p_eq = get(b"MFCreateEventQueue\0");
        let p_mt = get(b"MFCreateMediaType\0");
        let p_sd = get(b"MFCreateStreamDescriptor\0");
        let p_pd = get(b"MFCreatePresentationDescriptor\0");
        let p_sm = get(b"MFCreateSample\0");
        let p_mb = get(b"MFCreateMemoryBuffer\0");
        let p_tm = get(b"MFGetSystemTime\0");
        if p_attr.is_null()
            || p_eq.is_null()
            || p_mt.is_null()
            || p_sd.is_null()
            || p_pd.is_null()
            || p_sm.is_null()
            || p_mb.is_null()
            || p_tm.is_null()
        {
            return None;
        }
        Some(MfFns {
            create_attributes: std::mem::transmute(p_attr),
            create_event_queue: std::mem::transmute(p_eq),
            create_media_type: std::mem::transmute(p_mt),
            create_stream_descriptor: std::mem::transmute(p_sd),
            create_presentation_descriptor: std::mem::transmute(p_pd),
            create_sample: std::mem::transmute(p_sm),
            create_memory_buffer: std::mem::transmute(p_mb),
            get_system_time: std::mem::transmute(p_tm),
        })
    })
    .as_ref()
}

// ============================================================================
// Raw COM Call Helpers (Exact SDK vtable slots)
// ============================================================================

#[inline]
unsafe fn com_vtable(obj: *mut c_void) -> *const *const c_void {
    *(obj as *const *const *const c_void)
}

#[inline]
unsafe fn com_add_ref(obj: *mut c_void) -> u32 {
    if obj.is_null() {
        return 0;
    }
    let f: unsafe extern "system" fn(*mut c_void) -> u32 =
        std::mem::transmute(*com_vtable(obj).add(1));
    f(obj)
}

#[inline]
unsafe fn com_release(obj: *mut c_void) -> u32 {
    if obj.is_null() {
        return 0;
    }
    let f: unsafe extern "system" fn(*mut c_void) -> u32 =
        std::mem::transmute(*com_vtable(obj).add(2));
    f(obj)
}

// IMFAttributes helpers (8=GetUINT64, 21=SetUINT32, 22=SetUINT64, 24=SetGUID, 25=SetString, 27=SetUnknown)
unsafe fn attr_get_u64(obj: *mut c_void, key: &Guid, out: *mut u64) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u64) -> i32 =
        std::mem::transmute(*com_vtable(obj).add(8));
    f(obj, key, out)
}

unsafe fn attr_set_u32(obj: *mut c_void, key: &Guid, val: u32) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *const Guid, u32) -> i32 =
        std::mem::transmute(*com_vtable(obj).add(21));
    f(obj, key, val)
}

unsafe fn attr_set_u64(obj: *mut c_void, key: &Guid, val: u64) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *const Guid, u64) -> i32 =
        std::mem::transmute(*com_vtable(obj).add(22));
    f(obj, key, val)
}

unsafe fn attr_set_guid(obj: *mut c_void, key: &Guid, val: &Guid) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *const Guid, *const Guid) -> i32 =
        std::mem::transmute(*com_vtable(obj).add(24));
    f(obj, key, val)
}

unsafe fn attr_set_string(obj: *mut c_void, key: &Guid, val: &str) -> i32 {
    let w = to_wide(val);
    let f: unsafe extern "system" fn(*mut c_void, *const Guid, *const u16) -> i32 =
        std::mem::transmute(*com_vtable(obj).add(25));
    f(obj, key, w.as_ptr())
}

unsafe fn attr_set_unknown(obj: *mut c_void, key: &Guid, val: *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(obj).add(27));
    f(obj, key, val)
}

// IMFMediaEventQueue helpers
unsafe fn eq_get_event(eq: *mut c_void, flags: u32, ev: *mut *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(eq).add(3));
    f(eq, flags, ev)
}

unsafe fn eq_begin_get_event(eq: *mut c_void, cb: *mut c_void, state: *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(eq).add(4));
    f(eq, cb, state)
}

unsafe fn eq_end_get_event(eq: *mut c_void, res: *mut c_void, ev: *mut *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(eq).add(5));
    f(eq, res, ev)
}

unsafe fn eq_queue_event(eq: *mut c_void, ev: *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(eq).add(6));
    f(eq, ev)
}

unsafe fn eq_queue_param_var(
    eq: *mut c_void,
    met: u32,
    ext: *const Guid,
    hr: i32,
    pv: *const PropVariant,
) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32, *const Guid, i32, *const PropVariant) -> i32 =
        std::mem::transmute(*com_vtable(eq).add(7));
    f(eq, met, ext, hr, pv)
}

unsafe fn eq_queue_param_unk(
    eq: *mut c_void,
    met: u32,
    ext: *const Guid,
    hr: i32,
    unk: *mut c_void,
) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32, *const Guid, i32, *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(eq).add(8));
    f(eq, met, ext, hr, unk)
}

unsafe fn eq_shutdown(eq: *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(eq).add(9));
    f(eq)
}

// IMFPresentationDescriptor helpers (34=GetStreamDescriptorByIndex, 35=SelectStream, 37=Clone)
unsafe fn pd_select_stream(pd: *mut c_void, idx: u32) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
        std::mem::transmute(*com_vtable(pd).add(35));
    f(pd, idx)
}

unsafe fn pd_clone(pd: *mut c_void, out: *mut *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(pd).add(37));
    f(pd, out)
}

// IMFStreamDescriptor helper (34=GetMediaTypeHandler)
unsafe fn sd_get_mt_handler(sd: *mut c_void, out: *mut *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(sd).add(34));
    f(sd, out)
}

// IMFMediaTypeHandler helpers (6=SetCurrentMediaType, 7=GetCurrentMediaType)
unsafe fn mth_set_current_mt(mth: *mut c_void, mt: *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(mth).add(6));
    f(mth, mt)
}

unsafe fn mth_get_current_mt(mth: *mut c_void, out: *mut *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(mth).add(7));
    f(mth, out)
}

// IMFSample helpers (36=SetSampleTime, 38=SetSampleDuration, 42=AddBuffer)
unsafe fn sample_set_time(s: *mut c_void, t: i64) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, i64) -> i32 =
        std::mem::transmute(*com_vtable(s).add(36));
    f(s, t)
}

unsafe fn sample_set_duration(s: *mut c_void, d: i64) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, i64) -> i32 =
        std::mem::transmute(*com_vtable(s).add(38));
    f(s, d)
}

unsafe fn sample_add_buffer(s: *mut c_void, buf: *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(s).add(42));
    f(s, buf)
}

// IMFMediaBuffer helpers (3=Lock, 4=Unlock, 6=SetCurrentLength)
unsafe fn buf_lock(
    b: *mut c_void,
    ptr: *mut *mut u8,
    max_len: *mut u32,
    cur_len: *mut u32,
) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut u32, *mut u32) -> i32 =
        std::mem::transmute(*com_vtable(b).add(3));
    f(b, ptr, max_len, cur_len)
}

unsafe fn buf_unlock(b: *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void) -> i32 =
        std::mem::transmute(*com_vtable(b).add(4));
    f(b)
}

unsafe fn buf_set_cur_len(b: *mut c_void, len: u32) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
        std::mem::transmute(*com_vtable(b).add(6));
    f(b, len)
}

// ============================================================================
// Shared Memory NV12 Reader (Lock-Free Seqlock)
// ============================================================================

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

struct ShmReader {
    file: *mut c_void,
    mapping: *mut c_void,
    view: *const u8,
    mapped_bytes: usize,
    scratch: Vec<u8>,
}

unsafe impl Send for ShmReader {}

impl ShmReader {
    fn open() -> Option<Self> {
        unsafe {
            let path_w = to_wide(VCAM_FRAME_FILE);
            let file = CreateFileW(
                path_w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            );
            if file.is_null() || file == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut fsize = 0i64;
            if GetFileSizeEx(file, &mut fsize) == 0 || (fsize as usize) < VCAM_SHM_MIN_TOTAL_SIZE {
                CloseHandle(file);
                return None;
            }
            let map_bytes = (fsize as usize).min(VCAM_SHM_TOTAL_SIZE);
            let mapping = CreateFileMappingW(file, null_mut(), PAGE_READONLY, 0, 0, null());
            if mapping.is_null() {
                CloseHandle(file);
                return None;
            }
            let view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, map_bytes) as *const u8;
            if view.is_null() {
                CloseHandle(mapping);
                CloseHandle(file);
                return None;
            }
            Some(Self {
                file,
                mapping,
                view,
                mapped_bytes: map_bytes,
                scratch: vec![0u8; VCAM_MAX_NV12_SIZE as usize],
            })
        }
    }

    fn preferred_format(&self) -> (u32, u32, u32) {
        unsafe {
            let hdr = &*(self.view as *const VCamShmHeader);
            if hdr.magic != VCAM_MAGIC || !(hdr.version == 1 || hdr.version == VCAM_VERSION) {
                return (VCAM_WIDTH, VCAM_HEIGHT, VCAM_FPS_NUM);
            }
            let w = hdr.width.load(Ordering::Acquire);
            let h = hdr.height.load(Ordering::Acquire);
            let fps = if hdr.version >= 2 {
                hdr.fps.load(Ordering::Acquire)
            } else {
                30
            };
            let (out_w, out_h) = if w >= 1920 && h >= 1080 {
                (1920, 1080)
            } else {
                (1280, 720)
            };
            let out_fps = if fps >= 50 { 60 } else { 30 };
            (out_w, out_h, out_fps)
        }
    }

    fn read_nv12_into(&mut self, dst: &mut [u8], out_w: u32, out_h: u32) -> bool {
        let out_size = (out_w as usize) * (out_h as usize) * 3 / 2;
        if dst.len() < out_size || out_w == 0 || out_h == 0 {
            return false;
        }
        unsafe {
            let hdr = &*(self.view as *const VCamShmHeader);
            if hdr.magic != VCAM_MAGIC || !(hdr.version == 1 || hdr.version == VCAM_VERSION) {
                return false;
            }
            if hdr.live_active.load(Ordering::Acquire) == 0 {
                return false;
            }
            let payload = self.view.add(VCAM_HEADER_SIZE);
            for _ in 0..4 {
                let s1 = hdr.seq.load(Ordering::Acquire);
                if (s1 & 1) != 0 || s1 == 0 {
                    std::hint::spin_loop();
                    continue;
                }
                let src_w = hdr.width.load(Ordering::Acquire);
                let src_h = hdr.height.load(Ordering::Acquire);
                if !(matches!((src_w, src_h), (1280, 720) | (1920, 1080))) {
                    return false;
                }
                let src_size = (src_w as usize) * (src_h as usize) * 3 / 2;
                if VCAM_HEADER_SIZE + src_size > self.mapped_bytes {
                    return false;
                }
                if src_w == out_w && src_h == out_h {
                    std::ptr::copy_nonoverlapping(payload, dst.as_mut_ptr(), out_size);
                } else {
                    std::ptr::copy_nonoverlapping(payload, self.scratch.as_mut_ptr(), src_size);
                }
                std::sync::atomic::fence(Ordering::Acquire);
                let s2 = hdr.seq.load(Ordering::Acquire);
                if s1 == s2 {
                    if src_w != out_w || src_h != out_h {
                        scale_nv12(&self.scratch[..src_size], src_w, src_h, &mut dst[..out_size], out_w, out_h);
                    }
                    return true;
                }
            }
            false
        }
    }
}

/// Fast nearest-neighbor NV12 Y+UV scaler so changing 720p <-> 1080p in iPhone Link Settings
/// works smoothly even while Zoom/OBS/Meet holds an open Media Foundation stream format.
fn scale_nv12(src: &[u8], sw_u: u32, sh_u: u32, dst: &mut [u8], dw_u: u32, dh_u: u32) {
    let (sw, sh, dw, dh) = (sw_u as usize, sh_u as usize, dw_u as usize, dh_u as usize);
    let src_y = sw * sh;
    let dst_y = dw * dh;
    let (s_y, s_uv) = src.split_at(src_y);
    let (d_y, d_uv) = dst.split_at_mut(dst_y);

    let mut x_map = [0usize; VCAM_MAX_WIDTH as usize];
    for x in 0..dw {
        x_map[x] = (x * sw) / dw;
    }
    for y in 0..dh {
        let sy = ((y * sh) / dh) * sw;
        let dy = y * dw;
        for x in 0..dw {
            d_y[dy + x] = s_y[sy + x_map[x]];
        }
    }

    let (sw_uv, sh_uv, dw_uv, dh_uv) = (sw / 2, sh / 2, dw / 2, dh / 2);
    for y in 0..dh_uv {
        let sy = ((y * sh_uv) / dh_uv) * sw;
        let dy = y * dw;
        for x in 0..dw_uv {
            let sx = ((x * sw_uv) / dw_uv) * 2;
            d_uv[dy + x * 2] = s_uv[sy + sx];
            d_uv[dy + x * 2 + 1] = s_uv[sy + sx + 1];
        }
    }
}

impl Drop for ShmReader {
    fn drop(&mut self) {
        unsafe {
            if !self.view.is_null() {
                UnmapViewOfFile(self.view as *const c_void);
            }
            if !self.mapping.is_null() {
                CloseHandle(self.mapping);
            }
            if !self.file.is_null() && self.file != INVALID_HANDLE_VALUE {
                CloseHandle(self.file);
            }
        }
    }
}

fn fill_idle_nv12_frame(dst: &mut [u8], width: u32, height: u32) {
    let w = width as usize;
    let h = height as usize;
    let y_len = w * h;
    let uv_len = y_len / 2;
    if dst.len() < y_len + uv_len || h == 0 {
        return;
    }
    // Subtle dark Apple slate gradient (Y=20..30, neutral chroma UV=128)
    for row in 0..h {
        let y_val = 20u8.saturating_add(((row * 10) / h) as u8);
        let start = row * w;
        dst[start..start + w].fill(y_val);
    }
    dst[y_len..y_len + uv_len].fill(128);
}

// ============================================================================
// Global Module & Ref Tracking
// ============================================================================

static MODULE_HANDLE: AtomicUsize = AtomicUsize::new(0);
static LIVE_OBJECTS: AtomicU32 = AtomicU32::new(0);

// ============================================================================
// Helper: Build NV12 MediaType (720p / 1080p, 30 / 60 fps)
// ============================================================================

unsafe fn create_nv12_media_type_ex(m: &MfFns, width: u32, height: u32, fps: u32) -> Result<*mut c_void, i32> {
    let mut mt: *mut c_void = null_mut();
    let hr = (m.create_media_type)(&mut mt);
    if hr < 0 {
        return Err(hr);
    }
    let frame_size = ((width as u64) << 32) | (height as u64);
    let frame_rate = ((fps as u64) << 32) | (VCAM_FPS_DEN as u64);
    let par = (1u64 << 32) | 1u64;
    let sample_size = width * height * 3 / 2;
    let _ = attr_set_guid(mt, &MF_MT_MAJOR_TYPE, &MF_MEDIA_TYPE_VIDEO);
    let _ = attr_set_guid(mt, &MF_MT_SUBTYPE, &MF_VIDEO_FORMAT_NV12);
    let _ = attr_set_u64(mt, &MF_MT_FRAME_SIZE, frame_size);
    let _ = attr_set_u64(mt, &MF_MT_FRAME_RATE, frame_rate);
    let _ = attr_set_u64(mt, &MF_MT_PIXEL_ASPECT_RATIO, par);
    let _ = attr_set_u32(mt, &MF_MT_INTERLACE_MODE, 2); // Progressive
    let _ = attr_set_u32(mt, &MF_MT_DEFAULT_STRIDE, width);
    let _ = attr_set_u32(mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    let _ = attr_set_u32(mt, &MF_MT_FIXED_SIZE_SAMPLES, 1);
    let _ = attr_set_u32(mt, &MF_MT_SAMPLE_SIZE, sample_size);
    Ok(mt)
}

unsafe fn query_active_stream_format(sd: *mut c_void) -> (u32, u32, u32) {
    let mut mth: *mut c_void = null_mut();
    if sd.is_null() || sd_get_mt_handler(sd, &mut mth) < 0 || mth.is_null() {
        return (VCAM_WIDTH, VCAM_HEIGHT, VCAM_FPS_NUM);
    }
    let mut mt: *mut c_void = null_mut();
    let res = if mth_get_current_mt(mth, &mut mt) >= 0 && !mt.is_null() {
        let mut sz = 0u64;
        let mut fr = 0u64;
        let (w, h) = if attr_get_u64(mt, &MF_MT_FRAME_SIZE, &mut sz) >= 0 {
            let w = (sz >> 32) as u32;
            let h = (sz & 0xFFFF_FFFF) as u32;
            if matches!((w, h), (1280, 720) | (1920, 1080)) {
                (w, h)
            } else {
                (VCAM_WIDTH, VCAM_HEIGHT)
            }
        } else {
            (VCAM_WIDTH, VCAM_HEIGHT)
        };
        let fps = if attr_get_u64(mt, &MF_MT_FRAME_RATE, &mut fr) >= 0 {
            let num = (fr >> 32) as u32;
            if num >= 50 { 60 } else { 30 }
        } else {
            30
        };
        com_release(mt);
        (w, h, fps)
    } else {
        (VCAM_WIDTH, VCAM_HEIGHT, VCAM_FPS_NUM)
    };
    com_release(mth);
    res
}

// ============================================================================
// VCamMediaStream (IMFMediaStream2 + IKsControl)
// ============================================================================

#[repr(C)]
struct KsControlSub {
    vtbl: *const IKsControlVtbl,
    owner: *mut c_void,
    is_stream: bool,
}

#[repr(C)]
struct IKsControlVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    ks_property: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut c_void, u32, *mut u32) -> i32,
    ks_method: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut c_void, u32, *mut u32) -> i32,
    ks_event: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut c_void, u32, *mut u32) -> i32,
}

static KS_CONTROL_VTBL: IKsControlVtbl = IKsControlVtbl {
    query_interface: ks_qi,
    add_ref: ks_add_ref,
    release: ks_release,
    ks_property: ks_unsupported,
    ks_method: ks_unsupported,
    ks_event: ks_unsupported,
};

unsafe extern "system" fn ks_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    let sub = &*(this as *const KsControlSub);
    if sub.is_stream {
        stream_qi(sub.owner, riid, ppv)
    } else {
        source_qi(sub.owner, riid, ppv)
    }
}

unsafe extern "system" fn ks_add_ref(this: *mut c_void) -> u32 {
    let sub = &*(this as *const KsControlSub);
    if sub.is_stream {
        stream_add_ref(sub.owner)
    } else {
        source_add_ref(sub.owner)
    }
}

unsafe extern "system" fn ks_release(this: *mut c_void) -> u32 {
    let sub = &*(this as *const KsControlSub);
    if sub.is_stream {
        stream_release(sub.owner)
    } else {
        source_release(sub.owner)
    }
}

unsafe extern "system" fn ks_unsupported(
    _this: *mut c_void,
    _prop: *mut c_void,
    _prop_len: u32,
    _data: *mut c_void,
    _data_len: u32,
    bytes_ret: *mut u32,
) -> i32 {
    if !bytes_ret.is_null() {
        *bytes_ret = 0;
    }
    E_PROP_SET_UNSUPPORTED
}

#[repr(C)]
struct IMFMediaStream2Vtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_event: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32,
    begin_get_event: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
    end_get_event: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32,
    queue_event: unsafe extern "system" fn(*mut c_void, u32, *const Guid, i32, *const PropVariant) -> i32,
    get_media_source: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    get_stream_descriptor: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    request_sample: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    set_stream_state: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    get_stream_state: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
}

static STREAM_VTBL: IMFMediaStream2Vtbl = IMFMediaStream2Vtbl {
    query_interface: stream_qi,
    add_ref: stream_add_ref,
    release: stream_release,
    get_event: stream_get_event,
    begin_get_event: stream_begin_get_event,
    end_get_event: stream_end_get_event,
    queue_event: stream_queue_event,
    get_media_source: stream_get_media_source,
    get_stream_descriptor: stream_get_stream_descriptor,
    request_sample: stream_request_sample,
    set_stream_state: stream_set_state,
    get_stream_state: stream_get_state,
};

struct StreamInner {
    shm: Option<ShmReader>,
    last_frame_at: Option<Instant>,
    last_shm_probe: Option<Instant>,
    shutdown: bool,
}

#[repr(C)]
struct VCamMediaStream {
    vtbl: *const IMFMediaStream2Vtbl,
    ks: KsControlSub,
    ref_count: AtomicU32,
    state: AtomicU32,
    last_sample_ts: AtomicI64,
    source: *mut VCamMediaSource,
    event_queue: *mut c_void,
    stream_desc: *mut c_void,
    inner: Mutex<StreamInner>,
}

impl VCamMediaStream {
    unsafe fn create(source: *mut VCamMediaSource, stream_desc: *mut c_void) -> Result<*mut Self, i32> {
        let Some(m) = mf() else { return Err(E_FAIL); };
        let mut eq: *mut c_void = null_mut();
        let hr = (m.create_event_queue)(&mut eq);
        if hr < 0 {
            return Err(hr);
        }
        com_add_ref(stream_desc);
        let obj = Box::into_raw(Box::new(VCamMediaStream {
            vtbl: &STREAM_VTBL,
            ks: KsControlSub {
                vtbl: &KS_CONTROL_VTBL,
                owner: null_mut(),
                is_stream: true,
            },
            ref_count: AtomicU32::new(1),
            state: AtomicU32::new(MF_STREAM_STATE_STOPPED),
            last_sample_ts: AtomicI64::new(0),
            source,
            event_queue: eq,
            stream_desc,
            inner: Mutex::new(StreamInner {
                shm: ShmReader::open(),
                last_frame_at: None,
                last_shm_probe: None,
                shutdown: false,
            }),
        }));
        (*obj).ks.owner = obj as *mut c_void;
        LIVE_OBJECTS.fetch_add(1, Ordering::SeqCst);
        Ok(obj)
    }

    unsafe fn shutdown_internal(&self) {
        if let Ok(mut g) = self.inner.lock() {
            if g.shutdown {
                return;
            }
            g.shutdown = true;
            g.shm = None;
        }
        self.state.store(MF_STREAM_STATE_STOPPED, Ordering::SeqCst);
        let _ = eq_shutdown(self.event_queue);
    }
}

unsafe extern "system" fn stream_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let id = *riid;
    let st = this as *mut VCamMediaStream;
    if id == IID_IUNKNOWN
        || id == IID_IMF_MEDIA_EVENT_GENERATOR
        || id == IID_IMF_MEDIA_STREAM
        || id == IID_IMF_MEDIA_STREAM2
    {
        *ppv = this;
        stream_add_ref(this);
        return S_OK;
    }
    if id == IID_IKS_CONTROL {
        *ppv = &mut (*st).ks as *mut KsControlSub as *mut c_void;
        stream_add_ref(this);
        return S_OK;
    }
    *ppv = null_mut();
    E_NOINTERFACE
}

unsafe extern "system" fn stream_add_ref(this: *mut c_void) -> u32 {
    let st = &*(this as *const VCamMediaStream);
    st.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn stream_release(this: *mut c_void) -> u32 {
    let st = this as *mut VCamMediaStream;
    let prev = (*st).ref_count.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        let boxed = Box::from_raw(st);
        com_release(boxed.event_queue);
        com_release(boxed.stream_desc);
        LIVE_OBJECTS.fetch_sub(1, Ordering::SeqCst);
        return 0;
    }
    prev - 1
}

unsafe extern "system" fn stream_get_event(this: *mut c_void, flags: u32, ev: *mut *mut c_void) -> i32 {
    let st = &*(this as *const VCamMediaStream);
    eq_get_event(st.event_queue, flags, ev)
}

unsafe extern "system" fn stream_begin_get_event(
    this: *mut c_void,
    cb: *mut c_void,
    state: *mut c_void,
) -> i32 {
    let st = &*(this as *const VCamMediaStream);
    eq_begin_get_event(st.event_queue, cb, state)
}

unsafe extern "system" fn stream_end_get_event(
    this: *mut c_void,
    res: *mut c_void,
    ev: *mut *mut c_void,
) -> i32 {
    let st = &*(this as *const VCamMediaStream);
    eq_end_get_event(st.event_queue, res, ev)
}

unsafe extern "system" fn stream_queue_event(
    this: *mut c_void,
    met: u32,
    ext: *const Guid,
    hr: i32,
    pv: *const PropVariant,
) -> i32 {
    let st = &*(this as *const VCamMediaStream);
    eq_queue_param_var(st.event_queue, met, ext, hr, pv)
}

unsafe extern "system" fn stream_get_media_source(this: *mut c_void, out: *mut *mut c_void) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let st = &*(this as *const VCamMediaStream);
    if st.source.is_null() {
        *out = null_mut();
        return MF_E_SHUTDOWN;
    }
    *out = st.source as *mut c_void;
    source_add_ref(st.source as *mut c_void);
    S_OK
}

unsafe extern "system" fn stream_get_stream_descriptor(
    this: *mut c_void,
    out: *mut *mut c_void,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let st = &*(this as *const VCamMediaStream);
    *out = st.stream_desc;
    com_add_ref(st.stream_desc);
    S_OK
}

unsafe extern "system" fn stream_request_sample(this: *mut c_void, token: *mut c_void) -> i32 {
    let st = &*(this as *const VCamMediaStream);
    let Some(m) = mf() else { return E_FAIL; };
    if st.state.load(Ordering::Acquire) == MF_STREAM_STATE_STOPPED {
        return MF_E_INVALIDREQUEST;
    }
    let (out_w, out_h, out_fps) = query_active_stream_format(st.stream_desc);
    let out_nv12_size = out_w * out_h * 3 / 2;
    let frame_interval_us = if out_fps >= 50 { 16_667 } else { 33_333 };
    let sample_duration_100ns = if out_fps >= 50 { 166_667 } else { 333_333 };

    let mut sleep_dur: Option<Duration> = None;
    {
        let Ok(g) = st.inner.lock() else { return E_FAIL; };
        if g.shutdown {
            return MF_E_SHUTDOWN;
        }
        let now = Instant::now();
        if let Some(prev) = g.last_frame_at {
            let target = Duration::from_micros(frame_interval_us);
            let el = now.saturating_duration_since(prev);
            if el < target {
                sleep_dur = Some(target - el);
            }
        }
    }
    if let Some(d) = sleep_dur {
        std::thread::sleep(d);
    }

    let mut sample: *mut c_void = null_mut();
    let hr = (m.create_sample)(&mut sample);
    if hr < 0 {
        return hr;
    }
    let mut buffer: *mut c_void = null_mut();
    let hr = (m.create_memory_buffer)(out_nv12_size, &mut buffer);
    if hr < 0 {
        com_release(sample);
        return hr;
    }
    let mut dst_ptr: *mut u8 = null_mut();
    let mut max_len = 0u32;
    let mut cur_len = 0u32;
    let hr = buf_lock(buffer, &mut dst_ptr, &mut max_len, &mut cur_len);
    if hr < 0 || dst_ptr.is_null() || max_len < out_nv12_size {
        com_release(buffer);
        com_release(sample);
        return if hr < 0 { hr } else { E_OUTOFMEMORY };
    }

    let dst_slice = std::slice::from_raw_parts_mut(dst_ptr, out_nv12_size as usize);
    let got_live = if let Ok(mut g) = st.inner.lock() {
        if g.shutdown {
            let _ = buf_unlock(buffer);
            com_release(buffer);
            com_release(sample);
            return MF_E_SHUTDOWN;
        }
        if g.shm.is_none()
            && g.last_shm_probe
                .is_none_or(|t| t.elapsed() >= Duration::from_millis(500))
        {
            g.last_shm_probe = Some(Instant::now());
            g.shm = ShmReader::open();
        }
        let ok = g.shm.as_mut().is_some_and(|r| r.read_nv12_into(dst_slice, out_w, out_h));
        g.last_frame_at = Some(Instant::now());
        ok
    } else {
        false
    };
    if !got_live {
        fill_idle_nv12_frame(dst_slice, out_w, out_h);
    }
    let _ = buf_unlock(buffer);
    let _ = buf_set_cur_len(buffer, out_nv12_size);
    let _ = sample_add_buffer(sample, buffer);
    com_release(buffer);

    let sys_t = (m.get_system_time)();
    let prev_t = st.last_sample_ts.load(Ordering::Relaxed);
    let ts = if sys_t > prev_t { sys_t } else { prev_t + 10_000 };
    st.last_sample_ts.store(ts, Ordering::Relaxed);
    let _ = sample_set_time(sample, ts);
    let _ = sample_set_duration(sample, sample_duration_100ns);
    if !token.is_null() {
        let _ = attr_set_unknown(sample, &MF_SAMPLE_EXTENSION_TOKEN, token);
    }

    let hr = eq_queue_param_unk(st.event_queue, ME_MEDIA_SAMPLE, &GUID_NULL, S_OK, sample);
    com_release(sample);
    hr
}

unsafe extern "system" fn stream_set_state(this: *mut c_void, new_state: u32) -> i32 {
    let st = &*(this as *const VCamMediaStream);
    let prev = st.state.swap(new_state, Ordering::SeqCst);
    if prev == new_state {
        return S_OK;
    }
    let empty = PropVariant::empty();
    let met = match new_state {
        MF_STREAM_STATE_RUNNING => ME_STREAM_STARTED,
        MF_STREAM_STATE_PAUSED => ME_STREAM_PAUSED,
        _ => ME_STREAM_STOPPED,
    };
    eq_queue_param_var(st.event_queue, met, &GUID_NULL, S_OK, &empty)
}

unsafe extern "system" fn stream_get_state(this: *mut c_void, out_state: *mut u32) -> i32 {
    if out_state.is_null() {
        return E_POINTER;
    }
    let st = &*(this as *const VCamMediaStream);
    *out_state = st.state.load(Ordering::Acquire);
    S_OK
}

// ============================================================================
// VCamMediaSource (IMFMediaSourceEx + IMFGetService + IKsControl)
// ============================================================================

#[repr(C)]
struct IMFGetServiceVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_service: unsafe extern "system" fn(*mut c_void, *const Guid, *const Guid, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct GetServiceSub {
    vtbl: *const IMFGetServiceVtbl,
    owner: *mut VCamMediaSource,
}

static GET_SERVICE_VTBL: IMFGetServiceVtbl = IMFGetServiceVtbl {
    query_interface: gs_qi,
    add_ref: gs_add_ref,
    release: gs_release,
    get_service: gs_get_service,
};

unsafe extern "system" fn gs_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    let sub = &*(this as *const GetServiceSub);
    source_qi(sub.owner as *mut c_void, riid, ppv)
}

unsafe extern "system" fn gs_add_ref(this: *mut c_void) -> u32 {
    let sub = &*(this as *const GetServiceSub);
    source_add_ref(sub.owner as *mut c_void)
}

unsafe extern "system" fn gs_release(this: *mut c_void) -> u32 {
    let sub = &*(this as *const GetServiceSub);
    source_release(sub.owner as *mut c_void)
}

unsafe extern "system" fn gs_get_service(
    _this: *mut c_void,
    _guid_service: *const Guid,
    _riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if !ppv.is_null() {
        *ppv = null_mut();
    }
    MF_E_UNSUPPORTED_SERVICE
}

#[repr(C)]
struct IMFMediaSourceExVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_event: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32,
    begin_get_event: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
    end_get_event: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32,
    queue_event: unsafe extern "system" fn(*mut c_void, u32, *const Guid, i32, *const PropVariant) -> i32,
    get_characteristics: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    create_presentation_descriptor: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    start: unsafe extern "system" fn(*mut c_void, *mut c_void, *const Guid, *const PropVariant) -> i32,
    stop: unsafe extern "system" fn(*mut c_void) -> i32,
    pause: unsafe extern "system" fn(*mut c_void) -> i32,
    shutdown: unsafe extern "system" fn(*mut c_void) -> i32,
    get_source_attributes: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    get_stream_attributes: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32,
    set_d3d_manager: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
}

static SOURCE_VTBL: IMFMediaSourceExVtbl = IMFMediaSourceExVtbl {
    query_interface: source_qi,
    add_ref: source_add_ref,
    release: source_release,
    get_event: source_get_event,
    begin_get_event: source_begin_get_event,
    end_get_event: source_end_get_event,
    queue_event: source_queue_event,
    get_characteristics: source_get_characteristics,
    create_presentation_descriptor: source_create_pd,
    start: source_start,
    stop: source_stop,
    pause: source_pause,
    shutdown: source_shutdown,
    get_source_attributes: source_get_source_attrs,
    get_stream_attributes: source_get_stream_attrs,
    set_d3d_manager: source_set_d3d_manager,
};

struct SourceState {
    started_once: bool,
    shutdown: bool,
}

#[repr(C)]
struct VCamMediaSource {
    vtbl: *const IMFMediaSourceExVtbl,
    gs: GetServiceSub,
    ks: KsControlSub,
    ref_count: AtomicU32,
    event_queue: *mut c_void,
    source_attrs: *mut c_void,
    stream_attrs: *mut c_void,
    pres_desc: *mut c_void,
    stream: *mut VCamMediaStream,
    state: Mutex<SourceState>,
}

impl VCamMediaSource {
    unsafe fn create() -> Result<*mut Self, i32> {
        let Some(m) = mf() else { return Err(E_FAIL); };
        let mut eq: *mut c_void = null_mut();
        let hr = (m.create_event_queue)(&mut eq);
        if hr < 0 {
            return Err(hr);
        }
        let mut src_attrs: *mut c_void = null_mut();
        let hr = (m.create_attributes)(&mut src_attrs, 4);
        if hr < 0 {
            com_release(eq);
            return Err(hr);
        }
        let _ = attr_set_string(src_attrs, &MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME, "iPhone Link");

        let mut strm_attrs: *mut c_void = null_mut();
        let hr = (m.create_attributes)(&mut strm_attrs, 6);
        if hr < 0 {
            com_release(src_attrs);
            com_release(eq);
            return Err(hr);
        }
        let _ = attr_set_guid(strm_attrs, &MF_DEVICESTREAM_STREAM_CATEGORY, &PINNAME_VIDEO_CAPTURE);
        let _ = attr_set_u32(strm_attrs, &MF_DEVICESTREAM_STREAM_ID, 0);
        let _ = attr_set_u32(strm_attrs, &MF_DEVICESTREAM_FRAMESERVER_SHARED, 1);
        let _ = attr_set_u32(strm_attrs, &MF_DEVICESTREAM_ATTRIBUTE_FRAMESOURCE_TYPES, 1);
        let _ = attr_set_u32(strm_attrs, &MF_DEVICESTREAM_MAX_FRAME_BUFFERS, 3);

        // Advertise 4 NV12 modes (1080p30, 720p30, 1080p60, 720p60) ordered with the user's
        // current iPhone Link setting first so apps pick the chosen webcam resolution by default.
        let pref = ShmReader::open()
            .map(|r| r.preferred_format())
            .unwrap_or((1920, 1080, 30));
        let mut formats = [
            pref,
            (1920, 1080, 30),
            (1280, 720, 30),
            (1920, 1080, 60),
            (1280, 720, 60),
        ];
        let mut unique: Vec<(u32, u32, u32)> = Vec::with_capacity(4);
        for f in formats.iter_mut() {
            if !unique.contains(f) {
                unique.push(*f);
            }
        }
        let mut mts: Vec<*mut c_void> = Vec::with_capacity(unique.len());
        for (w, h, fps) in unique {
            match create_nv12_media_type_ex(m, w, h, fps) {
                Ok(p) => mts.push(p),
                Err(e) => {
                    for prev in mts {
                        com_release(prev);
                    }
                    com_release(strm_attrs);
                    com_release(src_attrs);
                    com_release(eq);
                    return Err(e);
                }
            }
        }
        let mut sd: *mut c_void = null_mut();
        let hr = (m.create_stream_descriptor)(0, mts.len() as u32, mts.as_ptr(), &mut sd);
        if hr < 0 {
            for p in mts {
                com_release(p);
            }
            com_release(strm_attrs);
            com_release(src_attrs);
            com_release(eq);
            return Err(hr);
        }
        let _ = attr_set_guid(sd, &MF_DEVICESTREAM_STREAM_CATEGORY, &PINNAME_VIDEO_CAPTURE);
        let _ = attr_set_u32(sd, &MF_DEVICESTREAM_STREAM_ID, 0);
        let _ = attr_set_u32(sd, &MF_DEVICESTREAM_FRAMESERVER_SHARED, 1);
        let _ = attr_set_u32(sd, &MF_DEVICESTREAM_ATTRIBUTE_FRAMESOURCE_TYPES, 1);
        let _ = attr_set_u32(sd, &MF_DEVICESTREAM_MAX_FRAME_BUFFERS, 3);
        let mut mth: *mut c_void = null_mut();
        if sd_get_mt_handler(sd, &mut mth) >= 0 && !mth.is_null() {
            let _ = mth_set_current_mt(mth, mts[0]);
            com_release(mth);
        }
        for p in mts {
            com_release(p);
        }

        let mut pd: *mut c_void = null_mut();
        let hr = (m.create_presentation_descriptor)(1, &sd, &mut pd);
        if hr < 0 {
            com_release(sd);
            com_release(strm_attrs);
            com_release(src_attrs);
            com_release(eq);
            return Err(hr);
        }
        let _ = pd_select_stream(pd, 0);

        let obj = Box::into_raw(Box::new(VCamMediaSource {
            vtbl: &SOURCE_VTBL,
            gs: GetServiceSub {
                vtbl: &GET_SERVICE_VTBL,
                owner: null_mut(),
            },
            ks: KsControlSub {
                vtbl: &KS_CONTROL_VTBL,
                owner: null_mut(),
                is_stream: false,
            },
            ref_count: AtomicU32::new(1),
            event_queue: eq,
            source_attrs: src_attrs,
            stream_attrs: strm_attrs,
            pres_desc: pd,
            stream: null_mut(),
            state: Mutex::new(SourceState {
                started_once: false,
                shutdown: false,
            }),
        }));
        (*obj).gs.owner = obj;
        (*obj).ks.owner = obj as *mut c_void;

        match VCamMediaStream::create(obj, sd) {
            Ok(stream_ptr) => {
                (*obj).stream = stream_ptr;
            }
            Err(e) => {
                com_release(sd);
                com_release(pd);
                com_release(strm_attrs);
                com_release(src_attrs);
                com_release(eq);
                drop(Box::from_raw(obj));
                return Err(e);
            }
        }
        com_release(sd);
        LIVE_OBJECTS.fetch_add(1, Ordering::SeqCst);
        Ok(obj)
    }
}

unsafe extern "system" fn source_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let id = *riid;
    let src = this as *mut VCamMediaSource;
    if id == IID_IUNKNOWN
        || id == IID_IMF_MEDIA_EVENT_GENERATOR
        || id == IID_IMF_MEDIA_SOURCE
        || id == IID_IMF_MEDIA_SOURCE_EX
    {
        *ppv = this;
        source_add_ref(this);
        return S_OK;
    }
    if id == IID_IMF_GET_SERVICE {
        *ppv = &mut (*src).gs as *mut GetServiceSub as *mut c_void;
        source_add_ref(this);
        return S_OK;
    }
    if id == IID_IKS_CONTROL {
        *ppv = &mut (*src).ks as *mut KsControlSub as *mut c_void;
        source_add_ref(this);
        return S_OK;
    }
    *ppv = null_mut();
    E_NOINTERFACE
}

unsafe extern "system" fn source_add_ref(this: *mut c_void) -> u32 {
    let src = &*(this as *const VCamMediaSource);
    src.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn source_release(this: *mut c_void) -> u32 {
    let src = this as *mut VCamMediaSource;
    let prev = (*src).ref_count.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        let boxed = Box::from_raw(src);
        if !boxed.stream.is_null() {
            (*boxed.stream).source = null_mut();
            stream_release(boxed.stream as *mut c_void);
        }
        com_release(boxed.pres_desc);
        com_release(boxed.stream_attrs);
        com_release(boxed.source_attrs);
        com_release(boxed.event_queue);
        LIVE_OBJECTS.fetch_sub(1, Ordering::SeqCst);
        return 0;
    }
    prev - 1
}

unsafe extern "system" fn source_get_event(this: *mut c_void, flags: u32, ev: *mut *mut c_void) -> i32 {
    let src = &*(this as *const VCamMediaSource);
    eq_get_event(src.event_queue, flags, ev)
}

unsafe extern "system" fn source_begin_get_event(
    this: *mut c_void,
    cb: *mut c_void,
    state: *mut c_void,
) -> i32 {
    let src = &*(this as *const VCamMediaSource);
    eq_begin_get_event(src.event_queue, cb, state)
}

unsafe extern "system" fn source_end_get_event(
    this: *mut c_void,
    res: *mut c_void,
    ev: *mut *mut c_void,
) -> i32 {
    let src = &*(this as *const VCamMediaSource);
    eq_end_get_event(src.event_queue, res, ev)
}

unsafe extern "system" fn source_queue_event(
    this: *mut c_void,
    met: u32,
    ext: *const Guid,
    hr: i32,
    pv: *const PropVariant,
) -> i32 {
    let src = &*(this as *const VCamMediaSource);
    eq_queue_param_var(src.event_queue, met, ext, hr, pv)
}

unsafe extern "system" fn source_get_characteristics(this: *mut c_void, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let src = &*(this as *const VCamMediaSource);
    if src.state.lock().map(|g| g.shutdown).unwrap_or(true) {
        return MF_E_SHUTDOWN;
    }
    *out = MFMEDIASOURCE_IS_LIVE;
    S_OK
}

unsafe extern "system" fn source_create_pd(this: *mut c_void, out: *mut *mut c_void) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let src = &*(this as *const VCamMediaSource);
    if src.state.lock().map(|g| g.shutdown).unwrap_or(true) {
        return MF_E_SHUTDOWN;
    }
    pd_clone(src.pres_desc, out)
}

unsafe extern "system" fn source_start(
    this: *mut c_void,
    _pd: *mut c_void,
    _time_fmt: *const Guid,
    start_pos: *const PropVariant,
) -> i32 {
    let src = &*(this as *const VCamMediaSource);
    let was_started = {
        let Ok(mut g) = src.state.lock() else { return E_FAIL; };
        if g.shutdown {
            return MF_E_SHUTDOWN;
        }
        let prev = g.started_once;
        g.started_once = true;
        prev
    };
    let empty = PropVariant::empty();
    let pv = if start_pos.is_null() { &empty } else { start_pos };
    let met = if was_started { ME_UPDATED_STREAM } else { ME_NEW_STREAM };
    let _ = eq_queue_param_unk(src.event_queue, met, &GUID_NULL, S_OK, src.stream as *mut c_void);
    let _ = eq_queue_param_var(src.event_queue, ME_SOURCE_STARTED, &GUID_NULL, S_OK, pv);
    (*src.stream).state.store(MF_STREAM_STATE_RUNNING, Ordering::SeqCst);
    let _ = eq_queue_param_var((*src.stream).event_queue, ME_STREAM_STARTED, &GUID_NULL, S_OK, pv);
    S_OK
}

unsafe extern "system" fn source_stop(this: *mut c_void) -> i32 {
    let src = &*(this as *const VCamMediaSource);
    if src.state.lock().map(|g| g.shutdown).unwrap_or(true) {
        return MF_E_SHUTDOWN;
    }
    let empty = PropVariant::empty();
    (*src.stream).state.store(MF_STREAM_STATE_STOPPED, Ordering::SeqCst);
    let _ = eq_queue_param_var((*src.stream).event_queue, ME_STREAM_STOPPED, &GUID_NULL, S_OK, &empty);
    let _ = eq_queue_param_var(src.event_queue, ME_SOURCE_STOPPED, &GUID_NULL, S_OK, &empty);
    S_OK
}

unsafe extern "system" fn source_pause(this: *mut c_void) -> i32 {
    let src = &*(this as *const VCamMediaSource);
    if src.state.lock().map(|g| g.shutdown).unwrap_or(true) {
        return MF_E_SHUTDOWN;
    }
    let empty = PropVariant::empty();
    (*src.stream).state.store(MF_STREAM_STATE_PAUSED, Ordering::SeqCst);
    let _ = eq_queue_param_var((*src.stream).event_queue, ME_STREAM_PAUSED, &GUID_NULL, S_OK, &empty);
    let _ = eq_queue_param_var(src.event_queue, ME_SOURCE_PAUSED, &GUID_NULL, S_OK, &empty);
    S_OK
}

unsafe extern "system" fn source_shutdown(this: *mut c_void) -> i32 {
    let src = &*(this as *const VCamMediaSource);
    if let Ok(mut g) = src.state.lock() {
        if g.shutdown {
            return S_OK;
        }
        g.shutdown = true;
    }
    if !src.stream.is_null() {
        (*src.stream).shutdown_internal();
    }
    let _ = eq_shutdown(src.event_queue);
    S_OK
}

unsafe extern "system" fn source_get_source_attrs(this: *mut c_void, out: *mut *mut c_void) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let src = &*(this as *const VCamMediaSource);
    *out = src.source_attrs;
    com_add_ref(src.source_attrs);
    S_OK
}

unsafe extern "system" fn source_get_stream_attrs(
    this: *mut c_void,
    stream_id: u32,
    out: *mut *mut c_void,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    if stream_id != 0 {
        *out = null_mut();
        return MF_E_INVALIDSTREAMNUMBER;
    }
    let src = &*(this as *const VCamMediaSource);
    *out = src.stream_attrs;
    com_add_ref(src.stream_attrs);
    S_OK
}

unsafe extern "system" fn source_set_d3d_manager(_this: *mut c_void, _mgr: *mut c_void) -> i32 {
    S_OK
}

// ============================================================================
// VCamActivate (IMFActivate inheriting IMFAttributes, 36 vtable slots)
// ============================================================================

#[repr(C)]
struct IMFActivateVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    // IMFAttributes (30 methods delegated to inner IMFAttributes store)
    get_item: unsafe extern "system" fn(*mut c_void, *const Guid, *mut PropVariant) -> i32,
    get_item_type: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> i32,
    compare_item: unsafe extern "system" fn(*mut c_void, *const Guid, *const PropVariant, *mut i32) -> i32,
    compare: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut i32) -> i32,
    get_u32: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> i32,
    get_u64: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u64) -> i32,
    get_double: unsafe extern "system" fn(*mut c_void, *const Guid, *mut f64) -> i32,
    get_guid: unsafe extern "system" fn(*mut c_void, *const Guid, *mut Guid) -> i32,
    get_str_len: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> i32,
    get_str: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u16, u32, *mut u32) -> i32,
    get_alloc_str: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut u16, *mut u32) -> i32,
    get_blob_size: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> i32,
    get_blob: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u8, u32, *mut u32) -> i32,
    get_alloc_blob: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut u8, *mut u32) -> i32,
    get_unk: unsafe extern "system" fn(*mut c_void, *const Guid, *const Guid, *mut *mut c_void) -> i32,
    set_item: unsafe extern "system" fn(*mut c_void, *const Guid, *const PropVariant) -> i32,
    del_item: unsafe extern "system" fn(*mut c_void, *const Guid) -> i32,
    del_all: unsafe extern "system" fn(*mut c_void) -> i32,
    set_u32: unsafe extern "system" fn(*mut c_void, *const Guid, u32) -> i32,
    set_u64: unsafe extern "system" fn(*mut c_void, *const Guid, u64) -> i32,
    set_double: unsafe extern "system" fn(*mut c_void, *const Guid, f64) -> i32,
    set_guid: unsafe extern "system" fn(*mut c_void, *const Guid, *const Guid) -> i32,
    set_str: unsafe extern "system" fn(*mut c_void, *const Guid, *const u16) -> i32,
    set_blob: unsafe extern "system" fn(*mut c_void, *const Guid, *const u8, u32) -> i32,
    set_unk: unsafe extern "system" fn(*mut c_void, *const Guid, *mut c_void) -> i32,
    lock_store: unsafe extern "system" fn(*mut c_void) -> i32,
    unlock_store: unsafe extern "system" fn(*mut c_void) -> i32,
    get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    get_item_by_idx: unsafe extern "system" fn(*mut c_void, u32, *mut Guid, *mut PropVariant) -> i32,
    copy_all: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    // IMFActivate (3 methods)
    activate_object: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    shutdown_object: unsafe extern "system" fn(*mut c_void) -> i32,
    detach_object: unsafe extern "system" fn(*mut c_void) -> i32,
}

#[repr(C)]
struct VCamActivate {
    vtbl: *const IMFActivateVtbl,
    ref_count: AtomicU32,
    attrs: *mut c_void,
    active_source: Mutex<Option<usize>>,
}

macro_rules! fwd_attr {
    ($fn_name:ident, $slot:expr, ($($arg:ident : $ty:ty),*)) => {
        unsafe extern "system" fn $fn_name(this: *mut c_void, $($arg: $ty),*) -> i32 {
            let a = (*(this as *const VCamActivate)).attrs;
            let f: unsafe extern "system" fn(*mut c_void, $($ty),*) -> i32 =
                std::mem::transmute(*com_vtable(a).add($slot));
            f(a, $($arg),*)
        }
    };
}

fwd_attr!(act_get_item, 3, (k: *const Guid, v: *mut PropVariant));
fwd_attr!(act_get_item_type, 4, (k: *const Guid, t: *mut u32));
fwd_attr!(act_compare_item, 5, (k: *const Guid, v: *const PropVariant, r: *mut i32));
fwd_attr!(act_compare, 6, (o: *mut c_void, t: u32, r: *mut i32));
fwd_attr!(act_get_u32, 7, (k: *const Guid, v: *mut u32));
fwd_attr!(act_get_u64, 8, (k: *const Guid, v: *mut u64));
fwd_attr!(act_get_double, 9, (k: *const Guid, v: *mut f64));
fwd_attr!(act_get_guid, 10, (k: *const Guid, v: *mut Guid));
fwd_attr!(act_get_str_len, 11, (k: *const Guid, v: *mut u32));
fwd_attr!(act_get_str, 12, (k: *const Guid, b: *mut u16, s: u32, l: *mut u32));
fwd_attr!(act_get_alloc_str, 13, (k: *const Guid, b: *mut *mut u16, l: *mut u32));
fwd_attr!(act_get_blob_size, 14, (k: *const Guid, s: *mut u32));
fwd_attr!(act_get_blob, 15, (k: *const Guid, b: *mut u8, s: u32, l: *mut u32));
fwd_attr!(act_get_alloc_blob, 16, (k: *const Guid, b: *mut *mut u8, l: *mut u32));
fwd_attr!(act_get_unk, 17, (k: *const Guid, riid: *const Guid, ppv: *mut *mut c_void));
fwd_attr!(act_set_item, 18, (k: *const Guid, v: *const PropVariant));
fwd_attr!(act_del_item, 19, (k: *const Guid));
fwd_attr!(act_del_all, 20, ());
fwd_attr!(act_set_u32, 21, (k: *const Guid, v: u32));
fwd_attr!(act_set_u64, 22, (k: *const Guid, v: u64));
fwd_attr!(act_set_double, 23, (k: *const Guid, v: f64));
fwd_attr!(act_set_guid, 24, (k: *const Guid, v: *const Guid));
fwd_attr!(act_set_str, 25, (k: *const Guid, v: *const u16));
fwd_attr!(act_set_blob, 26, (k: *const Guid, b: *const u8, s: u32));
fwd_attr!(act_set_unk, 27, (k: *const Guid, u: *mut c_void));
fwd_attr!(act_lock_store, 28, ());
fwd_attr!(act_unlock_store, 29, ());
fwd_attr!(act_get_count, 30, (c: *mut u32));
fwd_attr!(act_get_item_by_idx, 31, (i: u32, k: *mut Guid, v: *mut PropVariant));
fwd_attr!(act_copy_all, 32, (dest: *mut c_void));

static ACTIVATE_VTBL: IMFActivateVtbl = IMFActivateVtbl {
    query_interface: act_qi,
    add_ref: act_add_ref,
    release: act_release,
    get_item: act_get_item,
    get_item_type: act_get_item_type,
    compare_item: act_compare_item,
    compare: act_compare,
    get_u32: act_get_u32,
    get_u64: act_get_u64,
    get_double: act_get_double,
    get_guid: act_get_guid,
    get_str_len: act_get_str_len,
    get_str: act_get_str,
    get_alloc_str: act_get_alloc_str,
    get_blob_size: act_get_blob_size,
    get_blob: act_get_blob,
    get_alloc_blob: act_get_alloc_blob,
    get_unk: act_get_unk,
    set_item: act_set_item,
    del_item: act_del_item,
    del_all: act_del_all,
    set_u32: act_set_u32,
    set_u64: act_set_u64,
    set_double: act_set_double,
    set_guid: act_set_guid,
    set_str: act_set_str,
    set_blob: act_set_blob,
    set_unk: act_set_unk,
    lock_store: act_lock_store,
    unlock_store: act_unlock_store,
    get_count: act_get_count,
    get_item_by_idx: act_get_item_by_idx,
    copy_all: act_copy_all,
    activate_object: act_activate_object,
    shutdown_object: act_shutdown_object,
    detach_object: act_detach_object,
};

impl VCamActivate {
    unsafe fn create() -> Result<*mut Self, i32> {
        let Some(m) = mf() else { return Err(E_FAIL); };
        let mut attrs: *mut c_void = null_mut();
        let hr = (m.create_attributes)(&mut attrs, 4);
        if hr < 0 {
            return Err(hr);
        }
        let obj = Box::into_raw(Box::new(VCamActivate {
            vtbl: &ACTIVATE_VTBL,
            ref_count: AtomicU32::new(1),
            attrs,
            active_source: Mutex::new(None),
        }));
        LIVE_OBJECTS.fetch_add(1, Ordering::SeqCst);
        Ok(obj)
    }
}

unsafe extern "system" fn act_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let id = *riid;
    if id == IID_IUNKNOWN || id == IID_IMF_ATTRIBUTES || id == IID_IMF_ACTIVATE {
        *ppv = this;
        act_add_ref(this);
        return S_OK;
    }
    *ppv = null_mut();
    E_NOINTERFACE
}

unsafe extern "system" fn act_add_ref(this: *mut c_void) -> u32 {
    let a = &*(this as *const VCamActivate);
    a.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn act_release(this: *mut c_void) -> u32 {
    let a = this as *mut VCamActivate;
    let prev = (*a).ref_count.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        let boxed = Box::from_raw(a);
        if let Ok(mut g) = boxed.active_source.lock() {
            if let Some(p) = g.take() {
                source_release(p as *mut c_void);
            }
        }
        com_release(boxed.attrs);
        LIVE_OBJECTS.fetch_sub(1, Ordering::SeqCst);
        return 0;
    }
    prev - 1
}

unsafe extern "system" fn act_activate_object(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let a = &*(this as *const VCamActivate);
    let Ok(mut g) = a.active_source.lock() else { return E_FAIL; };
    let src_ptr = match *g {
        Some(p) => p as *mut c_void,
        None => match VCamMediaSource::create() {
            Ok(p) => {
                *g = Some(p as usize);
                p as *mut c_void
            }
            Err(e) => {
                *ppv = null_mut();
                return e;
            }
        },
    };
    source_qi(src_ptr, riid, ppv)
}

unsafe extern "system" fn act_shutdown_object(this: *mut c_void) -> i32 {
    let a = &*(this as *const VCamActivate);
    if let Ok(mut g) = a.active_source.lock() {
        if let Some(p) = g.take() {
            let _ = source_shutdown(p as *mut c_void);
            source_release(p as *mut c_void);
        }
    }
    S_OK
}

unsafe extern "system" fn act_detach_object(this: *mut c_void) -> i32 {
    let a = &*(this as *const VCamActivate);
    if let Ok(mut g) = a.active_source.lock() {
        if let Some(p) = g.take() {
            source_release(p as *mut c_void);
        }
    }
    S_OK
}

// ============================================================================
// IClassFactory
// ============================================================================

#[repr(C)]
struct IClassFactoryVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    create_instance: unsafe extern "system" fn(*mut c_void, *mut c_void, *const Guid, *mut *mut c_void) -> i32,
    lock_server: unsafe extern "system" fn(*mut c_void, i32) -> i32,
}

#[repr(C)]
struct VCamClassFactory {
    vtbl: *const IClassFactoryVtbl,
}

static CF_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    query_interface: cf_qi,
    add_ref: cf_add_ref,
    release: cf_release,
    create_instance: cf_create_instance,
    lock_server: cf_lock_server,
};

static mut CLASS_FACTORY_SINGLETON: VCamClassFactory = VCamClassFactory { vtbl: &CF_VTBL };

unsafe extern "system" fn cf_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let id = *riid;
    if id == IID_IUNKNOWN || id == IID_ICLASS_FACTORY {
        *ppv = this;
        return S_OK;
    }
    *ppv = null_mut();
    E_NOINTERFACE
}

unsafe extern "system" fn cf_add_ref(_this: *mut c_void) -> u32 {
    2
}

unsafe extern "system" fn cf_release(_this: *mut c_void) -> u32 {
    1
}

unsafe extern "system" fn cf_create_instance(
    _this: *mut c_void,
    outer: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    if !outer.is_null() {
        *ppv = null_mut();
        return CLASS_E_NOAGGREGATION;
    }
    let id = *riid;
    // FrameServer requests IMFActivate first, or directly IMFMediaSource / IMFMediaSourceEx
    if id == IID_IMF_ACTIVATE || id == IID_IMF_ATTRIBUTES || id == IID_IUNKNOWN {
        match VCamActivate::create() {
            Ok(act) => {
                let hr = act_qi(act as *mut c_void, riid, ppv);
                act_release(act as *mut c_void);
                hr
            }
            Err(e) => {
                *ppv = null_mut();
                e
            }
        }
    } else if id == IID_IMF_MEDIA_SOURCE || id == IID_IMF_MEDIA_SOURCE_EX || id == IID_IMF_MEDIA_EVENT_GENERATOR {
        match VCamMediaSource::create() {
            Ok(src) => {
                let hr = source_qi(src as *mut c_void, riid, ppv);
                source_release(src as *mut c_void);
                hr
            }
            Err(e) => {
                *ppv = null_mut();
                e
            }
        }
    } else {
        *ppv = null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn cf_lock_server(_this: *mut c_void, lock: i32) -> i32 {
    if lock != 0 {
        LIVE_OBJECTS.fetch_add(1, Ordering::SeqCst);
    } else {
        LIVE_OBJECTS.fetch_sub(1, Ordering::SeqCst);
    }
    S_OK
}

// ============================================================================
// Standard COM DLL Entry Points
// ============================================================================

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == 1 {
        // DLL_PROCESS_ATTACH
        MODULE_HANDLE.store(hinst as usize, Ordering::SeqCst);
    }
    1
}

#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const Guid,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || rclsid.is_null() || riid.is_null() {
        return E_POINTER;
    }
    if *rclsid != CLSID_IPHONE_LINK_VCAM {
        *ppv = null_mut();
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    cf_qi(std::ptr::addr_of_mut!(CLASS_FACTORY_SINGLETON) as *mut c_void, riid, ppv)
}

#[no_mangle]
pub unsafe extern "system" fn DllCanUnloadNow() -> i32 {
    if LIVE_OBJECTS.load(Ordering::Acquire) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

#[no_mangle]
pub unsafe extern "system" fn DllRegisterServer() -> i32 {
    let hmod = MODULE_HANDLE.load(Ordering::Acquire) as *mut c_void;
    let mut path_buf = [0u16; 1024];
    let len = GetModuleFileNameW(hmod, path_buf.as_mut_ptr(), path_buf.len() as u32) as usize;
    if len == 0 || len >= path_buf.len() {
        return E_FAIL;
    }
    let dll_path_bytes =
        std::slice::from_raw_parts(path_buf.as_ptr() as *const u8, (len + 1) * 2);

    let clsid_key_w = to_wide(&format!(r"SOFTWARE\Classes\CLSID\{VCAM_CLSID_STR}"));
    let mut h_clsid: usize = 0;
    if RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        clsid_key_w.as_ptr(),
        0,
        null(),
        0,
        KEY_WRITE,
        null_mut(),
        &mut h_clsid,
        null_mut(),
    ) != 0
    {
        return E_FAIL;
    }
    let desc_w = to_wide("iPhone Link Virtual Camera Source");
    let _ = RegSetValueExW(
        h_clsid,
        null(),
        0,
        REG_SZ,
        desc_w.as_ptr() as *const u8,
        (desc_w.len() * 2) as u32,
    );
    let _ = RegCloseKey(h_clsid);

    let inproc_key_w = to_wide(&format!(
        r"SOFTWARE\Classes\CLSID\{VCAM_CLSID_STR}\InprocServer32"
    ));
    let mut h_inproc: usize = 0;
    if RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        inproc_key_w.as_ptr(),
        0,
        null(),
        0,
        KEY_WRITE,
        null_mut(),
        &mut h_inproc,
        null_mut(),
    ) != 0
    {
        return E_FAIL;
    }
    let _ = RegSetValueExW(
        h_inproc,
        null(),
        0,
        REG_SZ,
        dll_path_bytes.as_ptr(),
        dll_path_bytes.len() as u32,
    );
    let tm_name = to_wide("ThreadingModel");
    let tm_val = to_wide("Both");
    let _ = RegSetValueExW(
        h_inproc,
        tm_name.as_ptr(),
        0,
        REG_SZ,
        tm_val.as_ptr() as *const u8,
        (tm_val.len() * 2) as u32,
    );
    let _ = RegCloseKey(h_inproc);
    S_OK
}

#[no_mangle]
pub unsafe extern "system" fn DllUnregisterServer() -> i32 {
    let clsid_key_w = to_wide(&format!(r"SOFTWARE\Classes\CLSID\{VCAM_CLSID_STR}"));
    let res = RegDeleteTreeW(HKEY_LOCAL_MACHINE, clsid_key_w.as_ptr());
    if res == 0 || res == 2 {
        S_OK
    } else {
        E_FAIL
    }
}
