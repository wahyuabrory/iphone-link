//! WASAPI output configuration and MMCSS Pro Audio probe for low-latency EcoQoS bypass.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use crate::ZeroDoubleAudioController;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lpLibFileName: *const u16) -> *mut c_void;
    fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *const c_void;
    fn FreeLibrary(hLibModule: *mut c_void) -> i32;
}

pub type AvSetMmThreadCharacteristicsW = unsafe extern "system" fn(*const u16, *mut u32) -> *mut c_void;
pub type AvRevertMmThreadCharacteristics = unsafe extern "system" fn(*mut c_void) -> i32;

pub type CoInitializeExFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;
pub type CoUninitializeFn = unsafe extern "system" fn();
pub type CoCreateInstanceFn = unsafe extern "system" fn(
    *const Guid,
    *mut c_void,
    u32,
    *const Guid,
    *mut *mut c_void,
) -> i32;

const COINIT_MULTITHREADED: u32 = 0x0;
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
const CLSCTX_ALL: u32 = 0x17;
const E_RENDER: i32 = 0;
const E_CONSOLE: i32 = 0;
const AUDCLNT_SHAREMODE_SHARED: i32 = 0;
const AUDCLNT_STREAMFLAGS_LOOPBACK: u32 = 0x0002_0000;
const AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM: u32 = 0x8000_0000;
const AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY: u32 = 0x0800_0000;
const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x0000_0002;
const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
const DEFAULT_BUFFER_HNS_40MS: i64 = 400_000;
const LOOPBACK_BUFFER_HNS_100MS: i64 = 1_000_000;

/// Win32 GUID layout compatible with COM `REFCLSID` / `REFIID`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// `{BCDE0395-E52F-467C-8E3D-C4579291692E}`
pub const CLSID_MM_DEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xBCDE0395,
    data2: 0xE52F,
    data3: 0x467C,
    data4: [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E],
};

/// `{A95664D2-9614-4F35-A746-DE8DB63617E6}`
pub const IID_IMM_DEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xA95664D2,
    data2: 0x9614,
    data3: 0x4F35,
    data4: [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
};

/// `{1CB9AD4C-DBFA-4C32-B178-C2F568A703B2}`
pub const IID_IAUDIO_CLIENT: Guid = Guid {
    data1: 0x1CB9AD4C,
    data2: 0xDBFA,
    data3: 0x4C32,
    data4: [0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2],
};

/// `{F294ACFC-3146-4483-A7BF-ADDCA7C260E2}`
pub const IID_IAUDIO_RENDER_CLIENT: Guid = Guid {
    data1: 0xF294ACFC,
    data2: 0x3146,
    data3: 0x4483,
    data4: [0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2],
};

/// `{C8ADBD64-E71E-48A0-A4DE-185C395CD317}`
pub const IID_IAUDIO_CAPTURE_CLIENT: Guid = Guid {
    data1: 0xC8ADBD64,
    data2: 0xE71E,
    data3: 0x48A0,
    data4: [0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17],
};

#[repr(C, packed(1))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaveFormatEx {
    pub w_format_tag: u16,
    pub n_channels: u16,
    pub n_samples_per_sec: u32,
    pub n_avg_bytes_per_sec: u32,
    pub n_block_align: u16,
    pub w_bits_per_sample: u16,
    pub cb_size: u16,
}

impl WaveFormatEx {
    /// Standard 16-bit PCM interleaved stereo layout matching CoreAudio shared-mode autoconvert.
    pub fn pcm_s16le(sample_rate: u32, channels: u16) -> Self {
        let bits_per_sample = 16u16;
        let block_align = channels.saturating_mul(bits_per_sample / 8).max(2);
        let avg_bytes = sample_rate.saturating_mul(block_align as u32);
        Self {
            w_format_tag: WAVE_FORMAT_PCM,
            n_channels: channels,
            n_samples_per_sec: sample_rate,
            n_avg_bytes_per_sec: avg_bytes,
            n_block_align: block_align,
            w_bits_per_sample: bits_per_sample,
            cb_size: 0,
        }
    }
}

#[repr(C)]
struct IUnknownVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IMMDeviceEnumeratorVtbl {
    base: IUnknownVtbl,
    enum_audio_endpoints: unsafe extern "system" fn(*mut c_void, i32, u32, *mut *mut c_void) -> i32,
    get_default_audio_endpoint: unsafe extern "system" fn(*mut c_void, i32, i32, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct PropertyKey {
    fmtid: Guid,
    pid: u32,
}

#[repr(C)]
struct PropVariant {
    vt: u16,
    r1: u16,
    r2: u16,
    r3: u16,
    p1: *mut c_void,
    p2: *mut c_void,
}

#[repr(C)]
struct IPropertyStoreVtbl {
    base: IUnknownVtbl,
    get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    get_at: unsafe extern "system" fn(*mut c_void, u32, *mut PropertyKey) -> i32,
    get_value: unsafe extern "system" fn(*mut c_void, *const PropertyKey, *mut PropVariant) -> i32,
}

#[repr(C)]
struct IMMDeviceVtbl {
    base: IUnknownVtbl,
    activate: unsafe extern "system" fn(*mut c_void, *const Guid, u32, *mut c_void, *mut *mut c_void) -> i32,
    open_property_store: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32,
}

const PKEY_DEVICE_FRIENDLY_NAME: PropertyKey = PropertyKey {
    fmtid: Guid {
        data1: 0xa45c254e,
        data2: 0xdf1c,
        data3: 0x4efd,
        data4: [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0],
    },
    pid: 14,
};

unsafe fn read_device_friendly_name(
    device: *mut c_void,
    co_free: Option<unsafe extern "system" fn(*mut c_void)>,
) -> Option<String> {
    let dv = com_vtbl::<IMMDeviceVtbl>(device);
    let mut store: *mut c_void = std::ptr::null_mut();
    if (dv.open_property_store)(device, 0, &mut store) < 0 || store.is_null() {
        return None;
    }
    let sv = com_vtbl::<IPropertyStoreVtbl>(store);
    let mut pv = PropVariant {
        vt: 0,
        r1: 0,
        r2: 0,
        r3: 0,
        p1: std::ptr::null_mut(),
        p2: std::ptr::null_mut(),
    };
    let mut name = None;
    if (sv.get_value)(store, &PKEY_DEVICE_FRIENDLY_NAME, &mut pv) >= 0 && pv.vt == 31 && !pv.p1.is_null() {
        let mut len = 0usize;
        let ptr = pv.p1 as *const u16;
        while len < 260 && *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        name = Some(String::from_utf16_lossy(slice));
        if let Some(free_fn) = co_free {
            free_fn(pv.p1);
        }
    }
    com_release(&mut store);
    name
}

fn is_virtual_cable_loopback_hazard(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.contains("cable input")
        || low.contains("cable in ")
        || low.contains("vb-audio")
        || low.contains("voicemeeter input")
}

// ============================================================================
// Windows 10 21H2+ / Windows 11 Process Loopback (PRE-VOLUME, excludes self PID!)
// Captures all other Windows apps (Chrome/Meet/Zoom/Discord) at 100% digital
// volume even when Windows laptop speakers are muted or set to 0%, and makes
// digital feedback with iphone-link.exe's own AirPlay audio impossible.
// ============================================================================

const IID_IUNKNOWN: Guid = Guid {
    data1: 0x00000000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_IAGILE_OBJECT: Guid = Guid {
    data1: 0x94EA2B94,
    data2: 0xE9CC,
    data3: 0x49E0,
    data4: [0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90],
};
const IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER: Guid = Guid {
    data1: 0x41D949AB,
    data2: 0x9862,
    data3: 0x444A,
    data4: [0x80, 0xF6, 0xC2, 0x61, 0x33, 0x4D, 0xA5, 0xEB],
};

#[repr(C)]
struct IActivateAudioInterfaceAsyncOperationVtbl {
    base: IUnknownVtbl,
    get_activate_result: unsafe extern "system" fn(*mut c_void, *mut i32, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct IActivateAudioInterfaceCompletionHandlerVtbl {
    base: IUnknownVtbl,
    activate_completed: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
}

#[repr(C)]
struct AudioClientProcessLoopbackParams {
    target_process_id: u32,
    process_loopback_mode: u32, // 0 = INCLUDE, 1 = EXCLUDE_TARGET_PROCESS_TREE
}

#[repr(C)]
struct AudioClientActivationParams {
    activation_type: u32, // 1 = AUDIOCLNT_ACTIVATION_TYPE_PROCESS_LOOPBACK
    process_loopback_params: AudioClientProcessLoopbackParams,
}

#[repr(C)]
struct PropVariantBlob {
    vt: u16,
    r1: u16,
    r2: u16,
    r3: u16,
    cb_size: u32,
    _pad: u32,
    p_blob_data: *mut u8,
}

struct CompletionState {
    done: std::sync::Mutex<Option<(i32, usize)>>,
    cv: std::sync::Condvar,
}

#[repr(C)]
struct ProcessLoopbackHandler {
    vtbl: *const IActivateAudioInterfaceCompletionHandlerVtbl,
    ref_count: std::sync::atomic::AtomicU32,
    state: std::sync::Arc<CompletionState>,
}

unsafe extern "system" fn plh_query_interface(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return -2147467261i32; // E_POINTER
    }
    let g = *riid;
    if g == IID_IUNKNOWN
        || g == IID_IAGILE_OBJECT
        || g == IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER
    {
        plh_add_ref(this);
        *ppv = this;
        0 // S_OK
    } else {
        *ppv = std::ptr::null_mut();
        -2147467262i32 // E_NOINTERFACE
    }
}

unsafe extern "system" fn plh_add_ref(this: *mut c_void) -> u32 {
    let h = &*(this as *const ProcessLoopbackHandler);
    h.ref_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

unsafe extern "system" fn plh_release(this: *mut c_void) -> u32 {
    let ptr = this as *mut ProcessLoopbackHandler;
    let prev = (*ptr)
        .ref_count
        .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    if prev <= 1 {
        drop(Box::from_raw(ptr));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn plh_activate_completed(
    this: *mut c_void,
    async_op: *mut c_void,
) -> i32 {
    let h = &*(this as *const ProcessLoopbackHandler);
    let mut act_hr: i32 = -1;
    let mut act_if: *mut c_void = std::ptr::null_mut();
    if !async_op.is_null() {
        let vtbl = com_vtbl::<IActivateAudioInterfaceAsyncOperationVtbl>(async_op);
        let _ = (vtbl.get_activate_result)(async_op, &mut act_hr, &mut act_if);
    }
    if let Ok(mut g) = h.state.done.lock() {
        *g = Some((act_hr, act_if as usize));
        h.state.cv.notify_all();
    }
    0 // S_OK
}

static PLH_VTBL: IActivateAudioInterfaceCompletionHandlerVtbl =
    IActivateAudioInterfaceCompletionHandlerVtbl {
        base: IUnknownVtbl {
            query_interface: plh_query_interface,
            add_ref: plh_add_ref,
            release: plh_release,
        },
        activate_completed: plh_activate_completed,
    };

type ActivateAudioInterfaceAsyncFn = unsafe extern "system" fn(
    *const u16,
    *const Guid,
    *mut PropVariantBlob,
    *mut c_void,
    *mut *mut c_void,
) -> i32;

static LAST_LOOPBACK_DIAG: std::sync::OnceLock<std::sync::Mutex<String>> = std::sync::OnceLock::new();

fn set_loopback_diag(msg: impl Into<String>) {
    let m = LAST_LOOPBACK_DIAG.get_or_init(|| std::sync::Mutex::new(String::new()));
    if let Ok(mut g) = m.lock() {
        *g = msg.into();
    }
}

pub fn last_loopback_diag() -> String {
    LAST_LOOPBACK_DIAG
        .get()
        .and_then(|m| m.lock().ok().map(|g| g.clone()))
        .unwrap_or_default()
}

/// Activates a Windows 10 21H2+ / Windows 11 `VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK` `IAudioClient`
/// capturing all system apps EXCEPT the current `iphone-link.exe` process tree, pre-endpoint-volume.
unsafe fn try_activate_process_loopback_client() -> Result<*mut c_void, String> {
    let mmdev_name = to_wide("mmdevapi.dll");
    let h_mmdev = LoadLibraryW(mmdev_name.as_ptr());
    if h_mmdev.is_null() {
        return Err("LoadLibrary(mmdevapi) null".to_string());
    }
    let p_fn = GetProcAddress(h_mmdev, b"ActivateAudioInterfaceAsync\0".as_ptr());
    if p_fn.is_null() {
        FreeLibrary(h_mmdev);
        return Err("GetProcAddress(ActivateAudioInterfaceAsync) null".to_string());
    }
    let activate_fn: ActivateAudioInterfaceAsyncFn = std::mem::transmute(p_fn);

    let mut act_params = AudioClientActivationParams {
        activation_type: 1, // AUDIOCLNT_ACTIVATION_TYPE_PROCESS_LOOPBACK
        process_loopback_params: AudioClientProcessLoopbackParams {
            target_process_id: std::process::id(),
            process_loopback_mode: 1, // PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE
        },
    };
    let mut pv = PropVariantBlob {
        vt: 65, // VT_BLOB
        r1: 0,
        r2: 0,
        r3: 0,
        cb_size: std::mem::size_of::<AudioClientActivationParams>() as u32,
        _pad: 0,
        p_blob_data: (&mut act_params as *mut AudioClientActivationParams) as *mut u8,
    };

    let state = std::sync::Arc::new(CompletionState {
        done: std::sync::Mutex::new(None),
        cv: std::sync::Condvar::new(),
    });
    let handler_box = Box::new(ProcessLoopbackHandler {
        vtbl: &PLH_VTBL,
        ref_count: std::sync::atomic::AtomicU32::new(1),
        state: state.clone(),
    });
    let handler_ptr = Box::into_raw(handler_box) as *mut c_void;

    let dev_path = to_wide("VAD\\Process_Loopback");
    let mut async_op: *mut c_void = std::ptr::null_mut();
    let hr = activate_fn(
        dev_path.as_ptr(),
        &IID_IAUDIO_CLIENT,
        &mut pv,
        handler_ptr,
        &mut async_op,
    );

    let result_client: Result<*mut c_void, String> = if hr < 0 {
        Err(format!("ActivateAudioInterfaceAsync hr=0x{:08X}", hr as u32))
    } else if let Ok(guard) = state.done.lock() {
        let waited = state.cv.wait_timeout_while(
            guard,
            std::time::Duration::from_secs(2),
            |opt| opt.is_none(),
        );
        match waited {
            Ok((g, _)) => match *g {
                Some((act_hr, raw_ptr)) if act_hr >= 0 && raw_ptr != 0 => Ok(raw_ptr as *mut c_void),
                Some((act_hr, _)) => Err(format!("ActivateResult hr=0x{:08X}", act_hr as u32)),
                None => Err("ActivateResult timeout".to_string()),
            },
            Err(_) => Err("Condvar poisoned".to_string()),
        }
    } else {
        Err("Mutex poisoned".to_string())
    };

    com_release(&mut async_op);
    plh_release(handler_ptr);
    FreeLibrary(h_mmdev);
    result_client
}

#[repr(C)]
struct IAudioClientVtbl {
    base: IUnknownVtbl,
    initialize: unsafe extern "system" fn(*mut c_void, i32, u32, i64, i64, *const WaveFormatEx, *const Guid) -> i32,
    get_buffer_size: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    get_stream_latency: unsafe extern "system" fn(*mut c_void, *mut i64) -> i32,
    get_current_padding: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    is_format_supported: unsafe extern "system" fn(*mut c_void, i32, *const WaveFormatEx, *mut *mut WaveFormatEx) -> i32,
    get_mix_format: unsafe extern "system" fn(*mut c_void, *mut *mut WaveFormatEx) -> i32,
    get_device_period: unsafe extern "system" fn(*mut c_void, *mut i64, *mut i64) -> i32,
    start: unsafe extern "system" fn(*mut c_void) -> i32,
    stop: unsafe extern "system" fn(*mut c_void) -> i32,
    reset: unsafe extern "system" fn(*mut c_void) -> i32,
    set_event_handle: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    get_service: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct IAudioRenderClientVtbl {
    base: IUnknownVtbl,
    get_buffer: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u8) -> i32,
    release_buffer: unsafe extern "system" fn(*mut c_void, u32, u32) -> i32,
}

#[repr(C)]
struct IAudioCaptureClientVtbl {
    base: IUnknownVtbl,
    get_buffer: unsafe extern "system" fn(
        *mut c_void,
        *mut *mut u8,
        *mut u32,
        *mut u32,
        *mut u64,
        *mut u64,
    ) -> i32,
    release_buffer: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    get_next_packet_size: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
}

unsafe fn com_vtbl<T>(obj: *mut c_void) -> &'static T {
    let vtbl_ptr = *(obj as *const *const T);
    &*vtbl_ptr
}

unsafe fn com_release(obj: &mut *mut c_void) {
    if !obj.is_null() {
        let vtbl = com_vtbl::<IUnknownVtbl>(*obj);
        (vtbl.release)(*obj);
        *obj = std::ptr::null_mut();
    }
}

fn format_hr(prefix: &str, hr: i32) -> String {
    format!("{}: HRESULT=0x{:08X}", prefix, hr as u32)
}

fn to_wide(s: &str) -> Vec<u16> {
    Path::new(s)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Result of probing WASAPI and MMCSS Pro Audio thread priority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmcssProbeResult {
    pub mmcss_enabled: bool,
    pub task_name: String,
    pub bypass_ecoqos: bool,
    pub wasapi_format: String,
}

/// Probes Windows MMCSS Pro Audio characteristics to ensure real-time audio threads
/// bypass Windows 11 EcoQoS power throttling.
pub fn probe_wasapi_and_mmcss() -> Result<MmcssProbeResult, String> {
    let ole32_name = to_wide("ole32.dll");
    let h_ole32 = unsafe { LoadLibraryW(ole32_name.as_ptr()) };
    if h_ole32.is_null() {
        return Err("Failed to load ole32.dll".to_string());
    }

    let co_init: Option<CoInitializeExFn> = unsafe {
        let ptr = GetProcAddress(h_ole32, b"CoInitializeEx\0".as_ptr());
        if ptr.is_null() { None } else { Some(std::mem::transmute(ptr)) }
    };
    let co_uninit: Option<CoUninitializeFn> = unsafe {
        let ptr = GetProcAddress(h_ole32, b"CoUninitialize\0".as_ptr());
        if ptr.is_null() { None } else { Some(std::mem::transmute(ptr)) }
    };

    if let Some(init_fn) = co_init {
        unsafe {
            let _ = init_fn(std::ptr::null_mut(), COINIT_MULTITHREADED);
        }
    }

    let avrt_name = to_wide("avrt.dll");
    let h_avrt = unsafe { LoadLibraryW(avrt_name.as_ptr()) };
    if h_avrt.is_null() {
        if let Some(uninit_fn) = co_uninit {
            unsafe { uninit_fn(); }
        }
        unsafe { FreeLibrary(h_ole32); }
        return Err("Failed to load avrt.dll".to_string());
    }

    let av_set: Option<AvSetMmThreadCharacteristicsW> = unsafe {
        let ptr = GetProcAddress(h_avrt, b"AvSetMmThreadCharacteristicsW\0".as_ptr());
        if ptr.is_null() { None } else { Some(std::mem::transmute(ptr)) }
    };
    let av_revert: Option<AvRevertMmThreadCharacteristics> = unsafe {
        let ptr = GetProcAddress(h_avrt, b"AvRevertMmThreadCharacteristics\0".as_ptr());
        if ptr.is_null() { None } else { Some(std::mem::transmute(ptr)) }
    };

    let mut task_index: u32 = 0;
    let task_wide = to_wide("Pro Audio");
    let mut mmcss_ok = false;

    if let (Some(set_fn), Some(revert_fn)) = (av_set, av_revert) {
        unsafe {
            let handle = set_fn(task_wide.as_ptr(), &mut task_index);
            if !handle.is_null() {
                mmcss_ok = true;
                let _ = revert_fn(handle);
            }
        }
    }

    unsafe {
        FreeLibrary(h_avrt);
        if let Some(uninit_fn) = co_uninit {
            uninit_fn();
        }
        FreeLibrary(h_ole32);
    }

    Ok(MmcssProbeResult {
        mmcss_enabled: mmcss_ok,
        task_name: "Pro Audio".to_string(),
        bypass_ecoqos: mmcss_ok,
        wasapi_format: "48000Hz 16-bit Stereo PCM".to_string(),
    })
}

/// WASAPI stream runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasapiStreamConfig {
    pub sample_rate: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
    pub period_frames: u32,
    pub auto_mute_speaker: bool,
    pub restore_speaker: bool,
}

impl Default for WasapiStreamConfig {
    fn default() -> Self {
        Self {
            sample_rate: 48000,
            channels: 2,
            bits_per_sample: 16,
            period_frames: 480, // 10ms at 48kHz
            auto_mute_speaker: true,
            restore_speaker: true,
        }
    }
}

impl WasapiStreamConfig {
    /// Return the list of HID consumer usages to mute the iPhone physical speaker when audio starts.
    pub fn start_mute_usages(&self) -> Vec<u16> {
        if self.auto_mute_speaker {
            ZeroDoubleAudioController::on_stream_start()
        } else {
            Vec::new()
        }
    }

    /// Return the list of HID consumer usages to restore the iPhone physical speaker when audio stops.
    pub fn stop_restore_usages(&self) -> Vec<u16> {
        if self.restore_speaker {
            ZeroDoubleAudioController::on_stream_stop()
        } else {
            Vec::new()
        }
    }
}

/// Detailed Win32 COM WASAPI Shared-Mode + MMCSS hardware probe report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasapiProbeReport {
    pub mmcss_enabled: bool,
    pub task_name: String,
    pub bypass_ecoqos: bool,
    pub mmdevice_enumerator_ok: bool,
    pub audio_client_ok: bool,
    pub audio_render_client_ok: bool,
    pub virtual_null_sink: bool,
    pub buffer_frames: u32,
    pub sample_rate: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
    pub backend: String,
    pub detail: String,
}

/// Native Win32 COM WASAPI Shared-Mode PCM output renderer (`IMMDeviceEnumerator` -> `IAudioClient` -> `IAudioRenderClient`).
/// Gracefully falls back to a non-blocking virtual null-sink on headless machines without an audio endpoint.
pub struct NativeWasapiRenderer {
    h_ole32: *mut c_void,
    co_uninit: Option<CoUninitializeFn>,
    com_owned: bool,
    h_avrt: *mut c_void,
    mmcss_handle: *mut c_void,
    av_revert: Option<AvRevertMmThreadCharacteristics>,
    enumerator: *mut c_void,
    device: *mut c_void,
    audio_client: *mut c_void,
    render_client: *mut c_void,
    started: bool,
    virtual_null_sink: bool,
    buffer_frames: u32,
    sample_rate: u32,
    channels: u16,
    total_frames_written: u64,
    init_detail: String,
}

unsafe impl Send for NativeWasapiRenderer {}

impl NativeWasapiRenderer {
    /// Opens the Windows default audio render endpoint in WASAPI Shared Mode (`48kHz 16-bit PCM` default)
    /// using `AUTOCONVERTPCM | SRC_DEFAULT_QUALITY`, falling back cleanly to a virtual null-sink if no endpoint exists.
    pub fn open_default_shared(sample_rate: u32, channels: u16) -> Result<Self, String> {
        let rate = if sample_rate == 0 { 48000 } else { sample_rate };
        let ch = if channels == 0 { 2 } else { channels };

        let ole32_name = to_wide("ole32.dll");
        let h_ole32 = unsafe { LoadLibraryW(ole32_name.as_ptr()) };
        if h_ole32.is_null() {
            return Err("Failed to load ole32.dll".to_string());
        }

        let co_init: Option<CoInitializeExFn> = unsafe {
            let p = GetProcAddress(h_ole32, b"CoInitializeEx\0".as_ptr());
            if p.is_null() { None } else { Some(std::mem::transmute(p)) }
        };
        let co_uninit: Option<CoUninitializeFn> = unsafe {
            let p = GetProcAddress(h_ole32, b"CoUninitialize\0".as_ptr());
            if p.is_null() { None } else { Some(std::mem::transmute(p)) }
        };
        let co_create: Option<CoCreateInstanceFn> = unsafe {
            let p = GetProcAddress(h_ole32, b"CoCreateInstance\0".as_ptr());
            if p.is_null() { None } else { Some(std::mem::transmute(p)) }
        };

        let mut com_owned = false;
        if let Some(init_fn) = co_init {
            let hr = unsafe { init_fn(std::ptr::null_mut(), COINIT_MULTITHREADED) };
            if hr >= 0 {
                com_owned = true;
            } else if hr != RPC_E_CHANGED_MODE {
                unsafe { FreeLibrary(h_ole32); }
                return Err(format_hr("CoInitializeEx failed", hr));
            }
        }

        let mut renderer = Self {
            h_ole32,
            co_uninit,
            com_owned,
            h_avrt: std::ptr::null_mut(),
            mmcss_handle: std::ptr::null_mut(),
            av_revert: None,
            enumerator: std::ptr::null_mut(),
            device: std::ptr::null_mut(),
            audio_client: std::ptr::null_mut(),
            render_client: std::ptr::null_mut(),
            started: false,
            virtual_null_sink: false,
            buffer_frames: (rate / 25).max(480),
            sample_rate: rate,
            channels: ch,
            total_frames_written: 0,
            init_detail: String::new(),
        };

        // Optional MMCSS Pro Audio registration for low-jitter audio delivery
        let avrt_name = to_wide("avrt.dll");
        let h_avrt = unsafe { LoadLibraryW(avrt_name.as_ptr()) };
        if !h_avrt.is_null() {
            renderer.h_avrt = h_avrt;
            let av_set: Option<AvSetMmThreadCharacteristicsW> = unsafe {
                let p = GetProcAddress(h_avrt, b"AvSetMmThreadCharacteristicsW\0".as_ptr());
                if p.is_null() { None } else { Some(std::mem::transmute(p)) }
            };
            renderer.av_revert = unsafe {
                let p = GetProcAddress(h_avrt, b"AvRevertMmThreadCharacteristics\0".as_ptr());
                if p.is_null() { None } else { Some(std::mem::transmute(p)) }
            };
            if let Some(set_fn) = av_set {
                let mut task_idx = 0u32;
                let task_wide = to_wide("Pro Audio");
                let handle = unsafe { set_fn(task_wide.as_ptr(), &mut task_idx) };
                if !handle.is_null() {
                    renderer.mmcss_handle = handle;
                }
            }
        }

        let Some(create_fn) = co_create else {
            renderer.activate_virtual_null_sink("CoCreateInstance symbol unavailable".to_string());
            return Ok(renderer);
        };

        let hr_enum = unsafe {
            create_fn(
                &CLSID_MM_DEVICE_ENUMERATOR,
                std::ptr::null_mut(),
                CLSCTX_ALL,
                &IID_IMM_DEVICE_ENUMERATOR,
                &mut renderer.enumerator,
            )
        };
        if hr_enum < 0 || renderer.enumerator.is_null() {
            renderer.activate_virtual_null_sink(format_hr("MMDeviceEnumerator unavailable", hr_enum));
            return Ok(renderer);
        }

        let hr_dev = unsafe {
            let vtbl = com_vtbl::<IMMDeviceEnumeratorVtbl>(renderer.enumerator);
            (vtbl.get_default_audio_endpoint)(
                renderer.enumerator,
                E_RENDER,
                E_CONSOLE,
                &mut renderer.device,
            )
        };
        if hr_dev < 0 || renderer.device.is_null() {
            // Headless VM / no active playback endpoint -> deterministic virtual null-sink fallback
            renderer.activate_virtual_null_sink(format_hr("No default audio render endpoint", hr_dev));
            return Ok(renderer);
        }

        let hr_act = unsafe {
            let vtbl = com_vtbl::<IMMDeviceVtbl>(renderer.device);
            (vtbl.activate)(
                renderer.device,
                &IID_IAUDIO_CLIENT,
                CLSCTX_ALL,
                std::ptr::null_mut(),
                &mut renderer.audio_client,
            )
        };
        if hr_act < 0 || renderer.audio_client.is_null() {
            renderer.activate_virtual_null_sink(format_hr("IMMDevice::Activate(IAudioClient) failed", hr_act));
            return Ok(renderer);
        }

        let wfx = WaveFormatEx::pcm_s16le(rate, ch);
        let stream_flags = AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
        let hr_init = unsafe {
            let vtbl = com_vtbl::<IAudioClientVtbl>(renderer.audio_client);
            (vtbl.initialize)(
                renderer.audio_client,
                AUDCLNT_SHAREMODE_SHARED,
                stream_flags,
                DEFAULT_BUFFER_HNS_40MS,
                0,
                &wfx,
                std::ptr::null(),
            )
        };
        if hr_init < 0 {
            renderer.activate_virtual_null_sink(format_hr("IAudioClient::Initialize failed", hr_init));
            return Ok(renderer);
        }

        let mut buf_frames = 0u32;
        let hr_bsz = unsafe {
            let vtbl = com_vtbl::<IAudioClientVtbl>(renderer.audio_client);
            (vtbl.get_buffer_size)(renderer.audio_client, &mut buf_frames)
        };
        if hr_bsz >= 0 && buf_frames > 0 {
            renderer.buffer_frames = buf_frames;
        }

        let hr_svc = unsafe {
            let vtbl = com_vtbl::<IAudioClientVtbl>(renderer.audio_client);
            (vtbl.get_service)(
                renderer.audio_client,
                &IID_IAUDIO_RENDER_CLIENT,
                &mut renderer.render_client,
            )
        };
        if hr_svc < 0 || renderer.render_client.is_null() {
            renderer.activate_virtual_null_sink(format_hr("IAudioClient::GetService(IAudioRenderClient) failed", hr_svc));
            return Ok(renderer);
        }

        let _ = renderer.start();
        renderer.init_detail = format!(
            "WASAPI Shared Active ({}Hz {}ch S16LE, buffer={} frames)",
            rate, ch, renderer.buffer_frames
        );
        Ok(renderer)
    }

    fn activate_virtual_null_sink(&mut self, reason: String) {
        unsafe {
            com_release(&mut self.render_client);
            com_release(&mut self.audio_client);
            com_release(&mut self.device);
        }
        self.virtual_null_sink = true;
        self.init_detail = format!("VirtualNullSink ({reason})");
    }

    /// Starts the WASAPI `IAudioClient` stream if running on a live endpoint.
    pub fn start(&mut self) -> Result<(), String> {
        if self.virtual_null_sink || self.started || self.audio_client.is_null() {
            self.started = true;
            return Ok(());
        }
        let hr = unsafe {
            let vtbl = com_vtbl::<IAudioClientVtbl>(self.audio_client);
            (vtbl.start)(self.audio_client)
        };
        if hr < 0 {
            return Err(format_hr("IAudioClient::Start failed", hr));
        }
        self.started = true;
        Ok(())
    }

    /// Stops the WASAPI `IAudioClient` stream if currently started.
    pub fn stop(&mut self) {
        if !self.virtual_null_sink && self.started && !self.audio_client.is_null() {
            unsafe {
                let vtbl = com_vtbl::<IAudioClientVtbl>(self.audio_client);
                let _ = (vtbl.stop)(self.audio_client);
            }
        }
        self.started = false;
    }

    /// Writes interleaved 16-bit signed PCM frames into `IAudioRenderClient` without blocking.
    /// Returns the number of audio frames (each frame = `channels` i16 samples) consumed.
    pub fn write_pcm_s16le(&mut self, samples: &[i16]) -> Result<usize, String> {
        let ch = self.channels as usize;
        if ch == 0 || samples.len() < ch {
            return Ok(0);
        }
        let input_frames = samples.len() / ch;
        if self.virtual_null_sink || self.audio_client.is_null() || self.render_client.is_null() {
            self.total_frames_written += input_frames as u64;
            return Ok(input_frames);
        }

        if !self.started {
            self.start()?;
        }

        let mut padding = 0u32;
        let hr_pad = unsafe {
            let vtbl = com_vtbl::<IAudioClientVtbl>(self.audio_client);
            (vtbl.get_current_padding)(self.audio_client, &mut padding)
        };
        if hr_pad < 0 {
            return Err(format_hr("IAudioClient::GetCurrentPadding failed", hr_pad));
        }

        let avail_frames = self.buffer_frames.saturating_sub(padding);
        let frames_to_write = avail_frames.min(input_frames as u32);
        if frames_to_write == 0 {
            return Ok(0);
        }

        let mut data_ptr: *mut u8 = std::ptr::null_mut();
        let hr_get = unsafe {
            let vtbl = com_vtbl::<IAudioRenderClientVtbl>(self.render_client);
            (vtbl.get_buffer)(self.render_client, frames_to_write, &mut data_ptr)
        };
        if hr_get < 0 || data_ptr.is_null() {
            return Err(format_hr("IAudioRenderClient::GetBuffer failed", hr_get));
        }

        let sample_count = (frames_to_write as usize) * ch;
        let byte_count = sample_count * std::mem::size_of::<i16>();
        unsafe {
            std::ptr::copy_nonoverlapping(samples.as_ptr() as *const u8, data_ptr, byte_count);
            let vtbl = com_vtbl::<IAudioRenderClientVtbl>(self.render_client);
            let hr_rel = (vtbl.release_buffer)(self.render_client, frames_to_write, 0);
            if hr_rel < 0 {
                return Err(format_hr("IAudioRenderClient::ReleaseBuffer failed", hr_rel));
            }
        }

        self.total_frames_written += frames_to_write as u64;
        Ok(frames_to_write as usize)
    }

    pub fn has_enumerator(&self) -> bool {
        !self.enumerator.is_null()
    }

    pub fn has_audio_client(&self) -> bool {
        !self.audio_client.is_null()
    }

    pub fn has_render_client(&self) -> bool {
        !self.render_client.is_null()
    }

    pub fn is_virtual_null_sink(&self) -> bool {
        self.virtual_null_sink
    }

    pub fn buffer_size_frames(&self) -> u32 {
        self.buffer_frames
    }

    pub fn total_frames_written(&self) -> u64 {
        self.total_frames_written
    }

    pub fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    pub fn channels(&self) -> u16 {
        self.channels
    }

    pub fn backend_name(&self) -> &'static str {
        if self.virtual_null_sink {
            "VirtualNullSink"
        } else {
            "WASAPI_Shared"
        }
    }

    pub fn detail(&self) -> &str {
        &self.init_detail
    }
}

impl Drop for NativeWasapiRenderer {
    fn drop(&mut self) {
        self.stop();
        unsafe {
            com_release(&mut self.render_client);
            com_release(&mut self.audio_client);
            com_release(&mut self.device);
            com_release(&mut self.enumerator);

            if !self.mmcss_handle.is_null() {
                if let Some(revert_fn) = self.av_revert {
                    let _ = revert_fn(self.mmcss_handle);
                }
                self.mmcss_handle = std::ptr::null_mut();
            }
            if !self.h_avrt.is_null() {
                FreeLibrary(self.h_avrt);
                self.h_avrt = std::ptr::null_mut();
            }
            if self.com_owned {
                if let Some(uninit_fn) = self.co_uninit {
                    uninit_fn();
                }
                self.com_owned = false;
            }
            if !self.h_ole32.is_null() {
                FreeLibrary(self.h_ole32);
                self.h_ole32 = std::ptr::null_mut();
            }
        }
    }
}

/// Probes real Win32 COM WASAPI Shared-Mode interfaces (`IMMDeviceEnumerator`, `IAudioClient`, `IAudioRenderClient`)
/// paired with MMCSS `"Pro Audio"` thread boosting.
pub fn probe_wasapi_shared_engine() -> WasapiProbeReport {
    let mmcss = probe_wasapi_and_mmcss();
    let (mmcss_enabled, task_name, bypass_ecoqos) = match mmcss {
        Ok(r) => (r.mmcss_enabled, r.task_name, r.bypass_ecoqos),
        Err(e) => (false, format!("Unavailable ({e})"), false),
    };

    match NativeWasapiRenderer::open_default_shared(48000, 2) {
        Ok(r) => WasapiProbeReport {
            mmcss_enabled,
            task_name,
            bypass_ecoqos,
            mmdevice_enumerator_ok: r.has_enumerator(),
            audio_client_ok: r.has_audio_client(),
            audio_render_client_ok: r.has_render_client(),
            virtual_null_sink: r.is_virtual_null_sink(),
            buffer_frames: r.buffer_size_frames(),
            sample_rate: r.sample_rate(),
            channels: r.channels(),
            bits_per_sample: 16,
            backend: r.backend_name().to_string(),
            detail: r.detail().to_string(),
        },
        Err(e) => WasapiProbeReport {
            mmcss_enabled,
            task_name,
            bypass_ecoqos,
            mmdevice_enumerator_ok: false,
            audio_client_ok: false,
            audio_render_client_ok: false,
            virtual_null_sink: true,
            buffer_frames: 0,
            sample_rate: 48000,
            channels: 2,
            bits_per_sample: 16,
            backend: "Error".to_string(),
            detail: e,
        },
    }
}

/// Real-time Windows WASAPI Loopback capturer (`AUDCLNT_STREAMFLAGS_LOOPBACK`) on the default
/// playback endpoint (e.g. Realtek Speakers). Captures Windows system/meeting audio in 20 ms
/// stereo 16-bit PCM chunks on an MMCSS Pro Audio thread without creating feedback with `CABLE Input`.
pub struct WasapiLoopbackCapturer {
    stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl WasapiLoopbackCapturer {
    /// Starts capturing Windows system audio and invokes `on_chunk(sample_rate, stereo_s16le_bytes)`
    /// for each 20 ms block of stereo 16-bit PCM audio.
    pub fn start<F>(on_chunk: F) -> Result<Self, String>
    where
        F: Fn(u32, &[u8]) + Send + Sync + 'static,
    {
        let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let t_stop = stop_flag.clone();
        let worker = std::thread::Builder::new()
            .name("wasapi-loopback-tx".to_string())
            .spawn(move || {
                run_wasapi_loopback_loop(t_stop, on_chunk);
            })
            .map_err(|e| format!("Failed to spawn WASAPI loopback thread: {e}"))?;
        Ok(Self {
            stop_flag,
            worker: Some(worker),
        })
    }

    pub fn stop(&mut self) {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

impl Drop for WasapiLoopbackCapturer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_wasapi_loopback_loop<F>(
    stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    on_chunk: F,
) where
    F: Fn(u32, &[u8]) + Send + Sync + 'static,
{
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    type CoTaskMemFreeFn = unsafe extern "system" fn(*mut c_void);

    let ole32_name = to_wide("ole32.dll");
    let h_ole32 = unsafe { LoadLibraryW(ole32_name.as_ptr()) };
    if h_ole32.is_null() {
        return;
    }

    let co_init: Option<CoInitializeExFn> = unsafe {
        let p = GetProcAddress(h_ole32, b"CoInitializeEx\0".as_ptr());
        if p.is_null() { None } else { Some(std::mem::transmute(p)) }
    };
    let co_uninit: Option<CoUninitializeFn> = unsafe {
        let p = GetProcAddress(h_ole32, b"CoUninitialize\0".as_ptr());
        if p.is_null() { None } else { Some(std::mem::transmute(p)) }
    };
    let co_create: Option<CoCreateInstanceFn> = unsafe {
        let p = GetProcAddress(h_ole32, b"CoCreateInstance\0".as_ptr());
        if p.is_null() { None } else { Some(std::mem::transmute(p)) }
    };
    let co_free: Option<CoTaskMemFreeFn> = unsafe {
        let p = GetProcAddress(h_ole32, b"CoTaskMemFree\0".as_ptr());
        if p.is_null() { None } else { Some(std::mem::transmute(p)) }
    };
    let Some(create_fn) = co_create else {
        unsafe { FreeLibrary(h_ole32) };
        return;
    };

    let mut com_inited = false;
    if let Some(init_fn) = co_init {
        let hr = unsafe { init_fn(std::ptr::null_mut(), COINIT_MULTITHREADED) };
        if hr >= 0 || hr == RPC_E_CHANGED_MODE {
            com_inited = hr >= 0;
        }
    }

    // Acquire 1 ms Windows multimedia timer granularity so 3 ms poll sleeps never stall to 15.6 ms
    let winmm_name = to_wide("winmm.dll");
    let h_winmm = unsafe { LoadLibraryW(winmm_name.as_ptr()) };
    type TimePeriodFn = unsafe extern "system" fn(u32) -> u32;
    let mut time_end_period: Option<TimePeriodFn> = None;
    if !h_winmm.is_null() {
        unsafe {
            let p_beg = GetProcAddress(h_winmm, b"timeBeginPeriod\0".as_ptr());
            let p_end = GetProcAddress(h_winmm, b"timeEndPeriod\0".as_ptr());
            if !p_beg.is_null() && !p_end.is_null() {
                let beg_fn: TimePeriodFn = std::mem::transmute(p_beg);
                if beg_fn(1) == 0 {
                    time_end_period = Some(std::mem::transmute(p_end));
                }
            }
        }
    }

    // Boost thread via MMCSS Pro Audio so EcoQoS never throttles audio capture
    let avrt_name = to_wide("avrt.dll");
    let h_avrt = unsafe { LoadLibraryW(avrt_name.as_ptr()) };
    let mut av_handle: *mut c_void = std::ptr::null_mut();
    let mut av_revert: Option<AvRevertMmThreadCharacteristics> = None;
    if !h_avrt.is_null() {
        unsafe {
            let p_set = GetProcAddress(h_avrt, b"AvSetMmThreadCharacteristicsW\0".as_ptr());
            let p_rev = GetProcAddress(h_avrt, b"AvRevertMmThreadCharacteristics\0".as_ptr());
            if !p_set.is_null() && !p_rev.is_null() {
                let set_fn: AvSetMmThreadCharacteristicsW = std::mem::transmute(p_set);
                av_revert = Some(std::mem::transmute(p_rev));
                let task = to_wide("Pro Audio");
                let mut idx = 0u32;
                av_handle = set_fn(task.as_ptr(), &mut idx);
            }
        }
    }

    let mut enumerator: *mut c_void = std::ptr::null_mut();
    let mut device: *mut c_void = std::ptr::null_mut();
    let mut client: *mut c_void = std::ptr::null_mut();
    let mut capture: *mut c_void = std::ptr::null_mut();

    let ok_init = unsafe {
        // Path 1 (Preferred on Windows 10 21H2+ / Windows 11): Process Loopback excluding self PID!
        // Captures ALL other apps (Chrome/Meet/Zoom/Discord) PRE-VOLUME (100% digital volume even when
        // Windows laptop speakers are muted or at 0%), and never feeds back iphone-link.exe's own audio.
        let mut proc_ok: Option<(u32, u16, u16, bool)> = None;
        let mut proc_err = String::new();
        match try_activate_process_loopback_client() {
            Ok(pl_client) => {
                client = pl_client;
                let cv = com_vtbl::<IAudioClientVtbl>(client);
                let target_wfx = WaveFormatEx::pcm_s16le(48000, 2);
                let flags_auto = AUDCLNT_STREAMFLAGS_LOOPBACK
                    | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
                    | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
                let hr_pl = (cv.initialize)(
                    client,
                    AUDCLNT_SHAREMODE_SHARED,
                    flags_auto,
                    LOOPBACK_BUFFER_HNS_100MS,
                    0,
                    &target_wfx,
                    std::ptr::null(),
                );
                if hr_pl >= 0 {
                    let hr_s = (cv.get_service)(client, &IID_IAUDIO_CAPTURE_CLIENT, &mut capture);
                    if hr_s >= 0 && !capture.is_null() {
                        let hr_st = (cv.start)(client);
                        if hr_st >= 0 {
                            proc_ok = Some((48000u32, 2u16, 16u16, false));
                            set_loopback_diag("process_loopback_ok");
                        } else {
                            proc_err = format!("pl_start hr=0x{:08X}", hr_st as u32);
                        }
                    } else {
                        proc_err = format!("pl_get_service hr=0x{:08X}", hr_s as u32);
                    }
                } else {
                    proc_err = format!("pl_init hr=0x{:08X}", hr_pl as u32);
                }
                if proc_ok.is_none() {
                    com_release(&mut capture);
                    com_release(&mut client);
                }
            }
            Err(e) => {
                proc_err = e;
            }
        }

        if let Some(info) = proc_ok {
            Ok(info)
        } else {
        set_loopback_diag(format!("endpoint_fallback({proc_err})"));
        // Path 2 (Fallback for older Windows 10): standard default-endpoint loopback
        let hr_e = create_fn(
            &CLSID_MM_DEVICE_ENUMERATOR,
            std::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_IMM_DEVICE_ENUMERATOR,
            &mut enumerator,
        );
        if hr_e < 0 || enumerator.is_null() {
            Err(())
        } else {
            let ev = com_vtbl::<IMMDeviceEnumeratorVtbl>(enumerator);
            let hr_d = (ev.get_default_audio_endpoint)(enumerator, E_RENDER, E_CONSOLE, &mut device);
            if hr_d < 0 || device.is_null() {
                Err(())
            } else if read_device_friendly_name(device, co_free)
                .as_deref()
                .is_some_and(is_virtual_cable_loopback_hazard)
            {
                // Never loopback VB-Cable / VoiceMeeter virtual input (would create instant echo howl!)
                Err(())
            } else {
                let dv = com_vtbl::<IMMDeviceVtbl>(device);
                let hr_c = (dv.activate)(
                    device,
                    &IID_IAUDIO_CLIENT,
                    CLSCTX_ALL,
                    std::ptr::null_mut(),
                    &mut client,
                );
                if hr_c < 0 || client.is_null() {
                    Err(())
                } else {
                    let cv = com_vtbl::<IAudioClientVtbl>(client);
                    let target_wfx = WaveFormatEx::pcm_s16le(48000, 2);
                    let flags_auto = AUDCLNT_STREAMFLAGS_LOOPBACK
                        | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
                        | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
                    let hr_i1 = (cv.initialize)(
                        client,
                        AUDCLNT_SHAREMODE_SHARED,
                        flags_auto,
                        DEFAULT_BUFFER_HNS_40MS,
                        0,
                        &target_wfx,
                        std::ptr::null(),
                    );
                    let fmt_info = if hr_i1 >= 0 {
                        Ok((48000u32, 2u16, 16u16, false))
                    } else {
                        // Fallback: open with device's native mix format (usually 48kHz float32 stereo)
                        let mut mix_ptr: *mut WaveFormatEx = std::ptr::null_mut();
                        let hr_m = (cv.get_mix_format)(client, &mut mix_ptr);
                        if hr_m < 0 || mix_ptr.is_null() {
                            Err(())
                        } else {
                            let sr = (*mix_ptr).n_samples_per_sec;
                            let ch = (*mix_ptr).n_channels;
                            let bits = (*mix_ptr).w_bits_per_sample;
                            let tag = (*mix_ptr).w_format_tag;
                            let is_float = tag == WAVE_FORMAT_IEEE_FLOAT
                                || (tag == WAVE_FORMAT_EXTENSIBLE && bits == 32);
                            let hr_i2 = (cv.initialize)(
                                client,
                                AUDCLNT_SHAREMODE_SHARED,
                                AUDCLNT_STREAMFLAGS_LOOPBACK,
                                DEFAULT_BUFFER_HNS_40MS,
                                0,
                                mix_ptr,
                                std::ptr::null(),
                            );
                            if let Some(free_fn) = co_free {
                                free_fn(mix_ptr as *mut c_void);
                            }
                            if hr_i2 >= 0 {
                                Ok((sr, ch, bits, is_float))
                            } else {
                                Err(())
                            }
                        }
                    };
                    match fmt_info {
                        Ok(info) => {
                            let hr_s = (cv.get_service)(
                                client,
                                &IID_IAUDIO_CAPTURE_CLIENT,
                                &mut capture,
                            );
                            if hr_s < 0 || capture.is_null() {
                                Err(())
                            } else if (cv.start)(client) < 0 {
                                Err(())
                            } else {
                                Ok(info)
                            }
                        }
                        Err(()) => Err(()),
                    }
                }
            }
        }
        }
    };

    if let Ok((sample_rate, src_ch, src_bits, is_float)) = ok_init {
        let block_frames = ((sample_rate as usize) / 200).max(120); // ultra-low-latency 5 ms stereo blocks (960B = 1 single TCP MTU!)
        let block_bytes = block_frames * 4;
        let mut accum: Vec<u8> = Vec::with_capacity(block_bytes * 2);
        let mut silent_blocks: u32 = 0;

        while !stop_flag.load(Ordering::Acquire) {
            let mut got_any = false;
            loop {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let mut pkt_frames = 0u32;
                let hr_next = unsafe {
                    let cap_v = com_vtbl::<IAudioCaptureClientVtbl>(capture);
                    (cap_v.get_next_packet_size)(capture, &mut pkt_frames)
                };
                if hr_next < 0 || pkt_frames == 0 {
                    break;
                }
                let mut data_ptr: *mut u8 = std::ptr::null_mut();
                let mut num_frames = 0u32;
                let mut flags = 0u32;
                let hr_get = unsafe {
                    let cap_v = com_vtbl::<IAudioCaptureClientVtbl>(capture);
                    (cap_v.get_buffer)(
                        capture,
                        &mut data_ptr,
                        &mut num_frames,
                        &mut flags,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if hr_get < 0 {
                    break;
                }
                got_any = true;
                let nf = num_frames as usize;
                let is_silent = (flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0 || data_ptr.is_null();
                if is_silent {
                    accum.resize(accum.len() + nf * 4, 0);
                } else {
                    let ch = (src_ch as usize).max(1);
                    if is_float && src_bits == 32 {
                        let f_slice = unsafe {
                            std::slice::from_raw_parts(data_ptr as *const f32, nf * ch)
                        };
                        accum.reserve(nf * 4);
                        for f in 0..nf {
                            let l = f_slice[f * ch].clamp(-1.0, 1.0);
                            let r = if ch >= 2 { f_slice[f * ch + 1].clamp(-1.0, 1.0) } else { l };
                            let li = (l * 32767.0) as i16;
                            let ri = (r * 32767.0) as i16;
                            accum.extend_from_slice(&li.to_le_bytes());
                            accum.extend_from_slice(&ri.to_le_bytes());
                        }
                    } else if src_bits == 16 && ch == 2 {
                        let raw = unsafe { std::slice::from_raw_parts(data_ptr, nf * 4) };
                        accum.extend_from_slice(raw);
                    } else if src_bits == 16 {
                        let i_slice = unsafe {
                            std::slice::from_raw_parts(data_ptr as *const i16, nf * ch)
                        };
                        accum.reserve(nf * 4);
                        for f in 0..nf {
                            let l = i_slice[f * ch];
                            let r = if ch >= 2 { i_slice[f * ch + 1] } else { l };
                            accum.extend_from_slice(&l.to_le_bytes());
                            accum.extend_from_slice(&r.to_le_bytes());
                        }
                    }
                }
                unsafe {
                    let cap_v = com_vtbl::<IAudioCaptureClientVtbl>(capture);
                    let _ = (cap_v.release_buffer)(capture, num_frames);
                }

                while accum.len() >= block_bytes {
                    let all_zero = accum[..block_bytes].iter().all(|&b| b == 0);
                    if all_zero {
                        silent_blocks = silent_blocks.saturating_add(1);
                    } else {
                        silent_blocks = 0;
                    }
                    // Keep streaming 600 trailing 5 ms silence blocks (3.0 s) across normal speech pauses
                    // so iPhone AudioWorklet never starves or chops word starts, then idle at 0 KB/s.
                    if silent_blocks <= 600 {
                        on_chunk(sample_rate, &accum[..block_bytes]);
                    }
                    accum.drain(..block_bytes);
                }
            }
            if !got_any {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        unsafe {
            let cv = com_vtbl::<IAudioClientVtbl>(client);
            let _ = (cv.stop)(client);
        }
    }

    unsafe {
        com_release(&mut capture);
        com_release(&mut client);
        com_release(&mut device);
        com_release(&mut enumerator);
        if !av_handle.is_null() {
            if let Some(rev_fn) = av_revert {
                let _ = rev_fn(av_handle);
            }
        }
        if !h_avrt.is_null() {
            FreeLibrary(h_avrt);
        }
        if let Some(end_fn) = time_end_period {
            let _ = end_fn(1);
        }
        if !h_winmm.is_null() {
            FreeLibrary(h_winmm);
        }
        if com_inited {
            if let Some(uninit_fn) = co_uninit {
                uninit_fn();
            }
        }
        FreeLibrary(h_ole32);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasapi_stream_config_defaults() {
        let cfg = WasapiStreamConfig::default();
        assert_eq!(cfg.sample_rate, 48000);
        assert_eq!(cfg.channels, 2);
        assert_eq!(cfg.period_frames, 480);
        assert_eq!(cfg.start_mute_usages().len(), 16);
        assert_eq!(cfg.stop_restore_usages().len(), 5);
    }

    #[test]
    fn test_mmcss_probe_succeeds() {
        let probe = probe_wasapi_and_mmcss();
        assert!(probe.is_ok());
        let res = probe.unwrap();
        assert!(res.mmcss_enabled);
        assert!(res.bypass_ecoqos);
        assert_eq!(res.task_name, "Pro Audio");
    }

    #[test]
    fn test_wave_format_ex_layout_and_guids() {
        assert_eq!(std::mem::size_of::<WaveFormatEx>(), 18);
        assert_eq!(std::mem::size_of::<Guid>(), 16);
        let wfx = WaveFormatEx::pcm_s16le(48000, 2);
        let tag = wfx.w_format_tag;
        let ch = wfx.n_channels;
        let rate = wfx.n_samples_per_sec;
        let avg = wfx.n_avg_bytes_per_sec;
        let align = wfx.n_block_align;
        let bits = wfx.w_bits_per_sample;
        let cb = wfx.cb_size;
        assert_eq!(tag, WAVE_FORMAT_PCM);
        assert_eq!(ch, 2);
        assert_eq!(rate, 48000);
        assert_eq!(avg, 192000);
        assert_eq!(align, 4);
        assert_eq!(bits, 16);
        assert_eq!(cb, 0);
    }

    #[test]
    fn test_native_wasapi_shared_renderer_and_probe() {
        let report = probe_wasapi_shared_engine();
        assert!(report.mmcss_enabled);
        assert!(report.mmdevice_enumerator_ok);
        if !report.virtual_null_sink {
            assert!(report.audio_client_ok);
            assert!(report.audio_render_client_ok);
            assert!(report.buffer_frames >= 480);
        }

        let mut renderer = NativeWasapiRenderer::open_default_shared(48000, 2)
            .expect("NativeWasapiRenderer must open cleanly");
        // Write 10ms of quiet stereo PCM (480 frames = 960 i16 samples)
        let silence = vec![0i16; 960];
        let written = renderer.write_pcm_s16le(&silence).expect("write_pcm_s16le must succeed");
        assert!(written > 0 && written <= 480);
        assert_eq!(renderer.total_frames_written(), written as u64);
    }
}
