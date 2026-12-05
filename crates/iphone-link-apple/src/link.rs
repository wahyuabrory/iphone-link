//! Native CoreDevice USB Userspace Software Tunnel, RSD Handshake, and DDI Mounter.
//!
//! Uses `idevice` (`UsbmuxdConnection`, `CoreDeviceProxy`, `create_software_tunnel`, `RsdHandshake`,
//! `cryptexd`, `ImageMounter`, `AmfiClient`) without requiring `wintun.dll` or Python.

use idevice::{IdeviceService as _, RsdService as _};
use std::sync::OnceLock;
use std::time::Duration;

use idevice::{
    amfi::AmfiClient,
    core_device_proxy::CoreDeviceProxy,
    cryptexd::{install_ddi_with_progress, installed_ddi, Cryptex1Assets, DdiInstallProgress},
    lockdown::LockdownClient,
    mobile_image_mounter::ImageMounter,
    provider::{IdeviceProvider as _, UsbmuxdProvider},
    remote_pairing::RemotePairingClient,
    rsd::RsdHandshake,
    tcp::handle::AdapterHandle,
    usbmuxd::{Connection, UsbmuxdAddr, UsbmuxdConnection},
    ReadWrite,
};

use crate::ddi::{self, Kind};
use crate::wifi;

pub const DISPLAY_SERVICE: &str = "com.apple.coredevice.displayservice";
pub const SERVICE_ERR: &str = "Apple Mobile Device Service:";
pub const DEV_MODE_OFF: &str = "Developer Mode is off";
pub const DEV_MODE_OFF_BILINGUAL: &str = "Developer Mode belum aktif di iPhone Anda. Buka Settings -> Privacy & Security -> Developer Mode -> Nyalakan -> Restart iPhone, lalu coba lagi. / Developer Mode is off on your iPhone. Open Settings -> Privacy & Security -> Developer Mode -> Turn On -> Restart iPhone, then retry.";
pub const WIFI_DDI_POST_REBOOT_BILINGUAL: &str = "iPhone baru saja restart sehingga Developer Disk Image (DDI) belum terpasang. Hubungkan iPhone dengan kabel USB sekali saja agar DDI terpasang otomatis, lalu Wi-Fi mirroring dapat digunakan kembali. / Your iPhone recently restarted and needs the Developer Disk Image (DDI) mounted. Connect via USB cable once to mount automatically, then Wi-Fi mirroring will work again.";

/// Result of `Link::ensure_ddi()` or `ensure_ddi_on_tunnel()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DdiMountOutcome {
    AlreadyMounted,
    MountedNow,
    NotRequiredForIosVersion,
}

/// Structured progress stage emitted during automatic DDI download/mount/RSD-reconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DdiStage {
    DownloadingDdi,
    MountingDdi,
    ReconnectingRsd,
}

impl DdiStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DownloadingDdi => "downloading_ddi",
            Self::MountingDdi => "mounting_ddi",
            Self::ReconnectingRsd => "reconnecting_rsd",
        }
    }
}

/// Routing tier selected from iOS `ProductVersion` for multi-iOS mirroring compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IosMirrorRoute {
    /// iOS < 27 (iOS 17-26): AirPlay standalone H.264 mirroring (View & Audio Only).
    AirPlayStandalone,
    /// Legacy variant retained for enum compatibility; Tahap 293 Opsi 2 routes iOS < 27 to AirPlayStandalone.
    #[allow(dead_code)]
    HybridAirPlayCoreDeviceHid,
    /// iOS >= 27.0 (or unknown fallback): Native CoreDevice DisplayService HEVC + HID.
    CoreDeviceNativeHevc,
}

/// Resolves the optimal mirroring transport route from an iOS `ProductVersion` string.
/// Tahap 293 Opsi 2: iOS < 27 routes strictly to `AirPlayStandalone` (View & Audio Only);
/// iOS >= 27.0 (or empty/unknown) routes to `CoreDeviceNativeHevc`.
pub fn resolve_ios_mirror_route(product_version: &str) -> IosMirrorRoute {
    let trimmed = product_version.trim();
    if trimmed.is_empty() {
        return IosMirrorRoute::CoreDeviceNativeHevc;
    }
    let mut parts = trimmed.split('.');
    let Ok(major) = parts.next().unwrap_or("").trim().parse::<u32>() else {
        return IosMirrorRoute::CoreDeviceNativeHevc;
    };
    if major < 27 {
        IosMirrorRoute::AirPlayStandalone
    } else {
        IosMirrorRoute::CoreDeviceNativeHevc
    }
}

static TOKIO_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

pub fn runtime() -> &'static tokio::runtime::Runtime {
    TOKIO_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("iphone-link-apple")
            .enable_all()
            .build()
            .expect("tokio runtime for iphone-link-apple")
    })
}

/// Runs an async `idevice` future synchronously on the shared runtime.
pub fn block_on<F: std::future::Future>(f: F) -> F::Output {
    runtime().block_on(f)
}

fn err(what: &str) -> impl Fn(idevice::IdeviceError) -> String + '_ {
    move |e| format!("{what}: {e:?}")
}

/// Basic device info fetched via Lockdown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub name: String,
    pub product_type: String,
    pub version: String,
    pub build_version: String,
    pub device_class: String,
    pub wifi_address: String,
    pub bluetooth_address: String,
}

/// Open RSD link over a CoreDevice software tunnel (without Wintun/admin).
#[derive(Debug)]
pub struct Link {
    pub adapter: AdapterHandle,
    pub rsd: RsdHandshake,
    pub rsd_port: u16,
    pub wifi: bool,
    pub provider: Option<UsbmuxdProvider>,
    pub _control: Option<RemotePairingClient<idevice::remote_pairing::RpPairingSocket<Box<dyn ReadWrite>>>>,
}

pub async fn usbmux() -> Result<UsbmuxdConnection, String> {
    tokio::time::timeout(Duration::from_millis(800), UsbmuxdConnection::default())
        .await
        .map_err(|_| format!("{SERVICE_ERR} connection timed out"))?
        .map_err(|e| format!("{SERVICE_ERR} {e:?}"))
}

pub(crate) async fn check_developer_mode_enabled(provider: &UsbmuxdProvider) -> bool {
    tokio::time::timeout(Duration::from_secs(8), async move {
        // Primary check via Lockdown (`com.apple.security.mac.amfi` -> `DeveloperModeStatus`)
        if let Ok(mut lockdown) = LockdownClient::connect(provider).await {
            let pairing_opt = provider.get_pairing_file().await.ok();
            if let Some(ref pf) = pairing_opt {
                let _ = lockdown.start_session(pf).await;
            }
            if let Ok(status) = crate::lockdown_devmode_status(&mut lockdown).await {
                if !status {
                    if let Ok(mut amfi) = AmfiClient::connect(provider).await {
                        let _ = amfi.reveal_developer_mode_option_in_ui().await;
                    }
                }
                return status;
            }
        }
        // Secondary check via AMFI Lockdown service (`com.apple.amfi.lockdown`, action=3)
        let Ok(mut amfi) = AmfiClient::connect(provider).await else {
            return true;
        };
        match amfi.get_developer_mode_status().await {
            Ok(false) => {
                let _ = amfi.reveal_developer_mode_option_in_ui().await;
                false
            }
            _ => true,
        }
    })
    .await
    .unwrap_or(true)
}

/// Reads `UniqueChipID` (ECID) and optional `ProductVersion` from Lockdown over USB.
pub(crate) async fn read_ecid_and_version(
    provider: &UsbmuxdProvider,
) -> Result<(u64, String), String> {
    tokio::time::timeout(Duration::from_secs(8), async move {
        let mut lockdown = LockdownClient::connect(provider)
            .await
            .map_err(err("lockdown"))?;
        let pairing_opt = provider.get_pairing_file().await.ok();
        if let Some(ref pf) = pairing_opt {
            let _ = lockdown.start_session(pf).await;
        }
        let ecid = lockdown
            .get_value(Some("UniqueChipID"), None)
            .await
            .ok()
            .and_then(|v| v.as_unsigned_integer())
            .ok_or_else(|| "Gagal membaca UniqueChipID (ECID) dari iPhone.".to_string())?;
        let version = lockdown
            .get_value(Some("ProductVersion"), None)
            .await
            .ok()
            .and_then(|v| v.as_string().map(str::to_owned))
            .unwrap_or_default();
        Ok((ecid, version))
    })
    .await
    .map_err(|_| "Timeout membaca info iPhone lewat USB Lockdown (>8 detik).".to_string())?
}

/// Core shared DDI installer used by BOTH `Link::ensure_ddi()` AND `physical_stream.rs`
/// whenever `RsdHandshake` does not offer `com.apple.coredevice.displayservice` (`disp_port == 0`).
pub async fn ensure_ddi_with_rsd<P: idevice::provider::RsdProvider>(
    rsd_provider: &mut P,
    rsd: &mut RsdHandshake,
    usb_provider: Option<&UsbmuxdProvider>,
    product_version: &str,
    mut on_stage: impl FnMut(DdiStage, u8, &str),
) -> Result<DdiMountOutcome, String> {
    if rsd.services.contains_key(DISPLAY_SERVICE) {
        return Ok(DdiMountOutcome::AlreadyMounted);
    }

    let resolved_version = if !product_version.trim().is_empty() {
        product_version.trim().to_string()
    } else if let Some(p) = usb_provider {
        read_ecid_and_version(p)
            .await
            .map(|(_, v)| v)
            .unwrap_or_default()
    } else {
        String::new()
    };

    let kind = if resolved_version.is_empty() {
        if rsd
            .services
            .contains_key(idevice::cryptexd::CRYPTEXD_SERVICE_NAME)
        {
            Kind::Cryptex
        } else {
            Kind::Personalized
        }
    } else {
        match Kind::for_version(&resolved_version) {
            Some(k) => k,
            None => return Ok(DdiMountOutcome::NotRequiredForIosVersion),
        }
    };

    // Fast path: for iOS 27+ Cryptex1, check if DDI cryptex is already installed.
    if kind == Kind::Cryptex
        && rsd
            .services
            .contains_key(idevice::cryptexd::CRYPTEXD_SERVICE_NAME)
    {
        crate::diag_log::record("ddi", "Checking installed_ddi over RSD cryptexd");
        if let Ok(Ok(Some(_))) =
            tokio::time::timeout(Duration::from_secs(8), installed_ddi(rsd_provider, rsd)).await
        {
            crate::diag_log::record("ddi", "Cryptex1 DDI already installed");
            return Ok(DdiMountOutcome::AlreadyMounted);
        }
    }

    // Check Developer Mode over USB AMFI before any download or TSS request.
    if let Some(provider) = usb_provider {
        if !check_developer_mode_enabled(provider).await {
            crate::diag_log::record("ddi", "Developer Mode disabled");
            return Err(DEV_MODE_OFF_BILINGUAL.into());
        }
    } else if kind == Kind::Personalized {
        return Err(WIFI_DDI_POST_REBOOT_BILINGUAL.into());
    } else if !rsd
        .services
        .contains_key(idevice::cryptexd::CRYPTEXD_SERVICE_NAME)
    {
        return Err(WIFI_DDI_POST_REBOOT_BILINGUAL.into());
    }

    // Step 1: Ensure DDI assets exist locally (auto-download 1x via WinHTTP on blocking pool).
    crate::diag_log::record("ddi", "Ensuring DDI files exist locally");
    on_stage(
        DdiStage::DownloadingDdi,
        10,
        "Menyiapkan komponen iOS 27 (pertama kali)...",
    );
    let (dl_tx, dl_rx) = std::sync::mpsc::channel::<(u8, String)>();
    let dl_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dl_result: std::sync::Arc<std::sync::Mutex<Option<Result<std::path::PathBuf, String>>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let dl_waker: std::sync::Arc<std::sync::Mutex<Option<std::task::Waker>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    {
        let dl_done_bg = std::sync::Arc::clone(&dl_done);
        let dl_res_bg = std::sync::Arc::clone(&dl_result);
        let dl_waker_bg = std::sync::Arc::clone(&dl_waker);
        std::thread::Builder::new()
            .name("iphone-ddi-download".into())
            .spawn(move || {
                let res = ddi::ensure_ddi_files_downloaded(kind, |pct, msg| {
                    let _ = dl_tx.send((pct, msg.to_string()));
                    if let Ok(mut wg) = dl_waker_bg.lock() {
                        if let Some(wk) = wg.take() {
                            wk.wake();
                        }
                    }
                });
                if let Ok(mut g) = dl_res_bg.lock() {
                    *g = Some(res);
                }
                dl_done_bg.store(true, std::sync::atomic::Ordering::Release);
                if let Ok(mut wg) = dl_waker_bg.lock() {
                    if let Some(wk) = wg.take() {
                        wk.wake();
                    }
                }
            })
            .map_err(|e| format!("Gagal memulai task unduh DDI: {e}"))?;
    }
    let dir = std::future::poll_fn(|cx| {
        while let Ok((pct, msg)) = dl_rx.try_recv() {
            on_stage(DdiStage::DownloadingDdi, pct, &msg);
        }
        if dl_done.load(std::sync::atomic::Ordering::Acquire) {
            while let Ok((pct, msg)) = dl_rx.try_recv() {
                on_stage(DdiStage::DownloadingDdi, pct, &msg);
            }
            if let Ok(mut g) = dl_result.lock() {
                if let Some(res) = g.take() {
                    return std::task::Poll::Ready(res);
                }
            }
            return std::task::Poll::Ready(Err("Task unduh DDI berhenti tanpa hasil.".to_string()));
        }
        if let Ok(mut wg) = dl_waker.lock() {
            *wg = Some(cx.waker().clone());
        }
        while let Ok((pct, msg)) = dl_rx.try_recv() {
            on_stage(DdiStage::DownloadingDdi, pct, &msg);
        }
        if dl_done.load(std::sync::atomic::Ordering::Acquire) {
            if let Ok(mut g) = dl_result.lock() {
                if let Some(res) = g.take() {
                    return std::task::Poll::Ready(res);
                }
            }
        }
        std::task::Poll::Pending
    })
    .await?;

    // Step 2: Read DDI assets and perform real Apple TSS personalization + device mount.
    crate::diag_log::record("ddi", "Mounting Developer Disk Image");
    on_stage(
        DdiStage::MountingDdi,
        71,
        "Memasang Developer Disk Image ke iPhone...",
    );
    let files = ddi::read(kind, &dir).map_err(|e| format!("Gagal membaca berkas DDI: {e}"))?;

    match kind {
        Kind::Cryptex => {
            let manifest_val = plist::from_bytes::<plist::Value>(&files.build_manifest)
                .map_err(|e| format!("BuildManifest.plist tidak valid: {e}"))?;
            let manifest = manifest_val
                .into_dictionary()
                .ok_or_else(|| "Root BuildManifest.plist bukan dictionary".to_string())?;
            let identity = idevice::tss::select_cryptex_build_identity(&manifest)
                .map_err(err("build identity"))?
                .clone();
            let assets = Cryptex1Assets::from_parts(
                files.image,
                files.trustcache,
                files.cryptex_info,
                files.root_hash,
                identity,
            );
            let mount_started = std::time::Instant::now();
            let mut last_logged_quartile: u8 = 0;
            let mut last_ui_bytes: usize = 0;
            let mut upload_started_at: Option<std::time::Instant> = None;

            tokio::time::timeout(
                Duration::from_secs(90),
                install_ddi_with_progress(rsd_provider, rsd, &assets, true, |prog| match prog {
                    DdiInstallProgress::CheckingChipId => {
                        crate::diag_log::record("ddi", "Step 1/5: Reading Chip ID");
                        on_stage(
                            DdiStage::MountingDdi,
                            72,
                            "Membaca identitas chip iPhone... | Reading iPhone chip ID...",
                        );
                    }
                    DdiInstallProgress::ReadingNonce => {
                        crate::diag_log::record("ddi", "Step 2/5: Reading ApNonce");
                        on_stage(
                            DdiStage::MountingDdi,
                            74,
                            "Membaca nonce keamanan iPhone... | Reading iPhone security nonce...",
                        );
                    }
                    DdiInstallProgress::RequestingTss => {
                        crate::diag_log::record("ddi", "Step 3/5: Requesting Apple TSS signature");
                        on_stage(
                            DdiStage::MountingDdi,
                            76,
                            "Meminta tanda tangan digital Apple TSS... | Requesting Apple TSS signature...",
                        );
                    }
                    DdiInstallProgress::UploadingAsset { label, sent, total } => {
                        if label == "image" && total > 0 {
                            let started = *upload_started_at.get_or_insert_with(std::time::Instant::now);
                            if sent == 0 || sent == total || sent.saturating_sub(last_ui_bytes) >= 512 * 1024 {
                                last_ui_bytes = sent;
                                let pct = 78u8.saturating_add(((sent.min(total) * 10) / total) as u8).min(88);
                                let sent_mb = sent as f64 / (1024.0 * 1024.0);
                                let total_mb = total as f64 / (1024.0 * 1024.0);
                                let detail = format!(
                                    "Mengunggah DDI ke iPhone ({sent_mb:.1} / {total_mb:.1} MB)... | Uploading DDI to iPhone ({sent_mb:.1} / {total_mb:.1} MB)..."
                                );
                                on_stage(DdiStage::MountingDdi, pct, &detail);
                            }
                            let pct_100 = ((sent.min(total) * 100) / total) as u8;
                            for q in [25u8, 50, 75, 100] {
                                if pct_100 >= q && last_logged_quartile < q {
                                    last_logged_quartile = q;
                                    let secs = started.elapsed().as_secs_f64().max(0.001);
                                    let kbps = ((sent as f64) / 1024.0) / secs;
                                    crate::diag_log::record(
                                        "ddi",
                                        &format!(
                                            "Step 4/5: Uploading Image.dmg {q}% ({sent}/{total} bytes, {kbps:.0} KB/s)"
                                        ),
                                    );
                                }
                            }
                        }
                    }
                    DdiInstallProgress::WaitingMountReply => {
                        crate::diag_log::record(
                            "ddi",
                            "Step 5/5: Verifying & mounting Cryptex1 DDI on iPhone",
                        );
                        on_stage(
                            DdiStage::MountingDdi,
                            90,
                            "Memverifikasi & memasang Developer Disk Image di iPhone... | Verifying & mounting DDI on iPhone...",
                        );
                    }
                }),
            )
            .await
            .map_err(|_| {
                crate::diag_log::record("ddi", "Cryptex1 DDI mount timeout (>90s)");
                "Timeout memasang Cryptex1 DDI ke iPhone (>90 detik). Buka kunci layar iPhone dan pastikan kabel USB terpasang erat. / Timed out mounting Cryptex1 DDI (>90s). Unlock iPhone and retry.".to_string()
            })?
            .map_err(|e| {
                    let s = format!("{e}");
                    crate::diag_log::record("ddi", &format!("Cryptex1 DDI mount failed: {s}"));
                    if usb_provider.is_none() {
                        format!("{WIFI_DDI_POST_REBOOT_BILINGUAL} ({s})")
                    } else if s.to_ascii_lowercase().contains("developer mode") {
                        DEV_MODE_OFF_BILINGUAL.to_string()
                    } else {
                        format!("Gagal memasang Cryptex1 DDI: {s}")
                    }
                })?;
            crate::diag_log::record(
                "ddi",
                &format!(
                    "Cryptex1 DDI mounted successfully in {}ms",
                    mount_started.elapsed().as_millis()
                ),
            );
        }
        Kind::Personalized => {
            let Some(provider) = usb_provider else {
                return Err(WIFI_DDI_POST_REBOOT_BILINGUAL.into());
            };
            let (ecid, _) = read_ecid_and_version(provider).await?;
            tokio::time::timeout(Duration::from_secs(45), async {
                let mut mounter = ImageMounter::connect(provider)
                    .await
                    .map_err(err("mobile_image_mounter"))?;
                mounter
                    .mount_personalized(
                        provider,
                        files.image,
                        files.trustcache,
                        &files.build_manifest,
                        None,
                        ecid,
                    )
                    .await
                    .map_err(|e| {
                        let s = format!("{e}");
                        if s.to_ascii_lowercase().contains("developer mode") {
                            DEV_MODE_OFF_BILINGUAL.to_string()
                        } else {
                            format!("Gagal memasang Personalized DDI: {s}")
                        }
                    })
            })
            .await
            .map_err(|_| "Timeout memasang Personalized DDI (>45 detik).".to_string())??;
        }
    }

    on_stage(
        DdiStage::ReconnectingRsd,
        92,
        "Menyambungkan ulang layanan tampilan iPhone...",
    );
    Ok(DdiMountOutcome::MountedNow)
}

/// Lists USB-connected Apple devices paired/unpaired status (`(udid, paired)`).
pub async fn usb_devices() -> Result<Vec<(String, bool)>, String> {
    let mut mux = usbmux().await?;
    let list = mux.get_devices().await.map_err(err("device list"))?;
    let mut out = Vec::new();
    for d in list
        .into_iter()
        .filter(|d| d.connection_type == Connection::Usb)
    {
        let paired = mux.get_pair_record(&d.udid).await.is_ok();
        out.push((d.udid, paired));
    }
    Ok(out)
}

pub(crate) async fn read_info(lockdown: &mut LockdownClient) -> Info {
    let mut get = async |k: &str| -> String {
        lockdown
            .get_value(Some(k), None)
            .await
            .ok()
            .and_then(|v| v.as_string().map(str::to_owned))
            .unwrap_or_default()
    };
    Info {
        name: get("DeviceName").await,
        product_type: get("ProductType").await,
        version: get("ProductVersion").await,
        build_version: get("BuildVersion").await,
        device_class: get("DeviceClass").await,
        wifi_address: get("WiFiAddress").await,
        bluetooth_address: get("BluetoothAddress").await,
    }
}

/// Fetches device metadata from Lockdown over USB usbmuxd.
pub async fn info(udid: &str) -> Result<Info, String> {
    let provider = provider(udid).await?;
    let mut lockdown = LockdownClient::connect(&provider)
        .await
        .map_err(err("lockdown"))?;
    let pre = read_info(&mut lockdown).await;
    let pairing_opt = provider
        .get_pairing_file()
        .await
        .ok()
        .or_else(|| idevice::provider::load_from_lockdown_dir(udid));
    if let Some(pairing) = pairing_opt {
        if lockdown.start_session(&pairing).await.is_ok() {
            let post = read_info(&mut lockdown).await;
            return Ok(Info {
                name: if post.name.is_empty() { pre.name } else { post.name },
                product_type: if post.product_type.is_empty() {
                    pre.product_type
                } else {
                    post.product_type
                },
                version: if post.version.is_empty() {
                    pre.version
                } else {
                    post.version
                },
                build_version: if post.build_version.is_empty() {
                    pre.build_version
                } else {
                    post.build_version
                },
                device_class: if post.device_class.is_empty() {
                    pre.device_class
                } else {
                    post.device_class
                },
                wifi_address: if post.wifi_address.is_empty() {
                    pre.wifi_address
                } else {
                    post.wifi_address
                },
                bluetooth_address: if post.bluetooth_address.is_empty() {
                    pre.bluetooth_address
                } else {
                    post.bluetooth_address
                },
            });
        }
    }
    Ok(pre)
}

pub(crate) async fn provider(udid: &str) -> Result<UsbmuxdProvider, String> {
    let mut mux = usbmux().await?;
    let dev = mux.get_device(udid).await.map_err(err("device"))?;
    let addr = UsbmuxdAddr::from_env_var().map_err(|e| format!("usbmuxd address: {e}"))?;
    Ok(dev.to_provider(addr, "iphone-link"))
}

impl Link {
    /// Opens a USB CoreDevice userspace software tunnel and performs `RsdHandshake`.
    pub async fn usb(udid: &str) -> Result<Self, String> {
        let provider = provider(udid).await?;
        let proxy = CoreDeviceProxy::connect(&provider)
            .await
            .map_err(err("CoreDeviceProxy (iOS 17.4 or later?)"))?;
        let rsd_port = proxy.tunnel_info().server_rsd_port;
        let adapter = proxy
            .create_software_tunnel()
            .map_err(err("tunnel"))?
            .to_async_handle();
        Self::finish(adapter, rsd_port, false, Some(provider), None).await
    }

    /// Opens a wireless Wi-Fi RemotePairing TLS-PSK tunnel to an explicit `addr` & `Record`.
    pub async fn wifi_with_record(
        addr: std::net::SocketAddr,
        record: &wifi::Record,
    ) -> Result<Self, String> {
        let t = wifi::connect(addr, record).await?;
        Self::finish(
            t.adapter.to_async_handle(),
            t.rsd_port,
            true,
            None,
            Some(t.control),
        )
        .await
    }

    /// Opens a wireless Wi-Fi CoreDevice RemotePairing TLS-PSK tunnel for `udid`.
    pub async fn wifi(udid: &str, ip_hint: Option<&str>) -> Result<Self, String> {
        let record = wifi::find_record(udid).ok_or_else(|| {
            "Wi-Fi isn't set up for this device yet: connect USB cable once and run Set up Wi-Fi"
                .to_string()
        })?;
        let cached = wifi::get_device_wifi_state(udid);
        let ip_str = ip_hint
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| {
                cached
                    .get("last_ip")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| wifi::discover_iphone_ip_on_lan(Some(udid), 250))
            .ok_or_else(|| "iPhone LAN IP not found on Wi-Fi".to_string())?;
        let ip_addr: std::net::IpAddr = ip_str
            .parse()
            .map_err(|e| format!("invalid iPhone LAN IP '{ip_str}': {e}"))?;

        let mut ports = Vec::new();
        if let Some(p) = cached.get("last_rp_port").and_then(|v| v.as_u64()) {
            if p > 0 && p <= u16::MAX as u64 {
                ports.push(p as u16);
            }
        }
        for p in wifi::query_unicast_dns_sd(&ip_str, 10) {
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
        for fallback_p in [49152u16, 58767, 49153] {
            if !ports.contains(&fallback_p) {
                ports.push(fallback_p);
            }
        }

        let mut last_err = "RemotePairing connect failed".to_string();
        for rp_port in ports {
            match Self::wifi_with_record(std::net::SocketAddr::new(ip_addr, rp_port), &record).await
            {
                Ok(link) => {
                    wifi::update_device_wifi_state(
                        udid,
                        Some(true),
                        Some(&ip_str),
                        false,
                        None,
                        None,
                        false,
                        true,
                        Some(rp_port),
                    );
                    return Ok(link);
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    async fn finish(
        mut adapter: AdapterHandle,
        rsd_port: u16,
        wifi: bool,
        provider: Option<UsbmuxdProvider>,
        control: Option<RemotePairingClient<idevice::remote_pairing::RpPairingSocket<Box<dyn ReadWrite>>>>,
    ) -> Result<Self, String> {
        let s = adapter
            .connect(rsd_port)
            .await
            .map_err(|e| format!("RSD connect: {e:?}"))?;
        let rsd = RsdHandshake::new(s).await.map_err(err("RSD handshake"))?;
        Ok(Self {
            adapter,
            rsd,
            rsd_port,
            wifi,
            provider,
            _control: control,
        })
    }

    pub async fn info(&mut self) -> Result<Info, String> {
        let mut lockdown = LockdownClient::connect_rsd(&mut self.adapter, &mut self.rsd)
            .await
            .map_err(err("lockdown over RSD"))?;
        Ok(read_info(&mut lockdown).await)
    }

    pub async fn screen(&mut self) -> Option<(u32, u32)> {
        let mut lockdown = LockdownClient::connect_rsd(&mut self.adapter, &mut self.rsd)
            .await
            .ok()?;
        let domain = Some("com.apple.mobile.iTunes");
        let num = |v: Result<plist::Value, _>| {
            let v = v.ok()?;
            v.as_unsigned_integer()
                .or_else(|| v.as_signed_integer().map(|i| i as u64))
        };
        let w = num(lockdown.get_value(Some("ScreenWidth"), domain).await)?;
        let h = num(lockdown.get_value(Some("ScreenHeight"), domain).await)?;
        (w > 0 && h > 0).then_some((w as u32, h as u32))
    }

    pub fn display_offered(&self) -> bool {
        self.rsd.services.contains_key(DISPLAY_SERVICE)
    }

    /// Ensures the Developer Disk Image (`iOS 17–26`) or Cryptex1 DDI (`iOS 27+`) is mounted
    /// on the device, auto-downloading DDI files 1x if absent, then reconnecting RSD up to 3x @ 400 ms.
    pub async fn ensure_ddi(
        &mut self,
        version: &str,
        mut progress: impl FnMut(&str),
    ) -> Result<DdiMountOutcome, String> {
        if self.display_offered() {
            return Ok(DdiMountOutcome::AlreadyMounted);
        }

        let outcome = ensure_ddi_with_rsd(
            &mut self.adapter,
            &mut self.rsd,
            self.provider.as_ref(),
            version,
            |_stage, _pct, msg| progress(msg),
        )
        .await?;

        if outcome == DdiMountOutcome::NotRequiredForIosVersion {
            return Ok(outcome);
        }

        // Reconnect RSD up to 3x @ 400 ms until DisplayService is advertised by remoted.
        let mut last_rsd_err = String::new();
        for attempt in 0..3u8 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            match self.adapter.connect(self.rsd_port).await {
                Ok(s) => match RsdHandshake::new(s).await {
                    Ok(new_rsd) => {
                        self.rsd = new_rsd;
                        if self.display_offered() {
                            return Ok(outcome);
                        }
                        last_rsd_err =
                            "com.apple.coredevice.displayservice belum muncul pasca mount DDI"
                                .to_string();
                    }
                    Err(e) => {
                        last_rsd_err = format!("RSD handshake ulang gagal: {e:?}");
                    }
                },
                Err(e) => {
                    last_rsd_err = format!("RSD reconnect gagal: {e:?}");
                }
            }
        }

        // On iOS 17–26 Personalized DDI, DisplayService itself may not exist (Hybrid AirPlay + HID),
        // so treat MountedNow as success if Personalized DDI mounted cleanly.
        if Kind::for_version(version) == Some(Kind::Personalized)
            && outcome == DdiMountOutcome::MountedNow
        {
            return Ok(outcome);
        }

        Err(format!(
            "Layanan layar iPhone belum aktif setelah pemasangan Developer Disk Image ({last_rsd_err})."
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;
    pub(crate) static MOCK_ENV_LOCK: Mutex<()> = Mutex::new(());
}
