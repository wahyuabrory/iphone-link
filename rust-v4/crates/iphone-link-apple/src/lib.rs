pub(crate) async fn lockdown_devmode_status(
    ld: &mut idevice::lockdown::LockdownClient,
) -> Result<bool, idevice::IdeviceError> {
    let val = ld
        .get_value(Some("DeveloperModeStatus"), Some("com.apple.security.mac.amfi"))
        .await?;
    val.as_boolean().ok_or_else(|| {
        idevice::IdeviceError::UnexpectedResponse("DeveloperModeStatus not bool".into())
    })
}

pub(crate) fn plist_to_bytes_xml(val: &plist::Value) -> Result<Vec<u8>, plist::Error> {
    let mut buf = Vec::new();
    plist::to_writer_xml(&mut buf, val)?;
    Ok(buf)
}

pub(crate) fn plist_to_bytes_bplist00(val: &plist::Value) -> Result<Vec<u8>, plist::Error> {
    let mut buf = Vec::new();
    plist::to_writer_binary(&mut buf, val)?;
    Ok(buf)
}

pub mod airplay;
pub mod amfi;
pub mod app_paths;
pub mod connection;
pub mod ddi;
pub mod diag_log;
pub mod hid;
pub mod link;
pub mod mirror;
pub mod models;
pub mod physical_stream;
pub mod rp_wifi_tls;
pub mod stream;
pub mod tunnel;
pub mod usbmux;
pub mod watch;
pub mod wifi;
pub mod wifi_discovery;
pub mod win_cng;
pub mod win_http;
