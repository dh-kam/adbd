//! Complete Linux USB FunctionFS (`usb_functionfs_descs_head_v2`) ADB gadget driver.
//!
//! Matches `include/uapi/linux/usb/functionfs.h` and AOSP `daemon/usb_ffs.cpp`:
//! - `FUNCTIONFS_DESCRIPTORS_MAGIC_V2 = 3`, `FUNCTIONFS_STRINGS_MAGIC = 2`
//! - Full-Speed (64B), High-Speed (512B), SuperSpeed (1024B + SS Endpoint Companion),
//!   and Microsoft OS 1.0 Extended Compat ID (`WINUSB`) descriptors
//! - `FUNCTIONFS_STRINGS` (`en-US` `"ADB Interface\0"`)
//! - `ep0` event loop (`BIND`/`UNBIND`/`ENABLE`/`DISABLE`/`SUSPEND`/`RESUME`/`SETUP`)
//! - Full-duplex `ep1`/`ep2` transport creation via `adb_transport::from_ffs_endpoints`

use std::path::PathBuf;

use tokio::fs::File;
use tokio::io::AsyncReadExt;
use tracing::{debug, info};

/// Exact Linux kernel `include/uapi/linux/usb/functionfs.h` magic constants.
pub const FUNCTIONFS_DESCRIPTORS_MAGIC: u32 = 1;
pub const FUNCTIONFS_STRINGS_MAGIC: u32 = 2;
pub const FUNCTIONFS_DESCRIPTORS_MAGIC_V2: u32 = 3;

pub const FUNCTIONFS_HAS_FS_DESC: u32 = 1;
pub const FUNCTIONFS_HAS_HS_DESC: u32 = 2;
pub const FUNCTIONFS_HAS_SS_DESC: u32 = 4;
pub const FUNCTIONFS_HAS_MS_OS_DESC: u32 = 8;
pub const FUNCTIONFS_ALL_CTRL_RECIP: u32 = 64;
pub const FUNCTIONFS_CONFIG0_SETUP: u32 = 128;

pub const USB_CLASS_VENDOR_SPEC: u8 = 0xff;
pub const ADB_SUBCLASS: u8 = 0x42;
pub const ADB_PROTOCOL: u8 = 0x01;

/// Kernel `enum usb_functionfs_event_type` read from `ep0` (12-byte `struct usb_functionfs_event`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UsbFfsEventType {
    Bind = 0,
    Unbind = 1,
    Enable = 2,
    Disable = 3,
    Setup = 4,
    Suspend = 5,
    Resume = 6,
}

impl TryFrom<u8> for UsbFfsEventType {
    type Error = u8;
    fn try_from(v: u8) -> Result<Self, u8> {
        match v {
            0 => Ok(Self::Bind),
            1 => Ok(Self::Unbind),
            2 => Ok(Self::Enable),
            3 => Ok(Self::Disable),
            4 => Ok(Self::Setup),
            5 => Ok(Self::Suspend),
            6 => Ok(Self::Resume),
            other => Err(other),
        }
    }
}

/// Decoded 12-byte `struct usb_functionfs_event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbFfsEvent {
    pub setup_packet: [u8; 8],
    pub event_type: UsbFfsEventType,
}

impl UsbFfsEvent {
    pub const ENCODED_SIZE: usize = 12;

    pub fn decode(raw: &[u8; 12]) -> Option<Self> {
        let event_type = UsbFfsEventType::try_from(raw[8]).ok()?;
        let mut setup_packet = [0u8; 8];
        setup_packet.copy_from_slice(&raw[0..8]);
        Some(Self {
            setup_packet,
            event_type,
        })
    }
}

/// Configuration for Linux USB FunctionFS ADB gadget (`/dev/usb-ffs/adb`).
#[derive(Debug, Clone)]
pub struct UsbFfsConfig {
    pub base_path: PathBuf,
}

impl Default for UsbFfsConfig {
    fn default() -> Self {
        Self {
            base_path: PathBuf::from("/dev/usb-ffs/adb"),
        }
    }
}

/// Build the complete v2 FunctionFS descriptor blob (FS + HS + SS + MS OS Compat ID `WINUSB`).
pub fn build_v2_descriptors() -> Vec<u8> {
    let intf_desc: [u8; 9] = [
        9,                     // bLength
        4,                     // USB_DT_INTERFACE
        0,                     // bInterfaceNumber
        0,                     // bAlternateSetting
        2,                     // bNumEndpoints
        USB_CLASS_VENDOR_SPEC, // 0xff
        ADB_SUBCLASS,          // 0x42
        ADB_PROTOCOL,          // 0x01
        1,                     // iInterface -> string index 1 ("ADB Interface")
    ];

    // Full-Speed (wMaxPacketSize = 64)
    let ep_out_fs: [u8; 7] = [7, 5, 0x01, 0x02, 0x40, 0x00, 0];
    let ep_in_fs: [u8; 7] = [7, 5, 0x82, 0x02, 0x40, 0x00, 0];

    // High-Speed (wMaxPacketSize = 512)
    let ep_out_hs: [u8; 7] = [7, 5, 0x01, 0x02, 0x00, 0x02, 0];
    let ep_in_hs: [u8; 7] = [7, 5, 0x82, 0x02, 0x00, 0x02, 0];

    // SuperSpeed (wMaxPacketSize = 1024 + 6-byte USB_DT_SS_ENDPOINT_COMP allowing 16-packet bursts)
    let ep_out_ss: [u8; 7] = [7, 5, 0x01, 0x02, 0x00, 0x04, 0];
    let ep_in_ss: [u8; 7] = [7, 5, 0x82, 0x02, 0x00, 0x04, 0];
    let ss_comp: [u8; 6] = [6, 0x30, 15, 0, 0, 0]; // bMaxBurst = 15 (16 packets)

    // MS OS 1.0 Extended Compat ID descriptor, in Linux FunctionFS UAPI layout
    // (`include/uapi/linux/usb/functionfs.h`, packed):
    //   struct usb_os_desc_header { u8 interface; le32 dwLength; le16 bcdVersion; le16 wIndex;
    //                               u8 bCount; u8 Reserved; }            -> 11 bytes
    //   struct usb_ext_compat_desc { u8 bFirstInterfaceNumber; u8 Reserved1;
    //                                u8 CompatibleID[8]; u8 SubCompatibleID[8]; u8 Reserved2[6]; } -> 24 bytes
    // `dwLength` MUST equal 11 + 24 = 35 (kernel `ffs_do_os_descs` rejects dwLength > remaining
    // with -EINVAL). `bcdVersion` is 0x0100 (the kernel warns about the legacy 0x0001 value:
    // "bcdVersion must be 0x0100, stored in Little Endian order").
    let mut os_desc = Vec::with_capacity(35);
    os_desc.push(0u8); // interface = 0
    os_desc.extend_from_slice(&35u32.to_le_bytes()); // dwLength = sizeof(header) + sizeof(compat)
    os_desc.extend_from_slice(&0x0100u16.to_le_bytes()); // bcdVersion = 1.00
    os_desc.extend_from_slice(&0x0004u16.to_le_bytes()); // wIndex = Extended Compat ID (4)
    os_desc.push(1u8); // bCount = 1
    os_desc.push(0u8); // Reserved = 0
    os_desc.push(0u8); // bFirstInterfaceNumber = 0
    os_desc.push(1u8); // Reserved1 = 1
    os_desc.extend_from_slice(b"WINUSB\0\0"); // CompatibleID[8]
    os_desc.extend_from_slice(&[0u8; 8]); // SubCompatibleID[8]
    os_desc.extend_from_slice(&[0u8; 6]); // Reserved2[6]
    debug_assert_eq!(os_desc.len(), 35);

    // NOTE: AOSP does NOT set FUNCTIONFS_ALL_CTRL_RECIP / FUNCTIONFS_CONFIG0_SETUP; setting them
    // would force userspace to answer every control SETUP on ep0 or stall enumeration.
    let flags = FUNCTIONFS_HAS_FS_DESC
        | FUNCTIONFS_HAS_HS_DESC
        | FUNCTIONFS_HAS_SS_DESC
        | FUNCTIONFS_HAS_MS_OS_DESC;

    let mut body = Vec::new();
    // Counts: fs_count(3), hs_count(3), ss_count(5), os_count(1)
    body.extend_from_slice(&3u32.to_le_bytes());
    body.extend_from_slice(&3u32.to_le_bytes());
    body.extend_from_slice(&5u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());

    // FS descriptors
    body.extend_from_slice(&intf_desc);
    body.extend_from_slice(&ep_out_fs);
    body.extend_from_slice(&ep_in_fs);

    // HS descriptors
    body.extend_from_slice(&intf_desc);
    body.extend_from_slice(&ep_out_hs);
    body.extend_from_slice(&ep_in_hs);

    // SS descriptors (intf + ep_out + comp + ep_in + comp)
    body.extend_from_slice(&intf_desc);
    body.extend_from_slice(&ep_out_ss);
    body.extend_from_slice(&ss_comp);
    body.extend_from_slice(&ep_in_ss);
    body.extend_from_slice(&ss_comp);

    // MS OS descriptors
    body.extend_from_slice(&os_desc);

    let total_len = (12 + body.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&FUNCTIONFS_DESCRIPTORS_MAGIC_V2.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Legacy FunctionFS v1 descriptors (`usb_functionfs_descs_head`: magic=1, length, fs_count,
/// hs_count; FS + HS only) for kernels without `FUNCTIONFS_DESCRIPTORS_MAGIC_V2` (< 3.15),
/// written by AOSP `open_functionfs` when the v2 write fails.
pub fn build_v1_descriptors() -> Vec<u8> {
    let intf_desc: [u8; 9] = [9, 4, 0, 0, 2, USB_CLASS_VENDOR_SPEC, ADB_SUBCLASS, ADB_PROTOCOL, 1];
    let ep_out_fs: [u8; 7] = [7, 5, 0x01, 0x02, 0x40, 0x00, 0];
    let ep_in_fs: [u8; 7] = [7, 5, 0x82, 0x02, 0x40, 0x00, 0];
    let ep_out_hs: [u8; 7] = [7, 5, 0x01, 0x02, 0x00, 0x02, 0];
    let ep_in_hs: [u8; 7] = [7, 5, 0x82, 0x02, 0x00, 0x02, 0];
    let mut body = Vec::new();
    for d in [&intf_desc[..], &ep_out_fs, &ep_in_fs, &intf_desc, &ep_out_hs, &ep_in_hs] {
        body.extend_from_slice(d);
    }
    let total_len = (16 + body.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&FUNCTIONFS_DESCRIPTORS_MAGIC.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes()); // fs_count
    out.extend_from_slice(&3u32.to_le_bytes()); // hs_count
    out.extend_from_slice(&body);
    out
}

/// Build the `FUNCTIONFS_STRINGS` descriptor (`en-US` 0x0409 -> `"ADB Interface\0"`).
pub fn build_strings_descriptor() -> Vec<u8> {
    let iface_str = b"ADB Interface\0";
    // struct usb_functionfs_strings_head: magic(4) + length(4) + str_count(4) + lang_count(4) = 16
    // followed by lang_code(u16 LE = 0x0409) + NUL-terminated string(s)
    let total_len = (16 + 2 + iface_str.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&FUNCTIONFS_STRINGS_MAGIC.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // str_count = 1
    out.extend_from_slice(&1u32.to_le_bytes()); // lang_count = 1
    out.extend_from_slice(&0x0409u16.to_le_bytes()); // en-US
    out.extend_from_slice(iface_str);
    out
}

/// Linux FunctionFS descriptor, `ep0` event loop, and `ep1`/`ep2` transport manager.
pub struct UsbFfsManager {
    config: UsbFfsConfig,
}

impl UsbFfsManager {
    pub fn new(config: UsbFfsConfig) -> Self {
        Self { config }
    }

    pub fn is_available(&self) -> bool {
        self.config.base_path.join("ep0").exists()
    }

    /// Write the USB FunctionFS descriptors (v2 FS/HS/SS/MS-OS, falling back to v1 FS/HS like
    /// AOSP `open_functionfs`) AND `FUNCTIONFS_STRINGS` to `ep0`.
    ///
    /// The writes are plain synchronous `write(2)` calls: `tokio::fs::File` acknowledges a write
    /// as soon as it is buffered and reports the kernel's verdict only on the *next* operation,
    /// so a rejected v2 blob would surface as a failed strings write and the v1 fallback would
    /// never run (seen on a 3.4 kernel: endless `EINVAL` and a wedged gadget).
    pub async fn init_ep0(&self) -> std::io::Result<File> {
        let ep0_path = self.config.base_path.join("ep0");
        let path = ep0_path.clone();
        let (std_file, desc_len, strings_len) =
            tokio::task::spawn_blocking(move || -> std::io::Result<_> {
                let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&path)?;
                fn write_once(f: &mut std::fs::File, buf: &[u8]) -> std::io::Result<()> {
                    use std::io::Write;
                    let n = f.write(buf)?;
                    if n != buf.len() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            format!("short FunctionFS ep0 write ({n} of {})", buf.len()),
                        ));
                    }
                    Ok(())
                }
                let mut desc = build_v2_descriptors();
                if let Err(e) = write_once(&mut f, &desc) {
                    tracing::warn!(
                        "FunctionFS v2 descriptors rejected ({e}); switching to v1 format"
                    );
                    desc = build_v1_descriptors();
                    write_once(&mut f, &desc)?;
                }
                let strings = build_strings_descriptor();
                write_once(&mut f, &strings)?;
                Ok((f, desc.len(), strings.len()))
            })
            .await
            .map_err(std::io::Error::other)??;
        let file = File::from_std(std_file);
        info!(
            ?ep0_path,
            desc_bytes = desc_len,
            strings_bytes = strings_len,
            "USB FunctionFS ep0 descriptors + strings initialized"
        );
        // AOSP `open_functionfs`: "Signal only when writing the descriptors to ffs" — init's
        // `init.usb.configfs.rc` (and recovery's init.rc) bind the UDC on this property.
        if let Err(e) = crate::property::set_property("sys.usb.ffs.ready", "1").await {
            tracing::warn!("failed to set sys.usb.ffs.ready=1: {e}");
        }
        Ok(file)
    }

    /// Read the next 12-byte kernel `usb_functionfs_event` from `ep0`.
    pub async fn read_ep0_event(ep0: &mut File) -> std::io::Result<Option<UsbFfsEvent>> {
        let mut buf = [0u8; UsbFfsEvent::ENCODED_SIZE];
        ep0.read_exact(&mut buf).await?;
        Ok(UsbFfsEvent::decode(&buf))
    }

    /// Complete a vendor/class control `SETUP` on `ep0` like AOSP `usb.cpp`: device-to-host
    /// requests are acked with a zero-length write, host-to-device data (`wLength` bytes) is read.
    /// Raw syscalls are used because `tokio::fs::File` skips zero-length I/O entirely.
    pub async fn ack_ep0_setup(ep0: &mut File, setup_packet: &[u8; 8]) {
        use std::os::fd::AsRawFd;
        let fd = ep0.as_raw_fd();
        let is_in = setup_packet[0] & 0x80 != 0;
        let w_length = u16::from_le_bytes([setup_packet[6], setup_packet[7]]) as usize;
        if is_in {
            // SAFETY: zero-length write on a valid fd.
            let rc = unsafe { libc::write(fd, [0u8; 0].as_ptr().cast(), 0) };
            if rc != 0 {
                tracing::warn!("ep0: failed to ack IN control request: {}", std::io::Error::last_os_error());
            }
        } else {
            let mut buf = vec![0u8; w_length + 1];
            // SAFETY: buffer is valid for `buf.len()` bytes.
            let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if rc != w_length as isize {
                tracing::warn!(rc, w_length, "ep0: short control request data read");
            }
        }
    }

    pub fn open_bulk_transport(
        &self,
    ) -> std::io::Result<(adb_transport::UsbFfsReader, adb_transport::UsbFfsWriter)> {
        let ep1 = std::fs::OpenOptions::new()
            .read(true)
            .open(self.config.base_path.join("ep1"))?;
        let ep2 = std::fs::OpenOptions::new()
            .write(true)
            .open(self.config.base_path.join("ep2"))?;
        debug!(base = ?self.config.base_path, "opened USB FunctionFS ep1/ep2 bulk endpoints");
        Ok(adb_transport::from_ffs_endpoints(ep1, ep2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_descriptor_layout_matches_aosp() {
        let d = build_v1_descriptors();
        assert_eq!(d.len(), 16 + 2 * (9 + 7 + 7));
        assert_eq!(u32::from_le_bytes(d[0..4].try_into().unwrap()), FUNCTIONFS_DESCRIPTORS_MAGIC);
        assert_eq!(u32::from_le_bytes(d[4..8].try_into().unwrap()) as usize, d.len());
        assert_eq!(&d[8..16], &[3, 0, 0, 0, 3, 0, 0, 0]);
    }
}
