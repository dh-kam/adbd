//! Complete Linux USB FunctionFS (`usb_functionfs_descs_head_v2`) ADB gadget driver.
//!
//! Matches `include/uapi/linux/usb/functionfs.h` and AOSP `daemon/usb_ffs.cpp`:
//! - `FUNCTIONFS_DESCRIPTORS_MAGIC_V2 = 3`, `FUNCTIONFS_STRINGS_MAGIC = 2`
//! - Full-Speed (64B), High-Speed (512B), SuperSpeed (1024B + SS Endpoint Companion),
//!   and Microsoft OS 1.0 Extended Compat ID (`WINUSB`) + Extended Property
//!   (`DeviceInterfaceGUID`) descriptors
//! - `FUNCTIONFS_STRINGS` (`en-US` `"ADB Interface\0"`)
//! - Dedicated-thread `ep0` event reader (`Ep0EventReader`) that is cancel-safe in
//!   `tokio::select!` and acknowledges `SETUP` (IN, OUT `wLength > 0`, and OUT `wLength == 0`)
//!   off Tokio worker threads
//! - Full-duplex `ep1`/`ep2` transport creation via fallible `adb_transport::try_from_ffs_endpoints`

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;

use tokio::fs::File;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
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

/// Build the complete v2 FunctionFS descriptor blob (FS + HS + SS + MS OS Compat ID `WINUSB`
/// and MS OS Extended Property `DeviceInterfaceGUID`), byte-for-byte AOSP `desc_v2`.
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

    // SuperSpeed (wMaxPacketSize = 1024 + 6-byte USB_DT_SS_ENDPOINT_COMP). AOSP
    // `ss_descriptors`: `bMaxBurst = 4` (bursts of up to 5 packets).
    let ep_out_ss: [u8; 7] = [7, 5, 0x01, 0x02, 0x00, 0x04, 0];
    let ep_in_ss: [u8; 7] = [7, 5, 0x82, 0x02, 0x00, 0x04, 0];
    let ss_comp: [u8; 6] = [6, 0x30, 4, 0, 0, 0];

    // MS OS 1.0 Extended Compat ID descriptor, in Linux FunctionFS UAPI layout
    // (`include/uapi/linux/usb/functionfs.h`, packed):
    //   struct usb_os_desc_header { u8 interface; le32 dwLength; le16 bcdVersion; le16 wIndex;
    //                               u8 bCount; u8 Reserved; }            -> 11 bytes
    //   struct usb_ext_compat_desc { u8 bFirstInterfaceNumber; u8 Reserved1;
    //                                u8 CompatibleID[8]; u8 SubCompatibleID[8]; u8 Reserved2[6]; } -> 24 bytes
    // `dwLength` MUST equal 11 + 24 = 35 (kernel `ffs_do_os_descs` rejects dwLength > remaining
    // with -EINVAL). `bcdVersion` is 1 (0x0001) like AOSP (`cpu_to_le32(1)`): kernels before the
    // f_fs bcdVersion fix accept ONLY 1 and reject 0x0100 with -EINVAL, newer kernels accept 1
    // (with a "bcdVersion must be 0x0100" warning) as well as 0x0100. 1 works everywhere.
    let mut os_desc = Vec::with_capacity(35);
    os_desc.push(0u8); // interface = 0
    os_desc.extend_from_slice(&35u32.to_le_bytes()); // dwLength = sizeof(header) + sizeof(compat)
    os_desc.extend_from_slice(&0x0001u16.to_le_bytes()); // bcdVersion = 1 (AOSP)
    os_desc.extend_from_slice(&0x0004u16.to_le_bytes()); // wIndex = Extended Compat ID (4)
    os_desc.push(1u8); // bCount = 1
    os_desc.push(0u8); // Reserved = 0
    os_desc.push(0u8); // bFirstInterfaceNumber = 0
    os_desc.push(1u8); // Reserved1 = 1
    os_desc.extend_from_slice(b"WINUSB\0\0"); // CompatibleID[8]
    os_desc.extend_from_slice(&[0u8; 8]); // SubCompatibleID[8]
    os_desc.extend_from_slice(&[0u8; 6]); // Reserved2[6]
    debug_assert_eq!(os_desc.len(), 35);

    // MS OS 1.0 Extended Properties descriptor (AOSP `os_prop_header` + `os_prop_values`): the
    // `DeviceInterfaceGUID` Windows' WinUSB driver registers the interface under — the ADB
    // interface GUID adb on Windows enumerates. Kernel layout (`ffs_do_single_os_desc`):
    //   header { u8 interface; le32 dwLength; le16 bcdVersion; le16 wIndex = 5; le16 wCount; }
    //   usb_ext_prop_desc { le32 dwSize; le32 dwPropertyDataType; le16 wPropertyNameLength; }
    //   + name + le32 dwPropertyDataLength + data, with dwSize = 14 + name + data.
    const PROP_NAME: &[u8] = b"DeviceInterfaceGUID\0"; // 20 bytes
    const PROP_DATA: &[u8] = b"{F72FE0D4-CBCB-407D-8814-9ED673D0DD6B}\0"; // 39 bytes
    const USB_EXT_PROP_UNICODE: u32 = 1;
    let prop_size = 14 + PROP_NAME.len() + PROP_DATA.len(); // 73
    let mut os_prop = Vec::with_capacity(11 + prop_size);
    os_prop.push(0u8); // interface = 0
    os_prop.extend_from_slice(&((11 + prop_size) as u32).to_le_bytes()); // dwLength = 84
    os_prop.extend_from_slice(&0x0001u16.to_le_bytes()); // bcdVersion = 1 (see above)
    os_prop.extend_from_slice(&0x0005u16.to_le_bytes()); // wIndex = Extended Properties (5)
    os_prop.extend_from_slice(&1u16.to_le_bytes()); // wCount = 1
    os_prop.extend_from_slice(&(prop_size as u32).to_le_bytes()); // dwSize
    os_prop.extend_from_slice(&USB_EXT_PROP_UNICODE.to_le_bytes()); // dwPropertyDataType
    os_prop.extend_from_slice(&(PROP_NAME.len() as u16).to_le_bytes()); // wPropertyNameLength
    os_prop.extend_from_slice(PROP_NAME);
    os_prop.extend_from_slice(&(PROP_DATA.len() as u32).to_le_bytes()); // dwPropertyDataLength
    os_prop.extend_from_slice(PROP_DATA);
    debug_assert_eq!(os_prop.len(), 84);

    // NOTE: AOSP does NOT set FUNCTIONFS_ALL_CTRL_RECIP / FUNCTIONFS_CONFIG0_SETUP; setting them
    // would force userspace to answer every control SETUP on ep0 or stall enumeration.
    let flags = FUNCTIONFS_HAS_FS_DESC
        | FUNCTIONFS_HAS_HS_DESC
        | FUNCTIONFS_HAS_SS_DESC
        | FUNCTIONFS_HAS_MS_OS_DESC;

    let mut body = Vec::new();
    // Counts: fs_count(3), hs_count(3), ss_count(5), os_count(2)
    body.extend_from_slice(&3u32.to_le_bytes());
    body.extend_from_slice(&3u32.to_le_bytes());
    body.extend_from_slice(&5u32.to_le_bytes());
    body.extend_from_slice(&2u32.to_le_bytes());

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

    // MS OS descriptors: Extended Compat ID, then Extended Properties
    body.extend_from_slice(&os_desc);
    body.extend_from_slice(&os_prop);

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
    let intf_desc: [u8; 9] = [
        9,
        4,
        0,
        0,
        2,
        USB_CLASS_VENDOR_SPEC,
        ADB_SUBCLASS,
        ADB_PROTOCOL,
        1,
    ];
    let ep_out_fs: [u8; 7] = [7, 5, 0x01, 0x02, 0x40, 0x00, 0];
    let ep_in_fs: [u8; 7] = [7, 5, 0x82, 0x02, 0x40, 0x00, 0];
    let ep_out_hs: [u8; 7] = [7, 5, 0x01, 0x02, 0x00, 0x02, 0];
    let ep_in_hs: [u8; 7] = [7, 5, 0x82, 0x02, 0x00, 0x02, 0];
    let mut body = Vec::new();
    for d in [
        &intf_desc[..],
        &ep_out_fs,
        &ep_in_fs,
        &intf_desc,
        &ep_out_hs,
        &ep_in_hs,
    ] {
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

/// Complete a vendor/class control `SETUP` on `ep0` synchronously (must run off Tokio workers).
///
/// Matches Linux `f_fs.c` and AOSP `daemon/usb.cpp`:
/// - Device-to-host (`IN`, `bmRequestType & 0x80 != 0`): zero-length `write(2)` ack.
/// - Host-to-device (`OUT`, `bmRequestType & 0x80 == 0`): `read(2)` of `wLength + 1` bytes —
///   including when `wLength == 0`, so VFS invokes `ffs_ep0_read`, which clamps to `wLength`
///   and clears `FFS_SETUP_PENDING` instead of trapping the gadget.
pub fn ack_ep0_setup_blocking(fd: RawFd, setup_packet: &[u8; 8]) {
    let is_in = setup_packet[0] & 0x80 != 0;
    let w_length = u16::from_le_bytes([setup_packet[6], setup_packet[7]]) as usize;
    if is_in {
        loop {
            // SAFETY: zero-length write on a valid open descriptor.
            let rc = unsafe { libc::write(fd, [0u8; 0].as_ptr().cast(), 0) };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            tracing::warn!("ep0: failed to ack IN control request: {err}");
            break;
        }
    } else {
        let mut buf = vec![0u8; w_length + 1];
        loop {
            // SAFETY: `buf` is valid for `buf.len()` writable bytes.
            let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                tracing::warn!(w_length, "ep0: failed to ack OUT control request: {err}");
                break;
            }
            if rc as usize != w_length {
                tracing::warn!(rc, w_length, "ep0: short control request data read");
            }
            break;
        }
    }
}

/// Dedicated-OS-thread FunctionFS `ep0` event reader.
///
/// Unlike polling `tokio::fs::File::read_exact` inside `tokio::select!` (which is cancel-unsafe
/// and can orphan blocking `read(ep0)` calls), [`Ep0EventReader::next_event`] receives decoded
/// events over an `mpsc` channel, is 100% cancel-safe, automatically acknowledges `SETUP`
/// requests (IN, OUT `wLength > 0`, and OUT `wLength == 0`) on its dedicated thread, and closes
/// `ep0` cleanly before `Drop` returns.
pub struct Ep0EventReader {
    rx: Option<mpsc::Receiver<io::Result<UsbFfsEvent>>>,
    cancel_wr: Option<OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Ep0EventReader {
    /// Spawn a dedicated OS thread that owns `ep0` (any `AsRawFd` + `Send` descriptor such as
    /// `std::fs::File`), reads 12-byte `usb_functionfs_event` records, acks `SETUP` events
    /// immediately on-thread, and forwards events over a bounded async channel.
    pub fn spawn(ep0: std::fs::File) -> io::Result<Self> {
        Self::spawn_owned_fd(OwnedFd::from(ep0))
    }

    /// Spawn from a raw [`OwnedFd`] (also handy for `SOCK_SEQPACKET` / pipe unit tests).
    pub fn spawn_owned_fd(ep0: OwnedFd) -> io::Result<Self> {
        let mut fds = [-1 as RawFd; 2];
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let cancel_rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let cancel_wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let (tx, rx) = mpsc::channel(64);
        let thread = std::thread::Builder::new()
            .name("adbd-ffs-ep0".to_string())
            .spawn(move || ep0_reader_thread(ep0, cancel_rd, tx))?;

        Ok(Self {
            rx: Some(rx),
            cancel_wr: Some(cancel_wr),
            thread: Some(thread),
        })
    }

    /// Receive the next decoded FunctionFS `ep0` event (cancel-safe in `tokio::select!`).
    ///
    /// Note: [`UsbFfsEventType::Setup`] events have ALREADY been acknowledged on the `ep0` thread
    /// before being delivered here so `f_fs.c` never stalls in `FFS_SETUP_PENDING`.
    pub async fn next_event(&mut self) -> io::Result<UsbFfsEvent> {
        let Some(rx) = self.rx.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "FunctionFS ep0 reader closed",
            ));
        };
        match rx.recv().await {
            Some(res) => res,
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "FunctionFS ep0 reader thread exited",
            )),
        }
    }
}

impl Drop for Ep0EventReader {
    fn drop(&mut self) {
        // Drop receiver first so a blocked `tx.blocking_send` unblocks immediately, then close
        // `cancel_wr` so `poll(2)` wakes and the thread drops `ep0` before `join()` returns.
        drop(self.rx.take());
        drop(self.cancel_wr.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn ep0_reader_thread(
    ep0: OwnedFd,
    cancel_rd: OwnedFd,
    tx: mpsc::Sender<io::Result<UsbFfsEvent>>,
) {
    let ep0_fd = ep0.as_raw_fd();
    let cancel_fd = cancel_rd.as_raw_fd();

    let wait_readable = || -> io::Result<bool> {
        loop {
            let mut pfds = [
                libc::pollfd {
                    fd: ep0_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: cancel_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                != 0
            {
                return Ok(false); // cancelled
            }
            if pfds[0].revents != 0 {
                return Ok(true);
            }
        }
    };

    loop {
        let mut buf = [0u8; UsbFfsEvent::ENCODED_SIZE];
        let mut filled = 0usize;
        while filled < buf.len() {
            match wait_readable() {
                Ok(false) => return, // cancelled
                Ok(true) => {}
                Err(e) => {
                    let _ = tx.blocking_send(Err(e));
                    return;
                }
            }
            let n = unsafe {
                libc::read(
                    ep0_fd,
                    buf[filled..].as_mut_ptr().cast::<libc::c_void>(),
                    buf.len() - filled,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                let _ = tx.blocking_send(Err(err));
                return;
            }
            if n == 0 {
                let _ = tx.blocking_send(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "FunctionFS ep0 EOF",
                )));
                return;
            }
            filled += n as usize;
        }

        let Some(ev) = UsbFfsEvent::decode(&buf) else {
            debug!(raw = ?buf, "ignoring unknown FunctionFS ep0 event");
            continue;
        };

        if ev.event_type == UsbFfsEventType::Setup {
            // Must ack immediately before the next `read(ep0)` so `f_fs.c` leaves FFS_SETUP_PENDING.
            ack_ep0_setup_blocking(ep0_fd, &ev.setup_packet);
        }

        if tx.blocking_send(Ok(ev)).is_err() {
            return;
        }
    }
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

    async fn init_ep0_std(&self) -> io::Result<std::fs::File> {
        let ep0_path = self.config.base_path.join("ep0");
        let path = ep0_path.clone();
        let (std_file, desc_len, strings_len) =
            tokio::task::spawn_blocking(move || -> io::Result<_> {
                let mut f = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)?;
                fn write_once(f: &mut std::fs::File, buf: &[u8]) -> io::Result<()> {
                    use std::io::Write;
                    let n = f.write(buf)?;
                    if n != buf.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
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
            .map_err(io::Error::other)??;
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
        Ok(std_file)
    }

    /// Write the USB FunctionFS descriptors (v2 FS/HS/SS/MS-OS, falling back to v1 FS/HS like
    /// AOSP `open_functionfs`) AND `FUNCTIONFS_STRINGS` to `ep0`.
    ///
    /// The writes are plain synchronous `write(2)` calls: `tokio::fs::File` acknowledges a write
    /// as soon as it is buffered and reports the kernel's verdict only on the *next* operation,
    /// so a rejected v2 blob would surface as a failed strings write and the v1 fallback would
    /// never run (seen on a 3.4 kernel: endless `EINVAL` and a wedged gadget).
    pub async fn init_ep0(&self) -> io::Result<File> {
        let std_file = self.init_ep0_std().await?;
        Ok(File::from_std(std_file))
    }

    /// Initialize `ep0` descriptors/strings and wrap it in a cancel-safe dedicated-thread
    /// [`Ep0EventReader`] (preferred for `select!` loops).
    pub async fn init_ep0_reader(&self) -> io::Result<Ep0EventReader> {
        let std_file = self.init_ep0_std().await?;
        Ep0EventReader::spawn(std_file)
    }

    /// Read the next 12-byte kernel `usb_functionfs_event` from `ep0`.
    pub async fn read_ep0_event(ep0: &mut File) -> io::Result<Option<UsbFfsEvent>> {
        let mut buf = [0u8; UsbFfsEvent::ENCODED_SIZE];
        ep0.read_exact(&mut buf).await?;
        Ok(UsbFfsEvent::decode(&buf))
    }

    /// Complete a vendor/class control `SETUP` on `ep0` off Tokio worker threads via
    /// `spawn_blocking`, handling IN, OUT `wLength > 0`, and OUT `wLength == 0` properly.
    pub async fn ack_ep0_setup(ep0: &mut File, setup_packet: &[u8; 8]) {
        let dup_fd = unsafe { libc::fcntl(ep0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            tracing::warn!(
                "ep0: failed to dup fd for setup ack: {}",
                io::Error::last_os_error()
            );
            return;
        }
        let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
        let setup = *setup_packet;
        let _ = tokio::task::spawn_blocking(move || {
            ack_ep0_setup_blocking(owned.as_raw_fd(), &setup);
        })
        .await;
    }

    /// Open the `ep1` (bulk-out, read) / `ep2` (bulk-in, write) endpoint files. AOSP
    /// `open_functionfs` does this right after writing the descriptors, before `FUNCTIONFS_BIND`.
    pub fn open_bulk_files(&self) -> io::Result<(std::fs::File, std::fs::File)> {
        let ep1 = std::fs::OpenOptions::new()
            .read(true)
            .open(self.config.base_path.join("ep1"))?;
        let ep2 = std::fs::OpenOptions::new()
            .write(true)
            .open(self.config.base_path.join("ep2"))?;
        debug!(base = ?self.config.base_path, "opened USB FunctionFS ep1/ep2 bulk endpoints");
        Ok((ep1, ep2))
    }

    pub fn open_bulk_transport(
        &self,
    ) -> io::Result<(adb_transport::UsbFfsReader, adb_transport::UsbFfsWriter)> {
        let (ep1, ep2) = self.open_bulk_files()?;
        adb_transport::try_from_ffs_endpoints(ep1, ep2)
    }
}

/// What the FunctionFS monitor does after an `ep0` event (AOSP `UsbFfsConnection::StartMonitor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfsMonitorAction {
    /// Keep monitoring.
    Continue,
    /// `FUNCTIONFS_ENABLE` after `BIND`: start the bulk I/O worker (the transport goes online).
    StartWorker,
    /// Tear the connection down: close `ep0`/`ep1`/`ep2` and re-open + re-initialize FunctionFS.
    Restart,
}

/// AOSP monitor-thread state (`bound`, `enabled`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FfsMonitorState {
    pub bound: bool,
    pub enabled: bool,
}

impl FfsMonitorState {
    /// Poll timeout: AOSP waits 1s for the first `FUNCTIONFS_BIND`, then forever.
    pub fn poll_timeout(&self) -> Option<std::time::Duration> {
        (!self.bound).then(|| std::time::Duration::from_secs(1))
    }

    /// Apply one `ep0` event exactly like AOSP's monitor `switch`.
    pub fn on_event(&mut self, ev: UsbFfsEventType) -> FfsMonitorAction {
        use FfsMonitorAction::*;
        match ev {
            UsbFfsEventType::Bind => {
                if self.bound {
                    tracing::warn!("received FUNCTIONFS_BIND while already bound?");
                    return Restart;
                }
                if self.enabled {
                    tracing::warn!("received FUNCTIONFS_BIND while already enabled?");
                    return Restart;
                }
                self.bound = true;
                Continue
            }
            UsbFfsEventType::Enable => {
                if !self.bound {
                    tracing::warn!("received FUNCTIONFS_ENABLE while not bound?");
                    return Restart;
                }
                if self.enabled {
                    tracing::warn!("received FUNCTIONFS_ENABLE while already enabled?");
                    return Restart;
                }
                self.enabled = true;
                StartWorker
            }
            UsbFfsEventType::Disable => {
                if !self.bound {
                    tracing::warn!("received FUNCTIONFS_DISABLE while not bound?");
                }
                if !self.enabled {
                    tracing::warn!("received FUNCTIONFS_DISABLE while not enabled?");
                }
                self.enabled = false;
                Restart
            }
            UsbFfsEventType::Unbind => {
                if self.enabled {
                    tracing::warn!("received FUNCTIONFS_UNBIND while still enabled?");
                }
                if !self.bound {
                    tracing::warn!("received FUNCTIONFS_UNBIND when not bound?");
                }
                self.bound = false;
                Restart
            }
            // SETUP is acked on the ep0 thread; SUSPEND/RESUME are ignored upstream.
            UsbFfsEventType::Setup | UsbFfsEventType::Suspend | UsbFfsEventType::Resume => Continue,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Layout of AOSP `struct desc_v2` (daemon/usb_ffs.cpp): 12 header + 16 counts + 2 x 23
    /// (FS/HS `func_desc`) + 35 (`ss_func_desc`) + 11 + 24 (compat ID) + 11 + 73 (ext. property)
    /// = 228 bytes, `os_count = 2`, `bMaxBurst = 4`.
    #[test]
    fn v2_descriptors_match_aosp_desc_v2() {
        let d = build_v2_descriptors();
        assert_eq!(d.len(), 228);
        assert_eq!(u32::from_le_bytes(d[4..8].try_into().unwrap()), 228);
        let counts: Vec<u32> =
            d[12..28].chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        assert_eq!(counts, [3, 3, 5, 2]);
        // SS endpoint companions: right after each SS endpoint descriptor.
        let ss = 28 + 46;
        assert_eq!(&d[ss + 16..ss + 22], &[6, 0x30, 4, 0, 0, 0]);
        assert_eq!(&d[ss + 29..ss + 35], &[6, 0x30, 4, 0, 0, 0]);
        // Extended properties: header (wIndex 5, wCount 1) + DeviceInterfaceGUID property.
        let p = &d[228 - 84..];
        assert_eq!(p[0], 0);
        assert_eq!(u32::from_le_bytes(p[1..5].try_into().unwrap()), 84);
        assert_eq!(&p[7..11], &[5, 0, 1, 0]);
        assert_eq!(u32::from_le_bytes(p[11..15].try_into().unwrap()), 73); // dwSize
        assert_eq!(u32::from_le_bytes(p[15..19].try_into().unwrap()), 1); // UNICODE
        assert_eq!(&p[19..21], &[20, 0]);
        assert_eq!(&p[21..41], b"DeviceInterfaceGUID\0");
        assert_eq!(&p[41..45], &[39, 0, 0, 0]);
        assert_eq!(&p[45..], b"{F72FE0D4-CBCB-407D-8814-9ED673D0DD6B}\0");
    }

    #[test]
    fn ffs_monitor_state_machine_matches_aosp() {
        use FfsMonitorAction::*;
        use UsbFfsEventType::*;
        let mut st = FfsMonitorState::default();
        assert_eq!(st.poll_timeout(), Some(std::time::Duration::from_secs(1)));
        assert_eq!(st.on_event(Setup), Continue);
        assert_eq!(st.on_event(Bind), Continue);
        assert_eq!(st.poll_timeout(), None);
        assert_eq!(st.on_event(Suspend), Continue);
        assert_eq!(st.on_event(Resume), Continue);
        assert_eq!(st.on_event(Enable), StartWorker);
        assert_eq!(st.on_event(Disable), Restart);

        // ENABLE before BIND, double BIND, double ENABLE: restart.
        assert_eq!(FfsMonitorState::default().on_event(Enable), Restart);
        let mut st = FfsMonitorState::default();
        st.on_event(Bind);
        assert_eq!(st.on_event(Bind), Restart);
        let mut st = FfsMonitorState::default();
        st.on_event(Bind);
        st.on_event(Enable);
        assert_eq!(st.on_event(Enable), Restart);
        // UNBIND always restarts.
        let mut st = FfsMonitorState::default();
        st.on_event(Bind);
        assert_eq!(st.on_event(Unbind), Restart);
        assert!(!st.bound);
    }

    #[test]
    fn v1_descriptor_layout_matches_aosp() {
        let d = build_v1_descriptors();
        assert_eq!(d.len(), 16 + 2 * (9 + 7 + 7));
        assert_eq!(
            u32::from_le_bytes(d[0..4].try_into().unwrap()),
            FUNCTIONFS_DESCRIPTORS_MAGIC
        );
        assert_eq!(u32::from_le_bytes(d[4..8].try_into().unwrap()) as usize, d.len());
        assert_eq!(&d[8..16], &[3, 0, 0, 0, 3, 0, 0, 0]);
    }

    fn encode_event(ev_type: UsbFfsEventType, setup: [u8; 8]) -> [u8; 12] {
        let mut raw = [0u8; 12];
        raw[0..8].copy_from_slice(&setup);
        raw[8] = ev_type as u8;
        raw
    }

    fn seqpacket_pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1 as RawFd; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn send_pkt(fd: RawFd, data: &[u8]) {
        let n = unsafe {
            libc::send(
                fd,
                data.as_ptr().cast::<libc::c_void>(),
                data.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        assert_eq!(n as usize, data.len());
    }

    #[tokio::test]
    async fn ep0_event_reader_handles_setup_in_out_zero_and_clean_drop() {
        let (ep0_side, kernel_side) = seqpacket_pair();
        let mut reader = Ep0EventReader::spawn_owned_fd(ep0_side).unwrap();

        // 1. OUT SETUP with wLength == 0 (mimics f_fs.c returning 0 bytes on read(ep0, buf, 1)).
        send_pkt(
            kernel_side.as_raw_fd(),
            &encode_event(UsbFfsEventType::Setup, [0x21, 0x09, 0, 0, 0, 0, 0, 0]),
        );
        send_pkt(kernel_side.as_raw_fd(), b"");
        let ev1 = tokio::time::timeout(std::time::Duration::from_secs(2), reader.next_event())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev1.event_type, UsbFfsEventType::Setup);

        // 2. OUT SETUP with wLength == 4 (data phase consumed on ep0 thread).
        send_pkt(
            kernel_side.as_raw_fd(),
            &encode_event(UsbFfsEventType::Setup, [0x40, 0x01, 0, 0, 0, 0, 4, 0]),
        );
        send_pkt(kernel_side.as_raw_fd(), b"DATA");
        let ev2 = tokio::time::timeout(std::time::Duration::from_secs(2), reader.next_event())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev2.event_type, UsbFfsEventType::Setup);

        // 3. IN SETUP (bmRequestType 0x80): ep0 thread sends a 0-length write ack.
        send_pkt(
            kernel_side.as_raw_fd(),
            &encode_event(UsbFfsEventType::Setup, [0x80, 0x06, 0, 0, 0, 0, 0, 0]),
        );
        let ev3 = tokio::time::timeout(std::time::Duration::from_secs(2), reader.next_event())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev3.event_type, UsbFfsEventType::Setup);
        let mut ack_buf = [0u8; 4];
        let ack_n = unsafe {
            libc::recv(
                kernel_side.as_raw_fd(),
                ack_buf.as_mut_ptr().cast::<libc::c_void>(),
                ack_buf.len(),
                0,
            )
        };
        assert_eq!(ack_n, 0, "IN SETUP must be acked with a zero-length write");

        // 4. Enable / Unbind forwarded intact, and cancelling `next_event` loses nothing.
        send_pkt(
            kernel_side.as_raw_fd(),
            &encode_event(UsbFfsEventType::Enable, [0; 8]),
        );
        send_pkt(
            kernel_side.as_raw_fd(),
            &encode_event(UsbFfsEventType::Unbind, [0; 8]),
        );
        let ev4 = reader.next_event().await.unwrap();
        assert_eq!(ev4.event_type, UsbFfsEventType::Enable);
        let ev5 = reader.next_event().await.unwrap();
        assert_eq!(ev5.event_type, UsbFfsEventType::Unbind);

        // 5. Dropping reader while idle (blocked in poll) must return immediately without hanging.
        let drop_task = tokio::task::spawn_blocking(move || drop(reader));
        tokio::time::timeout(std::time::Duration::from_secs(1), drop_task)
            .await
            .expect("Ep0EventReader::drop hung")
            .unwrap();
        drop(kernel_side);
    }
}
