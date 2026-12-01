//! Full-duplex Linux USB FunctionFS (`ep1` Bulk OUT / `ep2` Bulk IN) `PacketReader` & `PacketWriter`.
//!
//! Hardware-accurate for real Android/Linux `f_fs.c` & `dwc3` UDC controllers:
//! - Detects real Linux FunctionFS reliably via `fstatfs(fd)` (`FUNCTIONFS_MAGIC = 0x0a647361`),
//!   eliminating the startup race where `FUNCTIONFS_ENDPOINT_DESC` returns `-ENODEV` before
//!   `FFS_ACTIVE`.
//! - Uses pure-Rust Linux AIO (`io_setup` / `io_submit` / `io_cancel` / `io_getevents` + `eventfd`,
//!   matching upstream AOSP `daemon/usb_ffs.cpp`) on real FunctionFS endpoints, because Linux
//!   `f_fs.c` has `file_operations.poll = NULL`. Pending `ep1`/`ep2` requests are cancelled and
//!   reaped deterministically on drop so `UNBIND` never hits `-EBUSY` and stale threads never
//!   steal packets across sessions.
//! - Retains a `poll(2)` loop for non-FunctionFS test pipes/sockets.
//! - Enforces negotiated `max_payload` and bounds consecutive USB ZLPs against spin DoS.

use std::fs::File;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use adb_proto::{HEADER_SIZE, MAX_PAYLOAD, MAX_PAYLOAD_LIMIT, Packet, PacketHeader};
use bytes::BytesMut;
use tokio::sync::{mpsc, oneshot};

use crate::error::{Result, TransportError};

/// Safe per-transfer chunk size for Linux `f_fs.c` `ep1`/`ep2` I/O (16 KiB, matching AOSP).
const USB_FFS_BULK_SIZE: usize = 16 * 1024;

/// Maximum consecutive 0-byte USB ZLPs on `ep1` before treating the endpoint as hostile/broken.
const MAX_CONSECUTIVE_ZLPS: usize = 4;

/// Bounded packet channel depths to prevent 64–128 MiB buffering under stalled hosts/daemons.
const RX_CHANNEL_CAP: usize = 16;
const TX_CHANNEL_CAP: usize = 16;

/// Linux UAPI `FUNCTIONFS_ENDPOINT_DESC = _IOR('g', 130, struct usb_endpoint_descriptor)`.
#[cfg(unix)]
const FUNCTIONFS_ENDPOINT_DESC: libc::c_ulong = 0x8009_6782;
#[cfg(unix)]
const USB_ENDPOINT_DESCRIPTOR_SIZE: usize = 9;

/// Detect whether `fd` resides on a real Linux `functionfs` mount (`FUNCTIONFS_MAGIC = 0x0a647361`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_functionfs_fd(fd: libc::c_int) -> bool {
    const FUNCTIONFS_MAGIC: u64 = 0x0a64_7361;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatfs(fd, &mut st) };
    rc == 0 && (st.f_type as u64) == FUNCTIONFS_MAGIC
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn is_functionfs_fd(_fd: libc::c_int) -> bool {
    false
}

/// Query negotiated USB `wMaxPacketSize` on a FunctionFS endpoint fd.
/// Returns `Some(mps)` when the gadget is in `FFS_ACTIVE`, or `None` if not yet active / non-FFS.
#[cfg(unix)]
fn query_ffs_endpoint_mps(fd: libc::c_int) -> Option<usize> {
    let mut desc = [0u8; USB_ENDPOINT_DESCRIPTOR_SIZE];
    let rc = unsafe { libc::ioctl(fd, FUNCTIONFS_ENDPOINT_DESC as _, desc.as_mut_ptr()) };
    if rc == 0 {
        let mps = (u16::from_le_bytes([desc[4], desc[5]]) & 0x07ff) as usize;
        if mps > 0 { Some(mps) } else { None }
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_aio {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    pub const IOCB_CMD_PREAD: u16 = 0;
    pub const IOCB_CMD_PWRITE: u16 = 1;
    const IOCB_FLAG_RESFD: u32 = 1 << 0;

    /// Exact ABI layout of Linux `<linux/aio_abi.h>` `struct iocb` (64 bytes, little-endian).
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct IoCb {
        aio_data: u64,
        aio_key: u32,
        aio_rw_flags: i32,
        aio_lio_opcode: u16,
        aio_reqprio: i16,
        aio_fildes: u32,
        aio_buf: u64,
        aio_nbytes: u64,
        aio_offset: i64,
        aio_reserved2: u64,
        aio_flags: u32,
        aio_resfd: u32,
    }

    /// Exact ABI layout of Linux `<linux/aio_abi.h>` `struct io_event` (32 bytes).
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct IoEvent {
        data: u64,
        obj: u64,
        res: i64,
        res2: i64,
    }

    #[cfg(target_endian = "little")]
    const _: () = {
        assert!(std::mem::size_of::<IoCb>() == 64);
        assert!(std::mem::size_of::<IoEvent>() == 32);
    };

    /// Kernel legacy `timespec` expected by `SYS_io_getevents` across both 32-bit and 64-bit Linux.
    #[repr(C)]
    struct KernelTimespec {
        tv_sec: libc::c_long,
        tv_nsec: libc::c_long,
    }

    pub enum AioOutcome {
        Completed(usize),
        Cancelled,
        Error(io::Error),
    }

    /// Single-slot pure-Rust Linux AIO context paired with an `eventfd` for cancellable `poll(2)`.
    pub struct AioSlot {
        ctx: libc::c_ulong,
        efd: OwnedFd,
    }

    impl AioSlot {
        pub fn new() -> io::Result<Self> {
            let mut ctx: libc::c_ulong = 0;
            let rc = unsafe { libc::syscall(libc::SYS_io_setup, 1 as libc::c_uint, &mut ctx) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let efd_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if efd_raw < 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    let _ = libc::syscall(libc::SYS_io_destroy, ctx);
                }
                return Err(err);
            }
            let efd = unsafe { OwnedFd::from_raw_fd(efd_raw) };
            Ok(Self { ctx, efd })
        }

        /// Submit a single `PREAD` or `PWRITE` on `fd`, wait in `poll([efd, cancel_rd])`, and
        /// deterministically cancel & reap the IOCB before returning if `cancel_rd` signals.
        pub fn submit_and_wait(
            &mut self,
            opcode: u16,
            fd: RawFd,
            buf_ptr: *const u8,
            len: usize,
            cancel_rd: RawFd,
        ) -> AioOutcome {
            if self.ctx == 0 {
                return AioOutcome::Cancelled;
            }
            // Drain any stale eventfd counter from a prior operation.
            let mut drain_cnt: u64 = 0;
            unsafe {
                let _ = libc::read(
                    self.efd.as_raw_fd(),
                    (&mut drain_cnt as *mut u64).cast(),
                    std::mem::size_of::<u64>(),
                );
            }

            let mut cb = IoCb {
                aio_lio_opcode: opcode,
                aio_fildes: fd as u32,
                aio_buf: buf_ptr as usize as u64,
                aio_nbytes: len as u64,
                aio_offset: 0,
                aio_flags: IOCB_FLAG_RESFD,
                aio_resfd: self.efd.as_raw_fd() as u32,
                ..IoCb::default()
            };
            let mut cb_ptr: *mut IoCb = &mut cb;
            let sub_rc = unsafe {
                libc::syscall(
                    libc::SYS_io_submit,
                    self.ctx,
                    1 as libc::c_long,
                    &mut cb_ptr as *mut *mut IoCb,
                )
            };
            if sub_rc < 1 {
                return AioOutcome::Error(io::Error::last_os_error());
            }

            // Wait for either AIO completion or cancellation signal.
            loop {
                let mut pfds = [
                    libc::pollfd {
                        fd: self.efd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: cancel_rd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let prc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                if prc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    self.cancel_and_reap(&mut cb);
                    return AioOutcome::Error(err);
                }

                if (pfds[1].revents
                    & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                    != 0
                {
                    self.cancel_and_reap(&mut cb);
                    return AioOutcome::Cancelled;
                }

                if (pfds[0].revents & libc::POLLIN) != 0 {
                    let mut cnt: u64 = 0;
                    unsafe {
                        let _ = libc::read(
                            self.efd.as_raw_fd(),
                            (&mut cnt as *mut u64).cast(),
                            std::mem::size_of::<u64>(),
                        );
                    }
                    let mut ev = IoEvent::default();
                    loop {
                        let grc = unsafe {
                            libc::syscall(
                                libc::SYS_io_getevents,
                                self.ctx,
                                1 as libc::c_long,
                                1 as libc::c_long,
                                &mut ev as *mut IoEvent,
                                std::ptr::null::<KernelTimespec>(),
                            )
                        };
                        if grc == 1 {
                            return if ev.res >= 0 {
                                AioOutcome::Completed(ev.res as usize)
                            } else {
                                AioOutcome::Error(io::Error::from_raw_os_error((-ev.res) as i32))
                            };
                        }
                        if grc < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            return AioOutcome::Error(err);
                        }
                    }
                }
            }
        }

        /// Cancel an in-flight IOCB and reap its completion event so the kernel releases `aio_buf`
        /// before the caller drops the buffer.
        fn cancel_and_reap(&mut self, cb: &mut IoCb) {
            if self.ctx == 0 {
                return;
            }
            let mut ev = IoEvent::default();
            let crc = unsafe {
                libc::syscall(
                    libc::SYS_io_cancel,
                    self.ctx,
                    cb as *mut IoCb,
                    &mut ev as *mut IoEvent,
                )
            };
            if crc == 0 {
                return;
            }
            // Linux `f_fs.c` `ffs_aio_cancel` commonly returns `-EINPROGRESS` (or `-EAGAIN` if
            // completion raced cancellation). Reap synchronously with a bounded timeout.
            let mut reaped = false;
            for _ in 0..4 {
                let mut ts = KernelTimespec {
                    tv_sec: 0,
                    tv_nsec: 500_000_000,
                };
                let grc = unsafe {
                    libc::syscall(
                        libc::SYS_io_getevents,
                        self.ctx,
                        1 as libc::c_long,
                        1 as libc::c_long,
                        &mut ev as *mut IoEvent,
                        &mut ts as *mut KernelTimespec,
                    )
                };
                if grc == 1 {
                    reaped = true;
                    break;
                }
                if grc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted {
                        break;
                    }
                }
            }
            // If `io_getevents` timed out or failed before reaping the cancelled IOCB, destroy the
            // AIO context synchronously now (`kill_ioctx` blocks until the kernel releases `aio_buf`).
            if !reaped {
                let ctx = self.ctx;
                self.ctx = 0;
                unsafe {
                    let _ = libc::syscall(libc::SYS_io_destroy, ctx);
                }
            }
        }
    }

    impl Drop for AioSlot {
        fn drop(&mut self) {
            if self.ctx != 0 {
                unsafe {
                    let _ = libc::syscall(libc::SYS_io_destroy, self.ctx);
                }
                self.ctx = 0;
            }
        }
    }
}

/// Reads ADB packets from Linux USB FunctionFS Bulk OUT endpoint (`ep1`).
pub struct UsbFfsReader {
    rx: mpsc::Receiver<io::Result<Packet>>,
    max_payload: Arc<AtomicUsize>,
    #[cfg(unix)]
    cancel_wr: Option<std::os::fd::OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}

enum FfsWriteCmd {
    Packet(Packet),
    Flush(oneshot::Sender<io::Result<()>>),
}

/// Writes ADB packets to Linux USB FunctionFS Bulk IN endpoint (`ep2`).
pub struct UsbFfsWriter {
    tx: Option<mpsc::Sender<FfsWriteCmd>>,
    failed: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    #[cfg(unix)]
    cancel_wr: Option<std::os::fd::OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
fn make_cancel_pipe() -> io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut fds = [0 as libc::c_int; 2];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

impl UsbFfsReader {
    /// Fallible constructor returning `io::Result` (never panics on thread/pipe exhaustion).
    pub fn try_from_file(ep1_out: File) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel(RX_CHANNEL_CAP);
        let max_payload = Arc::new(AtomicUsize::new(MAX_PAYLOAD as usize));
        let max_payload_bg = max_payload.clone();

        #[cfg(unix)]
        let (cancel_rd, cancel_wr) = make_cancel_pipe()?;

        let thread = std::thread::Builder::new()
            .name("adbd-ffs-rx".into())
            .spawn(move || {
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let ep_fd = ep1_out.as_raw_fd();
                    let is_real_ffs = is_functionfs_fd(ep_fd);
                    let mut mps = query_ffs_endpoint_mps(ep_fd).unwrap_or(1024);
                    let mut mps_known = !is_real_ffs || query_ffs_endpoint_mps(ep_fd).is_some();
                    // Read in multiples of `wMaxPacketSize` (16 KiB aligned) as required by `dwc3`.
                    let mut read_len = ((USB_FFS_BULK_SIZE / mps.max(64)).max(1)) * mps.max(64);
                    let mut raw_buf = vec![0u8; read_len];
                    let mut carry = BytesMut::with_capacity(read_len * 2);
                    let mut pending_header: Option<PacketHeader> = None;
                    let mut consecutive_zlps = 0usize;

                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    let mut aio = if is_real_ffs {
                        linux_aio::AioSlot::new().ok()
                    } else {
                        None
                    };

                    loop {
                        // First drain any complete packet already buffered in `carry`.
                        loop {
                            if pending_header.is_none() {
                                if carry.len() < HEADER_SIZE {
                                    break;
                                }
                                let hdr_bytes = carry.split_to(HEADER_SIZE);
                                let raw_hdr: [u8; HEADER_SIZE] =
                                    hdr_bytes[..HEADER_SIZE].try_into().unwrap();
                                match PacketHeader::decode(&raw_hdr) {
                                    Ok(h) => {
                                        let limit = max_payload_bg.load(Ordering::Acquire);
                                        if (h.data_length as usize) > limit {
                                            let _ = tx.blocking_send(Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                format!(
                                                    "USB FunctionFS payload {} exceeds max_payload {}",
                                                    h.data_length, limit
                                                ),
                                            )));
                                            return;
                                        }
                                        pending_header = Some(h);
                                    }
                                    Err(e) => {
                                        let _ = tx.blocking_send(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                        return;
                                    }
                                }
                            }
                            if let Some(hdr) = pending_header {
                                let need = hdr.data_length as usize;
                                if carry.len() < need {
                                    break;
                                }
                                let payload = if need == 0 {
                                    bytes::Bytes::new()
                                } else {
                                    carry.split_to(need).freeze()
                                };
                                pending_header = None;
                                if tx
                                    .blocking_send(Ok(Packet {
                                        header: hdr,
                                        payload,
                                    }))
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }

                        // Refresh negotiated MPS once the gadget reaches FFS_ACTIVE.
                        if is_real_ffs && !mps_known && let Some(m) = query_ffs_endpoint_mps(ep_fd) {
                            mps = m;
                            mps_known = true;
                            read_len = ((USB_FFS_BULK_SIZE / mps.max(64)).max(1)) * mps.max(64);
                            raw_buf.resize(read_len, 0);
                        }

                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        let read_res: Option<io::Result<usize>> = if let Some(ref mut slot) = aio {
                            match slot.submit_and_wait(
                                linux_aio::IOCB_CMD_PREAD,
                                ep_fd,
                                raw_buf.as_ptr(),
                                raw_buf.len(),
                                cancel_rd.as_raw_fd(),
                            ) {
                                linux_aio::AioOutcome::Completed(n) => Some(Ok(n)),
                                linux_aio::AioOutcome::Cancelled => None,
                                linux_aio::AioOutcome::Error(e) => Some(Err(e)),
                            }
                        } else {
                            // Non-FFS pipe/socket (or AIO unavailable): poll([ep_fd, cancel_rd]).
                            let mut pfds = [
                                libc::pollfd {
                                    fd: ep_fd,
                                    events: libc::POLLIN,
                                    revents: 0,
                                },
                                libc::pollfd {
                                    fd: cancel_rd.as_raw_fd(),
                                    events: libc::POLLIN,
                                    revents: 0,
                                },
                            ];
                            let prc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                            if prc < 0 {
                                let err = io::Error::last_os_error();
                                if err.kind() == io::ErrorKind::Interrupted {
                                    continue;
                                }
                                Some(Err(err))
                            } else if (pfds[1].revents
                                & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                                != 0
                            {
                                None
                            } else if (pfds[0].revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                                Some(Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "USB FunctionFS ep1 error",
                                )))
                            } else {
                                let n = unsafe {
                                    libc::read(
                                        ep_fd,
                                        raw_buf.as_mut_ptr().cast::<libc::c_void>(),
                                        raw_buf.len(),
                                    )
                                };
                                if n < 0 {
                                    let err = io::Error::last_os_error();
                                    if err.kind() == io::ErrorKind::Interrupted {
                                        continue;
                                    }
                                    Some(Err(err))
                                } else {
                                    Some(Ok(n as usize))
                                }
                            }
                        };

                        #[cfg(not(any(target_os = "linux", target_os = "android")))]
                        let read_res: Option<io::Result<usize>> = {
                            let mut pfds = [
                                libc::pollfd {
                                    fd: ep_fd,
                                    events: libc::POLLIN,
                                    revents: 0,
                                },
                                libc::pollfd {
                                    fd: cancel_rd.as_raw_fd(),
                                    events: libc::POLLIN,
                                    revents: 0,
                                },
                            ];
                            let prc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                            if prc < 0 {
                                let err = io::Error::last_os_error();
                                if err.kind() == io::ErrorKind::Interrupted {
                                    continue;
                                }
                                Some(Err(err))
                            } else if (pfds[1].revents
                                & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                                != 0
                            {
                                None
                            } else {
                                let n = unsafe {
                                    libc::read(
                                        ep_fd,
                                        raw_buf.as_mut_ptr().cast::<libc::c_void>(),
                                        raw_buf.len(),
                                    )
                                };
                                if n < 0 {
                                    let err = io::Error::last_os_error();
                                    if err.kind() == io::ErrorKind::Interrupted {
                                        continue;
                                    }
                                    Some(Err(err))
                                } else {
                                    Some(Ok(n as usize))
                                }
                            }
                        };

                        match read_res {
                            None => break, // Cancelled via cancel_wr drop.
                            Some(Err(err)) => {
                                let _ = tx.blocking_send(Err(err));
                                break;
                            }
                            Some(Ok(0)) => {
                                if is_real_ffs {
                                    // On Linux FunctionFS `ep1`, a 0-byte read is a USB ZLP
                                    // boundary after an MPS-aligned payload — NOT EOF — but cap
                                    // consecutive ZLPs to defeat 100% CPU spin floods.
                                    consecutive_zlps += 1;
                                    if consecutive_zlps > MAX_CONSECUTIVE_ZLPS {
                                        let _ = tx.blocking_send(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "excessive consecutive USB ZLPs on FunctionFS ep1",
                                        )));
                                        break;
                                    }
                                    continue;
                                } else {
                                    let _ = tx.blocking_send(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "USB FunctionFS ep1 EOF",
                                    )));
                                    break;
                                }
                            }
                            Some(Ok(n)) => {
                                consecutive_zlps = 0;
                                carry.extend_from_slice(&raw_buf[..n]);
                            }
                        }
                    }
                    drop(ep1_out);
                }
            })?;

        Ok(Self {
            rx,
            max_payload,
            #[cfg(unix)]
            cancel_wr: Some(cancel_wr),
            thread: Some(thread),
        })
    }

    pub fn from_file(ep1_out: File) -> Self {
        Self::try_from_file(ep1_out).expect("failed to initialize UsbFfsReader")
    }

    pub fn set_max_payload(&mut self, max_payload: usize) {
        self.max_payload
            .store(max_payload.min(MAX_PAYLOAD_LIMIT), Ordering::Release);
    }

    pub async fn read_packet(&mut self) -> Result<Packet> {
        match self.rx.recv().await {
            Some(Ok(pkt)) => Ok(pkt),
            Some(Err(e)) => Err(TransportError::Io(e)),
            None => Err(TransportError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "USB FunctionFS ep1 closed",
            ))),
        }
    }
}

impl Drop for UsbFfsReader {
    fn drop(&mut self) {
        #[cfg(unix)]
        drop(self.cancel_wr.take());
        self.rx.close();
        // Drain any buffered items so a worker parked in `tx.blocking_send()` releases immediately.
        while self.rx.try_recv().is_ok() {}
        // Both Linux AIO (real FunctionFS) and poll(2) (pipes) wake deterministically on
        // `cancel_wr` close, so joining guarantees `ep1_out` is closed before `UNBIND` re-opens `ep0`.
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl UsbFfsWriter {
    /// Fallible constructor returning `io::Result` (never panics on thread/pipe exhaustion).
    pub fn try_from_file(ep2_in: File) -> io::Result<Self> {
        let (tx, mut rx) = mpsc::channel::<FfsWriteCmd>(TX_CHANNEL_CAP);
        let failed = Arc::new(AtomicBool::new(false));
        let failed_bg = failed.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_bg = cancelled.clone();

        #[cfg(unix)]
        let (cancel_rd, cancel_wr) = make_cancel_pipe()?;

        let thread = std::thread::Builder::new()
            .name("adbd-ffs-tx".into())
            .spawn(move || {
                #[cfg(unix)]
                let (ep_fd, is_real_ffs) = {
                    use std::os::fd::AsRawFd;
                    let fd = ep2_in.as_raw_fd();
                    (fd, is_functionfs_fd(fd))
                };
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let mut aio = if is_real_ffs {
                    linux_aio::AioSlot::new().ok()
                } else {
                    None
                };

                let mut write_slice = |data: &[u8]| -> io::Result<()> {
                    if cancelled_bg.load(Ordering::Acquire) {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "USB FunctionFS ep2 cancelled",
                        ));
                    }
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if let Some(ref mut slot) = aio {
                        use std::os::fd::AsRawFd;
                        let mut off = 0usize;
                        while off < data.len() {
                            let rem = &data[off..];
                            match slot.submit_and_wait(
                                linux_aio::IOCB_CMD_PWRITE,
                                ep_fd,
                                rem.as_ptr(),
                                rem.len(),
                                cancel_rd.as_raw_fd(),
                            ) {
                                linux_aio::AioOutcome::Completed(0) => {
                                    return Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "USB FunctionFS ep2 AIO wrote 0 bytes",
                                    ));
                                }
                                linux_aio::AioOutcome::Completed(n) => off += n,
                                linux_aio::AioOutcome::Cancelled => {
                                    return Err(io::Error::new(
                                        io::ErrorKind::BrokenPipe,
                                        "USB FunctionFS ep2 cancelled",
                                    ));
                                }
                                linux_aio::AioOutcome::Error(e) => return Err(e),
                            }
                        }
                        return Ok(());
                    }
                    #[cfg(unix)]
                    {
                        use std::os::fd::AsRawFd;
                        let _ = is_real_ffs;
                        let mut off = 0usize;
                        while off < data.len() {
                            if cancelled_bg.load(Ordering::Acquire) {
                                return Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "USB FunctionFS ep2 cancelled",
                                ));
                            }
                            let mut pfds = [
                                libc::pollfd {
                                    fd: ep_fd,
                                    events: libc::POLLOUT,
                                    revents: 0,
                                },
                                libc::pollfd {
                                    fd: cancel_rd.as_raw_fd(),
                                    events: libc::POLLIN,
                                    revents: 0,
                                },
                            ];
                            let prc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                            if prc < 0 {
                                let err = io::Error::last_os_error();
                                if err.kind() == io::ErrorKind::Interrupted {
                                    continue;
                                }
                                return Err(err);
                            }
                            if (pfds[1].revents
                                & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                                != 0
                            {
                                return Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "USB FunctionFS ep2 cancelled",
                                ));
                            }
                            let rem = &data[off..];
                            let n = unsafe {
                                libc::write(
                                    ep_fd,
                                    rem.as_ptr().cast::<libc::c_void>(),
                                    rem.len(),
                                )
                            };
                            if n < 0 {
                                let err = io::Error::last_os_error();
                                if err.kind() == io::ErrorKind::Interrupted {
                                    continue;
                                }
                                return Err(err);
                            }
                            if n == 0 {
                                return Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "USB FunctionFS ep2 wrote 0 bytes",
                                ));
                            }
                            off += n as usize;
                        }
                        Ok(())
                    }
                };

                let mut last_err: Option<io::Error> = None;

                while let Some(cmd) = rx.blocking_recv() {
                    if cancelled_bg.load(Ordering::Acquire) {
                        // Discard all queued writes immediately on teardown instead of draining.
                        break;
                    }
                    match cmd {
                        FfsWriteCmd::Packet(pkt) => {
                            if last_err.is_some() {
                                continue;
                            }
                            let hdr = pkt.header.encode();
                            if let Err(e) = write_slice(&hdr) {
                                failed_bg.store(true, Ordering::Release);
                                last_err = Some(e);
                                continue;
                            }
                            if !pkt.payload.is_empty() {
                                // Chunk writes to `USB_FFS_BULK_SIZE` (16 KiB) to avoid Linux
                                // `f_fs.c` contiguous `kmalloc` `-ENOMEM` on 1 MiB payloads.
                                // No ZLP on Bulk IN (AOSP hosts read exact `data_length` bytes).
                                for chunk in pkt.payload.chunks(USB_FFS_BULK_SIZE) {
                                    if let Err(e) = write_slice(chunk) {
                                        failed_bg.store(true, Ordering::Release);
                                        last_err = Some(e);
                                        break;
                                    }
                                }
                            }
                        }
                        FfsWriteCmd::Flush(reply) => {
                            let res = if let Some(ref e) = last_err {
                                Err(io::Error::new(e.kind(), e.to_string()))
                            } else {
                                Ok(())
                            };
                            let _ = reply.send(res);
                        }
                    }
                }
                drop(ep2_in);
            })?;

        Ok(Self {
            tx: Some(tx),
            failed,
            cancelled,
            #[cfg(unix)]
            cancel_wr: Some(cancel_wr),
            thread: Some(thread),
        })
    }

    pub fn from_file(ep2_in: File) -> Self {
        Self::try_from_file(ep2_in).expect("failed to initialize UsbFfsWriter")
    }

    pub async fn write_packet(&mut self, packet: &Packet) -> Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "USB FunctionFS ep2 write failed",
            )));
        }
        let Some(ref tx) = self.tx else {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "USB FunctionFS ep2 closed",
            )));
        };
        tx.send(FfsWriteCmd::Packet(packet.clone()))
            .await
            .map_err(|_| {
                TransportError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "USB FunctionFS ep2 closed",
                ))
            })
    }

    pub async fn flush(&mut self) -> Result<()> {
        let Some(ref tx) = self.tx else {
            return Ok(());
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(FfsWriteCmd::Flush(reply_tx)).await.map_err(|_| {
            TransportError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "USB FunctionFS ep2 closed",
            ))
        })?;
        match reply_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(TransportError::Io(e)),
            Err(_) => Err(TransportError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "USB FunctionFS ep2 flush aborted",
            ))),
        }
    }
}

impl Drop for UsbFfsWriter {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        #[cfg(unix)]
        drop(self.cancel_wr.take());
        drop(self.tx.take());
        // With Linux AIO cancellation + immediate queued-write discard, joining guarantees `ep2_in`
        // is closed cleanly before `UNBIND` re-opens `ep0`.
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Fallible wrapper opening `(ep1_read, ep2_write)` into `(UsbFfsReader, UsbFfsWriter)`.
pub fn try_from_ffs_endpoints(
    ep1_out: File,
    ep2_in: File,
) -> io::Result<(UsbFfsReader, UsbFfsWriter)> {
    Ok((
        UsbFfsReader::try_from_file(ep1_out)?,
        UsbFfsWriter::try_from_file(ep2_in)?,
    ))
}

/// Wrap opened `(ep1_read, ep2_write)` FunctionFS files into a `(UsbFfsReader, UsbFfsWriter)` pair.
pub fn from_ffs_endpoints(ep1_out: File, ep2_in: File) -> (UsbFfsReader, UsbFfsWriter) {
    try_from_ffs_endpoints(ep1_out, ep2_in).expect("failed to initialize FunctionFS endpoints")
}
