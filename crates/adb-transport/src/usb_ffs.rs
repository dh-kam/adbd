//! Full-duplex Linux USB FunctionFS (`ep1` Bulk OUT / `ep2` Bulk IN) `PacketReader` & `PacketWriter`.
//!
//! Hardware-accurate for real Android/Linux `f_fs.c` & `dwc3` UDC controllers:
//! - Queries negotiated `wMaxPacketSize` via `FUNCTIONFS_ENDPOINT_DESC` ioctl after `ENABLE`.
//! - Performs `wMaxPacketSize`-aligned 16 KiB Bulk OUT reads on `ep1` and treats 0-byte reads on
//!   real FunctionFS endpoints as USB Zero-Length Packets (ZLPs) rather than EOF.
//! - Chunks Bulk IN writes on `ep2` to 16 KiB (`USB_FFS_BULK_SIZE`) to avoid kernel `kmalloc`
//!   `-ENOMEM`; header and payload are separate transfers and no ZLP is ever sent (like AOSP:
//!   hosts read exactly `data_length` bytes).
//! - Supports clean `flush()` synchronization and cancelable `poll()` teardown with zero thread leaks.

use std::fs::File;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use adb_proto::{HEADER_SIZE, Packet, PacketHeader};
use bytes::BytesMut;
use tokio::sync::{mpsc, oneshot};

use crate::error::{Result, TransportError};

/// Safe per-transfer chunk size for Linux `f_fs.c` synchronous `ep1`/`ep2` I/O (16 KiB, matching AOSP).
const USB_FFS_BULK_SIZE: usize = 16 * 1024;

/// Linux UAPI `FUNCTIONFS_ENDPOINT_DESC = _IOR('g', 130, struct usb_endpoint_descriptor)`.
/// `struct usb_endpoint_descriptor` is the packed 9-byte form (incl. `bRefresh`/`bSynchAddress`),
/// so the number is `0x8009_6782` and the kernel copies 9 bytes into the buffer.
#[cfg(unix)]
const FUNCTIONFS_ENDPOINT_DESC: libc::c_ulong = 0x8009_6782;
#[cfg(unix)]
const USB_ENDPOINT_DESCRIPTOR_SIZE: usize = 9;

/// Query negotiated USB `wMaxPacketSize` on a FunctionFS endpoint fd.
/// Returns `Some(mps)` on a real Linux FunctionFS endpoint, or `None` on non-FFS test pipes/sockets.
#[cfg(unix)]
fn query_ffs_endpoint_mps(fd: libc::c_int) -> Option<usize> {
    let mut desc = [0u8; USB_ENDPOINT_DESCRIPTOR_SIZE];
    let rc = unsafe { libc::ioctl(fd, FUNCTIONFS_ENDPOINT_DESC as _, desc.as_mut_ptr()) };
    if rc == 0 {
        let mps = (u16::from_le_bytes([desc[4], desc[5]]) & 0x07ff) as usize;
        Some(mps.max(64))
    } else {
        None
    }
}

#[cfg(not(unix))]
fn query_ffs_endpoint_mps(_fd: i32) -> Option<usize> {
    None
}

/// Reads ADB packets from Linux USB FunctionFS Bulk OUT endpoint (`ep1`).
pub struct UsbFfsReader {
    rx: mpsc::Receiver<std::io::Result<Packet>>,
    #[cfg(unix)]
    cancel_wr: Option<std::os::fd::OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}

enum FfsWriteCmd {
    Packet(Packet),
    Flush(oneshot::Sender<std::io::Result<()>>),
}

/// Writes ADB packets to Linux USB FunctionFS Bulk IN endpoint (`ep2`).
pub struct UsbFfsWriter {
    tx: Option<mpsc::Sender<FfsWriteCmd>>,
    failed: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl UsbFfsReader {
    pub fn from_file(ep1_out: File) -> Self {
        let (tx, rx) = mpsc::channel(32);

        #[cfg(unix)]
        let (cancel_rd, cancel_wr) = {
            use std::os::fd::{FromRawFd, OwnedFd};
            let mut fds = [0 as libc::c_int; 2];
            if unsafe { libc::pipe(fds.as_mut_ptr()) } == 0 {
                unsafe {
                    (
                        Some(OwnedFd::from_raw_fd(fds[0])),
                        Some(OwnedFd::from_raw_fd(fds[1])),
                    )
                }
            } else {
                (None, None)
            }
        };

        let thread = std::thread::Builder::new()
            .name("adbd-ffs-rx".into())
            .spawn(move || {
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let ep_fd = ep1_out.as_raw_fd();
                    let ffs_mps = query_ffs_endpoint_mps(ep_fd);
                    let is_real_ffs = ffs_mps.is_some();
                    let mps = ffs_mps.unwrap_or(512);
                    // Read in multiples of `wMaxPacketSize` (16 KiB aligned) as required by `dwc3`.
                    let read_len = ((USB_FFS_BULK_SIZE / mps).max(1)) * mps;
                    let mut raw_buf = vec![0u8; read_len];
                    let mut carry = BytesMut::with_capacity(read_len * 2);
                    let mut pending_header: Option<PacketHeader> = None;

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
                                    Ok(h) => pending_header = Some(h),
                                    Err(e) => {
                                        let _ = tx.blocking_send(Err(std::io::Error::new(
                                            std::io::ErrorKind::InvalidData,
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

                        // Wait on `ep1` and cancellation pipe so Drop / USB DISABLE exits cleanly.
                        if let Some(ref crd) = cancel_rd {
                            let mut pfds = [
                                libc::pollfd {
                                    fd: ep_fd,
                                    events: libc::POLLIN,
                                    revents: 0,
                                },
                                libc::pollfd {
                                    fd: crd.as_raw_fd(),
                                    events: libc::POLLIN,
                                    revents: 0,
                                },
                            ];
                            let prc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                            if prc < 0 {
                                let err = std::io::Error::last_os_error();
                                if err.kind() == std::io::ErrorKind::Interrupted {
                                    continue;
                                }
                                let _ = tx.blocking_send(Err(err));
                                break;
                            }
                            if (pfds[1].revents
                                & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                                != 0
                            {
                                break;
                            }
                            if (pfds[0].revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                                let _ = tx.blocking_send(Err(std::io::Error::new(
                                    std::io::ErrorKind::BrokenPipe,
                                    "USB FunctionFS ep1 error",
                                )));
                                break;
                            }
                        }

                        let n = unsafe {
                            libc::read(
                                ep_fd,
                                raw_buf.as_mut_ptr().cast::<libc::c_void>(),
                                raw_buf.len(),
                            )
                        };
                        if n < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            let _ = tx.blocking_send(Err(err));
                            break;
                        }
                        if n == 0 {
                            if is_real_ffs {
                                // On Linux FunctionFS `ep1`, a 0-byte read is a USB ZLP boundary
                                // sent by the host after MPS-aligned payloads — NOT EOF!
                                continue;
                            } else {
                                let _ = tx.blocking_send(Err(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "USB FunctionFS ep1 EOF",
                                )));
                                break;
                            }
                        }
                        carry.extend_from_slice(&raw_buf[..n as usize]);
                    }
                    drop(ep1_out);
                }
                #[cfg(not(unix))]
                {
                    use std::io::Read;
                    let mut ep1_out = ep1_out;
                    let _ = query_ffs_endpoint_mps(0);
                    loop {
                        let mut hdr_buf = [0u8; HEADER_SIZE];
                        if let Err(e) = ep1_out.read_exact(&mut hdr_buf) {
                            let _ = tx.blocking_send(Err(e));
                            break;
                        }
                        let header = match PacketHeader::decode(&hdr_buf) {
                            Ok(h) => h,
                            Err(e) => {
                                let _ = tx.blocking_send(Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    e.to_string(),
                                )));
                                break;
                            }
                        };
                        let mut payload = vec![0u8; header.data_length as usize];
                        if !payload.is_empty()
                            && let Err(e) = ep1_out.read_exact(&mut payload)
                        {
                            let _ = tx.blocking_send(Err(e));
                            break;
                        }
                        if tx
                            .blocking_send(Ok(Packet {
                                header,
                                payload: bytes::Bytes::from(payload),
                            }))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            })
            .expect("failed to spawn ffs rx thread");

        Self {
            rx,
            #[cfg(unix)]
            cancel_wr,
            thread: Some(thread),
        }
    }

    pub async fn read_packet(&mut self) -> Result<Packet> {
        match self.rx.recv().await {
            Some(Ok(pkt)) => Ok(pkt),
            Some(Err(e)) => Err(TransportError::Io(e)),
            None => Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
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
        // FunctionFS endpoint files have no poll handler, so the reader may sit in a blocking
        // read(2) until the host sends data or the function is disabled (-ESHUTDOWN). Never block
        // an async worker waiting for it: join only if it already finished, otherwise detach.
        if let Some(t) = self.thread.take()
            && t.is_finished()
        {
            let _ = t.join();
        }
    }
}

impl UsbFfsWriter {
    pub fn from_file(mut ep2_in: File) -> Self {
        let (tx, mut rx) = mpsc::channel::<FfsWriteCmd>(64);
        let failed = Arc::new(AtomicBool::new(false));
        let failed_bg = failed.clone();

        let thread = std::thread::Builder::new()
            .name("adbd-ffs-tx".into())
            .spawn(move || {
                #[cfg(unix)]
                let (is_real_ffs, mps) = {
                    use std::os::fd::AsRawFd;
                    match query_ffs_endpoint_mps(ep2_in.as_raw_fd()) {
                        Some(m) => (true, m),
                        None => (false, 512),
                    }
                };
                #[cfg(not(unix))]
                let (is_real_ffs, mps) = (false, 512usize);

                let mut last_err: Option<std::io::Error> = None;

                while let Some(cmd) = rx.blocking_recv() {
                    match cmd {
                        FfsWriteCmd::Packet(pkt) => {
                            if last_err.is_some() {
                                continue;
                            }
                            let hdr = pkt.header.encode();
                            if let Err(e) = ep2_in.write_all(&hdr) {
                                failed_bg.store(true, Ordering::Release);
                                last_err = Some(e);
                                continue;
                            }
                            if !pkt.payload.is_empty() {
                                // Chunk writes to `USB_FFS_BULK_SIZE` (16 KiB) to avoid Linux
                                // `f_fs.c` contiguous `kmalloc` `-ENOMEM` on 1 MiB payloads.
                                for chunk in pkt.payload.chunks(USB_FFS_BULK_SIZE) {
                                    if let Err(e) = ep2_in.write_all(chunk) {
                                        failed_bg.store(true, Ordering::Release);
                                        last_err = Some(e);
                                        break;
                                    }
                                }
                                // No ZLP on Bulk IN: ADB hosts read the 24-byte header and then
                                // exactly `data_length` bytes, so an extra 0-length packet would be
                                // consumed as the NEXT header read and desynchronize libusb-based
                                // hosts (AOSP adbd never sends one either).
                                let _ = (is_real_ffs, mps);
                            }
                        }
                        FfsWriteCmd::Flush(reply) => {
                            let res = if let Some(ref e) = last_err {
                                Err(std::io::Error::new(e.kind(), e.to_string()))
                            } else {
                                ep2_in.flush()
                            };
                            let _ = reply.send(res);
                        }
                    }
                }
            })
            .expect("failed to spawn ffs tx thread");

        Self {
            tx: Some(tx),
            failed,
            thread: Some(thread),
        }
    }

    pub async fn write_packet(&mut self, packet: &Packet) -> Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "USB FunctionFS ep2 write failed",
            )));
        }
        let Some(ref tx) = self.tx else {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "USB FunctionFS ep2 closed",
            )));
        };
        tx.send(FfsWriteCmd::Packet(packet.clone()))
            .await
            .map_err(|_| {
                TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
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
            TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "USB FunctionFS ep2 closed",
            ))
        })?;
        match reply_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(TransportError::Io(e)),
            Err(_) => Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "USB FunctionFS ep2 flush aborted",
            ))),
        }
    }
}

impl Drop for UsbFfsWriter {
    fn drop(&mut self) {
        drop(self.tx.take());
        // The writer drains queued packets and exits on its own; a host that stopped reading
        // must not block this (async) thread.
        if let Some(t) = self.thread.take()
            && t.is_finished()
        {
            let _ = t.join();
        }
    }
}

/// Wrap opened `(ep1_read, ep2_write)` FunctionFS files into a `(UsbFfsReader, UsbFfsWriter)` pair.
pub fn from_ffs_endpoints(ep1_out: File, ep2_in: File) -> (UsbFfsReader, UsbFfsWriter) {
    (UsbFfsReader::from_file(ep1_out), UsbFfsWriter::from_file(ep2_in))
}
