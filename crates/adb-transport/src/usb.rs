use std::collections::VecDeque;
use std::fmt;

use adb_proto::{HEADER_SIZE, Packet, PacketHeader};
use bytes::{Bytes, BytesMut};
use nusb::descriptors::TransferType;
use nusb::transfer::{Bulk, Buffer, Direction, In, Out};
use nusb::{DeviceInfo, Endpoint, Interface, MaybeFuture};
use tracing::{debug, warn};

use crate::error::{Result, TransportError};

/// Standard ADB USB interface class/subclass/protocol.
pub const ADB_USB_CLASS: u8 = 0xff;
pub const ADB_USB_SUBCLASS: u8 = 0x42;
pub const ADB_USB_PROTOCOL: u8 = 0x01;

/// Maximum single USB transfer size per URB (256 KiB; safe across Linux usbfs / macOS / Windows).
const USB_MAX_TRANSFER_SIZE: usize = 256 * 1024;
/// Maximum number of in-flight IN buffers pipelined on the USB endpoint.
const MAX_IN_INFLIGHT: usize = 4;
/// Maximum number of in-flight OUT buffers pipelined on the USB endpoint.
const MAX_OUT_INFLIGHT: usize = 8;

/// Metadata for a discovered USB device exposing an ADB interface.
#[derive(Clone)]
pub struct UsbAdbDeviceInfo {
    pub device_info: DeviceInfo,
    pub serial: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bus_number: u8,
    pub device_address: u8,
    pub interface_number: u8,
}

impl fmt::Debug for UsbAdbDeviceInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UsbAdbDeviceInfo")
            .field("serial", &self.serial)
            .field("vid", &format_args!("0x{:04x}", self.vendor_id))
            .field("pid", &format_args!("0x{:04x}", self.product_id))
            .field("bus", &self.bus_number)
            .field("addr", &self.device_address)
            .field("iface", &self.interface_number)
            .finish()
    }
}

impl UsbAdbDeviceInfo {
    /// Human-readable USB path matching `adb devices -l` / `host:get-devpath` style (`bus-port.port`).
    pub fn usb_path(&self) -> String {
        let chain = self.device_info.port_chain();
        if chain.is_empty() {
            format!("{}-{}", self.bus_number, self.device_address)
        } else {
            let ports: Vec<String> = chain.iter().map(|p| p.to_string()).collect();
            format!("{}-{}", self.bus_number, ports.join("."))
        }
    }
}

/// Enumerate all connected USB devices that expose an ADB interface (0xFF / 0x42 / 0x01).
pub fn discover_adb_usb_devices() -> Result<Vec<UsbAdbDeviceInfo>> {
    let devices = nusb::list_devices()
        .wait()
        .map_err(|e| TransportError::Usb(format!("failed to list USB devices: {e}")))?;

    let mut found = Vec::new();
    for dev in devices {
        let adb_iface = dev.interfaces().find(|iface| {
            iface.class() == ADB_USB_CLASS
                && iface.subclass() == ADB_USB_SUBCLASS
                && iface.protocol() == ADB_USB_PROTOCOL
        });

        let Some(iface) = adb_iface else {
            continue;
        };

        let serial = dev
            .serial_number()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("usb:{}:{}", dev.busnum(), dev.device_address()));

        found.push(UsbAdbDeviceInfo {
            vendor_id: dev.vendor_id(),
            product_id: dev.product_id(),
            bus_number: dev.busnum(),
            device_address: dev.device_address(),
            interface_number: iface.interface_number(),
            serial,
            device_info: dev,
        });
    }

    Ok(found)
}

/// Open an ADB USB device and return split full-duplex `(UsbReader, UsbWriter)`.
pub async fn open_usb_device(info: &UsbAdbDeviceInfo) -> Result<(UsbReader, UsbWriter)> {
    let device = info
        .device_info
        .open()
        .await
        .map_err(|e| TransportError::Usb(format!("failed to open USB device {}: {e}", info.serial)))?;

    // Locate the Bulk IN and Bulk OUT endpoint addresses on the ADB interface.
    let config = device
        .active_configuration()
        .map_err(|e| TransportError::Usb(format!("failed to read active USB config: {e}")))?;

    let mut ep_in_addr = None;
    let mut ep_out_addr = None;
    let mut matched_alt = 0u8;

    for iface in config.interfaces() {
        if iface.interface_number() != info.interface_number {
            continue;
        }
        for alt in iface.alt_settings() {
            if alt.class() == ADB_USB_CLASS
                && alt.subclass() == ADB_USB_SUBCLASS
                && alt.protocol() == ADB_USB_PROTOCOL
            {
                matched_alt = alt.alternate_setting();
                for ep in alt.endpoints() {
                    if ep.transfer_type() == TransferType::Bulk {
                        match ep.direction() {
                            Direction::In => ep_in_addr = Some(ep.address()),
                            Direction::Out => ep_out_addr = Some(ep.address()),
                        }
                    }
                }
                break;
            }
        }
    }

    let ep_in_addr = ep_in_addr
        .ok_or_else(|| TransportError::Usb("ADB interface missing Bulk IN endpoint".into()))?;
    let ep_out_addr = ep_out_addr
        .ok_or_else(|| TransportError::Usb("ADB interface missing Bulk OUT endpoint".into()))?;

    let interface = device
        .claim_interface(info.interface_number)
        .await
        .map_err(|e| {
            TransportError::Usb(format!(
                "failed to claim USB interface {} on {}: {e}",
                info.interface_number, info.serial
            ))
        })?;

    if matched_alt != 0
        && let Err(e) = interface.set_alt_setting(matched_alt).await
    {
        warn!(matched_alt, "set_alt_setting failed: {e}");
    }

    let ep_in = interface
        .endpoint::<Bulk, In>(ep_in_addr)
        .map_err(|e| TransportError::Usb(format!("failed to open Bulk IN 0x{ep_in_addr:02x}: {e}")))?;
    let ep_out = interface
        .endpoint::<Bulk, Out>(ep_out_addr)
        .map_err(|e| TransportError::Usb(format!("failed to open Bulk OUT 0x{ep_out_addr:02x}: {e}")))?;

    let in_mps = ep_in.max_packet_size().max(64);
    let out_mps = ep_out.max_packet_size().max(64);
    debug!(
        serial = %info.serial,
        ep_in = format_args!("0x{ep_in_addr:02x}"),
        ep_out = format_args!("0x{ep_out_addr:02x}"),
        in_mps,
        out_mps,
        "opened ADB USB endpoints"
    );

    let reader = UsbReader::new(interface.clone(), ep_in, in_mps);
    let writer = UsbWriter::new(interface, ep_out, out_mps);
    Ok((reader, writer))
}

/// Async Bulk IN reader with reusable DMA-backed `nusb::transfer::Buffer`s and URB pipelining.
pub struct UsbReader {
    _interface: Interface,
    ep_in: Endpoint<Bulk, In>,
    max_packet_size: usize,
    header_buf: Option<Buffer>,
    free_data_bufs: Vec<Buffer>,
    /// Leftover bytes from a USB transfer that returned more bytes than the current packet needed.
    carry_over: BytesMut,
}

impl UsbReader {
    fn new(interface: Interface, ep_in: Endpoint<Bulk, In>, max_packet_size: usize) -> Self {
        let header_buf = Some(ep_in.allocate(max_packet_size));
        let mut free_data_bufs = Vec::with_capacity(MAX_IN_INFLIGHT);
        for _ in 0..MAX_IN_INFLIGHT {
            free_data_bufs.push(ep_in.allocate(USB_MAX_TRANSFER_SIZE));
        }
        Self {
            _interface: interface,
            ep_in,
            max_packet_size,
            header_buf,
            free_data_bufs,
            carry_over: BytesMut::new(),
        }
    }

    fn max_aligned_transfer(&self) -> usize {
        let mps = self.max_packet_size.max(1);
        ((USB_MAX_TRANSFER_SIZE / mps).max(1)) * mps
    }

    fn round_up_mps(&self, n: usize) -> usize {
        let mps = self.max_packet_size.max(1);
        let max_aligned = self.max_aligned_transfer();
        (n.div_ceil(mps) * mps).min(max_aligned)
    }

    async fn read_header_bytes(&mut self) -> Result<[u8; HEADER_SIZE]> {
        while self.carry_over.len() < HEADER_SIZE {
            let mut hbuf = self
                .header_buf
                .take()
                .unwrap_or_else(|| self.ep_in.allocate(self.max_packet_size));
            hbuf.clear();
            hbuf.set_requested_len(self.max_packet_size);

            self.ep_in.submit(hbuf);
            let completion = self.ep_in.next_complete().await;
            let completed = match completion.into_result() {
                Ok(buf) => buf,
                Err(nusb::transfer::TransferError::Stall) => {
                    let _ = self.ep_in.clear_halt().await;
                    continue;
                }
                Err(e) => {
                    return Err(TransportError::Usb(format!("USB Bulk IN header error: {e}")));
                }
            };

            let got = completed.len();
            if got == 0 {
                // Ignore trailing Zero-Length Packet (ZLP) after an MPS-aligned payload.
                self.header_buf = Some(completed);
                continue;
            }
            self.carry_over.extend_from_slice(&completed[..got]);
            self.header_buf = Some(completed);
        }

        let hdr_bytes = self.carry_over.split_to(HEADER_SIZE);
        let raw_hdr: [u8; HEADER_SIZE] = hdr_bytes[..HEADER_SIZE].try_into().unwrap();
        Ok(raw_hdr)
    }

    pub async fn read_packet(&mut self) -> Result<Packet> {
        // 1. Read the 24-byte ADB header (consuming carry-over bytes first if present).
        let raw_hdr = self.read_header_bytes().await?;
        let header = PacketHeader::decode(&raw_hdr)?;
        let total_len = header.data_length as usize;

        // 2. Read payload (if any).
        if total_len == 0 {
            return Ok(Packet {
                header,
                payload: Bytes::new(),
            });
        }

        let mut payload = BytesMut::with_capacity(total_len.min(64 * 1024));
        let mut remaining_recv = total_len;

        // Consume any carry-over bytes first before hitting USB hardware.
        if !self.carry_over.is_empty() {
            let take = self.carry_over.len().min(remaining_recv);
            payload.extend_from_slice(&self.carry_over.split_to(take));
            remaining_recv -= take;
            if remaining_recv == 0 {
                return Ok(Packet {
                    header,
                    payload: payload.freeze(),
                });
            }
        }

        let max_chunk = self.max_aligned_transfer();
        let mut in_flight_chunks: VecDeque<usize> = VecDeque::with_capacity(MAX_IN_INFLIGHT);
        let mut in_flight_expected = 0usize;

        // Submit pipelined IN URBs based on remaining unsubmitted bytes.
        while remaining_recv > in_flight_expected && self.ep_in.pending() < MAX_IN_INFLIGHT {
            let chunk = (remaining_recv - in_flight_expected).min(max_chunk);
            let req_len = self.round_up_mps(chunk);
            let mut buf = self
                .free_data_bufs
                .pop()
                .unwrap_or_else(|| self.ep_in.allocate(USB_MAX_TRANSFER_SIZE));
            buf.clear();
            buf.set_requested_len(req_len);
            self.ep_in.submit(buf);
            in_flight_chunks.push_back(chunk);
            in_flight_expected += chunk;
        }

        while remaining_recv > 0 {
            let completion = self.ep_in.next_complete().await;
            let expected_chunk = in_flight_chunks.pop_front().unwrap_or(0);
            in_flight_expected = in_flight_expected.saturating_sub(expected_chunk);

            match completion.into_result() {
                Ok(buf) => {
                    let got = buf.len();
                    if got > 0 {
                        let take = got.min(remaining_recv);
                        payload.extend_from_slice(&buf[..take]);
                        remaining_recv -= take;
                        if got > take {
                            warn!(
                                got,
                                take,
                                "USB Bulk IN returned extra bytes; preserving in carry-over buffer"
                            );
                            self.carry_over.extend_from_slice(&buf[take..got]);
                        }
                    }
                    if self.free_data_bufs.len() < MAX_IN_INFLIGHT {
                        self.free_data_bufs.push(buf);
                    }

                    // Replenish pipeline, properly handling short packets (got < expected_chunk).
                    while remaining_recv > in_flight_expected
                        && self.ep_in.pending() < MAX_IN_INFLIGHT
                    {
                        let chunk = (remaining_recv - in_flight_expected).min(max_chunk);
                        let req_len = self.round_up_mps(chunk);
                        let mut nbuf = self
                            .free_data_bufs
                            .pop()
                            .unwrap_or_else(|| self.ep_in.allocate(USB_MAX_TRANSFER_SIZE));
                        nbuf.clear();
                        nbuf.set_requested_len(req_len);
                        self.ep_in.submit(nbuf);
                        in_flight_chunks.push_back(chunk);
                        in_flight_expected += chunk;
                    }
                }
                Err(e) => {
                    self.ep_in.cancel_all();
                    while self.ep_in.pending() > 0 {
                        let _ = self.ep_in.next_complete().await;
                    }
                    if matches!(e, nusb::transfer::TransferError::Stall) {
                        let _ = self.ep_in.clear_halt().await;
                    }
                    return Err(TransportError::Usb(format!("USB Bulk IN payload error: {e}")));
                }
            }
        }

        // If any extra pipelined URBs remain after completing this packet, cancel and drain them
        // cleanly. Inspect `completion.actual_len` directly because cancelled URBs can still
        // hold valid bytes from the next ADB packet!
        if self.ep_in.pending() > 0 {
            self.ep_in.cancel_all();
            while self.ep_in.pending() > 0 {
                let completion = self.ep_in.next_complete().await;
                let got = completion.actual_len;
                let mut buf = completion.buffer;
                if got > 0 {
                    let valid = got.min(buf.len());
                    self.carry_over.extend_from_slice(&buf[..valid]);
                }
                buf.clear();
                if buf.capacity() >= USB_MAX_TRANSFER_SIZE
                    && self.free_data_bufs.len() < MAX_IN_INFLIGHT
                {
                    self.free_data_bufs.push(buf);
                }
            }
        }

        Ok(Packet {
            header,
            payload: payload.freeze(),
        })
    }
}

impl Drop for UsbReader {
    fn drop(&mut self) {
        self.ep_in.cancel_all();
    }
}

/// Async Bulk OUT writer with DMA buffer pooling, ZLP handling, and transfer pipelining.
pub struct UsbWriter {
    _interface: Interface,
    ep_out: Endpoint<Bulk, Out>,
    max_packet_size: usize,
    free_header_bufs: Vec<Buffer>,
    free_data_bufs: Vec<Buffer>,
}

impl UsbWriter {
    fn new(interface: Interface, ep_out: Endpoint<Bulk, Out>, max_packet_size: usize) -> Self {
        let mut free_header_bufs = Vec::with_capacity(4);
        for _ in 0..4 {
            free_header_bufs.push(ep_out.allocate(max_packet_size));
        }
        let mut free_data_bufs = Vec::with_capacity(4);
        for _ in 0..4 {
            free_data_bufs.push(ep_out.allocate(USB_MAX_TRANSFER_SIZE));
        }
        Self {
            _interface: interface,
            ep_out,
            max_packet_size,
            free_header_bufs,
            free_data_bufs,
        }
    }

    fn reclaim_buffer(&mut self, mut buf: Buffer) {
        let cap = buf.capacity();
        buf.clear();
        if cap >= USB_MAX_TRANSFER_SIZE && self.free_data_bufs.len() < 8 {
            self.free_data_bufs.push(buf);
        } else if cap >= HEADER_SIZE && self.free_header_bufs.len() < 8 {
            self.free_header_bufs.push(buf);
        }
    }

    async fn wait_one_complete(&mut self) -> Result<()> {
        let completion = self.ep_out.next_complete().await;
        match completion.into_result() {
            Ok(buf) => {
                self.reclaim_buffer(buf);
                Ok(())
            }
            Err(e) => {
                self.ep_out.cancel_all();
                while self.ep_out.pending() > 0 {
                    let _ = self.ep_out.next_complete().await;
                }
                if matches!(e, nusb::transfer::TransferError::Stall) {
                    let _ = self.ep_out.clear_halt().await;
                }
                Err(TransportError::Usb(format!("USB Bulk OUT transfer error: {e}")))
            }
        }
    }

    async fn ensure_queue_space(&mut self) -> Result<()> {
        while self.ep_out.pending() >= MAX_OUT_INFLIGHT {
            self.wait_one_complete().await?;
        }
        Ok(())
    }

    /// Submit an ADB packet (header + payload + optional ZLP) onto the USB Bulk OUT pipeline.
    ///
    /// Unlike synchronous USB drivers that wait after the 24-byte header before sending payload,
    /// this queues header, payload chunks, and ZLP back-to-back into the kernel URB queue.
    pub async fn write_packet(&mut self, packet: &Packet) -> Result<()> {
        self.ensure_queue_space().await?;

        // 1. Submit 24-byte header.
        let mut hbuf = self
            .free_header_bufs
            .pop()
            .unwrap_or_else(|| self.ep_out.allocate(self.max_packet_size));
        hbuf.clear();
        hbuf.extend_from_slice(&packet.header.encode());
        self.ep_out.submit(hbuf);

        // 2. Submit payload chunks (pipelined right behind header!).
        let payload = &packet.payload;
        if !payload.is_empty() {
            for chunk in payload.chunks(USB_MAX_TRANSFER_SIZE) {
                self.ensure_queue_space().await?;
                let mut dbuf = self
                    .free_data_bufs
                    .pop()
                    .unwrap_or_else(|| self.ep_out.allocate(USB_MAX_TRANSFER_SIZE));
                dbuf.clear();
                dbuf.extend_from_slice(chunk);
                self.ep_out.submit(dbuf);
            }

            // 3. ADB USB ZLP rule: if payload length is an exact multiple of max_packet_size,
            // send a Zero-Length Packet so adbd's FunctionFS gadget terminates the read.
            if payload.len().is_multiple_of(self.max_packet_size) {
                self.ensure_queue_space().await?;
                let mut zlp = self
                    .free_header_bufs
                    .pop()
                    .unwrap_or_else(|| self.ep_out.allocate(self.max_packet_size));
                zlp.clear();
                self.ep_out.submit(zlp);
            }
        }

        // Reclaim any already-completed URBs without blocking, or wait if queue is filling up.
        while self.ep_out.pending() > MAX_OUT_INFLIGHT / 2 {
            self.wait_one_complete().await?;
        }

        Ok(())
    }

    /// Wait until all pipelined USB Bulk OUT transfers have completed.
    pub async fn flush(&mut self) -> Result<()> {
        while self.ep_out.pending() > 0 {
            self.wait_one_complete().await?;
        }
        Ok(())
    }
}
