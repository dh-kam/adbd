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
            .unwrap_or_else(|| format!("usb:{}-{}", dev.busnum(), dev.device_address()));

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

    // AOSP `LibUsbDevice::RetrieveSpeeds`: the maximum speed comes from the BOS descriptor's
    // SuperSpeed / SuperSpeedPlus device capabilities (0 when the device has no BOS, e.g. a
    // plain USB 2.0 device). libusb reads it with a 1 s control-transfer timeout.
    const USB_DT_BOS: u8 = 0x0f;
    let max_speed_mbps = match device
        .get_descriptor(USB_DT_BOS, 0, 0, std::time::Duration::from_secs(1))
        .await
    {
        Ok(bos) => max_speed_from_bos(&bos),
        Err(e) => {
            debug!(serial = %info.serial, "no BOS descriptor: {e}");
            0
        }
    };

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
                let bulk_eps: Vec<_> = alt
                    .endpoints()
                    .filter(|ep| ep.transfer_type() == TransferType::Bulk)
                    .collect();
                let mut found_in = None;
                let mut found_out = None;
                let mut extra = false;
                for ep in bulk_eps {
                    match ep.direction() {
                        Direction::In => {
                            if found_in.is_none() {
                                found_in = Some(ep.address());
                            } else {
                                extra = true;
                            }
                        }
                        Direction::Out => {
                            if found_out.is_none() {
                                found_out = Some(ep.address());
                            } else {
                                extra = true;
                            }
                        }
                    }
                }
                if !extra && found_in.is_some() && found_out.is_some() {
                    matched_alt = alt.alternate_setting();
                    ep_in_addr = found_in;
                    ep_out_addr = found_out;
                    break;
                }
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

    if matched_alt != 0 {
        interface.set_alt_setting(matched_alt).await.map_err(|e| {
            TransportError::Usb(format!(
                "set_alt_setting({matched_alt}) failed on {}: {e}",
                info.serial
            ))
        })?;
    }

    let ep_in = interface
        .endpoint::<Bulk, In>(ep_in_addr)
        .map_err(|e| TransportError::Usb(format!("failed to open Bulk IN 0x{ep_in_addr:02x}: {e}")))?;
    let ep_out = interface
        .endpoint::<Bulk, Out>(ep_out_addr)
        .map_err(|e| TransportError::Usb(format!("failed to open Bulk OUT 0x{ep_out_addr:02x}: {e}")))?;

    let in_mps = ep_in.max_packet_size();
    let out_mps = ep_out.max_packet_size();
    if in_mps == 0 || !in_mps.is_power_of_two() || out_mps == 0 || !out_mps.is_power_of_two() {
        return Err(TransportError::Usb(format!(
            "invalid USB Bulk max_packet_size on {}: in={in_mps}, out={out_mps}",
            info.serial
        )));
    }
    debug!(
        serial = %info.serial,
        ep_in = format_args!("0x{ep_in_addr:02x}"),
        ep_out = format_args!("0x{ep_out_addr:02x}"),
        in_mps,
        out_mps,
        "opened ADB USB endpoints"
    );

    let mut reader = UsbReader::new(interface.clone(), ep_in, in_mps);
    reader.max_speed_mbps = max_speed_mbps;
    let writer = UsbWriter::new(interface, ep_out, out_mps);
    Ok((reader, writer))
}

/// Maximum speed in Mbps advertised by a BOS descriptor, as AOSP adb's libusb backend computes it
/// (`RetrieveSpeeds` + `ExtractMaxSuperSpeed` / `ExtractMaxSuperSpeedPlus`, with libusb's BOS
/// and capability parsing): the highest of the SuperSpeed capability's `wSpeedSupported` top bit
/// (1 / 12 / 480 / 5000 Mbps) and every SuperSpeedPlus sublink `mantissa * {0, 0, 1, 1000}[exp]`.
pub fn max_speed_from_bos(bos: &[u8]) -> u64 {
    const USB_DT_BOS: u8 = 0x0f;
    const USB_DT_DEVICE_CAPABILITY: u8 = 0x10;
    const SS_USB_DEVICE_CAPABILITY: u8 = 0x03;
    const SUPERSPEED_PLUS_CAPABILITY: u8 = 0x0a;
    // libusb_get_bos_descriptor: 5-byte header, then wTotalLength bytes.
    if bos.len() < 5 || bos[1] != USB_DT_BOS || bos[0] < 5 {
        return 0;
    }
    let total = (u16::from_le_bytes([bos[2], bos[3]]) as usize).min(bos.len());
    let num_caps = bos[4];
    let mut off = bos[0] as usize;
    let mut max = 0u64;
    for _ in 0..num_caps {
        let rest = &bos[off.min(total)..total];
        if rest.len() < 3 || rest[1] != USB_DT_DEVICE_CAPABILITY {
            break; // "short dev-cap descriptor read" / "unexpected descriptor"
        }
        let len = rest[0] as usize;
        if len < 3 {
            return 0; // "invalid dev-cap bLength": the whole BOS read fails
        }
        if len > rest.len() {
            break;
        }
        let cap = &rest[..len];
        match cap[2] {
            // libusb_get_ss_usb_device_capability_descriptor (bLength >= 10).
            SS_USB_DEVICE_CAPABILITY if len >= 10 => {
                let w_speed_supported = u16::from_le_bytes([cap[4], cap[5]]);
                let speed = match w_speed_supported.checked_ilog2() {
                    Some(0) => 1,
                    Some(1) => 12,
                    Some(2) => 480,
                    Some(3) => 5000,
                    _ => 0,
                };
                max = max.max(speed);
            }
            // libusb_get_ssplus_usb_device_capability_descriptor (bLength >= 12, plus one
            // dword per sublink speed attribute: (bmAttributes & 0xf) + 1 of them).
            SUPERSPEED_PLUS_CAPABILITY if len >= 12 => {
                let attrs = (u32::from_le_bytes(cap[4..8].try_into().unwrap()) & 0xf) as usize + 1;
                if len < 12 + attrs * 4 {
                    // "short ssplus capability descriptor"
                } else {
                    const EXPONENT: [u64; 4] = [0, 0, 1, 1000];
                    for a in cap[12..12 + attrs * 4].as_chunks::<4>().0 {
                        let attr = u32::from_le_bytes(*a);
                        let speed = u64::from(attr >> 16) * EXPONENT[((attr >> 4) & 0x3) as usize];
                        max = max.max(speed);
                    }
                }
            }
            _ => {}
        }
        off += len;
    }
    max
}

/// Persistent in-progress payload read state stored on `UsbReader` so `read_packet()` is
/// cancel-safe across `tokio::select!` / `timeout()` without orphaning DMA URBs or losing bytes.
struct UsbPendingPayload {
    header: PacketHeader,
    payload: BytesMut,
    remaining_recv: usize,
    in_flight_chunks: VecDeque<usize>,
    in_flight_expected: usize,
}

/// Async Bulk IN reader with reusable DMA-backed `nusb::transfer::Buffer`s and cancel-safe URB pipelining.
pub struct UsbReader {
    _interface: Interface,
    ep_in: Endpoint<Bulk, In>,
    max_packet_size: usize,
    max_payload: usize,
    header_buf: Option<Buffer>,
    header_urb_pending: bool,
    free_data_bufs: Vec<Buffer>,
    /// Leftover bytes from a USB transfer that returned more bytes than the current packet needed.
    carry_over: BytesMut,
    pending_payload: Option<UsbPendingPayload>,
    /// See [`UsbReader::max_speed_mbps`].
    max_speed_mbps: u64,
}

impl UsbReader {
    /// Maximum speed the device advertises in its BOS descriptor, in Mbps (0 if unknown), as
    /// reported in the `max_speed` field of AOSP's proto `devices` listing.
    pub fn max_speed_mbps(&self) -> u64 {
        self.max_speed_mbps
    }

    const MAX_HEADER_ZLPS: usize = 1;
    const MAX_HEADER_STALLS: usize = 3;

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
            max_payload: adb_proto::MAX_PAYLOAD as usize,
            header_buf,
            header_urb_pending: false,
            free_data_bufs,
            carry_over: BytesMut::new(),
            pending_payload: None,
            max_speed_mbps: 0,
        }
    }

    pub fn set_max_payload(&mut self, max_payload: usize) {
        self.max_payload = max_payload.min(adb_proto::MAX_PAYLOAD_LIMIT);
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
        let mut consecutive_zlps = 0usize;
        let mut consecutive_stalls = 0usize;

        while self.carry_over.len() < HEADER_SIZE {
            if !self.header_urb_pending {
                let mut hbuf = self
                    .header_buf
                    .take()
                    .unwrap_or_else(|| self.ep_in.allocate(self.max_packet_size));
                hbuf.clear();
                hbuf.set_requested_len(self.max_packet_size);
                self.ep_in.submit(hbuf);
                self.header_urb_pending = true;
            }

            let completion = self.ep_in.next_complete().await;
            self.header_urb_pending = false;
            let completed = match completion.into_result() {
                Ok(buf) => buf,
                Err(nusb::transfer::TransferError::Stall) => {
                    consecutive_stalls += 1;
                    if consecutive_stalls > Self::MAX_HEADER_STALLS {
                        return Err(TransportError::Usb(
                            "excessive consecutive USB Bulk IN STALL errors".into(),
                        ));
                    }
                    let _ = self.ep_in.clear_halt().await;
                    continue;
                }
                Err(e) => {
                    return Err(TransportError::Usb(format!("USB Bulk IN header error: {e}")));
                }
            };
            consecutive_stalls = 0;

            let got = completed.len();
            if got == 0 {
                // Allow at most 1 trailing ZLP after an MPS-aligned payload; reject ZLP floods.
                self.header_buf = Some(completed);
                consecutive_zlps += 1;
                if consecutive_zlps > Self::MAX_HEADER_ZLPS {
                    return Err(TransportError::Usb(
                        "excessive consecutive USB Bulk IN ZLPs".into(),
                    ));
                }
                continue;
            }
            consecutive_zlps = 0;
            self.carry_over.extend_from_slice(&completed[..got]);
            self.header_buf = Some(completed);
        }

        let hdr_bytes = self.carry_over.split_to(HEADER_SIZE);
        let raw_hdr: [u8; HEADER_SIZE] = hdr_bytes[..HEADER_SIZE].try_into().unwrap();
        Ok(raw_hdr)
    }

    pub async fn read_packet(&mut self) -> Result<Packet> {
        // 1. Read the 24-byte ADB header unless resuming a cancelled payload read.
        if self.pending_payload.is_none() {
            let raw_hdr = self.read_header_bytes().await?;
            let header = PacketHeader::decode(&raw_hdr)?;
            let total_len = header.data_length as usize;
            if total_len > self.max_payload {
                return Err(adb_proto::ProtoError::PayloadTooLarge {
                    len: total_len,
                    max: self.max_payload,
                }
                .into());
            }
            if total_len == 0 {
                return Ok(Packet {
                    header,
                    payload: Bytes::new(),
                });
            }

            let mut payload = BytesMut::with_capacity(total_len.min(64 * 1024));
            let mut remaining_recv = total_len;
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

            self.pending_payload = Some(UsbPendingPayload {
                header,
                payload,
                remaining_recv,
                in_flight_chunks: VecDeque::with_capacity(MAX_IN_INFLIGHT),
                in_flight_expected: 0,
            });
        }

        // 2. Drive the cancel-safe pipelined Bulk IN read state stored in `self.pending_payload`.
        let max_chunk = self.max_aligned_transfer();
        loop {
            // Replenish IN URB pipeline based on remaining unsubmitted bytes.
            loop {
                let (remaining_recv, in_flight_expected) = {
                    let st = self.pending_payload.as_ref().unwrap();
                    (st.remaining_recv, st.in_flight_expected)
                };
                if remaining_recv <= in_flight_expected || self.ep_in.pending() >= MAX_IN_INFLIGHT {
                    break;
                }
                let chunk = (remaining_recv - in_flight_expected).min(max_chunk);
                let req_len = self.round_up_mps(chunk);
                let mut buf = self
                    .free_data_bufs
                    .pop()
                    .unwrap_or_else(|| self.ep_in.allocate(USB_MAX_TRANSFER_SIZE));
                buf.clear();
                buf.set_requested_len(req_len);
                self.ep_in.submit(buf);
                let st = self.pending_payload.as_mut().unwrap();
                st.in_flight_chunks.push_back(chunk);
                st.in_flight_expected += chunk;
            }

            if self.pending_payload.as_ref().unwrap().remaining_recv == 0 {
                break;
            }

            let completion = self.ep_in.next_complete().await;
            let expected_chunk = {
                let st = self.pending_payload.as_mut().unwrap();
                let exp = st.in_flight_chunks.pop_front().unwrap_or(0);
                st.in_flight_expected = st.in_flight_expected.saturating_sub(exp);
                exp
            };
            let _ = expected_chunk;

            match completion.into_result() {
                Ok(buf) => {
                    let got = buf.len();
                    if got == 0 {
                        // Mid-payload ZLP violates ADB USB framing and could spin forever.
                        self.pending_payload = None;
                        self.ep_in.cancel_all();
                        while self.ep_in.pending() > 0 {
                            let _ = self.ep_in.next_complete().await;
                        }
                        return Err(TransportError::Usb(
                            "unexpected mid-payload ZLP on USB Bulk IN".into(),
                        ));
                    }
                    let st = self.pending_payload.as_mut().unwrap();
                    let take = got.min(st.remaining_recv);
                    st.payload.extend_from_slice(&buf[..take]);
                    st.remaining_recv -= take;
                    if got > take {
                        warn!(
                            got,
                            take,
                            "USB Bulk IN returned extra bytes; preserving in carry-over buffer"
                        );
                        self.carry_over.extend_from_slice(&buf[take..got]);
                    }
                    if self.free_data_bufs.len() < MAX_IN_INFLIGHT {
                        self.free_data_bufs.push(buf);
                    }
                }
                Err(e) => {
                    self.pending_payload = None;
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
        // cleanly while preserving any bytes already transferred from the next ADB packet.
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

        let finished = self.pending_payload.take().unwrap();
        Ok(Packet {
            header: finished.header,
            payload: finished.payload.freeze(),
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

#[cfg(test)]
mod tests {
    use super::max_speed_from_bos;

    /// BOS header + USB 2.0 Extension + SuperSpeed capability (`wSpeedSupported` = FS|HS|SS), as a
    /// Linux gadget on a SuperSpeed UDC reports it.
    const SS_BOS: [u8; 22] = [
        5, 0x0f, 22, 0, 2, // BOS: wTotalLength 22, 2 caps
        7, 0x10, 0x02, 0x06, 0, 0, 0, // USB 2.0 Extension (LPM)
        10, 0x10, 0x03, 0x00, 0x0e, 0x00, 0x01, 0x0a, 0xff, 0x07, // SuperSpeed USB
    ];

    #[test]
    fn bos_superspeed_capability() {
        assert_eq!(max_speed_from_bos(&SS_BOS), 5000);
        // High-speed only (`wSpeedSupported` = FS|HS) -> 480.
        let mut hs = SS_BOS;
        hs[16] = 0x06;
        assert_eq!(max_speed_from_bos(&hs), 480);
    }

    #[test]
    fn bos_superspeed_plus_capability() {
        // SSAC = 1 -> two sublink attributes: 10 Gbps RX and TX (mantissa 10, exponent 3 = Gb/s).
        let mut bos = SS_BOS.to_vec();
        bos.extend_from_slice(&[20, 0x10, 0x0a, 0, 1, 0, 0, 0, 0x00, 0x11, 0, 0]);
        bos.extend_from_slice(&0x000a_0030u32.to_le_bytes());
        bos.extend_from_slice(&0x000a_00b0u32.to_le_bytes());
        bos[2] = bos.len() as u8;
        bos[4] = 3;
        assert_eq!(max_speed_from_bos(&bos), 10_000);
        // Kb/s exponents count as 0 (AOSP multiplier table {0, 0, 1, 1000}).
        let n = bos.len();
        bos[n - 8..n - 4].copy_from_slice(&0x0fff_0010u32.to_le_bytes());
        bos[n - 4..].copy_from_slice(&0x0fff_0090u32.to_le_bytes());
        assert_eq!(max_speed_from_bos(&bos), 5000);
    }

    #[test]
    fn bos_malformed_or_missing() {
        assert_eq!(max_speed_from_bos(&[]), 0);
        assert_eq!(max_speed_from_bos(&[18, 1, 0, 2, 0]), 0); // not a BOS descriptor
        // A capability with bLength < 3 fails the whole BOS read (libusb LIBUSB_ERROR_IO).
        let mut bad = SS_BOS;
        bad[5] = 2;
        assert_eq!(max_speed_from_bos(&bad), 0);
        // Truncated capability list: parse what is complete.
        assert_eq!(max_speed_from_bos(&SS_BOS[..12]), 0);
    }
}
