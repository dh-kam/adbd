use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use adb_proto::{Packet, TxScheduler};
use bytes::Bytes;
use tokio::sync::{Mutex, Notify, mpsc};

/// Device-side per-stream receive window advertised in `delayed_ack` mode (2 MiB).
/// Large enough to saturate USB 3.0 / loopback pipelines while strictly bounding per-stream RAM.
pub const DEVICE_DELAYED_ACK_WINDOW: u32 = 2 * 1024 * 1024;

/// Replenish `delayed_ack` credits once 256 KiB (or 12.5% of window) has been consumed.
pub const DEVICE_ACK_REPLENISH_THRESHOLD: u32 = 256 * 1024;

/// Flow-control state for outbound (`adbd -> host`) packets of a single stream.
pub struct StreamSendWindow {
    delayed_ack: bool,
    available: AtomicU32,
    closed: AtomicBool,
    notify: Notify,
}

impl StreamSendWindow {
    /// `initial_credit` is the peer-advertised `delayed_ack` window taken literally
    /// (including `0`, per AOSP); legacy (non-delayed_ack) streams always start with 1 permit.
    pub fn new(delayed_ack: bool, initial_credit: u32) -> Self {
        let initial = if delayed_ack { initial_credit } else { 1 };
        Self {
            delayed_ack,
            available: AtomicU32::new(initial),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    pub fn add_credit(&self, ack_bytes: Option<u32>) {
        if self.delayed_ack {
            let add = ack_bytes.unwrap_or(0);
            if add > 0 {
                // Saturating CAS: a rogue/buggy peer can never wrap credit back to 0 and stall us.
                let mut cur = self.available.load(Ordering::Acquire);
                loop {
                    let next = cur.saturating_add(add);
                    match self.available.compare_exchange_weak(
                        cur,
                        next,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(actual) => cur = actual,
                    }
                }
                self.notify.notify_waiters();
            }
        } else {
            self.available.store(1, Ordering::Release);
            self.notify.notify_waiters();
        }
    }

    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    #[allow(clippy::result_unit_err)]
    pub async fn acquire(&self, want: u32, max_chunk: u32) -> Result<u32, ()> {
        let max_chunk = max_chunk.max(1);
        loop {
            // Register + enable the waiter BEFORE checking state so an `OKAY`/`CLSE` that races
            // between the check and `.await` can never be lost (`notify_waiters` stores no permit).
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.closed.load(Ordering::Acquire) {
                return Err(());
            }
            let cur = self.available.load(Ordering::Acquire);
            if cur > 0 {
                if self.delayed_ack {
                    let take = want.min(cur).min(max_chunk).max(1);
                    if self
                        .available
                        .compare_exchange_weak(
                            cur,
                            cur - take,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        return Ok(take);
                    }
                    continue;
                } else if self
                    .available
                    .compare_exchange_weak(cur, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Ok(want.min(max_chunk).max(1));
                } else {
                    continue;
                }
            }
            notified.await;
        }
    }
}

/// Entry registered in the daemon connection's active stream table.
pub struct StreamRegistryEntry {
    pub peer_id: u32,
    pub data_tx: mpsc::UnboundedSender<Bytes>,
    pub send_window: Arc<StreamSendWindow>,
    pub in_flight_rx_bytes: Arc<AtomicU32>,
}

pub type StreamTable = Arc<Mutex<HashMap<u32, StreamRegistryEntry>>>;

/// Shared connection-level parameters for daemon streams.
pub struct DaemonConnCtx {
    pub delayed_ack: bool,
    pub skip_checksum: bool,
    pub max_payload: u32,
    pub scheduler: Arc<TxScheduler>,
    pub streams: StreamTable,
    /// Device-side transport name (`host-<fd>` for TCP, `UsbFfs` for USB), as AOSP reports it in
    /// `reverse --list`.
    pub transport_serial: String,
}

struct DeviceStreamGuard {
    ctx: Arc<DaemonConnCtx>,
    local_id: u32,
    peer_id: u32,
    closed: AtomicBool,
}

impl DeviceStreamGuard {
    async fn close_ordered(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(entry) = self.ctx.streams.lock().await.remove(&self.local_id) {
            entry.send_window.mark_closed();
        }
        self.ctx
            .scheduler
            .push_stream_close(self.local_id, self.peer_id)
            .await;
    }

    fn close_immediate(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let ctx = self.ctx.clone();
        let local_id = self.local_id;
        let peer_id = self.peer_id;
        ctx.scheduler.remove_stream(local_id);
        let _ = ctx.scheduler.send_control(Packet::clse(local_id, peer_id));
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Some(entry) = ctx.streams.lock().await.remove(&local_id) {
                    entry.send_window.mark_closed();
                }
            });
        }
    }
}

impl Drop for DeviceStreamGuard {
    fn drop(&mut self) {
        self.close_immediate();
    }
}

/// Flow-controlled, checksum-aware, leak-free bidirectional daemon stream.
pub struct DeviceStream {
    read: DeviceStreamRead,
    write: DeviceStreamWrite,
}

pub struct DeviceStreamRead {
    ctx: Arc<DaemonConnCtx>,
    local_id: u32,
    peer_id: u32,
    data_rx: mpsc::UnboundedReceiver<Bytes>,
    in_flight_rx_bytes: Arc<AtomicU32>,
    pending_ack_bytes: u32,
    _guard: Arc<DeviceStreamGuard>,
}

pub struct DeviceStreamWrite {
    ctx: Arc<DaemonConnCtx>,
    local_id: u32,
    peer_id: u32,
    send_window: Arc<StreamSendWindow>,
    guard: Arc<DeviceStreamGuard>,
    /// Serializes multi-WRTE `send()` calls across cloned writers (e.g. concurrent `shell_v2` /
    /// `abb:` stdout and stderr tasks) so frames > `max_payload` / 8 KiB can never interleave.
    send_lock: Arc<tokio::sync::Mutex<()>>,
}

impl DeviceStream {
    pub fn new(
        ctx: Arc<DaemonConnCtx>,
        local_id: u32,
        peer_id: u32,
        data_rx: mpsc::UnboundedReceiver<Bytes>,
        send_window: Arc<StreamSendWindow>,
        in_flight_rx_bytes: Arc<AtomicU32>,
    ) -> Self {
        let guard = Arc::new(DeviceStreamGuard {
            ctx: ctx.clone(),
            local_id,
            peer_id,
            closed: AtomicBool::new(false),
        });
        Self {
            read: DeviceStreamRead {
                ctx: ctx.clone(),
                local_id,
                peer_id,
                data_rx,
                in_flight_rx_bytes,
                pending_ack_bytes: 0,
                _guard: guard.clone(),
            },
            write: DeviceStreamWrite {
                ctx,
                local_id,
                peer_id,
                send_window,
                guard,
                send_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        }
    }

    pub fn local_id(&self) -> u32 {
        self.write.local_id
    }

    pub fn peer_id(&self) -> u32 {
        self.write.peer_id
    }

    pub fn split(self) -> (DeviceStreamRead, DeviceStreamWrite) {
        (self.read, self.write)
    }

    pub async fn recv(&mut self) -> Option<Bytes> {
        self.read.recv().await
    }

    #[allow(clippy::result_unit_err)]
    pub async fn send(&mut self, data: Bytes) -> Result<(), ()> {
        self.write.send(data).await
    }

    pub async fn close(self) {
        self.write.close().await;
    }
}

impl DeviceStreamRead {
    pub async fn recv(&mut self) -> Option<Bytes> {
        let chunk = self.data_rx.recv().await?;
        let len = chunk.len() as u32;
        // Zero-length WRTEs are charged 1 byte on receipt (flow-control bypass defense).
        let charge = len.max(1);
        let _ = self
            .in_flight_rx_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(charge))
            });

        if self.ctx.delayed_ack {
            self.pending_ack_bytes = self.pending_ack_bytes.saturating_add(len);
            if self.pending_ack_bytes >= DEVICE_ACK_REPLENISH_THRESHOLD {
                let ack = self.pending_ack_bytes;
                self.pending_ack_bytes = 0;
                self.ctx.scheduler.push_control(Packet::okay(
                    self.local_id,
                    self.peer_id,
                    Some(ack),
                    self.ctx.skip_checksum,
                ));
            }
        } else {
            self.ctx.scheduler.push_control(Packet::okay(
                self.local_id,
                self.peer_id,
                None,
                self.ctx.skip_checksum,
            ));
        }

        Some(chunk)
    }
}

impl DeviceStreamWrite {
    /// Negotiated maximum `WRTE` payload of this connection.
    pub fn max_payload(&self) -> usize {
        self.ctx.max_payload as usize
    }

    pub fn clone_writer(&self) -> Self {
        Self {
            ctx: self.ctx.clone(),
            local_id: self.local_id,
            peer_id: self.peer_id,
            send_window: self.send_window.clone(),
            guard: self.guard.clone(),
            send_lock: self.send_lock.clone(),
        }
    }

    #[allow(clippy::result_unit_err)]
    pub async fn send(&self, mut data: Bytes) -> Result<(), ()> {
        let _frame_guard = self.send_lock.lock().await;
        while !data.is_empty() {
            let chunk_limit = self.ctx.scheduler.recommended_chunk_size(self.ctx.max_payload);
            let allowed = self
                .send_window
                .acquire(data.len() as u32, chunk_limit)
                .await? as usize;
            let chunk = data.split_to(allowed);
            let pkt = Packet::wrte(self.local_id, self.peer_id, chunk, self.ctx.skip_checksum);
            self.ctx.scheduler.push_data(self.local_id, pkt).await?;
        }
        Ok(())
    }

    /// Gracefully flush pending data and emit ordered `CLSE`.
    pub async fn close(&self) {
        self.guard.close_ordered().await;
    }
}
