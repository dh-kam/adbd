use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use crate::Packet;

/// Per-stream outbound queue byte limit (128 KiB) to isolate backpressure and avoid bufferbloat.
const PER_STREAM_TX_CAP: usize = 128 * 1024;

/// Adaptive WRTE chunk size when multiple streams contend for the same transport (8 KiB).
/// Ensures small RPC packets interleave quickly instead of stalling behind 1 MiB bulk frames.
const CONTENDED_CHUNK_SIZE: u32 = 8 * 1024;

/// Packets at or below this payload size (4 KiB) are classified as interactive/RPC traffic
/// and scheduled ahead of bulk frames (with anti-starvation bursts).
const INTERACTIVE_MAX_BYTES: usize = 4096;

/// Maximum consecutive interactive packets before yielding one turn to bulk streams.
const MAX_INTERACTIVE_BURST: usize = 16;

/// Upper bound on queued control packets to protect against OOM under stalled transports.
const CTRL_QUEUE_MAX_PACKETS: usize = 16_384;

/// Upper bound on total queued control payload bytes (4 MiB) to prevent multi-GiB OOM via
/// large `OPEN`/`AUTH`/`CNXN` packets on stalled peers.
const CTRL_QUEUE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Global cap on queued outbound data bytes across all streams (32 MiB) to prevent OOM DoS
/// when a hostile peer opens thousands of streams while pausing reads.
const GLOBAL_DATA_TX_CAP: usize = 32 * 1024 * 1024;

struct StreamQueue {
    generation: u64,
    packets: VecDeque<Packet>,
    queued_bytes: usize,
    in_ring: bool,
    closed: Arc<AtomicBool>,
    space_notify: Arc<Notify>,
}

impl StreamQueue {
    fn new(generation: u64) -> Self {
        Self {
            generation,
            packets: VecDeque::new(),
            queued_bytes: 0,
            in_ring: false,
            closed: Arc::new(AtomicBool::new(false)),
            space_notify: Arc::new(Notify::new()),
        }
    }
}

struct Inner {
    closed: bool,
    ctrl_queue: VecDeque<Packet>,
    ctrl_queued_bytes: usize,
    /// `(local_id, generation, packet)` — stale generations from removed streams are discarded
    /// lazily in `O(1)` inside `try_pop()`, avoiding `O(N)` `retain()` under the global lock.
    interactive_queue: VecDeque<(u32, u64, Packet)>,
    /// Number of live packets currently sitting in `interactive_queue` for each `local_id`.
    /// Used to guarantee strict per-stream FIFO ordering so bulk frames never overtake
    /// earlier small frames from the same stream.
    interactive_counts: HashMap<u32, usize>,
    /// Bytes queued in `interactive_queue` per `local_id` to prevent interactive OOM bypass.
    interactive_bytes: HashMap<u32, usize>,
    interactive_streak: usize,
    /// `(local_id, generation)` for bulk round-robin scheduling; stale entries discarded lazily.
    active_ring: VecDeque<(u32, u64)>,
    streams: HashMap<u32, StreamQueue>,
    /// Current generation per `local_id` (bumped on `register_stream` / `remove_stream`).
    generations: HashMap<u32, u64>,
    next_generation: u64,
    /// Total queued data bytes across `interactive_queue` + `streams`.
    total_data_bytes: usize,
    /// Removed stream IDs (cleared on `register_stream` so explicit ID reuse never drops packets).
    removed: std::collections::HashSet<u32>,
    global_space_notify: Arc<Notify>,
}

/// Unified 3-Tier Priority + Per-Stream Fair-Queuing (Round-Robin) outbound packet scheduler.
///
/// Shared by both `radb` (host) and `adbd` (device daemon):
/// 1. **Tier 1 (Strict Priority)**: Control packets (`OPEN`, `OKAY`, `CLSE`, `CNXN`, `AUTH`).
/// 2. **Tier 2 (High Priority)**: Small interactive/RPC packets (`<= 4 KiB`) on streams without
///    a bulk backlog, capped by `MAX_INTERACTIVE_BURST` when bulk streams are waiting.
/// 3. **Tier 3 (Fair Queuing)**: Per-stream round-robin bulk queues with isolated backpressure
///    and adaptive 8 KiB slicing under contention.
///
/// **Invariant**: Packets for the same `local_id` are ALWAYS emitted in strict FIFO order.
pub struct TxScheduler {
    inner: Mutex<Inner>,
    closed: AtomicBool,
    total_queued: AtomicUsize,
    active_stream_count: AtomicUsize,
    tx_notify: Notify,
}

impl TxScheduler {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner {
                closed: false,
                ctrl_queue: VecDeque::with_capacity(64),
                ctrl_queued_bytes: 0,
                interactive_queue: VecDeque::with_capacity(64),
                interactive_counts: HashMap::new(),
                interactive_bytes: HashMap::new(),
                interactive_streak: 0,
                active_ring: VecDeque::with_capacity(16),
                streams: HashMap::new(),
                generations: HashMap::new(),
                next_generation: 1,
                total_data_bytes: 0,
                removed: std::collections::HashSet::new(),
                global_space_notify: Arc::new(Notify::new()),
            }),
            closed: AtomicBool::new(false),
            total_queued: AtomicUsize::new(0),
            active_stream_count: AtomicUsize::new(0),
            tx_notify: Notify::new(),
        })
    }

    fn alloc_generation(inner: &mut Inner, local_id: u32) -> u64 {
        let g = inner.next_generation;
        inner.next_generation = inner.next_generation.wrapping_add(1).max(1);
        inner.generations.insert(local_id, g);
        g
    }

    fn current_generation(inner: &mut Inner, local_id: u32) -> u64 {
        if let Some(&g) = inner.generations.get(&local_id) {
            g
        } else {
            Self::alloc_generation(inner, local_id)
        }
    }

    fn close_and_drain(&self, inner: &mut Inner) {
        inner.closed = true;
        self.closed.store(true, Ordering::Release);
        inner.ctrl_queue.clear();
        inner.ctrl_queued_bytes = 0;
        inner.interactive_queue.clear();
        inner.interactive_counts.clear();
        inner.interactive_bytes.clear();
        inner.active_ring.clear();
        inner.total_data_bytes = 0;
        for (_, q) in inner.streams.drain() {
            q.closed.store(true, Ordering::Release);
            q.space_notify.notify_waiters();
        }
        inner.global_space_notify.notify_waiters();
        self.total_queued.store(0, Ordering::Release);
        self.active_stream_count.store(0, Ordering::Relaxed);
    }

    /// Explicitly register a new stream ID (or reuse a previously closed ID), clearing any
    /// prior removal tombstone and assigning a fresh generation so stale queued packets from an
    /// older incarnation of `local_id` can never collide with the new stream.
    pub fn register_stream(&self, local_id: u32) {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return;
        }
        inner.removed.remove(&local_id);
        Self::alloc_generation(&mut inner, local_id);
    }

    fn update_active_stream_count(&self, inner: &Inner) {
        let interactive_only = inner
            .interactive_counts
            .keys()
            .filter(|id| !inner.streams.contains_key(*id))
            .count();
        self.active_stream_count
            .store(inner.streams.len() + interactive_only, Ordering::Relaxed);
    }

    /// Adaptive chunk size for `WRTE` packets:
    /// - Single active stream -> full `max_payload` (maximum throughput)
    /// - Multiple active streams -> capped to `CONTENDED_CHUNK_SIZE` (low tail latency)
    #[inline]
    pub fn recommended_chunk_size(&self, max_payload: u32) -> u32 {
        if self.active_stream_count.load(Ordering::Relaxed) > 1 {
            max_payload.min(CONTENDED_CHUNK_SIZE)
        } else {
            max_payload
        }
    }

    #[inline]
    pub fn active_streams(&self) -> usize {
        self.active_stream_count.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn total_queued(&self) -> usize {
        self.total_queued.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_queued.load(Ordering::Acquire) == 0
    }

    /// Enqueue a high-priority control packet (`OPEN`, `OKAY`, `CLSE`). Never blocks on bulk traffic.
    pub fn send_control(&self, pkt: Packet) -> bool {
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.closed {
                return false;
            }
            let pkt_bytes = pkt.payload.len().max(1);
            if inner.ctrl_queue.len() >= CTRL_QUEUE_MAX_PACKETS
                || inner.ctrl_queued_bytes.saturating_add(pkt_bytes) > CTRL_QUEUE_MAX_BYTES
            {
                // Never drop OKAY/CLSE silently (that would stall or leak streams on the peer):
                // a peer that stopped reading this long gets the transport torn down immediately.
                tracing::warn!(
                    queued_packets = inner.ctrl_queue.len(),
                    queued_bytes = inner.ctrl_queued_bytes,
                    "control queue overflow: closing and draining the transport"
                );
                self.close_and_drain(&mut inner);
                drop(inner);
                self.tx_notify.notify_waiters();
                return false;
            }
            inner.ctrl_queued_bytes = inner.ctrl_queued_bytes.saturating_add(pkt_bytes);
            inner.ctrl_queue.push_back(pkt);
            self.total_queued.fetch_add(1, Ordering::Release);
        }
        self.tx_notify.notify_one();
        true
    }

    /// Alias for `send_control` (daemon compatibility).
    #[inline]
    pub fn push_control(&self, pkt: Packet) {
        let _ = self.send_control(pkt);
    }

    /// Attempt to enqueue `pkt` under lock. Returns `Ok(())` if enqueued, `Err(None)` if closed,
    /// or `Err(Some((pkt, space_notify, stream_closed)))` if per-stream or global backpressure applies.
    #[allow(clippy::type_complexity)]
    fn try_enqueue_locked(
        &self,
        local_id: u32,
        pkt: Packet,
        pkt_bytes: usize,
    ) -> Result<(), Option<(Packet, Arc<Notify>, Arc<AtomicBool>)>> {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed || inner.removed.contains(&local_id) {
            return Err(None);
        }

        // Global data byte budget across all streams (always allow enqueue when empty so a
        // single large frame up to `max_payload` can still progress).
        if inner.total_data_bytes > 0
            && inner.total_data_bytes.saturating_add(pkt_bytes) > GLOBAL_DATA_TX_CAP
        {
            let stream_closed = inner
                .streams
                .get(&local_id)
                .map(|q| q.closed.clone())
                .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
            return Err(Some((pkt, inner.global_space_notify.clone(), stream_closed)));
        }

        let stream_gen = Self::current_generation(&mut inner, local_id);
        let stream_has_bulk_backlog = inner
            .streams
            .get(&local_id)
            .map(|q| !q.packets.is_empty())
            .unwrap_or(false);
        let interactive_queued = inner
            .interactive_bytes
            .get(&local_id)
            .copied()
            .unwrap_or(0);

        // Fast-path small frames only when this stream has no bulk backlog ahead of it
        // AND stays within per-stream interactive byte budget (prevents interactive OOM).
        if pkt.payload.len() <= INTERACTIVE_MAX_BYTES
            && !stream_has_bulk_backlog
            && interactive_queued.saturating_add(pkt_bytes) <= PER_STREAM_TX_CAP
        {
            inner.interactive_queue.push_back((local_id, stream_gen, pkt));
            *inner.interactive_counts.entry(local_id).or_insert(0) += 1;
            *inner.interactive_bytes.entry(local_id).or_insert(0) += pkt_bytes;
            inner.total_data_bytes = inner.total_data_bytes.saturating_add(pkt_bytes);
            self.update_active_stream_count(&inner);
            self.total_queued.fetch_add(1, Ordering::Release);
            drop(inner);
            self.tx_notify.notify_one();
            return Ok(());
        }

        if let std::collections::hash_map::Entry::Vacant(e) = inner.streams.entry(local_id) {
            e.insert(StreamQueue::new(stream_gen));
            self.update_active_stream_count(&inner);
        }
        let q = inner.streams.get_mut(&local_id).unwrap();
        if q.queued_bytes == 0 || q.queued_bytes.saturating_add(pkt_bytes) <= PER_STREAM_TX_CAP {
            let q_gen = q.generation;
            q.queued_bytes = q.queued_bytes.saturating_add(pkt_bytes);
            q.packets.push_back(pkt);
            let push_ring = if !q.in_ring {
                q.in_ring = true;
                true
            } else {
                false
            };
            if push_ring {
                inner.active_ring.push_back((local_id, q_gen));
            }
            inner.total_data_bytes = inner.total_data_bytes.saturating_add(pkt_bytes);
            self.total_queued.fetch_add(1, Ordering::Release);
            drop(inner);
            self.tx_notify.notify_one();
            return Ok(());
        }
        Err(Some((pkt, q.space_notify.clone(), q.closed.clone())))
    }

    /// Enqueue a data (`WRTE`) or ordered stream-end (`CLSE`) packet while preserving strict
    /// per-stream FIFO ordering and lost-wakeup-free backpressure.
    pub async fn send_data(&self, local_id: u32, mut pkt: Packet) -> bool {
        let pkt_bytes = pkt.payload.len().max(1);
        loop {
            let (returned_pkt, wait_notify, stream_closed) =
                match self.try_enqueue_locked(local_id, pkt, pkt_bytes) {
                    Ok(()) => return true,
                    Err(None) => return false,
                    Err(Some(wait)) => wait,
                };
            pkt = returned_pkt;

            // Register and enable the waiter BEFORE re-checking under lock so no `notify_waiters()`
            // from `try_pop`, `remove_stream`, or `close` can ever be lost.
            let notified = wait_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if stream_closed.load(Ordering::Acquire) {
                return false;
            }
            match self.try_enqueue_locked(local_id, pkt, pkt_bytes) {
                Ok(()) => return true,
                Err(None) => return false,
                Err(Some((p, next_notify, next_closed))) => {
                    pkt = p;
                    // If the StreamQueue was replaced/removed between checks, re-loop immediately
                    // instead of awaiting an orphaned `Notify`.
                    if !Arc::ptr_eq(&wait_notify, &next_notify)
                        || next_closed.load(Ordering::Acquire)
                    {
                        if next_closed.load(Ordering::Acquire) {
                            return false;
                        }
                        continue;
                    }
                }
            }

            notified.await;
            if stream_closed.load(Ordering::Acquire) {
                return false;
            }
        }
    }

    /// Daemon-style wrapper returning `Result<(), ()>`.
    #[inline]
    #[allow(clippy::result_unit_err)]
    pub async fn push_data(&self, local_id: u32, pkt: Packet) -> Result<(), ()> {
        if self.send_data(local_id, pkt).await {
            Ok(())
        } else {
            Err(())
        }
    }

    /// Enqueue a stream `CLSE` ordered strictly after all queued data packets for `local_id`.
    pub async fn push_stream_close(&self, local_id: u32, peer_id: u32) {
        let _ = self
            .send_data(local_id, Packet::clse(local_id, peer_id))
            .await;
    }

    /// Remove a closed stream's outbound queues in O(1), releasing any blocked producers and
    /// bumping the stream's generation so any stale queued entries in `interactive_queue` or
    /// `active_ring` are lazily discarded without O(N) `retain()` under the global lock.
    pub fn remove_stream(&self, local_id: u32) {
        let mut inner = self.inner.lock().unwrap();
        let mut dropped_pkts = 0usize;
        let mut freed_bytes = 0usize;

        inner.removed.insert(local_id);
        Self::alloc_generation(&mut inner, local_id);

        if let Some(q) = inner.streams.remove(&local_id) {
            dropped_pkts += q.packets.len();
            freed_bytes = freed_bytes.saturating_add(q.queued_bytes);
            q.closed.store(true, Ordering::Release);
            q.space_notify.notify_waiters();
        }

        if let Some(ibytes) = inner.interactive_bytes.remove(&local_id) {
            freed_bytes = freed_bytes.saturating_add(ibytes);
        }
        if let Some(icount) = inner.interactive_counts.remove(&local_id) {
            dropped_pkts += icount;
        }

        inner.total_data_bytes = inner.total_data_bytes.saturating_sub(freed_bytes);
        self.update_active_stream_count(&inner);
        if dropped_pkts > 0 {
            self.total_queued.fetch_sub(dropped_pkts, Ordering::Release);
        }
        if freed_bytes > 0 {
            let notify = inner.global_space_notify.clone();
            drop(inner);
            notify.notify_waiters();
        }
    }

    /// Pop the next packet to transmit: strict priority for control packets,
    /// high-priority interactive frames, then fair round-robin bulk streams,
    /// while strictly upholding per-stream FIFO ordering.
    pub async fn next_packet(&self) -> Option<Packet> {
        loop {
            let notified = self.tx_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            if let Some(pkt) = self.try_pop() {
                return Some(pkt);
            }
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            notified.await;
        }
    }

    /// Alias for `next_packet` (daemon compatibility).
    #[inline]
    pub async fn pop(&self) -> Option<Packet> {
        self.next_packet().await
    }

    fn dec_interactive_accounting(&self, inner: &mut Inner, lid: u32, pkt_bytes: usize) {
        if let Some(cnt) = inner.interactive_counts.get_mut(&lid) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                inner.interactive_counts.remove(&lid);
                inner.interactive_bytes.remove(&lid);
                self.update_active_stream_count(inner);
                return;
            }
        }
        if let Some(bytes) = inner.interactive_bytes.get_mut(&lid) {
            *bytes = bytes.saturating_sub(pkt_bytes);
            if *bytes == 0 {
                inner.interactive_bytes.remove(&lid);
            }
        }
    }

    /// Pop the next live interactive packet, lazily discarding any stale-generation entries
    /// left behind by `remove_stream()`.
    fn pop_live_interactive(inner: &mut Inner) -> Option<(u32, Packet)> {
        while let Some((lid, stream_gen, pkt)) = inner.interactive_queue.pop_front() {
            if inner.generations.get(&lid).copied() == Some(stream_gen)
                && !inner.removed.contains(&lid)
            {
                return Some((lid, pkt));
            }
        }
        None
    }

    fn try_pop(&self) -> Option<Packet> {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return None;
        }

        // 1. Strict priority: control packets (OPEN / OKAY / CLSE) always go first.
        if let Some(pkt) = inner.ctrl_queue.pop_front() {
            let bytes = pkt.payload.len().max(1);
            inner.ctrl_queued_bytes = inner.ctrl_queued_bytes.saturating_sub(bytes);
            self.total_queued.fetch_sub(1, Ordering::Release);
            return Some(pkt);
        }

        // 2. Low-latency interactive tier (small RPC frames <= 4 KiB), with anti-starvation yield.
        let has_bulk = !inner.streams.is_empty();
        if !inner.interactive_counts.is_empty()
            && (!has_bulk || inner.interactive_streak < MAX_INTERACTIVE_BURST)
            && let Some((lid, pkt)) = Self::pop_live_interactive(&mut inner)
        {
            let bytes = pkt.payload.len().max(1);
            self.dec_interactive_accounting(&mut inner, lid, bytes);
            inner.total_data_bytes = inner.total_data_bytes.saturating_sub(bytes);
            inner.interactive_streak += 1;
            self.total_queued.fetch_sub(1, Ordering::Release);
            let g_notify = inner.global_space_notify.clone();
            drop(inner);
            g_notify.notify_waiters();
            return Some(pkt);
        }

        // 3. Fair Round-Robin across bulk streams, skipping any stream that still has an earlier
        //    packet queued in `interactive_queue` (guarantees strict per-stream FIFO!).
        let ring_candidates = inner.active_ring.len();
        for _ in 0..ring_candidates {
            let Some((local_id, ring_gen)) = inner.active_ring.pop_front() else {
                break;
            };
            if inner.generations.get(&local_id).copied() != Some(ring_gen)
                || inner.removed.contains(&local_id)
            {
                // Lazily discard stale ring entry from a removed stream.
                continue;
            }

            if inner
                .interactive_counts
                .get(&local_id)
                .copied()
                .unwrap_or(0)
                > 0
            {
                // This stream has an earlier small packet still in `interactive_queue`.
                // Keep it in `active_ring` and try another eligible bulk stream.
                inner.active_ring.push_back((local_id, ring_gen));
                continue;
            }

            let Some(q) = inner.streams.get_mut(&local_id) else {
                continue;
            };

            if let Some(pkt) = q.packets.pop_front() {
                let bytes = pkt.payload.len().max(1);
                q.queued_bytes = q.queued_bytes.saturating_sub(bytes);
                let notify = q.space_notify.clone();
                let still_has_more = !q.packets.is_empty();
                if still_has_more {
                    inner.active_ring.push_back((local_id, ring_gen));
                } else {
                    q.in_ring = false;
                    // Reclaim idle StreamQueue so active_stream_count stays accurate and bounded.
                    inner.streams.remove(&local_id);
                    self.update_active_stream_count(&inner);
                }
                inner.total_data_bytes = inner.total_data_bytes.saturating_sub(bytes);
                inner.interactive_streak = 0;
                self.total_queued.fetch_sub(1, Ordering::Release);
                let g_notify = inner.global_space_notify.clone();
                drop(inner);
                notify.notify_waiters();
                g_notify.notify_waiters();
                return Some(pkt);
            } else {
                q.in_ring = false;
                inner.streams.remove(&local_id);
                self.update_active_stream_count(&inner);
            }
        }

        // Fallback: all bulk streams were either empty or waiting behind their own earlier
        // interactive frames — drain interactive queue now.
        if let Some((lid, pkt)) = Self::pop_live_interactive(&mut inner) {
            let bytes = pkt.payload.len().max(1);
            self.dec_interactive_accounting(&mut inner, lid, bytes);
            inner.total_data_bytes = inner.total_data_bytes.saturating_sub(bytes);
            inner.interactive_streak = 0;
            self.total_queued.fetch_sub(1, Ordering::Release);
            let g_notify = inner.global_space_notify.clone();
            drop(inner);
            g_notify.notify_waiters();
            return Some(pkt);
        }

        None
    }

    /// Close the scheduler, immediately draining all pending queues so `next_packet()` returns
    /// `None` without blocking on dead/stalled peers, and wake all waiting producers and consumers.
    pub fn close(&self) {
        let mut inner = self.inner.lock().unwrap();
        self.close_and_drain(&mut inner);
        drop(inner);
        self.tx_notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Command;
    use bytes::Bytes;

    #[tokio::test]
    async fn control_and_interactive_packets_preempt_bulk_and_bulk_interleaves_fairly() {
        let sched = TxScheduler::new();

        for i in 0..2u8 {
            assert!(
                sched
                    .send_data(1, Packet::wrte(1, 10, Bytes::from(vec![i; 8192]), true))
                    .await
            );
            assert!(
                sched
                    .send_data(3, Packet::wrte(3, 30, Bytes::from(vec![i; 8192]), true))
                    .await
            );
        }
        assert!(
            sched
                .send_data(2, Packet::wrte(2, 20, Bytes::from(vec![7; 64]), true))
                .await
        );
        assert!(sched.send_control(Packet::okay(2, 20, Some(65536), true)));

        let p0 = sched.next_packet().await.unwrap();
        assert_eq!(p0.header.command, Command::Okay);

        let p1 = sched.next_packet().await.unwrap();
        assert_eq!(p1.header.arg0, 2);

        let mut order = Vec::new();
        for _ in 0..4 {
            let p = sched.next_packet().await.unwrap();
            order.push(p.header.arg0);
        }
        assert_eq!(order, vec![1, 3, 1, 3]);
        assert!(sched.is_empty());
    }

    #[tokio::test]
    async fn strict_per_stream_fifo_never_reorders_under_interactive_burst() {
        let sched = TxScheduler::new();

        // Fill interactive_streak past MAX_INTERACTIVE_BURST using stream 99.
        for seq in 0..(MAX_INTERACTIVE_BURST as u8) {
            assert!(
                sched
                    .send_data(99, Packet::wrte(99, 99, Bytes::from(vec![seq; 32]), true))
                    .await
            );
        }

        // Stream 7 sends a small packet (seq=1) -> interactive_queue,
        // immediately followed by a large packet (seq=2) -> bulk queue,
        // immediately followed by another small packet (seq=3) -> bulk queue!
        assert!(
            sched
                .send_data(7, Packet::wrte(7, 70, Bytes::from(vec![1u8; 64]), true))
                .await
        );
        assert!(
            sched
                .send_data(7, Packet::wrte(7, 70, Bytes::from(vec![2u8; 8192]), true))
                .await
        );
        assert!(
            sched
                .send_data(7, Packet::wrte(7, 70, Bytes::from(vec![3u8; 64]), true))
                .await
        );

        let mut stream7_seqs = Vec::new();
        while !sched.is_empty() {
            let pkt = sched.next_packet().await.unwrap();
            if pkt.header.arg0 == 7 {
                stream7_seqs.push(pkt.payload[0]);
            }
        }
        assert_eq!(
            stream7_seqs,
            vec![1, 2, 3],
            "stream 7 packets were reordered across interactive/bulk tiers!"
        );
    }

    #[tokio::test]
    async fn remove_stream_maintains_exact_total_queued_and_clean_close() {
        let sched = TxScheduler::new();

        assert!(
            sched
                .send_data(10, Packet::wrte(10, 1, Bytes::from(vec![1u8; 64]), true))
                .await
        );
        assert!(
            sched
                .send_data(10, Packet::wrte(10, 1, Bytes::from(vec![2u8; 8192]), true))
                .await
        );
        assert_eq!(sched.total_queued(), 2);

        sched.remove_stream(10);
        assert_eq!(sched.total_queued(), 0);
        assert!(sched.is_empty());

        sched.close();
        assert!(sched.next_packet().await.is_none());
    }

    #[tokio::test]
    async fn removed_stream_cannot_be_resurrected() {
        let sched = TxScheduler::new();
        assert!(sched.send_data(5, Packet::wrte(5, 9, Bytes::from_static(b"a"), true)).await);
        sched.remove_stream(5);
        assert!(
            !sched.send_data(5, Packet::wrte(5, 9, Bytes::from_static(b"b"), true)).await,
            "WRTE after remove_stream must be refused"
        );
        assert!(sched.is_empty());
        // Control packets (the abortive CLSE) still go out.
        assert!(sched.send_control(Packet::clse(5, 9)));
    }

    #[test]
    fn control_overflow_closes_instead_of_dropping() {
        let sched = TxScheduler::new();
        for _ in 0..CTRL_QUEUE_MAX_PACKETS {
            assert!(sched.send_control(Packet::okay(1, 2, None, true)));
        }
        assert!(!sched.send_control(Packet::clse(1, 2)));
        assert!(sched.closed.load(Ordering::Acquire), "overflow must close the transport");
        assert!(sched.is_empty(), "overflow must drain queues immediately");
    }

    #[tokio::test]
    async fn close_drains_queues_and_register_stream_allows_id_reuse() {
        let sched = TxScheduler::new();
        sched.register_stream(42);
        assert!(sched.send_data(42, Packet::wrte(42, 1, Bytes::from_static(b"old"), true)).await);
        sched.remove_stream(42);
        // Reuse local_id 42 via register_stream (M-01): new packets must succeed & old dropped.
        sched.register_stream(42);
        assert!(sched.send_data(42, Packet::wrte(42, 2, Bytes::from_static(b"new"), true)).await);
        let popped = sched.next_packet().await.unwrap();
        assert_eq!(popped.payload, Bytes::from_static(b"new"));

        // C-13: close() drains queued data/control packets immediately.
        assert!(sched.send_data(42, Packet::wrte(42, 2, Bytes::from_static(b"queued"), true)).await);
        assert!(sched.send_control(Packet::okay(42, 2, None, true)));
        sched.close();
        assert!(sched.is_empty());
        assert_eq!(sched.total_queued(), 0);
        assert!(sched.next_packet().await.is_none());
    }
}
