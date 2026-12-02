//! Persistent USB FunctionFS link (AOSP `UsbFfsConnection` semantics) shared by `adbd` and
//! `minadbd`.
//!
//! Between FunctionFS ENABLE and DISABLE/UNBIND one link owns the bulk endpoints (one reader
//! thread, one writer) and multiplexes ADB sessions over in-process packet channels:
//! - every host `CNXN` starts a fresh session (AOSP `handle_new_connection`). The previous session
//!   is stopped first: its channels are dropped so it can exit through its normal cleanup path,
//!   and if it has not finished within [`OLD_SESSION_GRACE`] it is aborted and awaited, so it
//!   can never keep holding shared resources (recovery IPC, FUSE mount, ...) next to the new one;
//! - packets before the first `CNXN` are ignored;
//! - a session that ends on its own (auth rejected, key revoked, ...) leaves the link up, waiting
//!   for the next `CNXN`, unless `keep_going` says the session result ends the link.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use adb_proto::{Command, Packet};
use adb_transport::{PacketReader, PacketWriter};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info};

const SESSION_QUEUE: usize = 256;

/// How long a session replaced by a new `CNXN` may take to wind down before it is aborted.
const OLD_SESSION_GRACE: Duration = Duration::from_millis(500);

/// Stop a session replaced by a new `CNXN`: wait briefly for a natural exit (its channels are
/// already dropped), then abort it and wait until it is really gone.
async fn stop_old_session<T>(mut task: JoinHandle<T>) {
    if tokio::time::timeout(OLD_SESSION_GRACE, &mut task).await.is_err() {
        task.abort();
        let _ = task.await;
    }
}

/// Why a link stopped.
#[derive(Debug)]
pub enum LinkEnd<T> {
    /// `cancel` fired (DISABLE / UNBIND / re-ENABLE).
    Cancelled,
    /// The bulk endpoints failed or reached EOF.
    TransportClosed,
    /// A session finished with a result for which `keep_going` returned false.
    Session(T),
}

type WriteFuture = Pin<Box<dyn Future<Output = (PacketWriter, bool)> + Send>>;

enum TxState {
    Idle(Option<PacketWriter>),
    Writing(WriteFuture),
}

impl TxState {
    fn is_idle(&self) -> bool {
        matches!(self, Self::Idle(Some(_)))
    }

    fn is_writing(&self) -> bool {
        matches!(self, Self::Writing(_))
    }

    fn take_idle(&mut self) -> PacketWriter {
        match self {
            Self::Idle(w) => w.take().expect("idle USB writer present"),
            Self::Writing(_) => unreachable!("take_idle called while USB write in flight"),
        }
    }
}

async fn write_out(writer: &mut PacketWriter, pkt: &Packet, idle: bool) -> bool {
    if writer.write_packet(pkt).await.is_err() {
        return false;
    }
    if (idle || pkt.payload.len() <= 4096) && writer.flush().await.is_err() {
        return false;
    }
    true
}

/// Run a link until cancelled, the transport dies, or a session result ends it.
pub async fn run_usb_link<T, F, Fut>(
    mut reader: PacketReader,
    writer: PacketWriter,
    mut cancel: oneshot::Receiver<()>,
    mut spawn_session: F,
    keep_going: impl Fn(&T) -> bool,
) -> LinkEnd<T>
where
    T: Send + 'static,
    F: FnMut(PacketReader, PacketWriter) -> Fut,
    Fut: Future<Output = T> + Send + 'static,
{
    let mut tx = TxState::Idle(Some(writer));
    let mut sess_in: Option<mpsc::Sender<Packet>> = None;
    let mut sess_out: Option<mpsc::Receiver<Packet>> = None;
    let mut sess_task: Option<JoinHandle<T>> = None;
    let mut pending_in: Option<Packet> = None;

    loop {
        tokio::select! {
            _ = &mut cancel => return LinkEnd::Cancelled,

            pkt = reader.read_packet(), if pending_in.is_none() => {
                let pkt = match pkt {
                    Ok(p) => p,
                    Err(e) => {
                        debug!("USB link read ended: {e}");
                        return LinkEnd::TransportClosed;
                    }
                };
                if pkt.header.command == Command::Cnxn {
                    // Drop the old session's channels first so it sees EOF, then make sure it
                    // has stopped before the new session starts.
                    drop(sess_in.take());
                    drop(sess_out.take());
                    pending_in = None;
                    if let Some(old) = sess_task.take() {
                        info!("USB host sent a new CNXN; resetting the ADB session");
                        // Keep honouring `cancel` while the old session winds down.
                        tokio::select! {
                            _ = &mut cancel => return LinkEnd::Cancelled,
                            _ = stop_old_session(old) => {}
                        }
                    }

                    let (to_session, in_rx) = mpsc::channel(SESSION_QUEUE);
                    let (out_tx, from_session) = mpsc::channel(SESSION_QUEUE);
                    // Fresh channel of capacity SESSION_QUEUE always accepts the first packet.
                    let _ = to_session.try_send(pkt);
                    let task = tokio::spawn(spawn_session(
                        PacketReader::Channel(in_rx),
                        PacketWriter::Channel(out_tx),
                    ));
                    sess_in = Some(to_session);
                    sess_out = Some(from_session);
                    sess_task = Some(task);
                } else if let Some(tx_in) = sess_in.as_ref() {
                    match tx_in.try_send(pkt) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(pkt)) => {
                            // Hold single inbound packet and reserve a slot inside `select!` so
                            // outbound writes and `cancel` continue making progress (no ABBA deadlock).
                            pending_in = Some(pkt);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            // Session stopped reading; its result is picked up by the task branch.
                            sess_in = None;
                        }
                    }
                }
            }

            permit = async {
                sess_in
                    .as_ref()
                    .expect("sess_in present")
                    .clone()
                    .reserve_owned()
                    .await
            }, if pending_in.is_some() && sess_in.is_some() => {
                match permit {
                    Ok(permit) => {
                        if let Some(pkt) = pending_in.take() {
                            permit.send(pkt);
                        }
                    }
                    Err(_) => {
                        pending_in = None;
                        sess_in = None;
                    }
                }
            }

            (writer, ok) = async {
                match &mut tx {
                    TxState::Writing(fut) => fut.await,
                    TxState::Idle(_) => unreachable!(),
                }
            }, if tx.is_writing() => {
                if !ok {
                    return LinkEnd::TransportClosed;
                }
                tx = TxState::Idle(Some(writer));
            }

            out = async {
                sess_out.as_mut().expect("sess_out present").recv().await
            }, if tx.is_idle() && sess_out.is_some() => {
                match out {
                    Some(pkt) => {
                        let idle = sess_out.as_ref().is_none_or(|rx| rx.is_empty());
                        let mut writer = tx.take_idle();
                        tx = TxState::Writing(Box::pin(async move {
                            let ok = write_out(&mut writer, &pkt, idle).await;
                            (writer, ok)
                        }));
                    }
                    // The session dropped its writer: disable this branch so `sess_task` is
                    // polled cleanly instead of livelocking at 100% CPU.
                    None => {
                        sess_out = None;
                    }
                }
            }

            res = async {
                sess_task.as_mut().expect("sess_task present").await
            }, if sess_task.is_some() => {
                sess_task = None;
                sess_in = None;
                pending_in = None;
                let remaining_out = sess_out.take();

                // Finish any in-flight write (while still honouring `cancel`) before draining
                // remaining outbound packets or returning `LinkEnd::Session`.
                if tx.is_writing() {
                    let TxState::Writing(fut) = std::mem::replace(&mut tx, TxState::Idle(None)) else {
                        unreachable!();
                    };
                    let (writer, ok) = tokio::select! {
                        _ = &mut cancel => return LinkEnd::Cancelled,
                        r = fut => r,
                    };
                    if !ok {
                        return LinkEnd::TransportClosed;
                    }
                    tx = TxState::Idle(Some(writer));
                }

                // Flush what the session queued before finishing (final OKAY/CLSE/...).
                if let Some(mut rx) = remaining_out {
                    let mut writer = tx.take_idle();
                    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    loop {
                        let next_pkt = tokio::select! {
                            _ = &mut cancel => return LinkEnd::Cancelled,
                            r = tokio::time::timeout_at(drain_deadline, rx.recv()) => match r {
                                Ok(Some(pkt)) => pkt,
                                Ok(None) | Err(_) => break,
                            },
                        };
                        let idle = rx.is_empty();
                        let ok = tokio::select! {
                            _ = &mut cancel => return LinkEnd::Cancelled,
                            ok = write_out(&mut writer, &next_pkt, idle) => ok,
                        };
                        if !ok {
                            return LinkEnd::TransportClosed;
                        }
                    }
                    tx = TxState::Idle(Some(writer));
                }

                match res {
                    Ok(v) if !keep_going(&v) => return LinkEnd::Session(v),
                    Ok(_) => debug!("USB session finished; waiting for the next CNXN"),
                    Err(e) => debug!("USB session task failed: {e}"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn cnxn_pkt() -> Packet {
        Packet::cnxn(adb_proto::A_VERSION, adb_proto::MAX_PAYLOAD, b"host::\0".to_vec())
    }

    fn wrte_pkt(seq: u32) -> Packet {
        Packet::wrte(1, 2, Bytes::copy_from_slice(&seq.to_le_bytes()), true)
    }

    /// Regression for C-01 (100% CPU livelock): when a session drops its `PacketWriter` and then
    /// finishes after a brief delay, `run_usb_link` must disable `from_session`, avoid spinning,
    /// flush queued packets, and observe `sess_task` completion promptly.
    #[tokio::test]
    async fn natural_exit_after_writer_drop_does_not_livelock() {
        let (host_tx, link_in_rx) = mpsc::channel(16);
        let (link_out_tx, mut host_rx) = mpsc::channel(16);
        let (_cancel_tx, cancel_rx) = oneshot::channel();

        host_tx.send(cnxn_pkt()).await.unwrap();

        let link = tokio::spawn(run_usb_link(
            PacketReader::Channel(link_in_rx),
            PacketWriter::Channel(link_out_tx),
            cancel_rx,
            |mut r, mut w| async move {
                let first = r.read_packet().await.unwrap();
                assert_eq!(first.header.command, Command::Cnxn);
                w.write_packet(&wrte_pkt(42)).await.unwrap();
                w.write_packet(&Packet::clse(1, 2)).await.unwrap();
                // Explicitly drop the writer before exiting, triggering `from_session -> None`
                // while `sess_task` is still running.
                drop(w);
                tokio::time::sleep(Duration::from_millis(50)).await;
                99u32
            },
            |_| false,
        ));

        let end = tokio::time::timeout(Duration::from_secs(2), link)
            .await
            .expect("run_usb_link livelocked instead of observing task exit")
            .unwrap();
        assert!(matches!(end, LinkEnd::Session(99)));

        let p1 = host_rx.recv().await.unwrap();
        assert_eq!(p1.header.command, Command::Wrte);
        let p2 = host_rx.recv().await.unwrap();
        assert_eq!(p2.header.command, Command::Clse);
    }

    /// Regression for C-01 (full-duplex ABBA deadlock): simultaneously saturating both inbound
    /// and outbound bounded channels (> 2 * SESSION_QUEUE packets) must make progress without
    /// deadlocking.
    #[tokio::test]
    async fn full_duplex_backpressure_does_not_deadlock() {
        const COUNT: u32 = (SESSION_QUEUE as u32) * 2 + 64;
        let (host_tx, link_in_rx) = mpsc::channel(4);
        let (link_out_tx, mut host_rx) = mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = oneshot::channel();

        let link = tokio::spawn(run_usb_link(
            PacketReader::Channel(link_in_rx),
            PacketWriter::Channel(link_out_tx),
            cancel_rx,
            |mut r, mut w| async move {
                let _cnxn = r.read_packet().await.unwrap();
                // First push more than SESSION_QUEUE packets outbound BEFORE draining inbound,
                // reproducing the single-task full-duplex ABBA pattern.
                for i in 0..COUNT {
                    w.write_packet(&wrte_pkt(i)).await.unwrap();
                }
                for i in 0..COUNT {
                    let p = r.read_packet().await.unwrap();
                    assert_eq!(p.payload.as_ref(), &i.to_le_bytes());
                }
                true
            },
            |_| false,
        ));

        // Concurrently blast COUNT inbound packets while draining COUNT outbound packets.
        let producer = tokio::spawn(async move {
            host_tx.send(cnxn_pkt()).await.unwrap();
            for i in 0..COUNT {
                host_tx.send(wrte_pkt(i)).await.unwrap();
            }
            host_tx
        });
        let consumer = tokio::spawn(async move {
            for i in 0..COUNT {
                let p = host_rx.recv().await.unwrap();
                assert_eq!(p.payload.as_ref(), &i.to_le_bytes());
            }
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            let _keep_tx = producer.await.unwrap();
            consumer.await.unwrap();
            let end = link.await.unwrap();
            assert!(matches!(end, LinkEnd::Session(true)));
        })
        .await
        .expect("full-duplex backpressure deadlocked");
    }

    /// Regression for C-01 (blocked cancel): firing `cancel` while the outbound writer is stalled
    /// on a full channel must terminate `run_usb_link` immediately.
    #[tokio::test]
    async fn cancel_preempts_stalled_writer() {
        let (host_tx, link_in_rx) = mpsc::channel(16);
        // Capacity 1 with nobody reading: the second outbound packet stalls `write_out`.
        let (link_out_tx, _stalled_host_rx) = mpsc::channel(1);
        let (cancel_tx, cancel_rx) = oneshot::channel();

        host_tx.send(cnxn_pkt()).await.unwrap();

        let link = tokio::spawn(run_usb_link(
            PacketReader::Channel(link_in_rx),
            PacketWriter::Channel(link_out_tx),
            cancel_rx,
            |mut r, mut w| async move {
                let _ = r.read_packet().await;
                let _ = w.write_packet(&wrte_pkt(1)).await;
                let _ = w.write_packet(&wrte_pkt(2)).await;
                let _ = w.write_packet(&wrte_pkt(3)).await;
                let _ = r.read_packet().await;
            },
            |_| true,
        ));

        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = cancel_tx.send(());

        let end = tokio::time::timeout(Duration::from_millis(500), link)
            .await
            .expect("cancel blocked behind stalled writer")
            .unwrap();
        assert!(matches!(end, LinkEnd::Cancelled));
    }

    /// Regression for L1: a new `CNXN` must stop the previous session (abort it if it does not
    /// exit on its own) BEFORE the new session starts, so the old one cannot keep holding shared
    /// resources such as minadbd's recovery IPC mutex or FUSE mount.
    #[tokio::test]
    async fn new_cnxn_stops_previous_session_before_starting_next() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};

        struct Held(Arc<AtomicU32>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let (host_tx, link_in_rx) = mpsc::channel(16);
        let (link_out_tx, _host_rx) = mpsc::channel(16);
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let live = Arc::new(AtomicU32::new(0));
        let max_live = Arc::new(AtomicU32::new(0));
        let started = Arc::new(AtomicU32::new(0));

        let (l, m, st) = (live.clone(), max_live.clone(), started.clone());
        let link = tokio::spawn(run_usb_link(
            PacketReader::Channel(link_in_rx),
            PacketWriter::Channel(link_out_tx),
            cancel_rx,
            move |_r, _w| {
                let (l, m, st) = (l.clone(), m.clone(), st.clone());
                async move {
                    let now = l.fetch_add(1, Ordering::SeqCst) + 1;
                    m.fetch_max(now, Ordering::SeqCst);
                    st.fetch_add(1, Ordering::SeqCst);
                    let _held = Held(l);
                    // Ignores EOF on its channels: only an abort stops it.
                    std::future::pending::<()>().await;
                }
            },
            |_| true,
        ));

        host_tx.send(cnxn_pkt()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(started.load(Ordering::SeqCst), 1);
        host_tx.send(cnxn_pkt()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while started.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("second session never started");
        assert_eq!(live.load(Ordering::SeqCst), 1, "old session was not stopped");
        assert_eq!(max_live.load(Ordering::SeqCst), 1, "sessions overlapped");

        let _ = cancel_tx.send(());
        let end = tokio::time::timeout(Duration::from_secs(2), link)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(end, LinkEnd::Cancelled));
    }
}
