//! Persistent USB FunctionFS link (AOSP `UsbFfsConnection` semantics) shared by `adbd` and
//! `minadbd`.
//!
//! Between FunctionFS ENABLE and DISABLE/UNBIND one link owns the bulk endpoints (one reader
//! thread, one writer) and multiplexes ADB sessions over in-process packet channels:
//! - every host `CNXN` starts a fresh session (AOSP `handle_new_connection`; the previous session's
//!   channels are dropped, so it exits through its normal cleanup path — no task abort);
//! - packets before the first `CNXN` are ignored;
//! - a session that ends on its own (auth rejected, key revoked, ...) leaves the link up, waiting
//!   for the next `CNXN`, unless `keep_going` says the session result ends the link.

use std::future::Future;
use std::time::Duration;

use adb_proto::{Command, Packet};
use adb_transport::{PacketReader, PacketWriter};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info};

const SESSION_QUEUE: usize = 256;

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

enum SessionEvent<T> {
    Out(Option<Packet>),
    Done(Result<T, tokio::task::JoinError>),
}

struct Session<T> {
    to_session: mpsc::Sender<Packet>,
    from_session: mpsc::Receiver<Packet>,
    task: JoinHandle<T>,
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
    mut writer: PacketWriter,
    mut cancel: oneshot::Receiver<()>,
    mut spawn_session: F,
    keep_going: impl Fn(&T) -> bool,
) -> LinkEnd<T>
where
    T: Send + 'static,
    F: FnMut(PacketReader, PacketWriter) -> Fut,
    Fut: Future<Output = T> + Send + 'static,
{
    let mut cur: Option<Session<T>> = None;
    loop {
        tokio::select! {
            _ = &mut cancel => return LinkEnd::Cancelled,
            pkt = reader.read_packet() => {
                let pkt = match pkt {
                    Ok(p) => p,
                    Err(e) => {
                        debug!("USB link read ended: {e}");
                        return LinkEnd::TransportClosed;
                    }
                };
                if pkt.header.command == Command::Cnxn {
                    if cur.take().is_some() {
                        info!("USB host sent a new CNXN; resetting the ADB session");
                    }
                    let (to_session, in_rx) = mpsc::channel(SESSION_QUEUE);
                    let (out_tx, from_session) = mpsc::channel(SESSION_QUEUE);
                    let _ = to_session.send(pkt).await;
                    let task = tokio::spawn(spawn_session(
                        PacketReader::Channel(in_rx),
                        PacketWriter::Channel(out_tx),
                    ));
                    cur = Some(Session { to_session, from_session, task });
                } else if let Some(sess) = &cur
                    && sess.to_session.send(pkt).await.is_err()
                {
                    // Session stopped reading; its result is picked up by the task branch.
                }
            }
            ev = async {
                match cur.as_mut() {
                    Some(s) => tokio::select! {
                        biased;
                        p = s.from_session.recv() => SessionEvent::Out(p),
                        r = &mut s.task => SessionEvent::Done(r),
                    },
                    None => std::future::pending().await,
                }
            } => match ev {
                SessionEvent::Out(Some(pkt)) => {
                    let idle = cur.as_ref().is_none_or(|s| s.from_session.is_empty());
                    if !write_out(&mut writer, &pkt, idle).await {
                        return LinkEnd::TransportClosed;
                    }
                }
                // The session dropped its writer; its task result follows.
                SessionEvent::Out(None) => {}
                SessionEvent::Done(res) => {
                    let mut sess = cur.take().expect("session present");
                    // Flush what the session queued before finishing (final OKAY/CLSE/...).
                    while let Ok(Some(pkt)) =
                        tokio::time::timeout(Duration::from_secs(2), sess.from_session.recv()).await
                    {
                        let idle = sess.from_session.is_empty();
                        if !write_out(&mut writer, &pkt, idle).await {
                            return LinkEnd::TransportClosed;
                        }
                    }
                    match res {
                        Ok(v) if !keep_going(&v) => return LinkEnd::Session(v),
                        Ok(_) => debug!("USB session finished; waiting for the next CNXN"),
                        Err(e) => debug!("USB session task failed: {e}"),
                    }
                }
            },
        }
    }
}
