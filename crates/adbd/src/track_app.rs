//! Android 11+ `track-app` service (`adb.proto.AppProcesses` protobuf streaming) for Android Studio.
//!
//! Emits 4-hex-digit length-prefixed serialized `adb_proto::proto::AppProcesses` frames whenever
//! the set of debuggable/profileable processes changes.

use std::collections::BTreeMap;
use std::sync::Arc;

use adb_proto::proto::{AppProcesses, ProcessEntry};
use bytes::Bytes;
use prost::Message;
use tokio::sync::{Mutex, broadcast};

use crate::stream::DeviceStream;

#[derive(Clone)]
pub struct AppProcessRegistry {
    processes: Arc<Mutex<BTreeMap<i64, ProcessEntry>>>,
    change_tx: broadcast::Sender<()>,
}

impl Default for AppProcessRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AppProcessRegistry {
    pub fn new() -> Self {
        let (change_tx, _) = broadcast::channel(64);
        Self {
            processes: Arc::new(Mutex::new(BTreeMap::new())),
            change_tx,
        }
    }

    pub async fn upsert(&self, entry: ProcessEntry) {
        self.processes.lock().await.insert(entry.pid, entry);
        let _ = self.change_tx.send(());
    }

    pub async fn remove(&self, pid: i64) {
        if self.processes.lock().await.remove(&pid).is_some() {
            let _ = self.change_tx.send(());
        }
    }

    pub async fn snapshot(&self) -> AppProcesses {
        let map = self.processes.lock().await;
        AppProcesses {
            process: map.values().cloned().collect(),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.change_tx.subscribe()
    }
}

/// Handle `track-app` service: streams `4-hex-len` + `AppProcesses` protobuf binary frames.
pub async fn handle_track_app(registry: AppProcessRegistry, stream: DeviceStream) {
    let (mut stream_r, stream_w) = stream.split();
    let mut rx = registry.subscribe();
    let mut last_payload: Option<Vec<u8>> = None;

    loop {
        let mut proto = registry.snapshot().await;
        let mut encoded = proto.encode_to_vec();
        // The 4-hex-digit length prefix caps a frame at 0xffff bytes. Never cut the
        // protobuf mid-message (that yields an undecodable frame): drop whole entries instead.
        while encoded.len() > 0xffff && !proto.process.is_empty() {
            proto.process.pop();
            encoded = proto.encode_to_vec();
        }
        if last_payload.as_ref() != Some(&encoded) {
            let len = encoded.len();
            let mut framed = Vec::with_capacity(4 + len);
            framed.extend_from_slice(format!("{len:04x}").as_bytes());
            framed.extend_from_slice(&encoded);
            if stream_w.send(Bytes::from(framed)).await.is_err() {
                break;
            }
            last_payload = Some(encoded);
        }

        tokio::select! {
            res = rx.recv() => {
                match res {
                    Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            msg = stream_r.recv() => {
                // Inbound data is ignored; only peer CLSE terminates the tracker.
                if msg.is_none() {
                    break;
                }
            }
        }
    }
    stream_w.close().await;
}
