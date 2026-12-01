//! In-daemon sideload receiver (`sideload-host:` block pull and legacy `sideload:` push).
//!
//! Real recovery installs are served by the `minadbd` binary through the pure-Rust FUSE
//! provider; this module keeps the protocol endpoints available in the main daemon for
//! host-side compatibility testing. Packages larger than the in-memory capture limit are
//! spilled to a private, uniquely named `0600` temp file that is always removed afterwards.

use std::path::PathBuf;

use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tracing::{debug, error, info};

use crate::stream::DeviceStream;

static LAST_SIDELOAD_DATA: Mutex<Option<Vec<u8>>> = Mutex::const_new(None);

/// Return the bytes received during the most recent `sideload` or `sideload-host` session
/// (bounded in-memory capture for tests; oversized packages are streamed without RAM bloat).
pub async fn get_last_sideload_data() -> Option<Vec<u8>> {
    LAST_SIDELOAD_DATA.lock().await.clone()
}

/// Reset the stored sideload data (for testing).
pub async fn clear_last_sideload_data() {
    *LAST_SIDELOAD_DATA.lock().await = None;
}

const MAX_SIDELOAD_FILE_SIZE: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
const MIN_SIDELOAD_BLOCK_SIZE: u64 = 4096; // 4 KiB
const MAX_SIDELOAD_BLOCK_SIZE: u64 = 16 * 1024 * 1024; // 16 MiB
const MAX_SIDELOAD_BLOCKS: u64 = 99_999_999; // fits 8-digit ASCII wire block index
/// Maximum bytes retained in `LAST_SIDELOAD_DATA` test buffer (16 MiB) to prevent OOM.
const MAX_IN_MEMORY_CAPTURE: u64 = 16 * 1024 * 1024;

/// Payload sink: bounded RAM capture or a private spill file (cleaned up automatically on Drop).
enum Sink {
    Memory(Vec<u8>),
    Spill {
        path: Option<PathBuf>,
        file: Option<tokio::fs::File>,
    },
}

impl Drop for Sink {
    fn drop(&mut self) {
        if let Sink::Spill { path, file } = self {
            drop(file.take());
            if let Some(p) = path.take() {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

impl Sink {
    async fn new(file_size: u64) -> std::io::Result<Self> {
        if file_size <= MAX_IN_MEMORY_CAPTURE {
            return Ok(Sink::Memory(Vec::with_capacity(
                usize::try_from(file_size.min(1024 * 1024)).unwrap_or(0),
            )));
        }
        let mut rnd = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
        let path = std::env::temp_dir().join(format!(
            "radbd_sideload_{}_{:016x}.zip",
            std::process::id(),
            u64::from_le_bytes(rnd)
        ));
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).mode(0o600);
        }
        let file = opts.open(&path).await?;
        Ok(Sink::Spill {
            path: Some(path),
            file: Some(file),
        })
    }

    async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Sink::Memory(v) => {
                v.extend_from_slice(data);
                Ok(())
            }
            Sink::Spill { file: Some(f), .. } => f.write_all(data).await,
            Sink::Spill { file: None, .. } => Err(std::io::Error::other("sideload sink closed")),
        }
    }

    /// Flush and release the sink, returning the in-memory capture (if any).
    async fn finish(mut self) -> std::io::Result<Option<Vec<u8>>> {
        match &mut self {
            Sink::Memory(v) => Ok(Some(std::mem::take(v))),
            Sink::Spill { path, file } => {
                let res = match file.take() {
                    Some(mut f) => f.flush().await,
                    None => Ok(()),
                };
                if let Some(p) = path.take() {
                    let _ = tokio::fs::remove_file(&p).await;
                }
                res.map(|_| None)
            }
        }
    }

    async fn abort(mut self) {
        if let Sink::Spill { path, file } = &mut self {
            drop(file.take());
            if let Some(p) = path.take() {
                let _ = tokio::fs::remove_file(&p).await;
            }
        }
    }
}

/// Handle Android recovery sideload requests:
/// - Modern block-based pull: `sideload-host:<file_size>:<block_size>`
/// - Legacy streaming push: `sideload:<file_size>`
pub async fn handle_sideload_service(service_req: &str, stream: DeviceStream) {
    let (mut stream_r, stream_w) = stream.split();

    if let Some(rest) = service_req.strip_prefix("sideload-host:") {
        let mut parts = rest.split(':');
        let (Some(fs), Some(bs)) = (parts.next(), parts.next()) else {
            error!(service_req, "invalid sideload-host syntax");
            stream_w.close().await;
            return;
        };
        let (Ok(file_size), Ok(block_size)) = (fs.parse::<u64>(), bs.parse::<u64>()) else {
            error!(service_req, "invalid sideload-host size arguments");
            stream_w.close().await;
            return;
        };
        if !(MIN_SIDELOAD_BLOCK_SIZE..=MAX_SIDELOAD_BLOCK_SIZE).contains(&block_size) {
            error!(block_size, "invalid or out-of-range sideload block_size");
            stream_w.close().await;
            return;
        }
        if file_size == 0 || file_size > MAX_SIDELOAD_FILE_SIZE {
            error!(file_size, "sideload file_size is zero or exceeds 4 GiB limit");
            stream_w.close().await;
            return;
        }
        let num_blocks = file_size.div_ceil(block_size);
        if num_blocks > MAX_SIDELOAD_BLOCKS {
            error!(num_blocks, "sideload block count exceeds 8-digit protocol limit");
            stream_w.close().await;
            return;
        }
        debug!(file_size, block_size, num_blocks, "starting sideload-host receiver");

        let mut sink = match Sink::new(file_size).await {
            Ok(s) => s,
            Err(e) => {
                error!("cannot create sideload spill file: {e}");
                stream_w.close().await;
                return;
            }
        };
        let mut total_received = 0u64;

        for block_idx in 0..num_blocks {
            if stream_w
                .send(Bytes::from(format!("{block_idx:08}")))
                .await
                .is_err()
            {
                sink.abort().await;
                return;
            }
            let expected_bytes = if block_idx == num_blocks - 1 {
                file_size - block_idx * block_size
            } else {
                block_size
            };

            let mut block_read = 0u64;
            while block_read < expected_bytes {
                let Some(chunk) = stream_r.recv().await else {
                    error!(block_idx, "unexpected EOF while reading sideload block");
                    sink.abort().await;
                    stream_w.close().await;
                    return;
                };
                let remaining = expected_bytes - block_read;
                let take = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(chunk.len());
                if let Err(e) = sink.write(&chunk[..take]).await {
                    error!("sideload spill write failed: {e}");
                    sink.abort().await;
                    stream_w.close().await;
                    return;
                }
                block_read += take as u64;
                total_received += take as u64;
            }
        }

        match sink.finish().await {
            Ok(capture) => {
                info!(total_received, "sideload-host received all blocks successfully");
                if let Some(v) = capture {
                    *LAST_SIDELOAD_DATA.lock().await = Some(v);
                }
                let _ = stream_w.send(Bytes::from_static(b"DONEDONE")).await;
            }
            Err(e) => error!("sideload spill flush failed: {e}"),
        }
        stream_w.close().await;
    } else if let Some(rest) = service_req.strip_prefix("sideload:") {
        let Ok(file_size) = rest.parse::<u64>() else {
            error!(service_req, "invalid legacy sideload file_size");
            stream_w.close().await;
            return;
        };
        if file_size > MAX_SIDELOAD_FILE_SIZE {
            error!(file_size, "legacy sideload file_size exceeds 4 GiB limit");
            stream_w.close().await;
            return;
        }
        debug!(file_size, "starting legacy sideload receiver");

        let mut sink = match Sink::new(file_size).await {
            Ok(s) => s,
            Err(e) => {
                error!("cannot create sideload spill file: {e}");
                stream_w.close().await;
                return;
            }
        };
        let mut total_read = 0u64;
        while total_read < file_size {
            let Some(chunk) = stream_r.recv().await else {
                break;
            };
            let take = usize::try_from(file_size - total_read)
                .unwrap_or(usize::MAX)
                .min(chunk.len());
            if let Err(e) = sink.write(&chunk[..take]).await {
                error!("sideload spill write failed: {e}");
                sink.abort().await;
                stream_w.close().await;
                return;
            }
            total_read += take as u64;
        }

        if total_read < file_size {
            // Premature EOF: never acknowledge an incomplete package.
            error!(total_read, file_size, "legacy sideload ended prematurely");
            sink.abort().await;
            stream_w.close().await;
            return;
        }

        match sink.finish().await {
            Ok(capture) => {
                info!(total_read, "legacy sideload received payload");
                if let Some(v) = capture {
                    *LAST_SIDELOAD_DATA.lock().await = Some(v);
                }
                let _ = stream_w.send(Bytes::from_static(b"OKAY")).await;
            }
            Err(e) => error!("sideload spill flush failed: {e}"),
        }
        stream_w.close().await;
    } else {
        stream_w.close().await;
    }
}
