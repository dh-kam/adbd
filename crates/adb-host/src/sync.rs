//! Host-side ADB Sync v1/v2 client with automatic `host:features` negotiation,
//! O(1)-RAM streaming compression (`zstd`, `lz4`, `brotli`), recursive directory `push`/`pull`,
//! incremental `--sync`, archive `-a` metadata preservation, symlinks, and `radb sync`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use adb_proto::compress::{SyncCompression, SyncStreamDecoder, SyncStreamEncoder};
use adb_proto::sync::{
    ID_DATA, ID_DENT_V1, ID_DENT_V2, ID_DONE, ID_FAIL, ID_LIST_V1, ID_LIST_V2, ID_LSTAT_V2,
    ID_OKAY, ID_QUIT, ID_RECV_V1, ID_RECV_V2, ID_SEND_V1, ID_SEND_V2, ID_STAT_V1, ID_STAT_V2,
    SYNC_DATA_MAX, SyncDentV1, SyncDentV2, SyncFlags, SyncRecvV2, SyncSendV2, SyncStatV1,
    SyncStatV2,
};
use adb_proto::{
    FEATURE_LS_V2, FEATURE_SENDRECV_V2, FEATURE_SENDRECV_V2_BROTLI,
    FEATURE_SENDRECV_V2_DRY_RUN_SEND, FEATURE_SENDRECV_V2_LZ4, FEATURE_SENDRECV_V2_ZSTD,
    FEATURE_STAT_V2, TransportTarget,
};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::client::{HostClient, host_prefix};
use crate::error::{HostError, Result};

const MAX_SYNC_NAME_LEN: usize = 4096;
const MAX_SYNC_FAIL_MSG_LEN: usize = 64 * 1024;
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

/// Options controlling recursive `push` / `pull` transfers.
#[derive(Debug, Clone, Default)]
pub struct SyncTransferOptions {
    /// Requested compression (`None` = auto-negotiate best supported codec).
    pub compression: Option<SyncCompression>,
    /// Disable compression completely (`-Z`).
    pub no_compression: bool,
    /// `--sync`: only push files that are newer or differ in size compared to remote.
    pub only_if_newer: bool,
    /// `-n`: dry-run (send with `DRY_RUN` flag without writing on device).
    pub dry_run: bool,
    /// `-a`: preserve file timestamp and mode on pull.
    pub preserve_meta: bool,
    /// `adb sync -l`: list files that would be pushed without transferring any bytes.
    pub list_only: bool,
}

/// Summary metrics for a `push` or `pull` transfer batch.
#[derive(Debug, Clone, Copy, Default)]
pub struct TransferStats {
    pub files_transferred: u64,
    pub files_skipped: u64,
    pub total_bytes: u64,
    /// True if any top-level pulled source resolved to a directory (following symlinks).
    pub source_is_dir: bool,
}

#[derive(Debug, Clone, Copy)]
struct RemoteStat {
    exists: bool,
    mode: u32,
    size: u64,
    mtime: i64,
}

impl RemoteStat {
    fn is_dir(&self) -> bool {
        self.exists && (self.mode & S_IFMT) == S_IFDIR
    }
}

/// Outstanding SEND acknowledgements before the client blocks for one (AOSP pipelines too).
const MAX_DEFERRED_ACKS: usize = 64;

pub struct SyncClient {
    client: HostClient,
    target: TransportTarget,
    stream: TcpStream,
    /// AOSP `deferred_acknowledgements`: remote paths whose SEND was written but whose OKAY/FAIL
    /// has not been read yet (pushes are pipelined instead of one round trip per file).
    pending_acks: std::collections::VecDeque<String>,
    pub supports_stat_v2: bool,
    pub supports_ls_v2: bool,
    pub supports_v2: bool,
    pub supports_zstd: bool,
    pub supports_lz4: bool,
    pub supports_brotli: bool,
    pub supports_dry_run: bool,
}

impl SyncClient {
    /// Connect to a target device's `sync:` service after automatically negotiating
    /// supported v2 & compression features via `host:features`.
    pub async fn connect(client: &HostClient, target: &TransportTarget) -> Result<Self> {
        let features_set: HashSet<String> = match client
            .host_query(&format!("{}features", host_prefix(target)))
            .await
        {
            Ok(feats) => feats
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect(),
            Err(_) => HashSet::new(),
        };

        let stream = client.open_device_service(target, "sync:").await?;
        let _ = stream.set_nodelay(true);

        let supports_stat_v2 = features_set.contains(FEATURE_STAT_V2);
        let supports_ls_v2 = features_set.contains(FEATURE_LS_V2);
        let supports_v2 = features_set.contains(FEATURE_SENDRECV_V2);
        let supports_zstd = supports_v2 && features_set.contains(FEATURE_SENDRECV_V2_ZSTD);
        let supports_lz4 = supports_v2 && features_set.contains(FEATURE_SENDRECV_V2_LZ4);
        let supports_brotli = supports_v2 && features_set.contains(FEATURE_SENDRECV_V2_BROTLI);
        let supports_dry_run =
            supports_v2 && features_set.contains(FEATURE_SENDRECV_V2_DRY_RUN_SEND);

        Ok(Self {
            client: client.clone(),
            target: target.clone(),
            stream,
            pending_acks: std::collections::VecDeque::new(),
            supports_stat_v2,
            supports_ls_v2,
            supports_v2,
            supports_zstd,
            supports_lz4,
            supports_brotli,
            supports_dry_run,
        })
    }

    /// Resolve effective compression codec based on user options and device feature capabilities.
    pub fn negotiate_compression(&self, opts: &SyncTransferOptions) -> SyncCompression {
        if opts.no_compression || !self.supports_v2 {
            return SyncCompression::None;
        }
        match opts.compression {
            Some(SyncCompression::None) => SyncCompression::None,
            Some(SyncCompression::Zstd) if self.supports_zstd => SyncCompression::Zstd,
            Some(SyncCompression::Lz4) if self.supports_lz4 => SyncCompression::Lz4,
            Some(SyncCompression::Brotli) if self.supports_brotli => SyncCompression::Brotli,
            Some(_) => SyncCompression::None,
            // `-z any`: the cheapest codec first (per-file zstd sessions dominate small files).
            None => {
                if self.supports_lz4 {
                    SyncCompression::Lz4
                } else if self.supports_brotli {
                    SyncCompression::Brotli
                } else if self.supports_zstd {
                    SyncCompression::Zstd
                } else {
                    SyncCompression::None
                }
            }
        }
    }

    /// Read a sync `FAIL` message body following an already-consumed 4-byte `FAIL` id.
    async fn read_fail_body(&mut self) -> Result<HostError> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > MAX_SYNC_FAIL_MSG_LEN {
            return Ok(HostError::Other(format!(
                "remote FAIL message length {len} exceeds limit {MAX_SYNC_FAIL_MSG_LEN}"
            )));
        }
        let mut msg = vec![0u8; len];
        self.stream.read_exact(&mut msg).await?;
        Ok(HostError::Other(format!(
            "remote sync failure: {}",
            String::from_utf8_lossy(&msg)
        )))
    }

    /// Read a fixed-size sync response whose first 4 bytes are the command id, handling
    /// `FAIL` replies (which are shorter than the expected struct) without deadlocking.
    async fn read_tagged_response(&mut self, out: &mut [u8]) -> Result<()> {
        self.stream.read_exact(&mut out[..4]).await?;
        if out[..4] == ID_FAIL {
            return Err(self.read_fail_body().await?);
        }
        self.stream.read_exact(&mut out[4..]).await?;
        Ok(())
    }

    /// Query file metadata using Protocol v1 (`STAT`).
    pub async fn stat_v1(&mut self, path: &str) -> Result<SyncStatV1> {
        self.flush_acks().await?;
        let path_bytes = path.as_bytes();
        let mut req = Vec::with_capacity(8 + path_bytes.len());
        req.extend_from_slice(&ID_STAT_V1);
        req.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
        req.extend_from_slice(path_bytes);
        self.stream.write_all(&req).await?;

        let mut resp = [0u8; SyncStatV1::ENCODED_SIZE];
        self.read_tagged_response(&mut resp).await?;
        SyncStatV1::decode(&resp).ok_or_else(|| HostError::Other("invalid stat_v1 response".into()))
    }

    /// Query 64-bit extended file metadata using Protocol v2 (`STA2` / `LST2`).
    pub async fn stat_v2(&mut self, path: &str, follow_symlinks: bool) -> Result<SyncStatV2> {
        self.flush_acks().await?;
        let cmd = if follow_symlinks {
            ID_STAT_V2
        } else {
            ID_LSTAT_V2
        };
        let path_bytes = path.as_bytes();
        let mut req = Vec::with_capacity(8 + path_bytes.len());
        req.extend_from_slice(&cmd);
        req.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
        req.extend_from_slice(path_bytes);
        self.stream.write_all(&req).await?;

        let mut resp = [0u8; SyncStatV2::ENCODED_SIZE];
        self.read_tagged_response(&mut resp).await?;
        SyncStatV2::decode(&resp).ok_or_else(|| HostError::Other("invalid stat_v2 response".into()))
    }

    async fn stat_auto(&mut self, path: &str, follow_symlinks: bool) -> Result<RemoteStat> {
        if self.supports_stat_v2 {
            let st = self.stat_v2(path, follow_symlinks).await?;
            Ok(RemoteStat {
                exists: st.error == 0 && st.mode != 0,
                mode: st.mode,
                size: st.size,
                mtime: st.mtime,
            })
        } else {
            let mut st = self.stat_v1(path).await?;
            // v1 `STAT` is `lstat()`: when following symlinks (e.g. `/sdcard` -> `/storage/self/primary`),
            // probe `<path>/` so directory symlinks are treated as directories (matching AOSP).
            if follow_symlinks && (st.mode & S_IFMT) == S_IFLNK && !path.ends_with('/') {
                let probe = self.stat_v1(&format!("{path}/")).await?;
                if probe.mode != 0 {
                    st = probe;
                }
            }
            Ok(RemoteStat {
                exists: st.mode != 0,
                mode: st.mode,
                size: st.size as u64,
                mtime: st.mtime as i64,
            })
        }
    }

    /// List directory contents using Protocol v1 (`LIST` -> `DENT`).
    pub async fn list_v1(&mut self, path: &str) -> Result<Vec<SyncDentV1>> {
        self.flush_acks().await?;
        let path_bytes = path.as_bytes();
        let mut req = Vec::with_capacity(8 + path_bytes.len());
        req.extend_from_slice(&ID_LIST_V1);
        req.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
        req.extend_from_slice(path_bytes);
        self.stream.write_all(&req).await?;

        let mut entries = Vec::new();
        let mut header = [0u8; SyncDentV1::HEADER_SIZE];

        loop {
            self.read_tagged_response(&mut header).await?;
            let id: [u8; 4] = header[0..4].try_into().unwrap();
            if id == ID_DONE {
                break;
            }
            if id != ID_DENT_V1 {
                return Err(HostError::Other(format!("unexpected list_v1 id: {:?}", id)));
            }

            let namelen = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
            if namelen > MAX_SYNC_NAME_LEN {
                return Err(HostError::Other(format!(
                    "list_v1 entry name length {namelen} exceeds limit {MAX_SYNC_NAME_LEN}"
                )));
            }
            let mut name_buf = vec![0u8; namelen];
            self.stream.read_exact(&mut name_buf).await?;
            let dent = SyncDentV1::try_decode(&header, &name_buf)
                .ok_or_else(|| HostError::Other("invalid list_v1 DENT entry".into()))?;
            entries.push(dent);
        }

        Ok(entries)
    }

    /// List directory contents using Protocol v2 (`LIS2` -> `DNT2`).
    pub async fn list_v2(&mut self, path: &str) -> Result<Vec<SyncDentV2>> {
        self.flush_acks().await?;
        let path_bytes = path.as_bytes();
        let mut req = Vec::with_capacity(8 + path_bytes.len());
        req.extend_from_slice(&ID_LIST_V2);
        req.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
        req.extend_from_slice(path_bytes);
        self.stream.write_all(&req).await?;

        let mut entries = Vec::new();
        let mut header = [0u8; SyncDentV2::HEADER_SIZE];

        loop {
            self.read_tagged_response(&mut header).await?;
            let id: [u8; 4] = header[0..4].try_into().unwrap();
            if id == ID_DONE {
                break;
            }
            if id != ID_DENT_V2 {
                return Err(HostError::Other(format!("unexpected list_v2 id: {:?}", id)));
            }

            let namelen = u32::from_le_bytes(header[72..76].try_into().unwrap()) as usize;
            if namelen > MAX_SYNC_NAME_LEN {
                return Err(HostError::Other(format!(
                    "list_v2 entry name length {namelen} exceeds limit {MAX_SYNC_NAME_LEN}"
                )));
            }
            let mut name_buf = vec![0u8; namelen];
            self.stream.read_exact(&mut name_buf).await?;
            let dent = SyncDentV2::try_decode(&header, &name_buf)
                .ok_or_else(|| HostError::Other("invalid list_v2 DNT2 entry".into()))?;
            entries.push(dent);
        }

        Ok(entries)
    }

    async fn list_entries_auto(&mut self, path: &str) -> Result<Vec<(String, u32, i64)>> {
        if self.supports_ls_v2 {
            let entries = self.list_v2(path).await?;
            Ok(entries
                .into_iter()
                .filter(|e| e.error == 0)
                .map(|e| (e.name, e.mode, e.mtime))
                .collect())
        } else {
            let entries = self.list_v1(path).await?;
            Ok(entries
                .into_iter()
                .map(|e| (e.name, e.mode, e.mtime as i64))
                .collect())
        }
    }

    /// Write bytes for an in-progress push; if writing fails (e.g. `BrokenPipe` because the
    /// device already sent `ID_FAIL` like `Read-only file system` and closed the stream), drain
    /// pending acknowledgements to surface the real remote `ID_FAIL` error verbatim.
    async fn write_push_bytes(&mut self, bytes: &[u8], current_path: &str) -> Result<()> {
        match self.stream.write_all(bytes).await {
            Ok(()) => Ok(()),
            Err(io_err) => {
                self.pending_acks.push_back(current_path.to_string());
                while !self.pending_acks.is_empty() {
                    match self.read_one_ack().await {
                        Ok(()) => continue,
                        Err(e @ HostError::Other(_)) => return Err(e),
                        Err(_) => break,
                    }
                }
                Err(io_err.into())
            }
        }
    }

    async fn write_data_chunks(&mut self, bytes: &[u8], current_path: &str) -> Result<()> {
        let mut rem = bytes;
        while !rem.is_empty() {
            let n = rem.len().min(SYNC_DATA_MAX);
            let mut hdr = [0u8; 8];
            hdr[0..4].copy_from_slice(&ID_DATA);
            hdr[4..8].copy_from_slice(&(n as u32).to_le_bytes());
            self.write_push_bytes(&hdr, current_path).await?;
            self.write_push_bytes(&rem[..n], current_path).await?;
            rem = &rem[n..];
        }
        Ok(())
    }

    /// Push a single local file (or symlink) to `remote_path` using O(1)-RAM streaming compression.
    pub async fn push(
        &mut self,
        local_path: &Path,
        remote_path: &str,
        compression: SyncCompression,
    ) -> Result<()> {
        self.push_single_with_flags(local_path, remote_path, compression, false, false)
            .await?;
        self.flush_acks().await
    }

    async fn push_single_with_flags(
        &mut self,
        local_path: &Path,
        remote_path: &str,
        compression: SyncCompression,
        dry_run: bool,
        follow_symlinks: bool,
    ) -> Result<u64> {
        // AOSP `do_sync_push`: top-level sources are stat()ed (symlinks followed, their target's
        // content is sent); entries found while walking a directory are lstat()ed.
        let meta = if follow_symlinks {
            tokio::fs::metadata(local_path).await?
        } else {
            tokio::fs::symlink_metadata(local_path).await?
        };
        let is_symlink = meta.file_type().is_symlink();

        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        #[cfg(unix)]
        let mode = meta.mode();
        #[cfg(not(unix))]
        let mode = if is_symlink { 0o120777 } else { 0o100644 };

        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);

        if dry_run && !self.supports_dry_run {
            return Err(HostError::Other(
                "device does not support dry-run push (sendrecv_v2_dry_run_send); refusing to write files".into(),
            ));
        }
        let effective_comp = if !self.supports_v2 || is_symlink {
            SyncCompression::None
        } else {
            compression
        };
        // Always prefer `SND2` when available: avoids `SEND v1` "<path>,<mode>" comma ambiguity.
        let use_v2 = self.supports_v2;

        // Request header (+ SND2 setup) is coalesced with the data of small files into ONE write.
        let mut req = Vec::with_capacity(8 + remote_path.len() + 16);
        if use_v2 {
            let path_bytes = remote_path.as_bytes();
            req.extend_from_slice(&ID_SEND_V2);
            req.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
            req.extend_from_slice(path_bytes);
            let mut flag_bits = effective_comp.to_flag();
            if dry_run {
                flag_bits |= SyncFlags::DRY_RUN;
            }
            let setup = SyncSendV2 {
                mode,
                flags: SyncFlags(flag_bits),
            };
            req.extend_from_slice(&setup.encode());
        } else {
            let spec = format!("{remote_path},{mode}");
            let spec_bytes = spec.as_bytes();
            req.extend_from_slice(&ID_SEND_V1);
            req.extend_from_slice(&(spec_bytes.len() as u32).to_le_bytes());
            req.extend_from_slice(spec_bytes);
        }
        let mut done = [0u8; 8];
        done[0..4].copy_from_slice(&ID_DONE);
        done[4..8].copy_from_slice(&mtime.to_le_bytes());
        let push_data = |req: &mut Vec<u8>, data: &[u8]| {
            req.extend_from_slice(&ID_DATA);
            req.extend_from_slice(&(data.len() as u32).to_le_bytes());
            req.extend_from_slice(data);
        };

        let small_plain = !is_symlink
            && effective_comp == SyncCompression::None
            && meta.len() <= SYNC_DATA_MAX as u64;
        let bytes_sent: u64 = if is_symlink || small_plain {
            let data = if is_symlink {
                tokio::fs::read_link(local_path)
                    .await?
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes()
            } else {
                tokio::fs::read(local_path).await?
            };
            if data.len() > SYNC_DATA_MAX {
                // Grew since stat(): fall back to chunked writes.
                self.write_push_bytes(&req, remote_path).await?;
                self.write_data_chunks(&data, remote_path).await?;
                self.write_push_bytes(&done, remote_path).await?;
            } else {
                if !data.is_empty() {
                    push_data(&mut req, &data);
                }
                req.extend_from_slice(&done);
                self.write_push_bytes(&req, remote_path).await?;
            }
            data.len() as u64
        } else {
            self.write_push_bytes(&req, remote_path).await?;
            let mut file = File::open(local_path).await?;
            let mut encoder = SyncStreamEncoder::new(effective_comp)
                .map_err(|e| HostError::Other(format!("encoder init failed: {e}")))?;
            let mut raw_buf = vec![0u8; SYNC_DATA_MAX];
            let mut enc_buf = Vec::with_capacity(SYNC_DATA_MAX);
            let mut total_raw = 0u64;

            loop {
                let n = file.read(&mut raw_buf).await?;
                if n == 0 {
                    break;
                }
                total_raw += n as u64;
                enc_buf.clear();
                encoder
                    .push_chunk(&raw_buf[..n], &mut enc_buf)
                    .map_err(|e| HostError::Other(format!("compression failed: {e}")))?;
                if !enc_buf.is_empty() {
                    self.write_data_chunks(&enc_buf, remote_path).await?;
                }
            }
            enc_buf.clear();
            encoder
                .finish(&mut enc_buf)
                .map_err(|e| HostError::Other(format!("compression finalize failed: {e}")))?;
            if !enc_buf.is_empty() {
                self.write_data_chunks(&enc_buf, remote_path).await?;
            }
            self.write_push_bytes(&done, remote_path).await?;
            total_raw
        };

        self.pending_acks.push_back(remote_path.to_string());
        if self.pending_acks.len() >= MAX_DEFERRED_ACKS {
            self.read_one_ack().await?;
        }
        Ok(bytes_sent)
    }

    /// Read every outstanding push acknowledgement (call before any other request).
    pub async fn flush_acks(&mut self) -> Result<()> {
        while !self.pending_acks.is_empty() {
            self.read_one_ack().await?;
        }
        Ok(())
    }

    async fn read_one_ack(&mut self) -> Result<()> {
        let Some(path) = self.pending_acks.pop_front() else {
            return Ok(());
        };
        let mut resp_hdr = [0u8; 8];
        self.stream.read_exact(&mut resp_hdr).await?;
        let resp_id: [u8; 4] = resp_hdr[0..4].try_into().unwrap();
        if resp_id == ID_OKAY {
            Ok(())
        } else if resp_id == ID_FAIL {
            let len = u32::from_le_bytes(resp_hdr[4..8].try_into().unwrap()) as usize;
            if len > MAX_SYNC_FAIL_MSG_LEN {
                return Err(HostError::Other(format!(
                    "remote push FAIL message length {len} exceeds limit {MAX_SYNC_FAIL_MSG_LEN}"
                )));
            }
            let mut msg = vec![0u8; len];
            self.stream.read_exact(&mut msg).await?;
            Err(HostError::Other(format!(
                "failed to copy to '{path}': remote {}",
                String::from_utf8_lossy(&msg)
            )))
        } else {
            Err(HostError::Other(format!(
                "unexpected push response: {:?}",
                resp_id
            )))
        }
    }

    /// Push one or more local files/directories recursively to `remote_dst`
    /// (supports basename joining into existing remote dirs, `--sync`, `-n` dry-run, symlinks).
    pub async fn push_paths(
        &mut self,
        sources: &[PathBuf],
        remote_dst: &str,
        opts: &SyncTransferOptions,
    ) -> Result<TransferStats> {
        if sources.is_empty() {
            return Err(HostError::Other("push requires at least one source path".into()));
        }
        let compression = self.negotiate_compression(opts);
        let remote_stat = self.stat_auto(remote_dst, true).await?;
        let dst_is_dir =
            remote_stat.is_dir() || sources.len() > 1 || remote_dst.ends_with('/');

        let mut stats = TransferStats::default();
        for src in sources {
            let meta = tokio::fs::metadata(src).await?;
            let remote_target = if dst_is_dir {
                let canon = if src.file_name().is_none() {
                    tokio::fs::canonicalize(src).await.unwrap_or_else(|_| src.clone())
                } else {
                    src.clone()
                };
                let name = canon
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| HostError::Other(format!("invalid source path: {}", src.display())))?
                    .to_string();
                join_remote_path(remote_dst, &name)
            } else {
                remote_dst.to_string()
            };

            if meta.is_dir() {
                self.push_dir_recursive(src, &remote_target, compression, opts, &mut stats)
                    .await?;
            } else if !meta.is_file() {
                skip_special_file(src, &meta, &mut stats);
            } else {
                self.push_file_if_needed(
                    src,
                    &meta,
                    &remote_target,
                    compression,
                    opts,
                    &mut stats,
                    true,
                )
                .await?;
            }
        }
        // Surface any deferred per-file failure before reporting success.
        self.flush_acks().await?;
        Ok(stats)
    }

    /// Push the *contents* of `local_dir` into `remote_dir` (used by `adb sync` so
    /// `$ANDROID_PRODUCT_OUT/system` maps to `/system`, never `/system/system`).
    pub async fn push_dir_contents(
        &mut self,
        local_dir: &Path,
        remote_dir: &str,
        opts: &SyncTransferOptions,
    ) -> Result<TransferStats> {
        let compression = self.negotiate_compression(opts);
        let mut stats = TransferStats::default();
        self.push_dir_recursive(local_dir, remote_dir, compression, opts, &mut stats)
            .await?;
        self.flush_acks().await?;
        Ok(stats)
    }

    async fn create_remote_dirs(&self, dirs: &[String]) -> Result<()> {
        if dirs.is_empty() {
            return Ok(());
        }
        // Batch remote `mkdir -p` invocations so each command stays well under smartsocket 64 KiB.
        const MAX_CMD_BYTES: usize = 16 * 1024;
        let mut batch = String::from("mkdir -p");
        let mut count = 0usize;
        for dir in dirs {
            let escaped = crate::client::escape_shell_arg(dir);
            if count > 0 && batch.len() + 1 + escaped.len() > MAX_CMD_BYTES {
                self.run_mkdir_batch(&batch).await?;
                batch.clear();
                batch.push_str("mkdir -p");
                count = 0;
            }
            batch.push(' ');
            batch.push_str(&escaped);
            count += 1;
        }
        if count > 0 {
            self.run_mkdir_batch(&batch).await?;
        }
        Ok(())
    }

    async fn run_mkdir_batch(&self, cmd: &str) -> Result<()> {
        let stream_res = match self
            .client
            .open_device_service(&self.target, &format!("exec:{cmd}"))
            .await
        {
            Ok(s) => Ok(s),
            Err(_) => {
                self.client
                    .open_device_service(&self.target, &format!("shell:{cmd}"))
                    .await
            }
        };
        let mut s = stream_res?;
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink).await;
        Ok(())
    }

    async fn push_dir_recursive(
        &mut self,
        local_dir: &Path,
        remote_dir: &str,
        compression: SyncCompression,
        opts: &SyncTransferOptions,
        stats: &mut TransferStats,
    ) -> Result<()> {
        let mut stack = vec![(local_dir.to_path_buf(), remote_dir.to_string())];
        let mut empty_dirs = Vec::new();
        while let Some((cur_local, cur_remote)) = stack.pop() {
            let mut rd = tokio::fs::read_dir(&cur_local).await?;
            let mut children = Vec::new();
            while let Some(entry) = rd.next_entry().await? {
                children.push(entry.path());
            }
            if children.is_empty() {
                empty_dirs.push(cur_remote);
                continue;
            }
            children.sort();
            for child in children {
                let meta = tokio::fs::symlink_metadata(&child).await?;
                let name = child.file_name().unwrap().to_string_lossy();
                let child_remote = join_remote_path(&cur_remote, &name);
                if meta.is_dir() {
                    stack.push((child, child_remote));
                } else if !meta.is_file() && !meta.file_type().is_symlink() {
                    // AOSP `should_push_file`: only regular files and symlinks.
                    skip_special_file(&child, &meta, stats);
                } else {
                    self.push_file_if_needed(
                        &child,
                        &meta,
                        &child_remote,
                        compression,
                        opts,
                        stats,
                        false,
                    )
                    .await?;
                }
            }
        }
        if !empty_dirs.is_empty() {
            if opts.list_only {
                for d in &empty_dirs {
                    println!("would mkdir: {d}");
                }
            } else if !opts.dry_run {
                self.create_remote_dirs(&empty_dirs).await?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn push_file_if_needed(
        &mut self,
        local_path: &Path,
        local_meta: &std::fs::Metadata,
        remote_path: &str,
        compression: SyncCompression,
        opts: &SyncTransferOptions,
        stats: &mut TransferStats,
        follow_symlinks: bool,
    ) -> Result<()> {
        if opts.only_if_newer && !local_meta.file_type().is_symlink() {
            let local_mtime = local_meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let rstat = self.stat_auto(remote_path, false).await?;
            let remote_is_reg = (rstat.mode & S_IFMT) == 0o100000;
            if rstat.exists
                && remote_is_reg
                && rstat.size == local_meta.len()
                && rstat.mtime >= local_mtime
            {
                stats.files_skipped += 1;
                return Ok(());
            }
        }
        if opts.list_only {
            println!("would push: {} -> {remote_path}", local_path.display());
            stats.files_transferred += 1;
            return Ok(());
        }
        let n = self
            .push_single_with_flags(local_path, remote_path, compression, opts.dry_run, follow_symlinks)
            .await?;
        stats.files_transferred += 1;
        stats.total_bytes += n;
        Ok(())
    }

    /// Pull a single remote file to `local_path` using O(1)-RAM streaming decompression.
    pub async fn pull(
        &mut self,
        remote_path: &str,
        local_path: &Path,
        compression: SyncCompression,
    ) -> Result<()> {
        self.pull_single_with_meta(remote_path, local_path, compression, None)
            .await
            .map(|_| ())
    }

    async fn pull_single_with_meta(
        &mut self,
        remote_path: &str,
        local_path: &Path,
        compression: SyncCompression,
        preserve_stat: Option<RemoteStat>,
    ) -> Result<u64> {
        self.flush_acks().await?;
        let comp = self.send_recv_request(remote_path, compression).await?;
        self.receive_file(local_path, comp, preserve_stat).await
    }

    /// Write a RECV/RCV2 request; returns the compression actually requested.
    async fn send_recv_request(
        &mut self,
        remote_path: &str,
        compression: SyncCompression,
    ) -> Result<SyncCompression> {
        let effective_comp = if self.supports_v2 {
            compression
        } else {
            SyncCompression::None
        };
        let is_compressed = effective_comp != SyncCompression::None;

        if is_compressed {
            let path_bytes = remote_path.as_bytes();
            let mut req = Vec::with_capacity(8 + path_bytes.len());
            req.extend_from_slice(&ID_RECV_V2);
            req.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
            req.extend_from_slice(path_bytes);
            let setup = SyncRecvV2 {
                flags: SyncFlags(effective_comp.to_flag()),
            };
            req.extend_from_slice(&setup.encode());
            self.stream.write_all(&req).await?;
        } else {
            let path_bytes = remote_path.as_bytes();
            let mut req = Vec::with_capacity(8 + path_bytes.len());
            req.extend_from_slice(&ID_RECV_V1);
            req.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
            req.extend_from_slice(path_bytes);
            self.stream.write_all(&req).await?;
        }

        Ok(effective_comp)
    }

    /// Read one RECV reply (DATA... DONE | FAIL) into `local_path`.
    async fn receive_file(
        &mut self,
        local_path: &Path,
        effective_comp: SyncCompression,
        preserve_stat: Option<RemoteStat>,
    ) -> Result<u64> {
        if let Some(parent) = local_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let mut local_file: Option<std::fs::File> = None;
        let mut decoder = SyncStreamDecoder::new(effective_comp, None)
            .map_err(|e| HostError::Other(format!("decoder init failed: {e}")))?;
        let mut total_written = 0u64;
        let mut hdr = [0u8; 8];

        loop {
            self.stream.read_exact(&mut hdr).await?;
            let id: [u8; 4] = hdr[0..4].try_into().unwrap();
            let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;

            if id == ID_DATA {
                if len > SYNC_DATA_MAX {
                    return Err(HostError::Other(format!(
                        "pull DATA chunk length {len} exceeds SYNC_DATA_MAX ({SYNC_DATA_MAX})"
                    )));
                }
                let mut chunk = vec![0u8; len];
                self.stream.read_exact(&mut chunk).await?;

                if local_file.is_none() {
                    local_file = Some(open_pull_output_file(local_path)?);
                }
                // Stream decoded slices (each <= 64 KiB) straight to disk: O(1) RAM even for
                // highly-compressible / sparse files.
                let f = local_file.as_mut().unwrap();
                let mut written_now = 0u64;
                decoder
                    .push_chunk(&chunk, &mut |slice| {
                        use std::io::Write;
                        f.write_all(slice)?;
                        written_now += slice.len() as u64;
                        Ok(())
                    })
                    .map_err(|e| HostError::Other(format!("decompression failed: {e}")))?;
                total_written += written_now;
            } else if id == ID_DONE {
                if local_file.is_none() {
                    local_file = Some(open_pull_output_file(local_path)?);
                }
                let f = local_file.as_mut().unwrap();
                let mut written_now = 0u64;
                decoder
                    .finish(&mut |slice| {
                        use std::io::Write;
                        f.write_all(slice)?;
                        written_now += slice.len() as u64;
                        Ok(())
                    })
                    .map_err(|e| HostError::Other(format!("decompression finalize failed: {e}")))?;
                total_written += written_now;
                break;
            } else if id == ID_FAIL {
                if len > MAX_SYNC_FAIL_MSG_LEN {
                    return Err(HostError::Other(format!(
                        "remote pull FAIL message length {len} exceeds limit {MAX_SYNC_FAIL_MSG_LEN}"
                    )));
                }
                let mut msg = vec![0u8; len];
                self.stream.read_exact(&mut msg).await?;
                return Err(HostError::Other(format!(
                    "remote pull failed: {}",
                    String::from_utf8_lossy(&msg)
                )));
            } else {
                return Err(HostError::Other(format!(
                    "unexpected pull packet: {:?}",
                    id
                )));
            }
        }

        if let Some(f) = local_file {
            use std::io::Write;
            let mut f = f;
            f.flush()?;
            if let Some(st) = preserve_stat {
                // Set mtime on the already-open handle BEFORE tightening permissions
                // (re-opening a 0444 file for write would fail with EACCES).
                if st.mtime > 0 {
                    let mtime_sys =
                        std::time::UNIX_EPOCH + std::time::Duration::from_secs(st.mtime as u64);
                    let _ = f.set_modified(mtime_sys);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let perm = st.mode & 0o0777;
                    if perm != 0 {
                        let _ = f.set_permissions(std::fs::Permissions::from_mode(perm));
                    }
                }
            }
        }

        Ok(total_written)
    }

    /// Pull one or more remote files/directories recursively into `local_dst`
    /// (supports basename joining into existing local dirs, `-a` archive mode).
    pub async fn pull_paths(
        &mut self,
        remote_sources: &[String],
        local_dst: &Path,
        opts: &SyncTransferOptions,
    ) -> Result<TransferStats> {
        if remote_sources.is_empty() {
            return Err(HostError::Other("pull requires at least one remote source".into()));
        }
        let compression = self.negotiate_compression(opts);
        let dst_str = local_dst.to_string_lossy();
        let dst_is_dir = tokio::fs::metadata(local_dst)
            .await
            .map(|m| m.is_dir())
            .unwrap_or(false)
            || remote_sources.len() > 1
            || dst_str.ends_with('/')
            || dst_str.ends_with(std::path::MAIN_SEPARATOR);

        let mut stats = TransferStats::default();
        for remote_src in remote_sources {
            let rstat = self.stat_auto(remote_src, true).await?;
            if !rstat.exists {
                return Err(HostError::Other(format!(
                    "remote object '{remote_src}' does not exist"
                )));
            }
            let local_target = if dst_is_dir {
                let base = remote_basename(remote_src);
                if !is_safe_entry_name(base) {
                    return Err(HostError::Other(format!(
                        "refusing unsafe remote path basename {base:?} from '{remote_src}' (path traversal)"
                    )));
                }
                local_dst.join(base)
            } else {
                local_dst.to_path_buf()
            };

            if rstat.is_dir() {
                stats.source_is_dir = true;
                self.pull_dir_recursive(remote_src, &local_target, compression, opts, &mut stats)
                    .await?;
            } else {
                let meta_opt = if opts.preserve_meta {
                    Some(rstat)
                } else {
                    None
                };
                let n = self
                    .pull_single_with_meta(remote_src, &local_target, compression, meta_opt)
                    .await?;
                stats.files_transferred += 1;
                stats.total_bytes += n;
            }
        }
        Ok(stats)
    }

    async fn pull_dir_recursive(
        &mut self,
        remote_dir: &str,
        local_dir: &Path,
        compression: SyncCompression,
        opts: &SyncTransferOptions,
        stats: &mut TransferStats,
    ) -> Result<()> {
        // Depth bound guards against symlink loops (directory symlinks are followed like AOSP).
        const MAX_SYMLINK_DIR_DEPTH: usize = 32;
        let mut stack = vec![(remote_dir.to_string(), local_dir.to_path_buf(), 0usize)];
        while let Some((cur_remote, cur_local, link_depth)) = stack.pop() {
            tokio::fs::create_dir_all(&cur_local).await?;
            let entries = self.list_entries_auto(&cur_remote).await?;
            // Classify first (symlinks need a STAT), then pipeline the RECVs of all files of
            // this directory: the device answers sync requests in order, so up to
            // PULL_PIPELINE requests are kept in flight instead of one round trip per file.
            let mut files: Vec<(String, PathBuf, Option<RemoteStat>)> = Vec::new();
            for (name, mode, mtime) in entries {
                if name == "." || name == ".." {
                    continue;
                }
                if !is_safe_entry_name(&name) {
                    return Err(HostError::Other(format!(
                        "refusing unsafe remote directory entry name {name:?} (path traversal)"
                    )));
                }
                let child_remote = join_remote_path(&cur_remote, &name);
                let child_local = cur_local.join(&name);
                if (mode & S_IFMT) == S_IFDIR {
                    stack.push((child_remote, child_local, link_depth));
                } else if (mode & S_IFMT) == S_IFLNK {
                    // AOSP `remote_build_list`: symlinks are followed — into directories too.
                    let st = self.stat_auto(&child_remote, true).await?;
                    if st.exists && st.is_dir() {
                        if link_depth < MAX_SYMLINK_DIR_DEPTH {
                            stack.push((child_remote, child_local, link_depth + 1));
                        } else {
                            eprintln!("adb: warning: skipping deep symlink loop '{child_remote}'");
                            stats.files_skipped += 1;
                        }
                    } else if st.exists && !is_pullable_mode(st.mode) {
                        eprintln!(
                            "adb: warning: skipping special file '{child_remote}' (mode = 0o{:o})",
                            st.mode & 0o7777
                        );
                        stats.files_skipped += 1;
                    } else if st.exists {
                        let meta_opt = if opts.preserve_meta { Some(st) } else { None };
                        files.push((child_remote, child_local, meta_opt));
                    }
                } else if !is_pullable_mode(mode) {
                    eprintln!(
                        "adb: warning: skipping special file '{child_remote}' (mode = 0o{:o})",
                        mode & 0o7777
                    );
                    stats.files_skipped += 1;
                } else {
                    let meta_opt = opts.preserve_meta.then_some(RemoteStat {
                        exists: true,
                        mode,
                        size: 0,
                        mtime,
                    });
                    files.push((child_remote, child_local, meta_opt));
                }
            }
            const PULL_PIPELINE: usize = 32;
            let mut comps = std::collections::VecDeque::new();
            let mut sent = 0usize;
            for idx in 0..files.len() {
                while sent < files.len() && sent < idx + PULL_PIPELINE {
                    comps.push_back(self.send_recv_request(&files[sent].0, compression).await?);
                    sent += 1;
                }
                let comp = comps.pop_front().expect("request sent");
                let (_, local, meta) = &files[idx];
                let n = self.receive_file(local, comp, *meta).await?;
                stats.files_transferred += 1;
                stats.total_bytes += n;
            }
        }
        Ok(())
    }

    /// Gracefully terminate sync session.
    pub async fn finish(mut self) -> Result<()> {
        let acks = self.flush_acks().await;
        let mut quit = [0u8; 8];
        quit[0..4].copy_from_slice(&ID_QUIT);
        let _ = self.stream.write_all(&quit).await;
        let _ = self.stream.shutdown().await;
        acks
    }
}

/// Unlink any pre-existing symlink or read-only file before opening `local_path` for writing
/// (with `O_NOFOLLOW` on Unix), so pulling over a `0444` file succeeds and pre-existing local
/// symlinks are never followed into unintended locations.
pub(crate) fn open_pull_output_file(local_path: &Path) -> std::io::Result<std::fs::File> {
    if let Ok(meta) = std::fs::symlink_metadata(local_path) {
        let is_symlink = meta.file_type().is_symlink();
        let is_readonly = meta.permissions().readonly();
        if is_symlink || is_readonly {
            std::fs::remove_file(local_path)?;
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(local_path)
}

/// Reject remote dentry names that could escape the local destination directory.
pub(crate) fn is_safe_entry_name(name: &str) -> bool {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

fn join_remote_path(dir: &str, child: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{child}")
    } else {
        format!("{dir}/{child}")
    }
}

fn remote_basename(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("file")
}

/// AOSP `should_pull_file`: regular files and block/char devices (never FIFOs or sockets).
fn is_pullable_mode(mode: u32) -> bool {
    matches!(mode & S_IFMT, 0o100000 | 0o060000 | 0o020000)
}

/// AOSP `should_push_file` rejection: warn and count as skipped.
fn skip_special_file(path: &Path, meta: &std::fs::Metadata, stats: &mut TransferStats) {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::MetadataExt;
        meta.mode() & 0o7777
    };
    #[cfg(not(unix))]
    let mode = {
        let _ = meta;
        0
    };
    eprintln!("adb: warning: skipping special file '{}' (mode = 0o{mode:o})", path.display());
    stats.files_skipped += 1;
}
