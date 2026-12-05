//! Full AOSP Incremental Install v4 (`.idsig` v2 parser/builder + LZ4/raw 4 KiB block server).
//!
//! Wire protocol matches AOSP `packages/modules/adb/client/incremental_server.cpp`:
//! - Request from device (12 bytes BE): `magic(0x494E4352) | request_type(u16) | file_id(i16) | block_idx(i32)`
//! - Response from host (BE): `chunk_len(u32)` followed by one or more
//!   `[file_id(i16) | block_type(u8) | compression(u8) | block_idx(i32) | block_size(u16) | data]`
//! - Termination frame (`SendDone`): `chunk_len(u32 = 10)` + `ResponseHeader { file_id: -1, 0, 0, 0, 0 }`

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{HostError, Result};

pub const INCFS_BLOCK_SIZE: usize = 4096;
/// AOSP `kCompressedSizeMax = (kBlockSize * 95) / 100` (3891 bytes): blocks that do not compress
/// to at most this threshold are sent uncompressed (`COMP_NONE`).
pub const INCFS_COMPRESSED_SIZE_MAX: usize = (INCFS_BLOCK_SIZE * 95) / 100;
/// AOSP `kChunkFlushSize` (`31 * kBlockSize`): pending block responses are flushed as one
/// length-prefixed chunk once they exceed this size.
pub const INCFS_MAX_CHUNK_BYTES: usize = 31 * INCFS_BLOCK_SIZE;
pub const INCR_REQUEST_MAGIC: u32 = 0x494E_4352; // "INCR"
pub const IDSIG_VERSION_2: u32 = 2;

pub const REQ_SERVING_COMPLETE: u16 = 0;
pub const REQ_BLOCK_MISSING: u16 = 1;
pub const REQ_PREFETCH: u16 = 2;
pub const REQ_DESTROY: u16 = 3;

pub const BLOCK_TYPE_DATA: u8 = 0;
pub const BLOCK_TYPE_TREE: u8 = 1;

pub const COMP_NONE: u8 = 0;
pub const COMP_LZ4: u8 = 1;

/// Parsed APK Signature Scheme v4 (`.idsig` v2) metadata + Merkle tree.
#[derive(Debug, Clone)]
pub struct IdsigV4 {
    pub version: u32,
    pub hash_algorithm: u32,
    pub log2_block_size: u8,
    pub salt: Vec<u8>,
    pub root_hash: Vec<u8>,
    pub hashing_info_raw: Vec<u8>,
    pub signing_info_raw: Vec<u8>,
    pub merkle_tree: Vec<u8>,
}

impl IdsigV4 {
    /// Parse a binary `.idsig` v2 file per Android APK Signature Scheme v4 specification.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut cursor = 0usize;
        let read_u32 = |c: &mut usize| -> Result<u32> {
            if *c + 4 > raw.len() {
                return Err(HostError::Other("truncated .idsig header".into()));
            }
            let v = u32::from_le_bytes(raw[*c..*c + 4].try_into().unwrap());
            *c += 4;
            Ok(v)
        };
        let read_blob = |c: &mut usize| -> Result<Vec<u8>> {
            let len = read_u32(c)? as usize;
            if *c + len > raw.len() {
                return Err(HostError::Other(format!(
                    "truncated .idsig blob of {len} bytes"
                )));
            }
            let slice = raw[*c..*c + len].to_vec();
            *c += len;
            Ok(slice)
        };

        let version = read_u32(&mut cursor)?;
        if version != IDSIG_VERSION_2 {
            return Err(HostError::Other(format!(
                "unsupported .idsig version {version} (expected {IDSIG_VERSION_2})"
            )));
        }

        let hashing_info_raw = read_blob(&mut cursor)?;
        let signing_info_raw = read_blob(&mut cursor)?;
        let merkle_tree = read_blob(&mut cursor)?;

        // Parse hashing_info: hash_algorithm(u32 LE) + log2_block_size(u8) + salt(len+bytes) + root_hash(len+bytes)
        if hashing_info_raw.len() < 9 {
            return Err(HostError::Other("truncated .idsig hashing_info".into()));
        }
        let hash_algorithm = u32::from_le_bytes(hashing_info_raw[0..4].try_into().unwrap());
        let log2_block_size = hashing_info_raw[4];
        let mut hc = 5usize;
        let salt_len = u32::from_le_bytes(hashing_info_raw[hc..hc + 4].try_into().unwrap()) as usize;
        hc += 4;
        if hc + salt_len + 4 > hashing_info_raw.len() {
            return Err(HostError::Other("truncated .idsig salt".into()));
        }
        let salt = hashing_info_raw[hc..hc + salt_len].to_vec();
        hc += salt_len;
        let root_len = u32::from_le_bytes(hashing_info_raw[hc..hc + 4].try_into().unwrap()) as usize;
        hc += 4;
        if hc + root_len > hashing_info_raw.len() {
            return Err(HostError::Other("truncated .idsig root_hash".into()));
        }
        let root_hash = hashing_info_raw[hc..hc + root_len].to_vec();

        Ok(Self {
            version,
            hash_algorithm,
            log2_block_size,
            salt,
            root_hash,
            hashing_info_raw,
            signing_info_raw,
            merkle_tree,
        })
    }

    /// Encode this `IdsigV4` back into canonical `.idsig` v2 binary bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            16 + self.hashing_info_raw.len()
                + self.signing_info_raw.len()
                + self.merkle_tree.len(),
        );
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(self.hashing_info_raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.hashing_info_raw);
        out.extend_from_slice(&(self.signing_info_raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.signing_info_raw);
        out.extend_from_slice(&(self.merkle_tree.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.merkle_tree);
        out
    }

    /// Build a valid SHA-256 4 KiB Merkle tree & `.idsig` v2 for an APK buffer (for testing/tooling).
    pub fn build_for_apk(apk_bytes: &[u8]) -> Self {
        let num_data_blocks = apk_bytes.len().div_ceil(INCFS_BLOCK_SIZE).max(1);
        let mut level: Vec<[u8; 32]> = Vec::with_capacity(num_data_blocks);
        for i in 0..num_data_blocks {
            let start = i * INCFS_BLOCK_SIZE;
            let end = (start + INCFS_BLOCK_SIZE).min(apk_bytes.len());
            let mut block = [0u8; INCFS_BLOCK_SIZE];
            if start < apk_bytes.len() {
                block[..end - start].copy_from_slice(&apk_bytes[start..end]);
            }
            let digest: [u8; 32] = Sha256::digest(block).into();
            level.push(digest);
        }

        // Build bottom-up Merkle tree padded to 4 KiB tree blocks (128 * 32B hashes per tree block).
        let mut tree_levels: Vec<Vec<u8>> = Vec::new();
        while level.len() > 1 {
            let mut level_bytes = Vec::with_capacity(level.len() * 32);
            for h in &level {
                level_bytes.extend_from_slice(h);
            }
            let padded_len = level_bytes.len().div_ceil(INCFS_BLOCK_SIZE) * INCFS_BLOCK_SIZE;
            level_bytes.resize(padded_len, 0);

            let mut next_level = Vec::with_capacity(padded_len / INCFS_BLOCK_SIZE);
            for tree_blk in level_bytes.as_chunks::<INCFS_BLOCK_SIZE>().0 {
                let d: [u8; 32] = Sha256::digest(tree_blk).into();
                next_level.push(d);
            }
            tree_levels.push(level_bytes);
            level = next_level;
        }
        let root_hash = level[0].to_vec();

        // Top-down layout per incfs: root-child level first, leaf hashes last.
        tree_levels.reverse();
        let mut merkle_tree = Vec::new();
        for lvl in tree_levels {
            merkle_tree.extend_from_slice(&lvl);
        }

        let mut hashing_info_raw = Vec::new();
        hashing_info_raw.extend_from_slice(&1u32.to_le_bytes()); // SHA256 = 1
        hashing_info_raw.push(12u8); // log2(4096) = 12
        hashing_info_raw.extend_from_slice(&0u32.to_le_bytes()); // salt len = 0
        hashing_info_raw.extend_from_slice(&(root_hash.len() as u32).to_le_bytes());
        hashing_info_raw.extend_from_slice(&root_hash);

        let signing_info_raw = (apk_bytes.len() as u64).to_le_bytes().to_vec();

        Self {
            version: IDSIG_VERSION_2,
            hash_algorithm: 1,
            log2_block_size: 12,
            salt: Vec::new(),
            root_hash,
            hashing_info_raw,
            signing_info_raw,
            merkle_tree,
        }
    }

    /// Encode only the signature blob (version + hashing_info + signing_info, without merkle_tree)
    /// sent in `install-incremental` metadata args.
    pub fn signature_bytes_without_tree(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            12 + self.hashing_info_raw.len() + self.signing_info_raw.len(),
        );
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(self.hashing_info_raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.hashing_info_raw);
        out.extend_from_slice(&(self.signing_info_raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.signing_info_raw);
        out
    }

    pub fn num_tree_blocks(&self) -> usize {
        self.merkle_tree.len() / INCFS_BLOCK_SIZE
    }
}

/// One APK + `.idsig` file served by the host Incremental Install v4 block server.
#[derive(Debug, Clone)]
pub struct IncrementalFile {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub idsig: IdsigV4,
}

/// AOSP `kMaxSignatureSize` (`incrementalfs.h`).
pub const MAX_SIGNATURE_SIZE: usize = 8096;

/// AOSP `verity_tree_size_for_file`: size of the SHA-256 Merkle tree for a file.
pub fn verity_tree_size_for_file(file_size: u64) -> u64 {
    if file_size == 0 {
        return 0;
    }
    let hash_per_block = (INCFS_BLOCK_SIZE / 32) as u64;
    let mut hash_block_count = 1 + (file_size - 1) / INCFS_BLOCK_SIZE as u64;
    let mut total = 0u64;
    while hash_block_count > 1 {
        hash_block_count = hash_block_count.div_ceil(hash_per_block);
        total += hash_block_count;
    }
    total * INCFS_BLOCK_SIZE as u64
}

impl IncrementalFile {
    /// Android 17 `build_database`: load `<file>.idsig` if present (`Ok(None)` when there is no
    /// signature file) and validate it (`validate_signature`).
    pub async fn load_optional(path: &Path) -> Result<Option<Self>> {
        let idsig_path = PathBuf::from(format!("{}.idsig", path.display()));
        match tokio::fs::metadata(&idsig_path).await {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(HostError::Other(format!(
                    "Failed to open signature file '{}': {e}",
                    idsig_path.display()
                )));
            }
            Ok(_) => {}
        }
        let f = Self::load(path).await?;
        let sig_len = f.idsig.signature_bytes_without_tree().len();
        if sig_len > MAX_SIGNATURE_SIZE {
            return Err(HostError::Other(format!(
                "Signature is too long: {sig_len}. Max allowed is {MAX_SIGNATURE_SIZE}"
            )));
        }
        let expected = verity_tree_size_for_file(f.size);
        if f.idsig.merkle_tree.len() as u64 != expected {
            return Err(HostError::Other(format!(
                "Verity tree size mismatch [was {}, expected {expected}]",
                f.idsig.merkle_tree.len()
            )));
        }
        Ok(Some(f))
    }

    /// Load an APK path and its companion `<apk>.idsig` file.
    pub async fn load(apk_path: &Path) -> Result<Self> {
        let meta = tokio::fs::metadata(apk_path).await?;
        let idsig_path = PathBuf::from(format!("{}.idsig", apk_path.display()));
        let idsig_bytes = tokio::fs::read(&idsig_path).await.map_err(|e| {
            HostError::Other(format!(
                "missing v4 signature file '{}': {e}",
                idsig_path.display()
            ))
        })?;
        let idsig = IdsigV4::parse(&idsig_bytes)?;
        let name = apk_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("base.apk")
            .to_string();
        Ok(Self {
            path: apk_path.to_path_buf(),
            name,
            size: meta.len(),
            idsig,
        })
    }

    pub fn num_data_blocks(&self) -> usize {
        (self.size as usize).div_ceil(INCFS_BLOCK_SIZE)
    }

    /// Read a 4 KiB data block (or shorter final partial block).
    pub async fn read_data_block(&self, block_idx: usize) -> Result<Vec<u8>> {
        use tokio::io::AsyncSeekExt;
        let offset = (block_idx as u64)
            .checked_mul(INCFS_BLOCK_SIZE as u64)
            .ok_or_else(|| HostError::Other("incfs block offset overflow".into()))?;
        if offset >= self.size {
            return Err(HostError::Other(format!(
                "incfs data block {block_idx} out of range (size={})",
                self.size
            )));
        }
        let mut f = tokio::fs::File::open(&self.path).await?;
        f.seek(std::io::SeekFrom::Start(offset)).await?;
        let to_read = ((self.size - offset) as usize).min(INCFS_BLOCK_SIZE);
        let mut buf = vec![0u8; to_read];
        f.read_exact(&mut buf).await?;
        Ok(buf)
    }

    /// Read a 4 KiB Merkle tree block from `.idsig`.
    pub fn read_tree_block(&self, tree_idx: usize) -> Result<&[u8]> {
        let start = tree_idx * INCFS_BLOCK_SIZE;
        let end = start + INCFS_BLOCK_SIZE;
        if end > self.idsig.merkle_tree.len() {
            return Err(HostError::Other(format!(
                "incfs tree block {tree_idx} out of range"
            )));
        }
        Ok(&self.idsig.merkle_tree[start..end])
    }
}

/// Statistics produced by an Incremental Install v4 serving session.
#[derive(Debug, Clone, Default)]
pub struct IncrementalServeStats {
    pub data_blocks_served: u64,
    pub tree_blocks_served: u64,
    pub lz4_blocks_served: u64,
    pub raw_blocks_served: u64,
    /// `true` once the device sent `REQ_SERVING_COMPLETE`.
    pub completed: bool,
    /// Non-protocol text the device printed before/between `INCR` requests (e.g. `Failure [...]`).
    pub device_text: String,
}

/// Encode one `ResponseHeader` (10 bytes) + block payload (without outer chunk length prefix).
///
/// Enforces Android kernel IncFS ABI:
/// - `BLOCK_TYPE_TREE` Merkle hash blocks ALWAYS use `COMP_NONE` (kernel rejects compressed hash
///   blocks with `-EINVAL`).
/// - `BLOCK_TYPE_DATA` blocks use `COMP_LZ4` when `enable_lz4` is set and the compressed size
///   is strictly smaller than `INCFS_COMPRESSED_SIZE_MAX` (3891 B), like AOSP `SendDataBlock`.
pub fn encode_block_entry(
    file_id: i16,
    block_type: u8,
    block_idx: i32,
    raw_block: &[u8],
    enable_lz4: bool,
) -> (Vec<u8>, bool) {
    let allow_lz4 = enable_lz4 && block_type == BLOCK_TYPE_DATA;
    let (comp_type, payload): (u8, Vec<u8>) = if allow_lz4 {
        let compressed = lz4_flex::block::compress(raw_block);
        // AOSP: `compressedSize > 0 && compressedSize < kCompressedSizeMax`.
        if !compressed.is_empty() && compressed.len() < INCFS_COMPRESSED_SIZE_MAX {
            (COMP_LZ4, compressed)
        } else {
            (COMP_NONE, raw_block.to_vec())
        }
    } else {
        (COMP_NONE, raw_block.to_vec())
    };

    let mut entry = Vec::with_capacity(10 + payload.len());
    entry.extend_from_slice(&file_id.to_be_bytes());
    entry.push(block_type);
    entry.push(comp_type);
    entry.extend_from_slice(&block_idx.to_be_bytes());
    entry.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    entry.extend_from_slice(&payload);
    (entry, comp_type == COMP_LZ4)
}

/// Encode a single Incremental v4 response block packet (`u32 BE payload_len` + `ResponseHeader` + data).
pub fn encode_block_response(
    file_id: i16,
    block_type: u8,
    block_idx: i32,
    raw_block: &[u8],
    enable_lz4: bool,
) -> (Vec<u8>, bool) {
    let (entry, used_lz4) = encode_block_entry(file_id, block_type, block_idx, raw_block, enable_lz4);
    let mut pkt = Vec::with_capacity(4 + entry.len());
    pkt.extend_from_slice(&(entry.len() as u32).to_be_bytes());
    pkt.extend_from_slice(&entry);
    (pkt, used_lz4)
}

/// Encode AOSP `SendDone()` termination frame (`u32 BE 10` + `ResponseHeader { file_id: -1, 0, 0, 0, 0 }`).
pub fn encode_send_done() -> [u8; 14] {
    let mut frame = [0u8; 14];
    frame[0..4].copy_from_slice(&10u32.to_be_bytes());
    frame[4..6].copy_from_slice(&(-1i16).to_be_bytes());
    frame
}

/// AOSP `kPollTimeoutMillis`: how long a blocking wait for a device request lasts.
const POLL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
/// AOSP `kPrefetchBlocksPerIteration`.
const PREFETCH_BLOCKS_PER_ITERATION: usize = 128;

/// Run the host-side Incremental Install v4 block server over a bidirectional `abb_exec` stream
/// (see [`serve_incremental_blocks_with_text_sink`]).
pub async fn serve_incremental_blocks<S>(
    stream: &mut S,
    files: &[IncrementalFile],
    enable_lz4: bool,
) -> Result<IncrementalServeStats>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    serve_incremental_blocks_split_with_prefix(&mut rd, &mut wr, Vec::new(), files, enable_lz4)
        .await
}

/// Full-duplex incremental block server over pre-split `AsyncRead` and `AsyncWrite` halves,
/// optionally seeded with any `initial_rx` bytes already read while streaming unsigned files.
pub async fn serve_incremental_blocks_split_with_prefix<R, W>(
    reader: &mut R,
    writer: &mut W,
    initial_rx: Vec<u8>,
    files: &[IncrementalFile],
    enable_lz4: bool,
) -> Result<IncrementalServeStats>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    serve_incremental_blocks_with_text_sink(reader, writer, initial_rx, files, enable_lz4, None)
        .await
}

/// Receiver of the device's non-request text (see [`serve_incremental_blocks_with_text_sink`]).
pub type TextSink = Box<dyn FnMut(&[u8]) + Send>;

/// A decoded device request (AOSP `RequestCommand`, without the magic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Request {
    kind: i16,
    file_id: i16,
    block_idx: i32,
}

/// AOSP `IncrementalServer::PrefetchState`.
struct Prefetch {
    file: usize,
    overall_index: usize,
    overall_end: usize,
    priority_index: usize,
}

impl Prefetch {
    /// AOSP `PrefetchState(f, start, count)`.
    fn new(f: &ServedFile<'_>, file: usize, start: usize, count: usize) -> Self {
        Self {
            file,
            overall_index: start,
            overall_end: (start + count).min(f.sent_blocks.len()),
            priority_index: 0,
        }
    }

    /// AOSP `PrefetchState::done`.
    fn done(&self, f: &ServedFile<'_>) -> bool {
        self.overall_index >= self.overall_end && self.priority_index >= f.priority_blocks.len()
    }
}

enum SendResult {
    Sent,
    Skipped,
    Error,
}

/// Per-file serving state (AOSP `File`).
struct ServedFile<'a> {
    file: &'a IncrementalFile,
    fd: Option<std::fs::File>,
    sent_blocks: Vec<bool>,
    sent_blocks_count: usize,
    sent_tree_blocks: Vec<bool>,
    /// AOSP `File::PriorityBlocks()` ([`crate::incremental_priority`]).
    priority_blocks: Vec<usize>,
}

/// Port of AOSP `IncrementalServer` (`client/incremental_server.cpp`).
struct Server<'a, 'w, W> {
    writer: &'w mut W,
    files: Vec<ServedFile<'a>>,
    enable_lz4: bool,
    /// Device bytes not consumed yet (AOSP `buffer_`).
    buffer: Vec<u8>,
    rx: tokio::sync::mpsc::UnboundedReceiver<Option<Vec<u8>>>,
    rx_closed: bool,
    text_sink: Option<TextSink>,
    prefetches: VecDeque<Prefetch>,
    pending: Vec<u8>,
    serving_complete: bool,
    stats: IncrementalServeStats,
}

impl<W: AsyncWrite + Unpin> Server<'_, '_, W> {
    fn output(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.stats.device_text.push_str(&String::from_utf8_lossy(bytes));
        if let Some(sink) = self.text_sink.as_mut() {
            sink(bytes);
        }
    }

    /// AOSP `SkipToRequest` + `ReadRequest`: `None` means no request is available yet; device
    /// text in front of the `INCR` magic is copied to the output. EOF/read failure (and a blocking
    /// timeout after `SERVING_COMPLETE`) yield `DESTROY`.
    async fn read_request(&mut self, blocking: bool) -> Option<Request> {
        let magic = INCR_REQUEST_MAGIC.to_be_bytes();
        loop {
            let len = self.buffer.len();
            let found = (0..len.saturating_sub(4)).find(|&p| self.buffer[p..p + 4] == magic);
            let skip = found.unwrap_or(len.saturating_sub(4));
            if skip > 0 {
                let head: Vec<u8> = self.buffer.drain(..skip).collect();
                self.output(&head);
            }
            if found.is_some() && self.buffer.len() >= 12 {
                let b: Vec<u8> = self.buffer.drain(..12).collect();
                return Some(Request {
                    kind: i16::from_be_bytes([b[4], b[5]]),
                    file_id: i16::from_be_bytes([b[6], b[7]]),
                    block_idx: i32::from_be_bytes([b[8], b[9], b[10], b[11]]),
                });
            }

            enum Next {
                Data(Vec<u8>),
                Closed,
                Nothing,
            }
            let next = if self.rx_closed {
                Next::Closed
            } else if blocking {
                match tokio::time::timeout(POLL_TIMEOUT, self.rx.recv()).await {
                    Ok(Some(Some(d))) => Next::Data(d),
                    Ok(_) => Next::Closed,
                    Err(_) => Next::Nothing,
                }
            } else {
                match self.rx.try_recv() {
                    Ok(Some(d)) => Next::Data(d),
                    Ok(None) | Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                        Next::Closed
                    }
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => Next::Nothing,
                }
            };
            match next {
                Next::Data(data) => self.buffer.extend_from_slice(&data),
                Next::Closed => {
                    // Disconnected (EOF or read error): flush what is left and stop.
                    self.rx_closed = true;
                    let rest = std::mem::take(&mut self.buffer);
                    self.output(&rest);
                    return Some(Request { kind: REQ_DESTROY as i16, file_id: 0, block_idx: 0 });
                }
                Next::Nothing => {
                    if blocking {
                        eprintln!("Timed out waiting for data from device.");
                        if self.serving_complete {
                            return Some(Request {
                                kind: REQ_DESTROY as i16,
                                file_id: 0,
                                block_idx: 0,
                            });
                        }
                    }
                    return None;
                }
            }
        }
    }

    async fn send(&mut self, entry: &[u8], flush: bool) {
        self.pending.extend_from_slice(entry);
        if flush || self.pending.len() > INCFS_MAX_CHUNK_BYTES {
            self.flush().await;
        }
    }

    async fn flush(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let mut frame = Vec::with_capacity(4 + self.pending.len());
        frame.extend_from_slice(&(self.pending.len() as u32).to_be_bytes());
        frame.append(&mut self.pending);
        let res = async {
            self.writer.write_all(&frame).await?;
            self.writer.flush().await
        }
        .await;
        if res.is_err() {
            eprintln!("Failed to write {} bytes", frame.len());
        }
    }

    fn read_data_block(&mut self, fi: usize, idx: usize) -> std::io::Result<Vec<u8>> {
        use std::os::unix::fs::FileExt;
        let f = &mut self.files[fi];
        if f.fd.is_none() {
            f.fd = Some(std::fs::File::open(&f.file.path)?);
        }
        let offset = idx as u64 * INCFS_BLOCK_SIZE as u64;
        let want = (f.file.size.saturating_sub(offset) as usize).min(INCFS_BLOCK_SIZE);
        let mut buf = vec![0u8; want];
        f.fd.as_ref().unwrap().read_exact_at(&mut buf, offset)?;
        Ok(buf)
    }

    /// AOSP `SendTreeBlocksForDataBlock`: the leaf covering `idx` and, once, every upper level.
    async fn send_tree_blocks_for_data_block(&mut self, fi: usize, idx: usize) -> bool {
        let total = self.files[fi].sent_tree_blocks.len();
        if total == 0 {
            return true;
        }
        let hashes_per_block = INCFS_BLOCK_SIZE / 32;
        let leaf_count = self.files[fi].sent_blocks.len().div_ceil(hashes_per_block);
        let leaf_offset = total.saturating_sub(leaf_count);
        let leaf_idx = leaf_offset + idx / hashes_per_block;
        if leaf_idx >= total {
            return false;
        }
        if self.files[fi].sent_tree_blocks[leaf_idx] {
            return true;
        }
        if !self.send_tree_block(fi, leaf_idx).await {
            return false;
        }
        self.files[fi].sent_tree_blocks[leaf_idx] = true;
        if leaf_offset == 0 || self.files[fi].sent_tree_blocks[0] {
            return true;
        }
        for i in 0..leaf_offset {
            if !self.send_tree_block(fi, i).await {
                return false;
            }
            self.files[fi].sent_tree_blocks[i] = true;
        }
        true
    }

    async fn send_tree_block(&mut self, fi: usize, idx: usize) -> bool {
        let file = self.files[fi].file;
        let Ok(data) = file.read_tree_block(idx) else {
            eprintln!("Failed to get data for {}.idsig at blockIdx={idx}.", file.path.display());
            return false;
        };
        let (entry, _) = encode_block_entry(fi as i16, BLOCK_TYPE_TREE, idx as i32, data, false);
        self.stats.tree_blocks_served += 1;
        self.send(&entry, false).await;
        true
    }

    /// AOSP `SendDataBlock`.
    async fn send_data_block(&mut self, fi: usize, idx: usize, flush: bool) -> SendResult {
        if idx >= self.files[fi].sent_blocks.len() || self.files[fi].sent_blocks[idx] {
            return SendResult::Skipped;
        }
        if !self.send_tree_blocks_for_data_block(fi, idx).await {
            return SendResult::Error;
        }
        let data = match self.read_data_block(fi, idx) {
            Ok(d) => d,
            Err(e) => {
                eprintln!(
                    "Failed to get data for {} at blockIdx={idx} ({}).",
                    self.files[fi].file.path.display(),
                    e.raw_os_error().unwrap_or(0)
                );
                return SendResult::Error;
            }
        };
        let (entry, lz4) =
            encode_block_entry(fi as i16, BLOCK_TYPE_DATA, idx as i32, &data, self.enable_lz4);
        if lz4 {
            self.stats.lz4_blocks_served += 1;
        } else {
            self.stats.raw_blocks_served += 1;
        }
        self.stats.data_blocks_served += 1;
        self.files[fi].sent_blocks[idx] = true;
        self.files[fi].sent_blocks_count += 1;
        self.send(&entry, flush).await;
        SendResult::Sent
    }

    /// AOSP `RunPrefetching`.
    async fn run_prefetching(&mut self) {
        let mut blocks_to_send = PREFETCH_BLOCKS_PER_ITERATION;
        while blocks_to_send > 0 {
            let Some(p) = self.prefetches.front_mut() else { break };
            let (fi, mut pi, mut i, end) = (p.file, p.priority_index, p.overall_index, p.overall_end);
            // Priority blocks first (every prefetch of the file, like upstream).
            while blocks_to_send > 0 && pi < self.files[fi].priority_blocks.len() {
                let block = self.files[fi].priority_blocks[pi];
                match self.send_data_block(fi, block, false).await {
                    SendResult::Sent => blocks_to_send -= 1,
                    SendResult::Error => eprintln!("Failed to send priority block {pi}"),
                    SendResult::Skipped => {}
                }
                pi += 1;
            }
            while blocks_to_send > 0 && i < end {
                match self.send_data_block(fi, i, false).await {
                    SendResult::Sent => blocks_to_send -= 1,
                    SendResult::Error => eprintln!("Failed to send block {i}"),
                    SendResult::Skipped => {}
                }
                i += 1;
            }
            let p = self.prefetches.front_mut().expect("prefetch entry");
            p.priority_index = pi;
            p.overall_index = i;
            if p.done(&self.files[fi]) {
                self.prefetches.pop_front();
            }
        }
    }

    /// AOSP `IncrementalServer::Serve`.
    async fn serve(&mut self) -> Result<()> {
        // Initial handshake to verify the connection is still alive.
        let okay = async {
            self.writer.write_all(b"OKAY").await?;
            self.writer.flush().await
        }
        .await;
        if okay.is_err() {
            return Err(HostError::Other("Connection is dead. Abort.".into()));
        }

        let mut prefetched_files: HashSet<i16> = HashSet::new();
        let mut done_sent = false;
        loop {
            if !done_sent
                && self.prefetches.is_empty()
                && self.files.iter().all(|f| f.sent_blocks_count == f.sent_blocks.len())
            {
                eprintln!("All files should be loaded. Notifying the device.");
                self.send(&encode_send_done()[4..], true).await;
                done_sent = true;
            }

            let blocking = self.prefetches.is_empty();
            if blocking {
                self.flush().await;
            }
            if let Some(req) = self.read_request(blocking).await {
                let (file_id, block_idx) = (req.file_id, req.block_idx);
                match req.kind as u16 {
                    REQ_DESTROY => {
                        self.flush().await;
                        return Ok(());
                    }
                    // Not stopping the server here.
                    REQ_SERVING_COMPLETE => {
                        self.serving_complete = true;
                        self.stats.completed = true;
                    }
                    REQ_BLOCK_MISSING => {
                        let valid = usize::try_from(file_id)
                            .ok()
                            .filter(|&f| f < self.files.len())
                            .and_then(|f| {
                                usize::try_from(block_idx)
                                    .ok()
                                    .filter(|&b| b < self.files[f].sent_blocks.len())
                                    .map(|b| (f, b))
                            });
                        match valid {
                            None => eprintln!(
                                "Received invalid data request for file_id {file_id} block_idx {block_idx}."
                            ),
                            Some((fi, bi)) => match self.send_data_block(fi, bi, true).await {
                                SendResult::Error => {
                                    eprintln!("Failed to send block {block_idx}.")
                                }
                                SendResult::Sent => {
                                    // Send more pages from this place onward, in case the OS
                                    // is reading a bigger block.
                                    let p = Prefetch::new(&self.files[fi], fi, bi + 1, 7);
                                    self.prefetches.push_front(p);
                                }
                                SendResult::Skipped => {}
                            },
                        }
                    }
                    REQ_PREFETCH => {
                        let fi = usize::try_from(file_id).ok().filter(|&f| f < self.files.len());
                        match fi {
                            None => eprintln!(
                                "Received invalid prefetch request for file_id {file_id}"
                            ),
                            Some(_) if !prefetched_files.insert(file_id) => eprintln!(
                                "Received duplicate prefetch request for file_id {file_id}"
                            ),
                            Some(fi) => {
                                let f = &self.files[fi];
                                let p = Prefetch::new(f, fi, 0, f.sent_blocks.len());
                                self.prefetches.push_back(p);
                            }
                        }
                    }
                    _ => eprintln!("Invalid request {},{file_id},{block_idx}.", req.kind),
                }
            }
            self.run_prefetching().await;
        }
    }
}

/// Like [`serve_incremental_blocks_split_with_prefix`], additionally forwarding every chunk of
/// non-request device text (the Package Manager's `Success` / `Failure [...]` output) to
/// `text_sink` as soon as it arrives (AOSP `inc-server` writes it to its output fd).
///
/// This is a port of AOSP `IncrementalServer::Serve()`: it first writes `OKAY` (the device data
/// loader's `initStreaming` handshake), then serves blocks on `PREFETCH`/`BLOCK_MISSING`
/// requests (each data block preceded by the Merkle tree blocks it needs), sends the
/// `file_id = -1` "done" marker by itself once every block was sent, keeps serving after
/// `SERVING_COMPLETE`, and returns on `DESTROY`, EOF, or a blocking timeout after
/// `SERVING_COMPLETE`. Invalid or unknown requests are logged and ignored.
pub async fn serve_incremental_blocks_with_text_sink<R, W>(
    reader: &mut R,
    writer: &mut W,
    initial_rx: Vec<u8>,
    files: &[IncrementalFile],
    enable_lz4: bool,
    text_sink: Option<TextSink>,
) -> Result<IncrementalServeStats>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Option<Vec<u8>>>();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let read_fut = async move {
        let mut buf = vec![0u8; 128 * 1024];
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.wait_for(|&s| s) => break,
                r = reader.read(&mut buf) => {
                    let msg = match r {
                        Ok(0) | Err(_) => None,
                        Ok(n) => Some(buf[..n].to_vec()),
                    };
                    let eof = msg.is_none();
                    if tx.send(msg).is_err() || eof {
                        break;
                    }
                }
            }
        }
    };
    let mut server = Server {
        writer,
        files: files
            .iter()
            .map(|f| {
                // AOSP `File` opens the file and computes its priority blocks up front.
                let fd = std::fs::File::open(&f.path).ok();
                let priority_blocks = fd
                    .as_ref()
                    .map(|fd| {
                        crate::incremental_priority::priority_blocks_for_file(&f.path, fd, f.size)
                    })
                    .unwrap_or_default();
                ServedFile {
                    file: f,
                    fd,
                    sent_blocks: vec![false; f.num_data_blocks()],
                    sent_blocks_count: 0,
                    sent_tree_blocks: vec![false; f.idsig.num_tree_blocks()],
                    priority_blocks,
                }
            })
            .collect(),
        enable_lz4,
        buffer: initial_rx,
        rx,
        rx_closed: false,
        text_sink,
        prefetches: VecDeque::new(),
        pending: Vec::with_capacity(INCFS_MAX_CHUNK_BYTES + 2 * INCFS_BLOCK_SIZE),
        serving_complete: false,
        stats: IncrementalServeStats::default(),
    };
    let serve_fut = async {
        let r = server.serve().await;
        let _ = stop_tx.send(true);
        r
    };
    let ((), res) = tokio::join!(read_fut, serve_fut);
    res?;
    Ok(server.stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idsig_v4_build_encode_parse_roundtrip() {
        let apk = vec![0x5Au8; 4096 * 5 + 123];
        let sig = IdsigV4::build_for_apk(&apk);
        assert_eq!(sig.version, IDSIG_VERSION_2);
        assert_eq!(sig.log2_block_size, 12);
        assert_eq!(sig.root_hash.len(), 32);
        assert!(sig.num_tree_blocks() >= 1);

        let encoded = sig.encode();
        let parsed = IdsigV4::parse(&encoded).unwrap();
        assert_eq!(parsed.root_hash, sig.root_hash);
        assert_eq!(parsed.merkle_tree, sig.merkle_tree);
        assert_eq!(parsed.signing_info_raw, sig.signing_info_raw);
    }

    #[test]
    fn tree_blocks_always_comp_none_and_data_respects_3891_cutoff() {
        // Zero-padded 4 KiB Merkle hash block compresses heavily under LZ4, yet MUST be COMP_NONE.
        let mut tree_block = vec![0u8; INCFS_BLOCK_SIZE];
        tree_block[..32].fill(0xAA);
        let (tree_pkt, used_lz4) = encode_block_response(0, BLOCK_TYPE_TREE, 0, &tree_block, true);
        assert!(!used_lz4, "BLOCK_TYPE_TREE must never use LZ4");
        assert_eq!(tree_pkt[6], BLOCK_TYPE_TREE);
        assert_eq!(tree_pkt[7], COMP_NONE);

        // Highly compressible data block uses LZ4 (compressed << 3891 B).
        let comp_data = vec![0x42u8; INCFS_BLOCK_SIZE];
        let (data_pkt, used_lz4) = encode_block_response(0, BLOCK_TYPE_DATA, 0, &comp_data, true);
        assert!(used_lz4);
        assert_eq!(data_pkt[7], COMP_LZ4);

        // Semi-incompressible data block whose LZ4 output exceeds 3891 B falls back to COMP_NONE.
        let mut prng: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut noisy = vec![0u8; INCFS_BLOCK_SIZE];
        for b in &mut noisy {
            prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (prng >> 33) as u8;
        }
        let (noisy_pkt, used_lz4) = encode_block_response(0, BLOCK_TYPE_DATA, 1, &noisy, true);
        assert!(!used_lz4);
        assert_eq!(noisy_pkt[7], COMP_NONE);
        assert_eq!(u16::from_be_bytes([noisy_pkt[12], noisy_pkt[13]]) as usize, INCFS_BLOCK_SIZE);
    }

    #[test]
    fn send_done_frame_matches_aosp_wire_format() {
        let frame = encode_send_done();
        assert_eq!(frame.len(), 14);
        assert_eq!(u32::from_be_bytes(frame[0..4].try_into().unwrap()), 10);
        assert_eq!(i16::from_be_bytes(frame[4..6].try_into().unwrap()), -1);
        assert_eq!(&frame[6..14], &[0u8; 8]);
    }

    fn req(kind: u16, file_id: i16, block_idx: i32) -> Vec<u8> {
        let mut r = INCR_REQUEST_MAGIC.to_be_bytes().to_vec();
        r.extend_from_slice(&kind.to_be_bytes());
        r.extend_from_slice(&file_id.to_be_bytes());
        r.extend_from_slice(&block_idx.to_be_bytes());
        r
    }

    /// Wire behaviour of AOSP `IncrementalServer::Serve()` as seen by the device data loader.
    #[tokio::test]
    async fn serve_matches_aosp_data_loader_protocol() {
        let dir = std::env::temp_dir().join(format!("radb_inc_proto_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let apk_path = dir.join("a.apk");
        let apk: Vec<u8> = (0..(3 * INCFS_BLOCK_SIZE + 100) as u32).map(|i| (i % 7) as u8).collect();
        std::fs::write(&apk_path, &apk).unwrap();
        std::fs::write(dir.join("a.apk.idsig"), IdsigV4::build_for_apk(&apk).encode()).unwrap();
        let file = IncrementalFile::load(&apk_path).await.unwrap();

        let (host, mut dev) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(host);
            serve_incremental_blocks_split_with_prefix(&mut rd, &mut wr, Vec::new(), &[file], true)
                .await
        });

        // 1. The handshake comes first.
        let mut okay = [0u8; 4];
        dev.read_exact(&mut okay).await.unwrap();
        assert_eq!(&okay, b"OKAY");

        // 2. Invalid / unknown requests are ignored; text is passed through; then PREFETCH.
        let mut out = b"note ".to_vec();
        out.extend(req(REQ_BLOCK_MISSING, 9, 0));
        out.extend(req(REQ_BLOCK_MISSING, 0, 99));
        out.extend(req(REQ_PREFETCH, -1, 0));
        out.extend(req(7, 0, 0));
        out.extend(req(REQ_PREFETCH, 0, 0));
        dev.write_all(&out).await.unwrap();

        // 3. Every data block arrives, then the done marker on its own (no SERVING_COMPLETE yet).
        let mut data_blocks = HashSet::new();
        let mut tree_blocks = 0;
        'chunks: loop {
            let mut len = [0u8; 4];
            dev.read_exact(&mut len).await.unwrap();
            let mut chunk = vec![0u8; u32::from_be_bytes(len) as usize];
            dev.read_exact(&mut chunk).await.unwrap();
            let mut pos = 0;
            while pos < chunk.len() {
                let fid = i16::from_be_bytes([chunk[pos], chunk[pos + 1]]);
                let idx = i32::from_be_bytes(chunk[pos + 4..pos + 8].try_into().unwrap());
                let size = u16::from_be_bytes([chunk[pos + 8], chunk[pos + 9]]) as usize;
                if fid == -1 {
                    assert_eq!(&chunk[pos..], &[0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]);
                    break 'chunks;
                }
                if chunk[pos + 2] == BLOCK_TYPE_TREE {
                    tree_blocks += 1;
                } else {
                    data_blocks.insert(idx);
                }
                pos += 10 + size;
            }
        }
        assert_eq!(data_blocks.len(), 4);
        assert_eq!(tree_blocks, 1);

        // 4. SERVING_COMPLETE does not stop the server; it keeps copying device text.
        dev.write_all(&req(REQ_SERVING_COMPLETE, -1, -1)).await.unwrap();
        dev.write_all(b"Success\n").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!server.is_finished(), "server must keep serving after SERVING_COMPLETE");

        // 5. EOF ends it.
        drop(dev);
        let stats = server.await.unwrap().unwrap();
        assert!(stats.completed);
        assert_eq!(stats.data_blocks_served, 4);
        assert!(stats.device_text.starts_with("note "), "{:?}", stats.device_text);
        assert!(stats.device_text.ends_with("Success\n"), "{:?}", stats.device_text);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Read response chunks until the done marker, returning `(block_type, block_idx)` per
    /// block in wire order.
    async fn read_blocks_until_done(dev: &mut tokio::io::DuplexStream) -> Vec<(u8, i32)> {
        let mut blocks = Vec::new();
        loop {
            let mut len = [0u8; 4];
            dev.read_exact(&mut len).await.unwrap();
            let mut chunk = vec![0u8; u32::from_be_bytes(len) as usize];
            dev.read_exact(&mut chunk).await.unwrap();
            let mut pos = 0;
            while pos < chunk.len() {
                let fid = i16::from_be_bytes([chunk[pos], chunk[pos + 1]]);
                if fid == -1 {
                    return blocks;
                }
                let idx = i32::from_be_bytes(chunk[pos + 4..pos + 8].try_into().unwrap());
                let size = u16::from_be_bytes([chunk[pos + 8], chunk[pos + 9]]) as usize;
                blocks.push((chunk[pos + 2], idx));
                pos += 10 + size;
            }
        }
    }

    /// AOSP `RunPrefetching`: a PREFETCH sends the file's priority blocks
    /// (`PriorityBlocksForFile`) first, then every other block in order.
    #[tokio::test]
    async fn prefetch_sends_priority_blocks_first() {
        use crate::incremental_priority::tests::{build_apk, sample_entries};
        let dir = std::env::temp_dir().join(format!("radb_inc_prio_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let apk_path = dir.join("base.apk");
        let (apk, _) = build_apk(&sample_entries(), 70000);
        std::fs::write(&apk_path, &apk).unwrap();
        std::fs::write(dir.join("base.apk.idsig"), IdsigV4::build_for_apk(&apk).encode()).unwrap();
        let file = IncrementalFile::load(&apk_path).await.unwrap();
        let num_blocks = file.num_data_blocks();
        assert_eq!(num_blocks, 40);
        let priority = crate::incremental_priority::priority_blocks_for_file(
            &apk_path,
            &std::fs::File::open(&apk_path).unwrap(),
            apk.len() as u64,
        );
        assert_eq!(priority.len(), 27);

        let (host, mut dev) = tokio::io::duplex(1 << 22);
        let server = tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(host);
            serve_incremental_blocks_split_with_prefix(&mut rd, &mut wr, Vec::new(), &[file], true)
                .await
        });
        let mut okay = [0u8; 4];
        dev.read_exact(&mut okay).await.unwrap();
        assert_eq!(&okay, b"OKAY");
        dev.write_all(&req(REQ_PREFETCH, 0, 0)).await.unwrap();

        let blocks = read_blocks_until_done(&mut dev).await;
        let data: Vec<usize> = blocks
            .iter()
            .filter(|(t, _)| *t == BLOCK_TYPE_DATA)
            .map(|&(_, i)| i as usize)
            .collect();
        let mut want = priority.clone();
        want.extend((0..num_blocks).filter(|b| !priority.contains(b)));
        assert_eq!(data, want);
        // Each data block is preceded by the tree blocks it needs (here a single level).
        assert_eq!(blocks[0].0, BLOCK_TYPE_TREE);

        drop(dev);
        server.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A BLOCK_MISSING answer comes first, then its follow-up prefetch (which, like upstream's
    /// `PrefetchState`, also walks the priority list before the next 7 blocks).
    #[tokio::test]
    async fn missing_block_is_sent_before_priority_blocks() {
        use crate::incremental_priority::tests::{build_apk, sample_entries};
        let dir = std::env::temp_dir().join(format!("radb_inc_miss_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let apk_path = dir.join("base.apk");
        let (apk, _) = build_apk(&sample_entries(), 70000);
        std::fs::write(&apk_path, &apk).unwrap();
        std::fs::write(dir.join("base.apk.idsig"), IdsigV4::build_for_apk(&apk).encode()).unwrap();
        let file = IncrementalFile::load(&apk_path).await.unwrap();

        let (host, mut dev) = tokio::io::duplex(1 << 22);
        let server = tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(host);
            serve_incremental_blocks_split_with_prefix(&mut rd, &mut wr, Vec::new(), &[file], true)
                .await
        });
        let mut okay = [0u8; 4];
        dev.read_exact(&mut okay).await.unwrap();
        dev.write_all(&req(REQ_BLOCK_MISSING, 0, 5)).await.unwrap();
        // The miss is flushed on its own.
        let mut len = [0u8; 4];
        dev.read_exact(&mut len).await.unwrap();
        let mut chunk = vec![0u8; u32::from_be_bytes(len) as usize];
        dev.read_exact(&mut chunk).await.unwrap();
        let mut pos = 0;
        let mut first_data = None;
        while pos < chunk.len() {
            let idx = i32::from_be_bytes(chunk[pos + 4..pos + 8].try_into().unwrap());
            if chunk[pos + 2] == BLOCK_TYPE_DATA {
                first_data.get_or_insert(idx);
            }
            pos += 10 + u16::from_be_bytes([chunk[pos + 8], chunk[pos + 9]]) as usize;
        }
        assert_eq!(first_data, Some(5));
        // The follow-up prefetch: all 27 priority blocks, then blocks 6..=12.
        dev.write_all(&req(REQ_PREFETCH, 0, 0)).await.unwrap();
        let data: Vec<i32> = read_blocks_until_done(&mut dev)
            .await
            .into_iter()
            .filter(|(t, _)| *t == BLOCK_TYPE_DATA)
            .map(|(_, i)| i)
            .collect();
        let mut want: Vec<i32> = (23..=39).collect();
        want.extend([21, 22, 0, 1, 11, 12, 16, 17, 18, 19]);
        want.extend([6, 7, 8, 9, 10]); // 11 and 12 were priority blocks
        want.extend([2, 3, 4, 13, 14, 15, 20]); // the PREFETCH request's remaining blocks
        assert_eq!(data, want);
        drop(dev);
        server.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
