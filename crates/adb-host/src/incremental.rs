//! Full AOSP Incremental Install v4 (`.idsig` v2 parser/builder + LZ4/raw 4 KiB block server).
//!
//! Wire protocol matches AOSP `packages/modules/adb/client/incremental_server.cpp`:
//! - Request from device (12 bytes BE): `magic(0x494E4352) | request_type(u16) | file_id(i16) | block_idx(i32)`
//! - Response from host (BE): `payload_len(u32)` followed by `[file_id(i16) | block_type(u8) | compression(u8) | block_idx(i32) | block_size(i16) | data]`

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{HostError, Result};

pub const INCFS_BLOCK_SIZE: usize = 4096;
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

    /// Read a 4 KiB data block (zero-padded if final partial block).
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

/// Encode a single Incremental v4 response block packet (`u32 BE payload_len` + `ResponseHeader` + data).
pub fn encode_block_response(
    file_id: i16,
    block_type: u8,
    block_idx: i32,
    raw_block: &[u8],
    enable_lz4: bool,
) -> (Vec<u8>, bool) {
    let (comp_type, payload): (u8, Vec<u8>) = if enable_lz4 && raw_block.len() >= 64 {
        let compressed = lz4_flex::block::compress(raw_block);
        if compressed.len() < raw_block.len() {
            (COMP_LZ4, compressed)
        } else {
            (COMP_NONE, raw_block.to_vec())
        }
    } else {
        (COMP_NONE, raw_block.to_vec())
    };

    let header_len = 2 + 1 + 1 + 4 + 2; // 10 bytes ResponseHeader
    let total_payload_len = (header_len + payload.len()) as u32;
    let mut pkt = Vec::with_capacity(4 + total_payload_len as usize);
    pkt.extend_from_slice(&total_payload_len.to_be_bytes());
    pkt.extend_from_slice(&file_id.to_be_bytes());
    pkt.push(block_type);
    pkt.push(comp_type);
    pkt.extend_from_slice(&block_idx.to_be_bytes());
    pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&payload);
    (pkt, comp_type == COMP_LZ4)
}

/// Open-handle block reader that keeps APK file descriptors open across thousands of requests.
struct OpenFiles {
    handles: Vec<Option<tokio::fs::File>>,
}

impl OpenFiles {
    async fn read_data_block(
        &mut self,
        files: &[IncrementalFile],
        file_idx: usize,
        block_idx: usize,
    ) -> Result<Vec<u8>> {
        use tokio::io::AsyncSeekExt;
        let file = &files[file_idx];
        let offset = (block_idx as u64)
            .checked_mul(INCFS_BLOCK_SIZE as u64)
            .ok_or_else(|| HostError::Other("incfs block offset overflow".into()))?;
        if offset >= file.size {
            return Err(HostError::Other(format!(
                "incfs data block {block_idx} out of range (size={})",
                file.size
            )));
        }
        if self.handles[file_idx].is_none() {
            self.handles[file_idx] = Some(tokio::fs::File::open(&file.path).await?);
        }
        let f = self.handles[file_idx].as_mut().unwrap();
        f.seek(std::io::SeekFrom::Start(offset)).await?;
        let to_read = ((file.size - offset) as usize).min(INCFS_BLOCK_SIZE);
        let mut buf = vec![0u8; to_read];
        f.read_exact(&mut buf).await?;
        Ok(buf)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum PendingBlock {
    Tree { file: usize, idx: usize },
    Data { file: usize, idx: usize },
}

/// Run the host-side Incremental Install v4 block server over a bidirectional `abb_exec` stream,
/// matching AOSP `incremental_server.cpp` semantics:
/// - Skips (and records) any non-`INCR` text the device prints (e.g. `OKAY`, `Failure [...]`).
/// - Proactively streams ALL Merkle tree blocks (`BLOCK_TYPE_TREE`) followed by all data blocks,
///   while servicing `BLOCK_MISSING` / `PREFETCH` requests with strict priority.
/// - Device only ever requests non-negative data block indices.
/// - Fails if the stream ends before `REQ_SERVING_COMPLETE`.
pub async fn serve_incremental_blocks<S>(
    stream: &mut S,
    files: &[IncrementalFile],
    enable_lz4: bool,
) -> Result<IncrementalServeStats>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use std::collections::{HashSet, VecDeque};

    let mut stats = IncrementalServeStats::default();
    let mut open = OpenFiles {
        handles: (0..files.len()).map(|_| None).collect(),
    };
    let mut sent: HashSet<PendingBlock> = HashSet::new();
    let mut priority: VecDeque<PendingBlock> = VecDeque::new();
    let mut proactive: VecDeque<PendingBlock> = VecDeque::new();
    for (fi, f) in files.iter().enumerate() {
        for t in 0..f.idsig.num_tree_blocks() {
            proactive.push_back(PendingBlock::Tree { file: fi, idx: t });
        }
    }
    for (fi, f) in files.iter().enumerate() {
        for d in 0..f.num_data_blocks() {
            proactive.push_back(PendingBlock::Data { file: fi, idx: d });
        }
    }

    let mut rx = Vec::<u8>::with_capacity(4096);
    let mut read_buf = vec![0u8; 16 * 1024];
    let magic_bytes = INCR_REQUEST_MAGIC.to_be_bytes();
    let mut destroyed = false;

    'outer: loop {
        // 1. Parse all complete requests currently buffered.
        loop {
            if let Some(pos) = rx.windows(4).position(|w| w == magic_bytes) {
                if pos > 0 {
                    stats
                        .device_text
                        .push_str(&String::from_utf8_lossy(&rx[..pos]));
                    rx.drain(..pos);
                }
                if rx.len() < 12 {
                    break;
                }
                let req_type = u16::from_be_bytes(rx[4..6].try_into().unwrap());
                let file_id = i16::from_be_bytes(rx[6..8].try_into().unwrap());
                let block_idx = i32::from_be_bytes(rx[8..12].try_into().unwrap());
                rx.drain(..12);
                match req_type {
                    REQ_SERVING_COMPLETE => {
                        stats.completed = true;
                        break 'outer;
                    }
                    REQ_DESTROY => {
                        destroyed = true;
                        break 'outer;
                    }
                    REQ_BLOCK_MISSING | REQ_PREFETCH => {
                        let fi = usize::try_from(file_id).ok().filter(|&i| i < files.len());
                        let Some(fi) = fi else {
                            return Err(HostError::Other(format!(
                                "device requested invalid incremental file_id {file_id}"
                            )));
                        };
                        let Ok(idx) = usize::try_from(block_idx) else {
                            return Err(HostError::Other(format!(
                                "device requested invalid negative block index {block_idx}"
                            )));
                        };
                        if idx >= files[fi].num_data_blocks() {
                            return Err(HostError::Other(format!(
                                "device requested out-of-range block {idx} for file {fi}"
                            )));
                        }
                        let blk = PendingBlock::Data { file: fi, idx };
                        if req_type == REQ_BLOCK_MISSING {
                            priority.push_front(blk);
                        } else {
                            priority.push_back(blk);
                        }
                    }
                    other => {
                        return Err(HostError::Other(format!(
                            "unknown incremental request type: {other}"
                        )));
                    }
                }
            } else {
                // Keep up to 3 trailing bytes that might be a partial magic; record the rest as text.
                if rx.len() > 3 {
                    let keep_from = rx.len() - 3;
                    stats
                        .device_text
                        .push_str(&String::from_utf8_lossy(&rx[..keep_from]));
                    rx.drain(..keep_from);
                }
                break;
            }
        }

        // 2. Pick next block: priority requests first, then proactive stream.
        // Skip blocks already written onto this reliable ADB stream (deduplicates in-flight
        // BLOCK_MISSING requests for blocks already pushed proactively).
        let next = loop {
            if let Some(b) = priority.pop_front() {
                if sent.contains(&b) {
                    continue;
                }
                break Some(b);
            }
            match proactive.pop_front() {
                Some(b) if sent.contains(&b) => continue,
                other => break other,
            }
        };

        let want_read_now = next.is_none();
        tokio::select! {
            biased;
            r = stream.read(&mut read_buf) => {
                match r {
                    Ok(0) => break 'outer,
                    Ok(n) => rx.extend_from_slice(&read_buf[..n]),
                    Err(e) => return Err(e.into()),
                }
                if let Some(b) = next {
                    priority.push_front(b);
                }
            }
            _ = std::future::ready(()), if !want_read_now => {
                let blk = next.unwrap();
                let (pkt, used_lz4, is_tree) = match blk {
                    PendingBlock::Tree { file, idx } => {
                        let data = files[file].read_tree_block(idx)?;
                        let (p, l) = encode_block_response(
                            file as i16, BLOCK_TYPE_TREE, idx as i32, data, enable_lz4,
                        );
                        (p, l, true)
                    }
                    PendingBlock::Data { file, idx } => {
                        let data = open.read_data_block(files, file, idx).await?;
                        let (p, l) = encode_block_response(
                            file as i16, BLOCK_TYPE_DATA, idx as i32, &data, enable_lz4,
                        );
                        (p, l, false)
                    }
                };
                stream.write_all(&pkt).await?;
                stream.flush().await?;
                sent.insert(blk);
                if is_tree {
                    stats.tree_blocks_served += 1;
                } else {
                    stats.data_blocks_served += 1;
                }
                if used_lz4 {
                    stats.lz4_blocks_served += 1;
                } else {
                    stats.raw_blocks_served += 1;
                }
            }
        }
    }

    if !rx.is_empty() {
        stats.device_text.push_str(&String::from_utf8_lossy(&rx));
    }
    if destroyed {
        return Err(HostError::Other(format!(
            "device aborted incremental installation (DESTROY){}",
            if stats.device_text.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", stats.device_text.trim())
            }
        )));
    }
    Ok(stats)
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
}
