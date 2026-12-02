//! Pure-Rust Linux `/dev/fuse` read-only FUSE filesystem for Recovery `minadbd` OTA sideloading.
//!
//! Exposes `/sideload/package.zip` backed by on-demand ADB `sideload-host:<size>:<block_size>`
//! block pulls with an LRU block cache — zero `libfuse` C dependency!
//!
//! Implements Linux kernel FUSE ABI 7.23+ opcodes (`INIT`, `LOOKUP`, `GETATTR`, `OPEN`,
//! `READ`, `RELEASE`, `OPENDIR`, `READDIR`, `RELEASEDIR`, `DESTROY`) directly over `/dev/fuse`.
//! In unprivileged or test environments where `/dev/fuse` mount is unavailable, provides both a
//! direct in-process kernel-message dispatcher (for full protocol tests) and a file/pipe fallback.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::Path;

pub const FUSE_KERNEL_VERSION: u32 = 7;
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 23;

pub const FUSE_ROOT_ID: u64 = 1;
pub const FUSE_PACKAGE_INO: u64 = 2;
pub const FUSE_EXIT_INO: u64 = 3;

pub const FUSE_LOOKUP: u32 = 1;
pub const FUSE_FORGET: u32 = 2;
pub const FUSE_GETATTR: u32 = 3;
pub const FUSE_OPEN: u32 = 14;
pub const FUSE_READ: u32 = 15;
pub const FUSE_RELEASE: u32 = 18;
pub const FUSE_INIT: u32 = 26;
pub const FUSE_OPENDIR: u32 = 27;
pub const FUSE_READDIR: u32 = 28;
pub const FUSE_RELEASEDIR: u32 = 29;
pub const FUSE_INTERRUPT: u32 = 36;
pub const FUSE_DESTROY: u32 = 38;
pub const FUSE_BATCH_FORGET: u32 = 42;

/// `max_background` / `congestion_threshold` advertised in `fuse_init_out` (AOSP values).
const FUSE_MAX_BACKGROUND: u16 = 32;
const FUSE_CONGESTION_THRESHOLD: u16 = 32;

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const DT_DIR: u32 = 4;
const DT_REG: u32 = 8;

/// Block provider trait for `/sideload/package.zip` (backed by `sideload-host` or in-memory test data).
pub trait SideloadBlockProvider {
    fn file_size(&self) -> u64;
    fn block_size(&self) -> u32;
    fn read_block(&mut self, block_index: u32) -> io::Result<Vec<u8>>;
}

/// In-memory block provider (useful for testing FUSE protocol dispatch without a live socket).
pub struct MemoryBlockProvider {
    pub data: Vec<u8>,
    pub block_size: u32,
}

impl SideloadBlockProvider for MemoryBlockProvider {
    fn file_size(&self) -> u64 {
        self.data.len() as u64
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn read_block(&mut self, block_index: u32) -> io::Result<Vec<u8>> {
        let Some(start_u64) = (block_index as u64).checked_mul(self.block_size as u64) else {
            return Ok(Vec::new());
        };
        let Ok(start) = usize::try_from(start_u64) else {
            return Ok(Vec::new());
        };
        if start >= self.data.len() {
            return Ok(Vec::new());
        }
        let end = start
            .saturating_add(self.block_size as usize)
            .min(self.data.len());
        Ok(self.data[start..end].to_vec())
    }
}

/// Pure-Rust FUSE protocol state machine with bounded LRU block cache.
pub struct FuseSideloadServer<P: SideloadBlockProvider> {
    provider: P,
    cache: HashMap<u32, Vec<u8>>,
    cache_order: VecDeque<u32>,
    max_cached_blocks: usize,
    /// SHA-256 of every block fetched so far (over the zero-padded `block_size` bytes, exactly
    /// like AOSP `fuse_sideload.cpp`). A later re-fetch (after LRU eviction) whose digest differs
    /// is rejected with `EIO`, so a malicious host cannot swap bytes after the package signature
    /// has been verified. Bounded by the number of file blocks (<= `MAX_FILE_BLOCKS`).
    hashes: HashMap<u32, [u8; 32]>,
    pub exit_requested: bool,
}

/// AOSP `fuse_sideload.cpp`: `if (fd.file_blocks > (1 << 18))` -> refuse to run.
pub const MAX_FILE_BLOCKS: u64 = 1 << 18;

impl<P: SideloadBlockProvider> FuseSideloadServer<P> {
    pub fn new(provider: P, max_cached_blocks: usize) -> Self {
        Self {
            provider,
            cache: HashMap::new(),
            cache_order: VecDeque::new(),
            max_cached_blocks: max_cached_blocks.max(1),
            hashes: HashMap::new(),
            exit_requested: false,
        }
    }

    /// Expected length of block `block_idx` (full block except possibly the last one).
    fn expected_block_len(&self, block_idx: u32) -> usize {
        let blk_sz = self.provider.block_size() as u64;
        let Some(start) = (block_idx as u64).checked_mul(blk_sz) else {
            return 0;
        };
        self.provider.file_size().saturating_sub(start).min(blk_sz) as usize
    }

    /// True LRU block cache: hits are promoted to most-recently-used; the least recently used
    /// block is evicted when full. Short provider reads are rejected with `EIO` (never cached).
    fn get_block_cached(&mut self, block_idx: u32) -> io::Result<&[u8]> {
        if self.cache.contains_key(&block_idx) {
            if let Some(pos) = self.cache_order.iter().position(|&b| b == block_idx) {
                self.cache_order.remove(pos);
            }
            self.cache_order.push_back(block_idx);
        } else {
            let mut data = self.provider.read_block(block_idx)?;
            let expected = self.expected_block_len(block_idx);
            if data.len() < expected {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            data.truncate(expected);
            self.verify_block_hash(block_idx, &data)?;
            while self.cache.len() >= self.max_cached_blocks {
                match self.cache_order.pop_front() {
                    Some(evict) => {
                        self.cache.remove(&evict);
                    }
                    None => break,
                }
            }
            self.cache.insert(block_idx, data);
            self.cache_order.push_back(block_idx);
        }
        self.cache
            .get(&block_idx)
            .map(Vec::as_slice)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))
    }

    /// AOSP `fetch_block` hash check: the first fetch of a block records its SHA-256 (computed
    /// over the block zero-padded to `block_size`); any later fetch must match it or `EIO`.
    fn verify_block_hash(&mut self, block_idx: u32, data: &[u8]) -> io::Result<()> {
        use sha2::{Digest, Sha256};
        let blk_sz = self.provider.block_size() as usize;
        let mut h = Sha256::new();
        h.update(data);
        let pad = blk_sz.saturating_sub(data.len());
        if pad > 0 {
            const ZEROS: [u8; 4096] = [0u8; 4096];
            let mut left = pad;
            while left > 0 {
                let n = left.min(ZEROS.len());
                h.update(&ZEROS[..n]);
                left -= n;
            }
        }
        let digest: [u8; 32] = h.finalize().into();
        match self.hashes.get(&block_idx) {
            Some(prev) if *prev != digest => {
                tracing::error!("sideload block {block_idx} changed after first read; refusing");
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
            Some(_) => Ok(()),
            None => {
                self.hashes.insert(block_idx, digest);
                Ok(())
            }
        }
    }

    fn read_range(&mut self, offset: u64, size: usize) -> io::Result<Vec<u8>> {
        let file_size = self.provider.file_size();
        if offset >= file_size || size == 0 {
            return Ok(Vec::new());
        }
        let blk_sz = self.provider.block_size() as u64;
        if blk_sz == 0 {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        // Clamp in u64 BEFORE casting to usize so >=4 GiB OTA zips never truncate on 32-bit CPUs.
        let to_read = (file_size - offset).min(size as u64) as usize;
        let mut out = Vec::with_capacity(to_read);
        let mut cur = offset;
        let end = offset
            .checked_add(to_read as u64)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))?;

        while cur < end {
            let blk_idx = u32::try_from(cur / blk_sz)
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let in_blk_off = (cur % blk_sz) as usize;
            let blk = self.get_block_cached(blk_idx)?;
            if in_blk_off >= blk.len() {
                // Provider returned less data than the file size promises: never return a
                // silently short read.
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            let avail = (blk.len() - in_blk_off).min((end - cur) as usize);
            out.extend_from_slice(&blk[in_blk_off..in_blk_off + avail]);
            cur += avail as u64;
        }
        Ok(out)
    }

    /// Handle a single raw Linux kernel `fuse_in_header + body` message and produce the exact
    /// `fuse_out_header + body` response bytes (returns `None` for `FUSE_FORGET` which expects no reply).
    pub fn handle_kernel_request(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        // struct fuse_in_header (40 bytes):
        //   len(u32), opcode(u32), unique(u64), nodeid(u64), uid(u32), gid(u32), pid(u32), padding(u32)
        if req.len() < 40 {
            return None;
        }
        let opcode = u32::from_le_bytes(req[4..8].try_into().unwrap());
        let unique = u64::from_le_bytes(req[8..16].try_into().unwrap());
        let nodeid = u64::from_le_bytes(req[16..24].try_into().unwrap());
        let body = &req[40..];

        match opcode {
            FUSE_INIT => Some(self.handle_init(unique, body)),
            // FORGET / BATCH_FORGET / INTERRUPT never get a reply (the kernel does not wait for one).
            FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT => None,
            FUSE_LOOKUP => {
                let name = body
                    .split(|&b| b == 0)
                    .next()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_default();
                if nodeid != FUSE_ROOT_ID {
                    return Some(encode_fuse_out(unique, -libc::ENOENT, &[]));
                }
                match name.as_str() {
                    "package.zip" => {
                        let entry = encode_fuse_entry_out(
                            FUSE_PACKAGE_INO,
                            S_IFREG | 0o444,
                            self.provider.file_size(),
                            self.provider.block_size(),
                        );
                        Some(encode_fuse_out(unique, 0, &entry))
                    }
                    "exit" => {
                        // AOSP: looking up "exit" asks the FUSE loop to terminate; the lookup
                        // itself fails with ENOENT.
                        self.exit_requested = true;
                        Some(encode_fuse_out(unique, -libc::ENOENT, &[]))
                    }
                    _ => Some(encode_fuse_out(unique, -libc::ENOENT, &[])),
                }
            }
            FUSE_GETATTR => {
                let attr = match nodeid {
                    FUSE_ROOT_ID => encode_fuse_attr_out(FUSE_ROOT_ID, S_IFDIR | 0o555, 0, 4096),
                    FUSE_PACKAGE_INO => encode_fuse_attr_out(
                        FUSE_PACKAGE_INO,
                        S_IFREG | 0o444,
                        self.provider.file_size(),
                        self.provider.block_size(),
                    ),
                    FUSE_EXIT_INO => encode_fuse_attr_out(FUSE_EXIT_INO, S_IFREG | 0o444, 0, 4096),
                    _ => return Some(encode_fuse_out(unique, -libc::ENOENT, &[])),
                };
                Some(encode_fuse_out(unique, 0, &attr))
            }
            FUSE_OPEN => {
                if nodeid != FUSE_PACKAGE_INO && nodeid != FUSE_EXIT_INO {
                    return Some(encode_fuse_out(unique, -libc::ENOENT, &[]));
                }
                if body.len() >= 4 {
                    let flags = u32::from_le_bytes(body[0..4].try_into().unwrap()) as libc::c_int;
                    let acc = flags & libc::O_ACCMODE;
                    if acc != libc::O_RDONLY {
                        return Some(encode_fuse_out(unique, -libc::EACCES, &[]));
                    }
                }
                // struct fuse_open_out (16 bytes): fh(u64), open_flags(u32), padding(u32)
                let mut out = [0u8; 16];
                out[0..8].copy_from_slice(&nodeid.to_le_bytes());
                Some(encode_fuse_out(unique, 0, &out))
            }
            FUSE_READ => {
                // struct fuse_read_in (40 bytes): fh(u64), offset(u64), size(u32), ...
                if body.len() < 20 {
                    return Some(encode_fuse_out(unique, -libc::EINVAL, &[]));
                }
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                if nodeid == FUSE_EXIT_INO {
                    self.exit_requested = true;
                    return Some(encode_fuse_out(unique, 0, &[]));
                }
                if nodeid != FUSE_PACKAGE_INO {
                    return Some(encode_fuse_out(unique, -libc::ENOENT, &[]));
                }
                match self.read_range(offset, size) {
                    Ok(data) => Some(encode_fuse_out(unique, 0, &data)),
                    Err(_) => Some(encode_fuse_out(unique, -libc::EIO, &[])),
                }
            }
            FUSE_OPENDIR => {
                if nodeid != FUSE_ROOT_ID {
                    return Some(encode_fuse_out(unique, -libc::ENOTDIR, &[]));
                }
                let mut out = [0u8; 16];
                out[0..8].copy_from_slice(&FUSE_ROOT_ID.to_le_bytes());
                Some(encode_fuse_out(unique, 0, &out))
            }
            FUSE_READDIR => {
                if body.len() < 20 {
                    return Some(encode_fuse_out(unique, -libc::EINVAL, &[]));
                }
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let max_size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                let entries: &[(u64, u64, u32, &str)] = &[
                    (FUSE_ROOT_ID, 1, DT_DIR, "."),
                    (FUSE_ROOT_ID, 2, DT_DIR, ".."),
                    (FUSE_PACKAGE_INO, 3, DT_REG, "package.zip"),
                ];
                let mut buf = Vec::new();
                for &(ino, next_off, dtype, name) in entries {
                    if next_off <= offset {
                        continue;
                    }
                    let rec = encode_fuse_dirent(ino, next_off, dtype, name);
                    if buf.len() + rec.len() > max_size {
                        break;
                    }
                    buf.extend_from_slice(&rec);
                }
                Some(encode_fuse_out(unique, 0, &buf))
            }
            FUSE_RELEASE | FUSE_RELEASEDIR => Some(encode_fuse_out(unique, 0, &[])),
            FUSE_DESTROY => {
                self.exit_requested = true;
                Some(encode_fuse_out(unique, 0, &[]))
            }
            _ => Some(encode_fuse_out(unique, -libc::ENOSYS, &[])),
        }
    }

    /// Negotiate `FUSE_INIT` (ABI 7.23 semantics).
    ///
    /// `struct fuse_init_in`: major(0..4) minor(4..8) max_readahead(8..12) flags(12..16).
    /// `struct fuse_init_out` (64 bytes): major(0..4) minor(4..8) max_readahead(8..12)
    /// flags(12..16) max_background u16(16..18) congestion_threshold u16(18..20)
    /// max_write(20..24) time_gran(24..28) max_pages u16(28..30) padding/unused(30..64).
    fn handle_init(&mut self, unique: u64, body: &[u8]) -> Vec<u8> {
        let block_size = self.provider.block_size();
        let rd = |off: usize| -> Option<u32> {
            body.get(off..off + 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        };
        let (in_major, in_minor, in_readahead) = if body.len() >= 16 {
            (
                rd(0).unwrap_or(FUSE_KERNEL_VERSION),
                rd(4).unwrap_or(FUSE_KERNEL_MINOR_VERSION),
                rd(8).unwrap_or(block_size),
            )
        } else {
            (FUSE_KERNEL_VERSION, FUSE_KERNEL_MINOR_VERSION, block_size)
        };

        if in_major < FUSE_KERNEL_VERSION {
            return encode_fuse_out(unique, -libc::EPROTO, &[]);
        }

        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes());
        if in_major > FUSE_KERNEL_VERSION {
            // Newer major: reply with only our major; the kernel re-sends INIT accordingly.
            return encode_fuse_out(unique, 0, &out);
        }
        let minor = in_minor.min(FUSE_KERNEL_MINOR_VERSION);
        out[4..8].copy_from_slice(&minor.to_le_bytes());
        out[8..12].copy_from_slice(&in_readahead.min(block_size).to_le_bytes());
        // flags (12..16) = 0: no optional features requested.
        out[16..18].copy_from_slice(&FUSE_MAX_BACKGROUND.to_le_bytes());
        out[18..20].copy_from_slice(&FUSE_CONGESTION_THRESHOLD.to_le_bytes());
        out[20..24].copy_from_slice(&block_size.to_le_bytes()); // max_write
        out[24..28].copy_from_slice(&1u32.to_le_bytes()); // time_gran
        // max_pages (28..30) only honoured with FUSE_MAX_PAGES (not negotiated): leave 0.

        // Reply size depends on the negotiated minor (FUSE_COMPAT_INIT_OUT_SIZE /
        // FUSE_COMPAT_22_INIT_OUT_SIZE), exactly as the kernel expects.
        let len = if minor < 5 {
            8
        } else if minor < 23 {
            24
        } else {
            64
        };
        encode_fuse_out(unique, 0, &out[..len])
    }
}

/// Encode `struct fuse_out_header` (16 bytes: `len(u32), error(i32), unique(u64)`) + body.
pub fn encode_fuse_out(unique: u64, error: i32, body: &[u8]) -> Vec<u8> {
    let total = (16 + body.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&error.to_le_bytes());
    out.extend_from_slice(&unique.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// Encode `struct fuse_attr` (88 bytes, Linux kernel ABI v7.9+).
fn encode_fuse_attr(ino: u64, mode: u32, size: u64, blksize: u32) -> [u8; 88] {
    let mut a = [0u8; 88];
    let blocks = size.div_ceil(512);
    let nlink: u32 = if (mode & S_IFDIR) != 0 { 2 } else { 1 };
    a[0..8].copy_from_slice(&ino.to_le_bytes()); // ino
    a[8..16].copy_from_slice(&size.to_le_bytes()); // size
    a[16..24].copy_from_slice(&blocks.to_le_bytes()); // blocks
    // atime/mtime/ctime (24..48) + nsec (48..60) = 0
    a[60..64].copy_from_slice(&mode.to_le_bytes()); // mode
    a[64..68].copy_from_slice(&nlink.to_le_bytes()); // nlink
    // uid(68..72)=0, gid(72..76)=0, rdev(76..80)=0
    a[80..84].copy_from_slice(&blksize.to_le_bytes()); // blksize
    a
}

/// Encode `struct fuse_attr_out` (16 + 88 = 104 bytes).
fn encode_fuse_attr_out(ino: u64, mode: u32, size: u64, blksize: u32) -> [u8; 104] {
    let mut out = [0u8; 104];
    out[0..8].copy_from_slice(&86400u64.to_le_bytes()); // attr_valid = 1 day
    out[16..104].copy_from_slice(&encode_fuse_attr(ino, mode, size, blksize));
    out
}

/// Encode `struct fuse_entry_out` (40 + 88 = 128 bytes).
fn encode_fuse_entry_out(ino: u64, mode: u32, size: u64, blksize: u32) -> [u8; 128] {
    let mut out = [0u8; 128];
    out[0..8].copy_from_slice(&ino.to_le_bytes()); // nodeid
    out[8..16].copy_from_slice(&1u64.to_le_bytes()); // generation
    out[16..24].copy_from_slice(&86400u64.to_le_bytes()); // entry_valid
    out[24..32].copy_from_slice(&86400u64.to_le_bytes()); // attr_valid
    out[40..128].copy_from_slice(&encode_fuse_attr(ino, mode, size, blksize));
    out
}

/// Encode `struct fuse_dirent` (24-byte header + name padded to 8-byte alignment).
fn encode_fuse_dirent(ino: u64, off: u64, dtype: u32, name: &str) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let padded_len = (24 + name_bytes.len()).div_ceil(8) * 8;
    let mut out = vec![0u8; padded_len];
    out[0..8].copy_from_slice(&ino.to_le_bytes());
    out[8..16].copy_from_slice(&off.to_le_bytes());
    out[16..20].copy_from_slice(&(name_bytes.len() as u32).to_le_bytes());
    out[20..24].copy_from_slice(&dtype.to_le_bytes());
    out[24..24 + name_bytes.len()].copy_from_slice(name_bytes);
    out
}

/// Attempt to open `/dev/fuse` and mount a read-only FUSE filesystem at `mount_point`.
/// Returns the opened `/dev/fuse` file descriptor on success, or an `io::Error` (e.g. `EPERM`)
/// when running unprivileged so callers can fall back cleanly to file/pipe streaming.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn mount_dev_fuse_readonly(mount_point: &Path) -> io::Result<std::os::fd::OwnedFd> {
    mount_dev_fuse_readonly_with_max_read(mount_point, 65536)
}

/// Like [`mount_dev_fuse_readonly`] but passes `max_read=<max_read>` (the sideload block size)
/// so the kernel never issues `READ`s larger than one block.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn mount_dev_fuse_readonly_with_max_read(
    mount_point: &Path,
    max_read: u32,
) -> io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    std::fs::create_dir_all(mount_point)?;
    let fuse_fd = unsafe { libc::open(c"/dev/fuse".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fuse_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fuse_fd) };

    let target = CString::new(mount_point.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // Best-effort cleanup of a stale mount left behind by a previous (crashed) session.
    unsafe {
        let _ = libc::umount2(target.as_ptr(), libc::MNT_DETACH);
    }
    let opts = CString::new(format!(
        "fd={},rootmode=40000,user_id=0,group_id=0,max_read={},allow_other",
        owned.as_raw_fd(),
        max_read
    ))
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let flags = libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC;
    let rc = unsafe {
        libc::mount(
            c"adb_sideload".as_ptr(),
            target.as_ptr(),
            c"fuse".as_ptr(),
            flags,
            opts.as_ptr().cast::<libc::c_void>(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

/// Serve a mounted `/dev/fuse` fd loop until `FUSE_DESTROY` or `exit_requested`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn run_fuse_loop<P: SideloadBlockProvider>(
    fuse_fd: std::os::fd::OwnedFd,
    mut server: FuseSideloadServer<P>,
    mount_point: &Path,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let max_read = server.provider.block_size() as usize;
    let mut req_buf = vec![0u8; max_read.max(131_072) + 4096];
    let mut result = Ok(());
    while !server.exit_requested {
        let n = unsafe {
            libc::read(
                fuse_fd.as_raw_fd(),
                req_buf.as_mut_ptr().cast::<libc::c_void>(),
                req_buf.len(),
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.raw_os_error() == Some(libc::ENODEV) {
                break;
            }
            result = Err(err);
            break;
        }
        if n == 0 {
            break;
        }
        if let Some(resp) = server.handle_kernel_request(&req_buf[..n as usize]) {
            match write_fuse_reply(fuse_fd.as_raw_fd(), &resp) {
                Ok(true) => {}
                Ok(false) => break, // ENODEV: unmounted concurrently — clean loop exit
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
    }

    detach_unmount(mount_point);
    result
}

/// Write one complete reply to `/dev/fuse`, retrying on `EINTR`.
/// - `Ok(true)`: reply written, or `ENOENT` (single request interrupted/aborted — non-fatal).
/// - `Ok(false)`: `ENODEV` (filesystem unmounted concurrently — clean loop exit).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn write_fuse_reply(fd: std::os::fd::RawFd, resp: &[u8]) -> io::Result<bool> {
    loop {
        let n = unsafe { libc::write(fd, resp.as_ptr().cast::<libc::c_void>(), resp.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ENOENT) => return Ok(true),
                Some(libc::ENODEV) => return Ok(false),
                _ => return Err(err),
            }
        }
        if n as usize != resp.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write of FUSE reply to /dev/fuse",
            ));
        }
        return Ok(true);
    }
}

/// Best-effort lazy (`MNT_DETACH`) unmount of `mount_point`; makes a blocked FUSE loop exit.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn detach_unmount(mount_point: &Path) {
    use std::os::unix::ffi::OsStrExt;
    if let Ok(target) = std::ffi::CString::new(mount_point.as_os_str().as_bytes()) {
        unsafe {
            let _ = libc::umount2(target.as_ptr(), libc::MNT_DETACH);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fuse_in(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let total = (40 + body.len()) as u32;
        let mut req = vec![0u8; total as usize];
        req[0..4].copy_from_slice(&total.to_le_bytes());
        req[4..8].copy_from_slice(&opcode.to_le_bytes());
        req[8..16].copy_from_slice(&unique.to_le_bytes());
        req[16..24].copy_from_slice(&nodeid.to_le_bytes());
        req[40..].copy_from_slice(body);
        req
    }

    #[test]
    fn fuse_sideload_protocol_init_lookup_readdir_open_read_destroy() {
        let payload: Vec<u8> = (0u32..40000).flat_map(|i| i.to_le_bytes()).collect(); // 160 KiB
        let provider = MemoryBlockProvider {
            data: payload.clone(),
            block_size: 65536,
        };
        let mut srv = FuseSideloadServer::new(provider, 4);

        // 1. FUSE_INIT (kernel offers 7.38, readahead 128 KiB)
        let mut init_in = [0u8; 16];
        init_in[0..4].copy_from_slice(&7u32.to_le_bytes());
        init_in[4..8].copy_from_slice(&38u32.to_le_bytes());
        init_in[8..12].copy_from_slice(&131_072u32.to_le_bytes());
        let r_init = srv
            .handle_kernel_request(&make_fuse_in(FUSE_INIT, 1, 0, &init_in))
            .unwrap();
        assert_eq!(i32::from_le_bytes(r_init[4..8].try_into().unwrap()), 0);
        assert_eq!(
            r_init.len(),
            16 + 64,
            "fuse_init_out is 64 bytes for minor >= 23"
        );
        let o = &r_init[16..];
        let u32_at = |off: usize| u32::from_le_bytes(o[off..off + 4].try_into().unwrap());
        let u16_at = |off: usize| u16::from_le_bytes(o[off..off + 2].try_into().unwrap());
        assert_eq!(u32_at(0), FUSE_KERNEL_VERSION);
        assert_eq!(u32_at(4), FUSE_KERNEL_MINOR_VERSION);
        assert_eq!(u32_at(8), 65536, "max_readahead = min(in, block_size)");
        assert_eq!(u32_at(12), 0, "flags");
        assert_eq!(u16_at(16), 32, "max_background");
        assert_eq!(u16_at(18), 32, "congestion_threshold");
        assert_eq!(u32_at(20), 65536, "max_write at offset 20");
        assert_eq!(u32_at(24), 1, "time_gran at offset 24");

        // 1b. Older kernel (7.22) gets the 24-byte compat reply.
        init_in[4..8].copy_from_slice(&22u32.to_le_bytes());
        let r_old = srv
            .handle_kernel_request(&make_fuse_in(FUSE_INIT, 100, 0, &init_in))
            .unwrap();
        assert_eq!(r_old.len(), 16 + 24);
        assert_eq!(u32::from_le_bytes(r_old[20..24].try_into().unwrap()), 22);

        // 1c. FORGET / BATCH_FORGET never reply.
        assert!(
            srv.handle_kernel_request(&make_fuse_in(FUSE_FORGET, 101, 2, &[0u8; 8]))
                .is_none()
        );
        assert!(
            srv.handle_kernel_request(&make_fuse_in(FUSE_BATCH_FORGET, 102, 0, &[0u8; 8]))
                .is_none()
        );

        // 2. FUSE_LOOKUP "package.zip"
        let r_lk = srv
            .handle_kernel_request(&make_fuse_in(
                FUSE_LOOKUP,
                2,
                FUSE_ROOT_ID,
                b"package.zip\0",
            ))
            .unwrap();
        assert_eq!(i32::from_le_bytes(r_lk[4..8].try_into().unwrap()), 0);
        assert_eq!(
            u64::from_le_bytes(r_lk[16..24].try_into().unwrap()),
            FUSE_PACKAGE_INO
        );

        // 3. FUSE_OPEN write-mode rejected with -EACCES
        let mut open_wr = [0u8; 8];
        open_wr[0..4].copy_from_slice(&(libc::O_WRONLY as u32).to_le_bytes());
        let r_wr = srv
            .handle_kernel_request(&make_fuse_in(FUSE_OPEN, 3, FUSE_PACKAGE_INO, &open_wr))
            .unwrap();
        assert_eq!(
            i32::from_le_bytes(r_wr[4..8].try_into().unwrap()),
            -libc::EACCES
        );

        // 4. FUSE_READ spanning block 0 -> block 1 -> block 2 (cross-block boundary!)
        let mut read_in = [0u8; 40];
        let off: u64 = 60_000;
        let sz: u32 = 80_000;
        read_in[8..16].copy_from_slice(&off.to_le_bytes());
        read_in[16..20].copy_from_slice(&sz.to_le_bytes());
        let r_rd = srv
            .handle_kernel_request(&make_fuse_in(FUSE_READ, 4, FUSE_PACKAGE_INO, &read_in))
            .unwrap();
        assert_eq!(i32::from_le_bytes(r_rd[4..8].try_into().unwrap()), 0);
        assert_eq!(
            &r_rd[16..],
            &payload[off as usize..(off as usize + sz as usize)]
        );

        // 5. FUSE_READDIR lists package.zip
        let mut rd_dir = [0u8; 40];
        rd_dir[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let r_dir = srv
            .handle_kernel_request(&make_fuse_in(FUSE_READDIR, 5, FUSE_ROOT_ID, &rd_dir))
            .unwrap();
        assert_eq!(i32::from_le_bytes(r_dir[4..8].try_into().unwrap()), 0);
        assert!(
            r_dir[16..].windows(11).any(|w| w == b"package.zip"),
            "package.zip missing from READDIR"
        );

        // 6. LOOKUP "exit" -> ENOENT + exit flag (AOSP behaviour)
        assert!(!srv.exit_requested);
        let r_exit = srv
            .handle_kernel_request(&make_fuse_in(FUSE_LOOKUP, 6, FUSE_ROOT_ID, b"exit\0"))
            .unwrap();
        assert_eq!(
            i32::from_le_bytes(r_exit[4..8].try_into().unwrap()),
            -libc::ENOENT
        );
        assert!(srv.exit_requested);

        // 7. FUSE_DESTROY sets exit_requested
        srv.exit_requested = false;
        let _ = srv.handle_kernel_request(&make_fuse_in(FUSE_DESTROY, 7, 0, &[]));
        assert!(srv.exit_requested);
    }

    /// Provider that truncates one block and counts fetches.
    struct FlakyProvider {
        inner: MemoryBlockProvider,
        short_block: Option<u32>,
        fetches: Vec<u32>,
    }

    impl SideloadBlockProvider for FlakyProvider {
        fn file_size(&self) -> u64 {
            self.inner.file_size()
        }
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }
        fn read_block(&mut self, block_index: u32) -> io::Result<Vec<u8>> {
            self.fetches.push(block_index);
            let mut v = self.inner.read_block(block_index)?;
            if Some(block_index) == self.short_block {
                v.truncate(v.len() / 2);
            }
            Ok(v)
        }
    }

    fn read_req(unique: u64, off: u64, size: u32) -> Vec<u8> {
        let mut read_in = [0u8; 40];
        read_in[8..16].copy_from_slice(&off.to_le_bytes());
        read_in[16..20].copy_from_slice(&size.to_le_bytes());
        make_fuse_in(FUSE_READ, unique, FUSE_PACKAGE_INO, &read_in)
    }

    #[test]
    fn fuse_sideload_short_block_is_eio_and_cache_is_lru() {
        let data: Vec<u8> = (0..(4096 * 6)).map(|i| (i % 251) as u8).collect();
        let provider = FlakyProvider {
            inner: MemoryBlockProvider {
                data: data.clone(),
                block_size: 4096,
            },
            short_block: Some(5),
            fetches: Vec::new(),
        };
        let mut srv = FuseSideloadServer::new(provider, 4);

        // Short read from the provider -> -EIO (no short successful read).
        let r = srv
            .handle_kernel_request(&read_req(1, 5 * 4096, 4096))
            .unwrap();
        assert_eq!(i32::from_le_bytes(r[4..8].try_into().unwrap()), -libc::EIO);
        assert_eq!(r.len(), 16);

        // Fill cache with blocks 0..4, touch 0 (promote), then load 4 -> evicts 1, not 0.
        for (u, b) in [0u64, 1, 2, 3].iter().enumerate() {
            let r = srv
                .handle_kernel_request(&read_req(10 + u as u64, b * 4096, 4096))
                .unwrap();
            assert_eq!(
                &r[16..],
                &data[(*b as usize) * 4096..(*b as usize + 1) * 4096]
            );
        }
        let _ = srv.handle_kernel_request(&read_req(20, 0, 16)).unwrap();
        let _ = srv
            .handle_kernel_request(&read_req(21, 4 * 4096, 16))
            .unwrap();
        srv.provider.fetches.clear();
        let _ = srv.handle_kernel_request(&read_req(22, 0, 16)).unwrap();
        assert!(
            srv.provider.fetches.is_empty(),
            "block 0 must still be cached (LRU)"
        );
        let _ = srv.handle_kernel_request(&read_req(23, 4096, 16)).unwrap();
        assert_eq!(
            srv.provider.fetches,
            vec![1],
            "block 1 must have been evicted"
        );
    }

    /// Virtual provider advertising a >4 GiB file without allocating 4 GiB of RAM.
    struct LargeVirtualProvider {
        size: u64,
        blk_sz: u32,
    }

    impl SideloadBlockProvider for LargeVirtualProvider {
        fn file_size(&self) -> u64 {
            self.size
        }
        fn block_size(&self) -> u32 {
            self.blk_sz
        }
        fn read_block(&mut self, block_index: u32) -> io::Result<Vec<u8>> {
            let start = (block_index as u64) * (self.blk_sz as u64);
            if start >= self.size {
                return Ok(Vec::new());
            }
            let len = (self.size - start).min(self.blk_sz as u64) as usize;
            let fill = (block_index & 0xff) as u8;
            Ok(vec![fill; len])
        }
    }

    /// Regression for H-19 (>4 GiB 64-bit offsets) and M-16 (FUSE_INTERRUPT no-reply).
    #[test]
    fn fuse_sideload_over_4gib_offsets_and_interrupt() {
        let blk_sz = 65536u32;
        // Choose size = 4 GiB + 65536 + 7 so at offset 65536 remaining is 0x1_0000_0007
        // (truncation modulo 2^32 would have yielded only 7 bytes instead of 4096!).
        let file_size: u64 = (1u64 << 32) + u64::from(blk_sz) + 7;
        let provider = LargeVirtualProvider {
            size: file_size,
            blk_sz,
        };
        let mut srv = FuseSideloadServer::new(provider, 2);

        // 1. FUSE_INTERRUPT (opcode 36) expects no reply.
        assert!(
            srv.handle_kernel_request(&make_fuse_in(FUSE_INTERRUPT, 1, 0, &[0u8; 8]))
                .is_none()
        );

        // 2. Read 4096 bytes when remaining > 4 GiB.
        let r1 = srv
            .handle_kernel_request(&read_req(2, u64::from(blk_sz), 4096))
            .unwrap();
        assert_eq!(i32::from_le_bytes(r1[4..8].try_into().unwrap()), 0);
        assert_eq!(r1.len() - 16, 4096);
        assert!(r1[16..].iter().all(|&b| b == 1));

        // 3. Read across the final block boundary past 4 GiB (block 65536 -> block 65537 tail).
        let tail_off = (1u64 << 32) + u64::from(blk_sz) - 6;
        let r2 = srv
            .handle_kernel_request(&read_req(3, tail_off, 4096))
            .unwrap();
        assert_eq!(i32::from_le_bytes(r2[4..8].try_into().unwrap()), 0);
        assert_eq!(r2.len() - 16, 13);
        // First 6 bytes from block 65536 (0x10000 & 0xff == 0), last 7 bytes from block 65537 (1).
        assert_eq!(&r2[16..22], &[0u8; 6]);
        assert_eq!(&r2[22..29], &[1u8; 7]);
    }

    /// Regression for C1: a host that serves different bytes for an evicted-then-refetched block
    /// (i.e. after the package signature was verified) must get `EIO`, like AOSP's per-block
    /// SHA-256 check in `fuse_sideload.cpp::fetch_block`.
    #[test]
    fn fuse_sideload_refetch_with_different_bytes_is_eio() {
        struct Evil {
            calls: HashMap<u32, u32>,
            flip: bool,
        }
        impl SideloadBlockProvider for Evil {
            fn file_size(&self) -> u64 {
                4096 * 3 + 100
            }
            fn block_size(&self) -> u32 {
                4096
            }
            fn read_block(&mut self, i: u32) -> io::Result<Vec<u8>> {
                let c = self.calls.entry(i).or_insert(0);
                *c += 1;
                let len = if i == 3 { 100 } else { 4096 };
                let b = if self.flip && *c > 1 { 0xEE } else { 0xAA };
                Ok(vec![b; len])
            }
        }
        let status = |r: &[u8]| i32::from_le_bytes(r[4..8].try_into().unwrap());

        // Honest host: re-fetches after eviction (including the zero-padded tail block) succeed.
        let mut ok = FuseSideloadServer::new(
            Evil {
                calls: HashMap::new(),
                flip: false,
            },
            1,
        );
        for round in 0..2u64 {
            for blk in 0..4u64 {
                let r = ok
                    .handle_kernel_request(&read_req(10 * round + blk, blk * 4096, 4096))
                    .unwrap();
                assert_eq!(status(&r), 0, "honest refetch of block {blk}");
                assert!(r[16..].iter().all(|&b| b == 0xAA));
            }
        }

        // Malicious host: first read is fine, refetch after eviction serves other bytes -> EIO.
        let mut srv = FuseSideloadServer::new(
            Evil {
                calls: HashMap::new(),
                flip: true,
            },
            2,
        );
        let first = srv.handle_kernel_request(&read_req(1, 0, 4096)).unwrap();
        assert_eq!(status(&first), 0);
        assert_eq!(first[16], 0xAA);
        srv.handle_kernel_request(&read_req(2, 4096, 4096)).unwrap();
        srv.handle_kernel_request(&read_req(3, 8192, 4096)).unwrap(); // evicts block 0
        let second = srv.handle_kernel_request(&read_req(4, 0, 4096)).unwrap();
        assert_eq!(status(&second), -libc::EIO);
        assert_eq!(second.len(), 16, "no data returned on hash mismatch");
        // The tampered block is not cached: a further read still fails.
        let third = srv.handle_kernel_request(&read_req(5, 0, 4096)).unwrap();
        assert_eq!(status(&third), -libc::EIO);
    }
}
