//! Full AOSP Sync v1/v2 device-side service with true O(1)-RAM streaming compression
//! (`zstd`, `lz4`, `brotli`), atomic temp-file replacement, symlink creation (`S_IFLNK`),
//! `DRY_RUN`, `mtime` preservation, and strict path-traversal defense.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use adb_proto::compress::{SyncCompression, SyncStreamDecoder, SyncStreamEncoder};
use adb_proto::sync::{
    ID_DATA, ID_DONE, ID_FAIL, ID_LIST_V1, ID_LIST_V2, ID_LSTAT_V2, ID_OKAY, ID_QUIT,
    ID_RECV_V1, ID_RECV_V2, ID_SEND_V1, ID_SEND_V2, ID_STAT_V1, ID_STAT_V2, SYNC_DATA_MAX,
    SyncRecvV2, SyncSendV2, SyncStatV1, SyncStatV2,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tracing::debug;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

const S_IFMT: u32 = 0o170000;
const S_IFLNK: u32 = 0o120000;
const MAX_SYMLINK_TARGET_BYTES: usize = 4096;
/// Upper bound for normal compressed SEND streams (16 GiB) and DRY_RUN streams (64 MiB) to
/// prevent decompression-bomb disk/CPU exhaustion.
const MAX_SYNC_SEND_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_SYNC_DRY_RUN_BYTES: u64 = 64 * 1024 * 1024;

/// RAII cleanup guard for sync temporary files so aborted/cancelled tasks never leak orphans.
struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> Option<&Path> {
        self.0.as_deref()
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Validate an incoming sync path (non-empty, no NUL bytes).
pub fn sanitize_sync_path(raw: &str) -> Result<PathBuf, &'static str> {
    if raw.is_empty() {
        return Err("empty path");
    }
    if raw.contains('\0') {
        return Err("path contains null byte");
    }
    // AOSP does not restrict paths (the daemon's uid/SELinux domain is the security boundary);
    // `..` components are legitimate (`adb push f /data/local/tmp/sub/../f`).
    Ok(PathBuf::from(raw))
}

/// AOSP sync request path: raw bytes used as a C string (`name[path_length] = 0`), so anything
/// after an embedded NUL is ignored; no UTF-8 requirement.
pub fn sync_path(raw: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let c = raw.split(|&b| b == 0).next().unwrap_or(&[]);
    PathBuf::from(std::ffi::OsStr::from_bytes(c))
}

/// AOSP `do_send_v2` / `do_recv_v2` flag parsing (error texts included).
pub fn parse_sync_v2_flags(flags: u32, allow_dry_run: bool) -> Result<(SyncCompression, bool), String> {
    const BROTLI: u32 = 1;
    const LZ4: u32 = 2;
    const ZSTD: u32 = 4;
    const DRY_RUN: u32 = 0x8000_0000;
    let orig = flags as i32;
    let mut rest = flags;
    let mut compression: Option<SyncCompression> = None;
    for (bit, c) in [(BROTLI, SyncCompression::Brotli), (LZ4, SyncCompression::Lz4), (ZSTD, SyncCompression::Zstd)] {
        if rest & bit != 0 {
            rest &= !bit;
            if compression.is_some() {
                return Err(format!("multiple compression flags received: {orig}"));
            }
            compression = Some(c);
        }
    }
    let mut dry_run = false;
    if allow_dry_run && rest & DRY_RUN != 0 {
        rest &= !DRY_RUN;
        dry_run = true;
    }
    if rest != 0 {
        return Err(format!("unknown flags: {}", rest as i32));
    }
    Ok((compression.unwrap_or(SyncCompression::None), dry_run))
}

fn dent_v1_bytes(mode: u32, size: u32, mtime: u32, name: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(20 + name.len());
    b.extend_from_slice(&adb_proto::sync::ID_DENT_V1);
    b.extend_from_slice(&mode.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(&mtime.to_le_bytes());
    b.extend_from_slice(&(name.len() as u32).to_le_bytes());
    b.extend_from_slice(name);
    b
}

#[allow(clippy::too_many_arguments)]
fn dent_v2_bytes(
    error: u32,
    dev: u64,
    ino: u64,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    size: u64,
    times: (i64, i64, i64),
    name: &[u8],
) -> Vec<u8> {
    let mut b = Vec::with_capacity(76 + name.len());
    b.extend_from_slice(&adb_proto::sync::ID_DENT_V2);
    b.extend_from_slice(&error.to_le_bytes());
    b.extend_from_slice(&dev.to_le_bytes());
    b.extend_from_slice(&ino.to_le_bytes());
    b.extend_from_slice(&mode.to_le_bytes());
    b.extend_from_slice(&nlink.to_le_bytes());
    b.extend_from_slice(&uid.to_le_bytes());
    b.extend_from_slice(&gid.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(&times.0.to_le_bytes());
    b.extend_from_slice(&times.1.to_le_bytes());
    b.extend_from_slice(&times.2.to_le_bytes());
    b.extend_from_slice(&(name.len() as u32).to_le_bytes());
    b.extend_from_slice(name);
    b
}

/// Create a short, unique temporary file path in the same directory as `target` for atomic
/// replacement (always well under Linux `NAME_MAX = 255` regardless of `target`'s filename length).
fn make_temp_path(target: &Path) -> PathBuf {
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_name = format!(".radbd_sync_tmp_{pid}_{seq}");
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

/// Open a brand-new temp file safely (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, 0600).
fn create_temp_file_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).mode(0o600);
    }
    opts.open(path)
}

/// Parse an unsigned integer like C `strtoul(s, nullptr, 0)` (decimal, `0x` hex, `0` octal).
fn parse_c_ulong(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if s.len() > 1 && s.starts_with('0') {
        u32::from_str_radix(&s[1..], 8).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

/// Sink for decoded SEND payload slices: bounded symlink target buffer or the temp file.
/// Writes go straight to the page cache so a single compressed chunk can never balloon RAM.
fn emit_decoded(
    slice: &[u8],
    is_symlink: bool,
    symlink_buf: &mut Vec<u8>,
    file: Option<&mut std::fs::File>,
) -> std::io::Result<()> {
    use std::io::Write;
    if is_symlink {
        if symlink_buf.len() + slice.len() > MAX_SYMLINK_TARGET_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "symlink target path too long",
            ));
        }
        symlink_buf.extend_from_slice(slice);
        Ok(())
    } else if let Some(f) = file {
        f.write_all(slice)
    } else {
        Ok(()) // DRY_RUN: decode and discard.
    }
}

/// AOSP `do_send`: keep rwx bits only and copy the user bits to group and other
/// (`mode |= (mode >> 3) & 0070; mode |= (mode >> 3) & 0007`).
pub fn aosp_push_mode(mode: u32) -> u32 {
    let mut m = mode & 0o777;
    m |= (m >> 3) & 0o070;
    m |= (m >> 3) & 0o007;
    m
}

/// Ownership / mode / file capabilities for a pushed file (from `fs_config` on system partitions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PushMeta {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: u32,
    pub capabilities: u64,
}

/// Apply ownership, mode, capabilities and timestamps on the open descriptor (AOSP
/// `handle_send_file` + `send_impl`: `fchown`, `selinux_android_restorecon`, `fchmod`,
/// `update_capabilities`, then `lutimes` with atime = mtime). Used for files written through a
/// temporary name AND for in-place writes (existing special files, `open_in_place` fallback),
/// where `in_place_path` is the target so it is relabelled like upstream. No fsync (AOSP
/// doesn't, and it makes pushing many small files very slow).
#[allow(clippy::unnecessary_cast)] // mode_t is u16 on some targets
fn finalize_pushed_file(
    f: &std::fs::File,
    meta: &PushMeta,
    mtime: u32,
    in_place_path: Option<&Path>,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (meta.uid.is_some() || meta.gid.is_some())
            && let Err(e) = std::os::unix::fs::fchown(f, meta.uid, meta.gid)
        {
            // AOSP: only fail when the parent directory does not have S_ISGID set.
            let sgid_parent = in_place_path
                .and_then(|p| std::fs::canonicalize(p).ok())
                .and_then(|p| p.parent().and_then(|d| std::fs::symlink_metadata(d).ok()))
                .is_some_and(|m| m.is_dir() && m.mode() & libc::S_ISGID as u32 != 0);
            if !sgid_parent {
                return Err(e);
            }
        }
        if let Some(p) = in_place_path {
            crate::restorecon::restorecon(p);
        }
        // Not supported by every filesystem: ignored like AOSP.
        let _ = f.set_permissions(std::fs::Permissions::from_mode(meta.mode & 0o7777));
        if (in_place_path.is_some() || meta.capabilities != 0)
            && !crate::fs_config::update_capabilities_fd(f.as_raw_fd(), meta.capabilities)
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    // AOSP `lutimes(path, {timestamp, timestamp})` unconditionally (0 = the epoch); its result
    // is ignored (e.g. pseudo filesystems).
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::from(mtime));
    let _ = f.set_times(std::fs::FileTimes::new().set_accessed(t).set_modified(t));
    Ok(())
}

/// Run blocking filesystem work without stalling other tasks on a multi-thread runtime.
fn blocking<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// AOSP `secure_mkdirs(dir)`: walk every component from `/`; each `mkdir(mode)` that succeeds is
/// followed by `chown(uid, gid)` (fs_config, `-1` = unchanged), `selinux_android_restorecon`
/// and `update_capabilities`. Default mode 0775 (umask 0 under init).
fn secure_mkdirs(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::DirBuilderExt;
    let bytes = dir.as_os_str().as_bytes();
    if bytes.first() != Some(&b'/') {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut partial: Vec<u8> = Vec::new();
    for comp in bytes.split(|&b| b == b'/') {
        if comp.is_empty() {
            continue;
        }
        if partial.last() != Some(&b'/') {
            partial.push(b'/');
        }
        partial.extend_from_slice(comp);
        let mut uid: Option<u32> = None;
        let mut gid: Option<u32> = None;
        let mut mode = 0o775;
        let mut caps = 0u64;
        if crate::fs_config::should_use_fs_config(&partial)
            && let Some(c) = crate::fs_config::adbd_fs_config(&partial, true)
        {
            (uid, gid, mode, caps) = (Some(c.uid), Some(c.gid), c.mode, c.capabilities);
        }
        let p = Path::new(std::ffi::OsStr::from_bytes(&partial));
        match std::fs::DirBuilder::new().mode(mode).create(p) {
            Ok(()) => {
                // Apply ownership / capabilities through an O_NOFOLLOW directory fd so a
                // directory swapped for a symlink after mkdir cannot redirect them.
                use std::os::fd::AsRawFd;
                use std::os::unix::fs::OpenOptionsExt;
                let dirfd = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(p)?;
                if uid.is_some() || gid.is_some() {
                    std::os::unix::fs::fchown(&dirfd, uid, gid)?;
                }
                // restorecon uses lsetxattr on the canonical path (no final-symlink follow).
                crate::restorecon::restorecon(p);
                if !crate::fs_config::update_capabilities_fd(dirfd.as_raw_fd(), caps) {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn errno_text(e: &std::io::Error) -> String {
    // strerror()-style text without Rust's " (os error N)" suffix, like AOSP messages.
    let s = e.to_string();
    match s.find(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

/// Apply mtime directly on a symlink without following it (`fixed_push_symlink_timestamp`).
#[cfg(unix)]
fn set_symlink_mtime(path: &Path, mtime: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let ts = libc::timespec {
        tv_sec: mtime as _,
        tv_nsec: 0,
    };
    let times = [ts, ts];
    // SAFETY: `c_path` is NUL-terminated and `times` points to two initialized `timespec` structs.
    unsafe {
        let _ = libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        );
    }
}

async fn write_sync_data_chunks<W: tokio::io::AsyncWrite + Unpin>(stream: &mut W, bytes: &[u8]) -> std::io::Result<()> {
    let mut rem = bytes;
    while !rem.is_empty() {
        let n = rem.len().min(SYNC_DATA_MAX);
        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(&ID_DATA);
        hdr[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        stream.write_all(&hdr).await?;
        stream.write_all(&rem[..n]).await?;
        rem = &rem[n..];
    }
    Ok(())
}

async fn write_sync_fail<W: tokio::io::AsyncWrite + Unpin>(stream: &mut W, msg: &str) -> std::io::Result<()> {
    let mut resp = Vec::with_capacity(8 + msg.len());
    resp.extend_from_slice(&ID_FAIL);
    resp.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    resp.extend_from_slice(msg.as_bytes());
    stream.write_all(&resp).await
}

/// Run the full-featured ADB Sync Service (v1/v2, O(1)-RAM streaming compression, symlinks, DRY_RUN).
pub async fn run_sync_service(stream: UnixStream) {
    // Coalesce every reply of one request (e.g. RECV's last DATA + DONE, LIST dents + DONE) into
    // as few ADB WRTE packets as possible: flushed only before waiting for the next request.
    // Separate tiny WRTEs make the host adb server do tiny writes to its client, which stall on
    // Nagle + delayed ACK (~40 ms per file on `adb pull` of many small files).
    let mut stream = tokio::io::BufWriter::with_capacity(SYNC_DATA_MAX + 1024, stream);
    let mut header = [0u8; 8];

    loop {
        if stream.flush().await.is_err() {
            break;
        }
        if stream.read_exact(&mut header).await.is_err() {
            break;
        }

        let cmd: [u8; 4] = header[0..4].try_into().unwrap();
        let arg = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;

        // AOSP `handle_sync_command`: paths longer than 1024 bytes fail the whole session.
        if arg > 1024 && cmd != ID_QUIT {
            debug!("sync request path length {arg} exceeds 1024");
            let _ = write_sync_fail(&mut stream, "path too long").await;
            let _ = stream.flush().await;
            break;
        }

        match cmd {
            // 1. STAT v1
            ID_STAT_V1 => {
                let mut path_bytes = vec![0u8; arg];
                if stream.read_exact(&mut path_bytes).await.is_err() {
                    break;
                }
                // AOSP `do_lstat_v1`: zeroed reply when lstat fails.
                let path = sync_path(&path_bytes);
                let stat_v1 = match tokio::fs::symlink_metadata(&path).await {
                    Ok(meta) => {
                        use std::os::unix::fs::MetadataExt;
                        SyncStatV1 {
                            mode: meta.mode(),
                            size: meta.size() as u32,
                            mtime: meta.mtime() as u32,
                        }
                    }
                    Err(_) => SyncStatV1 { mode: 0, size: 0, mtime: 0 },
                };
                if stream.write_all(&stat_v1.encode()).await.is_err() {
                    break;
                }
            }

            ID_STAT_V2 | ID_LSTAT_V2 => {
                let mut path_bytes = vec![0u8; arg];
                if stream.read_exact(&mut path_bytes).await.is_err() {
                    break;
                }
                let path = sync_path(&path_bytes);
                let meta_res = if cmd == ID_STAT_V2 {
                    tokio::fs::metadata(&path).await
                } else {
                    tokio::fs::symlink_metadata(&path).await
                };
                let stat_v2 = match meta_res {
                    Ok(meta) => {
                        use std::os::unix::fs::MetadataExt;
                        SyncStatV2 {
                            id: cmd,
                            error: 0,
                            dev: meta.dev(),
                            ino: meta.ino(),
                            mode: meta.mode(),
                            nlink: meta.nlink() as u32,
                            uid: meta.uid(),
                            gid: meta.gid(),
                            size: meta.size(),
                            atime: meta.atime(),
                            mtime: meta.mtime(),
                            ctime: meta.ctime(),
                        }
                    }
                    Err(e) => SyncStatV2 {
                        id: cmd,
                        error: e.raw_os_error().unwrap_or(libc::ENOENT) as u32,
                        ..Default::default()
                    },
                };
                if stream.write_all(&stat_v2.encode()).await.is_err() {
                    break;
                }
            }

            // AOSP `do_list<v2>`: every readdir entry (incl. `.`/`..`), names as raw bytes;
            // v1 skips entries whose lstat fails, v2 reports the errno.
            ID_LIST_V1 | ID_LIST_V2 => {
                let v2 = cmd == ID_LIST_V2;
                let mut path_bytes = vec![0u8; arg];
                if stream.read_exact(&mut path_bytes).await.is_err() {
                    break;
                }
                let mut write_failed = false;
                let path = sync_path(&path_bytes);
                if let Ok(mut dir) = tokio::fs::read_dir(&path).await {
                    use std::os::unix::ffi::OsStrExt;
                    let mut dots = [b".".as_slice(), b"..".as_slice()].into_iter();
                    loop {
                        let name: Vec<u8> = match dots.next() {
                            Some(d) => d.to_vec(),
                            None => match dir.next_entry().await {
                                Ok(Some(entry)) => entry.file_name().as_bytes().to_vec(),
                                _ => break,
                            },
                        };
                        // `StringPrintf("%s/%s", path, d_name)`.
                        let mut full = path.as_os_str().as_bytes().to_vec();
                        full.push(b'/');
                        full.extend_from_slice(&name);
                        let full = PathBuf::from(std::ffi::OsStr::from_bytes(&full));
                        let st = tokio::fs::symlink_metadata(&full).await;
                        let bytes = {
                            use std::os::unix::fs::MetadataExt;
                            match (st, v2) {
                                (Ok(m), false) => {
                                    dent_v1_bytes(m.mode(), m.size() as u32, m.mtime() as u32, &name)
                                }
                                (Err(_), false) => continue,
                                (Ok(m), true) => dent_v2_bytes(
                                    0,
                                    m.dev(),
                                    m.ino(),
                                    m.mode(),
                                    m.nlink() as u32,
                                    m.uid(),
                                    m.gid(),
                                    m.size(),
                                    (m.atime(), m.mtime(), m.ctime()),
                                    &name,
                                ),
                                (Err(e), true) => dent_v2_bytes(
                                    e.raw_os_error().unwrap_or(libc::ENOENT) as u32,
                                    0,
                                    0,
                                    0,
                                    0,
                                    0,
                                    0,
                                    0,
                                    (0, 0, 0),
                                    &name,
                                ),
                            }
                        };
                        if stream.write_all(&bytes).await.is_err() {
                            write_failed = true;
                            break;
                        }
                    }
                }
                if write_failed {
                    break;
                }
                let done: &[u8] = if v2 { &[0u8; 76] } else { &[0u8; 20] };
                let mut done = done.to_vec();
                done[0..4].copy_from_slice(&ID_DONE);
                if stream.write_all(&done).await.is_err() {
                    break;
                }
            }

            ID_SEND_V1 | ID_SEND_V2 => {
                let mut path_bytes = vec![0u8; arg];
                if stream.read_exact(&mut path_bytes).await.is_err() {
                    break;
                }
                let mut fail_msg: Option<String> = None;
                let raw_path = path_bytes.split(|&b| b == 0).next().unwrap_or(&[]).to_vec();
                let (target_raw, file_mode, compression, dry_run) = if cmd == ID_SEND_V2 {
                    let mut setup_buf = [0u8; SyncSendV2::ENCODED_SIZE];
                    if stream.read_exact(&mut setup_buf).await.is_err() {
                        break;
                    }
                    let Some(setup) = SyncSendV2::decode(&setup_buf) else {
                        break;
                    };
                    match parse_sync_v2_flags(setup.flags.0, true) {
                        Ok((c, dry)) => (raw_path, setup.mode, c, dry),
                        Err(msg) => {
                            // AOSP fails before reading any data and ends the session.
                            let _ = write_sync_fail(&mut stream, &msg).await;
                            let _ = stream.flush().await;
                            break;
                        }
                    }
                } else {
                    // AOSP: `<path>,<mode>` split at the LAST comma (paths may contain commas).
                    let Some(comma) = raw_path.iter().rposition(|&b| b == b',') else {
                        let _ = write_sync_fail(&mut stream, "missing , in ID_SEND_V1").await;
                        let _ = stream.flush().await;
                        break;
                    };
                    let mode_str = String::from_utf8_lossy(&raw_path[comma + 1..]).into_owned();
                    let mode = parse_c_ulong(&mode_str).unwrap_or(0);
                    (raw_path[..comma].to_vec(), mode, SyncCompression::None, false)
                };
                let target_path = String::from_utf8_lossy(&target_raw).into_owned();

                let is_symlink_send = (file_mode & S_IFMT) == S_IFLNK;

                // AOSP dry-run never touches the target (no lstat/open), it only consumes data.
                let safe_path = if dry_run {
                    None
                } else if target_raw.is_empty() {
                    fail_msg = Some("couldn't create file: No such file or directory".into());
                    None
                } else {
                    Some(sync_path(&target_raw))
                };
                // AOSP `send_impl`: requested mode with the user bits copied to group/other, then
                // (unless dry-run) libcutils fs_config when running as root.
                let mut push_meta = PushMeta {
                    uid: None,
                    gid: None,
                    mode: aosp_push_mode(file_mode),
                    capabilities: 0,
                };
                if !dry_run
                    && !is_symlink_send
                    && crate::fs_config::should_use_fs_config(&target_raw)
                    && let Some(c) = blocking(|| crate::fs_config::adbd_fs_config(&target_raw, false))
                {
                    push_meta = PushMeta {
                        uid: Some(c.uid),
                        gid: Some(c.gid),
                        mode: c.mode,
                        capabilities: c.capabilities,
                    };
                }
                if !dry_run && !is_symlink_send {
                    crate::seclog::bswrite(crate::seclog::SEC_TAG_ADB_SEND_FILE, &target_raw);
                }

                // What is at the destination decides how we write (AOSP replaces regular files and
                // symlinks, but writes INTO existing special files such as FIFOs or devices).
                let existing = safe_path
                    .as_ref()
                    .and_then(|p| blocking(|| std::fs::symlink_metadata(p).ok()));
                let existing_regular = existing.as_ref().is_some_and(|m| m.file_type().is_file());
                let mut direct_write = false;
                if fail_msg.is_none()
                    && !is_symlink_send
                    && let Some(m) = &existing
                {
                    let ft = m.file_type();
                    if ft.is_dir() {
                        fail_msg = Some("couldn't create file: Is a directory".into());
                    } else if !ft.is_file() && !ft.is_symlink() {
                        direct_write = true;
                    }
                }

                // Create missing parent directories (AOSP `secure_mkdirs`, mode 0775).
                if fail_msg.is_none()
                    && !dry_run
                    && let Some(ref p) = safe_path
                    && let Some(parent) = p.parent()
                    && !parent.as_os_str().is_empty()
                    && !blocking(|| parent.exists())
                    && let Err(e) = blocking(|| secure_mkdirs(parent))
                {
                    fail_msg = Some(if is_symlink_send {
                        format!("secure_mkdirs failed: {}", errno_text(&e))
                    } else {
                        format!("secure_mkdirs() failed: {}", errno_text(&e))
                    });
                }

                let open_in_place = |p: &Path, truncate: bool| -> std::io::Result<std::fs::File> {
                    let mut o = std::fs::OpenOptions::new();
                    o.write(true).truncate(truncate);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        o.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
                    }
                    blocking(|| o.open(p))
                };

                // Regular files: isolated temp file + atomic rename (never a half-written target).
                // Special files, or places where no temp file can be created (`/proc`, `/sys`):
                // write in place.
                let mut created_tmp = TempFileGuard(None);
                let mut file: Option<std::fs::File> = None;
                if fail_msg.is_none()
                    && !dry_run
                    && !is_symlink_send
                    && let Some(p) = safe_path.as_ref()
                {
                    if direct_write {
                        match open_in_place(p, false) {
                            Ok(f) => file = Some(f),
                            Err(e) => {
                                fail_msg = Some(format!("couldn't create file: {}", errno_text(&e)))
                            }
                        }
                    } else {
                        let tmp = make_temp_path(p);
                        match blocking(|| create_temp_file_nofollow(&tmp)) {
                            Ok(f) => {
                                created_tmp = TempFileGuard::new(tmp);
                                // AOSP `selinux_android_restorecon(path)`: label the new file
                                // for its final path (it is renamed into place later).
                                {
                                    use std::os::fd::AsRawFd;
                                    let fd = f.as_raw_fd();
                                    blocking(|| {
                                        crate::restorecon::restorecon_fd_as(
                                            fd,
                                            p,
                                            crate::restorecon::s_ifreg(),
                                        )
                                    });
                                }
                                file = Some(f);
                            }
                            Err(_) if existing_regular => match open_in_place(p, true) {
                                Ok(f) => {
                                    direct_write = true;
                                    file = Some(f);
                                }
                                Err(e) => {
                                    fail_msg =
                                        Some(format!("couldn't create file: {}", errno_text(&e)))
                                }
                            },
                            Err(e) => {
                                debug!("failed to create temp file for {target_path}: {e}");
                                fail_msg = Some(format!("couldn't create file: {}", errno_text(&e)));
                            }
                        }
                    }
                }

                // The decoder also runs for DRY_RUN so corrupt streams are still reported,
                // with explicit output caps to defeat decompression bombs.
                let mut decoder: Option<SyncStreamDecoder> = if fail_msg.is_none() {
                    let limit = if is_symlink_send {
                        Some(MAX_SYMLINK_TARGET_BYTES as u64)
                    } else if dry_run {
                        Some(MAX_SYNC_DRY_RUN_BYTES)
                    } else {
                        Some(MAX_SYNC_SEND_BYTES)
                    };
                    match SyncStreamDecoder::new(compression, limit) {
                        Ok(d) => Some(d),
                        Err(e) => {
                            fail_msg = Some(format!("decoder init error: {e}"));
                            None
                        }
                    }
                } else {
                    None
                };

                let mut symlink_target_buf = Vec::new();
                let mut sub_hdr = [0u8; 8];
                let mut done_received = false;
                let mut desync = false;
                let mut done_mtime: u32 = 0;
                let mut chunk = Vec::with_capacity(SYNC_DATA_MAX);

                loop {
                    if stream.read_exact(&mut sub_hdr).await.is_err() {
                        desync = true;
                        break;
                    }
                    let sub_cmd: [u8; 4] = sub_hdr[0..4].try_into().unwrap();
                    let sub_len = u32::from_le_bytes(sub_hdr[4..8].try_into().unwrap()) as usize;

                    if sub_cmd == ID_DATA {
                        if sub_len > SYNC_DATA_MAX {
                            fail_msg.get_or_insert_with(|| {
                                format!("DATA chunk size {sub_len} exceeds max {SYNC_DATA_MAX}")
                            });
                            desync = true;
                            break;
                        }
                        chunk.resize(sub_len, 0);
                        if stream.read_exact(&mut chunk).await.is_err() {
                            desync = true;
                            break;
                        }

                        if fail_msg.is_none()
                            && let Some(ref mut dec) = decoder
                        {
                            let res = blocking(|| {
                                dec.push_chunk(&chunk, &mut |slice| {
                                    emit_decoded(
                                        slice,
                                        is_symlink_send,
                                        &mut symlink_target_buf,
                                        file.as_mut(),
                                    )
                                })
                            });
                            if let Err(e) = res {
                                fail_msg = Some(format!("write/decompression error: {e}"));
                            }
                        }
                    } else if sub_cmd == ID_DONE {
                        done_received = true;
                        done_mtime = sub_len as u32;
                        if fail_msg.is_none()
                            && let Some(dec) = decoder.take()
                        {
                            let res = blocking(|| {
                                dec.finish(&mut |slice| {
                                    emit_decoded(
                                        slice,
                                        is_symlink_send,
                                        &mut symlink_target_buf,
                                        file.as_mut(),
                                    )
                                })
                            });
                            if let Err(e) = res {
                                fail_msg = Some(format!("decompression finalize error: {e}"));
                            }
                        }
                        break;
                    } else {
                        fail_msg.get_or_insert_with(|| "unexpected sync packet".into());
                        desync = true;
                        break;
                    }
                }

                // Finalize either symlink or regular file atomically ONLY when DONE received & no error.
                if done_received && fail_msg.is_none() && !dry_run {
                    if is_symlink_send {
                        #[cfg(unix)]
                        if let Some(ref dest) = safe_path {
                            use std::os::unix::ffi::OsStrExt;
                            // AOSP uses the DATA payload as a C string.
                            let target = symlink_target_buf
                                .split(|&b| b == 0)
                                .next()
                                .unwrap_or(&[])
                                .to_vec();
                            match target.as_slice() {
                                [] => {
                                    fail_msg =
                                        Some("symlink failed: No such file or directory".into());
                                }
                                target_bytes => {
                                    let target_os = std::ffi::OsStr::from_bytes(target_bytes);
                                    let tmp_link = make_temp_path(dest);
                                    if let Err(e) =
                                        tokio::fs::symlink(target_os, &tmp_link).await
                                    {
                                        fail_msg =
                                            Some(format!("symlink failed: {}", errno_text(&e)));
                                    } else {
                                        // AOSP `lutimes` unconditionally (0 = the epoch).
                                        let link_for_mtime = tmp_link.clone();
                                        blocking(|| set_symlink_mtime(&link_for_mtime, done_mtime));
                                        if let Err(e) = tokio::fs::rename(&tmp_link, dest).await {
                                            let _ = tokio::fs::remove_file(&tmp_link).await;
                                            fail_msg = Some(format!("symlink rename failed: {e}"));
                                        }
                                    }
                                }
                            }
                        }
                    } else if let Some(f) = file.take() {
                        // All metadata is applied on the already-open fd (no path re-open race),
                        // for in-place writes too (AOSP applies fchown/restorecon/fchmod/
                        // update_capabilities/lutimes to whatever it opened).
                        let in_place = if direct_write { safe_path.as_deref() } else { None };
                        if let Err(e) = blocking(|| {
                            finalize_pushed_file(&f, &push_meta, done_mtime, in_place)
                        }) {
                            fail_msg = Some(format!("failed to finalize {target_path}: {}", errno_text(&e)));
                        }
                        drop(f);
                        if fail_msg.is_none()
                            && let (Some(tmp), Some(dest)) = (created_tmp.path(), &safe_path)
                        {
                            if let Err(e) = tokio::fs::rename(tmp, dest).await {
                                fail_msg = Some(format!("failed to finalize {target_path}: {e}"));
                            } else {
                                created_tmp.disarm();
                            }
                        }
                    }
                }
                drop(file);
                drop(created_tmp);

                if let Some(msg) = fail_msg {
                    // AOSP `do_send` failure makes `handle_sync_command` return false: the sync
                    // session ends after the FAIL.
                    let _ = write_sync_fail(&mut stream, &msg).await;
                    let _ = stream.flush().await;
                    break;
                } else if done_received {
                    let mut resp = [0u8; 8];
                    resp[0..4].copy_from_slice(&ID_OKAY);
                    let _ = stream.write_all(&resp).await;
                }
                // After a framing error the byte stream position is unknown: like AOSP,
                // terminate the sync session instead of interpreting garbage as commands.
                if desync || !done_received {
                    break;
                }
            }

            // 6. RECV v1 & RECV v2 (RCV2) — O(1)-RAM streaming encode
            ID_RECV_V1 | ID_RECV_V2 => {
                let mut path_bytes = vec![0u8; arg];
                if stream.read_exact(&mut path_bytes).await.is_err() {
                    break;
                }
                let compression = if cmd == ID_RECV_V2 {
                    let mut setup_buf = [0u8; SyncRecvV2::ENCODED_SIZE];
                    if stream.read_exact(&mut setup_buf).await.is_err() {
                        break;
                    }
                    let Some(setup) = SyncRecvV2::decode(&setup_buf) else {
                        break;
                    };
                    match parse_sync_v2_flags(setup.flags.0, false) {
                        Ok((c, _)) => c,
                        Err(msg) => {
                            let _ = write_sync_fail(&mut stream, &msg).await;
                            let _ = stream.flush().await;
                            break;
                        }
                    }
                } else {
                    SyncCompression::None
                };

                let recv_path = sync_path(&path_bytes);
                {
                    use std::os::unix::ffi::OsStrExt;
                    crate::seclog::bswrite(
                        crate::seclog::SEC_TAG_ADB_RECV_FILE,
                        recv_path.as_os_str().as_bytes(),
                    );
                }
                let safe_recv_path: Result<PathBuf, &str> = Ok(recv_path);
                let open_res = match safe_recv_path {
                    Ok(ref p) => {
                        // Open with O_NONBLOCK so pulling a FIFO never blocks a Tokio worker forever.
                        let mut opts = tokio::fs::OpenOptions::new();
                        opts.read(true);
                        #[cfg(unix)]
                        opts.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
                        match opts.open(p).await {
                            Ok(f) => match f.metadata().await {
                                // AOSP: open succeeds, the first read fails.
                                Ok(m) if m.is_dir() => {
                                    Err(std::io::Error::from_raw_os_error(libc::EISDIR))
                                }
                                #[cfg(unix)]
                                Ok(m) if {
                                    use std::os::unix::fs::FileTypeExt;
                                    m.file_type().is_fifo() || m.file_type().is_socket()
                                } =>
                                {
                                    Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidInput,
                                        "cannot pull FIFO or socket",
                                    ))
                                }
                                Ok(_) => Ok(f),
                                Err(e) => Err(e),
                            },
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("path rejected: {e}"),
                    )),
                };

                match open_res {
                    Ok(mut f) => match SyncStreamEncoder::new(compression) {
                        Ok(mut encoder) => {
                            let mut raw_buf = vec![0u8; SYNC_DATA_MAX];
                            let mut enc_out = Vec::with_capacity(SYNC_DATA_MAX);
                            let mut io_aborted = false;
                            let mut err_msg: Option<String> = None;

                            loop {
                                match f.read(&mut raw_buf).await {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        enc_out.clear();
                                        if let Err(e) = blocking(|| {
                                            encoder.push_chunk(&raw_buf[..n], &mut enc_out)
                                        }) {
                                            err_msg = Some(format!("compression error: {e}"));
                                            break;
                                        }
                                        if !enc_out.is_empty()
                                            && write_sync_data_chunks(&mut stream, &enc_out)
                                                .await
                                                .is_err()
                                        {
                                            io_aborted = true;
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        err_msg = Some(format!("read failed: {}", errno_text(&e)));
                                        break;
                                    }
                                }
                            }

                            if io_aborted {
                                break;
                            }

                            if let Some(msg) = err_msg {
                                // AOSP `recv_impl` failure ends the sync session.
                                let _ = write_sync_fail(&mut stream, &msg).await;
                                let _ = stream.flush().await;
                                break;
                            } else {
                                enc_out.clear();
                                if let Err(e) = blocking(|| encoder.finish(&mut enc_out)) {
                                    if write_sync_fail(
                                        &mut stream,
                                        &format!("compression finalize error: {e}"),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                } else {
                                    if !enc_out.is_empty()
                                        && write_sync_data_chunks(&mut stream, &enc_out)
                                            .await
                                            .is_err()
                                    {
                                        break;
                                    }
                                    let mut done_hdr = [0u8; 8];
                                    done_hdr[0..4].copy_from_slice(&ID_DONE);
                                    if stream.write_all(&done_hdr).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            if write_sync_fail(&mut stream, &format!("encoder init error: {e}"))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    },
                    Err(e) => {
                        let msg = if e.raw_os_error() == Some(libc::EISDIR) {
                            format!("read failed: {}", errno_text(&e))
                        } else {
                            format!("open failed: {}", errno_text(&e))
                        };
                        let _ = write_sync_fail(&mut stream, &msg).await;
                        let _ = stream.flush().await;
                        break;
                    }
                }
            }

            // 7. QUIT
            ID_QUIT => {
                break;
            }

            other => {
                // AOSP reads the path first, then answers `unknown command %08x` and ends.
                debug!("unknown sync command: {:?}", other);
                let mut skip = vec![0u8; arg];
                let _ = stream.read_exact(&mut skip).await;
                let id = u32::from_le_bytes(other);
                let _ = write_sync_fail(&mut stream, &format!("unknown command {id:08x}")).await;
                let _ = stream.flush().await;
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_flag_errors_match_aosp() {
        assert!(matches!(parse_sync_v2_flags(0, true), Ok((SyncCompression::None, false))));
        assert!(matches!(parse_sync_v2_flags(4, true), Ok((SyncCompression::Zstd, false))));
        assert!(matches!(
            parse_sync_v2_flags(0x8000_0002, true),
            Ok((SyncCompression::Lz4, true))
        ));
        assert_eq!(
            parse_sync_v2_flags(3, true).unwrap_err(),
            "multiple compression flags received: 3"
        );
        assert_eq!(parse_sync_v2_flags(0x10, true).unwrap_err(), "unknown flags: 16");
        // RECV v2 has no dry-run flag.
        assert_eq!(
            parse_sync_v2_flags(0x8000_0000, false).unwrap_err(),
            "unknown flags: -2147483648"
        );
    }

    #[test]
    fn sync_paths_are_raw_c_strings() {
        use std::os::unix::ffi::OsStrExt;
        let p = sync_path(b"/data/local/tmp/\xff\xfe\0ignored");
        assert_eq!(p.as_os_str().as_bytes(), b"/data/local/tmp/\xff\xfe");
        let d = dent_v1_bytes(0o100644, 3, 0, b"\xff");
        assert_eq!(&d[0..4], b"DENT");
        assert_eq!(&d[16..20], &1u32.to_le_bytes());
        assert_eq!(d[20], 0xff);
        let d2 = dent_v2_bytes(2, 0, 0, 0, 0, 0, 0, 0, (0, 0, 0), b"ab");
        assert_eq!(d2.len(), 76 + 2);
        assert_eq!(&d2[4..8], &2u32.to_le_bytes());
        assert_eq!(&d2[72..76], &2u32.to_le_bytes());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn list_and_push_with_non_utf8_names_and_epoch_mtime() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("radbd-sync-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (mut client, server) = UnixStream::pair().unwrap();
        tokio::spawn(run_sync_service(server));

        // SEND v1 to a non-UTF-8 name in a missing subdirectory, mtime 0.
        let mut target = dir.as_os_str().as_bytes().to_vec();
        target.extend_from_slice(b"/sub/\xffname");
        let mut spec = target.clone();
        spec.extend_from_slice(b",0644");
        let mut req = Vec::new();
        req.extend_from_slice(&ID_SEND_V1);
        req.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        req.extend_from_slice(&spec);
        req.extend_from_slice(&ID_DATA);
        req.extend_from_slice(&3u32.to_le_bytes());
        req.extend_from_slice(b"abc");
        req.extend_from_slice(&ID_DONE);
        req.extend_from_slice(&0u32.to_le_bytes());
        client.write_all(&req).await.unwrap();
        let mut resp = [0u8; 8];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[0..4], &ID_OKAY);
        let pushed = PathBuf::from(std::ffi::OsStr::from_bytes(&target));
        let meta = std::fs::metadata(&pushed).unwrap();
        assert_eq!(meta.mtime(), 0);
        assert_eq!(std::fs::read(&pushed).unwrap(), b"abc");

        // LIST v1 of the subdirectory returns the raw name.
        let sub = dir.join("sub");
        let sub_b = sub.as_os_str().as_bytes();
        let mut req = Vec::new();
        req.extend_from_slice(&ID_LIST_V1);
        req.extend_from_slice(&(sub_b.len() as u32).to_le_bytes());
        req.extend_from_slice(sub_b);
        client.write_all(&req).await.unwrap();
        let mut names = Vec::new();
        loop {
            let mut hdr = [0u8; 20];
            client.read_exact(&mut hdr).await.unwrap();
            if hdr[0..4] == ID_DONE {
                break;
            }
            let n = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
            let mut name = vec![0u8; n];
            client.read_exact(&mut name).await.unwrap();
            names.push(name);
        }
        assert!(names.contains(&b"\xffname".to_vec()), "{names:?}");

        // RECV of a missing file: AOSP error text.
        let missing = b"/nonexistent-radbd/x";
        let mut req = Vec::new();
        req.extend_from_slice(&ID_RECV_V1);
        req.extend_from_slice(&(missing.len() as u32).to_le_bytes());
        req.extend_from_slice(missing);
        client.write_all(&req).await.unwrap();
        let mut hdr = [0u8; 8];
        client.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr[0..4], &ID_FAIL);
        let n = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
        let mut msg = vec![0u8; n];
        client.read_exact(&mut msg).await.unwrap();
        assert_eq!(msg, b"open failed: No such file or directory");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn send_v1_req(target: &[u8], mode: &str, data: &[u8], mtime: u32) -> Vec<u8> {
        let mut spec = target.to_vec();
        spec.push(b',');
        spec.extend_from_slice(mode.as_bytes());
        let mut req = Vec::new();
        req.extend_from_slice(&ID_SEND_V1);
        req.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        req.extend_from_slice(&spec);
        req.extend_from_slice(&ID_DATA);
        req.extend_from_slice(&(data.len() as u32).to_le_bytes());
        req.extend_from_slice(data);
        req.extend_from_slice(&ID_DONE);
        req.extend_from_slice(&mtime.to_le_bytes());
        req
    }

    /// L6: an in-place write into an existing special file (FIFO) still gets fchmod + lutimes
    /// like AOSP. L8: dry-run SEND never opens the target (a directory target is OKAY), and a
    /// SEND failure ends the sync session.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_in_place_metadata_dry_run_and_fail_ends_session() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("radbd-sync-l6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // FIFO with a reader draining it.
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let fifo_r = fifo.clone();
        let reader = std::thread::spawn(move || std::fs::read(fifo_r).unwrap());

        let (mut client, server) = UnixStream::pair().unwrap();
        tokio::spawn(run_sync_service(server));
        client
            .write_all(&send_v1_req(fifo.as_os_str().as_bytes(), "0640", b"xyz", 12345))
            .await
            .unwrap();
        let mut resp = [0u8; 8];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[0..4], &ID_OKAY);
        assert_eq!(reader.join().unwrap(), b"xyz");
        let meta = std::fs::symlink_metadata(&fifo).unwrap();
        assert!(std::os::unix::fs::FileTypeExt::is_fifo(&meta.file_type()));
        assert_eq!(meta.mode() & 0o777, 0o666, "fchmod applied to the in-place target");
        assert_eq!(meta.mtime(), 12345, "lutimes applied to the in-place target");

        // Dry-run SEND v2 to a directory: no open, OKAY.
        let d = dir.as_os_str().as_bytes();
        let mut req = Vec::new();
        req.extend_from_slice(&ID_SEND_V2);
        req.extend_from_slice(&(d.len() as u32).to_le_bytes());
        req.extend_from_slice(d);
        req.extend_from_slice(
            &SyncSendV2 { mode: 0o100644, flags: adb_proto::sync::SyncFlags(adb_proto::sync::SyncFlags::DRY_RUN) }
                .encode(),
        );
        req.extend_from_slice(&ID_DATA);
        req.extend_from_slice(&2u32.to_le_bytes());
        req.extend_from_slice(b"hi");
        req.extend_from_slice(&ID_DONE);
        req.extend_from_slice(&0u32.to_le_bytes());
        client.write_all(&req).await.unwrap();
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[0..4], &ID_OKAY, "dry-run must not open the target");

        // Real SEND to a directory fails and ends the session.
        client.write_all(&send_v1_req(d, "0644", b"x", 0)).await.unwrap();
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[0..4], &ID_FAIL);
        let n = u32::from_le_bytes(resp[4..8].try_into().unwrap()) as usize;
        let mut msg = vec![0u8; n];
        client.read_exact(&mut msg).await.unwrap();
        let mut rest = Vec::new();
        let r = tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut rest))
            .await
            .expect("session must end after a SEND failure");
        assert_eq!(r.unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
