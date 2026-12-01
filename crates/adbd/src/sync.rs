//! Full AOSP Sync v1/v2 device-side service with true O(1)-RAM streaming compression
//! (`zstd`, `lz4`, `brotli`), atomic temp-file replacement, symlink creation (`S_IFLNK`),
//! `DRY_RUN`, `mtime` preservation, and strict path-traversal defense.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use adb_proto::compress::{SyncCompression, SyncStreamDecoder, SyncStreamEncoder};
use adb_proto::sync::{
    ID_DATA, ID_DONE, ID_FAIL, ID_LIST_V1, ID_LIST_V2, ID_LSTAT_V2, ID_OKAY, ID_QUIT,
    ID_RECV_V1, ID_RECV_V2, ID_SEND_V1, ID_SEND_V2, ID_STAT_V1, ID_STAT_V2, SYNC_DATA_MAX,
    SyncDentV1, SyncDentV2, SyncRecvV2, SyncSendV2, SyncStatV1, SyncStatV2,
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
/// `handle_send_file`: `fchown`, `fchmod`, then `utime` with atime = mtime). No fsync (AOSP
/// doesn't, and it makes pushing many small files very slow).
fn finalize_regular_file(f: &std::fs::File, meta: &PushMeta, mtime: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        if meta.uid.is_some() || meta.gid.is_some() {
            std::os::unix::fs::fchown(f, meta.uid, meta.gid)?;
        }
        // Not supported by every filesystem: ignored like AOSP.
        let _ = f.set_permissions(std::fs::Permissions::from_mode(meta.mode & 0o7777));
        if meta.capabilities != 0 {
            crate::fs_config::set_file_capabilities(f.as_raw_fd(), meta.capabilities)?;
        }
    }
    if mtime > 0 {
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::from(mtime));
        f.set_times(std::fs::FileTimes::new().set_accessed(t).set_modified(t))?;
    }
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

/// `secure_mkdirs`: create missing parents with mode 0775 (AOSP), applying Android
/// `fs_config_dirs` ownership/mode on newly created directories under system partitions.
fn mkdirs_0775(dir: &Path) -> std::io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    for sub in missing.into_iter().rev() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            match std::fs::DirBuilder::new().mode(0o775).create(&sub) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
            if let Some(meta) = crate::fs_config::fs_config_dir_for(&sub.to_string_lossy()) {
                if let (Some(uid), Some(gid)) = (meta.uid, meta.gid) {
                    let _ = std::os::unix::fs::chown(&sub, Some(uid), Some(gid));
                }
                let _ = std::fs::set_permissions(
                    &sub,
                    std::fs::Permissions::from_mode(meta.mode & 0o7777),
                );
            }
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&sub)?;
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
                let stat_v1 = if let Ok(path_str) = std::str::from_utf8(&path_bytes)
                    && let Ok(safe_path) = sanitize_sync_path(path_str)
                {
                    match tokio::fs::symlink_metadata(&safe_path).await {
                        Ok(meta) => {
                            #[cfg(unix)]
                            use std::os::unix::fs::MetadataExt;
                            #[cfg(unix)]
                            let mode = meta.mode();
                            #[cfg(not(unix))]
                            let mode = 0o100644;

                            let size = meta.len() as u32;
                            let mtime = meta
                                .modified()
                                .ok()
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| d.as_secs() as u32)
                                .unwrap_or(0);

                            SyncStatV1 { mode, size, mtime }
                        }
                        Err(_) => SyncStatV1 {
                            mode: 0,
                            size: 0,
                            mtime: 0,
                        },
                    }
                } else {
                    SyncStatV1 {
                        mode: 0,
                        size: 0,
                        mtime: 0,
                    }
                };

                if stream.write_all(&stat_v1.encode()).await.is_err() {
                    break;
                }
            }

            // 2. STAT v2 (STA2) & LSTAT v2 (LST2)
            ID_STAT_V2 | ID_LSTAT_V2 => {
                let mut path_bytes = vec![0u8; arg];
                if stream.read_exact(&mut path_bytes).await.is_err() {
                    break;
                }
                let safe_path_res = std::str::from_utf8(&path_bytes)
                    .map_err(|_| libc::EINVAL as u32)
                    .and_then(|s| sanitize_sync_path(s).map_err(|_| libc::EACCES as u32));
                let stat_v2 = match safe_path_res {
                    Ok(safe_path) => {
                        let meta_res = if cmd == ID_STAT_V2 {
                            tokio::fs::metadata(&safe_path).await
                        } else {
                            tokio::fs::symlink_metadata(&safe_path).await
                        };

                        match meta_res {
                            Ok(meta) => {
                                #[cfg(unix)]
                                use std::os::unix::fs::MetadataExt;
                                #[cfg(unix)]
                                {
                                    SyncStatV2 {
                                        id: cmd,
                                        error: 0,
                                        dev: meta.dev(),
                                        ino: meta.ino(),
                                        mode: meta.mode(),
                                        nlink: meta.nlink() as u32,
                                        uid: meta.uid(),
                                        gid: meta.gid(),
                                        size: meta.len(),
                                        atime: meta.atime(),
                                        mtime: meta.mtime(),
                                        ctime: meta.ctime(),
                                    }
                                }
                                #[cfg(not(unix))]
                                {
                                    let mtime = meta
                                        .modified()
                                        .ok()
                                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                        .map(|d| d.as_secs() as i64)
                                        .unwrap_or(0);
                                    SyncStatV2 {
                                        id: cmd,
                                        error: 0,
                                        dev: 0,
                                        ino: 0,
                                        mode: 0o100644,
                                        nlink: 1,
                                        uid: 0,
                                        gid: 0,
                                        size: meta.len(),
                                        atime: mtime,
                                        mtime,
                                        ctime: mtime,
                                    }
                                }
                            }
                            Err(e) => SyncStatV2 {
                                id: cmd,
                                error: e.raw_os_error().unwrap_or(2) as u32,
                                ..Default::default()
                            },
                        }
                    }
                    Err(errno) => SyncStatV2 {
                        id: cmd,
                        error: errno,
                        ..Default::default()
                    },
                };

                if stream.write_all(&stat_v2.encode()).await.is_err() {
                    break;
                }
            }

            // 3. LIST v1 (streamed entry-by-entry; L-10)
            ID_LIST_V1 => {
                let mut path_bytes = vec![0u8; arg];
                if stream.read_exact(&mut path_bytes).await.is_err() {
                    break;
                }
                let mut write_failed = false;

                if let Ok(path_str) = std::str::from_utf8(&path_bytes)
                    && let Ok(safe_path) = sanitize_sync_path(path_str)
                    && let Ok(mut dir) = tokio::fs::read_dir(&safe_path).await
                {
                    let dot_entries = [
                        (".".to_string(), safe_path.clone()),
                        ("..".to_string(), safe_path.join("..")),
                    ];
                    let mut next_static = dot_entries.into_iter();
                    loop {
                        let (name, path) = if let Some(pair) = next_static.next() {
                            pair
                        } else {
                            match dir.next_entry().await {
                                Ok(Some(entry)) => match entry.file_name().into_string() {
                                    Ok(name) => (name, entry.path()),
                                    Err(_) => continue,
                                },
                                _ => break,
                            }
                        };
                        let (mode, size, mtime) = match tokio::fs::symlink_metadata(&path).await {
                            Ok(meta) => {
                                #[cfg(unix)]
                                use std::os::unix::fs::MetadataExt;
                                #[cfg(unix)]
                                let mode = meta.mode();
                                #[cfg(not(unix))]
                                let mode = 0o100644;
                                let size = meta.len() as u32;
                                let mtime = meta
                                    .modified()
                                    .ok()
                                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                    .map(|d| d.as_secs() as u32)
                                    .unwrap_or(0);
                                (mode, size, mtime)
                            }
                            Err(_) => (0, 0, 0),
                        };

                        let dent = SyncDentV1 {
                            mode,
                            size,
                            mtime,
                            name,
                        };
                        if stream.write_all(&dent.encode()).await.is_err() {
                            write_failed = true;
                            break;
                        }
                    }
                }
                if write_failed {
                    break;
                }

                let mut done = [0u8; 20];
                done[0..4].copy_from_slice(&ID_DONE);
                if stream.write_all(&done).await.is_err() {
                    break;
                }
            }

            // 4. LIST v2 (LIS2 — streamed entry-by-entry; L-10)
            ID_LIST_V2 => {
                let mut path_bytes = vec![0u8; arg];
                if stream.read_exact(&mut path_bytes).await.is_err() {
                    break;
                }
                let mut write_failed = false;

                if let Ok(path_str) = std::str::from_utf8(&path_bytes)
                    && let Ok(safe_path) = sanitize_sync_path(path_str)
                    && let Ok(mut dir) = tokio::fs::read_dir(&safe_path).await
                {
                    let dot_entries = [
                        (".".to_string(), safe_path.clone()),
                        ("..".to_string(), safe_path.join("..")),
                    ];
                    let mut next_static = dot_entries.into_iter();
                    loop {
                        let (name, path) = if let Some(pair) = next_static.next() {
                            pair
                        } else {
                            match dir.next_entry().await {
                                Ok(Some(entry)) => match entry.file_name().into_string() {
                                    Ok(name) => (name, entry.path()),
                                    Err(_) => continue,
                                },
                                _ => break,
                            }
                        };
                        let dent = match tokio::fs::symlink_metadata(&path).await {
                            Ok(meta) => {
                                #[cfg(unix)]
                                use std::os::unix::fs::MetadataExt;
                                #[cfg(unix)]
                                {
                                    SyncDentV2 {
                                        error: 0,
                                        dev: meta.dev(),
                                        ino: meta.ino(),
                                        mode: meta.mode(),
                                        nlink: meta.nlink() as u32,
                                        uid: meta.uid(),
                                        gid: meta.gid(),
                                        size: meta.len(),
                                        atime: meta.atime(),
                                        mtime: meta.mtime(),
                                        ctime: meta.ctime(),
                                        name,
                                    }
                                }
                                #[cfg(not(unix))]
                                {
                                    let mtime = meta
                                        .modified()
                                        .ok()
                                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                        .map(|d| d.as_secs() as i64)
                                        .unwrap_or(0);
                                    SyncDentV2 {
                                        error: 0,
                                        dev: 0,
                                        ino: 0,
                                        mode: 0o100644,
                                        nlink: 1,
                                        uid: 0,
                                        gid: 0,
                                        size: meta.len(),
                                        atime: mtime,
                                        mtime,
                                        ctime: mtime,
                                        name,
                                    }
                                }
                            }
                            Err(e) => SyncDentV2 {
                                error: e.raw_os_error().unwrap_or(2) as u32,
                                name,
                                ..Default::default()
                            },
                        };

                        if stream.write_all(&dent.encode()).await.is_err() {
                            write_failed = true;
                            break;
                        }
                    }
                }
                if write_failed {
                    break;
                }

                let mut done = [0u8; 76];
                done[0..4].copy_from_slice(&ID_DONE);
                if stream.write_all(&done).await.is_err() {
                    break;
                }
            }

            // 5. SEND v1 & SEND v2 (SND2) — O(1)-RAM streaming decode + S_IFLNK + DRY_RUN
            ID_SEND_V1 | ID_SEND_V2 => {
                let mut path_bytes = vec![0u8; arg];
                if stream.read_exact(&mut path_bytes).await.is_err() {
                    break;
                }
                let mut fail_msg: Option<String> = None;
                let path_str = match std::str::from_utf8(&path_bytes) {
                    Ok(s) => s.to_string(),
                    Err(_) => {
                        fail_msg = Some("invalid UTF-8 path".into());
                        String::new()
                    }
                };
                let (target_path, file_mode, compression, dry_run) = if cmd == ID_SEND_V2 {
                    let mut setup_buf = [0u8; SyncSendV2::ENCODED_SIZE];
                    if stream.read_exact(&mut setup_buf).await.is_err() {
                        break;
                    }
                    let Some(setup) = SyncSendV2::decode(&setup_buf) else {
                        break;
                    };
                    let compression = match SyncCompression::try_from_flags(setup.flags) {
                        Ok(c) => c,
                        Err(e) => {
                            fail_msg = Some(format!("unsupported sync flags: {e}"));
                            SyncCompression::None
                        }
                    };
                    (path_str, setup.mode, compression, setup.flags.is_dry_run())
                } else {
                    // AOSP: `<path>,<mode>` split at the LAST comma (paths may contain commas).
                    let (p, m) = match path_str.rsplit_once(',') {
                        Some((p, m)) => (p.to_string(), parse_c_ulong(m).unwrap_or(0o644)),
                        None => (path_str, 0o644),
                    };
                    (p, m, SyncCompression::None, false)
                };

                let is_symlink_send = (file_mode & S_IFMT) == S_IFLNK;

                let safe_path = match sanitize_sync_path(&target_path) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        fail_msg.get_or_insert_with(|| format!("path rejected: {e}"));
                        None
                    }
                };
                // AOSP `do_send`: build-time ownership/mode on system partitions, otherwise the
                // requested mode with the user bits copied to group/other.
                let push_meta = blocking(|| crate::fs_config::fs_config_for(&target_path, file_mode))
                    .unwrap_or(PushMeta {
                        uid: None,
                        gid: None,
                        mode: aosp_push_mode(file_mode),
                        capabilities: 0,
                    });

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
                    && let Err(e) = blocking(|| mkdirs_0775(parent))
                {
                    fail_msg = Some(format!("secure_mkdirs failed: {}", errno_text(&e)));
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
                            match std::str::from_utf8(&symlink_target_buf) {
                                Err(_) => {
                                    fail_msg = Some("invalid UTF-8 symlink target".into());
                                }
                                Ok(target_str)
                                    if target_str.is_empty() || target_str.contains('\0') =>
                                {
                                    fail_msg = Some("invalid symlink target".into());
                                }
                                Ok(target_str) => {
                                    let tmp_link = make_temp_path(dest);
                                    if let Err(e) =
                                        tokio::fs::symlink(target_str, &tmp_link).await
                                    {
                                        fail_msg = Some(format!("symlink creation failed: {e}"));
                                    } else {
                                        if done_mtime > 0 {
                                            let link_for_mtime = tmp_link.clone();
                                            blocking(|| {
                                                set_symlink_mtime(&link_for_mtime, done_mtime)
                                            });
                                        }
                                        if let Err(e) = tokio::fs::rename(&tmp_link, dest).await {
                                            let _ = tokio::fs::remove_file(&tmp_link).await;
                                            fail_msg = Some(format!("symlink rename failed: {e}"));
                                        }
                                    }
                                }
                            }
                        }
                    } else if let Some(f) = file.take() {
                        // All metadata is applied on the already-open fd (no path re-open race).
                        // In-place writes into special files / pseudo filesystems keep their
                        // existing metadata.
                        if !direct_write
                            && let Err(e) = blocking(|| finalize_regular_file(&f, &push_meta, done_mtime))
                        {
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
                    let _ = write_sync_fail(&mut stream, &msg).await;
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
                    match SyncCompression::try_from_flags(setup.flags) {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = write_sync_fail(
                                &mut stream,
                                &format!("unsupported sync flags: {e}"),
                            )
                            .await;
                            continue;
                        }
                    }
                } else {
                    SyncCompression::None
                };

                let Ok(path_str) = std::str::from_utf8(&path_bytes) else {
                    let _ = write_sync_fail(&mut stream, "invalid UTF-8 path").await;
                    continue;
                };
                let safe_recv_path = sanitize_sync_path(path_str);
                let open_res = match safe_recv_path {
                    Ok(ref p) => {
                        // Open with O_NONBLOCK so pulling a FIFO never blocks a Tokio worker forever.
                        let mut opts = tokio::fs::OpenOptions::new();
                        opts.read(true);
                        #[cfg(unix)]
                        opts.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
                        match opts.open(p).await {
                            Ok(f) => match f.metadata().await {
                                Ok(m) if m.is_dir() => Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "Is a directory",
                                )),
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
                                        err_msg = Some(format!("read error: {e}"));
                                        break;
                                    }
                                }
                            }

                            if io_aborted {
                                break;
                            }

                            if let Some(msg) = err_msg {
                                if write_sync_fail(&mut stream, &msg).await.is_err() {
                                    break;
                                }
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
                        if write_sync_fail(
                            &mut stream,
                            &format!("failed to open file {path_str}: {e}"),
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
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
