//! Host-side APK installation (`install`, `install-multiple`, `install-multi-package`,
//! `install --incremental`, `uninstall`) matching AOSP `adb/client/adb_install.cpp`:
//! - `abb_exec:` streaming (Android 11+), `exec:cmd package` streaming (Android 7-10),
//!   and legacy push + `pm` (Android <= 6) fallbacks for EVERY install mode.
//! - Never half-closes the stream (ADB has no half-close; `CLSE` would kill `pm`).
//! - Shell-escapes every argument for `exec:` fallbacks.
//! - Reports failure unless the Package Manager explicitly prints `Success`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use adb_proto::{FEATURE_ABB_EXEC, FEATURE_CMD, TransportTarget};
use base64::Engine;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::client::{HostClient, escape_shell_arg, host_prefix};
use crate::error::{HostError, Result};
use crate::incremental::{
    IncrementalFile, IncrementalServeStats, serve_incremental_blocks_split_with_prefix,
};
use crate::sync::SyncClient;

#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    pub replace: bool,        // -r
    pub allow_test: bool,     // -t
    pub downgrade: bool,      // -d
    pub grant_perms: bool,    // -g
    pub forward_lock: bool,   // -l
    pub install_sdcard: bool, // -s
    pub instant: bool,        // --instant
    pub no_streaming: bool,   // --no-streaming
    pub incremental: bool,    // --incremental
    pub user: Option<String>, // --user <USER_ID>
    pub abi: Option<String>,  // --abi <ABI>
    /// Pass-through Package Manager flags (e.g. `-p`, `--dont-kill`, `--staged`,
    /// `--force-queryable`, `--bypass-low-target-sdk-block`, `--install-reason 4`).
    pub extra_args: Vec<String>,
}

impl InstallOptions {
    fn to_pm_flags(&self) -> Vec<String> {
        let mut flags = Vec::new();
        if self.replace {
            flags.push("-r".into());
        }
        if self.allow_test {
            flags.push("-t".into());
        }
        if self.downgrade {
            flags.push("-d".into());
        }
        if self.grant_perms {
            flags.push("-g".into());
        }
        if self.forward_lock {
            flags.push("-l".into());
        }
        if self.install_sdcard {
            flags.push("-s".into());
        }
        if self.instant {
            flags.push("--instant".into());
        }
        if let Some(ref u) = self.user {
            flags.push("--user".into());
            flags.push(u.clone());
        }
        if let Some(ref abi) = self.abi {
            flags.push("--abi".into());
            flags.push(abi.clone());
        }
        flags.extend(self.extra_args.clone());
        flags
    }
}

/// Which Package Manager entry point the device supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PmChannel {
    /// Android 11+: `abb_exec:package\0<args>` (binder, raw stdin).
    AbbExec,
    /// Android 7-10: `exec:cmd package <args>` (stdin streaming via `-`).
    Cmd,
    /// Android <= 6: `exec:pm <args>` (no stdin; files must be pushed first).
    Pm,
}

async fn query_device_features(
    client: &HostClient,
    target: &TransportTarget,
) -> Result<HashSet<String>> {
    match client
        .host_query(&format!("{}features", host_prefix(target)))
        .await
    {
        Ok(s) => Ok(s
            .split(',')
            .filter(|x| !x.is_empty())
            .map(|x| x.to_string())
            .collect()),
        Err(HostError::Proto(adb_proto::ProtoError::RemoteFail(ref msg)))
            if msg.contains("unknown host service") || msg.contains("unsupported host service") =>
        {
            Ok(HashSet::new())
        }
        Err(e) => Err(e),
    }
}

async fn detect_channel(client: &HostClient, target: &TransportTarget) -> Result<PmChannel> {
    let feats = query_device_features(client, target).await?;
    Ok(if feats.contains(FEATURE_ABB_EXEC) {
        PmChannel::AbbExec
    } else if feats.contains(FEATURE_CMD) {
        PmChannel::Cmd
    } else {
        PmChannel::Pm
    })
}

/// True if any output line is an anchored Package Manager failure/exception line.
fn has_pm_error_line(out: &str) -> bool {
    out.lines().any(|line| {
        let t = line.trim();
        t == "Failure"
            || t.starts_with("Failure ")
            || t.starts_with("Failure[")
            || t.starts_with("Failure:")
            || t.starts_with("Error:")
            || t.starts_with("Error ")
            || t.starts_with("Exception occurred")
            || t.starts_with("java.lang.")
            || t.starts_with("android.")
    })
}

/// True only if the Package Manager explicitly emitted a line-anchored `Success` status
/// without any line-anchored failure or exception.
fn is_success(out: &str) -> bool {
    let has_success = out.lines().any(|line| {
        let t = line.trim();
        t == "Success" || t.starts_with("Success:") || t.starts_with("Success ")
    });
    has_success && !has_pm_error_line(out)
}

fn check_success(out: String) -> Result<String> {
    if is_success(&out) {
        Ok(out)
    } else if out.trim().is_empty() {
        Err(HostError::Other(
            "Failure [connection closed without Package Manager status]".into(),
        ))
    } else {
        Err(HostError::Other(out.trim().to_string()))
    }
}

/// Run a Package Manager `package <args...>` command over the given channel, optionally
/// streaming `stdin_file` into it. Never half-closes the stream: the device-side
/// `-S <size>` contract tells `pm` exactly how many bytes to read.
async fn run_pm(
    client: &HostClient,
    target: &TransportTarget,
    channel: PmChannel,
    args: &[String],
    stdin_file: Option<&Path>,
) -> Result<String> {
    let service = match channel {
        PmChannel::AbbExec => {
            let mut v = vec!["package".to_string()];
            v.extend(args.iter().cloned());
            format!("abb_exec:{}", v.join("\0"))
        }
        PmChannel::Cmd => {
            let escaped: Vec<String> = args.iter().map(|a| escape_shell_arg(a)).collect();
            format!("exec:cmd package {}", escaped.join(" "))
        }
        PmChannel::Pm => {
            let escaped: Vec<String> = args.iter().map(|a| escape_shell_arg(a)).collect();
            format!("exec:pm {}", escaped.join(" "))
        }
    };
    let stream = client.open_device_service(target, &service).await?;
    let (mut rd, mut wr) = stream.into_split();

    // Read the response concurrently with streaming so an early `pm` rejection is reported
    // verbatim instead of surfacing as an opaque `Broken pipe`.
    let reader = tokio::spawn(async move {
        let mut out = Vec::new();
        let _ = rd.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    });

    let mut write_err: Option<std::io::Error> = None;
    if let Some(path) = stdin_file {
        let mut file = File::open(path).await?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match file.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    write_err = Some(e);
                    break;
                }
            };
            if n == 0 {
                break;
            }
            if let Err(e) = wr.write_all(&buf[..n]).await {
                write_err = Some(e);
                break;
            }
        }
        let _ = wr.flush().await;
    }

    let out = reader
        .await
        .map_err(|e| HostError::Other(format!("install reader task failed: {e}")))?;
    drop(wr);
    if let Some(e) = write_err
        && !is_success(&out)
        && out.trim().is_empty()
    {
        return Err(e.into());
    }
    Ok(out)
}

fn parse_install_session_id(output: &str) -> Result<String> {
    // Expected: "Success: created install session [12345678]"
    if let Some(start) = output.find('[')
        && let Some(end) = output[start + 1..].find(']')
    {
        let id = output[start + 1..start + 1 + end].trim();
        if !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()) {
            return Ok(id.to_string());
        }
    }
    Err(HostError::Other(format!(
        "failed to create install session: {}",
        output.trim()
    )))
}

fn tmp_remote_name(local: &Path, tag: &str) -> String {
    let base = local
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("base.apk")
        .replace(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')), "_");
    format!(
        "/data/local/tmp/radb_{}_{tag}_{base}",
        std::process::id()
    )
}

async fn push_tmp(client: &HostClient, target: &TransportTarget, local: &Path, remote: &str) -> Result<()> {
    let mut sync = SyncClient::connect(client, target).await?;
    sync.push(local, remote, adb_proto::SyncCompression::None)
        .await?;
    sync.finish().await?;
    Ok(())
}

async fn rm_remote(client: &HostClient, target: &TransportTarget, paths: &[String]) {
    if paths.is_empty() {
        return;
    }
    let escaped: Vec<String> = paths.iter().map(|p| escape_shell_arg(p)).collect();
    if let Ok(mut s) = client
        .open_device_service(target, &format!("exec:rm -f {}", escaped.join(" ")))
        .await
    {
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink).await;
    }
}

/// Install a single APK (`adb install`).
pub async fn install_single(
    client: &HostClient,
    target: &TransportTarget,
    apk_path: &Path,
    opts: &InstallOptions,
) -> Result<String> {
    if opts.incremental {
        let (out, _stats) =
            install_incremental(client, target, std::slice::from_ref(&apk_path.to_path_buf()), opts)
                .await?;
        return Ok(out);
    }

    let size = tokio::fs::metadata(apk_path).await?.len();
    let channel = detect_channel(client, target).await?;
    let flags = opts.to_pm_flags();

    if !opts.no_streaming && channel != PmChannel::Pm {
        let mut args = vec!["install".to_string(), "-S".to_string(), size.to_string()];
        args.extend(flags);
        // AOSP `install_app_streamed` announces the mode on stdout.
        println!("Performing Streamed Install");
        let out = run_pm(client, target, channel, &args, Some(apk_path)).await?;
        return check_success(out);
    }

    // Legacy / --no-streaming: push to /data/local/tmp, run `pm install`, delete temp APK.
    let remote_tmp = tmp_remote_name(apk_path, "install");
    push_tmp(client, target, apk_path, &remote_tmp).await?;
    let mut args = vec!["install".to_string()];
    args.extend(flags);
    args.push(remote_tmp.clone());
    let pm_channel = if channel == PmChannel::AbbExec {
        PmChannel::AbbExec
    } else {
        PmChannel::Pm
    };
    let res = run_pm(client, target, pm_channel, &args, None).await;
    rm_remote(client, target, std::slice::from_ref(&remote_tmp)).await;
    check_success(res?)
}

/// Compute split names preserving original basenames so companion files (`base.apk` + `base.dm`
/// / `base.apk.fsv_sig`) match, disambiguating only when two input paths share the same basename.
pub(crate) fn compute_split_names(apks: &[PathBuf]) -> Vec<String> {
    let mut used: HashSet<String> = HashSet::with_capacity(apks.len());
    let mut names = Vec::with_capacity(apks.len());
    for (idx, apk) in apks.iter().enumerate() {
        let base = apk
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("split.apk");
        let name = if used.insert(base.to_string()) {
            base.to_string()
        } else {
            let mut candidate = format!("{idx}_{base}");
            let mut bump = idx;
            while !used.insert(candidate.clone()) {
                bump += 1;
                candidate = format!("{bump}_{base}");
            }
            candidate
        };
        names.push(name);
    }
    names
}

/// Write `apks` into an existing install session using the best available channel.
async fn write_session_apks(
    client: &HostClient,
    target: &TransportTarget,
    channel: PmChannel,
    session_id: &str,
    apks: &[PathBuf],
    no_streaming: bool,
    tmp_files: &mut Vec<String>,
) -> Result<()> {
    let split_names = compute_split_names(apks);
    for (idx, (apk, split_name)) in apks.iter().zip(split_names).enumerate() {
        let sz = tokio::fs::metadata(apk).await?.len();
        let out = if no_streaming || channel == PmChannel::Pm {
            let remote = tmp_remote_name(apk, &format!("w{idx}"));
            push_tmp(client, target, apk, &remote).await?;
            tmp_files.push(remote.clone());
            let args = vec![
                "install-write".to_string(),
                "-S".to_string(),
                sz.to_string(),
                session_id.to_string(),
                split_name,
                remote,
            ];
            run_pm(client, target, channel, &args, None).await?
        } else {
            let args = vec![
                "install-write".to_string(),
                "-S".to_string(),
                sz.to_string(),
                session_id.to_string(),
                split_name,
                "-".to_string(),
            ];
            run_pm(client, target, channel, &args, Some(apk)).await?
        };
        if !is_success(&out) {
            return Err(HostError::Other(format!(
                "install-write failed for {}: {}",
                apk.display(),
                out.trim()
            )));
        }
    }
    Ok(())
}

async fn abandon_session(
    client: &HostClient,
    target: &TransportTarget,
    channel: PmChannel,
    session_id: &str,
) {
    let _ = run_pm(
        client,
        target,
        channel,
        &["install-abandon".to_string(), session_id.to_string()],
        None,
    )
    .await;
}

/// Install split APKs (`adb install-multiple`) via `install-create` -> `install-write` -> `install-commit`.
pub async fn install_multiple(
    client: &HostClient,
    target: &TransportTarget,
    apks: &[PathBuf],
    opts: &InstallOptions,
) -> Result<String> {
    if apks.is_empty() {
        return Err(HostError::Other("install-multiple requires at least one APK".into()));
    }
    if opts.incremental {
        let (out, _stats) = install_incremental(client, target, apks, opts).await?;
        return Ok(out);
    }

    let channel = detect_channel(client, target).await?;
    let mut total_size = 0u64;
    for apk in apks {
        total_size = total_size.saturating_add(tokio::fs::metadata(apk).await?.len());
    }

    let mut create_args = vec![
        "install-create".to_string(),
        "-S".to_string(),
        total_size.to_string(),
    ];
    create_args.extend(opts.to_pm_flags());
    let create_out = run_pm(client, target, channel, &create_args, None).await?;
    let session_id = parse_install_session_id(&create_out)?;

    let mut tmp_files = Vec::new();
    if let Err(e) = write_session_apks(
        client,
        target,
        channel,
        &session_id,
        apks,
        opts.no_streaming,
        &mut tmp_files,
    )
    .await
    {
        abandon_session(client, target, channel, &session_id).await;
        rm_remote(client, target, &tmp_files).await;
        return Err(e);
    }

    let commit_out = run_pm(
        client,
        target,
        channel,
        &["install-commit".to_string(), session_id.clone()],
        None,
    )
    .await;
    rm_remote(client, target, &tmp_files).await;
    check_success(commit_out?)
}

/// Atomic multi-package installation (`adb install-multi-package`).
///
/// Each package argument may be a single APK or a colon-separated list of split APKs
/// (`base.apk:split_a.apk:split_b.apk`), matching upstream.
pub async fn install_multi_package(
    client: &HostClient,
    target: &TransportTarget,
    packages: &[PathBuf],
    opts: &InstallOptions,
) -> Result<String> {
    if packages.is_empty() {
        return Err(HostError::Other(
            "install-multi-package requires at least one package".into(),
        ));
    }
    if opts.incremental {
        return Err(HostError::Other(
            "--incremental is not supported with install-multi-package".into(),
        ));
    }
    let channel = detect_channel(client, target).await?;
    if channel == PmChannel::Pm {
        return Err(HostError::Other(
            "install-multi-package requires Android 7.0+ (cmd package)".into(),
        ));
    }

    let mut parent_args = vec!["install-create".to_string(), "--multi-package".to_string()];
    parent_args.extend(opts.to_pm_flags());
    let parent_out = run_pm(client, target, channel, &parent_args, None).await?;
    let parent_id = parse_install_session_id(&parent_out)?;

    let mut child_ids: Vec<String> = Vec::with_capacity(packages.len());
    let mut tmp_files = Vec::new();

    let result: Result<()> = async {
        for pkg in packages {
            let splits: Vec<PathBuf> = pkg
                .to_string_lossy()
                .split(':')
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
            let mut sz = 0u64;
            for s in &splits {
                sz = sz.saturating_add(tokio::fs::metadata(s).await?.len());
            }
            let mut child_args =
                vec!["install-create".to_string(), "-S".to_string(), sz.to_string()];
            child_args.extend(opts.to_pm_flags());
            let child_out = run_pm(client, target, channel, &child_args, None).await?;
            let child_id = parse_install_session_id(&child_out)?;
            child_ids.push(child_id.clone());
            write_session_apks(
                client,
                target,
                channel,
                &child_id,
                &splits,
                opts.no_streaming,
                &mut tmp_files,
            )
            .await?;
        }

        let mut add_args = vec!["install-add-session".to_string(), parent_id.clone()];
        add_args.extend(child_ids.iter().cloned());
        let add_out = run_pm(client, target, channel, &add_args, None).await?;
        if has_pm_error_line(&add_out) {
            return Err(HostError::Other(format!(
                "install-add-session failed: {}",
                add_out.trim()
            )));
        }
        Ok(())
    }
    .await;

    if let Err(e) = result {
        for cid in &child_ids {
            abandon_session(client, target, channel, cid).await;
        }
        abandon_session(client, target, channel, &parent_id).await;
        rm_remote(client, target, &tmp_files).await;
        return Err(e);
    }

    let commit_out = run_pm(
        client,
        target,
        channel,
        &["install-commit".to_string(), parent_id],
        None,
    )
    .await;
    rm_remote(client, target, &tmp_files).await;
    check_success(commit_out?)
}

/// AOSP `requires_v4_signature`: APKs and `.sdm` (secure dex metadata) need a V4 signature to
/// be streamed; other files (e.g. `.dm`) are sent whole.
fn requires_v4_signature(path: &Path) -> bool {
    let l = path.to_string_lossy().to_ascii_lowercase();
    l.ends_with(".apk") || l.ends_with(".sdm")
}

/// Incremental Install v4 (`adb install --incremental`) over `abb_exec:package\0install-incremental`
/// (Android 17 `incremental::install`):
/// - files with a valid `<file>.idsig` are streamed block by block (ids `0..n`, descriptor
///   `<name>:<size>:<id>:<base64 sig>:1`);
/// - files without one (`.dm`, or an APK/`.sdm` whose signature is missing, which is only
///   allowed with a warning because `--incremental` was requested explicitly) are "unsigned":
///   descriptor `<name>:<size>:<id>` and their bytes are written to the stream before serving;
/// - then the block server runs until `SERVING_COMPLETE` and the PM verdict is printed.
pub async fn install_incremental(
    client: &HostClient,
    target: &TransportTarget,
    apks: &[PathBuf],
    opts: &InstallOptions,
) -> Result<(String, IncrementalServeStats)> {
    if apks.is_empty() {
        return Err(HostError::Other(
            "incremental install requires at least one APK".into(),
        ));
    }
    if detect_channel(client, target).await? != PmChannel::AbbExec {
        return Err(HostError::Other(
            "incremental install requires Android 11+ (abb_exec)".into(),
        ));
    }
    let mut signed = Vec::new();
    let mut unsigned = Vec::new();
    for path in apks {
        match IncrementalFile::load_optional(path).await? {
            Some(f) => signed.push(f),
            None => {
                if requires_v4_signature(path) {
                    // CheckPolicy::ALLOW_MISSING_SIGNATURES (explicit --incremental).
                    eprintln!("V4 signature missing for '{}'.", path.display());
                }
                let size = tokio::fs::metadata(path).await.map_err(|e| {
                    HostError::Other(format!(
                        "Failed to stat input file '{}': {e}",
                        path.display()
                    ))
                })?;
                unsigned.push((path.clone(), size.len()));
            }
        }
    }
    let base_name = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("base.apk")
            .to_string()
    };

    let mut args = vec![
        "package".to_string(),
        "install-incremental".to_string(),
        "--wait".to_string(),
    ];
    args.extend(opts.to_pm_flags());
    for (idx, f) in signed.iter().enumerate() {
        let sig_b64 = base64::engine::general_purpose::STANDARD
            .encode(f.idsig.signature_bytes_without_tree());
        args.push(format!("{}:{}:{}:{sig_b64}:1", f.name, f.size, idx));
    }
    for (i, (path, size)) in unsigned.iter().enumerate() {
        args.push(format!("{}:{}:{}", base_name(path), size, signed.len() + i));
    }

    let service = format!("abb_exec:{}", args.join("\0"));
    let stream = client.open_device_service(target, &service).await?;
    let (mut rd, mut wr) = stream.into_split();

    // Unsigned files are read by the Package Manager from stdin before streaming starts.
    // Drain stdout concurrently while writing so large unsigned files never deadlock and an
    // immediate PM rejection (`Failure [...]`) is surfaced verbatim instead of `BrokenPipe`.
    let mut pre_rx: Vec<u8> = Vec::new();
    if !unsigned.is_empty() {
        println!("Sending unsigned files...");
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let reader_fut = async {
            let mut buf = [0u8; 8192];
            loop {
                tokio::select! {
                    biased;
                    r = rd.read(&mut buf) => match r {
                        Ok(0) | Err(_) => break,
                        Ok(n) => pre_rx.extend_from_slice(&buf[..n]),
                    },
                    _ = stop_rx.wait_for(|&s| s) => break,
                }
            }
        };
        let writer_fut = async {
            let mut write_err: Option<std::io::Error> = None;
            let mut buf = vec![0u8; 64 * 1024];
            'files: for (path, _) in &unsigned {
                let mut f = match tokio::fs::File::open(path).await {
                    Ok(f) => f,
                    Err(e) => {
                        write_err = Some(e);
                        break 'files;
                    }
                };
                loop {
                    let n = match f.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) => {
                            write_err = Some(e);
                            break 'files;
                        }
                    };
                    if let Err(e) = wr.write_all(&buf[..n]).await {
                        write_err = Some(e);
                        break 'files;
                    }
                }
            }
            if write_err.is_none()
                && let Err(e) = wr.flush().await
            {
                write_err = Some(e);
            }
            // Stop the concurrent reader only on clean write completion; on write error, let
            // the reader drain PM's `Failure [...]` message to EOF!
            if write_err.is_none() {
                let _ = stop_tx.send(true);
            }
            write_err
        };
        let ((), write_err) = tokio::join!(reader_fut, writer_fut);
        if let Some(e) = write_err {
            let text = String::from_utf8_lossy(&pre_rx).trim().to_string();
            if !text.is_empty() {
                return Err(HostError::Other(text));
            }
            return Err(HostError::Other(format!(
                "adb: failed to send unsigned files: {e}"
            )));
        }
    }

    let stats =
        serve_incremental_blocks_split_with_prefix(&mut rd, &mut wr, pre_rx, &signed, true).await?;

    // Read trailing status text (e.g. "Success\n") after SERVING_COMPLETE & SendDone.
    let mut status = stats.device_text.clone();
    if stats.completed {
        let mut tail = String::new();
        let _ = rd.read_to_string(&mut tail).await;
        status.push_str(&tail);
    }
    drop(wr);
    if !stats.completed && !is_success(&status) {
        let text = status.trim().to_string();
        return Err(HostError::Other(if text.is_empty() {
            "Failure [incremental stream closed before SERVING_COMPLETE]".to_string()
        } else {
            text
        }));
    }
    let out = check_success(status)?;
    Ok((out, stats))
}

/// Uninstall an installed package (`adb uninstall [-k] [--user <id>] <package>`).
pub async fn uninstall(
    client: &HostClient,
    target: &TransportTarget,
    package: &str,
    keep_data: bool,
    user: Option<&str>,
) -> Result<String> {
    let channel = detect_channel(client, target).await?;
    let mut args = vec!["uninstall".to_string()];
    if keep_data {
        args.push("-k".into());
    }
    if let Some(u) = user {
        args.push("--user".into());
        args.push(u.to_string());
    }
    args.push(package.to_string());
    let out = run_pm(client, target, channel, &args, None).await?;
    check_success(out)
}

// ---------------------------------------------------------------------------------------------
// AOSP `client/adb_install.cpp` command-line front ends (argument handling, messages and exit
// codes identical to upstream). `argv[0]` is the command name in every function below.
// ---------------------------------------------------------------------------------------------

/// `error_exit`-style failure: message for `adb: <msg>` on stderr, exit status 1.
#[derive(Debug)]
pub struct CliExit(pub String);

const UNINSTALL_K_STREAMED: &str = "The -k option uninstalls the application while retaining the data/cache.\n\
At the moment, there is no way to remove the remaining data.\n\
You will have to reinstall the application with the same signature, and fully uninstall it.\n\
If you truly wish to continue, execute 'adb shell cmd package uninstall -k'.\n";

const UNINSTALL_K_LEGACY: &str = "The -k option uninstalls the application while retaining the data/cache.\n\
At the moment, there is no way to remove the remaining data.\n\
You will have to reinstall the application with the same signature, and fully uninstall it.\n\
If you truly wish to continue, execute 'adb shell pm uninstall -k'\n.";

fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

fn basename(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.to_string())
}

/// AOSP `best_install_mode() == INSTALL_STREAM` (`cmd` feature).
async fn can_stream(client: &HostClient, target: &TransportTarget) -> Result<bool> {
    client.can_use_feature(target, FEATURE_CMD).await
}

/// AOSP `uninstall_app`: every argument goes to `cmd package` (or `pm` before Android 7) via the
/// shell; `-k` is refused. Returns the exit status.
pub async fn uninstall_app(
    client: &HostClient,
    target: &TransportTarget,
    argv: &[String],
) -> Result<i32> {
    let streamed = can_stream(client, target).await?;
    if streamed {
        if argv.iter().any(|a| a == "-k") {
            print!("{UNINSTALL_K_STREAMED}");
            return Ok(1);
        }
    } else if argv.iter().skip(1).any(|a| a == "-k") {
        print!("{UNINSTALL_K_LEGACY}");
        return Ok(1);
    }
    let mut cmd = if streamed { "cmd package".to_string() } else { "pm".to_string() };
    for a in argv {
        cmd.push(' ');
        cmd.push_str(&escape_shell_arg(a));
    }
    crate::shell::send_shell_command(client, target, &cmd, false).await
}

/// AOSP `send_command`: `abb_exec:` (NUL-joined) when supported, else the space-joined service.
async fn send_command(
    client: &HostClient,
    target: &TransportTarget,
    args: &[String],
) -> Result<tokio::net::TcpStream> {
    if client.can_use_feature(target, FEATURE_ABB_EXEC).await? {
        client
            .open_device_service(target, &format!("abb_exec:{}", args.join("\0")))
            .await
    } else {
        client.open_device_service(target, &args.join(" ")).await
    }
}

/// AOSP `read_status_line`: read until EOF or `BUFSIZ - 1` bytes.
async fn read_status_line<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> String {
    const BUFSIZ: usize = 8192;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < BUFSIZ - 1 {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n.min(BUFSIZ - 1 - buf.len())]),
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Stream `path` into the service and return its status line (never half-closes).
async fn stream_file_and_read_status(
    mut stream: tokio::net::TcpStream,
    path: &Path,
) -> std::result::Result<String, std::io::Error> {
    let (mut rd, mut wr) = stream.split();
    let mut file = File::open(path).await?;
    let mut copy_err = None;
    let reader = read_status_line(&mut rd);
    let writer = async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match file.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    copy_err = Some(e);
                    break;
                }
            };
            if let Err(e) = wr.write_all(&buf[..n]).await {
                copy_err = Some(e);
                break;
            }
        }
        let _ = wr.flush().await;
    };
    let (status, ()) = tokio::join!(reader, writer);
    match copy_err {
        Some(e) if status.is_empty() => Err(e),
        _ => Ok(status),
    }
}

fn session_id_of(buf: &str) -> Option<i64> {
    if !buf.starts_with("Success") {
        return None;
    }
    let start = buf.rfind('[')?;
    let end = buf.rfind(']')?;
    if end <= start {
        return None;
    }
    buf[start + 1..end].trim().parse().ok().filter(|v: &i64| *v >= 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Default,
    Push,
    Stream,
    Incremental,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmdlineOption {
    None,
    Enable,
    Disable,
}

/// AOSP `parse_install_mode` (with `--incr…` / `--no-incr…` prefix matching).
fn parse_install_mode(argv: &[String]) -> (Mode, CmdlineOption, bool, Vec<String>) {
    let mut mode = Mode::Default;
    let mut inc = CmdlineOption::None;
    let mut wait = false;
    let mut pass = Vec::new();
    for a in argv {
        if a == "--streaming" {
            mode = Mode::Stream;
        } else if a == "--no-streaming" {
            mode = Mode::Push;
        } else if a.len() >= "--incr".len() && "--incremental".starts_with(a.as_str()) {
            inc = CmdlineOption::Enable;
        } else if a.len() >= "--no-incr".len() && "--no-incremental".starts_with(a.as_str()) {
            inc = CmdlineOption::Disable;
        } else if a == "--wait" {
            wait = true;
        } else {
            pass.push(a.clone());
        }
    }
    (mode, inc, wait, pass)
}

/// AOSP `parse_fast_deploy_mode`.
fn parse_fast_deploy_mode(argv: Vec<String>) -> (bool, Vec<String>) {
    let mut fast = false;
    let mut pass = Vec::new();
    for a in argv {
        match a.as_str() {
            "--fastdeploy" => fast = true,
            "--no-fastdeploy" => fast = false,
            "--force-agent" | "--date-check-agent" | "--version-check-agent" => {}
            _ => pass.push(a),
        }
    }
    (fast, pass)
}

/// `android::base::ParseBool`.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "y" | "yes" | "on" | "true" => Some(true),
        "0" | "n" | "no" | "off" | "false" => Some(false),
        _ => None,
    }
}

/// AOSP `calculate_install_mode`: `(primary, fallback)`.
async fn calculate_install_mode(
    client: &HostClient,
    target: &TransportTarget,
    mode_from_args: Mode,
    fastdeploy: bool,
    mut inc: CmdlineOption,
) -> std::result::Result<(Mode, Option<Mode>), CliExit> {
    let err = |e: HostError| CliExit(crate::client::error_text(&e));
    if inc == CmdlineOption::Enable && fastdeploy {
        return Err(CliExit(
            "--incremental and --fast-deploy options are incompatible. Please choose one".into(),
        ));
    }
    if mode_from_args != Mode::Default {
        if inc == CmdlineOption::Enable {
            return Err(CliExit(
                "--incremental is not compatible with other installation modes".into(),
            ));
        }
        return Ok((mode_from_args, None));
    }
    let abb_exec = client
        .can_use_feature(target, FEATURE_ABB_EXEC)
        .await
        .map_err(err)?;
    if inc != CmdlineOption::Disable && !abb_exec {
        if inc == CmdlineOption::None {
            inc = CmdlineOption::Disable;
        } else {
            return Err(CliExit("Device doesn't support incremental installations".into()));
        }
    }
    if inc == CmdlineOption::None
        && let Ok(v) = std::env::var("ADB_INSTALL_DEFAULT_INCREMENTAL")
        && parse_bool(&v) == Some(false)
    {
        inc = CmdlineOption::Disable;
    }
    if inc == CmdlineOption::None {
        // Does the device allow incremental by default?
        let args = ["settings", "get", "global", "enable_adb_incremental_install_default"];
        match client
            .open_device_service(target, &format!("abb_exec:{}", args.join("\0")))
            .await
        {
            Err(e) => eprintln!(
                "adb: retrieving the default device installation mode failed: {}",
                crate::client::error_text(&e)
            ),
            Ok(mut s) => {
                let line = read_status_line(&mut s).await;
                if parse_bool(&line) == Some(false) {
                    inc = CmdlineOption::Disable;
                }
            }
        }
    }
    if inc == CmdlineOption::Enable {
        return Ok((Mode::Incremental, None));
    }
    let best = if can_stream(client, target).await.map_err(err)? {
        Mode::Stream
    } else {
        Mode::Push
    };
    if inc == CmdlineOption::None {
        return Ok((Mode::Incremental, Some(best)));
    }
    Ok((best, None))
}

/// AOSP `install_app` (`adb install`). Returns the exit status.
pub async fn install_app(
    client: &HostClient,
    target: &TransportTarget,
    argv: &[String],
) -> std::result::Result<i32, CliExit> {
    let err = |e: HostError| CliExit(crate::client::error_text(&e));
    let (mode, inc, wait, unused) = parse_install_mode(argv);
    let (mut fastdeploy, pass) = parse_fast_deploy_mode(unused);
    let (primary, fallback) = calculate_install_mode(client, target, mode, fastdeploy, inc).await?;
    let best_is_push = !can_stream(client, target).await.map_err(err)?;
    if (primary == Mode::Stream || fallback.unwrap_or(Mode::Push) == Mode::Stream) && best_is_push {
        return Err(CliExit("Attempting to use streaming install on unsupported device".into()));
    }
    if fastdeploy {
        // The Fast Deploy agent is a Java APK (deployagent.jar + deploypatchgenerator) that a
        // pure-Rust build cannot produce, so never pretend: say so and install normally.
        eprintln!(
            "Fast Deploy is unavailable in this build of adb, ignoring."
        );
        fastdeploy = false;
    }
    let _ = fastdeploy;
    if pass.len() < 2 {
        return Err(CliExit("install requires an apk argument".into()));
    }
    let run = async |m: Mode, silent: bool| -> std::result::Result<i32, CliExit> {
        match m {
            Mode::Push => install_app_legacy(client, target, &pass).await,
            Mode::Stream => install_app_streamed(client, target, &pass).await,
            Mode::Incremental => {
                Ok(install_app_incremental(client, target, &pass, wait, silent).await)
            }
            Mode::Default => Err(CliExit("invalid install mode".into())),
        }
    };
    let mut res = run(primary, fallback.is_some()).await?;
    if res != 0
        && let Some(fb) = fallback
        && fb != primary
    {
        res = run(fb, false).await?;
    }
    Ok(res)
}

/// AOSP `install_app_streamed`: the APK must be the last argument.
async fn install_app_streamed(
    client: &HostClient,
    target: &TransportTarget,
    argv: &[String],
) -> std::result::Result<i32, CliExit> {
    let err = |e: HostError| CliExit(crate::client::error_text(&e));
    println!("Performing Streamed Install");
    let file = argv.last().cloned().unwrap_or_default();
    if !ends_with_ci(&file, ".apk") && !ends_with_ci(&file, ".apex") {
        return Err(CliExit(format!("filename doesn't end .apk or .apex: {file}")));
    }
    let is_apex = ends_with_ci(&file, ".apex");
    if is_apex
        && !client
            .can_use_feature(target, adb_proto::FEATURE_APEX)
            .await
            .map_err(err)?
    {
        return Err(CliExit(".apex is not supported on the target device".into()));
    }
    let size = std::fs::metadata(&file)
        .map_err(|e| CliExit(format!("failed to stat {file}: {}", crate::client::io_reason(&e))))?
        .len();
    let abb = client.can_use_feature(target, FEATURE_ABB_EXEC).await.map_err(err)?;
    let mut cmd_args = vec![if abb { "package".to_string() } else { "exec:cmd package".to_string() }];
    for a in &argv[..argv.len() - 1] {
        cmd_args.push(if abb { a.clone() } else { escape_shell_arg(a) });
    }
    cmd_args.push("-S".into());
    cmd_args.push(size.to_string());
    if is_apex {
        cmd_args.push("--apex".into());
    }
    let stream = send_command(client, target, &cmd_args)
        .await
        .map_err(|e| CliExit(format!("connect error for write: {}", crate::client::error_text(&e))))?;
    let buf = stream_file_and_read_status(stream, Path::new(&file))
        .await
        .map_err(|e| {
            CliExit(format!(
                "failed to install: copy_to_file: {file}: {}",
                crate::client::io_reason(&e)
            ))
        })?;
    if !buf.starts_with("Success") {
        return Err(CliExit(format!("failed to install {file}: {buf}")));
    }
    print!("{buf}");
    Ok(0)
}

/// AOSP `install_app_legacy`: push to `/data/local/tmp/`, `pm install`, delete.
async fn install_app_legacy(
    client: &HostClient,
    target: &TransportTarget,
    argv: &[String],
) -> std::result::Result<i32, CliExit> {
    let err = |e: HostError| CliExit(crate::client::error_text(&e));
    println!("Performing Push Install");
    let mut last_apk = None;
    for (i, a) in argv.iter().enumerate().rev() {
        if ends_with_ci(a, ".apex") {
            return Err(CliExit("APEX packages are only compatible with Streamed Install".into()));
        }
        if ends_with_ci(a, ".apk") {
            last_apk = Some(i);
            break;
        }
    }
    let Some(last_apk) = last_apk else {
        return Err(CliExit("need APK file on command line".into()));
    };
    let apk = argv[last_apk].clone();
    let dest = format!("/data/local/tmp/{}", basename(&apk));
    let mut args = argv.to_vec();
    args[last_apk] = dest.clone();
    let mut sync = SyncClient::connect(client, target).await.map_err(err)?;
    sync.enable_reporting(false);
    let opts = crate::sync::SyncTransferOptions::default();
    let pushed = match sync.push_paths(&[PathBuf::from(&apk)], &dest, &opts).await {
        Ok(_) => sync.finish().await.is_ok(),
        Err(e) => {
            eprintln!("adb: error: {}", crate::client::error_text(&e));
            false
        }
    };
    if !pushed {
        return Ok(255);
    }
    let mut cmd = "pm".to_string();
    for a in &args {
        cmd.push(' ');
        cmd.push_str(&escape_shell_arg(a));
    }
    let result = crate::shell::send_shell_command(client, target, &cmd, false)
        .await
        .map_err(err)?;
    let _ = crate::shell::send_shell_command(
        client,
        target,
        &format!("rm {} </dev/null", escape_shell_arg(&dest)),
        false,
    )
    .await;
    Ok(result)
}

/// AOSP `install_app_incremental`. Returns 0 on success, 255 (`-1`) on failure.
async fn install_app_incremental(
    client: &HostClient,
    target: &TransportTarget,
    argv: &[String],
    wait: bool,
    silent: bool,
) -> i32 {
    let start = std::time::Instant::now();
    let mut first = None;
    let mut last = None;
    let mut passthrough = Vec::new();
    for (i, a) in argv.iter().enumerate() {
        if ends_with_ci(a, ".apk") || ends_with_ci(a, ".dm") || ends_with_ci(a, ".sdm") {
            last = Some(i);
            first.get_or_insert(i);
        } else if a.starts_with("install") {
            // Same device command for install / install-multiple / install-multi-package.
        } else {
            passthrough.push(a.clone());
        }
    }
    let (Some(first), Some(last)) = (first, last) else {
        if !silent {
            eprintln!("error: need at least one APK file on command line");
        }
        return 255;
    };
    let files: Vec<PathBuf> = argv[first..=last].iter().map(PathBuf::from).collect();
    if silent && !should_use_incremental_by_default(&files).await {
        return 255;
    }
    println!("Performing Incremental Install");
    let child = match incremental_install_with_server(client, target, &files, &passthrough, silent).await {
        Ok(c) => c,
        Err(e) => {
            if !silent {
                eprintln!("{e}.");
            }
            return 255;
        }
    };
    println!("Install command complete in {} ms", start.elapsed().as_millis());
    if wait && let Some(mut c) = child {
        let _ = c.wait();
    }
    0
}

/// AOSP `incremental::should_use_incremental_by_default`: every file exists and every APK/.sdm
/// has a valid `.idsig`.
pub async fn should_use_incremental_by_default(files: &[PathBuf]) -> bool {
    for f in files {
        if tokio::fs::metadata(f).await.is_err() {
            return false;
        }
        if requires_v4_signature(f) && !matches!(IncrementalFile::load_optional(f).await, Ok(Some(_))) {
            return false;
        }
    }
    true
}

/// AOSP `incremental::install`: send the database to `pm install-incremental`, stream unsigned
/// files over stdin, then hand the connection to a background `inc-server` child process and
/// return once the Package Manager printed its verdict (the child keeps serving blocks).
async fn incremental_install_with_server(
    client: &HostClient,
    target: &TransportTarget,
    files: &[PathBuf],
    passthrough: &[String],
    silent: bool,
) -> std::result::Result<Option<std::process::Child>, String> {
    // build_database
    let mut signed = Vec::new();
    let mut unsigned = Vec::new();
    for path in files {
        match IncrementalFile::load_optional(path).await.map_err(|e| crate::client::error_text(&e))? {
            Some(f) => signed.push(f),
            None => {
                if requires_v4_signature(path) {
                    let msg = format!("V4 signature missing for '{}'", path.display());
                    if silent {
                        return Err(msg);
                    }
                    eprintln!("{msg}.");
                }
                let size = tokio::fs::metadata(path)
                    .await
                    .map_err(|e| {
                        format!(
                            "Failed to stat input file '{}': {}",
                            path.display(),
                            crate::client::io_reason(&e)
                        )
                    })?
                    .len();
                unsigned.push((path.clone(), size));
            }
        }
    }
    let mut args = vec!["package".to_string(), "install-incremental".to_string()];
    args.extend(passthrough.iter().cloned());
    for (idx, f) in signed.iter().enumerate() {
        let sig = base64::engine::general_purpose::STANDARD
            .encode(f.idsig.signature_bytes_without_tree());
        args.push(format!("{}:{}:{}:{sig}:1", f.name, f.size, idx));
    }
    for (i, (path, size)) in unsigned.iter().enumerate() {
        args.push(format!("{}:{}:{}", basename(&path.to_string_lossy()), size, signed.len() + i));
    }
    let stream = client
        .open_device_service(target, &format!("abb_exec:{}", args.join("\0")))
        .await
        .map_err(|e| format!("Failed to run '{}': {}", args.join(" "), crate::client::error_text(&e)))?;
    let mut stream = stream;
    let mut printed = false;
    for (path, _) in &unsigned {
        if !printed {
            println!("Sending unsigned files...");
            printed = true;
        }
        let mut f = File::open(path).await.map_err(|_| "adb: failed to send unsigned files".to_string())?;
        tokio::io::copy(&mut f, &mut stream)
            .await
            .map_err(|_| "adb: failed to send unsigned files".to_string())?;
    }
    use std::io::Write;
    let _ = std::io::stdout().flush();
    start_inc_server(stream, &signed).await
}

/// Spawn `<self> inc-server <conn fd> <output fd> <signed files…>` (AOSP
/// `start_inc_server_and_stream_signed_files`) and wait for the Package Manager's verdict on the
/// output channel (`wait_for_installation`).
async fn start_inc_server(
    stream: tokio::net::TcpStream,
    signed: &[IncrementalFile],
) -> std::result::Result<Option<std::process::Child>, String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    let std_stream = stream
        .into_std()
        .map_err(|e| format!("adb: failed to fork: {e}"))?;
    let _ = std_stream.set_nonblocking(false);
    let conn: OwnedFd = std_stream.into();
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
        return Err("adb: failed to create socket pair for child to print to parent".into());
    }
    let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let exe = std::env::current_exe().map_err(|_| "adb: failed to fork".to_string())?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("inc-server")
        .arg(conn.as_raw_fd().to_string())
        .arg(wr.as_raw_fd().to_string());
    for f in signed {
        cmd.arg(&f.path);
    }
    cmd.stdin(std::process::Stdio::null());
    let inherit = [conn.as_raw_fd(), wr.as_raw_fd()];
    unsafe {
        cmd.pre_exec(move || {
            for fd in inherit {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                }
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|_| "adb: failed to fork".to_string())?;
    drop(wr);
    drop(conn);
    let verdict = tokio::task::spawn_blocking(move || wait_for_installation(std::fs::File::from(rd)))
        .await
        .map_err(|e| e.to_string())?;
    match verdict {
        Ok(()) => Ok(Some(child)),
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(e)
        }
    }
}

/// AOSP `wait_for_installation`: print the PM output and decide success, returning as soon as
/// the verdict is known (the child keeps serving afterwards).
fn wait_for_installation(mut f: std::fs::File) -> std::result::Result<(), String> {
    use std::io::Read;
    const MAX: usize = 256;
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = [0u8; MAX];
    let verdict = |s: &str| -> Option<bool> {
        if s.contains("Success") {
            return Some(true);
        }
        if let Some(b) = s.find("Failure [")
            && s.rfind(']').is_some_and(|e| e >= b)
        {
            return Some(false);
        }
        None
    };
    loop {
        if verdict(&String::from_utf8_lossy(&out)).is_some() || out.len() >= MAX {
            break;
        }
        match f.read(&mut chunk[..MAX - out.len()]) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&out).into_owned();
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
    use std::io::Write;
    let _ = std::io::stdout().flush();
    match verdict(&text) {
        Some(true) => Ok(()),
        Some(false) => Err("Install failed".into()),
        None if out.len() >= MAX => Err("Output too long".into()),
        None => Err("Failed to parse output".into()),
    }
}

/// `adb inc-server CONNECTION_FD OUTPUT_FD [FILE...]` (AOSP `incremental::serve`): serve the
/// signed files' blocks over the inherited connection, copying device text to OUTPUT_FD.
pub async fn inc_server_main(argv: &[String]) -> std::result::Result<i32, CliExit> {
    use std::os::fd::FromRawFd;
    if argv.len() < 3 {
        return Err(CliExit(
            "usage: adb inc-server CONNECTION_FD OUTPUT_FD [FILE1 FILE2 ...]".into(),
        ));
    }
    let valid = |fd: i32| fd >= 3 && unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1;
    let conn_fd: i32 = argv[1].parse().unwrap_or(0);
    if !valid(conn_fd) {
        return Err(CliExit(format!("Invalid connection_fd number given: {conn_fd}")));
    }
    let out_fd: i32 = argv[2].parse().unwrap_or(0);
    if !valid(out_fd) {
        return Err(CliExit(format!("Invalid output_fd number given: {out_fd}")));
    }
    for fd in [conn_fd, out_fd] {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
    let std_stream = unsafe { std::net::TcpStream::from_raw_fd(conn_fd) };
    let out = std::sync::Arc::new(std::sync::Mutex::new(unsafe { std::fs::File::from_raw_fd(out_fd) }));
    let mut files = Vec::new();
    for f in &argv[3..] {
        match IncrementalFile::load(Path::new(f)).await {
            Ok(x) => files.push(x),
            Err(e) => {
                eprintln!("{}", crate::client::error_text(&e));
                return Ok(1);
            }
        }
    }
    let _ = std_stream.set_nonblocking(true);
    let stream = tokio::net::TcpStream::from_std(std_stream)
        .map_err(|e| CliExit(format!("Invalid connection_fd number given: {conn_fd} ({e})")))?;
    println!("Serving...");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    // AOSP closes stdin/stdout here so the parent's pipeline is released.
    unsafe {
        let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if devnull >= 0 {
            libc::dup2(devnull, 0);
            libc::dup2(devnull, 1);
            libc::close(devnull);
        }
    }
    let (mut rd, mut wr) = stream.into_split();
    let sink_out = out.clone();
    let sink: crate::incremental::TextSink = Box::new(move |b: &[u8]| {
        if let Ok(mut f) = sink_out.lock() {
            let _ = f.write_all(b);
        }
    });
    let res =
        crate::incremental::serve_incremental_blocks_with_text_sink(&mut rd, &mut wr, Vec::new(), &files, true, Some(sink))
            .await;
    // Like AOSP, keep copying device output (e.g. a `Success` that follows SERVING_COMPLETE)
    // to the output fd until the connection closes.
    if res.is_ok() {
        let mut buf = [0u8; 4096];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Ok(mut f) = out.lock() {
                        let _ = f.write_all(&buf[..n]);
                    }
                }
            }
        }
    }
    drop(wr);
    drop(out);
    match res {
        Ok(_) => Ok(0),
        Err(e) => {
            eprintln!("{}", crate::client::error_text(&e));
            Ok(1)
        }
    }
}

/// AOSP `install_multiple_app` (`adb install-multiple`).
pub async fn install_multiple_app(
    client: &HostClient,
    target: &TransportTarget,
    argv: &[String],
) -> std::result::Result<i32, CliExit> {
    let err = |e: HostError| CliExit(crate::client::error_text(&e));
    let (mode, inc, wait, pass) = parse_install_mode(&argv[1..]);
    let (primary, fallback) = calculate_install_mode(client, target, mode, false, inc).await?;
    let best_is_push = !can_stream(client, target).await.map_err(err)?;
    if (primary == Mode::Stream || fallback.unwrap_or(Mode::Push) == Mode::Stream) && best_is_push {
        return Err(CliExit("Attempting to use streaming install on unsupported device".into()));
    }
    let run = async |m: Mode, silent: bool| -> std::result::Result<i32, CliExit> {
        match m {
            Mode::Push | Mode::Stream => install_multiple_app_streamed(client, target, &pass).await,
            Mode::Incremental => {
                Ok(install_app_incremental(client, target, &pass, wait, silent).await)
            }
            Mode::Default => Err(CliExit("invalid install mode".into())),
        }
    };
    let mut res = run(primary, fallback.is_some()).await?;
    if res != 0
        && let Some(fb) = fallback
        && fb != primary
    {
        res = run(fb, false).await?;
    }
    Ok(res)
}

async fn pm_status(
    client: &HostClient,
    target: &TransportTarget,
    args: &[String],
) -> std::result::Result<String, HostError> {
    let mut s = send_command(client, target, args).await?;
    Ok(read_status_line(&mut s).await)
}

/// AOSP `install_multiple_app_streamed`.
async fn install_multiple_app_streamed(
    client: &HostClient,
    target: &TransportTarget,
    argv: &[String],
) -> std::result::Result<i32, CliExit> {
    let err = |e: HostError| CliExit(crate::client::error_text(&e));
    let mut first_apk = None;
    let mut total: u64 = 0;
    for (i, f) in argv.iter().enumerate().rev() {
        if ends_with_ci(f, ".apex") {
            return Err(CliExit("APEX packages are not compatible with install-multiple".into()));
        }
        if [".apk", ".dm", ".sdm", ".fsv_sig", ".idsig"].iter().any(|x| ends_with_ci(f, x)) {
            let m = std::fs::metadata(f).map_err(|e| {
                CliExit(format!("failed to stat \"{f}\": {}", crate::client::io_reason(&e)))
            })?;
            total += m.len();
            first_apk = Some(i);
        } else {
            break;
        }
    }
    let Some(first_apk) = first_apk else {
        return Err(CliExit("need APK file on command line".into()));
    };
    let abb = client.can_use_feature(target, FEATURE_ABB_EXEC).await.map_err(err)?;
    let install_cmd = if abb {
        "package"
    } else if !can_stream(client, target).await.map_err(err)? {
        "exec:pm"
    } else {
        "exec:cmd package"
    }
    .to_string();
    let mut cmd_args = vec![install_cmd.clone(), "install-create".into(), "-S".into(), total.to_string()];
    for a in &argv[..first_apk] {
        cmd_args.push(if abb { a.clone() } else { escape_shell_arg(a) });
    }
    let buf = pm_status(client, target, &cmd_args)
        .await
        .map_err(|e| CliExit(format!("connect error for create: {}", crate::client::error_text(&e))))?;
    let Some(session_id) = session_id_of(&buf) else {
        eprintln!("adb: failed to create session");
        eprint!("{buf}");
        return Ok(1);
    };
    let sid = session_id.to_string();
    let mut success = true;
    for file in &argv[first_apk..] {
        let size = match std::fs::metadata(file) {
            Ok(m) => m.len(),
            Err(e) => {
                eprintln!("adb: failed to stat \"{file}\": {}", crate::client::io_reason(&e));
                success = false;
                break;
            }
        };
        let args = vec![
            install_cmd.clone(),
            "install-write".into(),
            "-S".into(),
            size.to_string(),
            sid.clone(),
            basename(file),
            "-".into(),
        ];
        let stream = match send_command(client, target, &args).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("adb: connect error for write: {}", crate::client::error_text(&e));
                success = false;
                break;
            }
        };
        match stream_file_and_read_status(stream, Path::new(file)).await {
            Ok(st) if st.starts_with("Success") => {}
            Ok(st) => {
                eprintln!("adb: failed to write \"{file}\"");
                eprint!("{st}");
                success = false;
                break;
            }
            Err(e) => {
                eprintln!("adb: failed to write \"{file}\": {}", crate::client::io_reason(&e));
                success = false;
                break;
            }
        }
    }
    let fin = vec![
        install_cmd,
        if success { "install-commit" } else { "install-abandon" }.to_string(),
        sid,
    ];
    let buf = match pm_status(client, target, &fin).await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("adb: connect error for finalize: {}", crate::client::error_text(&e));
            return Ok(1);
        }
    };
    if !success {
        return Ok(1);
    }
    if !buf.starts_with("Success") {
        eprintln!("adb: failed to finalize session");
        eprint!("{buf}");
        return Ok(1);
    }
    print!("{buf}");
    Ok(0)
}

/// AOSP `install_multi_package` (`adb install-multi-package`): one child session per package
/// argument (`a.apk:b.apk` = splits of one package); `.apex` packages make every session
/// `--staged` and their own child sessions `--apex`; `--staged-ready-timeout` is forwarded to
/// `install-commit`.
pub async fn install_multi_package_app(
    client: &HostClient,
    target: &TransportTarget,
    argv: &[String],
) -> std::result::Result<i32, CliExit> {
    let err = |e: HostError| CliExit(crate::client::error_text(&e));
    let mut apex_found = false;
    let mut first_package = None;
    for (i, f) in argv.iter().enumerate().rev() {
        if ends_with_ci(f, ".apk") || ends_with_ci(f, ".apex") {
            first_package = Some(i);
            if ends_with_ci(f, ".apex") {
                apex_found = true;
            }
        } else {
            break;
        }
    }
    let Some(first_package) = first_package.filter(|&i| i >= 1) else {
        return Err(CliExit("need APK or APEX files on command line".into()));
    };
    if !can_stream(client, target).await.map_err(err)? {
        eprintln!("adb: multi-package install is not supported on this device");
        return Ok(1);
    }
    let abb = client.can_use_feature(target, FEATURE_ABB_EXEC).await.map_err(err)?;
    let install_cmd = if abb { "package" } else { "exec:cmd package" }.to_string();
    let pass: Vec<String> = argv[1..first_package]
        .iter()
        .map(|a| if abb { a.clone() } else { escape_shell_arg(a) })
        .collect();

    let mut parent_args = vec![install_cmd.clone(), "install-create".into(), "--multi-package".into()];
    parent_args.extend(pass.iter().cloned());
    if apex_found {
        parent_args.push("--staged".into());
    }
    let buf = match pm_status(client, target, &parent_args).await {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "adb: connect error for create multi-package: {}",
                crate::client::error_text(&e)
            );
            return Ok(1);
        }
    };
    let Some(parent_id) = session_id_of(&buf) else {
        eprintln!("adb: failed to create multi-package session");
        eprint!("{buf}");
        return Ok(1);
    };
    println!("Created parent session ID {parent_id}.");

    let mut individual = vec![install_cmd.clone(), "install-create".into()];
    individual.extend(pass.iter().cloned());
    if apex_found {
        individual.push("--staged".into());
    }
    let mut individual_apex = individual.clone();
    individual_apex.push("--apex".into());
    let mut add_session = vec![install_cmd.clone(), "install-add-session".into(), parent_id.to_string()];
    let mut session_ids: Vec<i64> = Vec::new();

    let ok: bool = 'run: {
        for (i, file) in argv.iter().enumerate().skip(first_package) {
            let create = if ends_with_ci(file, ".apex") { &individual_apex } else { &individual };
            let buf = match pm_status(client, target, create).await {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("adb: connect error for create: {}", crate::client::error_text(&e));
                    break 'run false;
                }
            };
            let Some(sid) = session_id_of(&buf) else {
                eprintln!("adb: failed to create multi-package session");
                eprint!("{buf}");
                break 'run false;
            };
            println!("Created child session ID {sid}.");
            session_ids.push(sid);
            for split in file.split(':') {
                let size = match std::fs::metadata(split) {
                    Ok(m) => m.len(),
                    Err(e) => {
                        eprintln!("adb: failed to stat {split}: {}", crate::client::io_reason(&e));
                        break 'run false;
                    }
                };
                let args = vec![
                    install_cmd.clone(),
                    "install-write".into(),
                    "-S".into(),
                    size.to_string(),
                    sid.to_string(),
                    format!("{i}_{}", basename(split)),
                    "-".into(),
                ];
                let stream = match send_command(client, target, &args).await {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("adb: connect error for write: {}", crate::client::error_text(&e));
                        break 'run false;
                    }
                };
                match stream_file_and_read_status(stream, Path::new(split)).await {
                    Ok(st) if st.starts_with("Success") => {}
                    Ok(st) => {
                        eprintln!("adb: failed to write {split}");
                        eprint!("{st}");
                        break 'run false;
                    }
                    Err(e) => {
                        eprintln!("adb: failed to write {split}: {}", crate::client::io_reason(&e));
                        break 'run false;
                    }
                }
            }
            add_session.push(sid.to_string());
        }
        let buf = match pm_status(client, target, &add_session).await {
            Ok(b) => b,
            Err(e) => {
                eprintln!(
                    "adb: connect error for install-add-session: {}",
                    crate::client::error_text(&e)
                );
                break 'run false;
            }
        };
        if !buf.starts_with("Success") {
            eprintln!("adb: failed to link sessions ({})", add_session.join(" "));
            eprint!("{buf}");
            break 'run false;
        }
        true
    };

    let fin = if ok {
        let mut v = vec![install_cmd.clone(), "install-commit".into()];
        let mut i = 1;
        while i + 1 < first_package {
            if argv[i] == "--staged-ready-timeout" {
                v.push(argv[i].clone());
                v.push(argv[i + 1].clone());
                i += 1;
            }
            i += 1;
        }
        v.push(parent_id.to_string());
        v
    } else {
        vec![install_cmd.clone(), "install-abandon".into(), parent_id.to_string()]
    };
    let buf = match pm_status(client, target, &fin).await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("adb: connect error for finalize: {}", crate::client::error_text(&e));
            return Ok(1);
        }
    };
    if buf.starts_with("Success") {
        print!("{buf}");
        if ok {
            return Ok(0);
        }
    } else {
        eprintln!("adb: failed to finalize session");
        eprint!("{buf}");
    }
    session_ids.push(parent_id);
    for sid in session_ids {
        eprintln!("Attempting to abandon session ID {sid}");
        let args = vec![install_cmd.clone(), "install-abandon".into(), sid.to_string()];
        if let Err(e) = pm_status(client, target, &args).await {
            eprintln!("adb: connect error for finalize: {}", crate::client::error_text(&e));
        }
    }
    Ok(1)
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn install_mode_flags_use_aosp_prefix_matching() {
        let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (m, inc, wait, pass) = parse_install_mode(&v(&["install", "--incr", "-r", "a.apk"]));
        assert_eq!((m, inc, wait), (Mode::Default, CmdlineOption::Enable, false));
        assert_eq!(pass, v(&["install", "-r", "a.apk"]));
        let (_, inc, _, _) = parse_install_mode(&v(&["--no-incr"]));
        assert_eq!(inc, CmdlineOption::Disable);
        let (_, inc, _, pass) = parse_install_mode(&v(&["--inc"]));
        assert_eq!(inc, CmdlineOption::None, "--inc is too short to be a prefix");
        assert_eq!(pass, v(&["--inc"]));
        let (m, _, wait, _) = parse_install_mode(&v(&["--no-streaming", "--wait"]));
        assert_eq!((m, wait), (Mode::Push, true));
        let (fast, pass) = parse_fast_deploy_mode(v(&["--fastdeploy", "--force-agent", "x.apk"]));
        assert!(fast);
        assert_eq!(pass, v(&["x.apk"]));
    }

    #[test]
    fn session_id_parsing_matches_aosp() {
        assert_eq!(session_id_of("Success: created install session [1234]\n"), Some(1234));
        assert_eq!(session_id_of("Failure [x]"), None);
        assert_eq!(session_id_of("Success"), None);
    }

    #[test]
    fn parse_bool_matches_android_base() {
        assert_eq!(parse_bool("0"), Some(false));
        assert_eq!(parse_bool("false"), Some(false));
        assert_eq!(parse_bool("null\n"), None);
        assert_eq!(parse_bool("1"), Some(true));
    }
}
