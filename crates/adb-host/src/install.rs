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
