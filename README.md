# `radb`, `adbd`, & `minadbd` — 100% Pure-Rust AOSP-Compatible ADB Stack

A modular, **zero-C-dependency** Rust workspace reimplementing the full upstream AOSP Android Debug Bridge stack:
- **`radb`** (`crates/adb-host`): drop-in compatible host CLI and TCP `5037` smartsocket server (protocol v41, full Android Studio & official `adb` interoperability — supports `adb` symlink/alias drop-in replacement).
- **`adbd`** (`crates/adbd`): full device daemon supporting USB FunctionFS v2, TCP/IP (or USB-only when `service.adb.tcp.port` is unset), Android 11+ wireless mTLS (`STLS`, TLS 1.3-only) + SPAKE2 pairing, interactive Unix PTY shells, streaming Sync v1/v2, `abb`/`abb_exec`, Android 11+ `SOCK_SEQPACKET` `@jdwp-control` (`SCM_RIGHTS` + `SO_PEERCRED`) & live `track-app` protobuf, `SOCK_SEQPACKET` Android `adbd_auth`, and single-threaded pre-runtime `AID_SHELL`/capability/SELinux privilege dropping.
- **`minadbd`** (`crates/adbd/src/bin/minadbd.rs`): minimal Recovery sideload & rescue daemon (`--sideload`, `--rescue`, `--sideload_auto_reboot`, `--socket_fd`) with a **pure-Rust Linux `/dev/fuse`** read-only FUSE filesystem (`/sideload/package.zip`) and AOSP 8-byte binary `COMD`/`STAT` Recovery IPC (with automatic file/pipe fallback in unprivileged environments).

> **Zero C / Zero NDK Build Policy**: All TLS (`rustls-rustcrypto`), X.509 signing (`rcgen` + `rsa`), SPAKE2-Ed25519 + AES-128-GCM, and compression (`mzstd`, `lz4_flex`, `brotli`) are 100% pure Rust (`cargo tree -i cc` is empty). Standalone static cross-builds (`aarch64-unknown-linux-musl`) and Android targets (`aarch64-linux-android` / `x86_64-linux-android`) build cleanly without an Android NDK.

---

## Workspace Architecture

```
/workspace/adbd
├── Cargo.toml
└── crates/
    ├── adb-proto/        # Wire framing (CNXN/AUTH/OPEN/OKAY/WRTE/CLSE/STLS), AOSP RSA pubkey/auth,
    │                     # pure-Rust X.509 & rustls-rustcrypto mTLS, BoringSSL-compatible SPAKE2-Ed25519,
    │                     # unified 3-Tier strict-FIFO TxScheduler, shell_v2/PTY parser, O(1)-RAM streaming
    │                     # Zstd/LZ4/Brotli codecs, and AOSP protobuf schemas (Devices, AdbServerStatus, AppProcesses).
    │
    ├── adb-transport/    # Full-duplex transports: Async USB host (nusb 0.2), Linux USB FunctionFS (ep1/ep2),
    │                     # TCP/IP (TCP_NODELAY + writev), and dual client/server mTLS (tokio-rustls).
    │
    ├── adb-host/ (`radb`) # Drop-in 5037 server + full CLI: interactive TTY shell (termios + SIGWINCH),
    │                     # forward/reverse (tcp/localabstract/localreserved/localfilesystem),
    │                     # recursive streaming push/pull/--sync/-a/sync, install/install-multiple/
    │                     # install-multi-package/Incremental Install v4 (.idsig + LZ4 block server),
    │                     # backup/restore, wireless pair/mDNS, emulator scanner/emu, and self-contained `bench`.
    │
    └── adbd/ (`adbd`, `minadbd`)
                          # Device daemon & Recovery sideload daemon: USB FunctionFS v2 (FS/HS/SS/WINUSB),
                          # Unix PTY + TIOCSWINSZ + killpg, localabstract/localreserved/vsock/dev endpoints,
                          # O(1)-RAM streaming Sync v1/v2 (S_IFLNK, DRY_RUN, atomic rename), ABB + incfs verifier,
                          # JDWP SCM_RIGHTS + EOF auto-unregister, track-app protobuf, adbd_auth (/dev/socket/adbd),
                          # pure-Rust Android OS privilege drop/SELinux, and pure-Rust /dev/fuse minadbd.
```

---

## Key Capabilities & Security Guarantees

1. **Android 11+ Wireless Security Stack (Verified against Official BoringSSL `/usr/bin/adb`)**
   - Full BoringSSL-compatible **TLS 1.3 + `SSL_export_keying_material("adb-label\0", 64)` + SPAKE2-Ed25519 + HKDF-SHA256 + AES-128-GCM** wireless pairing (`radb pair`, `adbd --pair-port --pair-pin-file --pair-keys-file --tls`).
   - Hardened pure-Rust `CryptoProvider` (RFC-compliant `2^23` AES-GCM confidentiality limit, X25519 low-order/contributory rejection), blinded RSA signing, proof-of-possession `AUTH_RSAPUBLICKEY`, and fail-closed non-loopback / `--tls` / `--pair-port` authentication policy.
   - Serialized 5-attempt PIN lockout (junk/stalled connections cannot DoS-lock the PIN), single-use PIN consumption, and atomic `0600` `adb_keys` persistence.
   - TLS 1.3-only `STLS` with in-handshake client certificate authorization, optional SHA-256 pinning, and strict `require_tls` downgrade prevention.
   - mDNS discovery & advertising (`_adb-tls-connect._tcp`, `_adb-tls-pairing._tcp`, `_adb._tcp`) with `ADB_MDNS_AUTO_CONNECT` and `ADB_MDNS=0`.

2. **High-Throughput Multiplexing & Strict Per-Stream FIFO**
   - `delayed_ack` sliding window flow control + unified 3-tier priority scheduler (Control > Interactive `<= 4 KiB` > Fair-Queued Bulk) with strict per-stream FIFO ordering guaranteed under interactive bursts.

3. **Interactive PTY Shell & Full Socket Endpoints**
   - Full Unix PTY (`/dev/ptmx`, `setsid`, `TIOCSCTTY`, `TIOCSWINSZ`) + host raw `termios` + `SIGWINCH` resize + `CloseStdin` + `~.` escape + `killpg` orphan reaping on `CLSE`.
   - Full forward/reverse endpoints: `tcp:<port>[:<host>]`, `localabstract:<name>`, `localreserved:<name>`, `localfilesystem:<path>`, `vsock:<cid>:<port>`, `dev:<path>`, `dev-raw:<path>`.
   - Android 17 parity: the device rejects local-CID vsock peers (`--allow-local-vsock` for local testing) and only allows vsock port 5555 for CIDs other than 2. See `docs/aosp17_port.md` (backward-compatibility notes).

4. **O(1)-RAM Streaming Sync v1/v2 & Incremental Install v4**
   - Pure-Rust streaming **Zstandard (`mzstd`)**, **LZ4 (`lz4_flex`)**, and **Brotli (`brotli`)** across `SND2`/`RCV2` with decompression-bomb protection, atomic `O_CREAT|O_EXCL|O_NOFOLLOW` temp files, symlink preservation (`S_IFLNK`), `DRY_RUN`, recursive directories, `--sync`, `-a`, and `radb sync`.
   - Full APK installation pipeline (`install`, `install-multiple`, `install-multi-package`, `uninstall`) plus **Incremental Install v4** (`.idsig` v2 Merkle tree parser & 4 KiB LZ4/raw block server over `abb_exec`).

5. **Non-AOSP Extensions Strictly Opt-In**
   - The non-standard `http-proxy:` ADB service is **disabled by default** and requires explicit `--enable-http-proxy` opt-in; enforces post-DNS SSRF validation blocking loopback, RFC 1918, link-local/cloud metadata, IPv4-mapped IPv6, and ULA/AWS IMDSv2.

---

## Build & Cross-Compilation (Zero NDK / Zero C Dependencies)

```bash
# Verify zero C/cc dependencies in the build graph
cargo tree -i cc   # prints nothing

# Build host + device + recovery binaries
cargo build --release --workspace

# Standalone static aarch64 Linux/Android binary (NO Android NDK required!)
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl -p adbd --bins

# The static musl adbd detects Android at RUNTIME (property area, init) and behaves exactly like a
# Bionic build when launched by init (privilege drop, adbd_auth, FFS, logd logging, ...).

# Bionic-linked (dynamic, /system/bin/linker64) aarch64 Android binaries WITHOUT the NDK:
# Bionic libs are pulled from a connected device, crt/_Unwind stubs come from tools/bionic/*.c
# (host gcc), Rust's bundled rust-lld links (panic=abort).
tools/bionic/build.sh -s <device-serial>

# Real USB FunctionFS end-to-end test (isolated QEMU VM, dummy_hcd; adb + radb, incl. sideload)
tools/usb-e2e/run.sh

# Android target compile verification
cargo check --target aarch64-linux-android -p adbd --bins
cargo check --target x86_64-linux-android -p adbd --bins

# Full clippy & workspace test suite (including official /usr/bin/adb 4-way cross-matrix)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## Quick Usage Guide

```bash
# Start host 5037 server (auto-starts on demand for localhost CLI commands; also supports `nodaemon server` & `fork-server server --reply-fd`)
./target/release/radb -P 5037 nodaemon server

# Drop-in `adb` compatibility (symlink `radb` -> `adb` on PATH; supports -s/-t/-d/-e/-H/-P/-L/--one-device, ADB_SERVER_SOCKET, ADB_VENDOR_KEYS, ADB_TRACE)
./target/release/radb devices -l
./target/release/radb wait-for-device shell getprop ro.build.version.release
./target/release/radb shell -t                    # interactive PTY shell
./target/release/radb exec-out screencap -p > screen.png
./target/release/radb push --sync -z zstd ./dir /data/local/tmp/
./target/release/radb pull -a -z brotli /data/local/tmp/dir ./out
./target/release/radb install --incremental app.apk
./target/release/radb pair 192.168.1.50:37123 482910
./target/release/radb mdns services
./target/release/radb forward tcp:8080 localabstract:scrcpy
./target/release/radb backup -f backup.ab -apk com.example.app
./target/release/radb sideload ota_update.zip
./target/release/radb rescue getprop              # Recovery Rescue Mode (getprop/install/wipe)

# Device daemon (`adbd`, binds 127.0.0.1:5555 by default; non-loopback refuses to start without auth unless `--insecure-no-auth`)
# Under Android `init` (`--root_seclabel=u:r:su:s0`), drops to `AID_SHELL` single-threaded before Tokio init and runs USB-only unless `service.adb.tcp.port` > 0.
./target/release/adbd -a 0.0.0.0 -p 5555 --tls --auth-keys /data/misc/adb/adb_keys \
  --pair-port 37123 --pair-pin-file /run/adb.pin --pair-keys-file /data/misc/adb/adb_keys --mdns
# Opt-in non-standard HTTP proxy service:
./target/release/adbd -p 5555 --enable-http-proxy

# Recovery sideload & rescue daemon (`minadbd`)
./target/release/minadbd --sideload --usb-ffs /dev/usb-ffs/adb --mount-point /sideload --socket_fd 4
./target/release/minadbd --rescue --usb-ffs /dev/usb-ffs/adb --socket_fd 4

# Self-contained performance benchmark (spins up in-process mock ADB stack automatically)
./target/release/radb bench --mock --latency-count 200 latency
./target/release/radb bench --mock all
```

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). This project reimplements AOSP adb, which is also Apache-2.0 (© The Android Open Source Project).
