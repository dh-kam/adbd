# Adversarial Review v3 (2026-11-29) — Phase 8 checklist

4 reviewers: P = adb-proto/adb-transport, H = adb-host, D = adbd core, A = adbd Android integration.
Duplicates merged. `[x]` = fixed & verified.

## Step 1 — Security / blocking
- [x] S1 (D1/A7) adbd_auth: one prompt at a time; stale prompts removed on timeout/disconnect; OK/NO applied only to the live prompt
- [x] S2 (P1/A1) `FUNCTIONFS_ENDPOINT_DESC` = 0x8009_6782 with 9-byte buffer
- [x] S3 (A3) Android runtime detection in the zero-NDK musl build (init detection, property read without Bionic, all `cfg(target_os="android")` behavior gates)
- [x] S4 (A2) set `sys.usb.ffs.ready=1` after FFS descriptors/strings are written (adbd + minadbd)
- [x] S5 (D3/A17) re-read adb_keys files on every auth; "allow once" approvals not persisted beyond the connection

## Step 2 — Android link build / init E2E
- [x] B1 build & run musl adbd under redroid init (replace stock adbd), official adb over TCP

## Step 3 — USB session lifecycle
- [x] U1 (D2) session teardown always runs (no abort without cleanup)
- [x] U2 (A4) restart USB session after it ends
- [x] U3 (A5) handle CNXN mid-session (reset connection)
- [x] U4 (A6/D12) SUSPEND/RESUME do not tear down
- [x] U5 (P2/A10) FFS reader/writer cancellation without blocking Drop
- [x] U6 (A14) ep0 SETUP ack via real syscalls
- [x] U7 (A16) minadbd USB survives host reset
- [x] U8 (A15) rescue install waits for STAT after FUSE exit

## Step 4 — Daemon correctness / AOSP parity
- [x] D4 reverse: register stream before handing OKAY (early WRTE race)
- [x] D5 no fake success for remount/verity/property on real devices
- [x] D6 sync: blocking fs I/O off the runtime; no per-file fsync
- [x] D7 sync: AOSP replace semantics (unlink symlink/regular, write into existing special files, /proc,/sys), tmp cleanup
- [x] D8 `tcp:` endpoint loopback-only (AOSP)
- [x] D9 `exec:` stderr → stdout socket
- [x] D10 reboot keeps stream open; reboot sideload writes BCB properly
- [x] D11 (P4) shell service parser ignores unknown args, accepts empty TERM=
- [x] D13 (P8) control queue full → no silent drop
- [x] D14 AUTH: keep issuing tokens (no 8-signature cutoff)
- [x] D15 mTLS key check not failing on lock contention
- [x] D16 PTY write failure doesn't lose exit code
- [x] D17 shell env (login shell argv0, TERM default, USER/LOGNAME/SHELL)
- [x] D18 sync paths: allow `..`, LIST includes `.`/`..`
- [x] D19 reverse reply strings match AOSP
- [x] D20 simulations only with `--mock-android-services` and never on Android (shipped binary checked by `aosp_parity.rs`)
- [x] A8 `--device_banner` accepted; banner state in CNXN
- [x] A9 supplementary groups match AOSP (AID_UHID 3011, NET_BT_ADMIN, NET_BT, SDCARD_RW)
- [x] A11 `persist.adb.tls_server.enable` wireless debugging watcher
- [x] A12 root_seclabel failure → set service.adb.root=0 then abort
- [x] A13 TCP 5555 fallback when no USB FFS
- [x] A18 clear inheritable caps
- [x] A19 adb_keys only /adb_keys + /data/misc/adb/adb_keys
- [x] A20 bool property parsing like GetBoolProperty
- [x] A21 no build.prop fallback for runtime props
- [x] A22 auth policy: ro.adb.secure semantics like AOSP

## Step 5 — Proto / host parity
- [x] P3 adbkey not overwritten on load failure (only when missing)
- [x] P5 pubkey decode: ignore n0inv/rr like AOSP
- [x] P6 enforce negotiated max_payload on read
- [x] P7 TLS client-cert hints (server CA names / client key selection)
- [x] P9 removed stream can't resurrect / send after CLSE
- [x] P10 host feature list (devicetracker_proto_format, track_mdns; drop push_sync if non-AOSP)
- [x] P11 smart-socket requests as raw bytes (non-UTF-8)
- [x] H1 mDNS auto-connect defaults (TLS only, paired only, exclude emulator)
- [x] H2 push follows top-level symlinks
- [x] H3 emulator attach timeout vs auth grace; orphan sessions
- [x] H4 `--version` only as top-level option
- [x] H5 logcat argument escaping
- [x] H6 error message prefixes / forward error strings
- [x] H7 pull recurses into symlinked dirs
- [x] H8 push/pull skip special files with warning
- [x] H9 root/unroot wait-for-disconnect + exit codes
- [x] H10 install passes unknown pm options through
- [x] H11 bugreport `bugreportz -v`/`-p` + pull fallback
- [x] H12 shell `-t`/`-tt` semantics
- [x] H13 transport selection skips no-perm, specific ambiguity messages
- [x] H14 connect/pair exit codes; disconnect FAIL framing
- [x] H15 emulator scanning like upstream
- [x] H16 delayed_ack opt-in (ADB_BURST_MODE)
- [x] H17 push/pull summary text
- [x] H18 trailing blank line in devices / forward --list
- [x] H19 list-forward covers all devices; `killforward-all` is transport-scoped exactly like official adb 34 (pinned by `crates/adbd/tests/aosp_parity.rs`)
- [x] H20 stale forwards on re-attach
- [x] H21 usage error exit 1; reboot-bootloader, longcat, --exit-on-write-error
- [x] H22 "Performing Streamed Install"; OPEN reject / error texts; `host:features` = host∩device like official adb 34 (pinned by `aosp_parity.rs`)

## Phase 8 verification (2026-11-29)

- `cargo clippy --workspace --all-targets -D warnings`: clean; Android aarch64/x86_64 cross clippy: clean
- `cargo test --workspace`: 151/151 (new: prompt serialization + stale-prompt attack, key-file re-read,
  TLS CA-hint vendor-key selection, USB link CNXN reset, scheduler tombstone / control overflow,
  sysprop area reader, fs_config, known_hosts)
- `cargo tree -i cc`: empty; static musl `adbd` / `minadbd` build with 0 warnings
- redroid 15 (init-managed, musl adbd bind-mounted over the apex adbd):
  - all 580 system properties read identically to `getprop` (pure-Rust `/dev/__properties__` reader)
  - privileges / groups / caps / umask identical to stock adbd; TCP 5555 fallback (no FFS); logcat logging
  - behaviour probes (features, reverse, shell/env/PTY/login shell, exec-out, root/unroot via init restart,
    sync modes/symlinks/FIFO/`..`/mkdir/mtime/LIST, /proc push error text) identical to stock adbd except
    random ports / fds / timestamps
  - official adb vs radb CLI probe (connect, errors, forward, shell -t/-tt, install pm passthrough, push/pull
    summaries, root/unroot, unknown command, version) identical except logcat content and version identity
  - performance: 100 small files push 0.024 s / pull 0.030 s (official adb: 0.042 / 0.068);
    64 MiB push 437 MB/s, pull 250 MB/s, byte-identical; `radb bugreport` (bugreportz -p + pull) OK

## Phase 8b — real USB FunctionFS E2E + NDK-free Bionic link (2026-11-29)

`tools/usb-e2e/run.sh` boots an isolated QEMU VM (Ubuntu 6.8 kernel + out-of-tree `dummy_hcd`), runs
the Rust adbd / minadbd as a configfs FunctionFS gadget and drives it over real USB from official
adb (libusb) and radb (nusb): shell / exit codes / stderr, push+pull integrity (64 KiB, 1 MiB, 16 MiB),
host-server restart on the same ENABLE (mid-session CNXN reset), cable pull with a running shell
(process cleaned up) + re-plug (`wait-for-usb-device`), and recovery `adb sideload` through the
pure-Rust FUSE `package.zip`. Result: **PASS adb full / adb sideload / radb full / radb sideload**.

Bugs found by the E2E run and fixed:
- Bulk IN sent a ZLP after max-packet-aligned payloads (activated by the S2 ioctl fix): libusb hosts
  consumed it as the next header and dropped the device during `adb pull`. AOSP never sends one.
- radb's USB host path panicked ("Awaiting blocking syscall without an async runtime"): `nusb` lacked
  its `tokio` feature, so radb could never use USB devices.
- MS OS descriptor `bcdVersion` was 0x0001 (kernel: "must be 0x0100").
- radb server generated `adbkey` before binding 5037, so `start-server` timed out on a fresh HOME on
  slow machines; the socket is now bound first.

Bionic: `tools/bionic/build.sh` links dynamic `/system/bin/linker64` aarch64 binaries WITHOUT the NDK
(device Bionic libs as link stubs, crt + `_Unwind` stubs from `tools/bionic/*.c`, rust-lld,
panic=abort). The Bionic adbd ran as the init-managed adbd on redroid 15 with probe results identical
to stock adbd (same uid/groups/caps; properties via `__system_property_get`).

### Bionic binary on a device (2026-11-29)
`tools/bionic/build.sh` output deployed as redroid 15's init-managed adbd: `service.adb.root` 0/1
→ uid 2000/0, linker64-mapped; behaviour probes identical to stock; official adb and radb: 64 MiB
push/pull byte-identical, 100-file tree push/pull identical, streamed install, `abb`, `exec-out
screencap`; official-adb vs radb CLI probe identical except logcat content / version identity.
radb now exits 0 silently on a closed stdout (`| head`), like official adb.

## Evidence per item

Legend: **U** unit test · **I** integration test (`cargo test`) · **R** redroid 15 (init-managed Rust adbd,
compared with stock adbd / official adb) · **V** QEMU USB/vsock/mDNS E2E (`tools/usb-e2e/run.sh`).

| Item | Evidence |
|---|---|
| S1 prompt serialization / stale prompt | U `abandoned_prompts_never_steal_approval`, `one_prompt_at_a_time_and_no_key_persistence` |
| S2 FFS ioctl | compiled against `<linux/usb/functionfs.h>` (0x80096782); V push/pull 64 KiB–16 MiB |
| S3 runtime Android detection | R init-managed musl + Bionic adbd: uid/groups/caps/umask = stock; 580/580 properties = getprop |
| S4 `sys.usb.ffs.ready` | V (gadget binds after descriptors; set via property service on device) |
| S5 / A17 / A19 key files re-read, allow-once | I `test_auth_key_files_reread_on_every_auth`; R adb_keys-based mTLS (A11) |
| B1 | R probes (`probe.sh`, `probe2.sh`) identical to stock |
| U1–U5 USB lifecycle | U `usb_link_resets_sessions_on_cnxn_and_survives_them`; V server restart (CNXN reset), cable pull kills shell, re-plug + `wait-for-usb-device` (adb + radb) |
| U6 SETUP ack | V enumeration/configuration with control traffic |
| U7 / U8 minadbd | V `adb sideload` / `radb sideload` through FUSE (byte-identical, rc 0) |
| D4–D19 daemon parity | R probes vs stock (reverse list/rebind/serial, exec-out stderr merge, TERM=, root/unroot via init, remount text, sync modes/symlink/FIFO/`..`/mkdir 0775/mtime/LIST `.`, /proc error text, shell env, login shell, umask); U `parse_tcp_dest` (D8); U scheduler (D13, P9); I updated sync/reboot tests |
| D20 simulations | I `adbd_binary_does_not_fabricate_service_output` (shipped binary, no flag) |
| A8 `--device_banner` | CLI accepted; banner field in CNXN (I handshake tests) |
| A9 / A18 groups, caps | R `/proc/<pid>/status` = stock (Groups incl. 3011; CapInh 0; CapBnd per ro.debuggable) |
| A11 wireless debugging | R `persist.adb.tls_server.enable=1` → TLS server, `service.adb.tls.port` published (as stock), official adb mTLS connect + shell; `=0` → port cleared & closed |
| A12 root_seclabel failure | U `setcon_failure_resets_service_adb_root_before_failing` (failure path executed: `service.adb.root=0` written before abort); not reproducible on redroid (SELinux disabled → setcon is a no-op) |
| A13 TCP fallback / IPv6 / vsock | R `[::]:5555` dual-stack when no FFS; V `radb connect vsock:1:<port>` shell + 1 MiB integrity |
| A20–A22 property semantics / auth policy | R auth off on userdebug + `ro.adb.secure=0` (as stock); U bool parsing |
| P3, P5, P6, P10, P11 | U auth/scheduler/packet tests; I non-UTF-8 shell bytes (`e9 ff` round trip) |
| P7 TLS CA hints | I `test_tls_ca_hints_select_vendor_key` |
| H1 mDNS | V pair → `adb_known_hosts.pb` → mDNS `_adb-tls-connect` auto-connect + shell |
| H2–H8, H12–H14, H17, H18, H21 CLI parity | R `probe_cli.sh` official adb vs radb identical (except logcat lines / version identity) |
| H9 root/unroot wait | R `radb root && radb shell` (reconnector + wait-for-disconnect) |
| H10 / H22 install | R `radb install -i … --install-reason 4` → Success, "Performing Streamed Install" |
| H11 bugreport | R `radb bugreport` → bugreportz -p progress + zip pulled |
| H15 emulator scan | V in-range port found as `emulator-5556`, out-of-range 5591 ignored, restart re-attached by retry |
| H16 delayed_ack opt-in | `ADB_BURST_MODE` gate (R throughput runs with/without) |
| H19 / H22 forward/features | I `list_forward_is_global_but_killforward_all_needs_one_transport`, `host_features_is_the_host_device_intersection` (official adb 34 behaviour) |
| H20 stale forwards | I `reattached_transport_drops_stale_forwards` (port freed after re-attach) |

### Additional defects found while producing the evidence (all fixed)
- adbd never listened on vsock (AOSP does): implemented (`adb_transport::vsock`, `--vsock`, automatic under init); radb `connect vsock:<cid>:<port>`.
- Pairing GUID (`<instance>-guid`) differed from the mDNS instance → paired hosts never auto-connected; AOSP uses one GUID (`persist.adb.wifi.guid` on devices).
- adbd sent a `TP<port>` framework message that Android 15's AdbDebuggingManager rejects ("Wrong message: TP"); the port is now published via `service.adb.tls.port` like stock adbd.
- Bulk-IN ZLP, nusb `tokio` feature, MS OS `bcdVersion`, radb bind-before-keygen, radb EPIPE handling (see above).

## Real device (Galaxy Note 8 SM-N950N, Android 9, user build) via USB/IP (2026-11-29)

The phone was plugged into another host and exported to the build server with in-kernel USB/IP
(`usbipd` + `usbip attach`, over Tailscale), so it appeared as a local USB device.

- **radb USB host path (nusb) on real hardware:** device listed `usb:3-1`, shell, exit code 7,
  stderr separation, stdin pipe, 64 MiB push/pull byte-identical, 100-file tree identical.
  Same link, official adb for reference: 64 MiB 14.1/13.6 MB/s vs radb 14.6/15.0 MB/s;
  100-file pull 4.45 s vs radb 0.41 s.
- **Rust adbd on the device** (static musl, started as `shell`, loopback port, `--auth-keys`,
  reached through `adb forward`): pure-Rust property reader works on Android 9; `probe.sh` /
  `probe2.sh` vs the device's stock adbd show only AOSP-version differences (Android 9 adbd
  advertises fewer features, lists reverses as `(reverse) …`, does not echo fixed reverse ports)
  and the expected SELinux-domain difference (we run as `u:r:shell`, not `u:r:adbd`).
- Init-managed replacement is impossible on a user build (no root); it is covered on redroid.

Bugs found on the real device and fixed:
- **Shell exit code lost** when the host closed stdin immediately (`adb shell cmd </dev/null`):
  the stdin pump (stream reader) was dropped right after the child exited, so a late
  `CloseStdin` WRTE tore the stream down before the Exit frame (rc 0 / radb 255). Readers now
  stay alive until Exit+CLSE are queued, and input for a stream whose service stopped reading is
  discarded with an OKAY instead of closing the stream. 20/20 runs return the right code.
- **Manually started adbd mistaken for init's adbd:** an orphaned daemon (ppid 1) and `adb shell`
  children inherit `ANDROID_SOCKET_adbd`; detection now requires that fd to be the SEQPACKET
  socket bound at `/dev/socket/adbd` (verified: init-managed on redroid, manual on the phone).
- **`adb root` on a manually started adbd of a user build** now follows `ro.debuggable`
  ("adbd cannot run as root in production builds", like stock).
- **Shell environment on pre-Android-10 devices** (SDK < 29): `SHELL=/system/bin/sh` and no
  login-shell argv0, as observed on the Android 9 stock adbd (Android 15 behaviour unchanged).
- Reverse bind errors use strerror text (no Rust "(os error N)" suffix).
