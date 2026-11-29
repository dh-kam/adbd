# Android 17 (AOSP `android-17.0.0_r1`) port

Upstream: `platform/packages/modules/adb` plus `frameworks/native/libs/adbd_auth` and
`frameworks/base/services/core/java/com/android/server/adb`.

| | commit | date |
|---|---|---|
| Baseline this project was written against | public `main` @ `1cf2f017` ("Send TLS Server port to framework over adb_auth") | 2025-03-25 |
| Target | tag `android-17.0.0_r1` @ `9084198a` | 2026-03-25 |

AOSP stopped updating the public `main` after 2025-03-25. `origin/main` is the merge base of
`android-17.0.0_r1`, and the diff between the two is 146 non-merge commits. Of those, everything in
`client/adbmdns/` (Google's Rust mDNS stack), the openscreen/Bonjour backends and Windows/macOS
code, plus logging-only, `serial`→`name` rename and test-only changes, has no counterpart here.
This project already uses its own pure-Rust mDNS (`mdns-sd`).

## Ported

### adbd (device)

| Upstream | Change here |
|---|---|
| `a889d563`, `0882a978` restrict vsock local CID | `VsockListener::accept` returns peer/local CID (`getsockname`); `serve_vsock` rejects local peers (`VsockPeer::is_local`). Hidden `--allow-local-vsock` is for tests only. |
| `14ca0fe6`/`8bdbe065` vsock port 5555 only | `endpoints::check_adb_vsock_cid_port`: outgoing vsock connections only to port 5555 unless CID 2 (host). Same error text. |
| `9547a3f7`, `fa1e351f`, `46184d77` adbd_auth v2 wifi lifecycle | Handles `W1`/`W0` from the framework (`subscribe_wifi_lifecycle`). |
| `11840a2a`, `d97e0424` register services with framework | `RS<u8 len><instance><u8 len><type><u16 LE port>` / `US...` (`register_service` / `unregister_service`). |
| `adbd_auth.h` `AdbTransportType` (incl. Vsock) | `WE`/`WF` now send the transport-type byte (`WE\x01<key>`). **This was also a baseline bug**: without the byte the framework read the key's first character as the type and dropped wireless "connected device" messages. |
| `1cf873a3` send TLS port on noop | `WifiDebugging::enable` re-sends the port when the server is already running. |
| `adb_wifi.cpp` `disable_wifi_debugging` | Stopping kicks every wireless TLS session (`kick_all_tcp_tls_transports`; the socket is shut down so cleanup takes the normal disconnect path) and reports port 0. |
| `wifiLifeCycleOverAdbdauthSupported` (framework) | The port and mDNS go out on the channel the request came in on: `W1` gives `TP` + `RS`/`US`, the property gives `service.adb.tls.port` + adbd's own mDNS advertiser. The aconfig flag cannot be read, so this is decided per request. |
| `daemon/mdns.cpp` TXT | TXT is `v=1` (`ADB_SECURE_SERVICE_VERSION`; we used to send `v=2`), `name`, and `api` (`ro.build.version.sdk_full`, falling back to `ro.build.version.sdk`). |
| `ReadDeviceGuid` / `GenerateDeviceGuid` | `adb-<serial or 16 alnum>-<6 alnum>`, persisted in `persist.adb.wifi.guid`. |
| `7c15a0d8` service logging | On Android, logs `adbd service requested '<name>'`. |

### radb (host)

| Upstream | Change here |
|---|---|
| `15e1f524` `adb root` in recovery | `root`/`unroot` read `get-state` first; after the restart they wait for disconnect, then for `wait-for-<state>` (12 s). They previously only waited for the disconnect. |
| `f03f6c64` `adb sync /data` | `sync /system` and similar are accepted. |
| `85210fc8` `mdns list-known-hosts` | `host:list-mdns-known-hosts` plus the CLI `--proto-binary` / `--proto-text` (`Known mDNS hosts:`). |
| `447ef620`, `b9d13d92` `mdns track-services` | `host:track-mdns-services` (`MdnsServices` proto: v4/v6/port/TXT/hostname/known_device), sent on every change. |
| `transport.cpp` `kFeatureTrackMdns` | Host feature `track_mdns`. |
| `discovered_services.cpp` `ServiceUpdated` | Discovery store merges like AOSP and notifies only on a real change. |
| `aa332a27` mDNS duplicates | Known host is matched as a prefix (`<guid> (2)`). |
| `8f522bf9` no reconnect for mDNS | Transports found by mDNS auto-connect are not added to the reconnect list. |
| `transport_mdns.cpp` `mdns_check`/list | `mdns daemon version [adb discovery 0.0.0]` / `ERROR: mdns discovery disabled`; services as `<instance>\t<service>\t<ipv4>:<port>`. |
| `16ed9e2a`, `f19f45ac` server-status | `USB_DISABLED` (`ADB_USB=0`), `LIBADBMDNS`/`MDNS_DISABLED`, `known_hosts_path`. The CLI prints C++ text-format output like `AdbServerStateStreamsCallback`. It used to use a custom format. |
| `ProtoBinaryToText<AppProcesses>` | `track-app` prints `\nProcesses:\n` + C++ text-format output. It used to use a custom format. |
| `b8131342`, `c7972944`, `60985bab`, `9de02d41` incremental | Files without a `.idsig` are "unsigned": descriptor `name:size:id`, contents sent through stdin before streaming. `.dm`/`.sdm` are supported. With an explicit `--incremental`, a missing V4 signature only warns. Signed descriptors end with `:1` (protocol version). Signature size and Merkle tree size are validated. Success is decided by PM's `Success`. |

## Not applicable / not ported

- `client/adbmdns/*`, openscreen and Bonjour backends: this project's own mDNS.
- `usb_linux*` netlink hotplug and the default USB backend switch: host USB is `nusb`; it matches on the interface (0xff/0x42/0x01), so the device-class filter (`ac84e9ae`) does not apply.
- `440c55f7` OOB in `tcp:` parsing: a C++ bug only; Rust slicing does not have it.
- `b86b0b74` local socket connect timeout (`persist.adb.local_connect_timeout_ms`): `localabstract:` etc. already have a connect timeout.
- `property_monitor` serial, `logging.cpp` caching, `EVP_PKEY_cmp`, `tradeinmode` enum: internal refactors and bug fixes in C++ code we do not have.
- Registering the TCP service (`_adb._tcp`) with the framework after `on_framework_connected`: only meaningful when `service.adb.tcp.port` is set, and lifecycle mode is unknown at that point, so we keep advertising it ourselves (`--mdns`).

## Backward compatibility

On the wire, older devices, frameworks and hosts keep working. What changes for users is
listed below.

**Compatible (protocol / older Android)**
- `W1`/`W0`/`RS`/`US`: only the Android 17 framework sends `W1`, and `RS`/`US`/`TP` only go out
  in reply to it. Android 11–16 frameworks keep using the existing property path
  (`persist.adb.tls_server.enable` / `service.adb.tls.port`).
- `WE`/`WF` type byte: every framework since Android 11 has expected it (confirmed on Android 15).
- On disable, `service.adb.tls.port` becomes `"0"`; stock Android 15 used `""`. The Android 11–16
  port poller only accepts `-1` or `1..65535`, so both mean "no port yet"; Android 17
  mainline adbd also uses `"0"`.
- TXT: `v=1` was always the upstream value; `api` is new, and older Android falls back to
  `ro.build.version.sdk`.
- `persist.adb.wifi.guid`: an existing value is kept. If it was empty, it is now generated once
  and persisted (before, a new random value was used on every start, which broke the match
  with the GUID the framework reads during pairing).
- Incremental: the `:1` signed-descriptor suffix is what official adb has always sent. Before,
  missing `.idsig` / `.dm` was an immediate host-side error; now the file is sent as unsigned
  (if the device PM does not support it, a `Failure` is reported).
- Host features/proto: `track_mdns` and the new enum values (`USB_DISABLED`, `LIBADBMDNS`,
  `MDNS_DISABLED`) are ignored by older clients and devices, or shown as plain numbers.

**Intentional behaviour changes (match upstream Android 17)**
- vsock: local-CID peers (including `vsock:1:<port>` via `vsock_loopback`) are rejected.
  Local testing needs `adbd --vsock --allow-local-vsock`. Device-side vsock forward
  targets are limited to port 5555 unless CID 2.
- Turning wireless debugging off now also ends live TLS sessions (stock Android 11+ does the
  same).
- The wireless TLS server reacts to property *changes* (like the AOSP observer). A failed start is
  not retried until the next toggle; before, it was retried every second.
- `radb` CLI output now matches AOSP: `server-status` and `track-app` print protobuf text
  format; `mdns check` prints `mdns daemon version [adb discovery 0.0.0]`; `mdns services`
  prints `<ipv4>:<port>` (empty IP for IPv6-only services). Scripts that parsed the old
  radb-specific output need updating.
- `radb root`/`unroot` read `get-state` first (failure → `get-state error: ...`), and wait up to
  10 s for the disconnect and 12 s for the device to come back.

**Library API (semver-breaking, workspace crates 0.1.x, unpublished)**
- `VsockListener::accept` → `(TcpStream, VsockPeer)`; `AdbDaemon::serve_vsock(port, allow_local)`;
  `AdbdAuthServer::notify_tls_{connected,disconnected}(AdbTransportType, key)`;
  `DiscoveredMdnsService` gained fields.

**Regressions fixed during this review**
- TXT `name`: `ro.product.model` was overriding `--model`. `config.product_model` (from `--model`, falling back to the property) now wins again.
- mDNS auto-connect: since mDNS transports are no longer on the TCP reconnect list, the
  60 s per-address backoff was also applied after a *successful* connect, so a device that
  dropped soon after connecting could wait up to 60 s. The backoff now applies only to failed
  attempts.

## Verification

- `cargo test --workspace` (new tests: adbd_auth v3 wire formats, vsock local-CID check and
  port restriction, device GUID/TXT, MdnsServices/AdbKnownHosts/AppProcesses/AdbServerStatus
  text format, discovery merge, known-host prefix, incremental `.dm` unsigned path).
- redroid 15 (`ro.adb.secure=1` throwaway container, real `system_server`): our adbd's
  `WE\x01<key>`/`WF\x01<key>` show up in `AdbDebuggingManager` logs as `Received WIFI TLS connected/disconnect
  key message`. Turning wireless debugging off ends the live TLS shell session, closes the
  port and sets `service.adb.tls.port=0`.
- redroid 15 (existing container): previous behaviour probes are identical except random ports
  and timestamps.
- `tools/usb-e2e/run.sh`: net mode adds `vsock-local-rejected` (a local CID connection without
  `--allow-local-vsock` is rejected).

## Real device: rooted Galaxy S4 LTE-A (GT-I9506), LineageOS 18.1 = Android 11, ARM32, kernel 3.4

The phone was attached to another host and exported to the build server over USB/IP (Tailscale).
Our static `armv7-unknown-linux-musleabihf` adbd (linked with rust-lld, no C toolchain) replaced
**init's adbd**: it was bind-mounted over `/apex/com.android.adbd/bin/adbd` in init's mount
namespace, then `ctl.restart adbd` was run. A watchdog rolled back unless the new adbd confirmed over
USB, and an adb-over-Wi-Fi channel (SSH tunnel) stayed available during the swap.

- **Init-managed adbd:** privileges dropped to AID_SHELL and the init `adbd_auth` socket
  connected to system_server. SELinux runs as `u:r:adbd:s0` with shells in `u:r:shell:s0`, same as stock (see note below).
- **USB FunctionFS:** official adb and radb both work over USB.
  - 64 MiB push/pull is byte-identical; exit codes and stderr separation are correct.
  - Behaviour probes against stock adbd differ only by Android version (feature list, `reverse --list` transport name,
    login-shell argv0).
- **`adb reboot`** through our adbd works.
- **Android 11 framework, wireless debugging:** the Settings toggle → `persist.adb.tls_server.enable` →
  our TLS server and `service.adb.tls.port` work end to end.
  - `radb pair` with the on-screen code against the framework's pairing service returned
    `guid=adb-42ee4aaf-cgRyFA`, which is the GUID our adbd generated and persisted.
  - `radb connect` over TLS works.
  - The framework logs `Received WIFI TLS connected/disconnect key message` (the `WE`/`WF` type byte).
  - mDNS from another LAN host shows `adb-42ee4aaf-cgRyFA._adb-tls-connect._tcp` with TXT
    `v=1 name=GT-I9506 api=30` (no `sdk_full` on Android 11, so it falls back).
  - Disabling wireless debugging kills a live TLS shell and sets `service.adb.tls.port=0`.
- **Not exercised:** Android 17 `W1`/`W0`/`RS`/`US` (Android 11 framework), vsock (not in kernel 3.4).

Bugs found on the device and fixed:
- **v1 FunctionFS fallback never ran.** `tokio::fs::File` reports a write error only on the *next*
  operation, so the kernel's rejection of v2 descriptors (kernels < 3.15) showed up as a failed
  strings write: an endless `EINVAL` loop and a wedged gadget that even stock adbd could not
  recover until reboot. ep0 descriptors and strings are now synchronous `write(2)` calls, with
  AOSP's v1 (FS/HS) fallback.
- **`adb pull` was about 4x slower than stock** over a high-latency link (3.1 vs 11.5 MB/s). Without
  `delayed_ack`, each stream has one WRTE in flight, and the service relay sent one
  WRTE per socket read (~64 KiB). The relay now fills WRTEs up to max_payload with data that is
  already available, and the sync socketpair has 1 MiB buffers. Now: official adb 10 MB/s, radb 12 MB/s
  (push 13.5–14.5 MB/s, stock 14.1).
- Deployment note, not a code bug: a binary bind-mounted from a `nosuid` filesystem (`/data`) does
  not get init's `seclabel` domain transition on old kernels and stays `u:r:init:s0`. Bind-mount it
  from a tmpfs mounted with `context=u:object_r:adbd_exec:s0` instead.
