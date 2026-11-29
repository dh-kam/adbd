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
