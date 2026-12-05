#!/bin/bash
# Real USB FunctionFS end-to-end test in an isolated QEMU VM (the host kernel is never touched):
#   Rust adbd / minadbd as a FunctionFS gadget on dummy_udc  <->  adb / radb as USB host via dummy_hcd.
# dummy_hcd is not enabled in Ubuntu kernels, so it is built out-of-tree from kernel.org for the VM
# kernel. Scenarios (tools/usb-e2e/init.sh): shell + exit codes + stderr, push/pull integrity incl.
# max-packet-aligned sizes, host-server restart on the same ENABLE (mid-session CNXN), cable pull
# with a running shell (process cleanup) + re-plug, recovery minadbd `adb sideload` over FUSE, and
# (mode=net, radb) vsock transport, emulator port scan/retry and mDNS pairing + auto-connect.
#
# Requires (aarch64 host): qemu-system-aarch64 (qemu-system-arm), busybox-static, gcc, make, zstd,
# cpio, apt-get download access.
# Usage: tools/usb-e2e/run.sh [--logfile FILE] [adb|radb ...]   (default: adb radb)
#   --logfile FILE  also save every VM run's full console log (passing runs too) to FILE,
#                   one "======== <client> <mode>: PASS|FAIL" section per run.
set -euo pipefail
KVER=${KVER:-6.8.0-151}
KREL=${KVER%-*}; KREL=${KREL%.0}
LOGFILE=
ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --logfile) [ $# -ge 2 ] || { echo "--logfile needs a path" >&2; exit 2; }; LOGFILE=$2; shift 2 ;;
    --logfile=*) LOGFILE=${1#--logfile=}; shift ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
[ -z "$LOGFILE" ] || { [ "${LOGFILE#/}" != "$LOGFILE" ] || LOGFILE="$PWD/$LOGFILE"; }
cd "$(dirname "$0")/../.."
if [ -n "$LOGFILE" ]; then mkdir -p "$(dirname "$LOGFILE")"; : > "$LOGFILE"; fi
CLIENTS=("${ARGS[@]:-adb radb}"); read -r -a CLIENTS <<<"${CLIENTS[*]}"
W=$(mktemp -d "${TMPDIR:-/tmp}/radb-usb-e2e.XXXXXX")
trap 'rm -rf "$W"' EXIT
cargo build --release --target aarch64-unknown-linux-musl -p adbd -p adb-host >/dev/null
cargo build --release --target aarch64-unknown-linux-musl -p adbd --example recovery_stub >/dev/null

(cd "$W" && apt-get download "linux-image-unsigned-$KVER-generic" "linux-modules-$KVER-generic" \
   "linux-modules-extra-$KVER-generic" \
   "linux-headers-$KVER-generic" "linux-headers-$KVER" >/dev/null)
mkdir -p "$W/x"
for d in "$W"/*.deb; do dpkg-deb -x "$d" "$W/x"; done
zcat "$W/x/boot/vmlinuz-$KVER-generic" > "$W/Image"

mkdir -p "$W/dummy"
curl -sfL -o "$W/dummy/dummy_hcd.c" \
  "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/drivers/usb/gadget/udc/dummy_hcd.c?h=v$KREL"
echo 'obj-m := dummy_hcd.o' > "$W/dummy/Kbuild"
make -s -C "$W/x/usr/src/linux-headers-$KVER-generic" M="$W/dummy" modules >/dev/null

R="$W/rootfs"
mkdir -p "$R"/{bin,usr/bin,proc,sys,dev,tmp,root,mods,sideload}
cp /usr/bin/busybox "$R/bin/"
for a in sh mount umount mkdir ln echo cat sleep insmod head cmp ls ps grep wc poweroff sync rm \
         seq stat kill dmesg tr date sed ip timeout cp touch; do ln -sf busybox "$R/bin/$a"; done
M="$W/x/lib/modules/$KVER-generic/kernel/drivers/usb/gadget"
for m in udc/udc-core libcomposite function/usb_f_fs; do
  zstd -qdc "$M/$m.ko.zst" > "$R/mods/$(basename "$m").ko"
done
V="$W/x/lib/modules/$KVER-generic/kernel/net/vmw_vsock"
for m in vsock vmw_vsock_virtio_transport_common vsock_loopback; do
  zstd -qdc "$V/$m.ko.zst" > "$R/mods/$m.ko"
done
cp "$W/dummy/dummy_hcd.ko" "$R/mods/"
for b in adbd minadbd radb; do cp "target/aarch64-unknown-linux-musl/release/$b" "$R/bin/"; done
# Stand-in for AOSP recovery (owns the minadbd --socket_fd IPC channel).
cp target/aarch64-unknown-linux-musl/release/examples/recovery_stub "$R/bin/"
# Official adb (glibc) with its shared libraries, if installed.
ADB=$(readlink -f "$(command -v adb || true)" || true)
if [ -n "$ADB" ] && [ -x "$ADB" ]; then
  mkdir -p "$R$(dirname "$ADB")"; cp "$ADB" "$R$ADB"; ln -sf "$ADB" "$R/usr/bin/adb"
  for l in $(ldd "$ADB" | grep -oE '/[^ ]+'); do mkdir -p "$R$(dirname "$l")"; cp -L "$l" "$R$l"; done
fi
cp tools/usb-e2e/init.sh "$R/init"; chmod +x "$R/init"
(cd "$R" && find . | cpio -o -H newc 2>/dev/null | gzip -1) > "$W/initrd.gz"

rc=0
for c in "${CLIENTS[@]}"; do
  modes="${MODES:-full sideload}"
  [ "$c" = radb ] && [ -z "${MODES:-}" ] && modes="$modes net"
  for mode in $modes; do
    log="$W/$c-$mode.log"
    timeout 2400 qemu-system-aarch64 -M virt -cpu max -smp 4 -m 2048 -nographic -no-reboot \
      -kernel "$W/Image" -initrd "$W/initrd.gz" \
      -append "console=ttyAMA0 rdinit=/init quiet loglevel=3 clients=$c mode=$mode" \
      < /dev/null > "$log" 2>&1 || true
    out=$(tr -d '\r' < "$log")
    fails=$(grep -cE "INTEGRITY FAIL|FUSE PACKAGE FAIL|REVERSE LIST FAIL|EXEC-IN FAIL" <<<"$out" || true)
    if [ "$mode" = full ]; then
      ok=$(grep -E "^hello-usb$|^after-server-restart$|^after-replug$|^sleep procs after unbind: 0$|^REVERSE LIST OK$|^EXEC-IN OK$" <<<"$out" | wc -l)
      want=6
    elif [ "$mode" = sideload ]; then
      ok=$(grep -cE "^FUSE PACKAGE OK$|^sideload rc=0$" <<<"$out" || true)
      want=2
    else
      ok=$(grep -cE "^NET OK " <<<"$out" || true)
      fails=$((fails + $(grep -cE "^NET FAIL " <<<"$out" || true)))
      want=8
    fi
    if [ "$fails" -eq 0 ] && [ "$ok" -ge "$want" ]; then result=PASS; else result=FAIL; fi
    [ -z "$LOGFILE" ] || { echo "======== $c $mode: $result"; printf '%s\n' "$out"; } >> "$LOGFILE"
    if [ "$result" = PASS ]; then
      echo "PASS  $c $mode"
    else
      echo "FAIL  $c $mode"; rc=1
      mkdir -p target; cp "$log" "target/usb-e2e-$c-$mode.log"
      grep -vE "main.cpp|^\s*$" <<<"$out" | sed -n '/client:\|sideload via\|net scenarios/,$p' | tail -60
    fi
  done
done
exit $rc
