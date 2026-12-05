#!/bin/sh
# VM init for tools/usb-e2e/run.sh (kernel cmdline: clients=adb|radb [mode=sideload]).
# USB FunctionFS end-to-end test: Rust adbd (FFS gadget on dummy_udc) <-> host adb/radb (dummy_hcd).
export PATH=/bin:/usr/bin HOME=/root
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev; mount -t tmpfs tmp /tmp
mount -t configfs none /sys/kernel/config
mkdir -p /dev/pts; mount -t devpts devpts /dev/pts  # PTY-backed services (exec:, shell:<cmd> v1)
ip link set lo up
for m in udc-core libcomposite usb_f_fs dummy_hcd; do insmod /mods/$m.ko || echo "INSMOD FAIL $m"; done
for m in vsock vmw_vsock_virtio_transport_common vsock_loopback; do insmod /mods/$m.ko || echo "INSMOD FAIL $m"; done
G=/sys/kernel/config/usb_gadget/g1
mkdir -p $G && cd $G
echo 0x18d1 > idVendor; echo 0x4ee7 > idProduct
mkdir -p strings/0x409; echo RADBUSB01 > strings/0x409/serialnumber
echo Rust > strings/0x409/manufacturer; echo adbd > strings/0x409/product
mkdir -p configs/b.1 functions/ffs.adb; ln -s functions/ffs.adb configs/b.1/
mkdir -p /dev/usb-ffs/adb; mount -t functionfs adb /dev/usb-ffs/adb
cd /
MODE=$(sed -n 's/.*mode=\([a-z]*\).*/\1/p' /proc/cmdline)
if [ "$MODE" = sideload ]; then
  mkdir -p /sideload
  # minadbd needs recovery's --socket_fd; recovery_stub plays recovery (COMD/STAT IPC).
  NO_COLOR=1 RUST_LOG=info recovery_stub /tmp/pkg.zip /sideload -- \
    minadbd --sideload --usb-ffs /dev/usb-ffs/adb > /tmp/adbd.log 2>&1 &
else
  NO_COLOR=1 RUST_LOG=info adbd --usb-ffs /dev/usb-ffs/adb -p 5599 > /tmp/adbd.log 2>&1 &
fi
sleep 2
ls /dev/usb-ffs/adb
echo dummy_udc.0 > $G/UDC; sleep 2
echo "UDC=$(cat $G/UDC) state=$(cat /sys/class/udc/dummy_udc.0/state)"

t() { echo "### $*"; "$@"; echo "rc=$?"; }
head -c 16777216 /dev/urandom > /tmp/r16m
head -c 65536 /dev/urandom > /tmp/r64k     # multiple of the max packet size -> ZLP
head -c 1048576 /dev/urandom > /tmp/r1m
if [ "$MODE" = net ]; then
  ip link set lo multicast on
  ok() { if "$@"; then echo "NET OK $NAME"; else echo "NET FAIL $NAME"; fi; }
  echo "================ net scenarios (radb)"
  # A13: AOSP vsock transport (VMADDR_CID_LOCAL=1 via vsock_loopback). Android 17 adbd rejects
  # local-CID vsock peers, so the positive path needs the test-only --allow-local-vsock.
  NO_COLOR=1 adbd -a 127.0.0.1 -p 5601 --vsock --allow-local-vsock > /tmp/vsock.log 2>&1 &
  NO_COLOR=1 adbd -a 127.0.0.1 -p 5603 --vsock > /tmp/vsock-strict.log 2>&1 &
  # H15: emulators running BEFORE the server starts (one in range, one outside 5555..5585).
  NO_COLOR=1 adbd -a 127.0.0.1 -p 5557 > /tmp/emu.log 2>&1 &
  EMU=$!
  NO_COLOR=1 adbd -a 127.0.0.1 -p 5591 > /tmp/emu2.log 2>&1 &
  sleep 2
  radb start-server >/dev/null 2>&1; sleep 4
  radb connect vsock:1:5601
  NAME=vsock-shell ok sh -c '[ "$(radb -s vsock:1:5601 shell echo via-vsock)" = via-vsock ]'
  radb -s vsock:1:5601 push /tmp/r1m /tmp/v1m >/dev/null && radb -s vsock:1:5601 pull /tmp/v1m /tmp/v1m.back >/dev/null
  NAME=vsock-integrity ok cmp /tmp/r1m /tmp/v1m.back
  radb connect vsock:1:5603 >/dev/null 2>&1
  NAME=vsock-local-rejected ok sh -c '! timeout 10 radb -s vsock:1:5603 shell true 2>/dev/null'
  radb devices -l
  NAME=emulator-scan ok sh -c 'radb devices | grep -q "^emulator-5556"'
  NAME=emulator-range ok sh -c '! radb devices | grep -q "^emulator-5590"'
  kill $EMU; sleep 3
  NO_COLOR=1 adbd -a 127.0.0.1 -p 5557 > /tmp/emu.log 2>&1 &
  NAME=emulator-retry ok timeout 20 radb -s emulator-5556 wait-for-device
  # H1: pair (records the device guid in adb_known_hosts.pb), then mDNS auto-connect.
  echo 123456 > /tmp/pin
  NO_COLOR=1 adbd -a 0.0.0.0 -p 5711 --tls --mdns --pair-port 5701 --pair-pin-file /tmp/pin \
    --pair-keys-file /tmp/paired_keys > /tmp/wifi.log 2>&1 &
  # TLS identity generation (RSA-2048, pure Rust) is slow under TCG emulation.
  for i in $(seq 1 180); do grep -q "pairing service" /tmp/wifi.log && break; sleep 1; done
  radb pair 127.0.0.1:5701 123456
  NAME=pairing ok test -s /root/.android/adb_known_hosts.pb
  # AOSP names mDNS-connected transports `<instance>._adb-tls-connect._tcp`.
  for i in $(seq 1 90); do radb devices | grep -q "_adb-tls-connect._tcp" && break; sleep 1; done
  radb devices -l
  NAME=mdns-autoconnect ok sh -c '[ "$(radb -s $(radb devices | grep -o "^[^ 	]*_adb-tls-connect._tcp" | head -1) shell echo wifi)" = wifi ]'
  grep -iE "mdns|pair|error|warn" /tmp/wifi.log | tail -8
  radb kill-server
  echo E2E-DONE; sync; poweroff -f
fi
if [ "$MODE" = sideload ]; then
  C=$(sed -n 's/.*clients=\([a-z]*\).*/\1/p' /proc/cmdline)
  echo "================ sideload via $C"
  head -c 3000000 /dev/urandom > /tmp/pkg.zip
  $C start-server >/dev/null 2>&1; sleep 3
  $C devices -l
  ( $C sideload /tmp/pkg.zip > /tmp/sideload.out 2>&1; echo "sideload rc=$?" >> /tmp/sideload.out ) &
  for i in $(seq 1 60); do [ -e /sideload/package.zip ] && break; sleep 1; done
  ls -l /sideload
  cmp /tmp/pkg.zip /sideload/package.zip && echo "FUSE PACKAGE OK" || echo "FUSE PACKAGE FAIL"
  touch /tmp/recovery-go   # let the recovery stub verify the package and end FUSE
  for i in $(seq 1 30); do grep -q "sideload rc=" /tmp/sideload.out && break; sleep 1; done
  tr '\r' '\n' < /tmp/sideload.out | grep -v '^$' | tail -3
  echo "minadbd alive: $(ps | grep -c '[m]inadbd')"
  echo "================ adbd log"; cat /tmp/adbd.log | tail -15
  echo E2E-DONE; sync; poweroff -f
fi
CLIENTS=$(sed -n 's/.*clients=\([a-z,]*\).*/\1/p' /proc/cmdline | tr , ' ')
for C in $CLIENTS; do
  echo "================ client: $C"
  t $C start-server
  sleep 2
  t $C devices -l
  t $C -d shell echo hello-usb
  t $C -d shell 'exit 3'
  t $C -d shell 'id -u; echo err >&2'
  for f in r16m r64k r1m; do
    $C -d push /tmp/$f /tmp/dev_$f; echo "push rc=$?"; $C -d pull /tmp/dev_$f /tmp/back_$f; echo "pull rc=$?"
    cmp /tmp/$f /tmp/back_$f && echo "INTEGRITY OK $f" || echo "INTEGRITY FAIL $f"
  done
  # AOSP format_listeners: the USB transport has no serial, so entries show "(reverse)".
  $C -d reverse tcp:7001 tcp:7002 >/dev/null
  if $C -d reverse --list | grep -q '^(reverse) tcp:7001 tcp:7002$'; then echo "REVERSE LIST OK"
  else echo "REVERSE LIST FAIL"; $C -d reverse --list; fi
  $C -d reverse --remove-all
  # exec-in returns at stdin EOF and the data written just before CLSE reaches the child.
  rm -f /tmp/exec_in; echo exec-in-data | $C -d exec-in 'cat > /tmp/exec_in'; echo "exec-in rc=$?"
  sleep 1; [ "$(cat /tmp/exec_in 2>/dev/null)" = exec-in-data ] && echo "EXEC-IN OK" || echo "EXEC-IN FAIL"
  echo "--- host server restart on the same ENABLE (mid-session CNXN)"
  t $C kill-server; t $C start-server; sleep 2
  t $C -d shell echo after-server-restart
  echo "--- cable pull with a running shell (unbind/rebind)"
  $C -d shell 'sleep 300' >/dev/null 2>&1 &
  sleep 2; echo "sleep procs before unbind: $(ps | grep -c '[s]leep 300')"
  echo "" > $G/UDC; sleep 3
  echo "sleep procs after unbind: $(ps | grep -c '[s]leep 300')"
  # Like init on sys.usb.ffs.ready=1: bind as soon as adbd has re-written its descriptors.
  for i in $(seq 1 40); do echo dummy_udc.0 > $G/UDC 2>/dev/null && break; sleep 0.5; done
  for i in 1 2 3 4 5 6 7 8 9 10; do [ "$(cat /sys/class/udc/dummy_udc.0/state)" = configured ] && break; sleep 1; done
  echo "after rebind: UDC=$(cat $G/UDC) state=$(cat /sys/class/udc/dummy_udc.0/state) usbdevs=$(ls /sys/bus/usb/devices | tr '\n' ' ')"
  timeout 30 $C wait-for-usb-device; echo "wait-for-usb-device rc=$?"
  $C devices -l
  t $C -d shell echo after-replug
  t $C kill-server
done
echo "================ adbd log"; cat /tmp/adbd.log | tail -40
echo "================ dmesg"; dmesg | tail -30
echo E2E-DONE
sync; poweroff -f
