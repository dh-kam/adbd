#!/bin/sh
# Adversarial ADB protocol suite against a redroid container: runs adversarial.py against the
# stock adbd, then against our adbd installed as the init-managed adbd (bind mount over the apex
# binary), plus a second, manually started instance of ours with mandatory auth for the AUTH
# scenarios. The stock adbd is always restored at the end.
#
# Usage: tools/redroid-adversarial/run.sh [container]   (default: redroid-15)
# Env: SKIP_STOCK=1 to skip the stock baseline, SEED=<n> for the fuzz scenario.
set -eu
cd "$(dirname "$0")/../.."
C=${1:-redroid-15}
SEED=${SEED:-1}
OUT=target/redroid-adversarial
mkdir -p "$OUT"
# The container's adb port (docker port mapping); override with TARGET=<host>.
IP=${TARGET:-127.0.0.1}
T=/apex/com.android.adbd/bin/adbd

restore() {
  docker exec "$C" sh -c "
    setprop ctl.stop adbd; sleep 1
    while grep -q ' $T ' /proc/mounts; do umount $T || break; done
    setprop ctl.start adbd; sleep 2
    rm -f /data/local/tmp/radbd-adv /data/local/tmp/radbd-adv-keys /data/local/tmp/radbd-adv-auth.log
    pkill -f '^sleep 1000\$' 2>/dev/null; true" || true
}
trap restore EXIT

if [ -z "${SKIP_STOCK:-}" ]; then
  echo "================ stock adbd"
  python3 tools/redroid-adversarial/adversarial.py --host "$IP" --container "$C" --seed "$SEED" \
    --label stock --json "$OUT/stock.json" || true
  docker exec "$C" sh -c "pkill -f '^sleep 1000\$'" || true
fi

cargo build -q --release --target aarch64-unknown-linux-musl -p adbd
docker cp target/aarch64-unknown-linux-musl/release/adbd "$C":/data/local/tmp/radbd-adv
docker exec "$C" sh -c "
  chmod 755 /data/local/tmp/radbd-adv; : > /data/local/tmp/radbd-adv-keys
  setprop ctl.stop adbd; sleep 1
  mount --bind /data/local/tmp/radbd-adv $T && setprop ctl.start adbd; sleep 2
  echo ours pid=\$(pidof adbd)"

# Second instance of ours on the host with mandatory auth and no known keys (AUTH scenarios:
# they exercise adbd's auth state machine, which is not Android-specific).
cargo build -q -p adbd --bin adbd
AUTH_KEYS=$(mktemp); AUTH_LOG=$(mktemp)
"${CARGO_TARGET_DIR:-target}/debug/adbd" --auth-keys "$AUTH_KEYS" -a 127.0.0.1 -p 5560 > "$AUTH_LOG" 2>&1 &
AUTH_PID=$!
trap 'kill $AUTH_PID 2>/dev/null; rm -f "$AUTH_KEYS" "$AUTH_LOG"; restore' EXIT
sleep 1

echo "================ our adbd (init-managed)"
rc=0
python3 tools/redroid-adversarial/adversarial.py --host "$IP" --container "$C" --seed "$SEED" \
  --auth-port 5560 --auth-host 127.0.0.1 --label ours --json "$OUT/ours.json" || rc=$?
exit $rc
