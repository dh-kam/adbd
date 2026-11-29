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
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$C")
T=/apex/com.android.adbd/bin/adbd

restore() {
  docker exec "$C" sh -c "
    pkill -f 'radbd-ad[v] --auth' 2>/dev/null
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
  # Second instance: mandatory auth with no known keys (AUTH scenarios).
  (/data/local/tmp/radbd-adv --auth-keys /data/local/tmp/radbd-adv-keys \
     -a 0.0.0.0 -p 5560 > /data/local/tmp/radbd-adv-auth.log 2>&1 &) ; sleep 1
  echo ours pid=\$(pidof adbd)"

echo "================ our adbd (init-managed)"
rc=0
python3 tools/redroid-adversarial/adversarial.py --host "$IP" --container "$C" --seed "$SEED" \
  --auth-port 5560 --auth-host "$IP" --label ours --json "$OUT/ours.json" || rc=$?
exit $rc
