#!/usr/bin/env python3
"""Adversarial ADB wire-protocol scenarios against a device adbd running in a redroid container.

Speaks raw ADB packets (so it can send what no real client would) and, after EVERY scenario,
checks daemon invariants from inside the container:
  * the adbd process is still the same pid (no crash / respawn),
  * its fd count drops back to the pre-scenario baseline once our sockets are closed (no leak),
  * RSS growth stays bounded,
  * no child processes are left behind,
  * a fresh, well-behaved connection still runs `shell:echo` correctly.
Scenario-specific expectations are checked too. No third-party Python modules are needed.

Usage: adversarial.py [--host 127.0.0.1] [--port 5555] [--container redroid-15]
                      [--auth-port 5560] [--only S03,S12] [--seed 1] [--json out.json]
"""
import argparse
import json
import random
import socket
import struct
import subprocess
import sys
import threading
import time

A_SYNC, A_CNXN, A_OPEN, A_OKAY = 0x434E5953, 0x4E584E43, 0x4E45504F, 0x59414B4F
A_CLSE, A_WRTE, A_AUTH, A_STLS = 0x45534C43, 0x45545257, 0x48545541, 0x534C5453
VERSION_SKIP_CHECKSUM = 0x01000001
VERSION_CHECKSUM = 0x01000000
MAXDATA = 1024 * 1024
HOST_BANNER = b"host::features=shell_v2,cmd,stat_v2,ls_v2,sendrecv_v2,abb,abb_exec"
CMD_NAMES = {A_SYNC: "SYNC", A_CNXN: "CNXN", A_OPEN: "OPEN", A_OKAY: "OKAY",
             A_CLSE: "CLSE", A_WRTE: "WRTE", A_AUTH: "AUTH", A_STLS: "STLS"}

ARGS = None


# ---------------------------------------------------------------------------------------------
# Packets / connections
# ---------------------------------------------------------------------------------------------

def packet(cmd, arg0, arg1, data=b"", magic=None, check=None, length=None):
    if isinstance(data, str):
        data = data.encode()
    hdr = struct.pack("<6I", cmd, arg0, arg1,
                      len(data) if length is None else length,
                      (sum(data) & 0xFFFFFFFF) if check is None else check,
                      (cmd ^ 0xFFFFFFFF) if magic is None else magic)
    return hdr + data


class Conn:
    def __init__(self, port=None, timeout=5.0):
        host = (ARGS.auth_host or ARGS.host) if port and port == ARGS.auth_port else ARGS.host
        self.s = socket.create_connection((host, port or ARGS.port), timeout=timeout)
        self.s.settimeout(timeout)
        self.next_id = 1
        self.max_payload = 4096

    def send(self, b):
        self.s.sendall(b)

    def recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise EOFError("peer closed")
            buf += chunk
        return buf

    def recv_packet(self, timeout=None):
        if timeout is not None:
            self.s.settimeout(timeout)
        hdr = self.recv_exact(24)
        cmd, a0, a1, ln, _chk, _magic = struct.unpack("<6I", hdr)
        data = self.recv_exact(ln) if ln else b""
        return cmd, a0, a1, data

    def closed_within(self, seconds):
        """True if the peer closes (EOF/reset) within `seconds`, draining anything it sends."""
        end = time.time() + seconds
        try:
            while time.time() < end:
                self.s.settimeout(max(0.05, end - time.time()))
                if not self.s.recv(65536):
                    return True
        except socket.timeout:
            return False
        except OSError:
            return True
        return False

    def cnxn(self, banner=HOST_BANNER, version=VERSION_SKIP_CHECKSUM):
        self.send(packet(A_CNXN, version, MAXDATA, banner))
        while True:
            cmd, a0, a1, data = self.recv_packet(timeout=10)
            if cmd == A_CNXN:
                self.max_payload = a1
                return data
            if cmd == A_AUTH:
                return ("AUTH", a0, data)

    def open(self, service, wait=True):
        lid = self.next_id
        self.next_id += 1
        if isinstance(service, str):
            service = service.encode()
        self.send(packet(A_OPEN, lid, 0, service + b"\0"))
        if not wait:
            return lid, None
        while True:
            cmd, a0, a1, _ = self.recv_packet(timeout=10)
            if cmd == A_OKAY and a1 == lid:
                return lid, a0
            if cmd == A_CLSE and a1 == lid:
                return lid, None

    def collect(self, lid, rid, ack=True, timeout=15, limit=1 << 24):
        """Read WRTEs for (lid, rid) until CLSE; returns (data, closed)."""
        out = b""
        end = time.time() + timeout
        while time.time() < end and len(out) < limit:
            try:
                cmd, a0, a1, data = self.recv_packet(timeout=max(0.1, end - time.time()))
            except (socket.timeout, EOFError, OSError):
                return out, False
            if a1 != lid:
                continue
            if cmd == A_WRTE:
                out += data
                if ack:
                    self.send(packet(A_OKAY, lid, a0))
            elif cmd == A_CLSE:
                return out, True
        return out, False

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def try_conn(**kw):
    try:
        return Conn(**kw)
    except OSError:
        return None


# ---------------------------------------------------------------------------------------------
# Device-side probes (inside the container)
# ---------------------------------------------------------------------------------------------

def dsh(cmd, timeout=30):
    r = subprocess.run(["docker", "exec", ARGS.container, "sh", "-c", cmd],
                       capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip()


def adbd_pid():
    out = dsh("pidof adbd")
    return int(out.split()[0]) if out else None


def stats(pid):
    if pid is None:
        return None
    out = dsh(f"ls /proc/{pid}/fd 2>/dev/null | wc -l; "
              f"grep VmRSS /proc/{pid}/status | tr -s ' ' | cut -d' ' -f2; "
              f"ls /proc/{pid}/task | wc -l; "
              f"ps -A -o PPID=,PID= | awk '$1=={pid}' | wc -l")
    try:
        fds, rss, threads, kids = (int(x) for x in out.split())
    except ValueError:
        return None
    return {"fds": fds, "rss_kb": rss, "threads": threads, "children": kids}


def healthy(port=None):
    """A well-behaved client still gets `shell:echo` through."""
    c = try_conn(port=port)
    if not c:
        return False, "connect failed"
    try:
        r = c.cnxn()
        if isinstance(r, tuple):
            return False, "unexpected AUTH"
        lid, rid = c.open("shell:echo adversarial-ok")
        if rid is None:
            return False, "OPEN refused"
        data, _ = c.collect(lid, rid, timeout=10)
        return (data.strip() == b"adversarial-ok"), repr(data[:60])
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {e}"
    finally:
        c.close()


def settle(base, pid, timeout=10.0):
    """Wait for fds/children to return to baseline; returns the final stats."""
    end = time.time() + timeout
    st = stats(pid)
    while time.time() < end:
        st = stats(pid)
        if st and st["fds"] <= base["fds"] + 1 and st["children"] <= base["children"]:
            return st
        time.sleep(0.25)
    return st


# ---------------------------------------------------------------------------------------------
# Scenarios. Each returns (ok: bool, detail: str); raising = failure.
# ---------------------------------------------------------------------------------------------

SCENARIOS = []


def scenario(sid, title):
    def deco(fn):
        SCENARIOS.append((sid, title, fn))
        return fn
    return deco


@scenario("S01", "CNXN with a corrupted magic is rejected")
def s01():
    c = Conn()
    c.send(packet(A_CNXN, VERSION_SKIP_CHECKSUM, MAXDATA, HOST_BANNER, magic=0xDEADBEEF))
    try:
        cmd, *_ = c.recv_packet(timeout=3)
        return cmd != A_CNXN, f"got {CMD_NAMES.get(cmd, hex(cmd))}"
    except (socket.timeout, EOFError, OSError):
        return True, "no reply / closed"
    finally:
        c.close()


@scenario("S02", "[info] Legacy (checksummed) CNXN with a wrong checksum")
def s02():
    # AOSP assumes the newest protocol version until CNXN, so it skips the checksum here: this
    # only records the behaviour (compare against stock).
    c = Conn()
    c.send(packet(A_CNXN, VERSION_CHECKSUM, MAXDATA, HOST_BANNER, check=0x1234))
    try:
        cmd, *_ = c.recv_packet(timeout=3)
        return True, f"info: got {CMD_NAMES.get(cmd, hex(cmd))}"
    except (socket.timeout, EOFError, OSError):
        return True, "info: no reply / closed"
    finally:
        c.close()


@scenario("S03", "Header announcing a 2 GiB payload closes the link without allocating it")
def s03():
    c = Conn()
    c.send(packet(A_CNXN, VERSION_SKIP_CHECKSUM, MAXDATA, b"", length=0x7FFFFFFF))
    closed = c.closed_within(4)
    c.close()
    return closed, "closed" if closed else "still open after 4 s"


@scenario("S04", "WRTE larger than the negotiated max payload after CNXN closes the link")
def s04():
    c = Conn()
    c.cnxn()
    c.send(packet(A_WRTE, 1, 1, b"", length=c.max_payload + 1))
    closed = c.closed_within(4)
    c.close()
    return closed, f"max_payload={c.max_payload}, closed={closed}"


@scenario("S05", "Truncated header followed by disconnect")
def s05():
    for n in (1, 10, 23):
        c = Conn()
        c.send(packet(A_CNXN, VERSION_SKIP_CHECKSUM, MAXDATA, HOST_BANNER)[:n])
        c.close()
    return True, "3 truncated headers"


@scenario("S06", "Unknown commands after CNXN do not break the connection")
def s06():
    c = Conn()
    c.cnxn()
    for cmd in (0, 0x41414141, 0xFFFFFFFF, A_SYNC):
        c.send(packet(cmd, 1, 2, b"x" * 16))
    lid, rid = c.open("shell:echo still-here")
    if rid is None:
        c.close()
        return False, "OPEN refused after unknown commands"
    data, _ = c.collect(lid, rid)
    c.close()
    return b"still-here" in data, repr(data[:40])


@scenario("S07", "OPEN before CNXN is not served")
def s07():
    c = Conn()
    c.send(packet(A_OPEN, 1, 0, b"shell:echo pre-cnxn\0"))
    got = b""
    try:
        while True:
            cmd, a0, a1, data = c.recv_packet(timeout=2)
            if cmd in (A_OKAY, A_WRTE):
                got += data or b"<OKAY>"
    except (socket.timeout, EOFError, OSError):
        pass
    c.close()
    return b"pre-cnxn" not in got and b"<OKAY>" not in got, f"received={got[:40]!r}"


@scenario("S08", "OPEN with local-id 0 is ignored")
def s08():
    c = Conn()
    c.cnxn()
    c.send(packet(A_OPEN, 0, 0, b"shell:echo zero\0"))
    got = []
    try:
        while True:
            cmd, a0, a1, data = c.recv_packet(timeout=2)
            got.append(CMD_NAMES.get(cmd, hex(cmd)))
    except (socket.timeout, EOFError, OSError):
        pass
    c.close()
    return "OKAY" not in got and "WRTE" not in got, f"replies={got}"


@scenario("S09", "WRTE/OKAY/CLSE for unknown streams leave the connection usable")
def s09():
    c = Conn()
    c.cnxn()
    for i in range(500):
        c.send(packet(random.choice((A_WRTE, A_OKAY, A_CLSE)), 1000 + i, 5000 + i, b"junk"))
    lid, rid = c.open("shell:echo survived")
    ok = False
    if rid is not None:
        data, _ = c.collect(lid, rid)
        ok = b"survived" in data
    c.close()
    return ok, "stream still usable" if ok else "connection unusable"


@scenario("S10", "1000 sync: streams opened then the link dropped: no fd leak")
def s10():
    c = Conn()
    c.cnxn()
    opened = 0
    for _ in range(1000):
        lid, rid = c.open("sync:")
        if rid is None:
            break
        opened += 1
    pid = adbd_pid()
    peak = stats(pid)
    c.close()
    return opened > 0, f"opened={opened}, peak fds={peak['fds'] if peak else '?'}"


@scenario("S11", "Never ACKing a bulk producer keeps memory bounded (flow control)")
def s11():
    pid = adbd_pid()
    before = stats(pid)
    c = Conn()
    c.cnxn()
    lid, rid = c.open("exec:cat /dev/zero")
    if rid is None:
        c.close()
        return False, "OPEN refused"
    data, _ = c.collect(lid, rid, ack=False, timeout=4)
    mid = stats(pid)
    c.close()
    growth = (mid["rss_kb"] - before["rss_kb"]) // 1024 if mid and before else -1
    return len(data) <= 2 * c.max_payload and 0 <= growth < 64, \
        f"received {len(data)} B without ACK, RSS +{growth} MiB"


@scenario("S12", "Malformed shell_v2 frames (unknown id, 4 GiB length) are survived")
def s12():
    c = Conn()
    c.cnxn()
    lid, rid = c.open("shell,v2,raw:cat")
    if rid is None:
        c.close()
        return False, "OPEN refused"
    for frame in (struct.pack("<BI", 99, 4) + b"abcd",
                  struct.pack("<BI", 5, 7) + b"garbage",
                  struct.pack("<BI", 0, 0xFFFFFFFF) + b"x" * 64):
        c.send(packet(A_WRTE, lid, rid, frame))
    c.collect(lid, rid, timeout=4)
    c.close()
    return True, "sent 3 malformed frames"


@scenario("S13", "30 shells running when the link drops are all killed")
def s13():
    c = Conn()
    c.cnxn()
    started = 0
    for _ in range(30):
        _, rid = c.open("shell:sleep 1000")
        started += rid is not None
    time.sleep(1)
    alive_before = int(dsh("ps -A -o ARGS= | grep -c '^sleep 1000$'") or 0)
    c.close()
    time.sleep(4)
    alive_after = int(dsh("ps -A -o ARGS= | grep -c '^sleep 1000$'") or 0)
    return started == 30 and alive_after == 0, \
        f"started={started}, sleeping before={alive_before}, after={alive_after}"


def sync_req(c, lid, rid, ident, body):
    c.send(packet(A_WRTE, lid, rid, ident + struct.pack("<I", len(body)) + body))


def sync_read(c, lid, rid, n, timeout=5):
    buf = b""
    end = time.time() + timeout
    while len(buf) < n and time.time() < end:
        cmd, a0, a1, data = c.recv_packet(timeout=max(0.1, end - time.time()))
        if a1 != lid:
            continue
        if cmd == A_OKAY:
            continue
        if cmd == A_CLSE:
            break
        if cmd == A_WRTE:
            buf += data
            c.send(packet(A_OKAY, lid, a0))
    return buf


@scenario("S14", "sync: oversized path / unknown sync command fail cleanly")
def s14():
    c = Conn()
    c.cnxn()
    lid, rid = c.open("sync:")
    sync_req(c, lid, rid, b"STAT", b"/" + b"a" * 5000)
    try:
        r = sync_read(c, lid, rid, 8, timeout=4)
    except (socket.timeout, EOFError, OSError):
        r = b""
    c.close()
    c2 = Conn()
    c2.cnxn()
    lid2, rid2 = c2.open("sync:")
    sync_req(c2, lid2, rid2, b"XXXX", b"abc")
    try:
        r2 = sync_read(c2, lid2, rid2, 8, timeout=4)
    except (socket.timeout, EOFError, OSError):
        r2 = b""
    c2.close()
    # AOSP `handle_sync_command`: FAIL "path too long" / "unknown command %08x", then close.
    return r[:4] == b"FAIL" and r2[:4] == b"FAIL", \
        f"long STAT -> {r[:4]!r}, unknown cmd -> {r2[:4]!r}"


@scenario("S15", "sync RECV of /dev/zero aborted mid-transfer: no leak")
def s15():
    c = Conn()
    c.cnxn()
    lid, rid = c.open("sync:")
    sync_req(c, lid, rid, b"RECV", b"/dev/zero")
    got = sync_read(c, lid, rid, 2 * 1024 * 1024, timeout=6)
    c.close()
    return len(got) > 0, f"read {len(got)} B then dropped the link"


@scenario("S16", "sync SEND with a traversal path / to a read-only place is refused")
def s16():
    c = Conn()
    c.cnxn()
    lid, rid = c.open("sync:")
    sync_req(c, lid, rid, b"SEND", b"/data/local/tmp/../../../system/bin/adv_x,33188")
    c.send(packet(A_WRTE, lid, rid, b"DATA" + struct.pack("<I", 3) + b"xyz"))
    c.send(packet(A_WRTE, lid, rid, b"DONE" + struct.pack("<I", 0)))
    try:
        r = sync_read(c, lid, rid, 8, timeout=5)
    except (socket.timeout, EOFError, OSError):
        r = b""
    c.close()
    exists = dsh("ls /system/bin/adv_x 2>/dev/null")
    return r[:4] == b"FAIL" and not exists, f"reply={r[:60]!r}, file created={bool(exists)}"


@scenario("S17", "Service names with NUL / invalid UTF-8 / 64 KiB length")
def s17():
    c = Conn()
    c.cnxn()
    results = []
    for svc in (b"shell:\xff\xfe\xfd", b"tcp:\x001234", b"x" * 65000, b"\x00\x00\x00"):
        lid, rid = c.open(svc)
        results.append("OKAY" if rid is not None else "CLSE")
        if rid is not None:
            c.collect(lid, rid, timeout=3)
    lid, rid = c.open("shell:echo after-names")
    data, _ = c.collect(lid, rid) if rid is not None else (b"", False)
    c.close()
    return b"after-names" in data, f"replies={results}"


@scenario("S18", "Forward to a non-loopback host and to dead endpoints is refused quickly")
def s18():
    c = Conn()
    c.cnxn()
    out = []
    for svc in ("tcp:8.8.8.8:53", "tcp:1", "localabstract:adv-nonexistent",
                "localfilesystem:/nonexistent", "jdwp:999999", "jdwp:abc"):
        t0 = time.time()
        _, rid = c.open(svc)
        out.append(f"{svc}={'OKAY' if rid is not None else 'CLSE'}({time.time() - t0:.1f}s)")
    c.close()
    refused = [o for o in out if "CLSE" in o]
    return len(refused) == len(out) and all(float(o.split("(")[1][:-2]) < 6 for o in out), \
        ", ".join(out)


@scenario("S19", "200 reverse forwards then remove-all: listeners released")
def s19():
    pid = adbd_pid()
    before = stats(pid)
    c = Conn()
    c.cnxn()
    made = 0
    for _ in range(200):
        lid, rid = c.open("reverse:forward:tcp:0;tcp:1")
        if rid is not None:
            data, _ = c.collect(lid, rid, timeout=3)
            made += data.startswith(b"OKAY")
    mid = stats(pid)
    lid, rid = c.open("reverse:killforward-all")
    if rid is not None:
        c.collect(lid, rid, timeout=3)
    time.sleep(1)
    after = stats(pid)
    c.close()
    return made > 0 and after["fds"] <= before["fds"] + 3, \
        f"made={made}, fds before={before['fds']} with={mid['fds']} after-remove={after['fds']}"


@scenario("S20", "Unexpected STLS on a plain link")
def s20():
    c = Conn()
    c.cnxn()
    c.send(packet(A_STLS, 0x01000000, 0))
    c.send(b"\x16\x03\x01garbage-not-a-tls-hello" * 4)
    c.closed_within(3)
    c.close()
    return True, "sent STLS + garbage"


@scenario("S21", "300 idle TCP connections do not starve a well-behaved client")
def s21():
    conns = [try_conn() for _ in range(300)]
    held = sum(1 for x in conns if x)
    ok, detail = healthy()
    for x in conns:
        if x:
            x.close()
    return ok, f"held={held}, health while held: {detail}"


@scenario("S22", "Slowloris header (1 byte / 100 ms) does not block others")
def s22():
    c = Conn()
    raw = packet(A_CNXN, VERSION_SKIP_CHECKSUM, MAXDATA, HOST_BANNER)
    stop = threading.Event()

    def drip():
        for b in raw:
            if stop.is_set():
                return
            try:
                c.send(bytes([b]))
            except OSError:
                return
            time.sleep(0.1)

    t = threading.Thread(target=drip, daemon=True)
    t.start()
    time.sleep(0.5)
    ok, detail = healthy()
    stop.set()
    t.join(timeout=5)
    c.close()
    return ok, f"health during slowloris: {detail}"


@scenario("S23", "[info] CNXN re-handshakes on one live link")
def s23():
    # AOSP re-handshakes in place; our adbd ends a TCP session on a mid-session CNXN (USB
    # re-handshakes through usb_link). Either way the daemon must stay healthy (checked after).
    c = Conn()
    n = 0
    try:
        for _ in range(200):
            c.cnxn()
            n += 1
        lid, rid = c.open("shell:echo rehandshake")
        data, _ = c.collect(lid, rid) if rid is not None else (b"", False)
        outcome = "re-handshook in place" if b"rehandshake" in data else "no echo"
    except (socket.timeout, EOFError, OSError):
        outcome = "session ended"
    c.close()
    return True, f"info: {n} handshakes, {outcome}"


@scenario("S24", "Half-closed client (SHUT_WR) still receives the answer")
def s24():
    c = Conn()
    c.cnxn()
    c.send(packet(A_OPEN, 1, 0, b"shell:echo half-closed\0"))
    c.s.shutdown(socket.SHUT_WR)
    got = b""
    try:
        while True:
            cmd, a0, a1, data = c.recv_packet(timeout=5)
            if cmd == A_WRTE:
                got += data
            if cmd == A_CLSE:
                break
    except (socket.timeout, EOFError, OSError):
        pass
    c.close()
    return True, f"info: received={got[:40]!r} (AOSP may drop the transport on EOF)"


@scenario("S25", "Seeded random packet fuzz (3000 packets over 20 links)")
def s25():
    rng = random.Random(ARGS.seed)
    cmds = [A_SYNC, A_CNXN, A_OPEN, A_OKAY, A_CLSE, A_WRTE, A_AUTH, A_STLS, 0x12345678]
    sent = 0
    for _ in range(20):
        c = try_conn()
        if not c:
            continue
        try:
            c.cnxn()
            for _ in range(150):
                cmd = rng.choice(cmds)
                data = bytes(rng.getrandbits(8) for _ in range(rng.choice((0, 1, 8, 100, 4000))))
                if cmd == A_OPEN and rng.random() < 0.5:
                    data = rng.choice((b"shell:true\0", b"sync:\0", b"tcp:1\0", b"exec:\0")) + data
                magic = None if rng.random() > 0.02 else rng.getrandbits(32)
                c.send(packet(cmd, rng.getrandbits(32), rng.getrandbits(32), data, magic=magic))
                sent += 1
        except OSError:
            pass
        finally:
            c.close()
    return True, f"sent {sent} packets (seed {ARGS.seed})"


@scenario("S26", "Deep stream-state fuzz: valid framing, no mid-session CNXN, 6000 packets")
def s26():
    # Keeps every link alive (no second CNXN, no bad magic) so the stream / service state machine is
    # what gets fuzzed: real OPENs mixed with random WRTE/OKAY/CLSE on live and dead ids.
    rng = random.Random(ARGS.seed + 26)
    svcs = (b"shell:cat", b"shell,v2,raw:cat", b"sync:", b"exec:cat", b"shell:true", b"tcp:1",
            b"reverse:list-forward", b"jdwp", b"track-jdwp", b"localabstract:x")
    sent = links = 0
    for _ in range(20):
        c = try_conn()
        if not c:
            continue
        links += 1
        try:
            c.cnxn()
            live = []
            for _ in range(300):
                r = rng.random()
                if r < 0.15:
                    lid = c.next_id
                    c.next_id += 1
                    c.send(packet(A_OPEN, lid, 0, rng.choice(svcs) + b"\0"))
                    live.append(lid)
                else:
                    cmd = rng.choice((A_WRTE, A_WRTE, A_OKAY, A_CLSE))
                    lid = rng.choice(live) if live and rng.random() < 0.8 else rng.getrandbits(32)
                    rid = rng.randint(0, 64) if rng.random() < 0.7 else rng.getrandbits(32)
                    data = bytes(rng.getrandbits(8) for _ in range(rng.choice((0, 1, 5, 64, 3000))))
                    if cmd == A_OKAY and rng.random() < 0.3:
                        data = struct.pack("<I", rng.getrandbits(32))  # delayed-ack style OKAY
                    c.send(packet(cmd, lid, rid, data))
                sent += 1
                if rng.random() < 0.05:
                    c.s.settimeout(0.01)
                    try:
                        c.s.recv(65536)
                    except (socket.timeout, OSError):
                        pass
        except OSError:
            pass
        finally:
            c.close()
    return sent > 4000, f"sent {sent} packets over {links} links (seed {ARGS.seed + 26})"


@scenario("S27", "Concurrency stress: 20 links x mixed services, random drops")
def s27():
    errors = []
    oks = [0]
    lock = threading.Lock()

    def worker(i):
        rng = random.Random(ARGS.seed * 100 + i)
        try:
            c = Conn(timeout=20)
            c.cnxn()
            for _ in range(5):
                kind = rng.choice(("echo", "zero", "sync"))
                if kind == "echo":
                    lid, rid = c.open(f"shell:echo w{i}")
                    data, _ = c.collect(lid, rid, timeout=15)
                    good = data.strip() == f"w{i}".encode()
                elif kind == "zero":
                    lid, rid = c.open("exec:head -c 2000000 /dev/zero")
                    data, _ = c.collect(lid, rid, timeout=20)
                    good = len(data) == 2000000
                else:
                    lid, rid = c.open("sync:")
                    sync_req(c, lid, rid, b"STAT", b"/system/bin/sh")
                    good = sync_read(c, lid, rid, 16, timeout=10)[:4] == b"STAT"
                    c.send(packet(A_CLSE, lid, rid))
                with lock:
                    if good:
                        oks[0] += 1
                    else:
                        errors.append(f"w{i}:{kind}")
            if rng.random() < 0.5:
                c.open("exec:cat /dev/zero", wait=False)  # drop the link mid-stream
            c.close()
        except Exception as e:  # noqa: BLE001
            with lock:
                errors.append(f"w{i}:{type(e).__name__}")

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=120)
    return not errors, f"ok operations={oks[0]}/100, errors={errors[:6]}"


@scenario("S28", "1000 rapid connect / CNXN / disconnect cycles")
def s28():
    done = 0
    for i in range(1000):
        c = try_conn()
        if not c:
            continue
        try:
            if i % 2:
                c.cnxn()
            done += 1
        except OSError:
            pass
        finally:
            c.close()
    return done == 1000, f"cycles={done}"


@scenario("A01", "[auth] 300 bad AUTH signatures never authenticate")
def a01():
    c = Conn(port=ARGS.auth_port)
    r = c.cnxn()
    if not isinstance(r, tuple):
        c.close()
        return False, "auth instance did not ask for AUTH"
    got_cnxn = False
    for _ in range(300):
        c.send(packet(A_AUTH, 2, 0, bytes(256)))  # ADB_AUTH_SIGNATURE
        try:
            cmd, *_ = c.recv_packet(timeout=2)
            got_cnxn |= cmd == A_CNXN
        except (socket.timeout, EOFError, OSError):
            break
    c.close()
    return not got_cnxn, f"authenticated={got_cnxn}"


@scenario("A02", "[auth] garbage / oversized RSAPUBLICKEY is rejected")
def a02():
    out = []
    for key in (b"not a key\0", b"QAAAA" + b"A" * 60000 + b"\0", bytes(range(256)) * 4):
        c = Conn(port=ARGS.auth_port)
        c.cnxn()
        c.send(packet(A_AUTH, 3, 0, key))  # ADB_AUTH_RSAPUBLICKEY
        got = "none"
        try:
            cmd, *_ = c.recv_packet(timeout=3)
            got = CMD_NAMES.get(cmd, hex(cmd))
        except (socket.timeout, EOFError, OSError):
            got = "closed"
        out.append(got)
        c.close()
    return "CNXN" not in out, f"replies={out}"


@scenario("A03", "[auth] OPEN before authentication is not served")
def a03():
    c = Conn(port=ARGS.auth_port)
    c.cnxn()
    c.send(packet(A_OPEN, 1, 0, b"shell:echo unauth\0"))
    got = b""
    try:
        while True:
            cmd, a0, a1, data = c.recv_packet(timeout=2)
            if cmd in (A_OKAY, A_WRTE):
                got += data or b"<OKAY>"
    except (socket.timeout, EOFError, OSError):
        pass
    c.close()
    return b"unauth" not in got and b"<OKAY>" not in got, f"received={got[:40]!r}"


# ---------------------------------------------------------------------------------------------

def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5555)
    ap.add_argument("--container", default="redroid-15")
    ap.add_argument("--auth-port", type=int, default=0)
    ap.add_argument("--auth-host", default="")
    ap.add_argument("--only", default="")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", default="")
    ap.add_argument("--label", default="")
    ARGS = ap.parse_args()
    random.seed(ARGS.seed)
    only = {x.strip() for x in ARGS.only.split(",") if x.strip()}

    pid0 = adbd_pid()
    base0 = stats(pid0)
    print(f"# target {ARGS.label or ''} {ARGS.host}:{ARGS.port} adbd pid={pid0} {base0}")
    ok0, d0 = healthy()
    if not ok0:
        print(f"target unhealthy before tests: {d0}")
        return 2

    results = []
    for sid, title, fn in SCENARIOS:
        if only and sid not in only:
            continue
        if sid.startswith("A") and not ARGS.auth_port:
            continue
        port = ARGS.auth_port if sid.startswith("A") else None
        pid = adbd_pid() if port is None else None
        base = stats(pid) if pid else None
        t0 = time.time()
        try:
            ok, detail = fn()
        except Exception as e:  # noqa: BLE001
            ok, detail = False, f"exception {type(e).__name__}: {e}"
        problems = []
        if port is None:
            after = settle(base, pid)
            pid_now = adbd_pid()
            if pid_now != pid:
                problems.append(f"adbd pid changed {pid}->{pid_now} (crash/restart)")
            elif after and base:
                if after["fds"] > base["fds"] + 1:
                    problems.append(f"fd leak {base['fds']}->{after['fds']}")
                if after["children"] > base["children"]:
                    problems.append(f"children left {base['children']}->{after['children']}")
                if after["rss_kb"] - base["rss_kb"] > 64 * 1024:
                    problems.append(f"RSS +{(after['rss_kb'] - base['rss_kb']) // 1024} MiB")
            h_ok, h_detail = healthy()
        else:
            h_ok, h_detail = healthy()  # main daemon must be unaffected
        if not h_ok:
            problems.append(f"health check failed: {h_detail}")
        passed = ok and not problems
        results.append({"id": sid, "title": title, "pass": passed, "expectation": ok,
                        "detail": detail, "problems": problems,
                        "secs": round(time.time() - t0, 1)})
        mark = "PASS" if passed else "FAIL"
        extra = f"  !! {'; '.join(problems)}" if problems else ""
        print(f"{mark} {sid} {title} — {detail}{extra}", flush=True)

    pid1 = adbd_pid()
    print(f"# done: {sum(r['pass'] for r in results)}/{len(results)} passed; "
          f"adbd pid {pid0}->{pid1}; stats {base0} -> {stats(pid1)}")
    if ARGS.json:
        with open(ARGS.json, "w") as f:
            json.dump({"label": ARGS.label, "results": results}, f, indent=1)
    return 0 if all(r["pass"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
