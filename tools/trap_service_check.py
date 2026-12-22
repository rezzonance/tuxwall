#!/usr/bin/env python3
"""Honeypot trap service (3.6.3): pkg/usr/local/sbin/tuxwall-trap + its
dashboard side (www/includes/trap_ctl.py, deception.py), sandboxed:

  python3 tools/trap_service_check.py

Since 3.6.3 the dashboard (root) never accepts or reads a trap connection: it
binds the trap ports, hands the listening sockets to tuxwall-trap over a Unix
socket (SCM_RIGHTS) and closes its own copies; the unprivileged service
accepts, holds and reports. This check runs the real daemon as this user,
on loopback only (127.0.0.x, kernel-chosen high ports, a control socket in a
temp dir, every process stopped by its pid):

- the daemon end to end: handshake, listeners served after the handover
  (the test process keeps no copy), open/close/drop/lan events, the per-IP
  and total caps, the tarpit dribble (one NUL byte per tick, client data
  read and thrown away), the maximum hold, the LAN / own-address guard and
  its refresh, the accept rate cap, a dropped control connection closes
  every listener and held connection (and the daemon waits for the next),
  "stop" reports the closes, a new control connection replaces the old one,
  bad listen requests (wrong fd count, not listening, not a socket) are
  refused, garbage from the dashboard side ends the session, a peer whose
  uid is not allowed is refused (SO_PEERCRED), SIGTERM removes the socket;
- hostile daemon input against the dashboard: every malformed or
  implausible line raises ProtocolError (pure, trap_ctl.Channel.parse), and
  end to end through apply_honeypot with a fake daemon: the dashboard
  disconnects it, removes the ufw rule, shows an error, retries, and no
  daemon-supplied text reaches a firewall call or the log; a silent daemon
  is dropped after an unanswered ping;
- fail closed: no daemon -> no listener left, the ufw rules removed, the
  waiting state names the trap service; once the daemon runs the waiting
  loop starts the traps and reopens the rules; killing the daemon removes
  the rules at once and retries; a missing account or a socket served by
  another uid is refused;
- the unit's sandbox (own user, no capabilities, strict sandbox lines);
- static: deception.py makes no accept()/recv()/send() call at all, the
  only recv() of trap_ctl.py is the control channel's readline, the daemon
  imports the standard library only; packaging (postinst/prerm/postrm,
  Services page, CI).
Addresses: loopback and documentation ranges only.
"""
import ast
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True
import api_harness  # noqa: E402

DAEMON = os.path.join(ROOT, "pkg", "usr", "local", "sbin", "tuxwall-trap")
UNIT = os.path.join(ROOT, "pkg", "etc", "systemd", "system", "tuxwall-trap.service")
DECEPTION = os.path.join(ROOT, "www", "includes", "deception.py")
TRAPCTL = os.path.join(ROOT, "www", "includes", "trap_ctl.py")
TMP = tempfile.mkdtemp(prefix="trap-service-check-")
SRC = "203.0.113.9"           # a scanner (documentation range)

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


def load_trapctl():
    spec = importlib.util.spec_from_file_location("trap_ctl_check", TRAPCTL)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


TC = load_trapctl()


# ── helpers ──────────────────────────────────────────────────────────────────
PROCS = []


def start_daemon(name, allow_uid=None):
    """The real tuxwall-trap as this user; control socket TMP/<name>/control.sock."""
    d = os.path.join(TMP, name)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "control.sock")
    err = open(os.path.join(d, "stderr"), "w")
    args = [sys.executable, "-I", DAEMON, "run", "--socket", path]
    if allow_uid is not None:
        args += ["--allow-uid", str(allow_uid)]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=err)
    PROCS.append(p)
    deadline = time.time() + 10
    while time.time() < deadline and not os.path.exists(path):
        if p.poll() is not None:
            break
        time.sleep(0.05)
    return p, path, os.path.join(d, "stderr")


def stop_daemon(p, sig=signal.SIGTERM):
    if p.poll() is None:
        p.send_signal(sig)          # by pid: only processes this check started
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)


def listener(host="127.0.0.1", listen=True):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, 0))
    if listen:
        s.listen(32)
    return s


def connect(port, host="127.0.0.1", src=None):
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.settimeout(3)
    if src:
        c.bind((src, 0))
    c.connect((host, port))
    return c


def closed_by_peer(c, wait=2.0):
    """True when the server closed this connection (EOF or reset) within `wait` s;
    tarpit NUL bytes are skipped."""
    deadline = time.time() + wait
    while time.time() < deadline:
        c.settimeout(max(0.05, deadline - time.time()))
        try:
            data = c.recv(64)
        except socket.timeout:
            return False
        except OSError:
            return True
        if not data:
            return True
    return False


def refused(port, host="127.0.0.1"):
    try:
        c = connect(port, host)
    except (ConnectionRefusedError, socket.timeout, OSError):
        return True
    c.close()
    return False


def collect(ch, pred, timeout=5.0):
    """Events (validated by trap_ctl) until pred(events) or the timeout."""
    evs = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        line = ch.readline(max(0.01, deadline - time.monotonic()))
        if line is None:
            break
        evs.append(ch.parse(line))
        if pred(evs):
            break
    return evs


def kinds(evs, k):
    return [e for e in evs if e["ev"] == k]


def listen_inodes(port, host_hex="0100007F"):
    want = "%s:%04X" % (host_hex, port)
    out = set()
    with open("/proc/net/tcp") as f:
        for line in f.readlines()[1:]:
            parts = line.split()
            if parts[1] == want and parts[3] == "0A":
                out.add(parts[9])
    return out


def my_socket_inodes():
    out = set()
    for fd in os.listdir("/proc/self/fd"):
        try:
            link = os.readlink("/proc/self/fd/" + fd)
        except OSError:
            continue
        if link.startswith("socket:["):
            out.add(link[8:-1])
    return out


LIMITS = {"total": 6, "per_ip": 3, "hold": 2.5, "tick": 0.2, "rate": 200}


def handover(ch, socks, lan=("192.0.2.0/24",), own=(), limits=None):
    lst = [("v4:%d" % s.getsockname()[1], s.getsockname()[1], s) for s in socks]
    ch.listen(lst, list(lan), list(own), dict(limits or LIMITS))
    for s in socks:
        s.close()               # like the dashboard: no copy kept
    return [p for _l, p, _s in lst]


# ── 1. the daemon end to end ────────────────────────────────────────────────
def t_daemon():
    p, path, errlog = start_daemon("main", allow_uid=os.getuid())
    check(p.poll() is None and os.path.exists(path), "daemon started, control socket created")
    if p.poll() is not None:
        return
    check(oct(os.stat(path).st_mode & 0o777) == "0o600", "control socket mode 0600")
    TC.TRAP_SOCK, TC.TRAP_UID = path, os.getuid()
    clients = []
    try:
        ch = TC.Channel.open()
        check(ch is not None, "handshake: hello / hello")
        p1, p2 = handover(ch, [listener(), listener()])
        check(ch.ready, "listen -> ready with exactly the handed listener ids")
        check(listen_inodes(p1) and not (listen_inodes(p1) & my_socket_inodes()),
              "after the handover only the daemon holds the listener")
        # open + dribble
        c1 = connect(p1)
        clients.append(c1)
        evs = collect(ch, lambda e: kinds(e, "open"))
        o = kinds(evs, "open")
        check(len(o) == 1 and o[0]["src"] == "127.0.0.1" and o[0]["port"] == p1 and o[0]["id"] == 1,
              "open event: source, port, id (%r)" % evs)
        c1.settimeout(2)
        got = b""
        deadline = time.time() + 2
        while len(got) < 3 and time.time() < deadline:
            got += c1.recv(16)
        check(len(got) >= 3 and set(got) == {0}, "tarpit: one NUL byte per tick (%r)" % got)
        c1.sendall(b"GET / HTTP/1.0\r\n\r\n" * 50)     # read and thrown away
        time.sleep(0.3)
        check(not closed_by_peer(c1, 0.5), "client data is read and dropped, the trap holds")
        # per-IP cap (3): two more held on the other port, the 4th dropped
        for _ in range(3):
            clients.append(connect(p2))
        evs = collect(ch, lambda e: len(kinds(e, "open")) + len(kinds(e, "drop")) >= 3)
        check(len(kinds(evs, "open")) == 2 and [d["src"] for d in kinds(evs, "drop")] == ["127.0.0.1"],
              "per-IP cap: 3 held, the next dropped and reported (%r)" % evs)
        check(closed_by_peer(clients[-1]), "dropped client sees a close")
        # total cap (6): three from 127.0.0.3 held, 127.0.0.4 dropped
        for src in ("127.0.0.3", "127.0.0.3", "127.0.0.3", "127.0.0.4"):
            clients.append(connect(p1, src=src))
        evs = collect(ch, lambda e: len(kinds(e, "open")) + len(kinds(e, "drop")) >= 4)
        check(len(kinds(evs, "open")) == 3 and [d["src"] for d in kinds(evs, "drop")] == ["127.0.0.4"],
              "total cap: 6 held overall, the next dropped (%r)" % evs)
        check(len(ch.active) == 6, "the dashboard side counts 6 open connections")
        # close by the client
        c1.close()
        evs = collect(ch, lambda e: kinds(e, "close"))
        c = kinds(evs, "close")
        check(len(c) == 1 and c[0]["id"] == 1 and c[0]["sent"] >= 3 and c[0]["dur"] > 0.4,
              "close event: id, bytes sent, duration (%r)" % c)
        # maximum hold (2.5 s): the other five are closed by the daemon
        evs = collect(ch, lambda e: len(kinds(e, "close")) >= 5, timeout=6)
        c = kinds(evs, "close")
        check(len(c) == 5 and all(e["dur"] >= 2.4 and e["sent"] <= LIMITS["hold"] / LIMITS["tick"] + 2 for e in c),
              "maximum hold: every held connection closed after `hold` s (%r)" % c)
        check(not ch.active, "nothing open any more")
        # LAN guard and its refresh
        ch.refresh(["127.0.0.0/8"], [])
        time.sleep(0.2)
        g = connect(p1)
        clients.append(g)
        evs = collect(ch, lambda e: e)
        check([e["ev"] for e in evs] == ["lan"] and evs[0]["port"] == p1 and closed_by_peer(g),
              "LAN source: closed at once, reported as lan (%r)" % evs)
        ch.refresh(["192.0.2.0/24"], ["127.0.0.6"])
        time.sleep(0.2)
        clients.append(connect(p1, src="127.0.0.6"))
        clients.append(connect(p1, src="127.0.0.7"))
        evs = collect(ch, lambda e: len(e) >= 2)
        check([e["ev"] for e in evs] == ["lan", "open"] and evs[1]["src"] == "127.0.0.7",
              "own address closed like a LAN source; others trapped (%r)" % evs)
        # ping / pong
        ch.ping()
        evs = collect(ch, lambda e: kinds(e, "pong"))
        check(kinds(evs, "pong") and ch.ping_out is None, "ping answered")
        # control drop: everything closes, the daemon stays up
        held = clients[-1]
        ch.close()
        check(closed_by_peer(held, 3), "control connection dropped -> held connection closed")
        check(refused(p1) and refused(p2), "control connection dropped -> listeners closed")
        check(p.poll() is None, "the daemon waits for the next control connection")

        # stop: closes reported, then stopped and the end of the connection
        ch = TC.Channel.open()
        (p3,) = handover(ch, [listener()])
        clients.append(connect(p3, src="127.0.0.8"))
        collect(ch, lambda e: kinds(e, "open"))
        ch.stop()
        evs = []
        try:
            evs = collect(ch, lambda e: kinds(e, "stopped"))
            ch.readline(2)
            eof = False
        except EOFError:
            eof = True
        check([e["ev"] for e in evs] == ["close", "stopped"] and eof and refused(p3),
              "stop: close reported, stopped, connection ended, listener gone (%r)" % evs)

        # a new control connection replaces the old one
        ch1 = TC.Channel.open()
        (p4,) = handover(ch1, [listener()])
        ch2 = TC.Channel.open()
        try:
            ch1.readline(3)
            replaced = False
        except EOFError:
            replaced = True
        check(replaced and refused(p4), "a new control connection replaces the old one (its listener closed)")

        # bad listen requests are refused
        a, b = listener(), listener()
        ch2.send({"op": "listen", "listeners": [{"lid": "v4:%d" % a.getsockname()[1], "port": a.getsockname()[1]},
                                                {"lid": "v4:%d" % b.getsockname()[1], "port": b.getsockname()[1]}],
                  "lan": [], "self": [], "limits": LIMITS}, fds=[a.fileno()])
        ch2.lids = ["x"]                           # the error check needs a pending listen
        ev = ch2.parse(ch2.readline(3, need=True))
        check(ev["ev"] == "error" and "sockets for" in ev["msg"], "wrong number of sockets refused (%r)" % ev)
        a.close()
        b.close()
        ch2.close()
        for what, mk in (("not listening", lambda: listener(listen=False)),
                         ("not a socket", None)):
            ch3 = TC.Channel.open()
            if mk:
                s = mk()
                lst = [("v4:%d" % s.getsockname()[1], s.getsockname()[1], s)]
            else:
                r, w = os.pipe()
                s = type("P", (), {"fileno": lambda self, r=r: r, "close": lambda self: None})()
                lst = [("v4:1", 1, s)]
            try:
                ch3.listen(lst, [], [], LIMITS)
                ok = False
                msg = ""
            except TC.TrapError as exc:
                ok, msg = True, str(exc)
            check(ok and "refused the listeners" in msg, "%s: refused (%s)" % (what, msg))
            if mk:
                s.close()
            else:
                os.close(r)
                os.close(w)
            ch3.close()

        # accept rate cap: rate 5/s, 15 clients at once
        ch = TC.Channel.open()
        (p5,) = handover(ch, [listener()], limits=dict(LIMITS, rate=5, per_ip=100, total=100, hold=30))
        t0 = time.monotonic()
        for i in range(15):
            clients.append(connect(p5, src="127.0.1.%d" % (i + 1)))
        early = collect(ch, lambda e: False, timeout=0.3)
        late = early + collect(ch, lambda e: len(early) + len(e) >= 15, timeout=6)
        took = time.monotonic() - t0
        # per-second windows: 0.3 s can touch two of them (<= 2 x rate); 15 at 5/s need 3 windows
        check(len(early) <= 10, "accept rate: at most `rate` accepts a second (%d in 0.3 s)" % len(early))
        check(len(kinds(late, "open")) == 15 and took >= 1.0,
              "accept rate: the rest accepted in the next seconds (%d in %.1f s)" % (len(late), took))
        ch.close()

        # garbage from the control side ends the session
        g = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        g.settimeout(3)
        g.connect(path)
        g.sendall(b"not json\n")
        try:
            gone = g.recv(10) == b""
        except OSError:
            gone = True
        g.close()
        check(gone, "an unreadable control line ends the session")
        check(p.poll() is None, "the daemon survives a bad control session")
    finally:
        for c in clients:
            c.close()
        stop_daemon(p)
    check(p.returncode == 0 and not os.path.exists(path), "SIGTERM: clean exit, control socket removed")


def t_peer_refused():
    if os.getuid() == 0:
        print("SKIP t_peer_refused: running as root")
        return
    p, path, errlog = start_daemon("rootonly")          # default: only uid 0 may connect
    try:
        TC.TRAP_SOCK, TC.TRAP_UID = path, os.getuid()
        try:
            TC.Channel.open()
            ok, msg = False, ""
        except TC.TrapError as exc:
            ok, msg = True, str(exc)
        check(ok and "closed the control connection" in msg, "non-root peer refused (%s)" % msg)
        time.sleep(0.2)
        check("refused a control connection from uid %d" % os.getuid() in open(errlog).read(),
              "the refusal is logged with the uid")
    finally:
        stop_daemon(p)
    check(os.geteuid() != 0 and "if os.geteuid() == 0:" in open(DAEMON).read(),
          "the daemon refuses to run as root")


# ── 2. hostile daemon input against the dashboard ───────────────────────────
class NoSock:
    def close(self):
        pass

    def shutdown(self, how):
        pass


def fresh(ports=(23, 445)):
    ch = TC.Channel(NoSock())
    ch.lids = ["v4:%d" % p for p in ports]
    ch.open_lids = set(ch.lids)
    ch.ports = set(ports)
    ch.limits = {"total": 4, "per_ip": 2, "hold": 100, "tick": 10, "rate": 200}
    ch.ready = True
    return ch


def t_hostile_parse():
    now = time.time()
    good = fresh()
    ok = good.parse(json.dumps({"ev": "open", "id": 5, "src": SRC, "port": 23, "t": now}).encode())
    check(ok["src"] == SRC and good.active == {5: SRC}, "a well-formed open is accepted")
    o = lambda **kw: dict({"ev": "open", "id": 9, "src": SRC, "port": 23, "t": now}, **kw)    # noqa: E731
    bad = [
        ("line too long", b'{"ev":"lan","port":23,"x":"' + b"A" * 600 + b'"}'),
        ("invalid UTF-8", b'{"ev":"lan","port":23\xff}'),
        ("NaN", b'{"ev":"close","id":5,"dur":NaN,"sent":1}'),
        ("Infinity", b'{"ev":"close","id":5,"dur":Infinity,"sent":1}'),
        ("1e999", b'{"ev":"close","id":5,"dur":1e999,"sent":1}'),
        ("huge integer", b'{"ev":"lan","port":' + b"9" * 40 + b"}"),
        ("duplicate key", b'{"ev":"lan","port":23,"port":445}'),
        ("not an object", b'["lan",23]'),
        ("deep nesting", b"[" * 5000 + b"]" * 5000),
        ("unknown event", json.dumps({"ev": "exec", "cmd": "reboot"}).encode()),
        ("extra key", json.dumps({"ev": "lan", "port": 23, "cmd": "id"}).encode()),
        ("missing key", json.dumps({"ev": "open", "id": 9, "src": SRC, "port": 23}).encode()),
        ("bool as port", json.dumps({"ev": "lan", "port": True}).encode()),
        ("port not handed over", json.dumps({"ev": "lan", "port": 22}).encode()),
        ("port 0", json.dumps({"ev": "lan", "port": 0}).encode()),
        ("port as string", json.dumps({"ev": "lan", "port": "23"}).encode()),
        ("shell metacharacters", json.dumps(o(src="203.0.113.9; reboot")).encode()),
        ("format string", json.dumps(o(src="%s%s%n")).encode()),
        ("scope id", json.dumps(o(src="fe80::1%eth0")).encode()),
        ("v4-mapped", json.dumps(o(src="::ffff:203.0.113.9")).encode()),
        ("non-canonical v6", json.dumps(o(src="2001:DB8:0::1")).encode()),
        ("leading zero", json.dumps(o(src="203.0.113.09")).encode()),
        ("spaces", json.dumps(o(src=" 203.0.113.9")).encode()),
        ("source as number", json.dumps(o(src=3405803785)).encode()),
        ("id reused", json.dumps(o(id=5)).encode()),
        ("id going back", json.dumps(o(id=4)).encode()),
        ("id zero", json.dumps(o(id=0)).encode()),
        ("id huge", json.dumps(o(id=2 ** 60)).encode()),
        ("time far off", json.dumps(o(t=now - 86400)).encode()),
        ("close unknown id", json.dumps({"ev": "close", "id": 77, "dur": 1.0, "sent": 1}).encode()),
        ("negative duration", json.dumps({"ev": "close", "id": 5, "dur": -1.0, "sent": 1}).encode()),
        ("duration past the hold", json.dumps({"ev": "close", "id": 5, "dur": 1e6, "sent": 1}).encode()),
        ("too many bytes sent", json.dumps({"ev": "close", "id": 5, "dur": 1.0, "sent": 10 ** 6}).encode()),
        ("bad errno name", json.dumps({"ev": "aerr", "port": 23, "err": "E; rm -rf /"}).encode()),
        ("unknown listener", json.dumps({"ev": "lclosed", "lid": "v4:22"}).encode()),
        ("pong without ping", json.dumps({"ev": "pong", "n": 1}).encode()),
        ("stopped without stop", json.dumps({"ev": "stopped"}).encode()),
        ("hello again", json.dumps({"ev": "hello", "v": 1}).encode()),
        ("ready again", json.dumps({"ev": "ready", "lids": ["v4:23", "v4:445"]}).encode()),
        ("error after ready", json.dumps({"ev": "error", "msg": "x"}).encode()),
    ]
    for name, line in bad:
        ch = fresh()
        ch.parse(json.dumps({"ev": "open", "id": 5, "src": SRC, "port": 23, "t": now}).encode())
        try:
            ch.parse(line)
            raised = False
        except TC.ProtocolError:
            raised = True
        except Exception as exc:            # anything else would crash the reader thread unhandled
            raised = False
            print("  unexpected %s for %s" % (type(exc).__name__, name))
        check(raised, "hostile line refused: %s" % name)
    # counts: never more open than the limits this side sent
    ch = fresh()
    ch.parse(json.dumps(o(id=1)).encode())
    ch.parse(json.dumps(o(id=2)).encode())
    try:
        ch.parse(json.dumps(o(id=3)).encode())
        r = False
    except TC.ProtocolError:
        r = True
    check(r, "per-IP limit enforced on the daemon's word")
    ch = fresh()
    for i in range(4):
        ch.parse(json.dumps(o(id=i + 1, src="203.0.113.%d" % (i + 1))).encode())
    try:
        ch.parse(json.dumps(o(id=9, src="198.51.100.1")).encode())
        r = False
    except TC.ProtocolError:
        r = True
    check(r, "total limit enforced on the daemon's word")
    # rate: more than MAX_EVENTS_PER_S in one second
    ch = fresh()
    line = json.dumps({"ev": "lan", "port": 23}).encode()
    try:
        for _ in range(TC.MAX_EVENTS_PER_S + 1):
            ch.parse(line, now=1000.5)
        r = False
    except TC.ProtocolError:
        r = True
    check(r, "event rate capped (%d a second)" % TC.MAX_EVENTS_PER_S)
    # not ready yet: no trap event before the listeners were confirmed
    ch = fresh()
    ch.ready = False
    try:
        ch.parse(line)
        r = False
    except TC.ProtocolError:
        r = True
    check(r, "no trap event before ready")
    # stream level: an endless line / a flood of lines
    a, b = socket.socketpair()
    try:
        ch = TC.Channel(a)
        b.sendall(b"x" * (TC.MAX_LINE + 10))
        try:
            ch.readline(1)
            r = False
        except TC.ProtocolError:
            r = True
        check(r, "a line without end is cut off at MAX_LINE")
    finally:
        a.close()
        b.close()


# ── the dashboard, loaded once (subprocess / firewall / ban stubbed) ────────
class Dash:
    A = None


def dash():
    if Dash.A is None:
        Dash.A = api_harness.load_module(name="api_server_trap_check")
    return Dash.A


class Rec:
    def __init__(self):
        self.deny, self.allow, self.catch, self.wait = [], [], [], []


def setup_dash(conf, ctl_path, uid=None):
    A = dash()
    D = A._dec
    rec = Rec()
    D._honey_load_conf = lambda: dict(conf)
    D._HONEY_CONF_CACHE.update(ts=0.0, conf=None)
    D._honey_wan_ip = lambda: "127.0.0.2"
    D._honey_wan6 = lambda: None
    D._honey_lan_nets = lambda: [A.ipaddress.ip_network("192.0.2.0/24")]
    D._honey_ufw_deny = lambda p: rec.deny.append(p)
    D._honey_ufw_allow = lambda p: rec.allow.append(p) or True
    D._honey_catch = lambda ip, port, auto: rec.catch.append(ip)
    D._honey_wait_for_wan = lambda: rec.wait.append(1)
    D._honey_log = lambda line, D=D: D.HONEY_STATE["log"].append("[t] " + str(line))

    class NoRun:
        def run(self, *a, **k):
            raise AssertionError("subprocess in the trap check: %r" % (a,))
    D.subprocess = NoRun()
    D._trapctl.TRAP_SOCK = ctl_path
    D._trapctl.TRAP_UID = os.getuid() if uid is None else uid
    D.HONEY_TICK = 0.2
    D._HONEY_CATCH_RATE.update(win=0, n=0, logged=0)
    with D.HONEY_APPLY_LOCK:
        D.HONEY_STATE.update(listening=False, error=None, waiting_since=None, waiter=None, log=[],
                             last_fail=None, wait_causes=[], fw_closed=False, trap=None, ports=[],
                             sockets={}, wan_ip=None, wan_ip6=None)
        D.HONEY_STATE["active"].clear()
        D.HONEY_STATE["per_ip"].clear()
        D.HONEY_STATE["hits"].clear()
        for k in D.HONEY_STATE["stats"]:
            D.HONEY_STATE["stats"][k] = 0
    D.HONEY_STATE["watchdog"] = type("W", (), {"is_alive": lambda self: True})()   # no 60 s watchdog thread
    return D, rec


def wait_for(fn, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(0.05)
    return fn()


def free_port(host="127.0.0.2"):
    s = socket.socket()
    s.bind((host, 0))
    port = s.getsockname()[1]
    s.close()
    return port


class FakeDaemon(threading.Thread):
    """A hostile tuxwall-trap: a correct handshake, then the given lines."""

    def __init__(self, path, lines, ready_ok=True):
        super().__init__(daemon=True)
        self.path, self.lines, self.ready_ok = path, lines, ready_ok
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(2)
        self.got_fds = 0
        self.closed = threading.Event()

    def run(self):
        conn, _ = self.srv.accept()
        conn.settimeout(5)
        f = b""
        fds_all = []
        try:
            replied = False
            while f.count(b"\n") < 2:
                data, fds, _fl, _ad = socket.recv_fds(conn, 65536, 64)
                fds_all += fds
                if not data:
                    return
                f += data
                if not replied and b"\n" in f:
                    conn.sendall(b'{"ev":"hello","v":1}\n')
                    replied = True
            listen = f.split(b"\n")[1]
            spec = json.loads(listen)["listeners"]
            self.got_fds = len(fds_all)
            for fd in fds_all:
                os.close(fd)             # this fake never serves them
            conn.sendall(json.dumps({"ev": "ready", "lids": [s["lid"] for s in spec]}).encode() + b"\n")
            time.sleep(0.2)
            for ln in self.lines:
                conn.sendall(ln if ln.endswith(b"\n") else ln + b"\n")
            # stay until the dashboard hangs up
            while conn.recv(4096):
                pass
        except OSError:
            pass
        finally:
            self.closed.set()
            conn.close()
            self.srv.close()


def t_hostile_e2e():
    """A hostile daemon through the real apply_honeypot: disconnected, rule removed, error
    shown, retried; its text never reaches a firewall call or the log."""
    now = time.time()
    cases = [
        ("shell injection in the source", lambda p: [json.dumps({"ev": "open", "id": 1, "src": "203.0.113.9; reboot #",
                                                                 "port": p, "t": now}).encode()]),
        ("format string in the source", lambda p: [json.dumps({"ev": "drop", "src": "%s%n{0}", "port": p}).encode()]),
        ("a port it was not given", lambda p: [json.dumps({"ev": "drop", "src": SRC, "port": 22}).encode()]),
        ("more opens than the limits", lambda p: [json.dumps({"ev": "open", "id": i + 1, "src": SRC, "port": p,
                                                               "t": now}).encode() for i in range(9)]),
        ("an endless line", lambda p: [b"{" + b"A" * 5000]),
        ("binary garbage", lambda p: [b"\x00\xff\xfe reboot"]),
        ("unknown command", lambda p: [json.dumps({"ev": "exec", "cmd": "ufw disable"}).encode()]),
    ]
    for i, (name, mk) in enumerate(cases):
        port = free_port()
        conf = {"enabled": True, "ports": [port], "auto_ban": True, "ban_threshold": 1}
        path = os.path.join(TMP, "fake%d.sock" % i)
        D, rec = setup_dash(conf, path)
        fake = FakeDaemon(path, mk(port))
        fake.start()
        r = D.apply_honeypot(conf, touch_ufw=True)
        check(r.get("ok") and rec.allow == [port] and fake.got_fds == 1, "%s: handed over first (%r)" % (name, r))
        lost = wait_for(lambda: D.HONEY_STATE["trap"] is None and not D.HONEY_STATE["listening"])
        check(lost and fake.closed.wait(3), "%s: the daemon is disconnected" % name)
        # _honey_trap_lost flips the state first, then releases the slots, removes the rules and
        # sets the error (its last step): wait for that last step before looking at the rest
        wait_for(lambda: bool(D.HONEY_STATE["error"]))
        check(rec.deny == [port] and D.HONEY_STATE["fw_closed"], "%s: the ufw rule removed at once (%r)" % (name, rec.deny))
        err = D.HONEY_STATE["error"] or ""
        check(err.startswith("trap service lost (trap service misbehaved") and rec.wait == [1],
              "%s: error shown, start retried (%r)" % (name, err))
        logs = " ".join(D.HONEY_STATE["log"])
        check(not any(x in logs for x in ("reboot", "%n", "ufw disable", "AAAA")),
              "%s: no daemon text in the log" % name)
        # the first 8 opens of "more opens than the limits" were legal: that source is caught once
        want = [SRC] if name == "more opens than the limits" else []
        check(rec.catch == want and not D.HONEY_STATE["active"],
              "%s: no more caught than the legal events allow (%r), nothing held" % (name, rec.catch))
    # a legal report: the only listener failed -> its rule goes, the connection ends, retried
    port = free_port()
    conf = {"enabled": True, "ports": [port], "auto_ban": True, "ban_threshold": 1}
    path = os.path.join(TMP, "lclosed.sock")
    D, rec = setup_dash(conf, path)
    fake = FakeDaemon(path, [json.dumps({"ev": "lclosed", "lid": "v4:%d" % port}).encode()])
    fake.start()
    D.apply_honeypot(conf, touch_ufw=True)
    check(wait_for(lambda: D.HONEY_STATE["trap"] is None) and rec.deny == [port] and rec.wait == [1]
          and (D.HONEY_STATE["error"] or "").startswith("trap service lost (every trap listener failed)"),
          "a failed listener: rule removed, the last one ends the connection and the start is retried (%r %r)"
          % (rec.deny, D.HONEY_STATE["error"]))
    # a silent daemon: pinged, no pong -> dropped
    port = free_port()
    conf = {"enabled": True, "ports": [port], "auto_ban": True, "ban_threshold": 1}
    path = os.path.join(TMP, "silent.sock")
    D, rec = setup_dash(conf, path)
    real_ping = D.HONEY_TRAP_PING
    D.HONEY_TRAP_PING = 0.3
    try:
        fake = FakeDaemon(path, [])
        fake.start()
        D.apply_honeypot(conf, touch_ufw=True)
        check(wait_for(lambda: D.HONEY_STATE["trap"] is None, 4) and rec.deny == [port]
              and "no answer to a ping" in (D.HONEY_STATE["error"] or ""),
              "a silent daemon is dropped after an unanswered ping (%r)" % D.HONEY_STATE["error"])
    finally:
        D.HONEY_TRAP_PING = real_ping


# ── 3. fail closed, recovery, loss (real daemon) ────────────────────────────
def t_fail_closed():
    port = free_port()
    conf = {"enabled": True, "ports": [port], "auto_ban": True, "ban_threshold": 1}
    ctl = os.path.join(TMP, "fc", "control.sock")
    D, rec = setup_dash(conf, ctl)
    r = D.apply_honeypot(conf, touch_ufw=False)
    check(not r["ok"] and r["error"].startswith("trap service unavailable: tuxwall-trap is not running"),
          "no daemon: the start fails (%r)" % r)
    check(rec.deny == [port] and not rec.allow and D.HONEY_STATE["fw_closed"],
          "no daemon: the ufw rule removed (boot start too), none opened")
    check(not listen_inodes(port, "0200007F") and D.HONEY_STATE["trap"] is None and not D.HONEY_STATE["listening"],
          "no daemon: nothing listens on the trap port, no fallback")
    check(D._honey_wait_cause(D.HONEY_STATE["last_fail"]) == "trap", "the wait names the trap service")
    # the waiting loop starts the traps once the daemon runs, and reopens the rule
    p, path, _e = start_daemon("fc", allow_uid=os.getuid())
    clients = []
    try:
        rec.deny.clear()
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE["waiting_since"] = time.time()
        D._honey_wait_loop(sleep=lambda s: None)
        check(D.HONEY_STATE["listening"] and rec.allow == [port] and not D.HONEY_STATE["fw_closed"],
              "daemon up: the waiting loop starts the traps and reopens the rule (boot mode)")
        check(D.HONEY_STATE["error"] is None, "no error left once it listens")
        lis = listen_inodes(port, "0200007F")
        check(lis and not (lis & my_socket_inodes()), "the dashboard holds no trap socket")
        c = connect(port, host="127.0.0.2")
        clients.append(c)
        check(wait_for(lambda: len(D.HONEY_STATE["active"]) == 1) and wait_for(lambda: rec.catch == ["127.0.0.1"]),
              "a connection: held by the daemon, counted and caught by the dashboard")
        # the daemon dies: rules removed at once, retried
        stop_daemon(p, signal.SIGKILL)
        check(wait_for(lambda: not D.HONEY_STATE["listening"]) and rec.deny == [port],
              "daemon killed: the ufw rule removed at once (%r)" % rec.deny)
        check((D.HONEY_STATE["error"] or "").startswith("trap service lost (the trap service closed the connection)")
              and rec.wait == [1] and D.HONEY_STATE["fw_closed"], "daemon killed: error shown, retried")
        check(not D.HONEY_STATE["active"] and D.HONEY_STATE["traps"][-1]["sent"] == 0,
              "daemon killed: its held connections released (bytes unknown: 0)")
        check(closed_by_peer(c, 3), "daemon killed: the scanner connection is gone too")
    finally:
        for c in clients:
            c.close()
        stop_daemon(p)
        D.HONEY_STATE["trap"] = None
    # account missing / socket served by someone else
    p, path, _e = start_daemon("uid", allow_uid=os.getuid())
    try:
        T = D._trapctl
        T.TRAP_SOCK = path
        T.TRAP_UID, real_user = None, T.TRAP_USER
        T.TRAP_USER = "tuxwall-trap-check-missing"
        try:
            T.Channel.open()
            msg = ""
        except T.TrapError as exc:
            msg = str(exc)
        check("account does not exist" in msg, "no tuxwall-trap account: refused (%s)" % msg)
        T.TRAP_USER = real_user
        T.TRAP_UID = os.getuid() + 1
        try:
            T.Channel.open()
            msg = ""
        except T.TrapError as exc:
            msg = str(exc)
        check("served by uid %d" % os.getuid() in msg, "control socket served by another uid: refused (%s)" % msg)
    finally:
        stop_daemon(p)


# ── 4. unit file ─────────────────────────────────────────────────────────────
def t_unit():
    lines = [ln.strip() for ln in open(UNIT).read().splitlines() if ln.strip() and not ln.startswith("#")]
    kv = {}
    for ln in lines:
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv.setdefault(k, []).append(v)

    def one(k):
        return kv.get(k, [None])[-1]
    check(one("User") == "tuxwall-trap" and one("Group") == "tuxwall-trap", "own system account")
    check(kv.get("CapabilityBoundingSet") == [""], "CapabilityBoundingSet= empty: no capability at all")
    check(all(v == "" for v in kv.get("AmbientCapabilities", [""])), "no ambient capabilities")
    for k, v in (("NoNewPrivileges", "yes"), ("ProtectSystem", "strict"), ("ProtectHome", "yes"),
                 ("PrivateTmp", "yes"), ("PrivateDevices", "yes"), ("ProtectKernelTunables", "yes"),
                 ("ProtectKernelModules", "yes"), ("ProtectKernelLogs", "yes"), ("ProtectControlGroups", "yes"),
                 ("RestrictNamespaces", "yes"), ("LockPersonality", "yes"), ("MemoryDenyWriteExecute", "yes"),
                 ("SystemCallFilter", "@system-service"), ("RuntimeDirectory", "tuxwall-trap"),
                 ("Restart", "always")):
        check(one(k) == v, "unit: %s=%s (%r)" % (k, v, one(k)))
    fams = set((one("RestrictAddressFamilies") or "").split())
    check(fams and fams <= {"AF_UNIX", "AF_INET", "AF_INET6"}, "address families limited (%r)" % fams)
    check(one("PrivateUsers") in (None, "no"), "no PrivateUsers (SO_PEERCRED must see uid 0)")
    check(re.match(r"^\d+M$", one("MemoryMax") or "") and int(one("MemoryMax")[:-1]) <= 256
          and 2 <= int(one("TasksMax") or 0) <= 64, "MemoryMax / TasksMax set")
    check((one("ExecStart") or "").endswith("/usr/local/sbin/tuxwall-trap run")
          and "--allow-uid" not in (one("ExecStart") or ""), "ExecStart: the daemon, control from root only")
    check("User=root" not in lines and "Before=tuxwall.service" in lines, "never root; ordered before the dashboard")


# ── 5. static ────────────────────────────────────────────────────────────────
NET_IO = {"accept", "recv", "recv_into", "recvfrom", "recvfrom_into", "recvmsg", "recv_fds",
          "send", "sendall", "sendto", "sendmsg", "send_fds", "makefile"}


def calls(path):
    """[(innermost function name or "<module>", called attribute)] of a Python file."""
    out = []

    class V(ast.NodeVisitor):
        stack = ["<module>"]

        def visit_FunctionDef(self, node):
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def visit_Call(self, node):
            if isinstance(node.func, ast.Attribute):
                out.append((self.stack[-1], node.func.attr))
            self.generic_visit(node)
    V().visit(ast.parse(open(path).read()))
    return out


def t_static():
    dec = [a for _f, a in calls(DECEPTION) if a in NET_IO]
    check(not dec, "deception.py calls no accept()/recv()/send() at all (%r)" % sorted(set(dec)))
    src = open(DECEPTION).read()
    check("socket.SOCK_STREAM" in src and "def _honey_listener(" not in src and "def _honey_tarpit(" not in src
          and "TCP_WINDOW_CLAMP" not in src, "no accept loop or tarpit left in the dashboard")
    tc = sorted({(f, a) for f, a in calls(TRAPCTL) if a in NET_IO and a != "send"})   # .send = Channel.send
    check(tc == [("readline", "recv"), ("send", "send_fds"), ("send", "sendall")],
          "trap_ctl.py: recv only in Channel.readline, socket writes only in Channel.send, no accept (%r)" % tc)
    tree = ast.parse(open(DAEMON).read())
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            mods.add((node.module or "").split(".")[0])
    std = getattr(sys, "stdlib_module_names", None)
    check(std is None or mods <= set(std), "the daemon imports the standard library only (%r)" % sorted(mods))
    check(os.access(DAEMON, os.X_OK), "the daemon is executable in the repo")
    # packaging
    post = open(os.path.join(ROOT, "pkg", "DEBIAN", "postinst")).read()
    check("trap_unit_setup()" in post and "useradd --system --user-group --no-create-home" in post,
          "postinst creates the account (tools/pkg_scripts_check.py runs it)")
    core = open(os.path.join(ROOT, "www", "includes", "core_services.py")).read()
    check('E("tuxwall-trap.service"' in core, "Services page lists the trap service")
    ci = open(os.path.join(ROOT, ".github", "workflows", "ci.yml")).read()
    check("python3 tools/trap_service_check.py" in ci, "CI runs this check")
    deb = open(os.path.join(ROOT, "tools", "deb_contents_check.py")).read()
    check('"./usr/local/sbin/tuxwall-trap": "-rwxr-xr-x"' in deb
          and '"./etc/systemd/system/tuxwall-trap.service": "-rw-r--r--"' in deb,
          "the .deb check requires the daemon and the unit")


def main():
    try:
        for t in (t_static, t_unit, t_hostile_parse, t_daemon, t_peer_refused, t_hostile_e2e, t_fail_closed):
            try:
                t()
            except Exception as exc:
                import traceback
                traceback.print_exc()
                check(False, "%s raised %r" % (t.__name__, exc))
    finally:
        for p in PROCS:
            if p.poll() is None:
                stop_daemon(p)
        shutil.rmtree(TMP, ignore_errors=True)
    print("trap_service_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
