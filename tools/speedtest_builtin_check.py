#!/usr/bin/env python3
"""Built-in speed + bufferbloat test (3.5.0, Bandwidth > Traffic Shaping),
www/includes/api_server.py, in the loopback harness (tools/api_harness.py:
fail-closed sandbox - no connection leaves the machine, so Cloudflare is
never contacted; nothing is written outside a temp dir):

  python3 tools/speedtest_builtin_check.py

A fake Cloudflare speed service (/__down?bytes=N, POST /__up, cf-ray, a
token-bucket line, per-connection caps, a slow start, latency that grows
under load, 429 / dead upload modes) runs in a child process on loopback; the
engine's base URL is pointed at it (SQM_CF_BASE, a module constant - not
configurable at run time). Checked: preflight (+ colo, User-Agent), clean
failure messages, adaptive streams (8 -> up to 32 while the rate still
grows: a multi-gigabit line limited per connection fills all of them and is
flagged "maxed" when still rising; a saturated line stops early), the
request size fallback (Cloudflare's 403 for large requests), steady-state
throughput (ramp-up + settling trimmed), stream accounting, upload, partial
results, the whole guided test with fake
ping / tc / bash (line speed: shaping lifted + restored; with shaping on:
untouched; HTTP round trips stand in for ping; graded + stored with
engine / shaped), the time limit, engine selection (Ookla only when its CLI
is installed), the start API (engine validated strictly, admin + CSRF, one
test at a time), route_policy unchanged. CPU: client CPU seconds per GB
over TLS on loopback (printed; bounded).
"""
import json
import os
import resource
import shutil
import ssl
import subprocess
import sys
import time

REAL_KILL = os.kill          # the sandbox blocks os.kill; the fake server / binaries may be signalled
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True
import api_harness  # noqa: E402

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


H = api_harness.Harness(name="api_server_speedtest_builtin")
M = H.mod
S = M._sqm          # Traffic Shaping lives in www/includes/sqm.py (3.6.0 split)
TMP = H.scratch
RealPopen = api_harness._real["subprocess.Popen"]
real_run = api_harness._real["subprocess.run"]
EMPTY = os.path.join(TMP, "empty-path")
os.makedirs(EMPTY)
os.environ["PATH"] = EMPTY                              # no real ping / tc / speedtest is ever found on PATH


def _never(*a, **k):
    raise RuntimeError("the real Ookla speedtest never runs in this check")


S.sqm_run_speedtest = _never
subprocess._USE_POSIX_SPAWN = False                    # the sandbox blocks os.posix_spawn: fork_exec instead
api_harness._allowed_dirs.append("/dev/null")         # stderr=DEVNULL for the child processes
check(S.SQM_CF_BASE == "https://speed.cloudflare.com" and "TuxWall/" in S._sqm_cf_headers()["User-Agent"],
      "production endpoint + User-Agent TuxWall/<version>")
check(S.SQM_CF_STREAMS == (8, 32) and S.SQM_CF_STREAM_STEP == 8 and S.SQM_CF_SETTLE >= 2.0 and S.SQM_CF_MEASURE >= 1.5
      and S.SQM_CF_GAIN == 0.05 and S.SQM_CF_NEW_SHARE == 0.5,
      "ramp: 8 streams, +8 per step up to 32, >= 2 s settle + >= 1.5 s measured per step, 5 %% gain / 50 %% share")
# the steps 8 -> 32 (+ one re-measure each) and the steady window fit a phase; the whole test stays about a minute
_step = S.SQM_CF_SETTLE + S.SQM_CF_MEASURE
check(S.SQM_CF_PHASE >= 4 * _step + S.SQM_CF_STEADY_MIN and S.SQM_CF_STEADY_MIN >= 5
      and S.SQM_BLOAT_IDLE + 2 * S.SQM_CF_PHASE + 8 <= S.SQM_CF_TIMEOUT <= 90,
      "phase %s s: room for 4 steps + %s s steady; whole test <= %s s <= 90" % (S.SQM_CF_PHASE, S.SQM_CF_STEADY_MIN, S.SQM_CF_TIMEOUT))
check(S.SQM_CF_DOWN_BYTES[0] < 100_000_000 and S.SQM_CF_DOWN_BYTES[0] >= 90_000_000 and list(S.SQM_CF_DOWN_BYTES) == sorted(S.SQM_CF_DOWN_BYTES, reverse=True)
      and S.SQM_CF_DOWN_BYTES[-1] == 25_000_000, "download requests: just under Cloudflare's 100 MB limit, smaller sizes to fall back to")

FAKE = r'''
import json, socket, ssl, sys, threading, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs
CERT = sys.argv[1] if len(sys.argv) > 1 else ""
CFG = {"mode": "ok", "cap": 0, "conn_cap": 0, "conn_ramp": 0, "max_bytes": 0, "warmup": 0, "lat_idle": 0.002, "lat_load": 0.0,
       "t0": time.time()}
ST = {}
LOCK = threading.Lock()
GEN = [0]
PAY = b"\x5a" * (128 * 1024)

def reset():
    ST.clear(); ST.update({"down": 0, "up": 0, "probe": 0, "sent": 0, "recv": 0, "ua": [], "active": 0, "max_active": 0, "first": 0,
                       "sizes": [], "refused": 0})
reset()

class Pace:
    def __init__(self, cap): self.cap, self.t = cap, 0.0
    def take(self, n, cap=None):
        cap = cap or self.cap
        if not cap: return 0.0
        now = time.time()
        start = max(now, self.t)
        self.t = start + n * 8.0 / cap
        return self.t - now
GLOBAL = Pace(0)

def cap_now():
    c = CFG["cap"]
    if c and CFG["warmup"] and ST["first"] and time.time() - ST["first"] < CFG["warmup"]:
        return c * 0.1
    return c

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _send(self, code, body=b"", ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body)))
        self.send_header("cf-ray", "8c0ffee000000000-TST"); self.end_headers()
        if body: self.wfile.write(body)
    def _conn(self):
        # per CONNECTION (keep-alive requests share it): a cap that ramps up like TCP slow start
        p = getattr(self, "_cp", None)
        if p is None:
            p = self._cp = Pace(0)
            p.born = time.time()
        return p
    def _pace(self, n, mine):
        with LOCK:
            w = GLOBAL.take(n, cap_now()) if CFG["cap"] else 0.0
        cc = CFG["conn_cap"]
        if cc and CFG["conn_ramp"]:
            cc *= min(1.0, 0.1 + 0.9 * (time.time() - mine.born) / CFG["conn_ramp"])
        w2 = mine.take(n, cc) if cc else 0.0
        w = max(w, w2)
        if w > 0: time.sleep(w)
    def _active(self, d):
        # a transfer cut off by the client ends after the next /__mode reset: only count it in its own generation
        with LOCK:
            if d > 0: self._gen = GEN[0]
            elif getattr(self, "_gen", None) != GEN[0]: return
            ST["active"] += d; ST["max_active"] = max(ST["max_active"], ST["active"])
            if d > 0 and not ST["first"]: ST["first"] = time.time()
    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/__stats":
            return self._send(200, json.dumps(ST).encode(), "application/json")
        if u.path != "/__down":
            return self._send(404)
        n = int(parse_qs(u.query).get("bytes", ["0"])[0])
        with LOCK:
            if len(ST["ua"]) < 50: ST["ua"].append(self.headers.get("User-Agent", ""))
        if n == 0:
            ST["probe"] += 1
            time.sleep(CFG["lat_idle"] + (CFG["lat_load"] if ST["active"] > 0 else 0.0))
            return self._send(200)
        ST["down"] += 1
        with LOCK:
            if len(ST["sizes"]) < 400: ST["sizes"].append(n)
        if CFG["mode"] == "429":
            return self._send(429, b"rate limited")
        if CFG["max_bytes"] and n > CFG["max_bytes"]:
            ST["refused"] += 1
            return self._send(403, b"x")          # what Cloudflare answers from 100 MB on
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream"); self.send_header("Content-Length", str(n))
        self.end_headers()
        mine = self._conn()
        self._active(1)
        try:
            left = n
            while left > 0:
                k = min(left, len(PAY))
                self._pace(k, mine)
                self.wfile.write(PAY[:k])
                left -= k
                with LOCK: ST["sent"] += k
        except OSError:
            self.close_connection = True
        finally:
            self._active(-1)
    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        if u.path == "/__mode":
            cfg = json.loads(self.rfile.read(n) or b"{}")
            with LOCK:
                CFG.update(cfg); reset(); GLOBAL.t = 0.0; GEN[0] += 1
            return self._send(200, b"ok")
        if u.path != "/__up":
            return self._send(404)
        ST["up"] += 1
        with LOCK:
            if len(ST["ua"]) < 50: ST["ua"].append(self.headers.get("User-Agent", ""))
        if CFG["mode"] in ("updead", "429"):
            if CFG["mode"] == "429":
                return self._send(429, b"rate limited")
            self.close_connection = True
            return self._send(500, b"no")
        mine = self._conn()
        self._active(1)
        try:
            left = n
            while left > 0:
                k = min(left, 64 * 1024)
                self._pace(k, mine)
                b = self.rfile.read(k)
                if not b: break
                left -= len(b)
                with LOCK: ST["recv"] += len(b)
        except OSError:
            self.close_connection = True
            return
        finally:
            self._active(-1)
        self._send(200, b"ok")

srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
srv.daemon_threads = True
if CERT:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(CERT + ".crt", CERT + ".key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(srv.server_address[1], flush=True)
srv.serve_forever()
'''
FAKE_PY = os.path.join(TMP, "fake_cf.py")
with open(FAKE_PY, "w") as f:
    f.write(FAKE)
servers = []
TLS = {}


def start_server(cert=""):
    p = RealPopen([sys.executable, FAKE_PY] + ([cert] if cert else []), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    port = int(p.stdout.readline().strip())
    api_harness._allowed_ports.add(port)
    servers.append(p)
    return p, port


def ctl(port, path, body=None):
    import http.client
    c = (http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=TLS[port]) if port in TLS
         else http.client.HTTPConnection("127.0.0.1", port, timeout=5))
    try:
        if body is None:
            c.request("GET", path)
        else:
            c.request("POST", path, body=json.dumps(body), headers={"Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
        return json.loads(data) if path == "/__stats" else data
    finally:
        c.close()


def mode(port, **cfg):
    base = {"mode": "ok", "cap": 0, "conn_cap": 0, "conn_ramp": 0, "max_bytes": 0, "warmup": 0, "lat_idle": 0.002, "lat_load": 0.0}
    base.update(cfg)
    ctl(port, "/__mode", base)


try:
    srv, PORT = start_server()
    BASE = "http://127.0.0.1:%d" % PORT
    S.SQM_CF_BASE = BASE
    # scaled-down timings for the harness (the real ones: 2 s settle, 1.5 s measured, >= 5 s steady, 24 s phases)
    S.SQM_CF_SETTLE, S.SQM_CF_MEASURE, S.SQM_CF_STEADY_MIN, S.SQM_CF_PHASE = 1.0, 1.0, 3.0, 8

    # ── preflight + failure messages ───────────────────────────────────────
    mode(PORT)
    rtt, colo = S.sqm_cf_preflight()
    st = ctl(PORT, "/__stats")
    check(colo == "TST" and 0 <= rtt < 1000 and st["ua"] == ["TuxWall/%s" % M.TUXWALL_VERSION],
          "preflight: reachable, colo from cf-ray, User-Agent TuxWall/<version> (%s %s %s)" % (rtt, colo, st["ua"]))
    closed = PORT + 1 if PORT < 65000 else PORT - 1
    api_harness._allowed_ports.add(closed)
    try:
        S.sqm_cf_preflight("http://127.0.0.1:%d" % closed)
        check(False, "preflight: a closed port is an error")
    except S.SqmCfError as exc:
        check("unreachable" in str(exc) and "refused" in str(exc) and "Traceback" not in str(exc), "preflight: unreachable -> %s" % exc)
    import socket as _s
    check("no DNS answer" in S._sqm_cf_reason(_s.gaierror(-2, "Name or service not known")), "reason: DNS failure -> no internet?")
    check(S._sqm_cf_reason(_s.timeout()) == "timed out" and S._sqm_cf_reason(ConnectionResetError()) == "connection reset"
          and "unreachable" in S._sqm_cf_reason(OSError(101, "x")), "reason: timeout / reset / network unreachable")
    mode(PORT, mode="429")
    try:
        S.sqm_cf_preflight()
        check(True, "preflight: bytes=0 still answers while __down payloads get 429")
    except S.SqmCfError:
        check(False, "preflight: bytes=0 still answers while __down payloads get 429")

    # ── rate maths ─────────────────────────────────────────────────────────
    smp = [(0.0, 0), (1.0, 1_000_000), (2.0, 3_000_000), (3.0, 6_000_000), (4.0, 9_000_000)]
    check(S._sqm_cf_rate(smp, 2.0, 4.0) == 24e6 and S._sqm_cf_rate(smp, 0, 4) == 18e6 and S._sqm_cf_rate(smp, 5, 6) is None,
          "rate: bits/s over a window of cumulative samples")

    def phase(d, dur, **cfg):
        mode(PORT, **cfg)
        ph = S.SqmCfPhase(d, dur).run()
        return ph, ctl(PORT, "/__stats")

    def mbit(x):
        return round((x or 0) / 1e6)

    # ── adaptive streams: a multi-gigabit line Cloudflare serves at ~60 Mbit/s per connection ──
    # 2 Gbit/s in total, 60 Mbit/s per connection after a slow-start-like ramp (10 % -> 100 % over 0.6 s):
    # only (nearly) all 32 connections fill it; the 3.5.0 ramp stopped at 8 (~440 Mbit/s)
    ph, st = phase("down", 12, cap=2e9, conn_cap=60e6, conn_ramp=0.6)
    print("multi-gig (60 Mbit/conn, 2 Gbit total): streams %d, steady %d Mbit, %s Mbit/conn, steps %s, maxed %s"
          % (ph["streams"], mbit(ph["bps"]), mbit(ph["per_stream_bps"]), ph["steps"], ph["maxed"]))
    check(ph["streams"] >= 28 and st["max_active"] <= 32, "multi-gig: >= 28 streams (%d, server saw %d at once)" % (ph["streams"], st["max_active"]))
    check(abs((ph["bps"] or 0) - 2e9) / 2e9 <= 0.10, "multi-gig: steady state within 10 %% of the 2 Gbit line (%d Mbit)" % mbit(ph["bps"]))
    check(ph["maxed"] is True and abs((ph["per_stream_bps"] or 0) - 60e6) / 60e6 < 0.15,
          "multi-gig: still rising with all 32 busy at ~60 Mbit each -> maxed (%s, %d Mbit/conn)" % (ph["maxed"], mbit(ph["per_stream_bps"])))
    check([n for n, _ in ph["steps"]] == [8, 16, 24, 32] and ph["steady"][0] >= ph["t0"] + 6 + S.SQM_CF_SETTLE - 0.3,
          "multi-gig: 8 -> 16 -> 24 -> 32, the steady window starts after the last streams settled %s" % ph["steps"])
    # 75 Mbit/s per connection: 32 streams hit the 2 Gbit total - still 32, but each connection lost a share -> not maxed
    ph, st = phase("down", 12, cap=2e9, conn_cap=75e6, conn_ramp=0.6)
    check(ph["streams"] == 32 and abs((ph["bps"] or 0) - 2e9) / 2e9 <= 0.10 and ph["maxed"] is False,
          "full line at 32 streams (75 Mbit/conn): %d Mbit, not maxed (%s, %s)" % (mbit(ph["bps"]), ph["maxed"], ph["steps"]))
    # a plain 1 Gbit line (no per-connection limit): 16 streams measure no more than 8 -> stop early
    ph, st = phase("down", 8, cap=1e9)
    check(ph["streams"] == 16 and abs((ph["bps"] or 0) - 1e9) / 1e9 <= 0.10 and ph["maxed"] is False,
          "1 Gbit line: stops at 16 streams, %d Mbit, not maxed (%s)" % (mbit(ph["bps"]), ph["steps"]))
    check(ph["down_bytes"] == S.SQM_CF_DOWN_BYTES[0] and set(st["sizes"]) == {S.SQM_CF_DOWN_BYTES[0]} and not ph["statuses"],
          "download requests of %d bytes (%s)" % (S.SQM_CF_DOWN_BYTES[0], sorted(set(st["sizes"]))))
    # saturating line (400 Mbit total, 50 Mbit per connection): 8 fill it, 16 add nothing
    ph, st = phase("down", 8, cap=400e6, conn_cap=50e6)
    check(ph["streams"] == 16 and st["max_active"] <= 16, "ramp: 8 -> 16 streams, then saturated - no more (%d, server saw %d)"
          % (ph["streams"], st["max_active"]))
    check(ph["bps"] and abs(ph["bps"] - 400e6) / 400e6 < 0.12, "ramp: steady state ~ the 400 Mbit line (%.0f Mbit)" % ((ph["bps"] or 0) / 1e6))
    check(sum(int(x) for x in [ph["samples"][-1][1]]) == ph["bytes"] and ph["bytes"] <= st["sent"]
          and st["sent"] - ph["bytes"] <= 0.1 * st["sent"],
          "accounting: bytes counted over all streams = what arrived (%d of %d sent)" % (ph["bytes"], st["sent"]))
    check(ph["steady"][0] - ph["t0"] >= S.SQM_CF_SETTLE + S.SQM_CF_MEASURE + S.SQM_CF_SETTLE - 0.01 and ph["t1"] - ph["t0"] <= 8.6
          and ph["steady"][1] - ph["steady"][0] >= S.SQM_CF_STEADY_MIN, "ramp-up + settle trimmed; phase ends on time")
    # per-connection cap only: more streams keep helping -> the 32 stream ceiling, flagged
    ph, st = phase("down", 12, conn_cap=25e6, conn_ramp=0.3)
    check(ph["streams"] == 32 and abs((ph["bps"] or 0) - 800e6) / 800e6 < 0.1 and ph["maxed"] is True,
          "ramp: unsaturated -> up to 32 streams, maxed (%d, %.0f Mbit)" % (ph["streams"], (ph["bps"] or 0) / 1e6))
    # slow start: the first 2 s at 10 % - the trimmed steady state is the line, the naive average is not
    ph, st = phase("down", 8, cap=300e6, warmup=2.0)
    naive = ph["bytes"] * 8 / (ph["t1"] - ph["t0"])
    check(abs((ph["bps"] or 0) - 300e6) / 300e6 < 0.1 and naive < 0.85 * 300e6 and not ph["maxed"],
          "trim: steady %.0f Mbit vs naive average %.0f Mbit (slow start dropped)" % ((ph["bps"] or 0) / 1e6, naive / 1e6))
    # Cloudflare refuses large requests (403 from 100 MB on today): the next smaller size, no error
    ph, st = phase("down", 6, cap=400e6, max_bytes=30_000_000)
    check(ph["bps"] and ph["down_bytes"] == 25_000_000 and st["refused"] >= 2 and not ph["statuses"] and not ph["errors"]
          and set(st["sizes"]) == {99_000_000, 50_000_000, 25_000_000} and abs(ph["bps"] - 400e6) / 400e6 < 0.15,
          "size fallback: 403 for 99 / 50 MB -> 25 MB requests, %d Mbit (%d refused)" % (mbit(ph["bps"]), st["refused"]))
    t0 = time.time()
    ph, st = phase("down", 6, cap=400e6, max_bytes=1_000_000)
    check(not ph["bps"] and 403 in ph["statuses"] and time.time() - t0 < 7, "size fallback: even 25 MB refused -> HTTP 403 error, not a loop")

    # ── upload ─────────────────────────────────────────────────────────────
    # 12 s, long enough for the steady window to start well after the last added streams (upload counts
    # what is handed to the socket: new streams first fill their socket buffers)
    ph, st = phase("up", 12, cap=200e6)
    check(ph["bps"] and abs(ph["bps"] - 200e6) / 200e6 < 0.15 and st["up"] >= ph["streams"] and st["recv"] > 0 and ph["streams"] == 16,
          "upload: POST /__up streams, steady %.0f Mbit of 200, %d requests, %d streams" % ((ph["bps"] or 0) / 1e6, st["up"], ph["streams"]))
    check(st["recv"] <= ph["bytes"] and ph["bytes"] - st["recv"] <= ph["streams"] * (8 << 20),
          "upload: counted bytes - received <= what socket buffers hold (%d / %d, %d streams)" % (ph["bytes"], st["recv"], ph["streams"]))

    # ── failures / partial results ─────────────────────────────────────────
    mode(PORT, mode="429")
    t0 = time.time()
    try:
        S.sqm_run_cloudflare("TST")
        check(False, "429 everywhere -> error")
    except S.SqmCfError as exc:
        check("HTTP 429" in str(exc) and time.time() - t0 < 2 * 8 + 4, "429 -> a clean error, streams give up (%s, %.1f s)" % (exc, time.time() - t0))
    mode(PORT, mode="updead", cap=300e6)
    data, marks, warns = S.sqm_run_cloudflare("TST")
    check(data["download"] and data["upload"] is None and "download" in marks and "upload" not in marks
          and any(w.startswith("Upload failed") for w in warns), "partial: download kept, upload failed -> warning %s" % warns)
    mode(PORT, cap=300e6)
    data, marks, warns = S.sqm_run_cloudflare("TST", deadline=time.time() + 12)
    check(data["download"] and data["upload"] is None and any("ran out of time" in w for w in warns),
          "deadline: a phase that does not fit is skipped, not overrun %s" % warns)
    check(data["server"]["name"] == "Cloudflare TST" and data["engine"] == "cloudflare", "result names the Cloudflare colo")

    # ── the guided test end to end (fake ping / tc / bash; HTTP latency) ────
    STUB = os.path.join(TMP, "stub")
    os.makedirs(STUB)
    LOG = os.path.join(STUB, "calls.log")
    PY = "#!" + sys.executable + "\n"
    fakes = {
        "tc": PY + """import sys, os
open(%r, 'a').write('tc ' + ' '.join(sys.argv[1:]) + '\\n')
if sys.argv[1:4] == ['-s', 'qdisc', 'show']:
    print('qdisc cake 8001: dev stubwan0 root refcnt 2 bandwidth 271Mbit diffserv3\\n Sent 1 bytes 1 pkt (dropped 0, overlimits 0 requeues 0)')
    print('qdisc cake 8002: dev ifb4wan root refcnt 2 bandwidth 2155Mbit diffserv3\\n Sent 1 bytes 1 pkt (dropped 0, overlimits 0 requeues 0)')
""" % LOG,
        "bash": PY + "import sys\nopen(%r, 'a').write('bash ' + ' '.join(sys.argv[1:]) + '\\n')\n" % LOG,
        "ping": PY + "import sys\nopen(%r, 'a').write('ping ' + ' '.join(sys.argv[1:]) + '\\n')\nsys.exit(2)\n" % LOG,
    }
    for name, body in fakes.items():
        with open(os.path.join(STUB, name), "w") as f:
            f.write(body)
        os.chmod(os.path.join(STUB, name), 0o755)
    OOKLA = os.path.join(TMP, "ookla")
    os.makedirs(OOKLA)
    children = set()

    class StubPopen(RealPopen):
        def __init__(self, args, *a, **k):
            exe = os.path.join(STUB, os.path.basename(args[0]))
            if not os.path.isfile(exe) or os.path.basename(args[0]) != args[0]:
                raise api_harness.SideEffectBlocked("subprocess")
            super().__init__([exe] + list(args[1:]), *a, **k)
            children.add(self.pid)

    def stub_kill(pid, sig):
        if pid not in children:
            raise api_harness.SideEffectBlocked("os.kill")
        return REAL_KILL(pid, sig)

    saved = (subprocess.Popen, subprocess.run, os.kill, os.environ.get("PATH"), S.SQM_CONF, S.SQM_SCRIPT, S.SQM_BLOAT_IDLE, M._mon._LATENCY)
    conf_path = os.path.join(TMP, "sqm.conf")
    with open(conf_path, "w") as f:
        f.write("WAN=stubwan0\nUP_RATE=271mbit\nDOWN_RATE=2155mbit\n")

    def run_test(wait=40, **kw):
        open(LOG, "w").close()
        t0 = time.time()
        S.sqm_speedtest_start(**kw)
        while time.time() - t0 < wait and S.sqm_speedtest_status()["running"]:
            time.sleep(0.1)
        return S.sqm_speedtest_status(), open(LOG).read().splitlines(), time.time() - t0

    try:
        subprocess.Popen, subprocess.run, os.kill = StubPopen, real_run, stub_kill
        os.environ["PATH"] = STUB
        S.SQM_CONF, S.SQM_SCRIPT, S.SQM_BLOAT_IDLE, M._mon._LATENCY = conf_path, "/stub/tuxwall-sqm.sh", 1, None
        S.SQM_CF_PHASE = 7                  # room for one step (8 -> 16) and the steady window
        S._SQM_TESTS = None
        # engine selection
        check(S.sqm_engines() == ["cloudflare"], "engines: Ookla absent -> built-in only")
        try:
            S.sqm_speedtest_start(engine="ookla")
            check(False, "start ookla without the CLI refused")
        except S.SqmTestRefused as exc:
            check("not installed" in str(exc) and "Ookla" in str(exc) and not S.sqm_speedtest_status()["running"],
                  "start: Ookla absent -> refused with the install hint (%s)" % exc)
        r = H.request("GET", "/api/sqm", role="viewer")
        check(r.status == 200 and r.json["engines"] == ["cloudflare"] and r.json["engine_default"] == "cloudflare"
              and r.json["speedtest_hint"] == S.SQM_SPEEDTEST_HINT and "doesn't ship it" in r.json["speedtest_hint"]
              and "`sudo bash /var/www/html/scripts/install-speedtest.sh`" in r.json["speedtest_hint"]
              and "shows Ookla's licence first" in r.json["speedtest_hint"],
              "GET /api/sqm: engines + an accurate hint about Ookla (%s)" % (r.json or {}).get("engines"))
        with open(os.path.join(OOKLA, "speedtest"), "w") as f:
            f.write(PY + "import sys\nsys.exit(1)\n")
        os.chmod(os.path.join(OOKLA, "speedtest"), 0o755)
        os.environ["PATH"] = STUB + os.pathsep + OOKLA
        check(S.sqm_engines() == ["cloudflare", "ookla"], "engines: Ookla installed -> both offered")
        os.environ["PATH"] = STUB

        # line speed: preflight, idle (HTTP probes, ping dead), shaping lifted, phases, restored, stored
        mode(PORT, cap=400e6, lat_idle=0.004, lat_load=0.045)
        st_, log, took = run_test(engine="cloudflare")
        res = st_["result"] or {}
        bb = res.get("bufferbloat") or {}
        check(not st_["error"] and st_["stage"] == "Done" and st_["engine"] == "cloudflare" and res.get("engine") == "cloudflare"
              and res.get("server") == "Cloudflare TST", "e2e line: done via Cloudflare %s" % {k: st_[k] for k in ("error", "stage")})
        check(res.get("down_mbps") and abs(res["down_mbps"] - 400) / 400 < 0.15 and res.get("up_mbps") and abs(res["up_mbps"] - 400) / 400 < 0.15,
              "e2e line: Mbit/s %s / %s" % (res.get("down_mbps"), res.get("up_mbps")))
        check(bb.get("source") == "http" and bb.get("method") == "progress" and bb.get("grade") == "B" and 35 <= (bb.get("added_ms") or 0) <= 60
              and bb["idle"]["n"] >= 3, "e2e line: ping dead -> HTTP round trips, loaded windows, grade B %s" % bb)
        i_del = [i for i, ln in enumerate(log) if ln.startswith("tc qdisc del")]
        check(len(i_del) == 3 and log[-1] == "bash /stub/tuxwall-sqm.sh" and log.index(next(ln for ln in log if ln.startswith("ping "))) < i_del[0],
              "e2e line: shaping lifted after the idle phase, restored at the end %s" % log)
        tests = S.get_sqm_tests().list()
        check(len(tests) == 1 and tests[0]["engine"] == "cloudflare" and tests[0]["shaped"] is False and tests[0]["grade"] == "B"
              and tests[0]["server"] == "Cloudflare TST", "e2e line: stored with engine cloudflare, shaped false")
        check(took < S.SQM_BLOAT_IDLE + 2 * S.SQM_CF_PHASE + 8, "e2e line: %.1f s (idle + 2 phases + overhead)" % took)
        sug = res.get("suggestion") or {}
        # 3.5.2: a built-in run never lowers a limit above 1 Gbit/s; why is said once, by the suggestion (not the run's warnings)
        sg_ = S.sqm_limit_suggestion(tests, S.load_sqm_conf()) or {}
        check(sug.get("held", {}).get("down") == "ceiling" and sug.get("down_suggested") is None
              and not any("lowering" in w or "tops out" in w for w in sug.get("warnings", []))
              and not any("slower tier" in w or "Consider shaping" in w for w in sug.get("warnings", []))
              and sg_.get("held") == {"down": "ceiling"} and sg_.get("engine") == "cloudflare"
              and [n for n in sg_.get("notes", []) if "tops out around 1 Gbit/s" in n] == sg_.get("notes"),
              "e2e line: ~400 of a 2155 limit, built-in -> kept, the note once (suggestion) %s / %s" % (sug.get("warnings"), sg_.get("notes")))
        check(tests[0].get("streams", {}).get("down") == 16 and tests[0].get("maxed") is False and tests[0].get("per_stream_mbps", {}).get("down"),
              "e2e line: stored streams / per_stream_mbps / maxed false %s" % {k: tests[0].get(k) for k in ("streams", "per_stream_mbps", "maxed")})
        st = ctl(PORT, "/__stats")
        check(set(st["ua"]) == {"TuxWall/%s" % M.TUXWALL_VERSION}, "every request carries the TuxWall User-Agent")

        # with shaping on: CAKE untouched
        st_, log, took = run_test(engine="cloudflare", shaped=True)
        touched = [ln for ln in log if ln.startswith("bash ") or (ln.startswith("tc ") and ln.split()[1:4] != ["-s", "qdisc", "show"])]
        check(not st_["error"] and st_["shaped"] and (st_["result"] or {}).get("shaped") is True and not touched,
              "e2e shaped: done, qdiscs untouched (%s)" % touched)
        tests = S.get_sqm_tests().list()
        check(len(tests) == 2 and tests[-1]["shaped"] is True and tests[-1]["engine"] == "cloudflare"
              and S.sqm_limit_suggestion(tests)["runs"] == 1, "e2e shaped: stored shaped, the suggestion ignores it")

        # unreachable: a clean error before shaping is touched, nothing stored
        S.SQM_CF_BASE = "http://127.0.0.1:%d" % closed
        st_, log, took = run_test(engine="cloudflare")
        check(st_["error"] and "unreachable" in st_["error"] and not any(ln.startswith(("tc qdisc", "bash")) for ln in log)
              and len(S.get_sqm_tests().list()) == 2 and took < 10,
              "e2e unreachable: '%s', shaping never lifted, nothing stored" % st_["error"])
        S.SQM_CF_BASE = BASE
        # everything 429 after shaping was lifted -> error + shaping restored
        mode(PORT, mode="429")
        st_, log, took = run_test(engine="cloudflare")
        check(st_["error"] and "HTTP 429" in st_["error"] and log and log[-1] == "bash /stub/tuxwall-sqm.sh" and len(S.get_sqm_tests().list()) == 2,
              "e2e failed phases: error '%s', shaping restored, nothing stored" % st_["error"])
        # partial: upload fails -> result with a warning, not stored (both speeds needed)
        mode(PORT, mode="updead", cap=300e6)
        st_, log, took = run_test(engine="cloudflare")
        res = st_["result"] or {}
        check(not st_["error"] and res.get("down_mbps") and res.get("up_mbps") is None and any("Upload failed" in w for w in res.get("warnings", []))
              and len(S.get_sqm_tests().list()) == 2, "e2e partial: download reported, upload warning %s" % res.get("warnings"))
        # every connection busy and still rising (25 Mbit/s each, no total limit): flagged, stored, no cut suggested
        mode(PORT, conn_cap=25e6)
        st_, log, took = run_test(engine="cloudflare")
        res = st_["result"] or {}
        sug = res.get("suggestion") or {}
        tests = S.get_sqm_tests().list()
        rec_ = tests[-1] if len(tests) == 3 else {}
        check(not st_["error"] and res.get("maxed") is True and "down" in res.get("maxed_dirs", []) and res["streams"]["down"] == 16
              and 20 <= (res.get("per_stream_mbps") or {}).get("down", 0) <= 30,
              "e2e maxed: result says so %s" % {k: res.get(k) for k in ("maxed", "maxed_dirs", "streams", "per_stream_mbps")})
        check(not any("may be faster than this test can measure" in w for w in res.get("warnings", [])),
              "e2e maxed: the note is not in the result's warnings - the stored run shows it in the latest-test block (once) %s"
              % res.get("warnings"))
        # a 2155 limit is above what the built-in test can confirm: kept ("ceiling", 3.5.2) before the maxed rule
        check(sug.get("held", {}).get("down") == "ceiling" and sug.get("down_suggested") is None
              and not any("slower tier" in w for w in sug.get("warnings", [])),
              "e2e maxed: no lower download limit suggested (cap 2155) %s" % sug)
        check(rec_.get("maxed") is True and rec_.get("maxed_dirs") and rec_["streams"]["down"] == 16 and rec_["per_stream_mbps"]["down"]
              and S._sqm_test_valid(rec_), "e2e maxed: stored with streams / per_stream_mbps / maxed %s"
              % {k: rec_.get(k) for k in ("streams", "per_stream_mbps", "maxed", "maxed_dirs")})
        sg_ = S.sqm_limit_suggestion(tests, S.load_sqm_conf())
        check(sg_ and sg_["held"].get("down") == "ceiling" and sg_["down_mbit"] == 2155 and sg_["engine"] == "cloudflare", "e2e maxed: the suggestion box keeps 2155 too %s"
              % (sg_ or {}).get("held"))
        alive = []
        for pid in children:
            try:
                done, _ = os.waitpid(pid, os.WNOHANG)
                if not done:
                    alive.append(pid)
            except ChildProcessError:
                pass
        check(not alive, "no leftover child processes %s" % alive)
        import threading as _t
        time.sleep(0.5)
        left = [t.name for t in _t.enumerate() if t.name.startswith(("sqm-cf", "sqm-ping", "sqm-rates"))]
        check(not left, "no leftover engine threads %s" % left)
    finally:
        subprocess.Popen, subprocess.run, os.kill = saved[0], saved[1], saved[2]
        os.environ["PATH"] = EMPTY
        S.SQM_CONF, S.SQM_SCRIPT, S.SQM_BLOAT_IDLE, M._mon._LATENCY = saved[4], saved[5], saved[6], saved[7]

    # ── start API ──────────────────────────────────────────────────────────
    for b_ in ({"engine": "cloudflare"}, {"engine": "ookla", "shaped": True}, {}):
        o = S.sqm_test_options(b_, json.dumps(b_).encode())
        check(o == {"shaped": bool(b_.get("shaped")), "engine": b_.get("engine", "cloudflare")}, "options %s -> %s" % (b_, o))
    for b_ in ({"engine": "OOKLA"}, {"engine": 1}, {"engine": None}, {"engine": ["ookla"]}, {"engine": "iperf"}, {"engine": "cloudflare", "url": "x"}):
        r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin=H.SAME, body=b_)
        check(r.status == 400 and not S._sqm_test_job["running"], "start %s -> 400 (%s)" % (b_, r.status))
    r = H.request("POST", "/api/sqm/speedtest/start", role="viewer", origin=H.SAME, body={"engine": "cloudflare"})
    check(r.status == 403, "start: viewer 403")
    r = H.request("POST", "/api/sqm/speedtest/start", origin=H.SAME, body={"engine": "cloudflare"})
    check(r.status == 401, "start: 401 without a session")
    r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin="https://evil.example", body={"engine": "cloudflare"})
    check(r.status == 403, "start: cross-site refused")
    r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin=H.SAME, body={"engine": "ookla"})
    check(r.status == 409 and "not installed" in r.json["error"], "start ookla, CLI absent -> 409 (%s)" % r.status)
    # Ookla's licence + privacy terms (3.5.0): CLI present but not accepted -> 409; the accept route is admin + CSRF
    path_saved = os.environ.get("PATH")
    os.environ["PATH"] = os.path.join(TMP, "ookla")
    try:
        check(S.sqm_engines() == ["cloudflare", "ookla"] and not os.path.exists(S.SQM_OOKLA_ACCEPT_FILE), "gate: CLI there, not accepted")
        r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin=H.SAME, body={"engine": "ookla"})
        check(r.status == 409 and "not been accepted" in r.json["error"] and not S._sqm_test_job["running"],
              "start ookla before acceptance -> 409 with a clear message (%s)" % r.status)
        r = H.request("GET", "/api/sqm", role="viewer")
        check(r.status == 200 and r.json["ookla"]["accepted"] is False and r.json["ookla"]["eula"] == S.SQM_OOKLA_EULA_URL
              and r.json["ookla"]["privacy"] == S.SQM_OOKLA_PRIVACY_URL, "GET /api/sqm: ookla.accepted false + the links")
        for role_, origin_, want in (("viewer", H.SAME, 403), (None, H.SAME, 401), ("admin", "https://evil.example", 403)):
            r = H.request("POST", "/api/sqm/ookla/accept", role=role_, origin=origin_, body={"accept": True})
            check(r.status == want and not os.path.exists(S.SQM_OOKLA_ACCEPT_FILE),
                  "accept: %s / %s -> %s (%s), nothing recorded" % (role_, origin_, want, r.status))
        for b_ in ({}, {"accept": "yes"}, {"accept": 1}, {"accept": True, "by": "x"}, {"accept": None}):
            r = H.request("POST", "/api/sqm/ookla/accept", role="admin", origin=H.SAME, body=b_)
            check(r.status == 400 and not os.path.exists(S.SQM_OOKLA_ACCEPT_FILE), "accept %s -> 400 (%s)" % (b_, r.status))
        r = H.request("POST", "/api/sqm/ookla/accept", role="admin", origin=H.SAME, body={"accept": True})
        acc = json.load(open(S.SQM_OOKLA_ACCEPT_FILE)) if os.path.exists(S.SQM_OOKLA_ACCEPT_FILE) else {}
        check(r.status == 200 and r.json["accepted"] is True and acc.get("by") and acc.get("accepted") is True
              and acc.get("tuxwall_version") == M.TUXWALL_VERSION, "accept: admin + same origin -> recorded (who, when, version)")
        r = H.request("GET", "/api/sqm", role="viewer")
        check(r.json["ookla"]["accepted"] is True and r.json["ookla"]["accepted_at"], "GET /api/sqm: accepted + when")
        r = H.request("POST", "/api/sqm/ookla/accept", role="admin", origin=H.SAME, body={"accept": False})
        check(r.status == 200 and r.json["accepted"] is False and not os.path.exists(S.SQM_OOKLA_ACCEPT_FILE), "accept false: withdrawn")
    finally:
        os.environ["PATH"] = path_saved
    S._sqm_test_job["running"] = True
    try:
        r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin=H.SAME, body={"engine": "cloudflare", "shaped": False})
        check(r.status == 409 and "already running" in r.json["error"], "start: one test at a time (409)")
    finally:
        S._sqm_test_job["running"] = False
    import route_policy  # noqa: E402
    check("POST /api/sqm/speedtest/start" not in route_policy.VIEWER_OK and "GET /api/sqm/speedtest/status" in route_policy.VIEWER_OK,
          "route_policy unchanged: starting is admin, progress viewer-readable")
    src = open(os.path.join(ROOT, "www", "includes", "sqm.py")).read()
    check("__down?bytes=" in src and '"/__up"' in src and "speed.cloudflare.com" in src and src.count("SQM_CF_BASE =") == 1,
          "engine: Cloudflare's public endpoints, one base URL constant")

    # ── CPU: client CPU per GB over TLS on loopback ─────────────────────────
    if shutil.which("openssl", path="/usr/bin:/bin"):
        cert = os.path.join(TMP, "tls")
        op = RealPopen([shutil.which("openssl", path="/usr/bin:/bin"), "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", cert + ".key", "-out", cert + ".crt", "-days", "1", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        op.wait(timeout=60)
        tsrv, TPORT = start_server(cert)
        S.SQM_CF_BASE = "https://127.0.0.1:%d" % TPORT
        S._SQM_CF_SSL = TLS[TPORT] = ssl.create_default_context(cafile=cert + ".crt")
        out = {}
        # 1) a 2.5 Gbit line at 80 Mbit/s per connection (all 32 streams busy) - the CPU of a real multi-gig run
        mode(TPORT, cap=2.5e9, conn_cap=80e6, conn_ramp=0.6)
        r0 = resource.getrusage(resource.RUSAGE_SELF)
        w0 = time.time()
        ph = S.SqmCfPhase("down", 12).run()
        r1 = resource.getrusage(resource.RUSAGE_SELF)
        cpu = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
        gb = ph["bytes"] / 1e9
        print("cpu at 2.5 Gbit (client, TLS loopback, 80 Mbit/conn): %s" % json.dumps(
            {"Mbit": round((ph["bps"] or 0) / 1e6), "streams": ph["streams"], "GB": round(gb, 2), "cpu_s": round(cpu, 2),
             "cpu_s_per_GB": round(cpu / gb, 2) if gb else None, "cores_busy": round(cpu / (time.time() - w0), 2)}))
        check(ph["streams"] == 32 and gb and cpu / (time.time() - w0) < 1.5,
              "CPU: 32 TLS streams near 2.5 Gbit/s keep < 1.5 cores busy (%.2f, %d Mbit)" % (cpu / (time.time() - w0), (ph["bps"] or 0) / 1e6))
        # 2) unlimited: CPU per GB, scaled to 2.5 Gbit/s
        for d in ("down", "up"):
            mode(TPORT)
            r0 = resource.getrusage(resource.RUSAGE_SELF)
            w0 = time.time()
            ph = S.SqmCfPhase(d, 6).run()
            r1 = resource.getrusage(resource.RUSAGE_SELF)
            cpu = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
            gb = ph["bytes"] / 1e9
            out[d] = {"Mbit": round((ph["bps"] or 0) / 1e6), "GB": round(gb, 2), "cpu_s": round(cpu, 2),
                      "cpu_s_per_GB": round(cpu / gb, 2) if gb else None, "cores_busy": round(cpu / (time.time() - w0), 2),
                      "cores_at_2.5G": round(cpu / gb * 0.3125, 2) if gb else None, "streams": ph["streams"]}
        print("cpu (client, TLS loopback):", json.dumps(out))
        check(all(v["cpu_s_per_GB"] is not None and v["cores_at_2.5G"] < 1.0 for v in out.values()),
              "CPU: < 1 core for 2.5 Gbit/s in either direction %s" % {d: v["cores_at_2.5G"] for d, v in out.items()})
        S._SQM_CF_SSL = None
    else:
        print("cpu: openssl missing - skipped")
finally:
    for p in servers:
        try:
            REAL_KILL(p.pid, 15)
            p.wait(timeout=5)
        except Exception:
            pass
    H.close()
print("speedtest_builtin_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
