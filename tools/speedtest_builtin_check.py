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
failure messages, adaptive streams (4 -> up to 16 while the rate still
grows, stops when saturated), steady-state throughput (ramp-up trimmed),
stream accounting, upload, partial results, the whole guided test with fake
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
TMP = H.scratch
RealPopen = api_harness._real["subprocess.Popen"]
real_run = api_harness._real["subprocess.run"]
EMPTY = os.path.join(TMP, "empty-path")
os.makedirs(EMPTY)
os.environ["PATH"] = EMPTY                              # no real ping / tc / speedtest is ever found on PATH


def _never(*a, **k):
    raise RuntimeError("the real Ookla speedtest never runs in this check")


M.sqm_run_speedtest = _never
subprocess._USE_POSIX_SPAWN = False                    # the sandbox blocks os.posix_spawn: fork_exec instead
api_harness._allowed_dirs.append("/dev/null")         # stderr=DEVNULL for the child processes
check(M.SQM_CF_BASE == "https://speed.cloudflare.com" and "TuxWall/" in M._sqm_cf_headers()["User-Agent"],
      "production endpoint + User-Agent TuxWall/<version>")
check(M.SQM_CF_PHASE == 20 and M.SQM_CF_STREAMS == (4, 16) and M.SQM_CF_RAMP == 3.0 and M.SQM_CF_TIMEOUT <= 75,
      "phases ~20 s, 4 -> 16 streams, 3 s ramp trimmed, whole test <= 75 s")

FAKE = r'''
import json, socket, ssl, sys, threading, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs
CERT = sys.argv[1] if len(sys.argv) > 1 else ""
CFG = {"mode": "ok", "cap": 0, "conn_cap": 0, "warmup": 0, "lat_idle": 0.002, "lat_load": 0.0, "t0": time.time()}
ST = {}
LOCK = threading.Lock()
PAY = b"\x5a" * (64 * 1024)

def reset():
    ST.clear(); ST.update({"down": 0, "up": 0, "probe": 0, "sent": 0, "recv": 0, "ua": [], "active": 0, "max_active": 0, "first": 0})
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
    def _pace(self, n, mine):
        with LOCK:
            w = GLOBAL.take(n, cap_now()) if CFG["cap"] else 0.0
        w2 = mine.take(n, CFG["conn_cap"]) if CFG["conn_cap"] else 0.0
        w = max(w, w2)
        if w > 0: time.sleep(w)
    def _active(self, d):
        with LOCK:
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
        if CFG["mode"] == "429":
            return self._send(429, b"rate limited")
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream"); self.send_header("Content-Length", str(n))
        self.end_headers()
        mine = Pace(0)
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
            CFG.update(cfg); reset(); GLOBAL.t = 0.0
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
        mine = Pace(0)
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
    base = {"mode": "ok", "cap": 0, "conn_cap": 0, "warmup": 0, "lat_idle": 0.002, "lat_load": 0.0}
    base.update(cfg)
    ctl(port, "/__mode", base)


try:
    srv, PORT = start_server()
    BASE = "http://127.0.0.1:%d" % PORT
    M.SQM_CF_BASE = BASE
    # scaled-down timings for the harness (the ratios of the real ones)
    M.SQM_CF_PHASE, M.SQM_CF_RAMP, M.SQM_CF_RAMP_EVERY = 8, 2.0, 1.5

    # ── preflight + failure messages ───────────────────────────────────────
    mode(PORT)
    rtt, colo = M.sqm_cf_preflight()
    st = ctl(PORT, "/__stats")
    check(colo == "TST" and 0 <= rtt < 1000 and st["ua"] == ["TuxWall/%s" % M.TUXWALL_VERSION],
          "preflight: reachable, colo from cf-ray, User-Agent TuxWall/<version> (%s %s %s)" % (rtt, colo, st["ua"]))
    closed = PORT + 1 if PORT < 65000 else PORT - 1
    api_harness._allowed_ports.add(closed)
    try:
        M.sqm_cf_preflight("http://127.0.0.1:%d" % closed)
        check(False, "preflight: a closed port is an error")
    except M.SqmCfError as exc:
        check("unreachable" in str(exc) and "refused" in str(exc) and "Traceback" not in str(exc), "preflight: unreachable -> %s" % exc)
    import socket as _s
    check("no DNS answer" in M._sqm_cf_reason(_s.gaierror(-2, "Name or service not known")), "reason: DNS failure -> no internet?")
    check(M._sqm_cf_reason(_s.timeout()) == "timed out" and M._sqm_cf_reason(ConnectionResetError()) == "connection reset"
          and "unreachable" in M._sqm_cf_reason(OSError(101, "x")), "reason: timeout / reset / network unreachable")
    mode(PORT, mode="429")
    try:
        M.sqm_cf_preflight()
        check(True, "preflight: bytes=0 still answers while __down payloads get 429")
    except M.SqmCfError:
        check(False, "preflight: bytes=0 still answers while __down payloads get 429")

    # ── rate maths ─────────────────────────────────────────────────────────
    smp = [(0.0, 0), (1.0, 1_000_000), (2.0, 3_000_000), (3.0, 6_000_000), (4.0, 9_000_000)]
    check(M._sqm_cf_rate(smp, 2.0, 4.0) == 24e6 and M._sqm_cf_rate(smp, 0, 4) == 18e6 and M._sqm_cf_rate(smp, 5, 6) is None,
          "rate: bits/s over a window of cumulative samples")

    # ── adaptive streams: saturating line (400 Mbit total, 50 Mbit per connection) ──
    mode(PORT, cap=400e6, conn_cap=50e6)
    ph = M.SqmCfPhase("down", 8).run()
    st = ctl(PORT, "/__stats")
    check(ph["streams"] == 12 and st["max_active"] <= 12, "ramp: 4 -> 8 -> 12 streams, then saturated - no more (%d, server saw %d)"
          % (ph["streams"], st["max_active"]))
    check(ph["bps"] and abs(ph["bps"] - 400e6) / 400e6 < 0.12, "ramp: steady state ~ the 400 Mbit line (%.0f Mbit)" % ((ph["bps"] or 0) / 1e6))
    check(sum(int(x) for x in [ph["samples"][-1][1]]) == ph["bytes"] and ph["bytes"] <= st["sent"]
          and st["sent"] - ph["bytes"] <= 0.1 * st["sent"],
          "accounting: bytes counted over all streams = what arrived (%d of %d sent)" % (ph["bytes"], st["sent"]))
    check(ph["steady"][0] - ph["t0"] >= M.SQM_CF_RAMP - 0.01 and ph["t1"] - ph["t0"] <= 8.6, "ramp-up trimmed; phase ends on time")
    # per-connection cap only: more streams keep helping -> the 16 stream ceiling
    mode(PORT, conn_cap=25e6)
    ph = M.SqmCfPhase("down", 12).run()
    check(ph["streams"] == 16 and abs((ph["bps"] or 0) - 400e6) / 400e6 < 0.15,
          "ramp: unsaturated -> up to 16 streams (%d, %.0f Mbit)" % (ph["streams"], (ph["bps"] or 0) / 1e6))
    # slow start: the first 2 s at 10 % - the trimmed steady state is the line, the naive average is not
    mode(PORT, cap=300e6, conn_cap=0, warmup=2.0)
    ph = M.SqmCfPhase("down", 8).run()
    naive = ph["bytes"] * 8 / (ph["t1"] - ph["t0"])
    check(abs((ph["bps"] or 0) - 300e6) / 300e6 < 0.1 and naive < 0.85 * 300e6,
          "trim: steady %.0f Mbit vs naive average %.0f Mbit (slow start dropped)" % ((ph["bps"] or 0) / 1e6, naive / 1e6))

    # ── upload ─────────────────────────────────────────────────────────────
    mode(PORT, cap=200e6)
    # 12 s, like the real 20 s phase long enough for the steady window to start 1 s after the last added
    # stream: in an 8 s phase streams added at 4 s were still filling their socket buffers inside the window
    # (upload counts what is handed to the socket) and the rate came out ~16 % high now and then
    ph = M.SqmCfPhase("up", 12).run()
    st = ctl(PORT, "/__stats")
    check(ph["bps"] and abs(ph["bps"] - 200e6) / 200e6 < 0.15 and st["up"] >= ph["streams"] and st["recv"] > 0,
          "upload: POST /__up streams, steady %.0f Mbit of 200, %d requests" % ((ph["bps"] or 0) / 1e6, st["up"]))
    check(st["recv"] <= ph["bytes"] and ph["bytes"] - st["recv"] <= ph["streams"] * (8 << 20),
          "upload: counted bytes - received <= what socket buffers hold (%d / %d, %d streams)" % (ph["bytes"], st["recv"], ph["streams"]))

    # ── failures / partial results ─────────────────────────────────────────
    mode(PORT, mode="429")
    t0 = time.time()
    try:
        M.sqm_run_cloudflare("TST")
        check(False, "429 everywhere -> error")
    except M.SqmCfError as exc:
        check("HTTP 429" in str(exc) and time.time() - t0 < 2 * 8 + 4, "429 -> a clean error, streams give up (%s, %.1f s)" % (exc, time.time() - t0))
    mode(PORT, mode="updead", cap=300e6)
    data, marks, warns = M.sqm_run_cloudflare("TST")
    check(data["download"] and data["upload"] is None and "download" in marks and "upload" not in marks
          and any(w.startswith("Upload failed") for w in warns), "partial: download kept, upload failed -> warning %s" % warns)
    mode(PORT, cap=300e6)
    data, marks, warns = M.sqm_run_cloudflare("TST", deadline=time.time() + 12)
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

    saved = (subprocess.Popen, subprocess.run, os.kill, os.environ.get("PATH"), M.SQM_CONF, M.SQM_SCRIPT, M.SQM_BLOAT_IDLE, M._LATENCY)
    conf_path = os.path.join(TMP, "sqm.conf")
    with open(conf_path, "w") as f:
        f.write("WAN=stubwan0\nUP_RATE=271mbit\nDOWN_RATE=2155mbit\n")

    def run_test(wait=40, **kw):
        open(LOG, "w").close()
        t0 = time.time()
        M.sqm_speedtest_start(**kw)
        while time.time() - t0 < wait and M.sqm_speedtest_status()["running"]:
            time.sleep(0.1)
        return M.sqm_speedtest_status(), open(LOG).read().splitlines(), time.time() - t0

    try:
        subprocess.Popen, subprocess.run, os.kill = StubPopen, real_run, stub_kill
        os.environ["PATH"] = STUB
        M.SQM_CONF, M.SQM_SCRIPT, M.SQM_BLOAT_IDLE, M._LATENCY = conf_path, "/stub/tuxwall-sqm.sh", 1, None
        M.SQM_CF_PHASE = 6
        M._SQM_TESTS = None
        # engine selection
        check(M.sqm_engines() == ["cloudflare"], "engines: Ookla absent -> built-in only")
        try:
            M.sqm_speedtest_start(engine="ookla")
            check(False, "start ookla without the CLI refused")
        except M.SqmTestRefused as exc:
            check("not installed" in str(exc) and "Ookla" in str(exc) and not M.sqm_speedtest_status()["running"],
                  "start: Ookla absent -> refused with the install hint (%s)" % exc)
        r = H.request("GET", "/api/sqm", role="viewer")
        check(r.status == 200 and r.json["engines"] == ["cloudflare"] and r.json["engine_default"] == "cloudflare"
              and "not shipped with TuxWall" in r.json["speedtest_hint"] and "licence" in r.json["speedtest_hint"],
              "GET /api/sqm: engines + an accurate hint about Ookla (%s)" % (r.json or {}).get("engines"))
        with open(os.path.join(OOKLA, "speedtest"), "w") as f:
            f.write(PY + "import sys\nsys.exit(1)\n")
        os.chmod(os.path.join(OOKLA, "speedtest"), 0o755)
        os.environ["PATH"] = STUB + os.pathsep + OOKLA
        check(M.sqm_engines() == ["cloudflare", "ookla"], "engines: Ookla installed -> both offered")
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
        tests = M.get_sqm_tests().list()
        check(len(tests) == 1 and tests[0]["engine"] == "cloudflare" and tests[0]["shaped"] is False and tests[0]["grade"] == "B"
              and tests[0]["server"] == "Cloudflare TST", "e2e line: stored with engine cloudflare, shaped false")
        check(took < M.SQM_BLOAT_IDLE + 2 * M.SQM_CF_PHASE + 8, "e2e line: %.1f s (idle + 2 phases + overhead)" % took)
        st = ctl(PORT, "/__stats")
        check(set(st["ua"]) == {"TuxWall/%s" % M.TUXWALL_VERSION}, "every request carries the TuxWall User-Agent")

        # with shaping on: CAKE untouched
        st_, log, took = run_test(engine="cloudflare", shaped=True)
        touched = [ln for ln in log if ln.startswith("bash ") or (ln.startswith("tc ") and ln.split()[1:4] != ["-s", "qdisc", "show"])]
        check(not st_["error"] and st_["shaped"] and (st_["result"] or {}).get("shaped") is True and not touched,
              "e2e shaped: done, qdiscs untouched (%s)" % touched)
        tests = M.get_sqm_tests().list()
        check(len(tests) == 2 and tests[-1]["shaped"] is True and tests[-1]["engine"] == "cloudflare"
              and M.sqm_limit_suggestion(tests)["runs"] == 1, "e2e shaped: stored shaped, the suggestion ignores it")

        # unreachable: a clean error before shaping is touched, nothing stored
        M.SQM_CF_BASE = "http://127.0.0.1:%d" % closed
        st_, log, took = run_test(engine="cloudflare")
        check(st_["error"] and "unreachable" in st_["error"] and not any(ln.startswith(("tc qdisc", "bash")) for ln in log)
              and len(M.get_sqm_tests().list()) == 2 and took < 10,
              "e2e unreachable: '%s', shaping never lifted, nothing stored" % st_["error"])
        M.SQM_CF_BASE = BASE
        # everything 429 after shaping was lifted -> error + shaping restored
        mode(PORT, mode="429")
        st_, log, took = run_test(engine="cloudflare")
        check(st_["error"] and "HTTP 429" in st_["error"] and log and log[-1] == "bash /stub/tuxwall-sqm.sh" and len(M.get_sqm_tests().list()) == 2,
              "e2e failed phases: error '%s', shaping restored, nothing stored" % st_["error"])
        # partial: upload fails -> result with a warning, not stored (both speeds needed)
        mode(PORT, mode="updead", cap=300e6)
        st_, log, took = run_test(engine="cloudflare")
        res = st_["result"] or {}
        check(not st_["error"] and res.get("down_mbps") and res.get("up_mbps") is None and any("Upload failed" in w for w in res.get("warnings", []))
              and len(M.get_sqm_tests().list()) == 2, "e2e partial: download reported, upload warning %s" % res.get("warnings"))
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
        M.SQM_CONF, M.SQM_SCRIPT, M.SQM_BLOAT_IDLE, M._LATENCY = saved[4], saved[5], saved[6], saved[7]

    # ── start API ──────────────────────────────────────────────────────────
    for b_ in ({"engine": "cloudflare"}, {"engine": "ookla", "shaped": True}, {}):
        o = M.sqm_test_options(b_, json.dumps(b_).encode())
        check(o == {"shaped": bool(b_.get("shaped")), "engine": b_.get("engine", "cloudflare")}, "options %s -> %s" % (b_, o))
    for b_ in ({"engine": "OOKLA"}, {"engine": 1}, {"engine": None}, {"engine": ["ookla"]}, {"engine": "iperf"}, {"engine": "cloudflare", "url": "x"}):
        r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin=H.SAME, body=b_)
        check(r.status == 400 and not M._sqm_test_job["running"], "start %s -> 400 (%s)" % (b_, r.status))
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
        check(M.sqm_engines() == ["cloudflare", "ookla"] and not os.path.exists(M.SQM_OOKLA_ACCEPT_FILE), "gate: CLI there, not accepted")
        r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin=H.SAME, body={"engine": "ookla"})
        check(r.status == 409 and "not been accepted" in r.json["error"] and not M._sqm_test_job["running"],
              "start ookla before acceptance -> 409 with a clear message (%s)" % r.status)
        r = H.request("GET", "/api/sqm", role="viewer")
        check(r.status == 200 and r.json["ookla"]["accepted"] is False and r.json["ookla"]["eula"] == M.SQM_OOKLA_EULA_URL
              and r.json["ookla"]["privacy"] == M.SQM_OOKLA_PRIVACY_URL, "GET /api/sqm: ookla.accepted false + the links")
        for role_, origin_, want in (("viewer", H.SAME, 403), (None, H.SAME, 401), ("admin", "https://evil.example", 403)):
            r = H.request("POST", "/api/sqm/ookla/accept", role=role_, origin=origin_, body={"accept": True})
            check(r.status == want and not os.path.exists(M.SQM_OOKLA_ACCEPT_FILE),
                  "accept: %s / %s -> %s (%s), nothing recorded" % (role_, origin_, want, r.status))
        for b_ in ({}, {"accept": "yes"}, {"accept": 1}, {"accept": True, "by": "x"}, {"accept": None}):
            r = H.request("POST", "/api/sqm/ookla/accept", role="admin", origin=H.SAME, body=b_)
            check(r.status == 400 and not os.path.exists(M.SQM_OOKLA_ACCEPT_FILE), "accept %s -> 400 (%s)" % (b_, r.status))
        r = H.request("POST", "/api/sqm/ookla/accept", role="admin", origin=H.SAME, body={"accept": True})
        acc = json.load(open(M.SQM_OOKLA_ACCEPT_FILE)) if os.path.exists(M.SQM_OOKLA_ACCEPT_FILE) else {}
        check(r.status == 200 and r.json["accepted"] is True and acc.get("by") and acc.get("accepted") is True
              and acc.get("tuxwall_version") == M.TUXWALL_VERSION, "accept: admin + same origin -> recorded (who, when, version)")
        r = H.request("GET", "/api/sqm", role="viewer")
        check(r.json["ookla"]["accepted"] is True and r.json["ookla"]["accepted_at"], "GET /api/sqm: accepted + when")
        r = H.request("POST", "/api/sqm/ookla/accept", role="admin", origin=H.SAME, body={"accept": False})
        check(r.status == 200 and r.json["accepted"] is False and not os.path.exists(M.SQM_OOKLA_ACCEPT_FILE), "accept false: withdrawn")
    finally:
        os.environ["PATH"] = path_saved
    M._sqm_test_job["running"] = True
    try:
        r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin=H.SAME, body={"engine": "cloudflare", "shaped": False})
        check(r.status == 409 and "already running" in r.json["error"], "start: one test at a time (409)")
    finally:
        M._sqm_test_job["running"] = False
    import route_policy  # noqa: E402
    check("POST /api/sqm/speedtest/start" not in route_policy.VIEWER_OK and "GET /api/sqm/speedtest/status" in route_policy.VIEWER_OK,
          "route_policy unchanged: starting is admin, progress viewer-readable")
    src = open(os.path.join(ROOT, "www", "includes", "api_server.py")).read()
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
        M.SQM_CF_BASE = "https://127.0.0.1:%d" % TPORT
        M._SQM_CF_SSL = TLS[TPORT] = ssl.create_default_context(cafile=cert + ".crt")
        out = {}
        for d in ("down", "up"):
            mode(TPORT)
            r0 = resource.getrusage(resource.RUSAGE_SELF)
            w0 = time.time()
            ph = M.SqmCfPhase(d, 6).run()
            r1 = resource.getrusage(resource.RUSAGE_SELF)
            cpu = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
            gb = ph["bytes"] / 1e9
            out[d] = {"Mbit": round((ph["bps"] or 0) / 1e6), "GB": round(gb, 2), "cpu_s": round(cpu, 2),
                      "cpu_s_per_GB": round(cpu / gb, 2) if gb else None, "cores_busy": round(cpu / (time.time() - w0), 2),
                      "cores_at_2.5G": round(cpu / gb * 0.3125, 2) if gb else None, "streams": ph["streams"]}
        print("cpu (client, TLS loopback):", json.dumps(out))
        check(all(v["cpu_s_per_GB"] is not None and v["cores_at_2.5G"] < 1.0 for v in out.values()),
              "CPU: < 1 core for 2.5 Gbit/s in either direction %s" % {d: v["cores_at_2.5G"] for d, v in out.items()})
        M._SQM_CF_SSL = None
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
