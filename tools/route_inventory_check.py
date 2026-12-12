#!/usr/bin/env python3
"""Route inventory: what every API route answers, recorded once and compared
on every run (safety net for splitting www/includes/api_server.py).

    python3 tools/route_inventory_check.py              # compare with the golden file
    python3 tools/route_inventory_check.py --record     # rewrite the golden file (review the diff!)
    python3 tools/route_inventory_check.py --stability  # run twice, report routes that differ
    python3 tools/route_inventory_check.py --self-test  # broken copies of api_server.py must be caught
    python3 tools/route_inventory_check.py --target X   # check another copy of api_server.py

Every route found by tools/route_discovery.py (plus every case already in the
golden file, so routes that move into other modules keep being exercised) is
requested over the real Handler (tools/api_harness.py) as no session, viewer
and admin (POSTs: same Origin, body {}). Recorded per request: status, content
type, the JSON shape (keys and value types, never values), the normalised
"error" text, for error answers (4xx/5xx up to 400 bytes) the whole normalised
JSON body, the commands/writes/connections the request attempted, and the
number of responses when it is not one (counted after the server finished the
request: a dispatch that runs two routes answers twice). POST gate variants
(post_variants: foreign / no Origin, agent read token, and for a few paths an
oversized Content-Length, invalid JSON, a JSON list) have " @<variant>" keys.

Near misses (near_miss_cases, added when recording): trailing slashes, query
strings, the other method, bare / extended prefixes and gate prefixes, unknown
paths per /api/<segment> and a few odd shapes - where a changed dispatch order
(2.7 dispatch tables) would show although every route still answers.

The run is hermetic, so the result is the same on every machine:
- reads outside the repo, the scratch dir and Python's own files fail with
  FileNotFoundError (an empty system: no /etc/tuxwall, /proc/net, /sys, ...);
- user/host lookups, CPU count, load and uname are fixed; DNS fails;
- the clock is virtual: request n runs at 2031-01-01 00:00 UTC + n hours
  (every TTL cache is cold, no date bombs), sleeps advance it;
- writes outside the scratch dir, signals, network connections and binds are
  blocked (api_harness sandbox) and recorded;
- commands are answered by a fake, once per mode:
    absent: every command is missing (FileNotFoundError, shutil.which -> None)
    ok:     every command exists and succeeds with empty output
Each mode runs in its own child process (fresh module state).

A pure move of code must not change this file. A planned behaviour change
needs --record and a reviewed diff in the same commit.
"""
import argparse
import datetime as _dt
import json
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GOLDEN = os.path.join(HERE, "fixtures", "route_inventory.json")
# PLUGINS_DIR of the run: two fixture plugins (demo pinned, tampered refused); read-only
FIXTURE_PLUGINS = os.path.join(HERE, "fixtures", "inventory-plugins")
MODES = ("absent", "ok")
ROLES = ("anon", "viewer", "admin")
EPOCH = 1924992000.0            # 2031-01-01 00:00:00 UTC
STEP = 3600.0                   # virtual time between two requests
MONO_BASE = 1000000.0
REQUEST_TIMEOUT = 10.0
THREAD_SETTLE = 2.0             # seconds (real) to wait for threads a request started
# requests that are not discovered routes but belong to the inventory
EXTRA_CASES = (
    ("GET", "/api/route-inventory-unknown"),
    ("POST", "/api/route-inventory-unknown"),
    ("PUT", "/api/status"),
    ("DELETE", "/api/status"),
    ("GET", "/route-inventory-unknown"),
    # the fixture plugins (route discovery samples ids as "probe")
    ("GET", "/api/plugins/demo/config"),
    ("GET", "/api/plugins/demo/asset/app.js"),
    ("GET", "/api/plugins/demo/asset/..%2Fconfig.json"),
    ("GET", "/api/plugins/tampered/asset/app.js"),
    ("GET", "/api/plugins/tampered/config"),
    ("POST", "/api/plugins/demo/action"),
    ("POST", "/api/plugins/tampered/action"),
    ("POST", "/api/plugins/demo/config"),
    ("POST", "/api/plugins/demo/enable"),
    ("POST", "/api/plugins/demo/pin"),
    ("POST", "/api/plugins/demo/uninstall"),
)


# POST gate variants (2.7c: the gates in front of the POST table must keep their order): every POST
# case is also sent with a foreign Origin, without an Origin and with the agent read token; the
# BODY_VARIANT_PATHS also with an oversized Content-Length, invalid JSON and a JSON list. Result keys
# get " @<variant>" after the path.
FOREIGN_ORIGIN = "https://inventory-foreign.example"
BODY_VARIANT_PATHS = ("/api/status", "/api/blocklists/add", "/api/auth/login", "/api/auth/setup",
                      "/api/backups/system/upload", "/api/firewall/snapshots/upload", "/api/sqm",
                      "/api/route-inventory-unknown")


def post_variants(path):
    out = [("foreign", {"origin": FOREIGN_ORIGIN}), ("noorigin", {"origin": None}),
           ("agenttoken", {"agent_token": True})]
    if path in BODY_VARIANT_PATHS:
        out += [("big", {"headers": {"Content-Length": "104857601"}, "body": b""}),
                ("badjson", {"body": b"{not json"}), ("list", {"body": b"[1, 2]"})]
    return out


# ── child: one mode, every case ─────────────────────────────────────────────

class VirtualClock:
    def __init__(self):
        import time as _t
        self.real_time = _t.time
        self.real_mono = _t.monotonic
        self.base = EPOCH
        self.mono_base = MONO_BASE
        self.anchor = self.real_mono()
        self.slept = 0.0

    def at(self, n):
        self.base = EPOCH + n * STEP
        self.mono_base = MONO_BASE + n * STEP
        self.anchor = self.real_mono()
        self.slept = 0.0

    def elapsed(self):
        return (self.real_mono() - self.anchor) + self.slept

    def time(self):
        return self.base + self.elapsed()

    def monotonic(self):
        return self.mono_base + self.elapsed()


def install_clock(clock, is_request_thread, sleep_impl):
    import time as t
    t.time = clock.time
    t.time_ns = lambda: int(clock.time() * 1e9)
    t.monotonic = clock.monotonic
    t.monotonic_ns = lambda: int(clock.monotonic() * 1e9)

    def with_now(f):
        return lambda secs=None: f(clock.time() if secs is None else secs)
    for name in ("localtime", "gmtime", "ctime"):
        setattr(t, name, with_now(getattr(t, name)))
    real_strftime, real_asctime = t.strftime, t.asctime
    t.strftime = lambda fmt, tt=None: real_strftime(fmt, t.localtime() if tt is None else tt)
    t.asctime = lambda tt=None: real_asctime(t.localtime() if tt is None else tt)

    def sleep(secs):
        if is_request_thread():
            clock.slept += max(0.0, float(secs))
        sleep_impl(secs)
    t.sleep = sleep

    class DateTime(_dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.fromtimestamp(clock.time(), tz)

        @classmethod
        def utcnow(cls):
            return cls.fromtimestamp(clock.time(), _dt.timezone.utc).replace(tzinfo=None)

        @classmethod
        def today(cls):
            return cls.fromtimestamp(clock.time())

    class Date(_dt.date):
        @classmethod
        def today(cls):
            return cls.fromtimestamp(clock.time())
    _dt.datetime, _dt.date = DateTime, Date


def install_hermetic(api_harness, mode, target):
    """An empty, fixed host (see the module docstring). Called after
    api_harness.install_sandbox() and before the module is loaded."""
    import builtins
    import grp
    import io
    import pwd
    import shutil
    import socket

    allowed = [os.path.realpath(ROOT), os.path.realpath(os.path.dirname(target)), "/dev/null", "/dev/urandom",
               "/dev/random", "/dev/zero", "/usr/share/zoneinfo"]
    import sysconfig
    # Python's own library dirs only: sys.prefix is /usr on Debian/Ubuntu (it would expose /usr/bin, /usr/share)
    for p in list(sysconfig.get_paths().values()) + [p for p in sys.path if p]:
        rp = os.path.realpath(p)
        if "python" in rp and os.path.isdir(rp):
            allowed.append(rp)

    def ok_path(path, dir_fd=None):
        if isinstance(path, int):
            return True
        try:
            p = os.fsdecode(path)
        except Exception:
            return False
        if dir_fd is not None and not os.path.isabs(p):
            return True          # relative to an fd that was opened through this guard
        p = os.path.normpath(os.path.join(os.getcwd(), p)) if not os.path.isabs(p) else os.path.normpath(p)
        for d in allowed + list(api_harness._allowed_dirs):
            if p == d or p.startswith(d.rstrip("/") + "/"):
                return True
        return False

    def missing(path):
        return FileNotFoundError(2, "No such file or directory", os.fsdecode(path) if not isinstance(path, int)
                                 else path)

    real_open = builtins.open

    def h_open(file, mode="r", *a, **k):
        if not any(c in mode for c in "wax+") and not ok_path(file):
            raise missing(file)
        return real_open(file, mode, *a, **k)
    builtins.open = h_open
    io.open = h_open

    real_os_open = os.open
    wflags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

    def h_os_open(path, flags, *a, **k):
        if not flags & wflags and not ok_path(path, k.get("dir_fd")):
            raise missing(path)
        return real_os_open(path, flags, *a, **k)
    os.open = h_os_open

    def ancestor(path):
        """stat of a parent directory of an allowed dir (os.makedirs walks up)."""
        try:
            p = os.path.normpath(os.fsdecode(path))
        except Exception:
            return False
        return any(d == p or d.startswith(p.rstrip("/") + "/") for d in allowed + list(api_harness._allowed_dirs))

    import stat as _stat
    fixture = os.path.realpath(FIXTURE_PLUGINS)

    def fixed(st, path):
        """The fixture plugins look root-owned, 0755/0644, timeless, whatever the checkout has."""
        try:
            p = os.path.normpath(os.fsdecode(path))
        except Exception:
            return st
        if p != fixture and not p.startswith(fixture + "/"):
            return st
        kind = _stat.S_IFMT(st.st_mode)
        perm = 0o755 if kind == _stat.S_IFDIR else 0o644
        return os.stat_result((kind | perm, 0, 0, 1, 0, 0, st.st_size if kind == _stat.S_IFREG else 4096, 0, 0, 0))

    def guard(name):
        real = getattr(os, name)

        def g(path=".", *a, **k):
            if not ok_path(path, k.get("dir_fd")) and not (name in ("stat", "lstat") and ancestor(path)):
                raise missing(path)
            out = real(path, *a, **k)
            return fixed(out, path) if name in ("stat", "lstat") and not isinstance(path, int) else out
        setattr(os, name, g)
    for name in ("stat", "lstat", "listdir", "scandir", "readlink", "statvfs", "getxattr", "listxattr"):
        if hasattr(os, name):
            guard(name)
    real_access = os.access
    os.access = lambda path, m, *a, **k: ok_path(path, k.get("dir_fd")) and real_access(path, m, *a, **k)

    root_pw = pwd.struct_passwd(("root", "x", 0, 0, "root", "/root", "/bin/sh"))
    root_gr = grp.struct_group(("root", "x", 0, []))

    def getpwnam(name):
        if name == "root":
            return root_pw
        raise KeyError("getpwnam(): name not found: %r" % (name,))

    def getpwuid(uid):
        if uid == 0:
            return root_pw
        raise KeyError("getpwuid(): uid not found: %r" % (uid,))

    def getgrnam(name):
        if name == "root":
            return root_gr
        raise KeyError("getgrnam(): name not found: %r" % (name,))

    def getgrgid(gid):
        if gid == 0:
            return root_gr
        raise KeyError("getgrgid(): gid not found: %r" % (gid,))
    pwd.getpwnam, pwd.getpwuid, pwd.getpwall = getpwnam, getpwuid, lambda: [root_pw]
    grp.getgrnam, grp.getgrgid, grp.getgrall = getgrnam, getgrgid, lambda: [root_gr]
    for name in ("getuid", "geteuid", "getgid", "getegid"):
        setattr(os, name, lambda: 0)
    os.getgroups = lambda: [0]
    os.cpu_count = lambda: 4
    if hasattr(os, "process_cpu_count"):
        os.process_cpu_count = lambda: 4
    os.sched_getaffinity = lambda pid: {0, 1, 2, 3}
    os.getloadavg = lambda: (0.1, 0.1, 0.1)
    fake_uname = os.uname_result(("Linux", "inventory-host", "6.0.0-inventory", "#1 SMP", "x86_64"))
    os.uname = lambda: fake_uname
    socket.gethostname = lambda: "inventory-host"

    def no_dns(*a, **k):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    for name in ("gethostbyname", "gethostbyname_ex"):
        setattr(socket, name, no_dns)

    def no_rdns(*a, **k):
        raise socket.herror(1, "Unknown host")
    socket.gethostbyaddr = no_rdns
    socket.getnameinfo = no_rdns
    socket.if_nameindex = lambda: []
    real_bind = socket.socket.bind

    def h_bind(self, addr):
        if self.family == socket.AF_INET and isinstance(addr, tuple) and addr == ("127.0.0.1", 0):
            return real_bind(self, addr)
        api_harness._block("bind", addr)
    socket.socket.bind = h_bind

    # commands
    def argv_of(a, k):
        args = a[0] if a else k.get("args")
        if isinstance(args, (str, bytes)):
            args = os.fsdecode(args).split()
        try:
            return [os.fsdecode(x) for x in args]
        except TypeError:
            return [str(args)]

    def note(argv):
        api_harness._record("cmd", " ".join([os.path.basename(argv[0])] + argv[1:2]) if argv else "?")

    def text_mode(k):
        return bool(k.get("text") or k.get("universal_newlines") or k.get("encoding") or k.get("errors"))

    if mode == "absent":
        def run(*a, **k):
            argv = argv_of(a, k)
            note(argv)
            raise FileNotFoundError(2, "No such file or directory", argv[0] if argv else "")

        class Popen:
            def __init__(self, *a, **k):
                run(*a, **k)
        which = lambda *a, **k: None    # noqa: E731
    else:
        def empty(k):
            return "" if text_mode(k) else b""

        def run(*a, **k):
            argv = argv_of(a, k)
            note(argv)
            capture = k.get("capture_output") or k.get("stdout") == subprocess.PIPE
            return subprocess.CompletedProcess(argv, 0, empty(k) if capture else None,
                                               empty(k) if (k.get("capture_output") or
                                                            k.get("stderr") == subprocess.PIPE) else None)

        class _Sink:
            def write(self, *a):
                return 0

            def flush(self):
                pass

            def close(self):
                pass

        class Popen:
            def __init__(self, *a, **k):
                argv = argv_of(a, k)
                note(argv)
                self.args = argv
                self.pid = 4242
                self.returncode = None
                t = text_mode(k)
                self.stdout = (io.StringIO("") if t else io.BytesIO(b"")) if k.get("stdout") == subprocess.PIPE \
                    else None
                self.stderr = (io.StringIO("") if t else io.BytesIO(b"")) if k.get("stderr") == subprocess.PIPE \
                    else None
                self.stdin = _Sink() if k.get("stdin") == subprocess.PIPE else None
                self._t = t

            def communicate(self, input=None, timeout=None):
                self.returncode = 0
                e = "" if self._t else b""
                return (e if self.stdout is not None else None, e if self.stderr is not None else None)

            def wait(self, timeout=None):
                self.returncode = 0
                return 0

            def poll(self):
                self.returncode = 0
                return 0

            def send_signal(self, sig):
                pass

            terminate = kill = send_signal

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False
        which = lambda cmd, *a, **k: "/usr/bin/" + os.path.basename(cmd)    # noqa: E731

    subprocess.run = run
    subprocess.Popen = Popen
    subprocess.call = lambda *a, **k: run(*a, **k).returncode
    subprocess.check_call = lambda *a, **k: run(*a, **k).returncode

    def check_output(*a, **k):
        r = run(*a, **dict(k, capture_output=True))
        return r.stdout
    subprocess.check_output = check_output
    subprocess.getoutput = lambda cmd: (run(cmd), "")[1]
    subprocess.getstatusoutput = lambda cmd: (run(cmd), (0, ""))[1]
    shutil.which = which


def shape(v, depth=0):
    if depth > 12:
        return "..."
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, (int, float)):
        return "num"
    if isinstance(v, str):
        return "str"
    if isinstance(v, list):
        seen = {}
        for x in v:
            s = shape(x, depth + 1)
            seen.setdefault(json.dumps(s, sort_keys=True), s)
        return [seen[k] for k in sorted(seen)]
    if isinstance(v, dict):
        return {str(k): shape(x, depth + 1) for k, x in sorted(v.items(), key=lambda kv: str(kv[0]))}
    return type(v).__name__


_VOLATILE = [
    (re.compile(r"/tmp/[^\s'\"]*tw-harness-[^\s'\"/]*"), "<scratch>"),
    (re.compile(r"tw-harness-[A-Za-z0-9_]+"), "<scratch>"),
    (re.compile(r"\btmp[A-Za-z0-9_]{6,}"), "<tmp>"),
    (re.compile(r"\.[A-Za-z0-9_]{8}\.tmp\b"), ".<rand>.tmp"),      # mkstemp(prefix=".x.", suffix=".tmp")
    (re.compile(r"127\.0\.0\.1:\d+"), "127.0.0.1:<port>"),
    (re.compile(r"0x[0-9a-f]{6,}"), "0x<addr>"),
]


def norm(text, scratch=None, limit=160):
    text = str(text)
    if scratch:
        text = text.replace(scratch, "<scratch>")
    text = text.replace(os.path.realpath(ROOT), "<repo>").replace(ROOT, "<repo>")
    for rx, rep in _VOLATILE:
        text = rx.sub(rep, text)
    return text[:limit]


def record(r, scratch):
    out = {"status": r.status if r.status is not None else "no answer: %s" % (r.error or "?")}
    if r.content_type:
        out["ctype"] = r.content_type
    if r.json is not None:
        out["shape"] = shape(r.json)
        if isinstance(r.json, dict) and isinstance(r.json.get("error"), str):
            out["error"] = norm(r.json["error"], scratch)
        if isinstance(r.status, int) and r.status >= 400:
            full = json.dumps(r.json, sort_keys=True)
            if len(full) <= 400:          # error answers: the whole body, not only its shape
                out["json"] = norm(full, scratch, limit=400)
    elif r.body:
        out["body"] = "%d bytes" % len(r.body) if r.content_type not in ("text/html", "text/plain") else \
            "text"
    eff = sorted({"%s %s" % (k, norm(d, scratch)) for k, d in r.effects})
    if eff:
        out["effects"] = eff
    return out


def run_child(mode, target, cases_file, out_file):
    sys.path.insert(0, HERE)
    os.environ["TZ"] = "UTC"
    time.tzset()
    for k in list(os.environ):
        if k.startswith("TUXWALL") or k.startswith("TW_"):
            del os.environ[k]
    with open(cases_file) as f:
        cases = [tuple(c) for c in json.load(f)]
    import threading
    import api_harness
    scratch_home = tempfile.mkdtemp(prefix="tw-inventory-home-", dir=os.path.dirname(out_file))
    os.environ["HOME"] = scratch_home
    os.chdir(scratch_home)
    api_harness._allowed_dirs.append(os.path.realpath(scratch_home))
    api_harness._allowed_dirs.append(os.path.realpath(os.path.dirname(out_file)))
    devnull = open(os.devnull, "w")
    api_harness.install_sandbox()
    clock = VirtualClock()
    install_clock(clock, lambda: api_harness.current_tag() is not None, time.sleep)
    install_hermetic(api_harness, mode, target)
    threading.excepthook = lambda args: None          # background threads die on the empty system
    real_err = sys.stderr
    sys.stdout = sys.stderr = devnull
    results = {}
    slow = []
    try:
        clock.at(0)
        h = api_harness.Harness(target=target, name="api_server_inventory_%s" % mode)
        scratch = os.path.realpath(h.scratch)
        owner = getattr(h.mod, "_ph", None) or h.mod          # plugin_host.py since 3.6.0
        owner.PLUGINS_DIR = FIXTURE_PLUGINS
        # responses per request (a dispatch that runs two routes answers twice), counted
        # once the server has finished the request (not only once the client has read)
        import collections
        import http.server
        answers = collections.Counter()
        inflight = threading.Condition()
        busy = [0]
        real_send_response = http.server.BaseHTTPRequestHandler.send_response
        real_handle_one = h.mod.Handler.handle_one_request

        def counting_send_response(self, code, message=None):
            answers[(self.headers or {}).get(api_harness.REQ_HEADER)] += 1
            return real_send_response(self, code, message)

        def tracked_handle_one(self):
            with inflight:
                busy[0] += 1
            try:
                return real_handle_one(self)
            finally:
                with inflight:
                    busy[0] -= 1
                    inflight.notify_all()
        http.server.BaseHTTPRequestHandler.send_response = counting_send_response
        h.mod.Handler.handle_one_request = tracked_handle_one

        def settle(before):
            """Wait for the request and for threads it started (a speed test, a refresh)
            to finish, up to THREAD_SETTLE s in all: the next request must not see a job
            that is still running on one machine and done on another. Long-lived workers
            started lazily (monitors) use up the budget once per process."""
            with inflight:
                inflight.wait_for(lambda: busy[0] == 0, timeout=REQUEST_TIMEOUT)
            end = clock.real_mono() + THREAD_SETTLE
            for t in [t for t in threading.enumerate() if t not in before]:
                left = end - clock.real_mono()
                if left <= 0:
                    break
                t.join(left)
        for n, (method, path) in enumerate(cases, start=1):
            for role in ROLES:
                clock.at(n * len(ROLES) + ROLES.index(role))
                t0 = clock.real_mono()
                body = {} if method not in ("GET", "HEAD") else None
                origin = h.SAME if method not in ("GET", "HEAD") else None
                before = set(threading.enumerate())
                r = h.request(method, path, role=None if role == "anon" else role, origin=origin, body=body,
                              timeout=REQUEST_TIMEOUT)
                dt = clock.real_mono() - t0          # the request itself, not the thread settle
                settle(before)
                if dt > 2.0:
                    slow.append("%s %s %s %.1fs" % (role, method, path, dt))
                rec = record(h.refresh(r), scratch)
                if answers[r.tag] != 1:
                    rec["responses"] = answers[r.tag]
                results["%s %s %s" % (role, method, path)] = rec
        # second pass (after every plain request, so their state - login lockouts, ... - is as before)
        k = (len(cases) + 1) * len(ROLES)
        for method, path in cases:
            for role in ROLES:
                body = {} if method not in ("GET", "HEAD") else None
                origin = h.SAME if method not in ("GET", "HEAD") else None
                for vname, v in (post_variants(path) if method == "POST" else ()):
                    k += 1
                    clock.at(k)
                    hdrs = dict(v.get("headers") or {})
                    if v.get("agent_token"):
                        hdrs[h.mod.AGENT_API_TOKEN_HEADER] = "inventory-not-a-token"
                    before = set(threading.enumerate())
                    r = h.request(method, path, role=None if role == "anon" else role,
                                  origin=v["origin"] if "origin" in v else origin,
                                  body=v["body"] if "body" in v else body, headers=hdrs, timeout=REQUEST_TIMEOUT)
                    settle(before)
                    rec = record(h.refresh(r), scratch)
                    if answers[r.tag] != 1:
                        rec["responses"] = answers[r.tag]
                    results["%s %s %s @%s" % (role, method, path, vname)] = rec
        with api_harness._HarnessIO():
            with open(out_file, "w") as f:
                json.dump({"results": results, "slow": slow}, f)
        h.close()
    except BaseException:
        import traceback
        real_err.write(traceback.format_exc())
        real_err.flush()
        os._exit(1)
    os._exit(0)      # background threads of the module must not keep the child alive


# ── parent ──────────────────────────────────────────────────────────────────

NEAR_MISS_TAG = "zz-inventory"
# paths no route generator would produce: odd shapes around the dispatch (recorded with --record)
NEAR_MISS_FIXED = (
    ("GET", "/api"), ("GET", "/api/"), ("POST", "/api"), ("POST", "/api/"),
    ("GET", "/api/status?"), ("GET", "/api/status?x=1&x=2"), ("GET", "//api/status"), ("GET", "/api//status"),
    ("GET", "/API/status"), ("GET", "/api/status%2F"), ("POST", "/api/status?"), ("GET", "/" + NEAR_MISS_TAG),
)


def near_miss_cases(target):
    """Requests next to the routes, where a changed dispatch order shows: for
    every exact route its path with a trailing slash and with a query string,
    and the same path with the other method (GET <-> POST) when that is no
    route; for every prefix route / gate prefix the bare prefix, the prefix
    plus an unknown tail and (prefixes without a trailing slash) the prefix
    glued to more text; for every regex route its samples with a trailing
    slash; an unknown path under every /api/<segment>; and NEAR_MISS_FIXED.
    Generated from route discovery ONLY when recording (--record): afterwards
    they are golden cases, so a later change of the discovery does not change
    the set."""
    sys.path.insert(0, HERE)
    import route_discovery
    d = route_discovery.discover(target)
    routes = list(d.routes.values())
    exact = {(r.method, r.value) for r in routes if r.kind == "exact"}
    out = set(NEAR_MISS_FIXED)
    segs = set()
    for r in routes:
        other = "POST" if r.method == "GET" else "GET"
        if r.kind == "exact":
            p = r.value
            if not p.endswith("/"):
                out.add((r.method, p + "/"))
            out.add((r.method, p + "?" + NEAR_MISS_TAG + "=1"))
            if (other, p) not in exact:
                out.add((other, p))
        elif r.kind == "prefix":
            p = r.value
            out.add((r.method, p.rstrip("/") or "/"))
            out.add((r.method, p.rstrip("/") + "/" + NEAR_MISS_TAG))
            if not p.endswith("/"):
                out.add((r.method, p + "-" + NEAR_MISS_TAG))
        else:
            for p in r.paths():
                if not p.endswith("/"):
                    out.add((r.method, p + "/"))
        parts = r.paths()[0].split("/") if r.paths() else []
        if len(parts) > 2 and parts[1] == "api":
            segs.add(parts[2])
    for m, g in d.gates:
        out.add((m, g.rstrip("/") + "/" + NEAR_MISS_TAG))
        if not g.endswith("/"):
            out.add((m, g + "-" + NEAR_MISS_TAG))
    for seg in segs:
        for m in ("GET", "POST"):
            out.add((m, "/api/%s/%s-unknown" % (seg, NEAR_MISS_TAG)))
    return out


def discovered_cases(target):
    sys.path.insert(0, HERE)
    import route_discovery
    d = route_discovery.discover(target)
    cases = set()
    for _key, route in d.routes.items():
        for p in route.paths():
            cases.add((route.method, p))
    return cases


def run_modes(target, cases, modes=MODES):
    tmp = tempfile.mkdtemp(prefix="tw-inventory-")
    cases_file = os.path.join(tmp, "cases.json")
    with open(cases_file, "w") as f:
        json.dump(sorted(cases), f)
    procs = {}
    for mode in modes:
        out = os.path.join(tmp, "out-%s.json" % mode)
        procs[mode] = (subprocess.Popen([sys.executable, "-B", os.path.abspath(__file__), "--child", mode,
                                         "--target", target, "--cases", cases_file, "--out", out],
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT), out)
    results, slow, errors = {}, [], []
    for mode, (p, out) in procs.items():
        try:
            log, _ = p.communicate(timeout=1800)
        except subprocess.TimeoutExpired:
            p.kill()
            log, _ = p.communicate()
            errors.append("mode %s: timed out" % mode)
        try:
            with open(out) as f:
                data = json.load(f)
        except (OSError, ValueError):
            errors.append("mode %s: child failed (rc %s):\n%s" % (mode, p.returncode,
                                                                   log.decode("utf-8", "replace")[-3000:]))
            continue
        for k, v in data["results"].items():
            results["%s %s" % (mode, k)] = v
        slow += ["%s %s" % (mode, s) for s in data["slow"]]
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)
    return results, slow, errors


def load_golden():
    try:
        with open(GOLDEN) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def write_golden(results, cases, near_miss=()):
    lines = ["{",
             ' "about": "tools/route_inventory_check.py: what every API route answers (hermetic run). A pure '
             'code move must not change this file; re-record with --record only for a reviewed behaviour change.",',
             ' "cases": [']
    sc = sorted(cases)
    for i, c in enumerate(sc):
        lines.append("  %s%s" % (json.dumps(list(c)), "," if i < len(sc) - 1 else ""))
    lines += [" ],", ' "near_miss": [']
    nm = sorted(near_miss)
    for i, c in enumerate(nm):
        lines.append("  %s%s" % (json.dumps(list(c)), "," if i < len(nm) - 1 else ""))
    lines += [" ],", ' "results": {']
    keys = sorted(results, key=sort_key)
    for i, k in enumerate(keys):
        lines.append("  %s: %s%s" % (json.dumps(k), json.dumps(results[k], sort_keys=True, separators=(",", ":")),
                                     "," if i < len(keys) - 1 else ""))
    lines += [" }", "}"]
    with open(GOLDEN, "w") as f:
        f.write("\n".join(lines) + "\n")


def sort_key(k):
    mode, role, method, path = k.split(" ", 3)
    return (path, method, MODES.index(mode) if mode in MODES else 9, ROLES.index(role) if role in ROLES else 9)


def shape_diff(a, b, where="", out=None):
    out = [] if out is None else out
    if type(a) is not type(b):
        out.append("%s: %s -> %s" % (where or "(top)", json.dumps(a)[:80], json.dumps(b)[:80]))
    elif isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in b:
                out.append("%s.%s removed" % (where, k))
            elif k not in a:
                out.append("%s.%s added (%s)" % (where, k, json.dumps(b[k])[:60]))
            else:
                shape_diff(a[k], b[k], "%s.%s" % (where, k), out)
    elif isinstance(a, list):
        if a != b:
            out.append("%s[]: %s -> %s" % (where, json.dumps(a)[:80], json.dumps(b)[:80]))
    elif a != b:
        out.append("%s: %s -> %s" % (where or "(top)", a, b))
    return out


def describe_diff(old, new):
    if old is None:
        return ["new: %s" % json.dumps(new, sort_keys=True)[:200]]
    if new is None:
        return ["missing from this run"]
    out = []
    for f in ("status", "ctype", "error", "json", "body", "responses"):
        if old.get(f) != new.get(f):
            out.append("%s %r -> %r" % (f, old.get(f), new.get(f)))
    if old.get("shape") != new.get("shape"):
        out += ["shape " + d for d in shape_diff(old.get("shape"), new.get("shape"))][:6]
    oe, ne = set(old.get("effects", ())), set(new.get("effects", ()))
    if oe != ne:
        if ne - oe:
            out.append("effects + %s" % ", ".join(sorted(ne - oe))[:200])
        if oe - ne:
            out.append("effects - %s" % ", ".join(sorted(oe - ne))[:200])
    return out


def compare(old, new, limit=60):
    diffs = []
    for k in sorted(set(old) | set(new), key=sort_key):
        if old.get(k) != new.get(k):
            diffs.append((k, describe_diff(old.get(k), new.get(k))))
    for k, lines in diffs[:limit]:
        print("DIFF %s" % k)
        for line in lines:
            print("     %s" % line)
    if len(diffs) > limit:
        print("... %d more differences" % (len(diffs) - limit))
    return diffs


# ── self-test: broken copies must be caught ─────────────────────────────────

MUTANTS = (
    # (name, path prefix to run, file in www/includes, old, new): each must change the inventory.
    # The control (no edit) on the same subset must not.
    ("control: unmodified copy, same subset", "/api/sqm", "api_server.py", "", ""),
    # near misses (2.7 dispatch table): only the requests next to the routes see these
    ("a route answers twice (the dispatch runs on after a match)", "/api/status", "api_server.py",
     'def route_get_status(self, path, identity):\n    self._send(200, build_status())\n',
     'def route_get_status(self, path, identity):\n    self._send(200, build_status())\n'
     '    self._send(200, build_status())\n'),
    ("near miss: GET ignores a trailing slash", "/api/status", "api_server.py",
     '    def do_GET(self):\n        path = self.path.split("?")[0]\n',
     '    def do_GET(self):\n        path = self.path.split("?")[0].rstrip("/") or "/"\n'),
    ("near miss: an exact route also takes its trailing-slash twin", "/api/status", "api_server.py",
     '    ("/api/status", route_get_status),', '    (lambda path: path.rstrip("/") == "/api/status", route_get_status),'),
    ("near miss: unknown GET answers 405 instead of 404", "/api/status", "api_server.py",
     '                route(self, path, identity)\n                return\n'
     '        self._send(404, {"ok": False, "error": "Not found"})\n\n    def do_POST(self):',
     '                route(self, path, identity)\n                return\n'
     '        self._send(405, {"ok": False, "error": "Not found"})\n\n    def do_POST(self):'),
    ("near miss: the 404 body changes", "/api/status", "api_server.py",
     '                route(self, path, identity)\n                return\n'
     '        self._send(404, {"ok": False, "error": "Not found"})\n\n    def do_POST(self):',
     '                route(self, path, identity)\n                return\n'
     '        self._send(404, {"ok": None, "error": "Not found"})\n\n    def do_POST(self):'),
    ("a helper a handler calls is gone (NameError after a move)", "/api/sqm", "sqm.py",
     "def sqm_ookla_state(", "def sqm_ookla_state_gone("),
    ("a moved module lacks an import it needs", "/api/sqm", "sqm.py",
     "import shutil\n", "\n"),
    ("a response key renamed", "/api/sqm", "sqm.py",
     '"wan_shaped": wan_cake', '"wan_shapd": wan_cake'),
    ("a route dropped from the GET dispatch", "/api/sqm", "api_server.py",
     '    ("/api/sqm", route_get_sqm),', '    ("/api/sqm-gone", route_get_sqm),'),
    # the GET route table (2.7b): order and first-match-wins must hold
    ("route table: first match does not win (the loop goes on)", "/api/plugins", "api_server.py",
     '                route(self, path, identity)\n                return\n'
     '        self._send(404, {"ok": False, "error": "Not found"})\n\n    def do_POST(self):',
     '                route(self, path, identity)\n'
     '        self._send(404, {"ok": False, "error": "Not found"})\n\n    def do_POST(self):'),
    # POST gates in front of the table (2.7c): their effect shows in the @foreign / @agenttoken variants
    ("POST: the CSRF/origin gate no longer runs", "/api/plugins", "api_server.py",
     '        origin = self.headers.get("Origin") or self.headers.get("Referer")\n',
     '        origin = None\n'),
    ("POST: the agent read token is no longer refused", "/api/plugins", "api_server.py",
     '            self._send(403, {"ok": False, "error": "The agent read token is GET-only"})\n            return\n',
     '            pass\n'),
    ("POST route table: first match does not win (the loop goes on)", "/api/plugins", "api_server.py",
     '                route(self, path, identity, body, raw)\n                return\n',
     '                route(self, path, identity, body, raw)\n'),
    ("POST route table: the plugins prefix moved in front of /api/plugins/install", "/api/plugins", "api_server.py",
     '    ("/api/plugins/install", route_post_plugins_install),\n',
     '    (lambda path: path.startswith("/api/plugins/"), route_post_plugins_prefix),\n'
     '    ("/api/plugins/install", route_post_plugins_install),\n'),
    ("route table: a prefix entry moved in front of an exact route it covers", "/api/plugins", "api_server.py",
     '    ("/api/plugins/available", route_get_plugins_available),\n',
     '    (lambda path: path.startswith("/api/plugins/"), route_get_plugins_prefix),\n'
     '    ("/api/plugins/available", route_get_plugins_available),\n'),
    ("plugin host: the pin check lacks an import (fixture plugins)", "/api/plugins", "plugin_host.py",
     "import hmac\n", "\n"),
    ("deception: api_server's names are not handed in (_host)", "/api/security", "api_server.py",
     "            return self._g[name]\n", "            return None\n"),
    ("community: a function the routes call is gone", "/api/crowdsec/reporting", "community.py",
     "def community_reporting_status(", "def community_reporting_status_gone("),
    ("firewall: the rule list lacks an import", "/api/firewall", "firewall.py",
     "import subprocess\n", "\n"),
    ("crowdsec: a function the routes call is gone", "/api/crowdsec", "crowdsec.py",
     "def build_custom_blocklist(", "def build_custom_blocklist_gone("),
    ("wireguard: the status view lacks an import", "/api/wireguard", "wireguard.py",
     "import ipaddress\n", "\n"),
    ("tripwire: the status view is gone", "/api/security/tripwire", "tripwire_api.py",
     "def tripwire_status(", "def tripwire_status_gone("),
    ("integrity: the AIDE view lacks an import", "/api/security/aide", "integrity.py",
     "import os\n", "\n"),
    ("ids: the Suricata view is gone", "/api/security/suricata", "ids.py",
     "def build_suricata(", "def build_suricata_gone("),
    ("dnsfilter: the RPZ view is gone", "/api/rpz", "dnsfilter.py",
     "def build_rpz(", "def build_rpz_gone("),
    ("bandwidth: the history view is gone", "/api/bandwidth", "bandwidth.py",
     "def bandwidth_history(", "def bandwidth_history_gone("),
    ("security feed: the hits view is gone", "/api/security/hits", "security_feed.py",
     "def security_hits_view(", "def security_hits_view_gone("),
    ("devices: the feeds view is gone", "/api/devices/feeds", "devices_api.py",
     "def build_devices_feeds(", "def build_devices_feeds_gone("),
    ("alerts: the alert types view is gone", "/api/incidents/types", "alerts_glue.py",
     "def build_alert_types(", "def build_alert_types_gone("),
    ("ai: the LLM settings view is gone", "/api/security/ai-config", "ai_assist.py",
     "def get_llm_conf(", "def get_llm_conf_gone("),
    ("monitors: the insights series is gone", "/api/insights/history", "monitors.py",
     "    def series(self, rng):", "    def series_gone(self, rng):"),
    # /api/wireguard reads wan_ipv4() -> primary_wan() per request (3b: the import-time
    # HONEY_WAN_IFACE that used to break the import is gone)
    ("wan: a WAN lookup the routes call is gone", "/api/wireguard", "wan.py",
     "def primary_wan(", "def primary_wan_gone("),
    ("wan: the system view's WAN info is gone", "/api/system", "wan.py",
     "def wan_info(", "def wan_info_gone("),
    ("wan: the parsing rule fw_guard uses is gone (3a-2)", "/api/firewall", "wan.py",
     "def text_route_device(", "def text_route_device_gone("),
    ("agent proxy: a Handler method from AgentProxy is gone", "/api/security/tripwire/recovery", "agent_proxy.py",
     "    def _tripwire_recovery_preview(self, identity):", "    def _tripwire_recovery_preview_gone(self, identity):"),
)


def self_test(golden, base_cases):
    import shutil
    ok = True
    inc = os.path.join(ROOT, "www", "includes")
    tmp = tempfile.mkdtemp(prefix="tw-inventory-mutant-")
    copy = os.path.join(tmp, "includes")       # the sibling modules come along (api_server imports them)
    shutil.copytree(inc, copy, ignore=shutil.ignore_patterns("__pycache__"))
    target = os.path.join(copy, "api_server.py")
    try:
        for name, prefix, fname, old, new in MUTANTS:
            with open(os.path.join(inc, fname), encoding="utf-8") as f:
                src = f.read()
            if old and src.count(old) != 1:
                print("MUTANT %-58s CANNOT APPLY (%r found %d times in %s) - update MUTANTS" % (
                    name, old, src.count(old), fname))
                ok = False
                continue
            with open(os.path.join(copy, fname), "w", encoding="utf-8") as f:
                f.write(src.replace(old, new) if old else src)
            cases = {c for c in base_cases if c[1].startswith(prefix)}
            results, _slow, errors = run_modes(target, cases)
            with open(os.path.join(copy, fname), "w", encoding="utf-8") as f:
                f.write(src)
            want = {k: v for k, v in golden.items() if k.split(" ", 3)[3].split(" @")[0] in {p for _m, p in cases}}
            diffs = [k for k in sorted(set(want) | set(results)) if want.get(k) != results.get(k)]
            changed = bool(diffs) or bool(errors)
            good = changed == bool(old)
            ok &= good
            print("MUTANT %-58s %s (%d of %d requests differ)" % (
                name, ("caught" if changed else "NOT CAUGHT") if old else ("clean" if good else "DIFFERS"),
                len(diffs), len(want)))
            if not good and not old:
                compare(want, results, limit=10)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return ok


def pin_fixtures():
    """Write the fixture plugins' pins with api_server.py's own hash (the
    function the cloudflared helper also uses): demo correct, tampered wrong."""
    import ast
    import hashlib
    src = os.path.join(ROOT, "www", "includes", "api_server.py")
    tree = ast.parse(open(src).read())
    want = {"_plugin_hash_skip", "_plugin_content_hash", "PLUGIN_CONFIG_FILE", "PLUGIN_PIN_FILE", "PLUGIN_HASH_V"}
    body = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name in want) or
            (isinstance(n, ast.Assign) and any(getattr(t, "id", "") in want for t in n.targets))]
    g = {"os": os, "hashlib": hashlib}
    exec(compile(ast.Module(body=body, type_ignores=[]), src, "exec"), g)
    for pid in ("demo", "tampered"):
        pdir = os.path.join(FIXTURE_PLUGINS, pid)
        digest = g["_plugin_content_hash"](pdir, 2) if pid == "demo" else hashlib.sha256(b"tampered").hexdigest()
        with open(os.path.join(pdir, ".provenance.json"), "w") as f:
            json.dump({"commit": "0" * 40, "content_sha256": digest, "hash_v": 2, "pinned_by": "install",
                       "source": "tools/fixtures/inventory-plugins"}, f, indent=2)
            f.write("\n")
        print("pinned %s: %s" % (pid, digest))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pin-fixtures", action="store_true")
    ap.add_argument("--record", action="store_true")
    ap.add_argument("--stability", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--target", default=os.path.join(ROOT, "www", "includes", "api_server.py"))
    ap.add_argument("--child")
    ap.add_argument("--cases")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.child:
        run_child(a.child, a.target, a.cases, a.out)
        return
    if a.pin_fixtures:
        pin_fixtures()
        return
    t0 = time.time()
    golden = load_golden()
    disc = discovered_cases(a.target)
    cases = set(disc) | set(EXTRA_CASES)
    if golden and not a.record:
        cases |= {tuple(c) for c in golden["cases"]}
    near = set()
    if a.record:
        near = near_miss_cases(a.target) - set(disc) - set(EXTRA_CASES)
        cases |= near
    results, slow, errors = run_modes(a.target, cases)
    for e in errors:
        print("ERROR", e)
    for s in slow:
        print("info: slow request (> 2 s):", s)
    if errors:
        sys.exit(1)
    if a.stability:
        again, _s, errors2 = run_modes(a.target, cases)
        diffs = compare(results, again, limit=200)
        print("stability: %d of %d requests differ between two runs (%.1f s)" % (
            len(diffs), len(results), time.time() - t0))
        sys.exit(1 if diffs or errors2 else 0)
    if a.record:
        write_golden(results, cases, near)
        print("recorded %d requests (%d cases x %d roles x %d modes) to %s (%.1f s)" % (
            len(results), len(cases), len(ROLES), len(MODES), os.path.relpath(GOLDEN, ROOT), time.time() - t0))
        return
    if golden is None:
        print("no golden file (%s): run with --record first" % os.path.relpath(GOLDEN, ROOT))
        sys.exit(1)
    ok = True
    gcases = {tuple(c) for c in golden["cases"]}
    new_routes = sorted(disc - gcases)
    for m, p in new_routes:
        print("NEW ROUTE %s %s: not in the golden file - check it, then --record" % (m, p))
    ok &= not new_routes
    lost = sorted(gcases - disc - set(EXTRA_CASES) - {tuple(c) for c in golden.get("near_miss", ())})
    if lost:
        print("info: %d recorded cases are no longer found by route discovery (moved out of api_server.py?); "
              "they are still requested: %s" % (len(lost), ", ".join("%s %s" % c for c in lost[:8])))
    diffs = compare(golden["results"], results)
    ok &= not diffs
    print("route inventory: %d requests (%d cases x %d roles x %d modes + POST gate variants), %d differ from %s (%.1f s)" % (
        len(results), len(cases), len(ROLES), len(MODES), len(diffs), os.path.relpath(GOLDEN, ROOT),
        time.time() - t0))
    if a.self_test:
        ok &= self_test(golden["results"], gcases)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
