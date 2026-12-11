#!/usr/bin/env python3
"""Clock-shift run: every Python check with the clock moved forward (default
+1 d and +30 d) to catch tests and code that only pass at the current time
(day boundaries, TTLs, expiry, "today" buckets).

    python3 tools/clock_shift_run.py                    # all checks, +1 d and +30 d
    python3 tools/clock_shift_run.py tools/https_check.py --shift 2592000

A sitecustomize (written to a temp dir, put on PYTHONPATH, inherited by
Python child processes) shifts the whole Python clock consistently:
time.time/time_ns, localtime/gmtime/ctime/strftime/asctime without an
argument, datetime.now/utcnow/today, date.today, and file times
(os.stat/lstat/fstat report them shifted, os.utime with explicit times
stores them unshifted), so a file written "now" also looks written now.
Not shifted: non-Python programs (openssl, date, systemd) - checks that
compare their output with the Python clock need enough margin.
"""
import glob
import os
import subprocess
import sys
import tempfile

SKIP = ("tools/tripwire_netns_check.py", "tools/deb_contents_check.py", "tools/stray_files_check.py",
        "tools/route_permission_check.py")
EXTRA = ("tools/api_server_smoke.py", "tools/devicewatch_perf.py")

SITECUSTOMIZE = r'''
import os
import time
import datetime as _dt

_S = float(os.environ.get("TW_TSHIFT") or 0)
if _S:
    _time, _time_ns = time.time, time.time_ns
    time.time = lambda: _time() + _S
    time.time_ns = lambda: _time_ns() + int(_S * 1e9)

    def _with_now(f):
        return lambda secs=None: f(time.time() if secs is None else secs)
    time.localtime = _with_now(time.localtime)
    time.gmtime = _with_now(time.gmtime)
    time.ctime = _with_now(time.ctime)
    _strftime, _asctime = time.strftime, time.asctime
    time.strftime = lambda fmt, t=None: _strftime(fmt, time.localtime() if t is None else t)
    time.asctime = lambda t=None: _asctime(time.localtime() if t is None else t)

    class _DateTime(_dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.fromtimestamp(time.time(), tz)

        @classmethod
        def utcnow(cls):
            return cls.fromtimestamp(time.time(), _dt.timezone.utc).replace(tzinfo=None)

        @classmethod
        def today(cls):
            return cls.fromtimestamp(time.time())

    class _Date(_dt.date):
        @classmethod
        def today(cls):
            return cls.fromtimestamp(time.time())
    _dt.datetime, _dt.date = _DateTime, _Date

    _NS = int(_S * 1e9)

    class _Stat:
        __slots__ = ("_st",)

        def __init__(self, st):
            self._st = st

        def __getattr__(self, name):
            v = getattr(self._st, name)
            if name in ("st_atime", "st_mtime", "st_ctime"):
                return v + _S
            if name in ("st_atime_ns", "st_mtime_ns", "st_ctime_ns"):
                return v + _NS
            return v

        def __getitem__(self, i):
            v = self._st[i]
            return v + int(_S) if i in (7, 8, 9, -3, -2, -1) else v

        def __len__(self):
            return len(self._st)

        def __iter__(self):
            return iter(self[i] for i in range(len(self._st)))

    def _wrap(f):
        def stat(*a, **kw):
            return _Stat(f(*a, **kw))
        return stat
    os.stat, os.lstat, os.fstat = _wrap(os.stat), _wrap(os.lstat), _wrap(os.fstat)
    _utime = os.utime

    def _shifted_utime(path, times=None, *, ns=None, **kw):
        if times is not None:
            times = (times[0] - _S, times[1] - _S)
        if ns is not None:
            ns = (ns[0] - _NS, ns[1] - _NS)
        if ns is not None:
            return _utime(path, ns=ns, **kw)
        return _utime(path, times, **kw)
    os.utime = _shifted_utime
'''


def main(argv):
    shifts = [86400, 30 * 86400]
    tests = []
    i = 0
    while i < len(argv):
        if argv[i] == "--shift":
            shifts = [int(argv[i + 1])] if shifts == [86400, 30 * 86400] else shifts + [int(argv[i + 1])]
            i += 2
            continue
        tests.append(argv[i])
        i += 1
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.chdir(root)
    if not tests:
        tests = [t for t in sorted(glob.glob("tools/*_check.py")) if t not in SKIP] + list(EXTRA)
    failed = []
    with tempfile.TemporaryDirectory(prefix="tw-tshift-") as d:
        with open(os.path.join(d, "sitecustomize.py"), "w") as f:
            f.write(SITECUSTOMIZE)
        for s in shifts:
            env = dict(os.environ, TW_TSHIFT=str(s),
                       PYTHONPATH=os.pathsep.join(x for x in (d, os.environ.get("PYTHONPATH")) if x))
            for t in tests:
                r = subprocess.run([sys.executable, t], env=env, capture_output=True, text=True)
                out = (r.stdout + r.stderr).strip().splitlines()
                print("[%d] +%gd %s :: %s" % (r.returncode, s / 86400, t, out[-1] if out else ""), flush=True)
                if r.returncode:
                    failed.append((s, t))
                    for line in [x for x in out if x.startswith("FAIL")][:15]:
                        print("    " + line)
    print("clock_shift_run: %d run(s), %d failed" % (len(shifts) * len(tests), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
