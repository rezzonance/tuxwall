"""System updates (System > Maintenance > System Updates), 3.6.5.

Two halves in one file:

  * the library api_server.py imports: what apt would do (plan), the state of
    the running or last job (snapshot), starting a job, answering a question;
  * the runner (``python3 sysupdate.py run <op>``): one job, started DETACHED
    in its own transient systemd unit.

Why detached: until 3.6.4 apt ran as a child of the API with its output on a
pipe to it. An upgrade that restarts tuxwall.service (the tuxwall package
itself, or needrestart after a libc update) killed the reader, apt died on
its next write in the middle of the transaction, and the page lost every
trace of the run because the state lived in the API's memory. Now the runner
owns apt, the state is a file, and the page reads the file: a dashboard
restart interrupts nothing and the result is still there afterwards.

apt runs on a pty so a question (a changed configuration file, a package
question) can be seen and answered from the page; a question nobody answers
within QUESTION_TIMEOUT gets the default.
"""
import fcntl
import json
import os
import pty
import re
import select
import shutil
import struct
import subprocess
import sys
import termios
import threading
import time

DIR = os.environ.get("TUXWALL_SYSUPDATE_DIR") or "/var/lib/tuxwall/sysupdate"
UNIT = "tuxwall-sysupdate"
PYTHON = sys.executable         # the interpreter the runner is started with
SELF_PKG = "tuxwall"            # updated last and on its own, see Runner.upgrade
OPS = ("check", "apply", "repair")
CONF_MODES = ("keep", "new", "ask")
try:                            # seconds until an unanswered question gets the default
    QUESTION_TIMEOUT = max(2, int(os.environ.get("TUXWALL_SYSUPDATE_QTIMEOUT") or 600))
except ValueError:
    QUESTION_TIMEOUT = 600
LOG_TAIL_BYTES = 96 * 1024
LOG_TAIL_LINES = 400
PLAN_TTL = 600
START_GRACE = 30                # seconds a started job may take to report its process
HISTORY_LOG = "/var/log/apt/history.log"
CHECK_STAMPS = ("/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists/partial")
REBOOT_FLAG = "/run/reboot-required"
SCHEDULED_FILE = "/run/systemd/shutdown/scheduled"

STAGES = {
    "check": (("refresh", "Refresh package lists"), ("plan", "Work out the updates")),
    "apply": (("refresh", "Refresh package lists"), ("download", "Download"), ("install", "Install"), ("finish", "Verify")),
    "repair": (("repair", "Finish the interrupted installation"), ("finish", "Verify")),
}
# share of the overall bar per stage
WEIGHT = {
    "check": {"refresh": (0, 85), "plan": (85, 100)},
    "apply": {"repair": (0, 4), "refresh": (0, 8), "plan": (8, 10), "download": (10, 35), "install": (35, 97), "finish": (97, 100)},
    "repair": {"repair": (0, 90), "finish": (90, 100)},
}

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Za-z0-9]|\x1b[=>]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_INST = re.compile(r"^Inst (\S+)(?: \[([^\]]*)\])? \((\S+)\s*([^\[\)]*)(?:\[[^\]]*\])?\)")
_REMV = re.compile(r"^(?:Remv|Purg) (\S+)(?: \[([^\]]*)\])?")
_MEMBER = re.compile(r"(\S+) \(([^()]*)\)")
_CONFQ = re.compile(r"\(Y/I/N/O/D/Z\)")
_YESNO = re.compile(r"\[y/n\]|\(y/n\)|\[yes/no\]|\(yes/no\)", re.I)


def _path(name):
    return os.path.join(DIR, name)


def _read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write_json(path, data):
    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    tmp = "%s.%d.tmp" % (path, os.getpid())
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def _env(ask=False):
    env = {k: v for k, v in os.environ.items() if not (k.startswith("LC_") or k in ("LANG", "LANGUAGE", "DEBIAN_PRIORITY"))}
    env.update(LC_ALL="C", LANG="C", TERM="dumb", NO_COLOR="1", PAGER="cat", APT_LISTCHANGES_FRONTEND="none",
               NEEDRESTART_MODE="a", DEBIAN_FRONTEND="readline" if ask else "noninteractive")
    return env


# ---- what apt would do ---------------------------------------------------------

def parse_simulation(text):
    """`apt-get -s -V dist-upgrade` -> what happens now and what does not.

    install: packages apt installs now (upgrade or new), remove: packages it
    removes, phased: upgrades Ubuntu is still rolling out gradually (apt holds
    them back on its own), held: kept back for another reason, autoremove: no
    longer needed.
    """
    out = {"install": [], "remove": [], "phased": [], "held": [], "autoremove": []}
    block = None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if not line:
            continue
        if line[0] not in " \t":
            block = None
            m = _INST.match(line)
            if m:
                name, old, new, origin = m.group(1), m.group(2) or "", m.group(3), (m.group(4) or "").strip()
                out["install"].append({"name": name, "old": old, "new": new, "origin": origin,
                                       "kind": "upgrade" if old else "new", "security": "-security" in origin})
                continue
            m = _REMV.match(line)
            if m:
                out["remove"].append({"name": m.group(1), "old": m.group(2) or ""})
                continue
            if line.endswith(":"):
                low = line.lower()
                if "phasing" in low:
                    block = "phased"
                elif "kept back" in low or low.startswith("not upgrading"):
                    block = "held"
                elif "no longer required" in low:
                    block = "autoremove"
            continue
        if block is None:
            continue
        found = _MEMBER.findall(line)
        if found:
            for name, vers in found:
                old, _, new = vers.partition(" => ")
                out[block].append({"name": name, "old": old.strip(), "new": new.strip()})
        else:
            for name in line.split():
                out[block].append({"name": name, "old": "", "new": ""})
    names = {p["name"] for p in out["phased"]}
    out["held"] = [p for p in out["held"] if p["name"] not in names]
    out["autoremove"] = [p["name"] for p in out["autoremove"]]
    return out


def parse_uris(text):
    """`apt-get --print-uris -qq dist-upgrade` -> {package: bytes still to download}."""
    sizes = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0].startswith("'") and parts[2].isdigit():
            sizes[parts[1].split("_", 1)[0]] = int(parts[2])
    return sizes


def last_history_end(text):
    """Timestamp of the last finished apt transaction in apt's history.log, or None."""
    ends = re.findall(r"^End-Date: (\d{4}-\d\d-\d\d)\s+(\d\d:\d\d:\d\d)", text or "", re.M)
    if not ends:
        return None
    try:
        return time.mktime(time.strptime(" ".join(ends[-1]), "%Y-%m-%d %H:%M:%S"))
    except (ValueError, OverflowError):
        return None


IN_RUNNER = False


def _outside(argv):
    """Run apt outside the API's service sandbox.

    apt decides for itself whether a phased update is due on this machine, but
    skips that decision when it believes it runs in a chroot - and the mount
    namespace of tuxwall.service (ProtectSystem) looks like one. Inside the
    sandbox every phased update therefore counts as ready (seen on the lab
    router: 123 "ready" in the service, 110 plus 13 phased in a shell). A
    transient unit sees the real root, so its answer is the one a shell gives.
    """
    if IN_RUNNER or os.geteuid() != 0 or os.environ.get("TUXWALL_SYSUPDATE_NO_UNIT") or not shutil.which("systemd-run"):
        return argv
    return ["systemd-run", "--pipe", "--wait", "--collect", "--quiet", "-E", "LC_ALL=C", "-E", "LANG=C"] + argv


def _run(argv, timeout=60):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=_env())
        return p.returncode, p.stdout or "", p.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def compute_plan():
    code, out, err = _run(_outside(["apt-get", "-s", "-V", "-o", "Debug::NoLocking=1", "dist-upgrade"]), timeout=120)
    plan = parse_simulation(out)
    plan["ts"] = time.time()
    plan["error"] = ""
    if code != 0:
        msg = [x for x in (err + "\n" + out).splitlines() if x.startswith("E:")]
        plan["error"] = " ".join(m[2:].strip() for m in msg[:3]) or "apt could not work out the updates (exit %d)" % code
    sizes = {}
    if plan["install"]:
        _c, uris, _e = _run(_outside(["apt-get", "--print-uris", "-qq", "-o", "Debug::NoLocking=1", "dist-upgrade"]), timeout=120)
        sizes = parse_uris(uris)
    for p in plan["install"]:
        p["bytes"] = sizes.get(p["name"].split(":")[0], 0)
    plan["download_bytes"] = sum(sizes.values())
    plan["security"] = sum(1 for p in plan["install"] if p["security"])
    return plan


_PLAN = {"key": None, "plan": None}
_PLAN_LOCK = threading.Lock()


def _plan_key():
    key = []
    for p in ("/var/lib/dpkg/status", "/var/lib/apt/lists", CHECK_STAMPS[0]):
        try:
            key.append(os.stat(p).st_mtime)
        except OSError:
            key.append(0)
    return tuple(key)


def plan(fresh=False):
    """The cached plan; recomputed when dpkg's status or the package lists changed."""
    key = _plan_key()
    with _PLAN_LOCK:
        cur = _PLAN["plan"]
        if not fresh and cur is not None and _PLAN["key"] == key and time.time() - cur.get("ts", 0) < PLAN_TTL:
            return cur
        cur = compute_plan()
        _PLAN.update(key=_plan_key(), plan=cur)
        return cur


def broken_packages():
    """Packages dpkg left half-installed or unconfigured (an interrupted run)."""
    code, out, _ = _run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${binary:Package}\n"], timeout=20)
    bad = []
    if code == 0:
        for line in out.splitlines():
            st, _, name = line.partition("\t")
            if len(st) >= 2 and st[1] in "HUFWt":
                bad.append(name.strip())
    try:
        pending = [n for n in os.listdir("/var/lib/dpkg/updates") if n.isdigit()]
    except OSError:
        pending = []
    if pending and not bad:
        bad.append("dpkg journal")
    return bad


def installed_versions():
    code, out, _ = _run(["dpkg-query", "-W", "-f", "${binary:Package}\t${Version}\t${db:Status-Abbrev}\n"], timeout=20)
    vers = {}
    if code == 0:
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 3:
                vers[parts[0]] = (parts[1], parts[2])
                vers.setdefault(parts[0].split(":")[0], (parts[1], parts[2]))
    return vers


def reboot_required():
    if not os.path.exists(REBOOT_FLAG):
        return False, []
    try:
        with open(REBOOT_FLAG + ".pkgs") as f:
            pkgs = sorted({x.strip() for x in f if x.strip()})
    except OSError:
        pkgs = []
    return True, pkgs


def parse_scheduled(text):
    """systemd's /run/systemd/shutdown/scheduled -> {"when": epoch, "mode": "reboot"|"poweroff"|...} or None."""
    vals = dict(line.split("=", 1) for line in (text or "").splitlines() if "=" in line)
    try:
        when = int(vals.get("USEC", "")) / 1e6
    except ValueError:
        return None
    mode = vals.get("MODE", "").strip()
    if when <= 0 or not mode:
        return None
    return {"when": when, "mode": mode}


def scheduled_shutdown():
    try:
        with open(SCHEDULED_FILE) as f:
            return parse_scheduled(f.read())
    except OSError:
        return None


def reboot_status():
    """What the Reboot card shows: is a restart needed, is one scheduled, may one start now."""
    need, pkgs = reboot_required()
    try:
        with open("/proc/uptime") as f:
            uptime = float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        uptime = None
    st = read_state()
    return {"ok": True, "required": need, "pkgs": pkgs, "scheduled": scheduled_shutdown(), "uptime": uptime,
            "update_running": bool(st.get("running")), "update_op": st.get("op") if st.get("running") else None}


def reboot():
    """Restart the router - never in the middle of an installation."""
    if read_state().get("running"):
        raise RuntimeError("An update is running. Restart when it has finished.")
    try:
        p = subprocess.run(["systemctl", "reboot", "--no-block"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as exc:
        raise OSError("The restart could not be started: %s" % (exc,))
    if p.returncode != 0:
        raise OSError("The restart could not be started: %s" % ((p.stderr or p.stdout or "").strip()[:200] or "systemctl failed"))
    return {"ok": True, "rebooting": True}


def cancel_scheduled():
    """Cancel a scheduled restart (`shutdown -c`), e.g. the one automatic updates set for the night."""
    if not scheduled_shutdown():
        raise ValueError("No restart is scheduled")
    try:
        p = subprocess.run(["shutdown", "-c"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as exc:
        raise OSError("The scheduled restart could not be cancelled: %s" % (exc,))
    if p.returncode != 0:
        raise OSError("The scheduled restart could not be cancelled: %s" % ((p.stderr or p.stdout or "").strip()[:200] or "shutdown -c failed"))
    return {"ok": True, "scheduled": scheduled_shutdown()}


def _mtime(paths):
    for p in paths:
        try:
            return os.stat(p).st_mtime
        except OSError:
            continue
    return None


def _history_end():
    try:
        with open(HISTORY_LOG, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 65536))
            return last_history_end(f.read().decode("utf-8", "replace"))
    except OSError:
        return None


# ---- state of the job --------------------------------------------------------

def _pid_alive(pid):
    try:
        pid = int(pid)
        if pid <= 0:
            return False
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            return b"sysupdate" in f.read()
    except (OSError, ValueError, TypeError):
        return False


def read_state():
    """The job state file, with a runner that died turned into a failed job."""
    st = _read_json(_path("state.json"), None) or {}
    if st.get("running"):
        alive = _pid_alive(st.get("pid")) if st.get("pid") else (time.time() - (st.get("started") or 0) < START_GRACE)
        if not alive:
            st.update(running=False, exit_code=st.get("exit_code") if st.get("exit_code") is not None else -1,
                      finished=st.get("beat") or time.time(), question=None, interrupted=True,
                      result={"ok": False, "message": "The updater stopped before it finished."})
            try:
                _write_json(_path("state.json"), st)
            except OSError:
                pass
    return st


def log_tail(lines=LOG_TAIL_LINES):
    try:
        with open(_path("log.txt"), "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - LOG_TAIL_BYTES))
            text = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    out = text.splitlines()
    if size > LOG_TAIL_BYTES and out:
        out = out[1:]
    return out[-lines:]


def options():
    o = _read_json(_path("options.json"), None) or {}
    return {"conf": o.get("conf") if o.get("conf") in CONF_MODES else "keep", "ask": bool(o.get("ask"))}


def snapshot(distro="", kernel=""):
    st = read_state()
    running = bool(st.get("running"))
    hist = _read_json(_path("history.json"), None) or {}
    pl = (_PLAN["plan"] if running else None) or (plan() if not running else {"install": [], "remove": [], "phased": [],
                                                                               "held": [], "autoremove": [], "ts": 0, "error": ""})
    need, pkgs = reboot_required()
    op = st.get("op")
    stage = st.get("stage") or ""
    order = [s[0] for s in STAGES.get(op, ())]
    stages = []
    for sid, label in STAGES.get(op, ()):
        if st.get("exit_code") == 0 and not running:
            state = "done"
        elif sid == stage:
            state = "active" if running else "failed"
        elif stage in order and order.index(sid) < order.index(stage):
            state = "done"
        else:
            state = "todo"
        stages.append({"id": sid, "label": label, "state": state})
    last_check = max([x for x in (hist.get("last_check"), _mtime(CHECK_STAMPS[:1])) if x] or [0]) or None
    last_upgrade = max([x for x in (hist.get("last_upgrade"), _history_end()) if x] or [0]) or None
    return {
        "ok": True, "distro": distro, "kernel": kernel,
        "running": running, "op": op, "percent": st.get("percent") or 0, "phase": st.get("phase") or "",
        "exit_code": st.get("exit_code"), "log": log_tail() if st else [],
        "last_check": last_check, "last_check_ok": hist.get("last_check_ok"), "last_upgrade": last_upgrade,
        "upgradable": -1 if pl.get("error") and not pl.get("install") else len(pl.get("install") or []),
        "stage": stage, "stages": stages, "stage_percent": st.get("stage_percent"), "current": st.get("current") or "",
        "question": st.get("question") if running else None, "result": st.get("result"),
        "started": st.get("started"), "finished": st.get("finished"), "dismissed": bool(st.get("dismissed")),
        "plan": pl, "reboot_required": need, "reboot_pkgs": pkgs,
        "broken": [] if running else broken_packages(), "options": options(),
        "question_timeout": QUESTION_TIMEOUT,
    }


def start(op, opts=None):
    if op not in OPS:
        raise ValueError("Unknown update operation")
    opts = opts or {}
    conf = opts.get("conf", options()["conf"])
    if conf not in CONF_MODES:
        raise ValueError("conf must be one of: keep, new, ask")
    ask = bool(opts.get("ask", options()["ask"]))
    if read_state().get("running"):
        raise RuntimeError("An update is already in progress")
    os.makedirs(DIR, mode=0o750, exist_ok=True)
    _write_json(_path("options.json"), {"conf": conf, "ask": ask})
    for name in ("answer.json",):
        try:
            os.unlink(_path(name))
        except OSError:
            pass
    _write_json(_path("state.json"), {"running": True, "op": op, "stage": STAGES[op][0][0], "phase": "Starting",
                                      "percent": 0, "started": time.time(), "exit_code": None, "pid": None})
    argv = [PYTHON, "-B", os.path.abspath(__file__), "run", op]
    err = ""
    try:
        if shutil.which("systemd-run") and os.geteuid() == 0 and not os.environ.get("TUXWALL_SYSUPDATE_NO_UNIT"):
            subprocess.run(["systemctl", "reset-failed", UNIT + ".service"], capture_output=True, timeout=15)
            cmd = ["systemd-run", "--unit=" + UNIT, "--collect", "--no-block", "--quiet",
                   "--description=TuxWall system update (%s)" % op,
                   "-p", "KillMode=mixed", "-p", "TimeoutStopSec=600"]
            if os.environ.get("TUXWALL_SYSUPDATE_DIR"):
                cmd += ["-E", "TUXWALL_SYSUPDATE_DIR=" + DIR]
            p = subprocess.run(cmd + argv, capture_output=True, text=True, timeout=30)
            if p.returncode != 0:
                err = (p.stderr or p.stdout or "").strip()[:300] or "systemd-run failed"
        else:
            subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True, close_fds=True)
    except (OSError, subprocess.SubprocessError) as exc:
        err = str(exc) or exc.__class__.__name__
    if err:
        _write_json(_path("state.json"), {"running": False, "op": op, "exit_code": 1, "finished": time.time(),
                                          "result": {"ok": False, "message": "Could not start the updater: %s" % err}})
        raise RuntimeError("Could not start the updater: %s" % err)
    return {"ok": True, "started": op}


def answer(qid, text):
    """Hand an answer to the question the runner is showing."""
    st = read_state()
    q = st.get("question") if st.get("running") else None
    if not q:
        raise ValueError("No question is waiting for an answer")
    if str(q.get("id")) != str(qid):
        raise ValueError("That question is no longer open")
    text = "" if text is None else str(text)
    if len(text) > 200 or re.search(r"[\x00-\x1f\x7f]", text):
        raise ValueError("Answer is too long or contains control characters")
    kind = q.get("kind")
    if kind == "conffile":
        if text.upper() not in ("Y", "I", "N", "O", "D", ""):
            raise ValueError("Choose: keep your version, use the new version, or show the differences")
    elif kind == "yesno":
        if text.lower() not in ("y", "n", "yes", "no", ""):
            raise ValueError("Answer yes or no")
    elif text.strip().upper() == "Z":
        # dpkg's "start a shell" answer: never from a web page
        raise ValueError("That answer is not accepted here")
    _write_json(_path("answer.json"), {"id": q.get("id"), "text": text})
    return {"ok": True}


def dismiss():
    st = read_state()
    if st and not st.get("running"):
        st["dismissed"] = True
        _write_json(_path("state.json"), st)
    return {"ok": True}


# ---- the runner ----------------------------------------------------------------

def classify_question(tail, recent, idle, ask):
    """Is the installer waiting for an answer? tail = the unfinished last line."""
    text = tail.strip()
    if not text:
        return None
    if _CONFQ.search(text):
        if idle < 1.0:
            return None
        fname = ""
        for line in reversed(recent):
            m = re.search(r"Configuration file '([^']+)'", line)
            if m:
                fname = m.group(1)
                break
        m = re.search(r"\[default=([A-Z])\]", text)
        return {"kind": "conffile", "file": fname, "default": m.group(1) if m else "",
                "choices": [{"value": "N", "label": "Keep my version"}, {"value": "Y", "label": "Use the new version"},
                            {"value": "D", "label": "Show the differences"}]}
    if _YESNO.search(text):
        if idle < 1.0:
            return None
        long = "yes/no" in text.lower()
        return {"kind": "yesno", "default": "",
                "choices": [{"value": "yes" if long else "y", "label": "Yes"}, {"value": "no" if long else "n", "label": "No"}]}
    if idle >= (3.0 if ask else 20.0):
        return {"kind": "text", "default": "", "choices": []}
    return None


def conf_outcomes(lines):
    """Which changed configuration files dpkg kept (yours) or replaced, from its log."""
    kept, replaced, cur = [], [], None
    for line in lines:
        m = re.search(r"Configuration file '([^']+)'", line)
        if m:
            cur = m.group(1)
            continue
        if cur and "Keeping old config file" in line:
            kept.append(cur)
            cur = None
        elif cur and "Using new config file" in line:
            replaced.append(cur)
            cur = None
        m = re.search(r"Installing new version of config file (\S+)", line)
        if m and cur == m.group(1):
            replaced.append(cur)
            cur = None
    return sorted(set(kept)), sorted(set(replaced))


class Runner:
    def __init__(self, op):
        self.op = op
        self.opts = options()
        self.st = {"running": True, "op": op, "pid": os.getpid(), "started": time.time(), "stage": STAGES[op][0][0],
                   "phase": "Starting", "percent": 0, "stage_percent": None, "current": "", "exit_code": None,
                   "question": None, "result": None, "beat": time.time()}
        prev = _read_json(_path("state.json"), None) or {}
        if prev.get("running") and prev.get("started"):
            self.st["started"] = prev["started"]
        self.qn = 0
        self.scale = (0.0, 100.0)       # part of the install stage the current apt run covers
        self.conf_choice = {}           # changed configuration file -> "kept" | "replaced", as answered
        self.errors = []
        self.warnings = []
        self.lines = []
        self._saved = 0
        os.makedirs(DIR, mode=0o750, exist_ok=True)
        self.logf = open(_path("log.txt"), "w", buffering=1)

    # -- state
    def save(self, force=False):
        now = time.time()
        if not force and now - self._saved < 0.4:
            return
        self._saved = now
        self.st["beat"] = now
        try:
            _write_json(_path("state.json"), self.st)
        except OSError:
            pass

    def stage(self, sid, phase, pct=None):
        self.st.update(stage=sid, phase=phase, stage_percent=pct, current="")
        self.progress(pct or 0)
        self.save(True)

    def progress(self, pct):
        lo, hi = WEIGHT[self.op].get(self.st["stage"], (0, 100))
        val = int(round(lo + (hi - lo) * max(0.0, min(100.0, pct)) / 100.0))
        self.st["percent"] = max(self.st.get("percent") or 0, val)

    def log(self, line):
        self.lines.append(line)
        if len(self.lines) > 4000:
            del self.lines[:1000]
        try:
            self.logf.write(line + "\n")
        except OSError:
            pass
        if line.startswith("E:"):
            self.errors.append(line[2:].strip())
        elif line.startswith("W:"):
            w = line[2:].strip()
            if w not in self.warnings:
                self.warnings.append(w)

    def note(self, text):
        self.log("")
        self.log("== %s" % text)

    # -- one command on a pty
    def run_cmd(self, argv, status=True, ask=None):
        ask = self.opts["ask"] if ask is None else ask
        master, slave = pty.openpty()
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 220, 0, 0))
        except OSError:
            pass
        sr = sw = None
        shown = list(argv)
        if status:
            sr, sw = os.pipe()
            argv = argv[:1] + ["-o", "APT::Status-Fd=%d" % sw] + argv[1:]

        def ctty():
            try:
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            except OSError:
                pass

        self.log("$ " + " ".join(shown))
        try:
            proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=_env(ask),
                                    pass_fds=(sw,) if sw is not None else (), start_new_session=True, preexec_fn=ctty)
        except OSError as exc:
            os.close(master)
            os.close(slave)
            if sr is not None:
                os.close(sr)
                os.close(sw)
            self.log("E: cannot run %s: %s" % (argv[0], exc))
            return 127
        os.close(slave)
        if sw is not None:
            os.close(sw)
        tail, sbuf = "", ""
        last_out = time.time()
        fds = [master] + ([sr] if sr is not None else [])
        ended = None
        while fds:
            try:
                ready, _, _ = select.select(fds, [], [], 0.4)
            except (OSError, ValueError):
                break
            now = time.time()
            for fd in ready:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    data = b""
                if not data:
                    fds.remove(fd)
                    continue
                if fd == master:
                    last_out = now
                    if self.st["question"]:
                        self.st["question"] = None
                    text = _ANSI.sub("", data.decode("utf-8", "replace")).replace("\r\n", "\n")
                    parts = (tail + text).split("\n")
                    tail = parts.pop().rsplit("\r", 1)[-1]
                    for part in parts:
                        self.log(part.rstrip("\r").rsplit("\r", 1)[-1].rstrip())
                else:
                    sbuf += data.decode("utf-8", "replace")
                    *done, sbuf = sbuf.split("\n")
                    for line in done:
                        self.status_line(line)
            # an answer from the page
            ans = _read_json(_path("answer.json"), None)
            if ans is not None:
                try:
                    os.unlink(_path("answer.json"))
                except OSError:
                    pass
                q = self.st["question"]
                if q and str(ans.get("id")) == str(q["id"]):
                    self.chose(q, str(ans.get("text") or ""))
                    self.send(master, str(ans.get("text") or ""))
                    self.st["question"] = None
                    last_out = now
            q = self.st["question"]
            if q and now >= q["deadline"]:
                self.log("[no answer in time: the default is used]")
                self.chose(q, "")
                self.send(master, "")
                self.st["question"] = None
                last_out = now
            elif not q and master in fds:
                found = classify_question(tail, self.lines[-40:], now - last_out, ask)
                if found:
                    self.qn += 1
                    found.update(id="%d-%d" % (int(self.st["started"]), self.qn), text=tail.strip(),
                                 context=[x for x in self.lines[-14:] if x.strip()], asked=now, deadline=now + QUESTION_TIMEOUT)
                    self.st["question"] = found
                    self.save(True)
            if proc.poll() is not None:
                # a daemon started by a package script may keep the pty open: do not wait for EOF
                if ended is None:
                    ended = now
                elif now - ended > 1.5 or not ready:
                    break
            self.save()
        if tail.strip():
            self.log(tail.rstrip())
        for fd in (master, sr):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self.st["question"] = None
        return proc.wait()

    def chose(self, q, text):
        """Remember what was decided about a changed configuration file (dpkg prints nothing for 'keep')."""
        if q.get("kind") != "conffile" or not q.get("file"):
            return
        letter = (text.strip() or q.get("default") or "N").upper()[:1]
        if letter in "YI":
            self.conf_choice[q["file"]] = "replaced"
        elif letter in "NO":
            self.conf_choice[q["file"]] = "kept"

    def send(self, master, text):
        try:
            os.write(master, (text + "\n").encode())
        except OSError:
            pass

    def status_line(self, line):
        parts = line.split(":", 3)
        if len(parts) < 4:
            return
        kind, name, pct, msg = parts
        try:
            pct = float(pct)
        except ValueError:
            pct = None
        if kind == "dlstatus":
            m = re.search(r"file (\d+) of (\d+)", msg)
            if m and not pct and int(m.group(2)) > 0:
                # `apt-get update` reports 0% throughout: the file counter is the progress
                pct = min(99.0, 100.0 * int(m.group(1)) / int(m.group(2)))
            if self.st["stage"] in ("refresh", "download"):
                self.st["stage_percent"] = pct
                self.st["current"] = msg.strip()
                if pct is not None:
                    self.progress(pct)
            elif self.st["stage"] == "plan":
                self.stage("download", "Downloading", pct)
        elif kind == "pmstatus":
            if pct is not None:
                pct = self.scale[0] + (self.scale[1] - self.scale[0]) * pct / 100.0
            moved = self.st["stage"] in ("download", "plan", "refresh") and self.op == "apply"
            if moved:
                self.st.update(stage="install", phase="Installing")
            self.st["stage_percent"] = pct
            self.st["current"] = msg.strip()
            if pct is not None:
                self.progress(pct)
            if moved:
                self.save(True)
        elif kind == "pmerror":
            self.errors.append("%s: %s" % (name, msg.strip()))
        elif kind == "pmconffile":
            self.st["current"] = "Configuration file %s has a new version" % name

    # -- the jobs
    def conf_args(self, dpkg=False, mode=None):
        mode = mode or self.opts["conf"]
        flags = {"keep": ["--force-confdef", "--force-confold"], "new": ["--force-confnew"], "ask": []}[mode]
        if dpkg:
            return flags
        out = []
        for f in flags:
            out += ["-o", "Dpkg::Options::=" + f]
        return out

    def apt(self, *args):
        return ["apt-get", "-q", "-o", "Dpkg::Use-Pty=0", "-o", "Dpkg::Progress-Fancy=0", "-o", "APT::Color=0",
                "-o", "DPkg::Lock::Timeout=300"] + list(args)

    def refresh(self):
        self.stage("refresh", "Refreshing package lists")
        self.note("Refreshing the package lists")
        code = self.run_cmd(self.apt("update"))
        hist = _read_json(_path("history.json"), None) or {}
        hist.update(last_check=time.time(), last_check_ok=code == 0 and not self.errors)
        _write_json(_path("history.json"), hist)
        return code

    def repair(self):
        self.stage("repair", "Finishing an interrupted installation")
        self.note("Finishing an installation that was interrupted earlier")
        code = self.run_cmd(["dpkg", "--configure", "-a"] + self.conf_args(dpkg=True), status=False)
        code2 = self.run_cmd(self.apt("-f", "install", "-y", *self.conf_args()))
        return code or code2

    def upgrade(self, todo):
        """The dist-upgrade. TuxWall's own package goes last, in a run of its own.

        Its prerm stops the dashboard when the package is unpacked and the
        postinst starts it again when it is configured - in one big run that is
        the whole installation of everything else in between (minutes, seen on
        the lab router), and a question asked in that time cannot be answered
        because the page is down. On its own the two steps are seconds apart.
        Nothing is asked in that second run: the dashboard is not there to ask.
        """
        own = [p for p in todo if p["name"] == SELF_PKG and p["old"]]
        rest = [p for p in todo if p["name"] != SELF_PKG]
        keep = "%s=%s" % (SELF_PKG, own[0]["old"]) if own else ""
        split = bool(own and rest)
        if split:
            code, _o, _e = _run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade", keep], timeout=120)
            split = code == 0
        if not own or not split and rest:
            return self.run_cmd(self.apt("dist-upgrade", "-y", *self.conf_args()))
        code = 0
        if rest:
            self.scale = (0.0, 92.0)
            code = self.run_cmd(self.apt("dist-upgrade", "-y", *self.conf_args(), keep))
            if code != 0:
                return code
            self.scale = (92.0, 100.0)
        self.note("Updating TuxWall itself: the dashboard restarts for a moment")
        self.st.update(stage="install", phase="Updating TuxWall (the dashboard restarts for a moment)")
        self.save(True)
        return self.run_cmd(self.apt("install", "-y", "--only-upgrade", *self.conf_args(mode="keep"), SELF_PKG), ask=False)

    def finish(self, code, result):
        left = broken_packages()
        if left:
            result["broken"] = left[:40]
        need, pkgs = reboot_required()
        result.update(reboot_required=need, reboot_pkgs=pkgs, errors=self.errors[-8:], warnings=self.warnings[-8:],
                      duration=int(time.time() - self.st["started"]))
        result["ok"] = code == 0 and not left and result.get("ok", True)
        self.st.update(running=False, exit_code=code if code != 0 or result["ok"] else 1, finished=time.time(),
                       percent=100 if result["ok"] else self.st["percent"], phase="Done" if result["ok"] else "Failed",
                       question=None, result=result, current="")
        self.note(result.get("message") or ("Done." if result["ok"] else "Failed."))
        self.save(True)
        return 0 if result["ok"] else 1

    def run(self):
        op = self.op
        if op == "repair":
            code = self.repair()
            self.stage("finish", "Verifying", 50)
            ok = code == 0
            return self.finish(code, {"ok": ok, "message": "The interrupted installation was completed." if ok
                                      else "The repair did not complete. The details below show where it stopped."})
        if op == "apply" and broken_packages():
            self.repair()
        code = self.refresh()
        if op == "check":
            self.stage("plan", "Working out the updates", 30)
            pl = compute_plan()
            n = len(pl["install"])
            msg = ("%d update%s ready to install." % (n, "" if n == 1 else "s")) if n else "The system is up to date."
            if pl["phased"]:
                msg += " %d more arrive later (phased by Ubuntu)." % len(pl["phased"])
            if code != 0 or self.errors:
                msg = "The package lists could not be refreshed completely. " + msg
            elif any("Failed to fetch" in w or "failed to download" in w for w in self.warnings):
                msg += " One software source could not be refreshed (see the warnings)."
            return self.finish(code, {"ok": code == 0, "message": msg, "ready": n, "phased": len(pl["phased"]),
                                      "held": len(pl["held"])})
        if code != 0:
            return self.finish(code, {"ok": False, "message": "The package lists could not be refreshed, nothing was installed."})
        self.stage("plan", "Working out the updates", 30)
        pl = compute_plan()
        todo = pl["install"]
        if pl["error"] and not todo:
            return self.finish(1, {"ok": False, "message": pl["error"]})
        if not todo and not pl["remove"]:
            msg = "Nothing to install: the system is up to date."
            if pl["phased"]:
                msg += " %d update%s arrive later (phased by Ubuntu)." % (len(pl["phased"]), "" if len(pl["phased"]) == 1 else "s")
            return self.finish(0, {"ok": True, "message": msg, "updated": [], "phased": len(pl["phased"])})
        self.stage("download", "Downloading", 0)
        self.note("Installing %d package%s" % (len(todo), "" if len(todo) == 1 else "s"))
        start_line = len(self.lines)
        code = self.upgrade(todo)
        self.stage("finish", "Verifying", 50)
        vers = installed_versions()
        updated, failed = [], []
        for p in todo:
            have = vers.get(p["name"]) or vers.get(p["name"].split(":")[0])
            row = {"name": p["name"], "old": p["old"], "new": p["new"]}
            (updated if have and have[0] == p["new"] and have[1].startswith("ii") else failed).append(row)
        removed = [p["name"] for p in pl["remove"] if not (vers.get(p["name"]) or ("", "un"))[1].startswith("ii")]
        kept, replaced = conf_outcomes(self.lines[start_line:])
        for name, what in self.conf_choice.items():
            kept = sorted((set(kept) | {name}) if what == "kept" else (set(kept) - {name}))
            replaced = sorted((set(replaced) | {name}) if what == "replaced" else (set(replaced) - {name}))
        if updated:
            hist = _read_json(_path("history.json"), None) or {}
            hist["last_upgrade"] = time.time()
            _write_json(_path("history.json"), hist)
        ok = code == 0 and not failed
        if ok:
            msg = "%d package%s updated." % (len(updated), "" if len(updated) == 1 else "s")
        elif updated:
            msg = "%d of %d packages were updated; %d %s not." % (len(updated), len(todo), len(failed), "was" if len(failed) == 1 else "were")
        else:
            msg = "The update did not complete: no package was updated."
        return self.finish(code, {"ok": ok, "message": msg, "updated": updated, "failed": failed, "removed": removed,
                                  "conf_kept": kept, "conf_replaced": replaced, "phased": len(pl["phased"])})


def main(argv):
    global IN_RUNNER
    if len(argv) == 3 and argv[1] == "run" and argv[2] in OPS:
        IN_RUNNER = True
        r = Runner(argv[2])
        try:
            return r.run()
        except Exception as exc:        # never leave "running" behind
            r.log("E: updater error: %r" % (exc,))
            try:
                return r.finish(1, {"ok": False, "message": "The updater hit an internal error: %s" % exc})
            except Exception:
                r.st.update(running=False, exit_code=1, finished=time.time())
                r.save(True)
                return 1
    sys.stderr.write("usage: sysupdate.py run check|apply|repair\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
