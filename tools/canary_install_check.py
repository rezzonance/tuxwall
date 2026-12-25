#!/usr/bin/env python3
"""Install canaries (Security > Deception, 3.7.x): the shipped OpenCanary
deployment and the dashboard's install job, all sandboxed.

    python3 tools/canary_install_check.py

Nothing here installs, starts or opens anything: the job runs a FAKE script
in a temp dir (no systemd-run), the deploy script's failure cleanup runs with
stub systemctl/ufw on PATH against a temp unit path, the preconditions read
fixtures.

Covers:
- the package ships the deployment: pkg/usr/local/share/tuxwall/scripts/opencanary/
  holds exactly the five files (modes), scripts/opencanary/ is gone (one copy);
- deploy-opencanary.sh: bash -n, no arguments used, the two pinned versions set
  once and used by pip, the six "== n/6" step lines in order and matching
  deception.CANARY_INSTALL_STEPS, the unit installed only after the preflight,
  STARTED=1 before "systemctl enable", the EXIT/TERM traps;
- its cleanup block: disables the canary only when this run started it, deletes
  only the WAN rules this run added, removes the unit only when this run created
  it, and a failing run exits non-zero after the cleanup;
- the job state machine with a fake script: steps, success (watchdog started,
  state file 0600), a failed preflight (ERROR lines -> the reason), a failure
  without ERROR (step + exit code), the one-job lock (second start and POST get
  the running job), the POST gates (confirm, installed, files missing,
  preconditions), the viewer snapshot without output, a job orphaned by an API
  restart, the fixed systemd-run command;
- the preconditions: decoy ports from the template, the port-conflict rule, the
  WAN / PyPI / systemd messages.
"""
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
OC = os.path.join(ROOT, "pkg", "usr", "local", "share", "tuxwall", "scripts", "opencanary")
DEPLOY = os.path.join(OC, "deploy-opencanary.sh")
SHIPPED = {"deploy-opencanary.sh": True, "opencanary.conf.tmpl": False, "opencanary.logrotate": False,
           "opencanary.service": False, "tuxwall_canary_handler.py": False}
PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


TMP = tempfile.mkdtemp(prefix="canary-install-check-")

spec = importlib.util.spec_from_file_location("api_server_canary_install", os.path.join(ROOT, "www", "includes", "api_server.py"))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
D = A._dec
D.CANARY_INSTALL_STATE_FILE = os.path.join(TMP, "lib", "canary-install.json")
D.CANARY_INSTALL_TMPL = os.path.join(OC, "opencanary.conf.tmpl")
D.CANARY_INSTALL_SYSTEMD_RUN = os.path.join(TMP, "no-systemd-run")
assert D.CANARY_INSTALL_STATE_FILE.startswith(TMP)
SRC = open(DEPLOY).read()


# ── the package ─────────────────────────────────────────────────────────────
def t_shipped():
    check(sorted(f for f in os.listdir(OC) if f != "__pycache__") == sorted(SHIPPED),
          "pkg/.../scripts/opencanary holds exactly %s" % sorted(SHIPPED))
    for f, exe in SHIPPED.items():
        check(os.access(os.path.join(OC, f), os.X_OK) == exe, "%s %s" % (f, "executable" if exe else "not executable"))
    check(not os.path.exists(os.path.join(ROOT, "scripts", "opencanary")), "no second copy in scripts/opencanary")
    git = subprocess.run(["git", "-C", ROOT, "ls-files", "-s", "--", "pkg/usr/local/share/tuxwall/scripts/opencanary"],
                         capture_output=True, text=True)
    if git.returncode == 0 and git.stdout.strip():
        modes = {ln.split("\t")[1].rsplit("/", 1)[1]: ln.split()[0] for ln in git.stdout.splitlines()}
        check(all(modes.get(f) == ("100755" if exe else "100644") for f, exe in SHIPPED.items() if f in modes),
              "git modes match (deploy script 755, the rest 644): %r" % modes)
    # postinst never runs or enables it
    post = open(os.path.join(ROOT, "pkg", "DEBIAN", "postinst")).read()
    check("deploy-opencanary" not in post and not re.search(r"enable[^\n]*opencanary\.service", post),
          "postinst neither runs the deployment nor enables the canary")
    check(D.CANARY_INSTALL_SCRIPT == "/usr/local/share/tuxwall/scripts/opencanary/deploy-opencanary.sh",
          "the API runs the packaged script path")


# ── the deploy script ───────────────────────────────────────────────────────
def t_script_static():
    check(subprocess.run(["bash", "-n", DEPLOY]).returncode == 0, "bash -n deploy-opencanary.sh")
    shell = re.sub(r"'[^']*'", "''", SRC.split("set -e", 1)[1])     # awk programs use $4 etc.
    check(not re.search(r'\$[1-9@*#]|\$\{[1-9@*#]', shell), "the script uses no arguments")
    for key in ("OPENCANARY_VERSION", "SCAPY_VERSION"):
        defs = re.findall(r"^%s=([0-9][0-9A-Za-z.]*)$" % key, SRC, re.M)
        check(len(defs) == 1, "%s set exactly once (%r)" % (key, defs))
    check('"opencanary==$OPENCANARY_VERSION" "scapy==$SCAPY_VERSION"' in SRC, "pip installs the pinned versions")
    check(not re.search(r"pip install[^\n]*\b(opencanary|scapy)(\s|$)", SRC), "no unpinned pip install")
    D_old = D.CANARY_INSTALL_SCRIPT
    D.CANARY_INSTALL_SCRIPT = DEPLOY
    v = D._canary_install_versions()
    D.CANARY_INSTALL_SCRIPT = D_old
    check(set(v) == {"opencanary", "scapy"} and all(re.match(r"^\d+(\.\d+)+$", x) for x in v.values()),
          "the API reads both pinned versions from the script: %r" % v)
    steps = re.findall(r'^echo "== ([1-6])/6 (.*?) =="$', SRC, re.M)
    check([int(n) for n, _ in steps] == [1, 2, 3, 4, 5, 6], "six step lines in order: %r" % steps)
    for (n, title), (sn, stitle, label) in zip(steps, D.CANARY_INSTALL_STEPS):
        check(int(n) == sn and title.startswith(stitle) and label, "step %s title matches CANARY_INSTALL_STEPS" % n)
    pre = SRC.index('echo "== preflight')
    unit_inst = SRC.index('"$HERE/opencanary.service" "$UNIT"')
    check(SRC.index('echo "== 3/6') < pre < SRC.index('echo "== 4/6') < unit_inst,
          "the unit is installed after the preflight (a failed preflight leaves no unit)")
    check(SRC.count("opencanary.service\" ") <= 1 and "/etc/systemd/system/opencanary.service" in SRC,
          "one place installs the unit")
    check(SRC.index("STARTED=1") < SRC.index("systemctl enable --now opencanary.service"), "STARTED=1 before enable")
    check("trap on_exit EXIT" in SRC and "trap 'exit 143' TERM INT HUP" in SRC, "EXIT and TERM traps")
    check(SRC.index("trap on_exit EXIT") < SRC.index('echo "== 1/6'), "traps set before step 1")
    check('case "$OUT" in *Skipping*) ;; *) OPENED="$OPENED $P" ;; esac' in SRC,
          "only rules this run added are remembered for the cleanup")
    for n in ("ERROR: no public", "ERROR: the canary cannot bind", "ERROR: opencanary.service did not stay up",
              "ERROR: pip could not install", "ERROR: ufw could not open"):
        check(n in SRC, "failure path explains itself: %s" % n)


def _cleanup_block():
    a = SRC.index("# --- cleanup after a failed run")
    b = SRC.index("# --- end cleanup ---")
    return SRC[a:b]


def _run_cleanup(started, opened, unit_existed, unit_present, fail=True):
    d = tempfile.mkdtemp(dir=TMP)
    bindir = os.path.join(d, "bin")
    os.makedirs(bindir)
    log = os.path.join(d, "calls.log")
    for cmd in ("systemctl", "ufw"):
        p = os.path.join(bindir, cmd)
        with open(p, "w") as f:
            f.write('#!/bin/sh\necho "%s $*" >> "%s"\n' % (cmd, log))
        os.chmod(p, 0o755)
    unit = os.path.join(d, "opencanary.service")
    if unit_present:
        open(unit, "w").write("[Service]\n")
    script = os.path.join(d, "t.sh")
    with open(script, "w") as f:
        f.write("set -e\nUNIT=%s\nUNIT_EXISTED=%d\nSTARTED=%d\nOPENED=%s\nWANIF=wan0\n"
                % (unit, unit_existed, started, json.dumps(opened)))
        f.write(_cleanup_block())
        f.write("trap on_exit EXIT\n%s\n" % ("false" if fail else "true"))
    env = dict(os.environ, PATH=bindir + ":/usr/bin:/bin")
    p = subprocess.run(["bash", script], capture_output=True, text=True, env=env)
    calls = open(log).read().splitlines() if os.path.exists(log) else []
    return p, calls, os.path.exists(unit)


def t_script_cleanup():
    p, calls, unit = _run_cleanup(started=1, opened=" 22 6379", unit_existed=0, unit_present=True)
    check(p.returncode == 1 and "FAILED (exit 1)" in p.stdout, "a failing run exits 1 after the cleanup: %r" % p.stdout)
    check("systemctl disable --now opencanary.service" in calls, "started -> stopped and disabled")
    dels = [c for c in calls if c.startswith("ufw ")]
    check(dels == ["ufw delete allow in on wan0 to 0.0.0.0/0 port 22 proto tcp",
                   "ufw delete allow in on wan0 to 0.0.0.0/0 port 6379 proto tcp"],
          "exactly the rules this run added are deleted: %r" % dels)
    check(not unit and "systemctl daemon-reload" in calls, "unit this run created is removed")
    p, calls, unit = _run_cleanup(started=1, opened="", unit_existed=1, unit_present=True)
    check(unit and not [c for c in calls if c.startswith("ufw")], "a unit that was there before stays; no rule touched")
    p, calls, unit = _run_cleanup(started=0, opened="", unit_existed=0, unit_present=False)
    check(not [c for c in calls if "disable" in c], "not started -> nothing to disable")
    p, calls, unit = _run_cleanup(started=1, opened=" 22", unit_existed=0, unit_present=True, fail=False)
    check(p.returncode == 0 and not calls and unit, "a successful run cleans nothing up")


# ── the job ─────────────────────────────────────────────────────────────────
FAKE = os.path.join(TMP, "fake-deploy.sh")
CTRL = os.path.join(TMP, "fake-mode")
GATE = os.path.join(TMP, "fake-gate")
with open(FAKE, "w") as f:
    f.write(r'''#!/bin/bash
MODE=$(cat "%s")
for n in 1 2 3; do
  case $n in 1) t="system user + directories";; 2) t="venv + opencanary 9.9 + scapy 9.9 (from PyPI)";;
             3) t="config template + renderer + webhook handler";; esac
  echo "== $n/6 $t =="
  echo "work $n"
done
echo "== preflight: public WAN IPv4 + free decoy ports =="
if [ "$MODE" = preflight ]; then
  echo "ERROR: no public (global) IPv4 on the WAN interface wan0." >&2
  echo "       The canary binds the WAN IPv4 only; behind CGNAT it cannot run." >&2
  echo "== cleanup: undoing this run =="
  exit 1
fi
if [ "$MODE" = wait ]; then while [ ! -e "%s" ]; do sleep 0.05; done; fi
echo "== 4/6 dashboard receiver (canary hits -> CrowdSec ban + community report) =="
echo "== 5/6 systemd unit + start the canary =="
[ "$MODE" = step5 ] && exit 7
echo "== 6/6 firewall: open WAN IPv4 rules ONLY for ports the canary actually bound =="
echo "DONE."
exit 0
''' % (CTRL, GATE))
os.chmod(FAKE, 0o755)

WATCHDOG = []


def _reset(mode):
    open(CTRL, "w").write(mode)
    if os.path.exists(GATE):
        os.remove(GATE)
    D._CANARY_INSTALL_JOB.clear()
    D._CANARY_INSTALL_JOB.update(loaded=False)
    if os.path.exists(D.CANARY_INSTALL_STATE_FILE):
        os.remove(D.CANARY_INSTALL_STATE_FILE)


def _wait_done(timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if not D._canary_install_snapshot()["running"]:
            return True
        time.sleep(0.05)
    return False


def t_job():
    D.CANARY_INSTALL_SCRIPT = FAKE
    D._canary_can_manage = lambda: False
    D.start_canary_fw_watchdog = lambda: WATCHDOG.append(1)
    D._canary_install_preflight = lambda force=False: [{"id": "wan", "ok": True, "label": "x", "message": "ok"}]
    check(D._canary_install_cmd() == [D.CANARY_INSTALL_BASH, FAKE], "no systemd: bash + the script, nothing else")

    # success
    _reset("ok")
    started, snap = D._canary_install_start("admin1")
    check(started and snap["running"], "job starts")
    check(_wait_done(), "job finishes")
    j = D._canary_install_snapshot()
    check(j["ok"] is True and j["step"] == 6 and j["failed_step"] == 0 and "installed" in j["message"],
          "success: step 6, ok: %r" % {k: j[k] for k in ("ok", "step", "message")})
    # the job thread marks the job finished first and starts the watchdog right after: give that
    # last statement a moment (seen on CI: the check ran in between)
    end = time.time() + 5
    while not WATCHDOG and time.time() < end:
        time.sleep(0.02)
    check(WATCHDOG == [1], "success starts the canary firewall watchdog")
    check(j["by"] == "admin1" and "DONE." in j["tail"], "admin snapshot has who and the output tail")
    st = os.stat(D.CANARY_INSTALL_STATE_FILE)
    saved = json.load(open(D.CANARY_INSTALL_STATE_FILE))
    check(stat.S_IMODE(st.st_mode) == 0o600 and saved.get("ok") is True and not saved.get("running"),
          "state file 0600 with the result")
    check(not [k for k in saved if k.startswith("_") or k == "loaded"], "no internal keys saved: %r" % sorted(saved))
    v = D._canary_install_snapshot(admin=False)
    check("tail" not in v and "by" not in v and "errors" not in v and v["ok"] is True, "viewer snapshot: no output")

    # failed preflight: the reason from the ERROR lines
    _reset("preflight")
    D._canary_install_start("admin1")
    _wait_done()
    j = D._canary_install_snapshot()
    check(j["ok"] is False and j["failed_step"] == 3 and "preflight" in j["message"]
          and "no public (global) IPv4" in j["message"], "failed preflight explained: %r" % j["message"])
    check(any("CGNAT" in e for e in j["errors"]), "continuation lines kept with the error")
    check(len(WATCHDOG) == 1, "a failed install starts no watchdog")

    # failure without an ERROR line
    _reset("step5")
    D._canary_install_start("admin1")
    _wait_done()
    j = D._canary_install_snapshot()
    check(j["ok"] is False and j["failed_step"] == 5 and "step 5 of 6" in j["message"] and "exit 7" in j["message"],
          "failure without ERROR names step and exit code: %r" % j["message"])

    # one job at a time
    _reset("wait")
    s1, _ = D._canary_install_start("admin1")
    time.sleep(0.3)
    s2, snap2 = D._canary_install_start("admin2")
    code, res = D.canary_install_post({"confirm": True}, "admin2")
    check(s1 and not s2 and snap2["running"] and snap2["by"] == "admin1", "a second start gets the running job")
    check(code == 200 and res["ok"] and res["started"] is False and res["job"]["running"],
          "a POST while one runs returns the running job (%s %r)" % (code, res.get("started")))
    threads = [t for t in threading.enumerate() if t.name == "canary-install"]
    check(len(threads) == 1, "one install thread (%d)" % len(threads))
    open(GATE, "w").close()
    check(_wait_done() and D._canary_install_snapshot()["ok"] is True, "the held job then finishes")

    # POST gates
    _reset("ok")
    check(D.canary_install_post({}, "a")[0] == 400 and D.canary_install_post({"confirm": "yes"}, "a")[0] == 400
          and D.canary_install_post([], "a")[0] == 400, "confirm must be exactly true")
    D._canary_can_manage = lambda: True
    code, res = D.canary_install_post({"confirm": True}, "a")
    check(code == 409 and "already installed" in res["error"], "already installed -> 409")
    D._canary_can_manage = lambda: False
    D.CANARY_INSTALL_SCRIPT = os.path.join(TMP, "missing.sh")
    code, res = D.canary_install_post({"confirm": True}, "a")
    check(code == 409 and "update TuxWall" in res["error"], "files missing -> 409")
    D.CANARY_INSTALL_SCRIPT = FAKE
    D._canary_install_preflight = lambda force=False: [
        {"id": "ports", "ok": False, "label": "Decoy ports free", "message": "Taken: 22/tcp by sshd."}]
    code, res = D.canary_install_post({"confirm": True}, "a")
    check(code == 409 and "22/tcp by sshd" in res["error"] and res.get("preflight")
          and not D._canary_install_snapshot()["running"] and not os.path.exists(D.CANARY_INSTALL_STATE_FILE),
          "unmet precondition -> 409, nothing started")
    D._canary_install_preflight = lambda force=False: [{"id": "wan", "ok": True, "label": "x", "message": "ok"}]
    code, res = D.canary_install_post({"confirm": True, "script": "/bin/evil", "args": ["-x"]}, "a")
    check(code == 202 and res["started"], "POST starts the job (202)")
    _wait_done()
    check(D._canary_install_cmd() == [D.CANARY_INSTALL_BASH, FAKE], "extra body keys never reach the command")

    # a job orphaned by an API restart
    json.dump({"running": True, "step": 2, "started": 1, "by": "a"}, open(D.CANARY_INSTALL_STATE_FILE, "w"))
    D._CANARY_INSTALL_JOB.clear()
    D._CANARY_INSTALL_JOB.update(loaded=False)
    D._canary_unit_active = lambda unit: unit == D.CANARY_INSTALL_UNIT
    j = D._canary_install_snapshot()
    check(j["running"] and "still running" in j["message"], "orphan with its unit active: still running")
    check(D._canary_install_start("b")[0] is False, "and no second job meanwhile")
    D._canary_unit_active = lambda unit: False
    j = D._canary_install_snapshot()
    check(not j["running"] and j["ok"] is False and "interrupted" in j["message"] and j["failed_step"] == 2,
          "orphan whose unit ended without a canary: interrupted")

    # the systemd command (fixed unit, fixed script, nothing else)
    D.CANARY_INSTALL_SCRIPT = "/usr/local/share/tuxwall/scripts/opencanary/deploy-opencanary.sh"
    D.CANARY_INSTALL_SYSTEMD_RUN = sys.executable
    real_isdir = os.path.isdir
    D.os.path.isdir = lambda p: True if p == "/run/systemd/system" else real_isdir(p)
    try:
        cmd = D._canary_install_cmd()
    finally:
        D.os.path.isdir = real_isdir
        D.CANARY_INSTALL_SYSTEMD_RUN = os.path.join(TMP, "no-systemd-run")
    check(cmd[:6] == [sys.executable, "--wait", "--pipe", "--collect", "--quiet", "--unit=tuxwall-canary-install"]
          and cmd[-2:] == ["/bin/bash", "/usr/local/share/tuxwall/scripts/opencanary/deploy-opencanary.sh"]
          and "-p" in cmd and "RuntimeMaxSec=%d" % D.CANARY_INSTALL_TIMEOUT in cmd,
          "systemd-run --wait --pipe --unit=tuxwall-canary-install ... bash <script>: %r" % cmd)


# ── preconditions ───────────────────────────────────────────────────────────
WAN4 = "198.51.100.1"
SS = """LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=10,fd=3))
LISTEN 0 50 %s:5900 0.0.0.0:* users:(("twistd",pid=11,fd=6))
LISTEN 0 50 192.168.1.1:1433 0.0.0.0:* users:(("other",pid=12,fd=3))
LISTEN 0 511 [::]:6379 [::]:* users:(("redis-server",pid=13,fd=7))
LISTEN 0 5 %s:2323 0.0.0.0:* users:(("python3",pid=14,fd=9))
""" % (WAN4, WAN4)


class Proc:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout, self.stderr = rc, out, ""


def t_preflight():
    ports = D._canary_install_ports()
    check(ports == [{"name": "ssh", "port": 22}, {"name": "mssql", "port": 1433}, {"name": "vnc", "port": 5900},
                    {"name": "redis", "port": 6379}], "decoy ports from the template, SNMP excluded: %r" % ports)
    got = D._canary_install_conflicts([22, 1433, 5900, 6379], WAN4, SS)
    check(got == {22: "sshd", 6379: "redis-server"},
          "wildcard listeners block, twistd and LAN-only binds do not: %r" % got)
    check(D._canary_install_conflicts([2323], WAN4, SS) == {2323: "python3"}, "a listener on the WAN IPv4 blocks")
    check(D._canary_install_conflicts([22], WAN4, "") == {}, "no listeners -> free")

    pre_fn = _real_preflight      # t_job replaces it on D; t_preflight runs first anyway
    D._honey_wan_iface = lambda: "wan0"
    D._canary_wan_ip = lambda wan=None: None
    D._canary_install_reachable = lambda: False
    orig_run = D.subprocess.run
    D.subprocess.run = lambda *a, **k: Proc(0, SS)
    try:
        checks = {c["id"]: c for c in pre_fn(force=True)}
    finally:
        D.subprocess.run = orig_run
    check(set(checks) == {"systemd", "wan", "ports", "internet"}, "four preconditions: %r" % sorted(checks))
    check(not checks["wan"]["ok"] and "No public IPv4" in checks["wan"]["message"] and "wan0" in checks["wan"]["message"],
          "no public WAN IPv4 explained")
    # 22 (sshd) and 6379 (redis-server) are taken: redis blocks, the SSH decoy is only left out
    pm = checks["ports"]["message"]
    check(not checks["ports"]["ok"] and "6379/tcp by redis-server" in pm and "22/tcp by" not in pm
          and "SSH decoy is left out" in pm and checks["ports"]["skipped"] == [{"name": "ssh", "port": 22}],
          "another program on a decoy port blocks; sshd on 22 only skips the SSH decoy: %r" % pm)
    # sshd on 22 alone: the install may go ahead without the SSH decoy
    D.subprocess.run = lambda *a, **k: Proc(0, SS.splitlines()[0] + "\n")
    try:
        only = {c["id"]: c for c in pre_fn(force=True)}["ports"]
    finally:
        D.subprocess.run = orig_run
    check(only["ok"] and only["skipped"] == [{"name": "ssh", "port": 22}] and "1433, 5900, 6379 are free" in only["message"]
          and "sshd" in only["message"] and "left out" in only["message"],
          "sshd on port 22 does not block the install, the SSH decoy is left out: %r" % only["message"])
    # nothing taken: nothing skipped
    D.subprocess.run = lambda *a, **k: Proc(0, "")
    try:
        free = {c["id"]: c for c in pre_fn(force=True)}["ports"]
    finally:
        D.subprocess.run = orig_run
    check(free["ok"] and free["skipped"] == [] and "22, 1433, 5900, 6379 are free" in free["message"],
          "all decoy ports free: nothing left out: %r" % free["message"])
    # the script applies the same rule: its sed switches only the SSH decoy off in the template
    import tempfile as _tf
    src = open(os.path.join(OC, "opencanary.conf.tmpl")).read()
    script = SRC
    m = re.search(r"sed -i '([^']+)' /etc/opencanaryd/opencanary\.conf\.tmpl", script)
    check(bool(m), "the script switches the SSH decoy off in the installed template")
    if m:
        with _tf.NamedTemporaryFile("w", suffix=".tmpl", delete=False) as tf:
            tf.write(src)
        subprocess.run(["sed", "-i", m.group(1), tf.name], check=True)
        a, b = json.loads(src.replace("__WAN_IP__", WAN4).replace("__TOKEN__", "t")), \
            json.loads(open(tf.name).read().replace("__WAN_IP__", WAN4).replace("__TOKEN__", "t"))
        os.unlink(tf.name)
        diff = sorted(k for k in a if a[k] != b.get(k))
        check(a.get("ssh.enabled") is True and diff == ["ssh.enabled"] and b["ssh.enabled"] is False and set(a) == set(b),
              "that sed changes ssh.enabled only and the template stays valid JSON: %r" % diff)
    check('[ "$P" = "$SSHPORT" ] && [ "$PORTS" != "$P" ]' in script and script.index("SKIPSSH=") < script.index("== 4/6"),
          "the script leaves the SSH decoy out before anything starts, never when it is the only decoy")
    check(not checks["internet"]["ok"] and "pypi.org" in checks["internet"]["message"], "PyPI unreachable explained")
    check(not checks["systemd"]["ok"], "no systemd-run -> not met")
    D._canary_wan_ip = lambda wan=None: WAN4
    D._canary_install_reachable = lambda: True
    D.subprocess.run = lambda *a, **k: Proc(0, "")
    try:
        checks = {c["id"]: c for c in pre_fn(force=True)}
        cached = pre_fn()
    finally:
        D.subprocess.run = orig_run
    check(checks["wan"]["ok"] and checks["ports"]["ok"] and checks["internet"]["ok"], "all met on a free box")
    check([c["ok"] for c in cached] == [checks[i]["ok"] for i in ("systemd", "wan", "ports", "internet")],
          "cached within the TTL")


_real_preflight = D._canary_install_preflight


def main():
    try:
        t_shipped()
        t_script_static()
        t_script_cleanup()
        t_preflight()
        t_job()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print("canary_install_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
