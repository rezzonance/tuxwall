#!/usr/bin/env python3
"""System updates (www/includes/sysupdate.py): parsing and a full job against fake apt.

The job tests put fake `apt-get`, `dpkg` and `dpkg-query` first on PATH and
run the real runner as a separate process on a private state directory: the
pty, apt's status pipe, question detection, answering, the default after the
timeout and the verification of the result are all the real code. Nothing
touches the system's packages.

  python3 tools/sysupdate_check.py
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
INC = os.path.join(HERE, "..", "www", "includes")
sys.path.insert(0, INC)
import sysupdate as S  # noqa: E402

FAILS = []
COUNT = [0]


def check(cond, msg):
    COUNT[0] += 1
    if not cond:
        FAILS.append(msg)
        print("FAIL", msg)


# apt-get (classic output, -V) with every block the page separates
SIM_CLASSIC = """NOTE: This is only a simulation!
Reading package lists...
Building dependency tree...
Calculating upgrade...
The following packages were automatically installed and are no longer required:
   libold1 (1.0-1)
   linux-headers-6.8.0-31 (6.8.0-31.31)
Use 'apt autoremove' to remove them.
The following NEW packages will be installed:
   linux-image-6.8.0-40-generic (6.8.0-40.40)
The following packages have been kept back:
   docker-ce (5:26.0.0-1 => 5:27.0.1-1)
The following upgrades have been deferred due to phasing:
   python3-distupgrade (1:24.04.18 => 1:24.04.19)
   ubuntu-release-upgrader-core (1:24.04.18 => 1:24.04.19)
The following packages will be upgraded:
   libc6 (2.39-0ubuntu8.3 => 2.39-0ubuntu8.4)
   tuxwall (3.6.4 => 3.6.5)
2 upgraded, 1 newly installed, 1 to remove and 3 not upgraded.
Remv oldthing [0.9-1]
Inst libc6 [2.39-0ubuntu8.3] (2.39-0ubuntu8.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst linux-image-6.8.0-40-generic (6.8.0-40.40 Ubuntu:24.04/noble-updates [amd64])
Inst tuxwall [3.6.4] (3.6.5 TuxWall:stable [all])
Conf libc6 (2.39-0ubuntu8.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Conf tuxwall (3.6.5 TuxWall:stable [all])
"""
# the newer wording, and member lines without versions
SIM_NEW = """Reading package lists...
Not upgrading yet due to phasing:
  libfoo1 libbar2
Not upgrading:
  heldpkg libfoo1
Upgrading:
  curl (8.5.0-2 => 8.5.0-3)
Inst curl [8.5.0-2] (8.5.0-3 Ubuntu:26.04/resolute-updates [amd64])
"""
URIS = """'http://archive.ubuntu.com/ubuntu/pool/main/g/glibc/libc6_2.39-0ubuntu8.4_amd64.deb' libc6_2.39-0ubuntu8.4_amd64.deb 3263328 SHA256:ab
'http://x/tuxwall_3.6.5_all.deb' tuxwall_3.6.5_all.deb 2000000 SHA256:cd
garbage line
"""


def t_parse():
    p = S.parse_simulation(SIM_CLASSIC)
    names = [x["name"] for x in p["install"]]
    check(names == ["libc6", "linux-image-6.8.0-40-generic", "tuxwall"], "sim: the packages apt installs now %s" % names)
    libc = p["install"][0]
    check(libc["old"] == "2.39-0ubuntu8.3" and libc["new"] == "2.39-0ubuntu8.4" and libc["security"] and libc["kind"] == "upgrade",
          "sim: versions and the security origin %s" % libc)
    check(p["install"][1]["kind"] == "new" and not p["install"][1]["security"] and p["install"][1]["old"] == "", "sim: a new package")
    check(not p["install"][2]["security"], "sim: an update from another origin is not called security")
    check([x["name"] for x in p["phased"]] == ["python3-distupgrade", "ubuntu-release-upgrader-core"]
          and p["phased"][0]["new"] == "1:24.04.19", "sim: phased updates are separate, with versions %s" % p["phased"])
    check([x["name"] for x in p["held"]] == ["docker-ce"] and p["held"][0]["old"] == "5:26.0.0-1", "sim: kept back %s" % p["held"])
    check(p["remove"] == [{"name": "oldthing", "old": "0.9-1"}], "sim: removals %s" % p["remove"])
    check(p["autoremove"] == ["libold1", "linux-headers-6.8.0-31"], "sim: no longer needed %s" % p["autoremove"])
    check(not any(x["name"] in ("python3-distupgrade", "docker-ce") for x in p["install"]),
          "sim: a phased or held package is not counted as ready")
    q = S.parse_simulation(SIM_NEW)
    check([x["name"] for x in q["phased"]] == ["libfoo1", "libbar2"] and [x["name"] for x in q["held"]] == ["heldpkg"]
          and [x["name"] for x in q["install"]] == ["curl"], "sim: newer apt wording, names without versions %s" % q)
    e = S.parse_simulation("")
    check(e == {"install": [], "remove": [], "phased": [], "held": [], "autoremove": []}, "sim: empty output = nothing")
    u = S.parse_uris(URIS)
    check(u == {"libc6": 3263328, "tuxwall": 2000000}, "uris: download size per package %s" % u)
    ts = S.last_history_end("Start-Date: 2026-01-02  03:04:05\nEnd-Date: 2026-01-02  03:04:09\n\nStart-Date: 2026-02-03  10:00:00\n"
                            "Upgrade: x\nEnd-Date: 2026-02-03  10:01:30\n")
    check(ts and time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) == "2026-02-03 10:01:30", "history: last finished apt run")
    check(S.last_history_end("") is None, "history: none")


def t_questions():
    c = S.classify_question("*** foo.conf (Y/I/N/O/D/Z) [default=N] ? ", ["Configuration file '/etc/foo.conf'", " ==> Modified"], 1.2, False)
    check(c and c["kind"] == "conffile" and c["file"] == "/etc/foo.conf" and c["default"] == "N"
          and [x["value"] for x in c["choices"]] == ["N", "Y", "D"], "question: a changed configuration file %s" % c)
    check(not any(x["value"] == "Z" for x in c["choices"]), "question: the shell is never offered")
    check(S.classify_question("*** foo.conf (Y/I/N/O/D/Z) [default=N] ? ", [], 0.2, False) is None, "question: not before output went quiet")
    y = S.classify_question("Do you want to continue? [Y/n] ", [], 1.5, False)
    check(y and y["kind"] == "yesno" and [x["value"] for x in y["choices"]] == ["y", "n"], "question: yes/no %s" % y)
    y2 = S.classify_question("Restart services? [yes/no] ", [], 1.5, True)
    check(y2 and [x["value"] for x in y2["choices"]] == ["yes", "no"], "question: yes/no spelled out")
    check(S.classify_question("Setting up something slow", [], 5, False) is None, "question: slow output is not a question")
    check(S.classify_question("Setting up something slow", [], 25, False)["kind"] == "text", "question: a long silence on an open line is shown")
    check(S.classify_question("Name of the mail server: ", [], 4, True)["kind"] == "text", "question: asking mode shows it sooner")
    check(S.classify_question("   ", [], 99, True) is None, "question: nothing on the line = no question")
    k, r = S.conf_outcomes(["Configuration file '/etc/a.conf'", " ==> Keeping old config file as default.",
                            "Configuration file '/etc/b.conf'", " ==> Using new config file as default.",
                            "Installing new version of config file /etc/c.conf ..."])
    check(k == ["/etc/a.conf"] and r == ["/etc/b.conf"], "conffiles: kept and replaced %s %s" % (k, r))


FAKE_APT = r'''#!/usr/bin/env python3
import os, sys, time
a = sys.argv[1:]
box = os.environ["FAKEBOX"]
def has(x): return x in a
log = open(os.path.join(box, "calls"), "a"); log.write(" ".join(a) + "\n"); log.close()
sfd = None
for i, x in enumerate(a):
    if x.startswith("APT::Status-Fd="): sfd = int(x.split("=")[1])
def st(line):
    if sfd is not None: os.write(sfd, (line + "\n").encode())
done = os.path.exists(os.path.join(box, "installed"))
SIM = open(os.path.join(box, "sim.txt")).read()
if has("-s"):
    if has("tuxwall=1"): sys.exit(1 if os.path.exists(os.path.join(box, "no-split")) else 0)
    sys.stdout.write("Reading package lists...\n" if done else SIM); sys.exit(0)
if has("--print-uris"):
    if not done: sys.stdout.write("'http://x/libc6_2_amd64.deb' libc6_2_amd64.deb 1000 SHA256:x\n'http://x/tuxwall_2_all.deb' tuxwall_2_all.deb 500 SHA256:y\n")
    sys.exit(0)
if has("update"):
    print("Hit:1 http://archive.example/ubuntu stable InRelease"); st("dlstatus:1:50.0:Retrieving file 1 of 2")
    if os.path.exists(os.path.join(box, "update-fails")):
        print("E: Failed to fetch http://archive.example/ubuntu  Temporary failure resolving"); sys.exit(100)
    print("Reading package lists..."); sys.exit(0)
if has("dist-upgrade"):
    mode = open(os.path.join(box, "mode")).read().strip()
    st("dlstatus:1:40.0:Retrieving file 1 of 2"); print("Get:1 http://x libc6 2 [1000 B]"); st("dlstatus:2:100.0:Retrieving file 2 of 2")
    st("pmstatus:libc6:20.0:Unpacking libc6 (amd64)"); print("Unpacking libc6 (2) over (1) ...")
    sys.stdout.write("\x1b[32mSetting up libc6 (2) ...\x1b[0m\r\n"); sys.stdout.flush()
    if mode in ("ask", "timeout"):
        print("Configuration file '/etc/foo.conf'"); print(" ==> Modified (by you or by a script) since installation.")
        sys.stdout.write("*** foo.conf (Y/I/N/O/D/Z) [default=N] ? "); sys.stdout.flush()
        st("pmconffile:/etc/foo.conf:50.0:'/etc/foo.conf' '/etc/foo.conf.dpkg-new' 1 1")
        ans = sys.stdin.readline().strip()
        open(os.path.join(box, "answered"), "w").write(repr(ans))
        if ans.upper() == "D":
            print("--- /etc/foo.conf"); print("+++ /etc/foo.conf.dpkg-new")
            sys.stdout.write("*** foo.conf (Y/I/N/O/D/Z) [default=N] ? "); sys.stdout.flush()
            ans = sys.stdin.readline().strip()
            open(os.path.join(box, "answered"), "a").write(repr(ans))
        if ans.upper() in ("Y", "I"): print("Installing new version of config file /etc/foo.conf ...")
    if mode == "fail":
        st("pmerror:tuxwall:60.0:post-installation script returned error exit status 1")
        print("E: Sub-process /usr/bin/dpkg returned an error code (1)")
        open(os.path.join(box, "installed"), "w").write("libc6\n"); sys.exit(100)
    if has("tuxwall=1"):          # everything except TuxWall itself
        st("pmstatus:libc6:100.0:Installed libc6 (amd64)")
        if mode == "restart": time.sleep(float(os.environ.get("FAKE_SLOW", "2")))
        open(os.path.join(box, "installed"), "w").write("libc6\n"); sys.exit(0)
    st("pmstatus:tuxwall:80.0:Configuring tuxwall (all)"); print("Setting up tuxwall (2) ...")
    st("pmstatus:tuxwall:100.0:Installed tuxwall (all)")
    open(os.path.join(box, "installed"), "w").write("libc6\ntuxwall\n"); sys.exit(0)
if has("install") and has("--only-upgrade"):
    st("pmstatus:tuxwall:50.0:Configuring tuxwall (all)"); print("Setting up tuxwall (2) ...")
    if open(os.path.join(box, "mode")).read().strip() == "restart": time.sleep(float(os.environ.get("FAKE_SLOW", "2")))
    cur = open(os.path.join(box, "installed")).read() if done else ""
    open(os.path.join(box, "installed"), "w").write(cur + "tuxwall\n"); sys.exit(0)
if has("install"):
    print("0 upgraded, 0 newly installed"); sys.exit(0)
sys.exit(0)
'''
FAKE_DPKG_QUERY = r'''#!/usr/bin/env python3
import os, sys
box = os.environ["FAKEBOX"]
try: done = open(os.path.join(box, "installed")).read().split()
except OSError: done = []
broken = os.path.exists(os.path.join(box, "broken"))
fmt = sys.argv[sys.argv.index("-f") + 1]
for name in ("libc6", "tuxwall", "bash"):
    ver = "2" if name in done else "1"
    stt = "iF " if (broken and name == "tuxwall") else "ii "
    if fmt.startswith("${db:Status-Abbrev}"): print("%s\t%s" % (stt, name))
    else: print("%s\t%s\t%s" % (name, ver, stt))
'''
FAKE_DPKG = r'''#!/usr/bin/env python3
import os, sys
box = os.environ["FAKEBOX"]
open(os.path.join(box, "calls"), "a").write("dpkg " + " ".join(sys.argv[1:]) + "\n")
print("Setting up tuxwall (1) ...")
try: os.unlink(os.path.join(box, "broken"))
except OSError: pass
'''
# stands in for systemctl and shutdown: records the call, never restarts anything
FAKE_POWER = r'''#!/usr/bin/env python3
import os, sys
box = os.environ["FAKEBOX"]
open(os.path.join(box, "power"), "a").write(os.path.basename(sys.argv[0]) + " " + " ".join(sys.argv[1:]) + "\n")
if os.path.exists(os.path.join(box, "power-fails")):
    sys.stderr.write("Access denied\n"); sys.exit(1)
if os.path.basename(sys.argv[0]) == "shutdown" and "-c" in sys.argv:
    try: os.unlink(os.path.join(box, "scheduled"))
    except OSError: pass
'''
FAKE_SIM = """Reading package lists...
The following upgrades have been deferred due to phasing:
   bash (1 => 3)
The following packages will be upgraded:
   libc6 (1 => 2)
   tuxwall (1 => 2)
Inst libc6 [1] (2 Ubuntu:26.04/resolute-security [amd64])
Inst tuxwall [1] (2 TuxWall:stable [all])
"""


class Box:
    def __init__(self, mode="plain"):
        self.dir = tempfile.mkdtemp(prefix="tw-sysupd-")
        self.bin = os.path.join(self.dir, "bin")
        self.state = os.path.join(self.dir, "state")
        os.makedirs(self.bin)
        for name, body in (("apt-get", FAKE_APT), ("dpkg-query", FAKE_DPKG_QUERY), ("dpkg", FAKE_DPKG),
                           ("systemctl", FAKE_POWER), ("shutdown", FAKE_POWER)):
            p = os.path.join(self.bin, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        self.put("sim.txt", FAKE_SIM)
        self.put("mode", mode)
        self.env = dict(os.environ, PATH=self.bin + ":" + os.environ.get("PATH", ""), FAKEBOX=self.dir,
                        TUXWALL_SYSUPDATE_DIR=self.state, TUXWALL_SYSUPDATE_NO_UNIT="1")
        self.proc = None

    def put(self, name, text):
        with open(os.path.join(self.dir, name), "w") as f:
            f.write(text)

    def get(self, name):
        try:
            with open(os.path.join(self.dir, name)) as f:
                return f.read()
        except OSError:
            return ""

    def lib(self, code):
        """Run library code in a fresh interpreter that sees this box (the API's side)."""
        p = subprocess.run([sys.executable, "-B", "-c", "import sys, json; sys.path.insert(0, %r); import sysupdate as S\n%s" % (INC, code)],
                           env=self.env, capture_output=True, text=True, timeout=60)
        if p.returncode != 0:
            return {"_error": (p.stderr or "").strip().splitlines()[-1:] or ["?"]}
        return json.loads(p.stdout) if p.stdout.strip() else None

    def snap(self):
        return self.lib("print(json.dumps(S.snapshot('D', 'K')))")

    def start(self, op, opts=None):
        return self.lib("print(json.dumps(S.start(%r, %r)))" % (op, opts or {}))

    def wait(self, until, timeout=30):
        end = time.time() + timeout
        d = None
        while time.time() < end:
            d = self.snap()
            if until(d):
                return d
            time.sleep(0.25)
        return d

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def t_check_job():
    b = Box()
    try:
        d = b.snap()
        check(d["upgradable"] == 2 and len(d["plan"]["phased"]) == 1 and d["plan"]["security"] == 1 and d["plan"]["download_bytes"] == 1500
              and not d["running"], "snapshot: 2 ready, 1 phased, 1 security, download size %s" % {k: d.get(k) for k in ("upgradable", "running")})
        check(d["plan"]["install"][0]["bytes"] == 1000, "snapshot: size per package")
        r = b.start("check")
        check(r == {"ok": True, "started": "check"}, "check: started %s" % r)
        d = b.wait(lambda x: not x["running"])
        check(d["exit_code"] == 0 and d["result"]["ok"] and d["result"]["ready"] == 2 and d["result"]["phased"] == 1
              and "2 updates ready" in d["result"]["message"] and "phased" in d["result"]["message"], "check: result says what is ready %s" % d.get("result"))
        check(d["last_check"] and d["last_check_ok"] is True, "check: the time of the check is kept")
        check(any("Hit:1" in x for x in d["log"]) and d["percent"] == 100, "check: the output stays readable after the job ended")
        check([s["state"] for s in d["stages"]] == ["done", "done"], "check: stages %s" % d["stages"])
        b.put("update-fails", "1")
        b.start("check")
        d = b.wait(lambda x: not x["running"])
        check(d["exit_code"] != 0 and not d["result"]["ok"] and d["last_check_ok"] is False and d["result"]["errors"]
              and "could not be refreshed" in d["result"]["message"], "check: a failed refresh is reported, with apt's error %s" % d.get("result"))
        check(d["stages"][0]["state"] in ("failed", "done") and any(s["state"] == "failed" for s in d["stages"]), "check: the failed stage is marked")
    finally:
        b.close()


def t_apply_job():
    b = Box("plain")
    try:
        b.start("apply", {"conf": "keep"})
        seen = set()

        def done(x):
            seen.add(x["stage"])
            return not x["running"]
        d = b.wait(done)
        res = d["result"]
        check(d["exit_code"] == 0 and res["ok"] and [p["name"] for p in res["updated"]] == ["libc6", "tuxwall"] and not res["failed"]
              and res["message"] == "2 packages updated.", "apply: both packages verified as updated %s" % res)
        check(d["last_upgrade"] and d["percent"] == 100 and all(s["state"] == "done" for s in d["stages"]), "apply: finished state")
        check(d["upgradable"] == 0, "apply: nothing left to install afterwards")
        calls = b.get("calls")
        check("--force-confdef" in calls and "--force-confold" in calls and "dist-upgrade -y" in calls and "DPkg::Lock::Timeout=300" in calls,
              "apply: keep-my-files options and the lock wait are passed")
        runs = [x for x in calls.splitlines() if "dist-upgrade -y" in x or "--only-upgrade" in x]
        check(len(runs) == 2 and runs[0].endswith("tuxwall=1") and "--only-upgrade" in runs[1] and runs[1].endswith("tuxwall")
              and "--force-confold" in runs[1], "apply: TuxWall's own package is updated last, in a run of its own %s" % [r[-40:] for r in runs])
        check(any("Setting up libc6 (2) ..." == x for x in d["log"]) and not any("\x1b" in x for x in d["log"]),
              "apply: colour codes are stripped from the log")
        r2 = b.lib("print(json.dumps(S.dismiss()))")
        check(r2 == {"ok": True} and b.snap()["dismissed"] is True, "apply: the result can be dismissed")
    finally:
        b.close()


def t_no_split():
    b = Box("plain")
    try:
        b.put("no-split", "1")
        b.start("apply")
        d = b.wait(lambda x: not x["running"])
        runs = [x for x in b.get("calls").splitlines() if "dist-upgrade -y" in x or "--only-upgrade" in x]
        check(d["result"]["ok"] and len(d["result"]["updated"]) == 2 and len(runs) == 1 and "tuxwall=" not in runs[0],
              "apply: when apt cannot hold TuxWall back, everything goes in one run %s" % [r[-40:] for r in runs])
    finally:
        b.close()


def t_question_job():
    b = Box("ask")
    try:
        b.start("apply", {"conf": "ask", "ask": True})
        d = b.wait(lambda x: x.get("question") or not x["running"])
        q = d.get("question") or {}
        check(q.get("kind") == "conffile" and q.get("file") == "/etc/foo.conf" and d["running"], "ask: the changed file is shown as a question %s" % q)
        check("--force-conf" not in b.get("calls"), "ask: no automatic answer is passed to dpkg")
        bad = b.lib("\ntry:\n    S.answer(%r, 'Z')\nexcept ValueError as e:\n    print(json.dumps(str(e)))" % q.get("id"))
        check(isinstance(bad, str) and bad, "ask: the shell answer is refused %s" % bad)
        old = b.lib("\ntry:\n    S.answer('nope', 'N')\nexcept ValueError as e:\n    print(json.dumps(str(e)))")
        check(isinstance(old, str) and "no longer" in old, "ask: an answer to another question is refused %s" % old)
        b.lib("print(json.dumps(S.answer(%r, 'D')))" % q.get("id"))
        d = b.wait(lambda x: (x.get("question") or {}).get("id") not in (None, q.get("id")) or not x["running"])
        q2 = d.get("question") or {}
        check(q2.get("kind") == "conffile" and q2.get("id") != q.get("id") and any("+++ /etc/foo.conf.dpkg-new" in x for x in d["log"]),
              "ask: 'show the differences' prints them and asks again %s" % q2)
        b.lib("print(json.dumps(S.answer(%r, 'Y')))" % q2.get("id"))
        d = b.wait(lambda x: not x["running"])
        check(b.get("answered") == "'D''Y'", "ask: the installer received the answers %s" % b.get("answered"))
        own = [x for x in b.get("calls").splitlines() if "--only-upgrade" in x]
        check(len(own) == 1 and "--force-confold" in own[0], "ask: TuxWall's own run keeps your files and asks nothing (the page is down then)")
        check(d["result"]["ok"] and d["result"]["conf_replaced"] == ["/etc/foo.conf"] and not d["result"]["conf_kept"],
              "ask: the result lists the replaced file %s" % d.get("result"))
    finally:
        b.close()
    b = Box("timeout")
    try:
        b.env["TUXWALL_SYSUPDATE_QTIMEOUT"] = "3"
        b.start("apply", {"conf": "ask"})
        d = b.wait(lambda x: x.get("question") or not x["running"])
        check((d.get("question") or {}).get("kind") == "conffile", "timeout: question shown")
        d = b.wait(lambda x: not x["running"])
        check(b.get("answered") == "''" and d["result"]["ok"] and d["result"]["conf_kept"] == ["/etc/foo.conf"]
              and any("the default is used" in x for x in d["log"]), "timeout: an unanswered question gets the default (keep) %s" % b.get("answered"))
    finally:
        b.close()


def t_failed_job():
    b = Box("fail")
    try:
        b.put("broken", "1")       # dpkg left tuxwall half-configured
        d = b.snap()
        check(d["broken"] == ["tuxwall"], "broken: a half-installed package is reported %s" % d["broken"])
        b.put("broken", "")
        os.unlink(os.path.join(b.dir, "broken"))
        b.start("apply")
        d = b.wait(lambda x: not x["running"])
        res = d["result"]
        check(d["exit_code"] not in (0, None) and not res["ok"] and [p["name"] for p in res["updated"]] == ["libc6"]
              and [p["name"] for p in res["failed"]] == ["tuxwall"] and "1 of 2" in res["message"], "fail: partial result is exact %s" % res)
        check(any("post-installation script" in e for e in res["errors"]), "fail: dpkg's error is in the result %s" % res["errors"])
        check(any(s["state"] == "failed" for s in d["stages"]), "fail: stage marked failed")
        # repair
        b.put("broken", "1")
        b.start("repair")
        d = b.wait(lambda x: not x["running"])
        check(d["result"]["ok"] and "dpkg --configure -a" in b.get("calls") and "-f install -y" in b.get("calls")
              and d["broken"] == [], "repair: dpkg --configure -a and apt -f install ran, nothing left broken %s" % d.get("result"))
    finally:
        b.close()


def t_survives():
    """The API's side goes away in the middle (dashboard restart): the job finishes and the result is there."""
    b = Box("restart")
    try:
        b.start("apply")
        d = b.wait(lambda x: x["stage"] == "install" or not x["running"])
        check(d["running"] and d["stage"] == "install" and 35 <= d["percent"] <= 97 and d["current"],
              "restart: install progress is visible (%s%%, %r)" % (d["percent"], d["current"]))
        again = b.start("apply")
        check("_error" in again and "already in progress" in again["_error"][0], "restart: a second job is refused while one runs %s" % again)
        # nothing of the starter is alive here: every snapshot is a new process, like the API after a restart
        d = b.wait(lambda x: not x["running"])
        check(d["result"]["ok"] and len(d["result"]["updated"]) == 2, "restart: the job finished on its own and kept its result")
        # a runner that died: not "running" forever
        st = json.load(open(os.path.join(b.state, "state.json")))
        st.update(running=True, pid=999999, exit_code=None)
        json.dump(st, open(os.path.join(b.state, "state.json"), "w"))
        d = b.snap()
        check(not d["running"] and d["exit_code"] not in (0, None) and "stopped before it finished" in d["result"]["message"],
              "restart: a dead updater is reported as failed, not as running %s" % d.get("result"))
    finally:
        b.close()


def t_reboot():
    sc = S.parse_scheduled("USEC=1798189200000000\nWARN_WALL=1\nMODE=reboot\nUID=0\n")
    check(sc == {"when": 1798189200.0, "mode": "reboot"}, "reboot: a scheduled restart is read from systemd's file %s" % sc)
    check(S.parse_scheduled("") is None and S.parse_scheduled("USEC=x\nMODE=reboot") is None and S.parse_scheduled("USEC=5\n") is None,
          "reboot: no or broken schedule file = nothing scheduled")
    b = Box("restart")
    try:
        # every call below runs with the box's fake systemctl/shutdown first on PATH
        fake = shutil.which("systemctl", path=b.env["PATH"])
        check(fake == os.path.join(b.bin, "systemctl"), "reboot: the test uses the fake systemctl (%s)" % fake)
        if fake != os.path.join(b.bin, "systemctl"):
            return
        pre = "\nS.SCHEDULED_FILE = %r\n" % os.path.join(b.dir, "scheduled")
        d = b.lib(pre + "print(json.dumps(S.reboot_status()))")
        check(d["ok"] and d["scheduled"] is None and d["update_running"] is False and d["uptime"] > 0, "reboot: status %s" % d)
        r = b.lib(pre + "\ntry:\n    S.cancel_scheduled()\nexcept ValueError as e:\n    print(json.dumps(str(e)))")
        check(r == "No restart is scheduled" and b.get("power") == "", "reboot: nothing to cancel is said so, nothing is run %s" % r)
        b.put("scheduled", "USEC=1798189200000000\nMODE=reboot\n")
        d = b.lib(pre + "print(json.dumps(S.reboot_status()))")
        r = b.lib(pre + "print(json.dumps(S.cancel_scheduled()))")
        check(d["scheduled"]["mode"] == "reboot" and r == {"ok": True, "scheduled": None} and b.get("power") == "shutdown -c\n",
              "reboot: a scheduled restart is shown and cancelled with shutdown -c %s" % r)
        # an update installs: refused before anything is run
        b.put("power", "")
        b.env["FAKE_SLOW"] = "4"
        b.start("apply")
        b.wait(lambda x: x["stage"] == "install" or not x["running"])
        d = b.lib("print(json.dumps(S.reboot_status()))")
        r = b.lib("\ntry:\n    S.reboot()\nexcept RuntimeError as e:\n    print(json.dumps(str(e)))")
        check(d["update_running"] is True and d["update_op"] == "apply" and isinstance(r, str) and "update is running" in r
              and b.get("power") == "", "reboot: refused while an update installs, systemctl is not called %s %r" % (r, b.get("power")))
        b.wait(lambda x: not x["running"])
        r = b.lib("print(json.dumps(S.reboot()))")
        check(r == {"ok": True, "rebooting": True} and b.get("power") == "systemctl reboot --no-block\n", "reboot: systemctl reboot --no-block %r" % b.get("power"))
        b.put("power-fails", "1")
        r = b.lib("\ntry:\n    S.reboot()\nexcept OSError as e:\n    print(json.dumps(str(e)))")
        check(isinstance(r, str) and "could not be started" in r and "Access denied" in r, "reboot: a failed systemctl reaches the page %s" % r)
    finally:
        b.close()
    api = open(os.path.join(INC, "api_server.py")).read()
    check('subprocess.Popen(["systemctl", "reboot"' not in api, "reboot: no unchecked Popen in the API")
    for r in ('("/api/system/reboot", route_get_system_reboot)', '"/api/system/reboot/cancel"'):
        check(r in api, "reboot: route %s" % r)
    html = open(os.path.join(HERE, "..", "www", "index.html")).read()
    js = open(os.path.join(HERE, "..", "www", "scripts", "sysupdate.js")).read()
    dj = open(os.path.join(HERE, "..", "www", "scripts", "dashboard.js")).read()
    for i in ("sys-reboot", "sys-reboot-need", "sys-reboot-sched", "sys-reboot-cancel", "sys-reboot-progress", "sys-reboot-msg"):
        check('id="%s"' % i in html, "reboot: #%s" % i)
    check(js.count('"/api/system/reboot"') == 2 and "/api/system/reboot/cancel" in js and "/health" in js and "location.reload()" in js
          and "/api/system/reboot" not in dj, "reboot: one handler (sysupdate.js) posts, follows the restart and reloads")
    check("All connections through this router will drop" in js and "Reboot the router now?" in js, "reboot: both confirmations are kept")


def t_wiring():
    api = open(os.path.join(INC, "api_server.py")).read()
    check("import sysupdate as _sysupd" in api and "UPDATE_STATE" not in api and "_apt_exec" not in api.replace("like _apt_exec", ""),
          "api: the in-process apt worker is gone")
    for r in ("check", "apply", "repair", "answer", "dismiss"):
        check('"/api/system/updates/%s"' % r in api, "api: route %s" % r)
    src = open(os.path.join(INC, "sysupdate.py")).read()
    import inspect
    st = inspect.getsource(S.start)
    check('"--pipe"' not in st and '"--wait"' not in st and '"--no-block"' in st and "stdout=subprocess.DEVNULL" in st,
          "runner: the job is started detached, with no pipe back to the API (only the read-only simulation uses one)")
    check("_outside([\"apt-get\", \"-s\"" in src and src.count("_outside([") == 2,
          "plan: apt's simulation runs outside the service sandbox (inside it apt skips phasing)")
    js = open(os.path.join(HERE, "..", "www", "scripts", "sysupdate.js")).read()
    html = open(os.path.join(HERE, "..", "www", "index.html")).read()
    for i in ("sys-upd-run", "sys-upd-question", "sys-upd-result", "sys-upd-pkgs", "sys-upd-tabs", "sys-upd-log", "sys-upd-opts"):
        check('id="%s"' % i in html, "page: #%s" % i)
    check("/scripts/sysupdate.js?v=" in html, "page: script loaded")
    check("updates/answer" in js and 'start("repair")' in js and "phased" in js, "page: answers, repair and phased updates are handled")


def main():
    tests = [t_parse, t_questions, t_check_job, t_apply_job, t_no_split, t_question_job, t_failed_job, t_survives, t_reboot, t_wiring]
    only = [a for a in sys.argv[1:] if not a.startswith("-")]
    for fn in tests:
        if only and fn.__name__ not in only:
            continue
        n = len(FAILS)
        fn()
        print("%-18s %s" % (fn.__name__, "ok" if len(FAILS) == n else "FAILED"))
    print("sysupdate_check: %d passed, %d failed" % (COUNT[0] - len(FAILS), len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
