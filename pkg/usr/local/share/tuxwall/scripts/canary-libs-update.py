#!/usr/bin/env python3
"""canary-libs-update - update Python libraries of the OpenCanary venv safely.

  canary-libs-update.py NAME==VERSION [NAME==VERSION ...]
  canary-libs-update.py --test-only [NAME==VERSION ...]
                        steps 2-3 only (no backup, the live venv and the
                        running canary are never touched)

Run by the dashboard (Security > Deception > Canary emulators > Update
honeypot libraries) as a transient systemd unit, outside the API sandbox:

  1  backup   cp -a /opt/opencanary /opt/opencanary.bak-tw-<time> (the two
              newest of these are kept; other backups are never touched)
  2  wheels   pip download --no-deps --only-binary=:all: into a temp dir
              (wheels only: no package build code runs as root)
  3  test     a copy of the venv gets the wheels (--no-deps --no-index), and
              starts as user opencanary with a temp config: 127.0.0.1, free
              high ports, ip.ignorelist cleared, only a file logger, and
              /etc/opencanaryd hidden (TemporaryFileSystem=) so OpenCanary's
              config lookup cannot fall back to the live file, PrivateTmp=
              (its SSH host keys stay out of /var/tmp). Checks: every
              emulator port answers, an SSH password login is logged (4002),
              a Redis command is logged (17001), no traceback.
  4  apply    the same wheel files go into /opt/opencanary (--no-deps
              --no-index: pins such as zope.interface stay as they are)
  5  restart  systemctl restart opencanary; it must be active, listen on its
              WAN address on every enabled TCP port and send the SSH banner
  6  rollback any failure after step 4 started: stop, restore the backup,
              start, check again

Output: progress lines "canary-libs: ..." and a final "RESULT {json}".
Exit: 0 updated, 1 failed before anything changed, 2 failed and rolled
back, 3 rollback failed (the canary needs attention), 4 usage/lock error.
"""

import fcntl
import glob
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

VENV = "/opt/opencanary"
BACKUP_PREFIX = "/opt/opencanary.bak-tw-"
TEST_COPY = "/opt/opencanary.libtest"
CONF = "/etc/opencanaryd/opencanary.conf"
SERVICE = "opencanary.service"
TEST_UNIT = "tuxwall-canary-libtest"
LOCK = "/run/tuxwall-canary-libs.lock"
RUN_DIR = "/run"
USER = "opencanary"
KEEP_BACKUPS = 2
NEVER = {"zope-interface"}          # pinned on purpose
SPEC_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,63})==([0-9][0-9A-Za-z.+!-]{0,40})$")
TCP_PROBE_TIMEOUT = 3
START_WAIT = 25
UDP_MODULES = {"snmp", "ntp", "tftp", "sip"}
NO_PORT_MODULES = {"portscan"}       # needs iptables/root hooks - never in the test copy


def say(msg):
    print("canary-libs: %s" % msg, flush=True)


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


class Fail(Exception):
    pass


class Host:
    """Every side effect of the update; tools/canary_libs_check.py swaps it
    for a fake."""

    def run(self, cmd, timeout=300, env=None):
        e = dict(os.environ, PIP_NO_CACHE_DIR="1", PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INPUT="1",
                 PYTHONDONTWRITEBYTECODE="1")
        e.update(env or {})
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=e)
            return p.returncode, (p.stdout or "") + (p.stderr or "")
        except subprocess.TimeoutExpired:
            return 124, "timed out after %d s" % timeout
        except OSError as exc:
            return 127, str(exc)

    def copytree(self, src, dst):
        r, out = self.run(["cp", "-a", src, dst], timeout=600)
        if r != 0:
            raise Fail("copy %s -> %s failed: %s" % (src, dst, out.strip()[-200:]))

    def rmtree(self, path):
        shutil.rmtree(path, ignore_errors=True)

    def exists(self, path):
        return os.path.exists(path)

    def glob(self, pattern):
        return glob.glob(pattern)

    def read_json(self, path):
        with open(path) as f:
            return json.load(f)

    def mkdtemp(self, prefix):
        return tempfile.mkdtemp(prefix=prefix, dir=RUN_DIR)

    def chown_user(self, path):
        pw = pwd.getpwnam(USER)
        os.chown(path, pw.pw_uid, pw.pw_gid)

    def write(self, path, text, mode=0o600):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w") as f:
            f.write(text)

    def read(self, path):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def free_port(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def tcp_open(self, host, port):
        try:
            with socket.create_connection((host, port), timeout=TCP_PROBE_TIMEOUT):
                return True
        except OSError:
            return False

    def banner(self, host, port):
        try:
            with socket.create_connection((host, port), timeout=5) as s:
                s.settimeout(5)
                return s.recv(256).decode("ascii", "replace").strip()
        except OSError:
            return ""

    def redis_command(self, host, port):
        try:
            with socket.create_connection((host, port), timeout=5) as s:
                s.settimeout(5)
                s.sendall(b"*2\r\n$4\r\nAUTH\r\n$13\r\ntuxwall-check\r\n")
                return s.recv(256)
        except OSError:
            return b""

    def ssh_login(self, port, tmp):
        askpass = os.path.join(tmp, "askpass")
        self.write(askpass, "#!/bin/sh\necho tuxwall-libtest\n", 0o700)
        return self.run(["ssh", "-F", "/dev/null", "-p", str(port), "-o", "StrictHostKeyChecking=no",
                         "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
                         "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                         "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR",
                         "libtest@127.0.0.1", "true"], timeout=30,
                        env={"SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force", "HOME": tmp})

    def sleep(self, s):
        time.sleep(s)

    def listeners(self):
        r, out = self.run(["ss", "-H", "-tlnp"], timeout=15)
        return out if r == 0 else ""


def parse_specs(args, allow_empty=False):
    specs, seen = [], set()
    for a in args:
        m = SPEC_RE.match(a or "")
        if not m:
            raise Fail("invalid package spec %r (expected NAME==VERSION)" % a)
        if norm(m.group(1)) in NEVER:
            raise Fail("%s is pinned on purpose and never updated here" % m.group(1))
        if norm(m.group(1)) in seen:
            raise Fail("%s given twice" % m.group(1))
        seen.add(norm(m.group(1)))
        specs.append(a)
    if not specs and not allow_empty:
        raise Fail("nothing to update")
    return specs


def test_config(live, ports_for):
    """The temp config of the test copy: loopback, free high ports, no
    ignore list, only a file logger. ports_for(module) -> port."""
    conf = {}
    mapping = {}
    for k, v in live.items():
        if k == "logger":
            continue
        conf[k] = v
    for k, v in live.items():
        if not (k.endswith(".enabled") and v is True):
            continue
        mod = k[:-len(".enabled")]
        if mod in NO_PORT_MODULES or (mod + ".port") not in live:
            conf[k] = False
            continue
        mapping[mod] = ports_for(mod)
        conf[mod + ".port"] = mapping[mod]
    conf["device.listen_addr"] = "127.0.0.1"
    conf["ip.ignorelist"] = []
    fmt = ((live.get("logger") or {}).get("kwargs") or {}).get("formatters") or \
        {"plain": {"format": "%(message)s"}}
    conf["logger"] = {"class": "PyLogger", "kwargs": {
        "formatters": fmt,
        "handlers": {"file": {"class": "logging.FileHandler", "filename": "__LOG__"}}}}
    return conf, mapping


def log_events(text):
    out = []
    for line in (text or "").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


class Updater:
    def __init__(self, host, specs, stamp=None):
        self.h = host
        self.specs = specs
        self.stamp = stamp or time.strftime("%Y%m%d%H%M%S")
        self.backup = BACKUP_PREFIX + self.stamp
        self.applied = False
        self.result = {"ok": False, "specs": specs, "backup": self.backup, "stage": "", "error": "",
                       "rolled_back": False, "tested": {}, "verified": {}}

    def stage(self, name):
        self.result["stage"] = name
        say(name)

    # -- steps -------------------------------------------------------------
    def make_backup(self):
        self.stage("backup %s -> %s" % (VENV, self.backup))
        if not self.h.exists(os.path.join(VENV, "bin", "python")):
            raise Fail("%s is not an OpenCanary venv" % VENV)
        self.h.copytree(VENV, self.backup)
        old = sorted(p for p in self.h.glob(BACKUP_PREFIX + "*") if re.search(r"-tw-\d{14}$", p))
        for p in old[:-KEEP_BACKUPS]:
            say("removing old backup %s" % p)
            self.h.rmtree(p)

    def download(self, wheels):
        self.stage("download wheels: %s" % " ".join(self.specs))
        r, out = self.h.run([os.path.join(VENV, "bin", "python"), "-m", "pip", "download", "--no-deps",
                             "--only-binary=:all:", "--disable-pip-version-check", "-d", wheels] + self.specs,
                            timeout=600)
        if r != 0:
            raise Fail("download failed: %s" % out.strip()[-300:])

    def pip_install(self, venv, wheels):
        if not self.specs:
            return 0, ""
        return self.h.run([os.path.join(venv, "bin", "python"), "-m", "pip", "install", "--no-deps",
                           "--no-index", "--find-links", wheels, "--only-binary=:all:",
                           "--disable-pip-version-check"] + self.specs, timeout=600)

    def test_copy(self, wheels, tmp):
        self.stage("test install in a copy (%s)" % TEST_COPY)
        self.h.rmtree(TEST_COPY)
        self.h.copytree(VENV, TEST_COPY)
        r, out = self.pip_install(TEST_COPY, wheels)
        if r != 0:
            raise Fail("test install failed: %s" % out.strip()[-300:])
        live = self.h.read_json(CONF)
        conf, mapping = test_config(live, lambda m: self.h.free_port())
        log = os.path.join(tmp, "opencanary.log")
        conf["logger"]["kwargs"]["handlers"]["file"]["filename"] = log
        self.h.write(os.path.join(tmp, ".opencanary.conf"), json.dumps(conf, indent=2), 0o600)
        self.h.chown_user(os.path.join(tmp, ".opencanary.conf"))
        self.h.write(log, "", 0o600)
        self.h.chown_user(log)
        twlog = os.path.join(tmp, "twistd.log")
        self.h.write(twlog, "", 0o600)
        self.h.chown_user(twlog)
        self.stage("start the test copy on 127.0.0.1 (%s)" % ", ".join(
            "%s %d" % (m, p) for m, p in sorted(mapping.items())))
        self.h.run(["systemctl", "stop", TEST_UNIT], timeout=30)
        r, out = self.h.run(["systemd-run", "--unit=" + TEST_UNIT, "--collect", "--quiet",
                             "--description=TuxWall: OpenCanary library test copy",
                             "-p", "User=" + USER, "-p", "Group=" + USER,
                             "-p", "TemporaryFileSystem=/etc/opencanaryd",
                             "-p", "WorkingDirectory=" + tmp, "-p", "Environment=HOME=" + tmp,
                             "-p", "RuntimeMaxSec=300", "-p", "NoNewPrivileges=yes", "-p", "PrivateTmp=yes",
                             os.path.join(TEST_COPY, "bin", "python"), os.path.join(TEST_COPY, "bin", "twistd"),
                             "-n", "--logfile", twlog, "--pidfile", os.path.join(tmp, "twistd.pid"),
                             "-y", os.path.join(TEST_COPY, "bin", "opencanary.tac")], timeout=60)
        if r != 0:
            raise Fail("could not start the test copy: %s" % out.strip()[-300:])
        try:
            self.verify_test(mapping, log, twlog, tmp)
        finally:
            self.h.run(["systemctl", "stop", TEST_UNIT], timeout=30)
            self.h.rmtree(TEST_COPY)

    def verify_test(self, mapping, log, twlog, tmp):
        tcp = {m: p for m, p in mapping.items() if m not in UDP_MODULES}
        waiting = dict(tcp)
        for _ in range(START_WAIT):
            waiting = {m: p for m, p in waiting.items() if not self.h.tcp_open("127.0.0.1", p)}
            if not waiting:
                break
            self.h.sleep(1)
        if waiting:
            raise Fail("test copy: no listener for %s; %s" % (
                ", ".join(sorted(waiting)), self.h.read(twlog).strip()[-300:]))
        self.result["tested"]["listening"] = sorted(tcp)
        if "ssh" in tcp:
            self.h.ssh_login(tcp["ssh"], tmp)
        if "redis" in tcp:
            self.h.redis_command("127.0.0.1", tcp["redis"])
        want = {4002: "ssh"} if "ssh" in tcp else {}
        if "redis" in tcp:
            want[17001] = "redis"
        seen = set()
        for _ in range(10):
            seen = {e.get("logtype") for e in log_events(self.h.read(log))}
            if all(t in seen for t in want):
                break
            self.h.sleep(1)
        missing = [want[t] for t in want if t not in seen]
        if missing:
            raise Fail("test copy: no %s event logged" % " / ".join(
                "%s (%s)" % (m, t) for t, m in want.items() if want[t] in missing))
        self.result["tested"]["events"] = sorted(want.values())
        if "Traceback" in self.h.read(twlog):
            raise Fail("test copy: traceback in twistd.log: %s" % self.h.read(twlog).strip()[-300:])

    def apply(self, wheels):
        self.stage("apply to %s" % VENV)
        self.applied = True
        r, out = self.pip_install(VENV, wheels)
        if r != 0:
            raise Fail("install failed: %s" % out.strip()[-300:])

    def restart_and_verify(self, what="restart"):
        self.stage("%s %s" % (what, SERVICE))
        r, out = self.h.run(["systemctl", "restart", SERVICE], timeout=90)
        if r != 0:
            raise Fail("systemctl restart failed: %s" % out.strip()[-200:])
        return self.verify_live()

    def verify_live(self):
        live = self.h.read_json(CONF)
        addr = str(live.get("device.listen_addr") or "")
        ports = sorted(int(live[m + ".port"]) for m in
                       (k[:-len(".enabled")] for k, v in live.items() if k.endswith(".enabled") and v is True)
                       if m not in UDP_MODULES and m not in NO_PORT_MODULES and (m + ".port") in live)
        missing = ports
        for _ in range(START_WAIT):
            r, out = self.h.run(["systemctl", "is-active", SERVICE], timeout=15)
            if r == 0:
                ss = self.h.listeners()
                missing = [p for p in ports if not re.search(
                    r"\s%s:%d\s.*twistd" % (re.escape(addr), p), ss)]
                if not missing:
                    break
            self.h.sleep(1)
        if missing:
            raise Fail("after the restart: not listening on %s port %s" % (addr, ", ".join(map(str, missing))))
        info = {"listening": ports, "address": "wan"}
        if live.get("ssh.enabled") is True:
            ban = self.h.banner(addr, int(live.get("ssh.port") or 22))
            if not ban.startswith("SSH-"):
                raise Fail("after the restart: no SSH banner on port %s" % live.get("ssh.port"))
            info["banner"] = ban[:80]
        self.result["verified"] = info
        return info

    def rollback(self):
        self.stage("rollback from %s" % self.backup)
        self.h.run(["systemctl", "stop", SERVICE], timeout=60)
        if not self.h.exists(self.backup):
            raise Fail("backup %s missing" % self.backup)
        self.h.rmtree(VENV)
        self.h.copytree(self.backup, VENV)
        self.restart_and_verify("start (rollback)")

    def run_test_only(self):
        wheels = tmp = None
        try:
            wheels = self.h.mkdtemp("tuxwall-canary-wheels-")
            if self.specs:
                self.download(wheels)
            tmp = self.h.mkdtemp("tuxwall-canary-libtest-")
            self.h.chown_user(tmp)
            self.test_copy(wheels, tmp)
            self.result.update(ok=True, stage="done (test only)", backup=None)
            say("test copy OK - nothing applied")
            return 0
        except Exception as exc:
            self.result.update(error=str(exc)[:500] or exc.__class__.__name__, backup=None)
            say("FAILED (%s): %s - nothing was changed" % (self.result["stage"], self.result["error"]))
            return 1
        finally:
            for d in (wheels, tmp):
                if d:
                    self.h.rmtree(d)

    def run(self):
        wheels = tmp = None
        try:
            self.make_backup()
            wheels = self.h.mkdtemp("tuxwall-canary-wheels-")
            self.download(wheels)
            tmp = self.h.mkdtemp("tuxwall-canary-libtest-")
            self.h.chown_user(tmp)
            self.test_copy(wheels, tmp)
            self.apply(wheels)
            self.restart_and_verify()
            self.result.update(ok=True, stage="done")
            say("done: %s" % " ".join(self.specs))
            return 0
        except Exception as exc:
            self.result["error"] = str(exc)[:500] or exc.__class__.__name__
            say("FAILED (%s): %s" % (self.result["stage"], self.result["error"]))
            if not self.applied:
                say("nothing was changed in %s" % VENV)
                return 1
            try:
                self.rollback()
                self.result["rolled_back"] = True
                say("rolled back: the previous libraries are running again")
                return 2
            except Exception as exc2:
                self.result["rollback_error"] = str(exc2)[:300]
                say("ROLLBACK FAILED: %s - restore by hand: systemctl stop opencanary; rm -rf %s; "
                    "cp -a %s %s; systemctl start opencanary" % (exc2, VENV, self.backup, VENV))
                return 3
        finally:
            for d in (wheels, tmp):
                if d:
                    self.h.rmtree(d)


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__.strip())
        return 4 if len(argv) < 2 else 0
    test_only = argv[1] == "--test-only"
    try:
        specs = parse_specs(argv[2:] if test_only else argv[1:], allow_empty=test_only)
    except Fail as exc:
        say("refused: %s" % exc)
        print("RESULT " + json.dumps({"ok": False, "error": str(exc), "stage": "usage"}), flush=True)
        return 4
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("RESULT " + json.dumps({"ok": False, "error": "an update is already running", "stage": "lock"}))
        return 4
    up = Updater(Host(), specs)
    code = up.run_test_only() if test_only else up.run()
    print("RESULT " + json.dumps(up.result), flush=True)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
