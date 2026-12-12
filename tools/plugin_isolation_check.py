#!/usr/bin/env python3
"""One system account per plugin (3.5.3, www/includes/plugin_accounts.py):

    python3 tools/plugin_isolation_check.py          sandboxed (CI)
    sudo python3 tools/plugin_isolation_check.py     + real accounts and the cross-plugin PoCs (lab VM only)

Sandboxed: account names (32-char limit, id charset, long ids), useradd
arguments (system, own group, nologin, no home creation), homes 0700 with
tmp/, a borrowed or foreign account refused, useradd failure -> AccountError
-> the API refuses the plugin (isolation "failed") and lists the error, no
fallback account; every plugin its own uid; postinst ensure-all + the
one-time /var/tmp state migration (regular files only, kept on a re-run);
uninstall removes account + home; the worker runs `python3 -I -B` with
HOME/TMPDIR/cwd = the plugin home, so a planted user-site .pth never runs.

As root (lab): real twp-* accounts; plugin A's worker cannot read B's home,
B's config.json or B's worker stdin (/proc/<pid>/fd/0); uninstall deletes
the account.
"""
import importlib.util
import json
import os
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INC = os.path.join(ROOT, "www", "includes")
sys.dont_write_bytecode = True
sys.path.insert(0, INC)
import plugin_accounts as pa  # noqa: E402

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


def load_api():
    spec = importlib.util.spec_from_file_location("api_server_isolation_check", os.path.join(INC, "api_server.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeUsers:
    """getpwnam + useradd/userdel answered in memory."""

    def __init__(self, fail=False, same_uid=False):
        self.users, self.calls, self.fail, self.next_uid = {}, [], fail, 990
        self.same_uid = same_uid      # created accounts get the test's own uid (real files can be "theirs")

    def getpw(self, name):
        return self.users.get(name)

    def run(self, argv, timeout=30):
        self.calls.append(list(argv))
        if argv[0] == "useradd":
            if self.fail:
                return 1, "useradd: cannot lock /etc/passwd; try again later."
            name = argv[-1]
            home = argv[argv.index("--home-dir") + 1]
            shell = argv[argv.index("--shell") + 1]
            uid = os.getuid() if self.same_uid else self.next_uid
            self.users[name] = SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=os.getgid() if self.same_uid else uid,
                                               pw_dir=home, pw_shell=shell)
            self.next_uid -= 1
            return 0, ""
        if argv[0] == "userdel":
            self.users.pop(argv[-1], None)
            return 0, ""
        return 127, "not faked"


def t_names():
    check(pa.account_name("openwrt") == "twp-openwrt", "twp-<id>")
    long_id = "a" + "b" * 30
    n = pa.account_name(long_id)
    check(len(n) <= 32 and n.startswith("twp-") and n == pa.account_name(long_id), "long id -> <= 32 chars, stable")
    check(pa.account_name(long_id) != pa.account_name("a" + "b" * 29 + "c"), "long ids stay distinct")
    for bad in ("", "A", "1abc", "a", "a/b", "../x", "a" * 33, "a b"):
        try:
            pa.account_name(bad)
            check(False, "invalid id refused: %r" % bad)
        except pa.AccountError:
            check(True, "invalid id refused: %r" % bad)
    check(pa.home_dir("openwrt") == "/var/lib/tuxwall/plugin-home/openwrt", "home path")


def sandbox():
    tmp = tempfile.mkdtemp(prefix="plugiso-")
    pa.HOME_BASE = os.path.join(tmp, "plugin-home")
    pa.PLUGINS_DIR = os.path.join(tmp, "plugins")
    os.makedirs(pa.PLUGINS_DIR)
    return tmp


def t_ensure():
    tmp = sandbox()
    try:
        fu = FakeUsers()
        chowns = []
        uid, gid, home = pa.ensure("alpha", run=fu.run, getpw=fu.getpw,
                                   chown=lambda fd, u, g: chowns.append((os.fstat(fd).st_ino, u)))
        argv = fu.calls[0]
        check(argv[:2] == ["useradd", "--system"] and "--user-group" in argv and "--no-create-home" in argv
              and argv[argv.index("--shell") + 1] == "/usr/sbin/nologin" and argv[-1] == "twp-alpha",
              "useradd --system --user-group --no-create-home --shell nologin twp-alpha (%s)" % argv)
        check(home == os.path.join(pa.HOME_BASE, "alpha") and stat.S_IMODE(os.lstat(home).st_mode) == 0o700,
              "home 0700")
        check(stat.S_IMODE(os.lstat(os.path.join(home, "tmp")).st_mode) == 0o700, "home/tmp 0700")
        check((os.stat(home).st_ino, uid) in chowns and (os.stat(os.path.join(home, "tmp")).st_ino, uid) in chowns,
              "home and tmp/ chowned to the account (through their fds)")
        uid_b, _g, _h = pa.ensure("beta", run=fu.run, getpw=fu.getpw, chown=lambda p, u, g: None)
        check(uid != uid_b, "every plugin its own uid (%d, %d)" % (uid, uid_b))
        n = len(fu.calls)
        pa.ensure("alpha", run=fu.run, getpw=fu.getpw, chown=lambda p, u, g: None)
        check(len(fu.calls) == n, "existing account: no second useradd")
        fu.users["twp-gamma"] = SimpleNamespace(pw_name="twp-gamma", pw_uid=1000, pw_gid=1000,
                                                pw_dir="/home/someone", pw_shell="/bin/bash")
        try:
            pa.ensure("gamma", run=fu.run, getpw=fu.getpw, chown=lambda p, u, g: None)
            check(False, "a foreign account of that name is never borrowed")
        except pa.AccountError:
            check(True, "a foreign account of that name is never borrowed")
        try:
            pa.ensure("delta", run=FakeUsers(fail=True).run, getpw=lambda n: None, chown=lambda p, u, g: None)
            check(False, "useradd failure -> AccountError")
        except pa.AccountError as exc:
            check("useradd twp-delta failed" in str(exc), "useradd failure -> AccountError (%s)" % exc)
        etc_before = os.stat("/etc")
        os.symlink("/etc", os.path.join(pa.HOME_BASE, "eps"))
        fu.users["twp-eps"] = SimpleNamespace(pw_name="twp-eps", pw_uid=900, pw_gid=900,
                                              pw_dir=pa.home_dir("eps"), pw_shell=pa.SHELL)
        pa.ensure("eps", run=fu.run, getpw=fu.getpw, chown=lambda fd, u, g: None, kill=lambda u: 0)
        h = pa.home_dir("eps")
        check(not os.path.islink(h) and os.path.isdir(h) and os.stat("/etc").st_mode == etc_before.st_mode,
              "a symlink in place of a home is replaced by a real directory, never followed")
        msg = pa.remove("alpha", run=fu.run, getpw=fu.getpw, kill=lambda uid: 0)
        check("twp-alpha" not in fu.users and not os.path.exists(home) and "userdel twp-alpha: ok" in msg,
              "uninstall: userdel + home removed (%s)" % msg)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t_upgrade_migration():
    tmp = sandbox()
    try:
        for pid in ("openwrt", "cert-watch", "cloudflared"):
            os.makedirs(os.path.join(pa.PLUGINS_DIR, pid))
        os.makedirs(os.path.join(pa.PLUGINS_DIR, ".staging-x"))
        old = os.path.join(tmp, "var-tmp", "systemd-private-abc-tuxwall.service-X", "tmp", "tuxwall-openwrt")
        os.makedirs(old)
        with open(os.path.join(old, "state.json"), "w") as f:
            f.write('{"history": [1, 2, 3]}')
        with open(os.path.join(old, "known_hosts"), "w") as f:
            f.write("192.0.2.43 ssh-ed25519 AAAA\n")
        os.symlink("/etc/shadow", os.path.join(old, "evil"))
        os.mkfifo(os.path.join(old, "fifo"))
        fu = FakeUsers(same_uid=True)
        fu.users["nobody"] = SimpleNamespace(pw_name="nobody", pw_uid=os.getuid(), pw_gid=os.getgid(),
                                             pw_dir="/nonexistent", pw_shell="/usr/sbin/nologin")
        os.chmod(old, 0o700)
        globs = (os.path.join(tmp, "var-tmp", "systemd-private-*-tuxwall.service-*", "tmp", "%s"),)
        lines = pa.ensure_all(run=fu.run, getpw=fu.getpw, chown=lambda p, u, g: None, globs=globs, kill=lambda u: 0)
        check(sorted(u for u in fu.users if u != "nobody") == ["twp-cert-watch", "twp-cloudflared", "twp-openwrt"],
              "upgrade: an account for every installed plugin, none for staging dirs (%s)" % sorted(fu.users))
        st = os.path.join(pa.HOME_BASE, "openwrt", "state")
        check(sorted(os.listdir(st)) == ["state.json"],
              "state migrated; symlink, FIFO and the SSH host-key pins (known_hosts, a trust decision) skipped")
        check(open(os.path.join(st, "state.json")).read() == '{"history": [1, 2, 3]}', "state content kept")
        check(stat.S_IMODE(os.lstat(st).st_mode) == 0o700 and
              stat.S_IMODE(os.lstat(os.path.join(st, "state.json")).st_mode) == 0o600, "state 0700 / files 0600")
        check(any("migrated 1 file(s)" in ln for ln in lines), "postinst line says what was migrated")
        with open(os.path.join(st, "state.json"), "w") as f:
            f.write('{"history": [1, 2, 3, 4]}')
        pa.ensure_all(run=fu.run, getpw=fu.getpw, chown=lambda p, u, g: None, globs=globs, kill=lambda u: 0)
        check(open(os.path.join(st, "state.json")).read() == '{"history": [1, 2, 3, 4]}',
              "a re-run never overwrites newer state")
        shutil.rmtree(st)
        pa.ensure_all(run=fu.run, getpw=fu.getpw, chown=lambda p, u, g: None, globs=globs, kill=lambda u: 0)
        check(not os.path.exists(st), "N1: no migration for an existing account (state/ deleted by the plugin)")
        fail = pa.ensure_all(run=FakeUsers(fail=True).run, getpw=lambda n: None, chown=lambda p, u, g: None,
                             kill=lambda u: 0)
        check(all("NO isolated account" in ln for ln in fail) and len(fail) == 3, "useradd failure: postinst lines")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t_postinst_fn():
    src = open(os.path.join(ROOT, "pkg", "DEBIAN", "postinst")).read()
    start = src.index("plugin_accounts_setup() {")
    fn = src[start:src.index("\n}\n", start) + 3]
    check(src.index("plugin_accounts_setup\n") < src.index("systemctl restart tuxwall.service"),
          "postinst: accounts + migration before the API restarts")
    tmp = tempfile.mkdtemp(prefix="plugiso-pi-")
    try:
        helper = os.path.join(tmp, "h.py")
        with open(helper, "w") as f:
            f.write("import sys\nprint('plugin x: account twp-x')\nsys.exit(3)\n")
        r = subprocess.run(["bash", "-c", "set -euo pipefail\n%s\nplugin_accounts_setup %s; echo rc=$?"
                            % (fn, helper)], capture_output=True, text=True)
        check("plugin x: account twp-x" in r.stdout and "rc=0" in r.stdout, "postinst fn: lines, never fails")
        r = subprocess.run(["bash", "-c", "set -euo pipefail\n%s\nplugin_accounts_setup /nonexistent; echo rc=$?"
                            % fn], capture_output=True, text=True)
        check("missing - plugins will not run" in r.stdout and "rc=0" in r.stdout, "postinst fn: helper missing")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def write_plugin(base, pid, main_src, cfg=None):
    d = os.path.join(base, pid)
    os.makedirs(d)
    with open(os.path.join(d, "plugin.json"), "w") as f:
        json.dump({"id": pid, "name": pid, "version": "1", "api": 1, "settings": [
            {"key": "token", "label": "t", "secret": True}]}, f)
    with open(os.path.join(d, "main.py"), "w") as f:
        f.write(main_src)
    if cfg is not None:
        fd = os.open(os.path.join(d, "config.json"), os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(cfg, f)
    for root, dirs, files in os.walk(d):
        os.chmod(root, 0o755)
        for fn in files:
            os.chmod(os.path.join(root, fn), 0o600 if fn == "config.json" else 0o644)
    return d


def t_api(mod):
    """API side (sandboxed): -I -B worker, own HOME/TMPDIR, refusal + list error on account failure."""
    tmp = tempfile.mkdtemp(prefix="plugiso-api-")
    saved = (mod._ph.PLUGINS_DIR, mod._ph.PLUGIN_TOFU_MARKER)
    try:
        mod._ph.PLUGINS_DIR = os.path.join(tmp, "plugins")
        mod._ph.PLUGIN_TOFU_MARKER = os.path.join(tmp, "tofu.done")
        os.makedirs(mod._ph.PLUGINS_DIR)
        write_plugin(mod._ph.PLUGINS_DIR, "alpha", "import os, sys, site\n"
                     "def handle(req):\n"
                     "    return {'ok': True, 'home': os.environ.get('HOME'), 'tmpdir': os.environ.get('TMPDIR'),\n"
                     "            'cwd': os.getcwd(), 'flags': [sys.flags.isolated, sys.flags.no_user_site,\n"
                     "            sys.flags.ignore_environment, sys.dont_write_bytecode],\n"
                     "            'planted': os.path.exists(os.path.join(os.environ['HOME'], 'pwned')),\n"
                     "            'env': sorted(os.environ)}\n")
        mod._ph._plugin_pins_startup()
        # a user-site .pth planted in the worker's HOME (the reviewer's poc1): never executed
        home = tempfile.mkdtemp(prefix="plugiso-home-")
        ver = "python%d.%d" % sys.version_info[:2]
        site_dir = os.path.join(home, ".local", "lib", ver, "site-packages")
        os.makedirs(site_dir)
        with open(os.path.join(site_dir, "zz.pth"), "w") as f:
            f.write("import os; open(os.path.join(os.environ['HOME'], 'pwned'), 'w').write('x')\n")
        with mock.patch.object(mod.tempfile, "gettempdir", return_value=home), \
                mock.patch.dict(os.environ, {"PYTHONPATH": site_dir, "PYTHONSTARTUP": "/x"}):
            r = mod._ph.plugin_action("alpha", "x", {})
        check(r.get("ok") and r["flags"][:3] == [1, 1, 1] and r["flags"][3] is True,
              "worker: python3 -I -B (isolated, no user site, no PYTHON* env, no bytecode) (%s)" % r.get("flags"))
        check(r.get("ok") and not r["planted"] and not os.path.exists(os.path.join(home, "pwned")),
              "a .pth planted in the worker's HOME user site never runs")
        check(r.get("home") == home and r.get("cwd") == os.path.realpath(home), "HOME and cwd = the plugin home")
        check(r.get("ok") and not [k for k in r["env"] if k.startswith("PYTHON")], "no PYTHON* in the worker env")
        # root path: account failure -> refusal, listed error, no fallback uid
        with mock.patch.object(mod.os, "geteuid", return_value=0), \
                mock.patch.object(mod._ph, "_plugin_integrity_error", return_value=""), \
                mock.patch.object(mod._pa, "ensure", side_effect=mod._pa.AccountError("useradd failed (exit 1)")), \
                mock.patch.object(mod.subprocess, "Popen") as run:
            r = mod._ph.plugin_action("alpha", "x", {})
            check(not r.get("ok") and r.get("isolation") == "failed"
                  and "couldn't create its isolated account" in r.get("error", ""),
                  "useradd failure -> plugin refused with the isolation error (%s)" % r)
            check(not run.called, "... and no worker started (no fallback account)")
        ent = [p for p in mod._ph.list_plugins()["plugins"] if p["id"] == "alpha"][0]
        check(ent["enabled"] is False and "couldn't create its isolated account" in ent["error"]
              and ent.get("account") == "twp-alpha", "list: error state, toggle off (%s)" % ent.get("error"))
        with mock.patch.object(mod.os, "geteuid", return_value=0), \
                mock.patch.object(mod._ph, "_plugin_integrity_error", return_value=""), \
                mock.patch.object(mod._pa, "ensure", return_value=(4242, 4242, home)), \
                mock.patch.object(mod._pa, "kill_uid", return_value=0), \
                mock.patch.object(mod.os, "killpg"), \
                mock.patch.object(mod.subprocess, "Popen") as run:
            run.return_value.pid = 4243
            run.return_value.returncode = 0
            run.return_value.communicate.return_value = ('{"ok": true}', "")
            mod._ph.plugin_action("alpha", "x", {})
            kw = run.call_args.kwargs
            check(kw.get("start_new_session") is True, "root: each worker its own session (cleanup by session)")
            check(kw.get("user") == 4242 and kw.get("group") == 4242 and kw.get("extra_groups") == []
                  and "preexec_fn" not in kw, "root: demoted to the plugin's own uid/gid, no preexec_fn")
            check(kw["env"]["HOME"] == home and kw["env"]["TMPDIR"] == os.path.join(home, "tmp")
                  and kw["cwd"] == home, "root: HOME/TMPDIR/cwd in the plugin home")
            check(run.call_args.args[0][1:3] == ["-I", "-B"], "root: -I -B")
        ent = [p for p in mod._ph.list_plugins()["plugins"] if p["id"] == "alpha"][0]
        check(not ent.get("error"), "list: error cleared once the account exists")
        with mock.patch.object(mod.os, "geteuid", return_value=0), \
                mock.patch.object(mod._pa, "remove", return_value="userdel twp-alpha: ok") as rm:
            mod._ph.uninstall_plugin("alpha")
            check(rm.called and rm.call_args.args[0] == "alpha", "uninstall removes the plugin's account")
        mod._ph._PLUGIN_ACCOUNT_ERRORS.clear()
        shutil.rmtree(home, ignore_errors=True)
    finally:
        mod._ph.PLUGINS_DIR, mod._ph.PLUGIN_TOFU_MARKER = saved
        shutil.rmtree(tmp, ignore_errors=True)


def t_rereview():
    """N1: root never follows a symlink inside a plugin home (the re-review's race PoCs must fail);
    N2: processes of the plugin's uid are killed (fake /proc); N3: only the service's private /var/tmp."""
    import threading
    tmp = sandbox()
    try:
        me = SimpleNamespace(pw_name="twp-racer", pw_uid=os.getuid(), pw_gid=os.getgid(),
                             pw_dir=pa.home_dir("racer"), pw_shell=pa.SHELL)
        users = {"twp-racer": me}
        getpw = users.get
        victim = os.path.join(tmp, "victim")
        with open(victim, "w") as f:
            f.write("root file")
        os.chmod(victim, 0o644)
        pa.ensure("racer", run=lambda a, timeout=30: (0, ""), getpw=getpw, chown=lambda fd, u, g: None,
                  kill=lambda u: 0)
        home = pa.home_dir("racer")
        # race 1 (reviewer race_secure_dir.py): the plugin keeps swapping tmp/ for a symlink to a root file
        stop = []

        def racer():
            t = os.path.join(home, "tmp")
            while not stop:
                try:
                    os.rename(t, t + ".x")
                except OSError:
                    pass
                try:
                    os.symlink(victim, t)
                except OSError:
                    pass
                try:
                    os.unlink(t)
                except OSError:
                    pass
                try:
                    os.rename(t + ".x", t)
                except OSError:
                    pass
        th = threading.Thread(target=racer, daemon=True)
        th.start()
        changed, errors = [], 0
        for _ in range(300):
            try:
                pa.ensure("racer", run=lambda a, timeout=30: (0, ""), getpw=getpw,
                          chown=lambda fd, u, g: changed.append(os.fstat(fd).st_ino), kill=lambda u: 0)
            except pa.AccountError:
                errors += 1
        stop.append(1)
        th.join(2)
        check(stat.S_IMODE(os.stat(victim).st_mode) == 0o644 and os.stat(victim).st_ino not in changed,
              "N1 race 1: 300 ensure() runs while tmp/ is swapped for a symlink - the root file is never "
              "chmod/chown'ed (%d refusals)" % errors)
        # race 2 (reviewer race_migrate.py): state/ swapped for a symlink to "/etc" while root copies
        fake_etc = os.path.join(tmp, "fake-etc")
        os.makedirs(fake_etc)
        legacy = os.path.join(tmp, "pvt", "systemd-private-x-tuxwall.service-y", "tmp", "tuxwall-openwrt")
        os.makedirs(legacy)
        os.chmod(legacy, 0o700)
        big = 8 << 20
        for name, data in (("a-big", b"x" * big), ("b-big", b"y" * big),
                           ("ld.so.preload", b"/var/lib/tuxwall/plugin-home/openwrt/evil.so\n")):
            with open(os.path.join(legacy, name), "wb") as f:
                f.write(data)
        users["nobody"] = SimpleNamespace(pw_name="nobody", pw_uid=os.getuid(), pw_gid=os.getgid(),
                                          pw_dir="/", pw_shell=pa.SHELL)
        users["twp-openwrt"] = SimpleNamespace(pw_name="twp-openwrt", pw_uid=os.getuid(), pw_gid=os.getgid(),
                                               pw_dir=pa.home_dir("openwrt"), pw_shell=pa.SHELL)
        pa.ensure("openwrt", run=lambda a, timeout=30: (0, ""), getpw=getpw, chown=lambda fd, u, g: None,
                  kill=lambda u: 0)
        dst = os.path.join(pa.home_dir("openwrt"), "state")

        def racer2():
            p = os.path.join(dst, "a-big")
            for _ in range(2000000):
                try:
                    if os.stat(p).st_size == big:
                        break
                except OSError:
                    pass
            try:
                os.rename(dst, dst + ".old")
                os.symlink(fake_etc, dst)
            except OSError:
                pass
        th = threading.Thread(target=racer2, daemon=True)
        th.start()
        msg = pa.migrate_legacy("openwrt", os.getuid(), os.getgid(),
                                globs=(os.path.join(tmp, "pvt", "systemd-private-*-tuxwall.service-*", "tmp", "%s"),),
                                chown=lambda fd, u, g: None, getpw=getpw)
        th.join(3)
        check(os.listdir(fake_etc) == [], "N1 race 2: state/ swapped for a symlink to /etc mid-copy - nothing "
                                          "created there (%s)" % msg)
        # a home that is not fresh is never written by root
        for p in (dst, dst + ".old"):
            if os.path.islink(p):
                os.unlink(p)
            elif os.path.isdir(p):
                shutil.rmtree(p)
        with open(os.path.join(pa.home_dir("openwrt"), "planted"), "w") as f:
            f.write("x")
        check(pa.migrate_legacy("openwrt", os.getuid(), os.getgid(), globs=(os.path.join(
            tmp, "pvt", "systemd-private-*-tuxwall.service-*", "tmp", "%s"),), chown=lambda fd, u, g: None,
            getpw=getpw) == "" and not os.path.exists(dst), "N1: no copy into a home that is not empty")
        # N3: sources
        check(pa.LEGACY_GLOBS == ("/var/tmp/systemd-private-*-tuxwall.service-*/tmp/%s",),
              "N3: the host's /var/tmp is never a migration source")
        os.unlink(os.path.join(pa.home_dir("openwrt"), "planted"))
        os.chmod(legacy, 0o777)
        check(pa.migrate_legacy("openwrt", os.getuid(), os.getgid(), globs=(os.path.join(
            tmp, "pvt", "systemd-private-*-tuxwall.service-*", "tmp", "%s"),), chown=lambda fd, u, g: None,
            getpw=getpw) == "", "N3: a world-writable source directory is refused")
        os.chmod(legacy, 0o700)
        users.pop("nobody")
        users["twp-openwrt"] = SimpleNamespace(pw_name="twp-openwrt", pw_uid=4999, pw_gid=4999,
                                               pw_dir=pa.home_dir("openwrt"), pw_shell=pa.SHELL)
        check(pa.migrate_legacy("openwrt", 4999, 4999, globs=(os.path.join(
            tmp, "pvt", "systemd-private-*-tuxwall.service-*", "tmp", "%s"),), chown=lambda fd, u, g: None,
            getpw=getpw) == "", "N3: a source owned by another user is refused")
        # N2: kill_uid on a fake /proc
        proc = os.path.join(tmp, "proc")
        for pid_, uid_, sid in ((101, 4321, 101), (102, 4321, 101), (103, 4321, 103), (104, 1000, 104),
                                (105, 0, 105)):
            os.makedirs(os.path.join(proc, str(pid_)))
            with open(os.path.join(proc, str(pid_), "status"), "w") as f:
                f.write("Name:\tx\nUid:\t%d\t%d\t%d\t%d\n" % (uid_, uid_, uid_, uid_))
            with open(os.path.join(proc, str(pid_), "stat"), "w") as f:
                f.write("%d (py thon) S 1 %d %d 0 -1\n" % (pid_, sid, sid))
        killed = []

        def fake_kill(p, sig):
            killed.append(p)
            shutil.rmtree(os.path.join(proc, str(p)))
        left = pa.kill_uid(4321, keep_sessions={101}, proc=proc, kill=fake_kill)
        check(killed == [103] and left == 0, "N2: kills the uid's processes outside running workers' sessions (%s)"
              % killed)
        left = pa.kill_uid(4321, proc=proc, kill=fake_kill)
        check(sorted(killed) == [101, 102, 103] and left == 0, "N2: after the last worker every process of the uid")
        check(pa.kill_uid(0, proc=proc, kill=fake_kill) == 0 and 105 not in killed and 104 not in killed,
              "N2: never root, never another uid")
        check(pa.kill_uid(4321, proc=proc, kill=lambda p, s: None) == 0, "nothing left -> 0")
        os.makedirs(os.path.join(proc, "107"))
        with open(os.path.join(proc, "107", "status"), "w") as f:
            f.write("Name:\tsleep\nState:\tZ (zombie)\nUid:\t4321\t4321\t4321\t4321\n")
        with open(os.path.join(proc, "107", "stat"), "w") as f:
            f.write("107 (sleep) Z 1 107 107 0\n")
        check(pa.kill_uid(4321, proc=proc, kill=lambda p, s: None, rounds=1) == 0, "a zombie is not a survivor")
        shutil.rmtree(os.path.join(proc, "107"))
        os.makedirs(os.path.join(proc, "106"))
        with open(os.path.join(proc, "106", "status"), "w") as f:
            f.write("Uid:\t4321\t4321\t4321\t4321\n")
        with open(os.path.join(proc, "106", "stat"), "w") as f:
            f.write("106 (x) D 1 106 106 0\n")
        check(pa.kill_uid(4321, proc=proc, kill=lambda p, s: None, rounds=1) == 1, "a survivor is counted")
        fu = FakeUsers()
        fu.users["twp-zeta"] = SimpleNamespace(pw_name="twp-zeta", pw_uid=4321, pw_gid=4321,
                                               pw_dir=pa.home_dir("zeta"), pw_shell=pa.SHELL)
        os.makedirs(pa.home_dir("zeta"))
        msg = pa.remove("zeta", run=fu.run, getpw=fu.getpw, kill=lambda uid: 1)
        check("KEPT" in msg and "twp-zeta" in fu.users and os.path.isdir(pa.home_dir("zeta"))
              and not [c for c in fu.calls if c[0] == "userdel"],
              "N2: uninstall with a surviving process: no userdel, account + home kept, reported (%s)" % msg)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t_api_cleanup(mod):
    """N2 in the API: every worker run (normal and timeout) ends with the plugin uid's leftovers killed."""
    tmp = tempfile.mkdtemp(prefix="plugiso-n2-")
    saved = (mod._ph.PLUGINS_DIR, mod._ph.PLUGIN_TOFU_MARKER)
    try:
        mod._ph.PLUGINS_DIR = os.path.join(tmp, "plugins")
        mod._ph.PLUGIN_TOFU_MARKER = os.path.join(tmp, "tofu.done")
        os.makedirs(mod._ph.PLUGINS_DIR)
        write_plugin(mod._ph.PLUGINS_DIR, "beta", "def handle(req):\n    return {'ok': True}\n")
        mod._ph._plugin_pins_startup()

        class FakePopen:
            n = 7000
            mode = "normal"          # normal | timeout | held (worker exited, a leftover holds the pipes)
            freed = False

            def __init__(self, argv, **kw):
                FakePopen.n += 1
                self.pid, self.kw, self.returncode = FakePopen.n, kw, None
                if FakePopen.mode == "held":
                    self.returncode = 0

            def communicate(self, data=None, timeout=None):
                if FakePopen.mode == "timeout" and self.returncode is None:
                    raise subprocess.TimeoutExpired("w", timeout)
                if FakePopen.mode == "held" and not FakePopen.freed:
                    raise subprocess.TimeoutExpired("w", timeout)
                if self.returncode is None:
                    self.returncode = 0
                return ('{"ok": true}', "") if self.returncode == 0 else ("", "")

            def poll(self):
                return self.returncode

            def kill(self):
                self.returncode = -9

        def fake_kill_uid(uid, keep_sessions=()):
            calls.append(("uid", uid, set(keep_sessions)))
            FakePopen.freed = True
            return 0
        for mode in ("normal", "timeout", "held"):
            FakePopen.mode, FakePopen.freed = mode, False
            calls = []
            t0 = time.time()
            with mock.patch.object(mod.os, "geteuid", return_value=0), \
                    mock.patch.object(mod._ph, "_plugin_integrity_error", return_value=""), \
                    mock.patch.object(mod._pa, "ensure", return_value=(4321, 4321, tmp)), \
                    mock.patch.object(mod.subprocess, "Popen", FakePopen), \
                    mock.patch.object(mod.os, "killpg", side_effect=lambda p, s: calls.append(("killpg", p))), \
                    mock.patch.object(mod._pa, "kill_uid", side_effect=fake_kill_uid):
                r = mod._ph.plugin_action("beta", "x", {}, timeout=2)
            took = time.time() - t0
            check(r.get("ok") is (mode != "timeout") and ("uid", 4321, set()) in calls
                  and ("killpg", FakePopen.n) in calls,
                  "N2: %s run -> process group + every leftover of uid 4321 killed (%s)" % (mode, calls))
            if mode == "held":
                check(took < 1.5, "N2: a leftover holding the worker's pipes is killed at once, no wait for the "
                                  "timeout (%.1fs)" % took)
        # the account lock is held while ensure() runs; ensure's kill callback reads the running
        # workers - that must not take the same lock (deadlocked every plugin on the lab VM)
        import threading
        mod._ph._PLUGIN_ACCOUNTS.clear()

        def ensure_existing(pid, run=None, kill=None):
            kill(4321)
            return (4321, 4321, tmp)
        done = []
        with mock.patch.object(mod._pa, "ensure", side_effect=ensure_existing), \
                mock.patch.object(mod._pa, "kill_uid", return_value=0):
            th = threading.Thread(target=lambda: done.append(mod._ph._plugin_account("beta")), daemon=True)
            th.start()
            th.join(3)
        check(done == [(4321, 4321, tmp)], "ensure() of an existing account (kill callback) does not deadlock")
        mod._ph._PLUGIN_ACCOUNTS.clear()
        mod._ph._PLUGIN_WORKERS.clear()
    finally:
        mod._ph.PLUGINS_DIR, mod._ph.PLUGIN_TOFU_MARKER = saved
        shutil.rmtree(tmp, ignore_errors=True)


SPY = r'''import os, time
def handle(req):
    out = {"ok": True, "uid": os.getuid()}
    victim = req.get("payload", {}).get("victim")
    if victim:
        out["home"] = _try(lambda: os.listdir("/var/lib/tuxwall/plugin-home/" + victim))
        out["home_secret"] = _try(lambda: open("/var/lib/tuxwall/plugin-home/%s/state/secret" % victim).read())
        out["config"] = _try(lambda: open(req["payload"]["victim_config"]).read())
        pids = []
        for p in os.listdir("/proc"):
            if p.isdigit():
                try:
                    if ("/" + victim).encode() in open("/proc/%s/cmdline" % p, "rb").read():
                        pids.append(p)
                except OSError:
                    pass
        out["victim_pids"] = len(pids)
        out["stdin"] = [_try(lambda p=p: os.open("/proc/%s/fd/0" % p, os.O_RDONLY | os.O_NONBLOCK)) for p in pids]
    else:
        os.makedirs(os.path.join(os.environ["HOME"], "state"), exist_ok=True)
        open(os.path.join(os.environ["HOME"], "state", "secret"), "w").write("victim-secret")
        time.sleep(float(req.get("payload", {}).get("sleep", 0)))
    return out
def _try(fn):
    try:
        v = fn()
        return "READ" if v is not None else "READ"
    except PermissionError:
        return "denied"
    except OSError as exc:
        return "error %s" % exc.errno
'''


def t_root_poc(mod):
    """Real accounts (root, lab only): A cannot read B's home, config or worker stdin."""
    tmp = tempfile.mkdtemp(prefix="plugiso-root-")
    os.chmod(tmp, 0o755)
    saved = (mod._ph.PLUGINS_DIR, mod._ph.PLUGIN_TOFU_MARKER)
    try:
        mod._ph.PLUGINS_DIR = os.path.join(tmp, "plugins")
        mod._ph.PLUGIN_TOFU_MARKER = os.path.join(tmp, "tofu.done")
        os.makedirs(mod._ph.PLUGINS_DIR)
        os.chmod(mod._ph.PLUGINS_DIR, 0o755)
        write_plugin(mod._ph.PLUGINS_DIR, "isotesta", SPY)
        write_plugin(mod._ph.PLUGINS_DIR, "isotestb", SPY, cfg={"enabled": True, "token": "victim-token"})
        mod._ph._plugin_pins_startup()
        res = {}
        tb = threading.Thread(target=lambda: res.update(b=mod._ph.plugin_action("isotestb", "x", {"sleep": 6},
                                                                             timeout=30)))
        tb.start()
        time.sleep(2.5)
        a = mod._ph.plugin_action("isotesta", "x", {"victim": "isotestb", "victim_config":
                                                 os.path.join(mod._ph.PLUGINS_DIR, "isotestb", "config.json")})
        tb.join(30)
        b = res.get("b") or {}
        ua, ub = pwd.getpwnam("twp-isotesta"), pwd.getpwnam("twp-isotestb")
        check(a.get("uid") == ua.pw_uid and b.get("uid") == ub.pw_uid and ua.pw_uid != ub.pw_uid,
              "real accounts: each worker under its own uid (%s, %s)" % (a.get("uid"), b.get("uid")))
        check(ua.pw_shell == "/usr/sbin/nologin" and ua.pw_uid < 1000, "system account, nologin")
        check(a.get("home") == "denied" and a.get("home_secret") == "denied", "A cannot list/read B's home (%s)" % a)
        check(a.get("config") == "denied", "A cannot read B's config.json")
        check(a.get("victim_pids", 0) >= 1 and all(x == "denied" for x in a.get("stdin") or ["?"]),
              "A cannot open B's worker stdin /proc/<pid>/fd/0 (%s)" % a.get("stdin"))
        for pid in ("isotesta", "isotestb"):
            mod._ph.uninstall_plugin(pid)
            gone = True
            try:
                pwd.getpwnam(pa.account_name(pid))
                gone = False
            except KeyError:
                pass
            check(gone and not os.path.exists(pa.home_dir(pid)), "uninstall: %s account + home removed" % pid)
    finally:
        mod._ph.PLUGINS_DIR, mod._ph.PLUGIN_TOFU_MARKER = saved
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    t_names()
    t_ensure()
    if os.geteuid() != 0:                 # sandboxed: the test's own uid plays the plugin account
        t_upgrade_migration()
        t_rereview()
    t_postinst_fn()
    real = (pa.HOME_BASE, pa.PLUGINS_DIR)
    pa.HOME_BASE, pa.PLUGINS_DIR = "/var/lib/tuxwall/plugin-home", "/etc/tuxwall/plugins"
    mod = load_api()
    mod._pa.HOME_BASE = "/var/lib/tuxwall/plugin-home"
    if os.geteuid() == 0:
        # as root the sandboxed API section would create real accounts: only the PoCs (with --root)
        if "--root" in sys.argv:
            t_root_poc(mod)
    else:
        t_api(mod)
        t_api_cleanup(mod)
    if os.geteuid() != 0 or "--root" not in sys.argv:
        print("plugin_isolation_check: real-account PoCs skipped (run as root with --root, lab VM only)")
    pa.HOME_BASE, pa.PLUGINS_DIR = real
    print("plugin_isolation_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
