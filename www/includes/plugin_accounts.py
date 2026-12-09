#!/usr/bin/env python3
"""One system account per plugin (TuxWall 3.5.3).

Plugin workers used to share one uid (tuxwall-plugin, or nobody when that
account was missing - which it always was) and HOME=/tmp. Code running as
that uid could read another plugin's state, plant a .pth in the shared user
site, or read another worker's stdin through /proc/<pid>/fd/0 (same-uid
ptrace access) - and stdin carries the plugin's config and secrets.

Now every plugin runs as its own account:

  plugin id      account                         home (0700, owned by it)
  openwrt        twp-openwrt                     /var/lib/tuxwall/plugin-home/openwrt
  <id>           "twp-" + id, at most 32 chars   /var/lib/tuxwall/plugin-home/<id>

Plugin ids are [a-z][a-z0-9-]{1,31}; when "twp-" + id is longer than 32
characters (the useradd limit) the account is "twp-" + the first 19
characters + "-" + 8 hex digits of sha256(id). Accounts are created with
useradd --system --user-group, shell /usr/sbin/nologin, locked password, no
login; the home is created here (not by useradd), through directory file
descriptors only (O_NOFOLLOW|O_DIRECTORY, fchown/fchmod): root never
follows a symlink inside a plugin-owned home. The account and its home are
REMOVED (every process of the uid killed first, then userdel, then the
home) when the plugin is uninstalled; if a process survives, the account
and home are kept and the uninstall says so. Workers run per request:
whatever a worker leaves behind is killed when it ends (one uid = one
plugin), so long-running plugin processes are not supported. Plugin code stays root-owned and read-only; the home (with
tmp/ as TMPDIR, and state/ for plugins that keep state) is the only place a
worker can write. When the account cannot be created the plugin does not
run - there is no fallback to a shared account.

    python3 plugin_accounts.py ensure-all     postinst: an account for every
                                              installed plugin; pre-3.5.3 state is
                                              copied only for a newly created account
    python3 plugin_accounts.py name <id>      print the account name
"""
import glob
import hashlib
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

PLUGINS_DIR = "/etc/tuxwall/plugins"
HOME_BASE = "/var/lib/tuxwall/plugin-home"
PREFIX = "twp-"
NAME_MAX = 32
SHELL = "/usr/sbin/nologin"
ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
# State the plugins kept in tuxwall.service's private /var/tmp before 3.5.3
# (lost at every service restart). Copied once into <home>/state when the
# old service is still running (systemd removes that directory when it
# stops - the old package's prerm already did on a package upgrade).
LEGACY_STATE = {"openwrt": "tuxwall-openwrt", "cloudflared": "tuxwall-cloudflared"}
# only the service's private /var/tmp (the shipped unit always had PrivateTmp):
# the host's world-writable /var/tmp is never a source
LEGACY_GLOBS = ("/var/tmp/systemd-private-*-tuxwall.service-*/tmp/%s",)
# never imported: trust decisions (the OpenWrt plugin's TOFU SSH host-key pins)
LEGACY_SKIP = {"openwrt": {"known_hosts"}}
LEGACY_OWNERS = ("nobody", "tuxwall-plugin")    # the shared worker accounts before 3.5.3
MIGRATE_MAX_FILE = 8 << 20
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class AccountError(Exception):
    pass


def account_name(pid):
    if not ID_RE.match(pid or ""):
        raise AccountError("invalid plugin id %r" % pid)
    name = PREFIX + pid
    if len(name) > NAME_MAX:
        name = PREFIX + pid[:19].rstrip("-") + "-" + hashlib.sha256(pid.encode()).hexdigest()[:8]
    return name


def home_dir(pid):
    account_name(pid)
    return os.path.join(HOME_BASE, pid)


def comment(pid):
    return "TuxWall plugin %s" % pid


def _getpw(name):
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def lookup(pid, getpw=None):
    """-> pwd entry of the plugin's account, None when it does not exist.
    Raises AccountError when an account of that name exists but is not a
    TuxWall plugin account (another user must never be borrowed)."""
    getpw = getpw or _getpw
    pw = getpw(account_name(pid))
    if pw is None:
        return None
    if pw.pw_uid == 0 or pw.pw_dir != home_dir(pid) or pw.pw_shell != SHELL:
        raise AccountError("account %s exists but is not this plugin's account (home %s, shell %s)"
                           % (pw.pw_name, pw.pw_dir, pw.pw_shell))
    return pw


def default_run(argv, timeout=30):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)


def useradd_argv(pid):
    return ["useradd", "--system", "--user-group", "--home-dir", home_dir(pid), "--no-create-home",
            "--shell", SHELL, "--comment", comment(pid), account_name(pid)]


def _subdir_fd(parent_fd, name, uid, gid, mode, fchown):
    """<parent>/<name> as a directory owned by uid:gid with mode, opened
    and changed through file descriptors only: never follows a symlink the
    plugin may have put there (an entry that is not a real directory is
    removed - unlink does not follow either - and created again)."""
    for _attempt in range(3):
        try:
            os.mkdir(name, mode, dir_fd=parent_fd)
        except FileExistsError:
            pass
        try:
            fd = os.open(name, DIR_FLAGS, dir_fd=parent_fd)
        except OSError:
            # a symlink, file or FIFO in its place: remove that entry (never followed)
            try:
                os.unlink(name, dir_fd=parent_fd)
            except IsADirectoryError:
                pass
            except OSError as exc:
                raise AccountError("cannot replace %s (%s)" % (name, exc)) from None
            continue
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            os.close(fd)
            raise AccountError("%s is not a directory" % name)
        if st.st_uid != uid or st.st_gid != gid:
            fchown(fd, uid, gid)
        if stat.S_IMODE(st.st_mode) != mode:
            os.fchmod(fd, mode)
        return fd
    raise AccountError("%s keeps being replaced - refused" % name)


def _base_fd():
    os.makedirs(HOME_BASE, mode=0o755, exist_ok=True)
    fd = os.open(HOME_BASE, DIR_FLAGS)
    st = os.fstat(fd)
    if st.st_mode & 0o022 or st.st_uid != os.geteuid():
        os.close(fd)
        raise AccountError("%s must be a directory owned by root, not writable by group/others" % HOME_BASE)
    return fd


def ensure_ex(pid, run=None, getpw=None, chown=None, kill=None):
    """-> (uid, gid, home, created). The account (useradd) and its home
    0700 + tmp/ 0700, set up through directory fds (O_NOFOLLOW|O_DIRECTORY,
    fchown/fchmod) so a plugin process cannot redirect root with a symlink.
    Processes left by an existing account are killed first."""
    run = run or default_run
    getpw = getpw or _getpw
    fchown = chown or os.fchown
    pw = lookup(pid, getpw)
    created = False
    if pw is None:
        rc, out = run(useradd_argv(pid))
        pw = lookup(pid, getpw)
        if pw is None:
            raise AccountError("useradd %s failed (exit %s): %s" % (account_name(pid), rc, (out or "")[-300:]))
        created = True
    elif os.geteuid() == 0:
        (kill or kill_uid)(pw.pw_uid)
    base = _base_fd()
    try:
        hfd = _subdir_fd(base, pid, pw.pw_uid, pw.pw_gid, 0o700, fchown)
        try:
            os.close(_subdir_fd(hfd, "tmp", pw.pw_uid, pw.pw_gid, 0o700, fchown))
        finally:
            os.close(hfd)
    finally:
        os.close(base)
    return pw.pw_uid, pw.pw_gid, home_dir(pid), created


def ensure(pid, run=None, getpw=None, chown=None, kill=None):
    """The plugin's account and home -> (uid, gid, home). Raises AccountError."""
    return ensure_ex(pid, run=run, getpw=getpw, chown=chown, kill=kill)[:3]


def uid_processes(uid, proc="/proc"):
    """PIDs whose real or effective uid is uid -> {pid: session id}."""
    out = {}
    for d in os.listdir(proc):
        if not d.isdigit():
            continue
        try:
            with open(os.path.join(proc, d, "status")) as f:
                status = f.read()
            m = re.search(r"^Uid:\s+(\d+)\s+(\d+)", status, re.M)
            if not m or uid not in (int(m.group(1)), int(m.group(2))):
                continue
            if re.search(r"^State:\s+[ZX]", status, re.M):
                continue                          # a zombie is already dead (its parent reaps it)
            with open(os.path.join(proc, d, "stat")) as f:
                fields = f.read().rsplit(")", 1)[1].split()
            out[int(d)] = int(fields[3])          # session id
        except (OSError, ValueError, IndexError):
            continue
    return out


def kill_uid(uid, keep_sessions=(), proc="/proc", kill=None, rounds=5):
    """SIGKILL every process of the plugin's uid except the sessions of its
    workers that are still running (keep_sessions). One uid = one plugin, so
    nothing else is hit; a plugin cannot keep a process alive. -> number of
    processes still there afterwards. Never uid 0 or below 100."""
    if uid is None or uid < 100:
        return 0
    kill = kill or os.kill
    keep = set(keep_sessions or ())
    left = {}
    for n in range(rounds):
        left = {p: sid for p, sid in uid_processes(uid, proc).items() if sid not in keep}
        if not left:
            return 0
        for p in left:
            try:
                kill(p, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                pass
        time.sleep(0.05 * (n + 1))
    left = {p: sid for p, sid in uid_processes(uid, proc).items() if sid not in keep}
    return len(left)


def remove(pid, run=None, getpw=None, kill=None):
    """userdel the plugin's account and delete its home. -> status text."""
    run = run or default_run
    try:
        pw = lookup(pid, getpw)
    except AccountError as exc:
        return "account left alone: %s" % exc
    msg = []
    if pw is not None:
        left = (kill or kill_uid)(pw.pw_uid)
        if left:
            return ("account %s KEPT: %d process(es) of it are still running after SIGKILL - run "
                    "`sudo userdel %s` once they are gone" % (pw.pw_name, left, pw.pw_name))
        rc, out = run(["userdel", pw.pw_name])
        msg.append("userdel %s: %s" % (pw.pw_name, "ok" if rc == 0 else "exit %s %s" % (rc, out[-200:])))
        if rc != 0:
            return "; ".join(msg) + " - home kept"
    home = home_dir(pid)
    if os.path.lexists(home):
        if os.path.islink(home):
            os.unlink(home)
        else:
            shutil.rmtree(home, ignore_errors=True)
        msg.append("removed %s" % home)
    return "; ".join(msg) or "no account"


def _legacy_owner_ok(st, uid, getpw=None):
    getpw = getpw or _getpw
    owners = {0, uid}
    for name in LEGACY_OWNERS:
        pw = getpw(name)
        if pw is not None:
            owners.add(pw.pw_uid)
    return st.st_uid in owners and not st.st_mode & 0o002


def migrate_legacy(pid, uid, gid, globs=LEGACY_GLOBS, chown=None, getpw=None):
    """Copy the plugin's pre-3.5.3 state (the running service's private
    /var/tmp) into <home>/state. Called only for an account created in the
    same run, whose home is still empty (no plugin process can race it).
    Sources: a directory owned by root, the old worker account or the
    plugin, not world-writable; regular files only (O_NOFOLLOW, no FIFOs),
    size-capped; trust decisions (LEGACY_SKIP) are never imported. All
    writes go through directory fds (O_NOFOLLOW|O_DIRECTORY, fchown)."""
    legacy = LEGACY_STATE.get(pid)
    if not legacy:
        return ""
    fchown = chown or os.fchown
    cands = []
    for g in globs:
        for d in glob.glob(g % legacy):
            try:
                st = os.lstat(d)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode) and _legacy_owner_ok(st, uid, getpw):
                cands.append((st.st_mtime, d))
    if not cands:
        return ""
    src = sorted(cands)[-1][1]
    try:
        sfd = os.open(src, DIR_FLAGS)
    except OSError:
        return ""
    base = _base_fd()
    n = 0
    try:
        sst = os.fstat(sfd)
        if not _legacy_owner_ok(sst, uid, getpw):
            return ""
        hfd = os.open(pid, DIR_FLAGS, dir_fd=base)
        try:
            hst = os.fstat(hfd)
            if hst.st_uid != uid or set(os.listdir(hfd)) - {"tmp"}:
                return ""                       # not a fresh, empty home: never written by root
            dfd = _subdir_fd(hfd, "state", uid, gid, 0o700, fchown)
        finally:
            os.close(hfd)
        try:
            for name in sorted(os.listdir(sfd)):
                if name in LEGACY_SKIP.get(pid, ()) or "/" in name or name in (".", ".."):
                    continue
                try:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=sfd)
                except OSError:
                    continue
                with os.fdopen(fd, "rb") as f:
                    st = os.fstat(f.fileno())
                    if not stat.S_ISREG(st.st_mode) or st.st_size > MIGRATE_MAX_FILE:
                        continue
                    data = f.read(MIGRATE_MAX_FILE + 1)
                try:
                    wfd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                                  dir_fd=dfd)
                except OSError:
                    continue
                with os.fdopen(wfd, "wb") as w:
                    fchown(w.fileno(), uid, gid)
                    w.write(data)
                n += 1
        finally:
            os.close(dfd)
    finally:
        os.close(sfd)
        os.close(base)
    return "migrated %d file(s) from %s" % (n, src)


def installed_plugins(plugins_dir=None):
    d = plugins_dir or PLUGINS_DIR
    try:
        return sorted(x for x in os.listdir(d) if ID_RE.match(x) and os.path.isdir(os.path.join(d, x))
                      and not os.path.islink(os.path.join(d, x)))
    except OSError:
        return []


def ensure_all(run=None, getpw=None, chown=None, globs=LEGACY_GLOBS, kill=None):
    """postinst: -> list of status lines; never raises."""
    out = []
    for pid in installed_plugins():
        try:
            uid, gid, home, created = ensure_ex(pid, run=run, getpw=getpw, chown=chown, kill=kill)
            line = "plugin %s: account %s (uid %d), home %s" % (pid, account_name(pid), uid, home)
            mig = migrate_legacy(pid, uid, gid, globs=globs, chown=chown, getpw=getpw) if created else ""
            out.append(line + ("; " + mig if mig else ""))
        except (AccountError, OSError) as exc:
            out.append("plugin %s: NO isolated account (%s) - it will not run until this is fixed" % (pid, exc))
    return out


def main(argv):
    if len(argv) == 3 and argv[1] == "name":
        print(account_name(argv[2]))
        return 0
    if len(argv) == 2 and argv[1] == "ensure-all":
        if os.geteuid() != 0:
            print("plugin_accounts: run as root", file=sys.stderr)
            return 1
        for line in ensure_all() or ["no plugins installed"]:
            print(line)
        return 0
    print(__doc__.strip().split("\n\n")[-1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
