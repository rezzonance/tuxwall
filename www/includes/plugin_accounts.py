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
login; the home is created here (not by useradd). The account and its
home are REMOVED (userdel, then the home directory) when the plugin is
uninstalled. Plugin code stays root-owned and read-only; the home (with
tmp/ as TMPDIR, and state/ for plugins that keep state) is the only place a
worker can write. When the account cannot be created the plugin does not
run - there is no fallback to a shared account.

    python3 plugin_accounts.py ensure-all     postinst: an account for every
                                              installed plugin + state migration
    python3 plugin_accounts.py name <id>      print the account name
"""
import glob
import hashlib
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys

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
LEGACY_GLOBS = ("/var/tmp/systemd-private-*-tuxwall.service-*/tmp/%s", "/var/tmp/%s")
MIGRATE_MAX_FILE = 8 << 20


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


def _secure_dir(path, uid, gid, mode, ops):
    """Create path (not following a symlink) and set owner/mode."""
    try:
        os.mkdir(path, mode)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise AccountError("%s is not a directory" % path)
    ops["chown"](path, uid, gid)
    os.chmod(path, mode)


def ensure(pid, run=None, getpw=None, chown=None):
    """The plugin's account and home -> (uid, gid, home). Raises AccountError."""
    run = run or default_run
    getpw = getpw or _getpw
    ops = {"chown": chown or os.chown}
    pw = lookup(pid, getpw)
    if pw is None:
        rc, out = run(useradd_argv(pid))
        pw = lookup(pid, getpw)
        if pw is None:
            raise AccountError("useradd %s failed (exit %s): %s" % (account_name(pid), rc, (out or "")[-300:]))
    os.makedirs(HOME_BASE, mode=0o755, exist_ok=True)
    base = os.lstat(HOME_BASE)
    if not stat.S_ISDIR(base.st_mode) or base.st_mode & 0o022:
        raise AccountError("%s must be a directory not writable by group/others" % HOME_BASE)
    home = home_dir(pid)
    _secure_dir(home, pw.pw_uid, pw.pw_gid, 0o700, ops)
    _secure_dir(os.path.join(home, "tmp"), pw.pw_uid, pw.pw_gid, 0o700, ops)
    return pw.pw_uid, pw.pw_gid, home


def remove(pid, run=None, getpw=None):
    """userdel the plugin's account and delete its home. -> status text."""
    run = run or default_run
    try:
        pw = lookup(pid, getpw)
    except AccountError as exc:
        return "account left alone: %s" % exc
    msg = []
    if pw is not None:
        rc, out = run(["userdel", pw.pw_name])
        msg.append("userdel %s: %s" % (pw.pw_name, "ok" if rc == 0 else "exit %s %s" % (rc, out[-200:])))
    home = home_dir(pid)
    if os.path.lexists(home):
        if os.path.islink(home):
            os.unlink(home)
        else:
            shutil.rmtree(home, ignore_errors=True)
        msg.append("removed %s" % home)
    return "; ".join(msg) or "no account"


def migrate_legacy(pid, uid, gid, globs=LEGACY_GLOBS, chown=None):
    """Copy the plugin's pre-3.5.3 /var/tmp state into <home>/state once
    (regular files only, no symlinks, size-capped). -> status text or ""."""
    legacy = LEGACY_STATE.get(pid)
    if not legacy:
        return ""
    chown = chown or os.chown
    dst = os.path.join(home_dir(pid), "state")
    if os.path.lexists(dst):
        return ""
    cands = []
    for g in globs:
        for d in glob.glob(g % legacy):
            try:
                st = os.lstat(d)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                cands.append((st.st_mtime, d))
    if not cands:
        return ""
    src = sorted(cands)[-1][1]
    os.mkdir(dst, 0o700)
    chown(dst, uid, gid)
    n = 0
    for name in sorted(os.listdir(src)):
        sp = os.path.join(src, name)
        try:
            fd = os.open(sp, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            continue
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > MIGRATE_MAX_FILE:
                continue
            data = f.read(MIGRATE_MAX_FILE + 1)
        dp = os.path.join(dst, name)
        wfd = os.open(dp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(wfd, "wb") as w:
            w.write(data)
        chown(dp, uid, gid)
        n += 1
    return "migrated %d file(s) from %s" % (n, src)


def installed_plugins(plugins_dir=None):
    d = plugins_dir or PLUGINS_DIR
    try:
        return sorted(x for x in os.listdir(d) if ID_RE.match(x) and os.path.isdir(os.path.join(d, x))
                      and not os.path.islink(os.path.join(d, x)))
    except OSError:
        return []


def ensure_all(run=None, getpw=None, chown=None, globs=LEGACY_GLOBS):
    """postinst: -> list of status lines; never raises."""
    out = []
    for pid in installed_plugins():
        try:
            uid, gid, home = ensure(pid, run=run, getpw=getpw, chown=chown)
            line = "plugin %s: account %s (uid %d), home %s" % (pid, account_name(pid), uid, home)
            mig = migrate_legacy(pid, uid, gid, globs=globs, chown=chown)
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
