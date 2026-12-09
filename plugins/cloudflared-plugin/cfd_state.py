"""Plugin-owned state: metrics samples (reconnects over 24 h) and the alert
debounce clocks.

The plugin directory is root-owned and content-pinned, and the worker runs
unprivileged. On TuxWall 3.5.3+ it runs as its own account with a private
home: STATE_DIR is $HOME/state and survives restarts. Older cores: the
service's private temporary area, cleared when the TuxWall service restarts
(the debounce clocks then start again, the weekly update reminder may
repeat once).
"""
import fcntl
import json
import os
import stat

PLUGIN_HOME_BASE = "/var/lib/tuxwall/plugin-home/"


def _default_state_dir():
    """TuxWall 3.5.3+: the plugin's own, persistent home (twp-cloudflared).
    Older cores: tuxwall.service's private /var/tmp, as in 0.1.0."""
    home = os.environ.get("HOME") or ""
    if home.startswith(PLUGIN_HOME_BASE) and os.path.isdir(home):
        return os.path.join(home, "state")
    return "/var/tmp/tuxwall-cloudflared"


STATE_DIR = _default_state_dir()
STATE_FILE = "state.json"


def state_dir():
    """The private state directory, or None when it is unsafe (a symlink,
    not ours, or group/world accessible)."""
    d = STATE_DIR
    try:
        os.mkdir(d, 0o700)
    except FileExistsError:
        pass
    except OSError:
        return None
    try:
        st = os.lstat(d)
    except OSError:
        return None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        return None
    return d


class Locked:
    """Exclusive lock (the incident monitor and the page can poll at once)."""

    def __init__(self):
        self.fd = None

    def __enter__(self):
        d = state_dir()
        if d:
            try:
                self.fd = os.open(os.path.join(d, ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                fcntl.flock(self.fd, fcntl.LOCK_EX)
            except OSError:
                self.fd = None
        return self

    def __exit__(self, *exc):
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
                os.close(self.fd)
            except OSError:
                pass
        return False


def load():
    d = state_dir()
    if not d:
        return {}
    try:
        fd = os.open(os.path.join(d, STATE_FILE), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "r") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save(data):
    d = state_dir()
    if not d:
        return False
    path = os.path.join(d, STATE_FILE)
    tmp = path + ".%d.tmp" % os.getpid()
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, separators=(",", ":"))
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False
