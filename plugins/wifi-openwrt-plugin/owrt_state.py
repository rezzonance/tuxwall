"""Plugin-owned state: 24 h history, counters, SSH host-key pins, audit log.

The plugin directory is root-owned and content-pinned by TuxWall (any file
written there would break the integrity pin), and the worker runs as an
unprivileged user. TuxWall 3.5.3+ gives the plugin its own account and home
(/var/lib/tuxwall/plugin-home/openwrt): state lives in its state/ (0700),
which survives restarts. Older cores: the service's private temporary area
(cleared when the TuxWall service restarts). Host-key pins are also
mirrored into the plugin config (`host_keys`, root-only 0600) by the
dashboard — see README.
"""
import base64
import fcntl
import hashlib
import json
import os
import stat
import time

from owrt_stats import HOST_RE, KEYTYPE_RE, B64_RE

PLUGIN_HOME_BASE = "/var/lib/tuxwall/plugin-home/"


def _default_state_dir():
    """TuxWall 3.5.3+ runs each plugin as its own account with a private,
    persistent home: state survives service restarts there. Older cores:
    the service's private /var/tmp, as before."""
    home = os.environ.get("HOME") or ""
    if home.startswith(PLUGIN_HOME_BASE) and os.path.isdir(home):
        return os.path.join(home, "state")
    return "/var/tmp/tuxwall-openwrt"


STATE_DIR = _default_state_dir()
STATE_FILE = "state.json"
KNOWN_HOSTS = "known_hosts"
AUDIT_MAX = 200


def state_dir():
    """The private state directory, or None if it is unsafe/unavailable
    (exists but is a symlink, not ours, or group/world accessible)."""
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
    """Exclusive lock on the state directory (parallel workers: the
    incident monitor and the dashboard can poll at the same time)."""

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


def _read(name, default):
    d = state_dir()
    if not d:
        return default
    try:
        fd = os.open(os.path.join(d, name), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "r") as f:
            return f.read() if default == "" else json.load(f)
    except (OSError, ValueError):
        return default


def _write(name, data):
    d = state_dir()
    if not d:
        return False
    path = os.path.join(d, name)
    tmp = path + ".%d.tmp" % os.getpid()
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data, separators=(",", ":")))
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False


def load_state():
    s = _read(STATE_FILE, {})
    return s if isinstance(s, dict) else {}


def save_state(s):
    return _write(STATE_FILE, s)


# ── SSH host-key pins ───────────────────────────────────────────────────────

def fingerprint(b64):
    try:
        raw = base64.b64decode(b64.encode(), validate=True)
    except (ValueError, TypeError):
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def parse_pins(text):
    """known_hosts-style text ("host keytype base64" per line or separated
    by ";") -> {host: [(keytype, base64)]}. Invalid entries are dropped."""
    out = {}
    for chunk in str(text or "").replace(";", "\n").splitlines():
        parts = chunk.strip().split()
        if len(parts) < 3 or parts[0].startswith("#"):
            continue
        host, ktype, b64 = parts[0], parts[1], parts[2]
        if host.startswith("[") and "]:" in host:
            host = host[1:host.index("]:")]
        if not HOST_RE.match(host) or not KEYTYPE_RE.match(ktype) or not B64_RE.match(b64):
            continue
        if not fingerprint(b64):
            continue
        lst = out.setdefault(host, [])
        if (ktype, b64) not in lst:
            lst.append((ktype, b64))
    return out


def format_pins(pins):
    """{host: [(type, b64)]} -> single-line config value ("; " separated —
    the generic plugin settings form uses a one-line input)."""
    lines = []
    for host in sorted(pins):
        for ktype, b64 in pins[host]:
            lines.append("%s %s %s" % (host, ktype, b64))
    return "; ".join(lines)


def state_pins():
    return parse_pins(_read(KNOWN_HOSTS, ""))


def save_state_pins(pins):
    return _write(KNOWN_HOSTS, "".join("%s %s %s\n" % (h, t, b) for h in sorted(pins) for t, b in pins[h]))


def effective_pins(config_text):
    """Config pins are authoritative (root-only file); state pins fill in
    hosts the config does not cover yet. -> {host: {"keys": [...], "source"}}"""
    cfg = parse_pins(config_text)
    out = {h: {"keys": k, "source": "config"} for h, k in cfg.items()}
    for h, k in state_pins().items():
        if h not in out:
            out[h] = {"keys": k, "source": "plugin"}
    return out


def record_pin(host, keys):
    """Trust-on-first-use: remember the key(s) of a host that had no pin."""
    with Locked():
        pins = state_pins()
        if host in pins:
            return False
        pins[host] = list(keys)
        return save_state_pins(pins)


def replace_pin(host, keys):
    with Locked():
        pins = state_pins()
        pins[host] = list(keys)
        return save_state_pins(pins)


def merged_config_pins(config_text, hosts):
    """Config value to persist: existing config pins plus plugin-learned
    pins for configured hosts not yet in the config. None if unchanged."""
    cfg = parse_pins(config_text)
    learned = state_pins()
    changed = False
    for h in hosts:
        if h not in cfg and h in learned:
            cfg[h] = learned[h]
            changed = True
    return format_pins(cfg) if changed else None


# ── Audit log ───────────────────────────────────────────────────────────────

def audit(action, ap, detail, ok, error=""):
    entry = {"t": int(time.time()), "action": action, "ap": ap, "detail": detail,
             "ok": bool(ok), "error": str(error or "")[:200]}
    try:
        import syslog
        syslog.openlog("tuxwall-openwrt", 0, syslog.LOG_AUTH)
        syslog.syslog(syslog.LOG_NOTICE if ok else syslog.LOG_WARNING,
                      "action=%s ap=%s %s result=%s%s" % (action, ap, detail, "ok" if ok else "failed",
                                                          (" error=" + entry["error"]) if entry["error"] else ""))
    except Exception:
        pass
    with Locked():
        s = load_state()
        log = [e for e in (s.get("audit") or []) if isinstance(e, dict)]
        log.append(entry)
        s["audit"] = log[-AUDIT_MAX:]
        save_state(s)
    return entry


def audit_log():
    return list(reversed(load_state().get("audit") or []))
