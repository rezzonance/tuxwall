#!/usr/bin/python3 -I
"""tuxwall-cloudflared-helper - the root side of the TuxWall Cloudflare
Tunnel plugin, and the detection code the unprivileged plugin worker
imports from this same file.

Why a helper: the plugin worker runs as an unprivileged user inside
tuxwall.service, which sets NoNewPrivileges=yes - sudo cannot work from
there. Privileged work is done by this script, installed once by the owner
(helper/setup-helper.sh) as /usr/local/sbin/tuxwall-cloudflared-helper and
started per request by tuxwall-cloudflared-helper.socket (Accept=yes).
Every socket request must carry the helper key, which only root can read
(/etc/tuxwall/cloudflared-helper.key and the plugin's root-only
config.json, handed to the worker by the dashboard API). The AI assistant
gets exactly one sudoers line: "tuxwall-cloudflared-helper status".

Secrets: a tunnel token arrives only inside a request on the socket, is
written root 0600 and is never put on a command line, in a job file, a log
line or an answer. Everything that leaves this process goes through
redact().

    tuxwall-cloudflared-helper status        read-only status as JSON (root)
    tuxwall-cloudflared-helper serve         one socket request (systemd)
    tuxwall-cloudflared-helper run-job ID    a queued job (systemd-run)
    tuxwall-cloudflared-helper version
"""
import base64
import calendar
import fcntl
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets
import shlex
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

HELPER_VERSION = "0.1.4"
HELPER_PATH = "/usr/local/sbin/tuxwall-cloudflared-helper"
SOCKET_PATH = "/run/tuxwall-cloudflared-helper.sock"
KEY_FILE = "/etc/tuxwall/cloudflared-helper.key"
RECORD_DIR = "/etc/tuxwall/cloudflared"
ADOPT_RECORD = RECORD_DIR + "/adopted.json"
RUN_DIR = "/run/tuxwall-cloudflared"
JOBS_DIR = RUN_DIR + "/jobs"
BACKUP_DIR = "/var/backups/tuxwall/cloudflared"
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
CFD_DIR = "/etc/cloudflared"
TOKEN_FILE = CFD_DIR + "/token"
ENV_FILE = CFD_DIR + "/tunnel.env"
PLUGIN_UNIT = "cloudflared.service"
UNIT_MARKER = "# tuxwall-cloudflared-plugin: managed"
DROPIN_NAME = "90-tuxwall-cloudflared.conf"
DROPIN_MARKER = "# tuxwall-cloudflared-plugin: adopt drop-in"
REPO_LIST = "/etc/apt/sources.list.d/cloudflared.list"
KEYRING = "/usr/share/keyrings/cloudflare-public-v2.gpg"
KEY_URL = "https://pkg.cloudflare.com/cloudflare-public-v2.gpg"
REPO_LINE = "deb [signed-by=%s] https://pkg.cloudflare.com/cloudflared any main\n" % KEYRING
# Cloudflare's package signing key ("CloudFlare Software Packaging 2025"),
# as published with the instructions on pkg.cloudflare.com.
KEY_FPRS = ("CC94B39C77AE7342A68B89628A682D308D4E5E73",)
DEFAULT_METRICS_PORTS = (20241, 20242, 20243, 20244, 20245)
PLUGIN_ID = "cloudflared"
PLUGIN_ACCOUNT = "twp-cloudflared"        # the plugin worker's own account (TuxWall 3.5.3+, plugin_accounts.py)
# directories whose files and listings the detection may read; elsewhere only root-owned regular files
CONFIG_DIRS = ("/etc/cloudflared", "/usr/local/etc/cloudflared", "/root/.cloudflared")
SAFE_READ_MAX = 256 * 1024
YAML_FIELD_MAX = {"tunnel": 64, "credentials-file": 256, "metrics": 64, "hostname": 253, "service": 512,
                  "path": 256}
HARDENING = """NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077
"""
DEFAULT_CONFIGS = ("/etc/cloudflared/config.yml", "/etc/cloudflared/config.yaml",
                   "/usr/local/etc/cloudflared/config.yml", "/root/.cloudflared/config.yml")
EXPECTED_CONNECTIONS = 4
VERIFY_SECONDS = 45
JOB_UNIT_PREFIX = "tuxwall-cloudflared-job-"
SHOW_PROPS = ("Id", "LoadState", "ActiveState", "SubState", "UnitFileState", "MainPID", "ExecMainStartTimestamp",
              "ActiveEnterTimestamp", "InactiveEnterTimestamp", "NRestarts", "FragmentPath", "DropInPaths", "Result")

# cloudflared flags that take a value (a value is only ever kept for the
# ones in KEEP_VALUE; a token value is never kept anywhere)
VALUE_FLAGS = {
    "--token", "--token-file", "--config", "--credentials-file", "--cred-file", "--metrics", "--url", "--loglevel",
    "--logfile", "--log-directory", "--pidfile", "--protocol", "--edge-ip-version", "--region", "--origincert",
    "--hostname", "--name", "--label", "--retries", "--grace-period", "--metrics-update-freq", "--tag",
    "--autoupdate-freq", "--transport-loglevel", "--proto-loglevel", "--edge-bind-address", "--management-hostname",
    "--service-op-ip", "--icmpv4-src", "--icmpv6-src", "--max-active-flows", "--ha-connections", "--features",
    "--compression-quality", "--lb-pool", "--unix-socket", "--http-host-header", "--origin-server-name",
    "--origin-ca-pool", "--proxy-connect-timeout", "--proxy-tls-timeout", "--proxy-tcp-keepalive",
    "--proxy-keepalive-connections", "--proxy-keepalive-timeout", "--proxy-connection-header", "--bastion",
    "--socks5", "--proxy-address", "--proxy-port", "--output", "--overwrite-dns", "--post-quantum-mode",
}
SUBCOMMANDS = {"tunnel", "run", "service", "access", "update", "login", "proxy-dns", "version", "help", "tail",
               "route", "info", "list", "create", "delete", "cleanup", "token", "ingress", "diag", "install",
               "uninstall", "vnet", "management"}
TOKEN_RE = re.compile(r"eyJ[A-Za-z0-9_\-+/]{20,}={0,2}")
LONG_B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{64,}={0,2}")


# ── secrets ──────────────────────────────────────────────────────────────────

def redact(text, extra=()):
    """Anything token-like out of a text that may be shown or logged."""
    text = "" if text is None else str(text)
    for s in extra:
        if s and len(s) >= 8:
            text = text.replace(s, "[token]")
    text = TOKEN_RE.sub("[token]", text)
    return LONG_B64_RE.sub("[redacted]", text)


def looks_like_token(arg):
    if not arg:
        return False
    return bool(TOKEN_RE.fullmatch(arg)) or (len(arg) >= 80 and bool(re.fullmatch(r"[A-Za-z0-9+/_=-]+", arg)))


def validate_token(token):
    """-> (clean token, "") or ("", reason). The reason never contains the
    token. A tunnel token is base64 JSON {"a": account, "t": tunnel, "s":
    secret} as shown by the Zero Trust dashboard."""
    if not isinstance(token, str):
        return "", "No token given."
    parts = token.split()
    # a pasted install command ("cloudflared service install <token>"): keep the token
    picks = [p for p in parts if TOKEN_RE.fullmatch(p)]
    t = picks[-1] if picks else (parts[-1] if parts else "")
    if not t:
        return "", "No token given."
    if len(t) > 4096:
        return "", "That is too long for a tunnel token."
    if not re.fullmatch(r"[A-Za-z0-9+/_=-]+", t):
        return "", "A tunnel token contains only letters, digits and + / _ - =. Paste just the token."
    raw = None
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = dec(t + "=" * (-len(t) % 4))
            break
        except Exception:
            continue
    try:
        data = json.loads(raw.decode("utf-8")) if raw else None
    except Exception:
        data = None
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) and data.get(k) for k in ("a", "t", "s")):
        return "", ("This does not look like a tunnel token (Zero Trust > Networks > Tunnels > your tunnel > "
                    "install command: the long text after --token).")
    if not re.fullmatch(r"[0-9a-fA-F-]{32,36}", data["t"]):
        return "", "The token's tunnel ID is malformed."
    return t, ""


# ── host access (one object, so tests can answer from a temp root) ─────────

class System:
    root_uid = 0            # tests: the uid that counts as root for file ownership checks

    def __init__(self, root=""):
        self.root = root.rstrip("/")

    def trusted(self, st):
        """A file root can rely on: owned by root, not writable by group/others."""
        return bool(st) and st.st_uid == self.root_uid and not st.st_mode & 0o022

    def safe_read(self, path, limit=SAFE_READ_MAX, require_root=False):
        """-> (text, "") or (None, why). Never follows a symlink, never blocks
        on a FIFO or device, never reads more than limit; with require_root
        the file must be root-owned unless it sits in CONFIG_DIRS."""
        if not path.startswith("/") or os.path.normpath(path) != path or "/../" in path + "/":
            return None, "not a normalized absolute path"
        try:
            fd = os.open(self.p(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as exc:
            return None, "cannot open (%s)" % (exc.strerror or exc)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                return None, "not a regular file"
            if st.st_size > limit:
                return None, "larger than %d KiB" % (limit // 1024)
            real = os.path.realpath(self.p(path))
            in_dirs = any(real.startswith(os.path.realpath(self.p(d)) + os.sep) for d in CONFIG_DIRS)
            if require_root and not in_dirs and not self.trusted(st):
                return None, "not a root-owned file outside %s" % ", ".join(CONFIG_DIRS)
            data = f.read(limit + 1)
        if len(data) > limit:
            return None, "larger than %d KiB" % (limit // 1024)
        return data.decode("utf-8", "replace"), ""

    def p(self, path):
        return self.root + path if self.root else path

    def run(self, argv, timeout=30, input=None, env=None):
        try:
            e = dict(os.environ)
            e.update({"LC_ALL": "C", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"})
            if env:
                e.update(env)
            proc = subprocess.run(argv, input=input, capture_output=True, text=True, timeout=timeout, env=e)
            return proc.returncode, proc.stdout or "", proc.stderr or ""
        except FileNotFoundError:
            return 127, "", "%s: not found" % argv[0]
        except subprocess.TimeoutExpired:
            return 124, "", "%s: timed out" % argv[0]
        except Exception as exc:
            return 1, "", str(exc)

    def read(self, path, limit=1 << 20):
        try:
            with open(self.p(path), "rb") as f:
                return f.read(limit).decode("utf-8", "replace")
        except OSError:
            return None

    def read_bytes(self, path, limit=1 << 20):
        try:
            with open(self.p(path), "rb") as f:
                return f.read(limit)
        except OSError:
            return None

    def lstat(self, path):
        try:
            return os.lstat(self.p(path))
        except OSError:
            return None

    def listdir(self, path):
        try:
            return sorted(os.listdir(self.p(path)))
        except OSError:
            return []

    def isfile(self, path):
        st = self.lstat(path)
        return bool(st and stat.S_ISREG(st.st_mode))

    def http_get(self, url, timeout=2.0, limit=4 << 20):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "tuxwall-cloudflared/" + HELPER_VERSION})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read(limit).decode("utf-8", "replace")
        except Exception:
            return 0, ""

    def fetch(self, url, limit=65536, timeout=20):
        req = urllib.request.Request(url, headers={"User-Agent": "tuxwall-cloudflared/" + HELPER_VERSION})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(limit + 1)
        if len(data) > limit:
            raise ValueError("download larger than %d bytes" % limit)
        return data

    def now(self):
        return time.time()

    def plugin_account(self):
        """(uid, gid) of the plugin worker's own account, None when missing."""
        try:
            pw = pwd.getpwnam(PLUGIN_ACCOUNT)
        except KeyError:
            return None
        return (pw.pw_uid, pw.pw_gid) if pw.pw_uid != 0 else None

    def chown(self, path, uid, gid):
        try:
            os.chown(self.p(path), uid, gid)
            return True
        except OSError:
            return False

    def sleep(self, s):
        time.sleep(s)

    def pids(self):
        return [int(d) for d in self.listdir("/proc") if d.isdigit()]

    def write(self, path, data, mode=0o644):
        """Atomic write with the final mode from the first byte."""
        if isinstance(data, str):
            data = data.encode("utf-8")
        full = self.p(path)
        d = os.path.dirname(full)
        fd, tmp = tempfile.mkstemp(dir=d, prefix="." + os.path.basename(full) + ".", suffix=".tmp")
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, full)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def makedirs(self, path, mode=0o755):
        os.makedirs(self.p(path), mode=mode, exist_ok=True)

    def unlink(self, path):
        try:
            os.unlink(self.p(path))
            return True
        except FileNotFoundError:
            return False

    def shred(self, path):
        """Overwrite, then remove. Never follows a symlink (O_NOFOLLOW), only a
        regular file with one link (best effort on journaling file systems)."""
        try:
            fd = os.open(self.p(path), os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            return False
        with os.fdopen(fd, "r+b") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                return False
            f.write(b"\0" * st.st_size)
            f.flush()
            os.fsync(f.fileno())
        return self.unlink(path)


# ── parsing ──────────────────────────────────────────────────────────────────

def sha256_text(text):
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def parse_unit_text(text):
    """A unit file or drop-in -> {"service": {key: [values]}, "unit": {...},
    "marker": bool, "dropin_marker": bool}. Continuation lines joined."""
    out = {"service": {}, "unit": {}, "install": {}, "marker": False, "dropin_marker": False}
    section = None
    buf = ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line == UNIT_MARKER:
            out["marker"] = True
        if line == DROPIN_MARKER:
            out["dropin_marker"] = True
        if buf:
            line = buf + " " + line
            buf = ""
        if line.endswith("\\"):
            buf = line[:-1].strip()
            continue
        if not line or line[0] in "#;":
            continue
        m = re.match(r"^\[(\w+)\]$", line)
        if m:
            section = m.group(1).lower()
            continue
        if "=" in line and section in ("service", "unit", "install"):
            k, v = line.split("=", 1)
            out[section].setdefault(k.strip(), []).append(v.strip())
    return out


def merge_units(parsed):
    """Fragment + drop-ins (in order) -> effective [Service] values. An
    empty assignment resets list settings (ExecStart=, Environment=...)."""
    eff = {}
    for p in parsed:
        for k, vals in p["service"].items():
            for v in vals:
                if v == "":
                    eff[k] = []
                elif k in ("ExecStart", "Environment", "EnvironmentFile", "ExecStartPre", "ExecStartPost"):
                    eff.setdefault(k, []).append(v)
                else:
                    eff[k] = [v]
    return eff


def split_exec(value):
    v = (value or "").strip()
    while v and v[0] in "-@:+!":
        v = v[1:]
    try:
        return shlex.split(v)
    except ValueError:
        return v.split()


def parse_env_assignments(values):
    """Environment= values -> {NAME: value}. Values are used only for the
    harmless names the caller asks for; TUNNEL_TOKEN is reported as present."""
    out = {}
    for v in values or []:
        try:
            parts = shlex.split(v)
        except ValueError:
            parts = v.split()
        for part in parts:
            if "=" in part:
                k, val = part.split("=", 1)
                out[k] = val
    return out


def analyze_exec(argv):
    """cloudflared argv -> what it runs, without ever keeping a token."""
    out = {"binary": argv[0] if argv else "", "flags": [], "subcommands": [], "token_inline": False,
           "token_file": "", "config": "", "credentials_file": "", "metrics": "", "url": "", "tunnel_name": "",
           "no_autoupdate": False, "is_cloudflared": False, "is_tunnel": False}
    if not argv:
        return out
    if os.path.basename(argv[0]) in ("sh", "dash", "bash") and len(argv) >= 3 and argv[1] == "-c" \
            and " exec " in " " + argv[2]:
        # the plugin's wrapper for cloudflared without --token-file: sh -c '... exec cloudflared ...'
        inner = analyze_exec(split_exec(argv[2].split("exec ", 1)[1]))
        inner["token_inline"] = inner["token_inline"] or looks_like_token(argv[2])
        return inner
    out["is_cloudflared"] = os.path.basename(argv[0]).startswith("cloudflared")
    i = 1
    positional = []
    while i < len(argv):
        a = argv[i]
        if a.startswith("-") and len(a) > 1:
            name, eq, val = a.partition("=")
            if name.startswith("-") and not name.startswith("--"):
                name = "-" + name           # cloudflared accepts -token too
            if name not in out["flags"]:
                out["flags"].append(name)
            if not eq and name in VALUE_FLAGS and i + 1 < len(argv):
                i += 1
                val = argv[i]
            if name == "--token":
                out["token_inline"] = True
            elif name == "--token-file":
                out["token_file"] = val
            elif name == "--config":
                out["config"] = val
            elif name in ("--credentials-file", "--cred-file"):
                out["credentials_file"] = val
            elif name == "--metrics":
                out["metrics"] = val
            elif name == "--url":
                out["url"] = val
            elif name == "--no-autoupdate":
                out["no_autoupdate"] = True
        else:
            if a in SUBCOMMANDS and not positional:
                out["subcommands"].append(a)
            elif looks_like_token(a):
                out["token_inline"] = True
            else:
                positional.append(a)
        i += 1
    subs = out["subcommands"]
    if "run" in subs and positional:
        out["tunnel_name"] = positional[0]
    out["is_tunnel"] = out["is_cloudflared"] and (
        "tunnel" in subs or (not subs and bool(out["url"] or out["config"] or "--hostname" in out["flags"])))
    if any(s in subs for s in ("update", "proxy-dns", "access", "login", "version", "service")):
        out["is_tunnel"] = False
    return out


def parse_show(text):
    out = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def ts_unix(value):
    m = re.match(r"^@(\d+)", value or "")
    return int(m.group(1)) if m else 0


def parse_metrics(text):
    """Prometheus text from cloudflared /metrics -> the numbers we show."""
    out = {"connections": None, "locations": [], "registrations": 0, "version": "", "requests": None,
           "ok": False}
    if not text or "cloudflared_" not in text:
        return out
    locs = {}
    for line in text.splitlines():
        if not line or line[0] == "#":
            continue
        m = re.match(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+(\S+)", line)
        if not m:
            continue
        name, labels, val = m.group(1), m.group(2) or "", m.group(3)
        try:
            num = float(val)
        except ValueError:
            continue
        lab = dict(re.findall(r'(\w+)="([^"]*)"', labels))
        if name == "cloudflared_tunnel_ha_connections":
            out["connections"] = int(num)
        elif name == "cloudflared_tunnel_server_locations" and num >= 1:
            loc = re.sub(r"[^a-zA-Z0-9-]", "", lab.get("edge_location", ""))[:16]
            if loc:
                locs[lab.get("connection_id", str(len(locs)))] = loc
        elif name == "cloudflared_tunnel_tunnel_register_success":
            out["registrations"] += int(num)
        elif name == "build_info" and lab.get("version"):
            out["version"] = re.sub(r"[^0-9A-Za-z.+~-]", "", lab["version"])[:32]
        elif name == "cloudflared_tunnel_total_requests":
            out["requests"] = int(num)
    out["locations"] = [locs[k] for k in sorted(locs)]
    out["ok"] = out["connections"] is not None
    return out


def metrics_url(addr):
    """--metrics value -> a loopback URL to read it (0.0.0.0 / :: read on
    loopback). "" for addresses we never contact (not on this host)."""
    a = (addr or "").strip()
    if not a:
        return ""
    if a.startswith("["):
        host, _, port = a[1:].partition("]:")
    else:
        host, _, port = a.rpartition(":")
    if not port.isdigit() or port == "0":
        return ""
    host = host.strip("[]").lower()
    if host in ("", "0.0.0.0", "::", "localhost", "127.0.0.1", "::1", "ip6-localhost"):
        host = "127.0.0.1" if host in ("", "0.0.0.0", "localhost", "127.0.0.1") else "[::1]"
    else:
        return ""
    return "http://%s:%s/metrics" % (host, port)


def metrics_exposed(addr):
    a = (addr or "").strip()
    host = a[1:].partition("]")[0] if a.startswith("[") else a.rpartition(":")[0]
    return host.lower() in ("", "0.0.0.0", "::", "*")


def parse_apt_policy(text):
    out = {"installed": "", "candidate": ""}
    for line in (text or "").splitlines():
        m = re.match(r"^\s+(Installed|Candidate):\s*(\S+)", line)
        if m:
            v = "" if m.group(2) == "(none)" else m.group(2)
            out[m.group(1).lower()] = v
    return out


def version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


def _safe_yaml(text):
    """PyYAML safe_load that refuses anchors/aliases (no alias bombs); None
    when PyYAML is missing or the text is refused."""
    try:
        import yaml  # noqa: PLC0415
    except Exception:
        return None

    class Loader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                raise yaml.YAMLError("aliases are not accepted")
            ev = self.peek_event()
            if getattr(ev, "anchor", None):
                raise yaml.YAMLError("anchors are not accepted")
            return super().compose_node(parent, index)
    try:
        return yaml.load(text, Loader=Loader)  # noqa: S506 - SafeLoader subclass
    except Exception:
        return {"_refused": True}


def _scalar(value, field):
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return ""
    return str(value)[:YAML_FIELD_MAX.get(field, 256)]


def parse_config_yaml(text):
    """config.yml -> {"tunnel", "credentials_file", "metrics", "ingress":
    [{hostname, service, path, access}]}. Size-capped by the caller, no
    YAML anchors/aliases, scalar strings only, each field length-capped.
    PyYAML when available, else a small reader for the usual layout."""
    if text is None or len(text) > SAFE_READ_MAX:
        return {"unreadable": True, "reason": "too large"}
    data = _safe_yaml(text)
    if isinstance(data, dict) and data.get("_refused"):
        return {"unreadable": True, "reason": "YAML refused (anchors/aliases or invalid)"}
    if not isinstance(data, dict):
        data = _mini_yaml(text)
    ingress = []
    rules = data.get("ingress") if isinstance(data.get("ingress"), list) else []
    for rule in rules[:200]:
        if not isinstance(rule, dict):
            continue
        orq = rule.get("originRequest") if isinstance(rule.get("originRequest"), dict) else {}
        acc = orq.get("access") if isinstance(orq.get("access"), dict) else {}
        ingress.append({"hostname": _scalar(rule.get("hostname"), "hostname"),
                        "service": _scalar(rule.get("service"), "service"),
                        "path": _scalar(rule.get("path"), "path"), "access": acc.get("required") is True})
    return {"tunnel": _scalar(data.get("tunnel"), "tunnel"),
            "credentials_file": _scalar(data.get("credentials-file"), "credentials-file"),
            "metrics": _scalar(data.get("metrics"), "metrics"), "ingress": ingress}


def _mini_yaml(text):
    out = {"ingress": []}
    in_ingress = False
    cur = None
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        s = line.strip()
        if indent == 0:
            in_ingress = s.startswith("ingress:")
            if not in_ingress and ":" in s:
                k, v = s.split(":", 1)
                out[k.strip()] = v.strip().strip("'\"")
            continue
        if in_ingress:
            if s.startswith("- "):
                cur = {}
                out["ingress"].append(cur)
                s = s[2:].strip()
            if cur is not None and ":" in s:
                k, v = s.split(":", 1)
                k, v = k.strip(), v.strip().strip("'\"")
                if k == "required":
                    cur.setdefault("originRequest", {}).setdefault("access", {})["required"] = v.lower() == "true"
                elif k in ("hostname", "service", "path"):
                    cur[k] = v
    return out


def parse_journal_events(text):
    """journalctl -o short-unix lines of one unit -> connection counters
    (the journal fallback when no metrics endpoint is readable) and the
    WRN/ERR lines classified: known-harmless ones only counted as notices,
    the rest as errors (see classify_journal)."""
    reg = unreg = 0
    live = {}
    entries = []
    for line in (text or "").splitlines():
        idx = re.search(r"connIndex=(\d+)", line)
        if "Registered tunnel connection" in line:
            reg += 1
            if idx:
                loc = re.search(r"location=([A-Za-z0-9-]+)", line)
                live[idx.group(1)] = loc.group(1) if loc else ""
        elif ("Unregistered tunnel connection" in line or "Connection terminated" in line
              or "Lost connection" in line):
            unreg += 1
            if idx:
                live.pop(idx.group(1), None)
        e = journal_entry(line)
        if e:
            entries.append(e)
    out = {"registrations": reg, "unregistrations": unreg,
           "connections": len(live), "locations": [live[k] for k in sorted(live) if live[k]]}
    out.update(classify_journal(entries))
    return out


# ── journal classification ───────────────────────────────────────────────────
# Most WRN/ERR lines of a healthy tunnel are harmless: a visitor cancelled a
# request, Cloudflare's edge rotated one connection, cloudflared started before
# the WAN had DNS (boot) and succeeded on the next try, or the service was
# stopped. Those are counted as notices; only the rest is shown as errors.
# The same function classifies the raw lines of the journal (helper) and the
# already-cut "last_errors" of an older helper (worker, see main.py).

JOURNAL_SCHEMA = 2
RECOVER_WINDOW = 60          # s: DNS failure -> successful start / registration
RECONNECT_WINDOW = 300       # s: connection terminated -> registered again
STOP_WINDOW = 30             # s: graceful shutdown -> connection terminated / exiting
_JPREFIX_RE = re.compile(r"^(\d+(?:\.\d+)?)\s+\S+\s+([\w@.\-]+)\[(\d+)\]:\s?(.*)$")
_CFTS_RE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)\s+")
_LEVEL_RE = re.compile(r"^(DBG|INF|WRN|ERR|FTL)\b\s?|\blevel=(debug|info|warn|warning|error|fatal)\b", re.I)
_VISITOR_RE = re.compile(r"Incoming request ended abruptly: context canceled|stream \d+ canceled by remote with error code 0")
_CONN_LOST_RE = re.compile(r"Connection terminated|Serve tunnel error|Unregistered tunnel connection|Lost connection"
                           r"|Retrying connection")
_EDGE_ROTATE_RE = re.compile(r"Application error 0x0 \(remote\)")
_DNS_RE = re.compile(r"lookup \S+ on \S+: (?:no such host|server misbehaving|[^\"]*i/o timeout)|no such host"
                     r"|Temporary failure in name resolution|Failed to fetch features|edge discovery: error looking up"
                     r"|Could not lookup srv records|Please try the following things to diagnose"
                     r"|argotunnel\.com is returning \"origintunneld\"|dig srv _origintunneld"
                     r"|DNS resolver is not returning compressed|golang/go/issues/27546"
                     r"|use Cloudflare's 1\.1\.1\.1 as your resolver|developers\.cloudflare\.com/1\.1\.1\.1")
_STOP_LINE_RE = re.compile(r"^(?:Connection terminated\s*(?:connIndex=\d+)?\s*$|no more connections active and exiting)")
_NO_INGRESS_RE = re.compile(r"No ingress rules were defined in provided config")
_FIELDS_RE = re.compile(r'\s*\b(?:dest|ip|originService|host|hostname|url|path|clientIP|cfRay|connection|location'
                        r'|originURL|remoteAddr)=(?:"(?:[^"\\]|\\.)*"|\S+)')
_URL_RE = re.compile(r"\b(?:https?|wss?|tcp|ssh|rdp|unix)://[^\s\"']+")
_IP4_RE = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?![\w.])")
_IP6_RE = re.compile(r"\[?(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}(?![\w:])\]?(?::\d+)?")

NOTICE_KINDS = {
    "visitor-cancel": ("visitor cancellation", "visitor cancellations",
                       "A visitor closed the page or cancelled a request before the origin answered (\"Incoming "
                       "request ended abruptly: context canceled\", \"stream canceled by remote with error code 0\"). Nothing "
                       "is wrong with the tunnel."),
    "edge-reconnect": ("edge reconnect", "edge reconnects",
                       "Cloudflare's edge closed one tunnel connection (\"Application error 0x0 (remote)\", e.g. "
                       "edge maintenance) and cloudflared registered it again. The other connections kept serving."),
    "startup-dns": ("start-up DNS failure", "start-up DNS failures",
                    "cloudflared started before DNS worked (e.g. at boot, before the WAN had its DHCP lease), "
                    "could not look up Cloudflare's addresses, and started or reconnected within %d s." %
                    RECOVER_WINDOW),
    "service-stop": ("service stop", "service stops",
                     "Connections closed because cloudflared was stopped or restarted (systemctl stop / restart, "
                     "reboot)."),
    "remote-config": ("start-up config notice", "start-up config notices",
                      "\"No ingress rules\" at start: a remotely managed tunnel gets its rules from the Cloudflare "
                      "dashboard a moment later (\"Updated to new configuration\")."),
}


def sanitize_line(msg):
    """A cloudflared log line for the UI: no visitor URLs, hostnames, IPs or tokens."""
    msg = _FIELDS_RE.sub("", msg or "")
    msg = _URL_RE.sub("[url]", msg)
    msg = _IP6_RE.sub("[ip]", _IP4_RE.sub("[ip]", msg))
    return redact(re.sub(r"\s{2,}", " ", msg).strip())[:300]


def _cf_time(value):
    try:
        return float(calendar.timegm(time.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")))
    except (ValueError, OverflowError):
        return None


def journal_entry(line):
    """One journal line ("<unix> host unit[pid]: msg", or just "msg" from an
    older helper's last_errors) -> {ts, pid, level, msg} or None."""
    line = (line or "").rstrip()
    if not line.strip():
        return None
    ts, pid, msg = None, 0, line.strip()
    m = _JPREFIX_RE.match(line)
    if m:
        ts, pid, msg = float(m.group(1)), int(m.group(3)), m.group(4)
        if m.group(2) == "systemd":
            return {"ts": ts, "pid": pid, "level": "SYS", "msg": msg.strip()}
    c = _CFTS_RE.match(msg)
    if c:
        if ts is None:
            ts = _cf_time(c.group(1))
        msg = msg[c.end():]
    lv = _LEVEL_RE.search(msg)
    level = ""
    if lv:
        level = (lv.group(1) or lv.group(2) or "").upper()[:3]
        level = {"DEB": "DBG", "WAR": "WRN", "FAT": "FTL"}.get(level, level)
        if lv.group(1):
            msg = msg[lv.end():]
    return {"ts": ts, "pid": pid, "level": level, "msg": msg.strip()}


def _plain(msg, level):
    if REJECTED_RE.search(msg):
        return "Cloudflare rejected the tunnel's credentials (token or tunnel no longer valid)."
    if "Unable to reach the origin service" in msg:
        return ("Cloudflare could not reach the local service behind a public hostname (it was down or refused "
                "the connection).")
    if _DNS_RE.search(msg):
        return "cloudflared could not look up Cloudflare's addresses (DNS not working) and did not recover in %d s." % (
            RECOVER_WINDOW)
    if _NO_INGRESS_RE.search(msg):
        return "No ingress rules: cloudflared answers 503 to every request."
    if _CONN_LOST_RE.search(msg):
        return "An edge connection dropped and was not registered again within %d min." % (RECONNECT_WINDOW // 60)
    low = msg.lower()
    if ("i/o timeout" in low or "failed to dial" in low or "network is unreachable" in low
            or "connection refused" in low or "no recent network activity" in low):
        return "cloudflared could not reach Cloudflare's edge (outbound UDP/TCP port 7844)."
    if "address already in use" in low:
        return "A port cloudflared wanted (e.g. metrics) is already in use."
    return "cloudflared logged an error." if level in ("ERR", "FTL") else "cloudflared logged a warning."


def classify_journal(entries, started_at=None, connected=False, limit=5):
    """Entries from journal_entry() in time order -> {notices: {kind: count},
    errors: n, unexplained: [{ts, level, summary, text}], last_errors: [text],
    schema}. started_at / connected: the running process (when the entries
    themselves cannot show a later successful start, e.g. an older helper's
    cut-down lines)."""
    entries = [e for e in entries if e]
    regs, stops, cfg_updates, starts = [], [], [], []
    for e in entries:
        msg = e["msg"]
        if "Registered tunnel connection" in msg:
            idx = re.search(r"connIndex=(\d+)", msg)
            regs.append((e["ts"], idx.group(1) if idx else None))
        elif "Initiating graceful shutdown" in msg:
            stops.append(e["ts"])
        elif "Updated to new configuration" in msg:
            cfg_updates.append(e["ts"])
    if started_at and connected:
        starts.append(float(started_at))

    def later(ts, times, window, inclusive=True):
        if ts is None:
            return False
        return any(t is not None and (ts <= t if inclusive else ts < t) and t - ts <= window for t in times)

    def recovered(ts):
        return later(ts, [r[0] for r in regs] + starts, RECOVER_WINDOW)

    notices, groups, unexplained, last_err = {}, {}, [], (None, 0)
    for e in entries:
        if e["level"] not in ("WRN", "ERR", "FTL"):
            continue
        msg, ts = e["msg"], e["ts"]
        idx = re.search(r"connIndex=(\d+)", msg)
        idx = idx.group(1) if idx else None
        kind, gap = None, 0
        if _VISITOR_RE.search(msg):
            kind, gap = "visitor-cancel", 2
        elif _STOP_LINE_RE.search(msg) and (
                (ts is not None and any(s is not None and 0 <= ts - s <= STOP_WINDOW for s in stops))
                or (ts is not None and starts and starts[0] > ts)):
            kind, gap = "service-stop", STOP_WINDOW
        elif _DNS_RE.search(msg) and recovered(ts):
            kind, gap = "startup-dns", RECOVER_WINDOW
        elif _CONN_LOST_RE.search(msg) and (
                _EDGE_ROTATE_RE.search(msg)
                or later(ts, [r[0] for r in regs if idx is None or r[1] in (idx, None)], RECONNECT_WINDOW, False)):
            kind, gap = "edge-reconnect", 15
        elif _NO_INGRESS_RE.search(msg) and later(ts, cfg_updates, RECOVER_WINDOW):
            kind, gap = "remote-config", RECOVER_WINDOW
        if kind:
            if kind not in ("visitor-cancel", "edge-reconnect"):
                idx = None                      # one stop / boot episode, whatever the connection
            last = groups.get((kind, idx))
            if last is None or ts is None or ts - last > gap:
                notices[kind] = notices.get(kind, 0) + 1
            if ts is not None:
                groups[(kind, idx)] = ts
            continue
        err = re.search(r'error="((?:[^"\\]|\\.)*)"', msg)
        key = (err.group(1) if err else msg, idx)
        if ts is not None and key == last_err[0] and ts - last_err[1] <= 2:
            continue                            # cloudflared logs a failed request twice
        last_err = (key, ts if ts is not None else 0)
        unexplained.append({"ts": int(ts) if ts else None, "level": e["level"],
                            "summary": _plain(msg, e["level"]), "text": sanitize_line(msg)})
    return {"schema": JOURNAL_SCHEMA, "notices": notices, "errors": len(unexplained),
            "unexplained": unexplained[-limit:], "last_errors": [u["text"] for u in unexplained[-limit:]]}


def notice_list(notices):
    """{kind: count} -> [{kind, count, label, help}] for the UI, fixed order."""
    out = []
    for kind, (one, many, help_text) in NOTICE_KINDS.items():
        n = int((notices or {}).get(kind) or 0)
        if n > 0:
            out.append({"kind": kind, "count": n, "label": one if n == 1 else many, "help": help_text})
    return out


REJECTED_RE = re.compile(r"unauthorized|invalid tunnel secret|not valid|tunnel not found|failed to get tunnel|"
                         r"failed to unmarshal|invalid token|tunnel .*deleted", re.I)


def explain_failure(lines):
    """cloudflared log lines -> one sentence for the UI."""
    text = "\n".join(lines or [])
    low = text.lower()
    if REJECTED_RE.search(text):
        m = re.search(r'error="([^"]{1,120})"', text)
        return ("Cloudflare rejected the token: it is not a valid token of an existing tunnel%s. Copy it again "
                "from Zero Trust > Networks > Tunnels > your tunnel." % (
                    ' (cloudflared: "%s")' % redact(m.group(1)) if m else ""))
    if "no such file" in low and "token" in low:
        return "cloudflared could not read the token file."
    if ("i/o timeout" in low or "failed to dial" in low or "no network" in low or "network is unreachable" in low
            or "connection refused" in low or "dial tcp" in low or "timeout: no recent network activity" in low):
        return ("cloudflared could not reach Cloudflare's edge. It needs outbound UDP and TCP port 7844 (QUIC/HTTP2) "
                "and working DNS.")
    if "address already in use" in low:
        return "The metrics address is already in use by another program."
    for line in reversed(lines or []):
        if line.strip():
            return "cloudflared did not connect: " + redact(line.strip())[:240]
    return "cloudflared did not connect in time and logged no error."


# ── detection ────────────────────────────────────────────────────────────────

def _unit_files(sysm, unit, show):
    """[(path, text)] fragment first, then drop-ins - only files root owns and
    only root can write (a unit anyone else can edit is never trusted).
    None when the fragment itself is not trusted."""
    out = []
    frag = show.get("FragmentPath") or ""
    if not frag:
        for d in UNIT_DIRS:
            if sysm.isfile(d + "/" + unit):
                frag = d + "/" + unit
                break
    if not frag:
        return []
    if not sysm.trusted(sysm.lstat(frag)):
        return None
    text, _why = sysm.safe_read(frag, 65536)
    if text is None:
        return None
    out.append((frag, text))
    drops = (show.get("DropInPaths") or "").split()
    if not drops and not show:
        for d in UNIT_DIRS:
            for f in sysm.listdir(d + "/" + unit + ".d"):
                if f.endswith(".conf"):
                    drops.append(d + "/" + unit + ".d/" + f)
    for p in drops:
        if not sysm.trusted(sysm.lstat(p)):
            continue
        text, _why = sysm.safe_read(p, 65536)
        if text is not None:
            out.append((p, text))
    return out


def candidate_units(sysm):
    names = []
    for argv in (["systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager",
                  "cloudflared*"],
                 ["systemctl", "list-unit-files", "--type=service", "--plain", "--no-legend", "--no-pager",
                  "cloudflared*"]):
        rc, out, _ = sysm.run(argv, timeout=10)
        if rc == 0:
            for line in out.splitlines():
                n = line.split()[0] if line.split() else ""
                if n.endswith(".service") and not n.endswith("@.service") and n not in names:
                    names.append(n)
    # hand-made units with other names: any ExecStart that runs cloudflared
    for d in UNIT_DIRS:
        for f in sysm.listdir(d):
            if not f.endswith(".service") or f.endswith("@.service") or f in names:
                continue
            st = sysm.lstat(d + "/" + f)
            if not st or not stat.S_ISREG(st.st_mode) or st.st_size > 65536 or not sysm.trusted(st):
                continue
            text = sysm.safe_read(d + "/" + f, 65536)[0] or ""
            if re.search(r"^\s*ExecStart\s*=.*cloudflared", text, re.M):
                names.append(f)
    return names


def _proc_argv(sysm, pid):
    data = sysm.read_bytes("/proc/%d/cmdline" % pid, 65536)
    if not data:
        return []
    return [a.decode("utf-8", "replace") for a in data.split(b"\0") if a]


def _proc_start(sysm, pid):
    """Start time (unix) of a process from /proc, 0 when unknown."""
    stat_text = sysm.read("/proc/%d/stat" % pid, 4096) or ""
    btime = re.search(r"^btime\s+(\d+)", sysm.read("/proc/stat", 1 << 16) or "", re.M)
    try:
        ticks = int(stat_text.rsplit(")", 1)[1].split()[19])
        return int(btime.group(1)) + ticks // os.sysconf("SC_CLK_TCK") if btime else 0
    except (IndexError, ValueError):
        return 0


def _proc_uid(sysm, pid):
    m = re.search(r"^Uid:\s+(\d+)", sysm.read("/proc/%d/status" % pid, 8192) or "", re.M)
    return int(m.group(1)) if m else -1


def _proc_unit(sysm, pid):
    text = sysm.read("/proc/%d/cgroup" % pid) or ""
    m = re.search(r"/([^/\s]+\.service)(?:/|$)", text)
    return m.group(1) if m else ""


def _file_info(sysm, path):
    st = sysm.lstat(path) if path else None
    if not st:
        return {"path": path, "exists": False}
    return {"path": path, "exists": True, "mode": "%04o" % stat.S_IMODE(st.st_mode), "uid": st.st_uid,
            "gid": st.st_gid, "world_readable": bool(st.st_mode & 0o004),
            "group_readable": bool(st.st_mode & 0o040) and st.st_gid != 0,
            "symlink": stat.S_ISLNK(st.st_mode), "size": st.st_size}


def load_adoptions(sysm):
    try:
        data = json.loads(sysm.read(ADOPT_RECORD) or "{}")
    except ValueError:
        data = {}
    units = data.get("units") if isinstance(data, dict) else None
    return units if isinstance(units, dict) else {}


def detect(sysm, privileged=False):
    """Everything about cloudflared on this host, no secrets. privileged=True
    (the root helper) adds journal counters and exact metrics mapping."""
    det = {"package": {}, "tunnels": [], "repo": [], "files": [], "privileged": privileged,
           "untrusted_units": [], "foreign_processes": []}
    # package / binary
    rc, out, _ = sysm.run(["dpkg-query", "-W", "-f=${db:Status-Status} ${Version}\n", "cloudflared"], timeout=10)
    pkg_installed = rc == 0 and out.startswith("installed ")
    pkg_version = out.split()[1] if pkg_installed and len(out.split()) > 1 else ""
    rc, out, _ = sysm.run(["apt-cache", "policy", "cloudflared"], timeout=15)
    pol = parse_apt_policy(out) if rc == 0 else {"installed": "", "candidate": ""}
    binary = ""
    for b in ("/usr/bin/cloudflared", "/usr/local/bin/cloudflared", "/usr/local/sbin/cloudflared",
              "/opt/cloudflared/cloudflared", "/bin/cloudflared"):
        st = sysm.lstat(b)
        if st and (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
            binary = b
            break
    bin_version = ""
    if binary:
        rc, out, _ = sysm.run([binary, "--version"], timeout=10)
        m = re.search(r"version\s+(\S+)", out or "")
        bin_version = m.group(1) if m else ""
    for f in sysm.listdir("/etc/apt/sources.list.d"):
        text = sysm.read("/etc/apt/sources.list.d/" + f, 65536) or ""
        if "pkg.cloudflare.com" in text and (f.endswith(".list") or f.endswith(".sources")):
            sb = re.search(r"signed-by[=:]\s*([^\]\s]+)", text, re.I)
            det["repo"].append({"file": "/etc/apt/sources.list.d/" + f, "signed_by": sb.group(1) if sb else "",
                                "keyring_present": bool(sb and sysm.lstat(sb.group(1)))})
    det["package"] = {
        "installed": pkg_installed, "version": pkg_version or bin_version, "binary": binary,
        "binary_version": bin_version, "candidate": pol["candidate"],
        "source": "apt" if pkg_installed else ("binary" if binary else "none"),
        "update_available": bool(pkg_installed and pol["candidate"] and pkg_version
                                 and version_tuple(pol["candidate"]) > version_tuple(pkg_version)),
    }
    adoptions = load_adoptions(sysm)
    units = candidate_units(sysm)
    seen_pids = set()
    for unit in units:
        rc, out, _ = sysm.run(["systemctl", "show", unit, "--timestamp=unix", "-p", ",".join(SHOW_PROPS)],
                              timeout=10)
        show = parse_show(out) if rc == 0 else {}
        if show.get("LoadState") == "not-found" and show.get("ActiveState") != "active":
            continue
        files = _unit_files(sysm, unit, show)
        if files is None:
            det["untrusted_units"].append(unit)
            continue
        parsed = [parse_unit_text(t) for _, t in files]
        eff = merge_units(parsed)
        execs = eff.get("ExecStart") or []
        argv = split_exec(execs[-1]) if execs else []
        ex = analyze_exec(argv)
        try:
            pid = int(show.get("MainPID") or 0)
        except ValueError:
            pid = 0
        proc = analyze_exec(_proc_argv(sysm, pid)) if pid > 0 else None
        if not ex["is_tunnel"] and not (proc and proc["is_tunnel"]):
            continue
        if pid > 0:
            seen_pids.add(pid)
        env = parse_env_assignments(eff.get("Environment"))
        t = _tunnel_entry(sysm, unit, show, files, parsed, eff, ex, proc, env, adoptions)
        det["tunnels"].append(t)
    # cloudflared processes outside the units above (started by hand, cron, a
    # container, or anyone naming a program "cloudflared"): listed with pid,
    # uid and cgroup only. Their arguments are never used for file reads,
    # listings or metrics, and they never block install or update.
    for pid in sysm.pids():
        if pid in seen_pids:
            continue
        comm = (sysm.read("/proc/%d/comm" % pid, 64) or "").strip()
        if comm != "cloudflared":
            continue
        flags = analyze_exec(_proc_argv(sysm, pid))["flags"]          # flag names only, never a value
        det["foreign_processes"].append({"pid": pid, "uid": _proc_uid(sysm, pid), "unit": _proc_unit(sysm, pid),
                                         "quick": "--url" in flags})
    _attach_metrics(sysm, det["tunnels"], privileged)
    if privileged:
        for t in det["tunnels"]:
            if t["unit"]:
                rc, out, _ = sysm.run(["journalctl", "-u", t["unit"], "--since", "-24h", "-o", "short-unix",
                                       "--no-pager", "-q"], timeout=20)
                if rc == 0:
                    t["journal"] = parse_journal_events(out)
    det["files"] = _scan_files(sysm, det["tunnels"])
    return det


def _is_hardened(eff):
    """The unit drops root (DynamicUser/User) and sandboxes the file system."""
    user = (eff.get("User") or [""])[-1]
    dyn = (eff.get("DynamicUser") or [""])[-1].lower() in ("yes", "true", "1")
    strict = (eff.get("ProtectSystem") or [""])[-1] == "strict"
    return bool((dyn or (user and user != "root")) and strict)


def _tunnel_entry(sysm, unit, show, files, parsed, eff, ex, proc, env, adoptions):
    # paths and addresses come from the root-owned unit only; the running
    # process (the unit's MainPID) only tells whether a token is on its command line
    # paths never come from a process's command line (its owner may exec
    # itself with any argv): only from the root-owned unit
    src = ex
    token_inline = bool(ex["token_inline"] or (proc and proc["token_inline"]))
    token_unit_env = "TUNNEL_TOKEN" in env
    token_file = src["token_file"] or env.get("TUNNEL_TOKEN_FILE", "")
    creds_map = {}
    for v in eff.get("LoadCredential") or []:
        cid, _, cpath = v.partition(":")
        if cid and cpath:
            creds_map[cid.strip()] = cpath.strip()
    m = re.match(r"^(?:%d|\$\{CREDENTIALS_DIRECTORY\}|\$CREDENTIALS_DIRECTORY)/(.+)$", token_file or "")
    if m:
        token_file = creds_map.get(m.group(1), "")
    if not token_file and "token" in creds_map:
        token_file = creds_map["token"]            # the plugin's sh wrapper (cloudflared without --token-file)
    env_files = [v.lstrip("-") for v in (eff.get("EnvironmentFile") or [])]
    config = src["config"]
    creds = src["credentials_file"]
    if not config and not token_file and not token_inline and not token_unit_env and not src["url"] \
            and not env_files and not creds_map:
        for c in DEFAULT_CONFIGS:
            if sysm.lstat(c):
                config = c
                break
    cfg = None
    if config:
        text, why = sysm.safe_read(config, SAFE_READ_MAX, require_root=True)
        cfg = parse_config_yaml(text) if text is not None else {"unreadable": True, "reason": why}
        if cfg and not creds:
            creds = cfg.get("credentials_file", "")
    if token_inline:
        auth = "token-cmdline"
    elif token_unit_env:
        auth = "token-unit-env"
    elif token_file:
        auth = "token-file"
    elif config or creds or src["tunnel_name"]:
        auth = "credentials"
    elif src["url"]:
        auth = "quick"
    elif env_files:
        auth = "token-env-file"
    else:
        auth = "unknown"
    management = {"credentials": "local", "quick": "quick", "unknown": "unknown"}.get(auth, "remote")
    if management == "local" and cfg and not cfg.get("unreadable") and not cfg.get("ingress") and token_file:
        management = "remote"
    frag_text = files[0][1] if files else ""
    marker = bool(parsed and parsed[0]["marker"])
    ownership = "plugin" if marker and unit == PLUGIN_UNIT else ("adopted" if unit in adoptions else "external")
    if not unit:
        ownership = "process"
    restart = (eff.get("Restart") or [""])[-1]
    try:
        pid = int(show.get("MainPID") or 0)
    except ValueError:
        pid = 0
    try:
        nrestarts = int(show.get("NRestarts") or 0)
    except ValueError:
        nrestarts = 0
    return {
        "unit": unit, "ownership": ownership, "auth": auth, "management": management,
        "active_state": show.get("ActiveState", ""), "sub_state": show.get("SubState", ""),
        "unit_file_state": show.get("UnitFileState", ""), "load_state": show.get("LoadState", ""),
        "result": show.get("Result", ""), "pid": pid, "nrestarts": nrestarts,
        "started_at": ts_unix(show.get("ExecMainStartTimestamp")) or ts_unix(show.get("ActiveEnterTimestamp")),
        "inactive_since": ts_unix(show.get("InactiveEnterTimestamp")),
        "flags": src["flags"], "binary": src["binary"], "no_autoupdate": src["no_autoupdate"],
        "token_inline": token_inline, "token_unit_env": token_unit_env, "token_file": token_file,
        "env_files": env_files, "config": config, "config_info": cfg, "credentials_file": creds,
        "tunnel_name": src["tunnel_name"], "quick_url": src["url"] if auth == "quick" else "",
        "metrics_flag": src["metrics"] or (cfg or {}).get("metrics", "") or env.get("TUNNEL_METRICS", ""),
        "proc_uid": _proc_uid(sysm, pid) if pid > 0 else -1, "hardened": _is_hardened(eff),
        "restart_policy": restart,
        "fragment": files[0][0] if files else "", "fragment_sha256": sha256_text(frag_text) if files else "",
        "dropins": [{"path": p, "sha256": sha256_text(t), "plugin": bool(pp["dropin_marker"])}
                    for (p, t), pp in zip(files[1:], parsed[1:])],
        "adoption": adoptions.get(unit) if unit in adoptions else None,
    }


def tcp_listeners(sysm):
    """{port: set(uid)} of loopback/any TCP listeners from /proc/net/tcp(6)
    (readable by every user; the uid column says who owns the socket)."""
    out = {}
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in (sysm.read(f, 4 << 20) or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) < 8 or parts[3] != "0A":
                continue
            addr, _, port = parts[1].rpartition(":")
            if addr not in ("0100007F", "00000000", "00000000000000000000000001000000",
                            "00000000000000000000000000000000"):
                continue
            try:
                out.setdefault(int(port, 16), set()).add(int(parts[7]))
            except ValueError:
                continue
    return out


def _attach_metrics(sysm, tunnels, privileged):
    """Each tunnel's metrics endpoint, only from what its unit says: the
    --metrics address, else cloudflared's default ports 20241-20245 - and
    only a listener owned by the tunnel process's own uid (another user
    cannot fake the numbers by squatting a port). Without root the default
    ports go to the tunnels in start order; the helper maps them exactly."""
    listeners = tcp_listeners(sysm)
    claimed = set()

    def owned(port, t):
        return t["proc_uid"] >= 0 and t["proc_uid"] in listeners.get(port, set())

    for t in tunnels:
        t["metrics"] = {"address": "", "source": "", "exposed": False}
        if t["metrics_flag"]:
            t["metrics"]["exposed"] = metrics_exposed(t["metrics_flag"])
        url = metrics_url(t["metrics_flag"])
        if url and t["active_state"] == "active":
            port = int(url.rsplit(":", 1)[1].split("/")[0])
            if owned(port, t):
                t["metrics"].update(address=url.split("//")[1].split("/")[0], source="flag")
                claimed.add(port)
            else:
                t["metrics"]["source"] = "flag (listener not owned by the tunnel - ignored)"
    pid_ports = {}
    if privileged:
        rc, out, _ = sysm.run(["ss", "-ltnpH"], timeout=10)
        for line in out.splitlines() if rc == 0 else []:
            m = re.search(r"\s(127\.0\.0\.1|\[::1\]|\*|0\.0\.0\.0|\[::\]):(\d+)\s.*pid=(\d+)", line)
            if m and "cloudflared" in line:
                pid_ports.setdefault(int(m.group(3)), []).append(int(m.group(2)))
    free = [t for t in tunnels if not t["metrics_flag"] and t["active_state"] == "active" and t["pid"]]
    free.sort(key=lambda t: (t["started_at"] or float("inf"), t["pid"]))
    for t in free:
        ports = [p for p in pid_ports.get(t["pid"], []) if p in DEFAULT_METRICS_PORTS and p not in claimed]
        if ports:
            t["metrics"].update(address="127.0.0.1:%d" % ports[0], source="listening socket")
            claimed.add(ports[0])
    for t in free:
        if t["metrics"]["source"]:
            continue
        for port in DEFAULT_METRICS_PORTS:
            if port in claimed or not owned(port, t):
                continue
            t["metrics"].update(address="127.0.0.1:%d" % port,
                                source="default port" if len(free) == 1 else "default port (start order)")
            claimed.add(port)
            break
    for t in tunnels:
        body = ""
        if t["metrics"]["address"]:
            status, body = sysm.http_get("http://%s/metrics" % t["metrics"]["address"])
            body = body if status == 200 else ""
        t["stats"] = parse_metrics(body)


BACKUP_NAME_RE = re.compile(r"(\.bak|\.old|\.orig|\.save|\.sav|~|\.dpkg-[a-z]+|\.backup|\.copy|-backup|\.swp|"
                            r"\.prev|\.tmp)", re.I)


def _scan_files(sysm, tunnels):
    """Token / credentials files with their modes, and stray copies next to
    them (backups of a token are the same secret). Never reads a secret."""
    referenced = set()
    dirs = {CFD_DIR}
    for t in tunnels:
        for p in [t["token_file"], t["credentials_file"], t["config"]] + list(t["env_files"]):
            if p:
                referenced.add(p)
                # only these directories are ever listed (never one named by a process or a config)
                if os.path.dirname(p) in CONFIG_DIRS:
                    dirs.add(os.path.dirname(p))
    for p in DEFAULT_CONFIGS + (CFD_DIR + "/cert.pem",):
        if sysm.lstat(p):
            referenced.add(p)
    out = []
    for d in sorted(dirs):
        for name in sysm.listdir(d):
            path = d.rstrip("/") + "/" + name
            st = sysm.lstat(path)
            if not st or stat.S_ISDIR(st.st_mode):
                continue
            info = _file_info(sysm, path)
            low = name.lower()
            secretish = (low.startswith("token") or low.endswith(".json") or low.endswith(".pem")
                         or low.endswith(".env") or "token" in low or "cred" in low)
            if path in referenced:
                kind = "referenced"
            elif secretish and (BACKUP_NAME_RE.search(name) or any(
                    name.startswith(os.path.basename(r)) and name != os.path.basename(r) for r in referenced)):
                kind = "stray-backup"
            elif secretish:
                kind = "unreferenced"
            else:
                kind = "other"
            info["kind"] = kind
            info["secret"] = secretish or path in referenced and not path.endswith((".yml", ".yaml"))
            out.append(info)
    return out


# ── adopt plan (the same code previews in the worker and applies as root) ───

def adopt_plan(t, verify_seconds=VERIFY_SECONDS):
    refuse = []
    if t["ownership"] == "plugin":
        refuse.append("This tunnel is already managed by the plugin.")
    elif t["ownership"] == "adopted":
        refuse.append("This tunnel is already adopted.")
    elif t["ownership"] == "process" or not t["unit"]:
        refuse.append("This cloudflared was not started by a systemd unit; only a service can be adopted.")
    if t["auth"] == "quick":
        refuse.append("Quick tunnels are temporary (trycloudflare.com) and cannot be adopted.")
    if t["active_state"] != "active":
        refuse.append("The tunnel is not running; start it first so the adoption can be verified.")
    restart = (t.get("restart_policy") or "").strip()
    needs_dropin = restart in ("", "no")
    unit = t["unit"]
    dropin_path = "/etc/systemd/system/%s.d/%s" % (unit, DROPIN_NAME)
    steps = ["Back up %s%s to %s/adopt-<time>/." % (
        t["fragment"] or unit, " and its %d drop-in(s)" % len(t["dropins"]) if t["dropins"] else "", BACKUP_DIR)]
    if needs_dropin:
        steps.append("Add the drop-in %s (Restart=on-failure, RestartSec=5s), then systemctl daemon-reload. "
                     "The running tunnel is not restarted." % dropin_path)
    else:
        steps.append("No drop-in needed: the unit already has Restart=%s. No unit file is written." % restart)
    steps.append("Record the adoption in %s (unit name and the checksums of its files; no secrets)." % ADOPT_RECORD)
    steps.append("Check that the tunnel is still connected within %d s; otherwise undo the steps above "
                 "(auto-revert)." % verify_seconds)
    unchanged = ["How the tunnel authenticates (%s) and its ExecStart line." % AUTH_LABELS.get(t["auth"], t["auth"]),
                 "The unit file and its existing drop-ins (%s)." % (", ".join(
                     os.path.basename(d["path"]) for d in t["dropins"]) or "none"),
                 "The token and credentials files."]
    after = ["Restart and Update become available for this tunnel (each verified, with a rollback of the "
             "package on a failed update).",
             "The Tunnel down / Tunnel degraded alerts cover it.",
             "Release undoes the adoption at any time (removes the plugin drop-in, if any)."]
    if t["auth"] == "token-cmdline":
        after.append("The token stays on the command line: fix that yourself (use --token-file).")
    basis = json.dumps({"unit": unit, "fragment": t["fragment_sha256"],
                        "dropins": [d["sha256"] for d in t["dropins"]], "dropin": needs_dropin}, sort_keys=True)
    return {"unit": unit, "ok": not refuse, "refuse": refuse, "needs_dropin": needs_dropin,
            "dropin_path": dropin_path if needs_dropin else "", "steps": steps, "unchanged": unchanged,
            "after": after, "plan_hash": hashlib.sha256(basis.encode()).hexdigest()[:32]}


AUTH_LABELS = {
    "token-file": "token file (--token-file)",
    "token-env-file": "token in an EnvironmentFile",
    "token-cmdline": "token on the command line",
    "token-unit-env": "token in the unit file (Environment=)",
    "credentials": "credentials file + config (locally managed)",
    "quick": "quick tunnel (no account)",
    "unknown": "unknown",
}


# ── the privileged side ─────────────────────────────────────────────────────

class Failed(Exception):
    pass


class Helper:
    def __init__(self, sysm=None, verify_seconds=VERIFY_SECONDS, expected=EXPECTED_CONNECTIONS):
        self.sys = sysm or System()
        self.verify_seconds = verify_seconds
        self.expected = expected
        self.job = None
        self._secrets = []

    # job log (shown in the UI; redacted)
    def log(self, msg):
        line = redact(msg, self._secrets)
        if self.job is not None:
            self.job["steps"].append({"t": int(self.sys.now()), "msg": line[:600]})
            self._save_job()

    def _save_job(self):
        if self.job is None:
            return
        try:
            self.sys.makedirs(JOBS_DIR)
            path = "%s/%s.json" % (JOBS_DIR, self.job["id"])
            self.sys.write(path, json.dumps(self.job), 0o640)
            self._job_group(path)
        except OSError:
            pass

    def _job_group(self, path):
        """Job files: root and the plugin's own account (its group) only."""
        acc = self.sys.plugin_account()
        if acc:
            self.sys.chown(path, -1, acc[1])

    def systemctl(self, *args, check=True, timeout=60):
        rc, out, err = self.sys.run(["systemctl"] + list(args), timeout=timeout)
        if check and rc != 0:
            raise Failed("systemctl %s failed: %s" % (" ".join(args), redact(err.strip() or out.strip())[:300]))
        return rc, out

    def find(self, unit):
        det = detect(self.sys, privileged=True)
        for t in det["tunnels"]:
            if t["unit"] == unit:
                return det, t
        return det, None

    # ── verification ──
    def connections(self, unit):
        _det, t = self.find(unit)
        if not t:
            return None, "gone", []
        st = t.get("stats") or {}
        conns = st.get("connections")
        if conns is None and t.get("journal"):
            conns = t["journal"]["connections"]
        return conns, t["active_state"], (st.get("locations") or [])

    def verify(self, unit, since, seconds=None):
        """True once the unit has at least one edge connection; on timeout or a
        failed unit -> raises Failed with the reason from its journal."""
        deadline = self.sys.now() + (seconds or self.verify_seconds)
        state = ""
        next_log = self.sys.now() + 8
        while True:
            conns, state, locs = self.connections(unit)
            if conns and conns > 0:
                self.sys.sleep(3)
                conns2, _s, locs2 = self.connections(unit)
                self.log("Connected: %d edge connection(s)%s." % (
                    max(conns, conns2 or 0), (" (" + ", ".join(locs2 or locs) + ")") if (locs2 or locs) else ""))
                return True
            if state == "failed" or self.sys.now() >= deadline:
                break
            if self.sys.now() >= next_log:
                # a token Cloudflare rejects never connects: stop waiting
                next_log = self.sys.now() + 6
                rc, out, _ = self.sys.run(["journalctl", "-u", unit, "--since", "@%d" % int(since), "-o", "cat",
                                           "--no-pager", "-q"], timeout=20)
                if "error from server side" in (out or "") and REJECTED_RE.search(out or ""):
                    break
            self.sys.sleep(2)
        rc, out, _ = self.sys.run(["journalctl", "-u", unit, "--since", "@%d" % int(since), "-o", "cat",
                                   "--no-pager", "-q"], timeout=20)
        lines = [ln for ln in (out or "").splitlines() if re.search(r"\bERR\b|error|fail", ln, re.I)]
        raise Failed(explain_failure([redact(ln, self._secrets) for ln in lines[-12:]]))

    # ── verbs ──
    def install_package(self, args):
        det = detect(self.sys, privileged=True)
        if det["package"]["installed"]:
            self.log("cloudflared %s is already installed from apt." % det["package"]["version"])
            return {"version": det["package"]["version"]}
        if det["package"]["binary"]:
            raise Failed("cloudflared is already installed at %s (not from apt). Remove it first or keep using it; "
                         "the plugin does not install a second copy." % det["package"]["binary"])
        repo_file = REPO_LIST
        if not det["repo"]:
            self.log("Downloading Cloudflare's package signing key from %s ..." % KEY_URL)
            try:
                data = self.sys.fetch(KEY_URL)
            except Exception as exc:
                raise Failed("Could not download the signing key: %s" % exc) from None
            keyring, fpr = self._pinned_keyring(data)
            self.sys.makedirs("/usr/share/keyrings")
            self.sys.makedirs(os.path.dirname(REPO_LIST))
            self.sys.write(KEYRING, keyring, 0o644)
            self.sys.write(REPO_LIST, REPO_LINE, 0o644)
            self.log("Added %s (signed-by %s, only key %s)." % (REPO_LIST, KEYRING, fpr))
        else:
            repo_file = det["repo"][0]["file"]
            self.log("Cloudflare's apt repository is already configured (%s)." % repo_file)
        self._apt_update(repo_file)
        self.log("Installing cloudflared ...")
        rc, out, err = self.sys.run(["apt-get", "install", "-y", "--no-install-recommends", "cloudflared"],
                                    timeout=600, env={"DEBIAN_FRONTEND": "noninteractive"})
        if rc != 0:
            raise Failed("apt-get install cloudflared failed: %s" % redact((err or out).strip()[-400:]))
        det = detect(self.sys, privileged=True)
        self.log("Installed cloudflared %s." % det["package"]["version"])
        return {"version": det["package"]["version"]}

    def _gpg(self, home, *args):
        return self.sys.run(["gpg", "--homedir", home, "--batch", "--no-tty", "--quiet"] + list(args), timeout=30)

    def _pinned_keyring(self, data):
        """The downloaded key file -> (keyring with ONLY the pinned key, fpr).
        Refused unless the download holds exactly one public key, its
        fingerprint is pinned, and no secret key; the keyring apt gets is
        `gpg --export <fpr>` from a temporary keyring, never the download."""
        with tempfile.TemporaryDirectory(prefix="cfd-key-") as tmp:
            os.chmod(tmp, 0o700)
            path = os.path.join(tmp, "download")
            with open(path, "wb") as f:
                f.write(data)
            rc, out, _ = self._gpg(tmp, "--show-keys", "--with-colons", path)
            recs = [ln.split(":") for ln in (out or "").splitlines()]
            pubs = [r for r in recs if r[0] == "pub"]
            fprs = []
            for i, r in enumerate(recs):
                if r[0] == "pub":
                    nxt = [x for x in recs[i + 1:] if x[0] in ("fpr", "pub")]
                    if nxt and nxt[0][0] == "fpr":
                        fprs.append(nxt[0][9])
            if rc != 0 or any(r[0] in ("sec", "ssb") for r in recs):
                raise Failed("The downloaded key file could not be read as public keys; nothing was installed.")
            if len(pubs) != 1 or len(fprs) != 1 or fprs[0] not in KEY_FPRS:
                raise Failed("The downloaded key file holds %d key(s) (%s) instead of exactly Cloudflare's pinned key "
                             "%s; nothing was installed. Check https://pkg.cloudflare.com/ and update the plugin."
                             % (len(pubs), ", ".join(fprs) or "none", KEY_FPRS[0]))
            fpr = fprs[0]
            rc, _o, err = self._gpg(tmp, "--import", path)
            if rc != 0:
                raise Failed("gpg could not import the key: %s" % redact(err.strip())[-200:])
            out_path = os.path.join(tmp, "export.gpg")
            rc, _o, err = self._gpg(tmp, "--output", out_path, "--export", fpr)
            exported = open(out_path, "rb").read() if rc == 0 and os.path.isfile(out_path) else b""
            rc2, out2, _ = self._gpg(tmp, "--show-keys", "--with-colons", out_path) if exported else (1, "", "")
            pubs2 = [ln.split(":")[0] for ln in (out2 or "").splitlines() if ln.startswith(("pub:", "sec:"))]
            fprs2 = [ln.split(":")[9] for ln in (out2 or "").splitlines() if ln.startswith("fpr:")]
            if rc2 != 0 or pubs2 != ["pub"] or not fprs2 or fprs2[0] != fpr:
                raise Failed("Exporting the pinned key failed; nothing was installed.")
        return exported, fpr

    def _apt_update(self, repo_file=REPO_LIST):
        self.log("Refreshing the cloudflared package list ...")
        rc, out, err = self.sys.run(["apt-get", "update", "-o", "Dir::Etc::sourcelist=" + repo_file,
                                     "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0"],
                                    timeout=180, env={"DEBIAN_FRONTEND": "noninteractive"})
        if rc != 0:
            raise Failed("apt-get update (cloudflared repository) failed: %s" % redact((err or out).strip()[-300:]))

    def _token_flag_supported(self, binary):
        rc, out, err = self.sys.run([binary, "tunnel", "run", "--help"], timeout=15)
        return "--token-file" in (out + err)

    def _free_metrics_port(self):
        rc, out, _ = self.sys.run(["ss", "-ltnH"], timeout=10)
        used = set(int(p) for p in re.findall(r":(\d+)\s", out or ""))
        for port in DEFAULT_METRICS_PORTS:
            if port not in used:
                return port
        raise Failed("Ports 20241-20245 are all in use; free one for the metrics endpoint.")

    def unit_text(self, binary, metrics_port, token_file_flag):
        """The plugin's cloudflared.service: not root (DynamicUser), the token
        handed over by systemd (LoadCredential: the file stays root 0600),
        a read-only, sandboxed system. Older cloudflared without --token-file:
        the token goes into its environment through sh (never on a command line)."""
        base = "%s --no-autoupdate tunnel --metrics 127.0.0.1:%d run" % (binary, metrics_port)
        if token_file_flag:
            execstart = base + " --token-file %d/token"
        else:
            execstart = "/bin/sh -c 'TUNNEL_TOKEN=$$(cat %%d/token) exec %s'" % base
        return ("%s\n# Written by the TuxWall Cloudflare Tunnel plugin. Remove the tunnel on the plugin's Setup tab;\n"
                "# delete the marker line above to take it over by hand (it then shows as managed outside).\n"
                "[Unit]\nDescription=Cloudflare Tunnel (TuxWall)\nAfter=network-online.target\n"
                "Wants=network-online.target\n\n[Service]\nType=notify\nTimeoutStartSec=0\n"
                "DynamicUser=yes\nLoadCredential=token:%s\nExecStart=%s\n"
                "Restart=on-failure\nRestartSec=5s\n%s\n[Install]\nWantedBy=multi-user.target\n"
                % (UNIT_MARKER, TOKEN_FILE, execstart, HARDENING))

    def _cfd_dir_ok(self):
        """/etc/cloudflared must be a real directory only root can write."""
        st = self.sys.lstat(CFD_DIR)
        if st is None:
            self.sys.makedirs(CFD_DIR)
            st = self.sys.lstat(CFD_DIR)
        if not st or not stat.S_ISDIR(st.st_mode) or not self.sys.trusted(st):
            raise Failed("%s is not a directory that only root can write; fix that first (chown root:root, "
                         "chmod 755) - nothing was written." % CFD_DIR)

    def _write_token(self, token, path=TOKEN_FILE):
        self._cfd_dir_ok()
        if path.endswith(".env"):
            self.sys.write(path, "TUNNEL_TOKEN=%s\n" % token, 0o600)
        else:
            self.sys.write(path, token + "\n", 0o600)
        return path

    def create_service(self, args):
        token, why = validate_token(args.get("token"))
        if not token:
            raise Failed(why)
        self._secrets.append(token)
        det = detect(self.sys, privileged=True)
        mine = [t for t in det["tunnels"] if t["ownership"] == "plugin"]
        others = [t for t in det["tunnels"] if t["ownership"] != "plugin"]
        if others:
            raise Failed("An existing tunnel (managed outside the plugin) is set up as %s; the plugin does not add "
                         "a second one." % (others[0]["unit"] or "a cloudflared process"))
        if mine:
            return self.set_token(args)
        frag_exists = any(self.sys.lstat(d + "/" + PLUGIN_UNIT) for d in UNIT_DIRS)
        if frag_exists:
            raise Failed("%s exists but was not written by the plugin; it is left alone." % PLUGIN_UNIT)
        binary = det["package"]["binary"]
        if not binary:
            raise Failed("cloudflared is not installed: run step 1 (Install cloudflared) first.")
        token_file_flag = self._token_flag_supported(binary)
        port = self._free_metrics_port()
        where = self._write_token(token)
        self.log("Stored the token in %s (root, 0600); systemd hands it to cloudflared (LoadCredential)%s." % (
            where, "" if token_file_flag else "; this cloudflared has no --token-file, so it reaches it through "
            "its environment"))
        self.sys.write("/etc/systemd/system/" + PLUGIN_UNIT, self.unit_text(binary, port, token_file_flag), 0o644)
        self.log("Wrote /etc/systemd/system/%s (own dynamic user, sandboxed; metrics on 127.0.0.1:%d)."
                 % (PLUGIN_UNIT, port))
        self.systemctl("daemon-reload")
        since = self.sys.now()
        self.systemctl("enable", PLUGIN_UNIT)
        self.systemctl("start", "--no-block", PLUGIN_UNIT)
        self.log("Started %s; waiting up to %d s for a connection to Cloudflare ..." % (PLUGIN_UNIT,
                                                                                       self.verify_seconds))
        try:
            self.verify(PLUGIN_UNIT, since)
        except Failed as exc:
            self.systemctl("disable", "--now", PLUGIN_UNIT, check=False)
            self.log("Stopped and disabled %s. The token stays in %s (root 0600): paste a corrected token to "
                     "retry, or use Remove." % (PLUGIN_UNIT, where))
            raise Failed(str(exc))
        return {"unit": PLUGIN_UNIT}

    def set_token(self, args):
        token, why = validate_token(args.get("token"))
        if not token:
            raise Failed(why)
        self._secrets.append(token)
        _det, t = self.find(PLUGIN_UNIT)
        if not t or t["ownership"] != "plugin":
            raise Failed("Only a tunnel the plugin created can get a new token here.")
        path = t["token_file"] or (t["env_files"][0] if t["env_files"] else TOKEN_FILE)
        was_running = t["active_state"] == "active"
        old = self.sys.read_bytes(path, 16384)
        if old:
            self._secrets.append(old.decode("utf-8", "replace").strip().replace("TUNNEL_TOKEN=", ""))
        self._write_token(token, path)
        self.log("Stored the new token in %s (root 0600)." % path)
        since = self.sys.now()
        self.systemctl("enable", PLUGIN_UNIT)
        self.systemctl("restart", "--no-block", PLUGIN_UNIT)
        try:
            self.verify(PLUGIN_UNIT, since)
        except Failed as exc:
            if old:
                self.sys.write(path, old, 0o600)
                self.log("Put the previous token back.")
            if old and was_running:
                self.systemctl("restart", "--no-block", PLUGIN_UNIT, check=False)
                self.log("Restarted the tunnel with the previous token.")
            else:
                self.systemctl("disable", "--now", PLUGIN_UNIT, check=False)
                self.log("Stopped and disabled %s." % PLUGIN_UNIT)
            raise Failed(str(exc))
        return {"unit": PLUGIN_UNIT}

    def _managed(self, unit):
        det, t = self.find(unit)
        if not t:
            raise Failed("No cloudflared tunnel runs as %s." % unit)
        if t["ownership"] not in ("plugin", "adopted"):
            raise Failed("%s is an existing tunnel managed outside the plugin. Adopt it first." % unit)
        return det, t

    def restart(self, args):
        unit = str(args.get("unit") or "")
        self._managed(unit)
        since = self.sys.now()
        self.systemctl("restart", "--no-block", unit)
        self.log("Restarting %s ..." % unit)
        self.verify(unit, since)
        return {"unit": unit}

    def update(self, args):
        det = detect(self.sys, privileged=True)
        if not det["package"]["installed"]:
            raise Failed("cloudflared is not installed from apt; the plugin only updates the apt package.")
        outside = [t for t in det["tunnels"] if t["ownership"] in ("external", "process")]
        if outside:
            raise Failed("cloudflared also runs a tunnel managed outside the plugin (%s). Updating the package "
                         "would change it too: adopt it first, or update it yourself."
                         % (outside[0]["unit"] or "pid %d" % outside[0]["pid"]))
        old = det["package"]["version"]
        self._apt_update()
        rc, out, _ = self.sys.run(["apt-cache", "policy", "cloudflared"], timeout=15)
        cand = parse_apt_policy(out)["candidate"]
        if not cand or version_tuple(cand) <= version_tuple(old):
            self.log("cloudflared %s is the latest version." % old)
            return {"version": old, "updated": False}
        kept_deb = self._keep_deb(old)
        self.log("Updating cloudflared %s -> %s ..." % (old, cand))
        rc, out, err = self.sys.run(["apt-get", "install", "-y", "--only-upgrade", "cloudflared"], timeout=600,
                                    env={"DEBIAN_FRONTEND": "noninteractive"})
        if rc != 0:
            raise Failed("apt-get failed: %s" % redact((err or out).strip()[-400:]))
        managed = [t["unit"] for t in det["tunnels"] if t["ownership"] in ("plugin", "adopted")]
        try:
            for unit in managed:
                since = self.sys.now()
                self.systemctl("restart", "--no-block", unit)
                self.verify(unit, since)
        except Failed as exc:
            self.log("The tunnel did not reconnect on %s: going back to %s ..." % (cand, old))
            target = kept_deb or "cloudflared=" + old
            rc, out, err = self.sys.run(["apt-get", "install", "-y", "--allow-downgrades", target], timeout=600,
                                        env={"DEBIAN_FRONTEND": "noninteractive"})
            if rc != 0:
                raise Failed("%s ROLLBACK FAILED: apt-get could not reinstall cloudflared %s (%s); cloudflared %s "
                             "stays installed." % (exc, old, redact((err or out).strip()[-200:]), cand)) from None
            try:
                for unit in managed:
                    since = self.sys.now()
                    self.systemctl("restart", "--no-block", unit)
                    self.verify(unit, since)
            except Failed as exc2:
                raise Failed("%s Rolled back to cloudflared %s, but the tunnel did not reconnect either: %s"
                             % (exc, old, exc2)) from None
            raise Failed("%s Rolled back to cloudflared %s; the tunnel is connected again." % (exc, old)) from None
        return {"version": cand, "updated": True}

    def _keep_deb(self, version):
        """Copy the installed version's .deb (apt's cache) aside for a rollback
        that does not depend on the repository still offering it."""
        for name in self.sys.listdir("/var/cache/apt/archives"):
            if name.startswith("cloudflared_%s_" % version.replace(":", "%3a")) and name.endswith(".deb"):
                data = self.sys.read_bytes("/var/cache/apt/archives/" + name, 200 << 20)
                if data:
                    self.sys.makedirs(BACKUP_DIR, 0o700)
                    dst = "%s/%s" % (BACKUP_DIR, name)
                    self.sys.write(dst, data, 0o600)
                    self.log("Kept %s for a rollback." % dst)
                    return self.sys.p(dst)
        return ""

    def adopt(self, args):
        unit = str(args.get("unit") or "")
        _det, t = self.find(unit)
        if not t:
            raise Failed("No cloudflared tunnel runs as %s." % unit)
        plan = adopt_plan(t, self.verify_seconds)
        if not plan["ok"]:
            raise Failed(" ".join(plan["refuse"]))
        if not hmac.compare_digest(str(args.get("plan_hash") or ""), plan["plan_hash"]):
            raise Failed("The unit changed since the preview; open the preview again.")
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(self.sys.now()))
        bdir = "%s/adopt-%s" % (BACKUP_DIR, stamp)
        self.sys.makedirs(bdir, 0o700)
        for path in [t["fragment"]] + [d["path"] for d in t["dropins"]]:
            data = self.sys.read_bytes(path)
            if data is not None:
                self.sys.write("%s/%s" % (bdir, path.strip("/").replace("/", "_")), data, 0o600)
        self.log("Backed up the unit files to %s." % bdir)
        if plan["needs_dropin"]:
            self.sys.makedirs(os.path.dirname(plan["dropin_path"]))
            self.sys.write(plan["dropin_path"], "%s\n[Service]\nRestart=on-failure\nRestartSec=5s\n" % DROPIN_MARKER,
                           0o644)
            self.systemctl("daemon-reload")
            self.log("Added %s and reloaded systemd (the tunnel keeps running)." % plan["dropin_path"])
        try:
            self.verify(unit, self.sys.now())
        except Failed as exc:
            self._undo_adopt(unit, plan["dropin_path"])
            raise Failed("%s The adoption was undone." % exc) from None
        # recorded only once the tunnel is verified (a job killed during the
        # check leaves at most the harmless Restart= drop-in, never a record)
        record = load_adoptions(self.sys)
        record[unit] = {"adopted_at": int(self.sys.now()), "dropin": plan["dropin_path"], "backup": bdir,
                        "fragment_sha256": t["fragment_sha256"]}
        self._save_adoptions(record)
        self.log("Adopted %s." % unit)
        return {"unit": unit, "backup": bdir, "dropin": plan["dropin_path"]}

    def _save_adoptions(self, record):
        self.sys.makedirs(RECORD_DIR)
        self.sys.write(ADOPT_RECORD, json.dumps({"units": record}, indent=2) + "\n", 0o644)

    def _undo_adopt(self, unit, dropin):
        if dropin:
            text = self.sys.read(dropin) or ""
            if DROPIN_MARKER in text:
                self.sys.unlink(dropin)
                self.systemctl("daemon-reload", check=False)
                self.log("Removed %s." % dropin)
        record = load_adoptions(self.sys)
        record.pop(unit, None)
        self._save_adoptions(record)

    def release(self, args):
        unit = str(args.get("unit") or "")
        record = load_adoptions(self.sys)
        if unit not in record:
            raise Failed("%s is not adopted." % unit)
        self._undo_adopt(unit, record[unit].get("dropin") or "")
        self.log("Released %s: it is managed outside the plugin again." % unit)
        return {"unit": unit}

    def uninstall(self, args):
        det, t = self.find(PLUGIN_UNIT)
        if not t or t["ownership"] != "plugin":
            frag = "/etc/systemd/system/" + PLUGIN_UNIT
            if not (parse_unit_text(self.sys.read(frag) or "")["marker"]):
                raise Failed("There is no tunnel created by the plugin to remove. Tunnels managed outside the "
                             "plugin are never removed here.")
            t = {"token_file": TOKEN_FILE, "env_files": []}
        self.systemctl("disable", "--now", PLUGIN_UNIT, check=False)
        self.log("Stopped and disabled %s." % PLUGIN_UNIT)
        self.sys.unlink("/etc/systemd/system/" + PLUGIN_UNIT)
        self.systemctl("daemon-reload", check=False)
        self.log("Removed /etc/systemd/system/%s." % PLUGIN_UNIT)
        token_paths = [p for p in [t.get("token_file")] + list(t.get("env_files") or []) if p]
        if args.get("remove_token"):
            for p in token_paths:
                if self.sys.shred(p):
                    self.log("Deleted %s." % p)
        else:
            self.log("Kept %s (root 0600)." % (", ".join(token_paths) or TOKEN_FILE))
        if args.get("remove_package"):
            others = [x for x in det["tunnels"] if x["unit"] != PLUGIN_UNIT]
            if others:
                self.log("Kept the cloudflared package: another tunnel uses it.")
            else:
                rc, out, err = self.sys.run(["apt-get", "remove", "-y", "cloudflared"], timeout=300,
                                            env={"DEBIAN_FRONTEND": "noninteractive"})
                self.log("Removed the cloudflared package." if rc == 0 else
                         "apt-get remove failed: %s" % redact((err or out).strip()[-300:]))
        return {"removed": PLUGIN_UNIT}

    VERBS = {"install-package": "install_package", "create-service": "create_service", "set-token": "set_token",
             "restart": "restart", "update": "update", "adopt": "adopt", "release": "release",
             "uninstall": "uninstall"}

    # ── jobs ──
    def start_job(self, verb, args):
        self.sys.makedirs(RUN_DIR)
        self.sys.makedirs(JOBS_DIR)
        now = self.sys.now()
        for f in self.sys.listdir(JOBS_DIR):
            st = self.sys.lstat(JOBS_DIR + "/" + f)
            if f.endswith(".req") and st and now - st.st_mtime > 600:
                self.sys.shred(JOBS_DIR + "/" + f)          # a request whose job never ran (holds a token)
                continue
            if f.endswith(".json"):
                try:
                    j = json.loads(self.sys.read(JOBS_DIR + "/" + f) or "{}")
                except ValueError:
                    continue
                if j.get("state") in ("queued", "running") and now - j.get("started", 0) < 900:
                    raise Failed("Another tunnel action is still running.")
                if now - j.get("started", 0) > 86400:
                    self.sys.unlink(JOBS_DIR + "/" + f)
        jid = "%d-%s" % (int(now), secrets.token_hex(4))
        self.sys.write("%s/%s.req" % (JOBS_DIR, jid), json.dumps({"verb": verb, "args": args}), 0o600)
        job = {"id": jid, "verb": verb, "state": "queued", "started": int(now), "steps": [], "result": None,
               "error": ""}
        self.sys.write("%s/%s.json" % (JOBS_DIR, jid), json.dumps(job), 0o640)
        self._job_group("%s/%s.json" % (JOBS_DIR, jid))
        rc, out, err = self.sys.run(["systemd-run", "--unit", JOB_UNIT_PREFIX + jid, "--collect", "--quiet",
                                     "--no-block", "--property=TimeoutStopSec=30", "--property=RuntimeMaxSec=1800",
                                     "--property=MemoryMax=512M", "/usr/bin/python3", "-I",
                                     HELPER_PATH, "run-job", jid], timeout=20)
        if rc != 0:
            self.sys.unlink("%s/%s.req" % (JOBS_DIR, jid))
            raise Failed("Could not start the job: %s" % redact(err.strip())[:300])
        return jid

    def run_job(self, jid):
        if not re.fullmatch(r"\d+-[0-9a-f]{8}", jid or ""):
            raise Failed("bad job id")
        req_path = "%s/%s.req" % (JOBS_DIR, jid)
        try:
            req = json.loads(self.sys.read(req_path) or "{}")
        finally:
            self.sys.unlink(req_path)
        try:
            self.job = json.loads(self.sys.read("%s/%s.json" % (JOBS_DIR, jid)) or "{}")
        except ValueError:
            self.job = {}
        self.job.update(id=jid, state="running")
        self.job.setdefault("steps", [])
        self._save_job()
        lock = os.open(self.sys.p(RUN_DIR + "/job.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            fn = getattr(self, self.VERBS[req.get("verb")])
            args = req.get("args") or {}
            try:
                self.verify_seconds = max(15, min(300, int(args.get("verify_seconds") or self.verify_seconds)))
            except (TypeError, ValueError):
                pass
            result = fn(args)
            self.job.update(state="ok", result=result, finished=int(self.sys.now()))
        except Failed as exc:
            self.job.update(state="failed", error=redact(str(exc), self._secrets)[:800],
                            finished=int(self.sys.now()))
        except Exception as exc:
            self.job.update(state="failed", error=redact("Unexpected error: %r" % exc, self._secrets)[:800],
                            finished=int(self.sys.now()))
        finally:
            os.close(lock)
            self._save_job()
        return self.job

    # ── one socket request ──
    def peer_allowed(self, uid):
        """Only root and the cloudflared plugin's own worker account
        (twp-cloudflared, resolved now) may talk to the helper."""
        if uid == 0:
            return True
        acc = self.sys.plugin_account()
        return bool(acc) and uid == acc[0]

    def handle(self, req, key, peer_uid=None):
        if peer_uid is not None and not self.peer_allowed(peer_uid):
            return {"ok": False, "error": "connection refused: not the cloudflared plugin's account", "auth": False}
        if not isinstance(req, dict):
            return {"ok": False, "error": "bad request"}
        try:
            good = bool(key) and hmac.compare_digest(str(req.get("auth") or "").encode("utf-8"), key.encode("utf-8"))
        except (TypeError, ValueError, UnicodeError):
            good = False
        if not good:
            return {"ok": False, "error": "helper key mismatch: run setup-helper.sh again", "auth": False}
        verb = str(req.get("verb") or "")
        args = req.get("args") if isinstance(req.get("args"), dict) else {}
        try:
            if verb == "ping":
                return {"ok": True, "version": HELPER_VERSION}
            if verb == "status":
                return {"ok": True, "version": HELPER_VERSION, "status": status_view(self.sys)}
            if verb == "job":
                jid = str(args.get("id") or "")
                if not re.fullmatch(r"\d+-[0-9a-f]{8}", jid):
                    return {"ok": False, "error": "bad job id"}
                try:
                    return {"ok": True, "job": json.loads(self.sys.read("%s/%s.json" % (JOBS_DIR, jid)) or "")}
                except ValueError:
                    return {"ok": False, "error": "no such job"}
            if verb in self.VERBS:
                if verb in ("create-service", "set-token"):
                    tok, why = validate_token(args.get("token"))
                    if not tok:
                        return {"ok": False, "error": why}
                if verb == "adopt":
                    _d, t = self.find(str(args.get("unit") or ""))
                    if not t:
                        return {"ok": False, "error": "No cloudflared tunnel runs as that unit."}
                    plan = adopt_plan(t, self.verify_seconds)
                    if not plan["ok"]:
                        return {"ok": False, "error": " ".join(plan["refuse"])}
                    if not hmac.compare_digest(str(args.get("plan_hash") or ""), plan["plan_hash"]):
                        return {"ok": False, "error": "The unit changed since the preview; open the preview again."}
                return {"ok": True, "job": self.start_job(verb, args)}
            return {"ok": False, "error": "unknown verb"}
        except Failed as exc:
            return {"ok": False, "error": redact(str(exc))}


def status_view(sysm):
    """What `status` prints: detection without file contents or secrets."""
    return detect(sysm, privileged=True)


def serve(fd=0):
    """One socket connection (systemd Accept=yes: the socket is fd 0/1).
    The peer is checked (SO_PEERCRED) before anything is read; the request
    line must arrive within 5 s."""
    h = Helper()
    sock = socket.socket(fileno=os.dup(fd))
    try:
        cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        peer_pid, peer_uid, _gid = struct.unpack("3i", cred)
    except OSError:
        peer_pid, peer_uid = 0, -1
    req = None
    out = None
    if not h.peer_allowed(peer_uid):
        out = h.handle(None, "", peer_uid=peer_uid)
    else:
        sock.settimeout(5)
        buf = b""
        try:
            while b"\n" not in buf and len(buf) < 65536:
                chunk = sock.recv(65536 - len(buf))
                if not chunk:
                    break
                buf += chunk
            req = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
        except (OSError, ValueError, UnicodeError):
            req = None
        out = h.handle(req, read_key(h.sys), peer_uid=peer_uid)
    try:
        sock.settimeout(10)
        sock.sendall(json.dumps(out).encode() + b"\n")
    except OSError:
        pass
    finally:
        sock.close()
    verb = req.get("verb") if isinstance(req, dict) else None
    if not out.get("ok") and out.get("auth") is False:
        print("refused peer uid %d pid %d: %s" % (peer_uid, peer_pid, out.get("error")), file=sys.stderr)
    elif verb not in (None, "ping", "status", "job"):
        print("request %s: %s" % (verb, "ok" if out.get("ok") else redact(out.get("error", ""))[:200]),
              file=sys.stderr)
    return 0


def read_key(sysm):
    data = sysm.read(KEY_FILE, 4096)
    return (data or "").strip()


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    cmd = argv[1]
    if cmd == "version":
        print(HELPER_VERSION)
        return 0
    if os.geteuid() != 0:
        print("tuxwall-cloudflared-helper: run as root", file=sys.stderr)
        return 1
    os.umask(0o022)
    if cmd == "status" and len(argv) == 2:
        print(json.dumps(status_view(System()), indent=2, sort_keys=True))
        return 0
    if cmd == "serve" and len(argv) == 2:
        return serve()
    if cmd == "run-job" and len(argv) == 3:
        job = Helper().run_job(argv[2])
        print("job %s %s: %s" % (job.get("id"), job.get("verb"), job.get("state")), file=sys.stderr)
        return 0 if job.get("state") == "ok" else 1
    print("tuxwall-cloudflared-helper: unknown command", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
