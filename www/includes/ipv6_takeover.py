"""IPv6 "Take over" wizard (3.5.3): move a hand-made prefix-delegation setup
to TuxWall's own (ipv6_pd: networkd drop-ins, radvd "prefix ::/64", the
tuxwall-ipv6-pd helper). Owner-initiated only (Interfaces page, admin); the
package, the helper and the AI assistant never run it.

Recognised (anything else present = refused, nothing changed):
- the sync-ipv6-pd helper: sync-ipv6-pd.timer / .service are disabled and
  stopped; the script stays on disk, unchanged;
- drop-ins in /etc/systemd/network/10-netplan-<dev>.network.d/ (not
  TuxWall's): on the WAN DHCPPrefixDelegation=, the [DHCPPrefixDelegation]
  section, PrefixDelegationHint= / UseDelegatedPrefix=; on a LAN/OPT/VLAN
  a static global Address= / [Address] and its [Route] (Destination +
  Metric) inside the delegated prefix, DHCPPrefixDelegation= and
  [DHCPPrefixDelegation]. Only those lines go; a drop-in left with nothing
  but [Match] is moved aside (kept in the backup);
- an explicit global "prefix <delegated /64>" in TuxWall's radvd config ->
  "prefix ::/64" with the ULA in autoignoreprefixes (as ipv6_pd writes it);
- Unbound access-control / interface lines for the delegated prefix (any
  non-TuxWall file in unbound.conf.d) -> TuxWall's include, which the helper
  keeps in step.
Refused: another DHCPv6 client running (dhcpcd, odhcp6c, wide-dhcpv6),
lines/sections it cannot parse or does not know in such a file, full
.network files, netplan static global addresses, global addresses or radvd
prefixes on interfaces TuxWall does not manage or outside the delegation,
radvd still on /etc/radvd.conf, the helper called from cron/dispatcher/
another unit, no delegated prefix right now.

Apply: unit states recorded, the sync timer stopped, a full backup of every
touched file (+ the script and units, read only) in
/var/lib/tuxwall/ipv6-takeover/<id>/, files written, radvd/unbound checked,
then networkctl reload (networkd reconfigures the WAN and the networks whose
files changed, DHCPv4 lease kept), radvd restart, unbound reload,
tuxwall-ipv6-pd.timer on; a route on the WAN into the delegated prefix left
over from the hand-made setup is removed. A health check (delegated prefix, <prefix>
::1/64 on the networks, radvd, IPv6 default route, internet over IPv6, IPv4
+ LAN + DNS as before) must pass, then the admin confirms within 60 s
(assign_apply's confirm window); otherwise everything is restored from the
backup (files byte-identical, unit states) and the restore is verified.
"Undo take-over" restores the same backup later.

root= prefixes every path (tests); Env replaces systemctl / networkctl /
ip / ping / DNS for tests.

CLI (root, e.g. when the dashboard is unreachable):
  python3 /var/www/html/includes/ipv6_takeover.py status | preview | undo | restore <backup dir>
"""
import copy
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.dont_write_bytecode = True
if os.path.dirname(os.path.abspath(__file__)) not in sys.path:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ipv6_pd as V  # noqa: E402
import wan as _wan  # noqa: E402  the WAN parsing rules (3.6.0 step 3a-2)

BASE = "/var/lib/tuxwall/ipv6-takeover"
STATE = V.TAKEOVER_STATE
HISTORY = "/var/lib/tuxwall/assign-history.jsonl"   # the interface applies' audit log
SYSTEMD_DIR = "/etc/systemd/system"
UNIT_DIRS = (SYSTEMD_DIR, "/lib/systemd/system", "/usr/lib/systemd/system")
SYNC_TIMER, SYNC_SERVICE = "sync-ipv6-pd.timer", "sync-ipv6-pd.service"
SYNC_SCRIPTS = ("/usr/local/sbin/sync-ipv6-pd.sh", "/usr/local/bin/sync-ipv6-pd.sh")
CALLERS = ("/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/var/spool/cron/crontabs",
           "/etc/networkd-dispatcher", "/usr/lib/networkd-dispatcher", "/etc/NetworkManager/dispatcher.d",
           "/etc/rc.local", "/etc/dhcp/dhclient-exit-hooks.d")
HINTS = (("60", 60), ("56", 56), ("keep", 0))
HINT_LABEL = {"60": "/60", "56": "/56", "keep": "keep current size (no hint)"}
DEFAULT_HINT = "60"
HEALTH_WAIT = 60
SETTLE_S = 3          # health check: the same prefix/addresses twice this far apart
SETTLE_POLLS = 3      # and not before this many polls (~6 s after the reload)
DNS_TRIES = 8         # DNS from the global prefix: tries, 1 s apart
CONFIRM_S = 60
PING6 = ("2606:4700:4700::1111", "2001:4860:4860::8888")
PING4 = ("1.1.1.1", "8.8.8.8")
SUPPORTED = ("Supported (taken over): the sync-ipv6-pd helper (script + .service + .timer, as on the old tuxwall.org "
             "configs page); drop-ins in /etc/systemd/network/10-netplan-<device>.network.d/ with DHCPPrefixDelegation, "
             "[DHCPPrefixDelegation], PrefixDelegationHint or a static global Address / [Route] of the delegated prefix; "
             "an explicit global prefix in radvd (in /etc/tuxwall/radvd.conf, or in /etc/radvd.conf, which then moves to "
             "TuxWall's file); global access-control / interface lines in Unbound (router-dns.conf, dynamic-acl.conf). "
             "Refused, with the file, line and fix: another DHCPv6 client (dhcpcd, wide-dhcpv6, odhcp6c) running or "
             "enabled; a global address in netplan or a full .network file; global addresses or radvd prefixes on "
             "interfaces TuxWall does not manage or outside the delegation; lines it does not know in those files; the "
             "helper run from cron or another unit; no delegated prefix right now.")
_PD_SECTION_KEYS = {"Announce", "Assign", "SubnetId", "Token", "UplinkInterface", "ManageTemporaryAddress",
                    "RouteMetric", "UnassignedSubnetPolicy"}
_SEC = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_KV = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$")
_DROPIN_DIR = re.compile(r"^10-netplan-(.+)\.network\.d$")

_lock = threading.Lock()
_job = {}          # the running / last take-over (UI progress)


# ---------------------------------------------------------------- environment

def _default_run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()
    except FileNotFoundError:
        return 127, "%s is not installed" % cmd[0]
    except Exception as exc:
        return 1, str(exc)


class Env(object):
    """Everything that reads or changes the live system (tests replace it)."""

    def __init__(self, root="", runner=None, live=None):
        self.root = root or ""
        self.runner = runner or _default_run
        self.live = live

    def p(self, path):
        return self.root + path

    def run(self, cmd):
        return self.runner(cmd)

    def delegated(self, wan):
        if self.live is not None and "delegated" in self.live:
            return self.live["delegated"]
        return V.read_delegated(wan) if not self.root else []

    def addrs(self):
        if self.live is not None and "addrs" in self.live:
            return self.live["addrs"]
        return V.read_addrs() if not self.root else {}

    def procs(self):
        if self.live is not None and "procs" in self.live:
            return self.live["procs"]
        if self.root:
            return []
        out = []
        try:
            for pid in os.listdir("/proc"):
                if pid.isdigit():
                    c = (V._read("/proc/%s/comm" % pid) or "").strip()
                    if c:
                        out.append(c)
        except OSError:
            pass
        return out

    def unit(self, name):
        """{"enabled": is-enabled, "active": is-active} of a unit."""
        _rc, en = self.run(["systemctl", "is-enabled", name])
        _rc, ac = self.run(["systemctl", "is-active", name])
        en = (en or "").strip().splitlines()[-1:] or [""]
        ac = (ac or "").strip().splitlines()[-1:] or [""]
        return {"enabled": en[0] or "not-found", "active": ac[0] or "unknown"}

    def sleep(self, s):
        time.sleep(s)

    def ping(self, target, family=6, src=None):
        cmd = ["ping", "-%d" % family, "-c", "1", "-W", "2", "-n", "-q"]
        if src:
            cmd += ["-I", src]
        return self.run(cmd + [target])[0] == 0

    def dns(self, server, src=None):
        return dns_ask(server, src)

    def text(self, cmd):
        rc, out = self.run(cmd)
        return out if rc == 0 else ""


def dns_ask(server, src=None, timeout=2.0):
    """rcode of a "localhost. A" query (0 = answered, 5 = refused), None = no reply."""
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    tid = int.from_bytes(os.urandom(2), "big")
    q = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + b"\x09localhost\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(fam, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        if src:
            s.bind((src, 0))
        s.sendto(q, (server, 53))
        data = s.recv(512)
        if len(data) < 4 or struct.unpack(">H", data[:2])[0] != tid:
            return None
        return data[3] & 0x0F
    except OSError:
        return None
    finally:
        s.close()


# ---------------------------------------------------------------- small helpers

def _sha(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            h.update(f.read())
    except OSError:
        return None
    return h.hexdigest()


def _within(value, nets):
    try:
        n = ipaddress.ip_network(str(value).split()[0], strict=False)
    except ValueError:
        return False
    return n.version == 6 and any(n.subnet_of(d) for d in nets if d.version == 6)


def _write(path, text, like=None):
    """Atomic write; keeps mode/owner of `like` (the file it replaces)."""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    st = None
    try:
        st = os.stat(like or path)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=".tuxwall-takeover.", dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, (st.st_mode & 0o7777) if st else 0o644)
        if st:
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except OSError:
                pass
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _audit(root, entry):
    entry = dict(entry, at=time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    path = (root or "") + HISTORY
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
    except OSError:
        pass


def read_state(root=""):
    d = V._read_json((root or "") + STATE)
    return d if isinstance(d, dict) else {}


def _save_state(root, st):
    _write((root or "") + STATE, json.dumps(st, indent=1, sort_keys=True) + "\n")


def _lines(text):
    return [l.rstrip("\n") for l in text if l.strip()]


# ---------------------------------------------------------------- networkd drop-ins

def _parse_kv(raw):
    s = raw.strip()
    if not s or s[0] in "#;":
        return None
    m = _KV.match(raw)
    return (m.group(1), m.group(2)) if m else "bad"


class Problem(str):
    """A problem text that remembers the offending lines (for line numbers)."""
    def __new__(cls, text, lines=()):
        o = str.__new__(cls, text)
        o.lines = list(lines)
        return o


def _locate(text, snippets):
    """[(line number, line)] of the snippets in text (first unused match each)."""
    out, used = [], set()
    rows = (text or "").splitlines()
    for sn in snippets or []:
        for n, l in enumerate(rows, 1):
            if n not in used and l.rstrip() == sn.rstrip():
                used.add(n)
                out.append((n, l))
                break
    return sorted(out)


def _grep_lines(text, pred):
    return [(n, l) for n, l in enumerate((text or "").splitlines(), 1) if pred(l)]


def strip_networkd(text, role, deleg):
    """-> (new text or None = move aside, removed lines, problems, addresses
    removed). role "wan" or "net"; deleg = delegated ip_networks."""
    secs = [{"name": None, "lines": []}]
    for raw in (text or "").splitlines(True):
        m = _SEC.match(raw)
        if m:
            secs.append({"name": m.group(1).strip(), "lines": [raw]})
        else:
            secs[-1]["lines"].append(raw)
    out, removed, problems, gone_addrs = [], [], [], []

    def prob(msg, raws=()):
        problems.append(Problem(msg, [r.rstrip("\n") for r in raws if r.strip()]))

    for sec in secs:
        name = sec["name"]
        body = sec["lines"][1:] if name else sec["lines"]
        kvs = [(raw, _parse_kv(raw)) for raw in body]
        for raw, k in kvs:
            if k == "bad":
                prob("cannot read the line %r" % raw.strip(), [raw])
        if problems:
            continue
        keys = [k for _raw, k in kvs if k]
        drop = False
        if name == "DHCPPrefixDelegation":
            extra = sorted(set(k for k, _v in keys) - _PD_SECTION_KEYS)
            if extra:
                prob("[DHCPPrefixDelegation] has settings it does not know: %s" % ", ".join(extra), sec["lines"])
            drop = True
        elif name == "Route":
            dest = [v for k, v in keys if k == "Destination"]
            if dest and V.is_global6(dest[0]):
                extra = sorted(set(k for k, _v in keys) - {"Destination", "Metric"})
                if role != "net":
                    prob("a [Route] to the global %s on the WAN" % dest[0], sec["lines"])
                elif not _within(dest[0], deleg):
                    prob("a [Route] to %s, which is not inside the delegated prefix" % dest[0], sec["lines"])
                elif extra:
                    prob("the [Route] to %s has other settings (%s)" % (dest[0], ", ".join(extra)), sec["lines"])
                drop = True
        elif name == "Address":
            adr = [v for k, v in keys if k == "Address"]
            if adr and V.is_global6(adr[0]):
                extra = sorted(set(k for k, _v in keys) - {"Address", "PreferredLifetime"})
                if role != "net":
                    prob("a static global address %s on the WAN" % adr[0], sec["lines"])
                elif not _within(adr[0], deleg):
                    prob("the static global address %s is not inside the delegated prefix" % adr[0], sec["lines"])
                elif extra:
                    prob("the [Address] %s has other settings (%s)" % (adr[0], ", ".join(extra)), sec["lines"])
                drop = True
                gone_addrs.append(adr[0])
        elif name in ("IPv6Prefix", "IPv6RoutePrefix", "IPv6SendRA", "DHCPv6PrefixDelegation"):
            prob("a [%s] section (networkd router advertisements / prefixes)" % name, sec["lines"])
        if drop:
            removed += _lines(sec["lines"])
            continue
        keep = sec["lines"][:1] if name else []
        for raw, k in kvs:
            if k and name == "Network" and k[0] == "DHCPPrefixDelegation":
                removed.append(raw.rstrip("\n"))
                continue
            if k and name == "Network" and k[0] == "Address" and V.is_global6(k[1]):
                if role != "net":
                    prob("a static global address %s on the WAN" % k[1], [raw])
                elif not _within(k[1], deleg):
                    prob("the static global address %s is not inside the delegated prefix" % k[1], [raw])
                removed.append(raw.rstrip("\n"))
                gone_addrs.append(k[1])
                continue
            if k and name == "DHCPv6" and k[0] in ("PrefixDelegationHint", "UseDelegatedPrefix"):
                if role == "wan":
                    removed.append(raw.rstrip("\n"))
                    continue
                prob("%s= on a network that is not the WAN" % k[0], [raw])
            if k and name == "Network" and k[0] == "IPv6SendRA" and k[1].lower() in ("yes", "true", "on", "1"):
                prob("IPv6SendRA=yes (networkd sends router advertisements; TuxWall uses radvd)", [raw])
            keep.append(raw)
        out.append("".join(keep))
    new = "".join(out)
    new = re.sub(r"\n{2,}\Z", "\n", new)
    rest = [k for sec in _sections_of(new) if sec[0] != "Match" for k in sec[1]]
    if not rest:
        new = None
    return new, removed, problems, gone_addrs


def _sections_of(text):
    secs, cur = [], (None, [])
    for raw in (text or "").splitlines(True):
        m = _SEC.match(raw)
        if m:
            if cur[0] is not None or cur[1]:
                secs.append(cur)
            cur = (m.group(1).strip(), [])
            continue
        k = _parse_kv(raw)
        if k:
            cur[1].append(k)
    secs.append(cur)
    return secs


def _relevant_networkd(text):
    t = V._strip_comments(text or "")
    if V._PD_KEYS.search(t):
        return True
    for m in re.finditer(r"^\s*(Address|Destination)\s*=\s*(\S+)", t, re.M):
        if V.is_global6(m.group(2)):
            return True
    return False


# ---------------------------------------------------------------- radvd / unbound

def _radvd_gua_blocks(body):
    out = []
    for a, b in V._sub_blocks(body, r"^\s*prefix\s+[0-9a-fA-F:]+/\d+\s*\{?"):
        m = re.match(r"\s*prefix\s+([0-9a-fA-F:]+/\d+)", body[a:b])
        if m and m.group(1) != "::/64" and V.is_global6(m.group(1)):
            out.append((a, b, m.group(1)))
    return out


def radvd_takeover(text, dev, mode, ula, rdnss):
    """dev's block: explicit global prefix sub-blocks go; for "pd" the first
    one is replaced in place by "prefix ::/64" (+ autoignoreprefixes = the
    remaining explicit prefixes), as ipv6_pd.radvd_edit writes it."""
    m = next((x for x in V._BLOCK.finditer(text or "") if x.group(1) == dev), None)
    if not m:
        return V.radvd_edit(text, dev, mode, ula, rdnss)
    blk = m.group(0)
    i = blk.index("{") + 1
    close = blk.rstrip().rfind("};")
    head, body, tail = blk[:i], blk[i:close], blk[close:]
    guas = _radvd_gua_blocks(body)
    has_auto = bool(V._sub_blocks(body, r"^\s*prefix\s+::/64\s*\{?"))
    if not guas and has_auto and mode == "pd":
        return text    # already announced the TuxWall way
    first = None
    for a, b, _p in reversed(guas):
        body = body[:a] + body[b:]
        first = a
    if mode == "pd" and first is not None and not has_auto:
        others = [p for p in re.findall(r"^\s*prefix\s+([0-9a-fA-F:]+/\d+)", body, re.M) if p != "::/64"]
        if ula is not None and str(ula) not in others:
            others.append(str(ula))
        body = body[:first] + V._auto_text(ula, others) + body[first:]
        text = text[:m.start()] + head + body + tail + text[m.end():]
        if ula is not None and not any(ipaddress.ip_network(p, strict=False) == ula
                                       for p in re.findall(r"^\s*prefix\s+([0-9a-fA-F:]+/\d+)", body, re.M)
                                       if p != "::/64"):
            return V.radvd_edit(text, dev, mode, ula, rdnss)
        return text
    text = text[:m.start()] + head + body + tail + text[m.end():]
    return V.radvd_edit(text, dev, mode, ula, rdnss)


def strip_unbound(text, deleg):
    """-> (new text, removed lines): access-control / interface lines of
    the delegated prefix."""
    out, removed = [], []
    for line in (text or "").splitlines(True):
        s = line.split("#", 1)[0].strip()
        ma = re.match(r"^access-control:\s*(\S+)\s+\S+$", s)
        mi = re.match(r"^interface:\s*(\S+)$", s)
        v = (ma or mi).group(1) if (ma or mi) else None
        if v and V.is_global6(v) and _within(v, deleg):
            removed.append(line.rstrip("\n"))
            continue
        out.append(line)
    return "".join(out), removed


# ---------------------------------------------------------------- analysis / plan

CLIENT_UNITS = {"dhcpcd": "dhcpcd", "dhcp6c": "wide-dhcpv6-client", "wide-dhcpv6-cl": "wide-dhcpv6-client",
                "odhcp6c": "odhcp6c"}


def _ranges(ns):
    ns, out = sorted(set(ns)), []
    for n in ns:
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return ", ".join("%d" % a if a == b else "%d-%d" % (a, b) for a, b in out)


def _client_units_enabled(env):
    """Other DHCPv6 clients enabled at boot: [(unit, wants symlink)]."""
    out = []
    names = sorted(set(CLIENT_UNITS.values()))
    base = env.p(SYSTEMD_DIR)
    try:
        for d in sorted(os.listdir(base)):
            if d.endswith(".wants") and os.path.isdir(os.path.join(base, d)):
                for n in sorted(os.listdir(os.path.join(base, d))):
                    u = n[:-len(".service")] if n.endswith(".service") else n
                    if u in names or any(u.startswith(x + "@") for x in names):
                        out.append((n, "%s/%s/%s" % (SYSTEMD_DIR, d, n)))
    except OSError:
        pass
    return out


def _netplan_lines(env, addrs):
    """[(netplan file, [(line number, line)])] that carry one of these addresses."""
    out = []
    try:
        names = sorted(n for n in os.listdir(env.p(V.NETPLAN_DIR)) if n.endswith(".yaml"))
    except OSError:
        names = []
    for n in names:
        path = V.NETPLAN_DIR + "/" + n
        ls = _grep_lines(V._read(env.p(path)), lambda l: any(str(a).split()[0] in l for a in addrs))
        if ls:
            out.append((path, ls))
    return out or [(V.NETPLAN_DIR + "/*.yaml", [])]


RADVD_DROPIN_SRC = "/usr/share/tuxwall/radvd/10-tuxwall.conf"
_RADVD_DROPIN_TEXT = """# TuxWall: radvd reads /etc/tuxwall/radvd.conf instead of /etc/radvd.conf (written by the IPv6 take-over).
# Undo: delete this drop-in, `systemctl daemon-reload`, `systemctl restart radvd`.
[Unit]
ConditionPathExists=
ConditionPathExists=/etc/tuxwall/radvd.conf

[Service]
ExecStartPre=
ExecStartPre=/usr/sbin/radvd --logmethod stderr_clean --configtest --config /etc/tuxwall/radvd.conf
ExecStart=
ExecStart=/usr/sbin/radvd --logmethod stderr_clean --config /etc/tuxwall/radvd.conf
ExecReload=
ExecReload=/usr/sbin/radvd --logmethod stderr_clean --configtest --config /etc/tuxwall/radvd.conf
ExecReload=/bin/kill -HUP $MAINPID
"""


def _radvd_dropin_text(env):
    """The package's radvd drop-in (same file the upgrade installs)."""
    return V._read(env.p(RADVD_DROPIN_SRC)) or _RADVD_DROPIN_TEXT


def _units_found(env):
    found = {}
    for u in (SYNC_TIMER, SYNC_SERVICE):
        for d in UNIT_DIRS:
            if os.path.exists(env.p(d + "/" + u)):
                found[u] = d + "/" + u
                break
    return found


def _callers(env, unit_paths):
    """Places other than its own units that run the sync script."""
    hits = []
    paths = []
    for c in CALLERS:
        full = env.p(c)
        if os.path.isdir(full):
            for base, _dirs, files in os.walk(full):
                paths += [os.path.join(base, f) for f in files if "tuxwall" not in f]
        elif os.path.isfile(full):
            paths.append(full)
    for d in UNIT_DIRS:
        full = env.p(d)
        try:
            for n in os.listdir(full):
                fp = os.path.join(full, n)
                if os.path.isfile(fp) and n not in (SYNC_TIMER, SYNC_SERVICE) and \
                        n.rsplit(".", 1)[-1] in ("service", "timer", "path", "socket"):
                    paths.append(fp)
        except OSError:
            pass
    for fp in paths:
        t = V._read(fp) or ""
        if "sync-ipv6-pd" in t:
            hits.append(fp[len(env.root):] if env.root else fp)
    return sorted(set(hits))


def _managed_nets(rec):
    out = []
    for nid, role, e in V._entries(rec):
        if e.get("device"):
            out.append((nid, role, e))
    return out


def norm_choice(choice, nets_default):
    c = choice if isinstance(choice, dict) else {}
    hint = str(c.get("hint") if c.get("hint") is not None else DEFAULT_HINT)
    nets = c.get("nets")
    if nets is None:
        nets = list(nets_default)
    return {"hint": hint, "nets": [str(n) for n in nets] if isinstance(nets, list) else nets}


def analyse(env, choice=None):
    """The wizard's preview: detected items, what changes, refusals and the
    files TuxWall would write (no side effects)."""
    root = env.root
    res = {"ok": False, "managed": "", "items": [], "refusals": [], "notes": [], "nets": [], "writes": [],
           "units": [], "files": [], "hints": [{"id": k, "label": HINT_LABEL[k]} for k, _h in HINTS],
           "supported": SUPPORTED, "plan_hash": "", "choice": None, "errors": []}
    st = read_state(root)
    res["undo"] = undo_info(env)
    procs = env.procs()
    reasons = V.foreign(root, procs)
    rec = V.load_record(root)
    if not reasons:
        res["managed"] = "tuxwall" if any(e["mode"] == "pd" for e in V.effective(rec, root).values()) else "off"
        res["message"] = ("IPv6 is already managed by TuxWall: nothing to take over." if st.get("status") == "done"
                          else "No IPv6 setup outside TuxWall was found: nothing to take over.")
        return res
    res["managed"] = "outside"
    res["reasons"] = reasons
    details = res["refusal_details"] = []

    def refuse(what, file="", lines=(), fix=""):
        lines = list(lines or [])
        details.append({"what": what, "file": file, "lines": [{"n": n, "text": t} for n, t in lines], "fix": fix})
        msg = what
        if file:
            msg += " [%s%s]" % (file, (" line%s %s" % ("s" if len(lines) > 1 else "", _ranges([n for n, _t in lines])))
                                if lines else "")
        if lines:
            msg += ": " + " | ".join(t.strip() for _n, t in lines[:6])
        if fix:
            msg += " Fix: " + fix
        res["refusals"].append(msg)
    wan = (rec.get("wan") or {}).get("device") or ""
    lan = (rec.get("lan") or {}).get("device") or ""
    if not os.path.exists(env.p(V.RECORD)) or not wan or not lan:
        refuse("TuxWall has no saved interface roles (a WAN and a LAN).", V.RECORD,
               fix="Interfaces -> Edit & plan: check the roles, Review plan, Apply; then Check again.")
        return res
    for c in sorted(set(procs) & set(V.FOREIGN_PROCS)):
        u = CLIENT_UNITS.get(c, c)
        refuse("%s is running: another DHCPv6 client that may request the prefix too." % c,
               fix="stop and disable it: `sudo systemctl disable --now %s` (started by hand? find it with "
                   "`ps -C %s -o pid,args`), then Check again." % (u, c))
    for u, link in _client_units_enabled(env):
        refuse("%s is enabled: another DHCPv6 client starts at boot." % u, link,
               fix="`sudo systemctl disable --now %s`, then Check again." % u)
    for dev, addrs in sorted(V._netplan_addrs(root).items()):
        g = [a for a in addrs if V.is_global6(str(a).split()[0])]
        if g:
            for f, ls in _netplan_lines(env, g):
                refuse("netplan gives %s the static global address %s; the wizard does not edit netplan files."
                       % (dev, ", ".join(g)), f, ls,
                       fix="remove line%s %s from %s, then `sudo netplan apply` (or move the address into "
                           "%s/10-netplan-%s.network.d/override.conf as `Address=...` under [Network], which the wizard "
                           "takes over), then Check again." % ("s" if len(ls) > 1 else "", _ranges([n for n, _t in ls]),
                                                               f, V.NETWORKD_DIR, dev))
    deleg_raw = env.delegated(wan)
    deleg = []
    for d in deleg_raw or []:
        try:
            deleg.append(ipaddress.ip_network(d["prefix"]))
        except (KeyError, ValueError):
            pass
    if not deleg:
        refuse("The WAN (%s) holds no delegated IPv6 prefix right now, so the result could not be checked." % wan,
               fix="make sure the current setup has global IPv6 (`networkctl status %s` lists a delegated prefix), "
                   "then Check again." % wan)
    nets = _managed_nets(rec)
    devs = {e["device"]: (nid, role) for nid, role, e in nets}
    addrs = env.addrs()
    # ---- sync helper
    units = _units_found(env)
    scripts = [s for s in SYNC_SCRIPTS if os.path.exists(env.p(s))]
    helper_files = [f for f in V.FOREIGN_FILES if os.path.exists(env.p(f))]
    if helper_files:
        for c in _callers(env, units):
            ls = _grep_lines(V._read(env.p(c)), lambda l: "sync-ipv6-pd" in l)
            refuse("%s also runs the sync-ipv6-pd helper (the wizard only disables sync-ipv6-pd.timer / .service)." % c,
                   c, ls, fix="remove line%s %s from %s, then Check again." % (
                       "s" if len(ls) > 1 else "", _ranges([n for n, _t in ls]), c))
        acts = []
        ustate = {u: env.unit(u) for u in units}
        for u in (SYNC_TIMER, SYNC_SERVICE):
            if u not in units:
                continue
            s = ustate[u]
            if s["enabled"] in ("enabled", "enabled-runtime") or s["active"] in ("active", "activating"):
                acts.append({"unit": u, "do": "disable --now" if s["enabled"].startswith("enabled") else "stop",
                             "was": s})
        res["units"] = acts
        res["items"].append({
            "id": "helper", "title": "Hand-made prefix-delegation helper (sync-ipv6-pd)",
            "changes": (["Disable and stop %s (was %s, %s)." % (a["unit"], a["was"]["enabled"], a["was"]["active"])
                         for a in acts] or ["Its units are already disabled and stopped."]) +
            ["%s stays on disk, unchanged." % s for s in scripts] +
            ["Unit file %s stays on disk." % units[u] for u in sorted(units)],
            "files": helper_files, "removed": []})
    # ---- networkd
    base = env.p(V.NETWORKD_DIR)
    nd_files = []
    try:
        for n in sorted(os.listdir(base)):
            fp = os.path.join(base, n)
            if os.path.isdir(fp) and n.endswith(".d"):
                nd_files += [(n, m) for m in sorted(os.listdir(fp)) if m.endswith(".conf")]
            elif n.endswith(".network"):
                nd_files.append((None, n))
    except OSError:
        pass
    edits = []          # (path, old, new, item)
    stripped_addrs = {}
    for d, n in nd_files:
        rel = (d + "/" + n) if d else n
        path = V.NETWORKD_DIR + "/" + rel
        if "tuxwall" in n:
            continue
        text = V._read(env.p(path)) or ""
        if not _relevant_networkd(text):
            continue
        rel_ls = _grep_lines(text, lambda l: _relevant_networkd(l) or bool(re.match(r"\s*\[DHCPPrefixDelegation\]", l)))
        if not d:
            refuse("A full .network file sets up prefix delegation or a global address; only drop-ins in "
                   "%s/10-netplan-<device>.network.d/ are taken over." % V.NETWORKD_DIR, path, rel_ls,
                   fix="move these lines into %s/10-netplan-<device>.network.d/override.conf (or remove them), "
                       "`sudo networkctl reload`, then Check again." % V.NETWORKD_DIR)
            continue
        mm = _DROPIN_DIR.match(d)
        dev = mm.group(1) if mm else ""
        if not mm or (dev != wan and dev not in devs):
            refuse("This drop-in sets up IPv6 for %s, which TuxWall does not manage (not its WAN, LAN or an "
                   "OPT/VLAN)." % (dev or d), path, rel_ls,
                   fix="remove line%s %s (or give %s a role on Interfaces -> Edit & plan), `sudo networkctl reload`, "
                       "then Check again." % ("s" if len(rel_ls) > 1 else "", _ranges([n for n, _t in rel_ls]),
                                              dev or "the device"))
            continue
        role = "wan" if dev == wan else "net"
        new, removed, problems, gone = strip_networkd(text, role, deleg)
        for p in problems:
            ls = _locate(text, getattr(p, "lines", []))
            refuse("Not recognised: %s." % p, path, ls,
                   fix="edit or remove line%s %s so only the supported settings remain (see Supported setups), "
                       "`sudo networkctl reload`, then Check again." % ("s" if len(ls) > 1 else "",
                                                                         _ranges([n for n, _t in ls]) or "shown"))
        if problems or not removed:
            continue
        stripped_addrs.setdefault(dev, []).extend(gone)
        what = "WAN" if role == "wan" else (devs[dev][0].upper() if devs[dev][1] != "lan" else "LAN")
        edits.append((path, text, new, {
            "id": "networkd:" + dev,
            "title": "%s drop-in %s (%s)" % ("Manual WAN" if role == "wan" else "Manual " + what, path, dev),
            "changes": ["Remove %d line%s: %s" % (len(removed), "" if len(removed) == 1 else "s",
                                                  "; ".join(l.strip() for l in removed))] +
            (["The file is then empty apart from [Match]: moved aside (kept in the backup)."] if new is None else
             ["Every other line stays as it is."]),
            "files": [path], "removed": removed}))
    # ---- global addresses on the interfaces
    for dev, al in sorted((addrs or {}).items()):
        g = [a for a in al if V.is_global6(a)]
        if not g or dev == "lo":
            continue
        if dev == wan:
            continue
        if dev not in devs:
            refuse("%s has the global IPv6 address %s, but TuxWall does not manage %s." % (dev, ", ".join(g), dev),
                   fix="remove it where it is configured (now: `sudo ip -6 addr del %s dev %s`) or give %s a role on "
                       "Interfaces -> Edit & plan, then Check again." % (g[0], dev, dev))
            continue
        known = []
        for s in stripped_addrs.get(dev, []):
            try:
                known.append(ipaddress.ip_interface(s))
            except ValueError:
                pass
        for a in g:
            ai = ipaddress.ip_interface(a)
            if ai in known:
                continue
            if V.has_dropin(root, dev) and _within(a, deleg):
                continue   # TuxWall's own drop-in already delegates here
            refuse("%s has the global IPv6 address %s that does not come from a drop-in the wizard recognises."
                   % (dev, a), fix="remove it where it is configured (now: `sudo ip -6 addr del %s dev %s`), then "
                                   "Check again." % (a, dev))
    # ---- radvd
    rpath, rtext = V_T().radvd_conf_text(root)
    rtext = rtext or ""
    radvd_gua = {}
    for m in V._BLOCK.finditer(rtext):
        dev = m.group(1)
        blk = m.group(0)
        for _a, _b, p in _radvd_gua_blocks(blk[blk.index("{") + 1:]):
            ls = _grep_lines(rtext, lambda l, p=p: re.match(r"\s*prefix\s+%s\b" % re.escape(p), l) is not None)
            fx = ("remove the `prefix %s { ... };` block (from line %s) in %s, `sudo systemctl restart radvd`, then "
                  "Check again." % (p, _ranges([n for n, _t in ls]) or "?", rpath))
            if dev not in devs:
                refuse("radvd announces the global prefix %s on %s, which TuxWall does not manage." % (p, dev),
                       rpath, ls, fix=fx)
            elif not _within(p, deleg):
                refuse("radvd announces the global prefix %s on %s, outside the delegated prefix." % (p, dev),
                       rpath, ls, fix=fx)
            else:
                radvd_gua.setdefault(dev, []).append(p)
    radvd_move = rpath == V_T().RADVD_CONF_LEGACY and bool(rtext.strip())
    # ---- unbound
    ub_edits = []
    udir = env.p(V_T().UNBOUND_DIR)
    try:
        unames = sorted(n for n in os.listdir(udir) if n.endswith(".conf"))
    except OSError:
        unames = []
    for n in unames:
        path = V_T().UNBOUND_DIR + "/" + n
        if path == V.UNBOUND_INC:
            continue
        text = V._read(env.p(path)) or ""
        new, removed = strip_unbound(text, deleg)
        if removed:
            ub_edits.append((path, text, new, removed))
    # ---- networks + choice
    ula_if = V.lan_ula(root, rec, addrs)
    eff0 = V.effective(rec, root)
    for nid, role, e in nets:
        g = sorted(set(str(ipaddress.ip_interface(a).network) for a in (addrs or {}).get(e["device"]) or []
                       if V.is_global6(a)))
        res["nets"].append({"id": nid, "name": eff0[nid]["name"], "device": e["device"], "role": role,
                            "global": g, "default": bool(g), "sid": V.fmt_sid(eff0[nid]["sid"])})
    choice = norm_choice(choice, [n["id"] for n in res["nets"] if n["default"]])
    res["choice"] = choice
    err = res["errors"].append
    hint = dict(HINTS).get(choice["hint"])
    if hint is None:
        err("Prefix size must be /60, /56 or keep current size.")
        hint = 0
    if not isinstance(choice["nets"], list) or not choice["nets"]:
        err("Choose at least one network for IPv6 PD + ULA.")
        choice["nets"] = [] if not isinstance(choice["nets"], list) else choice["nets"]
    ids = [n["id"] for n in res["nets"]]
    for nid in choice["nets"]:
        if nid not in ids:
            err("Unknown network %r." % nid)
    new_rec = copy.deepcopy(rec)
    has_g = {n["id"] for n in res["nets"] if n["global"]}
    by_id = {"lan": new_rec["lan"]}
    for o in new_rec.get("opt") or []:
        if isinstance(o, dict) and o.get("id"):
            by_id[o["id"]] = o
    for nid in ids:
        e = by_id.get(nid)
        if e is None:
            continue
        sid = eff0[nid]["sid"] if nid in eff0 else (0 if nid == "lan" else 1)
        if nid in choice["nets"]:
            e["ipv6"] = {"mode": "pd", "subnet_id": V.fmt_sid(sid)}
            e["ra"] = True
        elif nid in has_g or eff0.get(nid, {}).get("device") in radvd_gua:
            e["ipv6"] = {"mode": "ula", "subnet_id": V.fmt_sid(sid)}
            e["ra"] = True
    new_rec["wan"]["ipv6_pd_hint"] = hint
    eff = V.effective(new_rec, root)
    length = min([d.prefixlen for d in deleg] or [64])
    limit = V.sid_limit(hint) if hint else (1 << max(0, 64 - length))
    for nid in choice["nets"]:
        if nid in eff and eff[nid]["sid"] >= limit:
            err("%s (subnet ID %x) does not fit %s; choose a larger prefix or fewer networks." % (
                eff[nid]["name"], eff[nid]["sid"], ("a /%d" % hint) if hint else "the current /%d" % length))
        if nid in eff and eff[nid]["role"] != "lan" and ula_if is None:
            err("%s needs the LAN's ULA (an fd00::/8 address on the LAN) for its own ULA; none found." % eff[nid]["name"])
    if hint and length >= 64 and any(eff[n]["sid"] for n in choice["nets"] if n in eff):
        res["notes"].append("The ISP delegates a /64 today: if it keeps doing so, only the network with subnet ID 0 "
                            "(the LAN) gets global IPv6 and the others stay ULA-only.")
    vs, _w = V.validate(new_rec)
    for e in vs:
        err(e)
    # ---- what TuxWall writes
    files = []     # {path, old, new, item, kind}

    def add(path, new, item, kind):
        old = V._read(env.p(path)) if os.path.exists(env.p(path)) else None
        if old == new:
            return
        files.append({"path": path, "old": old, "new": new, "item": item, "kind": kind})

    for path, old, new, item in edits:
        add(path, new, item["id"], "move aside" if new is None else "edit")
        res["items"].append(item)
    add(V.dropin_path(wan), V.render_wan_dropin(hint), "tuxwall", "write")
    reconf = [wan]
    for nid in ids:
        e = eff.get(nid)
        if not e or not e["device"] or nid not in (choice["nets"] + sorted(has_g)):
            continue
        un = V.ula_net(e, ula_if) if e["mode"] != "off" else None
        addr = "%s/64" % (un.network_address + 1) if (e["role"] != "lan" and un is not None) else None
        if e["mode"] == "pd" or (e["mode"] == "ula" and addr):
            add(V.dropin_path(e["device"]), V.render_net_dropin(e["mode"], e["sid"], wan, addr), "tuxwall", "write")
        if e["device"] not in reconf:
            reconf.append(e["device"])
    rdnss = str(ula_if.ip) if ula_if is not None else ""
    new_r = rtext
    for nid in ids:
        e = eff.get(nid)
        if not e or not e["device"]:
            continue
        if nid in choice["nets"] or e["device"] in radvd_gua or nid in has_g:
            mode = "pd" if nid in choice["nets"] else "ula"
            new_r = radvd_takeover(new_r, e["device"], mode, V.ula_net(e, ula_if), rdnss)
    if radvd_move:
        # radvd still reads /etc/radvd.conf (the package's migration skipped it, e.g. because the sync helper
        # wrote that file): move it to TuxWall's file + drop-in, as the upgrade does; /etc/radvd.conf stays as it is
        add(V_T().RADVD_CONF, new_r, "radvd", "write")
        add(V_T().RADVD_DROPIN, _radvd_dropin_text(env), "radvd", "write")
        res["daemon_reload"] = True
    if new_r != rtext or radvd_move:
        old_lines = set(rtext.splitlines())
        new_lines = set(new_r.splitlines())
        rem = [l for l in rtext.splitlines() if l not in new_lines and l.strip()]
        addl = [l for l in new_r.splitlines() if l not in old_lines and l.strip()]
        if not radvd_move:
            add(rpath, new_r, "radvd", "edit")
        if radvd_gua or radvd_move:
            res["items"].append({
                "id": "radvd", "title": "%s in radvd (%s)" % ("Explicit global prefix" if radvd_gua else "Config",
                                                              rpath),
                "changes": ["%s: the explicit %s becomes \"prefix ::/64\" (whatever /64 networkd puts on the "
                            "interface; RFC 9096 lifetimes) with the ULA in autoignoreprefixes, so the ULA is not "
                            "announced twice." % (dev, ", ".join(p)) for dev, p in sorted(radvd_gua.items())] +
                ["%d line%s out, %d in (see the file changes); every other line stays as it is." % (
                    len(rem), "" if len(rem) == 1 else "s", len(addl))] +
                (["radvd reads %s today: the result goes to %s and radvd reads it through %s (as the package "
                  "upgrade sets it up); %s itself stays unchanged and unused. Undo removes both again."
                  % (rpath, V_T().RADVD_CONF, V_T().RADVD_DROPIN, rpath)] if radvd_move else []),
                "files": [rpath] + ([V_T().RADVD_CONF, V_T().RADVD_DROPIN] if radvd_move else []), "removed": rem})
    ub_removed = []
    for path, old, new, removed in ub_edits:
        add(path, new, "unbound", "edit")
        ub_removed += ["%s: %s" % (path, l.strip()) for l in removed]
    st_fake = {"managed": "tuxwall", "delegated": [{"prefix": str(d)} for d in deleg]}
    inc = V.render_unbound(new_rec, st_fake, root)
    add(V.UNBOUND_INC, inc, "tuxwall", "write")
    if ub_edits:
        res["items"].append({
            "id": "unbound", "title": "Global addresses in Unbound's access list",
            "changes": ["Remove: %s" % l for l in ub_removed] +
            ["They move to TuxWall's include %s, which the tuxwall-ipv6-pd timer keeps in step with the delegation."
             % V.UNBOUND_INC],
            "files": [p for p, _o, _n, _r in ub_edits], "removed": ub_removed})
    add(V.RECORD, json.dumps(new_rec, indent=2) + "\n", "tuxwall", "write")
    res["files"] = files
    res["writes"] = [{"path": f["path"], "kind": f["kind"], "item": f["item"], "diff": _udiff(f)} for f in files]
    res["reconfigure"] = reconf
    res["delegated"] = [str(d) for d in deleg]
    res["hint"] = hint
    res["warning"] = ("Applying takes a few seconds without global IPv6 on %s; IPv4 is not affected. Asking for a larger "
                      "prefix (/60, /56) may get a NEW prefix from the ISP; \"keep current size\" is the least "
                      "disruptive." % ", ".join(eff[n]["name"] for n in choice["nets"] if n in eff) if choice["nets"]
                      else "")
    # every reason the router counts as "outside" must be one of the items
    covered = set(helper_files) | set(p for p, _o, _n, _i in edits)
    for r in reasons:
        if not any(r.startswith(c + " ") for c in covered) and "is running" not in r and "netplan" not in r:
            m = re.match(r"^(\S+)", r)
            if m and not any(m.group(1) in x for x in res["refusals"]):
                refuse("Not recognised: %s." % r, fix="remove it by hand (see Supported setups), then Check again.")
    h = hashlib.sha256()
    for f in files:
        h.update(f["path"].encode() + b"\0" + (f["new"] or "\0None").encode() + b"\0")
    res["files_hash"] = h.hexdigest()[:16]
    h.update(json.dumps([[a["unit"], a["do"]] for a in res["units"]] + [choice, reconf], sort_keys=True).encode())
    res["plan_hash"] = h.hexdigest()[:16]
    res["ok"] = not res["refusals"] and not res["errors"]
    return res


def V_T():
    import topology
    return topology


def _udiff(f):
    import difflib
    return "".join(difflib.unified_diff((f["old"] or "").splitlines(True), (f["new"] or "").splitlines(True),
                                        "a" + f["path"], "b" + f["path"] if f["new"] is not None else "/dev/null"))


def public(res):
    """The preview without file bodies (API payload)."""
    out = {k: v for k, v in res.items() if k != "files"}
    out["units"] = [{"unit": a["unit"], "do": a["do"]} for a in res.get("units") or []]
    return out


# ---------------------------------------------------------------- backup / restore

def _backup(env, aid, res, units_before, user):
    root = env.root
    d = env.p(BASE + "/" + aid)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(env.p(BASE), 0o700)
    paths = [f["path"] for f in res["files"]]
    keep = [p for p in V.FOREIGN_FILES + SYNC_SCRIPTS if os.path.exists(env.p(p)) and p not in paths]
    man = {"id": aid, "created": int(time.time()), "user": user, "choice": res["choice"], "files": [],
           "untouched": [], "units": units_before, "reconfigure": res["reconfigure"],
           "wan": res["reconfigure"][0], "daemon_reload": bool(res.get("daemon_reload")),
           "radvd": V_T().RADVD_CONF if res.get("daemon_reload") else V_T().radvd_conf_path(root)}
    for k, p in enumerate(sorted(set(paths)) + sorted(set(keep))):
        full = env.p(p)
        e = {"path": p, "existed": os.path.exists(full)}
        if e["existed"]:
            st = os.stat(full)
            e.update(copy="f%03d" % k, mode=st.st_mode & 0o7777, uid=st.st_uid, gid=st.st_gid, sha256=_sha(full))
            shutil.copy2(full, os.path.join(d, e["copy"]))
            if _sha(os.path.join(d, e["copy"])) != e["sha256"]:
                raise RuntimeError("backup copy of %s does not match" % p)
        (man["untouched"] if p in keep else man["files"]).append(e)
    tmp = os.path.join(d, "manifest.json.tmp")
    with open(tmp, "w") as f:
        json.dump(man, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, os.path.join(d, "manifest.json"))
    return d, man


def load_manifest(bdir):
    try:
        with open(os.path.join(bdir, "manifest.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _restore_files(env, bdir, man):
    errs = []
    for e in man["files"] + man.get("untouched", []):
        full = env.p(e["path"])
        try:
            if e["existed"]:
                if e in man.get("untouched", []) and _sha(full) == e["sha256"]:
                    continue
                os.makedirs(os.path.dirname(full), exist_ok=True)
                tmp = full + ".tuxwall-restore"
                shutil.copy2(os.path.join(bdir, e["copy"]), tmp)
                os.chmod(tmp, e["mode"])
                try:
                    os.chown(tmp, e["uid"], e["gid"])
                except OSError:
                    pass
                os.replace(tmp, full)
            elif os.path.exists(full):
                os.unlink(full)
        except OSError as exc:
            errs.append("%s: %s" % (e["path"], exc))
    return errs


def _set_units(env, units, log):
    """Bring units back to the recorded {"enabled", "active"}."""
    for u in (V.TIMER, SYNC_SERVICE, SYNC_TIMER):
        want = units.get(u)
        if not want:
            continue
        now = env.unit(u)
        if want["enabled"] != now["enabled"]:
            if want["enabled"] in ("enabled", "enabled-runtime"):
                log.append(_cmd(env, ["systemctl", "enable", u]))
            elif want["enabled"] == "disabled" and now["enabled"].startswith("enabled"):
                log.append(_cmd(env, ["systemctl", "disable", u]))
        if want["active"] in ("active",) and now["active"] != "active" and not u.endswith(".service"):
            log.append(_cmd(env, ["systemctl", "start", u]))
        elif want["active"] != "active" and now["active"] in ("active", "activating"):
            log.append(_cmd(env, ["systemctl", "stop", u]))


def _cmd(env, cmd):
    rc, out = env.run(cmd)
    return {"cmd": " ".join(cmd), "rc": rc, "output": (out or "")[-300:]}


def _reload(env, devs, log, daemon_reload=False):
    # "networkctl reload" reconfigures exactly the links whose files changed and keeps their DHCPv4 lease
    # (an explicit "networkctl reconfigure" of the WAN drops IPv4 for ~3 s); devs: only for the log
    if daemon_reload:   # radvd's drop-in came or went
        log.append(_cmd(env, ["systemctl", "daemon-reload"]))
    log.append(_cmd(env, ["networkctl", "reload"]))
    log.append(_cmd(env, ["systemctl", "restart", "radvd"]))
    rc, out = V.reload_unbound(env.run)
    log.append({"cmd": "reload unbound (unbound-control reload, else systemctl reload-or-restart)", "rc": rc,
                "output": (out or "")[-300:]})


def verify_restore(env, man):
    """-> list of problems ([] = files byte-identical and units as before)."""
    bad = []
    for e in man["files"] + man.get("untouched", []):
        full = env.p(e["path"])
        if e["existed"]:
            if _sha(full) != e["sha256"]:
                bad.append("%s differs from the backup" % e["path"])
            else:
                st = os.stat(full)
                if st.st_mode & 0o7777 != e["mode"]:
                    bad.append("%s mode %o, was %o" % (e["path"], st.st_mode & 0o7777, e["mode"]))
        elif os.path.exists(full):
            bad.append("%s should not exist" % e["path"])
    for u, want in (man.get("units") or {}).items():
        now = env.unit(u)
        if now["enabled"] != want["enabled"]:
            bad.append("%s is %s, was %s" % (u, now["enabled"], want["enabled"]))
        if u.endswith(".timer") and (now["active"] == "active") != (want["active"] == "active"):
            bad.append("%s is %s, was %s" % (u, now["active"], want["active"]))
    return bad


def restore(env, bdir, reason, user=""):
    """Restore a take-over backup: TuxWall timer off, files back, networkd /
    radvd / unbound reloaded, the recorded unit states; then verified."""
    man = load_manifest(bdir)
    if not man:
        return {"ok": False, "error": "no readable backup in %s" % bdir}
    log = []
    tw = (man.get("units") or {}).get(V.TIMER) or {"enabled": "disabled", "active": "inactive"}
    if not tw["enabled"].startswith("enabled"):
        log.append(_cmd(env, ["systemctl", "disable", "--now", V.TIMER]))
    errs = _restore_files(env, bdir, man)
    _reload(env, man.get("reconfigure") or [], log, man.get("daemon_reload"))
    lan_devs = [d for d in (man.get("reconfigure") or [])[1:] if d]
    if lan_devs:   # drops the delegated addresses TuxWall's drop-ins had added (LAN side only: IPv4 stays)
        log.append(_cmd(env, ["networkctl", "reconfigure"] + lan_devs))
    _set_units(env, man.get("units") or {}, log)
    bad = verify_restore(env, man)
    # the restored static setup may name a prefix the ISP no longer delegates: let the owner's helper catch up once
    resync = False
    try:
        rec = V.load_record(env.root)
        wan = man.get("wan") or (rec.get("wan") or {}).get("device") or ""
        deleg = [ipaddress.ip_network(d["prefix"]) for d in env.delegated(wan) if d.get("prefix")]
        lan = (rec.get("lan") or {}).get("device") or ""
        stat = [a for a in re.findall(r"^\s*Address\s*=\s*(\S+)", "\n".join(
            V._read(env.p(e["path"])) or "" for e in man["files"] if e["existed"] and "/systemd/network/" in e["path"]),
            re.M) if V.is_global6(a)]
        if deleg and stat and not any(_within(a, deleg) for a in stat) and lan and \
                (man.get("units") or {}).get(SYNC_TIMER, {}).get("enabled", "").startswith("enabled"):
            for _k in range(20):   # the helper reads the WAN's proto dhcp route: wait until networkd has it again
                if re.search(r"^[0-9a-f:]+/\d+ dev ", env.text(["ip", "-6", "route", "show", "proto", "dhcp"]), re.M):
                    break
                env.sleep(2)
            log.append(_cmd(env, ["systemctl", "start", SYNC_SERVICE]))
            resync = True
    except Exception:
        pass
    st = read_state(env.root)
    if st.get("backup") == (bdir[len(env.root):] if env.root else bdir):
        st.update(status="undone" if reason == "undo" else "reverted", reason=reason, restored_at=int(time.time()),
                  restore_problems=bad + errs)
        _save_state(env.root, st)
    _audit(env.root, {"event": "ipv6-takeover-%s" % ("undone" if reason == "undo" else "reverted"),
                      "id": man.get("id"), "user": user, "reason": reason, "restore_errors": errs,
                      "verify": bad or "byte-identical, units as before", "resync": resync})
    return {"ok": not errs and not bad, "restore_errors": errs, "verify": bad, "log": log, "resync": resync,
            "backup": bdir[len(env.root):] if env.root else bdir}


def undo_info(env):
    st = read_state(env.root)
    b = st.get("backup") or ""
    ok = st.get("status") == "done" and b and os.path.exists(env.p(b) + "/manifest.json")
    return {"available": bool(ok), "status": st.get("status") or "", "backup": b, "at": st.get("at"),
            "confirmed_at": st.get("confirmed_at")}


def undo(env, user=""):
    """"Undo take-over": restore the backup of the confirmed take-over."""
    info = undo_info(env)
    if not info["available"]:
        return 409, {"ok": False, "error": "No confirmed take-over to undo."}
    st = read_state(env.root)
    bdir = env.p(info["backup"])
    man = load_manifest(bdir)
    changed = []
    for path, sha in sorted((st.get("after") or {}).items()):
        if path == V.UNBOUND_INC:
            continue   # the helper rewrites it when the prefix changes
        if _sha(env.p(path)) != sha:
            changed.append(path)
    paths = set(e["path"] for e in man["files"])
    try:
        for n in sorted(os.listdir(env.p(V.NETWORKD_DIR))):
            p = "%s/%s/%s" % (V.NETWORKD_DIR, n, V.DROPIN)
            if n.endswith(".d") and os.path.exists(env.p(p)) and p not in paths:
                changed.append(p)
    except OSError:
        pass
    if changed:
        return 409, {"ok": False, "changed": changed,
                     "error": "Changed since the take-over: %s. Undo would overwrite those changes; set the IPv6 "
                              "changes back first, or restore by hand from %s." % (", ".join(changed), info["backup"])}
    out = restore(env, bdir, "undo", user)
    return (200 if out["ok"] else 500), out


# ---------------------------------------------------------------- health

def _gw6(env):
    t = env.text(["ip", "-6", "route", "show", "default"])
    return _wan.text_route_via_dev(t)


def _v4(env):
    route = env.text(["ip", "-4", "route", "show", "default"]).strip()
    addrs = sorted(set(re.findall(r"^\d+:\s+(\S+)\s+inet\s+(\S+)", env.text(["ip", "-4", "-o", "addr", "show"]), re.M)))
    return route, addrs


def _lan_neighbours(env, dev):
    """Global IPv6 neighbours (clients) on a network, most recently seen first."""
    out = []
    for l in env.text(["ip", "-6", "neigh", "show", "dev", dev]).splitlines():
        p = l.split()
        if p and V.is_global6(p[0]) and re.search(r"\b(REACHABLE|STALE|DELAY|PROBE)\b", l) and p[0] not in out:
            out.append(p[0])
    return out


def stale_wan_routes(env, wan, nets):
    """Routes on the WAN into the delegated prefix(es): left over from a setup
    where the uplink itself took part in the delegation (they would send the
    LAN's traffic back out of the WAN). TuxWall's setup never has one."""
    out = []
    for l in env.text(["ip", "-6", "route", "show", "dev", wan]).splitlines():
        p = l.split()
        if not p or p[0] in ("default", "unreachable", "blackhole", "prohibit"):
            continue
        try:
            n = ipaddress.ip_network(p[0], strict=False)
        except ValueError:
            continue
        if n.version == 6 and n.prefixlen >= 48 and any(n.overlaps(x) for x in nets):
            out.append(p[0])
    return out


def drop_stale_routes(env, wan, nets):
    done = []
    for r in stale_wan_routes(env, wan, nets):
        rc, _out = env.run(["ip", "-6", "route", "del", r, "dev", wan])
        done.append("%s (%s)" % (r, "removed" if rc == 0 else "rc %s" % rc))
    return done


def _routed_to(env, net, dev):
    """Does the router send traffic for this /64 to dev (not back out of the WAN)?"""
    try:
        probe = str(ipaddress.ip_network(net).network_address + 0x2a)
    except ValueError:
        return False, ""
    t = env.text(["ip", "-6", "route", "get", probe])
    m = re.search(r"\bdev (\S+)", t)
    return bool(m and m.group(1) == dev), (m.group(1) if m else "no route")


def baseline(env, rec):
    lan = rec["lan"]["device"]
    route4, addrs4 = _v4(env)
    ula = V.lan_ula(env.root, rec, env.addrs())
    b = {"route4": route4, "addrs4": addrs4, "lan4": (rec.get("lan") or {}).get("address", "").split("/")[0],
         "ula": str(ula.ip) if ula else ""}
    b["ping4"] = next((t for t in PING4 if env.ping(t, 4)), None)
    b["ping6"] = next((t for t in PING6 if env.ping(t, 6)), None)
    g = [a.split("/")[0] for a in env.addrs().get(lan) or [] if V.is_global6(a)]
    b["ping6_lan"] = bool(b["ping6"] and g and env.ping(b["ping6"], 6, g[0]))
    b["dns"] = {s: env.dns(s) for s in ("127.0.0.1", b["lan4"], b["ula"]) if s}
    b["dns_gua"] = bool(g and b["ula"] and env.dns(b["ula"], g[0]) == 0)
    b["radvd"] = env.unit("radvd")["active"]
    gw, dev = _gw6(env)
    b["gw6"] = bool(gw and env.ping("%s%%%s" % (gw, dev), 6))
    b["lan64"] = sorted(set(str(ipaddress.ip_interface(a).network) for a in env.addrs().get(lan) or [] if V.is_global6(a)))
    b["neigh"] = [n for n in _lan_neighbours(env, lan)[:8] if env.ping(n, 6)][:3]
    return b


def health(env, rec, man, base, chosen, deadline, old_deleg=()):
    """-> list of {"check", "ok", "detail"}; waits for the delegation."""
    wan = man["wan"]
    checks = []
    dropped = []

    def ck(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    st = None
    # ready = prefix + addresses + routes, seen the same twice SETTLE_S apart: right after the reload networkd
    # still shows the old lease while the WAN asks the ISP again (a new lease may follow a few seconds later)
    seen, polls = None, 0
    while True:
        st = V.status(rec, env.root, {"delegated": env.delegated(wan), "addrs": env.addrs(), "procs": []})
        nets = st["nets"]
        need = [i for i in chosen if i in nets and nets[i]["state"] != "no-room"]
        pfx = [ipaddress.ip_network(d["prefix"]) for d in st["delegated"] if d.get("prefix")]
        dropped += drop_stale_routes(env, wan, pfx + [ipaddress.ip_network(p) for p in old_deleg])
        polls += 1
        ready = st["delegated"] and all(nets[i]["state"] == "ok" for i in need) and _gw6(env)[0] and \
            all(_routed_to(env, nets[i]["expected"], nets[i]["device"])[0] for i in need)
        key = json.dumps([[d["prefix"] for d in st["delegated"]], [(i, nets[i]["expected"], nets[i]["prefixes"])
                                                                    for i in sorted(need)]])
        if (ready and key == seen and polls >= SETTLE_POLLS) or time.time() >= deadline:
            break
        seen = key if ready else None
        env.sleep(SETTLE_S)
    ck("Delegated prefix received", bool(st["delegated"]),
       ", ".join("/%d" % d["length"] for d in st["delegated"]) or "none from the ISP")
    for i in chosen:
        x = st["nets"].get(i) or {}
        if x.get("state") == "no-room":
            ck("%s has a delegated /64" % x.get("name", i), True, "no room in the delegated prefix: stays ULA-only")
        else:
            ck("%s has <prefix>:%s::1/64" % (x.get("name", i), x.get("subnet_id", "?")), x.get("state") == "ok",
               x.get("expected") or x.get("state", ""))
    for i in chosen:
        x = st["nets"].get(i) or {}
        if x.get("state") == "ok":
            ok, where = _routed_to(env, x["expected"], x["device"])
            ck("%s's /64 is routed to %s (not back out of the WAN)" % (x.get("name", i), x["device"]), ok,
               "via %s" % where + ("; removed stale WAN route(s): %s" % ", ".join(dropped) if dropped else ""))
    sync_err = _dns_sync(env, wan)
    if sync_err:
        ck("DNS access list for the prefix", False, sync_err)
    env.sleep(3)
    ra = env.unit("radvd")["active"]
    rc, out = env.run(["radvd", "--configtest", "-C", env.p(man.get("radvd") or V_T().RADVD_CONF)])
    ck("radvd running with the new config", ra == "active" and rc in (0, 127), "radvd %s%s" % (
        ra, "" if rc in (0, 127) else "; configtest: " + (out or "")[-120:]))
    gw, dev = _gw6(env)
    ck("IPv6 default route", bool(gw), ("via %s dev %s" % (gw, dev)) if gw else "missing")
    if base.get("ping6"):
        ck("Router reaches the internet over IPv6", any(env.ping(t, 6) for t in PING6), base["ping6"])
        lan = rec["lan"]["device"]
        g = [a.split("/")[0] for a in env.addrs().get(lan) or [] if V.is_global6(a)]
        if base.get("ping6_lan") and "lan" in chosen:
            ck("Internet over IPv6 from the LAN's global address", bool(g and env.ping(base["ping6"], 6, g[0])),
               "")
    else:
        ck("Router reaches the internet over IPv6", True, "skipped: it did not work before the take-over either")
    if base.get("gw6") and gw:
        ck("IPv6 gateway answers", env.ping("%s%%%s" % (gw, dev), 6), gw)
    lan_now = sorted(set(str(ipaddress.ip_interface(a).network) for a in env.addrs().get(rec["lan"]["device"]) or []
                         if V.is_global6(a)))
    lan_exp = (st["nets"].get("lan") or {}).get("expected") or ""
    if base.get("neigh") and "lan" in chosen:
        if lan_exp and lan_exp in (base.get("lan64") or []) or lan_now == base.get("lan64"):
            hit = None
            for _k in range(8):
                hit = next((n for n in base["neigh"] if env.ping(n, 6)), None)
                if hit:
                    break
                env.sleep(2)
            ck("LAN clients answer on their global IPv6 address", bool(hit),
               "a client that answered before answers again" if hit else "none of the %d that answered before" % len(base["neigh"]))
        else:
            ck("LAN clients answer on their global IPv6 address", True,
               "skipped: the prefix changed, clients renumber from the next router advertisement")
    route4, addrs4 = _v4(env)
    ck("IPv4 default route unchanged", route4 == base["route4"], route4 or "missing")
    ck("IPv4 addresses unchanged", addrs4 == base["addrs4"], "%d addresses" % len(addrs4))
    if base.get("ping4"):
        ck("Internet over IPv4", any(env.ping(t, 4) for t in PING4), base["ping4"])
    lan_addrs = env.addrs().get(rec["lan"]["device"]) or []
    if base.get("ula"):
        ck("LAN keeps its ULA", any(a.split("/")[0] == base["ula"] for a in lan_addrs), base["ula"])
    for s, was in sorted(base.get("dns", {}).items()):
        if was in (0, 3):
            r = _retry(env, lambda s=s: env.dns(s), lambda r: r in (0, 3))
            ck("DNS answers on %s" % s, r in (0, 3), "rcode %s" % r)
    if base.get("dns_gua") and "lan" in chosen:
        # Unbound may still be reloading, and the delegation may just have moved: re-sync the access list
        # (synchronous reload) between tries; report what was allowed when it still fails
        def probe():
            g = [a.split("/")[0] for a in (env.addrs().get(rec["lan"]["device"]) or []) if V.is_global6(a)]
            return (env.dns(base["ula"], g[0]) if g else None), (g[0] if g else "")

        r, src = _retry(env, probe, lambda x: x[0] == 0, between=lambda: _dns_sync(env, wan), tries=DNS_TRIES)
        allow = [l.split()[1] for l in (V._read(env.p(V.UNBOUND_INC)) or "").splitlines()
                 if l.strip().startswith("access-control:")]
        ck("DNS answers queries from the LAN's global prefix", r == 0,
           "rcode %s" % r + ("" if r == 0 else "; source %s; TuxWall's include allows %s" % (
               src or "none", ", ".join(allow) or "nothing")))
    return checks


def _retry(env, fn, good, between=None, tries=5, wait=1):
    r = fn()
    for _k in range(tries - 1):
        if good(r):
            break
        if between:
            between()
        env.sleep(wait)
        r = fn()
    return r


def _dns_sync(env, wan):
    """The helper's pass (TuxWall's Unbound include for the delegation now; synchronous reload)."""
    try:
        st, msg = V.sync(env.root, {"delegated": env.delegated(wan), "addrs": env.addrs(), "procs": env.procs()},
                         env.run)
        return st.get("error") or ""
    except Exception as exc:
        return str(exc)


# ---------------------------------------------------------------- apply

def job():
    with _lock:
        j = copy.deepcopy({k: v for k, v in _job.items() if k not in ("env",)})
    if j.get("expires"):
        j["expires_in"] = max(0, int(j["expires"] - time.time()))
    return j


def _set_job(**kw):
    with _lock:
        _job.update(kw)


def _jlog(msg):
    with _lock:
        _job.setdefault("log", []).append({"t": int(time.time()), "msg": msg})


def start(body, env=None, user="", session_ip="", schedule=None, wait=False, ttl=CONFIRM_S, health_wait=HEALTH_WAIT):
    """POST apply: checks the reviewed plan, then runs the take-over in a
    thread (wait=True: inline, tests). -> (http status, payload)."""
    import assign_apply as A
    env = env or Env()
    body = body if isinstance(body, dict) else {}
    if A.is_locked(env.root):
        return A.locked_response()
    res = analyse(env, {"hint": body.get("hint"), "nets": body.get("nets")})
    if res["managed"] != "outside":
        return 409, {"ok": False, "error": res.get("message") or "Nothing to take over."}
    if not res["ok"]:
        return 400, {"ok": False, "error": "; ".join(res["refusals"] + res["errors"]), "refusals": res["refusals"]}
    if body.get("plan_hash") != res["plan_hash"]:
        return 409, {"ok": False, "error": "The setup changed since the preview; review it again.",
                     "plan_hash": res["plan_hash"]}
    aid = "v6to-" + time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
    entry = {"root": env.root, "kind": "ipv6-takeover", "after_reboot": False, "user": user, "expires": None,
             "confirmable": False, "restore": None, "on_confirm": None}
    if not A.register(aid, entry):
        return 409, {"ok": False, "error": "Another interface change is waiting for confirmation."}
    with _lock:
        _job.clear()
        _job.update(id=aid, phase="applying", log=[], health=[], started=int(time.time()), user=user,
                    choice=res["choice"])
    _audit(env.root, {"event": "ipv6-takeover-start", "id": aid, "user": user, "ip": session_ip,
                      "hash": res["plan_hash"], "choice": res["choice"],
                      "files": [f["path"] for f in res["files"]]})
    args = (env, aid, res, user, schedule, ttl, health_wait)
    if wait:
        _run(*args)
    else:
        threading.Thread(target=_run, args=args, name="ipv6-takeover", daemon=True).start()
    return 200, {"ok": True, "id": aid, "message": "Taking over IPv6: backing up, writing, then checking (up to %d s)."
                 % health_wait}


def _run(env, aid, res, user, schedule, ttl, health_wait):
    import assign_apply as A
    rec_new = json.loads([f for f in res["files"] if f["path"] == V.RECORD][0]["new"])
    bdir = None
    units_before = {}
    try:
        _jlog("Measuring IPv4, DNS and IPv6 before the change.")
        base = baseline(env, V.load_record(env.root))
        units_before = {u: env.unit(u) for u in (SYNC_TIMER, SYNC_SERVICE, V.TIMER)}
        for a in res["units"]:
            if a["unit"] == SYNC_TIMER:
                _jlog("systemctl disable --now %s" % SYNC_TIMER)
                env.run(["systemctl", "disable", "--now", SYNC_TIMER] if a["do"].startswith("disable") else
                        ["systemctl", "stop", SYNC_TIMER])
        for _k in range(30):     # let a running sync pass finish before anything is copied
            if env.unit(SYNC_SERVICE)["active"] != "activating":
                break
            env.sleep(1)
        for a in res["units"]:
            if a["unit"] == SYNC_SERVICE:
                env.run(["systemctl", "disable", "--now", SYNC_SERVICE] if a["do"].startswith("disable") else
                        ["systemctl", "stop", SYNC_SERVICE])
        res2 = analyse(env, res["choice"])    # the sync pass may have just rewritten something
        if res2.get("files_hash") != res["files_hash"] or not res2["ok"]:
            raise _Abort("the setup changed while the helper was stopped; nothing was written", units_before)
        bdir, man = _backup(env, aid, res, units_before, user)
        _jlog("Backup: %s" % bdir[len(env.root):])
        _save_state(env.root, {"status": "pending", "id": aid, "backup": bdir[len(env.root):], "at": int(time.time()),
                               "user": user, "choice": res["choice"]})
        _set_job(backup=bdir[len(env.root):])
        for f in res["files"]:
            full = env.p(f["path"])
            if f["new"] is None:
                if os.path.exists(full):
                    os.unlink(full)
                _jlog("moved aside %s (copy in the backup)" % f["path"])
            else:
                _write(full, f["new"])
                _jlog("wrote %s" % f["path"])
        rc, out = env.run(["radvd", "--configtest", "-C", env.p(man["radvd"])])
        if rc not in (0, 127):
            raise RuntimeError("radvd --configtest failed: %s" % (out or "")[-200:])
        rc, out = env.run(["unbound-checkconf"] + ([env.p("/etc/unbound/unbound.conf")] if env.root else []))
        if rc not in (0, 127):
            raise RuntimeError("unbound-checkconf failed: %s" % (out or "")[-200:])
        log = []
        _reload(env, res["reconfigure"], log, res.get("daemon_reload"))
        log.append(_cmd(env, ["systemctl", "enable", "--now", V.TIMER]))
        for l in log:
            _jlog("%s -> %s" % (l["cmd"], l["rc"]))
        bad = [l for l in log if l["rc"] not in (0,) and not l["cmd"].startswith("reload unbound")]
        if bad:
            raise RuntimeError("%s failed: %s" % (bad[0]["cmd"], bad[0]["output"]))
        _set_job(phase="checking")
        _jlog("Health check (waiting up to %d s for the delegated prefix)." % health_wait)
        checks = health(env, rec_new, man, base, res["choice"]["nets"], time.time() + health_wait,
                        res.get("delegated") or [])
        _set_job(health=checks)
        failed = [c for c in checks if not c["ok"]]
        if failed:
            raise RuntimeError("health check failed: %s" % "; ".join("%s (%s)" % (c["check"], c["detail"])
                                                                     for c in failed))
    except _Abort as exc:
        _set_units(env, exc.units, [])
        A.unregister(aid)
        _set_job(phase="failed", error=str(exc))
        _audit(env.root, {"event": "ipv6-takeover-aborted", "id": aid, "error": str(exc)})
        return
    except Exception as exc:
        _set_job(phase="reverting", error=str(exc))
        _jlog("Failed: %s. Restoring the backup." % exc)
        A.unregister(aid)
        if bdir:
            out = restore(env, bdir, "failed: %s" % exc, user)
        else:
            out = {"ok": True, "verify": []}
            _set_units(env, units_before, [])
        _set_job(phase="reverted", restore=out)
        _jlog("Restored: %s" % ("files byte-identical, units as before" if out.get("ok") else
                                "PROBLEMS: %s" % "; ".join(out.get("verify", []) + out.get("restore_errors", []))))
        return
    after = {f["path"]: _sha(env.p(f["path"])) for f in res["files"] if f["new"] is not None}

    def on_confirm():
        st = read_state(env.root)
        st.update(status="done", confirmed_at=int(time.time()), after=after)
        _save_state(env.root, st)
        _set_job(phase="done", expires=None)
        _audit(env.root, {"event": "ipv6-takeover-confirmed", "id": aid, "user": user})
        return 200, {"ok": True, "id": aid, "confirmed": True}

    def do_restore(reason):
        _set_job(phase="reverting", expires=None)
        out = restore(env, bdir, reason, user)
        _set_job(phase="reverted", restore=out, error="rolled back: %s" % reason)
        if reason == "timeout":
            print("[ipv6-takeover] not confirmed within %d s: restored %s" % (ttl, bdir), flush=True)
        return (200 if out["ok"] else 500), dict(out, id=aid, rolled_back=True)

    A.update(aid, confirmable=True, expires=time.time() + ttl, on_confirm=on_confirm, restore=do_restore)
    _set_job(phase="confirm", expires=time.time() + ttl)
    _jlog("Health check passed. Confirm within %d s or everything is restored." % ttl)
    _audit(env.root, {"event": "ipv6-takeover-applied", "id": aid, "health": checks})
    if schedule:
        schedule(aid, ttl)
    else:
        t = threading.Timer(ttl, A.rollback, args=(aid, "timeout"))
        t.daemon = True
        t.start()


class _Abort(Exception):
    def __init__(self, msg, units):
        Exception.__init__(self, msg)
        self.units = units


# ---------------------------------------------------------------- CLI

def _cli(argv):
    env = Env()
    if not argv or argv[0] not in ("status", "preview", "undo", "restore"):
        print(__doc__.strip().splitlines()[-1].strip())
        return 2
    if argv[0] == "status":
        print(json.dumps({"state": read_state(), "undo": undo_info(env)}, indent=1))
        return 0
    if argv[0] == "preview":
        r = public(analyse(env))
        r.pop("writes", None)
        print(json.dumps(r, indent=1))
        return 0
    if os.geteuid() != 0:
        print("run it as root (sudo)")
        return 1
    if argv[0] == "undo":
        code, out = undo(env, "cli")
    else:
        if len(argv) < 2:
            print("restore needs the backup directory")
            return 2
        out = restore(env, argv[1].rstrip("/"), "manual (cli)", "cli")
        code = 200 if out["ok"] else 500
    print(json.dumps(out, indent=1))
    return 0 if code == 200 else 1


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
