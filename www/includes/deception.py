"""Deception layer: the WAN port-garden honeypot (tarpit), the OpenCanary
decoy services (receiver, status, control, firewall watchdog, library check),
the never-ban guard on every honeypot/canary ban and report, deception
categories and the 24 h ban count. Moved out of api_server.py unchanged
(3.6.0 split): api_server.py serves the routes and starts the honeypot and
the canary firewall watchdog from main().

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__).
"""
import concurrent.futures
import errno
import ipaddress
import itertools
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from collections import OrderedDict

import trap_ctl as _trapctl  # the honeypot trap service's control channel (3.6.3)
import wan as _wan          # WAN lookups (3.6.0 step 3a)

_host = None


def bind(host):
    global _host
    _host = host


class BoundedTTLMap:
    """Thread-safe LRU map with a per-entry TTL (from the last write) and a
    hard size cap. The deception layer keys these by attacker address, so
    they must never grow with the internet (2026-11-19: the honeypot hit
    counter and the canary dedupe map were unbounded)."""

    def __init__(self, maxlen, ttl):
        self.maxlen = max(1, int(maxlen))
        self.ttl = float(ttl)
        self._d = OrderedDict()        # key -> (written_at, value), oldest first
        self._lock = threading.Lock()
        self.evicted = 0

    def _expire(self, now):
        d = self._d
        while d:
            k = next(iter(d))
            if now - d[k][0] < self.ttl:
                break
            del d[k]
            self.evicted += 1

    def get(self, key, now=None):
        now = time.time() if now is None else now
        with self._lock:
            hit = self._d.get(key)
            if hit is None:
                return None
            if now - hit[0] >= self.ttl:
                del self._d[key]
                return None
            return hit[1]

    def set(self, key, value, now=None):
        now = time.time() if now is None else now
        with self._lock:
            self._d.pop(key, None)
            self._d[key] = (now, value)
            self._expire(now)
            while len(self._d) > self.maxlen:
                self._d.popitem(last=False)
                self.evicted += 1

    def pop(self, key, default=None):
        with self._lock:
            hit = self._d.pop(key, None)
            return default if hit is None else hit[1]

    def items(self, now=None):
        now = time.time() if now is None else now
        with self._lock:
            self._expire(now)
            return [(k, v) for k, (_, v) in self._d.items()]

    def clear(self):
        with self._lock:
            self._d.clear()

    def __len__(self):
        with self._lock:
            return len(self._d)


# Deception categories: the decoy knows exactly which fake service was hit,
# so reports carry the port/service instead of falling back to "other".
DECEPTION_SERVICES = {
    21: "FTP", 22: "SSH", 23: "telnet", 25: "SMTP", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 1433: "MSSQL", 1521: "Oracle",
    2323: "telnet", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5555: "ADB", 5900: "VNC", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS",
    9200: "Elasticsearch", 11211: "memcached", 27017: "MongoDB",
}
_DECEPTION_PORT_CATEGORY = {22: "ssh", 3389: "rdp", 25: "spam", 80: "web",
                            443: "web", 8080: "web", 8443: "web"}
# Redis commands scanners use to plant cron jobs / rogue replicas
_REDIS_EXPLOIT_CMDS = ("config", "slaveof", "replicaof", "module", "eval",
                       "flushall", "script")


def deception_service(port):
    try:
        port = int(port)
    except (TypeError, ValueError):
        return "unknown service"
    return DECEPTION_SERVICES.get(port, "port %d" % port)


def deception_category(source, port=None, logtype=None, logdata=None):
    """Report category for a deception catch from what was actually hit:
    honeypot = a bare connection to a fake service (scan, or the service's
    own class for SSH/RDP/web/mail ports); canary = what the emulator saw
    (SSH session, a login against MSSQL/VNC, a Redis exploit command)."""
    try:
        port = int(port) if port not in (None, "") else None
    except (TypeError, ValueError):
        port = None
    if source == "canary":
        lt = int(logtype or 0)
        if lt in (4000, 4001, 4002):
            return "ssh"
        if lt in (9001, 9002, 12001):
            return "bruteforce"
        if lt == 17001:
            # OpenCanary logs the command words as sent ("CONFIG SET",
            # "config get"): the verb is the first token
            words = str((logdata or {}).get("CMD") or "").split()
            return "malware" if words and words[0].lower() in _REDIS_EXPLOIT_CMDS else "scan"
    return _DECEPTION_PORT_CATEGORY.get(port, "scan")


# Deception bans of the last 24 h (Deception status cards): one cheap
# `cscli decisions list --since 24h` (alerts of the last day only), cached.
DECEPTION_BANS_TTL = 120
DECEPTION_BANS_RETRY = 30
_DECEPTION_BANS = {"ts": 0.0, "data": None}
_DECEPTION_BANS_LOCK = threading.Lock()


def _deception_bans_count(raw):
    """Pure: (honeypot, canary) ban decisions in `cscli -o raw` output."""
    honey = canary = 0
    for line in (raw or "").splitlines()[1:]:
        parts = line.strip().split(",")
        if len(parts) < 5 or parts[4] != "ban":
            continue
        reason = parts[3]
        if reason.startswith("honeypot/"):
            honey += 1
        elif reason.startswith("canary/"):
            canary += 1
    return honey, canary


def deception_bans_24h():
    now = time.time()
    with _DECEPTION_BANS_LOCK:
        d = _DECEPTION_BANS["data"]
        if d is not None and now - _DECEPTION_BANS["ts"] < (
                DECEPTION_BANS_TTL if d.get("ok") else DECEPTION_BANS_RETRY):
            return dict(d)
        prev = dict(d) if d else None
    out = {"ok": False, "honeypot": 0, "canary": 0, "total": 0, "at": now}
    try:
        proc = subprocess.run([_host._crowd.CROWDSEC_BIN, "decisions", "list", "-o", "raw",
                               "--limit", "0", "--since", "24h"],
                              capture_output=True, text=True, timeout=_host._crowd.CROWDSEC_TIMEOUT)
        if proc.returncode == 0:
            honey, canary = _deception_bans_count(proc.stdout)
            out.update(ok=True, honeypot=honey, canary=canary, total=honey + canary)
        else:
            out["error"] = (proc.stderr or "cscli failed").strip()[:160]
    except Exception as exc:
        out["error"] = str(exc)[:160]
    if not out["ok"] and prev and prev.get("ok"):
        out = dict(prev, stale=True, error=out.get("error"))   # last good numbers
    with _DECEPTION_BANS_LOCK:
        _DECEPTION_BANS.update(ts=time.time(), data=dict(out))
    return out


# --- Deception never-ban guard (every honeypot/canary ban + report path) -----
# 2026-11-19 (deception phase 1): the honeypot and canary used to ban and
# report any source with only a LAN/self check (and the IPv6 LAN guard
# missed the delegated global prefix). _deception_guard() is now consulted
# by _deception_cscli_ban() and _spawn_report(), i.e. by every path that
# bans or reports a deception catch. 2026-11-22: it also honours the
# CrowdSec allowlists (cached, see _allowlist_cached_nets).
_NEVER_BAN = {"ts": 0.0, "ips": None, "refreshing": False}
_NEVER_BAN_LOCK = threading.Lock()
_NEVER_BAN_TTL = 600


def _never_ban_refresh():
    try:
        ips = frozenset(_host._com._community_never_ban_ips())
    except Exception as exc:
        print("[deception] never-ban refresh failed: %r" % (exc,), flush=True)
        ips = None
    with _NEVER_BAN_LOCK:
        changed = ips is not None and _NEVER_BAN["ips"] is not None and ips != _NEVER_BAN["ips"]
        if ips is not None:
            _NEVER_BAN.update(ts=time.time(), ips=ips)
        _NEVER_BAN["refreshing"] = False
    if changed:
        _deception_guard_changed()
    return ips


def _deception_never_ban_ips():
    """Addresses this router depends on (DNS forwarders, NTP, gateways, own
    interface addresses, resolvers, APT mirrors), cached _NEVER_BAN_TTL. The
    first call loads synchronously; afterwards a stale set is refreshed in
    the background so a canary webhook never waits on DNS lookups."""
    with _NEVER_BAN_LOCK:
        ips, ts = _NEVER_BAN["ips"], _NEVER_BAN["ts"]
        stale = ips is None or time.time() - ts >= _NEVER_BAN_TTL
        start = stale and ips is not None and not _NEVER_BAN["refreshing"]
        if start:
            _NEVER_BAN["refreshing"] = True
    if ips is None:
        return _never_ban_refresh() or frozenset()
    if start:
        try:
            threading.Thread(target=_never_ban_refresh, name="never-ban", daemon=True).start()
        except RuntimeError:
            with _NEVER_BAN_LOCK:
                _NEVER_BAN["refreshing"] = False
    return ips


def _community_published_protected():
    """Collector-published protected ranges from the cached community list
    (no fetch here)."""
    with _host._com.COMMUNITY_BANS_LOCK:
        data = _host._com.COMMUNITY_BANS_CACHE.get("data") or {}
    nets = []
    for r in data.get("protected") or []:
        try:
            nets.append(ipaddress.ip_network(str(r)))
        except ValueError:
            continue
    return nets


# 2026-11-23 (campaign 3, C3-1): a spared source used to stay spared until
# the next restart - the honeypot marked it actioned before the guard ran
# and the canary dedupe swallowed it for an hour, so removing its allowlist
# entry never let the next hit through. The per-IP dedupe maps now remember
# a spared source only as a guard memo {"gen", "at", "why"}: valid while the
# guard generation is unchanged (bumped whenever the allowlist set or the
# never-ban set changes) and for at most DECEPTION_GUARD_RECHECK seconds
# (LAN, WAN and protected-range inputs change without a generation bump).
# An unban or an allowlist add forgets the source's state altogether.
DECEPTION_GUARD_RECHECK = 600
_DECEPTION_GUARD_GEN = {"gen": 0}
_DECEPTION_GUARD_GEN_LOCK = threading.Lock()


def _deception_guard_gen():
    return _DECEPTION_GUARD_GEN["gen"]


def _deception_guard_changed():
    """The allowlist or never-ban set changed: every guard memo is stale."""
    with _DECEPTION_GUARD_GEN_LOCK:
        _DECEPTION_GUARD_GEN["gen"] += 1


def _deception_guard_memo(why, gen, now):
    return {"gen": gen, "at": now, "why": why}


def _deception_guard_memo_fresh(memo, now=None):
    if not isinstance(memo, dict):
        return False
    now = time.time() if now is None else now
    return (memo.get("gen") == _deception_guard_gen()
            and 0 <= now - float(memo.get("at") or 0) < DECEPTION_GUARD_RECHECK)


def _deception_forget(target):
    """Drop the honeypot/canary dedupe state (caught or spared) of every
    source inside `target` (an IP or a network) so its next hit is judged
    afresh. Called after an unban and when an allowlist entry lifts bans.
    -> number of sources forgotten."""
    try:
        net = ipaddress.ip_network(str(target).strip(), strict=False)
        if net.version == 6 and net.prefixlen == 128:
            net = ipaddress.ip_network(_host._plain_ip(net.network_address))
    except ValueError:
        return 0

    def inside(key):
        try:
            a = _host._plain_ip(ipaddress.ip_address(str(key).split("%")[0]))
        except ValueError:
            return False
        return a.version == net.version and a in net

    n = 0
    with HONEY_APPLY_LOCK:
        hits = HONEY_STATE["hits"]
        for k, e in hits.items():
            if inside(k) and isinstance(e, dict) and (e.get("actioned") or e.get("guard")):
                hits.set(k, dict(e, actioned=False, guard=None))
                n += 1
    with CANARY_LOCK:
        for k, _ in CANARY_RECENT.items():
            if inside(k):
                CANARY_RECENT.pop(k)
                n += 1
    return n


def _deception_guard(ip):
    """Why `ip` must never be banned or reported by the deception layer,
    or None when it may be."""
    try:
        addr = _host._plain_ip(ipaddress.ip_address(str(ip or "").strip().split("%")[0]))
    except ValueError:
        return "invalid address"
    s = str(addr)
    allowed = _host._crowd._allowlist_match(addr)
    if allowed:
        return "CrowdSec allowlist %s" % allowed
    if not addr.is_global or addr.is_multicast:
        return "non-global address"
    if _honey_is_lan(s):
        return "LAN/VLAN/VPN address (incl. the delegated IPv6 prefix)"
    if _honey_is_self(s) or _host._is_own_or_recent_wan(s):
        return "this router's own (or recent) WAN address"
    if _host._ip_in_protected(s, community=True):
        return "protected infrastructure range"
    pub = _community_published_protected()
    if pub and _host._ip_in_published(s, pub):
        return "collector-published protected range"
    if s in _deception_never_ban_ips():
        return "infrastructure this router depends on (DNS/NTP/gateway/resolver/APT)"
    return None


def _deception_cscli_ban(ip, duration, reason):
    """The deception layer's only CrowdSec ban call: guard first, return
    code checked. -> (ok, error or None)."""
    why = _deception_guard(ip)
    if why:
        return False, "refused by the never-ban guard: " + why
    try:
        proc = subprocess.run(
            [_host._crowd.CROWDSEC_BIN, "decisions", "add", "--ip", ip,
             "--duration", duration, "--reason", reason],
            capture_output=True, text=True, timeout=_host._crowd.CROWDSEC_TIMEOUT,
        )
    except Exception as exc:
        return False, ("CrowdSec unavailable: %s" % (exc,))[:200]
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "cscli failed").strip().splitlines()
        return False, ("cscli rc=%d: %s" % (proc.returncode, msg[-1] if msg else ""))[:200]
    try:
        _host._crowd._invalidate_crowdsec_decisions_cache(soft=True)
    except Exception:
        pass
    return True, None


def _spawn_report(ip, reason, source, category=""):
    """Queue a ban report (the report-queue worker sends and retries it).

    Guard: _deception_guard() - LAN/VPN (incl. the delegated global v6
    prefix), any WAN address this router holds or recently held (a
    self-capture of the rotated-away address is still a self-capture),
    protected infrastructure and the never-ban set - is never reported, on
    any path.

    Evidence is attached so the tuxwall.org report card reflects the observed
    abuse type instead of how the IP happened to be banned locally:
      1. Suricata first — its verdict replaces the category and the top
         matching signature is appended to the reason.
      2. Otherwise the UFW drop record — the pattern that actually reached
         the firewall (port scan, service probe) becomes the category and
         is appended to the reason.
    """
    why = _deception_guard(ip)
    if why:
        _honey_log("report skipped for {}: {}".format(ip, why))
        return {"ok": False, "reason": why}
    try:
        sur_cat, sur_sig = _host._ids.suricata_evidence_for_ip(ip)
    except Exception:
        sur_cat, sur_sig = ("", "")
    ev_cat, suffix, ufw_ev = "", "", None
    if sur_cat:
        if sur_sig:
            suffix = " — suricata: %s" % sur_sig[:60]
    else:
        # No signature evidence (typical: bare SYNs to closed ports match no
        # rule) — describe the drop pattern the firewall itself recorded.
        try:
            ufw_ev = _host._ids.ufw_evidence_for_ip(ip)
            phrase = _host._ids.ufw_evidence_phrase(ufw_ev)
            mapped = _host._com.report_category_for(phrase, "") if phrase else ""
        except Exception:
            ufw_ev, phrase, mapped = None, "", ""
        if phrase:
            ev_cat = mapped if mapped and mapped != "other" else ""
            suffix = " — %s" % phrase
    if suffix:
        # Keep the evidence inside the collector's 96-char reason cap:
        # trim the suffix first, then the base reason.
        if len(reason) + len(suffix) > 96:
            reason = reason[:max(20, 96 - len(suffix))]
        reason = (reason + suffix)[:96]
    # A deception catch already knows the service it hit (ssh/rdp/web/...):
    # only a generic "scan"/"other" is refined by Suricata or the UFW record.
    if category not in _host._com.REPORT_CATEGORIES or category in ("scan", "other"):
        if sur_cat:
            category = sur_cat
        elif ev_cat:
            category = ev_cat
    try:
        sur_alerts = _host._ids.suricata_alerts_for_ip(ip)
    except Exception:
        sur_alerts = []
    try:
        mon = _host._sec.get_security_monitor()
        hits = int((mon.by_ip.get(ip) or {}).get("count") or 0)
    except Exception:
        hits = 0
    if not hits and ufw_ev:
        # Monitor window missed the IP (e.g. log rotated) — the firewall's
        # own drop count is a fair stand-in.
        hits = ufw_ev["packets"]
    return _host._com.report_ban_to_org(ip, hits, reason, source, category, sur_alerts)


# --- OpenCanary deception services (receiver, status, control) ---------------
# OpenCanary (systemd unit opencanary.service, /opt/opencanary) emulates
# services on the WAN address only. Its Slack-style webhook alerts this
# receiver; any event with a globally routable source IP is definitionally
# hostile (nothing legitimate connects to services that do not exist), so
# sources are auto-banned via CrowdSec and community-reported - the same
# pipeline and the same reasoning as the tarpit.
CANARY_LOG = "/var/log/opencanary/opencanary.log"
CANARY_CONF = "/etc/opencanaryd/opencanary.conf"
CANARY_SERVICE = "opencanary.service"
CANARY_BAN_PREFIX = "canary/"
CANARY_PORTS = (22, 5900, 1433, 6379)    # TCP, WAN IPv4 only (SNMP 161/udp retired 2026-11-19)
CANARY_EVENT_WINDOW = 86400
CANARY_READ_LINES = 300
CANARY_LOGTYPES = {
    4000: "ssh connection",
    4001: "ssh version exchange",
    4002: "ssh login attempt",
    9001: "mssql login",
    9002: "mssql login",
    12001: "vnc connection",
    13001: "snmp command",
    17001: "redis command",
}
# Canary ban counts must not scan the whole decision table: with a few
# thousand decisions `cscli decisions list --limit 0` takes 10-15s, which
# blocked every dashboard poll (the card appeared stuck/disabled). Decisions
# carry a scenario (canary/<event>), so one cheap filtered query per known
# canary scenario is exact enough and returns in milliseconds. The result is
# display-only, so a short cache is fine.
CANARY_BAN_SCENARIOS = tuple(sorted({
    "canary/" + str(v).replace(" ", "-")
    for v in CANARY_LOGTYPES.values()
}))
CANARY_BAN_TTL = 60
CANARY_BAN_WARM = 300         # the canary watchdog keeps the count at most this old
CANARY_BAN_WORKERS = 4        # the per-scenario queries run concurrently
# ts: last good snapshot (count None until the first one), running: one
# refresh in flight at a time. Served stale-while-revalidate: the card never
# waits for cscli (7 sequential queries took ~6 s on a busy router).
CANARY_BAN_CACHE = {"ts": 0.0, "count": None, "last_ip": None, "running": False, "failed_at": 0.0}
CANARY_BAN_LOCK = threading.Lock()


def _canary_ban_query(scenario):
    """(decision lines for one canary scenario) or None on failure."""
    try:
        proc = subprocess.run(
            [_host._crowd.CROWDSEC_BIN, "decisions", "list", "-o", "raw",
             "--limit", "0", "-s", scenario],
            capture_output=True, text=True,
            timeout=min(_host._crowd.CROWDSEC_TIMEOUT, 5))
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    return (proc.stdout or "").splitlines()[1:]


def _canary_ban_refresh():
    """One full snapshot (all canary scenarios, concurrently); a partial
    failure never replaces a good count with a low one."""
    count, failed = 0, False
    newest, last_ip = -1, None
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=CANARY_BAN_WORKERS,
                                                   thread_name_prefix="canary-bans") as pool:
            results = list(pool.map(_canary_ban_query, CANARY_BAN_SCENARIOS))
    except Exception:
        results = [None]
    for scenario, lines in zip(CANARY_BAN_SCENARIOS, results):
        if lines is None:
            failed = True
            continue
        for line in lines:
            parts = line.strip().split(",")
            if len(parts) > 3 and parts[3] == scenario:
                count += 1
                try:
                    decision_id = int(parts[0])
                except (TypeError, ValueError):
                    decision_id = -1
                if decision_id > newest:
                    newest = decision_id
                    last_ip = parts[2].replace("Ip:", "") or last_ip
    with CANARY_BAN_LOCK:
        if not failed and len(results) == len(CANARY_BAN_SCENARIOS):
            CANARY_BAN_CACHE.update(ts=time.time(), count=count, last_ip=last_ip)
        else:
            CANARY_BAN_CACHE["failed_at"] = time.time()
        CANARY_BAN_CACHE["running"] = False


def _canary_ban_kick(max_age=CANARY_BAN_TTL):
    """Start a background refresh when the snapshot is older than max_age
    (and the last failure is not brand new); never more than one."""
    now = time.time()
    with CANARY_BAN_LOCK:
        if CANARY_BAN_CACHE["running"] or now - CANARY_BAN_CACHE["ts"] < max_age \
                or now - CANARY_BAN_CACHE["failed_at"] < 15:
            return False
        CANARY_BAN_CACHE["running"] = True
    try:
        threading.Thread(target=_canary_ban_refresh, name="canary-bans", daemon=True).start()
    except Exception:
        with CANARY_BAN_LOCK:
            CANARY_BAN_CACHE["running"] = False
        return False
    return True


def _canary_ban_snapshot():
    """(active canary decisions or None while the first count is pending,
    newest banned IP, checked_at) - never waits: a stale value is returned
    and a refresh starts in the background."""
    _canary_ban_kick()
    with CANARY_BAN_LOCK:
        return CANARY_BAN_CACHE["count"], CANARY_BAN_CACHE["last_ip"], CANARY_BAN_CACHE["ts"] or None


CANARY_RECENT_TTL = 3600
CANARY_RECENT_MAX = 8192
CANARY_RECENT = BoundedTTLMap(CANARY_RECENT_MAX, CANARY_RECENT_TTL)   # ip -> handled at
CANARY_LOCK = threading.Lock()
# OpenCanary modules whose evidence is UDP (spoofable source address).
# The SNMP decoy was retired on 2026-11-19 (owner decision); any UDP event
# that still arrives is logged and never banned or reported.
CANARY_UDP_LOGTYPES = (13001,)


def _canary_token():
    try:
        with open(_host.CANARY_TOKEN_FILE, "r") as f:
            return f.read().strip()
    except OSError:
        return ""


def ensure_canary_token():
    """Create the shared webhook token on first use."""
    tok = _canary_token()
    if tok:
        return tok
    tok = secrets.token_hex(24)
    os.makedirs(os.path.dirname(_host.CANARY_TOKEN_FILE), exist_ok=True)
    with open(_host.CANARY_TOKEN_FILE, "w") as f:
        f.write(tok)
    try:
        os.chmod(_host.CANARY_TOKEN_FILE, 0o600)
    except OSError:
        pass
    return tok


def _infra_exempt_ips():
    """IPs whose services the box depends on: unbound's forward-zone
    resolvers and chrony's NTP servers, read from their actual configs.
    Updated on each call (cheap: two small file reads)."""
    ips = set()
    # unbound forward-zone addresses
    try:
        for conf in sorted(os.listdir("/etc/unbound/unbound.conf.d")):
            if not conf.endswith(".conf"):
                continue
            with open(os.path.join("/etc/unbound/unbound.conf.d", conf)) as f:
                for line in f:
                    m = re.match(r"\s*forward-addr:\s*([0-9a-fA-F:.]+)", line)
                    if m:
                        try:
                            ips.add(str(ipaddress.ip_address(m.group(1))))
                        except ValueError:
                            pass
    except OSError:
        pass
    # chrony NTP servers: read every config surface (main conf,
    # sources.d/, conf.d/, and the sourcedir directives that pull them in)
    chrony_hosts = set()
    try:
        for conf_path in ["/etc/chrony/chrony.conf"]:
            # walk the sourcedir/confdir includes
            with open(conf_path) as f:
                for line in f:
                    m = re.match(r"\s*sourcedir\s+(\S+)", line)
                    if m:
                        import glob as _g
                        for src in sorted(_g.glob(m.group(1) + "/*")):
                            try:
                                with open(src) as sf:
                                    for sl in sf:
                                        hm = re.match(
                                            r"\s*(?:server|pool)\s+(\S+)", sl)
                                        if hm:
                                            chrony_hosts.add(
                                                hm.group(1).split()[0])
                            except OSError:
                                continue
                    m = re.match(r"\s*(?:server|pool)\s+(\S+)", line)
                    if m:
                        chrony_hosts.add(m.group(1).split()[0])
        # also scan sources.d and conf.d directly (some distros put
        # pools there without a sourcedir directive reaching them)
        for d in ("/etc/chrony/sources.d", "/etc/chrony/conf.d"):
            if os.path.isdir(d):
                for fn in os.listdir(d):
                    fp = os.path.join(d, fn)
                    try:
                        with open(fp) as f:
                            for line in f:
                                m = re.match(r"\s*(?:server|pool)\s+(\S+)", line)
                                if m:
                                    chrony_hosts.add(m.group(1).split()[0])
                    except OSError:
                        continue
    except OSError:
        pass
    # resolve every hostname to IPs
    for host in chrony_hosts:
        host = host.rstrip(".")
        try:
            ipaddress.ip_address(host)
            ips.add(host)
            continue
        except ValueError:
            pass
        try:
            answers = subprocess.run(
                ["getent", "ahostsv4", host],
                capture_output=True, text=True, timeout=3).stdout
            for ans in answers.splitlines():
                addr = ans.split()[0]
                try:
                    ipaddress.ip_address(addr)
                    ips.add(addr)
                except ValueError:
                    continue
        except Exception:
            continue
    return ips


def _is_infra_ip(ip):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return ip in _infra_exempt_ips()


def handle_canary_hit(body):
    """Parse an OpenCanary webhook alert; ban + report global sources that
    pass the never-ban guard (TCP evidence only)."""
    fields = {}
    atts = body.get("attachments") if isinstance(body, dict) else None
    if isinstance(atts, list) and atts and isinstance(atts[0], dict):
        for f in atts[0].get("fields", []) or []:
            if isinstance(f, dict) and f.get("title") is not None:
                fields[str(f["title"])] = f.get("value")
    if not fields:
        return {"ok": False, "error": "unrecognized payload"}
    try:
        logtype = int(fields.get("logtype") or 0)
    except (TypeError, ValueError):
        logtype = 0
    ip = str(fields.get("src_host") or "").strip()
    what = CANARY_LOGTYPES.get(logtype, "deception service event %s" % logtype)
    if not ip:
        return {"ok": True, "ignored": True, "message": "no source host"}
    try:
        if not ipaddress.ip_address(ip).is_global:
            return {"ok": True, "ignored": True, "message": "non-global source"}
    except ValueError:
        return {"ok": False, "error": "invalid source host"}
    if _honey_is_self(ip):
        return {"ok": True, "ignored": True, "message": "self"}
    # 2026-11-09 audit: UDP-source evidence (SNMP, logtype 13001) is
    # SPOOFABLE - one forged packet with a fake source would earn a ban.
    # The SNMP decoy is retired (2026-11-19); UDP evidence is never acted on.
    if logtype in CANARY_UDP_LOGTYPES:
        _honey_log("canary: ignored UDP event from {} ({}) - spoofable source, "
                   "never banned or reported".format(ip, what))
        return {"ok": True, "ignored": True, "ip": ip, "local_only": True,
                "message": "UDP evidence is spoofable - never banned"}
    try:
        port = int(fields.get("dst_port") or 0)
    except (TypeError, ValueError):
        port = 0
    with CANARY_LOCK:
        now = time.time()
        last = CANARY_RECENT.get(ip, now)
        if isinstance(last, dict):
            # spared earlier: same answer while the guard inputs are unchanged
            if _deception_guard_memo_fresh(last, now):
                return {"ok": True, "ignored": True, "ip": ip, "guard": last.get("why"),
                        "message": "never banned: %s" % last.get("why")}
        elif last and now - last < CANARY_RECENT_TTL:
            return {"ok": True, "ignored": True, "message": "recently handled"}
        CANARY_RECENT.set(ip, now, now)
    gen = _deception_guard_gen()
    why = _deception_guard(ip)
    if why:
        with CANARY_LOCK:
            CANARY_RECENT.set(ip, _deception_guard_memo(why, gen, now), now)
        with HONEY_APPLY_LOCK:
            HONEY_STATE["stats"]["guarded"] = HONEY_STATE["stats"].get("guarded", 0) + 1
        _honey_log("canary: {} NOT banned/reported ({}) - {}".format(ip, what, why))
        return {"ok": True, "ignored": True, "ip": ip, "guard": why,
                "message": "never banned: " + why}
    ok, err = _deception_cscli_ban(ip, _host._crowd.CUSTOM_BLOCKLIST_DURATION,
                                   "canary/" + what.replace(" ", "-"))
    if ok:
        _honey_log("canary: auto-banned {} ({})".format(ip, what))
    else:
        _honey_log("canary: {} NOT banned locally ({}): {}".format(ip, what, err))
    logdata = fields.get("logdata")
    if isinstance(logdata, str):
        try:
            logdata = json.loads(logdata)
        except ValueError:
            logdata = {}
    svc = deception_service(port) if port else "canary"
    reason = "canary: %s (%s%s)" % (what, svc, " %d/tcp" % port if port else "")
    _spawn_report(ip, reason, "canary",
                  deception_category("canary", port, logtype,
                                     logdata if isinstance(logdata, dict) else {}))
    out = {"ok": True, "banned": ok, "ip": ip, "message": what}
    if not ok:
        out["ban_error"] = err
    return out


def _canary_event_detail(logtype, logdata):
    """Human one-liner per event, credentials included where captured."""
    d = logdata if isinstance(logdata, dict) else {}
    if logtype == 4002:
        return "creds {}/{} ({})".format(
            d.get("USERNAME", "?"), d.get("PASSWORD", "?"),
            str(d.get("REMOTEVERSION") or "?").split("-")[-1][:24])
    if logtype == 17001:
        return "CMD {} {}".format(d.get("CMD", "?"), str(d.get("ARGS", ""))[:40]).strip()
    if logtype == 4001:
        return str(d.get("REMOTEVERSION") or "?")[:48]
    parts = []
    for k in sorted(d):
        v = str(d[k])
        if len(v) > 40:
            v = v[:37] + "..."
        parts.append("{}={}".format(k, v))
        if len(parts) >= 3:
            break
    return " ".join(parts) if parts else "connection"


CANARY_TAIL_BYTES = 512 * 1024
CANARY_VIEW_TTL = 10
_CANARY_VIEW = {"ts": 0.0, "data": None}
_CANARY_VIEW_LOCK = threading.Lock()


def _canary_tail_lines(path, max_bytes, max_lines):
    """The last max_lines complete lines of a file, reading at most
    max_bytes from its end (the log is never read whole)."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        start = max(0, size - max_bytes)
        f.seek(start)
        data = f.read(max_bytes)
    lines = data.decode("utf-8", "replace").splitlines()
    if start and lines:
        lines = lines[1:]          # first line is partial
    return lines[-max_lines:]


def build_canary():
    """Cached (CANARY_VIEW_TTL) view of _build_canary(): every Security poll
    used to re-read the whole opencanary.log."""
    now = time.time()
    with _CANARY_VIEW_LOCK:
        data = _CANARY_VIEW["data"]
        if data is None or now - _CANARY_VIEW["ts"] >= CANARY_VIEW_TTL:
            data = None
    if data is None:
        data = _build_canary()
        with _CANARY_VIEW_LOCK:
            _CANARY_VIEW.update(ts=time.time(), data=data)
    # live parts on top of the cached view: the ban count arrives on the
    # next poll after its background refresh, the library job as it runs
    ban_count, last_ban_ip, bans_at = _canary_ban_snapshot()
    return dict(data, bans_active=ban_count, last_ban_ip=last_ban_ip, bans_checked_at=bans_at,
                bans_pending=ban_count is None, libs=canary_libs_status(),
                installed=_canary_can_manage(), install=_canary_install_snapshot(admin=False))


def _build_canary():
    """Deception-services overview: emulated ports, events (with captured
    credentials), CrowdSec bans originated by the canary, and stat-card
    counters matching the honeypot card's grid."""
    active = False
    try:
        proc = subprocess.run(
            ["systemctl", "is-active", CANARY_SERVICE],
            capture_output=True, text=True, timeout=5)
        active = (proc.stdout or "").strip() == "active"
    except Exception:
        pass

    modules, ports = [], []
    try:
        with open(CANARY_CONF, "r") as f:
            conf = json.load(f)
        for k, v in conf.items():
            if k.endswith(".enabled") and v:
                name = k.rsplit(".", 1)[0]
                modules.append({"name": name, "port": conf.get(name + ".port")})
    except (OSError, ValueError):
        pass
    modules.sort(key=lambda m: m["port"] or 0)

    events = []
    total_24h = sources_24h = creds_24h = 0
    seen = set()
    now = time.time()
    try:
        lines = _canary_tail_lines(CANARY_LOG, CANARY_TAIL_BYTES, CANARY_READ_LINES)
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if not isinstance(e, dict) or e.get("src_host") in ("", None):
                continue
            ts = e.get("local_time_adjusted") or e.get("utc_time") or ""
            try:
                epoch = time.mktime(time.strptime(ts.split(".")[0], "%Y-%m-%d %H:%M:%S"))
            except (ValueError, TypeError):
                epoch = now
            logtype = e.get("logtype")
            if logtype in (1000, 1001, 1002, 1003, 1004, 1005):
                continue    # service bookkeeping, not attacks
            if now - epoch <= CANARY_EVENT_WINDOW:
                total_24h += 1
                seen.add(e.get("src_host"))
                if logtype == 4002:
                    creds_24h += 1
            events.append({
                "ts": epoch,
                "src": e.get("src_host"),
                "dst_port": e.get("dst_port"),
                "service": CANARY_LOGTYPES.get(logtype, "event %s" % logtype),
                "detail": _canary_event_detail(
                    logtype, e.get("logdata") if isinstance(e.get("logdata"), dict) else {}),
            })
    except OSError:
        pass
    sources_24h = len(seen)
    events.sort(key=lambda e: -e["ts"])
    events = events[:25]

    # WAN ports the watchdog last saw bound AND opened (every 60 s)
    with CANARY_FW_LOCK:
        fw_last = dict(CANARY_FW_STATE.get("last") or {})
    listening = sorted(int(p) for p in (fw_last.get("open_ports") or []))

    return {
        "ok": True,
        "active": active,
        "service": CANARY_SERVICE,
        "modules": modules,
        "listening_ports": (listening if fw_last.get("ok") and not fw_last.get("skipped")
                            else None),
        "listening_checked_at": fw_last.get("at"),
        "events_24h": total_24h,
        "sources_24h": sources_24h,
        "creds_24h": creds_24h,
        "events": events,
        "hint": None if active else
                "opencanary.service is not active - no emulators are listening",
    }


def _canary_can_manage():
    """True if this host runs the canary (unit + config present)."""
    return os.path.exists("/etc/systemd/system/opencanary.service")


def set_canary_enabled(enabled):
    """Enable or disable the canary service with matching firewall rules.

    Enable: start the service first, then open WAN rules only for the
    ports it actually bound (bind-first, the tarpit's invariant). Disable:
    stop the service and close exactly its rules - the tarpit's ports and
    every other rule stay untouched. Both go through _canary_fw_reconcile()
    (IPv4-only rules: the canary binds the WAN IPv4 only).
    """
    if not _canary_can_manage():
        return {"ok": False, "error": "opencanary is not installed on this host"}
    with _CANARY_VIEW_LOCK:
        _CANARY_VIEW.update(ts=0.0, data=None)
    if enabled:
        try:
            subprocess.run(["systemctl", "enable", "--now", CANARY_SERVICE],
                           capture_output=True, text=True, timeout=30)
            time.sleep(4)     # let the emulators bind before opening rules
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        res = _canary_fw_reconcile(force=True)
        opened = sorted(set(res.get("open_ports") or []))
        _honey_log("canary enabled (ports {})".format(opened))
        return {"ok": True, "enabled": True, "ports": opened}
    try:
        subprocess.run(["systemctl", "disable", "--now", CANARY_SERVICE],
                       capture_output=True, text=True, timeout=30)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    res = _canary_fw_reconcile(force=True)
    closed = sorted({r[1] for r in res.get("removed") or []})
    _honey_log("canary disabled (ports closed: {})".format(closed))
    return {"ok": True, "enabled": False, "ports": closed}


# --- Honeypot (OpenCanary venv) library check + update (3.4.1) ---------------
# Weekly from the incident monitor (canary_libs.py: installed versions ->
# OSV advisories -> PyPI update plan, outbound only), cached in
# CANARY_LIBS_FILE; incident canary:libs while the canary runs with
# vulnerable libraries. The admin update runs canary-libs-update.py as a
# transient unit outside the sandbox (/opt is written, opencanary restarts):
# backup, test copy on loopback, apply, verify, automatic rollback.
CANARY_LIBS_FILE = "/var/lib/tuxwall/canary-libs.json"
CANARY_LIBS_HELPER = "/usr/local/share/tuxwall/scripts/canary-libs-update.py"
CANARY_LIBS_UNIT = "tuxwall-canary-libs"
CANARY_LIBS_SYSTEMD_RUN = "/usr/bin/systemd-run"
CANARY_LIBS_TIMEOUT = 1200
CANARY_LIBS_PLAN_MAX_AGE = 86400
_CANARY_LIBS_LOCK = threading.Lock()
_CANARY_LIBS_JOB = {"running": False}
_CANARY_LIBS_STATE = {"data": None}


def _canary_libs_load():
    with _CANARY_LIBS_LOCK:
        if _CANARY_LIBS_STATE["data"] is None:
            try:
                with open(CANARY_LIBS_FILE) as f:
                    data = json.load(f)
                _CANARY_LIBS_STATE["data"] = data if isinstance(data, dict) else {}
            except (OSError, ValueError):
                _CANARY_LIBS_STATE["data"] = {}
        return dict(_CANARY_LIBS_STATE["data"])


def _canary_libs_save(**changes):
    with _CANARY_LIBS_LOCK:
        data = dict(_CANARY_LIBS_STATE["data"] or {})
        data.update(changes)
        _CANARY_LIBS_STATE["data"] = data
        try:
            os.makedirs(os.path.dirname(CANARY_LIBS_FILE), exist_ok=True)
            tmp = CANARY_LIBS_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(data, f)
            os.chmod(tmp, 0o644)
            os.replace(tmp, CANARY_LIBS_FILE)
        except OSError as exc:
            print("[canary-libs] cannot save %s: %s" % (CANARY_LIBS_FILE, exc), flush=True)


def _canary_libs_installed():
    return _host._clibs is not None and os.path.isfile(os.path.join(_host._clibs.VENV, "bin", "python"))


def _canary_libs_check_run(who):
    now = time.time()
    _canary_libs_save(attempted_at=int(now))
    try:
        conf = _canary_conf_data()
    except Exception:
        conf = {}
    state = _canary_libs_load()
    cache = state.get("advisory_cache") if isinstance(state.get("advisory_cache"), dict) else {}
    try:
        res = _host._clibs.check(conf=conf, cache=cache)
    except Exception as exc:
        res = {"ok": False, "checked_at": int(now), "error": "check failed: %s" % exc}
    keep = {}
    for p in res.get("vulnerable") or []:
        for a in p.get("advisories") or []:
            for k, v in cache.items():
                if k.split("@", 1)[0] in [a.get("id")] + list(a.get("aliases") or []):
                    keep[k] = v
    if res.get("ok"):
        _canary_libs_save(result=res, advisory_cache=keep)
    else:
        _canary_libs_save(last_error={"at": int(now), "error": res.get("error") or "check failed"})
    print("[canary-libs] check (%s): %s" % (who, "%d vulnerable of %d packages" % (
        len(res.get("vulnerable") or []), res.get("packages") or 0) if res.get("ok") else res.get("error")),
        flush=True)
    with _CANARY_LIBS_LOCK:
        _CANARY_LIBS_JOB.update(running=False, finished=int(time.time()), ok=bool(res.get("ok")),
                                message="" if res.get("ok") else str(res.get("error") or "")[:300])


def _canary_libs_start(kind, target, args=(), extra=None):
    with _CANARY_LIBS_LOCK:
        if _CANARY_LIBS_JOB.get("running"):
            return False
        _CANARY_LIBS_JOB.clear()
        _CANARY_LIBS_JOB.update(running=True, kind=kind, started=int(time.time()), finished=None,
                                ok=None, message="", **(extra or {}))
    threading.Thread(target=target, args=args, name="canary-libs-" + kind, daemon=True).start()
    return True


def canary_libs_check_post(who):
    if not _canary_libs_installed():
        return 409, {"ok": False, "error": "OpenCanary is not installed on this router"}
    if not _canary_libs_start("check", _canary_libs_check_run, (who,)):
        return 409, {"ok": False, "error": "A library check or update is already running"}
    return 202, {"ok": True, "started": "check"}


def _canary_libs_cmd(specs):
    cmd = [sys.executable, CANARY_LIBS_HELPER] + list(specs)
    if os.path.exists(CANARY_LIBS_SYSTEMD_RUN) and os.path.isdir("/run/systemd/system"):
        return [CANARY_LIBS_SYSTEMD_RUN, "--wait", "--pipe", "--collect", "--quiet",
                "--unit=" + CANARY_LIBS_UNIT, "--description=TuxWall: OpenCanary library update",
                "-p", "RuntimeMaxSec=%d" % CANARY_LIBS_TIMEOUT] + cmd
    return cmd


def _canary_libs_parse(rc, output):
    """(ok, message, result) of a helper run; message is one plain line."""
    result = {}
    for line in str(output or "").splitlines():
        if line.startswith("RESULT "):
            try:
                result = json.loads(line[7:])
            except ValueError:
                result = {}
    if rc == 0 and result.get("ok"):
        return True, "Updated: %s" % ", ".join(result.get("specs") or []), result
    if rc is None:
        return False, "The update did not finish in time - check `systemctl status opencanary`", result
    err = str(result.get("error") or "").strip() or "the update helper failed (exit %s)" % rc
    if rc == 1:
        return False, "Not updated (nothing changed): %s" % err, result
    if rc == 2:
        return False, "Update failed and was rolled back - the previous libraries run again: %s" % err, result
    if rc == 3:
        return False, ("Update failed and the ROLLBACK FAILED - the canary needs attention (backup %s): %s"
                       % (result.get("backup") or "?", err)), result
    return False, err, result


def _canary_libs_update_run(specs, who):
    rc, out = None, ""
    try:
        p = subprocess.run(_canary_libs_cmd(specs), capture_output=True, text=True,
                           timeout=CANARY_LIBS_TIMEOUT + 60, check=False)
        rc, out = p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        rc = None
    except Exception as exc:
        rc, out = 4, "RESULT " + json.dumps({"ok": False, "error": "could not run the helper (%s)"
                                             % exc.__class__.__name__})
    ok, msg, result = _canary_libs_parse(rc, out)
    print("[canary-libs] update by %s: %s" % (who, msg), flush=True)
    _honey_log("canary libraries %s by %s" % ("updated (%s)" % ", ".join(specs) if ok else "not updated", who))
    steps = [ln[len("canary-libs: "):][:200] for ln in out.splitlines() if ln.startswith("canary-libs: ")][-12:]
    _canary_libs_save(update={"at": int(time.time()), "by": who, "ok": ok, "message": msg[:500],
                              "specs": list(specs), "steps": steps,
                              "rolled_back": bool(result.get("rolled_back"))})
    with _CANARY_LIBS_LOCK:
        _CANARY_LIBS_JOB.update(running=False, finished=int(time.time()), ok=ok, message=msg[:500])
    with _CANARY_VIEW_LOCK:
        _CANARY_VIEW.update(ts=0.0, data=None)
    # fresh advisories for the new versions (also after a rollback)
    _canary_libs_start("check", _canary_libs_check_run, ("after update",))


def canary_libs_update_post(body, who):
    if not _canary_libs_installed():
        return 409, {"ok": False, "error": "OpenCanary is not installed on this router"}
    if body.get("confirm") is not True:
        return 400, {"ok": False, "error": "confirm must be true"}
    if not os.path.isfile(CANARY_LIBS_HELPER):
        return 409, {"ok": False, "error": "canary-libs-update.py is missing - update TuxWall"}
    res = (_canary_libs_load().get("result") or {})
    if not res.get("ok") or time.time() - float(res.get("checked_at") or 0) > CANARY_LIBS_PLAN_MAX_AGE:
        return 409, {"ok": False, "error": "The last library check is older than a day - run Check now first"}
    specs = [s for s in (res.get("updatable") or []) if isinstance(s, str)]
    if not specs:
        return 409, {"ok": False, "error": "No library update can be applied right now"}
    if not _canary_libs_start("update", _canary_libs_update_run, (specs, who), {"specs": specs}):
        return 409, {"ok": False, "error": "A library check or update is already running"}
    print("[canary-libs] update started by %s: %s" % (who, " ".join(specs)), flush=True)
    return 202, {"ok": True, "started": "update", "specs": specs}


def canary_libs_status():
    """The OpenCanary card's library block (viewer-safe: versions and
    advisory ids only, no paths)."""
    if not _canary_libs_installed():
        return {"installed": False}
    st = _canary_libs_load()
    res = st.get("result") or {}
    with _CANARY_LIBS_LOCK:
        job = {k: _CANARY_LIBS_JOB.get(k) for k in ("running", "kind", "started", "finished", "ok",
                                                    "message", "specs")}
    return {
        "installed": True,
        "checked_at": res.get("checked_at") if res.get("ok") else None,
        "packages": res.get("packages") or 0,
        "vulnerable": res.get("vulnerable") or [],
        "updatable": res.get("updatable") or [],
        "severity": res.get("severity"),
        "last_error": st.get("last_error") if (st.get("last_error") or {}).get("at", 0) >
        (res.get("checked_at") or 0) else None,
        "update": st.get("update"),
        "job": job,
        "min_release_age_days": _host._clibs.MIN_RELEASE_AGE_DAYS,
    }


def _canary_libs_conditions():
    """Schedules the weekly check; canary:libs while the canary runs with
    libraries that have advisories."""
    if not _canary_libs_installed():
        return {}
    st = _canary_libs_load()
    if _host._clibs.due(st):
        _canary_libs_start("check", _canary_libs_check_run, ("weekly",))
    inc = _host._clibs.incident(st.get("result"))
    if not inc:
        return {}
    return {"canary:libs": inc} if _canary_service_active() else {}


def _canary_service_active():
    try:
        return subprocess.run(["systemctl", "is-active", "--quiet", CANARY_SERVICE],
                              capture_output=True, timeout=5).returncode == 0
    except Exception:
        return True


# --- Install canaries (Security > Deception, admin; 3.7.x) --------------------
# The package ships the OpenCanary deployment inactive under
# CANARY_INSTALL_DIR; nothing runs it at package install. POST
# /api/security/canary/install (admin, same Origin, {"confirm": true}; nothing
# from the body reaches a command line) checks the preconditions, then runs the
# fixed script with no arguments as root in the transient unit
# CANARY_INSTALL_UNIT (outside the API sandbox: apt writes /usr, the script
# writes /etc/systemd/system, /opt, ufw), streams its output in a background
# thread and keeps the job state here and in CANARY_INSTALL_STATE_FILE.
# One job at a time (lock + fixed unit name); a POST while one runs returns it.
# The script's own preflight stays the authority; it undoes a failed run itself
# (service disabled, its WAN rules removed, the unit removed again).
CANARY_INSTALL_DIR = "/usr/local/share/tuxwall/scripts/opencanary"
CANARY_INSTALL_SCRIPT = CANARY_INSTALL_DIR + "/deploy-opencanary.sh"
CANARY_INSTALL_TMPL = CANARY_INSTALL_DIR + "/opencanary.conf.tmpl"
CANARY_INSTALL_UNIT = "tuxwall-canary-install"
CANARY_INSTALL_SYSTEMD_RUN = "/usr/bin/systemd-run"
CANARY_INSTALL_BASH = "/bin/bash"
CANARY_INSTALL_TIMEOUT = 1200
CANARY_INSTALL_STATE_FILE = "/var/lib/tuxwall/canary-install.json"
CANARY_INSTALL_PYPI = ("pypi.org", 443)
CANARY_INSTALL_PREFLIGHT_TTL = 30
CANARY_INSTALL_TAIL = 40
# (n, the script's "== n/6 <title> ==" title (its start), label shown on the page);
# tools/canary_install_check.py keeps this table and the script in step
CANARY_INSTALL_STEPS = (
    (1, "system user + directories", "Create the opencanary system user"),
    (2, "venv + opencanary", "Download OpenCanary and scapy from PyPI"),
    (3, "config template + renderer + webhook handler", "Install the config, renderer and webhook handler"),
    (4, "dashboard receiver", "Connect the canary to the dashboard"),
    (5, "systemd unit + start the canary", "Install the service and start the canary"),
    (6, "firewall: open WAN IPv4 rules", "Open WAN IPv4 rules for the ports it bound"),
)
_CANARY_INSTALL_STEP_RE = re.compile(r"^== ([1-6])/6 (.*?) ==\s*$")
_CANARY_INSTALL_PHASE_RE = re.compile(r"^== (preflight|egress containment|cleanup)\b")
_CANARY_INSTALL_LOCK = threading.Lock()
_CANARY_INSTALL_JOB = {"loaded": False}
_CANARY_INSTALL_PRE = {"ts": 0.0, "data": None}


def _canary_install_versions():
    """{"opencanary": X, "scapy": Y} from the shipped script's pinned
    versions (the one place they are set)."""
    out = {}
    try:
        with open(CANARY_INSTALL_SCRIPT, encoding="utf-8", errors="replace") as f:
            text = f.read(65536)
    except OSError:
        return out
    for key, name in (("OPENCANARY_VERSION", "opencanary"), ("SCAPY_VERSION", "scapy")):
        m = re.search(r"^%s=([0-9][0-9A-Za-z.]*)\s*$" % key, text, re.M)
        if m:
            out[name] = m.group(1)
    return out


def _canary_install_ports():
    """[{"name", "port"}] TCP decoys the shipped template enables (the
    retired SNMP/UDP module never counts), sorted by port."""
    try:
        with open(CANARY_INSTALL_TMPL, encoding="utf-8") as f:
            conf = json.load(f)
    except (OSError, ValueError):
        return []
    out = []
    for k, v in conf.items() if isinstance(conf, dict) else ():
        if not (isinstance(k, str) and k.endswith(".enabled") and v is True):
            continue
        name = k[:-len(".enabled")]
        if name in CANARY_UDP_MODULES:
            continue
        try:
            port = int(conf.get(name + ".port"))
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            out.append({"name": name, "port": port})
    return sorted(out, key=lambda m: m["port"])


def _canary_install_conflicts(ports, wan_ip, ss_out):
    """{port: program} for decoy ports another listener blocks: anything but
    twistd on 0.0.0.0 / [::] / * / the WAN IPv4 (the script's preflight rule)."""
    taken = {}
    want = {int(p) for p in ports}
    for line in (ss_out or "").splitlines():
        f = line.split()
        if len(f) < 4 or "twistd" in line:
            continue
        addr, _, port = f[3].rpartition(":")
        try:
            port = int(port)
        except ValueError:
            continue
        if port not in want or port in taken:
            continue
        if addr in ("0.0.0.0", "[::]", "*") or (wan_ip and addr == wan_ip):
            m = re.search(r'\(\("([^"]+)"', line)
            taken[port] = m.group(1) if m else "another program"
    return taken


def _canary_install_reachable():
    try:
        socket.create_connection(CANARY_INSTALL_PYPI, timeout=5).close()
        return True
    except OSError:
        return False


def _canary_install_preflight(force=False):
    """The preconditions, each {"id", "ok", "label", "message"}; cached for
    CANARY_INSTALL_PREFLIGHT_TTL (one DNS lookup + TCP connect to PyPI)."""
    now = time.time()
    with _CANARY_INSTALL_LOCK:
        cached = _CANARY_INSTALL_PRE["data"]
        if cached is not None and not force and now - _CANARY_INSTALL_PRE["ts"] < CANARY_INSTALL_PREFLIGHT_TTL:
            return [dict(c) for c in cached]
    checks = []
    sysd = os.path.exists(CANARY_INSTALL_SYSTEMD_RUN) and os.path.isdir("/run/systemd/system")
    checks.append({"id": "systemd", "ok": sysd, "label": "systemd",
                   "message": "systemd-run is available" if sysd else
                   "This system does not run systemd - the install needs systemd-run"})
    wan = _honey_wan_iface()
    wan_ip = _canary_wan_ip(wan) if wan else None
    checks.append({"id": "wan", "ok": bool(wan_ip), "label": "Public WAN IPv4",
                   "message": ("The WAN has a public IPv4 address" if wan_ip else
                               "No public IPv4 address on the WAN%s. The canary binds the WAN IPv4 only; "
                               "behind CGNAT or double NAT it cannot run." % (" (%s)" % wan if wan else ""))})
    mods = _canary_install_ports()
    ports = [m["port"] for m in mods]
    ssh_port = next((m["port"] for m in mods if m["name"] == "ssh"), None)
    taken = {}
    skipped = []
    ss_ok = True
    try:
        ss = subprocess.run(["ss", "-Htlnp"], capture_output=True, text=True, timeout=10)
        ss_ok = ss.returncode == 0
        taken = _canary_install_conflicts(ports, wan_ip, ss.stdout) if ss_ok else {}
    except Exception:
        ss_ok = False
    if not ports:
        msg = "The canary template is missing - update TuxWall"
    elif not ss_ok:
        msg = "Could not list the listening ports (ss failed)"
    else:
        # The router's own SSH server on the SSH decoy's port does not block the
        # install: the script leaves that one decoy out (same rule there).
        if ssh_port in taken:
            skipped = [{"name": "ssh", "port": ssh_port, "by": taken.pop(ssh_port)}]
        left = [p for p in ports if p != ssh_port] if skipped else ports
        if not left:
            taken[ssh_port] = skipped.pop()["by"]      # nothing else to install: it blocks after all
        if taken:
            msg = "Taken: %s. Stop or move that program, then check again." % ", ".join(
                "%d/tcp by %s" % (p, who) for p, who in sorted(taken.items()))
        else:
            msg = "Ports %s are free on the WAN IPv4" % ", ".join(str(p) for p in left)
        if skipped:
            msg += ("%sPort %d is used by this router's own SSH server (%s), so the SSH decoy is left out."
                    % (" " if taken else ". ", ssh_port, skipped[0]["by"]))
    checks.append({"id": "ports", "ok": bool(ports) and ss_ok and not taken, "label": "Decoy ports free",
                   "message": msg, "skipped": [{"name": s["name"], "port": s["port"]} for s in skipped]})
    net = _canary_install_reachable()
    checks.append({"id": "internet", "ok": net, "label": "PyPI reachable",
                   "message": "pypi.org answers on port 443" if net else
                   "pypi.org is not reachable on port 443 - the install downloads OpenCanary from PyPI"})
    with _CANARY_INSTALL_LOCK:
        _CANARY_INSTALL_PRE.update(ts=time.time(), data=[dict(c) for c in checks])
    return checks


def _canary_install_save_locked():
    job = {k: v for k, v in _CANARY_INSTALL_JOB.items() if k != "loaded" and not k.startswith("_")}
    try:
        os.makedirs(os.path.dirname(CANARY_INSTALL_STATE_FILE), exist_ok=True)
        tmp = CANARY_INSTALL_STATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(job, f)
        os.chmod(tmp, 0o600)        # the output tail names the WAN address
        os.replace(tmp, CANARY_INSTALL_STATE_FILE)
    except OSError as exc:
        print("[canary-install] cannot save %s: %s" % (CANARY_INSTALL_STATE_FILE, exc), flush=True)


def _canary_unit_active(unit):
    try:
        return subprocess.run(["systemctl", "is-active", "--quiet", unit],
                              capture_output=True, timeout=5).returncode == 0
    except Exception:
        return False


def _canary_install_load_locked():
    """First use after an API start: the last job from the state file. A job
    saved as running whose thread died with the previous API process is
    followed through its transient unit until that ends."""
    if _CANARY_INSTALL_JOB.get("loaded"):
        return
    _CANARY_INSTALL_JOB["loaded"] = True
    try:
        with open(CANARY_INSTALL_STATE_FILE) as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = None
    if isinstance(saved, dict):
        _CANARY_INSTALL_JOB.update(saved)
        if saved.get("running"):
            _CANARY_INSTALL_JOB["orphan"] = True


def _canary_install_orphan_locked():
    """A job left running by a previous API process: still running while its
    unit is; when the unit is gone, judged by the result on the box."""
    if not (_CANARY_INSTALL_JOB.get("running") and _CANARY_INSTALL_JOB.get("orphan")):
        return
    if _canary_unit_active(CANARY_INSTALL_UNIT):
        _CANARY_INSTALL_JOB["message"] = ("The dashboard restarted during the install - it is still running; "
                                          "the result shows when it ends")
        return
    ok = _canary_can_manage() and _canary_service_active()
    _CANARY_INSTALL_JOB.update(
        running=False, orphan=False, finished=int(time.time()), ok=ok,
        failed_step=0 if ok else int(_CANARY_INSTALL_JOB.get("step") or 0),
        message="OpenCanary is installed and running" if ok else
        "The install was interrupted (the dashboard restarted while it ran). Full output: "
        "journalctl -u %s" % CANARY_INSTALL_UNIT)
    _canary_install_save_locked()


def _canary_install_snapshot(admin=True):
    """Job state for the page: step n of 6, its label, ok / failed and the
    reason; the output tail (it names paths and the WAN address) for admins only."""
    with _CANARY_INSTALL_LOCK:
        _canary_install_load_locked()
        _canary_install_orphan_locked()
        job = dict(_CANARY_INSTALL_JOB)
    step = int(job.get("step") or 0)
    label = next((s[2] for s in CANARY_INSTALL_STEPS if s[0] == step), "")
    out = {"running": bool(job.get("running")), "started": job.get("started"), "finished": job.get("finished"),
           "ok": job.get("ok"), "step": step, "of": len(CANARY_INSTALL_STEPS), "label": label,
           "phase": job.get("phase") or "", "failed_step": int(job.get("failed_step") or 0),
           "message": job.get("message") or ""}
    if admin:
        out["by"] = job.get("by") or ""
        out["tail"] = list(job.get("tail") or [])
        out["errors"] = list(job.get("errors") or [])
    return out


def _canary_install_cmd():
    """Fixed command, no request data: bash + the shipped script, as root in a
    transient unit (systemd-run --wait --pipe passes output and exit code
    through; the fixed unit name makes a second run fail instead of racing).
    Without systemd (tests) the script runs directly."""
    cmd = [CANARY_INSTALL_BASH, CANARY_INSTALL_SCRIPT]
    if os.path.exists(CANARY_INSTALL_SYSTEMD_RUN) and os.path.isdir("/run/systemd/system"):
        return [CANARY_INSTALL_SYSTEMD_RUN, "--wait", "--pipe", "--collect", "--quiet",
                "--unit=" + CANARY_INSTALL_UNIT, "--description=TuxWall: install OpenCanary",
                "-p", "RuntimeMaxSec=%d" % CANARY_INSTALL_TIMEOUT] + cmd
    return cmd


def _canary_install_line(line):
    """One output line -> job state (step, phase, errors, tail)."""
    line = line.rstrip("\r\n")
    with _CANARY_INSTALL_LOCK:
        job = _CANARY_INSTALL_JOB
        tail = job.setdefault("tail", [])
        tail.append(line[:300])
        del tail[:-CANARY_INSTALL_TAIL]
        m = _CANARY_INSTALL_STEP_RE.match(line)
        p = _CANARY_INSTALL_PHASE_RE.match(line)
        if m:
            job.update(step=int(m.group(1)), phase="", _in_error=False)
            _canary_install_save_locked()
        elif p:
            job.update(phase=p.group(1), _in_error=False)
        elif line.startswith("ERROR:"):
            job.setdefault("errors", []).append(line[6:].strip()[:300])
            job["_in_error"] = True
        elif job.get("_in_error") and line.startswith("       ") and len(job.get("errors") or []) < 8:
            job["errors"].append(line.strip()[:300])
        else:
            job["_in_error"] = False


def _canary_install_result(rc, job):
    """(ok, message) of a finished run."""
    errors = list(job.get("errors") or [])
    step = int(job.get("step") or 0)
    label = next((s[2] for s in CANARY_INSTALL_STEPS if s[0] == step), "")
    tail = "\n".join(job.get("tail") or [])
    if rc == 0:
        return True, "OpenCanary is installed and running"
    if rc is None:
        return False, "The install could not be started: %s" % (job.get("_exc") or "unknown error")
    if not step and CANARY_INSTALL_UNIT in tail and "already" in tail:
        return False, "Another canary install is already running"
    where = ("step %d of %d (%s)" % (step, len(CANARY_INSTALL_STEPS), label)) if step else "the start"
    if step == 3 and job.get("preflight_seen"):
        where = "the preflight check after step 3"
    if errors:
        return False, "Failed at %s: %s" % (where, errors[0])
    if rc in (143, 137) or rc < 0:
        return False, "Failed at %s: the install was stopped (time limit %d min)" % (
            where, CANARY_INSTALL_TIMEOUT // 60)
    return False, "Failed at %s (exit %s) - see the output below" % (where, rc)


def _canary_install_run(who):
    rc = None
    try:
        proc = subprocess.Popen(_canary_install_cmd(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
        for line in proc.stdout:
            if line.startswith("== preflight"):
                with _CANARY_INSTALL_LOCK:
                    _CANARY_INSTALL_JOB["preflight_seen"] = True
            _canary_install_line(line)
        rc = proc.wait()
    except Exception as exc:
        with _CANARY_INSTALL_LOCK:
            _CANARY_INSTALL_JOB["_exc"] = exc.__class__.__name__
    with _CANARY_INSTALL_LOCK:
        job = _CANARY_INSTALL_JOB
        ok, msg = _canary_install_result(rc, job)
        job.update(running=False, finished=int(time.time()), ok=ok, rc=rc, message=msg[:500],
                   failed_step=0 if ok else int(job.get("step") or 0), phase="")
        job.pop("_in_error", None)
        job.pop("_exc", None)
        _canary_install_save_locked()
    print("[canary-install] by %s: %s" % (who, msg), flush=True)
    _honey_log("canary %s by %s" % ("installed" if ok else "install failed", who))
    with _CANARY_VIEW_LOCK:
        _CANARY_VIEW.update(ts=0.0, data=None)
    if ok:
        try:
            start_canary_fw_watchdog()      # its WAN rules follow the live listeners from now on
        except Exception as exc:
            print("[canary-install] watchdog not started: %r" % (exc,), flush=True)


def _canary_install_start(who):
    """Start the job unless one runs; (started, snapshot)."""
    with _CANARY_INSTALL_LOCK:
        _canary_install_load_locked()
        _canary_install_orphan_locked()
        if _CANARY_INSTALL_JOB.get("running"):
            started = False
        else:
            _CANARY_INSTALL_JOB.clear()
            _CANARY_INSTALL_JOB.update(loaded=True, running=True, started=int(time.time()), finished=None,
                                       ok=None, step=0, phase="", message="", by=who, tail=[], errors=[])
            _canary_install_save_locked()
            started = True
    if started:
        threading.Thread(target=_canary_install_run, args=(who,), name="canary-install", daemon=True).start()
    return started, _canary_install_snapshot()


def canary_install_status():
    """GET /api/security/canary/install (admin): what Install canaries would
    do (versions, ports, steps), its preconditions and the job."""
    installed = _canary_can_manage()
    job = _canary_install_snapshot()
    shipped = os.path.isfile(CANARY_INSTALL_SCRIPT)
    return {
        "ok": True,
        "installed": installed,
        "shipped": shipped,
        "versions": _canary_install_versions(),
        "ports": _canary_install_ports(),
        "steps": [{"n": n, "label": label} for n, _t, label in CANARY_INSTALL_STEPS],
        "job": job,
        "preflight": None if (installed or job["running"] or not shipped) else _canary_install_preflight(),
    }


def canary_install_post(body, who):
    """POST /api/security/canary/install (admin): (status, result). The body
    only confirms; it never reaches the command."""
    if not isinstance(body, dict) or body.get("confirm") is not True:
        return 400, {"ok": False, "error": "confirm must be true"}
    job = _canary_install_snapshot()
    if job["running"]:
        return 200, {"ok": True, "started": False, "running": True, "job": job}
    if _canary_can_manage():
        return 409, {"ok": False, "error": "OpenCanary is already installed on this router"}
    if not os.path.isfile(CANARY_INSTALL_SCRIPT):
        return 409, {"ok": False, "error": "The canary files are not on this router - update TuxWall"}
    pre = _canary_install_preflight(force=True)
    bad = [c for c in pre if not c["ok"]]
    if bad:
        return 409, {"ok": False, "error": " ".join(c["message"] for c in bad), "preflight": pre}
    started, job = _canary_install_start(who)
    if started:
        print("[canary-install] started by %s" % who, flush=True)
    return (202 if started else 200), {"ok": True, "started": started, "running": True, "job": job}


# --- Canary firewall watchdog ------------------------------------------------
# The canary's WAN allow rules must never be wider than its live listeners
# (same invariant as the tarpit watchdog): every CANARY_FW_INTERVAL the
# tuxwall-canary rules are reconciled with what twistd actually has bound on
# the WAN IPv4 - rules close when the canary is down (after a grace pass, so
# a Restart=always blip never flaps the firewall) and reopen when it is back.
# IPv4 only: the canary binds the WAN IPv4, an IPv6 rule would open a port
# with no listener. Old IPv6 / SNMP rules are removed by the same pass.
CANARY_FW_INTERVAL = 60
CANARY_UDP_MODULES = ("snmp", "ntp", "tftp", "sip")
CANARY_FW_STATE = {"pending": None, "last": None, "thread": None, "restart_at": 0.0}
CANARY_FW_LOCK = threading.Lock()
CANARY_RESTART_MIN_GAP = 900


def _canary_conf_data():
    try:
        with open(CANARY_CONF, "r") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _canary_conf_ports(conf=None):
    """{(port, proto)} of the modules enabled in the live OpenCanary config."""
    conf = _canary_conf_data() if conf is None else conf
    out = set()
    for k, v in conf.items():
        if not (k.endswith(".enabled") and v is True):
            continue
        name = k[:-len(".enabled")]
        try:
            p = int(conf.get(name + ".port"))
        except (TypeError, ValueError):
            continue
        if 1 <= p <= 65535:
            out.add((p, "udp" if name in CANARY_UDP_MODULES else "tcp"))
    return out


def _canary_wan_ip_pick(ip_json):
    """The IPv4 OpenCanary binds, from `ip -j -4 addr show <wan>` output:
    the first global, non-private IPv4 - exactly the rule of
    pkg/usr/local/sbin/opencanary-render-conf::wan_ip (tools/deception_check.py
    runs both on the same fixtures). 2026-11-23 (C3-4): the firewall
    watchdog used the default-route source address instead; with several
    IPv4s on the WAN it looked for twistd on the wrong one, closed the
    canary's rules and restarted it."""
    try:
        data = json.loads(ip_json or "[]")
    except ValueError:
        return None
    for iface in data if isinstance(data, list) else []:
        for a in (iface.get("addr_info") or []) if isinstance(iface, dict) else []:
            try:
                addr = ipaddress.ip_address(a.get("local", ""))
            except (ValueError, AttributeError):
                continue
            if addr.version == 4 and addr.is_global and not addr.is_private:
                return str(addr)
    return None


def _canary_wan_ip(wan=None):
    wan = wan or _honey_wan_iface()
    if not wan:
        return None
    try:
        out = subprocess.run(["ip", "-j", "-4", "addr", "show", wan],
                             capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return None
    return _canary_wan_ip_pick(out)


def _canary_bound_tcp(wan_ip, ss_out):
    """TCP ports twistd listens on at the WAN IPv4 (from `ss -Htlnp`)."""
    ports = set()
    for line in (ss_out or "").splitlines():
        f = line.split()
        if len(f) < 4 or "twistd" not in line:
            continue
        addr, _, port = f[3].rpartition(":")
        if addr.strip("[]") != wan_ip:
            continue
        try:
            ports.add(int(port))
        except ValueError:
            continue
    return ports


def _canary_fw_plan(active, bound_tcp, conf_ports, rules):
    """Pure: (add, remove). `rules` = {(family, port, proto)} tuxwall-canary
    rules present now. Wanted = an IPv4 TCP rule per configured TCP port
    twistd has bound on the WAN IPv4 (nothing when the canary is down)."""
    want = set()
    if active:
        want = {("v4", p, "tcp") for p in bound_tcp if (p, "tcp") in conf_ports}
    add = sorted(want - set(rules))
    remove = sorted(set(rules) - want)
    return add, remove


def _canary_fw_rules(wan):
    rs = _host._fw_guard.load_ruleset(_host._fw._fw_ctx(raw=False))
    out = set()
    for r in rs["v4"] + rs["v6"]:
        if not (r.get("comment") or "").startswith("tuxwall-canary"):
            continue
        if r.get("route") or r.get("dir") != "in" or r.get("in") != wan:
            continue
        if r.get("action") != "allow" or not (_host._fw_guard._any(r.get("src"))
                                              and _host._fw_guard._any(r.get("dst"))):
            continue        # hand-made variant: never touched automatically
        p = _host._fw_guard._single_port(r.get("dport"))
        if p:
            out.add((r["family"], int(p), r.get("proto") or "tcp"))
    return out


def _canary_fw_reconcile(force=False):
    """One reconcile pass. Removals need the same plan twice in a row
    (one CANARY_FW_INTERVAL apart) unless force=True; additions apply at
    once (bind-first: only ports twistd really holds). Never raises."""
    res = {"ok": True, "added": [], "removed": [], "pending": [], "open_ports": []}
    try:
        if _host._fw_guard is None or not _canary_can_manage():
            return {"ok": True, "skipped": "canary not managed here"}
        wan = _honey_wan_iface()
        wan_ip = _canary_wan_ip(wan)
        try:
            active = subprocess.run(["systemctl", "is-active", CANARY_SERVICE],
                                    capture_output=True, text=True,
                                    timeout=10).stdout.strip() == "active"
            ss = subprocess.run(["ss", "-Htlnp"], capture_output=True, text=True, timeout=10)
        except Exception as exc:
            return {"ok": False, "error": "probe failed: %s" % (exc,)}
        if ss.returncode != 0 or not wan:
            return {"ok": False, "error": "ss failed or no WAN interface - nothing changed"}
        bound = _canary_bound_tcp(wan_ip, ss.stdout) if (active and wan_ip) else set()
        rules = _canary_fw_rules(wan)
        add, remove = _canary_fw_plan(active, bound, _canary_conf_ports(), rules)
        with CANARY_FW_LOCK:
            prev = CANARY_FW_STATE["pending"]
            CANARY_FW_STATE["pending"] = list(remove) if remove else None
        do_remove = list(remove) if force else [r for r in remove if prev and r in prev]
        res["pending"] = [r for r in remove if r not in do_remove]
        with _host._fw._fw_move_lock:
            for fam, port, proto in do_remove:
                try:
                    _host._ufw(["delete", "allow", "in", "on", wan, "to",
                          "::/0" if fam == "v6" else "0.0.0.0/0",
                          "port", str(port), "proto", proto])
                    res["removed"].append((fam, port, proto))
                except Exception as exc:
                    res["ok"] = False
                    res.setdefault("errors", []).append("%s %d/%s: %s" % (fam, port, proto, exc))
            for fam, port, proto in add:
                try:
                    _host._ufw(["allow", "in", "on", wan, "to", "0.0.0.0/0", "port", str(port),
                          "proto", proto, "comment", "tuxwall-canary"])
                    res["added"].append((fam, port, proto))
                except Exception as exc:
                    res["ok"] = False
                    res.setdefault("errors", []).append("%s %d/%s: %s" % (fam, port, proto, exc))
        if res["removed"]:
            with CANARY_FW_LOCK:
                CANARY_FW_STATE["pending"] = None
            _honey_log("canary watchdog: closed {} ({})".format(
                ", ".join("%d/%s %s" % (p, pr, f) for f, p, pr in res["removed"]),
                "canary active" if active else "canary not running"))
        if res["added"]:
            _honey_log("canary watchdog: opened {} (twistd bound on {})".format(
                ", ".join("%d/%s v4" % (p, pr) for _, p, pr in res["added"]), wan_ip))
        res["open_ports"] = sorted({p for f, p, pr in (rules - set(res["removed"]))
                                    | set(res["added"]) if f == "v4"})
        res["active"] = active
        # The canary renders its config with the WAN IPv4 at start; after a
        # WAN change it listens on a dead address until restarted.
        listen = str(_canary_conf_data().get("device.listen_addr") or "")
        if active and wan_ip and listen and listen != wan_ip:
            with CANARY_FW_LOCK:
                due = time.time() - CANARY_FW_STATE["restart_at"] >= CANARY_RESTART_MIN_GAP
                if due:
                    CANARY_FW_STATE["restart_at"] = time.time()
            if due:
                _honey_log("canary watchdog: WAN IPv4 changed ({} -> {}) - restarting "
                           "the canary to rebind".format(listen, wan_ip))
                subprocess.run(["systemctl", "restart", CANARY_SERVICE],
                               capture_output=True, text=True, timeout=60)
                res["restarted"] = True
    except Exception as exc:
        res = {"ok": False, "error": repr(exc)}
    with CANARY_FW_LOCK:
        CANARY_FW_STATE["last"] = dict(res, at=time.time())
    return res


def _canary_fw_watchdog():
    while True:
        time.sleep(CANARY_FW_INTERVAL)
        r = _canary_fw_reconcile()
        if not r.get("ok"):
            print("[canary-fw] %s" % (r.get("error") or r.get("errors")), flush=True)
        # keeps the card's ban count warm (background, at most one refresh)
        _canary_ban_kick(CANARY_BAN_WARM)


def start_canary_fw_watchdog():
    if not _canary_can_manage():
        return None
    with CANARY_FW_LOCK:
        t = CANARY_FW_STATE["thread"]
        if t is not None and t.is_alive():
            return t
        t = threading.Thread(target=_canary_fw_watchdog, name="canary-fw", daemon=True)
        CANARY_FW_STATE["thread"] = t
    t.start()
    return t


# --- Honeypot (WAN port-garden tarpit) -----------------------------------------
# Trap WAN port scanners: bind classic scan ports on the WAN address only,
# hold each connection open with a clamped TCP window (tarpit), and auto-ban
# the source via CrowdSec. Any connection to these ports is hostile by
# definition, so no reputation cross-checking is needed before a ban.
#
# 3.6.3: this process (root) never accepts or reads a trap connection. It
# binds the ports, hands the listening sockets to tuxwall-trap (an
# unprivileged, sandboxed service: pkg/usr/local/sbin/tuxwall-trap) over
# /run/tuxwall-trap/control.sock and closes its own copies; the firewall rule
# opens only once the service confirmed it serves them. The service reports
# opens/closes/drops as untrusted events (trap_ctl.py validates them); every
# decision - hit count, threshold, never-ban guard, ban, report, firewall -
# stays here. No service, a broken service or a dropped control connection =
# no trap: the ufw allow rules go at once and the start is retried (fail
# closed, there is no in-process fallback).
def _honey_wan_iface():
    """The deception layer's WAN: wan.primary_wan(), re-read on every use (an
    import-time constant would freeze the answer from whenever the API happened
    to start - including a moment when the route was briefly down). "" when
    there is none: the traps bind nothing and no ufw rule is written (before
    3.6.0 a guessed "enp5s0")."""
    return _wan.primary_wan()


HONEY_DEFAULT_PORTS = [23, 2323, 3389, 445, 5555]
HONEY_MAX_TOTAL = 256        # concurrent trapped sockets across all ports
HONEY_MAX_PER_IP = 8         # concurrent trapped sockets per source IP
HONEY_MAX_HOLD = 4 * 3600    # hold a single connection at most 4 hours
HONEY_TICK = 10              # poll interval / dribble period (seconds)
HONEY_REASON = "honeypot/tuxwall"

# 2026-11-19 (deception phase 1): the slot accounting is done with real
# per-IP / total counters reserved BEFORE a tarpit thread exists (the old
# map was keyed (ip, port), so the per-IP cap never fired and one source
# could hold unlimited threads/fds), and the hit counter is a bounded TTL map.
HONEY_HITS_MAX = 20000       # distinct sources remembered for the threshold
HONEY_HITS_TTL = 86400       # ... for a day after their last connection
HONEY_TRAP_RATE = 200        # accepts a second (all ports) the trap service may make
HONEY_TRAP_PING = 30         # s of silence before the dashboard pings the trap service
HONEY_CATCH_PER_MIN = 60     # new catches (ban + report) started per minute; the rest wait
#                              for their next hit (bounds what a compromised trap service could
#                              make root ban; real scanners come back)

HONEY_STATE = {
    "listening": False,
    "wan_ip": None,
    "wan_ip6": None,
    "ports": [],
    "trap": None,            # trap_ctl.Channel to tuxwall-trap while the traps are served
    "fw_closed": False,      # the trap service went away and its ufw rules were removed (3.6.3)
    "active": {},            # slot id -> {"ip","port","connected_at"}
    "per_ip": {},            # ip -> live tarpit slots
    "gen": 0,                # bumped on every stop / loss of the trap service
    "traps": [],              # closed connection history (bounded)
    "hits": BoundedTTLMap(HONEY_HITS_MAX, HONEY_HITS_TTL),  # ip -> {"hits","first","last","actioned"}
    "stats": {"total": 0, "unique": 0, "wasted": 0, "banned": 0, "lan_guard": 0,
              "dropped": 0, "guarded": 0, "ban_failed": 0, "reported": 0,
              "accept_errors": 0, "thread_errors": 0},
    "log": [],
    "started_at": None,
    "error": None,
    "sockets": {},      # listener id ("v4:23") -> port, served by tuxwall-trap (no socket here)
    "watchdog": None,
    "waiting_since": None,  # enabled, but the start found no WAN IPv4 yet: retrying (3.6.0)
    "last_fail": None,      # why the last start failed (apply_honeypot's error): names the wait
    "wait_causes": [],      # what the waiting loop waited for, in order (_honey_wait_cause keys)
    "waiter": None,
}
# Enabled but no WAN IPv4 at start (boot before the WAN lease, a WAN address change): retry
# every HONEY_WAIT_RETRY s, at once when the networkd-dispatcher hook touched the WAN stamp
# (routable.d/50-tuxwall-wan-changed), until it listens or is disabled. Before 3.6.0 the boot
# start was the only attempt: a WAN lease later than the API start left the traps dark.
HONEY_WAIT_RETRY = 15
HONEY_APPLY_LOCK = threading.RLock()
HONEY_START_LOCK = threading.RLock()   # serialises apply_honeypot (never taken under HONEY_APPLY_LOCK)
HONEY_SLOT_IDS = itertools.count(1)
HONEY_LAN_TTL = 300
_HONEY_LAN = {"ts": 0.0, "nets": None}
_HONEY_ACCEPT_ERR_LOGGED = {}
_HONEY_CATCH_RATE = {"win": 0, "n": 0, "logged": 0}


_LAN_NETS_WAN_KNOWN = [True]     # last state seen by _deception_lan_nets (logs a change once)


def _deception_lan_nets():
    """Every network the router serves - LAN, VLANs, OPT ports, WireGuard -
    including GLOBAL IPv6 prefixes (the delegated /64 on the LAN is
    globally routable, so `not is_global` alone missed it). Read from the
    interfaces (never the WAN), plus interfaces.json/network.json and
    loopback. No WAN known (no role, no default route): every non-lo
    interface counts - a never-ban list errs on the side of protecting more."""
    nets = list(_host._lan_subnets())
    wan = _honey_wan_iface()
    if bool(wan) != _LAN_NETS_WAN_KNOWN[0]:
        _LAN_NETS_WAN_KNOWN[0] = bool(wan)
        if not wan:
            _honey_log("no WAN interface known: every interface's networks are never-ban")
    try:
        out = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True,
                             text=True, timeout=5).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[2] not in ("inet", "inet6"):
                continue
            iface = parts[1].split("@")[0]
            if iface == "lo" or (wan and (iface == wan or iface.startswith(wan + "."))):
                continue
            try:
                net = ipaddress.ip_interface(parts[3]).network
            except ValueError:
                continue
            if net.is_link_local:
                continue
            if net.version == 4 and not net.is_private:
                continue        # a public v4 on a LAN port is not ours to guard
            if net.version == 6 and net.prefixlen < 48:
                continue
            if net not in nets:
                nets.append(net)
    except Exception:
        pass
    topo = {}
    try:
        with open("/etc/tuxwall/interfaces.json") as f:
            topo = json.load(f) or {}
    except (OSError, ValueError):
        topo = {}
    for sect in [topo.get("lan") or {}] + list(topo.get("opt") or []) + list(topo.get("vpn") or []):
        if not isinstance(sect, dict):
            continue
        for key in ("address", "address6"):
            try:
                net = ipaddress.ip_interface(str(sect.get(key) or "")).network
            except ValueError:
                continue
            if net not in nets:
                nets.append(net)
    for extra in ("127.0.0.0/8", "::1/128"):
        n = ipaddress.ip_network(extra)
        if n not in nets:
            nets.append(n)
    return nets


def _honey_lan_nets():
    now = time.time()
    nets = _HONEY_LAN["nets"]
    if nets is None or now - _HONEY_LAN["ts"] >= HONEY_LAN_TTL:
        try:
            nets = _deception_lan_nets()
        except Exception:
            nets = nets or [ipaddress.ip_network("127.0.0.0/8")]
        _HONEY_LAN.update(ts=now, nets=nets)
    return nets


def _honey_is_lan(ip):
    """True for anything the deception layer must treat as ours: invalid,
    non-global IPv6 (ULA, link-local, loopback), or inside any LAN/VLAN/VPN
    network incl. the delegated global IPv6 prefix."""
    try:
        a = _host._plain_ip(ipaddress.ip_address(str(ip).split("%")[0]))
    except ValueError:
        return True
    if a.version == 6 and not a.is_global:
        return True
    return any(a.version == net.version and a in net for net in _honey_lan_nets())


def _honey_load_conf():
    conf = {
        "enabled": False,
        "ports": list(HONEY_DEFAULT_PORTS),
        "auto_ban": True,
        "ban_threshold": 1,
        "max_hold": HONEY_MAX_HOLD,
    }
    try:
        with open(_host.HONEY_CONF_FILE, "r") as f:
            data = json.load(f)
        if isinstance(data, dict):
            conf.update({k: data[k] for k in conf if k in data})
    except (OSError, ValueError):
        pass
    conf["ports"] = _honey_valid_ports(conf["ports"])
    return conf


def _honey_valid_ports(ports):
    try:
        vals = sorted({int(p) for p in (ports or [])})
    except (TypeError, ValueError):
        return []
    return [p for p in vals if 1 <= p <= 65535][:16]


def _honey_save_conf(conf):
    os.makedirs(os.path.dirname(_host.HONEY_CONF_FILE), exist_ok=True)
    tmp = _host.HONEY_CONF_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(conf, f, indent=2)
    os.replace(tmp, _host.HONEY_CONF_FILE)
    _HONEY_CONF_CACHE["conf"] = None


def _honey_log(line):
    with HONEY_APPLY_LOCK:
        HONEY_STATE["log"].append("[{}] {}".format(time.strftime("%H:%M:%S"), line))
        del HONEY_STATE["log"][:-60]


def _honey_is_self(ip):
    """True for the router's own current WAN addresses (self-originated)."""
    if not ip:
        return False
    with HONEY_APPLY_LOCK:
        return ip in (HONEY_STATE.get("wan_ip"), HONEY_STATE.get("wan_ip6"))


def _honey_wan_ip():
    """Resolve the MAIN line's WAN IPv4 without sending a packet (UDP connect).

    The probe socket is bound to the primary WAN device (3.6.4): with a backup
    line, the default route points at the backup during a failover, and an
    unbound probe then answered with the backup address - the watchdog rebound
    the traps there (unreachable: the backup has no inbound rules) and the main
    line stayed without its honeypot for up to a minute after the return (lab,
    2026-12-21). Bound to the device, the answer is the main line's address
    whichever line carries the traffic. Binding can fail (no such device yet,
    no privilege in a test): then the route decides, as before."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            dev = _honey_wan_iface()
            if dev:
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0")
                except (OSError, AttributeError):
                    pass
            s.connect(("192.0.2.1", 53))
            ip = s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return None
    if _honey_is_lan(ip):
        return None
    return ip


def _honey_wan6():
    """Resolve the WAN interface's global IPv6 (None if none/ULA-only)."""
    wan = _honey_wan_iface()
    if not wan:
        return None
    try:
        r = subprocess.run(
            ["ip", "-j", "-6", "addr", "show", wan],
            capture_output=True, text=True, timeout=5,
        )
        for iface in json.loads(r.stdout or "[]"):
            for a in iface.get("addr_info", []):
                if a.get("scope") != "global":
                    continue
                try:
                    addr = ipaddress.ip_address(a.get("local", ""))
                except ValueError:
                    continue
                if addr.version == 6 and addr.is_global and not addr.is_private:
                    return str(addr)
    except Exception:
        pass
    return None


def _honey_ban(ip):
    """Best-effort local CrowdSec ban for a trapped scanner (guarded, rc
    checked).

    Deliberately does NOT report to tuxwall.org: community reporting for
    honeypot catches happens at the catch site (_honey_catch), so a
    missing or failing CrowdSec binary never silently drops a consented
    deception-layer report.
    """
    ok, err = _deception_cscli_ban(ip, _host._crowd.CUSTOM_BLOCKLIST_DURATION, HONEY_REASON)
    with HONEY_APPLY_LOCK:
        HONEY_STATE["stats"]["banned" if ok else "ban_failed"] += 1
    if ok:
        _honey_log("auto-banned {} (CrowdSec 1y)".format(ip))
    else:
        _honey_log("caught {} - NOT banned locally: {}".format(ip, err))
    return ok


def _honey_catch(ip, port, auto_ban):
    """Threshold reached for `ip` (once per IP): guard, then the optional
    local ban and the community report (unconditional: enabling the
    deception layer IS the opt-in to share trap catches; reporting.json
    "enabled" is the off switch). A spared source is not consumed: it keeps
    a guard memo and is judged again once the guard inputs change."""
    gen = _deception_guard_gen()
    why = _deception_guard(ip)
    if why:
        with HONEY_APPLY_LOCK:
            HONEY_STATE["stats"]["guarded"] += 1
            cur = HONEY_STATE["hits"].get(ip)
            if isinstance(cur, dict):
                HONEY_STATE["hits"].set(ip, dict(cur, actioned=False,
                                                 guard=_deception_guard_memo(why, gen, time.time())))
        _honey_log("guard: {} not banned/reported ({})".format(ip, why))
        return
    if auto_ban:
        _honey_ban(ip)
    svc = deception_service(port)
    res = _spawn_report(ip, "honeypot: %s probe on %d/tcp" % (svc, port), "honeypot",
                        deception_category("honeypot", port))
    if isinstance(res, dict) and res.get("ok"):
        with HONEY_APPLY_LOCK:
            HONEY_STATE["stats"]["reported"] += 1


def _honey_count_hit(ip, threshold, now=None):
    """Count one connection from ip. -> (hits, act): act is True exactly
    once per remembered source, on the first connection with
    hits >= threshold (>=, not ==: a connection dropped over capacity still
    counts, so the threshold can never be skipped). A source the guard
    spared acts again once its guard memo is stale."""
    now = time.time() if now is None else now
    with HONEY_APPLY_LOCK:
        cur = HONEY_STATE["hits"].get(ip, now)
        e = dict(cur) if cur else {"hits": 0, "first": now, "actioned": False}
        e["hits"] = int(e.get("hits") or 0) + 1
        e["last"] = now
        act = (not e.get("actioned") and not _deception_guard_memo_fresh(e.get("guard"), now)
               and e["hits"] >= max(1, int(threshold or 1)))
        if act:
            e["actioned"] = True
            e["guard"] = None
        HONEY_STATE["hits"].set(ip, e, now)
        HONEY_STATE["stats"]["total"] += 1
        if cur is None:
            HONEY_STATE["stats"]["unique"] += 1
    return e["hits"], act


def _honey_unaction(ip):
    """The catch could not be started: let the next connection retry."""
    with HONEY_APPLY_LOCK:
        cur = HONEY_STATE["hits"].get(ip)
        if cur:
            HONEY_STATE["hits"].set(ip, dict(cur, actioned=False))


def _honey_admit(ip, port, now=None):
    """Reserve a tarpit slot BEFORE any thread exists. None when the total
    or the per-IP cap is reached (the caller closes the connection)."""
    with HONEY_APPLY_LOCK:
        st = HONEY_STATE
        if (len(st["active"]) >= HONEY_MAX_TOTAL
                or st["per_ip"].get(ip, 0) >= HONEY_MAX_PER_IP):
            st["stats"]["dropped"] += 1
            return None
        sid = next(HONEY_SLOT_IDS)
        st["active"][sid] = {"ip": ip, "port": port,
                             "connected_at": time.time() if now is None else now}
        st["per_ip"][ip] = st["per_ip"].get(ip, 0) + 1
        return sid


def _honey_release(sid):
    with HONEY_APPLY_LOCK:
        st = HONEY_STATE
        a = st["active"].pop(sid, None)
        if a is None:
            return None
        n = st["per_ip"].get(a["ip"], 0) - 1
        if n > 0:
            st["per_ip"][a["ip"]] = n
        else:
            st["per_ip"].pop(a["ip"], None)
        return a


def _honey_trapped(ip, port, start, duration, sent):
    """One tarpit connection ended (reported by the trap service, or lost with it)."""
    with HONEY_APPLY_LOCK:
        HONEY_STATE["stats"]["wasted"] += duration
        HONEY_STATE["traps"].append({
            "ip": ip, "port": port, "connected_at": start,
            "duration": duration, "sent": sent,
        })
        HONEY_STATE["traps"] = HONEY_STATE["traps"][-400:]


def _honey_bind(port, family, addr):
    """Bind one honeypot port synchronously. Returns the socket or None.

    Binding BEFORE opening the firewall rule guarantees a failed bind
    (port in use by a real service) can never expose that service to WAN.
    IPv6 sockets are V6ONLY (never "::"), so only the WAN address binds.
    """
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((addr, port))
        sock.listen(16)
        sock.settimeout(2)
        return sock
    except OSError as exc:
        with HONEY_APPLY_LOCK:
            HONEY_STATE["error"] = (
                "port {}/{} not bound ({}) - no firewall rule added"
                .format(port, "v6" if family == socket.AF_INET6 else "v4",
                        getattr(exc, "strerror", exc)))
        _honey_log(HONEY_STATE["error"])
        return None


_HONEY_CONF_CACHE = {"ts": 0.0, "conf": None}
HONEY_CONF_TTL = 5


def _honey_conf_cached():
    """honeypot.json, re-read at most every HONEY_CONF_TTL seconds (the
    accept loop used to read the file for every connection)."""
    now = time.time()
    c = _HONEY_CONF_CACHE
    if c["conf"] is None or now - c["ts"] >= HONEY_CONF_TTL:
        c.update(ts=now, conf=_honey_load_conf())
    return c["conf"]


def _honey_accept_error(port, exc):
    """accept() failed with the socket still open (EMFILE/ENFILE/ENOBUFS/
    ENOMEM/ECONNABORTED...): count it, log at most once a minute per port,
    and keep the trap alive - an error must never kill the listener. Since
    3.6.3 the trap service accepts and reports the errno name (`exc` is that
    checked name, e.g. "EMFILE")."""
    with HONEY_APPLY_LOCK:
        HONEY_STATE["stats"]["accept_errors"] += 1
        now = time.time()
        if now - _HONEY_ACCEPT_ERR_LOGGED.get(port, 0) < 60:
            return
        _HONEY_ACCEPT_ERR_LOGGED[port] = now
    name = exc if isinstance(exc, str) else errno.errorcode.get(getattr(exc, "errno", 0) or 0, exc)
    _honey_log("port {}: accept() failed ({}) - trap kept, retrying".format(port, name))


def _honey_catch_allowed(now=None):
    """At most HONEY_CATCH_PER_MIN catches start per minute (3.6.3): the sources come from
    the unprivileged trap service, so a compromised one must not make root ban the internet."""
    now = time.time() if now is None else now
    win = int(now // 60)
    with HONEY_APPLY_LOCK:
        r = _HONEY_CATCH_RATE
        if r["win"] != win:
            r.update(win=win, n=0)
        if r["n"] < HONEY_CATCH_PER_MIN:
            r["n"] += 1
            return True
        log = r["logged"] != win
        r["logged"] = win
    if log:
        _honey_log("more than {} new sources this minute: the rest are caught on their next hit"
                   .format(HONEY_CATCH_PER_MIN))
    return False


def _honey_hit(ip, port):
    """One connection from ip (held or dropped over capacity): count it toward the threshold,
    start the catch once it is reached. False for the LAN / own address (counted as a guard
    close, never a hit)."""
    if _honey_is_lan(ip) or _honey_is_self(ip):
        with HONEY_APPLY_LOCK:
            HONEY_STATE["stats"]["lan_guard"] += 1
        return False
    conf = _honey_conf_cached()
    _, act = _honey_count_hit(ip, conf.get("ban_threshold") or 1)
    if act:
        if not _honey_catch_allowed():
            _honey_unaction(ip)
            return True
        try:
            threading.Thread(target=_honey_catch,
                             args=(ip, port, bool(conf.get("auto_ban"))),
                             name="honey-catch", daemon=True).start()
        except RuntimeError:
            _honey_unaction(ip)
            with HONEY_APPLY_LOCK:
                HONEY_STATE["stats"]["thread_errors"] += 1
    return True


def _honey_trap_event(ch, ev):
    """Act on one event from the trap service. `ev` already passed trap_ctl's checks (shape,
    canonical address, a port of this connection, limits); policy stays here."""
    kind = ev["ev"]
    if kind == "open":
        ip, port = ev["src"], ev["port"]
        _honey_hit(ip, port)
        sid = _honey_admit(ip, port)
        if sid is None:     # trap_ctl enforces the same caps: only a stale slot gets here
            raise _trapctl.ProtocolError("more open connections than the limits allow")
        ch.slots[ev["id"]] = sid
    elif kind == "close":
        sid = ch.slots.pop(ev["id"], None)
        a = _honey_release(sid) if sid is not None else None
        if a is not None:
            # our own clock for the duration; the service only says how many bytes it sent
            _honey_trapped(a["ip"], a["port"], a["connected_at"],
                           max(0.0, time.time() - a["connected_at"]), int(ev["sent"]))
    elif kind == "drop":
        # over capacity: the service closed it; it still counts toward the threshold
        if _honey_hit(ev["src"], ev["port"]):
            with HONEY_APPLY_LOCK:
                HONEY_STATE["stats"]["dropped"] += 1
    elif kind == "lan":
        with HONEY_APPLY_LOCK:
            HONEY_STATE["stats"]["lan_guard"] += 1
    elif kind == "aerr":
        _honey_accept_error(ev["port"], ev["err"])
    elif kind == "lclosed":
        _honey_listener_closed(ch, ev["lid"])


def _honey_listener_closed(ch, lid):
    """The service closed one listener (its accept failed for good): the port loses its ufw
    rule unless the other family still listens; the last one ends the connection (retried)."""
    port = int(lid.split(":")[1])
    with HONEY_APPLY_LOCK:
        if HONEY_STATE["trap"] is not ch:
            return
        HONEY_STATE["sockets"].pop(lid, None)
        still = port in HONEY_STATE["sockets"].values()
        if not still and port in HONEY_STATE["ports"]:
            HONEY_STATE["ports"].remove(port)
        left = bool(HONEY_STATE["sockets"])
    if not still:
        _honey_ufw_deny(port)
        _honey_log("trap on port {} died - firewall rule removed".format(port))
    if not left:
        raise _trapctl.TrapError("every trap listener failed")


def _honey_trap_forget(ch):
    """Release the slots still open on a finished control connection (the service closed
    those connections with it; their byte count is unknown: 0)."""
    now = time.time()
    for cid in list(ch.slots):
        a = _honey_release(ch.slots.pop(cid))
        if a is not None:
            _honey_trapped(a["ip"], a["port"], a["connected_at"], max(0.0, now - a["connected_at"]), 0)


def _honey_trap_config():
    """What the trap service needs for its own LAN guard: the never-trap networks (cached
    LAN/VLAN/VPN list) and our WAN addresses."""
    nets = [str(n) for n in _honey_lan_nets()][:500]
    with HONEY_APPLY_LOCK:
        own = [a for a in (HONEY_STATE.get("wan_ip"), HONEY_STATE.get("wan_ip6")) if a]
    return nets, own


def _honey_trap_reader(ch):
    """Read the trap service's events until the connection ends. Anything wrong - EOF, a
    malformed or implausible event, no answer to a ping, an error in our own handling - ends
    it the same way: _honey_trap_lost (fail closed)."""
    try:
        while True:
            line = ch.readline(HONEY_TRAP_PING)
            if line is None:
                ch.ping()            # silence: is it still there? (2nd silent period -> lost)
            else:
                ev = ch.parse(line)
                if ev["ev"] not in ("pong", "stopped"):
                    _honey_trap_event(ch, ev)
            if time.time() - ch.cfg_at >= HONEY_LAN_TTL and not ch.stopping:
                ch.refresh(*_honey_trap_config())
    except EOFError:
        why = "the trap service closed the connection"
    except _trapctl.ProtocolError as exc:
        why = "trap service misbehaved and was disconnected: %s" % exc
    except _trapctl.TrapError as exc:
        why = str(exc)
    except OSError as exc:
        why = "control connection error: %s" % (exc.strerror or type(exc).__name__)
    except Exception as exc:     # our own bug: still never a trap without its watcher
        why = "event handling failed: %s" % type(exc).__name__
        print("[honeypot] trap event handling: %r" % (exc,), flush=True)
    _honey_trap_lost(ch, why)


def _honey_trap_lost(ch, why):
    """The control connection to the trap service ended. A connection we stopped (disable,
    rebind) only gets cleaned up. The live one: every trap is dead - the ufw allow rules go at
    once (a rule never outlives its trap), then the start is retried until the service is back."""
    with HONEY_APPLY_LOCK:
        ch.dead = True
        current = HONEY_STATE["trap"] is ch
        if current:
            HONEY_STATE["trap"] = None
            HONEY_STATE["gen"] += 1
            ports = list(HONEY_STATE["ports"])
            HONEY_STATE.update(listening=False, ports=[], sockets={})
    ch.close()
    _honey_trap_forget(ch)
    if not current or ch.stopping:
        return
    for p in ports:
        _honey_ufw_deny(p)
    msg = "trap service lost ({}) - firewall rules removed, retrying".format(why)
    with HONEY_APPLY_LOCK:
        HONEY_STATE["fw_closed"] = True
        HONEY_STATE["last_fail"] = "trap service unavailable: " + why
    _honey_log(msg)
    if _honey_load_conf().get("enabled"):
        _honey_wait_for_wan()
        with HONEY_APPLY_LOCK:
            HONEY_STATE["error"] = msg    # shown on the Deception page until a retry works


def _honey_trap_start(bound, wan_ip, wan_ip6):
    """Hand the bound listening sockets to tuxwall-trap -> the ready Channel, or TrapError.
    The caller closes its own copies of the sockets whatever happens."""
    ch = _trapctl.Channel.open()
    try:
        listeners = [(lid, int(lid.split(":")[1]), sock) for lid, sock in sorted(bound.items())]
        nets = [str(n) for n in _honey_lan_nets()][:500]
        own = [a for a in (wan_ip, wan_ip6) if a]
        ch.listen(listeners, nets, own, {"total": HONEY_MAX_TOTAL, "per_ip": HONEY_MAX_PER_IP,
                                         "hold": HONEY_MAX_HOLD, "tick": HONEY_TICK,
                                         "rate": HONEY_TRAP_RATE})
    except BaseException:
        ch.close()
        raise
    return ch


def _honey_fail_closed(ports):
    """No trap service: no rule may stay open for these ports (also the persisted ones a
    boot start would otherwise keep); the next successful start opens them again."""
    for p in ports:
        _honey_ufw_deny(p)
    with HONEY_APPLY_LOCK:
        HONEY_STATE["fw_closed"] = True


def _honey_watchdog():
    """Rebind on WAN address changes while listening (every 60 s); exits when
    the honeypot is no longer listening. A dead trap no longer waits for this
    loop (3.6.3): the trap service reports a failed listener at once, and a
    lost control connection removes every rule at once (_honey_trap_lost)."""
    while True:
        time.sleep(60)
        with HONEY_APPLY_LOCK:
            if not HONEY_STATE["listening"]:
                return

        # Rebind on WAN address changes. Dynamic WAN addresses (Xfinity
        # IPv4 and IPv6) can appear seconds after boot — a boot-time bind
        # then misses the v6 trap entirely — and can change mid-run, which
        # leaves traps bound to an address that no longer receives. Watch
        # both families and re-apply whenever the live address differs.
        with HONEY_APPLY_LOCK:
            cur4 = HONEY_STATE.get("wan_ip")
            cur6 = HONEY_STATE.get("wan_ip6")
            listening = HONEY_STATE["listening"]
        if listening:
            new4 = _honey_wan_ip()
            new6 = _honey_wan6()
            if (new4 and new4 != cur4) or (new6 and new6 != cur6):
                _honey_log(
                    "watchdog: WAN address change ({} -> {} | {} -> {}) - "
                    "rebinding traps".format(cur4, new4, cur6, new6))
                try:
                    r = apply_honeypot(_honey_load_conf(), touch_ufw=True)
                except Exception as exc:
                    HONEY_STATE["error"] = "rebind failed: %r" % (exc,)
                    _honey_log(HONEY_STATE["error"])
                    r = {"ok": False}
                # the rebind stopped the old traps; no WAN IPv4 right now (a lease in
                # flux): wait for it instead of staying dark (3.6.0)
                if not r.get("ok") and _honey_load_conf().get("enabled"):
                    _honey_wait_for_wan()

def _honey_rule_present(port):
    """True if a WAN allow for this port exists already (tagged or not).
    Existing untagged rules are left as they are: ufw would otherwise
    rewrite them just to add the comment."""
    wan = _honey_wan_iface()
    if _host._fw_guard is None or not wan:
        return False        # no WAN: "" would match every interface-less rule (e.g. allow 22/tcp)
    try:
        rs = _host._fw_guard.load_ruleset(_host._fw._fw_ctx(raw=False))
        return _host._fw_guard._has_allow(rs["v4"], wan, "tcp", int(port))
    except Exception:
        return False


def _honey_ufw_allow(port):
    if _honey_rule_present(port):
        return True
    wan = _honey_wan_iface()
    if not wan:
        _honey_log("ufw allow port {}: no WAN interface - not opened".format(port))
        return False
    try:
        # tagged so the firewall guard can tell honeypot rules apart
        _host._ufw(["allow", "in", "on", wan,
              "to", "any", "port", str(port), "proto", "tcp",
              "comment", _host._fw_guard.HONEYPOT_TAG if _host._fw_guard else "tuxwall-honeypot"])
    except Exception as exc:
        _honey_log("ufw allow port {}: {}".format(port, exc))
        return False
    return True


def _honey_ufw_deny(port):
    wan = _honey_wan_iface()
    if not wan:
        return                # no WAN: there is no "allow in on <WAN>" rule to remove
    try:
        _host._ufw(["delete", "allow", "in", "on", wan,
              "to", "any", "port", str(port), "proto", "tcp"])
    except Exception:
        pass  # rule not present - fine


def _honey_stop_listeners():
    """Stop the traps of the current control connection: the service closes every listener
    and held connection, reports the closes, and ends the connection."""
    with HONEY_APPLY_LOCK:
        ch = HONEY_STATE["trap"]
        HONEY_STATE["trap"] = None
        HONEY_STATE["gen"] += 1
    if ch is not None:
        ch.stop()
        t = ch.reader
        if t is not None and t is not threading.current_thread():
            t.join(timeout=3)
        ch.close()
        _honey_trap_forget(ch)
    with HONEY_APPLY_LOCK:
        HONEY_STATE["listening"] = False
        HONEY_STATE["ports"] = []
        HONEY_STATE["sockets"] = {}


def apply_honeypot(conf, touch_ufw=False):
    """(Re)start or stop the honeypot listeners per conf: one start at a time (3.6.3; the
    watchdog, the waiting loop and the API can all call it)."""
    with HONEY_START_LOCK:
        return _honey_apply(conf, touch_ufw)


def _honey_apply(conf, touch_ufw=False):
    """(Re)start or stop the honeypot listeners per conf.

    touch_ufw=True adds/removes the WAN allow rules (used by the API
    endpoint; skipped at boot since UFW rules persist - unless a lost trap
    service removed them, then the next successful start opens them again).
    The listening sockets are bound here (root) and handed to tuxwall-trap;
    this process keeps none of them.
    """
    with HONEY_APPLY_LOCK:
        busy = HONEY_STATE["trap"] is not None
    if busy:
        _honey_stop_listeners()
    if not conf.get("enabled"):
        if touch_ufw:
            for p in _honey_valid_ports(conf.get("ports")):
                _honey_ufw_deny(p)
        with HONEY_APPLY_LOCK:      # switched off: a lost trap service is no longer an error
            if (HONEY_STATE["error"] or "").startswith("trap service"):
                HONEY_STATE["error"] = None
        _honey_log("honeypot disabled")
        return {"ok": True, "enabled": False}
    wan_ip = _honey_wan_ip()
    if not wan_ip:
        HONEY_STATE["error"] = HONEY_STATE["last_fail"] = "could not resolve a non-LAN WAN IPv4 address"
        _honey_log(HONEY_STATE["error"])
        return {"ok": False, "error": HONEY_STATE["error"]}
    ports = _honey_valid_ports(conf.get("ports"))
    if not ports:
        HONEY_STATE["last_fail"] = "no valid ports configured"
        return {"ok": False, "error": HONEY_STATE["last_fail"]}
    wan_ip6 = _honey_wan6()
    # bind every port FIRST (both families); only bound ports that the trap
    # service then serves get the firewall allow rule (one UFW rule covers v4 and v6)
    bound = {}
    for p in ports:
        sock = _honey_bind(p, socket.AF_INET, wan_ip)
        if sock is not None:
            bound["v4:%d" % p] = sock
        if wan_ip6:
            sock6 = _honey_bind(p, socket.AF_INET6, wan_ip6)
            if sock6 is not None:
                bound["v6:%d" % p] = sock6
    if not bound:
        HONEY_STATE["last_fail"] = "no ports could be bound on {}".format(wan_ip)
        return {"ok": False, "error": HONEY_STATE["last_fail"]}
    bound_ports = sorted({int(k.split(":")[1]) for k in bound})
    ch, why = None, None
    try:
        ch = _honey_trap_start(bound, wan_ip, wan_ip6)
    except _trapctl.TrapError as exc:
        why = str(exc)
    finally:
        for sock in bound.values():      # handed over (or not): root keeps no trap socket
            try:
                sock.close()
            except OSError:
                pass
    if ch is None:
        HONEY_STATE["last_fail"] = "trap service unavailable: {}".format(why)
        _honey_log(HONEY_STATE["last_fail"] + " - nothing listens, firewall rules removed")
        _honey_fail_closed(ports)
        return {"ok": False, "error": HONEY_STATE["last_fail"]}
    with HONEY_APPLY_LOCK:
        open_fw = touch_ufw or HONEY_STATE["fw_closed"]
        HONEY_STATE["trap"] = ch
        HONEY_STATE["sockets"] = {lid: int(lid.split(":")[1]) for lid in bound}
        HONEY_STATE["listening"] = True
        HONEY_STATE["wan_ip"] = wan_ip
        HONEY_STATE["wan_ip6"] = wan_ip6
        HONEY_STATE["ports"] = bound_ports
        HONEY_STATE["started_at"] = time.time()
        err = HONEY_STATE["error"] or ""
        if err.startswith("port ") or err.startswith("trap service"):
            HONEY_STATE["error"] = None  # bind / trap service errors from before are stale
    t = threading.Thread(target=_honey_trap_reader, args=(ch,), name="honey-trap-ctl", daemon=True)
    ch.reader = t
    t.start()
    if open_fw:
        for p in bound_ports:
            _honey_ufw_allow(p)
        with HONEY_APPLY_LOCK:
            HONEY_STATE["fw_closed"] = False
            dead = ch.dead
        if dead:                         # lost while the rules were being added
            for p in bound_ports:
                _honey_ufw_deny(p)
            with HONEY_APPLY_LOCK:
                HONEY_STATE["fw_closed"] = True
    wd = HONEY_STATE.get("watchdog")
    if not wd or not wd.is_alive():
        wd = threading.Thread(target=_honey_watchdog, daemon=True)
        wd.start()
        with HONEY_APPLY_LOCK:
            HONEY_STATE["watchdog"] = wd
    _honey_log("honeypot active on {}{} ports {}{} (served by tuxwall-trap)".format(
        wan_ip, " / " + wan_ip6 if wan_ip6 else "", bound_ports,
        "" if len(bound_ports) == len(ports)
        else " (skipped {})".format(sorted(set(ports) - set(bound_ports)))))
    return {"ok": True, "enabled": True, "wan_ip": wan_ip, "wan_ip6": wan_ip6,
            "ports": bound_ports}


def start_honeypot_at_boot():
    conf = _honey_load_conf()
    if conf.get("enabled"):
        try:
            r = apply_honeypot(conf, touch_ufw=False)
        except Exception as exc:
            _honey_log("boot start failed: {}".format(exc))
            r = {"ok": False}
        if not r.get("ok"):
            _honey_wait_for_wan()


# What a failed start waits for (3.6.0): the log and the dashboard name the cause - it is not
# always the WAN address (a port another program holds, no valid port in the settings).
HONEY_WAIT_TEXT = {"wan": "the WAN address", "port": "a free honeypot port",
                   "ports": "a valid port in the honeypot settings", "other": "the honeypot to start",
                   "trap": "the trap service (tuxwall-trap)"}


def _honey_wait_cause(err):
    """apply_honeypot's error -> a HONEY_WAIT_TEXT key."""
    e = str(err or "")
    if e.startswith("could not resolve"):
        return "wan"
    if e.startswith("no ports could be bound"):
        return "port"
    if e.startswith("no valid ports"):
        return "ports"
    if e.startswith("trap service"):
        return "trap"
    return "other"


def _honey_wait_for_wan():
    """Start the waiting loop (once): the honeypot is enabled but did not start (the name
    stayed: mostly it is the WAN address; HONEY_STATE["wait_causes"] says what it waits for)."""
    with HONEY_APPLY_LOCK:
        t = HONEY_STATE.get("waiter")
        if t is not None and t.is_alive():
            return t
        HONEY_STATE["waiting_since"] = HONEY_STATE["waiting_since"] or time.time()
        HONEY_STATE["error"] = None          # a notice while waiting, not an error
        cause = _honey_wait_cause(HONEY_STATE.get("last_fail"))
        HONEY_STATE["wait_causes"] = [cause]
        t = threading.Thread(target=_honey_wait_loop, name="honeypot-wait-wan", daemon=True)
        HONEY_STATE["waiter"] = t
    _honey_log("waiting for {} - retrying every {} s".format(HONEY_WAIT_TEXT[cause], HONEY_WAIT_RETRY))
    t.start()
    return t


def _honey_wait_loop(sleep=time.sleep):
    last = _wan._stamp()
    while True:
        for _ in range(HONEY_WAIT_RETRY):
            sleep(1)
            if _wan._stamp() > last:          # an interface became routable: try now
                break
        last = _wan._stamp()
        conf = _honey_load_conf()
        with HONEY_APPLY_LOCK:
            started = HONEY_STATE["listening"]
        if not conf.get("enabled") or started:
            break
        try:
            r = apply_honeypot(conf, touch_ufw=False)
        except Exception as exc:
            r = {"ok": False, "error": repr(exc)}
        if r.get("ok"):
            with HONEY_APPLY_LOCK:
                since = HONEY_STATE["waiting_since"] or time.time()
                causes = list(HONEY_STATE["wait_causes"]) or ["other"]
            _honey_log("started after waiting {:.0f} s for {}".format(
                time.time() - since, ", then ".join(HONEY_WAIT_TEXT[c] for c in causes)))
            break
        cause = _honey_wait_cause(r.get("error"))
        with HONEY_APPLY_LOCK:
            if (HONEY_STATE["error"] or "").startswith("could not resolve"):
                HONEY_STATE["error"] = None  # still waiting: a notice, not an error
            changed = HONEY_STATE["wait_causes"][-1:] not in ([], [cause])
            if HONEY_STATE["wait_causes"][-1:] != [cause]:
                HONEY_STATE["wait_causes"].append(cause)
        if changed:
            _honey_log("still waiting, now for {}".format(HONEY_WAIT_TEXT[cause]))
    with HONEY_APPLY_LOCK:
        HONEY_STATE["waiting_since"] = None
        HONEY_STATE["waiter"] = None
        HONEY_STATE["wait_causes"] = []


def build_honeypot():
    with HONEY_APPLY_LOCK:
        active = sorted(
            HONEY_STATE["active"].values(),
            key=lambda a: a["connected_at"], reverse=True,
        )[:50]
        traps = list(reversed(HONEY_STATE["traps"][-30:]))
        hit_items = HONEY_STATE["hits"].items()     # sources seen in the last 24 h
        top = sorted(
            ((ip, int(e.get("hits") or 0)) for ip, e in hit_items),
            key=lambda kv: -kv[1])[:15]
        state = {
            "listening": HONEY_STATE["listening"],
            "wan_ip": HONEY_STATE["wan_ip"],
            "wan_ip6": HONEY_STATE["wan_ip6"],
            "ports": HONEY_STATE["ports"],
            "started_at": HONEY_STATE["started_at"],
            "error": HONEY_STATE["error"],
            # waiting for a WAN IPv4 (a notice); a retry that fails otherwise shows its error instead
            "waiting_for_wan": (HONEY_STATE["waiting_since"]
                                if not HONEY_STATE["error"] and not HONEY_STATE["listening"] else None),
            # what it waits for: "wan" | "port" | "ports" | "other" (3.6.0; None when not waiting)
            "waiting_for": ((HONEY_STATE["wait_causes"] or ["other"])[-1]
                            if HONEY_STATE["waiting_since"] and not HONEY_STATE["error"]
                            and not HONEY_STATE["listening"] else None),
            "stats": dict(HONEY_STATE["stats"]),
            "active_count": len(HONEY_STATE["active"]),
            "limits": {"total": HONEY_MAX_TOTAL, "per_ip": HONEY_MAX_PER_IP,
                       "hold": HONEY_MAX_HOLD},
            "active": active,
            "traps": traps,
            "top": [{"ip": ip, "hits": n} for ip, n in top],
            "sources_24h": len(hit_items),
            "log": list(HONEY_STATE["log"][-20:]),
        }
        lan_nets = _HONEY_LAN["nets"]
    # LAN guard: the networks treated as ours (cached; refreshed on the
    # tarpit's own schedule) and what the guards held back since start
    state["lan_guard"] = {
        "nets": [str(n) for n in (lan_nets or [])
                 if not n.is_loopback][:24],
        "closed": int(state["stats"].get("lan_guard") or 0),
        "guarded": int(state["stats"].get("guarded") or 0),
        "dropped": int(state["stats"].get("dropped") or 0),
    }
    return {
        "ok": True,
        "conf": _honey_load_conf(),
        "state": state,
        "hint": ("Listening sockets bind the WAN address only and are served by the "
                 "unprivileged tuxwall-trap service; LAN/WG sources are closed "
                 "immediately and never counted."),
    }


def set_honeypot_conf(body):
    conf = _honey_load_conf()
    if "enabled" in body and bool(body.get("enabled")) != bool(conf.get("enabled")):
        _host._fw._fw_autosnap("honeypot %s" % ("on" if body.get("enabled") else "off"), None)
    if "enabled" in body:
        conf["enabled"] = bool(body.get("enabled"))
    if body.get("ports") is not None:
        ports = _honey_valid_ports(body.get("ports"))
        if not ports:
            return {"ok": False, "error": "No valid ports (1-65535, max 16)"}
        if _host._fw_guard is not None:
            # firewall guard: a decoy port must never expose a real service,
            # a management port, the canary or a port forward on the WAN
            try:
                probs = _host._fw._fw_honeypot_port_problems(_host._fw._fw_ctx(raw=False),
                                                   [p for p in ports if p not in conf["ports"]])
            except Exception as exc:
                print("[fw] honeypot guard error: %r" % exc, flush=True)
                probs = []
            if probs:
                return {"ok": False, "error": "Refused by the firewall guard: " + "; ".join(probs)}
            _host._fw._fw_autosnap("honeypot ports", None)
        old_ports = conf["ports"]
        conf["ports"] = ports
    else:
        old_ports = conf["ports"]
    if "auto_ban" in body:
        conf["auto_ban"] = bool(body.get("auto_ban"))
    if body.get("ban_threshold") is not None:
        try:
            conf["ban_threshold"] = max(1, min(10, int(body.get("ban_threshold"))))
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid ban threshold"}
    _honey_save_conf(conf)
    # remove ufw rules for ports we dropped
    for p in old_ports:
        if p not in conf["ports"] or not conf["enabled"]:
            _honey_ufw_deny(p)
    result = apply_honeypot(conf, touch_ufw=True)
    if not result.get("ok"):
        # roll back to disabled so we never leave half-bound state
        conf["enabled"] = False
        _honey_save_conf(conf)
        apply_honeypot(conf, touch_ufw=True)
        return {"ok": False, "error": result.get("error")}
    return {"ok": True, "conf": conf, "message": (
        "Honeypot enabled on {}".format(result.get("ports")) if conf["enabled"]
        else "Honeypot disabled")}
