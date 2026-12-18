"""Repeat-offender auto-ban (3.6.0): Security > Attacks > Top Attackers.

Some scanners never touch a honeypot or canary port: slow scans of the high
ports (Dec 2026: 980 distinct ports 7878-65532 at ~110 packets/h; another
source with 616 hits, all on high ports). CrowdSec's port-scan scenarios
only look at second-scale bursts. This counts, per source, the inbound
packets the firewall blocked (ufw log, fed by security_feed.SecurityMonitor)
and bans a source that reaches the threshold:

    >= threshold hits in 24 h        or
    >= threshold distinct ports in 60 min       (default threshold 50)

What counts: new connection attempts only - TCP with SYN and without ACK
(no late replies, no SYN-ACK backscatter); UDP to a destination port below
32768 whose source port is not 53/123/443. Late UDP answers to the LAN's own
traffic (DNS/NTP/QUIC, the Cloudflare tunnel, calls, games) arrive after the
firewall forgot the flow and land on the high NAT ports (Linux 32768-60999,
Windows 49152+); scanners probe the low ports. Replay of 33 days of this
router's log (Dec 2026): 33 sources at 50, 32 of them TCP scans; the one UDP
"source" was a Cloudflare /64 sending late replies to high ports. ICMP and
the rest never count.
IPv6 sources count per /64 (one host can use a whole /64).

Action: the same as a manual Ban in Top Attackers - a local CrowdSec
decision, reason custom/local-ban, 90 days (an IPv6 /64 as a range). Never
reported to tuxwall.org: the community list is deception evidence only.
The deception never-ban guard decides first (CrowdSec allowlists, LAN/VPN
incl. the delegated prefix, this router's WAN addresses, protected ranges
such as Cloudflare's edges - the tunnel - and public DNS/NTP, the DNS/NTP
servers, gateways and mirrors this router uses).

Default OFF. While off it still evaluates and keeps a "would ban" preview,
so the admin sees what it would do before switching it on. Each ban opens
a Dashboard-only alert (autoban:<target>, alert type "autoban"; Push is an
option) that resolves after 24 h - the Security timeline shows it.

State survives restarts: /var/lib/tuxwall/autoban-state.json (0600) with a
high-water mark, so the log tail re-read at start is not counted twice.
Memory is bounded: per source at most `threshold` timestamps and ports,
at most MAX_SOURCES sources (least recently seen dropped first).

Names that live in api_server.py are read as _host.<name> (bind()).
"""
import ipaddress
import json
import os
import queue
import re
import subprocess
import threading
import time
from collections import OrderedDict

_host = None


def bind(host):
    global _host
    _host = host


CONF_FILE = "/var/lib/tuxwall/autoban.json"
STATE_FILE = "/var/lib/tuxwall/autoban-state.json"
DEFAULT_THRESHOLD = 50
THRESHOLD_MIN, THRESHOLD_MAX = 10, 1000
HITS_WINDOW = 86400
PORTS_WINDOW = 3600
BAN_DURATION = "90d"
BAN_REASON = "custom/local-ban"         # = a manual local ban (crowdsec.CUSTOM_LOCAL_BAN_REASON)
REPLY_UDP_PORTS = frozenset(("53", "123", "443"))
UDP_MAX_DPORT = 32767                   # above: the NAT's ephemeral ports (late replies)
MAX_SOURCES = 20000
MAX_ACTIONS = 200
REJUDGE_AFTER = 86400                   # a spared / failed / previewed source is judged again after 24 h
ALERT_FOR = 86400                       # the autoban:<target> alert stays open this long
SAVE_EVERY = 60

_PRIVATE_V4 = re.compile(r"^(?:0\.|10\.|127\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|2(?:2[4-9]|[3-5]\d)\.)")
_TCP_FLAGS = re.compile(r"\sRES=0x[0-9a-fA-F]+((?:\s(?:CWR|ECE|URG|ACK|PSH|RST|SYN|FIN))*)\s")


def load_conf():
    conf = {"enabled": False, "threshold": DEFAULT_THRESHOLD}
    try:
        with open(CONF_FILE, encoding="utf-8") as fh:
            raw = json.load(fh)
        if isinstance(raw, dict):
            conf["enabled"] = raw.get("enabled") is True
            t = int(raw.get("threshold", DEFAULT_THRESHOLD))
            conf["threshold"] = max(THRESHOLD_MIN, min(THRESHOLD_MAX, t))
    except (OSError, ValueError, TypeError):
        pass
    return conf


def _write_private_json(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, separators=(",", ":"))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def countable(proto, spt, dpt, line):
    """A new connection attempt (see the module doc), from a ufw log line."""
    proto = (proto or "").upper()
    if proto == "TCP":
        m = _TCP_FLAGS.search(line + " ")
        flags = set((m.group(1) if m else "").split())
        return "SYN" in flags and "ACK" not in flags
    if proto == "UDP":
        try:
            low = 0 < int(dpt) <= UDP_MAX_DPORT
        except (TypeError, ValueError):
            return False
        return low and bool(spt) and spt not in REPLY_UDP_PORTS
    return False


def source_key(src):
    """(key, display) - an IPv4 address, or the /64 of an IPv6 one; None for
    addresses that are never counted (private, link-local, invalid)."""
    src = (src or "").strip()
    if ":" not in src:
        if not src or _PRIVATE_V4.match(src):
            return None
        try:
            addr = ipaddress.IPv4Address(src)
        except ValueError:
            return None
        return (src, src) if addr.is_global else None
    try:
        addr = ipaddress.IPv6Address(src.split("%")[0])
    except ValueError:
        return None
    if addr.ipv4_mapped:
        return source_key(str(addr.ipv4_mapped))
    if not addr.is_global:
        return None
    net = ipaddress.IPv6Network((int(addr) >> 64 << 64, 64))
    return str(net), str(net)


class AutoBan:
    def __init__(self, state_file=STATE_FILE, start_worker=True):
        self.state_file = state_file
        self.lock = threading.Lock()
        self.src = OrderedDict()  # key -> {"h": [ts], "p": {port: ts}, "last": ts, "addr": ...}; LRU order
        self.judged = {}        # key -> {"at": ts, "action": banned|would|spared|failed|queued}
        self.actions = []       # newest last: {"ts", "target", "action", "why", "hits", "ports"}
        self.mark = 0.0         # newest counted event timestamp (high-water mark)
        self.conf = load_conf()
        self.conf_at = time.time()
        self.dirty = False
        self.saved_at = 0.0
        self.q = queue.Queue()
        self._load()
        if start_worker:
            threading.Thread(target=self._worker, name="autoban", daemon=True).start()

    # -- persistence ----------------------------------------------------------
    def _load(self):
        try:
            with open(self.state_file, encoding="utf-8") as fh:
                st = json.load(fh)
        except (OSError, ValueError):
            return
        if not isinstance(st, dict):
            return
        now = time.time()
        try:
            self.mark = float(st.get("mark") or 0)
            for k, v in sorted((st.get("src") or {}).items(), key=lambda kv: float(kv[1].get("last") or 0)):
                h = [float(t) for t in v.get("h") or [] if now - float(t) < HITS_WINDOW]
                p = {str(port): float(t) for port, t in (v.get("p") or {}).items() if now - float(t) < PORTS_WINDOW}
                if h or p:
                    self.src[k] = {"h": h, "p": p, "last": float(v.get("last") or 0), "addr": str(v.get("addr") or "")}
            for k, v in (st.get("judged") or {}).items():
                if now - float(v.get("at") or 0) < max(REJUDGE_AFTER, ALERT_FOR) and v.get("action") != "queued":
                    self.judged[k] = {"at": float(v["at"]), "action": str(v.get("action") or "")}
            self.actions = [a for a in (st.get("actions") or []) if isinstance(a, dict)][-MAX_ACTIONS:]
        except (TypeError, ValueError, AttributeError):
            self.src, self.judged, self.actions = OrderedDict(), {}, []

    def save(self, force=False):
        now = time.time()
        with self.lock:
            if not force and (not self.dirty or now - self.saved_at < SAVE_EVERY):
                return
            # drop what no window or alert needs any more
            for k in [k for k, v in self.src.items() if now - v["last"] >= HITS_WINDOW]:
                del self.src[k]
            keep = max(REJUDGE_AFTER, ALERT_FOR)
            self.judged = {k: v for k, v in self.judged.items() if v.get("action") == "queued" or now - v["at"] < keep}
            st = {"v": 1, "mark": self.mark, "src": self.src, "judged": self.judged, "actions": self.actions}
            data = json.loads(json.dumps(st))
            self.dirty, self.saved_at = False, now
        try:
            _write_private_json(self.state_file, data)
        except OSError as exc:
            print("[autoban] state save failed: %r" % (exc,), flush=True)

    # -- config ---------------------------------------------------------------
    def config(self):
        if time.time() - self.conf_at > 30:
            self.conf, self.conf_at = load_conf(), time.time()
        return self.conf

    def set_conf(self, body):
        """POST /api/security/autoban {"enabled": bool, "threshold": int} (admin)."""
        if not isinstance(body, dict):
            return 400, {"ok": False, "error": "JSON object expected"}
        conf = dict(load_conf())
        if "enabled" in body:
            if not isinstance(body["enabled"], bool):
                return 400, {"ok": False, "error": "enabled must be true or false"}
            conf["enabled"] = body["enabled"]
        if "threshold" in body:
            try:
                t = int(body["threshold"])
            except (TypeError, ValueError):
                return 400, {"ok": False, "error": "threshold must be a number"}
            if not THRESHOLD_MIN <= t <= THRESHOLD_MAX:
                return 400, {"ok": False, "error": "threshold must be %d-%d" % (THRESHOLD_MIN, THRESHOLD_MAX)}
            conf["threshold"] = t
        try:
            _write_private_json(CONF_FILE, conf)
        except OSError as exc:
            return 500, {"ok": False, "error": "could not save: %s" % exc}
        was_on = self.conf.get("enabled")
        self.conf, self.conf_at = conf, time.time()
        if conf["enabled"] and not was_on:
            # switched on: the previewed sources are judged again (now for real)
            with self.lock:
                self.judged = {k: v for k, v in self.judged.items() if v.get("action") != "would"}
                for k in [k for k in self.src if self._reached(k, time.time())]:
                    self._trigger(k, time.time())
        return 200, {"ok": True, "autoban": self.status()}

    # -- counting -------------------------------------------------------------
    def feed(self, ts, src, dpt, proto, spt, line):
        """One ufw BLOCK line on an inbound interface (SecurityMonitor._tick)."""
        # <=: the log tail re-read after a restart must not count the last saved line twice
        # (ufw timestamps have microseconds: two blocks with the same one are rare)
        if ts <= self.mark or not countable(proto, spt, dpt, line):
            return
        k = source_key(src)
        if k is None:
            return
        key = k[0]
        t = self.config()["threshold"]
        with self.lock:
            self.mark = ts
            self.dirty = True
            s = self.src.get(key)
            if s is None:
                if len(self.src) >= MAX_SOURCES:
                    self.src.popitem(last=False)        # least recently seen
                s = self.src[key] = {"h": [], "p": {}, "last": ts, "addr": src}
            else:
                self.src.move_to_end(key)
            s["last"], s["addr"] = ts, src
            s["h"].append(ts)
            if len(s["h"]) > t:
                del s["h"][:len(s["h"]) - t]
            if dpt:
                s["p"][dpt] = ts
                if len(s["p"]) > t:
                    for old in sorted(s["p"], key=s["p"].get)[:len(s["p"]) - t]:
                        del s["p"][old]
            if self._reached(key, ts):
                self._trigger(key, ts)
        if time.time() - self.saved_at >= SAVE_EVERY:
            self.save()

    def _counts(self, key, now):
        s = self.src.get(key) or {}
        hits = sum(1 for x in s.get("h", ()) if now - x < HITS_WINDOW)
        ports = sum(1 for x in (s.get("p") or {}).values() if now - x < PORTS_WINDOW)
        return hits, ports

    def _reached(self, key, now):
        t = self.config()["threshold"]
        hits, ports = self._counts(key, now)
        return hits >= t or ports >= t

    def _trigger(self, key, now):
        """Under the lock: a source reached the threshold."""
        j = self.judged.get(key)
        if j and (j["action"] == "queued" or now - j["at"] < REJUDGE_AFTER):
            return
        t = self.config()["threshold"]
        hits, ports = self._counts(key, now)
        why = ("%d hits in 24 h" % hits) if hits >= t else ("%d ports in 60 min" % ports)
        if ports >= t and hits >= t:
            why = "%d hits in 24 h, %d ports in 60 min" % (hits, ports)
        addr = self.src[key]["addr"]
        if not self.config()["enabled"]:
            self._record(key, "would", why, hits, ports, now)
            return
        self.judged[key] = {"at": now, "action": "queued"}
        self.q.put((key, addr, why, hits, ports))

    def _record(self, key, action, why, hits, ports, now=None):
        now = time.time() if now is None else now
        self.judged[key] = {"at": now, "action": action}
        self.actions.append({"ts": now, "target": key, "action": action, "why": why, "hits": hits, "ports": ports})
        del self.actions[:-MAX_ACTIONS]
        self.dirty = True

    # -- banning --------------------------------------------------------------
    def guard(self, key, addr):
        """Why `key` must not be banned, or None."""
        why = _host._dec._deception_guard(addr)
        if why:
            return why
        if "/" in key:
            net = ipaddress.ip_network(key)
            nets = list(_host.PROTECTED_NETS) + list(_host.COMMUNITY_INFRA_NETS)
            if any(net.version == n.version and net.overlaps(n) for n in nets):
                return "protected infrastructure range"
            for ip in _host._dec._deception_never_ban_ips():
                try:
                    if ipaddress.ip_address(ip) in net:
                        return "infrastructure this router depends on (DNS/NTP/gateway/resolver/APT)"
                except ValueError:
                    continue
            if _host._crowd._allowlist_match(net.network_address) or _host._crowd._allowlist_match(addr):
                return "CrowdSec allowlist"
        return None

    def _already_banned(self, key, addr):
        try:
            st = _host._crowd.build_crowdsec_ban_state()
        except Exception:
            return False
        ips = set((st or {}).get("ips") or ())
        return key in ips or addr in ips

    def _ban(self, key, addr):
        flag = "--range" if "/" in key else "--ip"
        proc = subprocess.run(
            [_host._crowd.CROWDSEC_BIN, "decisions", "add", flag, key,
             "--duration", BAN_DURATION, "--reason", BAN_REASON],
            capture_output=True, text=True, timeout=_host._crowd.CROWDSEC_TIMEOUT)
        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout or "cscli failed").strip().splitlines()
            return "cscli rc=%d: %s" % (proc.returncode, msg[-1] if msg else "")
        said = (proc.stdout or "") + (proc.stderr or "")
        if "allowlist" in said.lower():
            return "refused by a CrowdSec allowlist"
        return None

    def handle(self, key, addr, why, hits, ports):
        try:
            refused = self.guard(key, addr)
        except Exception as exc:
            refused = "guard error: %r" % (exc,)
        if refused:
            with self.lock:
                self._record(key, "spared", "%s - not banned: %s" % (why, refused), hits, ports)
            return
        if self._already_banned(key, addr):
            with self.lock:
                self._record(key, "known", "%s - already banned" % why, hits, ports)
            return
        try:
            err = self._ban(key, addr)
        except Exception as exc:
            err = "CrowdSec unavailable: %s" % (exc,)
        with self.lock:
            self._record(key, "failed" if err else "banned", why + (" - ban failed: %s" % err if err else ""),
                         hits, ports)
        if err:
            print("[autoban] %s: ban failed: %s" % (key, err), flush=True)
            return
        print("[autoban] banned %s for 90 days (%s)" % (key, why), flush=True)
        try:
            _host._crowd._invalidate_crowdsec_decisions_cache(soft=True)
        except Exception:
            pass
        try:
            if "/" not in key:
                # like a manual ban: a later delisting by community-auto never lifts it
                _host._com._community_auto_forget(key)
        except Exception:
            pass
        self.save(force=True)

    def _worker(self):
        while True:
            item = self.q.get()
            try:
                self.handle(*item)
            except Exception as exc:
                print("[autoban] worker error: %r" % (exc,), flush=True)

    # -- views ----------------------------------------------------------------
    def status(self):
        """Viewer-readable block of GET /api/security."""
        now = time.time()
        conf = self.config()
        with self.lock:
            recent = [a for a in self.actions if now - a.get("ts", 0) < 86400]
            counts = {}
            for a in recent:
                counts[a["action"]] = counts.get(a["action"], 0) + 1
            would = [a for a in recent if a["action"] == "would"]
        return {
            "enabled": conf["enabled"], "threshold": conf["threshold"],
            "threshold_min": THRESHOLD_MIN, "threshold_max": THRESHOLD_MAX,
            "duration": BAN_DURATION, "windows": {"hits": HITS_WINDOW, "ports": PORTS_WINDOW},
            "banned_24h": counts.get("banned", 0), "would_24h": len(would),
            "spared_24h": counts.get("spared", 0), "failed_24h": counts.get("failed", 0),
            "recent": [dict(a) for a in recent[-20:]][::-1],
        }

    def conditions(self, now=None):
        """{"autoban:<target>": (severity, title, detail)} for bans of the last ALERT_FOR seconds."""
        now = time.time() if now is None else now
        out = {}
        with self.lock:
            for a in self.actions:
                if a.get("action") == "banned" and now - a.get("ts", 0) < ALERT_FOR:
                    out["autoban:%s" % a["target"]] = (
                        "info", "Auto-banned %s" % a["target"],
                        "%s. Local CrowdSec ban for 90 days (custom/local-ban), never reported to tuxwall.org. "
                        "Unban it in Security > Attacks > Top Attackers or CrowdSec if it was wrong." % a["why"])
        return out


_AB = None
_AB_LOCK = threading.Lock()


def get_autoban():
    global _AB
    with _AB_LOCK:
        if _AB is None:
            _AB = AutoBan()
        return _AB
