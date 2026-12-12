"""Bandwidth: the live interface rates (BandwidthMonitor), long ranges from
vnstat, per-client traffic through the nftables counters
(ClientTrafficMonitor) and the Top Downloaders history (ClientUsage).
Moved out of api_server.py unchanged (3.6.0 split): api_server.py serves the
/api/bandwidth routes, starts the Top Downloaders collector from main() and
hands BandwidthMonitor/_bw_kib/_bw_uint on to sqm.py.

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__).
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections import deque

_host = None


def bind(host):
    global _host
    _host = host


BANDWIDTH_INTERVAL = 2.0
BANDWIDTH_WINDOW = 600
BANDWIDTH_COARSE_STEP = 10
BANDWIDTH_COARSE_KEEP = 360


CLIENT_TRAFFIC_INTERVAL = 2.0
NFT_TABLE = "tuxwall_traffic"
NFT_TX_SET = "clients_tx"
NFT_RX_SET = "clients_rx"
NFT_BIN = shutil.which("nft") or "/usr/sbin/nft"


class BandwidthMonitor:
    def __init__(self, interval=BANDWIDTH_INTERVAL, window=BANDWIDTH_WINDOW):
        self.interval = interval
        self.max_samples = max(10, int(window / interval))
        self.lock = threading.Lock()
        self.samples = {}
        self.totals = {}
        self.last = {}
        # 10 s averages for the last hour (Bandwidth > Interfaces "1 h")
        self.coarse = {}
        self.coarse_acc = {}
        self.running = False
        self.thread = None

    def _coarse_add(self, iface, now, drx, dtx):
        k = int(now // BANDWIDTH_COARSE_STEP) * BANDWIDTH_COARSE_STEP
        acc = self.coarse_acc.get(iface)
        if acc is not None and acc[0] != k:
            self.coarse.setdefault(iface, deque(maxlen=BANDWIDTH_COARSE_KEEP)).append(
                [acc[0], BANDWIDTH_COARSE_STEP, round(acc[1] * 8 / BANDWIDTH_COARSE_STEP),
                 round(acc[2] * 8 / BANDWIDTH_COARSE_STEP)])
            acc = None
        if acc is None:
            acc = self.coarse_acc[iface] = [k, 0, 0]
        acc[1] += drx
        acc[2] += dtx

    def coarse_snapshot(self):
        with self.lock:
            return {iface: list(dq) for iface, dq in self.coarse.items()}

    @staticmethod
    def _read():
        try:
            with open("/proc/net/dev", "r") as f:
                lines = f.read().splitlines()
        except Exception:
            return {}
        result = {}
        for line in lines:
            if ":" not in line:
                continue
            iface, rest = line.split(":", 1)
            iface = iface.strip()
            if iface == "lo":
                continue
            parts = rest.split()
            if len(parts) < 9:
                continue
            try:
                result[iface] = {"rx": int(parts[0]), "tx": int(parts[8])}
            except ValueError:
                continue
        return result

    def _tick(self):
        now = time.time()
        current = self._read()
        with self.lock:
            for iface, counts in current.items():
                prev = self.last.get(iface)
                if prev is not None and now > prev["t"]:
                    dt = now - prev["t"]
                    rx, tx = counts["rx"], counts["tx"]
                    if rx >= prev["rx"] and tx >= prev["tx"]:
                        rx_bps = (rx - prev["rx"]) * 8 / dt
                        tx_bps = (tx - prev["tx"]) * 8 / dt
                        self.samples.setdefault(iface, deque(maxlen=self.max_samples)).append(
                            [now, rx_bps, tx_bps]
                        )
                        tot = self.totals.setdefault(iface, {"rx": 0, "tx": 0})
                        tot["rx"] += rx - prev["rx"]
                        tot["tx"] += tx - prev["tx"]
                        self._coarse_add(iface, now, rx - prev["rx"], tx - prev["tx"])
                self.last[iface] = {"t": now, "rx": counts["rx"], "tx": counts["tx"]}

    def start(self):
        if self.running:
            return
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while self.running:
            time.sleep(self.interval)
            self._tick()

    def snapshot(self):
        with self.lock:
            return {
                iface: (list(dq), dict(self.totals.get(iface, {"rx": 0, "tx": 0})))
                for iface, dq in self.samples.items()
            }


_MONITOR = None
_MONITOR_LOCK = threading.Lock()


def get_monitor():
    global _MONITOR
    with _MONITOR_LOCK:
        if _MONITOR is None:
            _MONITOR = BandwidthMonitor()
            _MONITOR.start()
        return _MONITOR


def build_bandwidth():
    monitor = get_monitor()
    interfaces = []
    for iface, (history, totals) in monitor.snapshot().items():
        if not history:
            continue
        interfaces.append({
            "name": iface,
            "rx_bps": history[-1][1],
            "tx_bps": history[-1][2],
            "rx_total": totals["rx"],
            "tx_total": totals["tx"],
            "history": history,
        })
    interfaces.sort(key=lambda i: i["name"])

    clients = []
    clients_error = ""
    traffic = get_client_traffic()
    if traffic is not None:
        active_map = _bw_client_targets()
        get_client_usage().set_targets(active_map)
        try:
            sync_client_traffic_clients(list(active_map))
        except Exception as exc:
            clients_error = str(exc)
        own_ips = _host_ipv4_addrs()
        for ip, snap in traffic.snapshot().items():
            lease = active_map.get(ip)
            if lease is None or ip in own_ips:
                continue
            clients.append({
                "ip": ip,
                "hostname": lease.get("hostname", ""),
                "mac": lease.get("mac", ""),
                "rx_bytes_per_s": snap["rx_rate"],
                "tx_bytes_per_s": snap["tx_rate"],
                "rx_bytes": snap["rx_total"],
                "tx_bytes": snap["tx_total"],
            })
        clients.sort(key=lambda c: c["ip"])
    else:
        clients_error = _CLIENT_TRAFFIC_ERROR or "Per-client tracking unavailable."
    return {
        "ok": True,
        "interval": monitor.interval,
        "max_samples": monitor.max_samples,
        "interfaces": interfaces,
        "clients": clients,
        "clients_error": clients_error,
    }


# --- Bandwidth > Interfaces: long ranges from vnstat (3.5.0) -------------
# vnstat (when installed) keeps 5-minute, hourly and daily byte counts per
# interface. One `vnstat --json` (fixed argv, timeout) is cached for 60 s and
# turned into bit/s series; interface names are validated. The 1 h range
# uses the API's own 10 s averages and fills the part before them (API
# restarted within the hour) from vnstat's 5-minute rows. 7 d uses hourly
# rows and daily rows for days older than the hourly retention (vnstat
# HourlyDays, 4 by default).
VNSTAT_TTL = 60
VNSTAT_TIMEOUT = 8
VNSTAT_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}$")
BANDWIDTH_RANGES = {"1h": (3600, 10), "24h": (86400, 300), "7d": (7 * 86400, 3600), "30d": (30 * 86400, 86400)}
_VNSTAT_CACHE = {"at": 0.0, "data": None, "error": ""}
_VNSTAT_LOCK = threading.Lock()


def _vnstat_parse(doc):
    """vnstat --json (jsonversion 2) -> {iface: {"five"|"hour"|"day": [(t, rx bytes, tx bytes)],
    "updated": ts, "created": ts}}. Rows without a usable timestamp are skipped."""
    out = {}
    if not isinstance(doc, dict):
        raise ValueError("vnstat output is not an object")
    for it in doc.get("interfaces") or []:
        if not isinstance(it, dict):
            continue
        name = str(it.get("name") or "")
        if not VNSTAT_IFACE_RE.match(name):
            continue
        traffic = it.get("traffic") or {}
        rec = {"updated": None, "created": None}
        for key in ("updated", "created"):
            v = it.get(key)
            if isinstance(v, dict) and isinstance(v.get("timestamp"), (int, float)):
                rec[key] = float(v["timestamp"])
        for src, dst in (("fiveminute", "five"), ("hour", "hour"), ("day", "day")):
            rows = []
            for r in traffic.get(src) or []:
                if not isinstance(r, dict):
                    continue
                t, rx, tx = r.get("timestamp"), r.get("rx"), r.get("tx")
                if not all(isinstance(x, (int, float)) and not isinstance(x, bool) and x >= 0 for x in (t, rx, tx)):
                    continue
                rows.append((int(t), int(rx), int(tx)))
            rows.sort()
            rec[dst] = rows
        out[name] = rec
    return out


def _vnstat_data():
    """Parsed vnstat database (cached VNSTAT_TTL) -> (data | None, error)."""
    now = time.time()
    with _VNSTAT_LOCK:
        if _VNSTAT_CACHE["at"] and now - _VNSTAT_CACHE["at"] < VNSTAT_TTL:
            return _VNSTAT_CACHE["data"], _VNSTAT_CACHE["error"]
        data, err = None, ""
        if not shutil.which("vnstat"):
            err = "vnstat is not installed - install it (apt install vnstat) for long-range history"
        else:
            try:
                proc = subprocess.run(["vnstat", "--json"], capture_output=True, text=True,
                                      timeout=VNSTAT_TIMEOUT)
                if proc.returncode != 0:
                    err = (proc.stderr or proc.stdout or "vnstat failed").strip()[:200]
                else:
                    data = _vnstat_parse(json.loads(proc.stdout))
            except subprocess.TimeoutExpired:
                err = "vnstat did not answer in time"
            except (OSError, ValueError) as exc:
                err = "vnstat output unreadable: %s" % str(exc)[:120]
        _VNSTAT_CACHE.update(at=now, data=data, error=err)
        return data, err


def _vnstat_rates(rows, step, since, updated, until=None):
    """[(t, rx, tx) bytes] -> [[t, dur, rx bit/s, tx bit/s]] for rows that
    end after `since` (and end by `until`). The newest row is still filling
    up: its rate uses the time up to vnstat's last update."""
    out = []
    for t, rx, tx in rows:
        if t + step <= since or (until is not None and t + step > until):
            continue
        dur = step
        if updated and t + step > updated:
            dur = int(updated - t)
            if dur <= 0:
                continue
        out.append([t, dur, round(rx * 8 / dur), round(tx * 8 / dur)])
    return out


def bandwidth_history_from(data, rng, now, coarse=None, live_ifaces=()):
    """Per-interface series for one range (pure: vnstat data + the 10 s ring)."""
    rng = rng if rng in BANDWIDTH_RANGES else "24h"
    span, step = BANDWIDTH_RANGES[rng]
    since = now - span
    data = data or {}
    coarse = coarse or {}
    ifaces = []
    for name in sorted(set(data) | (set(coarse) if rng == "1h" else set())):
        rec = data.get(name) or {}
        upd = rec.get("updated")
        if rng == "1h":
            ring = [p for p in coarse.get(name) or [] if p[0] >= since]
            first = ring[0][0] if ring else now
            pts = _vnstat_rates(rec.get("five") or [], 300, since, upd, until=first) + ring
        elif rng == "24h":
            pts = _vnstat_rates(rec.get("five") or [], 300, since, upd)
        elif rng == "7d":
            hours = _vnstat_rates(rec.get("hour") or [], 3600, since, upd)
            first = hours[0][0] if hours else now
            days = _vnstat_rates(rec.get("day") or [], 86400, since, upd, until=first)
            # the day the hourly rows start in: its bytes before the first hour
            for t, rx, tx in rec.get("day") or []:
                if t < first < t + 86400:
                    in_h = [r for r in rec.get("hour") or [] if t <= r[0] < t + 86400]
                    rrx, rtx = rx - sum(r[1] for r in in_h), tx - sum(r[2] for r in in_h)
                    if rrx >= 0 and rtx >= 0:
                        days.append([t, int(first - t), round(rrx * 8 / (first - t)), round(rtx * 8 / (first - t))])
            pts = [p for p in days if p[0] + p[1] > since] + hours
        else:
            pts = _vnstat_rates(rec.get("day") or [], 86400, since, upd)
        if not pts:
            continue
        ifaces.append({
            "name": name,
            "points": pts,
            "rx_bytes": int(sum(p[2] * p[1] for p in pts) / 8),
            "tx_bytes": int(sum(p[3] * p[1] for p in pts) / 8),
            "since": rec.get("created"),
        })
    have = {i["name"] for i in ifaces}
    missing = sorted(n for n in live_ifaces if n not in have and VNSTAT_IFACE_RE.match(n))
    return {"ok": True, "range": rng, "span": span, "step": step, "now": now,
            "interfaces": ifaces, "missing": missing}


def bandwidth_history(rng):
    data, err = _vnstat_data()
    mon = get_monitor()
    coarse = mon.coarse_snapshot()
    live = [i for i in mon.snapshot()]
    out = bandwidth_history_from(data, rng, time.time(), coarse, live)
    out["available"] = data is not None
    out["error"] = err
    return out


_CLIENT_TRAFFIC = None
_CLIENT_TRAFFIC_ERROR = ""
_CLIENT_TRAFFIC_LOCK = threading.Lock()


def ensure_client_traffic_table():
    try:
        proc = subprocess.run(
            [NFT_BIN, "list", "table", "inet", NFT_TABLE],
            capture_output=True, text=True, timeout=10,
        )
    except Exception as exc:
        return str(exc)
    if proc.returncode == 0:
        return ""
    spec = (
        "table inet %s {\n"
        "  set %s {\n"
        "    type ipv4_addr\n"
        "    counter\n"
        "  }\n"
        "  set %s {\n"
        "    type ipv4_addr\n"
        "    counter\n"
        "  }\n"
        "  chain prerouting {\n"
        "    type filter hook prerouting priority 0; policy accept;\n"
        "    ip saddr @%s counter\n"
        "    ip daddr @%s counter\n"
        "  }\n"
        "}\n"
    ) % (NFT_TABLE, NFT_TX_SET, NFT_RX_SET, NFT_TX_SET, NFT_RX_SET)
    try:
        proc = subprocess.run(
            [NFT_BIN, "-f", "-"], input=spec, text=True,
            capture_output=True, timeout=10,
        )
    except Exception as exc:
        return str(exc)
    if proc.returncode == 0:
        return ""
    return (proc.stderr or "nft create table failed").strip()


def _host_ipv4_addrs():
    """IPv4 addresses assigned to this router (excluded from client lists)."""
    try:
        proc = subprocess.run(
            ["ip", "-o", "-4", "addr"],
            capture_output=True, text=True, timeout=5,
        )
    except Exception:
        return set()
    addrs = set()
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            addrs.add(parts[3].split("/")[0])
    return addrs


def sync_client_traffic_clients(ips):
    """Keep the nft per-IP sets in sync with the given client IPs.

    Adds elements for new clients and removes elements for clients that
    no longer have an active lease, so dead IPs stop being counted and
    listed. Removing an element resets its counter, which the monitor
    treats as a fresh baseline.
    """
    wanted = set(ips)
    for set_name in (NFT_TX_SET, NFT_RX_SET):
        try:
            proc = subprocess.run(
                [NFT_BIN, "list", "set", "inet", NFT_TABLE, set_name],
                capture_output=True, text=True, timeout=10,
            )
        except Exception:
            continue
        if proc.returncode != 0:
            continue
        current = set()
        for match in re.finditer(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s+counter", proc.stdout,
        ):
            current.add(match.group(1))
        for ip in current - wanted:
            try:
                subprocess.run(
                    [NFT_BIN, "delete", "element", "inet", NFT_TABLE,
                     set_name, "{%s}" % ip],
                    capture_output=True, text=True, timeout=10,
                )
            except Exception:
                continue
        missing = wanted - current
        if missing:
            try:
                subprocess.run(
                    [NFT_BIN, "add", "element", "inet", NFT_TABLE,
                     set_name, "{%s}" % ", ".join(sorted(missing))],
                    capture_output=True, text=True, timeout=10,
                )
            except Exception:
                continue


class ClientTrafficMonitor:
    def __init__(self, interval=CLIENT_TRAFFIC_INTERVAL):
        self.interval = interval
        self.lock = threading.Lock()
        self.rates = {}
        self.totals = {}
        self.last = {}
        self.running = False
        self.thread = None
        # on_delta(now, [(ip, rx bytes, tx bytes, seconds)]) after each tick
        # (Bandwidth > Top Downloaders history); resets never produce a delta
        self.on_delta = None

    @staticmethod
    def _read():
        result = {}
        for direction, set_name in (("rx", NFT_RX_SET), ("tx", NFT_TX_SET)):
            try:
                proc = subprocess.run(
                    [NFT_BIN, "list", "set", "inet", NFT_TABLE, set_name],
                    capture_output=True, text=True, timeout=10,
                )
            except Exception:
                continue
            if proc.returncode != 0:
                continue
            for match in re.finditer(
                r"(\d{1,3}(?:\.\d{1,3}){3}) counter packets \d+ bytes (\d+)",
                proc.stdout,
            ):
                result.setdefault(match.group(1), {})[direction] = int(match.group(2))
        return result

    def _tick(self, now=None, current=None):
        now = time.time() if now is None else now
        current = self._read() if current is None else current
        deltas = []
        with self.lock:
            for ip, counts in current.items():
                prev = self.last.get(ip)
                rx, tx = counts.get("rx", 0), counts.get("tx", 0)
                if prev is not None and now > prev["t"]:
                    dt = now - prev["t"]
                    if rx < prev["rx"] or tx < prev["tx"]:
                        # Counter was reset (element recreated) - new baseline.
                        self.rates[ip] = {"rx_rate": 0.0, "tx_rate": 0.0}
                    elif dt > 0:
                        self.rates[ip] = {
                            "rx_rate": (rx - prev["rx"]) / dt,
                            "tx_rate": (tx - prev["tx"]) / dt,
                        }
                        tot = self.totals.setdefault(ip, {"rx": 0, "tx": 0})
                        tot["rx"] += rx - prev["rx"]
                        tot["tx"] += tx - prev["tx"]
                        if rx > prev["rx"] or tx > prev["tx"]:
                            deltas.append((ip, rx - prev["rx"], tx - prev["tx"], dt))
                self.last[ip] = {"t": now, "rx": rx, "tx": tx}
            for gone in set(self.last) - set(current):
                self.rates.pop(gone, None)
                self.totals.pop(gone, None)
                self.last.pop(gone, None)
        cb = self.on_delta
        if cb is not None and deltas:
            try:
                cb(now, deltas)
            except Exception as exc:
                print("[bw-clients] feed failed: %r" % (exc,), flush=True)

    def start(self):
        if self.running:
            return
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while self.running:
            time.sleep(self.interval)
            self._tick()

    def snapshot(self):
        with self.lock:
            return {
                ip: {
                    "rx_rate": r.get("rx_rate", 0.0),
                    "tx_rate": r.get("tx_rate", 0.0),
                    "rx_total": self.totals.get(ip, {}).get("rx", 0),
                    "tx_total": self.totals.get(ip, {}).get("tx", 0),
                }
                for ip, r in self.rates.items()
            }


def get_client_traffic():
    global _CLIENT_TRAFFIC, _CLIENT_TRAFFIC_ERROR
    with _CLIENT_TRAFFIC_LOCK:
        if _CLIENT_TRAFFIC is None:
            _CLIENT_TRAFFIC_ERROR = ensure_client_traffic_table()
            if _CLIENT_TRAFFIC_ERROR:
                return None
            monitor = ClientTrafficMonitor()
            monitor.on_delta = _client_usage_feed
            monitor.start()
            _CLIENT_TRAFFIC = monitor
        return _CLIENT_TRAFFIC


def _bw_client_targets(now=None):
    """{ip: {"hostname", "mac"}} of the clients the per-client counters
    follow: leases that answer on the LAN right now (dead/offline clients
    drop out of the sets and the page) and WireGuard peers with a recent
    handshake (their /32 addresses, named like the peer); never the
    router's own addresses."""
    now = time.time() if now is None else now
    try:
        leases = _host.build_leases().get("leases", [])
    except Exception:
        leases = []
    own = _host_ipv4_addrs()
    active = {}
    for lease in leases:
        ip = lease.get("ip")
        if not ip or not _host.IPV4_RE.match(ip) or ip in own:
            continue
        try:
            online = _host.arp_online(ip)
        except Exception:
            online = True
        if online:
            active[ip] = lease
    try:
        peers = _host._devm._devices_wg_peers()
    except Exception:
        peers = []
    for p in peers:
        if not isinstance(p, dict) or int(p.get("last_handshake") or 0) < now - BW_WG_HANDSHAKE_FRESH:
            continue
        for a in p.get("allowed_ips") or []:
            a = str(a)
            ip = a[:-3] if a.endswith("/32") else a
            if _host.IPV4_RE.match(ip) and ip not in active and ip not in own:
                active[ip] = {"ip": ip, "hostname": str(p.get("name") or "")[:64], "mac": "", "vpn": True}
    return active


# --- Bandwidth > Top Downloaders: per-device history (3.5.0) -------------
# The per-client counters above (nftables sets, 2 s ticks) feed byte deltas
# per device - key: the lease's MAC, else "ip:<address>" (VPN peers, leases
# without a MAC). Buckets [rx bytes, tx bytes, peak rx B/s, peak tx B/s]
# (peak = the highest 2 s rate in the bucket): 30 s for 10 min (memory),
# 5 min for 24 h and 1 h for 7 d. The 5 min and 1 h buckets persist in
# BW_CLIENTS_FILE (root 0600, atomic replace, saved every 2 min and before a
# reload; only non-empty buckets, bytes in KiB: ~100-300 KB for a busy home
# network); a corrupt or foreign file is ignored. At most BW_CLIENTS_MAX
# devices (the least recently active one makes room for a new one); devices
# silent for 7 days are dropped. A sync thread keeps the counted address set
# in step with the leases once a minute, so the history fills while nobody
# has the Bandwidth page open. Counter resets (an element re-created) and new
# leases start a new baseline in ClientTrafficMonitor: never a delta.
BW_CLIENTS_FILE = "/var/lib/tuxwall/bw-clients.json"
BW_CLIENTS_MAX = 64
BW_CLIENTS_LIVE = 30              # 30 s buckets ...
BW_CLIENTS_LIVE_N = 20            # ... x 20 = 10 min (memory only)
BW_CLIENTS_FIVE = 288             # 24 h of 5 min buckets
BW_CLIENTS_HOURS = 168            # 7 d of 1 h buckets
BW_CLIENTS_KEEP = 7 * 86400
BW_CLIENTS_SAVE_EVERY = 120
BW_CLIENTS_SYNC_EVERY = 60
BW_CLIENTS_UNIT = 1024
BW_CLIENTS_FILE_MAX = 1 << 20     # never read or write more than this
BW_CLIENTS_IPMAP_TTL = 600
BW_WG_HANDSHAKE_FRESH = 180
BW_TOP_RANGES = {                 # range -> (span s, sparkline step s, store)
    "now": (600, 30, "live"),
    "1h": (3600, 300, "five"),
    "24h": (86400, 3600, "five"),
    "7d": (7 * 86400, 7 * 3600, "hour"),
}
BW_TOP_DIRS = ("down", "up", "total")
BW_STORE_STEP = {"live": BW_CLIENTS_LIVE, "five": 300, "hour": 3600}
BW_DEVIDX_TTL = 30
_BW_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
_BW_KEY_RE = re.compile(r"^(?:[0-9a-f]{2}(?::[0-9a-f]{2}){5}|ip:\d{1,3}(?:\.\d{1,3}){3})$")


def _bw_kib(n):
    return 0 if n <= 0 else max(1, int(round(n / BW_CLIENTS_UNIT)))


def _bw_uint(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


class ClientUsage:
    def __init__(self, path=None):
        self.path = path or BW_CLIENTS_FILE
        self.lock = threading.Lock()
        self.devs = {}            # key -> {"ip", "mac", "host", "seen", "live", "five", "hour"}
        self.ipmap = {}           # ip -> (key, mac, host, refreshed)
        self.ready = False        # the address map was set once (before that, deltas are dropped)
        self.since = None
        self.dirty = False
        self.load()

    @staticmethod
    def key_for(ip, mac):
        mac = str(mac or "").strip().lower()
        return mac if _BW_MAC_RE.match(mac) else "ip:" + str(ip)

    def set_targets(self, targets, now=None):
        """Address -> device map from the counted clients ({ip: lease})."""
        now = time.time() if now is None else now
        with self.lock:
            for ip, lease in (targets or {}).items():
                mac = str(lease.get("mac") or "").strip().lower()
                mac = mac if _BW_MAC_RE.match(mac) else ""
                self.ipmap[ip] = (self.key_for(ip, mac), mac, str(lease.get("hostname") or "")[:64], now)
            for ip in [ip for ip, v in self.ipmap.items() if v[3] < now - BW_CLIENTS_IPMAP_TTL]:
                del self.ipmap[ip]
            self.ready = True

    def _dev(self, key, now):
        d = self.devs.get(key)
        if d is None:
            if len(self.devs) >= BW_CLIENTS_MAX:
                old = min(self.devs, key=lambda k: (self.devs[k]["seen"], k))
                del self.devs[old]
            d = self.devs[key] = {"ip": "", "mac": "", "host": "", "seen": now, "live": {}, "five": {}, "hour": {}}
        return d

    def feed(self, now, deltas):
        """Byte deltas of one counter tick: [(ip, rx, tx, seconds)]."""
        with self.lock:
            if not self.ready:
                return 0
            n = 0
            for ip, drx, dtx, dt in deltas:
                if drx < 0 or dtx < 0 or drx + dtx <= 0:
                    continue
                m = self.ipmap.get(ip)
                key, mac, host = (m[0], m[1], m[2]) if m else (self.key_for(ip, ""), "", "")
                d = self._dev(key, now)
                d["ip"], d["seen"] = ip, now
                if mac:
                    d["mac"] = mac
                if host:
                    d["host"] = host
                secs = max(1.0, float(dt or 0))
                prx, ptx = int(round(drx / secs)), int(round(dtx / secs))
                for store, step in ((d["live"], BW_CLIENTS_LIVE), (d["five"], 300), (d["hour"], 3600)):
                    k = int(now // step) * step
                    b = store.get(k)
                    if b is None:
                        b = store[k] = [0, 0, 0, 0]
                    b[0] += int(drx)
                    b[1] += int(dtx)
                    if prx > b[2]:
                        b[2] = prx
                    if ptx > b[3]:
                        b[3] = ptx
                if self.since is None or now < self.since:
                    self.since = now
                n += 1
            if n:
                self.dirty = True
            return n

    def prune(self, now=None):
        now = time.time() if now is None else now
        cuts = (("live", BW_CLIENTS_LIVE * (BW_CLIENTS_LIVE_N + 1)), ("five", 300 * (BW_CLIENTS_FIVE + 1)),
                ("hour", 3600 * (BW_CLIENTS_HOURS + 1)))
        with self.lock:
            for key in list(self.devs):
                d = self.devs[key]
                for name, keep in cuts:
                    st = d[name]
                    for k in [k for k in st if k < now - keep or k > now + 3600]:
                        del st[k]
                if d["seen"] < now - BW_CLIENTS_KEEP or not (d["five"] or d["hour"] or d["live"]):
                    del self.devs[key]
                    self.dirty = True
            if not self.devs:
                self.since = None
            elif self.since is not None and self.since < now - 3600 * (BW_CLIENTS_HOURS + 1):
                self.since = min((min(d["hour"]) for d in self.devs.values() if d["hour"]), default=None)

    # -- persistence --
    def _doc(self, now):
        f0 = int(now // 300) * 300 - BW_CLIENTS_FIVE * 300
        h0 = int(now // 3600) * 3600 - BW_CLIENTS_HOURS * 3600
        devs = {}
        for key, d in self.devs.items():
            rows = {}
            for name, base, step in (("f", f0, 300), ("h", h0, 3600)):
                rows[name] = [[(t - base) // step, _bw_kib(b[0]), _bw_kib(b[1]), int(b[2]), int(b[3])]
                              for t, b in sorted(d["five" if name == "f" else "hour"].items())
                              if t >= base and (b[0] or b[1])]
            if rows["f"] or rows["h"]:
                devs[key] = {"ip": d["ip"], "mac": d["mac"], "host": d["host"], "seen": int(d["seen"]),
                             "f": rows["f"], "h": rows["h"]}
        return {"v": 1, "unit": BW_CLIENTS_UNIT, "saved": int(now), "f0": f0, "h0": h0,
                "since": int(self.since) if self.since else None, "devices": devs}

    def load(self):
        try:
            with open(self.path, "rb") as f:
                raw = f.read(BW_CLIENTS_FILE_MAX + 1)
            if len(raw) > BW_CLIENTS_FILE_MAX:
                raise ValueError("larger than %d bytes" % BW_CLIENTS_FILE_MAX)
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict) or doc.get("v") != 1 or doc.get("unit") != BW_CLIENTS_UNIT:
                raise ValueError("unknown format")
            f0, h0, devs_in = doc.get("f0"), doc.get("h0"), doc.get("devices")
            if not (_bw_uint(f0) and _bw_uint(h0) and f0 % 300 == 0 and h0 % 3600 == 0 and isinstance(devs_in, dict)):
                raise ValueError("bad header")
            now = time.time()
            devs = {}
            for key, e in devs_in.items():
                if not (isinstance(key, str) and _BW_KEY_RE.match(key) and isinstance(e, dict)):
                    raise ValueError("bad device key")
                ip, mac, host, seen = e.get("ip"), e.get("mac"), e.get("host"), e.get("seen")
                if not (isinstance(ip, str) and (ip == "" or _host.IPV4_RE.match(ip)) and isinstance(mac, str)
                        and (mac == "" or _BW_MAC_RE.match(mac)) and isinstance(host, str) and len(host) <= 64
                        and _bw_uint(seen)):
                    raise ValueError("bad device fields")
                d = {"ip": ip, "mac": mac, "host": host, "seen": float(seen), "live": {}, "five": {}, "hour": {}}
                for name, store, base, step, keep in (("f", "five", f0, 300, BW_CLIENTS_FIVE),
                                                      ("h", "hour", h0, 3600, BW_CLIENTS_HOURS)):
                    rows = e.get(name)
                    if not isinstance(rows, list):
                        raise ValueError("bad rows")
                    for row in rows:
                        if not (isinstance(row, list) and len(row) == 5 and all(_bw_uint(x) for x in row)):
                            raise ValueError("bad row")
                        t = base + row[0] * step
                        if not (now - (keep + 1) * step <= t <= now + step):
                            continue
                        d[store][t] = [row[1] * BW_CLIENTS_UNIT, row[2] * BW_CLIENTS_UNIT, row[3], row[4]]
                if (d["five"] or d["hour"]) and d["seen"] >= now - BW_CLIENTS_KEEP:
                    devs[key] = d
            if len(devs) > BW_CLIENTS_MAX:
                keep = sorted(devs, key=lambda k: -devs[k]["seen"])[:BW_CLIENTS_MAX]
                devs = {k: devs[k] for k in keep}
            since = doc.get("since")
            with self.lock:
                self.devs = devs
                first = min((t for d in devs.values() for st in (d["five"], d["hour"]) for t in st), default=None)
                self.since = float(since) if _bw_uint(since) and since <= now else first
                if self.since is not None and first is not None and self.since < first - 3600 * (BW_CLIENTS_HOURS + 1):
                    self.since = first
                if not devs:
                    self.since = None
            return True
        except FileNotFoundError:
            return False
        except (OSError, ValueError, TypeError, AttributeError, UnicodeDecodeError) as exc:
            print("[bw-clients] ignoring %s: %s" % (self.path, exc), flush=True)
            return False

    def save(self, now=None):
        now = time.time() if now is None else now
        with self.lock:
            doc = self._doc(now)
            self.dirty = False
        data = json.dumps(doc, separators=(",", ":"))
        while len(data) > BW_CLIENTS_FILE_MAX and doc["devices"]:
            # never happens on a home network: the least recently active go first
            del doc["devices"][min(doc["devices"], key=lambda k: (doc["devices"][k]["seen"], k))]
            data = json.dumps(doc, separators=(",", ":"))
        d = os.path.dirname(self.path) or "."
        try:
            os.makedirs(d, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".bw-clients.", dir=d)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(data)
                os.replace(tmp, self.path)
            except Exception:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            return True
        except OSError as exc:
            print("[bw-clients] save failed: %s" % exc, flush=True)
            with self.lock:
                self.dirty = True
            return False

    # -- view --
    def top(self, rng, direction, now=None, rates=None, index=None, admin=False):
        """Devices ranked by bytes in the range (rng "now": by the current
        rate), with share, sparkline (bytes per point), peaks and names."""
        rng = rng if rng in BW_TOP_RANGES else "now"
        direction = direction if direction in BW_TOP_DIRS else "down"
        span, step, store_name = BW_TOP_RANGES[rng]
        base = BW_STORE_STEP[store_name]
        now = time.time() if now is None else now
        start = int(now // base) * base - (span // base - 1) * base
        npts = span // step
        index = index or {}
        by_mac, by_ip = index.get("mac") or {}, index.get("ip") or {}
        pick = {"down": lambda a, b: a, "up": lambda a, b: b, "total": lambda a, b: a + b}[direction]
        rows = []
        with self.lock:
            cur = {}
            for ip, (rrx, rtx) in (rates or {}).items():
                m = self.ipmap.get(ip)
                key = m[0] if m else self.key_for(ip, "")
                c = cur.setdefault(key, [0.0, 0.0])
                c[0] += rrx or 0.0
                c[1] += rtx or 0.0
            for key, d in self.devs.items():
                srx, stx = [0] * npts, [0] * npts
                pk_rx = pk_tx = 0
                for t, b in d[store_name].items():
                    if t < start or t > now:
                        continue
                    i = min(npts - 1, int((t - start) // step))
                    srx[i] += b[0]
                    stx[i] += b[1]
                    pk_rx, pk_tx = max(pk_rx, b[2]), max(pk_tx, b[3])
                rx, tx = sum(srx), sum(stx)
                rate = cur.get(key)
                if not (rx or tx or (rate and (rate[0] or rate[1]))):
                    continue
                rate = rate or [0.0, 0.0]
                info = by_mac.get(d["mac"]) if d["mac"] else None
                info = info or by_ip.get(d["ip"]) or {}
                name = info.get("name") or ""
                if not name or info.get("name_source") in ("vendor", "mac", "address"):
                    name = d["host"] or name or d["ip"] or key
                row = {"key": key, "dev": info.get("id"), "name": name, "type": info.get("type") or "",
                       "zone": info.get("zone") or "",
                       "zone_name": info.get("zone_name") or "", "vendor": info.get("vendor") or "",
                       "ip": d["ip"], "mac": d["mac"], "online": key in cur,
                       "rx": rx, "tx": tx, "rate_rx": round(rate[0], 1), "rate_tx": round(rate[1], 1),
                       "peak_rx": pk_rx, "peak_tx": pk_tx,
                       "value": round(pick(rate[0], rate[1]), 1) if rng == "now" else pick(rx, tx),
                       "spark": [pick(a, b) for a, b in zip(srx, stx)]}
                if admin:
                    row["dests"] = list(info.get("dests") or [])
                rows.append(row)
            since = self.since
            tracked = len(self.devs)
        total = sum(r["value"] for r in rows)
        for r in rows:
            r["share"] = round(100.0 * r["value"] / total, 1) if total > 0 else 0.0
        rows.sort(key=lambda r: (-r["value"], -(r["rx"] + r["tx"]), r["name"].lower(), r["key"]))
        return {"ok": True, "range": rng, "dir": direction, "span": span, "step": step, "points": npts,
                "start": start, "now": now, "since": since, "unit": "B/s" if rng == "now" else "B",
                "total": round(total, 1), "total_rx": sum(r["rx"] for r in rows),
                "total_tx": sum(r["tx"] for r in rows), "active": sum(1 for r in rows if r["value"] > 0),
                "tracked": tracked, "devices": rows}


_CLIENT_USAGE = None
_CLIENT_USAGE_LOCK = threading.Lock()
_BW_DEVIDX = {"at": 0.0, "idx": None}


def get_client_usage():
    global _CLIENT_USAGE
    with _CLIENT_USAGE_LOCK:
        if _CLIENT_USAGE is None:
            _CLIENT_USAGE = ClientUsage()
        return _CLIENT_USAGE


def _client_usage_feed(now, deltas):
    get_client_usage().feed(now, deltas)


def _bw_device_index(now=None):
    """{"mac": {mac: info}, "ip": {ip: info}} from device monitoring's
    inventory (names, type, zone, vendor, top 3 destinations); 30 s cache."""
    now = time.time() if now is None else now
    if _BW_DEVIDX["idx"] is not None and now - _BW_DEVIDX["at"] < BW_DEVIDX_TTL:
        return _BW_DEVIDX["idx"]
    by_mac, by_ip = {}, {}
    try:
        devices = _host._devm._devices_state()[0] or []
    except Exception as exc:
        print("[bw-clients] device inventory unreadable: %r" % (exc,), flush=True)
        devices = []
    infos = []
    for d in devices:
        if not isinstance(d, dict):
            continue
        dests = []
        for x in d.get("top_destinations") or []:
            if isinstance(x, dict) and (x.get("name") or x.get("ip")) and len(dests) < 3:
                dests.append(str(x.get("name") or x.get("ip"))[:80])
        info = {"id": d.get("id"), "name": str(d.get("name") or "")[:64], "name_source": d.get("name_source") or "",
                "type": str(d.get("type") or ""), "zone": str(d.get("zone") or ""),
                "zone_name": str(d.get("zone_name") or ""), "vendor": str(d.get("vendor") or "")[:64],
                "kind": d.get("kind") or "", "dests": dests}
        infos.append((d, info))
        mac = str(d.get("mac") or "").lower()
        if mac and mac not in by_mac:
            by_mac[mac] = info
    # current holders claim an address before devices that only held it earlier
    for field in ("current_ips", "ips"):
        for d, info in infos:
            for ip in d.get(field) or []:
                ip = str(ip).split("/")[0]
                if ip not in by_ip:
                    by_ip[ip] = info
    idx = {"mac": by_mac, "ip": by_ip}
    _BW_DEVIDX.update(at=now, idx=idx)
    return idx


def bandwidth_top(rng, direction, identity):
    usage = get_client_usage()
    mon = get_client_traffic()
    rates = {}
    if mon is not None:
        rates = {ip: (s["rx_rate"], s["tx_rate"]) for ip, s in mon.snapshot().items()}
    out = usage.top(rng, direction, rates=rates, index=_bw_device_index(), admin=_host._is_admin(identity))
    out["error"] = "" if mon is not None else (_CLIENT_TRAFFIC_ERROR or "Per-client tracking unavailable.")
    return out


def _bw_clients_loop():
    usage = get_client_usage()
    last_save = time.time()
    while True:
        try:
            targets = _bw_client_targets()
            usage.set_targets(targets)
            if get_client_traffic() is not None:
                sync_client_traffic_clients(list(targets))
        except Exception as exc:
            print("[bw-clients] sync failed: %r" % (exc,), flush=True)
        try:
            usage.prune()
            if usage.dirty and time.time() - last_save >= BW_CLIENTS_SAVE_EVERY - 1:
                usage.save()
                last_save = time.time()
        except Exception as exc:
            print("[bw-clients] save failed: %r" % (exc,), flush=True)
        time.sleep(BW_CLIENTS_SYNC_EVERY)


def start_bw_clients():
    threading.Thread(target=_bw_clients_loop, name="bw-clients", daemon=True).start()
