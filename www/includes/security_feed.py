"""Security feed: the attack map and the recent-event window built from the
ufw log and the IDS feeds (SecurityMonitor, with the geo/ASN lookups), and
Security > Hits over time per source (SecurityHits, _TailFollow). Moved out
of api_server.py unchanged (3.6.0 split): api_server.py serves the
/api/security routes and starts the monitors.

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__). The geo database/cache paths (BLOCKLIST_DIR at import time) and
UFW_LOG (used across the file) stay there.
"""
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from collections import deque
from datetime import datetime

_host = None


def bind(host):
    global _host
    _host = host


# --- Security / attack map -----------------------------------------------
SECURITY_POLL_INTERVAL = 1.0
SECURITY_BUCKET_SECONDS = 10
SECURITY_BUCKETS = 60
SECURITY_MAX_EVENTS = 400

PRIVATE_SRC_RE = re.compile(
    r"^(?:0\.|10\.|127\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|"
    r"224\.|239\.|255\.|0:|fe80:|fc|fd|::1)"
)


# Security > Timeline time filter (3.5.0): ?since=&until= (epoch seconds) on
# /api/security (firewall blocks) and /api/security/suricata (IDS alerts)
# return that window's events instead of the newest ones. Bounded: both
# given, since < until, at most SECURITY_WINDOW_MAX long, inside the last
# SECURITY_WINDOW_AGE (what the sources keep), at most
# SECURITY_WINDOW_EVENTS events (newest first, "truncated" when cut).
SECURITY_WINDOW_MAX = 86400
SECURITY_WINDOW_AGE = 2 * 86400
SECURITY_WINDOW_EVENTS = 200


def security_window(qs, now=None):
    """-> (since, until) or None without the parameters; ValueError when bad."""
    since, until = (qs.get("since") or [""])[0].strip(), (qs.get("until") or [""])[0].strip()
    if not since and not until:
        return None
    if not since or not until:
        raise ValueError("since and until go together")
    if len(since) > 20 or len(until) > 20:
        raise ValueError("since/until must be epoch seconds")
    try:
        a, b = float(since), float(until)
    except ValueError:
        raise ValueError("since/until must be epoch seconds")
    if a != a or b != b or abs(a) == float("inf") or abs(b) == float("inf"):
        raise ValueError("since/until must be epoch seconds")
    now = time.time() if now is None else now
    if b <= a:
        raise ValueError("until must be after since")
    if b - a > SECURITY_WINDOW_MAX:
        raise ValueError("the window may span at most 24 hours")
    if a < now - SECURITY_WINDOW_AGE or a > now + 300:
        raise ValueError("since must be within the last 48 hours")
    return a, b


class SecurityMonitor:
    def __init__(self, interval=SECURITY_POLL_INTERVAL):
        self.interval = interval
        self.lock = threading.Lock()
        self.geo_lock = threading.Lock()
        self.events = deque(maxlen=SECURITY_MAX_EVENTS)
        self.by_ip = {}
        self.country_hits = {}
        self.country_names = {}
        self.buckets = deque(maxlen=SECURITY_BUCKETS)
        self.running = False
        self.thread = None
        self._reader = None
        self._asn_reader = None
        self._db_checked = False
        self._cache = {}
        self._cache_dirty = False
        self._file = None
        self._ino = 0
        self._offset = 0
        self._started = time.time()

    def _ensure_reader(self):
        with self.geo_lock:
            if not self._db_checked:
                self._db_checked = True
                try:
                    import maxminddb
                    self._reader = maxminddb.open_database(_host.GEO_DB_PATH)
                except Exception:
                    self._reader = None
                try:
                    import maxminddb
                    self._asn_reader = maxminddb.open_database(_host.GEO_ASN_DB_PATH)
                except Exception:
                    self._asn_reader = None
            return self._reader

    def _load_cache(self):
        try:
            with open(_host.GEO_CACHE_FILE, "r") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self._cache = data
        except (OSError, ValueError):
            self._cache = {}

    def _save_cache(self):
        try:
            os.makedirs(_host.BLOCKLIST_DIR, exist_ok=True)
            tmp = _host.GEO_CACHE_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self._cache, f)
            os.replace(tmp, _host.GEO_CACHE_FILE)
        except OSError:
            pass

    def geo_for(self, ip):
        cached = self._cache.get(ip)
        if cached is not None:
            return cached
        info = {"country": "", "iso": "", "city": "", "lat": None, "lon": None,
                "asn": "", "isp": ""}
        reader = self._ensure_reader()
        if reader is not None:
            try:
                rec = reader.get(ip)
                if isinstance(rec, dict):
                    c = rec.get("country") or {}
                    info["iso"] = (c.get("iso_code") or "").upper()
                    info["country"] = (c.get("names") or {}).get("en", "") or info["iso"]
                    city = rec.get("city") or {}
                    info["city"] = (city.get("names") or {}).get("en", "") or ""
                    loc = rec.get("location") or {}
                    info["lat"] = loc.get("latitude")
                    info["lon"] = loc.get("longitude")
            except Exception:
                pass
        if self._asn_reader is not None:
            try:
                rec = self._asn_reader.get(ip)
                if isinstance(rec, dict):
                    info["asn"] = str(rec.get("autonomous_system_number") or "")
                    info["isp"] = str(rec.get("autonomous_system_organization") or "")
            except Exception:
                pass
        if not info["iso"]:
            info["iso"] = "??"
        with self.geo_lock:
            self._cache[ip] = info
            self._cache_dirty = True
        return info

    def _open_follow(self):
        try:
            st = os.stat(_host.UFW_LOG)
            self._file = open(_host.UFW_LOG, "rb")
            self._ino = st.st_ino
            self._offset = max(0, st.st_size - 262144)
        except OSError:
            self._file = None

    @staticmethod
    def _parse_ts(raw):
        try:
            return datetime.fromisoformat(raw).timestamp()
        except Exception:
            return None

    def _bump_bucket(self, ts):
        b = int(ts // SECURITY_BUCKET_SECONDS) * SECURITY_BUCKET_SECONDS
        if not self.buckets:
            self.buckets.append([b, 1])
            return
        cur = self.buckets[-1][0]
        if b < cur:
            return
        if b == cur:
            self.buckets[-1][1] += 1
            return
        while cur < b:
            cur += SECURITY_BUCKET_SECONDS
            self.buckets.append([cur, 0])
        self.buckets[-1][1] += 1

    def record(self, ts, src, dst, dpt, proto, geo):
        port = (dpt + "/" + proto) if dpt else (proto or "?")
        with self.lock:
            iso = geo["iso"]
            self.country_hits[iso] = self.country_hits.get(iso, 0) + 1
            self.country_names[iso] = geo["country"] or iso
            entry = self.by_ip.setdefault(src, {
                "ip": src,
                "count": 0,
                "first": ts,
                "last": ts,
                "country": geo["country"],
                "iso": geo["iso"],
                "city": geo["city"],
                "lat": geo["lat"],
                "lon": geo["lon"],
                "asn": geo.get("asn", ""),
                "isp": geo.get("isp", ""),
                "ports": {},
            })
            entry["count"] += 1
            entry["last"] = max(entry["last"], ts)
            entry["ports"][port] = entry["ports"].get(port, 0) + 1
            self.events.append({
                "ts": ts, "src": src, "dst": dst,
                "dpt": dpt, "proto": proto, "port": port,
                "iso": iso, "country": geo["country"], "city": geo["city"],
            })
            self._bump_bucket(ts)
        get_security_hits().add("fw", ts, 1, src)

    def _tick(self):
        try:
            if self._file is None:
                self._open_follow()
                if self._file is None:
                    return
            st = os.stat(_host.UFW_LOG)
            if st.st_ino != self._ino or st.st_size < self._offset:
                self._file.close()
                self._open_follow()
                if self._file is None:
                    return
            self._file.seek(self._offset)
            chunk = self._file.read()
            self._offset = self._file.tell()
        except OSError:
            return

        now = time.time()
        ab = _autoban()
        for raw in chunk.splitlines():
            line = raw.decode("utf-8", "replace").strip()
            m = _host.EVENT_RE.match(line)
            if not m:
                continue
            g = m.groupdict()
            if g["action"] != "BLOCK" or not g["in"]:
                continue
            src = g["src"]
            ts = self._parse_ts(g["ts"]) or now
            if ab is not None and src:
                # repeat-offender auto-ban (3.6.0): IPv4 and IPv6, its own filters
                try:
                    ab.feed(ts, src, g["dpt"] or "", g["proto"] or "", g["spt"] or "", line)
                except Exception as exc:
                    print("[autoban] feed error: %r" % (exc,), flush=True)
            if not src or ":" in src or PRIVATE_SRC_RE.match(src):
                continue
            geo = self.geo_for(src)
            self.record(ts, src, g["dst"], g["dpt"] or "", g["proto"] or "", geo)

    def start(self):
        if self.running:
            return
        self.running = True
        self._load_cache()
        self._open_follow()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        tick = 0
        while self.running:
            time.sleep(self.interval)
            self._tick()
            tick += 1
            if tick % 60 == 0 and self._cache_dirty:
                with self.geo_lock:
                    self._save_cache()
                    self._cache_dirty = False

    def top_countries(self, since, limit=3):
        """Countries of the sources last seen after `since`, ranked by those
        sources' hits (counted since the monitor started); unknown geo
        ("??") is left out."""
        agg = {}
        with self.lock:
            for e in self.by_ip.values():
                if e["last"] < since or not e.get("iso") or e["iso"] == "??":
                    continue
                a = agg.setdefault(e["iso"], {"iso": e["iso"], "name": e.get("country") or e["iso"],
                                              "hits": 0, "sources": 0})
                a["hits"] += e["count"]
                a["sources"] += 1
        return sorted(agg.values(), key=lambda a: (-a["hits"], a["iso"]))[:limit]

    def window_events(self, since, until):
        """Firewall blocks in [since, until), newest first (bounded)."""
        with self.lock:
            evs = [e for e in self.events if since <= e["ts"] < until]
            oldest = self.events[0]["ts"] if self.events else None
        evs.reverse()
        return {"ok": True, "since": since, "until": until, "events": evs[:SECURITY_WINDOW_EVENTS],
                "count": len(evs), "truncated": len(evs) > SECURITY_WINDOW_EVENTS,
                # only the newest SECURITY_MAX_EVENTS blocks are kept: older parts of a window are missing
                "oldest_kept": oldest, "complete": oldest is not None and (oldest <= since or len(self.events) < SECURITY_MAX_EVENTS)}

    def snapshot(self):
        with self.lock:
            now = time.time()
            hits = sum(e["count"] for e in self.by_ip.values())
            hits_1m = sum(1 for e in self.events if e["ts"] >= now - 60)
            hits_10m = sum(1 for e in self.events if e["ts"] >= now - 600)
            by_ip = []
            for e in self.by_ip.values():
                top_port = max(e["ports"].items(), key=lambda x: x[1])[0] if e["ports"] else "?"
                by_ip.append({
                    "ip": e["ip"], "count": e["count"],
                    "first": e["first"], "last": e["last"],
                    "country": e["country"], "iso": e["iso"], "city": e["city"],
                    "lat": e["lat"], "lon": e["lon"],
                    "asn": e.get("asn", ""), "isp": e.get("isp", ""),
                    "port": top_port,
                })
            by_ip.sort(key=lambda x: -x["count"])
            countries = [
                {"iso": iso, "name": self.country_names.get(iso, iso), "count": c}
                for iso, c in sorted(self.country_hits.items(), key=lambda x: -x[1])
            ]
            events = list(self.events)[-50:]
            events.reverse()
            series = [list(b) for b in self.buckets]
            geo_available = self._ensure_reader() is not None
        return {
            "ok": True,
            "started": self._started,
            "geo_db": {
                "available": geo_available,
                "path": _host.GEO_DB_PATH if os.path.exists(_host.GEO_DB_PATH) else "",
                "hint": (
                    "Geo-location unavailable - install the db-ip City Lite database "
                    "with scripts/geoip-setup.sh to map attacker locations."
                ) if not geo_available else "",
            },
            "stats": {
                "hits": hits,
                "unique_ips": len(by_ip),
                "countries": len(countries),
                "hits_1m": hits_1m,
                "hits_10m": hits_10m,
                "last_event": events[0]["ts"] if events else None,
            },
            "by_ip": by_ip[:50],
            "countries": countries,
            "events": events,
            "series": series,
        }


_SECURITY = None
_SECURITY_LOCK = threading.Lock()


_AUTOBAN_ERR = {"logged": False}


def _autoban():
    """The repeat-offender auto-ban (autoban.py), or None when it can't load
    (logged once)."""
    try:
        return _host._ab.get_autoban()
    except Exception as exc:
        if not _AUTOBAN_ERR["logged"]:
            _AUTOBAN_ERR["logged"] = True
            print("[autoban] unavailable: %r" % (exc,), flush=True)
        return None


def get_security_monitor():
    global _SECURITY
    with _SECURITY_LOCK:
        if _SECURITY is None:
            _SECURITY = SecurityMonitor()
            _SECURITY.start()
        return _SECURITY


# --- Security > Hits over time: per-source history (3.5.0) ---------------
# Counts per source in 10 s buckets (10 min, memory), 1 min buckets (24 h)
# and 1 h buckets (30 d); the minute and hour buckets persist in
# SEC_HITS_FILE (root 0600, atomic replace, ~100 KB at most), so the chart
# survives API restarts. Sources, all read incrementally and cheaply:
#   fw   inbound blocks logged by ufw (fed by SecurityMonitor.record)
#   cs   packets dropped by CrowdSec bans (deltas of the bouncer's named
#        nftables counters + the TuxWall range-ban chain, every 10 s)
#   ids  Suricata alerts (new eve.json lines, pre-filtered before parsing)
#   hp   OpenCanary events (new opencanary.log lines, bookkeeping skipped)
# Event sources keep a high-water mark (newest counted timestamp, saved with
# the buckets): after a restart the tail re-read skips what was saved and
# recounts only what came after the last save. While running, the followers
# never re-read a line, so events slightly out of order (Suricata's worker
# threads) are all counted.
SEC_HITS_FILE = "/var/lib/tuxwall/sec-hits.json"
SEC_HITS_SOURCES = (
    ("fw", "Firewall", "Inbound connections blocked by the firewall (logged drops)"),
    ("cs", "CrowdSec", "Packets dropped by CrowdSec bans"),
    ("ids", "IDS", "Suricata IDS alerts"),
    ("hp", "Honeypot", "OpenCanary honeypot events"),
)
SEC_HITS_IDS = tuple(s[0] for s in SEC_HITS_SOURCES)
SEC_HITS_TICK = 10
SEC_HITS_SAVE_EVERY = 120
SEC_HITS_LIVE = (10, 60)          # 10 s x 60 = 10 min
SEC_HITS_MINUTES = 1440           # 24 h of 1 min buckets
SEC_HITS_HOURS = 720              # 30 d of 1 h buckets
SEC_HITS_IPS_PER_BUCKET = 256
SEC_HITS_TAIL_MAX = 8 * 1024 * 1024
SEC_HITS_RANGES = {               # range -> (span s, step s, store)
    "live": (600, 10, "ten"),
    "1h": (3600, 60, "minute"),
    "24h": (86400, 900, "minute"),
    "7d": (7 * 86400, 3600, "hour"),
}


def _sec_hits_eve_line(raw):
    """(ts, external ip) of a Suricata alert line of eve.json, else None.
    Lines without the alert marker are skipped before any JSON parsing."""
    if b'"event_type":"alert"' not in raw:
        return None
    try:
        ev = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(ev, dict) or ev.get("event_type") != "alert":
        return None
    ts = _host._parse_iso(ev.get("timestamp"))
    if ts is None:
        return None
    src, dst = str(ev.get("src_ip") or ""), str(ev.get("dest_ip") or "")
    ip = dst if (PRIVATE_SRC_RE.match(src) and dst and not PRIVATE_SRC_RE.match(dst)) else src
    return ts, ip


def _sec_hits_canary_line(raw):
    """(ts, source ip) of an OpenCanary attack event, else None (service
    bookkeeping logtypes 1000-1005 and lines without a source are skipped)."""
    try:
        e = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(e, dict) or not e.get("src_host"):
        return None
    if e.get("logtype") in (1000, 1001, 1002, 1003, 1004, 1005):
        return None
    stamp = str(e.get("local_time_adjusted") or "")
    try:
        ts = time.mktime(time.strptime(stamp.split(".")[0], "%Y-%m-%d %H:%M:%S"))
    except (ValueError, OverflowError):
        return None
    return ts, str(e.get("src_host"))


def _sec_hits_nft_packets(text):
    """Total packets of the CrowdSec drop counters in `nft -j` output: the
    bouncer's named blacklist counters and counters on rules of the TuxWall
    range-ban chain. None when nothing matched (no CrowdSec tables)."""
    try:
        items = json.loads(text).get("nftables") or []
    except (ValueError, AttributeError):
        return None
    total, seen = 0, False
    for it in items:
        if not isinstance(it, dict):
            continue
        c = it.get("counter")
        if isinstance(c, dict) and str(c.get("table", "")).startswith("crowdsec") \
                and "blacklists" in str(c.get("name", "")):
            total += int(c.get("packets") or 0)
            seen = True
        r = it.get("rule")
        if isinstance(r, dict):
            exprs = [e for e in (r.get("expr") or []) if isinstance(e, dict)]
            if any("drop" in e for e in exprs):
                for e in exprs:
                    if isinstance(e.get("counter"), dict):
                        total += int(e["counter"].get("packets") or 0)
                        seen = True
    return total if seen else None


class _TailFollow:
    """Follows a growing log file: complete new lines since the last read
    (at most SEC_HITS_TAIL_MAX bytes per read; the first read starts
    `backfill` bytes before the end; rotation/truncation restart at 0)."""

    def __init__(self, path, backfill):
        self.path = path
        self.backfill = backfill
        self.ino = None
        self.offset = 0
        self.skip_first = False

    def read(self):
        try:
            st = os.stat(self.path)
        except OSError:
            self.ino = None
            return None
        if self.ino != st.st_ino or st.st_size < self.offset:
            first = self.ino is None and self.offset == 0
            self.ino = st.st_ino
            self.offset = max(0, st.st_size - self.backfill) if first else 0
            self.skip_first = self.offset > 0
        start = max(self.offset, st.st_size - SEC_HITS_TAIL_MAX)
        if start > self.offset:
            self.skip_first = True
        if st.st_size <= start:
            return []
        try:
            with open(self.path, "rb") as f:
                f.seek(start)
                data = f.read(st.st_size - start)
        except OSError:
            return None
        end = data.rfind(b"\n")
        if end < 0:
            return []
        lines = data[:end].split(b"\n")
        if self.skip_first:
            lines = lines[1:]
            self.skip_first = False
        self.offset = start + end + 1
        return lines


class SecurityHits:
    def __init__(self, path=SEC_HITS_FILE, start_thread=False):
        self.path = path
        self.lock = threading.Lock()
        self.ten, self.minute, self.hour = {}, {}, {}
        self.ten_ips, self.min_ips = {}, {}
        self.hw = {s: 0.0 for s in SEC_HITS_IDS}
        self.hw_floor = dict(self.hw)
        self.since = None
        self.dirty = False
        self.active = {s: False for s in SEC_HITS_IDS}
        self.active["fw"] = os.path.exists(_host.UFW_LOG)
        self._cs_prev = None
        self._eve = _TailFollow(_host._ids.SURICATA_EVE_LOG, 1024 * 1024)
        self._canary = _TailFollow(_host._dec.CANARY_LOG, 256 * 1024)
        self.load()
        if start_thread:
            threading.Thread(target=self._loop, name="sec-hits", daemon=True).start()

    # -- counting --
    @staticmethod
    def _bump(store, key, idx, n):
        row = store.get(key)
        if row is None:
            row = store[key] = [0] * len(SEC_HITS_IDS)
        row[idx] += n

    @staticmethod
    def _bump_ip(store, key, ip, n):
        ips = store.setdefault(key, {})
        if ip in ips or len(ips) < SEC_HITS_IPS_PER_BUCKET:
            ips[ip] = ips.get(ip, 0) + n

    def add(self, src, ts, n=1, ip=None, now=None, event=True):
        """Count n hits of source `src` at `ts`. Events at or before the
        saved high-water mark were counted before the restart."""
        if src not in SEC_HITS_IDS or n <= 0:
            return False
        now = time.time() if now is None else now
        if not (now - SEC_HITS_HOURS * 3600 <= ts <= now + 120):
            return False
        idx = SEC_HITS_IDS.index(src)
        with self.lock:
            if event:
                if ts <= self.hw_floor[src]:
                    return False
                if ts > self.hw[src]:
                    self.hw[src] = ts
            if ts >= now - SEC_HITS_LIVE[0] * SEC_HITS_LIVE[1] - 10:
                k = int(ts // 10) * 10
                self._bump(self.ten, k, idx, n)
                if ip:
                    self._bump_ip(self.ten_ips, k, ip, n)
            if ts >= now - SEC_HITS_MINUTES * 60:
                k = int(ts // 60) * 60
                self._bump(self.minute, k, idx, n)
                if ip and ts >= now - 3660:
                    self._bump_ip(self.min_ips, k, ip, n)
            self._bump(self.hour, int(ts // 3600) * 3600, idx, n)
            if self.since is None or ts < self.since:
                self.since = ts
            self.dirty = True
        return True

    def prune(self, now=None):
        now = time.time() if now is None else now
        with self.lock:
            for store, keep in ((self.ten, 620), (self.ten_ips, 620), (self.minute, SEC_HITS_MINUTES * 60 + 60),
                                (self.min_ips, 3720), (self.hour, SEC_HITS_HOURS * 3600 + 3600)):
                cut = now - keep
                for k in [k for k in store if k < cut or k > now + 3600]:
                    del store[k]

    # -- persistence --
    def load(self):
        try:
            with open(self.path, "r") as f:
                doc = json.load(f)
            if not isinstance(doc, dict) or doc.get("v") != 1 or list(doc.get("sources") or []) != list(SEC_HITS_IDS):
                raise ValueError("unknown format")
            now = time.time()
            minute, hour = {}, {}
            for name, store, step, keep in (("minute", minute, 60, SEC_HITS_MINUTES),
                                            ("hour", hour, 3600, SEC_HITS_HOURS)):
                for row in (doc.get(name) or [])[-(keep + 2):]:
                    if not (isinstance(row, list) and len(row) == 1 + len(SEC_HITS_IDS)
                            and all(isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in row)):
                        raise ValueError("bad row")
                    t = row[0]
                    if t % step or not (now - (keep + 1) * step <= t <= now + step):
                        continue
                    store[t] = row[1:]
            hw = doc.get("hw") or {}
            with self.lock:
                self.minute, self.hour = minute, hour
                for s in SEC_HITS_IDS:
                    v = hw.get(s)
                    if isinstance(v, (int, float)) and not isinstance(v, bool) and v <= now + 120:
                        self.hw[s] = self.hw_floor[s] = float(v)
                since = doc.get("since")
                self.since = float(since) if isinstance(since, (int, float)) and not isinstance(since, bool) else None
            return True
        except FileNotFoundError:
            return False
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            print("[sec-hits] ignoring %s: %s" % (self.path, exc), flush=True)
            return False

    def save(self):
        with self.lock:
            doc = {"v": 1, "sources": list(SEC_HITS_IDS), "saved": int(time.time()),
                   "since": self.since, "hw": dict(self.hw),
                   "minute": [[t] + r for t, r in sorted(self.minute.items()) if any(r)],
                   "hour": [[t] + r for t, r in sorted(self.hour.items()) if any(r)]}
            self.dirty = False
        d = os.path.dirname(self.path) or "."
        try:
            os.makedirs(d, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".sec-hits.", dir=d)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump(doc, f, separators=(",", ":"))
                os.replace(tmp, self.path)
            except Exception:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            return True
        except OSError as exc:
            print("[sec-hits] save failed: %s" % exc, flush=True)
            with self.lock:
                self.dirty = True
            return False

    # -- collectors --
    def _read_cs(self):
        total = None
        for args in (["nft", "-j", "list", "counters"],
                     ["nft", "-j", "list", "chain", "inet", "tuxwall_crowdsec_ranges", "input"]):
            try:
                proc = subprocess.run(args, capture_output=True, text=True, timeout=5)
            except Exception:
                continue
            if proc.returncode == 0:
                v = _sec_hits_nft_packets(proc.stdout)
                if v is not None:
                    total = (total or 0) + v
        return total

    def tick(self, now=None):
        now = time.time() if now is None else now
        for src, follower, parse in (("ids", self._eve, _sec_hits_eve_line),
                                     ("hp", self._canary, _sec_hits_canary_line)):
            lines = follower.read()
            self.active[src] = lines is not None
            for raw in lines or ():
                hit = parse(raw)
                if hit:
                    self.add(src, hit[0], 1, hit[1] or None, now=now)
        cs = self._read_cs()
        self.active["cs"] = cs is not None
        if cs is not None:
            if self._cs_prev is not None and cs >= self._cs_prev:
                self.add("cs", now, cs - self._cs_prev, now=now, event=False)
            self._cs_prev = cs
        self.active["fw"] = os.path.exists(_host.UFW_LOG)
        self.prune(now)

    def _loop(self):
        last_save = time.time()
        while True:
            time.sleep(SEC_HITS_TICK - time.time() % SEC_HITS_TICK + 0.2)
            try:
                self.tick()
                if self.dirty and time.time() - last_save >= SEC_HITS_SAVE_EVERY:
                    self.save()
                    last_save = time.time()
            except Exception as exc:
                print("[sec-hits] tick failed: %s" % exc, flush=True)

    # -- view --
    def series(self, rng, now=None, geo=None):
        rng = rng if rng in SEC_HITS_RANGES else "live"
        span, step, store_name = SEC_HITS_RANGES[rng]
        now = time.time() if now is None else now
        base = SEC_HITS_LIVE[0] if store_name == "ten" else (60 if store_name == "minute" else 3600)
        n = span // step
        end = int(now // step) * step
        with self.lock:
            store = getattr(self, store_name)
            ips_store = self.ten_ips if rng == "live" else (self.min_ips if rng == "1h" else None)
            points, top = [], []
            for i in range(n):
                t0 = end - (n - 1 - i) * step
                row = [0] * len(SEC_HITS_IDS)
                ips = {}
                for k in range(t0, t0 + step, base):
                    r = store.get(k)
                    if r:
                        row = [a + b for a, b in zip(row, r)]
                    if ips_store is not None:
                        for ip, c in (ips_store.get(k) or {}).items():
                            ips[ip] = ips.get(ip, 0) + c
                points.append([t0] + row)
                if ips_store is not None:
                    top.append(max(ips.items(), key=lambda x: (x[1], x[0])) if ips else None)
            since = self.since
            active = dict(self.active)
        out = {"ok": True, "range": rng, "span": span, "step": step, "now": now, "since": since,
               "sources": [{"id": s, "label": label, "hint": hint, "on": bool(active.get(s))}
                           for s, label, hint in SEC_HITS_SOURCES],
               "points": points}
        if ips_store is not None:
            cache = geo or {}
            out["top"] = [None if not t else [t[0], (cache.get(t[0]) or {}).get("iso", ""),
                                              (cache.get(t[0]) or {}).get("country", ""), t[1]] for t in top]
        return out


_SEC_HITS = None
_SEC_HITS_LOCK = threading.Lock()


def get_security_hits():
    global _SEC_HITS
    with _SEC_HITS_LOCK:
        if _SEC_HITS is None:
            _SEC_HITS = SecurityHits(start_thread=True)
        return _SEC_HITS


def security_hits_view(rng):
    # country of the top source only from the geo cache (no lookups here)
    return get_security_hits().series(rng, geo=get_security_monitor()._cache)
