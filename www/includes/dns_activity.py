"""Blocklists > Activity (3.6.x): blocked vs answered DNS queries over time,
top blocked domains, the devices that get blocked most, and blocks per RPZ
feed - from data Unbound already produces, nothing new is logged.

Sources
  * blocked: unbound's log-local-actions lines in journald (the blocklist's
    always_nxdomain zones; the Traffic Monitor reads the same lines) and its
    "rpz: applied" lines (RPZ policies and feeds; rpz-passthru is not a block).
    Read incrementally once a minute with `journalctl -u unbound --since
    @<last seen>`; on the very first start (no saved file) the last 24 h are
    read once so the page is not empty.
  * queries: the delta of unbound's total.num.queries (stats_noreset, never
    the resetting `stats`); a counter that went down (unbound reload or
    restart) restarts the baseline - never a negative or doubled delta.
    Answered = queries - blocked in the same bucket (never below 0).

Storage (bounded): 5 min buckets for 24 h and 1 h buckets for 7 d, each
{"q": queries or null, "b": blocked, "r": of those by RPZ, "d": {domain: n}, "c": {client: n},
"z": {rpz zone: n}}; the per-bucket maps keep only their largest entries
(DNSA_*_CAP), the rest still counts in "b". Saved to DNSA_FILE (root 0600,
atomic replace) every DNSA_SAVE_EVERY s; a corrupt or foreign file is ignored.

Domain keys: "b:<zone>" for a blocklist zone (what the whitelist takes),
"r:<rule>" for an RPZ rule. Client keys are the query's source address;
names come from device monitoring's inventory at view time.
"""
import json
import os
import re
import subprocess
import tempfile
import threading
import time

_host = None


def bind(host):
    global _host
    _host = host


DNSA_FILE = "/var/lib/tuxwall/dns-activity.json"
DNSA_TICK = 60
DNSA_SAVE_EVERY = 300
DNSA_FIVE = 300
DNSA_FIVE_KEEP = 288            # 24 h of 5 min buckets
DNSA_HOUR_KEEP = 168            # 7 d of 1 h buckets
DNSA_DOM_CAP = (60, 200)        # top domains kept per 5 min / 1 h bucket
DNSA_CLI_CAP = (48, 96)         # top clients kept per 5 min / 1 h bucket
DNSA_BACKFILL = 86400
DNSA_FILE_MAX = 4 << 20
DNSA_RANGES = {                 # range -> (span s, step s, store)
    "1h": (3600, 300, "five"),
    "24h": (86400, 900, "five"),
    "7d": (7 * 86400, 3600, "hour"),
}
# local-zone actions that are a block (a blocklist zone is always_nxdomain;
# the others are what a hand-made local-zone block would use)
DNSA_BLOCK_ACTIONS = frozenset(("always_nxdomain", "always_refuse", "always_null", "deny", "refuse", "inform_deny"))
_ADDR_RE = re.compile(r"^[0-9A-Fa-f.:]+$")
_NAME_RE = re.compile(r"^[A-Za-z0-9_*.-]{1,253}$")


def parse_line(line):
    """One `journalctl -o short-unix` line -> (ts, kind, key, client, zone) or None.
    kind "b" (blocklist / local-zone block) or "r" (RPZ)."""
    parts = line.split()
    if len(parts) < 9 or parts[4] != "info:":
        return None
    try:
        ts = float(parts[0])
    except ValueError:
        return None
    if parts[5] == "rpz:":
        # rpz: applied [zone] rule action client@port qname type class
        if len(parts) < 11 or parts[6] != "applied":
            return None
        zone, rule, action, who = parts[7].strip("[]"), parts[8], parts[9], parts[10]
        if not action.startswith("rpz-") or action == "rpz-passthru":
            return None
        key = rule.rstrip(".").lower()
    else:
        # zone action client@port qname type class
        zone, action, who = parts[5], parts[6], parts[7]
        if action not in DNSA_BLOCK_ACTIONS:
            return None
        key = zone.rstrip(".").lower()
        zone = ""
    client = who.rsplit("@", 1)[0]
    if not key or not _NAME_RE.match(key) or not _ADDR_RE.match(client):
        return None
    return ts, ("r" if parts[5] == "rpz:" else "b"), key, client, zone


def _new_bucket():
    return {"q": None, "b": 0, "r": 0, "d": {}, "c": {}, "z": {}}


def _trim(m, cap):
    if len(m) <= cap:
        return m
    return dict(sorted(m.items(), key=lambda kv: -kv[1])[:cap])


class DnsActivity:
    def __init__(self, path=DNSA_FILE, start_thread=False, now=None):
        self.path = path
        self.lock = threading.Lock()
        self.five, self.hour = {}, {}
        self.hw = 0.0                   # newest journal timestamp counted
        self.since = None
        self.q_prev = None
        self.q_ok = False
        self.dirty = False
        self.loaded = self.load(now=now)
        if start_thread:
            threading.Thread(target=self._loop, name="dns-activity", daemon=True).start()

    # -- counting --
    def _bump(self, store, t, kind, key, client, zone, n, caps):
        b = store.get(t)
        if b is None:
            b = store[t] = _new_bucket()
        b["b"] += n
        if kind == "r":
            b["r"] += n
        dk = kind + ":" + key
        if dk in b["d"] or len(b["d"]) < caps[0] * 2:
            b["d"][dk] = b["d"].get(dk, 0) + n
        if client in b["c"] or len(b["c"]) < caps[1] * 2:
            b["c"][client] = b["c"].get(client, 0) + n
        if zone:
            b["z"][zone] = b["z"].get(zone, 0) + n

    def add_block(self, ts, kind, key, client, zone="", n=1):
        with self.lock:
            self._bump(self.five, int(ts // DNSA_FIVE) * DNSA_FIVE, kind, key, client, zone, n,
                       (DNSA_DOM_CAP[0], DNSA_CLI_CAP[0]))
            self._bump(self.hour, int(ts // 3600) * 3600, kind, key, client, zone, n,
                       (DNSA_DOM_CAP[1], DNSA_CLI_CAP[1]))
            if ts > self.hw:
                self.hw = ts
            if self.since is None or ts < self.since:
                self.since = ts
            self.dirty = True

    def add_queries(self, ts, n):
        if n <= 0:
            return
        with self.lock:
            for store, t in ((self.five, int(ts // DNSA_FIVE) * DNSA_FIVE), (self.hour, int(ts // 3600) * 3600)):
                b = store.get(t)
                if b is None:
                    b = store[t] = _new_bucket()
                b["q"] = (b["q"] or 0) + n
            if self.since is None or ts < self.since:
                self.since = ts
            self.dirty = True

    def feed_counter(self, total, now):
        """total.num.queries as read now; counts the delta since the last read."""
        if total is None:
            self.q_ok = False
            return
        self.q_ok = True
        prev, self.q_prev = self.q_prev, total
        if prev is not None and total >= prev:
            self.add_queries(now, total - prev)

    def prune(self, now=None):
        now = time.time() if now is None else now
        with self.lock:
            for store, keep, caps in ((self.five, DNSA_FIVE_KEEP * DNSA_FIVE, (DNSA_DOM_CAP[0], DNSA_CLI_CAP[0])),
                                      (self.hour, DNSA_HOUR_KEEP * 3600, (DNSA_DOM_CAP[1], DNSA_CLI_CAP[1]))):
                for t in [t for t in store if t < now - keep - 3600 or t > now + 3600]:
                    del store[t]
                for b in store.values():
                    b["d"] = _trim(b["d"], caps[0])
                    b["c"] = _trim(b["c"], caps[1])

    # -- collectors --
    def read_journal(self, now=None):
        now = time.time() if now is None else now
        since = self.hw if self.hw else now - DNSA_BACKFILL
        since = max(since, now - DNSA_BACKFILL)
        try:
            proc = subprocess.Popen(
                ["journalctl", "-u", "unbound", "--no-pager", "-q", "-o", "short-unix",
                 "--since", "@%.6f" % since],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        except OSError:
            return None
        n = 0
        hw = self.hw
        try:
            for line in proc.stdout:
                if "info:" not in line:
                    continue
                hit = parse_line(line)
                if hit is None or hit[0] <= hw:
                    continue
                self.add_block(hit[0], hit[1], hit[2], hit[3], hit[4])
                n += 1
        finally:
            proc.stdout.close()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
        return n

    @staticmethod
    def read_counter():
        try:
            proc = subprocess.run(["unbound-control", "stats_noreset"], capture_output=True, text=True, timeout=10)
        except Exception:
            return None
        if proc.returncode != 0:
            return None
        for line in proc.stdout.splitlines():
            if line.startswith("total.num.queries="):
                try:
                    return int(float(line.split("=", 1)[1]))
                except ValueError:
                    return None
        return None

    def tick(self, now=None):
        now = time.time() if now is None else now
        self.read_journal(now)
        self.feed_counter(self.read_counter(), now)
        self.prune(now)

    def _loop(self):
        last_save = time.time()
        while True:
            try:
                self.tick()
                if self.dirty and time.time() - last_save >= DNSA_SAVE_EVERY:
                    self.save()
                    last_save = time.time()
            except Exception as exc:
                print("[dns-activity] tick failed: %r" % (exc,), flush=True)
            time.sleep(DNSA_TICK - time.time() % DNSA_TICK + 0.5)

    # -- persistence --
    def load(self, now=None):
        try:
            if os.path.getsize(self.path) > DNSA_FILE_MAX:
                raise ValueError("file too large")
            with open(self.path, "r") as f:
                doc = json.load(f)
            if not isinstance(doc, dict) or doc.get("v") != 1:
                raise ValueError("unknown format")
            now = time.time() if now is None else now
            stores = {}
            for name, step, keep in (("five", DNSA_FIVE, DNSA_FIVE_KEEP), ("hour", 3600, DNSA_HOUR_KEEP)):
                st = {}
                for row in doc.get(name) or []:
                    t, b = row[0], row[1]
                    if not (isinstance(t, int) and t % step == 0 and now - (keep + 1) * step <= t <= now + step):
                        continue
                    if not isinstance(b, dict):
                        raise ValueError("bad bucket")
                    q = b.get("q")
                    st[t] = {"q": q if isinstance(q, int) and q >= 0 else None,
                             "b": int(b.get("b") or 0), "r": int(b.get("r") or 0),
                             "d": {str(k): int(v) for k, v in (b.get("d") or {}).items()},
                             "c": {str(k): int(v) for k, v in (b.get("c") or {}).items()},
                             "z": {str(k): int(v) for k, v in (b.get("z") or {}).items()}}
                stores[name] = st
            hw = doc.get("hw")
            with self.lock:
                self.five, self.hour = stores["five"], stores["hour"]
                self.hw = float(hw) if isinstance(hw, (int, float)) and not isinstance(hw, bool) and hw <= now + 120 else 0.0
                since = doc.get("since")
                self.since = float(since) if isinstance(since, (int, float)) and not isinstance(since, bool) else None
            return True
        except FileNotFoundError:
            return False
        except (OSError, ValueError, TypeError, AttributeError, IndexError, KeyError) as exc:
            print("[dns-activity] ignoring %s: %s" % (self.path, exc), flush=True)
            return False

    def save(self):
        with self.lock:
            doc = {"v": 1, "saved": int(time.time()), "since": self.since, "hw": self.hw,
                   "five": [[t, b] for t, b in sorted(self.five.items())],
                   "hour": [[t, b] for t, b in sorted(self.hour.items())]}
            self.dirty = False
        d = os.path.dirname(self.path) or "."
        try:
            os.makedirs(d, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".dns-activity.", dir=d)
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
            print("[dns-activity] save failed: %s" % exc, flush=True)
            with self.lock:
                self.dirty = True
            return False

    # -- view --
    def view(self, rng, frm=None, to=None, now=None, top=15):
        """Series + top lists for one range. frm/to (unix s) narrow the top
        lists to that window (a clicked bar); the series is always the range."""
        rng = rng if rng in DNSA_RANGES else "24h"
        span, step, store_name = DNSA_RANGES[rng]
        base = DNSA_FIVE if store_name == "five" else 3600
        now = time.time() if now is None else now
        n = span // step
        end = int(now // step) * step
        lo, hi = end - (n - 1) * step, end + step
        if frm is not None and to is not None and to > frm:
            flo, fhi = max(lo, int(frm // base) * base), min(hi, int(to))
        else:
            flo, fhi = lo, hi
        with self.lock:
            store = getattr(self, store_name)
            points = []
            for i in range(n):
                t0 = lo + i * step
                q, b, known = 0, 0, False
                for k in range(t0, t0 + step, base):
                    r = store.get(k)
                    if r:
                        b += r["b"]
                        if r["q"] is not None:
                            q += r["q"]
                            known = True
                points.append([t0, b, max(0, q - b) if known else None])
            doms, clis, zones = {}, {}, {}
            blocked = rpz = 0
            for k, r in store.items():
                if flo <= k < fhi:
                    blocked += r["b"]
                    rpz += r["r"]
                    for m, acc in ((r["d"], doms), (r["c"], clis), (r["z"], zones)):
                        for key, v in m.items():
                            acc[key] = acc.get(key, 0) + v
            since, q_ok, hw = self.since, self.q_ok, self.hw
        dom_list = [{"domain": k[2:], "kind": "rpz" if k[0] == "r" else "blocklist", "count": v}
                    for k, v in sorted(doms.items(), key=lambda kv: (-kv[1], kv[0]))[:top]]
        cli_list = sorted(clis.items(), key=lambda kv: (-kv[1], kv[0]))
        return {"ok": True, "range": rng, "span": span, "step": step, "now": now, "since": since,
                "last_event": hw or None, "queries_tracked": q_ok,
                "points": points, "window": [flo, fhi], "filtered": (flo, fhi) != (lo, hi),
                "blocked": blocked, "blocked_by_kind": {"blocklist": blocked - rpz, "rpz": rpz},
                "domains": dom_list, "domains_total": len(doms),
                "clients": cli_list, "rpz_zones": sorted(zones.items(), key=lambda kv: -kv[1])}


_DNSA = None
_DNSA_LOCK = threading.Lock()


def get_dns_activity():
    global _DNSA
    with _DNSA_LOCK:
        if _DNSA is None:
            _DNSA = DnsActivity(start_thread=True)
        return _DNSA


def _neigh_macs():
    """{ip: mac} from the kernel's neighbour tables (IPv6 clients -> their MAC)."""
    out = {}
    for fam in ("-4", "-6"):
        try:
            proc = subprocess.run(["ip", fam, "neigh", "show"], capture_output=True, text=True, timeout=5)
        except Exception:
            continue
        for line in proc.stdout.splitlines():
            p = line.split()
            if "lladdr" in p:
                i = p.index("lladdr")
                if i + 1 < len(p):
                    out[p[0]] = p[i + 1].lower()
    return out


_V6IDX = {"at": 0.0, "idx": None}


def _device_index(now=None):
    """Bandwidth's device index (IPv4 / MAC -> device, 30 s cache) plus the
    devices' IPv6 addresses (device monitoring keeps them apart; most DNS
    queries on a dual-stack LAN come from IPv6)."""
    now = time.time() if now is None else now
    try:
        idx = _host._bwm._bw_device_index()
    except Exception:
        idx = {"ip": {}, "mac": {}}
    if _V6IDX["idx"] is None or now - _V6IDX["at"] > 60:
        v6 = {}
        try:
            devices = _host._devm._devices_state()[0] or []
        except Exception:
            devices = []
        by_mac = idx.get("mac") or {}
        for d in devices:
            if not isinstance(d, dict):
                continue
            info = by_mac.get(str(d.get("mac") or "").lower())
            if info is None:
                continue
            for a in d.get("ipv6") or []:
                v6.setdefault(str(a).split("/")[0].lower(), info)
        _V6IDX.update(at=now, idx=v6)
    return {"ip": dict(idx.get("ip") or {}, **_V6IDX["idx"]), "mac": idx.get("mac") or {}}


def name_clients(pairs, index=None, macs=None):
    """[(address, count)] -> devices: one row per known device (its IPv4 and
    IPv6 addresses merged), unknown addresses on their own."""
    if index is None:
        index = _device_index()
    by_ip, by_mac = index.get("ip") or {}, index.get("mac") or {}
    if macs is None:
        macs = _neigh_macs() if any(":" in a for a, _ in pairs) else {}
    rows, by_id = [], {}
    for addr, n in pairs:
        info = by_ip.get(addr) or by_ip.get(addr.lower())
        if info is None and addr in macs:
            info = by_mac.get(macs[addr])
        did = info.get("id") if info else None
        if did and did in by_id:
            row = by_id[did]
            row["count"] += n
            if addr not in row["addrs"]:
                row["addrs"].append(addr)
            continue
        name = (info or {}).get("name") or ("This router" if addr in ("127.0.0.1", "::1") else "")
        row = {"name": name, "type": (info or {}).get("type") or "",
               "zone": (info or {}).get("zone_name") or (info or {}).get("zone") or "",
               "addrs": [addr], "count": n}
        rows.append(row)
        if did:
            by_id[did] = row
    rows.sort(key=lambda r: -r["count"])
    return rows


def activity_view(rng, frm=None, to=None):
    out = get_dns_activity().view(rng, frm, to)
    pairs = out.pop("clients")
    out["clients"] = name_clients(pairs)[:12]
    out["clients_total"] = len(pairs)
    return out
