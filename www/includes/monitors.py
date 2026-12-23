"""The background monitors behind Overview and System: SystemMonitor (CPU,
memory, temperature, load, disk), LatencyMonitor (WAN latency to
LATENCY_TARGET with its 7-day history file) and InsightsHistory (the Router
Insights line charts). Moved out of api_server.py unchanged (3.6.0 split):
api_server.py starts them from main(), serves their views and hands the
latency monitor on to sqm.py.

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__).
"""
import json
import os
import re
import subprocess
import threading
import time
from collections import deque

import wan as _wan          # WAN lookups (3.6.0 step 3a)

_host = None


def bind(host):
    global _host
    _host = host


SYSTEM_POLL_INTERVAL = 5.0
SYSTEM_WINDOW = 600


class SystemMonitor:
    """Samples CPU% + memory% into a rolling history for the overview charts."""

    def __init__(self, interval=SYSTEM_POLL_INTERVAL, window=SYSTEM_WINDOW):
        self.interval = interval
        self.max_samples = max(10, int(window / interval))
        self.lock = threading.Lock()
        self.history = deque(maxlen=self.max_samples)
        self.last_cpu = None
        self.cpu_pct = 0.0
        self.running = False
        self.thread = None

    @staticmethod
    def _cpu_times():
        try:
            with open("/proc/stat", "r") as f:
                line = f.readline()
            if not line.startswith("cpu"):
                return None
            parts = list(map(int, line.split()[1:]))
            idle = parts[3] + parts[4] if len(parts) > 4 else 0
            return sum(parts), idle
        except Exception:
            return None

    @staticmethod
    def _mem_pct():
        try:
            mem = {}
            with open("/proc/meminfo", "r") as f:
                for line in f:
                    parts = line.split()
                    if not parts:
                        continue
                    if parts[0] in ("MemTotal:", "MemAvailable:"):
                        mem[parts[0]] = int(parts[1]) * 1024
            total = mem.get("MemTotal:", 0)
            available = mem.get("MemAvailable:", total)
            if not total:
                return 0.0
            return round((total - available) * 100.0 / total, 1)
        except Exception:
            return 0.0

    def _tick(self):
        now = time.time()
        cpu = self._cpu_times()
        if cpu is not None:
            if self.last_cpu is not None:
                dt_total = cpu[0] - self.last_cpu[0]
                dt_idle = cpu[1] - self.last_cpu[1]
                if dt_total > 0:
                    self.cpu_pct = round(
                        max(0.0, min(100.0, (1 - dt_idle / dt_total) * 100.0)), 1
                    )
            self.last_cpu = cpu
        with self.lock:
            self.history.append([now, self.cpu_pct, self._mem_pct()])

    def start(self):
        if self.running:
            return
        self.running = True
        self._tick()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while self.running:
            time.sleep(self.interval)
            self._tick()

    def snapshot(self):
        with self.lock:
            return {
                "cpu_pct": self.cpu_pct,
                "history": [list(h) for h in self.history],
            }


_SYSTEM = None
_SYSTEM_LOCK = threading.Lock()


def get_system_monitor():
    global _SYSTEM
    with _SYSTEM_LOCK:
        if _SYSTEM is None:
            _SYSTEM = SystemMonitor()
            _SYSTEM.start()
        return _SYSTEM


LATENCY_TARGET = "1.1.1.1"
LATENCY_WINDOW = 48 * 3600
LATENCY_HISTORY_FILE = "/var/lib/tuxwall/latency_history.jsonl"
LATENCY_HISTORY_KEEP = 7 * 86400
LATENCY_TRIM_EVERY = 3600

_LATENCY = None
_LATENCY_LOCK = threading.Lock()


class LatencyMonitor:
    """Continuously pings an external target to track WAN latency, loss and jitter."""

    def __init__(self, target=LATENCY_TARGET, window=LATENCY_WINDOW):
        self.target = target
        self.max_samples = max(60, int(window / 10))
        self.lock = threading.Lock()
        self.history = deque(maxlen=self.max_samples)
        self.running = False
        self.thread = None
        self._last_trim = 0.0
        self._load_history()

    def _load_history(self):
        try:
            cutoff = time.time() - LATENCY_WINDOW
            with open(LATENCY_HISTORY_FILE, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if rec.get("ts", 0) >= cutoff:
                        self.history.append(
                            (rec["ts"], rec["avg"], rec["max"], rec["loss"], rec.get("mdev", 0.0))
                        )
        except OSError:
            pass

    def start(self):
        if self.running:
            return
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while self.running:
            sample = self._ping_batch()
            if sample:
                with self.lock:
                    self.history.append(sample)
                self._append_history(sample)
            time.sleep(5)

    def _ping_batch(self):
        try:
            proc = subprocess.run(
                ["ping", "-n", "-q", "-i", "0.5", "-c", "12", "-w", "9", self.target],
                capture_output=True, text=True, timeout=12,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        loss = None
        rtt = {}
        for line in proc.stdout.splitlines():
            ls = line.strip()
            m = re.search(r"([\d.]+)% packet loss", ls)
            if m:
                loss = float(m.group(1))
            m = re.search(r"=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms", ls)
            if m:
                rtt = {
                    "min": float(m.group(1)),
                    "avg": float(m.group(2)),
                    "max": float(m.group(3)),
                    "mdev": float(m.group(4)),
                }
        if loss is None:
            return None
        if not rtt:
            return (time.time(), 0.0, 0.0, 100.0, 0.0)
        return (
            time.time(),
            round(rtt["avg"], 2),
            round(rtt["max"], 2),
            loss,
            round(rtt["mdev"], 2),
        )

    def _append_history(self, sample):
        try:
            os.makedirs(os.path.dirname(LATENCY_HISTORY_FILE), exist_ok=True)
            ts, avg, mx, loss, mdev = sample
            with open(LATENCY_HISTORY_FILE, "a") as f:
                f.write(
                    json.dumps({"ts": ts, "avg": avg, "max": mx, "loss": loss, "mdev": mdev}) + "\n"
                )
        except OSError:
            pass
        if time.time() - self._last_trim >= LATENCY_TRIM_EVERY:
            self._trim_history()

    def _trim_history(self):
        """Drop on-disk samples older than LATENCY_HISTORY_KEEP (the file
        used to grow forever: ~8 MB a month). Only rewrites when the oldest
        line is out of range; this thread is the only writer."""
        self._last_trim = time.time()
        cutoff = self._last_trim - LATENCY_HISTORY_KEEP
        tmp = LATENCY_HISTORY_FILE + ".tmp"
        try:
            with open(LATENCY_HISTORY_FILE, "r") as f:
                try:
                    if json.loads(f.readline()).get("ts", 0) >= cutoff:
                        return
                except (ValueError, AttributeError):
                    pass
                f.seek(0)
                with open(tmp, "w") as out:
                    for line in f:
                        try:
                            if json.loads(line).get("ts", 0) >= cutoff:
                                out.write(line)
                        except (ValueError, AttributeError):
                            continue
            os.replace(tmp, LATENCY_HISTORY_FILE)
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def stats(self):
        with self.lock:
            hist = list(self.history)
        now = time.time()
        recent_1h = [s for s in hist if s[0] >= now - 3600]
        recent_10m = [s for s in hist if s[0] >= now - 600]
        day_avgs = sorted(s[1] for s in hist if s[1] > 0)
        latest = hist[-1] if hist else None
        peak_1h = max((s[2] for s in recent_1h), default=0.0)
        loss_vals = [s[3] for s in recent_1h]
        jitter_vals = [s[4] for s in recent_10m if s[4] > 0]
        baseline = None
        if day_avgs:
            mid = len(day_avgs) // 2
            baseline = (
                day_avgs[mid]
                if len(day_avgs) % 2
                else round((day_avgs[mid - 1] + day_avgs[mid]) / 2, 2)
            )
        return {
            "target": self.target,
            "current_ms": latest[1] if latest else None,
            "current_max_ms": latest[2] if latest else None,
            "peak_1h_ms": peak_1h,
            "loss_1h_pct": round(sum(loss_vals) / len(loss_vals), 2) if loss_vals else None,
            "jitter_ms": round(sum(jitter_vals) / len(jitter_vals), 2) if jitter_vals else None,
            "baseline_ms": baseline,
            "samples": len(hist),
        }

    def latest(self):
        """The newest sample as a dict (None before the first one)."""
        with self.lock:
            s = self.history[-1] if self.history else None
        if s is None:
            return None
        return {"ts": s[0], "avg_ms": s[1], "max_ms": s[2], "loss_pct": s[3], "jitter_ms": s[4]}

    def history_series(self, hours=24, max_points=720):
        """Return [ts, avg_ms, max_ms, jitter_mdev] points for a chart window."""
        with self.lock:
            hist = list(self.history)
        cutoff = time.time() - hours * 3600
        pts = [s for s in hist if s[0] >= cutoff]
        if len(pts) <= max_points:
            return [[s[0], s[1], s[2], s[4]] for s in pts]
        step = len(pts) / max_points
        out = []
        i = 0.0
        while i < len(pts):
            chunk = pts[int(i) : int(i + step)] or [pts[int(i)]]
            mvals = [c[4] for c in chunk if c[4] > 0]
            out.append([
                chunk[-1][0],
                chunk[-1][1],
                max(c[2] for c in chunk),
                round(sum(mvals) / len(mvals), 2) if mvals else 0.0,
            ])
            i += step
        return out


def get_latency_monitor():
    global _LATENCY
    with _LATENCY_LOCK:
        if _LATENCY is None:
            _LATENCY = LatencyMonitor()
            _LATENCY.start()
        return _LATENCY


# ---- Router Insights history (Overview line charts) ----
# One row per minute, collected server-side so the charts have history no
# matter whether a browser was watching. Appended to a JSONL file (survives
# API reloads; compacted to 24 h) and served by GET /api/insights/history.
INSIGHTS_HISTORY_FILE = "/var/lib/tuxwall/insights-history.jsonl"
INSIGHTS_KEYS = ("cpu", "mem", "temp", "load", "disk", "swap", "rx", "tx", "atk",
                 "qpm", "blk", "hit", "sf", "v6", "fwa", "fwb")
INSIGHTS_KEEP = 1440            # 24 h of 1-minute rows
INSIGHTS_RANGES = {"15m": (900, 60), "1h": (3600, 60), "6h": (21600, 60), "24h": (86400, 300)}


class InsightsHistory:
    """Samples the Router Insights metrics once a minute (aligned to the
    minute). Rates are averages over the minute: CPU from /proc/stat, WAN
    from /proc/net/dev, DNS from unbound counters, firewall from the cached
    iptables counters. Counter resets (unbound/ufw restart) leave that
    minute empty instead of producing negative or huge values."""

    def __init__(self):
        self.lock = threading.Lock()
        self.rows = deque(maxlen=INSIGHTS_KEEP)
        self.prev = {}
        self.appended = 0
        self.tick_ms = None
        self.tick_cpu_ms = None
        self.running = False

    # -- persistence --
    def _load(self):
        cutoff = time.time() - 86400
        rows = {}
        try:
            with open(INSIGHTS_HISTORY_FILE, "r") as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                        t = int(rec["t"])
                    except (ValueError, KeyError, TypeError):
                        continue
                    if t >= cutoff:
                        rows[t] = {k: rec[k] for k in INSIGHTS_KEYS
                                   if isinstance(rec.get(k), (int, float))}
        except OSError:
            pass
        with self.lock:
            for t in sorted(rows):
                self.rows.append((t, rows[t]))
        self._compact()

    def _compact(self):
        with self.lock:
            rows = list(self.rows)
        tmp = INSIGHTS_HISTORY_FILE + ".tmp"
        try:
            os.makedirs(os.path.dirname(INSIGHTS_HISTORY_FILE), exist_ok=True)
            with open(tmp, "w") as f:
                for t, v in rows:
                    f.write(json.dumps(dict(v, t=t), separators=(",", ":")) + "\n")
            os.replace(tmp, INSIGHTS_HISTORY_FILE)
        except OSError as exc:
            print("[insights] compact failed: %s" % exc, flush=True)
        self.appended = 0

    def _append(self, t, v):
        try:
            with open(INSIGHTS_HISTORY_FILE, "a") as f:
                f.write(json.dumps(dict(v, t=t), separators=(",", ":")) + "\n")
        except OSError:
            pass
        self.appended += 1
        if self.appended >= 120:
            self._compact()

    # -- sources --
    @staticmethod
    def _cpu_times():
        with open("/proc/stat", "r") as f:
            parts = [int(x) for x in f.readline().split()[1:]]
        return sum(parts), parts[3] + (parts[4] if len(parts) > 4 else 0)

    @staticmethod
    def _iface_bytes(iface):
        with open("/proc/net/dev", "r") as f:
            for line in f:
                name, _, rest = line.partition(":")
                if name.strip() == iface:
                    p = rest.split()
                    return int(p[0]), int(p[8])
        return None

    @staticmethod
    def _gauges():
        out = {}
        mem = {}
        with open("/proc/meminfo", "r") as f:
            for line in f:
                p = line.split()
                if p and p[0] in ("MemTotal:", "MemAvailable:", "SwapTotal:", "SwapFree:"):
                    mem[p[0]] = int(p[1])
        if mem.get("MemTotal:"):
            out["mem"] = round((mem["MemTotal:"] - mem.get("MemAvailable:", 0)) * 100.0 / mem["MemTotal:"], 1)
        out["swap"] = round((mem.get("SwapTotal:", 0) - mem.get("SwapFree:", 0)) * 100.0 / mem["SwapTotal:"], 1) \
            if mem.get("SwapTotal:") else 0.0
        st = os.statvfs("/")
        if st.f_blocks:
            out["disk"] = round((st.f_blocks - st.f_bfree) * 100.0 / st.f_blocks, 1)
        out["load"] = round(os.getloadavg()[0] * 100.0 / (os.cpu_count() or 1), 1)
        try:
            for zone in sorted(os.listdir("/sys/class/thermal")):
                if not zone.startswith("thermal_zone"):
                    continue
                base = "/sys/class/thermal/" + zone
                with open(base + "/type") as f:
                    ztype = f.read().strip()
                if "pkg" in ztype or "x86" in ztype or "cpu" in ztype:
                    with open(base + "/temp") as f:
                        out["temp"] = round(int(f.read().strip()) / 1000.0, 1)
                    break
        except (OSError, ValueError):
            pass
        return out

    @staticmethod
    def _dns_counters():
        proc = subprocess.run(["unbound-control", "stats_noreset"],
                              capture_output=True, text=True, timeout=10)
        if proc.returncode != 0:
            return None
        want = {"total.num.queries": "q", "num.answer.rcode.NXDOMAIN": "nx",
                "total.num.cachehits": "h", "total.num.cachemiss": "m",
                "num.query.ipv6": "v6", "num.answer.rcode.SERVFAIL": "sf"}
        out = {"q": 0, "nx": 0, "h": 0, "m": 0, "v6": 0, "sf": 0}
        for line in proc.stdout.splitlines():
            k, _, val = line.partition("=")
            if k in want:
                try:
                    out[want[k]] = float(val)
                except ValueError:
                    pass
        return out

    def _read_all(self):
        """Raw readings: counters and gauges at this instant."""
        now = time.time()
        r = {"t": now}
        for name, fn in (("cpu", self._cpu_times), ("gauges", self._gauges),
                         ("dns", self._dns_counters)):
            try:
                r[name] = fn()
            except Exception:
                r[name] = None
        try:
            # the line that carries the traffic now: the backup while failed over (3.6.4); a
            # switch starts a new rate series (the rate below needs the same interface twice)
            wan = _wan.active_line()
            r["wan"] = wan
            r["net"] = self._iface_bytes(wan) if wan else None
        except Exception:
            r["net"] = None
        try:
            c = _host._fw._firewall_counters()
            r["fw"] = (c["at"], c["allowed_packets"], c["blocked_packets"]) if c.get("ok") else None
        except Exception:
            r["fw"] = None
        return r

    def _sample(self):
        cur = self._read_all()
        prev, self.prev = self.prev, cur
        v = dict(cur.get("gauges") or {})
        if not prev:
            return v
        dt = cur["t"] - prev["t"]
        if dt <= 1:
            return v
        if cur.get("cpu") and prev.get("cpu"):
            tot = cur["cpu"][0] - prev["cpu"][0]
            idle = cur["cpu"][1] - prev["cpu"][1]
            if tot > 0:
                v["cpu"] = round(max(0.0, min(100.0, (1 - idle / tot) * 100.0)), 1)
        if cur.get("net") and prev.get("net") and cur.get("wan") == prev.get("wan"):
            drx = cur["net"][0] - prev["net"][0]
            dtx = cur["net"][1] - prev["net"][1]
            if drx >= 0 and dtx >= 0:
                v["rx"] = round(drx * 8 / dt)
                v["tx"] = round(dtx * 8 / dt)
        d, pd = cur.get("dns"), prev.get("dns")
        if d and pd and all(d[k] >= pd[k] for k in d):
            dq = d["q"] - pd["q"]
            v["qpm"] = round(dq * 60.0 / dt, 1)
            if dq > 0:
                v["blk"] = round((d["nx"] - pd["nx"]) * 100.0 / dq, 1)
                v["sf"] = round((d["sf"] - pd["sf"]) * 100.0 / dq, 2)
                v["v6"] = round((d["v6"] - pd["v6"]) * 100.0 / dq, 1)
            dh, dm = d["h"] - pd["h"], d["m"] - pd["m"]
            if dh + dm > 0:
                v["hit"] = round(dh * 100.0 / (dh + dm), 1)
        f, pf = cur.get("fw"), prev.get("fw")
        if f and pf and f[0] > pf[0] and f[1] >= pf[1] and f[2] >= pf[2]:
            fdt = (f[0] - pf[0]) / 60.0
            v["fwa"] = round((f[1] - pf[1]) / fdt, 1)
            v["fwb"] = round((f[2] - pf[2]) / fdt, 1)
        try:
            mon = _host._sec.get_security_monitor()
            with mon.lock:
                buckets = list(mon.buckets)
            end = int(cur["t"] // 60) * 60
            v["atk"] = sum(c for b, c in buckets if end - 60 <= b < end)
        except Exception:
            pass
        return v

    def _tick(self):
        t0, c0 = time.time(), time.thread_time()
        if self.prev and t0 - self.prev["t"] < 20:
            return
        v = self._sample()
        # the row covers the minute that just ended (labelled by its start)
        t = int(time.time() // 60) * 60 - 60
        if v:
            with self.lock:
                if not self.rows or self.rows[-1][0] < t:
                    self.rows.append((t, v))
                    added = True
                else:
                    added = False
            if added:
                self._append(t, v)
        self.tick_ms = round((time.time() - t0) * 1000, 1)
        self.tick_cpu_ms = round((time.thread_time() - c0) * 1000, 1)

    def _loop(self):
        self._load()
        self._sample()          # baseline for the first minute's deltas
        while self.running:
            time.sleep(60.5 - time.time() % 60)
            try:
                self._tick()
            except Exception as exc:
                print("[insights] sample failed: %s" % exc, flush=True)

    def start(self):
        if self.running:
            return
        self.running = True
        threading.Thread(target=self._loop, name="insights-history", daemon=True).start()

    def series(self, rng):
        span, step = INSIGHTS_RANGES.get(rng, INSIGHTS_RANGES["1h"])
        now = time.time()
        cutoff = now - span - 60
        with self.lock:
            rows = [r for r in self.rows if r[0] >= cutoff]
            oldest = self.rows[0][0] if self.rows else None
        if step > 60:
            groups = {}
            order = []
            for t, v in rows:
                g = int(t // step) * step
                if g not in groups:
                    groups[g] = {}
                    order.append(g)
                acc = groups[g]
                for k, x in v.items():
                    s = acc.setdefault(k, [0.0, 0])
                    s[0] += x
                    s[1] += 1
            rows = [(g, {k: round(s[0] / s[1], 2) for k, s in groups[g].items()}) for g in order]
        return {
            "ok": True,
            "range": rng if rng in INSIGHTS_RANGES else "1h",
            "step": step,
            "keys": list(INSIGHTS_KEYS),
            "oldest": oldest,
            "now": now,
            "tick_ms": self.tick_ms,
            "tick_cpu_ms": self.tick_cpu_ms,
            "points": [[t] + [v.get(k) for k in INSIGHTS_KEYS] for t, v in rows],
        }


_INSIGHTS = None
_INSIGHTS_LOCK = threading.Lock()


def get_insights_history():
    global _INSIGHTS
    with _INSIGHTS_LOCK:
        if _INSIGHTS is None:
            _INSIGHTS = InsightsHistory()
            _INSIGHTS.start()
        return _INSIGHTS
