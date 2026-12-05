#!/usr/bin/env python3
"""WAN incidents that ride out blips (3.4.1).

Cable modems bounce their Ethernet port for ~3 s now and then (and in bursts
during ISP maintenance). With IgnoreCarrierLoss=10s networkd keeps the lease,
the addresses and the IPv4 route through such a blip (the IPv6 default route
comes back by the router solicitation of tuxwall-wan-rs); this module keeps
the incidents quiet too:

  wan:route / wan:link   open only after STRIKES consecutive failed checks
                         (no default route, or its device not up - one
                         streak for both) spanning at least MIN_SPAN
                         seconds (the incident monitor checks every 30 s:
                         an outage is reported after ~30-60 s, a blip
                         never), clear on the first healthy check.
  wan:unstable           "WAN link is unstable: N drops in the last hour":
                         the kernel's carrier_down_count of the WAN device
                         (/sys/class/net/<wan>/carrier_down_count) is read on
                         every check; each increase is a drop with a time
                         stamp. UNSTABLE_DROPS or more within WINDOW opens it
                         (warning); it stays while drops continue and
                         resolves after QUIET seconds without one.

While a failing streak has not reached STRIKES / MIN_SPAN yet (also the
first check after an API restart) WanWatch.pending names wan:route and
wan:link: an incident that was open before the restart stays open instead
of resolving and re-opening (3.4.3).

Drops are counted only from increases seen while running (never from the
counter's history); the counter resets with a reboot or a re-created device,
so the baseline is tied to the boot id and the device. State (baseline +
drop times) lives in STATE_FILE so an API restart keeps the hour.
Pure stdlib; tools/wan_watch_check.py drives it with fake readings.
"""

import json
import os
import tempfile
import threading
import time

STRIKES = 2
MIN_SPAN = 25
UNSTABLE_DROPS = 5
WINDOW = 3600
QUIET = 3600
MAX_STEP = 1000              # a counter jump larger than this is a reset, not drops
STATE_FILE = "/var/lib/tuxwall/wan-link.json"
BOOT_ID = "/proc/sys/kernel/random/boot_id"

UNSTABLE_STEPS = [
    "Check the WAN cable and its connectors; try another cable or modem port",
    "Look at the cable modem's event log (T3/T4 timeouts, ranging or resets) - often at http://192.168.100.1",
    "Many drops at night are usually ISP maintenance; if it continues, report the times to your ISP",
    "Short drops (up to 10 s) are ridden out: the lease, route and connections stay",
]


def read_carrier_down(iface, root="/sys/class/net"):
    try:
        with open(os.path.join(root, iface, "carrier_down_count")) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def read_boot_id(path=BOOT_ID):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def _fmt_clock(ts):
    return time.strftime("%H:%M", time.localtime(ts))


class WanWatch:
    def __init__(self, state_file=STATE_FILE, strikes=STRIKES, min_span=MIN_SPAN,
                 unstable_drops=UNSTABLE_DROPS, window=WINDOW, quiet=QUIET):
        self.state_file = state_file
        self.strikes, self.min_span = strikes, min_span
        self.unstable_drops, self.window, self.quiet = unstable_drops, window, quiet
        self.lock = threading.Lock()
        self.fail = {}                       # key -> [count, first_seen]
        self.pending = set()                 # incident keys the debounce cannot tell yet
        self.state = {"iface": "", "boot": "", "count": None, "drops": [], "unstable": False}
        self._loaded = False

    # ── persistence ──────────────────────────────────────────────────────
    def _load(self):
        self._loaded = True
        if not self.state_file:
            return
        try:
            with open(self.state_file) as f:
                data = json.load(f)
        except (OSError, ValueError):
            return
        if isinstance(data, dict):
            drops = [float(t) for t in data.get("drops") or [] if isinstance(t, (int, float))]
            count = data.get("count")
            self.state.update({
                "iface": str(data.get("iface") or ""), "boot": str(data.get("boot") or ""),
                "count": count if isinstance(count, int) else None,
                "drops": drops[-500:], "unstable": bool(data.get("unstable"))})

    def _save(self):
        if not self.state_file:
            return
        try:
            d = os.path.dirname(self.state_file)
            fd, tmp = tempfile.mkstemp(dir=d, prefix=".wan-link.", suffix=".tmp")
            with os.fdopen(fd, "w") as f:
                json.dump(self.state, f)
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.state_file)
        except OSError:
            pass

    # ── debounce for wan:route / wan:link ────────────────────────────────
    def _debounced(self, key, failing, now):
        if not failing:
            self.fail.pop(key, None)
            return False
        cnt, first = self.fail.get(key, (0, now))
        cnt += 1
        self.fail[key] = (cnt, first)
        return cnt >= self.strikes and now - first >= self.min_span

    # ── carrier drops ────────────────────────────────────────────────────
    def _count_drops(self, now, iface, count, boot):
        st = self.state
        changed = False
        if count is None:
            return False
        if st["iface"] != iface or st["boot"] != boot or st["count"] is None or count < st["count"] \
                or count - st["count"] > MAX_STEP:
            st.update({"iface": iface, "boot": boot, "count": count})
            return True
        delta = count - st["count"]
        if delta > 0:
            st["drops"].extend([now] * delta)
            st["count"] = count
            changed = True
        return changed

    def step(self, now, wan, has_route, operstate, carrier_down=None, boot_id=""):
        """One incident check. wan: the WAN device ("" unknown); has_route:
        a default route exists; operstate: the default route device's
        operstate ("up", "down", ...; None when there is no route).
        -> {key: (severity, title, detail[, extras])} to hold open."""
        out = {}
        with self.lock:
            if not self._loaded:
                self._load()
            link_down = bool(has_route) and operstate not in (None, "up")
            # one streak for "no route" and "link down": a long carrier loss
            # shows a down link first and a missing route later
            if self._debounced("wan", (not has_route) or link_down, now):
                if not has_route:
                    out["wan:route"] = ("critical", "WAN has no default route",
                                        "The router has no default route; all internet access is down.")
                else:
                    out["wan:link"] = ("critical", "WAN link is down",
                                       "%s reports %s." % (wan or "The WAN", operstate))
                self.pending = set()
            else:
                # failing, but not for long enough yet: neither open nor resolve
                self.pending = {"wan:route", "wan:link"} if "wan" in self.fail else set()
            changed = self._count_drops(now, wan, carrier_down, boot_id) if wan else False
            st = self.state
            keep = [t for t in st["drops"] if now - t < max(self.window, self.quiet)]
            if len(keep) != len(st["drops"]):
                st["drops"] = keep
                changed = True
            recent = [t for t in keep if now - t < self.window]
            n = len(recent)
            last = max(keep) if keep else None
            unstable = st["unstable"]
            if not unstable and n >= self.unstable_drops:
                unstable = True
            elif unstable and (last is None or now - last >= self.quiet):
                unstable = False
            if unstable != st["unstable"]:
                st["unstable"] = unstable
                changed = True
            if unstable:
                out["wan:unstable"] = (
                    "warning", "WAN link is unstable: %d drop%s in the last hour" % (n, "" if n == 1 else "s"),
                    "The WAN port %s lost its link %d time%s in the last hour (last at %s). Short drops are "
                    "ridden out, but each one is the modem or the line resetting. This clears after an hour "
                    "without a drop." % (wan or "", n, "" if n == 1 else "s", _fmt_clock(last) if last else "?"),
                    {"steps": list(UNSTABLE_STEPS)})
            if changed:
                self._save()
        return out

    def status(self, now=None):
        now = time.time() if now is None else now
        with self.lock:
            drops = [t for t in self.state["drops"] if now - t < self.window]
            return {"iface": self.state["iface"], "drops_last_hour": len(drops),
                    "last_drop": max(self.state["drops"]) if self.state["drops"] else None,
                    "unstable": self.state["unstable"],
                    "failing": {k: {"count": c, "since": f} for k, (c, f) in self.fail.items()}}
