#!/usr/bin/env python3
"""WAN failover, the dashboard side (3.7.0, phase 1).

The monitor itself is pkg/usr/local/sbin/tuxwall-wanmon (root, CAP_NET_ADMIN/CAP_NET_RAW,
installed disabled; Interfaces > Apply enables it when a backup line is assigned). This
module only READS what it publishes and asks it for a manual test:

  state    /run/tuxwall-wanmon/state.json   rewritten every 2 s by the monitor (0644)
  control  /run/tuxwall-wanmon/control.json written here (POST /api/wan/failover/test and
                                             /cancel, admin only); the monitor reads it within
                                             one cycle, deletes it and records the result in
                                             state.json "last_control"
  history  /var/lib/tuxwall/wanmon-history.json  the monitor's last 50 switch events

Nothing here changes routing, rules or the firewall; a test is a request the monitor may
refuse (it never fails over to a backup that is not healthy or shows a sign-in page).

view(topo)        -> the "failover" block of GET /api/interfaces and GET /api/wan/failover
control(...)      -> (status, body) for the two POST routes
conditions(now)   -> incident conditions for alerts_glue (wan:failover pushes, the rest
                     dashboard only - D7)
suppress_outage() -> True while the backup carries the traffic: wan:route / wan:link of the
                     primary are not raised on top of wan:failover

Pure stdlib; tools/wan_failover_check.py drives it with temp files.
"""

import json
import os
import subprocess
import tempfile
import time
import uuid

import sys

if os.path.dirname(os.path.abspath(__file__)) not in sys.path:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import topology as T  # noqa: E402

RUN_DIR = "/run/tuxwall-wanmon"
STATE = RUN_DIR + "/state.json"
CONTROL = RUN_DIR + "/control.json"
HISTORY = "/var/lib/tuxwall/wanmon-history.json"
UNIT = "tuxwall-wanmon.service"
STALE_S = 30                # the state file is rewritten every 2 s; older than this: monitor not running
TEST_MINUTES = (1, 60)
CONTROL_WAIT_S = 6.0        # how long a POST waits for the monitor's answer
BACKUP_ALERT_AFTER_S = 300  # the backup must be unusable this long before the dashboard warns
MONITOR_ALERT_AFTER_S = 120

_paths = {"state": STATE, "control": CONTROL, "history": HISTORY, "run": RUN_DIR}
_unit_cache = {"at": 0.0, "val": None}
_watch = {"bk_bad_since": None, "mon_bad_since": None}


def set_paths(**kw):
    """Tests: point the module at temp files."""
    _paths.update(kw)


def _read_json(path, default):
    try:
        with open(path) as f:
            v = json.load(f)
        return v if isinstance(v, type(default)) else default
    except (OSError, ValueError):
        return default


def _unit_state():
    """(enabled, active) of tuxwall-wanmon.service, cached for 5 s."""
    now = time.monotonic()
    if _unit_cache["val"] is not None and now - _unit_cache["at"] < 5:
        return _unit_cache["val"]
    out = []
    for verb in ("is-enabled", "is-active"):
        try:
            p = subprocess.run(["systemctl", verb, UNIT], capture_output=True, text=True, timeout=5)
            out.append((p.stdout or "").strip() or "unknown")
        except Exception:
            out.append("unknown")
    _unit_cache.update(at=now, val=tuple(out))
    return _unit_cache["val"]


def state(now=None):
    """The monitor's state file, {} when missing; "fresh" says whether it is current."""
    now = time.time() if now is None else now
    st = _read_json(_paths["state"], {})
    if st:
        at = st.get("at") or 0
        st["fresh"] = bool(st.get("running")) and isinstance(at, (int, float)) and now - at <= STALE_S
    return st


def history(limit=10):
    h = _read_json(_paths["history"], [])
    return [e for e in h if isinstance(e, dict)][-limit:][::-1]


def status_of(configured, st, unit=None):
    """One word for the UI and the checks:
       none         no backup line assigned
       starting     assigned, the monitor has not published a state yet
       monitor_down assigned, but the monitor is not running (the primary carries everything)
       test         a manual test runs on the backup
       failed_over  the backup carries new connections (the primary is down)
       captive      standby, but a sign-in page answers on the backup (never used until it passes)
       unavailable  standby, the backup cannot take over (no link, no address, no answer, ...)
       standby      standby, the backup is ready to take over"""
    if not configured:
        return "none"
    if not st:
        return "starting" if unit and unit[1] in ("activating", "active") else "monitor_down"
    if not st.get("fresh"):
        return "monitor_down"
    if st.get("active") == "backup":
        return "test" if st.get("test") else "failed_over"
    b = st.get("backup") or {}
    if b.get("state") == "captive":
        return "captive"
    if b.get("state") != "up":
        return "unavailable"
    return "standby"


def view(topo=None, now=None, admin=True, unit=None):
    """The failover block of the interfaces view. Never raises."""
    now = time.time() if now is None else now
    try:
        topo = T.load() if topo is None else topo
        bks = T.wan_backups(topo)
    except Exception as exc:
        return {"configured": False, "status": "none", "error": str(exc)[:200]}
    if not bks:
        return {"configured": False, "status": "none"}
    e = bks[0]
    st = state(now)
    if unit is None:
        unit = _unit_state()
    status = status_of(True, st, unit)
    b = st.get("backup") or {} if st.get("fresh") else {}
    p = st.get("primary") or {} if st.get("fresh") else {}
    out = {
        "configured": True,
        "status": status,
        "active": (st.get("active") if st.get("fresh") else "primary") or "primary",
        "since": st.get("since") if st.get("fresh") else None,
        "reason": st.get("reason") or "",
        "backup": {"device": e["device"], "mode": e.get("mode") or "dhcp", "label": e.get("label") or "Backup",
                   "address": e.get("address") or "", "gateway": e.get("gateway") or "",
                   "state": b.get("state"), "why": b.get("why") or "", "link": b.get("link"),
                   "live_address": b.get("address") or "", "loss": b.get("loss"), "rtt_ms": b.get("rtt_ms"),
                   "captive": b.get("captive"), "captive_detail": b.get("captive_detail") or "",
                   "state_since": b.get("since")},
        "primary": {"device": p.get("device"), "state": p.get("state"), "link": p.get("link"),
                    "loss": p.get("loss"), "rtt_ms": p.get("rtt_ms")},
        "test": st.get("test") if st.get("fresh") else None,
        "flapping": bool(st.get("flapping")) if st.get("fresh") else False,
        "return_after_s": st.get("return_after_s"),
        "settings": T.failover_settings(e),
        "monitor": {"enabled": unit[0], "active": unit[1], "fresh": bool(st.get("fresh")), "at": st.get("at"),
                    "notes": list(st.get("notes") or [])[-3:] if admin else []},
        "history": [],
    }
    for ev in history(10):
        row = {k: ev.get(k) for k in ("at", "event", "reason", "until")}
        if admin and ev.get("by"):
            row["by"] = ev.get("by")
        out["history"].append(row)
    return out


def control(action, body, identity, now=None, wait=CONTROL_WAIT_S, sleep=time.sleep):
    """Ask the monitor to start or cancel a test. -> (http status, body). Admin only (the
    route policy). The monitor checks the backup itself and may refuse."""
    now = time.time() if now is None else now
    body = body if isinstance(body, dict) else {}
    try:
        configured = bool(T.wan_backups(T.load()))
    except Exception:
        configured = False
    if not configured:
        return 409, {"ok": False, "error": "No backup line is assigned (Interfaces > Networks > Add backup WAN)."}
    st = state(now)
    if not st.get("fresh"):
        return 409, {"ok": False, "error": "The failover monitor (tuxwall-wanmon) is not running: "
                                           "check System > Services, or re-apply Interfaces."}
    if action == "test":
        try:
            minutes = int(body.get("minutes", 5))
        except (TypeError, ValueError):
            return 400, {"ok": False, "error": "minutes must be a whole number"}
        if not TEST_MINUTES[0] <= minutes <= TEST_MINUTES[1]:
            return 400, {"ok": False, "error": "A test runs %d to %d minutes." % TEST_MINUTES}
        if st.get("active") == "backup":
            return 409, {"ok": False, "error": "The backup line carries the traffic already."}
        if (st.get("backup") or {}).get("state") != "up":
            return 409, {"ok": False, "error": "The backup line is not ready: %s" % (
                (st.get("backup") or {}).get("why") or "not checked yet")}
        req = {"action": "test", "minutes": minutes}
    elif action == "cancel":
        if not st.get("test"):
            return 409, {"ok": False, "error": "No test is running."}
        req = {"action": "cancel"}
    else:
        return 404, {"ok": False, "error": "unknown action"}
    req["by"] = str((identity or {}).get("username") or (identity or {}).get("user") or "admin")[:64]
    req["id"] = uuid.uuid4().hex[:16]
    req["at"] = round(now, 1)
    d = os.path.dirname(_paths["control"])
    try:
        fd, tmp = tempfile.mkstemp(prefix=".control.", dir=d)
        with os.fdopen(fd, "w") as f:
            json.dump(req, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, _paths["control"])
    except OSError as exc:
        return 500, {"ok": False, "error": "Could not reach the monitor: %s" % exc}
    deadline = time.monotonic() + wait
    while True:
        lc = (state() or {}).get("last_control") or {}
        if lc.get("id") == req["id"]:
            if lc.get("result") in ("started", "cancelled"):
                return 200, {"ok": True, "result": lc["result"], "until": lc.get("until"),
                             "failover": view()}
            return 409, {"ok": False, "error": lc.get("reason") or "The monitor refused."}
        if time.monotonic() >= deadline:
            return 202, {"ok": True, "result": "pending",
                         "message": "Sent; the monitor answers within a few seconds."}
        sleep(0.5)


# ── alerts (D7) ─────────────────────────────────────────────────────────────

def _mins(s):
    return max(1, int(round(s / 60.0)))


def conditions(now=None, topo=None, unit=None):
    """{key: (severity, title, detail)}:
    wan:failover          critical  Push + dashboard: the backup carries the traffic; its
                                    resolve (the primary is back) is pushed too
    wan:backup-unavailable warning  Dashboard only: the backup could not take over (5 min)
    wan:flapping          warning   Dashboard only: 3+ failovers in 30 min (return delay doubled)
    wan:monitor           warning   Dashboard only: a backup is assigned but the monitor is not
                                    running (no failover would happen)
    A manual test raises nothing."""
    now = time.time() if now is None else now
    out = {}
    try:
        topo = T.load() if topo is None else topo
        bks = T.wan_backups(topo)
    except Exception:
        bks = []
    if not bks:
        _watch.update(bk_bad_since=None, mon_bad_since=None)
        return out
    dev = bks[0]["device"]
    label = bks[0].get("label") or "Backup"
    st = state(now)
    if unit is None:
        unit = _unit_state()
    status = status_of(True, st, unit)
    if status in ("monitor_down", "starting"):
        if _watch["mon_bad_since"] is None:
            _watch["mon_bad_since"] = now
        if now - _watch["mon_bad_since"] >= MONITOR_ALERT_AFTER_S:
            out["wan:monitor"] = ("warning", "WAN failover monitor is not running",
                                  "A backup line (%s, %s) is assigned, but tuxwall-wanmon is %s: no failover would "
                                  "happen. The main line carries everything. Check System > Services or "
                                  "journalctl -u tuxwall-wanmon." % (label, dev, unit[1] if unit else "not running"))
        _watch["bk_bad_since"] = None
        return out
    _watch["mon_bad_since"] = None
    if status == "failed_over":
        p = st.get("primary") or {}
        out["wan:failover"] = ("critical", "Running on the backup line (%s)" % label,
                               "The main line (%s) failed: %s. New connections use %s since %s; port forwards, "
                               "WireGuard and the honeypot are not reachable from the internet, IPv6 to the "
                               "internet pauses. TuxWall moves back after the main line has been healthy for %d s."
                               % (p.get("device") or "WAN", st.get("reason") or "no answer",
                                  dev, time.strftime("%H:%M", time.localtime(st.get("since") or now)),
                                  st.get("return_after_s") or T.failover_settings(bks[0])["up_after_s"]))
    if status in ("unavailable", "captive"):
        if _watch["bk_bad_since"] is None:
            _watch["bk_bad_since"] = now
        held = now - _watch["bk_bad_since"]
        if held >= BACKUP_ALERT_AFTER_S:
            b = st.get("backup") or {}
            out["wan:backup-unavailable"] = ("warning", "Backup line cannot take over",
                                             "%s (%s): %s (for %d min). If the main line fails now, there is no "
                                             "failover." % (label, dev, b.get("why") or "not ready", _mins(held)))
    else:
        _watch["bk_bad_since"] = None
    if st.get("flapping"):
        out["wan:flapping"] = ("warning", "WAN keeps failing over",
                               "%d failovers within 30 minutes: the main line is unstable. TuxWall now waits %d s "
                               "of a healthy main line before moving back." % (
                                   st.get("failovers_30min") or 3, st.get("return_after_s") or 0))
    return out


def suppress_outage(now=None):
    """True while the backup carries traffic for real (not a test): the primary's own
    wan:route / wan:link outage alerts are left to wan:failover."""
    st = state(now)
    return bool(st.get("fresh") and st.get("active") == "backup" and not st.get("test"))


def agent_summary(now=None):
    """Plain facts for the read-only AI agent context (no addresses, no credentials)."""
    v = view(now=now, admin=False)
    if not v.get("configured"):
        return {"configured": False}
    return {"configured": True, "status": v["status"], "active": v["active"],
            "backup_device": v["backup"]["device"], "backup_mode": v["backup"]["mode"],
            "backup_state": v["backup"]["state"], "reason": v.get("reason") or ""}
