"""Tripwire dashboard glue: status, health and history of the tripwire engine
(pkg/usr/local/sbin/tuxwall-tripwire), its settings, test, mode changes,
resolve (password re-check) and the recovery window - every change goes
through the engine's CLI. Moved out of api_server.py unchanged (3.6.0 split):
api_server.py serves the /api/security/tripwire routes. The engine itself is
not in this module.

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__).
"""
import hmac
import json
import re
import subprocess
import time

_host = None


def bind(host):
    global _host
    _host = host


# --- Tripwire (WAN containment on confirmed intrusion) ---------------------
TRIPWIRE_CONF = "/etc/tuxwall/tripwire.json"
TRIPWIRE_STATE = "/etc/tuxwall/tripwire-state.json"
TRIPWIRE_HEALTH = "/run/tuxwall-tripwire/health.json"
TRIPWIRE_AUDIT = "/var/log/tuxwall/tripwire-audit.log"
TRIPWIRE_BIN = "/usr/local/sbin/tuxwall-tripwire"
TRIPWIRE_MODES = ("disabled", "logonly", "medium", "high")
TRIPWIRE_HEALTH_STALE = 60      # engine writes health every 5 s
TRIPWIRE_WATCHER_STALE = 90


def _tripwire_read(path, fb):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, type(fb)) else fb
    except Exception:
        return fb


def tripwire_health(mode=None, tripped=False):
    """Engine service + per-watcher heartbeat summary (shared by the status
    endpoint and the incident monitor)."""
    now = time.time()
    if mode is None:
        mode = str(_tripwire_read(TRIPWIRE_CONF, {}).get("mode") or "disabled")
    try:
        active = subprocess.run(["systemctl", "is-active", "tuxwall-tripwire"],
                                capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:
        active = "unknown"
    h = _tripwire_read(TRIPWIRE_HEALTH, {})
    age = (now - float(h.get("ts") or 0)) if h.get("ts") else None
    watchers = {}
    for name, w in (h.get("watchers") or {}).items():
        if not isinstance(w, dict):
            continue
        beat = float(w.get("beat") or 0)
        state = str(w.get("state") or "unknown")
        if state == "running" and beat and now - beat > TRIPWIRE_WATCHER_STALE:
            state = "stale"
        watchers[name] = {"state": state, "age": round(now - beat, 1) if beat else None,
                          "restarts": int(w.get("restarts") or 0),
                          "events": int(w.get("events") or 0),
                          "error": str(w.get("error") or "")[:200],
                          "note": str(w.get("note") or "")[:200]}
    # v2 engines report which watchers the per-check settings need (a
    # source whose checks are all Off runs no thread); older ones: all of
    # them unless the mode is disabled
    wanted = h.get("wanted") if isinstance(h.get("wanted"), dict) else None
    if wanted is None:
        wanted = {n: mode != "disabled" for n in ("suricata", "canary")}
    problems = []
    if active != "active":
        problems.append("engine service is %s" % (active or "not running"))
    elif age is None:
        problems.append("engine has not reported a heartbeat")
    elif age > TRIPWIRE_HEALTH_STALE:
        problems.append("engine heartbeat is %d s old" % int(age))
    else:
        for name in ("suricata", "canary"):
            if not wanted.get(name):
                continue
            w = watchers.get(name)
            if not w or w["state"] != "running":
                problems.append("%s watcher is %s%s" % (
                    name, (w or {}).get("state", "missing"),
                    (" (%s)" % w["error"]) if w and w.get("error") and w["state"] != "running" else ""))
    for name, w in watchers.items():
        w["wanted"] = bool(wanted.get(name))
    return {"active": active, "heartbeat_age": round(age, 1) if age is not None else None,
            "watchers": watchers, "problems": problems, "healthy": not problems,
            "wanted": {n: bool(wanted.get(n)) for n in ("suricata", "canary")},
            "needed": any(wanted.values()) or bool(tripped)}


def _tripwire_audit_tail(n=10):
    try:
        with open(TRIPWIRE_AUDIT) as f:
            lines = f.readlines()[-n:]
    except OSError:
        return []
    out = []
    for ln in lines:
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if isinstance(e, dict):
            e.pop("client", None)
            out.append(e)
    return out


def _tripwire_ui_config():
    """Per-check view from the engine (it owns the schema, the v1 -> v2
    migration and the history counts); None when the engine can't answer."""
    try:
        proc = subprocess.run([TRIPWIRE_BIN, "config"], capture_output=True, text=True,
                              timeout=15)
        data = json.loads(proc.stdout) if proc.returncode == 0 else None
    except Exception:
        data = None
    return data if isinstance(data, dict) and data.get("ok") else None


def tripwire_status():
    conf = _tripwire_read(TRIPWIRE_CONF, {})
    st = _tripwire_read(TRIPWIRE_STATE, {})
    ui = _tripwire_ui_config()
    if ui and isinstance(ui.get("config"), dict):
        conf = ui["config"]
    mode = str(conf.get("mode") or "disabled")
    # which parts of the lockdown are in the kernel: the engine reports it
    # (medium = FORWARD -i/-o <wan>, high = all forwarding + WAN input, both
    # + the router's egress REJECT); fall back to scanning the chains
    parts = (ui or {}).get("rules") if isinstance((ui or {}).get("rules"), dict) else None
    if parts is None:
        parts = {}
        try:
            for key, chain, rx in (("forward", "FORWARD", r'--comment "?TUXWALL-TRIPWIRE"? -j DROP'),
                                   ("input", "INPUT", r'--comment "?TUXWALL-TRIPWIRE"? -j DROP'),
                                   ("egress", "OUTPUT",
                                    r'--comment "?TUXWALL-TRIPWIRE-EGRESS"? -j REJECT')):
                parts[key] = all(re.search(rx, subprocess.run(
                    [ipt, "-S", chain], capture_output=True, text=True, timeout=10).stdout or "")
                    for ipt in ("iptables", "ip6tables"))
        except Exception:
            pass
    rules = bool(parts.get("forward"))
    if st.get("tripped") and st.get("mode") == "high":
        rules = rules and bool(parts.get("input"))

    def rec(v):
        return v if isinstance(v, dict) else None
    return {"ok": True,
            "mode": mode,
            "tripped": bool(st.get("tripped")),
            "trip_mode": st.get("mode"), "since": st.get("since"),
            "reason": st.get("reason"), "class": st.get("class"),
            "check": st.get("check") or "",
            "signature": st.get("signature") or "",
            "src_ip": st.get("src_ip"), "dst": st.get("dst") or "",
            "trips": st.get("trips") or 0,
            "resolved_at": st.get("resolved_at"), "resolved_by": st.get("resolved_by") or "",
            "logonly_events": int(st.get("logonly_events") or 0),
            "last_logonly": rec(st.get("last_logonly")),
            "absorbed_events": int(st.get("absorbed_events") or 0),
            "last_absorbed": rec(st.get("last_absorbed")),
            "rules_present": rules,
            "rules": {k: bool(parts.get(k)) for k in ("forward", "forward_all", "input", "egress",
                                                      "recovery")},
            "wan": [str(w) for w in ((ui or {}).get("wan") or [])][:4],
            "egress": (ui or {}).get("egress") or {},
            "engine": tripwire_health(mode, bool(st.get("tripped"))),
            "audit": _tripwire_audit_tail(10),
            "enabled": bool(conf.get("enabled", mode != "disabled")),
            "strength": conf.get("strength") or (mode if mode in ("medium", "high") else "medium"),
            "notify": conf.get("notify") or {},
            "checks": (ui or {}).get("checks") or [],
            "coming_later": (ui or {}).get("coming_later") or [],
            "history_info": (ui or {}).get("history") or {},
            "config_available": ui is not None,
            # recovery mode: phase normal | tripped | recovery (+ details)
            "phase": ((ui or {}).get("recovery") or {}).get("phase") or (
                ("recovery" if (st.get("recovery") or {}).get("active") else "tripped")
                if st.get("tripped") else "normal"),
            "recovery": (ui or {}).get("recovery") or {}}


def _tripwire_cli(args, timeout=30):
    proc = subprocess.run([TRIPWIRE_BIN] + args, capture_output=True, text=True,
                          timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "tripwire command failed").strip()[-200:])
    return (proc.stdout or "").strip()


class TripwireConfirmRequired(ValueError):
    pass


def _tripwire_json_cli(args, payload=None, timeout=30):
    """Engine commands that answer one JSON line: exit 0 ok, 2 refused
    (ValueError), 3 confirmation required."""
    proc = subprocess.run([TRIPWIRE_BIN] + args, capture_output=True, text=True,
                          timeout=timeout,
                          input=json.dumps(payload) if payload is not None else "")
    try:
        res = json.loads((proc.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        res = None
    if not isinstance(res, dict):
        raise RuntimeError((proc.stderr or proc.stdout or "tripwire command failed").strip()[-200:])
    if proc.returncode == 3 or res.get("confirm_required"):
        raise TripwireConfirmRequired(res.get("error") or "confirmation required")
    if proc.returncode != 0 or not res.get("ok", True):
        raise ValueError(res.get("error") or "refused by the tripwire engine")
    return res


TRIPWIRE_SETTING_KEYS = ("enabled", "strength", "notify")


def tripwire_configure(body, identity=None, client_ip="", keys=TRIPWIRE_SETTING_KEYS):
    """Settings patch (master switch, block strength, notify policy, or the
    per-check map) applied by the engine: validation, atomic root-0600
    write, refusal of a strength change while tripped, confirm gate for
    anything that arms blocking, audit entry with the dashboard user."""
    patch = {k: body[k] for k in keys if k in body}
    unknown = [k for k in body if k not in keys and k != "confirm"]
    if unknown:
        raise ValueError("unknown setting %r" % unknown[0])
    if not patch:
        raise ValueError("nothing to change")
    who = (identity or {}).get("username", "") or "unknown"
    args = ["configure", "--by", who, "--via", "dashboard", "--client", client_ip or ""]
    if body.get("confirm") is True:
        args.append("--confirm")
    res = _tripwire_json_cli(args, patch)
    return {"ok": True, "changes": res.get("changes") or [], "mode": (res.get("config") or {}).get("mode"),
            "tripped": bool(res.get("tripped")), "warning": res.get("warning") or ""}


def tripwire_test(body):
    """Simulate one event through the engine's real evaluation path - no
    history entry, no push, no enforcement."""
    check = str(body.get("check") or "").strip()
    if not re.match(r"^[a-z]+\.[a-z-]+$", check):
        raise ValueError("unknown check")
    event = body.get("event") or {}
    if not isinstance(event, dict):
        raise ValueError("event must be an object")
    return _tripwire_json_cli(["test", check], event)


TRIPWIRE_HISTORY = "/var/lib/tuxwall/tripwire-events.jsonl"
TRIPWIRE_HISTORY_ACTIONS = ("absorb", "excluded", "counted", "log", "block")


def tripwire_history(qs):
    """Event history, newest first; filters check / action / since / until,
    paged by offset + limit (max 200)."""
    def q(name):
        return (qs.get(name) or [""])[0].strip()
    check, action = q("check"), q("action")
    if action and action not in TRIPWIRE_HISTORY_ACTIONS:
        raise ValueError("unknown action filter")
    try:
        since = float(q("since") or 0)
        until = float(q("until") or 0)
        offset = max(0, int(q("offset") or 0))
        limit = max(1, min(200, int(q("limit") or 50)))
    except ValueError:
        raise ValueError("since/until/offset/limit must be numbers")
    rows = []
    try:
        with open(TRIPWIRE_HISTORY) as f:
            lines = f.readlines()
    except OSError:
        lines = []
    for ln in reversed(lines):
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(r, dict):
            continue
        ts = float(r.get("ts") or 0)
        if (check and r.get("check") != check) or (action and r.get("action") != action):
            continue
        if (since and ts < since) or (until and ts > until):
            continue
        rows.append(r)
    return {"ok": True, "items": rows[offset:offset + limit], "total": len(rows),
            "offset": offset, "limit": limit}


def tripwire_set_mode(body, identity=None, client_ip=""):
    """Legacy (v1) mode change through the engine, kept for scripts: only
    disabled (master switch off) and logonly (every check Log only) are
    accepted; arming blocking goes through the per-check settings. Atomic
    config write + audit entry with the dashboard user. A trip in force is
    never lifted; changing settings while tripped returns a warning."""
    mode = str(body.get("mode") or "").strip().lower()
    if mode not in TRIPWIRE_MODES:
        raise ValueError("mode must be disabled, logonly, medium or high")
    who = (identity or {}).get("username", "") or "unknown"
    return _tripwire_json_cli(["set-mode", mode, "--by", who, "--via", "dashboard",
                               "--client", client_ip or ""])


def _tripwire_check_password(identity, password):
    if not identity:
        raise PermissionError("Authentication required")
    users = _host._load_users()
    user = _host._find_user(users, identity["username"])
    if user is None:
        raise PermissionError("Account no longer exists")
    if not hmac.compare_digest(_host._hash_password(str(password or ""), user["salt"]), user["hash"]):
        raise PermissionError("Password is incorrect")


def tripwire_resolve(body, identity, client_ip=""):
    """Lift the lockdown. Deliberate two-step: admin session PLUS the
    acting admin's password - a stolen dashboard session must never be
    enough to re-open the WAN during a trip - plus the restore checklist
    (findings reviewed, cause fixed/understood, confirm) and an optional
    note, validated and audited by the engine (`restore`), which ends a
    recovery window first."""
    _tripwire_check_password(identity, body.get("password"))
    res = _tripwire_json_cli(["restore", "--by", identity["username"], "--via", "dashboard",
                              "--client", client_ip or ""],
                             {"checklist": body.get("checklist"), "note": body.get("note") or ""},
                             timeout=90)
    return {"ok": True, "detail": str(res.get("detail") or "")[:200]}


def _tripwire_who(identity, client_ip):
    return ["--by", (identity or {}).get("username", "") or "unknown", "--via", "dashboard",
            "--client", client_ip or ""]


def tripwire_recovery_extend(body, identity, client_ip=""):
    minutes = body.get("minutes")
    if isinstance(minutes, bool) or not isinstance(minutes, (int, str)):
        raise ValueError("minutes must be a whole number")
    return _tripwire_json_cli(["recovery-extend", "--minutes", str(minutes)]
                              + _tripwire_who(identity, client_ip))


def tripwire_recovery_end(identity, client_ip=""):
    """Back to the full block (less access, so no password needed)."""
    return _tripwire_json_cli(["recovery-end"] + _tripwire_who(identity, client_ip), timeout=60)
