"""Incidents and alerting: the incident store (incidents.json), acknowledge /
dismiss / silence, the alert configuration and channels (ntfy, webhook, ...)
with the alert types and history, and the incident checks the monitor runs
every INCIDENT_CHECK_INTERVAL seconds (ports, WAN, collector, service health,
plugins, ...). Moved out of api_server.py unchanged (3.6.0 split):
api_server.py serves the /api/incidents and /api/alerts routes and starts the
monitor from main().

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__). The plugin host import + bind() stays there (it was in the
middle of this block).
"""
import glob
import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from uuid import uuid4

import wan as _wan          # WAN lookups (3.6.0 step 3a)
try:
    import wan_failover as _wfo  # WAN failover alerts (3.6.4)
except Exception:  # pragma: no cover - ships next to this file
    _wfo = None

_host = None


def bind(host):
    global _host
    _host = host


# ── Incidents & alerting ───────────────────────────────────────────────────
INCIDENTS_FILE = "/etc/tuxwall/incidents.json"
ALERT_CONFIG_FILE = "/etc/tuxwall/alerts.json"
INCIDENT_MAX = 400
INCIDENT_CHECK_INTERVAL = 30
INCIDENT_SEVERITY_RANK = {"info": 1, "warning": 2, "critical": 3}
_INCIDENT_LOCK = threading.Lock()


def _incident_read_json(path, fallback):
    try:
        with open(path, "r") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else fallback
    except Exception:
        return fallback


def _incident_write_json(path, data):
    """Atomic write. alerts.json holds the ntfy / webhook URLs (tokens):
    root-only 0600 (3.4.3), also its temp file from the first byte."""
    mode = 0o600 if path == ALERT_CONFIG_FILE else 0o644
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), mode)
            json.dump(data, f, indent=2)
        os.replace(tmp, path)
    except Exception as exc:
        print("[incidents] write %s failed: %s" % (path, exc), flush=True)


def _load_incidents():
    data = _incident_read_json(INCIDENTS_FILE, {"items": []})
    items = data.get("items", [])
    return items if isinstance(items, list) else []


def _trim_incidents(items):
    active = [i for i in items if i.get("status") == "active"]
    resolved = [i for i in items if i.get("status") != "active"]
    active.sort(key=lambda i: i.get("last_seen", 0), reverse=True)
    resolved.sort(key=lambda i: i.get("last_seen", 0), reverse=True)
    keep = active + resolved[:max(0, INCIDENT_MAX - len(active))]
    keep.sort(key=lambda i: i.get("last_seen", 0), reverse=True)
    return keep


def build_incidents(limit=120):
    try:
        limit = max(1, min(500, int(limit)))
    except (TypeError, ValueError):
        limit = 120
    with _INCIDENT_LOCK:
        items = _load_incidents()
    # push-only incidents (web server down) are recorded for dedupe and the
    # [RESOLVED] push, not shown: the bell is unreachable while they last
    items = [i for i in items if not i.get("push_only")]
    items.sort(key=lambda i: i.get("last_seen", 0), reverse=True)
    items = _alert_silence_annotate(items)
    active = [i for i in items if i.get("status") == "active"]
    unack = [i for i in active if not i.get("acknowledged")]
    needs = _incident_attention_fn()
    degraded = [i for i in active if needs(i)]
    return {
        "ok": True,
        "incidents": items[:limit],
        "active": len(active),
        "unacknowledged": len(unack),
        # 3.4.3: silenced alerts are greyed in the bell and left out of its badge
        "silenced": len([i for i in active if i.get("silenced")]),
        # bell badge and the "Degraded" label: open warning/critical alerts
        # that are not silenced and not "Dashboard only" (the rest are notices)
        "attention": len([i for i in degraded if not i.get("acknowledged")]),
        "attention_degraded": len(degraded),
        "notices": len(active) - len(degraded),
        "critical": len([i for i in active if i.get("severity") == "critical"]),
        "warning": len([i for i in active if i.get("severity") == "warning"]),
        "checked_at": int(time.time()),
    }


def _incident_attention_fn():
    """incident -> True when an open alert needs attention: warning or
    critical, not silenced, its alert type in "Push + dashboard" mode."""
    mode = _alert_mode_fn()

    def needs(i):
        if i.get("status") != "active" or i.get("silenced"):
            return False
        if i.get("severity") not in ("warning", "critical"):
            return False
        try:
            return mode(i.get("key")) == "push"
        except Exception:
            return True
    return needs


def _ack_incidents(incident_id=None, user="", all_active=False):
    now = time.time()
    with _INCIDENT_LOCK:
        items = _load_incidents()
        changed = 0
        for inc in items:
            if inc.get("status") != "active" or inc.get("acknowledged"):
                continue
            if all_active or (incident_id and inc.get("id") == incident_id):
                inc["acknowledged"] = True
                inc["acknowledged_at"] = now
                inc["acknowledged_by"] = user or ""
                changed += 1
        if changed:
            _incident_write_json(INCIDENTS_FILE, {"items": _trim_incidents(items)})
    return {"ok": True, "acknowledged": changed}


def _ack_incident(incident_id, user=""):
    if not incident_id:
        raise ValueError("id is required")
    result = _ack_incidents(incident_id=incident_id, user=user)
    if not result["acknowledged"]:
        return {"ok": False, "error": "Incident not found or already acknowledged"}
    return result


def _dismiss_incident(incident_id):
    """Remove one resolved incident from the visible history."""
    if not incident_id:
        raise ValueError("id is required")
    with _INCIDENT_LOCK:
        items = _load_incidents()
        target = next((i for i in items if i.get("id") == incident_id), None)
        if target is None:
            return {"ok": False, "error": "Incident not found"}
        if target.get("status") == "active":
            return {"ok": False, "error": "Acknowledge active incidents instead"}
        kept = [i for i in items if i.get("id") != incident_id]
        _incident_write_json(INCIDENTS_FILE, {"items": _trim_incidents(kept)})
    return {"ok": True, "dismissed": 1}


def _alert_config_defaults():
    return {
        "enabled": True,
        "webhook_url": "",
        "ntfy_url": "",
        "min_severity": "warning",
        "notify_resolved": True,
        "notify_web_down": True,
    }


def _load_alert_config():
    cfg = _alert_config_defaults()
    raw = _incident_read_json(ALERT_CONFIG_FILE, {})
    for key in cfg:
        if key in raw:
            cfg[key] = raw[key]
    if cfg.get("min_severity") not in INCIDENT_SEVERITY_RANK:
        cfg["min_severity"] = "warning"
    cfg["enabled"] = bool(cfg.get("enabled", True))
    cfg["notify_resolved"] = bool(cfg.get("notify_resolved", True))
    cfg["notify_web_down"] = bool(cfg.get("notify_web_down", True))
    return cfg


def _clean_alert_url(value, allow_bare_ntfy=False):
    value = (value or "").strip()
    if not value:
        return ""
    if len(value) > 2048:
        raise ValueError("URL is too long")
    if allow_bare_ntfy and "://" not in value:
        value = "https://ntfy.sh/" + value.lstrip("/")
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("URL must start with http:// or https://")
    return value


def save_alert_config(body):
    cfg = _load_alert_config()
    cfg["enabled"] = bool(body.get("enabled", cfg["enabled"]))
    cfg["notify_resolved"] = bool(body.get("notify_resolved", cfg["notify_resolved"]))
    cfg["notify_web_down"] = bool(body.get("notify_web_down", cfg["notify_web_down"]))
    cfg["webhook_url"] = _clean_alert_url(body.get("webhook_url", cfg["webhook_url"]))
    cfg["ntfy_url"] = _clean_alert_url(body.get("ntfy_url", cfg["ntfy_url"]), allow_bare_ntfy=True)
    sev = (body.get("min_severity") or cfg["min_severity"]).strip().lower()
    if sev not in INCIDENT_SEVERITY_RANK:
        raise ValueError("min_severity must be info, warning or critical")
    cfg["min_severity"] = sev
    with _INCIDENT_LOCK:
        # the device alert settings (System > Alerts > Device alerts) and the
        # alert type modes (3.4.3) live in the same file
        raw = _incident_read_json(ALERT_CONFIG_FILE, {})
        out = dict(cfg)
        for key in ("devices", "types"):
            if isinstance(raw.get(key), dict):
                out[key] = raw[key]
        _incident_write_json(ALERT_CONFIG_FILE, out)
    return {"ok": True, "config": cfg}


def _dispatch_alert(cfg, incident, transition, force=False, priority=None):
    """Send one incident transition to the configured channels. force: the
    caller applied its own gate (device alerts have their own settings), so
    the incident minimum severity is skipped; priority overrides ntfy's."""
    errors = []
    if not cfg.get("enabled"):
        return errors
    rank = INCIDENT_SEVERITY_RANK.get(incident.get("severity", "info"), 1)
    if not force and rank < INCIDENT_SEVERITY_RANK.get(cfg.get("min_severity", "warning"), 2):
        return errors
    if transition == "resolved" and not cfg.get("notify_resolved", True):
        return errors

    if transition == "resolved":     # the incident title still names the problem: say it is over
        title = "[RESOLVED] %s" % incident.get("title", "TuxWall incident")
        priority = priority or "default"
    else:
        title = ("[%s] %s" % (incident.get("severity", "info").upper(), incident.get("title", "TuxWall incident")))
    # the stored detail describes the problem ("... is not active"): not for the all-clear
    detail = "This problem has cleared." if transition == "resolved" else incident.get("detail", "")
    steps = incident.get("steps") if transition != "resolved" else None
    if isinstance(steps, list) and steps:
        detail += "\nWhat to do:\n" + "\n".join("%d. %s" % (n, st) for n, st in enumerate(steps[:4], 1))
    text = "%s\n%s\n%s" % (title, detail, time.strftime("%Y-%m-%d %H:%M:%S"))

    ntfy_url = cfg.get("ntfy_url", "")
    if ntfy_url:
        try:
            headers = {
                "Title": title.encode("ascii", "ignore").decode("ascii") or "TuxWall incident",
                "Priority": priority or ("urgent" if incident.get("severity") == "critical" else "high"),
                "Tags": "warning" if transition in ("opened", "device") else "white_check_mark",
                "Content-Type": "text/plain; charset=utf-8",
            }
            req = urllib.request.Request(ntfy_url, data=text.encode("utf-8"), headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=8) as resp:
                resp.read(1024)
        except Exception as exc:
            errors.append("ntfy: %s" % exc)

    webhook_url = cfg.get("webhook_url", "")
    if webhook_url:
        try:
            payload = json.dumps({
                "type": "tuxwall.incident",
                "transition": transition,
                "incident": incident,
                "sent_at": int(time.time()),
            }).encode("utf-8")
            req = urllib.request.Request(
                webhook_url, data=payload, method="POST",
                headers={"Content-Type": "application/json", "User-Agent": "tuxwall-alerts/1.0"},
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                resp.read(1024)
        except Exception as exc:
            errors.append("webhook: %s" % exc)
    return errors


_ALERT_LOG_LOCK = threading.Lock()


def _alert_log_push(incident, transition, result, channels=(), failed=()):
    """One line in the bounded push log (System > Alerts); never raises."""
    if _host._ah is None:
        return
    try:
        with _ALERT_LOG_LOCK:
            _host._ah.append_log(_host._ah.push_entry(incident, transition, result, channels, failed, time.time()))
    except Exception as exc:
        print("[incidents] push log: %r" % (exc,), flush=True)


# ── Alert types (3.4.3): per type "Push + dashboard" / "Dashboard only" /
# "Off" (alert_types.py). The registry (core + device monitoring + the types
# of every plugin that may run) is rebuilt at most every ALERT_REGISTRY_TTL.
ALERT_REGISTRY_TTL = 60
_ALERT_REGISTRY = {"at": 0.0, "reg": None, "index": None}
_ALERT_REGISTRY_LOCK = threading.Lock()
_ALERT_DECL_WARNED = set()        # (plugin, warnings) already in the journal


def _alert_registry_plugins():
    """Plugins whose alert types are listed: installed, enabled and not
    blocked (the ones the incident monitor runs), with the types their
    plugin.json declares ("alert_types", validated by alert_types.py)."""
    out = []
    for pid in _host._ph._plugin_ids():
        try:
            if _host._ph._plugin_pin_status(pid).get("state") != "ok":
                continue
            manifest = _host._ph._plugin_load_manifest(pid)
            if not _host._ph._plugin_load_config(pid, manifest).get("enabled", True):
                continue
        except Exception:
            continue
        types, warns = _host._at.parse_manifest_types(manifest)
        if warns:
            sig = (pid, tuple(warns))
            if sig not in _ALERT_DECL_WARNED:
                _ALERT_DECL_WARNED.add(sig)
                print("[plugins] %s: alert_types ignored in part: %s" % (pid, "; ".join(warns)[:600]), flush=True)
        out.append({"id": pid, "name": str(manifest.get("name") or pid)[:80], "types": types})
    return out


def _alert_registry(fresh=False):
    """-> (registry, index), or (None, None) without alert_types.py."""
    if _host._at is None:
        return None, None
    now = time.time()
    with _ALERT_REGISTRY_LOCK:
        if not fresh and _ALERT_REGISTRY["reg"] is not None and now - _ALERT_REGISTRY["at"] < ALERT_REGISTRY_TTL:
            return _ALERT_REGISTRY["reg"], _ALERT_REGISTRY["index"]
    try:
        units = _host._cs.incident_units() if _host._cs is not None else None
    except Exception:
        units = None
    reg = _host._at.compose(_alert_registry_plugins(), units, collector=_collector_local())
    index = _host._at.Index(reg)
    with _ALERT_REGISTRY_LOCK:
        _ALERT_REGISTRY.update(at=now, reg=reg, index=index)
    return reg, index


def _alert_type_modes(raw=None):
    if _host._at is None:
        return {}
    raw = _incident_read_json(ALERT_CONFIG_FILE, {}) if raw is None else raw
    return _host._at.clean_modes(raw.get("types") if isinstance(raw, dict) else None)


def _alert_mode_fn(cfg=None):
    """key -> mode with one registry/config read (the incident check)."""
    if _host._at is None:
        return lambda key: "push"
    try:
        _reg, index = _alert_registry()
        raw = _incident_read_json(ALERT_CONFIG_FILE, {})
        modes = _alert_type_modes(raw)
        cfg = cfg or _load_alert_config()
    except Exception as exc:
        print("[incidents] alert types: %r" % (exc,), flush=True)
        return lambda key: "push"
    return lambda key: _host._at.mode_for_key(index, key, modes, cfg)


def _alert_gate(incident, transition, mode=None):
    """Why a transition is not pushed, or None (push as before):
    "dashboard_only", "type_off" (an Off type: resolved silently, device
    alerts dropped -> "drop")."""
    try:
        if mode is None:
            mode = _alert_mode_fn()((incident or {}).get("key"))
    except Exception:
        mode = "push"
    if mode == "off":
        return "drop" if transition == "device" else "type_off"
    if mode == "dashboard":
        return "dashboard_only"
    return None


_ALERT_SILENCE_LOCK = threading.Lock()


def _alert_silences():
    if _host._at is None:
        return {}
    with _ALERT_SILENCE_LOCK:
        return _host._at.load_silences()


def _alert_silence_annotate(items, now=None):
    """Incident records (copies) with "silenced" on the active silenced ones."""
    sil = _alert_silences()
    if not sil:
        return items
    now = now or time.time()
    out = []
    for i in items:
        e = _host._at.silence_for(sil, i, now) if i.get("status") == "active" else None
        out.append(dict(i, silenced=_host._at.silence_view(e)) if e else i)
    return out


def _alert_silence_pass(now, active, transitions):
    """The incident check: which (id, transition) are silenced, then drop the
    silences that ended (timed ones past their end, "until resolved" ones
    whose incident is no longer active)."""
    out = set()
    if _host._at is None:
        return out
    try:
        with _ALERT_SILENCE_LOCK:
            sil = _host._at.load_silences()
            if not sil:
                return out
            for inc, tr in transitions:
                if _host._at.silence_for(sil, inc, now):
                    out.add((inc.get("id"), tr))
            if _host._at.prune_silences(sil, now, active):
                _host._at.save_silences(sil)
    except Exception as exc:
        print("[incidents] silences: %r" % (exc,), flush=True)
    return out


def silence_incident(body, identity):
    """POST /api/incidents/silence {id, duration: 1h|8h|24h|resolved|cancel}
    (admin): no push for the open alert's key while silenced."""
    if _host._at is None:
        return 503, {"ok": False, "error": "alert_types module unavailable"}
    body = body if isinstance(body, dict) else {}
    iid = str(body.get("id") or "")
    duration = str(body.get("duration") or "")
    if not iid:
        raise ValueError("id is required")
    if duration != "cancel" and duration not in _host._at.SILENCE_DURATIONS:
        raise ValueError("duration must be 1h, 8h, 24h, resolved or cancel")
    with _INCIDENT_LOCK:
        inc = next((i for i in _load_incidents() if i.get("id") == iid and i.get("status") == "active"), None)
        active = {i.get("key"): i.get("id") for i in _load_incidents() if i.get("status") == "active"}
    if inc is None:
        return 200, {"ok": False, "error": "Alert not found or no longer open"}
    now = time.time()
    user = (identity or {}).get("username") or "?"
    with _ALERT_SILENCE_LOCK:
        sil = _host._at.load_silences()
        _host._at.prune_silences(sil, now, active)
        if duration == "cancel":
            e = sil.pop(str(inc.get("key")), None)
            if e is None:
                return 200, {"ok": False, "error": "This alert is not silenced"}
        else:
            e = _host._at.add_silence(sil, inc, duration, user, now)
        _host._at.save_silences(sil)
    if duration == "cancel":
        print("[alerts] audit: %s unsilenced %s (incident %s)" % (user, inc.get("key"), iid), flush=True)
        return 200, {"ok": True, "silenced": None}
    print("[alerts] audit: %s silenced %s for %s (incident %s)"
          % (user, inc.get("key"), _host._at.SILENCE_LABELS[duration], iid), flush=True)
    return 200, {"ok": True, "silenced": _host._at.silence_view(e)}


def _notify_async(incident, transition, force=False, priority=None, gate=None):
    """Push one transition. gate: the caller's _alert_gate result ("" =
    checked, push); None = look it up here."""
    if gate is None:
        gate = _alert_gate(incident, transition)
    if gate == "drop":
        return
    if gate:
        _alert_log_push(incident, transition, gate)
        return
    cfg = _load_alert_config()
    def run():
        errors = None
        try:
            errors = _dispatch_alert(cfg, incident, transition, force=force, priority=priority)
            if errors:
                print("[incidents] notify %s: %s" % (incident.get("id"), "; ".join(errors)), flush=True)
        except Exception as exc:
            errors = ["ntfy: %s" % exc, "webhook: %s" % exc]
            print("[incidents] notify failed: %s" % exc, flush=True)
        if _host._ah is not None:
            result, channels, failed = _host._ah.push_outcome(cfg, incident, transition, errors, force=force)
            _alert_log_push(incident, transition, result, channels, failed)
    threading.Thread(target=run, daemon=True).start()


def build_alert_history(query, identity):
    """GET /api/incidents/history (System > Alerts)."""
    if _host._ah is None:
        return 503, {"ok": False, "error": "alert_history module unavailable"}
    with _INCIDENT_LOCK:
        items = _load_incidents()
    with _ALERT_LOG_LOCK:
        log = _host._ah.load_log()
    out = _host._ah.build(items, log, query, admin=_host._is_admin(identity), now=time.time())
    out["retention"] = {"incidents": INCIDENT_MAX, "pushes": _host._ah.LOG_MAX}
    if _host._at is not None:
        try:
            _reg, index = _alert_registry()
            modes, cfg = _alert_type_modes(), _load_alert_config()
            sil, now = _alert_silences(), time.time()
            for r in out["items"]:
                t = index.get(r["key"])
                r["alert_type"] = {"id": t["id"], "title": t["title"],
                                   "mode": _host._at.mode_of(t, modes, cfg)} if t else None
                e = _host._at.silence_for(sil, r, now) if r["status"] == "open" else None
                r["silenced"] = _host._at.silence_view(e)
        except Exception as exc:
            print("[incidents] alert types: %r" % (exc,), flush=True)
    return 200, out


def build_alert_types(identity):
    """GET /api/incidents/types (System > Alerts > Alert types; viewers read)."""
    if _host._at is None:
        return 503, {"ok": False, "error": "alert_types module unavailable"}
    reg, _index = _alert_registry()
    out = _host._at.view(reg, _alert_type_modes(), _load_alert_config())
    out.update(ok=True, admin=_host._is_admin(identity))
    return 200, out


def save_alert_types(body, identity):
    """POST /api/alerts/types {"modes": {type id: mode}} (admin)."""
    if _host._at is None:
        return 503, {"ok": False, "error": "alert_types module unavailable"}
    reg, _index = _alert_registry(fresh=True)
    with _INCIDENT_LOCK:
        raw = _incident_read_json(ALERT_CONFIG_FILE, {})
        raw = dict(raw) if isinstance(raw, dict) else {}
        new, done = _host._at.apply_changes(raw.get("types"), (body or {}).get("modes"), reg)
        if done or _host._at.clean_modes(raw.get("types")) != new:
            if not raw:
                raw = _load_alert_config()
            if new:
                raw["types"] = new
            else:
                raw.pop("types", None)
            _incident_write_json(ALERT_CONFIG_FILE, raw)
    user = (identity or {}).get("username") or "?"
    for tid, old, mode in done:
        print("[alerts] audit: %s set alert type %s: %s -> %s" % (user, tid, old, mode), flush=True)
    out = _host._at.view(reg, new, _load_alert_config())
    out.update(ok=True, admin=True, changed=[{"id": t, "from": o, "to": m} for t, o, m in done])
    return 200, out


def test_alert_config():
    cfg = _load_alert_config()
    fake = {
        "id": "test-" + uuid4().hex[:6],
        "severity": cfg.get("min_severity", "warning"),
        "title": "TuxWall test alert",
        "detail": "If you can read this, the notification channel is working.",
        "status": "active",
        "first_seen": int(time.time()),
        "last_seen": int(time.time()),
    }
    if not cfg.get("enabled"):
        return {"ok": False, "error": "External notifications are disabled"}
    if not cfg.get("ntfy_url") and not cfg.get("webhook_url"):
        return {"ok": False, "error": "No webhook or ntfy URL configured"}
    errors = _dispatch_alert(cfg, fake, "test")
    if errors:
        return {"ok": False, "error": "; ".join(errors)}
    return {"ok": True, "message": "Test notification sent"}


def _iface_operstate(name):
    try:
        with open("/sys/class/net/%s/operstate" % name) as f:
            return f.read().strip().lower()
    except OSError:
        return "missing"


def _incident_bytes(n):
    try:
        return "%.1f GB" % (n / (1024 ** 3))
    except Exception:
        return "?"


# systemd socket activation: until the first connection, ss attributes a
# socket-activated listener (ssh.socket on Debian/Ubuntu) to systemd
# (pid 1) alone. Such a listener belongs to the service behind the socket
# unit, so it is attributed to that service's process name - never to
# "systemd". Keys are service names without ".service"/"@" instance parts.
SOCKET_SERVICE_COMMS = {"ssh": "sshd", "sshd": "sshd"}
# Expected owners of claimed ports by process name. sshd legitimately
# shares port 22 with the WAN-side canary SSH by design (real sshd: LAN/VPN
# addresses only; canary: WAN only); _port_owner_incidents catches the
# dangerous variant of that split.
# Units whose MainPID may hold a claimed port. tuxwall-trap.service (3.6.3) holds the
# honeypot ports the dashboard handed it: without it here every trap port raised
# "Port N/tcp is held by python3" (seen on the first live install).
PORT_EXPECTED_UNITS = ("unbound.service", "kea-dhcp4-server.service", "nginx.service",
                       "opencanary.service", "tuxwall.service", "tuxwall-trap.service",
                       "tuxwall-agent.service", "tuxwall-collector.service")
PORT_EXPECTED_COMMS = frozenset({"unbound", "kea-dhcp4", "kea-ctrl-agent", "nginx",
                                 "twistd", "avahi-daemon", "chronyd", "dbus-daemon",
                                 "sshd"})
_SS_USER_RE = re.compile(r'\("((?:[^"\\]|\\.)*)",pid=(\d+)')
_LIST_SOCKETS_RE = re.compile(
    r"^\s*(\S+)\s+(Stream|Datagram|SequentialPacket)\s+(\S+\.socket)\s*(.*?)\s*$")


def _listen_key_addr(addr):
    """Comparable form of a listen address from ss or list-sockets:
    interface suffixes dropped, ss's dual-stack "*" read as "[::]"."""
    addr = (addr or "").split("%", 1)[0]
    if addr in ("*", ""):
        return "[::]"
    return addr


def _systemd_socket_listeners(text):
    """`systemctl list-sockets --all --no-legend --show-types` ->
    {(proto, addr, port): (socket_unit, comm)} for IP listeners, where comm
    is the process name of the service the socket activates."""
    out = {}
    for line in (text or "").splitlines():
        m = _LIST_SOCKETS_RE.match(line)
        if not m:
            continue
        listen, stype, unit, activates = m.groups()
        addr, _, port_s = listen.rpartition(":")
        if not addr or not port_s.isdigit():
            continue
        service = (activates or "").split()[0].rstrip(",") if activates else ""
        if not service or service == "-":
            service = unit[:-len(".socket")]
        base = service.split("@", 1)[0]
        if base.endswith(".service"):
            base = base[:-len(".service")]
        comm = SOCKET_SERVICE_COMMS.get(base, base)
        proto = "tcp" if stype == "Stream" else "udp"
        out[(proto, _listen_key_addr(addr), int(port_s))] = (unit, comm)
    return out


def _proc_comm(pid):
    try:
        with open("/proc/%d/comm" % pid) as f:
            return f.read().strip()
    except OSError:
        return ""


def _parse_ss_listeners(proto, text, sockets, comm_of=_proc_comm):
    """`ss -tlnp` / `ss -ulnp` output -> [(proto, addr, port, pid, comm,
    socket_unit)]. A socket shared by several processes is attributed to
    the first one that is not systemd; a socket held by systemd (pid 1)
    alone is a socket-activated listener and is attributed to the service
    behind its unit (`sockets`, from _systemd_socket_listeners), with
    socket_unit set. pid 1 without a matching socket unit stays "systemd"
    (a stranger to every check)."""
    out = []
    for line in (text or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        addr, _, port_s = parts[3].rpartition(":")
        if not port_s.isdigit():
            continue
        port = int(port_s)
        users = [(name, int(pid)) for name, pid in _SS_USER_RE.findall(line)]
        pid, comm, unit = 0, "", ""
        real = [u for u in users if u[1] != 1]
        if real:
            name, pid = real[0]
            comm = comm_of(pid) or name
        elif users:
            pid = 1
            sock = sockets.get((proto, _listen_key_addr(addr), port))
            if sock:
                unit, comm = sock
            else:
                comm = comm_of(1) or users[0][0] or "systemd"
        out.append((proto, addr, port, pid, comm, unit))
    return out


def _listener_who(pid, comm, unit):
    if unit:
        return "%s (via %s, systemd socket activation)" % (comm or "a service", unit)
    return "%s (pid %d)" % (comm or "an unknown process", pid)


def _port_owner_incidents(listeners, claimed, expected_pids, expected_comms, wan_ips):
    """Port-ownership incidents from the attributed listeners: a stranger
    on a port a Tuxwall service needs (portowner:<port>/<proto>), and real
    sshd - running or socket-activated - on a wildcard or WAN address
    (sshd:wan). Returns {key: (severity, title, detail)}."""
    out = {}
    holders = {}
    for proto, addr, port, pid, comm, unit in listeners:
        if (port, proto) in claimed and pid:
            holders.setdefault((port, proto), []).append((pid, comm, unit))
    for (port, proto), hl in holders.items():
        strangers = [h for h in hl
                     if h[0] not in expected_pids and h[1] not in expected_comms]
        if not strangers:
            continue
        owner = claimed[(port, proto)]
        expected_here = (len(hl) - len(strangers)) > 0
        spid, scomm, sunit = strangers[0]
        who = _listener_who(spid, scomm, sunit)
        fix = sunit or scomm or "it"
        if expected_here:
            out["portowner:%d/%s" % (port, proto)] = (
                "warning",
                "Port %d/%s is contested by %s" % (port, proto, who),
                "%s needs port %d/%s and is bound on one address, but %s "
                "holds another address on the same port - a partial "
                "conflict that will break one side. Stop or reconfigure "
                "%s, or move the Tuxwall service."
                % (owner, port, proto, who, fix))
        else:
            out["portowner:%d/%s" % (port, proto)] = (
                "critical",
                "Port %d/%s is held by %s" % (port, proto, who),
                "%s needs port %d/%s, but %s is bound there instead - "
                "the core service cannot use it. If %s is software you "
                "installed, stop or reconfigure it, or move the Tuxwall "
                "service." % (owner, port, proto, who, fix))

    # sshd shares port 22 with the canary by design, but only on LAN/VPN
    # addresses - the WAN address must belong to the canary alone. A
    # socket-activated sshd counts as soon as its socket listens there.
    for proto, addr, port, pid, comm, unit in listeners:
        if comm == "sshd" and port == 22 and (
                addr in ("0.0.0.0", "*", "[::]", "") or addr in wan_ips
                or addr.strip("[]") in wan_ips):
            if unit:
                where = ("ListenStream= in %s (systemctl edit %s)" % (unit, unit))
            else:
                where = "ListenAddress in /etc/ssh/sshd_config"
            out["sshd:wan"] = (
                "critical",
                "Real sshd is bound on the WAN address",
                "%s is listening on %s port 22 - the WAN "
                "should only expose the deception layer's fake SSH. "
                "Restrict sshd to the LAN/WireGuard addresses "
                "(%s)." % (_listener_who(pid, comm, unit), addr, where))
            break
    return out


_WAN_WATCH = None            # wan_watch.WanWatch, created on the first check


def _wan_watch_conditions(now, route_dev):
    """wan:route / wan:link (debounced) and wan:unstable (carrier drops)."""
    global _WAN_WATCH
    if _WAN_WATCH is None:
        _WAN_WATCH = _host._ww.WanWatch()
    wan = _wan.configured_wan() or route_dev or ""
    return _WAN_WATCH.step(now, wan, bool(route_dev),
                           _iface_operstate(route_dev) if route_dev else None,
                           _host._ww.read_carrier_down(wan) if wan else None, _host._ww.read_boot_id())


# Checks that raised in the last _incident_conditions() run: their incidents
# are pending (kept as they are), never resolved by the failure (3.4.3).
_INCIDENT_CHECK_ERRORS = set()


# tuxwall.org community ban collector (2026-12-08). Only on the router that
# runs it (the tuxwall.org server): every other install returns nothing here
# and never lists the two alert types (alert_types.COLLECTOR_TYPES).
# collector:down (critical, Push + dashboard): /health unanswered or its DB
# check failed COLLECTOR_DOWN_AFTER checks in a row (a restart takes ~3 s).
# collector:stale (warning, Dashboard only): it answers but accepted no
# report for COLLECTOR_STALE_SECONDS.
COLLECTOR_PATHS = ("/opt/tuxwall-collector/tuxwall-collector.py",
                   "/etc/systemd/system/tuxwall-collector.service")
COLLECTOR_HEALTH_URL = "http://127.0.0.1:8009/health"
COLLECTOR_DOWN_AFTER = 4
COLLECTOR_STALE_SECONDS = 6 * 3600
_COLLECTOR_WATCH = {"fails": 0, "detail": ""}


def _collector_local():
    return any(os.path.exists(p) for p in COLLECTOR_PATHS)


def _collector_health():
    """-> (health dict or None, error text)."""
    try:
        with urllib.request.urlopen(COLLECTOR_HEALTH_URL, timeout=4) as resp:
            return json.loads(resp.read(65536).decode("utf-8", "replace")), ""
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read(65536).decode("utf-8", "replace")), "HTTP %d" % exc.code
        except Exception:
            return None, "HTTP %d" % exc.code
    except Exception as exc:
        return None, str(exc)[:160]


def _collector_conditions(now=None):
    """[(key, severity, title, detail)] for the incident monitor."""
    if not _collector_local():
        _COLLECTOR_WATCH.update(fails=0, detail="")
        return []
    data, err = _collector_health()
    if not isinstance(data, dict) or data.get("status") == "error" or not data.get("db_ok"):
        _COLLECTOR_WATCH["fails"] += 1
        _COLLECTOR_WATCH["detail"] = ("its database check failed" if isinstance(data, dict)
                                      else "no answer from %s (%s)" % (COLLECTOR_HEALTH_URL, err or "?"))
        if _COLLECTOR_WATCH["fails"] >= COLLECTOR_DOWN_AFTER:
            return [("collector:down", "critical", "Community ban collector is down",
                     "tuxwall-collector: %s, %d checks in a row. Reports from installs are refused "
                     "and the public ban list is not served. Check: systemctl status tuxwall-collector; "
                     "journalctl -u tuxwall-collector." % (_COLLECTOR_WATCH["detail"], _COLLECTOR_WATCH["fails"]))]
        return []
    _COLLECTOR_WATCH.update(fails=0, detail="")
    age = data.get("last_ingest_age_s")
    if age is None or (isinstance(age, (int, float)) and age > COLLECTOR_STALE_SECONDS):
        when = "never" if age is None else "%.1f h ago" % (age / 3600.0)
        return [("collector:stale", "warning", "Community ban collector: no new reports",
                 "The collector runs, but the last report it accepted was %s (threshold %d h). Check this "
                 "router's own reporting (Security > Deception > Community), nginx (/report) and "
                 "journalctl -u tuxwall-collector." % (when, COLLECTOR_STALE_SECONDS // 3600))]
    return []


HONEY_DOWN_ALERT = 300          # s not listening although the WAN has an IPv4: a real fault (3.6.0)
HONEY_DOWN_NO_WAN_ALERT = 1800  # s not listening for lack of a WAN IPv4, only while no WAN outage alert is open
WAN_OUTAGE_KEYS = ("wan:route", "wan:link")
_HONEY_DOWN = {"since": None, "cause": None}


def _honeypot_down(now, wan_outage=False):
    """The honeypot:down detail, else None (3.6.0). Enabled but not listening:
    - no WAN IPv4 for it (boot before the lease, an ISP outage): the dashboard shows "Waiting for
      WAN"; a push only after HONEY_DOWN_NO_WAN_ALERT s, and never while a WAN outage alert
      (WAN_OUTAGE_KEYS) is open - that outage is already reported;
    - the WAN has an IPv4 but nothing listens (all binds failed, all traps died): after
      HONEY_DOWN_ALERT s.
    The timer restarts when the cause changes (WAN back, bind fails: 5 min from then)."""
    D = _host._dec
    if not (D._honey_load_conf().get("enabled") and not D.HONEY_STATE["listening"]):
        _HONEY_DOWN.update(since=None, cause=None)
        return None
    cause = "fault" if D._honey_wan_ip() else "no-wan"
    if cause != _HONEY_DOWN["cause"]:
        _HONEY_DOWN.update(since=now, cause=cause)
    held = now - _HONEY_DOWN["since"]
    if cause == "no-wan":
        if wan_outage or held < HONEY_DOWN_NO_WAN_ALERT:
            return None
        return ("Enabled, but the WAN has had no IPv4 address for it for %d min (no WAN outage alert is open); "
                "it starts by itself once the WAN has one." % (held / 60.0))
    if held < HONEY_DOWN_ALERT:
        return None
    # 3.6.3: the trap service (tuxwall-trap) missing is named too (it is a wait, not an error)
    lf = D.HONEY_STATE.get("last_fail") or ""
    return ("Enabled and the WAN has an IPv4 address, but nothing has been listening for %d min: %s"
            % (held / 60.0, D.HONEY_STATE.get("error") or (lf if lf.startswith("trap service") else "")
               or "no trap port bound"))


def _sqm_wan_mismatch():
    """The sqm:wan-mismatch detail when WAN= in sqm.conf (tuxwall-sqm.sh takes it first) names
    another interface than primary_wan(), else None (3.6.0). sqm.conf mirrors the role (the
    installer and Interfaces -> Apply write it); a wan_iface setting can differ. sqm.conf is
    the admin's settings file: reported, never rewritten."""
    pinned = (_host._sqm.load_sqm_conf().get("wan") or "").strip()
    wan = _wan.primary_wan()
    if not pinned or not wan or pinned == wan:
        return None
    return ("Traffic shaping (SQM) is pinned to %s in /etc/tuxwall/sqm.conf, but TuxWall's WAN is %s "
            "(port forwards, NAT, honeypot follow %s). Re-apply Interfaces, or correct WAN= in "
            "sqm.conf; the limits there stay as they are." % (pinned, wan, wan))


def _incident_conditions():
    now = time.time()
    desired = {}
    _INCIDENT_CHECK_ERRORS.clear()

    def add(key, severity, title, detail):
        desired[key] = (severity, title, detail)

    wan, multipath = _wan.active_route()
    if multipath:
        add("wan:multipath", "info", "Multipath default route",
            "The default route has several next-hops: it is managed outside TuxWall. TuxWall uses %s "
            "(the WAN setting or role, else the first next-hop)." % (_wan.primary_wan() or "no interface"))
    try:
        mm = _sqm_wan_mismatch()
        if mm:
            add("sqm:wan-mismatch", "info", "SQM shapes another interface than the WAN", mm)
    except Exception as exc:
        _INCIDENT_CHECK_ERRORS.add("sqm:wan-mismatch")
        print("[incidents] sqm wan check: %r" % (exc,), flush=True)

    if _host._ww is not None:
        # 3.4.1: two failed checks (~30-60 s) before wan:route / wan:link
        # open, plus wan:unstable from the WAN's carrier drops per hour
        try:
            desired.update(_wan_watch_conditions(now, wan))
        except Exception as exc:
            _INCIDENT_CHECK_ERRORS.add("wan:*")
            print("[incidents] wan watch: %r" % (exc,), flush=True)
    elif not wan:
        add("wan:route", "critical", "WAN has no default route",
            "The router has no default route; all internet access is down.")
    elif _iface_operstate(wan) != "up":
        add("wan:link", "critical", "WAN link is down",
            "%s reports %s." % (wan, _iface_operstate(wan)))
    # WAN failover (3.6.4): wan:failover (pushed, its resolve too) replaces the primary's own
    # outage alerts while the backup carries the traffic; the rest is dashboard only (D7)
    if _wfo is not None:
        try:
            fo = _wfo.conditions(now)
            if "wan:failover" in fo or _wfo.suppress_outage(now):
                for k in WAN_OUTAGE_KEYS:
                    desired.pop(k, None)
            desired.update(fo)
        except Exception as exc:
            _INCIDENT_CHECK_ERRORS.add("wan:failover")
            print("[incidents] wan failover: %r" % (exc,), flush=True)
    # after the WAN checks: an open WAN outage alert silences the honeypot's "no WAN IPv4" case
    try:
        hd = _honeypot_down(now, wan_outage=any(k in desired for k in WAN_OUTAGE_KEYS))
        if hd:
            add("honeypot:down", "warning", "Honeypot is not listening", hd)
    except Exception as exc:
        _INCIDENT_CHECK_ERRORS.add("honeypot:down")
        print("[incidents] honeypot check: %r" % (exc,), flush=True)

    conf = _host._net_conf()
    lan_ifaces = conf.get("lan_ifaces") or []
    if not lan_ifaces:
        # derive: every UP non-WAN physical interface (skip VLAN subs,
        # the tarpit handles those separately)
        wan = _wan.primary_wan()
        wans = set(_wan.wan_interfaces()) | ({wan} if wan else set())   # + the backup line (3.6.4)
        try:
            out = subprocess.run(["ip", "-o", "link", "show"],
                                 capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                iface = line.split(":")[1].strip().split("@")[0]
                if iface == "lo" or iface in wans or "." in iface:
                    continue
                # virtual interfaces (wireguard tunnels, ifb shaping
                # devices) are never a "LAN link" to monitor; they flap
                # by design. Only physical interfaces with a carrier.
                if iface.startswith(("wg", "ifb", "tun", "tap", "veth", "br-")):
                    continue
                if "UP" in line and "LOWER_UP" in line:
                    lan_ifaces.append(iface)
        except Exception:
            pass
    for name in lan_ifaces[:4]:  # cap at 4 to bound the check cost
        label = "LAN"
        state = _iface_operstate(name)
        if state == "missing":
            add("lan:%s" % name, "critical", "%s interface is missing" % label,
                "%s does not exist." % name)
        elif state != "up":
            add("lan:%s" % name, "warning", "%s link is down" % label,
                "%s reports %s." % (name, state))

    try:
        persist = _host._load_vlan_persist()
        for iface, meta in persist.items():
            if iface.startswith("__"):
                continue
            state = _iface_operstate(iface)
            label = (meta or {}).get("label") or iface
            if state == "missing":
                add("vlan:%s" % iface, "warning", "VLAN %s is missing" % label,
                    "%s does not exist." % iface)
            elif state != "up":
                add("vlan:%s" % iface, "warning", "VLAN %s link is down" % label,
                    "%s reports %s." % (iface, state))
    except Exception:
        pass

    services = _host._cs.incident_units() if _host._cs is not None else (
        ("unbound.service", "Unbound DNS", "critical"),
        ("kea-dhcp4-server.service", "Kea DHCP", "critical"),
        ("crowdsec.service", "CrowdSec", "warning"),
        ("suricata.service", "Suricata IDS", "warning"),
        ("crowdsec-firewall-bouncer.service", "CrowdSec firewall bouncer", "warning"),
    )
    for unit, label, severity in services:
        try:
            proc = subprocess.run(["systemctl", "is-active", "--quiet", unit],
                                  capture_output=True, timeout=5)
            if proc.returncode != 0:
                add("service:%s" % unit, severity, "%s is not running" % label,
                    "%s is not active. Check the service on System ▸ Maintenance." % unit)
        except Exception:
            pass

    # 2026-11-10: an in-place edit (sed -i) on eve.json rotates the file
    # out from under suricata - the engine keeps writing to the orphaned
    # inode while the dashboard and the tripwire watch a frozen file. This
    # box ran blind for 37 hours before anyone noticed. Detect it by
    # comparison: suricata writes every alert to BOTH fast.log and
    # eve.json, so fresh-fast.log + stale-eve.json means the eve output
    # is orphaned (never edit or rotate eve.json in place). A quiet
    # network makes both stale and correctly raises nothing.
    try:
        proc = subprocess.run(["systemctl", "is-active", "--quiet", "suricata"],
                              capture_output=True, timeout=5)
        if proc.returncode == 0:
            eve_age = time.time() - os.path.getmtime(_host._ids.SURICATA_EVE_LOG)
            fast_age = time.time() - os.path.getmtime("/var/log/suricata/fast.log")
            if fast_age < 600 and eve_age > fast_age + 300:
                add("ids:eve-stale", "critical", "IDS is blind: eve.json is frozen",
                    "Suricata is running and alerting (fast.log is fresh) but "
                    "/var/log/suricata/eve.json has not been written in %d "
                    "minutes - the engine is writing to an orphaned file, so "
                    "the dashboard and the tripwire see nothing. Restart "
                    "suricata, and never edit eve.json in place."
                    % int(eve_age / 60))
    except Exception:
        pass

    # Tripwire engine + watcher heartbeats (only when it is armed or a trip
    # is in force: a disabled tripwire runs no watchers by design).
    try:
        tw_conf = _host._tw._tripwire_read(_host._tw.TRIPWIRE_CONF, {})
        tw_st = _host._tw._tripwire_read(_host._tw.TRIPWIRE_STATE, {})
        tw_mode = str(tw_conf.get("mode") or "disabled")
        tw_tripped = bool(tw_st.get("tripped"))
        if tw_mode != "disabled" or tw_tripped:
            twh = _host._tw.tripwire_health(tw_mode, tw_tripped)
            if not twh["healthy"]:
                add("tripwire:engine", "critical" if tw_tripped else "warning",
                    "Tripwire is not watching",
                    "Mode %s: %s. Trip-class events may be missed%s. Check "
                    "Security > Tripwire and `systemctl status tuxwall-tripwire`."
                    % (tw_mode, "; ".join(twh["problems"]),
                       " and the lockdown is not being re-enforced" if tw_tripped
                       and twh["active"] != "active" else ""))
    except Exception:
        pass

    try:
        usage = shutil.disk_usage("/")
        pct = usage.used * 100.0 / usage.total if usage.total else 0
        if pct >= 92:
            add("disk:root", "critical", "Root filesystem is almost full",
                "%.1f%% used (%s free)." % (pct, _incident_bytes(usage.free)))
        elif pct >= 88:
            add("disk:root", "warning", "Root filesystem is filling up",
                "%.1f%% used (%s free)." % (pct, _incident_bytes(usage.free)))
    except Exception:
        pass

    try:
        mem_total = mem_avail = 0
        with open("/proc/meminfo") as f:
            for line in f:
                parts = line.split()
                if parts and parts[0] == "MemTotal:":
                    mem_total = int(parts[1]) * 1024
                elif parts and parts[0] == "MemAvailable:":
                    mem_avail = int(parts[1]) * 1024
        if mem_total:
            pct = (mem_total - mem_avail) * 100.0 / mem_total
            if pct >= 97:
                add("memory:root", "critical", "Memory is critically low",
                    "%.1f%% used; the router is at risk of OOM." % pct)
            elif pct >= 92:
                add("memory:root", "warning", "Memory usage is high",
                    "%.1f%% used." % pct)
    except Exception:
        pass

    # Functional firewall check: the ufw systemd unit reports
    # "active/finished" even when its ruleset failed to load (observed
    # 2026-11-09: a failed boot left INPUT/FORWARD policy ACCEPT - the
    # box failing OPEN - for 7 minutes with the unit green, and a failed
    # reload can do the same live). Trust the packet filter's actual
    # state, not the unit file. A tripwire lockdown never changes chain
    # policies, so this cannot false-positive during containment.
    try:
        for ipt, fam in (("iptables", "IPv4"), ("ip6tables", "IPv6")):
            state = []
            enforcing = True
            for chain in ("INPUT", "FORWARD"):
                # iptables -S takes ONE chain; first line is "-P <chain> <pol>"
                out = subprocess.run([ipt, "-S", chain],
                                     capture_output=True, text=True, timeout=5).stdout
                first = out.splitlines()[0].split() if out.splitlines() else []
                pol = first[2] if len(first) >= 3 and first[0] == "-P" else "unknown"
                state.append("%s=%s" % (chain, pol))
                if pol != "DROP":
                    enforcing = False
            if not enforcing:
                add("fw:function-%s" % fam.lower(), "critical",
                    "Firewall is NOT enforcing (%s)" % fam,
                    "INPUT/FORWARD are not DROP (%s) - the packet filter is "
                    "failing OPEN. Usually a broken /etc/ufw/before.rules; "
                    "validate with: tuxwall-fw-reload (tests before applying)."
                    % ", ".join(state))
    except Exception:
        pass

    # Unbound functional probe: the service can be 'active' while
    # SERVFAILing everything (observed after a long WAN blackout - the
    # daemon never recovered its upstream state and liveness checks
    # missed it for hours). Compare a query THROUGH unbound with one
    # DIRECT to an upstream: fire only when the WAN path works but the
    # local resolver does not - during an intentional WAN containment
    # (tripwire) the direct query fails too and this stays silent.
    try:
        local = subprocess.run(
            ["dig", "+time=2", "+tries=1", "+short", "@127.0.0.1", "cloudflare.com"],
            capture_output=True, text=True, timeout=5)
        if not (local.stdout or "").strip():
            direct = subprocess.run(
                ["dig", "+time=2", "+tries=1", "+short", "@1.1.1.1", "cloudflare.com"],
                capture_output=True, text=True, timeout=5)
            if (direct.stdout or "").strip():
                add("service:unbound-function", "critical",
                    "Unbound is running but not resolving",
                    "The DNS service answers but returns no results while the "
                    "WAN path is working - queries from every LAN client are "
                    "failing. Restart it: sudo systemctl restart unbound")
    except Exception:
        pass

    try:
        for zone in sorted(os.listdir("/sys/class/thermal")):
            if not zone.startswith("thermal_zone"):
                continue
            base = "/sys/class/thermal/" + zone
            with open(base + "/type") as f:
                kind = f.read().strip()
            if kind not in ("x86_pkg_temp", "acpitz"):
                continue
            with open(base + "/temp") as f:
                temp = float(f.read().strip()) / 1000.0
            if temp >= 92:
                add("temp:cpu", "critical", "CPU temperature is critical",
                    "%s reports %.0f°C." % (kind, temp))
            elif temp >= 85:
                add("temp:cpu", "warning", "CPU temperature is high",
                    "%s reports %.0f°C." % (kind, temp))
            break
    except Exception:
        pass

    # --- Port ownership conflicts ------------------------------------------
    # Every port Tuxwall depends on - DNS, DHCP, the web vhosts, the
    # dashboard API, the agent, the deception layer - is claimed by a
    # known service. Any OTHER process sitting on a claimed port (dnsmasq
    # stealing 53/67 from unbound/kea, a stray daemon squatting on a
    # dashboard port, unforeseen software reserving a core port) means a
    # core service failed to bind or is about to. Detected with process
    # attribution every cycle.
    deception_ports = {}
    try:
        conf_ports = []
        try:
            conf_ports = [int(p) for p in (_host._dec._honey_load_conf().get("ports") or [])]
        except Exception:
            pass
        with _host._dec.HONEY_APPLY_LOCK:
            live_ports = [int(p) for p in (_host._dec.HONEY_STATE.get("ports") or [])]
        for p in set(conf_ports) | set(live_ports):
            deception_ports[int(p)] = "the deception layer (tarpit)"
        for p in set(_host._dec.CANARY_PORTS) | {cp for cp, _ in _host._dec._canary_conf_ports()}:
            deception_ports.setdefault(int(p), "the deception layer (canary)")
    except Exception:
        pass

    # claimed[(port, proto)] = the service that needs it
    claimed = {}
    for p, owner in deception_ports.items():
        claimed[(p, "tcp")] = owner
        claimed[(p, "udp")] = owner
    claimed[(53, "tcp")] = "Unbound DNS"
    claimed[(53, "udp")] = "Unbound DNS"
    claimed[(67, "udp")] = "Kea DHCP"
    claimed[(8008, "tcp")] = "the Tuxwall dashboard API"
    claimed[(4096, "tcp")] = "the Tuxwall AI agent"
    try:
        nproc = subprocess.run(["nginx", "-T"], capture_output=True,
                               text=True, timeout=10)
        for m in re.finditer(r"^\s*listen\s+(?:\[?[^\]\s]*\]?:)?(\d+)\s*;",
                             nproc.stdout, re.M):
            claimed.setdefault((int(m.group(1)), "tcp"), "nginx")
    except Exception:
        pass

    # expected owners: MainPIDs of the core units + well-known service names
    expected_pids = set()
    for unit in PORT_EXPECTED_UNITS:
        try:
            proc = subprocess.run(
                ["systemctl", "show", unit, "--property=MainPID", "--value"],
                capture_output=True, text=True, timeout=5)
            pid = int((proc.stdout or "0").strip() or 0)
            if pid > 0:
                expected_pids.add(pid)
        except Exception:
            pass
    expected_comms = PORT_EXPECTED_COMMS

    # one ss pass with process attribution, shared by every check below
    listeners = []            # (proto, addr, port, pid, comm, socket_unit)
    try:
        sockets = _systemd_socket_listeners(subprocess.run(
            ["systemctl", "list-sockets", "--all", "--no-legend", "--show-types"],
            capture_output=True, text=True, timeout=10).stdout)
    except Exception:
        sockets = {}
    try:
        for proto, sscmd in (("tcp", ["ss", "-tlnp"]), ("udp", ["ss", "-ulnp"])):
            proc = subprocess.run(sscmd, capture_output=True, text=True,
                                  timeout=10)
            listeners.extend(_parse_ss_listeners(proto, proc.stdout, sockets))
    except Exception:
        pass

    # Conflict 1 (a stranger holds a port a Tuxwall service depends on) and
    # the sshd/canary split on port 22
    try:
        wan_ips = {ip for ip in (_host._dec._honey_wan_ip(),
                                 (_host._dec.HONEY_STATE.get("wan_ip6") or None)) if ip}
        desired.update(_port_owner_incidents(listeners, claimed, expected_pids,
                                             expected_comms, wan_ips))
    except Exception:
        pass

    # Conflict 2: a user configuration points at a deception-layer port -
    # the honeypot owns the listener (or the forward DNATs past it), so the
    # user's service is silently dead or the canary is bypassed.
    try:
        conf_claims = []
        for r in (_host._load_pf() or []):
            try:
                conf_claims.append((int(r["ext_port"]),
                                    "port-forward to %s" % (r.get("int_ip") or "?")))
            except (KeyError, TypeError, ValueError):
                pass
        proc = subprocess.run(["ufw", "status"], capture_output=True,
                              text=True, timeout=10)
        wan_if = _wan.primary_wan()
        for line in proc.stdout.splitlines():
            m = re.match(r"^(\d+)/(tcp|udp)(?: on (\S+))?\s+ALLOW IN\s", line)
            if not m:
                continue
            if wan_if and m.group(3) and m.group(3) != wan_if:
                continue          # not WAN-facing
            if "tuxwall" in line.lower() or "canary" in line.lower():
                continue          # the deception layer's own managed rules
            try:
                port = int(m.group(1))
            except ValueError:
                continue
            if port in deception_ports:
                conf_claims.append((port, "WAN firewall allow rule"))
        seen = set()
        for port, what in conf_claims:
            if port in deception_ports and port not in seen:
                seen.add(port)
                add("portconflict:%d" % port, "warning",
                    "Port %d conflicts with the deception layer" % port,
                    "%s also uses port %d (%s): traffic there goes to the "
                    "honeypot, not your service. Move the service to another "
                    "port, or adjust the deception ports under Security."
                    % (what, port, deception_ports[port]))
    except Exception:
        pass

    # --- Unexpected WAN-reachable listeners --------------------------------
    # Anything listening on 0.0.0.0/[::] (TCP: a deliberate act) or bound
    # to the WAN address itself that is not an expected service is one
    # fat-fingered firewall rule away from internet exposure. Expected:
    # public web (80/443), DHCP (67), mDNS reflector (5353), WireGuard
    # (51820) and the deception layer.
    try:
        approved = {80, 443, 67, 5353, 51820} | set(deception_ports)
        wan_ips = {ip for ip in (_host._dec._honey_wan_ip(),
                                 (_host._dec.HONEY_STATE.get("wan_ip6") or None)) if ip}
        flagged = {}
        for proto, addr, port, pid, comm, _unit in listeners:
            if port in approved or addr.startswith("127.") or addr.startswith("[::1]"):
                continue
            if (proto == "tcp" and addr in ("0.0.0.0", "*", "[::]", "")) \
                    or addr in wan_ips:
                flagged.setdefault((port, proto), comm or "a service")
        for (port, proto), who in sorted(flagged.items()):
            add("listener:%d/%s" % (port, proto), "warning",
                "Unexpected service on port %d (%s)" % (port, proto),
                "%s is bound on every interface - including the WAN - on "
                "port %d/%s. If that is intentional, allow or forward it "
                "deliberately; otherwise stop the service or rebind it to "
                "the LAN address." % (who, port, proto))
    except Exception:
        pass

    # --- AIDE integrity check freshness -------------------------------------
    # The nightly AIDE run is the file-integrity tripwire; a silently
    # stopped timer means nobody is watching the filesystem.
    try:
        st = os.stat("/var/log/aide/aide.log")
        age_h = (now - st.st_mtime) / 3600.0
        if age_h > 30:
            add("aide:stale", "warning", "AIDE integrity check is stale",
                "Last AIDE run was %.0f hours ago (expected daily). Check: "
                "systemctl status dailyaidecheck.timer" % age_h)
    except FileNotFoundError:
        pass                       # AIDE not installed on this box
    except Exception:
        pass

    # --- System backup freshness ---------------------------------------------
    try:
        backups = glob.glob("/var/lib/tuxwall/backups/system/system-backup-*.tar.gz")
        latest = max((os.path.getmtime(b) for b in backups), default=0)
        if not latest:
            add("backup:never", "warning", "No system backup has been created",
                "A gateway without a config backup turns every mistake into "
                "a rebuild. Create one under System > Backups.")
        else:
            stale_days = _host._bk.load_settings()["stale_days"] if _host._bk is not None else 8
            if now - latest > stale_days * 86400:
                add("backup:stale", "warning", "System backup is stale",
                    "Last system backup is %.0f days old (threshold: %d days, set under System > "
                    "Backups)." % ((now - latest) / 86400, stale_days))
    except Exception:
        pass
    # A failed run (persisted in backups/state.json) stays an incident until
    # the next successful backup; an interrupted run counts as failed.
    try:
        if _host._bk is not None:
            _host._bk.reconcile_interrupted()
            failed = _host._bk.failure_incident()
            if failed:
                add("backup:failed", "warning", failed[0], failed[1])
            usb_failed = _host._bk.usb_failure_incident()
            if usb_failed:
                add("backup:usb-failed", "warning", usb_failed[0], usb_failed[1])
    except Exception:
        pass

    # --- Duplicate NAT masquerade rules ---------------------------------------
    # Hand-added NAT stanzas in /etc/ufw/before.rules survive as APPENDED
    # copies on every ufw reload (observed in the field). tuxwall-nat owns
    # the masquerade; duplicates are dead weight that grows over time.
    try:
        wan_if = _wan.primary_wan()
        if wan_if:
            proc = subprocess.run(["iptables-save", "-t", "nat"],
                                  capture_output=True, text=True, timeout=10)
            n = proc.stdout.count(
                "-A POSTROUTING -o %s -j MASQUERADE" % wan_if)
            if n > 1:
                add("nat:duplicates", "warning",
                    "Duplicate NAT masquerade rules (%d)" % n,
                    "Only one LAN->WAN masquerade is needed; %d copies exist. "
                    "A legacy *nat stanza in /etc/ufw/before.rules is being "
                    "re-appended on every ufw reload - remove it (the "
                    "tuxwall-nat service owns NAT)." % n)
    except Exception:
        pass

    # --- Honeypot libraries with known vulnerabilities (weekly OSV check) ----
    try:
        desired.update(_host._dec._canary_libs_conditions())
    except Exception as exc:
        print("[incidents] canary libraries: %r" % (exc,), flush=True)

    # --- Dynamic DNS (3.5.3): an entry that failed several runs in a row ----
    try:
        if _host._ddns is not None:
            for eid, title, detail in _host._ddns.incident_conditions():
                add("ddns:failed:%s" % eid, "warning", title, detail)
    except Exception as exc:
        _INCIDENT_CHECK_ERRORS.add("ddns:*")
        print("[incidents] ddns: %r" % (exc,), flush=True)

    # --- Automatic community bans: removals held (3.5.3, audit F5) ---------
    try:
        auto = _host._com._load_community_auto()
        if auto.get("enabled") and auto.get("removal_held"):
            add("community:removal-held", "warning", "Community ban removals held",
                "Automatic community bans did not lift delisted IPs: %s. New bans continue; "
                "removals resume when the list looks normal again (Security > Deception > Community)."
                % auto["removal_held"])
    except Exception as exc:
        _INCIDENT_CHECK_ERRORS.add("community:*")
        print("[incidents] community auto: %r" % (exc,), flush=True)

    # --- tuxwall.org community ban collector (only where it is installed) ---
    try:
        for key, severity, title, detail in _collector_conditions(now):
            add(key, severity, title, detail)
    except Exception as exc:
        _INCIDENT_CHECK_ERRORS.add("collector:*")
        print("[incidents] collector: %r" % (exc,), flush=True)

    # --- Plugin incidents (WiFi APs, certificates, ...; "plugin blocked") ----
    # Restored in 3.4.1 (dropped in 3.2.7): the checks run in the background,
    # so this never waits for a plugin.
    try:
        desired.update(_host._ph._plugin_incident_conditions())
    except Exception as exc:
        _INCIDENT_CHECK_ERRORS.add("plugin:*")
        print("[incidents] plugins: %r" % (exc,), flush=True)

    # --- Repeat-offender auto-ban (3.6.0): one alert per ban, open 24 h ---
    try:
        desired.update(_host._ab.get_autoban().conditions(now))
    except Exception as exc:
        _INCIDENT_CHECK_ERRORS.add("autoban:*")
        print("[incidents] autoban: %r" % (exc,), flush=True)

    # --- Functional service health (Kea sockets, Unbound answers, nginx) ---
    try:
        desired.update(_svc_health_conditions())
    except Exception as exc:
        _INCIDENT_CHECK_ERRORS.add("health:*")
        print("[incidents] service health: %r" % (exc,), flush=True)

    return desired


# Kea / Unbound / nginx checked by what they do, not by systemd's view
# (svc_health.py): once per minute from the incident monitor, ignored for
# 120 s after boot or a (re)start, an incident after two failed runs in a
# row, resolved (with the [RESOLVED] push) on the first healthy run. The
# web server problem is push-only (System > Alerts, default on).
_SVC_HEALTH = None           # svc_health.Monitor, created on the first check
_SVC_HEALTH_LOCK = threading.Lock()


def _svc_health_conditions():
    global _SVC_HEALTH
    if _host._svch is None:
        return {}
    web = bool(_load_alert_config().get("notify_web_down", True))
    with _SVC_HEALTH_LOCK:
        if _SVC_HEALTH is None:
            _SVC_HEALTH = _host._svch.Monitor()
        active = _SVC_HEALTH.step(_host._svch.Env(), web_push=web)
    return {key: p.incident() for key, p in active.items()}


def svc_health_status():
    """Last run of the service health checks (rows per interface/address)."""
    if _SVC_HEALTH is None:
        return {"ok": False, "error": "svc_health module unavailable" if _host._svch is None else "not checked yet"}
    with _SVC_HEALTH_LOCK:
        return dict(_SVC_HEALTH.status(), ok=True)


def _svc_health_problems():
    """Active Kea/Unbound health problems for the integration summary."""
    if _SVC_HEALTH is None:
        return []
    with _SVC_HEALTH_LOCK:
        active = dict(_SVC_HEALTH.active)
    return [{"key": k, "unit": p.unit, "severity": p.severity, "title": p.title}
            for k, p in sorted(active.items()) if not p.push_only]


def _incident_pending():
    """Incident keys ("prefix*" = every key under it) whose checks cannot
    tell yet: after an API restart / reload the service health checks and
    the WAN watch need two runs (and the service grace) before they report
    a problem, the restart-loop check needs a baseline, and a check that
    raised knows nothing. Their open incidents stay open - no [RESOLVED]
    push now and a new push ~2 min later - and nothing new opens; they
    resolve only on a real healthy result (3.4.3). Plugin incidents are
    kept by _plugin_incident_conditions until the plugin's first answer."""
    out = set(_INCIDENT_CHECK_ERRORS)
    for mon in (_SVC_HEALTH, _WAN_WATCH):
        try:
            out.update(str(k) for k in (getattr(mon, "pending", None) or ()))
        except Exception:
            pass
    return out


def _incident_is_pending(key, pending):
    if not pending:
        return False
    if key in pending:
        return True
    return any(p.endswith("*") and key.startswith(p[:-1]) for p in pending)


def _reconcile_incidents(desired, pending=None):
    now = time.time()
    opened, resolved = [], []
    mode_of = _alert_mode_fn()
    modes = {}
    for key in list(desired):
        modes[key] = mode_of(key)
        if modes[key] == "off":           # alert type switched off: never opened
            desired.pop(key)
    with _INCIDENT_LOCK:
        items = _load_incidents()
        active = {i.get("key"): i for i in items if i.get("status") == "active"}
        changed = False
        for key, cond in desired.items():
            # (severity, title, detail[, extras]): extras {"steps": [...],
            # "push_only": bool} from the service health checks
            severity, title, detail = cond[:3]
            extras = cond[3] if len(cond) > 3 and isinstance(cond[3], dict) else {}
            steps = [str(x) for x in (extras.get("steps") or [])][:4]
            push_only = bool(extras.get("push_only"))
            inc = active.get(key)
            if inc:
                if (inc.get("severity") != severity or inc.get("title") != title
                        or inc.get("detail") != detail or (inc.get("steps") or []) != steps
                        or now - inc.get("last_seen", 0) > 300):
                    inc["severity"] = severity
                    inc["title"] = title
                    inc["detail"] = detail
                    if steps:
                        inc["steps"] = steps
                    else:
                        inc.pop("steps", None)
                    inc["last_seen"] = now
                    changed = True
            else:
                inc = {
                    "id": uuid4().hex[:12],
                    "key": key,
                    "severity": severity,
                    "title": title,
                    "detail": detail,
                    "status": "active",
                    "first_seen": now,
                    "last_seen": now,
                    "acknowledged": False,
                }
                if steps:
                    inc["steps"] = steps
                if push_only:
                    inc["push_only"] = True
                items.insert(0, inc)
                opened.append(dict(inc))
                changed = True
        for key, inc in active.items():
            if key not in desired:
                if _incident_is_pending(key, pending) and mode_of(key) != "off":
                    continue          # its check cannot tell yet: keep it open, no push
                inc["status"] = "resolved"
                inc["resolved_at"] = now
                inc["last_seen"] = now
                resolved.append(dict(inc))
                changed = True
        if changed:
            _incident_write_json(INCIDENTS_FILE, {"items": _trim_incidents(items)})
        active_now = {i.get("key"): i.get("id") for i in items if i.get("status") == "active"}
    silenced = _alert_silence_pass(now, active_now, [(i, "opened") for i in opened] +
                                   [(i, "resolved") for i in resolved])
    for inc in opened:
        _notify_async(inc, "opened", gate=_alert_gate(inc, "opened", modes.get(inc["key"], "push"))
                      or ("silenced" if (inc["id"], "opened") in silenced else ""))
    for inc in resolved:
        _notify_async(inc, "resolved", gate=_alert_gate(inc, "resolved", mode_of(inc.get("key")))
                      or ("silenced" if (inc.get("id"), "resolved") in silenced else ""))
    return opened, resolved


def run_incident_check():
    desired = _incident_conditions()
    return _reconcile_incidents(desired, _incident_pending())


class IncidentMonitor(threading.Thread):
    def __init__(self):
        super().__init__(name="incident-monitor", daemon=True)
        self.running = True

    def run(self):
        time.sleep(4)
        while self.running:
            try:
                run_incident_check()
            except Exception as exc:
                print("[incidents] check failed: %s" % exc, flush=True)
            time.sleep(INCIDENT_CHECK_INTERVAL)


_INCIDENT_MONITOR = None
_INCIDENT_MONITOR_LOCK = threading.Lock()


def start_incident_monitor():
    global _INCIDENT_MONITOR
    with _INCIDENT_MONITOR_LOCK:
        if _INCIDENT_MONITOR is None:
            _INCIDENT_MONITOR = IncidentMonitor()
            _INCIDENT_MONITOR.start()
        return _INCIDENT_MONITOR
