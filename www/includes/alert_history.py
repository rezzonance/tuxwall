#!/usr/bin/env python3
"""Alert history for System > Alerts (3.4.2).

The incident store (/etc/tuxwall/incidents.json, at most INCIDENT_MAX items
in api_server.py: every active one plus the newest resolved ones) is the
history. This module turns it into the page's rows:

  source      derived from the incident key prefix: plugin:<id>:* -> the
              plugin, health:* / service:* -> service health, wan:* / ddns:* -> WAN,
              canary:* -> honeypot, device:* / devices:* -> device
              monitoring, anything else (disk, memory, firewall, IDS,
              backups, tripwire, ...) -> core.
  occurrences how often the same check (key) opened an incident within the
              kept history.
  push        what happened to the notification of each transition
              (opened / resolved): sent, partial, failed, disabled (external
              notifications off), below_threshold (under the minimum
              severity), resolved_off ("notify when resolved" off),
              no_channel (no ntfy/webhook URL), rate_limited (device alerts
              over the hourly cap); 3.4.3: dashboard_only (its alert type is
              "Dashboard only"), type_off (resolved because its type was
              switched off), silenced (the alert was silenced). Recorded in a bounded push log
              (LOG_MAX entries, /var/lib/tuxwall/alert-log.json) by the
              notify path; incidents older than the log show no push state.

Device alerts (new device, device flagged, quarantine) are push-only events,
not incidents: their push log entries are shown as "notice" rows with source
device monitoring - to admins only (they name devices and findings, which
viewers do not see elsewhere either).

Channel names only: never a URL, topic or error text from the channels.
Pure stdlib; tools/alert_history_check.py runs it on fixtures.
"""

import json
import os
import tempfile

LOG_FILE = "/var/lib/tuxwall/alert-log.json"
LOG_MAX = 500
PAGE_DEFAULT = 50
PAGE_MAX = 200
SEVERITIES = ("critical", "warning", "info")
STATUSES = ("open", "resolved", "notice")
CHANNELS = ("ntfy", "webhook")
SEVERITY_RANK = {"info": 1, "warning": 2, "critical": 3}
TEXT_MAX = 2000

SOURCE_LABELS = {
    "core": "Core",
    "services": "Service health",
    "wan": "WAN",
    "honeypot": "Honeypot",
    "devices": "Device monitoring",
}
_PREFIX_SOURCE = (
    ("health:", "services"),
    ("service:", "services"),
    ("wan:", "wan"),
    ("ddns:", "wan"),
    ("canary:", "honeypot"),
    ("device:", "devices"),
    ("devices:", "devices"),
)
PUSH_LABELS = {
    "sent": "Push sent",
    "partial": "Push partly sent",
    "failed": "Push failed",
    "disabled": "Notifications off",
    "below_threshold": "Below the alert severity",
    "resolved_off": "Resolved pushes off",
    "no_channel": "No channel set up",
    "rate_limited": "Held back (rate limit)",
    "dashboard_only": "Dashboard only",       # 3.4.3 alert type modes / silence
    "type_off": "Alert type off",
    "silenced": "Silenced",
}


def source_of(key):
    """Incident key -> (source id, label)."""
    key = str(key or "")
    if key.startswith("plugin:"):
        pid = key.split(":", 2)[1] or "unknown"
        return "plugin:" + pid, "Plugin: " + pid
    for prefix, src in _PREFIX_SOURCE:
        if key.startswith(prefix):
            return src, SOURCE_LABELS[src]
    return "core", SOURCE_LABELS["core"]


def push_outcome(cfg, incident, transition, errors=None, force=False):
    """The gate decision of api_server._dispatch_alert (same order) plus the
    channel result. errors: its "<channel>: <error>" strings."""
    cfg = cfg if isinstance(cfg, dict) else {}
    if not cfg.get("enabled"):
        return "disabled", [], []
    rank = SEVERITY_RANK.get((incident or {}).get("severity", "info"), 1)
    if not force and rank < SEVERITY_RANK.get(cfg.get("min_severity", "warning"), 2):
        return "below_threshold", [], []
    if transition == "resolved" and not cfg.get("notify_resolved", True):
        return "resolved_off", [], []
    channels = [c for c in CHANNELS if cfg.get(c + "_url")]
    if not channels:
        return "no_channel", [], []
    failed = sorted({str(e).split(":", 1)[0].strip() for e in errors or []} & set(channels))
    if not failed:
        return "sent", channels, []
    return ("partial" if len(failed) < len(channels) else "failed"), channels, failed


def push_entry(incident, transition, result, channels=(), failed=(), at=0.0):
    """One push log record. Device alerts (no incident record) keep their
    text so the page can show them."""
    inc = incident if isinstance(incident, dict) else {}
    e = {"at": round(float(at or 0), 3), "id": str(inc.get("id") or "")[:64],
         "key": str(inc.get("key") or "")[:200], "transition": str(transition or "")[:16],
         "result": result if result in PUSH_LABELS else "failed",
         "channels": [c for c in channels if c in CHANNELS], "failed": [c for c in failed if c in CHANNELS]}
    if transition == "device":
        e["severity"] = inc.get("severity") if inc.get("severity") in SEVERITIES else "info"
        e["title"] = str(inc.get("title") or "")[:300]
        e["detail"] = str(inc.get("detail") or "")[:TEXT_MAX]
    return e


def load_log(path=None):
    path = path or LOG_FILE
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    items = data.get("items") if isinstance(data, dict) else None
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def append_log(entry, path=None, limit=None):
    """Append one record (oldest dropped beyond limit); 0600, atomic.
    The caller serialises writers."""
    path = path or LOG_FILE
    limit = limit or LOG_MAX
    items = load_log(path)
    items.append(entry)
    items = items[-limit:]
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".alert-log.", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"items": items}, f, separators=(",", ":"))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return len(items)


def _num(v):
    try:
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _push_view(rec):
    if not rec:
        return None
    return {"result": rec.get("result"), "label": PUSH_LABELS.get(rec.get("result"), rec.get("result")),
            "at": rec.get("at"), "channels": rec.get("channels") or [], "failed": rec.get("failed") or []}


def rows(incidents, log, admin=False, now=0.0):
    """All rows (unfiltered): incidents plus, for admins, device alert pushes."""
    pushes = {}
    for e in log or []:
        if e.get("id") and e.get("transition") in ("opened", "resolved"):
            pushes[(e["id"], e["transition"])] = e          # the log is oldest first: the last one wins
    occ = {}
    for inc in incidents or []:
        if isinstance(inc, dict):
            occ[inc.get("key")] = occ.get(inc.get("key"), 0) + 1
    out = []
    for inc in incidents or []:
        if not isinstance(inc, dict):
            continue
        key = str(inc.get("key") or "")
        src, label = source_of(key)
        active = inc.get("status") == "active"
        opened = _num(inc.get("first_seen")) or 0.0
        resolved = None if active else (_num(inc.get("resolved_at")) or _num(inc.get("last_seen")))
        end = (now or opened) if active else (resolved or opened)
        sev = inc.get("severity") if inc.get("severity") in SEVERITIES else "info"
        steps = inc.get("steps") if isinstance(inc.get("steps"), list) else []
        out.append({
            "id": str(inc.get("id") or ""), "kind": "incident", "key": key,
            "source": src, "source_label": label, "severity": sev,
            "status": "open" if active else "resolved",
            "title": str(inc.get("title") or "Incident"), "detail": str(inc.get("detail") or "")[:TEXT_MAX],
            "steps": [str(s) for s in steps[:6]],
            "opened_at": opened, "resolved_at": resolved, "last_seen": _num(inc.get("last_seen")),
            "duration": max(0, int(end - opened)) if opened else None,
            "occurrences": occ.get(inc.get("key"), 1),
            "acknowledged": bool(inc.get("acknowledged")),
            "acknowledged_at": _num(inc.get("acknowledged_at")),
            "acknowledged_by": str(inc.get("acknowledged_by") or "") if inc.get("acknowledged") else "",
            "push_only": bool(inc.get("push_only")),
            "push": {"opened": _push_view(pushes.get((inc.get("id"), "opened"))),
                     "resolved": _push_view(pushes.get((inc.get("id"), "resolved")))},
        })
    if admin:
        for n, e in enumerate(log or []):
            if e.get("transition") != "device":
                continue
            at = _num(e.get("at")) or 0.0
            out.append({
                "id": "push-%d-%d" % (int(at), n), "kind": "notification", "key": str(e.get("key") or ""),
                "source": "devices", "source_label": SOURCE_LABELS["devices"],
                "severity": e.get("severity") if e.get("severity") in SEVERITIES else "info",
                "status": "notice", "title": str(e.get("title") or "Device alert"),
                "detail": str(e.get("detail") or "")[:TEXT_MAX], "steps": [],
                "opened_at": at, "resolved_at": None, "last_seen": at, "duration": None, "occurrences": 1,
                "acknowledged": False, "acknowledged_at": None, "acknowledged_by": "", "push_only": True,
                "push": {"opened": _push_view(e), "resolved": None},
            })
    return out


def _sort_key(r):
    # open alerts first (newest opened first), then the rest by when they ended
    if r["status"] == "open":
        return (0, -(r["opened_at"] or 0))
    return (1, -((r["resolved_at"] or r["opened_at"]) or 0))


def build(incidents, log, query=None, admin=False, now=0.0):
    """GET /api/incidents/history: filters status (open|resolved|notice|all),
    severity, source, q (text); newest first; offset/limit paging."""
    q = query if isinstance(query, dict) else {}
    every = rows(incidents, log, admin=admin, now=now)
    status = str(q.get("status") or "all").lower()
    severity = str(q.get("severity") or "").lower()
    source = str(q.get("source") or "")
    text = str(q.get("q") or "").strip().lower()[:200]
    try:
        limit = max(1, min(PAGE_MAX, int(q.get("limit") or PAGE_DEFAULT)))
    except (TypeError, ValueError):
        limit = PAGE_DEFAULT
    try:
        offset = max(0, int(q.get("offset") or 0))
    except (TypeError, ValueError):
        offset = 0

    def keep(r):
        if status in STATUSES and r["status"] != status:
            return False
        if severity in SEVERITIES and r["severity"] != severity:
            return False
        if source and r["source"] != source:
            return False
        if text:
            hay = " ".join((r["title"], r["detail"], r["key"], r["source_label"], " ".join(r["steps"]))).lower()
            if text not in hay:
                return False
        return True

    hit = sorted((r for r in every if keep(r)), key=_sort_key)
    sources = {}
    for r in every:
        sources.setdefault(r["source"], r["source_label"])
    counts = {
        "open": sum(1 for r in every if r["status"] == "open"),
        "resolved": sum(1 for r in every if r["status"] == "resolved"),
        "notice": sum(1 for r in every if r["status"] == "notice"),
        "critical_open": sum(1 for r in every if r["status"] == "open" and r["severity"] == "critical"),
        "unacknowledged": sum(1 for r in every if r["status"] == "open" and not r["acknowledged"]),
    }
    return {"ok": True, "items": hit[offset:offset + limit], "total": len(hit), "offset": offset,
            "limit": limit, "counts": counts,
            "sources": [{"id": k, "label": v} for k, v in sorted(sources.items(), key=lambda kv: kv[1].lower())],
            "push_labels": PUSH_LABELS}
