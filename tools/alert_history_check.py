#!/usr/bin/env python3
"""System > Alerts (3.4.2): www/includes/alert_history.py + its api_server wiring.

- source derivation from incident key prefixes (plugin:<id>, service health,
  WAN, honeypot, device monitoring, core);
- push outcome = the gate order of _dispatch_alert (disabled, below the
  minimum severity, resolved pushes off, no channel) + channel result
  (sent / partial / failed), never a URL or error text in the record;
- the push log: bounded, 0600, oldest dropped;
- history rows: occurrences, durations (open = so far), push state joined
  by incident id + transition, device alert pushes as admin-only "notice"
  rows; filters (status, severity, source, text), order (open first, then
  newest ended), paging;
- api_server: _notify_async records the outcome (dispatch stubbed),
  GET /api/incidents/history over HTTP (loopback harness): viewer gets the
  incidents without device rows, admin gets both, no session -> 401.

    python3 tools/alert_history_check.py
"""
import json
import os
import shutil
import stat
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

import alert_history as A  # noqa: E402

PASS = FAIL = 0
NOW = 1_800_000_000.0


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def t_sources():
    cases = {
        "plugin:openwrt:flapping-client:02:00:00:00:00:01": ("plugin:openwrt", "Plugin: openwrt"),
        "plugin:unifi:integrity": ("plugin:unifi", "Plugin: unifi"),
        "plugin::x": ("plugin:unknown", "Plugin: unknown"),
        "health:dhcp:lan0": ("services", "Service health"),
        "health:ssh:lan": ("services", "Service health"),
        "service:unbound.service": ("services", "Service health"),
        "wan:route": ("wan", "WAN"), "wan:unstable": ("wan", "WAN"),
        "canary:libs": ("honeypot", "Honeypot"),
        "device:f:abc": ("devices", "Device monitoring"),
        "disk:root": ("core", "Core"), "tripwire:engine": ("core", "Core"), "ids:eve-stale": ("core", "Core"),
        "": ("core", "Core"), None: ("core", "Core"),
    }
    for key, want in cases.items():
        check(A.source_of(key) == want, "source_of(%r) = %r, want %r" % (key, A.source_of(key), want))


def t_push_outcome():
    inc_w = {"severity": "warning"}
    inc_i = {"severity": "info"}
    base = {"enabled": True, "min_severity": "warning", "notify_resolved": True,
            "ntfy_url": "https://ntfy.example/secret-topic", "webhook_url": ""}
    po = A.push_outcome
    check(po(dict(base, enabled=False), inc_w, "opened")[0] == "disabled", "notifications off -> disabled")
    check(po(base, inc_i, "opened")[0] == "below_threshold", "info under warning -> below_threshold")
    check(po(base, inc_i, "device", force=True)[0] == "sent", "force (device alerts) skips the minimum severity")
    check(po(dict(base, notify_resolved=False), inc_w, "resolved")[0] == "resolved_off", "resolved pushes off")
    check(po(dict(base, notify_resolved=False), inc_w, "opened")[0] == "sent", "notify_resolved only gates resolved")
    check(po(dict(base, ntfy_url=""), inc_w, "opened")[0] == "no_channel", "no URL -> no_channel")
    check(po(base, inc_w, "opened", []) == ("sent", ["ntfy"], []), "ntfy ok -> sent")
    both = dict(base, webhook_url="https://hook.example/x")
    check(po(both, inc_w, "opened", ["webhook: HTTP Error 500"]) == ("partial", ["ntfy", "webhook"], ["webhook"]),
          "one of two channels failed -> partial")
    check(po(both, inc_w, "opened", ["ntfy: timed out", "webhook: refused"])[0] == "failed", "both failed -> failed")
    check(po(base, inc_w, "opened", ["bogus: x"])[0] == "sent", "errors of unconfigured channels are ignored")
    e = A.push_entry({"id": "abc", "key": "wan:route", "severity": "critical", "title": "T", "detail": "D"},
                     "opened", "failed", ["ntfy"], ["ntfy"], NOW)
    blob = json.dumps(e)
    check("title" not in e and "detail" not in e and "http" not in blob and "secret" not in blob,
          "incident push record: no text, no URL (%s)" % blob)
    d = A.push_entry({"id": "device-f:1", "key": "device:f:1", "severity": "bogus", "title": "Device flagged: x",
                      "detail": "y" * 5000}, "device", "nonsense", ["ntfy", "evil"], [], NOW)
    check(d["severity"] == "info" and d["result"] == "failed" and d["channels"] == ["ntfy"]
          and len(d["detail"]) == A.TEXT_MAX and d["title"] == "Device flagged: x",
          "device record keeps (capped) text, sanitises severity/result/channels")


def t_log():
    tmp = tempfile.mkdtemp(prefix="alert-log-")
    try:
        path = os.path.join(tmp, "sub", "alert-log.json")
        check(A.load_log(path) == [], "missing log -> []")
        for n in range(12):
            A.append_log({"at": n, "id": "i%d" % n, "transition": "opened", "result": "sent"}, path, limit=10)
        items = A.load_log(path)
        check(len(items) == 10 and items[0]["id"] == "i2" and items[-1]["id"] == "i11", "bounded, oldest dropped")
        check(stat.S_IMODE(os.stat(path).st_mode) == 0o600, "log is 0600")
        check(not [f for f in os.listdir(os.path.dirname(path)) if f.startswith(".alert-log.")], "no temp files left")
        with open(path, "w") as f:
            f.write("{broken")
        check(A.load_log(path) == [], "corrupt log -> []")
        with open(path, "w") as f:
            json.dump({"items": [{"a": 1}, "x", 3]}, f)
        check(A.load_log(path) == [{"a": 1}], "non-dict entries dropped")
    finally:
        shutil.rmtree(tmp)


def incidents():
    return [
        {"id": "a1", "key": "wan:route", "severity": "critical", "title": "WAN has no default route",
         "detail": "No default route.", "status": "active", "first_seen": NOW - 600, "last_seen": NOW - 30,
         "acknowledged": False},
        {"id": "a2", "key": "health:dhcp:lan0", "severity": "critical", "title": "DHCP is not serving on lan0",
         "detail": "Kea holds no socket.", "steps": ["Restart Kea", "Check the cable"], "status": "active",
         "first_seen": NOW - 60, "last_seen": NOW - 5, "acknowledged": True, "acknowledged_at": NOW - 50,
         "acknowledged_by": "boss"},
        {"id": "r1", "key": "wan:route", "severity": "critical", "title": "WAN has no default route",
         "detail": "No default route.", "status": "resolved", "first_seen": NOW - 7200, "last_seen": NOW - 7000,
         "resolved_at": NOW - 7000, "acknowledged": False},
        {"id": "r2", "key": "plugin:openwrt:weak-wifi-clients", "severity": "warning", "title": "Weak WiFi clients",
         "detail": "2 clients below -80 dBm.", "status": "resolved", "first_seen": NOW - 3600, "last_seen": NOW - 100,
         "resolved_at": NOW - 100, "acknowledged": False},
        {"id": "r3", "key": "health:web:nginx", "severity": "critical", "title": "Web server is not serving",
         "detail": "nginx down.", "status": "resolved", "push_only": True, "first_seen": NOW - 9000,
         "last_seen": NOW - 8000, "resolved_at": NOW - 8000},
        {"id": "r4", "key": "disk:root", "severity": "info", "title": "Root filesystem is filling up",
         "detail": "91 %.", "status": "resolved", "first_seen": NOW - 90000, "last_seen": NOW - 86000,
         "resolved_at": NOW - 86000},
        "garbage",
    ]


def push_log():
    return [
        {"at": NOW - 7200, "id": "r1", "key": "wan:route", "transition": "opened", "result": "failed",
         "channels": ["ntfy"], "failed": ["ntfy"]},
        {"at": NOW - 7199, "id": "r1", "key": "wan:route", "transition": "opened", "result": "sent",
         "channels": ["ntfy"], "failed": []},
        {"at": NOW - 7000, "id": "r1", "key": "wan:route", "transition": "resolved", "result": "resolved_off",
         "channels": [], "failed": []},
        {"at": NOW - 500, "id": "device-n:m1", "key": "device:n:m1", "transition": "device", "result": "sent",
         "channels": ["ntfy"], "failed": [], "severity": "info", "title": "New device on LAN: printer",
         "detail": "Unknown vendor."},
        {"at": NOW - 400, "id": "device-f:9", "key": "device:f:9", "transition": "device", "result": "rate_limited",
         "channels": [], "failed": [], "severity": "warning", "title": "Device flagged: camera",
         "detail": "Contacted a known C2 address."},
    ]


def t_build():
    B = A.build
    out = B(incidents(), push_log(), {}, admin=False, now=NOW)
    ids = [r["id"] for r in out["items"]]
    check(out["ok"] and out["total"] == 6, "viewer: 6 incidents, no device rows (%r)" % ids)
    check(ids == ["a2", "a1", "r2", "r1", "r3", "r4"], "order: open newest first, then by end time (%r)" % ids)
    by = {r["id"]: r for r in out["items"]}
    check(by["a1"]["duration"] == 600 and by["a1"]["status"] == "open" and by["a1"]["resolved_at"] is None,
          "open alert: duration so far")
    check(by["r1"]["duration"] == 200 and by["r1"]["resolved_at"] == NOW - 7000, "resolved alert: opened -> resolved")
    check(by["a1"]["occurrences"] == 2 and by["r1"]["occurrences"] == 2 and by["r2"]["occurrences"] == 1,
          "occurrences: same key twice in the history")
    check(by["r1"]["push"]["opened"]["result"] == "sent" and by["r1"]["push"]["resolved"]["result"] == "resolved_off"
          and by["r1"]["push"]["resolved"]["label"] == A.PUSH_LABELS["resolved_off"],
          "push joined by id + transition, the latest record wins")
    check(by["a1"]["push"] == {"opened": None, "resolved": None}, "no record -> no push state")
    check(by["a2"]["steps"] == ["Restart Kea", "Check the cable"] and by["a2"]["acknowledged_by"] == "boss"
          and by["a1"]["acknowledged_by"] == "", "steps + acknowledgement carried")
    check(by["r2"]["source"] == "plugin:openwrt" and by["r3"]["source"] == "services" and by["r3"]["push_only"],
          "sources + push_only")
    check(out["counts"] == {"open": 2, "resolved": 4, "notice": 0, "critical_open": 2, "unacknowledged": 1},
          "counts (%r)" % out["counts"])
    check([s["id"] for s in out["sources"]] == ["core", "plugin:openwrt", "services", "wan"],
          "source list for the filter (%r)" % out["sources"])

    adm = B(incidents(), push_log(), {}, admin=True, now=NOW)
    notes = [r for r in adm["items"] if r["status"] == "notice"]
    check(adm["total"] == 8 and len(notes) == 2 and all(r["source"] == "devices" for r in notes),
          "admin: + 2 device alert rows")
    rl = [r for r in notes if r["push"]["opened"]["result"] == "rate_limited"]
    check(len(rl) == 1 and rl[0]["title"] == "Device flagged: camera" and rl[0]["severity"] == "warning",
          "rate-limited device alert shown with its text")
    check(adm["counts"]["notice"] == 2 and any(s["id"] == "devices" for s in adm["sources"]), "admin counts/sources")

    f = lambda **q: [r["id"] for r in B(incidents(), push_log(), q, admin=True, now=NOW)["items"]]  # noqa: E731
    check(f(status="open") == ["a2", "a1"], "status=open")
    check(f(status="resolved") == ["r2", "r1", "r3", "r4"], "status=resolved")
    check(len(f(status="notice")) == 2, "status=notice")
    check(len(f(status="bogus")) == 8, "unknown status = all")
    check(f(severity="info", status="resolved") == ["r4"], "severity filter")
    check(f(source="wan") == ["a1", "r1"], "source filter")
    check(f(source="plugin:openwrt") == ["r2"], "plugin source filter")
    check(f(q="KEA") == ["a2"] and f(q="cable") == ["a2"], "text search: detail + steps, case-insensitive")
    check(f(q="health:web") == ["r3"], "text search: check key")
    check(f(q="c2 address") == ["push-%d-4" % int(NOW - 400)], "text search reaches device alert text")
    p1 = B(incidents(), push_log(), {"limit": 3}, admin=True, now=NOW)
    p2 = B(incidents(), push_log(), {"limit": 3, "offset": 3}, admin=True, now=NOW)
    check(len(p1["items"]) == 3 and len(p2["items"]) == 3 and p1["total"] == 8
          and not {r["id"] for r in p1["items"]} & {r["id"] for r in p2["items"]}, "paging")
    check(B([], [], {"limit": "x", "offset": "-5"}, now=NOW)["limit"] == A.PAGE_DEFAULT, "bad paging values")
    check(B([], [], {"limit": 10 ** 6}, now=NOW)["limit"] == A.PAGE_MAX, "limit capped")
    empty = B([], [], {}, now=NOW)
    check(empty["total"] == 0 and empty["items"] == [] and empty["counts"]["open"] == 0, "empty history")


def t_api():
    import api_harness
    h = api_harness.Harness()
    try:
        mod = h.mod
        mod._alg.INCIDENTS_FILE = os.path.join(h.scratch, "incidents.json")
        A.LOG_FILE = os.path.join(h.scratch, "alert-log.json")
        with open(mod._alg.INCIDENTS_FILE, "w") as fh:
            json.dump({"items": [i for i in incidents() if isinstance(i, dict)]}, fh)
        for e in push_log():
            A.append_log(e)
        r = h.request("GET", "/api/incidents/history")
        check(r.status == 401, "no session -> 401 (%s)" % r.status)
        r = h.request("GET", "/api/incidents/history?status=all", role="viewer")
        d = (r.json or {}) if r.status == 200 else {}
        check(r.status == 200 and d.get("total") == 6 and not [x for x in d["items"] if x["status"] == "notice"],
              "viewer: incidents only (%s %s)" % (r.status, d.get("total")))
        r = h.request("GET", "/api/incidents/history?status=notice", role="admin")
        d = (r.json or {}) if r.status == 200 else {}
        check(r.status == 200 and d.get("total") == 2 and d.get("retention", {}).get("incidents") == mod._alg.INCIDENT_MAX,
              "admin: device alert rows + retention info")

        # notify path records the outcome (dispatch stubbed, no network)
        mod._alg._dispatch_alert = lambda cfg, inc, tr, force=False, priority=None: ["webhook: HTTP Error 500"]
        mod._alg._load_alert_config = lambda: {"enabled": True, "min_severity": "warning", "notify_resolved": True,
                                          "ntfy_url": "https://ntfy.example/t", "webhook_url": "https://hook.example/x"}
        before = len(A.load_log())
        mod._alg._notify_async({"id": "zz9", "key": "disk:root", "severity": "critical", "title": "Disk"}, "opened")
        mod._alg._notify_async({"id": "zz9", "key": "disk:root", "severity": "info", "title": "Disk"}, "resolved")
        deadline = time.time() + 5
        while time.time() < deadline and len(A.load_log()) < before + 2:
            time.sleep(0.05)
        rec = {e["transition"]: e for e in A.load_log() if e.get("id") == "zz9"}
        check(rec.get("opened", {}).get("result") == "partial" and rec["opened"].get("failed") == ["webhook"],
              "notify records partial (webhook failed): %r" % rec.get("opened"))
        check(rec.get("resolved", {}).get("result") == "below_threshold",
              "resolved push of an info incident: below_threshold (%r)" % rec.get("resolved"))
        check("ntfy.example" not in json.dumps(A.load_log()), "no URL in the push log")
    finally:
        h.close()


def main():
    t_sources()
    t_push_outcome()
    t_log()
    t_build()
    t_api()
    print("alert_history_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
