#!/usr/bin/env python3
"""Alert types (3.4.3): www/includes/alert_types.py + its api_server wiring.

- registry: core + service + device monitoring types, then the types of
  every plugin that may run (installed + enabled + not blocked); unique ids,
  grouped by source; every incident key the core code raises maps to a
  listed type (not "Other core alerts");
- key -> type: exact keys, dynamic suffixes, prefixes, plugin "Other",
  plugin integrity, keys of plugins that are not listed (-> push);
- modes: default push for every pre-3.4.3 type, stored choices, safety types
  never off, the web server push follows its own switch; apply_changes
  validation (unknown / fixed / not-off-able types, default -> dropped,
  leftover ids of uninstalled plugins kept);
- migration: an old alerts.json (no "types") keeps every type in push, the
  channel settings load as before, saving the channels or the device alerts
  keeps "types";
- enforcement (api_server, dispatch stubbed): Off -> not opened, an open one
  resolves without a push (log "type_off"); Dashboard only -> opened, no push
  (log "dashboard_only"); push -> dispatched; device alerts: Off -> nothing,
  Dashboard only -> listed without a push;
- HTTP (loopback harness): GET /api/incidents/types 401 / viewer read-only /
  admin; POST /api/alerts/types viewer 403, foreign Origin 403, admin saves,
  invalid -> 400.

    python3 tools/alert_types_check.py
"""
import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

import alert_types as T  # noqa: E402
import alert_history as AH  # noqa: E402

PASS = FAIL = 0
OLD_ALERTS = {"enabled": True, "webhook_url": "", "ntfy_url": "https://ntfy.example/topic-secret",
              "min_severity": "warning", "notify_resolved": True}


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def plugin(pid, name=None, types=()):
    return {"id": pid, "name": name or pid.title(), "types": list(types)}


def t_registry():
    reg = T.compose([plugin("zeta", "Zeta APs"), plugin("alpha", "Alpha")])
    ids = [t["id"] for t in reg]
    check(len(ids) == len(set(ids)), "registry ids are unique")
    for need in ("wan-route", "wan-link", "wan-unstable", "lan-link", "vlan-link", "disk", "memory", "temperature",
                 "fw-function", "ids-eve-stale", "tripwire-engine", "port-owner", "sshd-wan", "port-conflict",
                 "wan-listener", "aide-stale", "backup-never", "backup-stale", "backup-failed", "backup-usb-failed",
                 "nat-duplicates", "plugin-integrity", "core-other", "service-unbound", "service-kea-dhcp4-server",
                 "service-crowdsec", "service-suricata", "service-crowdsec-firewall-bouncer",
                 "service-unbound-function", "health-dhcp", "health-dns", "health-ssh", "health-restarts",
                 "health-web", "canary-libs", "device-new", "device-finding", "device-quarantine", "device-held"):
        check(need in ids, "registry lists %s" % need)
    groups = []
    for t in reg:
        if t["source"] not in groups:
            groups.append(t["source"])
    check(groups == ["wan", "core", "services", "honeypot", "devices", "plugin:alpha", "plugin:zeta"],
          "grouped by source, plugins by name (%r)" % groups)
    core = [t["id"] for t in reg if t["source"] == "core"]
    check(core[-1] == "core-other", "Other core alerts is the last core row")
    check([t["id"] for t in reg if t["source"] == "plugin:alpha"] == ["plugin:alpha:check-error", "plugin:alpha:other"],
          "a plugin without declarations: check-error + Other")
    check(all(t["default"] == "push" for t in reg if not t["source"].startswith("plugin:")),
          "every core/device type defaults to push (its behaviour before 3.4.3)")
    check(all(t.get("source_label") for t in reg), "every type has a source label")
    check(T.compose([], units=(("x.service", "X", "critical"),))[0]["source"] == "wan"
          and any(t["id"] == "service-x" for t in T.compose([], units=(("x.service", "X", "critical"),))),
          "service types come from core_services.incident_units()")
    check(not [t for t in T.compose([]) if t["source"].startswith("plugin:")], "no plugin -> no plugin types")


def t_core_keys_covered():
    """Every incident key literal the core raises maps to a listed type."""
    inc = os.path.join(ROOT, "www", "includes")
    src = open(os.path.join(inc, "api_server.py")).read()
    body = src[src.index("def _incident_conditions():"):src.index("def _svc_health_conditions():")]
    keys = set(re.findall(r'add\("([a-z0-9-]+:[a-z0-9%./:-]*)"', body))
    keys |= set(re.findall(r'add\("([a-z0-9-]+:[^"]*)" %', body))
    keys |= set(re.findall(r'out\["([a-z]+:[a-z0-9%./:-]*)"', src[src.index("def _port_owner_incidents("):
                                                                  src.index("_WAN_WATCH = None")]))
    keys |= set(re.findall(r'"(health:[a-z]+:)%s"', open(os.path.join(inc, "svc_health.py")).read()))
    keys |= set(re.findall(r'"(health:[a-z]+:[a-z]+)"', open(os.path.join(inc, "svc_health.py")).read()))
    keys |= set(re.findall(r'out\["(wan:[a-z]+)"\]', open(os.path.join(inc, "wan_watch.py")).read()))
    keys |= {"canary:libs", "plugin:demo:integrity", "service:unbound.service"}
    check(len(keys) >= 25, "found the core incident keys in the source (%d)" % len(keys))
    idx = T.Index(T.compose([]))
    keys.discard("service:%s")          # service:<unit> of core_services.incident_units() (checked above)
    for k in sorted(keys):
        concrete = k.replace("%s", "x").replace("%d", "1").rstrip(":") + (":x" if k.endswith(":") else "")
        tid = idx.type_id(concrete)
        check(tid and tid != "core-other", "core key %s -> a listed type (%r)" % (concrete, tid))


def t_index():
    reg = T.compose([plugin("openwrt", "OpenWrt", [{"type": "flapping-client", "title": "Flapping client",
                                                    "severity": "warning", "default": "push"},
                                                   {"type": "ap", "title": "AP", "severity": "warning"},
                                                   {"type": "ap-offline", "title": "AP offline",
                                                    "severity": "warning"}])])
    idx = T.Index(reg)
    cases = {
        "wan:route": "wan-route", "lan:eth1": "lan-link", "vlan:eth1.20": "vlan-link",
        "fw:function-ipv6": "fw-function", "portowner:53/udp": "port-owner", "listener:8080/tcp": "wan-listener",
        "health:dhcp:lan0": "health-dhcp", "health:web:nginx": "health-web", "health:restarts:kea.service":
        "health-restarts", "service:unbound.service": "service-unbound",
        "service:unbound-function": "service-unbound-function", "canary:libs": "canary-libs",
        "device:n:abc": "device-new", "device:f:12": "device-finding", "device:q-aa": "device-quarantine",
        "device:held": "device-held", "device:zz": "",
        "plugin:openwrt:flapping-client:02:00:00:00:00:01": "plugin:openwrt:flapping-client",
        "plugin:openwrt:flapping-client": "plugin:openwrt:flapping-client",
        "plugin:openwrt:ap-offline:192.0.2.5": "plugin:openwrt:ap-offline",
        "plugin:openwrt:ap:x": "plugin:openwrt:ap",
        "plugin:openwrt:ap-offlinex": "plugin:openwrt:other",
        "plugin:openwrt:weak-wifi-clients": "plugin:openwrt:other",
        "plugin:openwrt:check-error": "plugin:openwrt:check-error",
        "plugin:openwrt:integrity": "plugin-integrity", "plugin:gone:integrity": "plugin-integrity",
        "plugin:gone:ap-offline:x": "", "future:check": "core-other", "": "core-other",
    }
    for key, want in cases.items():
        check(idx.type_id(key) == want, "type_id(%r) = %r, want %r" % (key, idx.type_id(key), want))
    check(T.mode_for_key(idx, "plugin:gone:x", {"plugin:gone:other": "off"}) == "push",
          "a plugin that is not listed: its stored settings are inert (push)")


def t_modes():
    reg = T.compose([plugin("p", "P", [{"type": "noisy", "title": "Noisy", "severity": "info",
                                        "default": "dashboard"}])])
    by = {t["id"]: t for t in reg}
    check(T.mode_of(by["disk"], {}) == "push", "default push")
    check(T.mode_of(by["disk"], {"disk": "dashboard"}) == "dashboard", "stored choice")
    check(T.mode_of(by["disk"], {"disk": "bogus"}) == "push", "invalid stored mode -> default")
    check(T.mode_of(by["fw-function"], {"fw-function": "off"}) == "push", "safety type: stored off ignored")
    check(T.mode_of(by["fw-function"], {"fw-function": "dashboard"}) == "dashboard", "safety type: dashboard ok")
    check(T.mode_of(by["health-web"], {"health-web": "dashboard"}, {"notify_web_down": True}) == "push"
          and T.mode_of(by["health-web"], {}, {"notify_web_down": False}) == "off",
          "web server push follows notify_web_down")
    check(T.mode_of(by["plugin:p:noisy"], {}) == "dashboard", "declared default (opt-in style)")
    check(T.mode_of(None, {}) == "push", "no type -> push")
    check(T.clean_modes({"disk": "off", "Bad Key": "off", "x": "loud", 5: "off", "plugin:p:noisy": "push"})
          == {"disk": "off", "plugin:p:noisy": "push"}, "clean_modes drops invalid entries")
    check(T.clean_modes(None) == {} and T.clean_modes([1]) == {}, "clean_modes: no dict -> {}")

    stored = {"plugin:gone:x": "off", "disk": "dashboard"}
    new, done = T.apply_changes(stored, {"memory": "off", "disk": "push", "plugin:p:noisy": "push"}, reg)
    check(new == {"plugin:gone:x": "off", "memory": "off", "plugin:p:noisy": "push"},
          "apply: default dropped, leftovers of uninstalled plugins kept (%r)" % new)
    check(sorted(done) == [("disk", "dashboard", "push"), ("memory", "push", "off"),
                           ("plugin:p:noisy", "dashboard", "push")], "apply: changes listed (%r)" % done)
    _n, done = T.apply_changes(new, {"memory": "off"}, reg)
    check(done == [], "apply: no-op change not listed")
    for bad, why in (({"nope": "off"}, "unknown type"), ({"disk": "loud"}, "bad mode"),
                     ({"health-web": "off"}, "fixed type"), ({"sshd-wan": "off"}, "safety type off"),
                     ({}, "empty"), ("x", "not a dict"), ({"plugin:gone:x": "push"}, "uninstalled plugin")):
        try:
            T.apply_changes({}, bad, reg)
            check(False, "apply refuses %s" % why)
        except ValueError:
            check(True, "apply refuses %s" % why)
    v = T.view(reg, {"memory": "off"}, {"min_severity": "warning"})
    rows = {r["id"]: r for r in v["types"]}
    check(rows["memory"]["mode"] == "off" and rows["memory"]["customised"], "view: mode + customised")
    check(rows["device-new"]["below_min"] is False, "device alerts ignore the minimum severity")
    check(rows["plugin:p:noisy"]["mode"] == "dashboard" and not rows["plugin:p:noisy"]["below_min"],
          "view: dashboard type is not 'below minimum'")
    v2 = T.view(T.compose([plugin("q", "Q", [{"type": "i", "title": "I", "severity": "info"}])]), {},
                {"min_severity": "warning"})
    check({r["id"]: r for r in v2["types"]}["plugin:q:i"]["below_min"], "view: info push type under warning flagged")
    check([m["id"] for m in v["modes"]] == ["push", "dashboard", "off"] and v["min_severity"] == "warning",
          "view: modes + minimum severity")
    check(not [r for r in v["types"] if "://" in json.dumps(r) or "_url" in json.dumps(r)], "view carries no channel URL")


def t_api():
    import api_harness
    h = api_harness.Harness()
    try:
        A = h.mod
        s = h.scratch
        A.ALERT_CONFIG_FILE = os.path.join(s, "alerts.json")
        A.INCIDENTS_FILE = os.path.join(s, "incidents.json")
        AH.LOG_FILE = os.path.join(s, "alert-log.json")
        A._ah.LOG_FILE = AH.LOG_FILE
        with open(A.ALERT_CONFIG_FILE, "w") as f:
            json.dump(OLD_ALERTS, f)
        # plugins: alpha ok, beta disabled, gamma blocked, delta unreadable manifest
        man = {"alpha": {"name": "Alpha APs"}, "beta": {"name": "Beta"}, "gamma": {"name": "Gamma"}}
        A._plugin_ids = lambda: ["alpha", "beta", "delta", "gamma"]
        A._plugin_pin_status = lambda pid: {"state": "mismatch" if pid == "gamma" else "ok"}

        def load_manifest(pid):
            if pid not in man:
                raise ValueError("broken manifest")
            return dict(man[pid], id=pid, api=1, alerts=True)
        A._plugin_load_manifest = load_manifest
        A._plugin_load_config = lambda pid, m=None: {"enabled": pid != "beta"}
        dispatched = []
        A._dispatch_alert = lambda cfg, inc, tr, force=False, priority=None: dispatched.append((inc["key"], tr)) or []

        # registry composition: only installed + enabled + not blocked plugins
        reg, idx = A._alert_registry(fresh=True)
        srcs = {t["source"] for t in reg}
        check("plugin:alpha" in srcs and not {"plugin:beta", "plugin:gamma", "plugin:delta"} & srcs,
              "registry: enabled plugin listed; disabled / blocked / broken not (%r)" % sorted(srcs))
        check(idx.type_id("plugin:gamma:integrity") == "plugin-integrity", "blocked plugin's integrity alert typed")
        check({t["source_label"] for t in reg if t["source"] == "plugin:alpha"} == {"Plugin: Alpha APs"},
              "plugin types labelled with the plugin name")

        # migration: the old file -> every type in its default mode, channels as before
        cfg = A._load_alert_config()
        check(cfg == dict(A._alert_config_defaults(), **OLD_ALERTS), "old alerts.json loads unchanged")
        code, v = A.build_alert_types({"username": "boss", "role": "admin"})
        check(code == 200 and all(r["mode"] == r["default"] == "push" for r in v["types"]),
              "old alerts.json: every type keeps push")
        check(not [r for r in v["types"] if r["customised"]], "old alerts.json: nothing customised")
        before = open(A.ALERT_CONFIG_FILE).read()
        A._reconcile_incidents({})
        check(open(A.ALERT_CONFIG_FILE).read() == before, "the incident check never writes alerts.json")

        def log_for(key):
            return [e for e in AH.load_log() if e.get("key") == key]

        def settle(n_before, n=1):
            deadline = time.time() + 5
            while time.time() < deadline and len(AH.load_log()) < n_before + n:
                time.sleep(0.02)

        # push (default): dispatched + logged as before
        n = len(AH.load_log())
        A._reconcile_incidents({"wan:route": ("critical", "WAN down", "no route")})
        settle(n)
        check(("wan:route", "opened") in dispatched and log_for("wan:route")[-1]["result"] == "sent",
              "push type: dispatched and logged sent")

        # store modes: disk off, memory dashboard, lan-link push for now, alpha Other dashboard
        code, out = A.save_alert_types({"modes": {"disk": "off", "memory": "dashboard",
                                                  "plugin:alpha:other": "dashboard"}}, {"username": "boss"})
        raw = json.load(open(A.ALERT_CONFIG_FILE))
        check(code == 200 and raw.get("types") == {"disk": "off", "memory": "dashboard",
                                                   "plugin:alpha:other": "dashboard"},
              "save_alert_types stores the non-default modes (%r)" % raw.get("types"))
        check({k: raw[k] for k in OLD_ALERTS} == OLD_ALERTS, "save_alert_types keeps the channel settings")
        check(len(out["changed"]) == 3, "save reports the changes")

        # Off: never opened
        dispatched.clear()
        n = len(AH.load_log())
        opened, _r = A._reconcile_incidents({"wan:route": ("critical", "WAN down", "no route"),
                                             "disk:root": ("critical", "Disk full", "99 %")})
        items = A._load_incidents()
        check(not [i for i in items if i["key"] == "disk:root"] and not [i for i in opened if i["key"] == "disk:root"],
              "Off: the incident is not opened")
        check(not [d for d in dispatched if d[0] == "disk:root"] and not log_for("disk:root"),
              "Off: no push, nothing logged")

        # Dashboard only: opened, not pushed, logged dashboard_only (dynamic plugin key too)
        n = len(AH.load_log())
        A._reconcile_incidents({"wan:route": ("critical", "WAN down", "no route"),
                                "memory:root": ("critical", "Memory low", "98 %"),
                                "plugin:alpha:flap:02:00:00:00:00:09": ("warning", "Flapping", "x")})
        settle(n, 2)
        active = {i["key"] for i in A._load_incidents() if i["status"] == "active"}
        check({"memory:root", "plugin:alpha:flap:02:00:00:00:00:09"} <= active, "Dashboard only: opened")
        check(not [d for d in dispatched if d[0] in ("memory:root", "plugin:alpha:flap:02:00:00:00:00:09")],
              "Dashboard only: not dispatched")
        check([e["result"] for e in log_for("memory:root")] == ["dashboard_only"]
              and [e["result"] for e in log_for("plugin:alpha:flap:02:00:00:00:00:09")] == ["dashboard_only"],
              "Dashboard only: logged as dashboard only (incl. a dynamic plugin key)")
        check(AH.PUSH_LABELS["dashboard_only"] == "Dashboard only", "push label Dashboard only")

        # an open push incident whose type is switched off resolves silently
        A.save_alert_types({"modes": {"wan-route": "off"}}, {"username": "boss"})
        dispatched.clear()
        n = len(AH.load_log())
        _o, resolved = A._reconcile_incidents({"wan:route": ("critical", "WAN down", "no route"),
                                               "memory:root": ("critical", "Memory low", "98 %"),
                                               "plugin:alpha:flap:02:00:00:00:00:09": ("warning", "Flapping", "x")})
        settle(n)
        check([i["key"] for i in resolved] == ["wan:route"], "Off on an open incident: it resolves (%r)" %
              [i["key"] for i in resolved])
        check(not dispatched and log_for("wan:route")[-1]["result"] == "type_off"
              and log_for("wan:route")[-1]["transition"] == "resolved", "... without a push (logged type_off)")
        # resolving a dashboard-only incident is not pushed either
        n = len(AH.load_log())
        A._reconcile_incidents({"plugin:alpha:flap:02:00:00:00:00:09": ("warning", "Flapping", "x")})
        settle(n)
        check(not dispatched and [e["result"] for e in log_for("memory:root")] == ["dashboard_only", "dashboard_only"],
              "Dashboard only: resolved without a push")

        # history rows carry the type and mode
        code, hist = A.build_alert_history({"limit": "50"}, {"username": "boss", "role": "admin"})
        row = next((r for r in hist["items"] if r["key"] == "memory:root"), {})
        check((row.get("alert_type") or {}).get("id") == "memory" and row["alert_type"]["mode"] == "dashboard",
              "history row: alert type + mode (%r)" % row.get("alert_type"))
        check(any(r["push"]["opened"] and r["push"]["opened"]["label"] == "Dashboard only" for r in hist["items"]),
              "history row: push 'Dashboard only'")

        # device alerts: Off -> dropped, Dashboard only -> listed, push -> dispatched with force
        A.save_alert_types({"modes": {"device-quarantine": "off", "device-new": "dashboard"}}, {"username": "boss"})
        dispatched.clear()
        n = len(AH.load_log())
        A._device_alert_send("q-aa", "warning", "Device quarantined: cam", "Internet blocked by boss.")
        A._device_alert_send("n:bb", "info", "New device on LAN: printer", "Unknown vendor.")
        A._device_alert_send("f:cc", "critical", "Device flagged: tv", "C2 contact.")
        settle(n, 2)
        check(not log_for("device:q-aa") and ("device:q-aa", "device") not in dispatched,
              "device alert of an Off type: nothing sent or listed")
        e = log_for("device:n:bb")
        check(e and e[-1]["result"] == "dashboard_only" and e[-1]["title"] == "New device on LAN: printer"
              and ("device:n:bb", "device") not in dispatched, "device alert, Dashboard only: listed with its text")
        check(("device:f:cc", "device") in dispatched, "device alert, push: dispatched")

        # saving the channels / the device alerts keeps the types
        A.save_alert_config({"min_severity": "critical"})
        raw = json.load(open(A.ALERT_CONFIG_FILE))
        check(raw.get("types", {}).get("disk") == "off" and raw["min_severity"] == "critical",
              "save_alert_config keeps types")
        A.save_device_alert_config({"new_device": "all"})
        raw = json.load(open(A.ALERT_CONFIG_FILE))
        check(raw.get("types", {}).get("disk") == "off" and raw["devices"]["new_device"] == "all",
              "save_device_alert_config keeps types")
        A.save_alert_config({"min_severity": "warning"})
        check(json.load(open(A.ALERT_CONFIG_FILE)).get("devices", {}).get("new_device") == "all",
              "save_alert_config keeps devices")

        # HTTP
        r = h.request("GET", "/api/incidents/types")
        check(r.status == 401, "GET types without a session -> 401 (%s)" % r.status)
        r = h.request("GET", "/api/incidents/types", role="viewer")
        check(r.status == 200 and r.json and r.json["admin"] is False and r.json["types"],
              "viewer reads the alert types (read-only flag)")
        check("ntfy.example" not in (r.body or b"").decode(), "types view has no channel URL")
        r = h.request("POST", "/api/alerts/types", role="viewer", origin=h.SAME, body={"modes": {"disk": "push"}})
        check(r.status == 403, "viewer cannot change a mode (%s)" % r.status)
        r = h.request("POST", "/api/alerts/types", role="admin", origin="https://evil.example",
                      body={"modes": {"disk": "push"}})
        check(r.status == 403, "foreign Origin refused (%s)" % r.status)
        check(json.load(open(A.ALERT_CONFIG_FILE))["types"].get("disk") == "off", "refused requests changed nothing")
        r = h.request("POST", "/api/alerts/types", role="admin", origin=h.SAME, body={"modes": {"disk": "push"}})
        check(r.status == 200 and r.json["ok"] and "disk" not in json.load(open(A.ALERT_CONFIG_FILE))["types"],
              "admin sets disk back to its default (dropped from the file)")
        r = h.request("POST", "/api/alerts/types", role="admin", origin=h.SAME, body={"modes": {"sshd-wan": "off"}})
        check(r.status == 400 and "cannot be switched off" in (r.json or {}).get("error", ""),
              "safety type cannot be switched off (400)")
        r = h.request("POST", "/api/alerts/types", role="admin", origin=h.SAME, body={"modes": "x"})
        check(r.status == 400, "malformed body -> 400")
    finally:
        h.close()


def main():
    t_registry()
    t_core_keys_covered()
    t_index()
    t_modes()
    t_api()
    print("alert_types_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
