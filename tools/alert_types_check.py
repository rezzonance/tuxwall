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
  invalid -> 400;
- silence: 1 h / 8 h / 24 h / until resolved; no push while silenced (opened,
  resolved, re-opened inside the time), expiry, "until resolved" ends with
  the incident (its resolve not pushed), bell annotation + badge count,
  history row, 0600 bounded state, POST /api/incidents/silence roles + CSRF;
- attention count: GET /api/incidents attention_degraded (the "Degraded"
  label) / attention (bell badge, unacknowledged) count only open
  warning/critical alerts not silenced and not "Dashboard only" (core,
  plugin and untyped keys); the rest are "notices"; active/unacknowledged
  unchanged.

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


# types added after 3.4.3 that start as "Dashboard only" (no earlier behaviour to keep)
NEWER_DASHBOARD_TYPES = ("ddns-failed", "community-removal-held", "wan-multipath",   # 3.5.3, 3.5.3, 3.6.0
                         "sqm-wan-mismatch", "autoban",                               # 3.6.0
                         "wan-backup-unavailable", "wan-flapping", "wan-monitor")     # 3.7.0 WAN failover (D7)


def t_registry():
    reg = T.compose([plugin("zeta", "Zeta APs"), plugin("alpha", "Alpha")])
    ids = [t["id"] for t in reg]
    check(len(ids) == len(set(ids)), "registry ids are unique")
    for need in ("wan-route", "wan-link", "wan-unstable", "ddns-failed", "lan-link", "vlan-link", "disk", "memory", "temperature",
                 "fw-function", "ids-eve-stale", "tripwire-engine", "port-owner", "sshd-wan", "port-conflict",
                 "wan-listener", "aide-stale", "backup-never", "backup-stale", "backup-failed", "backup-usb-failed",
                 "nat-duplicates", "plugin-integrity", "core-other", "service-unbound", "service-kea-dhcp4-server",
                 "service-crowdsec", "service-suricata", "service-crowdsec-firewall-bouncer",
                 "service-unbound-function", "health-dhcp", "health-dns", "health-ssh", "health-restarts",
                 "health-web", "canary-libs", "device-new", "device-finding", "device-quarantine", "device-held",
                 "wan-failover", "wan-backup-unavailable", "wan-flapping", "wan-monitor"):
        check(need in ids, "registry lists %s" % need)
    # 3.7.0 WAN failover (D7): the failover itself (and its resolve, the return) is pushed
    fo = [t for t in reg if t["id"] == "wan-failover"]
    check(len(fo) == 1 and fo[0]["default"] == "push" and fo[0]["source"] == "wan" and fo[0]["severities"] == ("critical",)
          and T.Index(reg).type_id("wan:failover") == "wan-failover"
          and T.Index(reg).type_id("wan:backup-unavailable") == "wan-backup-unavailable",
          "wan-failover: critical, Push + dashboard, WAN group")
    groups = []
    for t in reg:
        if t["source"] not in groups:
            groups.append(t["source"])
    check(groups == ["wan", "core", "services", "honeypot", "tripwire", "devices", "plugin:alpha", "plugin:zeta"],
          "grouped by source, plugins by name (%r)" % groups)
    tw = [t for t in reg if t["source"] == "tripwire"]
    check([t["id"] for t in tw] == ["tripwire-tripped", "tripwire-log-only", "tripwire-resolved",
                                    "tripwire-recovery", "tripwire-enforce", "tripwire-watcher"]
          and all(t["source_label"] == "Tripwire" and not t["can_off"] and t["default"] == "push" for t in tw),
          "Tripwire group: its six pushes, default push, never Off (%r)" % [t["id"] for t in tw])
    core = [t["id"] for t in reg if t["source"] == "core"]
    check(core[-1] == "core-other", "Other core alerts is the last core row")
    check([t["id"] for t in reg if t["source"] == "plugin:alpha"] == ["plugin:alpha:check-error", "plugin:alpha:other"],
          "a plugin without declarations: check-error + Other")
    check(all(t["default"] == "push" for t in reg if not t["source"].startswith("plugin:")
              and t["id"] not in NEWER_DASHBOARD_TYPES),
          "every core/device type from before 3.5.3 defaults to push (its behaviour before 3.4.3)")
    ddns = [t for t in reg if t["id"] == "ddns-failed"]
    check(len(ddns) == 1 and ddns[0]["default"] == "dashboard" and ddns[0]["source"] == "wan"
          and ddns[0]["can_off"] and ddns[0]["severities"] == ("warning",),
          "Dynamic DNS update failed (3.5.3): WAN group, Dashboard only by default, may be Off")
    check(all(t.get("source_label") for t in reg), "every type has a source label")
    check(T.compose([], units=(("x.service", "X", "critical"),))[0]["source"] == "wan"
          and any(t["id"] == "service-x" for t in T.compose([], units=(("x.service", "X", "critical"),))),
          "service types come from core_services.incident_units()")
    check(not [t for t in T.compose([]) if t["source"].startswith("plugin:")], "no plugin -> no plugin types")
    # 2026-12-08: the community ban collector's types exist only where it runs
    check(not [t for t in T.compose([]) if t["id"].startswith("collector-")],
          "no local collector -> no collector alert types (normal installs)")
    col = {t["id"]: t for t in T.compose([], collector=True) if t["id"].startswith("collector-")}
    check(set(col) == {"collector-down", "collector-stale"}
          and col["collector-down"]["default"] == "push" and col["collector-down"]["severities"] == ("critical",)
          and col["collector-stale"]["default"] == "dashboard"
          and col["collector-stale"]["severities"] == ("warning",),
          "collector types: down = Push + dashboard (critical), stale = Dashboard only (warning)")
    idx = T.Index(T.compose([], collector=True))
    check(idx.type_id("collector:down") == "collector-down" and idx.type_id("collector:stale") == "collector-stale",
          "collector incident keys map to their types")


def t_core_keys_covered():
    """Every incident key literal the core raises maps to a listed type.
    The incident checks live in alerts_glue.py since the 3.6.0 split."""
    inc = os.path.join(ROOT, "www", "includes")
    src = open(os.path.join(inc, "alerts_glue.py")).read()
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
        "device:held": "device-held", "device:zz": "", "ddns:failed:0a1b2c3d": "ddns-failed",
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
    check(rows["tripwire-resolved"]["below_min"] is False and rows["tripwire-resolved"]["can_off"] is False,
          "tripwire pushes ignore the minimum severity (info resolved push not 'below')")
    new_tw, done_tw = T.apply_changes({}, {"tripwire-log-only": "dashboard"}, reg)
    check(new_tw == {"tripwire-log-only": "dashboard"} and done_tw == [("tripwire-log-only", "push", "dashboard")],
          "tripwire type: Dashboard only can be stored")
    for tid in ("tripwire-tripped", "tripwire-log-only", "tripwire-watcher"):
        try:
            T.apply_changes({}, {tid: "off"}, reg)
            check(False, "%s cannot be switched off" % tid)
        except ValueError:
            check(True, "%s cannot be switched off" % tid)
    check(T.mode_of(by["tripwire-tripped"], {"tripwire-tripped": "off"}) == "push",
          "tripwire type: a stored off (hand edit) is ignored")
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
        A._alg.ALERT_CONFIG_FILE = os.path.join(s, "alerts.json")
        A._alg.INCIDENTS_FILE = os.path.join(s, "incidents.json")
        AH.LOG_FILE = os.path.join(s, "alert-log.json")
        A._ah.LOG_FILE = AH.LOG_FILE
        with open(A._alg.ALERT_CONFIG_FILE, "w") as f:
            json.dump(OLD_ALERTS, f)
        # plugins: alpha ok, beta disabled, gamma blocked, delta unreadable manifest
        man = {"alpha": {"name": "Alpha APs"}, "beta": {"name": "Beta"}, "gamma": {"name": "Gamma"}}
        A._ph._plugin_ids = lambda: ["alpha", "beta", "delta", "gamma"]
        A._ph._plugin_pin_status = lambda pid: {"state": "mismatch" if pid == "gamma" else "ok"}

        def load_manifest(pid):
            if pid not in man:
                raise ValueError("broken manifest")
            return dict(man[pid], id=pid, api=1, alerts=True)
        A._ph._plugin_load_manifest = load_manifest
        A._ph._plugin_load_config = lambda pid, m=None: {"enabled": pid != "beta"}
        dispatched = []
        A._alg._dispatch_alert = lambda cfg, inc, tr, force=False, priority=None: dispatched.append((inc["key"], tr)) or []

        # registry composition: only installed + enabled + not blocked plugins
        reg, idx = A._alg._alert_registry(fresh=True)
        srcs = {t["source"] for t in reg}
        check("plugin:alpha" in srcs and not {"plugin:beta", "plugin:gamma", "plugin:delta"} & srcs,
              "registry: enabled plugin listed; disabled / blocked / broken not (%r)" % sorted(srcs))
        check(idx.type_id("plugin:gamma:integrity") == "plugin-integrity", "blocked plugin's integrity alert typed")
        check({t["source_label"] for t in reg if t["source"] == "plugin:alpha"} == {"Plugin: Alpha APs"},
              "plugin types labelled with the plugin name")

        # migration: the old file -> every type in its default mode, channels as before
        cfg = A._alg._load_alert_config()
        check(cfg == dict(A._alg._alert_config_defaults(), **OLD_ALERTS), "old alerts.json loads unchanged")
        code, v = A._alg.build_alert_types({"username": "boss", "role": "admin"})
        check(code == 200 and all(r["mode"] == r["default"] == "push" for r in v["types"]
                                  if r["id"] not in NEWER_DASHBOARD_TYPES)
              and all(r["mode"] == r["default"] == "dashboard" for r in v["types"] if r["id"] in NEWER_DASHBOARD_TYPES),
              "old alerts.json: every older type keeps push, the newer ones start as Dashboard only")
        check(not [r for r in v["types"] if r["customised"]], "old alerts.json: nothing customised")
        before = json.load(open(A._alg.ALERT_CONFIG_FILE))
        os.chmod(A._alg.ALERT_CONFIG_FILE, 0o644)
        A._alg.save_alert_config({})
        check(os.stat(A._alg.ALERT_CONFIG_FILE).st_mode & 0o777 == 0o600 and all(json.load(open(A._alg.ALERT_CONFIG_FILE)).get(k) == v for k, v in before.items()),
              "alerts.json written 0600 (was 0644), same settings")
        A._devm.save_device_alert_config({})
        check(os.stat(A._alg.ALERT_CONFIG_FILE).st_mode & 0o777 == 0o600, "device alert save keeps 0600")
        with open(A._alg.ALERT_CONFIG_FILE + ".tmp", "w") as f:
            f.write("{}")
        os.chmod(A._alg.ALERT_CONFIG_FILE + ".tmp", 0o666)
        A._alg.save_alert_config({})
        check(os.stat(A._alg.ALERT_CONFIG_FILE).st_mode & 0o777 == 0o600 and all(json.load(open(A._alg.ALERT_CONFIG_FILE)).get(k) == v for k, v in before.items()),
              "a leftover world-readable temp file does not widen it")
        check(os.stat(A._alg.INCIDENTS_FILE).st_mode & 0o777 == 0o644 if os.path.exists(A._alg.INCIDENTS_FILE) else True,
              "incidents.json stays 0644")
        before = open(A._alg.ALERT_CONFIG_FILE).read()
        A._alg._reconcile_incidents({})
        check(open(A._alg.ALERT_CONFIG_FILE).read() == before, "the incident check never writes alerts.json")

        def log_for(key):
            return [e for e in AH.load_log() if e.get("key") == key]

        def settle(n_before, n=1):
            deadline = time.time() + 5
            while time.time() < deadline and len(AH.load_log()) < n_before + n:
                time.sleep(0.02)

        # push (default): dispatched + logged as before
        n = len(AH.load_log())
        A._alg._reconcile_incidents({"wan:route": ("critical", "WAN down", "no route")})
        settle(n)
        check(("wan:route", "opened") in dispatched and log_for("wan:route")[-1]["result"] == "sent",
              "push type: dispatched and logged sent")

        # store modes: disk off, memory dashboard, lan-link push for now, alpha Other dashboard
        code, out = A._alg.save_alert_types({"modes": {"disk": "off", "memory": "dashboard",
                                                  "plugin:alpha:other": "dashboard"}}, {"username": "boss"})
        raw = json.load(open(A._alg.ALERT_CONFIG_FILE))
        check(code == 200 and raw.get("types") == {"disk": "off", "memory": "dashboard",
                                                   "plugin:alpha:other": "dashboard"},
              "save_alert_types stores the non-default modes (%r)" % raw.get("types"))
        check({k: raw[k] for k in OLD_ALERTS} == OLD_ALERTS, "save_alert_types keeps the channel settings")
        check(len(out["changed"]) == 3, "save reports the changes")

        # Off: never opened
        dispatched.clear()
        n = len(AH.load_log())
        opened, _r = A._alg._reconcile_incidents({"wan:route": ("critical", "WAN down", "no route"),
                                             "disk:root": ("critical", "Disk full", "99 %")})
        items = A._alg._load_incidents()
        check(not [i for i in items if i["key"] == "disk:root"] and not [i for i in opened if i["key"] == "disk:root"],
              "Off: the incident is not opened")
        check(not [d for d in dispatched if d[0] == "disk:root"] and not log_for("disk:root"),
              "Off: no push, nothing logged")

        # Dashboard only: opened, not pushed, logged dashboard_only (dynamic plugin key too)
        n = len(AH.load_log())
        A._alg._reconcile_incidents({"wan:route": ("critical", "WAN down", "no route"),
                                "memory:root": ("critical", "Memory low", "98 %"),
                                "plugin:alpha:flap:02:00:00:00:00:09": ("warning", "Flapping", "x")})
        settle(n, 2)
        active = {i["key"] for i in A._alg._load_incidents() if i["status"] == "active"}
        check({"memory:root", "plugin:alpha:flap:02:00:00:00:00:09"} <= active, "Dashboard only: opened")
        check(not [d for d in dispatched if d[0] in ("memory:root", "plugin:alpha:flap:02:00:00:00:00:09")],
              "Dashboard only: not dispatched")
        check([e["result"] for e in log_for("memory:root")] == ["dashboard_only"]
              and [e["result"] for e in log_for("plugin:alpha:flap:02:00:00:00:00:09")] == ["dashboard_only"],
              "Dashboard only: logged as dashboard only (incl. a dynamic plugin key)")
        check(AH.PUSH_LABELS["dashboard_only"] == "Dashboard only", "push label Dashboard only")

        # an open push incident whose type is switched off resolves silently
        A._alg.save_alert_types({"modes": {"wan-route": "off"}}, {"username": "boss"})
        dispatched.clear()
        n = len(AH.load_log())
        _o, resolved = A._alg._reconcile_incidents({"wan:route": ("critical", "WAN down", "no route"),
                                               "memory:root": ("critical", "Memory low", "98 %"),
                                               "plugin:alpha:flap:02:00:00:00:00:09": ("warning", "Flapping", "x")})
        settle(n)
        check([i["key"] for i in resolved] == ["wan:route"], "Off on an open incident: it resolves (%r)" %
              [i["key"] for i in resolved])
        check(not dispatched and log_for("wan:route")[-1]["result"] == "type_off"
              and log_for("wan:route")[-1]["transition"] == "resolved", "... without a push (logged type_off)")
        # resolving a dashboard-only incident is not pushed either
        n = len(AH.load_log())
        A._alg._reconcile_incidents({"plugin:alpha:flap:02:00:00:00:00:09": ("warning", "Flapping", "x")})
        settle(n)
        check(not dispatched and [e["result"] for e in log_for("memory:root")] == ["dashboard_only", "dashboard_only"],
              "Dashboard only: resolved without a push")

        # history rows carry the type and mode
        code, hist = A._alg.build_alert_history({"limit": "50"}, {"username": "boss", "role": "admin"})
        row = next((r for r in hist["items"] if r["key"] == "memory:root"), {})
        check((row.get("alert_type") or {}).get("id") == "memory" and row["alert_type"]["mode"] == "dashboard",
              "history row: alert type + mode (%r)" % row.get("alert_type"))
        check(any(r["push"]["opened"] and r["push"]["opened"]["label"] == "Dashboard only" for r in hist["items"]),
              "history row: push 'Dashboard only'")

        # device alerts: Off -> dropped, Dashboard only -> listed, push -> dispatched with force
        A._alg.save_alert_types({"modes": {"device-quarantine": "off", "device-new": "dashboard"}}, {"username": "boss"})
        dispatched.clear()
        n = len(AH.load_log())
        A._devm._device_alert_send("q-aa", "warning", "Device quarantined: cam", "Internet blocked by boss.")
        A._devm._device_alert_send("n:bb", "info", "New device on LAN: printer", "Unknown vendor.")
        A._devm._device_alert_send("f:cc", "critical", "Device flagged: tv", "C2 contact.")
        settle(n, 2)
        check(not log_for("device:q-aa") and ("device:q-aa", "device") not in dispatched,
              "device alert of an Off type: nothing sent or listed")
        e = log_for("device:n:bb")
        check(e and e[-1]["result"] == "dashboard_only" and e[-1]["title"] == "New device on LAN: printer"
              and ("device:n:bb", "device") not in dispatched, "device alert, Dashboard only: listed with its text")
        check(("device:f:cc", "device") in dispatched, "device alert, push: dispatched")

        # saving the channels / the device alerts keeps the types
        A._alg.save_alert_config({"min_severity": "critical"})
        raw = json.load(open(A._alg.ALERT_CONFIG_FILE))
        check(raw.get("types", {}).get("disk") == "off" and raw["min_severity"] == "critical",
              "save_alert_config keeps types")
        A._devm.save_device_alert_config({"new_device": "all"})
        raw = json.load(open(A._alg.ALERT_CONFIG_FILE))
        check(raw.get("types", {}).get("disk") == "off" and raw["devices"]["new_device"] == "all",
              "save_device_alert_config keeps types")
        A._alg.save_alert_config({"min_severity": "warning"})
        check(json.load(open(A._alg.ALERT_CONFIG_FILE)).get("devices", {}).get("new_device") == "all",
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
        check(json.load(open(A._alg.ALERT_CONFIG_FILE))["types"].get("disk") == "off", "refused requests changed nothing")
        r = h.request("POST", "/api/alerts/types", role="admin", origin=h.SAME, body={"modes": {"disk": "push"}})
        check(r.status == 200 and r.json["ok"] and "disk" not in json.load(open(A._alg.ALERT_CONFIG_FILE))["types"],
              "admin sets disk back to its default (dropped from the file)")
        r = h.request("POST", "/api/alerts/types", role="admin", origin=h.SAME, body={"modes": {"sshd-wan": "off"}})
        check(r.status == 400 and "cannot be switched off" in (r.json or {}).get("error", ""),
              "safety type cannot be switched off (400)")
        r = h.request("POST", "/api/alerts/types", role="admin", origin=h.SAME, body={"modes": "x"})
        check(r.status == 400, "malformed body -> 400")
    finally:
        h.close()


def t_silence_pure():
    sil = {}
    inc = {"id": "i1", "key": "disk:root"}
    e = T.add_silence(sil, inc, "1h", "boss", 1000.0)
    check(e["until"] == 4600.0 and T.silence_for(sil, inc, 4599) and not T.silence_for(sil, inc, 4600),
          "1 h silence: active until its end")
    check(T.silence_for(sil, {"id": "other", "key": "disk:root"}, 2000), "timed silence covers a re-opened alert")
    check(T.prune_silences(sil, 4600) == 1 and not sil, "expired silence pruned")
    for d, secs in (("8h", 28800), ("24h", 86400)):
        check(T.add_silence({}, inc, d, "", 0.0)["until"] == secs, "%s silence" % d)
    T.add_silence(sil, inc, "resolved", "boss", 1000.0)
    check(T.silence_for(sil, inc, 10 ** 9) and not T.silence_for(sil, {"id": "i2", "key": "disk:root"}, 1001),
          "until resolved: only that incident, no time limit")
    check(T.prune_silences(sil, 10 ** 9) == 0, "until resolved: kept without an active map")
    check(T.prune_silences(sil, 1001, {"disk:root": "i1"}) == 0 and sil, "kept while its incident is active")
    check(T.prune_silences(sil, 1001, {}) == 1 and not sil, "dropped once its incident is gone")
    for bad in ("2h", "", None):
        try:
            T.add_silence({}, inc, bad, "", 0)
            check(False, "bad duration %r refused" % bad)
        except ValueError:
            check(True, "bad duration %r refused" % bad)
    v = T.silence_view(T.add_silence({}, inc, "8h", "boss", 0.0))
    check(v == {"duration": "8h", "label": "8 hours", "until": 28800, "by": "boss", "at": 0.0}, "silence view")


def t_silence_api():
    import api_harness
    h = api_harness.Harness()
    try:
        A = h.mod
        s = h.scratch
        A._alg.ALERT_CONFIG_FILE = os.path.join(s, "alerts.json")
        A._alg.INCIDENTS_FILE = os.path.join(s, "incidents.json")
        AH.LOG_FILE = os.path.join(s, "alert-log.json")
        T.SILENCE_FILE = os.path.join(s, "alert-silences.json")
        with open(A._alg.ALERT_CONFIG_FILE, "w") as f:
            json.dump(OLD_ALERTS, f)
        A._ph._plugin_ids = lambda: []
        A._alg._ALERT_REGISTRY.update(at=0.0, reg=None, index=None)
        dispatched = []
        A._alg._dispatch_alert = lambda cfg, inc, tr, force=False, priority=None: dispatched.append((inc["key"], tr)) or []

        def results(key):
            return [(e["transition"], e["result"]) for e in AH.load_log() if e.get("key") == key]

        def settle(n_before, n=1):
            deadline = time.time() + 5
            while time.time() < deadline and len(AH.load_log()) < n_before + n:
                time.sleep(0.02)

        def run(desired, n=0):
            before = len(AH.load_log())
            out = A._alg._reconcile_incidents(dict(desired))
            settle(before, n)
            return out

        disk = {"disk:root": ("critical", "Disk", "99 %")}
        lan = {"lan:eth9": ("critical", "LAN missing", "gone")}
        run(dict(disk, **lan), 2)
        inc_disk = next(i for i in A._alg._load_incidents() if i["key"] == "disk:root")
        inc_lan = next(i for i in A._alg._load_incidents() if i["key"] == "lan:eth9" and i["status"] == "active")
        check(results("disk:root") == [("opened", "sent")], "fixture: disk alert opened + pushed")

        code, r = A._alg.silence_incident({"id": inc_disk["id"], "duration": "1h"}, {"username": "boss"})
        check(code == 200 and r["ok"] and r["silenced"]["duration"] == "1h", "silence 1 h")
        check(oct(os.stat(T.SILENCE_FILE).st_mode & 0o777) == "0o600", "silence file 0600")
        b = A._alg.build_incidents()
        row = next(i for i in b["incidents"] if i["key"] == "disk:root")
        check(row.get("silenced", {}).get("duration") == "1h" and b["silenced"] == 1
              and b["attention"] == b["unacknowledged"] - 1, "bell: silenced flag, left out of the badge (%r)" %
              {k: b[k] for k in ("silenced", "attention", "unacknowledged")})
        code, hist = A._alg.build_alert_history({}, {"username": "boss", "role": "admin"})
        hr = next(x for x in hist["items"] if x["id"] == inc_disk["id"])
        check((hr.get("silenced") or {}).get("label") == "1 hour", "history row carries the silence")

        # resolves while silenced -> no push; re-opens inside the hour -> no push
        dispatched.clear()
        run(lan, 1)
        run(dict(disk, **lan), 1)
        check(not [d for d in dispatched if d[0] == "disk:root"]
              and results("disk:root")[-2:] == [("resolved", "silenced"), ("opened", "silenced")],
              "silenced: resolve and re-open not pushed (%r)" % results("disk:root"))
        check(AH.PUSH_LABELS["silenced"] == "Silenced", "push label Silenced")
        # expiry: the silence ends by itself
        sil = T.load_silences()
        sil["disk:root"]["until"] = time.time() - 1
        T.save_silences(sil)
        run(lan, 1)
        check(("disk:root", "resolved") in dispatched and "disk:root" not in T.load_silences(),
              "after the silence ends: pushed again, entry pruned")
        b = A._alg.build_incidents()
        check(not [i for i in b["incidents"] if i.get("silenced")], "expired silence no longer greys the bell")

        # until resolved: covers this incident only; its resolve is not pushed; then over
        code, r = A._alg.silence_incident({"id": inc_lan["id"], "duration": "resolved"}, {"username": "boss"})
        check(r["ok"] and r["silenced"]["until"] is None, "silence until resolved")
        dispatched.clear()
        run({}, 1)
        check(("lan:eth9", "resolved") not in dispatched and results("lan:eth9")[-1] == ("resolved", "silenced")
              and "lan:eth9" not in T.load_silences(), "until resolved: resolve not pushed, silence over")
        run(lan, 1)
        check(("lan:eth9", "opened") in dispatched, "the next occurrence is pushed again")

        # refusals
        inc_lan = next(i for i in A._alg._load_incidents() if i["key"] == "lan:eth9" and i["status"] == "active")
        code, r = A._alg.silence_incident({"id": "nope", "duration": "1h"}, {"username": "boss"})
        check(code == 200 and not r["ok"], "unknown / closed alert refused")
        code, r = A._alg.silence_incident({"id": inc_lan["id"], "duration": "cancel"}, {"username": "boss"})
        check(not r["ok"], "cancel without a silence refused")
        for bad in ({"id": inc_lan["id"], "duration": "2h"}, {"duration": "1h"}):
            try:
                A._alg.silence_incident(bad, {"username": "boss"})
                check(False, "bad request refused %r" % bad)
            except ValueError:
                check(True, "bad request refused %r" % bad)
        A._alg.silence_incident({"id": inc_lan["id"], "duration": "24h"}, {"username": "boss"})
        code, r = A._alg.silence_incident({"id": inc_lan["id"], "duration": "cancel"}, {"username": "boss"})
        check(r["ok"] and "lan:eth9" not in T.load_silences(), "unsilence")

        # bounded state
        big = {}
        for n in range(T.SILENCE_MAX + 30):
            T.add_silence(big, {"id": "x%d" % n, "key": "k:%d" % n}, "24h", "", 1000.0 + n)
        T.save_silences(big)
        kept = T.load_silences()
        check(len(kept) == T.SILENCE_MAX and "k:%d" % (T.SILENCE_MAX + 29) in kept and "k:0" not in kept,
              "silences bounded (newest kept)")
        T.save_silences({})

        # HTTP
        r = h.request("POST", "/api/incidents/silence", role="viewer", origin=h.SAME,
                      body={"id": inc_lan["id"], "duration": "1h"})
        check(r.status == 403, "viewer cannot silence (%s)" % r.status)
        r = h.request("POST", "/api/incidents/silence", role="admin", origin="https://evil.example",
                      body={"id": inc_lan["id"], "duration": "1h"})
        check(r.status == 403 and not T.load_silences(), "foreign Origin refused (%s)" % r.status)
        r = h.request("POST", "/api/incidents/silence", role="admin", origin=h.SAME,
                      body={"id": inc_lan["id"], "duration": "8h"})
        check(r.status == 200 and r.json["ok"] and "lan:eth9" in T.load_silences(), "admin silences over HTTP")
        r = h.request("POST", "/api/incidents/silence", role="admin", origin=h.SAME,
                      body={"id": inc_lan["id"], "duration": "forever"})
        check(r.status == 400, "bad duration -> 400")
        r = h.request("GET", "/api/incidents", role="viewer")
        row = next((i for i in (r.json or {}).get("incidents", []) if i["key"] == "lan:eth9"), {})
        check(r.status == 200 and row.get("silenced", {}).get("duration") == "8h", "viewer's bell shows the silence")
    finally:
        T.SILENCE_FILE = "/var/lib/tuxwall/alert-silences.json"
        h.close()


def t_attention_count():
    """GET /api/incidents attention_degraded / notices / attention: the
    "Degraded" label and the bell badge count only open warning/critical
    alerts that are not silenced and whose type is "Push + dashboard"."""
    import api_harness
    h = api_harness.Harness()
    try:
        A = h.mod
        s = h.scratch
        A._alg.ALERT_CONFIG_FILE = os.path.join(s, "alerts.json")
        A._alg.INCIDENTS_FILE = os.path.join(s, "incidents.json")
        T.SILENCE_FILE = os.path.join(s, "alert-silences.json")
        with open(A._alg.ALERT_CONFIG_FILE, "w") as f:
            json.dump(dict(OLD_ALERTS, types={"memory": "dashboard",
                                              "plugin:alpha:weak-signal-clients": "dashboard"}), f)
        A._alg._alert_registry_plugins = lambda: [plugin("alpha", "Alpha APs", [
            {"type": "flapping-client", "title": "Flapping", "severity": "warning"},
            {"type": "weak-signal-clients", "title": "Weak", "severity": "warning"},
            {"type": "tx-failed-clients", "title": "Tx", "severity": "info", "default": "dashboard"}])]
        A._alg._ALERT_REGISTRY.update(at=0.0, reg=None, index=None)
        now = time.time()

        def inc(n, key, sev, **kw):
            return dict({"id": "i%d" % n, "key": key, "severity": sev, "status": "active", "title": key,
                         "detail": "", "first_seen": now, "last_seen": now - n}, **kw)
        items = [
            inc(1, "disk:root", "critical"),                                  # counts
            inc(2, "lan:eth9", "warning", acknowledged=True),                 # counts (label), not the badge
            inc(3, "wan:unstable", "warning"),                                # silenced -> notice
            inc(4, "memory:root", "critical"),                                # Dashboard only -> notice
            inc(5, "plugin:alpha:flapping-client:aa:bb:cc:00:00:01", "warning"),   # plugin push -> counts
            inc(6, "plugin:alpha:weak-signal-clients", "warning"),            # plugin Dashboard only -> notice
            inc(7, "plugin:alpha:tx-failed-clients", "info"),                 # info + default dashboard -> notice
            inc(8, "plugin:alpha:something-else", "info"),                    # info, push -> notice
            inc(9, "plugin:zeta:gone", "warning"),                            # untyped (no plugin) -> push -> counts
            inc(10, "vlan:eth0.5", "warning", status="resolved"),             # resolved -> nothing
        ]
        with open(A._alg.INCIDENTS_FILE, "w") as f:
            json.dump({"items": items}, f)
        sil = {}
        T.add_silence(sil, items[2], "8h", "boss", now)
        T.save_silences(sil)
        b = A._alg.build_incidents()
        check(b["active"] == 9 and b["unacknowledged"] == 8, "active / unacknowledged unchanged (%r)" %
              {k: b[k] for k in ("active", "unacknowledged")})
        check(b["attention_degraded"] == 4 and b["notices"] == 5,
              "attention_degraded: warning/critical, not silenced, not Dashboard only (%r)" %
              {k: b[k] for k in ("attention_degraded", "notices")})
        check(b["attention"] == 3, "bell badge: the same rule, acknowledged ones left out (%r)" % b["attention"])
        check(b["silenced"] == 1 and b["critical"] == 2 and b["warning"] == 5, "silenced / critical / warning counts")

        # only notices -> 0 (the label says Healthy, tooltip "N notices")
        with open(A._alg.INCIDENTS_FILE, "w") as f:
            json.dump({"items": [items[2], items[3], items[5], items[6], items[7]]}, f)
        b = A._alg.build_incidents()
        check(b["attention_degraded"] == 0 and b["attention"] == 0 and b["notices"] == 5 and b["active"] == 5,
              "only silenced / Dashboard only / info alerts: 0 degraded, 5 notices")
        T.save_silences({})
        b = A._alg.build_incidents()
        check(b["attention_degraded"] == 1 and b["notices"] == 4, "unsilenced warning counts again")
        with open(A._alg.INCIDENTS_FILE, "w") as f:
            json.dump({"items": []}, f)
        b = A._alg.build_incidents()
        check(b["attention_degraded"] == 0 and b["notices"] == 0 and b["attention"] == 0, "no alerts: all 0")
    finally:
        T.SILENCE_FILE = "/var/lib/tuxwall/alert-silences.json"
        h.close()


def main():
    t_registry()
    t_core_keys_covered()
    t_index()
    t_modes()
    t_api()
    t_silence_pure()
    t_silence_api()
    t_attention_count()
    print("alert_types_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
