#!/usr/bin/env python3
"""Essential services list (3.4.2): www/includes/core_services.py on fixtures.

- composition: groups in order, every entry once, tuxwall-collector never
  listed (even when it runs); units that are not installed are skipped,
  never "down"; cloudflared (optional) only when enabled or running; the
  ssh.service stand-in when sshd is not socket-activated;
- states: oneshot "active (exited)" = Running, disabled + inactive = Off for
  may-be-off units (not counted) but Stopped for core ones, failed, Degraded
  from svc_health problems (Kea / SSH / restart loop) and from auto-restart;
- Zeek: real processes decide (none -> Stopped, no -i worker -> Degraded);
- timers: last run time + result (failed -> warning), running now, Off,
  not scheduled, never run since boot;
- actions: services only, never nginx, start vs restart;
- the incident check keeps its five units; systemctl show parsing;
- api_server: /api/system/services carries "essential", the HA summary's
  services.units follow it (no collector), the AI facts use it.

    python3 tools/core_services_check.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

import core_services as C  # noqa: E402

PASS = FAIL = 0
NOW = 1_800_000_000


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def svc(active="active", sub="running", enabled="enabled", typ="simple", result="success", restarts=0, **kw):
    d = {"LoadState": "loaded", "ActiveState": active, "SubState": sub, "UnitFileState": enabled, "Type": typ,
         "Result": result, "NRestarts": str(restarts), "Description": "fixture", "ActiveEnterTimestamp": "@%d" % (NOW - 600)}
    d.update(kw)
    return d


def timer(enabled="enabled", active="active", last=NOW - 3600, nxt=NOW + 3600, unit=None):
    d = {"LoadState": "loaded", "ActiveState": active, "SubState": "waiting" if active == "active" else "dead",
         "UnitFileState": enabled, "LastTriggerUSec": "@%d" % last if last else "",
         "NextElapseUSecRealtime": "@%d" % nxt if nxt else "", "Result": "success"}
    if unit:
        d["Unit"] = unit
    return d


def job(result="success", exit_ts=NOW - 3500, active="inactive", status="0"):
    return {"LoadState": "loaded", "ActiveState": active, "SubState": "dead", "UnitFileState": "static",
            "Type": "oneshot", "Result": result, "ExecMainStatus": status,
            "ExecMainStartTimestamp": "@%d" % (exit_ts - 60) if exit_ts else "",
            "ExecMainExitTimestamp": "@%d" % exit_ts if exit_ts else ""}


NOT_FOUND = {"LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead", "UnitFileState": ""}


def healthy_box():
    units = {}
    for e in C.ENTRIES:
        if e.kind == "timer":
            units[e.unit] = timer()
            units[e.unit[:-len(".timer")] + ".service"] = job()
        elif e.kind == "socket":
            units[e.unit] = {"LoadState": "loaded", "ActiveState": "active", "SubState": "listening",
                             "UnitFileState": "enabled", "Result": "success"}
        else:
            units[e.unit] = svc()
    for u in ("wg-quick@wg0.service", "ufw.service", "tuxwall-nat.service", "tuxwall-sqm.service",
              "tuxwall-quarantine.service", "zeek.service"):
        units[u] = svc(sub="exited", typ="oneshot")
    units["ssh.service"] = svc(enabled="disabled")
    units["tuxwall-collector.service"] = svc()
    return units


class FakeEnv:
    def __init__(self, units, procs=None, by_id=False):
        self.units = units
        self.procs = procs if procs is not None else {"zeek": [(10, ["/opt/zeek/bin/zeek", "-i", "lan0", "local"]),
                                                                (11, ["/opt/zeek/bin/zeek", "-U", ".status"])]}
        self.calls = []
        self.by_id = by_id

    def show(self, names):
        self.calls.append(list(names))
        out = [dict(self.units.get(n, NOT_FOUND), Id=n) for n in names]
        if self.by_id:          # systemctl answered fewer blocks: map by Id
            return list(reversed(out))[:-1] + [out[0]]
        return out

    def processes(self, comm):
        return list(self.procs.get(comm, []))


def rows(d):
    return {r["unit"]: r for r in d["units"]}


def t_composition():
    env = FakeEnv(healthy_box())
    d = C.collect(env, now=NOW)
    r = rows(d)
    check([g["id"] for g in d["groups"]] == ["network", "security", "tuxwall", "optional", "jobs"], "groups in order")
    want = [e.unit for e in C.ENTRIES]
    check([u["unit"] for u in d["units"]] == want, "every entry once, in list order")
    check("tuxwall-collector.service" not in r and not [e for e in C.ENTRIES if "collector" in e.unit]
          and "tuxwall-collector.service" in C.NOT_ESSENTIAL, "tuxwall-collector is never listed")
    check(d["healthy"] == d["counted"] == len(want), "all healthy: %d/%d" % (d["healthy"], d["counted"]))
    check(len(env.calls) == 2 and "ssh.service" in env.calls[0]
          and all(c.endswith(".service") for c in env.calls[1]), "two systemctl calls (units + timer jobs)")
    for e in C.ENTRIES:
        check(e.group in dict(C.GROUPS) and len(e.why) > 20, "%s: group + a 'what stops working' text" % e.unit)
    for u in ("ufw.service", "tuxwall-nat.service", "wg-quick@wg0.service", "tuxwall-quarantine.service"):
        check(r[u]["status"] == "running" and r[u]["ok"], "%s oneshot active (exited) = Running" % u)
    keys = {"unit", "label", "group", "kind", "why", "active", "sub", "desc", "status", "status_label", "note", "ok",
            "counted", "actions"}
    check(keys <= set(r["unbound.service"]), "row keys")
    check(r["zeek.service"]["note"] == "1 capture process", "zeek capture count note")

    # by-Id fallback when systemctl answers in another order / fewer blocks
    d2 = C.collect(FakeEnv(healthy_box(), by_id=True), now=NOW)
    check({u["unit"] for u in d2["units"]} == {u["unit"] for u in d["units"]}, "Id mapping fallback")
    # systemctl unavailable: empty list, never "everything down"
    class Dead(FakeEnv):
        def show(self, names):
            return None
    d3 = C.collect(Dead({}), now=NOW)
    check(d3["units"] == [] and d3["counted"] == 0, "no systemctl -> nothing judged")


def t_skips_and_alternatives():
    u = healthy_box()
    for n in ("cloudflared.service", "radvd.service", "dailyaidecheck.timer", "chrony.service"):
        u.pop(n)
    r = rows(C.collect(FakeEnv(u), now=NOW))
    check(not {"cloudflared.service", "radvd.service", "dailyaidecheck.timer", "chrony.service"} & set(r),
          "not installed -> skipped (never down)")
    u = healthy_box()
    u["cloudflared.service"] = svc(active="inactive", sub="dead", enabled="disabled")
    check("cloudflared.service" not in rows(C.collect(FakeEnv(u), now=NOW)), "optional + not in use -> hidden")
    u["cloudflared.service"] = svc(active="failed", sub="failed", enabled="enabled", result="exit-code")
    r = rows(C.collect(FakeEnv(u), now=NOW))
    check(r.get("cloudflared.service", {}).get("status") == "failed", "optional + enabled + failed -> shown failed")
    u = healthy_box()
    u["ssh.socket"] = {"LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead", "UnitFileState": "disabled"}
    u["ssh.service"] = svc(enabled="enabled")
    r = rows(C.collect(FakeEnv(u), now=NOW))
    check("ssh.service" in r and "ssh.socket" not in r and r["ssh.service"]["label"] == "SSH"
          and r["ssh.service"]["status"] == "running", "sshd without socket activation: ssh.service stands in")
    u["ssh.service"] = svc(active="inactive", sub="dead", enabled="disabled")
    r = rows(C.collect(FakeEnv(u), now=NOW))
    check(r.get("ssh.socket", {}).get("status") == "stopped", "neither in use -> the socket, Stopped")
    u = healthy_box()
    u["opencanary.service"] = dict(NOT_FOUND, LoadState="masked")
    check("opencanary.service" not in rows(C.collect(FakeEnv(u), now=NOW)), "masked -> skipped")


def t_states():
    u = healthy_box()
    u["wg-quick@wg0.service"] = svc(active="inactive", sub="dead", enabled="disabled", typ="oneshot")
    u["tuxwall-agent.service"] = svc(active="inactive", sub="dead", enabled="disabled")
    u["unbound.service"] = svc(active="inactive", sub="dead", enabled="disabled")
    u["suricata.service"] = svc(active="failed", sub="failed", result="exit-code")
    u["tuxwall-sqm.service"] = svc(active="inactive", sub="dead", enabled="enabled", typ="oneshot")
    u["crowdsec.service"] = svc(active="activating", sub="auto-restart", restarts=4)
    u["radvd.service"] = svc(active="activating", sub="start-pre")
    d = C.collect(FakeEnv(u), now=NOW)
    r = rows(d)
    check(r["wg-quick@wg0.service"]["status"] == "off" and r["wg-quick@wg0.service"]["ok"]
          and not r["wg-quick@wg0.service"]["counted"], "no VPN (disabled, inactive) -> Off, not counted")
    check(r["tuxwall-agent.service"]["status"] == "off", "AI assistant not set up -> Off")
    check(r["unbound.service"]["status"] == "stopped" and not r["unbound.service"]["ok"],
          "core unit disabled + inactive -> Stopped (not Off)")
    check(r["suricata.service"]["status"] == "failed" and r["suricata.service"]["status_label"] == "Failed"
          and "exit-code" in r["suricata.service"]["note"], "failed")
    check(r["tuxwall-sqm.service"]["status"] == "stopped", "enabled but inactive -> Stopped")
    check(r["crowdsec.service"]["status"] == "degraded" and "restarting" in r["crowdsec.service"]["note"]
          and r["crowdsec.service"]["restarts"] == 4, "auto-restart -> Degraded")
    check(r["radvd.service"]["status"] == "degraded" and r["radvd.service"]["note"] == "starting", "starting -> Degraded")
    bad = [x for x in d["units"] if x["counted"] and not x["ok"]]
    check(d["healthy"] == d["counted"] - len(bad) and d["counted"] == len(C.ENTRIES) - 2,
          "N/M: off units not counted (%d/%d)" % (d["healthy"], d["counted"]))

    probs = [{"unit": "kea-dhcp4-server.service", "key": "health:dhcp:lan0", "title": "DHCP is not served on lan0"},
             {"unit": "ssh.socket", "key": "health:ssh:lan", "title": "SSH is not reachable on the LAN"},
             {"unit": "unbound.service", "key": "health:restarts:unbound.service", "title": "DNS keeps restarting"},
             {"unit": "nginx.service", "key": "health:web:nginx", "title": "Web server is not answering"},
             "junk"]
    r = rows(C.collect(FakeEnv(healthy_box()), problems=probs, now=NOW))
    check(r["kea-dhcp4-server.service"]["status"] == "degraded" and "lan0" in r["kea-dhcp4-server.service"]["note"]
          and not r["kea-dhcp4-server.service"]["ok"], "Kea active but not serving -> Degraded")
    check(r["ssh.socket"]["status"] == "degraded", "SSH not reachable -> Degraded")
    check(r["unbound.service"]["status"] == "degraded" and r["nginx.service"]["status"] == "degraded",
          "restart loop / web check -> Degraded")
    u = healthy_box()
    u["ssh.socket"] = {"LoadState": "loaded", "ActiveState": "inactive", "UnitFileState": "disabled"}
    r = rows(C.collect(FakeEnv(u), problems=probs[1:2], now=NOW))
    check(r["ssh.service"]["status"] == "degraded", "SSH problem also marks the ssh.service stand-in")
    r = rows(C.collect(FakeEnv(dict(healthy_box(), **{"kea-dhcp4-server.service": svc(active="failed")})),
                       problems=probs, now=NOW))
    check(r["kea-dhcp4-server.service"]["status"] == "failed", "failed wins over a functional problem")


def t_zeek():
    Z = lambda procs, **kw: rows(C.collect(FakeEnv(healthy_box(), procs={"zeek": procs}), now=NOW, **kw))["zeek.service"]  # noqa: E731
    z = Z([])
    check(z["status"] == "stopped" and not z["ok"] and "no zeek process" in z["note"],
          "zeekctl oneshot active (exited) but no zeek process -> Stopped")
    z = Z([(5, ["/opt/zeek/bin/zeek", "-U", ".status", "-p", "manager"])])
    check(z["status"] == "degraded" and "no -i worker" in z["note"], "zeek without a capture worker -> Degraded")
    z = Z([(5, ["/usr/local/zeek/bin/zeek", "-i", "eth1"]), (6, ["/usr/local/zeek/bin/zeek", "-i", "wg0"])])
    check(z["status"] == "running" and z["note"] == "2 capture processes", "standalone/cluster workers -> Running")
    z = Z([(5, ["zeek", "-x", "-i"])])
    check(z["status"] == "running", "-i anywhere after argv[0]")
    u = healthy_box()
    u["zeek.service"] = svc(active="inactive", sub="dead", enabled="disabled", typ="oneshot")
    check(rows(C.collect(FakeEnv(u, procs={"zeek": []}), now=NOW))["zeek.service"]["status"] == "off",
          "Zeek disabled on purpose -> Off")
    u["zeek.service"] = svc(active="failed", typ="oneshot", result="timeout")
    check(rows(C.collect(FakeEnv(u, procs={"zeek": []}), now=NOW))["zeek.service"]["status"] == "failed",
          "zeekctl deploy failed -> Failed")
    check(C.zeek_state([])[0] == "stopped", "zeek_state([])")


def t_timers():
    u = healthy_box()
    u["suricata-update.service"] = job(result="exit-code", status="1")
    u["dailyaidecheck.service"] = job(active="activating", exit_ts=None)
    u["crowdsec-dedupe.timer"] = timer(enabled="disabled", active="inactive")
    u["tuxwall-tls-renew.timer"] = timer(enabled="enabled", active="inactive")
    u["tuxwall-kea-mirror.service"] = job(exit_ts=None)                     # not run since boot
    u["tuxwall-devicewatch-feeds.timer"] = timer(unit="custom-feeds.service")
    u["custom-feeds.service"] = job(result="signal")
    u["crowdsec-hubupdate.service"] = dict(job(), ActiveState="failed", Result="exit-code", ExecMainStatus="2")
    d = C.collect(FakeEnv(u), now=NOW)
    r = rows(d)
    b = r["tuxwall-blocklist-update.timer"]
    check(b["status"] == "ok" and b["ok"] and b["last_run"] == NOW - 3600 and b["next_run"] == NOW + 3600
          and b["last_result"] == "success" and b["actions"] == [] and b["kind"] == "timer",
          "healthy timer: last/next run + result")
    s = r["suricata-update.timer"]
    check(s["status"] == "run_failed" and not s["ok"] and s["counted"] and s["status_label"] == "Last run failed"
          and "exit 1" in s["note"] and s["last_result"] == "exit-code", "failed last run -> warning (%r)" % s)
    check(r["dailyaidecheck.timer"]["running"] and r["dailyaidecheck.timer"]["status"] == "ok", "running now")
    check(r["crowdsec-dedupe.timer"]["status"] == "off" and not r["crowdsec-dedupe.timer"]["counted"], "disabled timer -> Off")
    check(r["tuxwall-tls-renew.timer"]["status"] == "stopped" and not r["tuxwall-tls-renew.timer"]["ok"],
          "enabled but inactive timer -> Stopped (not scheduled)")
    k = r["tuxwall-kea-mirror.timer"]
    check(k["status"] == "ok" and k["last_result"] is None and k["last_run"] == NOW - 3600,
          "not run since boot: result unknown, last trigger time kept")
    f = r["tuxwall-devicewatch-feeds.timer"]
    check(f["status"] == "run_failed" and f["service"] == "custom-feeds.service", "timer's Unit= followed")
    check(r["crowdsec-hubupdate.timer"]["status"] == "run_failed", "job unit failed -> warning")
    check(C.ts("@1796281261") == 1796281261 and C.ts("") is None and C.ts("Fri 2026-12-04") is None
          and C.ts("@0") is None, "timestamp parsing (--timestamp=unix)")


def t_actions():
    u = healthy_box()
    u["suricata.service"] = svc(active="failed")
    u["tuxwall-agent.service"] = svc(active="inactive", sub="dead", enabled="disabled")
    r = rows(C.collect(FakeEnv(u), problems=[{"unit": "unbound.service", "title": "x"}], now=NOW))
    check(r["nginx.service"]["actions"] == [], "nginx: no restart (serves the dashboard)")
    check(r["unbound.service"]["actions"] == ["restart"], "degraded -> restart")
    check(r["suricata.service"]["actions"] == ["start"], "failed -> start")
    check(r["ssh.socket"]["actions"] == [] and r["tuxwall-tls-renew.timer"]["actions"] == [], "sockets/timers: none")
    check(r["tuxwall-agent.service"]["actions"] == [], "off -> no button")


def t_parse_and_incidents():
    text = "Id=a.service\nLoadState=loaded\nX=1=2\n\n\nId=b.timer\nLastTriggerUSec=@5\n"
    p = C.parse_show(text)
    check(p == [{"Id": "a.service", "LoadState": "loaded", "X": "1=2"}, {"Id": "b.timer", "LastTriggerUSec": "@5"}],
          "parse_show blocks (%r)" % p)
    check(C.incident_units() == (("unbound.service", "Unbound DNS", "critical"),
                                 ("kea-dhcp4-server.service", "Kea DHCP", "critical"),
                                 ("suricata.service", "Suricata IDS", "warning"),
                                 ("crowdsec.service", "CrowdSec", "warning"),
                                 ("crowdsec-firewall-bouncer.service", "CrowdSec firewall bouncer", "warning")),
          "incident check: the same five units, labels and severities as before 3.4.2")


def t_api():
    import api_harness
    h = api_harness.Harness()
    try:
        mod = h.mod
        env = FakeEnv(healthy_box())
        real = C.collect
        mod._cs = type("CS", (), {"collect": staticmethod(lambda env_=None, problems=(), now=0.0:
                                                           real(env, problems=problems, now=now)),
                                  "incident_units": staticmethod(C.incident_units)})
        mod._ESSENTIAL_CACHE.update(at=0.0, data=None)

        class P:
            stdout = "unbound.service loaded active running DNS\n"
            returncode = 0
        orig = mod.subprocess.run
        mod.subprocess.run = lambda *a, **k: P()
        try:
            res = mod.list_system_services()
            ess = res.get("essential") or {}
            check(ess.get("counted") == len(C.ENTRIES) and ess.get("units"), "/api/system/services carries essential")
            integ = mod._integ_services()
            units = [u["unit"] for u in integ["units"]]
            check(integ["essential"] and "tuxwall-collector.service" not in units and "zeek.service" in units
                  and set(integ["units"][0]) == set(mod.INTEGRATION_UNIT_KEYS),
                  "HA summary: the essential list (no collector), compact keys")
            check(integ["healthy"] == integ["counted"] == len(C.ENTRIES), "HA summary: N/M")
            facts = "\n".join(mod._af_section_services())
            check("essential list" in facts and "tuxwall-collector" not in facts and "zeek.service" in facts,
                  "AI facts from the essential list")
            mod._ESSENTIAL_CACHE.update(at=0.0, data=None)
            mod._cs = None
            integ = mod._integ_services()
            check(not integ["essential"] and [u["unit"] for u in integ["units"]] == ["unbound.service"],
                  "without core_services: the fallback list")
            check("tuxwall-collector.service" not in mod.INTEGRATION_CORE_UNITS
                  and "tuxwall-collector" not in mod.AGENT_FACTS_SERVICES, "collector gone from the fallbacks")
        finally:
            mod.subprocess.run = orig
    finally:
        h.close()


def main():
    t_composition()
    t_skips_and_alternatives()
    t_states()
    t_zeek()
    t_timers()
    t_actions()
    t_parse_and_incidents()
    t_api()
    print("core_services_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
