#!/usr/bin/env python3
"""The essential services of a TuxWall router - one list (3.4.2).

Used by the Overview Services card (GET /api/system/services -> "essential"),
the Home Assistant summary (/api/integration/summary services.units and its
"core services healthy" sensor), the AI assistant's facts and the incident
check that raises "<service> is not running" (only the entries with an
``incident`` severity - the same five units as before 3.4.2).

Groups: Network, Security, TuxWall, Optional (only when installed and in
use), Scheduled jobs (timers: last run time + result).

Rules
  - a unit that is not installed (LoadState not-found) is skipped, never
    shown as down; ``alt`` names a stand-in (sshd without socket
    activation runs as ssh.service);
  - ``optional`` units are listed only when enabled or running;
  - ``may_be_off`` units that are disabled and inactive read "Off" (a
    choice, not a fault: no VPN, no SQM, no AI assistant, ...); they are
    not counted in "N/M healthy";
  - Type=oneshot units read Running while "active (exited)" - their normal
    state; Zeek (zeekctl, oneshot) additionally needs live zeek processes:
    none -> Stopped, none capturing (-i) -> Degraded;
  - Degraded = systemd active but a functional check fails: the active
    problems of svc_health (Kea not serving on an interface, Unbound not
    answering, SSH not reachable on the LAN, web server not answering, a
    restart loop) name their unit; "activating" (auto-restart) too;
  - timers: Off when disabled, Stopped (not scheduled) when enabled but
    inactive, a failed last run (Result != success) is a warning.

Not essential, never listed: tuxwall-collector (the tuxwall.org community
hub, deployed only on that server by scripts/deploy-collector.sh).

Pure stdlib; every system access goes through an Env, so
tools/core_services_check.py runs it on fixtures.
"""

import os
import subprocess

GROUPS = (
    ("network", "Network"),
    ("security", "Security"),
    ("tuxwall", "TuxWall"),
    ("optional", "Optional"),
    ("jobs", "Scheduled jobs"),
)
STATUS_LABELS = {
    "running": "Running", "degraded": "Degraded", "stopped": "Stopped", "failed": "Failed", "off": "Off",
    "ok": "OK", "run_failed": "Last run failed",
}
PROTECTED = {"nginx.service": "it serves this dashboard"}
SHOW_PROPS = ("Id", "LoadState", "ActiveState", "SubState", "UnitFileState", "Type", "Result", "NRestarts",
              "Description", "ExecMainStatus", "ExecMainStartTimestamp", "ExecMainExitTimestamp",
              "LastTriggerUSec", "NextElapseUSecRealtime", "Unit", "ActiveEnterTimestamp")


class Entry:
    __slots__ = ("unit", "label", "group", "why", "kind", "may_be_off", "optional", "alt", "incident", "procs")

    def __init__(self, unit, label, group, why, may_be_off=False, optional=False, alt=None, incident=None,
                 procs=None):
        self.unit, self.label, self.group, self.why = unit, label, group, why
        self.kind = unit.rsplit(".", 1)[-1]
        self.may_be_off, self.optional, self.alt = may_be_off, optional, alt
        self.incident, self.procs = incident, procs


E = Entry
ENTRIES = (
    # Network
    E("unbound.service", "Unbound DNS", "network",
      "Name lookups for every device: websites and apps stop loading by name.", incident="critical"),
    E("kea-dhcp4-server.service", "Kea DHCP", "network",
      "Devices that join or renew get no IPv4 address and drop off the network.", incident="critical"),
    E("radvd.service", "IPv6 router adverts (radvd)", "network",
      "LAN devices get no IPv6 address or route; IPv4 keeps working.", may_be_off=True),
    E("systemd-networkd.service", "Network links (networkd)", "network",
      "Interfaces, VLANs and the WAN lease are no longer managed; a link that drops does not come back."),
    E("networkd-dispatcher.service", "Network event hooks", "network",
      "Hooks on link changes stop: the IPv6 default route is not restored right after a WAN blip."),
    E("wg-quick@wg0.service", "WireGuard VPN", "network",
      "VPN clients cannot reach the home network.", may_be_off=True),
    E("ufw.service", "Firewall (ufw)", "network",
      "The firewall rules are not (re)loaded at boot: forwarding and the router's open ports are not "
      "controlled as configured."),
    E("tuxwall-nat.service", "NAT (tuxwall-nat)", "network",
      "LAN devices lose IPv4 internet: the WAN masquerade rule is missing."),
    E("tuxwall-sqm.service", "Traffic shaping (SQM)", "network",
      "Bufferbloat control is off: latency rises under load; the connection itself keeps working.", may_be_off=True),
    E("chrony.service", "Time sync (chrony)", "network",
      "The router and the LAN lose accurate time: certificates, logs and 2FA codes can go wrong.", may_be_off=True),
    E("ssh.socket", "SSH", "network",
      "No SSH logins to the router from the LAN or VPN; the dashboard keeps working.", alt="ssh.service"),
    E("nginx.service", "Web server (nginx)", "network",
      "This dashboard (and its HTTPS) is unreachable; routing and DNS are not affected."),
    # Security
    E("suricata.service", "Suricata IDS", "security",
      "No intrusion detection: no IDS alerts, and device monitoring loses its IDS findings.", incident="warning"),
    E("crowdsec.service", "CrowdSec", "security",
      "No new bans for attackers and no community blocklist updates.", incident="warning"),
    E("crowdsec-firewall-bouncer.service", "CrowdSec firewall bouncer", "security",
      "Ban decisions are no longer enforced in the firewall.", incident="warning"),
    E("zeek.service", "Zeek", "security",
      "Device monitoring goes blind: no connection, DNS or TLS records from the network.", may_be_off=True,
      procs="zeek"),
    E("opencanary.service", "Honeypot (OpenCanary)", "security",
      "The WAN honeypot stops catching scanners (no canary bans).", may_be_off=True),
    E("tuxwall-trap.service", "Honeypot trap service", "security",
      "The honeypot tarpit stops: its WAN ports close and no scanner is trapped or banned."),
    E("tuxwall-tripwire.service", "Tripwire", "security",
      "Intrusion-class events no longer trigger the kill switch or its alerts.", may_be_off=True),
    E("tuxwall-quarantine.service", "Device quarantine", "security",
      "Quarantined devices are not blocked again after a reboot."),
    # TuxWall
    E("tuxwall.service", "Dashboard API", "tuxwall",
      "The dashboard, alerts, Home Assistant data and the background checks stop."),
    E("tuxwall-agent.service", "AI assistant", "tuxwall",
      "The assistant panel does not answer; everything else works.", may_be_off=True),
    E("tuxwall-devicewatch.service", "Device monitoring", "tuxwall",
      "No device findings, new-device alerts or risk scores.", may_be_off=True),
    # Optional
    E("cloudflared.service", "Cloudflare tunnel", "optional",
      "Remote access through the Cloudflare tunnel stops.", optional=True),
    # Scheduled jobs
    E("tuxwall-blocklist-update.timer", "Blocklist update", "jobs",
      "DNS blocklists stop refreshing (the current lists keep blocking).", may_be_off=True),
    E("tuxwall-devicewatch-feeds.timer", "Threat feed update", "jobs",
      "Device monitoring's threat feeds go stale.", may_be_off=True),
    E("suricata-update.timer", "IDS rule update", "jobs",
      "Suricata's rules go stale: new threats are not detected.", may_be_off=True),
    E("crowdsec-hubupdate.timer", "CrowdSec hub update", "jobs",
      "CrowdSec's parsers and scenarios go stale.", may_be_off=True),
    E("tuxwall-tls-renew.timer", "Dashboard certificate renewal", "jobs",
      "The dashboard's HTTPS certificate is not renewed and eventually expires.", may_be_off=True),
    E("tuxwall-kea-mirror.timer", "Lease mirror for plugins", "jobs",
      "Plugins see stale DHCP client names; DHCP itself is not affected.", may_be_off=True),
    E("dailyaidecheck.timer", "AIDE integrity check", "jobs",
      "System files are no longer checked for changes every day.", may_be_off=True),
    E("crowdsec-dedupe.timer", "CrowdSec decision clean-up", "jobs",
      "Duplicate CrowdSec decisions are not cleaned up and the blocklist is not re-applied.", may_be_off=True),
)
NOT_ESSENTIAL = ("tuxwall-collector.service",)


def incident_units():
    """(unit, label, severity) for the "<label> is not running" incidents."""
    return tuple((e.unit, e.label, e.incident) for e in ENTRIES if e.incident)


class Env:
    """systemctl + /proc access (fakes in tools/core_services_check.py)."""

    def show(self, units):
        """systemctl show for the units, in order -> [dict] (None on failure)."""
        cmd = ["systemctl", "show", "--timestamp=unix", "-p", ",".join(SHOW_PROPS)] + list(units)
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        except Exception:
            return None
        if p.returncode != 0 and not p.stdout:
            return None
        return parse_show(p.stdout)

    def processes(self, comm):
        """[(pid, [argv])] of the processes named comm."""
        out = []
        try:
            pids = [d for d in os.listdir("/proc") if d.isdigit()]
        except OSError:
            return out
        for pid in pids:
            try:
                with open("/proc/%s/comm" % pid) as f:
                    if f.read().strip() != comm:
                        continue
                with open("/proc/%s/cmdline" % pid, "rb") as f:
                    argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
            except OSError:
                continue
            out.append((int(pid), argv))
        return out


def parse_show(text):
    blocks, cur = [], {}
    for line in (text or "").splitlines():
        if not line.strip():
            if cur:
                blocks.append(cur)
                cur = {}
            continue
        k, sep, v = line.partition("=")
        if sep:
            cur[k] = v
    if cur:
        blocks.append(cur)
    return blocks


def ts(value):
    """"@1796281261" (--timestamp=unix) -> int; anything else -> None."""
    v = (value or "").strip()
    if v.startswith("@"):
        try:
            n = int(v[1:].split(".")[0])
            return n or None
        except ValueError:
            return None
    return None


def _installed(st):
    return bool(st) and st.get("LoadState") not in (None, "", "not-found", "bad-setting", "error", "masked")


def _in_use(st):
    return st.get("ActiveState") in ("active", "activating", "reloading", "failed") or \
        st.get("UnitFileState") in ("enabled", "enabled-runtime", "static", "linked", "alias", "generated")


def _off(st):
    """Disabled on purpose and not running (masked counts as off too)."""
    return st.get("ActiveState") in ("inactive", "") and st.get("UnitFileState") in (
        "disabled", "masked", "masked-runtime", "indirect", "")


def zeek_state(procs):
    """(status, note) from the zeek processes: running when one captures
    (zeek -i <iface>), degraded when zeek runs but nothing captures."""
    if not procs:
        return "stopped", "systemd reports Zeek as started, but no zeek process is running"
    if any("-i" in argv[1:] for _pid, argv in procs):
        n = sum(1 for _pid, argv in procs if "-i" in argv[1:])
        return "running", "%d capture process%s" % (n, "" if n == 1 else "es")
    return "degraded", "zeek runs, but no process captures traffic (no -i worker)"


def service_row(entry, st, problems, env):
    status, note = "running", ""
    active = st.get("ActiveState") or ""
    if active == "failed":
        status, note = "failed", "Result: %s" % (st.get("Result") or "failed")
    elif active in ("active", "reloading"):
        if entry.procs:
            status, note = zeek_state(env.processes(entry.procs))
        if status == "running":
            mine = [p for p in problems if p.get("unit") in (entry.unit, entry.alt)]
            if mine:
                status, note = "degraded", "; ".join(str(p.get("title") or p.get("key") or "") for p in mine)
    elif active == "activating":
        status = "degraded"
        note = "restarting after a failure" if st.get("SubState") == "auto-restart" else "starting"
    elif entry.may_be_off and _off(st):
        status, note = "off", "disabled (not in use on this router)"
    else:
        status = "stopped"
    return status, note


def timer_row(entry, st, svc, now):
    """(status, note, last_run, last_result, next_run, running)."""
    svc = svc or {}
    last = ts(st.get("LastTriggerUSec")) or ts(svc.get("ExecMainStartTimestamp"))
    nxt = ts(st.get("NextElapseUSecRealtime"))
    ran = ts(svc.get("ExecMainExitTimestamp"))     # empty: not run since boot -> result unknown
    result = (svc.get("Result") or "") if ran else ""
    running = svc.get("ActiveState") in ("activating", "active", "reloading") and svc.get("Type") == "oneshot"
    if entry.may_be_off and _off(st):
        return "off", "disabled", last, result or None, nxt, False
    if st.get("ActiveState") != "active":
        return "stopped", "the timer is not scheduled", last, result or None, nxt, False
    if running:
        return "ok", "running now", last, None, nxt, True
    if svc.get("ActiveState") == "failed" or (result and result != "success"):
        code = svc.get("ExecMainStatus")
        return "run_failed", "last run: %s%s" % (result or "failed", " (exit %s)" % code if code not in (None, "", "0")
                                                 else ""), last, result or "failed", nxt, False
    return "ok", "", last, result or None, nxt, False


def collect(env=None, problems=(), now=0.0):
    """-> {"groups": [...], "units": [row], "healthy": n, "counted": m}.
    problems: [{"unit", "key", "title"}] - svc_health's active problems."""
    env = env or Env()
    problems = [p for p in problems or [] if isinstance(p, dict)]
    names = []
    for e in ENTRIES:
        names.append(e.unit)
        if e.alt:
            names.append(e.alt)
    timers = [e for e in ENTRIES if e.kind == "timer"]
    first = env.show(names) or []
    by = {}
    if len(first) == len(names):
        by = dict(zip(names, first))
    else:
        by = {b.get("Id"): b for b in first if b.get("Id")}
    svc_names = []
    for e in timers:
        st = by.get(e.unit) or {}
        target = st.get("Unit") or e.unit[:-len(".timer")] + ".service"
        if target not in by and target not in svc_names:
            svc_names.append(target)
    if svc_names:
        more = env.show(svc_names) or []
        if len(more) == len(svc_names):
            by.update(zip(svc_names, more))
        else:
            by.update({b.get("Id"): b for b in more if b.get("Id")})

    rows = []
    for e in ENTRIES:
        unit, st = e.unit, by.get(e.unit) or {}
        if e.alt:
            alt = by.get(e.alt) or {}
            if (not _installed(st) or not _in_use(st)) and _installed(alt) and _in_use(alt):
                unit, st = e.alt, alt
        if not _installed(st):
            continue
        if e.optional and not _in_use(st):
            continue
        row = {"unit": unit, "label": e.label, "group": e.group, "kind": unit.rsplit(".", 1)[-1], "why": e.why,
               "active": st.get("ActiveState") or "", "sub": st.get("SubState") or "",
               "desc": st.get("Description") or "", "enabled": st.get("UnitFileState") or ""}
        if e.kind == "timer":
            svc = by.get(st.get("Unit") or unit[:-len(".timer")] + ".service") or {}
            status, note, last, result, nxt, running = timer_row(e, st, svc, now)
            row.update(last_run=last, last_result=result, next_run=nxt, running=running,
                       service=st.get("Unit") or "")
        else:
            status, note = service_row(e, st, problems, env)
            row["since"] = ts(st.get("ActiveEnterTimestamp"))
            row["restarts"] = int(st.get("NRestarts") or 0) if str(st.get("NRestarts") or "0").isdigit() else 0
        row.update(status=status, status_label=STATUS_LABELS[status], note=note,
                   ok=status in ("running", "ok", "off"), counted=status != "off",
                   actions=_actions(row, status))
        rows.append(row)
    counted = [r for r in rows if r["counted"]]
    return {"groups": [{"id": g, "label": lab} for g, lab in GROUPS if any(r["group"] == g for r in rows)],
            "units": rows, "healthy": sum(1 for r in counted if r["ok"]), "counted": len(counted)}


def _actions(row, status):
    """Dashboard buttons (admin only, enforced by the API): services only,
    never the dashboard's own web server."""
    if row["kind"] != "service" or row["unit"] in PROTECTED or status == "off":
        return []
    return ["restart"] if status in ("running", "degraded") else ["start"]
