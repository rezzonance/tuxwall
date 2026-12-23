#!/usr/bin/env python3
"""Alert types (3.4.3): every kind of alert TuxWall can raise, from one list.

A TYPE groups incident keys: the core checks of api_server._incident_conditions
(disk:root, wan:route, lan:<iface>, service:<unit>, health:dhcp:<iface>, ...),
the device monitoring push alerts (device:n:<id>, device:f:<id>, device:q-<id>)
and the plugins' incidents (plugin:<id>:<key>). Each type has a title, a short
description, a source (the System > Alerts source ids of alert_history.py),
its severities and a default MODE:

  push       "Push + dashboard": opened as an incident (bell, System > Alerts)
             and pushed through ntfy / webhook - the global minimum severity
             still applies to these;
  dashboard  "Dashboard only": opened as an incident, never pushed (the push
             log records "dashboard only");
  off        not raised at all; an open incident of the type resolves
             silently (no push).

The tripwire's own pushes are types too (group "Tripwire", Push + dashboard
or Dashboard only, never Off); tuxwall-tripwire reads their mode itself.

Every type that existed before 3.4.3 defaults to "push" - its behaviour
until then (the minimum severity decided whether it reached the phone).
The admin's choices live in /etc/tuxwall/alerts.json under "types"
({type id: mode}, only the ones that differ from the default); unknown ids
(an uninstalled plugin's types) are kept but inert.

Keys map to types by pattern: an exact key, or the key followed by ":"
and a dynamic suffix ("plugin:openwrt:flapping-client" covers
"plugin:openwrt:flapping-client:<mac>"); a pattern ending in "*" is a plain
prefix. The longest match wins. A plugin key no declared type covers is the
plugin's "Other" type; a core key no type covers is "Other core alerts".

Silence: an admin silences one open alert for 1 h / 8 h / 24 h or until it
resolves. While silenced its key is not pushed (opened, resolved, re-opened
within the time - a flapping alert stays quiet), the bell greys it out and
leaves it out of the badge, and the push log records "silenced". Timed
silences end by themselves; an "until resolved" one ends with the incident
(its resolve is not pushed either). Bounded state file
/var/lib/tuxwall/alert-silences.json (0600).

Pure stdlib; tools/alert_types_check.py runs it on fixtures.
"""

import json
import os
import re
import tempfile

MODES = ("push", "dashboard", "off")
MODE_LABELS = {"push": "Push + dashboard", "dashboard": "Dashboard only", "off": "Off"}
SEVERITIES = ("info", "warning", "critical")
SEVERITY_RANK = {"info": 1, "warning": 2, "critical": 3}
SOURCE_LABELS = {
    "wan": "WAN",
    "core": "Core",
    "services": "Service health",
    "honeypot": "Honeypot",
    "tripwire": "Tripwire",
    "devices": "Device monitoring",
}
SOURCE_ORDER = ("wan", "core", "services", "honeypot", "tripwire", "devices")
# sources that push on their own terms (no incident, no minimum severity)
OWN_PUSH_SOURCES = ("devices", "tripwire")
TYPE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9:._@-]{0,119}$")
CONFIG_MAX = 1000          # stored type modes (alerts.json "types")


def _t(tid, match, title, description, source, severities, default="push", can_off=True, fixed=None):
    return {"id": tid, "match": tuple(match), "title": title, "description": description, "source": source,
            "severities": tuple(severities), "default": default, "can_off": can_off, "fixed": fixed}


# Core incident checks (api_server._incident_conditions and the modules it
# calls). can_off=False: safety alarms that may be kept off the phone
# ("Dashboard only") but never switched off.
CORE_TYPES = (
    _t("wan-route", ("wan:route",), "WAN has no default route",
       "No default route: all internet access is down (after two failed checks).", "wan", ("critical",)),
    _t("wan-link", ("wan:link",), "WAN link is down",
       "The WAN port reports no link (after two failed checks).", "wan", ("critical",)),
    _t("wan-unstable", ("wan:unstable",), "WAN link is unstable",
       "The WAN port keeps losing its link: several drops within an hour.", "wan", ("warning",)),
    # 3.6.0: TuxWall never creates one; the WAN setting / role, else the first next-hop counts
    # 3.6.4 WAN failover (D7): pushed when the backup takes over and when the main line is back
    # (the resolve); the other three are dashboard only. A manual test raises nothing.
    _t("wan-failover", ("wan:failover",), "Running on the backup line",
       "The main line failed and the backup line carries new connections; the push on its resolve says the "
       "main line is back.", "wan", ("critical",)),
    _t("wan-backup-unavailable", ("wan:backup-unavailable",), "Backup line cannot take over",
       "A backup line is assigned but has been unusable for 5 minutes (no link, no address, no answer or a "
       "sign-in page): a failure of the main line would not fail over.", "wan", ("warning",), default="dashboard"),
    _t("wan-flapping", ("wan:flapping",), "WAN keeps failing over",
       "Three or more failovers within 30 minutes: the main line is unstable; the return delay is doubled.",
       "wan", ("warning",), default="dashboard"),
    _t("wan-monitor", ("wan:monitor",), "WAN failover monitor is not running",
       "A backup line is assigned but tuxwall-wanmon is not running: no failover would happen.", "wan",
       ("warning",), default="dashboard"),
    _t("wan-multipath", ("wan:multipath",), "Multipath default route",
       "The default route has several next-hops (set up outside TuxWall); TuxWall uses the WAN setting or role, "
       "else the first next-hop.", "wan", ("info",), default="dashboard"),
    # 3.6.0: WAN= in sqm.conf (tuxwall-sqm.sh takes it first) differs from the resolved WAN
    _t("sqm-wan-mismatch", ("sqm:wan-mismatch",), "SQM shapes another interface than the WAN",
       "WAN= in /etc/tuxwall/sqm.conf names another interface than TuxWall's WAN (e.g. after the "
       "wan_iface setting changed); reported, the file is never rewritten.", "wan", ("info",),
       default="dashboard"),
    # 3.5.3: debounced in ddns.py (ALERT_AFTER failed runs in a row, the
    # timer backs off in between); a notice by default, never pushed unless
    # the admin switches it to Push + dashboard
    _t("ddns-failed", ("ddns:failed",), "Dynamic DNS update failed",
       "A Dynamic DNS entry (DNS > Dynamic DNS) failed three runs in a row; resolves with its next successful "
       "update.", "wan", ("warning",), default="dashboard"),
    # 3.5.3 (audit F5): Automatic community bans hold their removals while the
    # fetched list looks wrong (fetch failed, truncated, shrank > 20 %)
    _t("community-removal-held", ("community:removal-held",), "Community ban removals held",
       "Automatic community bans did not lift delisted IPs because the fetched list looked wrong (fetch "
       "failed, truncated, empty, or shrank by more than 20 % at once); resolves when the list recovers.",
       "core", ("warning",), default="dashboard"),
    _t("lan-link", ("lan",), "LAN link down or missing",
       "A LAN interface is down or gone.", "core", ("warning", "critical")),
    _t("vlan-link", ("vlan",), "VLAN link down or missing",
       "A configured VLAN interface is down or gone.", "core", ("warning",)),
    _t("fw-function", ("fw:function-*",), "Firewall is not enforcing",
       "INPUT/FORWARD are not DROP: the packet filter is failing open (IPv4 or IPv6).", "core", ("critical",),
       can_off=False),
    _t("ids-eve-stale", ("ids:eve-stale",), "IDS is blind (eve.json frozen)",
       "Suricata alerts but writes to an orphaned eve.json: the dashboard and the tripwire see nothing.",
       "core", ("critical",)),
    _t("tripwire-engine", ("tripwire:engine",), "Tripwire is not watching",
       "The tripwire is armed (or tripped) but its engine or watchers are not running.", "core",
       ("warning", "critical"), can_off=False),
    _t("disk", ("disk:root",), "Root filesystem filling up",
       "Root filesystem 88 % used (warning) or 92 % (critical).", "core", ("warning", "critical")),
    _t("memory", ("memory:root",), "Memory usage high",
       "Memory 92 % used (warning) or 97 % (critical, OOM risk).", "core", ("warning", "critical")),
    _t("temperature", ("temp:cpu",), "CPU temperature high",
       "CPU package at 85 °C (warning) or 92 °C (critical).", "core", ("warning", "critical")),
    _t("port-owner", ("portowner",), "Port taken by another program",
       "A process that is not TuxWall's holds (or shares) a port a TuxWall service needs.", "core",
       ("warning", "critical")),
    _t("sshd-wan", ("sshd:wan",), "Real sshd on the WAN address",
       "The real SSH server listens on the WAN, where only the honeypot's fake SSH belongs.", "core",
       ("critical",), can_off=False),
    _t("port-conflict", ("portconflict",), "Port conflicts with the deception layer",
       "A port forward or WAN allow rule uses a honeypot/canary port: traffic goes to the trap.", "core",
       ("warning",)),
    _t("wan-listener", ("listener",), "Unexpected service reachable from the WAN",
       "A service listens on every interface (or the WAN address) on a port that is not expected.", "core",
       ("warning",)),
    _t("aide-stale", ("aide:stale",), "AIDE integrity check is stale",
       "The nightly file-integrity check has not run for more than 30 hours.", "core", ("warning",)),
    _t("backup-never", ("backup:never",), "No system backup yet",
       "No configuration backup has been created.", "core", ("warning",)),
    _t("backup-stale", ("backup:stale",), "System backup is stale",
       "The newest system backup is older than the threshold set under System > Backups.", "core",
       ("warning",)),
    _t("backup-failed", ("backup:failed",), "System backup failed",
       "The last backup run failed or was interrupted (until the next successful one).", "core",
       ("warning",)),
    _t("backup-usb-failed", ("backup:usb-failed",), "USB backup copy failed",
       "The copy of the backup to the USB drive failed.", "core", ("warning",)),
    _t("nat-duplicates", ("nat:duplicates",), "Duplicate NAT masquerade rules",
       "A legacy NAT stanza in before.rules is re-appended on every firewall reload.", "core", ("warning",)),
    _t("plugin-integrity", (), "Plugin blocked (integrity)",
       "A plugin's files changed since they were pinned, or are unsafe: it is not run.", "core",
       ("warning", "critical"), can_off=False),
    # 3.6.0: Security > Attacks > Top Attackers, repeat-offender auto-ban (autoban.py); open for 24 h
    _t("autoban", ("autoban",), "Repeat offender auto-banned",
       "The auto-ban banned a source for 90 days (local CrowdSec ban, never reported): it reached the "
       "threshold of blocked hits in 24 h or distinct ports in 60 min. Open for 24 h.", "core", ("info",),
       default="dashboard"),
    _t("core-other", ("*",), "Other core alerts",
       "Any core alert not listed above.", "core", ("info", "warning", "critical")),
    # service health (systemd state + what the services actually do)
    _t("service-unbound-function", ("service:unbound-function",), "Unbound runs but does not resolve",
       "DNS answers nothing while the WAN path works: every client's lookups fail.", "services", ("critical",)),
    _t("health-dhcp", ("health:dhcp",), "Kea is not serving DHCP on a network",
       "Kea runs but holds no DHCP socket on a network it serves.", "services", ("critical",)),
    _t("health-dns", ("health:dns",), "Unbound is not answering on an address",
       "A test query to one of Unbound's addresses gets no answer.", "services", ("critical",)),
    _t("health-ssh", ("health:ssh",), "SSH is not reachable on the LAN",
       "The SSH server does not answer on the LAN address.", "services", ("warning",)),
    _t("health-restarts", ("health:restarts",), "Service restart loop",
       "A core service keeps restarting.", "services", ("warning", "critical")),
    _t("health-web", ("health:web",), "Web server (nginx) down",
       "Sent as a push only: the dashboard is unreachable while nginx is down.", "services", ("critical",),
       fixed="notify_web_down"),
    # honeypot
    # 3.6.0: a push, since the deception layer is a safety feature - but not for an outage that
    # the WAN alerts already report (alerts_glue._honeypot_down)
    _t("honeypot-down", ("honeypot:down",), "Honeypot is not listening",
       "The honeypot is enabled, the WAN has an IPv4 address, but nothing has listened for 5 minutes "
       "(no trap port could be bound, all traps died). Without a WAN address: only after 30 minutes, "
       "and not while a WAN outage alert is open.", "honeypot", ("warning",)),
    _t("canary-libs", ("canary:libs",), "Honeypot libraries with known vulnerabilities",
       "The weekly check found advisories for the canary's Python libraries.", "honeypot",
       ("warning", "critical")),
)

# The tuxwall.org community ban collector (2026-12-08): only on a router
# that runs the collector itself (/opt/tuxwall-collector or its unit), so
# normal installs never list these types. api_server._collector_conditions
# polls the collector's loopback /health.
COLLECTOR_TYPES = (
    _t("collector-down", ("collector:down",), "Community ban collector is down",
       "The local tuxwall.org collector (tuxwall-collector.service) does not answer its health check or its "
       "database check fails (after 4 failed checks in a row, about 2 minutes).", "services", ("critical",)),
    _t("collector-stale", ("collector:stale",), "Community ban collector: no new reports",
       "The collector runs but accepted no report for more than 6 hours (reporting installs, nginx or the "
       "network path may be broken).", "services", ("warning",), default="dashboard"),
)

# The tripwire's own pushes (tuxwall-tripwire notify(), 3.4.3): it runs as
# its own service and reads the mode of these ids from alerts.json "types"
# itself; "Dashboard only" keeps the push off the phone (the event stays in
# Security > Tripwire and the tripwire log). Safety alerts: never Off. The
# minimum severity does not apply to them (as before).
TRIPWIRE_TYPES = (
    _t("tripwire-tripped", ("tripwire:tripped",), "Tripwire tripped",
       "An intrusion-class event: the network is being contained (sent before the rules go on).", "tripwire",
       ("critical",), can_off=False),
    _t("tripwire-log-only", ("tripwire:log-only",), "Tripwire event (log only)",
       "A trip-class event while the check is set to log only: recorded, network untouched.", "tripwire",
       ("warning",), can_off=False),
    _t("tripwire-resolved", ("tripwire:resolved",), "Tripwire resolved",
       "The containment was lifted.", "tripwire", ("info",), can_off=False),
    _t("tripwire-recovery", ("tripwire:recovery",), "Tripwire recovery window",
       "A recovery window started or ended while tripped.", "tripwire", ("warning",), can_off=False),
    _t("tripwire-enforce", ("tripwire:enforce",), "Tripwire containment re-applied",
       "The tripwire restarted while tripped, or its rules were removed (firewall reload): re-applied.",
       "tripwire", ("warning",), can_off=False),
    _t("tripwire-watcher", ("tripwire:watcher",), "Tripwire watcher stopped",
       "A tripwire watcher (Suricata or canary) died or stopped sending heartbeats; it is restarted.",
       "tripwire", ("warning",), can_off=False),
)

# "<label> is not running" (service:<unit>), from core_services.incident_units()
# when the module is there; this is its 3.4.2 list.
SERVICE_UNITS = (
    ("unbound.service", "Unbound DNS", "critical"),
    ("kea-dhcp4-server.service", "Kea DHCP", "critical"),
    ("crowdsec.service", "CrowdSec", "warning"),
    ("suricata.service", "Suricata IDS", "warning"),
    ("crowdsec-firewall-bouncer.service", "CrowdSec firewall bouncer", "warning"),
)

# Device monitoring push alerts (api_server.devices_alert_pass and the
# quarantine actions): push-only notices, no incident. "Dashboard only"
# lists them in System > Alerts without a push. Which events qualify is set
# on the Device alerts card.
DEVICE_TYPES = (
    _t("device-new", ("device:n",), "New device",
       "A device joined the network (main LAN or any network, see Device alerts).", "devices", ("info",)),
    _t("device-finding", ("device:f",), "Device flagged",
       "Device monitoring flagged a device (threat feeds, IDS, behaviour).", "devices", ("warning", "critical")),
    _t("device-quarantine", ("device:q-*",), "Device quarantined or released",
       "A device was quarantined, released, or its quarantine expired.", "devices", ("info", "warning")),
    _t("device-held", ("device:held",), "Device alerts held back",
       "More device alerts than the hourly limit: the rest are summed up in one alert.", "devices", ("warning",)),
)


# Plugin declarations: plugin.json "alert_types" (the boolean "alerts" stays
# the switch that runs the plugin's incident check; older TuxWall versions
# ignore "alert_types"):
#   "alert_types": [{"type": "tx-failed-clients", "title": "...",
#                    "description": "...", "severity": "info",
#                    "default": "dashboard"}]
# type: [a-z0-9][a-z0-9._-]{0,47}, the incident key the plugin raises or the
# part before ":<suffix>" (not "other" / "integrity"); title 1-80 chars;
# description <= 300; severity info|warning|critical, or a list of them when
# the plugin raises the key at several levels (default warning); default
# push|dashboard|off (default push). Entries that break a rule are
# dropped (with a warning), unknown fields ignored, at most DECL_MAX.
DECL_MAX = 40
DECL_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
DECL_RESERVED = ("other", "integrity")
DECL_TITLE_MAX = 80
DECL_DESC_MAX = 300
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _decl_text(value, limit, required):
    """-> (text, error)."""
    if value is None and not required:
        return "", None
    if not isinstance(value, str):
        return None, "must be text"
    text = " ".join(_CTRL_RE.sub(" ", value).split())
    if required and not text:
        return None, "is empty"
    if len(text) > limit:
        return None, "is longer than %d characters" % limit
    return text, None


def parse_manifest_types(manifest):
    """plugin.json -> ([declared type], [warning])."""
    raw = (manifest or {}).get("alert_types") if isinstance(manifest, dict) else None
    if raw is None:
        return [], []
    if not isinstance(raw, list):
        return [], ["alert_types must be a list"]
    out, warns, seen = [], [], set()
    if len(raw) > DECL_MAX:
        warns.append("alert_types: only the first %d entries are used" % DECL_MAX)
    for n, d in enumerate(raw[:DECL_MAX], 1):
        if not isinstance(d, dict):
            warns.append("alert_types[%d]: not an object" % n)
            continue
        tid = d.get("type")
        if not isinstance(tid, str) or not DECL_TYPE_RE.match(tid) or tid in DECL_RESERVED:
            warns.append("alert_types[%d]: type must match %s (not other/integrity)" % (n, DECL_TYPE_RE.pattern))
            continue
        if tid in seen:
            warns.append("alert_types[%d]: duplicate type %s" % (n, tid))
            continue
        title, err = _decl_text(d.get("title"), DECL_TITLE_MAX, True)
        if err:
            warns.append("alert_types[%d] (%s): title %s" % (n, tid, err))
            continue
        desc, err = _decl_text(d.get("description"), DECL_DESC_MAX, False)
        if err:
            warns.append("alert_types[%d] (%s): description %s" % (n, tid, err))
            continue
        sev = d.get("severity", "warning")
        sevs = sev if isinstance(sev, list) else [sev]
        if not sevs or len(sevs) > len(SEVERITIES) or len(set(map(str, sevs))) != len(sevs) \
                or not all(isinstance(x, str) and x in SEVERITIES for x in sevs):
            warns.append("alert_types[%d] (%s): severity must be info, warning or critical (or a list of them)"
                         % (n, tid))
            continue
        default = d.get("default", "push")
        if default not in MODES:
            warns.append("alert_types[%d] (%s): default must be push, dashboard or off" % (n, tid))
            continue
        seen.add(tid)
        out.append({"type": tid, "title": title, "description": desc,
                    "severities": [x for x in SEVERITIES if x in sevs], "default": default})
    return out, warns


def service_types(units=None):
    out = []
    for unit, label, severity in (units or SERVICE_UNITS):
        base = unit[:-len(".service")] if unit.endswith(".service") else unit
        out.append(_t("service-" + base, ("service:" + unit,), "%s is not running" % label,
                      "%s is not active." % unit, "services",
                      (severity,) if severity in SEVERITIES else ("warning",)))
    return out


def plugin_types(pid, name, declared=()):
    """A plugin's types: the declared ones (parse_manifest_types), its
    check-error type unless declared, and "Other"."""
    out = []
    seen = set()
    label = "Plugin: %s" % (name or pid)
    for d in declared or ():
        tid = "plugin:%s:%s" % (pid, d["type"])
        if tid in seen:
            continue
        seen.add(tid)
        out.append(dict(_t(tid, (tid,), d["title"], d.get("description") or "", "plugin:" + pid,
                           tuple(d.get("severities") or (d.get("severity") or "warning",)),
                           d.get("default") or "push"),
                        source_label=label, declared=True))
    ce = "plugin:%s:check-error" % pid
    if ce not in seen:
        out.append(dict(_t(ce, (ce,), "Plugin check failed",
                           "The plugin's check raised an error or timed out.", "plugin:" + pid, ("warning",)),
                        source_label=label, declared=False))
    out.append(dict(_t("plugin:%s:other" % pid, ("plugin:%s:*" % pid,), "Other alerts from this plugin",
                       "Alerts the plugin raises without declaring their type.", "plugin:" + pid,
                       ("info", "warning", "critical")),
                    source_label=label, declared=False))
    return out


def compose(plugins=(), units=None, collector=False):
    """The registry: core + service + device types, then for every plugin
    that may run (installed, enabled, not blocked) its types. plugins:
    [{"id", "name", "types": [declared]}] - the caller filters. collector:
    this router runs the tuxwall.org collector (adds COLLECTOR_TYPES).
    -> [type dict] (with source_label)."""
    out = []
    core = service_types(units) + list(CORE_TYPES) + list(TRIPWIRE_TYPES)
    if collector:
        core += list(COLLECTOR_TYPES)
    # grouped by source (stable: list order within a group), "Other core alerts" last in Core
    core.sort(key=lambda t: (SOURCE_ORDER.index(t["source"]), t["id"] == "core-other"))
    for t in core + list(DEVICE_TYPES):
        out.append(dict(t, source_label=SOURCE_LABELS.get(t["source"], t["source"]), declared=False))
    for p in sorted(plugins or (), key=lambda p: str(p.get("name") or p.get("id") or "").lower()):
        pid = str(p.get("id") or "")
        if pid:
            out.extend(plugin_types(pid, p.get("name") or pid, p.get("types") or ()))
    return out


class Index:
    """key -> type lookup for one registry."""

    _INTEGRITY = re.compile(r"^plugin:[^:]+:integrity$")

    def __init__(self, registry):
        self.types = {t["id"]: t for t in registry}
        self.exact, self.prefix = {}, []
        for t in registry:
            for pat in t["match"]:
                if pat.endswith("*"):
                    self.prefix.append((pat[:-1], t["id"]))
                else:
                    self.exact.setdefault(pat, t["id"])
                    self.prefix.append((pat + ":", t["id"]))
        self.prefix.sort(key=lambda x: -len(x[0]))

    def type_id(self, key):
        """Incident key -> type id ("" when no type covers it: a plugin
        that is not installed/enabled, or an unknown device key)."""
        key = str(key or "")
        if self._INTEGRITY.match(key):
            return "plugin-integrity" if "plugin-integrity" in self.types else ""
        if key in self.exact:
            return self.exact[key]
        for pre, tid in self.prefix:
            if key.startswith(pre):
                if pre == "" and key.startswith(("plugin:", "device:")):
                    return ""          # "Other core alerts" covers core keys only
                return tid
        return ""

    def get(self, key):
        return self.types.get(self.type_id(key))


def clean_modes(raw):
    """alerts.json "types" -> {type id: mode}, invalid entries dropped."""
    out = {}
    if not isinstance(raw, dict):
        return out
    for k, v in raw.items():
        if len(out) >= CONFIG_MAX:
            break
        if isinstance(k, str) and TYPE_ID_RE.match(k) and v in MODES:
            out[k] = v
    return out


def mode_of(t, modes, cfg=None):
    """Effective mode of a type: the admin's choice if allowed, else the
    default. A fixed type follows its setting (health-web: notify_web_down)."""
    if t is None:
        return "push"
    if t.get("fixed"):
        return "push" if (cfg or {}).get(t["fixed"], True) else "off"
    m = (modes or {}).get(t["id"])
    if m not in MODES or (m == "off" and not t.get("can_off", True)):
        m = t.get("default") or "push"
    return m


def mode_for_key(index, key, modes, cfg=None):
    """Mode for an incident key; keys no type covers keep "push"."""
    return mode_of(index.get(key), modes, cfg)


def apply_changes(modes, changes, registry):
    """Admin edits {type id: mode} -> (new modes, [(id, old, new)]).
    Only types of the current registry can change (not fixed ones, "off"
    only where allowed); a mode equal to the default is dropped so the
    type follows its default; other stored ids are kept untouched.
    Raises ValueError on an invalid change."""
    if not isinstance(changes, dict) or not changes:
        raise ValueError("modes must be an object {type: mode}")
    if len(changes) > 500:
        raise ValueError("too many changes")
    by_id = {t["id"]: t for t in registry}
    new = dict(clean_modes(modes))
    done = []
    for tid, mode in changes.items():
        t = by_id.get(tid) if isinstance(tid, str) else None
        if t is None:
            raise ValueError("unknown alert type: %s" % str(tid)[:120])
        if mode not in MODES:
            raise ValueError("mode must be push, dashboard or off")
        if t.get("fixed"):
            raise ValueError("%s is set with its own switch" % t["title"])
        if mode == "off" and not t.get("can_off", True):
            raise ValueError("%s cannot be switched off (Dashboard only is possible)" % t["title"])
        old = mode_of(t, new)
        if mode == t.get("default", "push"):
            new.pop(tid, None)
        else:
            new[tid] = mode
        if old != mode:
            done.append((tid, old, mode))
    if len(new) > CONFIG_MAX:
        raise ValueError("too many stored alert types")
    return new, done


def view(registry, modes, cfg=None):
    """GET /api/incidents/types: the rows for the Alert types table."""
    cfg = cfg or {}
    min_rank = SEVERITY_RANK.get(cfg.get("min_severity", "warning"), 2)
    rows = []
    for t in registry:
        mode = mode_of(t, modes, cfg)
        sev = [s for s in SEVERITIES if s in t["severities"]] or ["warning"]
        rows.append({
            "id": t["id"], "title": t["title"], "description": t["description"],
            "source": t["source"], "source_label": t.get("source_label") or t["source"],
            "severities": sev, "default": t["default"], "mode": mode,
            "customised": mode != t["default"] and not t.get("fixed"),
            "can_off": bool(t.get("can_off", True)), "fixed": t.get("fixed") or "",
            "declared": bool(t.get("declared")),
            # a push type whose every severity is under the minimum: shown, never pushed
            "below_min": (mode == "push" and t["source"] not in OWN_PUSH_SOURCES
                          and max(SEVERITY_RANK[s] for s in sev) < min_rank),
        })
    groups = []
    for r in rows:
        if r["source"] not in [g["id"] for g in groups]:
            groups.append({"id": r["source"], "label": r["source_label"]})
    return {"types": rows, "groups": groups, "modes": [{"id": m, "label": MODE_LABELS[m]} for m in MODES],
            "min_severity": cfg.get("min_severity", "warning")}


# ── Silence (3.4.3) ─────────────────────────────────────────────────────────
SILENCE_FILE = "/var/lib/tuxwall/alert-silences.json"
SILENCE_MAX = 200
SILENCE_DURATIONS = {"1h": 3600, "8h": 8 * 3600, "24h": 86400, "resolved": None}
SILENCE_LABELS = {"1h": "1 hour", "8h": "8 hours", "24h": "24 hours", "resolved": "until resolved"}


def load_silences(path=None):
    """-> {incident key: entry}; entry: key, duration, until (epoch or None
    = until resolved), incident (its id), by, at."""
    try:
        with open(path or SILENCE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    items = data.get("items") if isinstance(data, dict) else None
    out = {}
    for e in items if isinstance(items, list) else []:
        if not isinstance(e, dict) or not isinstance(e.get("key"), str) or e.get("duration") not in SILENCE_DURATIONS:
            continue
        until = e.get("until")
        if until is not None and not isinstance(until, (int, float)):
            continue
        out[e["key"][:200]] = {"key": e["key"][:200], "duration": e["duration"], "until": until,
                               "incident": str(e.get("incident") or "")[:64], "by": str(e.get("by") or "")[:64],
                               "at": e.get("at") if isinstance(e.get("at"), (int, float)) else 0}
    return out


def save_silences(silences, path=None):
    """Atomic, 0600; the newest SILENCE_MAX entries. The caller serialises writers."""
    path = path or SILENCE_FILE
    items = sorted(silences.values(), key=lambda e: e.get("at") or 0)[-SILENCE_MAX:]
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".alert-silences.", dir=d)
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


def silence_for(silences, inc, now):
    """The silence that applies to an incident record now, or None. An
    "until resolved" silence covers only the incident it was set on."""
    e = (silences or {}).get(str((inc or {}).get("key") or ""))
    if not e:
        return None
    if e["until"] is None:
        return e if e.get("incident") and e["incident"] == str((inc or {}).get("id") or "") else None
    return e if e["until"] > now else None


def prune_silences(silences, now, active=None):
    """Drop ended silences: timed ones past their end, "until resolved" ones
    whose incident is no longer active (active: {key: incident id}; None =
    leave those alone). -> number dropped (silences changed in place)."""
    gone = []
    for key, e in silences.items():
        if e["until"] is not None:
            if e["until"] <= now:
                gone.append(key)
        elif active is not None and active.get(key) != e.get("incident"):
            gone.append(key)
    for key in gone:
        silences.pop(key, None)
    return len(gone)


def add_silence(silences, inc, duration, by, now):
    """Silence an open incident record. Raises ValueError."""
    if duration not in SILENCE_DURATIONS:
        raise ValueError("duration must be 1h, 8h, 24h or resolved")
    key = str((inc or {}).get("key") or "")
    if not key:
        raise ValueError("incident has no key")
    secs = SILENCE_DURATIONS[duration]
    e = {"key": key[:200], "duration": duration, "until": (now + secs) if secs else None,
         "incident": str(inc.get("id") or "")[:64], "by": str(by or "")[:64], "at": now}
    silences[e["key"]] = e
    return e


def silence_view(e):
    return {"duration": e["duration"], "label": SILENCE_LABELS[e["duration"]], "until": e["until"],
            "by": e.get("by") or "", "at": e.get("at") or 0} if e else None
