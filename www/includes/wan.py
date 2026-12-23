"""Which interface is the WAN - the one place that answers it (3.6.0, steps 3a/3b).

One rule for every caller (step 3b; before, the API had seven lookups that
disagreed in edge cases):

  primary_wan()     the wan_iface setting (/etc/tuxwall/network.json: a hand-written
                    override, advanced / unsupported - nothing writes it, the root
                    scripts ignore it, see the README) -> the
                    interfaces.json WAN role -> the device of the default
                    route (route_dev: the word after the first "dev"; for a
                    multipath route - managed outside TuxWall, the incident
                    check raises wan:multipath - the first next-hop's) -> ""
                    (no WAN). Callers
                    refuse (port forwards, DMZ) or skip (honeypot ufw rules)
                    on "": no interface name is ever guessed.
  configured_wan()  the first two only (no route lookup; wan_watch combines it
                    with the route it already read)
  active_wan()      the default route's device only: where traffic goes now
                    (wan_watch); today the same line as primary_wan()
  wan_ipv4()        the global IPv4 of primary_wan(); read again after
                    WAN_IPV4_TTL s or when the networkd-dispatcher hook touched
                    WAN_CHANGED_STAMP
  wan_info()        default-route device, its addresses and gateways (status)

Root scripts keep their own source order (none reads network.json). SQM differs on
purpose: tuxwall-sqm.sh takes WAN= in /etc/tuxwall/sqm.conf FIRST (a mirror of the role
that the installer and Interfaces -> Apply write), then the role, then the route; the
incident check raises sqm:wan-mismatch when that pin differs from primary_wan().

The route rule is the one of /usr/local/lib/tuxwall/wan.sh (tw_wan_dev) for the
shell scripts; tools/wan_sh_check.py compares the two. Modules that read the
routes through their own runner hand the readings to the parsing rules here
(route_gateways, first_route_device, text_route_device, text_route_via_dev);
the root helpers that keep their own copy are pinned against route_text_devices
/ route_json_devices (tools/wan_rules_check.py).

Every WAN (3.6.4, failover phase 1: the record's "wan_backup" line after the primary):
  wan_interfaces()  all WANs, primary first (a single-WAN router: a list of one, or empty)
  backup_wans()     the backup line(s) of the record ([] on a single-WAN router)
  is_wan(iface)     iface is one of wan_interfaces()
  wan_role(iface)   "primary" | "backup" | None
  failover_state()  tuxwall-wanmon's state file ({} when missing or stale = primary)
  on_backup() / active_line()   traffic runs over the backup now / the line that carries it
  wan_ports()       the physical side of each WAN (3.7.0): the interfaces.json "port"
                    (PPPoE runs on it; ppp0 is the WAN) else the WAN itself
  wan_devices_all() wan_interfaces() + wan_ports(): what "not LAN" excludes

Stdlib + topology.py only. Never caches an interface index; wan_ipv4() caches an
address for at most WAN_IPV4_TTL seconds.
"""
import json
import os
import re
import subprocess
import time

try:
    import topology as _topology
except Exception:  # pragma: no cover - topology.py ships next to this file
    _topology = None

NETWORK_CONF = "/etc/tuxwall/network.json"


def _topo(fn, default=""):
    """Call a topology accessor; '' (or default) when unavailable."""
    if _topology is None:
        return default
    try:
        return getattr(_topology, fn)() or default
    except Exception:
        return default


def _net_conf():
    try:
        with open(NETWORK_CONF) as f:
            return json.load(f)
    except Exception:
        return {}


def route_dev(text):
    """The default route's device in `ip route show default` text: the word after the first
    "dev" - the first line's device ("default via 192.0.2.1 dev enp5s0 ..." -> enp5s0, "default
    dev ppp0 scope link" -> ppp0), and for a multipath route (managed outside TuxWall; its first
    line names no device) the first next-hop's, deterministically. The rule of
    /usr/local/lib/tuxwall/wan.sh (tw_wan_dev); tools/wan_sh_check.py compares the two."""
    for line in (text or "").splitlines():
        words = line.split()
        for i, w in enumerate(words[:-1]):
            if w == "dev":
                return words[i + 1]
    return ""


def route_multipath(text):
    """True when `ip route show default` shows a multipath route (next-hop lines)."""
    return any(line.split()[:1] == ["nexthop"] for line in (text or "").splitlines())


def configured_wan():
    """The WAN as configured: the network.json wan_iface setting (advanced / unsupported,
    hand-written only), else the interfaces.json WAN role; "" when neither names one (no
    route lookup)."""
    conf = _net_conf()
    if conf.get("wan_iface"):
        return str(conf["wan_iface"])
    return _topo("wan_device")


def _route_text(timeout=5):
    try:
        return subprocess.run(["ip", "route", "show", "default"],
                              capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def _route_dev(timeout=5):
    return route_dev(_route_text(timeout))


def primary_wan():
    """THE rule for "which interface is the WAN" (3.6.0 step 3b): the wan_iface setting ->
    the interfaces.json WAN role -> the default route's device (route_dev; a multipath route:
    its first next-hop) -> "" (no WAN: callers refuse or skip, they never guess an interface
    name)."""
    return configured_wan() or _route_dev()


def active_wan():
    """The line the default route uses right now (wan_watch: where traffic goes, not the
    configured role); today the same line as primary_wan()."""
    return _route_dev(timeout=4)


def active_route():
    """(active_wan(), multipath?) from one read of the default route (the incident check)."""
    text = _route_text(timeout=4)
    return route_dev(text), route_multipath(text)


# The WAN's IPv4 for WireGuard endpoints / status: read again after WAN_IPV4_TTL seconds, and
# at once after the networkd-dispatcher hook routable.d/50-tuxwall-wan-changed touched
# WAN_CHANGED_STAMP (an interface became routable: new lease / address). Was cached for the
# whole life of the API process before 3.6.0 (stale after an ISP address change).
WAN_IPV4_TTL = 60
WAN_CHANGED_STAMP = "/run/tuxwall-wan.stamp"
_WAN_IPV4 = {"ip": "", "at": 0.0}


def _stamp():
    try:
        return os.stat(WAN_CHANGED_STAMP).st_mtime
    except OSError:
        return 0.0


def wan_ipv4():
    """The global IPv4 of primary_wan(), or "" (no WAN, or no IPv4 on it)."""
    now = time.time()
    if _WAN_IPV4["ip"] and now - _WAN_IPV4["at"] < WAN_IPV4_TTL and _stamp() <= _WAN_IPV4["at"]:
        return _WAN_IPV4["ip"]
    ip = ""
    dev = primary_wan()
    if dev:
        try:
            addr = subprocess.run(["ip", "-4", "-o", "addr", "show"],
                                  capture_output=True, text=True, timeout=5).stdout
            for line in addr.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[2] == "inet" and parts[1].rstrip(":") == dev \
                        and "global" in parts[4:]:
                    ip = parts[3].split("/")[0]
                    break
        except Exception:
            ip = ""
    _WAN_IPV4.update(ip=ip, at=now)
    return ip


def wan_info():
    """Current WAN state: default-route interface, its addresses, gateways."""
    wan = {"ifname": "", "state": "", "ipv4": "", "ipv6": [],
           "gateway4": "", "gateway6": ""}
    try:
        proc = subprocess.run(["ip", "-j", "route", "show", "default"],
                               capture_output=True, text=True, timeout=5)
        routes = json.loads(proc.stdout or "[]")
        if routes:
            wan["ifname"] = routes[0].get("dev", "")
            wan["gateway4"] = routes[0].get("gateway", "")
            wan["ipv4"] = routes[0].get("prefsrc", "")
    except Exception:
        pass
    try:
        proc = subprocess.run(["ip", "-j", "-6", "route", "show", "default"],
                               capture_output=True, text=True, timeout=5)
        routes = json.loads(proc.stdout or "[]")
        if routes:
            wan["gateway6"] = routes[0].get("gateway", "")
    except Exception:
        pass
    if wan["ifname"]:
        try:
            proc = subprocess.run(["ip", "-j", "addr", "show", "dev", wan["ifname"]],
                                  capture_output=True, text=True, timeout=5)
            ifaces = json.loads(proc.stdout or "[]")
            if ifaces:
                wan["state"] = ifaces[0].get("operstate", "")
                for a in ifaces[0].get("addr_info", []):
                    if a.get("family") == "inet6" and a.get("scope") == "global":
                        wan["ipv6"].append(a.get("local", ""))
        except Exception:
            pass
    # WAN failover (3.6.4): the main table's default route stays the primary's while the
    # backup carries new connections, so say which line is active (System card)
    st = failover_state()
    if st:
        wan["failover"] = {"active": st.get("active") or "primary",
                           "backup": str((st.get("backup") or {}).get("device") or ""),
                           "test": bool(st.get("test"))}
    return wan


# ── reading the default routes: the parsing rules (3a-2) ──────────────────────
# Modules that read the routes through their own runner (their tests inject the
# readings: quarantine env, ddns ip_json, fw_guard run, ipv6_takeover env.text) keep
# their read and hand the result here, so the rules live in one place.

def route_gateways(routes, nexthops=True):
    """Gateways of parsed `ip -j route show default` entries, in order; with
    nexthops also those of multipath routes (QUIRK: community reads without)."""
    out = []
    for r in routes or []:              # like the callers: an entry that is no object raises
        if r.get("gateway"):
            out.append(r["gateway"])
        if nexthops:
            for nh in r.get("nexthops") or []:
                if (nh or {}).get("gateway"):
                    out.append(nh["gateway"])
    return out


def first_route_device(routes):
    """The device of the first parsed default route that names one, or ""."""
    for r in routes or []:
        if isinstance(r, dict) and r.get("dev"):
            return r["dev"]
    return ""


def text_route_device(text):
    """The device in `ip route show default` text (" dev <name>"), or ""."""
    m = re.search(r" dev (\S+)", text or "")
    return m.group(1) if m else ""


def text_route_via_dev(text):
    """(gateway, device) of the first "via <gw> dev <dev>" in route text, or (None, None)."""
    m = re.search(r"via (\S+) dev (\S+)", text or "")
    return (m.group(1), m.group(2)) if m else (None, None)


def route_text_devices(text):
    """Every "dev <name>" in `ip route show default` text, in order, once each (multipath
    next-hops included): the rule of the root helpers that list all WAN devices
    (tuxwall-tripwire wan_ifaces, tuxwall-kea-iface) and of wan.sh tw_wan_devs. They keep
    their own copy (they run as root outside the web root); tools/wan_rules_check.py pins them."""
    out = []
    for m in re.finditer(r"\bdev (\S+)", text or ""):
        if m.group(1) not in out:
            out.append(m.group(1))
    return out


def route_json_devices(routes):
    """The top-level "dev" of every parsed `ip -j route show default` entry, in order, once each
    (QUIRK: a multipath route has its devices only in "nexthops") - devicewatch's rule."""
    out = []
    for r in routes or []:
        if isinstance(r, dict) and r.get("dev") and r["dev"] not in out:
            out.append(r["dev"])
    return out


# ── every WAN: the primary and the backup line (3.6.4, failover phase 1) ──
# The backup comes from the interfaces.json record only ("wan_backup", topology.wan_backups):
# never guessed from routes. A router without a backup gets exactly the single-WAN answers.

def backup_wans():
    """The backup WAN devices of the record, in order ([] on a single-WAN router)."""
    return list(_topo("wan_backup_devices", default=[]))


def wan_interfaces():
    """Every WAN, primary first, then the backup line(s): what containment covers (quarantine,
    LAN-subnet exclusion). A single-WAN router: [primary] (or [] without a WAN)."""
    p = primary_wan()
    return list(dict.fromkeys(([p] if p else []) + backup_wans()))


def wan_ports():
    """The physical side of each WAN, in wan_interfaces() order: the interfaces.json "port" when
    the record's WAN is that WAN (PPPoE: the Ethernet device under ppp0), else the WAN itself
    (a backup line is always its own port)."""
    rec = _topo("wan_device")
    return [(_topo("wan_port") or w) if w == rec else w for w in wan_interfaces()]


def wan_devices_all():
    """Every WAN interface and WAN port, without repeats: what a "not the WAN" test excludes
    (LAN subnets, local networks) - a modem's address on the PPPoE port is never LAN."""
    return list(dict.fromkeys(wan_interfaces() + wan_ports()))


def is_wan(iface):
    return bool(iface) and iface in wan_interfaces()


def wan_role(iface):
    """"primary" for the main line, "backup" for a backup line, None otherwise."""
    if not iface:
        return None
    if iface == primary_wan():
        return "primary"
    return "backup" if iface in backup_wans() else None


# The failover monitor's state (tuxwall-wanmon writes it every cycle, ~2 s). Older than
# FAILOVER_STALE_S, missing or unreadable = "primary": the monitor's own fail-safe restores the
# primary routing when it stops, so a stale file never means "on the backup".
FAILOVER_STATE = "/run/tuxwall-wanmon/state.json"
FAILOVER_STALE_S = 60
_FO = {"key": None, "data": {}}


def failover_state(path=None, now=None):
    """The monitor's state dict ({} when there is none or it is stale)."""
    path = path or FAILOVER_STATE
    try:
        st = os.stat(path)
    except OSError:
        return {}
    key = (path, st.st_mtime_ns, st.st_size)
    if _FO["key"] != key:
        try:
            with open(path) as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = {}
        _FO.update(key=key, data=data if isinstance(data, dict) else {})
    data = _FO["data"]
    now = time.time() if now is None else now
    if not data.get("running"):
        return {}            # stopped: its ExecStopPost restored the primary
    try:
        if now - float(data.get("at") or 0) > FAILOVER_STALE_S:
            return {}
    except (TypeError, ValueError):
        return {}
    return data


def on_backup(path=None, now=None):
    """True while traffic runs over the backup line (a real failover or a manual test)."""
    st = failover_state(path, now)
    return st.get("active") == "backup" and bool(st.get("backup", {}).get("device"))


def active_line(path=None, now=None):
    """The WAN that carries new connections now: the backup device while failed over, else
    primary_wan(). (active_wan() stays "the default route's device": the main table is never
    edited by the failover, so it keeps naming the primary.)"""
    st = failover_state(path, now)
    if st.get("active") == "backup" and (st.get("backup") or {}).get("device"):
        return str(st["backup"]["device"])
    return primary_wan()
