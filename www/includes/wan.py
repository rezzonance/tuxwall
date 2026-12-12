"""Which interface is the WAN - the one place that answers it (3.6.0, step 3a).

Today TuxWall has one WAN. The functions below are the lookups the API used
before, moved here unchanged (3a-1); their names say how they differ, and
tools/wan_check.py pins each difference so that unifying them (step 3b) is a
deliberate, visible change:

  detect_wan_iface()         network.json wan_iface -> interfaces.json WAN role
                             -> the word after "dev" on the first line of
                             `ip route show default` (first_line_dev, the rule
                             of /usr/local/lib/tuxwall/wan.sh) -> ""
  wan_interface_no_config()  like detect_wan_iface() but WITHOUT network.json
  wan_ifname()               role -> `ip -j route show default`[0].dev -> ""
  wan_iface_or_enp5s0()      role -> `ip -j route show default`[0].dev, and
                             "enp5s0" when there is none (port forwarding, DMZ)
  default_route_iface()      the default route's device only (wan_watch: where
                             traffic goes right now, not the configured role)
  wan_ipv4_cached()          IPv4 of the default-route device, else the first
                             global IPv4; cached for the life of the process
  wan_info()                 default-route device, its addresses and gateways
  role_device()              only the interfaces.json WAN role (wan_watch)

Modules that read the routes through their own runner hand the readings to the
parsing rules here (route_gateways, first_route_device, text_route_device,
text_route_via_dev; step 3a-2).

The API for later (multi-WAN failover, PPPoE) sits on top and returns the
single WAN, exactly as now:

  wan_interfaces()  all WANs (today a list of one, or empty)
  primary_wan()     the main line           (= detect_wan_iface())
  active_wan()      the line the default route uses right now
                    (= default_route_iface(); today == primary_wan())
  is_wan(iface)     iface is one of wan_interfaces()
  wan_role(iface)   "primary" | None ("backup" later)

Stdlib + topology.py only: usable from the API and, later, from the other
services and a CLI. Never caches an interface index; only wan_ipv4_cached()
caches (an address, as before).
"""
import json
import re
import subprocess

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


def detect_wan_iface():
    """The interface holding the default route, or the config's answer."""
    conf = _net_conf()
    if conf.get("wan_iface"):
        return str(conf["wan_iface"])
    topo = _topo("wan_device")
    if topo:
        return topo
    try:
        out = subprocess.run(["ip", "route", "show", "default"],
                             capture_output=True, text=True, timeout=5).stdout
        return first_line_dev(out)
    except Exception:
        pass
    return ""


def first_line_dev(text):
    """The word after "dev" on the first line of `ip route show default` - the rule of
    /usr/local/lib/tuxwall/wan.sh (tw_wan_dev); tools/wan_sh_check.py compares the two.
    "default via 192.0.2.1 dev enp5s0 ..." -> enp5s0, "default dev ppp0 scope link" -> ppp0."""
    words = (text or "").split("\n", 1)[0].split()
    for i, w in enumerate(words[:-1]):
        if w == "dev":
            return words[i + 1]
    return ""


WG_WAN_IP = {"ip": ""}


def wan_ipv4_cached():
    if WG_WAN_IP["ip"]:
        return WG_WAN_IP["ip"]
    try:
        route = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True, text=True, timeout=5,
        ).stdout
        m = re.search(r"dev\s+(\S+)", route)
        dev = m.group(1) if m else ""
        addr = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            capture_output=True, text=True, timeout=5,
        ).stdout
        for line in addr.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] == "inet":
                iface = parts[1].rstrip(":")
                if dev and iface == dev:
                    WG_WAN_IP["ip"] = parts[3].split("/")[0]
                    return WG_WAN_IP["ip"]
        for line in addr.splitlines():
            parts = line.split()
            if (len(parts) >= 5 and parts[2] == "inet"
                    and parts[4] == "global"):
                WG_WAN_IP["ip"] = parts[3].split("/")[0]
                return WG_WAN_IP["ip"]
    except Exception:
        pass
    return ""


def wan_interface_no_config():
    """The WAN interface: interfaces.json, else the default route's device."""
    topo = _topo("wan_device")
    if topo:
        return topo
    try:
        route = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True, text=True, timeout=5,
        ).stdout
        m = re.search(r"dev\s+(\S+)", route)
        return m.group(1) if m else ""
    except Exception:
        return ""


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
    return wan


def wan_ifname():
    topo = _topo("wan_device")
    if topo:
        return topo
    try:
        proc = subprocess.run(["ip", "-j", "route", "show", "default"],
                              capture_output=True, text=True, timeout=5)
        routes = json.loads(proc.stdout or "[]")
        if routes:
            return routes[0].get("dev", "")
    except Exception:
        pass
    return ""


def wan_iface_or_enp5s0():
    """Return the WAN interface name: interfaces.json, else the default route."""
    topo = _topo("wan_device")
    if topo:
        return topo
    try:
        r = subprocess.run(
            ["ip", "-j", "route", "show", "default"],
            capture_output=True, text=True, timeout=5
        )
        routes = json.loads(r.stdout or "[]")
        if routes:
            return routes[0].get("dev", "enp5s0")
    except Exception:
        pass
    return "enp5s0"


def default_route_iface():
    try:
        proc = subprocess.run(["ip", "route", "show", "default"], capture_output=True,
                              text=True, timeout=4)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if "dev" in parts:
                i = parts.index("dev")
                if i + 1 < len(parts):
                    return parts[i + 1]
    except Exception:
        pass
    return ""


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


def role_device():
    """The device the interfaces.json WAN role names, or "" (no lookup of routes)."""
    return _topo("wan_device")


# ── the API for multi-WAN / PPPoE later; today: the single WAN, as above ──

def primary_wan():
    """The main line (today: detect_wan_iface())."""
    return detect_wan_iface()


def active_wan():
    """The line the default route uses right now (today: the same line)."""
    return default_route_iface()


def wan_interfaces():
    """Every WAN, primary first (today: at most one)."""
    p = primary_wan()
    return [p] if p else []


def is_wan(iface):
    return bool(iface) and iface in wan_interfaces()


def wan_role(iface):
    """"primary" for the main line, None otherwise ("backup" once there is one)."""
    return "primary" if is_wan(iface) else None
