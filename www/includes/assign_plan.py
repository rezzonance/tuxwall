"""TuxWall interface assignments: plan engine (read-only).

plan(body) compares a requested topology (and policy-matrix edits) with
the current one, renders every affected config file in apply order,
validates the rendered files with their own tools inside a temp dir and
returns plain-language changes, unified diffs and warnings.

Nothing here writes outside a private temp dir, except one short-lived
temp file under /etc/kea (AppArmor only lets kea-dhcp4 read there) that
is always deleted again. build() is shared with assign_apply.py.

ctx.root (default "") prefixes every path, so tests run against a
sandbox copy of /etc instead of the live files.
"""
import copy
import difflib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import time

import topology as T
import ipv6_pd as V6
import pppoe as PPP

NETPLAN_MANAGED = "/etc/netplan/90-tuxwall.yaml"
NETPLAN_VLANS = "/etc/netplan/99-tuxwall-vlans.yaml"
UNBOUND_MAIN = "/etc/unbound/unbound.conf"
UNBOUND_ROUTER = T.UNBOUND_DIR + "/router-dns.conf"
UFW_BEFORE = ("/etc/ufw/before.rules", "/etc/ufw/before6.rules")
KEA_LEASES = "/var/lib/kea/kea-leases4.csv"
TAG = "tuxwall-policy:"
# Backup WAN (3.6.4, failover phase 1). Everything the apply writes for it carries this tag or
# lives in a file of its own, so removing the backup takes exactly that away again.
BK_TAG = "tuxwall-wan-backup"
BK_DROPIN = "60-tuxwall-wan-backup.conf"
NETWORKD_DIR = "/etc/systemd/network"
WANMON = "/usr/local/sbin/tuxwall-wanmon"
WANMON_UNIT = "tuxwall-wanmon"
FO_TABLES = (201, 202, 206)          # tuxwall-wanmon's tables: primary copy, backup, IPv6 fast-fail
FO_PREFS = (990, 1299)               # its rule priorities
FO_BACKUP_TABLE = 202

STEPS = [
    ("netplan", "Network interfaces (netplan)"),
    ("pppoe", "PPPoE login (pppd)"),
    ("ipv6", "IPv6 prefix delegation (systemd-networkd)"),
    ("kea", "DHCP server (Kea)"),
    ("radvd", "IPv6 router advertisements (radvd)"),
    ("unbound", "DNS resolver (Unbound)"),
    ("ufw", "Firewall (ufw) and policy matrix"),
    ("nat", "NAT (tuxwall-nat)"),
    ("avahi", "mDNS (Avahi)"),
    ("suricata", "IDS (Suricata)"),
    ("sqm", "Traffic shaping (SQM)"),
    ("failover", "WAN failover monitor (tuxwall-wanmon)"),
    ("honeypot", "Honeypot / canary"),
    ("record", "Interface record"),
]
STEP_TITLE = dict(STEPS)
STEP_INDEX = {s: i for i, (s, _) in enumerate(STEPS)}

# service actions run by assign_apply after the files are written
ACTIONS = {
    "netplan": [["netplan", "apply"]],
    "pppoe": [],          # enable / restart / disable come as extra_actions with their undo (r_pppoe)
    # networkd re-reads its drop-ins and reconfigures the links whose files changed;
    # the helper timer keeps the delegation state and the Unbound include in step
    "ipv6": [["networkctl", "reload"], ["systemctl", "enable", "--now", V6.TIMER]],
    "kea": [["systemctl", "restart", "kea-dhcp4-server"]],
    "radvd": [["systemctl", "restart", "radvd"]],
    "unbound": [["systemctl", "restart", "unbound"]],
    "ufw": [["ufw", "reload"]],
    "nat": [["systemctl", "daemon-reload"], ["systemctl", "restart", "tuxwall-nat"]],
    "avahi": [["systemctl", "restart", "avahi-daemon"]],
    "suricata": [["systemctl", "restart", "suricata"]],
    "sqm": [["systemctl", "restart", "tuxwall-sqm"]],
    "failover": [],       # enable / restart / disable + cleanup come as extra_actions with their undo (r_failover)
    "honeypot": [["systemctl", "try-restart", "opencanary"]],   # r_honeypot decides (only if installed)
    "record": [],
}

POLICY_STATES = ("allow", "block", "established", "dns_dhcp")
PRESETS = {
    # out: this network -> others; in: others -> this network
    "trusted": {"label": "Trusted LAN", "wan": "allow", "gw": "allow", "out": "allow", "in": "block", "in_lan": "allow"},
    "internet": {"label": "Internet only (IoT)", "wan": "allow", "gw": "dns_dhcp", "out": "block", "in": "block", "in_lan": "allow"},
    "guest": {"label": "Isolated guest", "wan": "allow", "gw": "dns_dhcp", "out": "block", "in": "block", "in_lan": "block"},
    "management": {"label": "Management", "wan": "block", "gw": "allow", "out": "allow", "in": "block", "in_lan": "block"},
}


class Ctx(object):
    """Where to read the current state. root="" is the live box."""

    def __init__(self, root="", raw=None, validate=True, now=None, aps=None, ipv6_live=None, routing=None):
        self.root = (root or "").rstrip("/")
        self._raw = raw
        self._routing = routing  # tests: {"rules4", "rules6", "tables": {201: text, ...}} instead of `ip`
        self._v6 = ipv6_live  # tests: {"delegated", "addrs", "procs"} instead of networkctl / ip / /proc
        self._v6_foreign = None
        self.validate = validate
        self.now = now or time.time()
        self._aps = aps  # None | dict | callable -> OpenWrt AP data (see ap_carriers)
        self._aps_done = False

    def aps(self):
        if not self._aps_done:
            self._aps_done = True
            if callable(self._aps):
                try:
                    self._aps = self._aps()
                except Exception:
                    self._aps = {"status": "error", "error": "access point lookup failed"}
        return self._aps if isinstance(self._aps, dict) else None

    def p(self, path):
        return self.root + path

    def read(self, path):
        return T._read(self.p(path))

    def exists(self, path):
        return os.path.exists(self.p(path))

    def listdir(self, d):
        try:
            return sorted(os.listdir(self.p(d)))
        except OSError:
            return []

    def record(self):
        if not self.root:
            return copy.deepcopy(T.load())
        d = T._read_json(self.p(T.CONF))
        return d if isinstance(d, dict) else {}

    def raw(self):
        if self._raw is None:
            self._raw = T._raw_forward() if not self.root else []
        return self._raw

    def routing(self):
        """The policy routing in place: `ip rule show` (v4/v6) and the routes in the failover's
        tables. A sandbox (root set) has none unless a test injects them."""
        if self._routing is None:
            if self.root:
                self._routing = {"rules4": "", "rules6": "", "tables": {}}
            else:
                self._routing = {"rules4": T._run(["ip", "-4", "rule", "show"]),
                                 "rules6": T._run(["ip", "-6", "rule", "show"]),
                                 "tables": {t: T._run(["ip", "-6" if t == FO_TABLES[2] else "-4", "route", "show", "table", str(t)])
                                            for t in FO_TABLES}}
        return self._routing

    def ipv6_live(self, wan_dev=""):
        if self._v6 is None:
            self._v6 = ({"delegated": V6.read_delegated(wan_dev), "addrs": V6.read_addrs()} if not self.root
                        else {"delegated": [], "addrs": {}, "procs": []})
        return self._v6

    def ipv6_foreign(self):
        if self._v6_foreign is None:
            self._v6_foreign = V6.foreign(self.root, (self._v6 or {}).get("procs") if self.root or self._v6 else None)
        return self._v6_foreign


# ---------------------------------------------------------------- model

def _iface(addr):
    try:
        if addr and "/" in str(addr):
            return ipaddress.ip_interface(str(addr))
    except ValueError:
        pass
    return None


def _nets(t):
    """id -> normalised network entry (wan, lan, opt*, vpn*)."""
    out = {}
    w = dict(t.get("wan") or {})
    if w.get("device"):
        w.update(id="wan", role="wan", ip=_iface(w.get("address")) if w.get("mode") == "static" else None)
        out["wan"] = w
    entries = []
    if (t.get("lan") or {}).get("device"):
        entries.append(("lan", "lan", t["lan"]))
    for o in t.get("opt") or []:
        entries.append((o.get("id") or o.get("device"), "opt", o))
    for v in t.get("vpn") or []:
        entries.append((v.get("id") or v.get("device"), "vpn", v))
    for nid, role, e in entries:
        n = dict(e)
        if n.get("vlan") and n.get("parent") and not n.get("device"):
            n["device"] = "%s.%s" % (n["parent"], n["vlan"])
        n.update(id=nid, role=role, ip=_iface(n.get("address")))
        n.setdefault("name", "LAN" if role == "lan" else nid.upper())
        out[nid] = n
    return out


class Model(object):
    """What changes between the current and the requested topology."""

    def __init__(self, cur, new):
        self.cur, self.new = cur, new
        self.old, self.nw = _nets(cur), _nets(new)
        self.dev_map, self.ip_map = {}, {}
        self.added = [i for i in self.nw if i not in self.old]
        self.removed = [i for i in self.old if i not in self.nw]
        self.kept = [i for i in self.nw if i in self.old]
        for i in self.kept:
            a, b = self.old[i], self.nw[i]
            if a["role"] == "vpn":
                continue
            if a.get("device") and b.get("device") and a["device"] != b["device"]:
                self.dev_map[a["device"]] = b["device"]
            if a["ip"] and b["ip"] and a["ip"] != b["ip"] and a["ip"].version == b["ip"].version:
                self.ip_map[a["ip"].with_prefixlen] = b["ip"].with_prefixlen
                self.ip_map[str(a["ip"].ip)] = str(b["ip"].ip)
                if a["ip"].network != b["ip"].network:
                    self.ip_map[str(a["ip"].network)] = str(b["ip"].network)
        # a kept network that gets its first router address, or gives its address up (3.6.4).
        # ip_map only maps address -> address, so these were missed: the address never reached
        # the port, and the resolver and Suricata never learned the subnet.
        self.gain = [i for i in self.kept if self.old[i]["role"] not in ("wan", "vpn")
                     and not self.old[i]["ip"] and self.nw[i]["ip"]]
        self.lose = [i for i in self.kept if self.old[i]["role"] not in ("wan", "vpn")
                     and self.old[i]["ip"] and not self.nw[i]["ip"]]
        self.removed_devs = {self.old[i]["device"] for i in self.removed if self.old[i].get("device")}
        # the backup WAN line(s) (3.6.4 failover): device -> normalised entry
        self.bk_old, self.bk_new = _backups(cur), _backups(new)
        self.v6_old = self.v6_new = {}
        self.v6_lan_if = None

    def changed(self, i, *keys):
        a, b = self.old.get(i) or {}, self.nw.get(i) or {}
        return any(a.get(k) != b.get(k) for k in keys)

    @property
    def backup_changed(self):
        return json.dumps(self.bk_old, sort_keys=True) != json.dumps(self.bk_new, sort_keys=True)

    def backup_moved(self, dev):
        """dev's netplan stanza must be rendered again: added, removed or re-addressed backup."""
        a, b = self.bk_old.get(dev), self.bk_new.get(dev)
        return (a is None) != (b is None) or (a is not None and any(a.get(k) != b.get(k) for k in ("mode", "address", "gateway", "mtu")))

    @property
    def wan_changed(self):
        return self.changed("wan", "device", "mode", "address", "gateway", "port", "user", "mtu")

    def subnet_moved(self, i):
        a, b = self.old.get(i), self.nw.get(i)
        return bool(a and b and a["ip"] and b["ip"] and a["ip"].network != b["ip"].network)

    def net_ids(self, role=None):
        return [i for i in self.nw if role is None or self.nw[i]["role"] == role]


def _backups(t):
    out = {}
    for e in T.wan_backups(t or {}):
        out[str(e["device"])] = dict(e)
    return out


_DEV_L = r"(?<![A-Za-z0-9.\-])"
_DEV_R = r"(?![A-Za-z0-9_\-]|\.[A-Za-z0-9])"


def _subst(text, dev_map=None, ip_map=None):
    """Replace device names and addresses as whole tokens, all at once
    (so a WAN/LAN swap does not chain)."""
    dev_map, ip_map = dev_map or {}, ip_map or {}
    pats = []
    if dev_map:
        pats.append(_DEV_L + "(?P<dev>%s)" % "|".join(re.escape(k) for k in sorted(dev_map, key=len, reverse=True)) + _DEV_R)
    if ip_map:
        pats.append(r"(?<![0-9.:])(?P<ip>%s)(?![0-9]|\.[0-9]|/[0-9])" % "|".join(
            re.escape(k) for k in sorted(ip_map, key=len, reverse=True)))
    if not pats or not text:
        return text
    return re.sub("|".join(pats), lambda x: dev_map[x.group("dev")] if x.groupdict().get("dev") else ip_map[x.group("ip")], text)


def _dev_re(dev):
    return re.compile(_DEV_L + re.escape(dev) + _DEV_R)


# ---------------------------------------------------------------- output

class Result(object):
    def __init__(self):
        self.files = {}      # path -> {step, old, new, mode, notes}
        self.changes = []    # {step, text}
        self.warnings = []
        self.errors = []
        self.extra_actions = []  # {step, cmd, undo}
        self.steps = set()
        self.lockout = False
        self.policy = None
        self.validators = []
        self.record = None
        self.lockout_cells = []
        self.override = {}   # step -> commands instead of ACTIONS[step] (e.g. SQM without waiting for ppp0)

    def change(self, step, text):
        self.changes.append({"step": step, "text": text})
        self.steps.add(step)

    def file(self, step, path, old, new, mode=0o644, secret=False):
        """secret: the contents never leave the server (no diff in the plan; the plan hash
        covers them with a key that exists only in this process) - PPPoE login secrets."""
        if old == new:
            return False
        self.files[path] = {"step": step, "old": old, "new": new, "mode": mode, "secret": secret}
        self.steps.add(step)
        return True

    def warn(self, text):
        if text not in self.warnings:
            self.warnings.append(text)


# ---------------------------------------------------------------- netplan

ROLE_KEYS = ("addresses", "dhcp4", "dhcp6", "accept-ra", "nameservers", "dhcp4-overrides",
             "dhcp6-overrides", "routes", "gateway4", "gateway6", "routing-policy", "link-local",
             "ipv6-privacy")


def _yaml_dump(doc):
    import yaml

    class D(yaml.SafeDumper):
        def increase_indent(self, flow=False, indentless=False):
            return super(D, self).increase_indent(flow, False)
    return yaml.dump(doc, Dumper=D, sort_keys=False, default_flow_style=False)


def _keep_order(cfg, ref):
    order = list(ref or {})
    return dict(sorted(cfg.items(), key=lambda kv: order.index(kv[0]) if kv[0] in order else len(order)))


def backup_netplan(e):
    """The netplan stanza of a backup WAN port: IPv4 only (no DHCPv6, no RA, no link-local),
    never needed for boot (optional), no DNS/NTP/hostname/search domains from the backup's
    DHCP server (Unbound stays the resolver). Its default route goes to table 202 only: DHCP
    through the networkd drop-in (RouteTable=202, backup_dropin), static here (table: 202), so
    the main table and its default route stay the primary's."""
    cfg = {"dhcp4": e.get("mode") != "static", "dhcp6": False, "accept-ra": False, "link-local": [],
           "optional": True}
    if e.get("mode") == "static":
        cfg["addresses"] = [e["address"]]
        cfg["routes"] = [{"to": "default", "via": e["gateway"], "table": FO_BACKUP_TABLE, "on-link": True}]
    else:
        cfg["dhcp4-overrides"] = {"use-dns": False, "use-ntp": False, "use-hostname": False,
                                  "use-domains": False, "send-hostname": False}
    if e.get("mtu"):
        cfg["mtu"] = int(e["mtu"])
        if e.get("mode") != "static":
            cfg["dhcp4-overrides"]["use-mtu"] = False
    return cfg


def backup_dropin_path(dev):
    return "%s/10-netplan-%s.network.d/%s" % (NETWORKD_DIR, dev, BK_DROPIN)


def backup_dropin(e):
    """systemd-networkd drop-in for the backup port (netplan cannot say these)."""
    lines = ["# TuxWall backup WAN (failover): written by Interfaces > Apply, removed with the backup line.",
             "# Its routes live in table %d (tuxwall-wanmon decides when traffic uses it); no IPv6," % FO_BACKUP_TABLE,
             "# no router advertisements, never waited for at boot.",
             "[Network]", "IPv6AcceptRA=no", "LinkLocalAddressing=no", "",
             "[Link]", "RequiredForOnline=no"]
    if e.get("mode") != "static":
        lines += ["", "[DHCPv4]", "RouteTable=%d" % FO_BACKUP_TABLE, "UseDNS=no", "UseNTP=no", "UseDomains=no",
                  "SendHostname=no"]
    return "\n".join(lines) + "\n"


def r_backup_networkd(ctx, m, res):
    for dev in sorted(set(m.bk_old) | set(m.bk_new)):
        path = backup_dropin_path(dev)
        cur = ctx.read(path) if ctx.exists(path) else None
        want = backup_dropin(m.bk_new[dev]) if dev in m.bk_new else None
        if res.file("netplan", path, cur, want):
            res.change("netplan", ("%s: backup line routes go to table %d only; no IPv6, never waited for at boot." % (dev, FO_BACKUP_TABLE))
                       if want else "%s: the backup line's networkd drop-in is removed." % dev)


def _first_last_addr(m, dev, cfg):
    """A stanza of a kept network that gets its first router address, or gives it up."""
    for i in m.gain:
        if m.nw[i].get("device") == dev:
            want = m.nw[i]["ip"].with_prefixlen
            cfg["addresses"] = [a for a in cfg.get("addresses") or [] if str(a) != want] + [want]
            if not m.nw[i].get("vlan"):
                cfg["dhcp4"] = False
    for i in m.lose:
        if m.nw[i].get("device") == dev and isinstance(cfg.get("addresses"), list):
            cfg["addresses"] = [a for a in cfg["addresses"] if str(a) != m.old[i]["ip"].with_prefixlen]
            if not cfg["addresses"]:
                del cfg["addresses"]


def r_netplan(ctx, m, res):
    if not (m.dev_map or m.ip_map or m.wan_changed or m.backup_changed or m.gain or m.lose or
            any(m.old[i]["role"] != "vpn" for i in m.removed) or
            any(m.nw[i]["role"] != "vpn" for i in m.added)):
        return
    names = [n for n in ctx.listdir(T.NETPLAN_DIR) if n.endswith(".yaml")]
    docs = {}
    for n in names:
        docs[n] = T._yaml_load(ctx.read(T.NETPLAN_DIR + "/" + n)) or {}
    new_docs = copy.deepcopy(docs)
    wan_new = m.nw.get("wan") or {}
    wan_old = m.old.get("wan") or {}
    removed_vlans = {m.old[i]["device"] for i in m.removed if m.old[i].get("vlan")}
    placed = set()
    for n in names:
        net = (new_docs[n] or {}).get("network")
        if not isinstance(net, dict):
            continue
        eth = net.get("ethernets")
        if isinstance(eth, dict):
            roles, out = {}, {}
            for dev, cfg in eth.items():
                cfg = cfg or {}
                out[dev] = {k: v for k, v in cfg.items() if k not in ROLE_KEYS}
                rp = {k: v for k, v in cfg.items() if k in ROLE_KEYS}
                if dev in m.removed_devs and dev not in m.dev_map:
                    rp = {}
                if m.backup_moved(dev):
                    rp = {}       # backup added/removed/re-addressed: its stanza is rendered below
                    if (m.bk_old.get(dev) or {}).get("mtu") and out[dev].get("mtu") == m.bk_old[dev]["mtu"]:
                        out[dev].pop("mtu")     # the MTU TuxWall set for the backup line (not a role key)
                if rp:
                    roles[m.dev_map.get(dev, dev)] = rp
            # the MTU TuxWall set on the old WAN port goes with the setting (or the port's role);
            # _netplan_wan writes the new one. "mtu" is not a role key: it stays with the port.
            om = wan_old.get("mtu") if wan_old.get("mode") != "pppoe" else None
            if om and m.wan_changed and (out.get(wan_old.get("device")) or {}).get("mtu") == om:
                out[wan_old["device"]].pop("mtu")
            for dev, rp in roles.items():
                rp = copy.deepcopy(rp)
                if isinstance(rp.get("addresses"), list):
                    rp["addresses"] = [m.ip_map.get(str(a), a) for a in rp["addresses"]]
                if dev == wan_new.get("device") and (m.wan_changed or dev in m.dev_map.values()):
                    _netplan_wan(rp, wan_old, wan_new)
                out.setdefault(dev, {}).update(rp)
                placed.add(dev)
            for dev in list(out):
                if dev in m.bk_new and m.backup_moved(dev):
                    out[dev].update(backup_netplan(m.bk_new[dev]))
                    placed.add(dev)
                if dev in m.bk_old and dev not in m.bk_new and out[dev] in ({}, {"optional": True}) and \
                        n == os.path.basename(NETPLAN_MANAGED):
                    del out[dev]      # a removed backup port: TuxWall's own stanza goes with it
                    continue
                _first_last_addr(m, dev, out[dev])
                if not out[dev]:
                    out[dev] = {"optional": True}
                out[dev] = _keep_order(out[dev], eth.get(dev))
            if out:
                net["ethernets"] = out
            else:
                net.pop("ethernets", None)
        vl = net.get("vlans")
        if isinstance(vl, dict):
            out = {}
            for dev, cfg in vl.items():
                if dev in removed_vlans and dev not in m.dev_map:
                    continue
                cfg = copy.deepcopy(cfg or {})
                nd = m.dev_map.get(dev, dev)
                ent = next((e for e in m.nw.values() if e.get("device") == nd), None)
                if ent and ent.get("vlan"):
                    cfg["id"], cfg["link"] = int(ent["vlan"]), ent.get("parent") or cfg.get("link")
                if isinstance(cfg.get("addresses"), list):
                    cfg["addresses"] = [m.ip_map.get(str(a), a) for a in cfg["addresses"]]
                _first_last_addr(m, nd, cfg)
                out[nd] = cfg
                placed.add(nd)
            net["vlans"] = out
    # roles whose device has no netplan config yet
    for i in m.net_ids():
        e = m.nw[i]
        dev = e.get("device")
        if e["role"] == "vpn" or not dev or dev in placed:
            continue
        old = m.old.get(i) or {}
        if i in m.kept and old.get("device") == dev and not m.changed(i, "address", "mode"):
            continue  # unchanged and configured outside netplan
        if e.get("vlan"):
            n = os.path.basename(NETPLAN_VLANS)
            d = new_docs.setdefault(n, {"network": {"version": 2}})
            cfg = {"id": int(e["vlan"]), "link": e.get("parent")}
            if e["ip"]:
                cfg["addresses"] = [e["ip"].with_prefixlen]
            d["network"].setdefault("vlans", {})[dev] = cfg
            continue
        n = os.path.basename(NETPLAN_MANAGED)
        d = new_docs.setdefault(n, {"network": {"version": 2, "renderer": "networkd"}})
        cfg = {"optional": True}
        if dev in m.bk_new:
            continue        # (cannot happen: validate() refuses a port with two roles)
        if i == "wan":
            _netplan_wan(cfg, {}, e)
        elif e["ip"]:
            cfg.update({"dhcp4": False, "addresses": [e["ip"].with_prefixlen]})
        d["network"].setdefault("ethernets", {})[dev] = cfg
    # backup WAN ports with no netplan stanza yet: TuxWall's own file
    for dev, e in sorted(m.bk_new.items()):
        if dev in placed or not m.backup_moved(dev):
            continue
        n = os.path.basename(NETPLAN_MANAGED)
        d = new_docs.setdefault(n, {"network": {"version": 2, "renderer": "networkd"}})
        d["network"].setdefault("ethernets", {})[dev] = backup_netplan(e)
        placed.add(dev)
    mn = os.path.basename(NETPLAN_MANAGED)
    md = (new_docs.get(mn) or {}).get("network")
    drop_managed = bool(m.bk_old) and isinstance(md, dict) and new_docs.get(mn) != docs.get(mn) and \
        not md.get("ethernets") and not md.get("vlans") and set(md) <= {"version", "renderer"}
    vn = os.path.basename(NETPLAN_VLANS)
    vd = (new_docs.get(vn) or {}).get("network")
    drop_vlans_file = False
    if isinstance(vd, dict) and new_docs.get(vn) != docs.get(vn):
        # like the old VLANs page: a VLAN parent must be defined somewhere
        defined = {d for doc in new_docs.values() for d in ((((doc or {}).get("network") or {}).get("ethernets")) or {})}
        for dev, cfg in (vd.get("vlans") or {}).items():
            lk = (cfg or {}).get("link")
            if lk and lk not in defined:
                vd.setdefault("ethernets", {})[lk] = {"optional": True}
                defined.add(lk)
        if not vd.get("vlans"):
            vd.pop("vlans", None)
        # parents keep their entry (e.g. optional: true); the file goes only when nothing is left
        drop_vlans_file = not vd.get("vlans") and not vd.get("ethernets") and set(vd) <= {"version", "renderer"}
    for n, doc in sorted(new_docs.items()):
        if doc == docs.get(n):
            continue
        path = T.NETPLAN_DIR + "/" + n
        old = ctx.read(path) if n in docs else None
        if (n == vn and drop_vlans_file) or (n == mn and drop_managed):
            if old is not None:
                res.file("netplan", path, old, None, 0o600)
            continue
        res.file("netplan", path, old, _yaml_dump(doc), 0o600)
        if old and "#" in old:
            res.warn("%s is rewritten from its parsed form: its comments are not kept "
                     "(the snapshot keeps the original)." % path)
    for i in m.kept:
        if m.dev_map.get((m.old[i] or {}).get("device")):
            res.change("netplan", "%s moves from %s to %s." % (m.nw[i]["name"] if i != "wan" else "WAN",
                                                              m.old[i]["device"], m.nw[i]["device"]))
        if m.old[i]["ip"] != m.nw[i]["ip"] and m.nw[i]["role"] != "wan" and m.nw[i]["ip"]:
            res.change("netplan", "%s address %s -> %s." % (m.nw[i]["name"], m.old[i].get("address") or "none",
                                                            m.nw[i]["ip"].with_prefixlen))
    if m.changed("wan", "mode", "address", "gateway"):
        res.change("netplan", "WAN becomes %s." % (
            "a PPPoE port (%s: link only, no address of its own)" % wan_new.get("device")
            if wan_new.get("mode") == "pppoe" else
            "a DHCP client" if wan_new.get("mode") != "static" else "static %s" % wan_new.get("address")))
    if wan_new.get("mode") != "pppoe" and (wan_new.get("mtu") or None) != (
            (wan_old.get("mtu") or None) if wan_old.get("mode") != "pppoe" else None):
        res.change("netplan", "WAN MTU: %s." % (
            "%d bytes on %s (an MTU from the line's DHCP server is ignored; the TCP MSS of forwarded "
            "connections is clamped to it)" % (wan_new["mtu"], wan_new.get("device")) if wan_new.get("mtu")
            else "back to the port's default"))
    for dev in sorted(set(m.bk_old) & set(m.bk_new)):
        a, b = m.bk_old[dev].get("mtu"), m.bk_new[dev].get("mtu")
        if a != b:
            res.change("netplan", "Backup line %s MTU: %s." % (dev, "%d bytes" % b if b else "back to the port's default"))
    for i in m.added:
        if m.nw[i]["role"] != "vpn":
            res.change("netplan", "New network %s on %s (%s)." % (m.nw[i]["name"], m.nw[i]["device"],
                                                                 m.nw[i].get("address") or "no address"))
            if m.nw[i]["role"] != "wan" and not m.nw[i]["ip"]:
                if m.nw[i].get("dhcp"):
                    res.errors.append("%s: enter its router address (for example 192.168.20.1/24). Without one "
                                      "DHCP cannot hand out addresses on it." % m.nw[i]["name"])
                else:
                    res.warn("%s has no router address yet: devices on it get no address, DNS or internet "
                             "until you set one." % m.nw[i]["name"])
    for i in m.gain:
        res.change("netplan", "%s gets its router address %s on %s." % (m.nw[i]["name"], m.nw[i]["ip"].with_prefixlen, m.nw[i]["device"]))
    for i in m.lose:
        res.change("netplan", "%s gives up its router address %s." % (m.nw[i]["name"], m.old[i]["ip"].with_prefixlen))
    for i in m.removed:
        if m.old[i]["role"] != "vpn":
            res.change("netplan", "%s (%s) is unassigned; its addresses are removed." % (m.old[i]["name"], m.old[i]["device"]))
    for dev in sorted(set(m.bk_old) | set(m.bk_new)):
        if not m.backup_moved(dev):
            continue
        e = m.bk_new.get(dev)
        if e is None:
            res.change("netplan", "%s stops being the backup line: its address and routes are removed." % dev)
        else:
            res.change("netplan", "%s becomes the backup line (%s): IPv4 only, %s." % (
                dev, e.get("label") or "Backup",
                "fixed %s via %s" % (e.get("address"), e.get("gateway")) if e.get("mode") == "static"
                else "address from its DHCP server"))


    _mtu_actions(m, res, wan_old, wan_new)


def _mtu_actions(m, res, wan_old, wan_new):
    """networkd sets a port's MTU when the file names one, but does not put it back when the
    line goes (lab, 2026-12-22: a cleared MTU stayed on the port until a reboot). So every
    line whose MTU setting changes gets it set here too: the new value, or Ethernet's 1500
    when it is cleared; the undo (a rollback) does the same with the old one. It runs in the
    NAT step, after "netplan apply": networkd puts back the MTU it found when it first saw
    the port, which is the old setting if networkd was restarted since (seen in the lab)."""
    def lines(w, bks):
        out = {}
        if w.get("mode") != "pppoe" and w.get("device") and w.get("mtu"):
            out[w["device"]] = int(w["mtu"])
        for dev, e in bks.items():
            if e.get("mtu"):
                out[dev] = int(e["mtu"])
        return out
    old, new = lines(wan_old, m.bk_old), lines(wan_new, m.bk_new)
    for dev in sorted(set(old) | set(new)):
        if old.get(dev) != new.get(dev):
            res.extra_actions.append({"step": "nat",
                                      "cmd": ["ip", "link", "set", "dev", dev, "mtu", str(new.get(dev) or 1500)],
                                      "undo": ["ip", "link", "set", "dev", dev, "mtu", str(old.get(dev) or 1500)]})
            res.steps.add("nat")


PPPOE_PORT = {"dhcp4": False, "dhcp6": False, "accept-ra": False, "link-local": []}


def _netplan_wan(cfg, old, new):
    if new.get("mode") == "pppoe":
        # the PPPoE port carries the session only: no address, no DHCP, no RA (ppp0 is pppd's)
        for k in ("addresses", "routes", "nameservers", "dhcp4-overrides", "dhcp6-overrides", "gateway4", "gateway6"):
            cfg.pop(k, None)
        cfg.update(copy.deepcopy(PPPOE_PORT))
        if old.get("mode") != "pppoe" and old.get("mtu") and cfg.get("mtu") == old["mtu"]:
            cfg.pop("mtu")        # the line MTU TuxWall set on the port; the PPPoE MTU is pppd's
        return
    if old.get("mode") == "pppoe":
        # back from PPPoE: the port's link-only keys go (netplan's defaults return)
        for k in PPPOE_PORT:
            if cfg.get(k) == PPPOE_PORT[k]:
                cfg.pop(k)
    if new.get("mode") == "static":
        cfg["dhcp4"] = False
        addrs = [a for a in cfg.get("addresses") or [] if ":" in str(a)]
        cfg["addresses"] = [new.get("address")] + addrs
        routes = [r for r in cfg.get("routes") or [] if r.get("to") not in ("default", "0.0.0.0/0")]
        if new.get("gateway"):
            routes.append({"to": "default", "via": new["gateway"]})
        if routes:
            cfg["routes"] = routes
        else:
            cfg.pop("routes", None)
    else:
        cfg["dhcp4"] = True
        addrs = [a for a in cfg.get("addresses") or [] if ":" in str(a)]
        if addrs:
            cfg["addresses"] = addrs
        else:
            cfg.pop("addresses", None)
        routes = [r for r in cfg.get("routes") or [] if r.get("to") not in ("default", "0.0.0.0/0")]
        if routes:
            cfg["routes"] = routes
        else:
            cfg.pop("routes", None)
    # the line's MTU (3.6.4): set = the port's MTU, and a DHCP-supplied MTU is ignored. Cleared =
    # only what TuxWall wrote goes (an "mtu" somebody put in the netplan file by hand stays).
    old_mtu = old.get("mtu") if old.get("mode") != "pppoe" else None
    ov = dict(cfg["dhcp4-overrides"]) if isinstance(cfg.get("dhcp4-overrides"), dict) else {}
    if new.get("mtu"):
        cfg["mtu"] = int(new["mtu"])
    elif old_mtu and cfg.get("mtu") == old_mtu:
        cfg.pop("mtu")
    # networkd wants use-mtu the same for DHCPv4 and DHCPv6 (netplan refuses the file otherwise:
    # lab, 2026-12-22), so a line that runs DHCPv6 gets it in dhcp6-overrides too
    ov6 = dict(cfg["dhcp6-overrides"]) if isinstance(cfg.get("dhcp6-overrides"), dict) else {}
    if new.get("mtu") and new.get("mode") != "static":
        ov["use-mtu"] = False
        if cfg.get("dhcp6"):
            ov6["use-mtu"] = False
    elif old_mtu:
        if ov.get("use-mtu") is False:
            ov.pop("use-mtu")
        if ov6.get("use-mtu") is False:
            ov6.pop("use-mtu")
    for key, val in (("dhcp4-overrides", ov), ("dhcp6-overrides", ov6)):
        if val:
            cfg[key] = val
        elif key in cfg and old_mtu:
            cfg.pop(key)


# ---------------------------------------------------------------- ipv6 (DHCPv6-PD)

def _v6_changed(m, root=""):
    """ids whose IPv6 files must be rendered, + whether the WAN side moved.
    Only networks whose IPv6 setting (mode, subnet ID) changes, that move to
    another device while TuxWall's drop-in is on them, or (delegated ones)
    whose WAN changes; everything else keeps its files byte-identical."""
    old, new = m.v6_old, m.v6_new
    wan_old = (m.old.get("wan") or {}).get("device") or ""
    wan_new = (m.nw.get("wan") or {}).get("device") or ""
    wan_moved = wan_old != wan_new or V6.hint_of(m.cur) != V6.hint_of(m.new)
    ids = []
    for i, e in new.items():
        o = old.get(i)
        if o is None:
            if e["explicit"] and e["mode"] != "off":
                ids.append(i)
            continue
        if e["explicit"] and (o["mode"] != e["mode"] or (e["mode"] != "off" and o["sid"] != e["sid"])):
            ids.append(i)  # (a setting only derived from an older record is not a change: "ra" decides it)
        elif o["device"] != e["device"] and e["mode"] != "off" and (
                e["explicit"] or V6.has_dropin(root, o["device"], pd_only=False)):
            ids.append(i)
        elif wan_moved and e["mode"] == "pd":
            ids.append(i)
    gone = [i for i in old if i not in new]
    return ids, gone, wan_moved


def r_ipv6(ctx, m, res):
    if ctx.ipv6_foreign():
        return  # managed outside TuxWall: never a file (see _v6_guard)
    ids, gone, wan_moved = _v6_changed(m, ctx.root)
    if not ids and not gone and not wan_moved:
        return
    new, old = m.v6_new, m.v6_old
    wan_new = (m.nw.get("wan") or {}).get("device") or ""
    wan_old = (m.old.get("wan") or {}).get("device") or ""
    addrs = ctx.ipv6_live(wan_new).get("addrs")
    lan_if = V6.lan_ula(ctx.root, m.cur, addrs) or V6.lan_ula(ctx.root, m.new, addrs)
    m.v6_lan_if = lan_if
    touched = set()

    def put(path, text):
        if path in touched:
            return
        touched.add(path)
        cur = ctx.read(path) if ctx.exists(path) else None
        res.file("ipv6", path, cur, text)

    for i in gone:
        if old[i]["device"] and ctx.exists(V6.dropin_path(old[i]["device"])):
            put(V6.dropin_path(old[i]["device"]), None)
    for i in ids:
        e, o = new[i], old.get(i)
        if o and o["device"] and o["device"] != e["device"]:
            put(V6.dropin_path(o["device"]), None)
        if not e["device"]:
            continue
        un = V6.ula_net(e, lan_if) if e["mode"] != "off" else None
        if e["mode"] == "ula" and un is None:
            res.errors.append("%s: 'ULA only' needs the LAN's ULA (an fd00::/8 address on the LAN); none found." % e["name"])
            continue
        addr = None
        if e["role"] != "lan" and un is not None:
            addr = "%s/64" % (un.network_address + 1)
        if e["mode"] == "pd" or (e["mode"] == "ula" and addr):
            put(V6.dropin_path(e["device"]), V6.render_net_dropin(e["mode"], e["sid"], wan_new, addr))
        elif ctx.exists(V6.dropin_path(e["device"])):
            put(V6.dropin_path(e["device"]), None)
        was = V6.MODE_LABEL.get(o["mode"], o["mode"]) if o else "new network"
        txt = "IPv6 on %s (%s): %s -> %s" % (e["name"], e["device"], was, V6.MODE_LABEL[e["mode"]])
        if e["mode"] != "off":
            txt += ", subnet ID %x" % e["sid"]
            if un is not None:
                txt += ", ULA %s" % un
        res.change("ipv6", txt + ".")
    any_pd = any(e["mode"] == "pd" for e in new.values())
    hint = V6.hint_of(m.new)
    if wan_old and wan_old != wan_new and ctx.exists(V6.dropin_path(wan_old)):
        put(V6.dropin_path(wan_old), None)
    if wan_new:
        p = V6.dropin_path(wan_new)
        cur = ctx.read(p) if ctx.exists(p) else None
        want = V6.render_wan_dropin(hint) if any_pd else None
        if want != cur and (want is not None or cur is not None):
            put(p, want)
            if want is None:
                res.change("ipv6", "The WAN (%s) stops asking the ISP for an IPv6 prefix." % wan_new)
            else:
                res.change("ipv6", "The WAN (%s) asks the ISP for %s (DHCPv6 prefix delegation)." % (
                    wan_new, ("a /%d prefix" % hint) if hint else "a prefix (no size hint)"))
            res.warn("The WAN's IPv6 settings change: networkd restarts its DHCP clients on %s, so the internet "
                     "may pause for a few seconds. The ISP may hand out a different prefix." % wan_new)
    if any_pd:
        res.change("ipv6", "networkd puts <delegated prefix>:<subnet ID>::1/64 on each delegated network and "
                   "follows prefix changes by itself; the tuxwall-ipv6-pd timer keeps the DNS access list in step.")
    # Unbound: the delegated prefixes and the OPT/VLAN ULAs may use the resolver (TuxWall's own include)
    rec = copy.deepcopy(m.new)
    st = V6.status(rec, ctx.root, dict(ctx.ipv6_live(wan_new), procs=[]))
    want = V6.render_unbound(rec, st, ctx.root)
    cur = ctx.read(V6.UNBOUND_INC) if ctx.exists(V6.UNBOUND_INC) else None
    if want != cur and (want is not None or cur is not None):
        res.file("unbound", V6.UNBOUND_INC, cur, want)
        res.change("unbound", "%s: IPv6 access for %s." % (V6.UNBOUND_INC, ", ".join(
            l.split()[1] for l in (want or "").splitlines() if l.strip().startswith("access-control:")) or "nothing (removed)"))


def _v6_guard(ctx, cur, new, res):
    """A router whose IPv6 delegation is managed outside TuxWall: no IPv6
    setting may change here (the record keeps what it had)."""
    reasons = ctx.ipv6_foreign()
    if not reasons:
        return
    old = V6.effective(cur, ctx.root)
    why = "IPv6 prefix delegation is managed outside TuxWall on this router (%s)" % reasons[0]
    cw, nw = cur.get("wan") or {}, new.get("wan") or {}
    if "ipv6_pd_hint" in nw and V6.hint_of(new) != V6.hint_of(cur):
        res.errors.append(why + ": the WAN's prefix request cannot be changed here.")
    if "ipv6_pd_hint" in cw:
        nw["ipv6_pd_hint"] = cw["ipv6_pd_hint"]
    else:
        nw.pop("ipv6_pd_hint", None)
    cur_by = {"lan": cur.get("lan") or {}}
    for o in cur.get("opt") or []:
        cur_by[o.get("id")] = o
    for nid, e in [("lan", new.get("lan") or {})] + [(o.get("id"), o) for o in new.get("opt") or []]:
        if not e.get("device") and nid != "lan" and not e.get("vlan"):
            continue
        c = cur_by.get(nid) if nid in old else None
        name = e.get("name") or ("LAN" if nid == "lan" else str(nid).upper())
        if c is not None:
            if V6.explicit(e):
                want = e["ipv6"]
                o = old[nid]
                try:
                    sid = V6.parse_sid(want.get("subnet_id", o["sid"]))
                except ValueError:
                    sid = None
                if want["mode"] != o["mode"] or (want["mode"] != "off" and sid != o["sid"]):
                    res.errors.append("%s: IPv6 cannot be changed here (%s)." % (name, why))
            elif "ra" in e and bool(e.get("ra")) != bool(c.get("ra")):
                res.errors.append("%s: IPv6 router advertisements cannot be changed here (%s)." % (name, why))
            if "ipv6" in c:
                e["ipv6"] = copy.deepcopy(c["ipv6"])
            else:
                e.pop("ipv6", None)
            e["ra"] = bool(c.get("ra"))
        else:
            if (V6.explicit(e) and e["ipv6"]["mode"] != "off") or e.get("ra"):
                res.errors.append("%s: a new network gets no IPv6 here (%s)." % (name, why))
            e.pop("ipv6", None)
            e["ra"] = False


# ---------------------------------------------------------------- kea

def default_pool(ipi):
    net = ipi.network
    hosts = net.num_addresses - 2
    lo = int(net.network_address) + (20 if hosts > 60 else 2)
    hi = int(net.broadcast_address) - 1
    gw = int(ipi.ip)
    if lo <= gw <= hi:
        if gw - lo > hi - gw:
            hi = gw - 1
        else:
            lo = gw + 1
    return "%s-%s" % (ipaddress.ip_address(lo), ipaddress.ip_address(hi))


def _pool_of(s):
    return [p.get("pool") for p in s.get("pools") or []]


def _lease_counts(ctx):
    """Active leases per Kea subnet id (last record per address wins)."""
    last = {}
    # memfile: lease-file cleanup leaves older records in .2 (and .1 while it runs)
    for path in (KEA_LEASES + ".2", KEA_LEASES + ".1", KEA_LEASES):
        for line in ctx.read(path).splitlines()[1:]:
            f = line.split(",")
            if len(f) < 10:
                continue
            last[f[0]] = f
    out = {}
    for f in last.values():
        try:
            if f[9] == "0" and float(f[4]) > ctx.now:
                out[f[5]] = out.get(f[5], 0) + 1
        except ValueError:
            pass
    return out


def r_kea(ctx, m, res):
    text = ctx.read(T.KEA_CONF)
    if not text:
        if any(m.nw[i].get("dhcp") for i in m.net_ids()):
            res.warn("Kea is not configured (%s missing); DHCP settings are not rendered." % T.KEA_CONF)
        return
    try:
        doc = T.kea_conf.loads(text)
    except ValueError:
        res.warn("%s is not valid JSON; DHCP changes are not rendered." % T.KEA_CONF)
        return
    new = copy.deepcopy(doc)
    d4 = new.get("Dhcp4") or {}
    ic = d4.setdefault("interfaces-config", {})
    ifaces = [str(x) for x in ic.get("interfaces") or []]
    subs = d4.setdefault("subnet4", [])
    leases = None

    def lease_n(s):
        nonlocal leases
        if leases is None:
            leases = _lease_counts(ctx)
        return leases.get(str(s.get("id")), 0)

    orig_if = {id(s): s.get("interface") for s in subs}
    if_map, if_add = {}, []

    def drop_iface(dev):
        if_map[dev] = None

    for i in list(m.old):
        o = m.old[i]
        if o["role"] in ("wan", "vpn") or not o.get("device"):
            continue
        n = m.nw.get(i)
        on = bool(n and n.get("dhcp") and n["ip"])
        mine = [s for s in subs if orig_if.get(id(s)) == o["device"]]
        if not on:
            if mine or o["device"] in [x.split("/")[0] for x in ifaces]:
                for s in mine:
                    subs.remove(s)
                    res.change("kea", "DHCP for %s stops: subnet %s (id %s) is removed." % (o["name"], s.get("subnet"), s.get("id")))
                    k = lease_n(s)
                    if k:
                        res.warn("%d active DHCP lease(s) in %s will be lost." % (k, s.get("subnet")))
                drop_iface(o["device"])
            continue
        nd = n["device"]
        if mine:
            s = mine[0]
            s["interface"] = nd
            net = n["ip"].network
            if str(net) != s.get("subnet"):
                res.change("kea", "DHCP subnet for %s moves %s -> %s." % (n["name"], s.get("subnet"), net))
                k = lease_n(s)
                res.warn("DHCP subnet %s moves to %s: clients get new addresses when they renew"
                         "%s." % (s.get("subnet"), net, (" (%d active lease(s) lost)" % k) if k else ""))
                s["subnet"] = str(net)
                keep = [r for r in s.get("reservations") or []
                        if r.get("ip-address") and ipaddress.ip_address(r["ip-address"]) in net]
                lost = len(s.get("reservations") or []) - len(keep)
                if "reservations" in s:
                    s["reservations"] = keep
                if lost:
                    res.warn("%d DHCP reservation(s) of %s fall outside %s and are dropped." % (lost, n["name"], net))
            pools = _pool_of(s)
            want = n.get("pool") or (pools[0] if pools and _pool_ok(pools[0], n["ip"]) else default_pool(n["ip"]))
            if pools != [want]:
                s["pools"] = [{"pool": want}]
                res.change("kea", "DHCP pool for %s: %s." % (n["name"], want))
            for od in s.get("option-data") or []:
                if od.get("name") in ("routers", "domain-name-servers") and o["ip"]:
                    vals = [v.strip() for v in str(od.get("data", "")).split(",")]
                    od["data"] = ", ".join(str(n["ip"].ip) if v == str(o["ip"].ip) else v for v in vals)
            _dhcp_opts(s, d4, n, res, False)
            if o["device"] != nd:
                res.change("kea", "DHCP for %s now listens on %s." % (n["name"], nd))
        else:
            sid = max([int(x.get("id") or 0) for x in subs] + [0]) + 1
            gw = str(n["ip"].ip)
            subs.append({"id": sid, "subnet": str(n["ip"].network), "interface": nd,
                         "pools": [{"pool": n.get("pool") or default_pool(n["ip"])}],
                         "option-data": [{"name": "routers", "data": gw},
                                         {"name": "domain-name-servers", "data": gw}]})
            res.change("kea", "DHCP starts on %s: subnet %s (id %d), pool %s." % (
                n["name"], n["ip"].network, sid, n.get("pool") or default_pool(n["ip"])))
            _dhcp_opts(subs[-1], d4, n, res, True)
        if o["device"] in [x.split("/")[0] for x in ifaces]:
            if o["device"] != nd:
                if_map[o["device"]] = nd
        else:
            if_add.append(nd)
    for i in m.added:
        n = m.nw[i]
        if n["role"] in ("wan", "vpn") or not (n.get("dhcp") and n["ip"]):
            continue
        sid = max([int(x.get("id") or 0) for x in subs] + [0]) + 1
        pool = n.get("pool") or default_pool(n["ip"])
        gw = str(n["ip"].ip)
        subs.append({"id": sid, "subnet": str(n["ip"].network), "interface": n["device"],
                     "pools": [{"pool": pool}],
                     "option-data": [{"name": "routers", "data": gw},
                                     {"name": "domain-name-servers", "data": gw}]})
        if_add.append(n["device"])
        res.change("kea", "DHCP on new network %s: subnet %s (id %d), pool %s." % (n["name"], n["ip"].network, sid, pool))
        _dhcp_opts(subs[-1], d4, n, res, True)
    backups = getattr(m, "bk_new", None) or {}
    for dev in backups:           # a backup WAN port is never served (a stale entry would be)
        if dev in [x.split("/")[0] for x in ifaces] and if_map.get(dev, dev):
            if_map[dev] = None
            res.change("kea", "DHCP never listens on the backup line %s." % dev)
        for sb in [x for x in subs if x.get("interface") == dev]:
            subs.remove(sb)
            res.change("kea", "DHCP subnet %s (id %s) on the backup line %s is removed." % (sb.get("subnet"), sb.get("id"), dev))
    if_add = [d for d in if_add if d not in backups]
    out_if = []
    for x in ifaces:
        dev = x.split("/")[0]
        if dev in if_map:
            if if_map[dev]:
                out_if.append(if_map[dev])
        else:
            out_if.append(x)
    for d in if_add:
        if d not in [x.split("/")[0] for x in out_if]:
            out_if.append(d)
    ic["interfaces"] = out_if
    if new != doc:
        res.file("kea", T.KEA_CONF, text, T.kea_conf.dumps(new, T.kea_conf.split_header(text)[0]), 0o644)
        if T.kea_conf.body_has_comments(text):
            res.warn("%s is rewritten from its parsed form: comments inside the JSON are not kept "
                     "(the header comment and the snapshot are)." % T.KEA_CONF)


def lease_text(sec):
    for n, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if sec >= n and sec % n == 0:
            return "%d %s%s" % (sec // n, unit, "" if sec == n else "s")
    return "%d seconds" % sec


def _dhcp_opts(s, d4, n, res, fresh):
    """DNS servers and lease time of a network's Kea subnet, from its record (3.6.4). A key the
    record does not have leaves Kea as it is. Written on the subnet, so the global values and
    the other networks are untouched; nothing is written when Kea already hands out the value."""
    if "dns" in n:
        gw = str(n["ip"].ip)
        want = list(n["dns"]) or [gw]
        if T.kea_dns(s, d4) != want:
            od = s.setdefault("option-data", [])
            for x in od:
                if x.get("name") == "domain-name-servers":
                    x["data"] = ", ".join(want)
                    break
            else:
                od.append({"name": "domain-name-servers", "data": ", ".join(want)})
            if not fresh or want != [gw]:
                res.change("kea", "DNS servers handed out on %s: %s." % (
                    n["name"], "this router (%s)" % gw if want == [gw] else ", ".join(want)))
            if gw not in want:
                res.warn("%s: its devices are sent to %s for DNS, not to this router, so the DNS filter "
                         "and local names do not apply to them." % (n["name"], ", ".join(want)))
    if isinstance(n.get("domain"), str) and T.kea_domain(s, d4) != n["domain"]:
        was, dom, od, seen = T.kea_domain(s, d4), n["domain"], [], False
        for x in s.get("option-data") or []:
            # the installer writes a search domain equal to the domain name: the two move together
            mine = x.get("name") == "domain-name" or (
                x.get("name") == "domain-search" and was and str(x.get("data", "")).strip() == was)
            if not mine:
                od.append(x)
            elif dom:
                od.append(dict(x, data=dom))
            seen = seen or x.get("name") == "domain-name"
        if dom and not seen:
            od.append({"name": "domain-name", "data": dom})
        if od != (s.get("option-data") or []):
            s["option-data"] = od
            res.change("kea", "Domain name handed out on %s: %s." % (n["name"], dom or "none"))
    lt = n.get("lease")
    if lt and T.kea_lease(s, d4) != lt:
        s["valid-lifetime"] = lt
        res.change("kea", "DHCP lease time on %s: %s." % (n["name"], lease_text(lt)))
        for k, bad in (("min-valid-lifetime", lambda v: v > lt), ("max-valid-lifetime", lambda v: v < lt)):
            for scope in (s, d4):
                v = scope.get(k)
                if isinstance(v, int) and bad(v):
                    res.errors.append("%s: the lease time %s is outside the %s of %d seconds set in %s."
                                      % (n["name"], lease_text(lt), k, v, T.KEA_CONF))
                    break
                if v is not None:
                    break


def _pool_ok(pool, ipi):
    try:
        a, b = [ipaddress.ip_address(x.strip()) for x in pool.split("-", 1)]
    except ValueError:
        return False
    return a in ipi.network and b in ipi.network and not (int(a) <= int(ipi.ip) <= int(b))


# ---------------------------------------------------------------- radvd

_RADVD_BLOCK = re.compile(r"^interface\s+(\S+)\s*\{.*?^\};[ \t]*\n?", re.M | re.S)


def r_radvd(ctx, m, res):
    # path radvd reads; text falls back to /etc/radvd.conf while the new file is missing
    path, text = T.radvd_conf_text(ctx.root)
    new = text
    have = set(re.findall(r"^\s*interface\s+(\S+)\s*\{", text, re.M))
    for i in m.old:
        o, n = m.old[i], m.nw.get(i)
        if o["role"] in ("wan", "vpn") or o.get("device") not in have:
            continue
        if not n or not n.get("ra"):
            new = _RADVD_BLOCK.sub(lambda mm: "" if mm.group(1) == o["device"] else mm.group(0), new)
            res.change("radvd", "IPv6 router advertisements stop on %s (%s)." % (o["name"], o["device"]))
    new = _subst(new, m.dev_map)
    have = set(re.findall(r"^\s*interface\s+(\S+)\s*\{", new, re.M))
    v6_ids = [] if ctx.ipv6_foreign() else _v6_changed(m, ctx.root)[0]
    for i in m.net_ids():
        n = m.nw[i]
        if n["role"] in ("wan", "vpn") or not n.get("ra") or n.get("device") in have or i in v6_ids:
            continue
        new = new.rstrip("\n") + ("\n\n" if new.strip() else "") + (
            "interface %s {\n    AdvSendAdvert on;\n    MinRtrAdvInterval 30;\n    MaxRtrAdvInterval 100;\n"
            "    prefix ::/64 {\n        AdvOnLink on;\n        AdvAutonomous on;\n    };\n};\n" % n["device"])
        res.change("radvd", "IPv6 router advertisements start on %s (%s), advertising its own /64 prefixes." % (n["name"], n["device"]))
    # IPv6 settings (3.5.3): the fixed ULA block, + "prefix ::/64" for a delegated prefix
    lan_if = m.v6_lan_if
    rdnss = str(lan_if.ip) if lan_if is not None else ""
    for i in v6_ids:
        e = m.v6_new[i]
        if not e["device"]:
            continue
        before = new
        new = V6.radvd_edit(new, e["device"], e["mode"], V6.ula_net(e, lan_if) if e["mode"] != "off" else None, rdnss)
        if new != before and e["mode"] != "off":
            res.change("radvd", "%s (%s) announces %s%s; DNS server %s." % (
                e["name"], e["device"], V6.ula_net(e, lan_if) or "no ULA",
                " and its delegated /64 (prefix ::/64, valid %d s / preferred %d s; the ULA is not announced twice)"
                % (V6.RA_VALID, V6.RA_PREFERRED) if e["mode"] == "pd" else " only", rdnss or "none"))
    if new != text:
        if text and m.dev_map and any(re.search(r"^\s*interface\s+%s\s*\{" % re.escape(k), text, re.M) for k in m.dev_map):
            res.change("radvd", "radvd blocks follow their networks to the new devices.")
        if not re.search(r"^\s*interface\s+\S+\s*\{", new, re.M):
            res.warn("No network advertises IPv6 any more; radvd will fail to start (stop it if that is intended).")
        if path == T.RADVD_CONF_LEGACY:
            res.warn("radvd still reads %s, which the dashboard cannot replace (read-only /etc in its sandbox): "
                     "this apply will fail and roll back. Upgrading the package moves radvd to %s; see "
                     "/var/log/tuxwall/radvd-migration.log if it was skipped." % (T.RADVD_CONF_LEGACY, T.RADVD_CONF))
        res.file("radvd", path, (ctx.read(path) if ctx.exists(path) else "") or None, new)


# ---------------------------------------------------------------- unbound

def r_unbound(ctx, m, res):
    files = [n for n in ctx.listdir(T.UNBOUND_DIR) if n.endswith(".conf")]
    gone_ips, gone_nets = set(), set()
    for i in m.removed + m.lose:
        o = m.old[i]
        if o["role"] != "vpn" and o["ip"]:
            gone_ips.add(str(o["ip"].ip)); gone_nets.add(str(o["ip"].network))
    for n in files:
        path = T.UNBOUND_DIR + "/" + n
        text = ctx.read(path)
        new = []
        for line in text.splitlines(True):
            s = line.split("#", 1)[0].strip()
            mi = re.match(r"^interface:\s*(\S+)$", s)
            ma = re.match(r"^access-control:\s*(\S+)\s+allow\S*$", s)
            if (mi and mi.group(1) in gone_ips) or (ma and ma.group(1) in gone_nets):
                continue
            new.append(line)
        new = "".join(_subst(l.split("#", 1)[0], None, m.ip_map) + (("#" + l.split("#", 1)[1]) if "#" in l else "")
                      for l in new)
        if new != text:
            res.file("unbound", path, text, new)
    adds_if, adds_acl = [], []
    for i in m.added + m.gain:
        e = m.nw[i]
        if e["role"] in ("wan", "vpn") or not e["ip"]:
            continue
        adds_if.append(str(e["ip"].ip)); adds_acl.append(str(e["ip"].network))
    if adds_if:
        path = UNBOUND_ROUTER if UNBOUND_ROUTER.rsplit("/", 1)[1] in files else T.UNBOUND_DIR + "/92-tuxwall-networks.conf"
        cur = res.files[path]["new"] if path in res.files else ctx.read(path)
        lines = cur.splitlines(True) if cur else ["server:\n"]

        def last(rx):
            idx = -1
            for k, l in enumerate(lines):
                if re.match(rx, l.split("#", 1)[0].strip()):
                    idx = k
            return idx
        k = last(r"^interface:\s*\d")
        for a in reversed(adds_if):
            lines.insert(k + 1 if k >= 0 else 1, "    interface: %s\n" % a)
        k = last(r"^access-control:\s*\d\S*\s+allow")
        for a in reversed(adds_acl):
            lines.insert(k + 1 if k >= 0 else len(lines), "    access-control: %s allow\n" % a)
        res.file("unbound", path, cur or None, "".join(lines))
    for i in m.added + m.gain:
        if m.nw[i]["role"] not in ("wan", "vpn") and m.nw[i]["ip"]:
            res.change("unbound", "DNS answers %s on %s." % (m.nw[i]["ip"].network, m.nw[i]["ip"].ip))
    for i in m.removed + m.lose:
        if m.old[i]["role"] not in ("wan", "vpn") and m.old[i]["ip"]:
            res.change("unbound", "DNS stops listening/answering for %s." % m.old[i]["ip"].network)
    if any(":" not in k and "/" not in k for k in m.ip_map) and any(p.startswith(T.UNBOUND_DIR) for p in res.files):
        res.change("unbound", "Listen addresses, access-control and local records follow the new addresses.")


# ---------------------------------------------------------------- ufw

def _split_rules(text):
    """(head, [blocks], tail) of a ufw user rules file."""
    a = text.find("### RULES ###\n")
    b = text.find("### END RULES ###")
    if a < 0 or b < 0:
        return None
    a += len("### RULES ###\n")
    body = text[a:b]
    parts = re.split(r"(?m)^(?=### tuple ### )", body)
    lead = parts[0] if parts and not parts[0].startswith("### tuple") else ""
    blocks = [p for p in parts if p.startswith("### tuple ### ")]
    return text[:a] + lead, blocks, text[b:]


def _join_rules(head, blocks, tail):
    return head + "".join(blocks) + tail


def _block_tuple(block, fam):
    r = T._ufw_tuples({"v4": block, "v6": ""} if fam == "v4" else {"v4": "", "v6": block})
    return r[0] if r else None


def ufw_block(fam, route, action, iin="", iout="", proto="any", dport="any", comment=""):
    """The exact text ufw writes for an interface rule (tuple + iptables)."""
    anyaddr = "0.0.0.0/0" if fam == "v4" else "::/0"
    pre = "ufw-user-" if fam == "v4" else "ufw6-user-"
    chain = pre + ("forward" if route else "input")
    direction = "!".join([x for x in (("in_" + iin) if iin else "", ("out_" + iout) if iout else "") if x]) or "in"
    tup = "### tuple ### %s%s %s %s %s any %s %s" % ("route:" if route else "", action, proto, dport,
                                                      anyaddr, anyaddr, direction)
    if comment:
        tup += " comment=" + comment.encode("utf-8").hex()
    target = "ACCEPT" if action == "allow" else "DROP"
    base = "-A %s%s%s" % (chain, (" -i " + iin) if iin else "", (" -o " + iout) if iout else "")
    lines = []
    if dport != "any":
        for p in (["tcp", "udp"] if proto == "any" else [proto]):
            lines.append("%s -p %s --dport %s -j %s" % (base, p, dport, target))
    elif proto != "any":
        lines.append("%s -p %s -j %s" % (base, proto, target))
    else:
        lines.append("%s -j %s" % (base, target))
    return tup + "\n" + "\n".join(lines) + "\n\n"


def _zones(t):
    nets = T.networks(t)
    w = (t.get("wan") or {}).get("device", "")
    z = [{"id": n["id"], "role": n["role"], "name": n["name"], "device": n["device"],
          "subnet": n["subnet"], "subnets6": n["subnets6"]} for n in nets]
    z.append({"id": "wan", "role": "wan", "name": "WAN / Internet", "device": w, "subnet": "", "subnets6": []})
    return nets, z


def _zone_of(addr, zones):
    if T._any(addr):
        return None
    try:
        a = ipaddress.ip_network(addr, strict=False)
    except ValueError:
        return None
    for z in zones:
        for s in [z["subnet"]] + z["subnets6"]:
            if s and a.version == ipaddress.ip_network(s).version and a.subnet_of(ipaddress.ip_network(s)):
                return z["id"]
    return None


def _decider(blocks, fam, s, d, zones):
    """Index of the first block that fully decides forward cell s->d
    (same matching as topology.current_policy)."""
    for k, b in enumerate(blocks):
        r = _block_tuple(b, fam)
        if not r or not r["route"]:
            continue
        if r["in"] or r["out"]:
            if (r["in"] and r["in"] != s["device"]) or (r["out"] and r["out"] != d["device"]):
                continue
            full = T._any(r["src"]) and T._any(r["dst"])
        else:
            if _zone_of(r["src"], zones) != s["id"] or _zone_of(r["dst"], zones) != d["id"]:
                continue
            full = True
        if full and r["proto"] == "any" and r["dport"] == "any":
            return k
    return None


def _first_input(blocks, fam, dev):
    for k, b in enumerate(blocks):
        r = _block_tuple(b, fam)
        if r and not r["route"] and r["in"] == dev:
            return k
    return None


def _cell_blocks(fam, s, d, state):
    tag = "%s%s->%s" % (TAG, s["id"], d["id"])
    if d["id"] == "gw":
        if state == "allow":
            return [ufw_block(fam, False, "allow", s["device"], comment=tag)]
        if state == "block":
            return [ufw_block(fam, False, "deny", s["device"], comment=tag)]
        dhcp = "67" if fam == "v4" else "547"
        return [ufw_block(fam, False, "allow", s["device"], dport="53", comment=tag),
                ufw_block(fam, False, "allow", s["device"], proto="udp", dport=dhcp, comment=tag),
                ufw_block(fam, False, "deny", s["device"], comment=tag)]
    return [ufw_block(fam, True, "allow" if state == "allow" else "deny", s["device"], d["device"], comment=tag)]


def _isolated_devs(pol, zones):
    """Devices of networks that reach no other internal network and are reached by none
    (the 'Isolated guest' shape). With no path either way, reflected mDNS would only show
    such a network the names of devices it cannot use, so it gets none."""
    inner = [z for z in zones if not str(z.get("role", "")).startswith("wan") and z["device"]]
    cells = pol.get("cells") or {}

    def reach(a, b):
        c = (cells.get(a) or {}).get(b) or {}
        return c.get("state") == "allow" or bool(c.get("exceptions"))

    out = set()
    for z in inner:
        others = [o["id"] for o in inner if o["id"] != z["id"]]
        if others and not any(reach(z["id"], o) or reach(o, z["id"]) for o in others):
            out.add(z["device"])
    return out


def _mdns_first(blocks, fam, skip=()):
    """Keep the mDNS reflector allow (udp 5353, added per interface outside the policy
    matrix) ahead of a 'DNS + DHCP only' gateway block on the same interface. The block
    ends in a deny-all, and a rule behind it never matches, which silently switches the
    reflector off for that network. A plain 'block' cell (deny only) and the devices in skip are left alone.
    Returns (blocks, [devices whose rule moved])."""
    tup = [_block_tuple(b, fam) for b in blocks]

    def gw_tag(r):
        return bool(r) and not r["route"] and r["in"] and (r.get("comment") or "").startswith(TAG) \
            and (r.get("comment") or "").endswith("->gw")

    first = {}
    for k, r in enumerate(tup):
        if not gw_tag(r):
            continue
        e = first.setdefault((r["in"], r["comment"]), {"at": k, "allow": False, "deny": False})
        if r["action"] == "allow":
            e["allow"] = True
        elif r["dport"] == "any" and r["proto"] == "any":
            e["deny"] = True
    at = {}
    for (dev, _tag), e in first.items():
        if e["allow"] and e["deny"] and dev not in skip:
            at[dev] = min(e["at"], at.get(dev, e["at"]))
    move = [k for k, r in enumerate(tup)
            if r and not r["route"] and not gw_tag(r) and r["action"] == "allow" and r["in"] in at
            and k > at[r["in"]] and str(r["dport"]) == "5353" and r["proto"] in ("udp", "any")
            and T._any(r["src"]) and T._any(r["dst"])]
    if not move:
        return blocks, []
    out = []
    for k, b in enumerate(blocks):
        if k in move:
            continue
        out.extend(blocks[j] for j in move if at[tup[j]["in"]] == k)
        out.append(b)
    return out, sorted({tup[j]["in"] for j in move})


def _strip_tag(blocks, fam, tag):
    out = []
    for b in blocks:
        r = _block_tuple(b, fam)
        if r and r["comment"] == tag:
            continue
        out.append(b)
    return out


def preset_cells(zid, preset, zones):
    """Cells a preset sets: this network's row and its column."""
    p = PRESETS.get(preset)
    if not p:
        return {}
    cells = {zid: {}}
    for z in zones:
        if z["id"] == zid:
            continue
        if z["id"] == "wan":
            cells[zid]["wan"] = p["wan"]
            continue
        cells[zid][z["id"]] = p["out"]
        cells.setdefault(z["id"], {})[zid] = p["in_lan"] if z["role"] == "lan" else p["in"]
    cells[zid]["gw"] = p["gw"]
    return cells


def r_ufw(ctx, m, res, body):
    texts = {"v4": ctx.read(T.UFW_USER[0]), "v6": ctx.read(T.UFW_USER[1])}
    parsed = {f: _split_rules(texts[f]) for f in texts}
    if not parsed["v4"]:
        res.warn("ufw user rules not found; firewall changes are not rendered.")
        return
    gone_nets = {str(m.old[i]["ip"].network) for i in m.removed if m.old[i]["ip"]}
    blocks = {}
    removed_rules = 0
    for f in ("v4", "v6"):
        if not parsed[f]:
            blocks[f] = []
            continue
        keep = []
        for b in parsed[f][1]:
            r = _block_tuple(b, f)
            if r and ((r["in"] and r["in"] in m.removed_devs) or (r["out"] and r["out"] in m.removed_devs)
                      or r["src"] in gone_nets or r["dst"] in gone_nets):
                removed_rules += 1
                continue
            keep.append(_subst(b, m.dev_map, m.ip_map))
        blocks[f] = keep
    if removed_rules:
        res.change("ufw", "%d firewall rule(s) of unassigned networks are removed." % removed_rules)
    if m.dev_map or m.ip_map:
        res.change("ufw", "Firewall rules follow their networks (%s)." % ", ".join(
            "%s -> %s" % kv for kv in sorted(m.dev_map.items())) if m.dev_map else
            "Firewall rules follow the new addresses.")
    # before.rules: WAN drop / LAN->WAN accept follow the devices
    for path in UFW_BEFORE:
        t = ctx.read(path)
        nt = _subst(t, m.dev_map, None)
        if res.file("ufw", path, t, nt):
            res.change("ufw", "%s: interface names follow their roles." % os.path.basename(path))
    # stale host references
    all_nets = [n["ip"].network for n in m.nw.values() if n.get("ip")]
    for f in ("v4",):
        for b in blocks[f]:
            r = _block_tuple(b, f)
            for a in (r or {}).get("src"), (r or {}).get("dst"):
                if not a or T._any(a) or "/" in a:
                    continue
                try:
                    ip = ipaddress.ip_address(a)
                except ValueError:
                    continue
                if not any(ip in n for n in all_nets) and ip.is_private:
                    res.warn("Firewall rule '%s' refers to %s, which is in no network any more." % (T.ufw_rule_text(r), a))

    # ---- policy matrix
    t_new = m.new
    nets, zones = _zones(t_new)
    cols = zones + [{"id": "gw", "role": "gateway", "name": "Gateway (router)", "device": "", "subnet": "", "subnets6": []}]
    zmap = {z["id"]: z for z in cols}
    vpn_devs = {n["device"] for n in m.nw.values() if n["role"] == "vpn"}
    raw = ctx.raw()
    wan_drop = [m.dev_map.get(d, d) for d in re.findall(r"^-A ufw6?-before-forward -i (\S+) -j DROP\s*$",
                                                         ctx.read(UFW_BEFORE[0]), re.M)]

    def derive(bl, rw):
        txt = {f: "".join(bl[f]) for f in bl}
        return T.current_policy(t_new, rules=T._ufw_tuples(txt), raw=rw, wan_drop=wan_drop, nets=nets, legacy=[])

    before = derive(blocks, raw)
    want = {}
    for zid in [i for i in m.added if i in zmap]:
        pr = (body.get("presets") or {}).get(zid) or ("internet" if m.nw[zid]["role"] == "opt" else "")
        for s, row in preset_cells(zid, pr, zones).items():
            for d, st in row.items():
                want.setdefault(s, {})[d] = st
    for zid, pr in (body.get("presets") or {}).items():
        if zid in zmap and zid not in m.added:
            for s, row in preset_cells(zid, pr, zones).items():
                for d, st in row.items():
                    want.setdefault(s, {})[d] = st
    from_preset = {(a, b) for a in want for b in want[a]}
    pol = body.get("policy")
    if isinstance(pol, dict):
        cells = pol.get("cells") if isinstance(pol.get("cells"), dict) else pol
        for s, row in cells.items():
            if isinstance(row, dict):
                for d, st in row.items():
                    st = st.get("state") if isinstance(st, dict) else st
                    want.setdefault(s, {})[d] = st
                    from_preset.discard((s, d))
    edits = []
    for s, row in want.items():
        for d, st in row.items():
            if s not in zmap or d not in zmap or s == d or s == "gw":
                continue
            cur = (before["cells"].get(s) or {}).get(d) or {}
            if st not in POLICY_STATES or st == cur.get("state"):
                continue
            if (s, d) in from_preset and cur.get("source") == "iptables":
                res.change("ufw", "%s -> %s stays '%s': a raw iptables rule decides it; edit that cell in the matrix "
                           "to replace the raw rule." % (zmap[s]["name"], zmap[d]["name"], cur.get("state")))
                continue
            if d == "gw" and st == "established":
                res.errors.append("%s -> Gateway: 'established only' is not a gateway setting." % zmap[s]["name"])
                continue
            if d != "gw" and st == "dns_dhcp":
                res.errors.append("%s -> %s: 'DNS + DHCP only' applies to the Gateway column." % (zmap[s]["name"], zmap[d]["name"]))
                continue
            if s == "wan":
                if st == "allow":
                    res.errors.append("WAN -> %s: new connections from the internet are dropped before ufw; "
                                      "use Port forwarding instead." % zmap[d]["name"])
                    continue
                if d != "gw" and cur.get("state") in ("established", "block") and st in ("established", "block"):
                    continue
                if d == "gw":
                    res.errors.append("WAN -> Gateway is managed on the Firewall page (honeypot, WireGuard port).")
                    continue
            if cur.get("state") == "established" and st == "block":
                continue
            if not zmap[s]["device"] or (d != "gw" and not zmap[d]["device"]):
                res.errors.append("%s -> %s has no interface to write a rule for." % (zmap[s]["name"], zmap[d]["name"]))
                continue
            edits.append((s, d, st, cur))
    raw_used = [e for e in edits if (e[3] or {}).get("source") == "iptables"]
    raw_after = raw
    if raw_used:
        raw_after = [r for r in raw if not (r["target"] == "ACCEPT" and r["dev"] in vpn_devs)]
        mid = derive(blocks, raw_after)
        preserved = []
        for s in before["cells"]:
            for d, c in before["cells"][s].items():
                if c.get("source") != "iptables" or any(e[0] == s and e[1] == d for e in edits):
                    continue
                c2 = mid["cells"][s][d]
                if c2["state"] == "allow":
                    continue
                if c2.get("default") and s != "wan":
                    edits.append((s, d, "allow", c))
                    preserved.append("%s -> %s" % (zmap[s]["name"], zmap[d]["name"]))
                else:
                    res.change("ufw", "%s -> %s becomes '%s' once the raw rule is gone (decided by: %s)." % (
                        zmap[s]["name"], zmap[d]["name"], c2["state"], "; ".join(c2.get("rules") or [])))
        devs = sorted({r["dev"] for r in raw if r not in raw_after})
        for r in raw:
            if r in raw_after:
                continue
            tool = "iptables" if r["family"] == "v4" else "ip6tables"
            flag = "-i" if r["dir"] == "in" else "-o"
            res.extra_actions.append({"step": "ufw",
                                      "cmd": [tool, "-D", "FORWARD", flag, r["dev"], "-j", "ACCEPT"],
                                      "undo": [tool, "-I", "FORWARD", "1", flag, r["dev"], "-j", "ACCEPT"]})
        res.change("ufw", "Replace the raw iptables rules 'FORWARD -i/-o %s -j ACCEPT' (they bypass ufw) with "
                   "tagged ufw policy rules%s." % ("/".join(devs), (" (kept open: %s)" % ", ".join(preserved)) if preserved else ""))
        res.warn("Editing a VPN cell removes the raw 'FORWARD -i/-o %s ACCEPT' rules that WireGuard setup adds and "
                 "that bypass ufw. Existing ufw deny rules for %s then take effect, and WireGuard stops re-adding "
                 "them (policy.wg_raw_forward=false)." % ("/".join(devs), "/".join(devs)))
    for s, d, st, cur in edits:
        tag = "%s%s->%s" % (TAG, s, d)
        for f in ("v4", "v6"):
            if not parsed[f]:
                continue
            bl = _strip_tag(blocks[f], f, tag)
            if d == "gw":
                k = _first_input(bl, f, zmap[s]["device"])
            else:
                k = _decider(bl, f, zmap[s], zmap[d], zones)
            k = len(bl) if k is None else k
            bl[k:k] = _cell_blocks(f, zmap[s], zmap[d], st)
            blocks[f] = bl
        label = {"allow": "allow", "block": "block", "established": "return traffic only",
                 "dns_dhcp": "DNS + DHCP only"}[st]
        res.change("ufw", "Policy %s -> %s: %s -> %s (rule tagged %s)." % (
            zmap[s]["name"], zmap[d]["name"], cur.get("state", "?"), label, tag))
        if d == "gw" and st != "allow":
            res.lockout_cells.append(s)
    moved = set()
    guests = _isolated_devs(derive(blocks, raw_after), zones)
    for f in ("v4", "v6"):
        if parsed[f]:
            blocks[f], devs = _mdns_first(blocks[f], f, guests)
            moved.update(devs)
    for dev in sorted(moved):
        z = next((x for x in zones if x["device"] == dev), None)
        res.change("ufw", "mDNS (udp 5353) on %s is checked before the 'DNS + DHCP only' gateway rules, so the "
                   "mDNS reflector keeps working there." % (z["name"] if z else dev))
    after = derive(blocks, raw_after)
    for s, d, st, cur in edits:
        got = after["cells"][s][d]["state"]
        ok = got == st or (st == "block" and got == "established") or (st == "established" and got == "block")
        if not ok:
            res.warn("%s -> %s will read '%s', not '%s': an earlier or narrower rule decides it (%s)." % (
                zmap[s]["name"], zmap[d]["name"], got, st, "; ".join(after["cells"][s][d].get("rules") or [])))
        if (after["cells"][s][d].get("exceptions") or []) and d != "gw":
            res.warn("%s -> %s keeps %d narrower rule(s) that are checked first." % (
                zmap[s]["name"], zmap[d]["name"], len(after["cells"][s][d]["exceptions"])))
    res.policy = {"before": before, "after": after, "edits": [{"src": s, "dst": d, "state": st} for s, d, st, _ in edits],
                  "raw_replaced": bool(raw_used)}
    _ufw_backup(ctx, m, res, blocks, parsed)
    for f, path in (("v4", T.UFW_USER[0]), ("v6", T.UFW_USER[1])):
        if parsed[f]:
            res.file("ufw", path, texts[f], _join_rules(parsed[f][0], blocks[f], parsed[f][2]), 0o640)


def _bk_comment(block, fam):
    r = _block_tuple(block, fam)
    return (r or {}).get("comment") or ""


def _ufw_backup(ctx, m, res, blocks, parsed):
    """The backup line forwards exactly like the primary: every route rule "out on <primary>"
    (allow and deny, in file order) gets a copy "out on <backup>" right after it, tagged
    BK_TAG (so removal strips exactly those). Rules "in on <primary>" (port forwards, WireGuard,
    honeypot, canary) are NOT copied: nothing is reachable from the internet over the backup
    (D2). The copies are rebuilt from the final rules on every plan, so a policy change of
    X -> WAN follows on the backup too."""
    primary = (m.nw.get("wan") or {}).get("device") or ""
    backups = sorted(m.bk_new)
    removed = added = 0
    for f in ("v4", "v6"):
        if not parsed.get(f):
            continue
        out = []
        for b in blocks[f]:
            if _bk_comment(b, f).startswith(BK_TAG):
                removed += 1
                continue
            out.append(b)
            r = _block_tuple(b, f)
            if not (r and r["route"] and primary and r["out"] == primary):
                continue
            for dev in backups:
                c = BK_TAG + (":" + r["comment"] if r["comment"] else "")
                nb = _subst(b, {primary: dev})
                tup, rest = nb.split("\n", 1)
                tup = re.sub(r" comment=[0-9a-f]*$", "", tup) + " comment=" + c.encode("utf-8").hex()
                out.append(tup + "\n" + rest)
                added += 1
        blocks[f] = out
    if added or removed:
        if added and removed and added == removed:
            pass
        elif added:
            res.change("ufw", "Forwarding through the backup line (%s) follows the primary: %d route rule(s) 'out on %s' "
                       "are copied to it (tagged %s). Nothing from the internet is let in over it." % (
                           ", ".join(backups), added, primary, BK_TAG))
        else:
            res.change("ufw", "The backup line's %d copied forwarding rule(s) (tagged %s) are removed." % (removed, BK_TAG))
    # before.rules / before6.rules: new connections from the backup line are dropped like the primary's
    for path, chain in ((UFW_BEFORE[0], "ufw-before-forward"), (UFW_BEFORE[1], "ufw6-before-forward")):
        orig = ctx.read(path)
        if not orig:
            if backups:
                res.errors.append("%s is missing: the backup line's forward DROP cannot be written." % path)
            continue
        cur = res.files[path]["new"] if path in res.files else orig
        lines = [l for l in cur.splitlines(True) if BK_TAG not in l]
        for dev in backups:
            want = "-A %s -i %s -m comment --comment %s -j DROP\n" % (chain, dev, BK_TAG)
            at = None
            for k, l in enumerate(lines):
                if re.match(r"^-A %s -i %s -j DROP\s*$" % (re.escape(chain), re.escape(primary)), l):
                    at = k + 1
            if at is None:
                for k, l in enumerate(lines):
                    if re.match(r"^-A %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\s*$" % re.escape(chain), l):
                        at = k + 1
            if at is None:
                res.errors.append("%s: no place for the backup line's forward DROP (neither the primary's "
                                  "'-A %s -i %s -j DROP' nor the RELATED,ESTABLISHED accept)." % (path, chain, primary))
                continue
            lines.insert(at, want)
        new = "".join(lines)
        if new != cur:
            if path in res.files:
                res.files[path]["new"] = new
                if res.files[path]["old"] == new:
                    del res.files[path]
            else:
                res.file("ufw", path, orig, new)
            res.change("ufw", "%s: new connections from the backup line are dropped (like the primary's)." % os.path.basename(path)
                       if backups else "%s: the backup line's forward DROP is removed." % os.path.basename(path))


# ---------------------------------------------------------------- the rest

def r_nat(ctx, m, res):
    for n in ctx.listdir(T.NAT_DROPIN):
        path = T.NAT_DROPIN + "/" + n
        t = ctx.read(path)
        if "TUXWALL_WAN_IFACE" in t and res.file("nat", path, t, _subst(t, m.dev_map)):
            res.change("nat", "TUXWALL_WAN_IFACE override follows the WAN.")
    if m.changed("wan", "device") or m.dev_map or m.ip_map or m.added or m.removed:
        res.change("nat", "tuxwall-nat re-runs and masquerades out of the WAN (%s)." % (m.nw.get("wan") or {}).get("device"))
        res.steps.add("nat")
    if m.changed("wan", "mtu", "mode") and "nat" not in res.steps:
        res.change("nat", "tuxwall-nat re-runs (the TCP MSS clamp follows the line's MTU setting).")
        res.steps.add("nat")
    if m.backup_changed:
        devs = sorted(m.bk_new)
        res.change("nat", ("tuxwall-nat masquerades out of the backup line too (%s, its rule tagged %s)." % (", ".join(devs), BK_TAG))
                   if devs else "tuxwall-nat removes the backup line's masquerade rule.")
        res.steps.add("nat")


WAIT_ONLINE_DROPIN = "/etc/systemd/system/systemd-networkd-wait-online.service.d/tuxwall.conf"
_WAIT_ONLINE_RE = re.compile(r"^ExecStart=(\S*systemd-networkd-wait-online)\b.*$", re.M)


def r_wait_online(ctx, m, res):
    """The installer's wait-online override (step_dns) names the WAN. pppd's ppp0 is not
    networkd's: a PPPoE WAN waits for its port's carrier only, any other WAN for its device to
    be routable (as the installer writes it) - else every boot waits out the timeout."""
    t = ctx.read(WAIT_ONLINE_DROPIN)
    if not t or not _WAIT_ONLINE_RE.search(t):
        return
    w = m.nw.get("wan") or {}
    if w.get("mode") == "pppoe" and w.get("port"):
        args = "--any -i %s:carrier" % w["port"]
    elif w.get("device"):
        args = "--any -o routable -i %s" % w["device"]
    else:
        return
    nt = _WAIT_ONLINE_RE.sub(lambda mo: "ExecStart=%s %s" % (mo.group(1), args), t, count=1)
    if res.file("nat", WAIT_ONLINE_DROPIN, t, nt):
        res.change("nat", "Boot waits for the WAN link (%s) before network-online." % (
            w["port"] if w.get("mode") == "pppoe" else w["device"]))
        res.steps.add("nat")


def _text_step(ctx, res, step, path, fn, msg):
    t = ctx.read(path)
    if not t:
        return
    nt = fn(t)
    if res.file(step, path, t, nt):
        res.change(step, msg)


def r_avahi(ctx, m, res):
    if m.dev_map:
        _text_step(ctx, res, "avahi", T.AVAHI_CONF,
                   lambda t: re.sub(r"(?m)^(\s*(?:allow|deny)-interfaces\s*=.*)$", lambda x: _subst(x.group(1), m.dev_map), t),
                   "mDNS allow/deny-interfaces follow their roles.")
    if m.backup_changed:
        path = T.AVAHI_CONF
        orig = ctx.read(path)
        if not orig:
            return
        cur = res.files[path]["new"] if path in res.files else orig
        new = avahi_deny(cur, set(m.bk_old) - set(m.bk_new), sorted(m.bk_new))
        if new != cur:
            if path in res.files:
                res.files[path]["new"] = new
            else:
                res.file("avahi", path, orig, new)
            res.change("avahi", "mDNS never answers on the backup line (deny-interfaces: %s)." % ", ".join(sorted(m.bk_new))
                       if m.bk_new else "mDNS: the backup line leaves deny-interfaces.")


def avahi_deny(text, drop, add):
    """deny-interfaces in [server] without the devices in drop and with those in add (the line
    is created for the first one and removed when nothing is left that it named)."""
    m = re.search(r"(?m)^\s*deny-interfaces\s*=(.*)$", text)
    have = [x.strip() for x in m.group(1).split(",") if x.strip()] if m else []
    want = [x for x in have if x not in drop] + [x for x in add if x not in have]
    if want == have:
        return text
    if m:
        if want:
            return text[:m.start()] + "deny-interfaces=" + ",".join(want) + text[m.end():]
        end = m.end() + 1 if text[m.end():m.end() + 1] == "\n" else m.end()
        return text[:m.start()] + text[end:]
    sm = re.search(r"(?m)^\[server\]\s*$", text)
    if not sm:
        return text.rstrip("\n") + "\n[server]\ndeny-interfaces=" + ",".join(want) + "\n"
    at = sm.end() + 1 if text[sm.end():sm.end() + 1] == "\n" else sm.end()
    return text[:at] + "deny-interfaces=" + ",".join(want) + "\n" + text[at:]


def r_suricata(ctx, m, res):
    gone = {str(m.old[i]["ip"].network) for i in m.removed + m.lose if m.old[i]["ip"]}
    add = [str(m.nw[i]["ip"].network) for i in m.added + m.gain if m.nw[i]["ip"] and m.nw[i]["role"] != "wan"]

    def fn(t):
        def home(x):
            items = [s.strip() for s in x.group(2).split(",") if s.strip()]
            items = [m.ip_map.get(s, s) for s in items if s not in gone]
            items += [a for a in add if a not in items]
            return x.group(1) + ",".join(items) + x.group(3)
        t = re.sub(r'(?m)^(\s*HOME_NET:\s*"\[)([^\]"]*)(\]")', home, t, count=1)
        return re.sub(r"(?m)^(\s*-\s*interface:\s*)(\S+)", lambda x: x.group(1) + m.dev_map.get(x.group(2), x.group(2)), t)
    if m.dev_map or m.ip_map or gone or add:
        _text_step(ctx, res, "suricata", T.SURICATA_CONF, fn, "Suricata capture interfaces / HOME_NET follow the networks.")
        if "suricata" in res.steps:
            res.warn("suricata.yaml is not test-loaded by the plan (suricata -T takes minutes); Apply restarts it.")


def _sqm_link_lines(pid):
    """sqm.conf framing lines for a connection preset; None when the preset says nothing about
    the line (Custom: keep what sqm.conf has). The same lines the installer writes."""
    return PPP.sqm_link_lines(pid) or None


def _set_sqm_link(text, lines):
    keep = [ln for ln in text.splitlines() if not re.match(r"^\s*(LINK|OVERHEAD|MPU)=", ln)]
    return "\n".join(keep + lines) + "\n"


def r_sqm(ctx, m, res):
    if m.dev_map:
        _text_step(ctx, res, "sqm", T.SQM_CONF,
                   lambda t: re.sub(r"(?m)^(WAN=)(\S+)", lambda x: x.group(1) + m.dev_map.get(x.group(2), x.group(2)), t),
                   "SQM shapes the new WAN.")
    if m.changed("wan", "preset"):
        lines = _sqm_link_lines((m.nw.get("wan") or {}).get("preset"))
        if lines is not None:
            path = T.SQM_CONF
            cur = (res.files.get(path) or {}).get("new") if path in res.files else ctx.read(path)
            if cur:
                old = ctx.read(path)
                if res.file("sqm", path, old, _set_sqm_link(cur, lines)):
                    res.change("sqm", "CAKE accounts for the line's framing: %s." % " ".join(lines))


OPENCANARY_UNITS = ("/etc/systemd/system/opencanary.service", "/lib/systemd/system/opencanary.service",
                    "/usr/lib/systemd/system/opencanary.service")


def r_honeypot(ctx, m, res):
    """OpenCanary binds the WAN address, so it restarts when the WAN changes - but only when
    it is on: try-restart keeps its last state (a stopped OpenCanary stays off; one waiting
    for the WAN address restarts). OpenCanary is optional (deploy-opencanary.sh installs the
    unit): without it there is nothing to restart, and a missing unit no longer fails the apply.
    On a PPPoE switch the restart is queued: ppp0 gets its address only after the login (and
    the port only after its DHCP lease when PPPoE is switched off); opencanary's own
    Restart=always retries every 5 s until the address is there (lab finding, step 1d)."""
    if not m.wan_changed:
        return
    res.steps.add("honeypot")
    if not any(os.path.exists(ctx.p(u)) for u in OPENCANARY_UNITS):
        res.override["honeypot"] = []
        res.change("honeypot", "The honeypot listeners follow the WAN (OpenCanary is not installed).")
        return
    ppp = "pppoe" in ((m.new.get("wan") or {}).get("mode"), (m.cur.get("wan") or {}).get("mode"))
    res.override["honeypot"] = [["systemctl", "try-restart"] + (["--no-block"] if ppp else []) + ["opencanary"]]
    res.change("honeypot", "Canary/honeypot rules follow the WAN; OpenCanary, if it is on, restarts and listens "
                           "on the new WAN address (if it is off, it stays off).")


def r_record(ctx, m, res, cur, body):
    rec = copy.deepcopy(cur)
    for k in ("wan", "lan", "opt", "vpn"):
        if k in m.new:
            rec[k] = copy.deepcopy(m.new[k])
    if m.new.get("wan_backup"):
        rec["wan_backup"] = copy.deepcopy(m.new["wan_backup"])
    else:
        rec.pop("wan_backup", None)      # no backup line: the single-WAN record, exactly
    pol = rec.get("policy") if isinstance(rec.get("policy"), dict) else {}
    if res.policy and res.policy["edits"]:
        cells = pol.setdefault("cells", {})
        for e in res.policy["edits"]:
            cells.setdefault(e["src"], {})[e["dst"]] = e["state"]
        pol["version"] = 1
        if res.policy["raw_replaced"]:
            pol["wg_raw_forward"] = False
        rec["policy"] = pol
    if "apply_locked" in cur:          # kept as it is (only a root edit sets the opt-in)
        rec["apply_locked"] = cur["apply_locked"]
    else:
        rec.pop("apply_locked", None)
    if json.dumps(rec, sort_keys=True) != json.dumps(cur, sort_keys=True):
        rec["generated"] = {"by": "assign_apply", "at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ctx.now))}
        old = ctx.read(T.CONF)
        res.file("record", T.CONF, old or None, json.dumps(rec, indent=2) + "\n")
        res.change("record", "%s records the new assignments (the source of truth)." % T.CONF)
        res.record = rec
    vf = T._read_json(ctx.p(T.VLAN_FILE))
    if isinstance(vf, dict) or any(n.get("vlan") for n in m.nw.values()):
        vf = vf if isinstance(vf, dict) else {}
        olddev = {m.old[i]["device"]: i for i in m.old if m.old[i].get("device")}
        # keep metadata keys and VLANs the record does not manage (e.g. made on the old VLANs page)
        nv = {k: copy.deepcopy(v) for k, v in vf.items() if k.startswith("__") or k not in olddev}
        pols = nv.get("__policies__")
        if isinstance(pols, list):
            keep = []
            for lp in pols:
                if not isinstance(lp, dict):
                    keep.append(lp)
                    continue
                if lp.get("src") in m.removed_devs or lp.get("dst") in m.removed_devs:
                    res.change("record", "VLANs-page policy %s (%s) is dropped with its network." % (
                        lp.get("id", "?"), lp.get("rule") or "%s -> %s" % (lp.get("src"), lp.get("dst"))))
                    continue
                for k in ("src", "dst"):
                    if lp.get(k) in m.dev_map:
                        lp[k] = m.dev_map[lp[k]]
                if lp.get("rule"):
                    lp["rule"] = _subst(lp["rule"], m.dev_map)
                keep.append(lp)
            nv["__policies__"] = keep
        for n in m.nw.values():
            if n.get("vlan") and n["role"] == "opt":
                prev = None
                for od, i in olddev.items():
                    if i == n["id"]:
                        prev = vf.get(od)
                e = dict(prev) if isinstance(prev, dict) else {}
                e.update({"label": n.get("name") or e.get("label"), "address": n.get("address"),
                          "vlan_id": int(n["vlan"]), "parent": n.get("parent")})
                nv[n["device"]] = e
        if nv != vf:
            old = ctx.read(T.VLAN_FILE)
            res.file("record", T.VLAN_FILE, old or None, json.dumps(nv, indent=2))
            res.change("record", "%s is kept in step as a mirror for the old VLANs page." % T.VLAN_FILE)


# ---------------------------------------------------------------- validators

def _run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return None, "%s is not installed" % cmd[0]
    except Exception as exc:
        return 1, str(exc)


def _trim(s, n=1500):
    s = s or ""
    return s if len(s) <= n else "...\n" + s[-n:]


def run_validators(ctx, res, tmp):
    out = []

    def add(step, tool, rc, txt):
        out.append({"step": step, "tool": tool, "ok": rc == 0 if rc is not None else None,
                    "skipped": rc is None, "output": _trim(txt)})

    def final(path):
        return res.files[path]["new"] if path in res.files else ctx.read(path)

    if "netplan" in res.steps:
        d = os.path.join(tmp, "netplan-root")
        os.makedirs(d + T.NETPLAN_DIR, mode=0o700)
        names = set(n for n in ctx.listdir(T.NETPLAN_DIR) if n.endswith(".yaml"))
        names |= {os.path.basename(p) for p in res.files if p.startswith(T.NETPLAN_DIR + "/")}
        for n in names:
            txt = final(T.NETPLAN_DIR + "/" + n)
            if txt is None:
                continue
            fp = d + T.NETPLAN_DIR + "/" + n
            with open(fp, "w") as f:
                f.write(txt)
            os.chmod(fp, 0o600)
        rc, txt = _run(["netplan", "generate", "--root-dir", d])
        add("netplan", "netplan generate --root-dir <tmp>", rc, txt)
    if T.KEA_CONF in res.files:
        fd, kp = tempfile.mkstemp(prefix=".tuxwall-plan-", suffix=".json", dir="/etc/kea") if os.path.isdir("/etc/kea") and os.access("/etc/kea", os.W_OK) else (None, None)
        if kp:
            try:
                body = res.files[T.KEA_CONF]["new"]
                with os.fdopen(fd, "w") as f:
                    f.write(body)
                rc, txt = _run(["kea-dhcp4", "-t", kp])
                standins = []
                wanted = {n.get("device") for n in getattr(res, "model").nw.values()}
                for _ in range(8):
                    mm = re.search(r"interface name (\S+) for subnet \S+ is not present in the system|"
                                   r"interface '([^']+)' doesn't exist in the system", txt or "")
                    if mm:
                        mm = re.match(r"(.*)", mm.group(1) or mm.group(2))
                    if rc == 0 or not mm or mm.group(1) not in wanted or mm.group(1) in standins:
                        break
                    # the device does not exist yet (new VLAN / NIC): test the rest with a stand-in
                    standins.append(mm.group(1))
                    kd = T.kea_conf.loads(body)
                    k4 = kd.get("Dhcp4") or {}
                    il = [x for x in (k4.get("interfaces-config") or {}).get("interfaces") or []
                          if x.split("/")[0] != mm.group(1)]
                    k4.setdefault("interfaces-config", {})["interfaces"] = il + ([] if "lo" in il else ["lo"])
                    for sb in k4.get("subnet4") or []:
                        if sb.get("interface") == mm.group(1):
                            sb["interface"] = "lo"
                    body = json.dumps(kd)
                    with open(kp, "w") as f:
                        f.write(body)
                    rc, txt = _run(["kea-dhcp4", "-t", kp])
                errs = [l for l in (txt or "").splitlines() if "rror" in l or " ERROR " in l]
                if rc and errs:
                    txt = "\n".join(errs[-3:])
                elif rc == 0:
                    txt = "configuration test passed"
                if standins:
                    txt = ("(%s not present yet; tested with 'lo' as a stand-in)\n" % ", ".join(standins)) + (txt or "")
            finally:
                os.unlink(kp)
        else:
            rc, txt = None, "/etc/kea is not writable (run as root to test-load the config)"
        add("kea", "kea-dhcp4 -t", rc, txt)
    rp = next((p for p in (T.RADVD_CONF, T.RADVD_CONF_LEGACY) if p in res.files), None)
    if rp and res.files[rp]["new"] is not None:
        fp = os.path.join(tmp, "radvd.conf")
        with open(fp, "w") as f:
            f.write(res.files[rp]["new"])
        rc, txt = _run(["radvd", "--configtest", "-C", fp])
        add("radvd", "radvd --configtest", rc, txt)
    if any(p.startswith(T.UNBOUND_DIR) for p in res.files):
        src = ctx.p("/etc/unbound")
        dst = os.path.join(tmp, "unbound")
        try:
            shutil.copytree(src, dst, symlinks=False, ignore=shutil.ignore_patterns("*.bak*"))
            for p, f in res.files.items():
                if p.startswith(T.UNBOUND_DIR):
                    if f["new"] is None:
                        if os.path.exists(dst + p[len("/etc/unbound"):]):
                            os.unlink(dst + p[len("/etc/unbound"):])
                        continue
                    with open(dst + p[len("/etc/unbound"):], "w") as fh:
                        fh.write(f["new"])
            for base, _, files in os.walk(dst):
                for n in files:
                    if n.endswith(".conf"):
                        fp = os.path.join(base, n)
                        with open(fp) as fh:
                            t = fh.read()
                        t2 = t.replace("/etc/unbound/", dst + "/")
                        if t2 != t:
                            with open(fp, "w") as fh:
                                fh.write(t2)
            rc, txt = _run(["unbound-checkconf", dst + "/unbound.conf"])
        except Exception as exc:
            rc, txt = 1, "could not stage unbound config: %s" % exc
        add("unbound", "unbound-checkconf", rc, txt)
    for path, tool in ((T.UFW_USER[0], "iptables-restore"), (T.UFW_USER[1], "ip6tables-restore"),
                       (UFW_BEFORE[0], "iptables-restore"), (UFW_BEFORE[1], "ip6tables-restore")):
        if path in res.files:
            fp = os.path.join(tmp, os.path.basename(path))
            with open(fp, "w") as f:
                f.write(res.files[path]["new"])
            # --test parses and builds the ruleset but never commits it
            rc, txt = _run([tool, "--test", "--noflush", fp])
            add("ufw", "%s --test %s" % (tool, os.path.basename(path)), rc, txt)
    if T.CONF in res.files:
        try:
            json.loads(res.files[T.CONF]["new"])
            add("record", "json", 0, "valid JSON")
        except ValueError as exc:
            add("record", "json", 1, str(exc))
    res.validators = out


# ---------------------------------------------------------------- VLANs

def ap_carriers(aps, vid, name=""):
    """SSIDs (and the APs broadcasting them) that put clients on VLAN vid.

    aps: {"status", "vlans": [openwrt vlan-list rows], "vaps": [{ap, ssid,
    network, clients, up}]}. An SSID carries the VLAN when its OpenWrt
    network is that VLAN's interface in vlan-list (swconfig APs) or, since
    DSA APs report no switch VLANs, when the network is named like the
    VLAN (its name, vlan<id>, br-vlan<id>): match "name"."""
    if not isinstance(aps, dict) or not aps.get("vaps") or vid in (None, ""):
        return []
    vid = str(vid)
    listed = {str(v.get("interface") or "") for v in aps.get("vlans") or []
              if str(v.get("vlan")) == vid} - {""}
    names = {x.lower() for x in (name or "", "vlan" + vid, "vlan_" + vid, "br-vlan" + vid) if x}
    out = {}
    for v in aps["vaps"]:
        net = str(v.get("network") or "")
        how = "vlan-list" if net in listed else ("name" if net.lower() in names else "")
        if not how:
            continue
        ssid = str(v.get("ssid") or "")
        e = out.setdefault(ssid, {"ssid": ssid, "network": net, "aps": [], "clients": 0, "match": how})
        if v.get("ap") and v["ap"] not in e["aps"]:
            e["aps"].append(v["ap"])
        try:
            e["clients"] += int(v.get("clients") or 0)
        except (TypeError, ValueError):
            pass
        if how == "vlan-list":
            e["match"] = how
    return sorted(out.values(), key=lambda e: e["ssid"].lower())


def _carrier_text(c):
    return "SSID '%s' on %s (network %s, %d client(s) now)" % (
        c["ssid"], ", ".join(c["aps"]) or "?", c["network"], c["clients"])


def guess_preset(zid, policy):
    """Which preset a network's current row/column matches. VPN cells are
    ignored (raw WireGuard accepts decide them, not the preset)."""
    zones = [z for z in policy.get("rows") or [] if z.get("role") != "vpn"]
    cells = policy.get("cells") or {}
    best = None
    for key in PRESETS:
        want = preset_cells(zid, key, zones)
        n = tot = 0
        for s_, row in want.items():
            for d_, st in row.items():
                tot += 1
                if ((cells.get(s_) or {}).get(d_) or {}).get("state") != st:
                    n += 1
        if best is None or n < best[1]:
            best = (key, n, tot)
    if not best:
        return {"preset": "", "label": "Custom", "exact": False, "differs": 0}
    key, n, _ = best
    return {"preset": key, "exact": n == 0, "differs": n,
            "label": PRESETS[key]["label"] if n == 0 else "Custom (closest: %s, %d cell%s differ%s)" % (
                PRESETS[key]["label"], n, "" if n == 1 else "s", "s" if n == 1 else "")}


def vlans(ctx=None, view=None, policy=None, aps=None):
    """Rows for the Interfaces -> VLANs tab: every VLAN in the record plus
    VLAN devices (or vlans.json entries) the record does not know yet."""
    ctx = ctx or Ctx()
    view = view if view is not None else T.interfaces_view()
    policy = policy if policy is not None else T.current_policy()
    aps = aps if isinstance(aps, dict) else ctx.aps()
    t = view.get("topology") or {}
    binds = view.get("bindings") or {}
    inv = {i["device"]: i for i in view.get("inventory") or []}
    vf = T._read_json(ctx.p(T.VLAN_FILE))
    vf = vf if isinstance(vf, dict) else {}
    leases = _lease_counts(ctx)
    cols = {c["id"]: c for c in policy.get("columns") or []}
    rows, seen = [], set()

    def link(dev):
        i = inv.get(dev)
        if not i:
            return {"present": False, "state": "missing", "carrier": False}
        return {"present": True, "state": i.get("operstate") or "", "carrier": bool(i.get("carrier"))}

    def pol(zid):
        row = (policy.get("cells") or {}).get(zid)
        if not row:
            return None
        out = []
        for cid, c in row.items():
            if c.get("state") == "self":
                continue
            out.append({"dst": cid, "name": (cols.get(cid) or {}).get("name", cid), "state": c.get("state"),
                        "source": c.get("source", ""), "exceptions": len(c.get("exceptions") or [])})
        inbound = []
        for sid, srow in (policy.get("cells") or {}).items():
            c = srow.get(zid) or {}
            if sid != zid and c.get("state"):
                inbound.append({"src": sid, "name": (cols.get(sid) or {}).get("name", sid), "state": c["state"]})
        legacy = [lp for lp in policy.get("legacy_policies") or [] if lp.get("cell") and zid in lp["cell"]]
        g = guess_preset(zid, policy)
        return {"preset": g, "out": out, "in": inbound, "legacy": legacy}

    for o in t.get("opt") or []:
        if not o.get("vlan"):
            continue
        dev = o.get("device") or "%s.%s" % (o.get("parent"), o.get("vlan"))
        seen.add(dev)
        ipi = _iface(o.get("address"))
        b = binds.get(o.get("id")) or {}
        kea = b.get("kea") or {}
        subs = kea.get("subnets") or []
        n_leases = sum(leases.get(str(x.get("id")), 0) for x in subs)
        legacy = vf.get(dev) if isinstance(vf.get(dev), dict) else None
        rows.append({
            "id": o.get("id"), "managed": True, "name": o.get("name") or o.get("id"),
            "vlan": o.get("vlan"), "parent": o.get("parent"), "device": dev,
            "address": o.get("address") or "", "gateway": str(ipi.ip) if ipi else "",
            "subnet": str(ipi.network) if ipi else "",
            "dhcp": bool(o.get("dhcp")), "dhcp_listening": bool(kea.get("listening")),
            "pools": [p for x in subs for p in (x.get("pools") or [])],
            "kea_subnets": [x.get("id") for x in subs],
            "reservations": sum(int(x.get("reservations") or 0) for x in subs),
            "leases": n_leases,
            "ra": bool(o.get("ra")), "ra_prefixes": (b.get("radvd") or {}).get("prefixes") or [],
            "link": link(dev),
            "mirror": {"vlans_json": bool(legacy), "label": (legacy or {}).get("label", "")},
            "policy": pol(o.get("id")),
            "aps": ap_carriers(aps, o.get("vlan"), o.get("name") or ""),
        })
    extra = {}
    for dev, i in inv.items():
        if i.get("kind") == "vlan" and dev not in seen:
            extra[dev] = {"vlan": i.get("vlan"), "parent": i.get("parent"),
                          "address": next((a["cidr"] for a in i.get("addresses") or [] if a.get("family") == "inet"), "")}
    for dev, e in vf.items():
        if dev.startswith("__") or dev in seen or not isinstance(e, dict):
            continue
        x = extra.setdefault(dev, {"vlan": e.get("vlan_id"), "parent": e.get("parent"), "address": e.get("address", "")})
        x["label"] = e.get("label", "")
    for dev, e in sorted(extra.items()):
        ipi = _iface(e.get("address"))
        rows.append({"id": "", "managed": False, "name": e.get("label") or dev, "vlan": e.get("vlan"),
                     "parent": e.get("parent"), "device": dev, "address": e.get("address") or "",
                     "gateway": str(ipi.ip) if ipi else "", "subnet": str(ipi.network) if ipi else "",
                     "dhcp": False, "pools": [], "kea_subnets": [], "reservations": 0, "leases": 0,
                     "ra": False, "ra_prefixes": [], "link": link(dev),
                     "mirror": {"vlans_json": dev in vf, "label": (vf.get(dev) or {}).get("label", "") if isinstance(vf.get(dev), dict) else ""},
                     "policy": None, "aps": ap_carriers(aps, e.get("vlan"), e.get("label") or "")})
    rows.sort(key=lambda r: (not r["managed"], int(r["vlan"]) if str(r["vlan"]).isdigit() else 0))
    a = aps if isinstance(aps, dict) else {}
    untagged = []
    if a.get("vaps"):
        tagged = {c["ssid"] for r in rows for c in r["aps"]}
        lan_name = (t.get("lan") or {}).get("name") or "lan"
        for c in ap_carriers({"vaps": a["vaps"]}, "lan", "lan" if lan_name.lower() == "lan" else lan_name):
            if c["ssid"] not in tagged:
                untagged.append(c)
    return {"ok": True, "vlans": rows, "parents": sorted(d for d, i in inv.items() if i.get("kind") == "ethernet"),
            "lan_ssids": untagged,
            "aps": {"status": a.get("status", "absent"), "error": a.get("error", ""), "at": a.get("at"),
                    "count": len({v.get("ap") for v in a.get("vaps") or [] if v.get("ap")}),
                    "vlan_list": bool(a.get("vlans"))},
            "legacy_policies": policy.get("legacy_policies") or [],
            "apply_locked": T.apply_locked(t)}


# ---------------------------------------------------------------- build / plan

def _norm_topology(cur, want):
    """Fill what the editor may omit from the current record."""
    t = {k: copy.deepcopy(want.get(k, cur.get(k))) for k in ("wan", "lan", "opt", "vpn")}
    bk = _norm_backups(want, cur)
    if bk:
        t["wan_backup"] = bk
    elif bk is not None and not isinstance(bk, list):
        t["wan_backup"] = bk
    t["wan"] = t["wan"] or {}
    t["lan"] = t["lan"] or {}
    t["opt"] = [o for o in (t["opt"] or []) if isinstance(o, dict)]
    t["vpn"] = [v for v in (t["vpn"] or []) if isinstance(v, dict)]
    for k, o in enumerate(t["opt"]):
        if not o.get("id"):
            used = {x.get("id") for x in t["opt"]}
            n = 1
            while "opt%d" % n in used:
                n += 1
            o["id"] = "opt%d" % n
        if o.get("vlan") not in (None, ""):
            try:
                o["vlan"] = int(o["vlan"])
            except (TypeError, ValueError):
                pass
            if o.get("parent") and isinstance(o.get("vlan"), int):
                o["device"] = "%s.%d" % (o["parent"], o["vlan"])
        else:
            o.pop("vlan", None); o.pop("parent", None)
    for e in [t["lan"]] + t["opt"]:
        if e.get("pool") in ("", None):
            e.pop("pool", None)
        # DNS servers and lease time handed to the network's devices (3.6.4). "dns": [] = this
        # router; no "dns" / no "lease" = whatever Kea has stays.
        if not e.get("dhcp"):
            e.pop("dns", None); e.pop("lease", None); e.pop("domain", None)
        if e.get("domain") is None:
            e.pop("domain", None)                # "" = no domain name is handed out
        elif isinstance(e["domain"], str):
            e["domain"] = e["domain"].strip().strip(".")
        if isinstance(e.get("dns"), str):
            e["dns"] = e["dns"].replace(",", " ").split()
        elif e.get("dns") is None:
            e.pop("dns", None)
        if isinstance(e.get("dns"), list):
            try:
                own = str(ipaddress.ip_interface(e.get("address")).ip)
            except ValueError:
                own = ""
            e["dns"] = [str(d).strip() for d in e["dns"]]
            if e["dns"] == [own]:
                e["dns"] = []
        if e.get("lease") in ("", None):
            e.pop("lease", None)
        elif isinstance(e["lease"], str) and e["lease"].strip().isdigit():
            e["lease"] = int(e["lease"].strip())
    # IPv6 (3.5.3): an editor that does not send "ipv6" keeps the recorded setting;
    # an explicit mode decides radvd ("ra") too
    cur_by = {"lan": cur.get("lan") or {}}
    for o in cur.get("opt") or []:
        if isinstance(o, dict) and o.get("id"):
            cur_by[o["id"]] = o
    for nid, e in [("lan", t["lan"])] + [(o.get("id"), o) for o in t["opt"]]:
        c = cur_by.get(nid)
        if "ipv6" not in e and isinstance(c, dict) and "ipv6" in c:
            e["ipv6"] = copy.deepcopy(c["ipv6"])
        v6 = e.get("ipv6")
        if isinstance(v6, dict) and v6.get("mode") in V6.MODES:
            e["ipv6"] = v6 = {k: v6[k] for k in ("mode", "subnet_id") if k in v6}
            try:
                v6["subnet_id"] = V6.fmt_sid(V6.parse_sid(v6["subnet_id"]))
            except (KeyError, ValueError):
                pass
            e["ra"] = v6["mode"] != "off"
    cw = cur.get("wan") or {}
    _norm_wan(t["wan"], cw)
    if "ipv6_pd_hint" not in t["wan"] and "ipv6_pd_hint" in cw:
        t["wan"]["ipv6_pd_hint"] = cw["ipv6_pd_hint"]
    if "ipv6_pd_hint" in t["wan"]:
        try:
            t["wan"]["ipv6_pd_hint"] = int(t["wan"]["ipv6_pd_hint"])
        except (TypeError, ValueError):
            pass
    # keep the stored policy; edits arrive separately
    t["policy"] = copy.deepcopy(cur.get("policy"))
    return t


def _norm_wan(w, cw):
    """The WAN entry as recorded. The PPPoE password is never part of it (it goes only into
    pppd's 0600 secrets files - r_pppoe reads it from the request body). A PPPoE WAN is ppp0;
    an editor that omits the PPPoE fields keeps the recorded ones; leaving PPPoE drops them."""
    w.pop("password", None)
    if w.get("preset") in (None, "") and cw.get("preset") and "preset" not in w:
        w["preset"] = cw["preset"]
    if w.get("preset") in ("",):
        w.pop("preset")
    if w.get("mode") == "pppoe":
        w["device"] = PPP.IFNAME
        same = cw.get("mode") == "pppoe"
        for k in ("port", "user", "mtu"):
            if w.get(k) in (None, "") and same and cw.get(k) not in (None, ""):
                w[k] = cw[k]
        if w.get("mtu") in (None, ""):
            w["mtu"] = PPP.MTU_DEFAULT
        try:
            w["mtu"] = int(w["mtu"])
        except (TypeError, ValueError):
            pass
        for k in ("address", "gateway"):
            w.pop(k, None)
    else:
        for k in ("port", "user"):
            w.pop(k, None)
        if cw.get("mode") == "pppoe" and w.get("mtu") == cw.get("mtu"):
            w.pop("mtu", None)    # the PPPoE MTU left in the record sent back: not this line's
        _norm_mtu(w)


def _norm_mtu(e):
    """An Ethernet line's optional MTU: '' / None = not set; digits typed in a form = a number."""
    v = e.get("mtu")
    if isinstance(v, str):
        v = v.strip()
        if v.isdigit():
            v = int(v)
    if v in (None, ""):
        e.pop("mtu", None)
    else:
        e["mtu"] = v


def _phys(t):
    """The topology as the links see it: a PPPoE WAN is its Ethernet port (netplan configures
    the port, link only; IPv6 and Suricata stay on it). ppp0 itself is pppd's."""
    t = copy.deepcopy(t or {})
    w = t.get("wan") or {}
    if w.get("mode") == "pppoe" and w.get("port"):
        w["device"] = w["port"]
    return t


def r_pppoe(ctx, m, res, body):
    """pppd's peer file and secrets (TuxWall's block only) + starting/stopping its unit, each
    with its undo for the confirm timeout. The password comes from the request (write-only);
    without one the recorded login keeps its password."""
    nw, ow = m.new.get("wan") or {}, m.cur.get("wan") or {}
    on, was = nw.get("mode") == "pppoe", ow.get("mode") == "pppoe"
    if not on and not was:
        return
    peer_old = ctx.read(PPP.PEER) or None
    sec_old = {p: (ctx.read(p) or None) for p in PPP.SECRETS}
    if not on:
        res.file("pppoe", PPP.PEER, peer_old, None, 0o640)
        for path, old in sec_old.items():
            if old is not None:
                res.file("pppoe", path, old, PPP.strip_block(old), 0o600, secret=True)
        res.extra_actions.append({"step": "pppoe", "cmd": ["systemctl", "disable", "--now", PPP.UNIT],
                                  "undo": ["systemctl", "enable", "--now", "--no-block", PPP.UNIT]})
        res.change("pppoe", "PPPoE is switched off: pppd stops and TuxWall's login is removed from pppd's secrets.")
        return
    if not PPP.available(ctx.root):
        res.errors.append("PPPoE needs the ppp package. Install it while this connection still works: "
                          "sudo apt install ppp")
        return
    wb = ((body.get("topology") or {}).get("wan") or {}) if isinstance(body, dict) else {}
    pw = wb.get("password") if isinstance(wb.get("password"), str) and wb.get("password") else ""
    if not pw:
        pw = next((PPP.secrets_password(t) for t in sec_old.values() if t and PPP.secrets_user(t)), "")
    if not pw:
        res.errors.append("WAN: Enter the PPPoE password from your ISP.")
        return
    err = PPP.check_password(pw)
    if err:
        res.errors.append("WAN: " + err)
        return
    try:
        peer = PPP.render_peer(nw["port"], nw["user"], nw.get("mtu", PPP.MTU_DEFAULT), ipv6=False)
        secrets = {p: PPP.render_secrets(t or "", nw["user"], pw) for p, t in sec_old.items()}
    except ValueError as e:
        res.errors.append("WAN: %s" % e)
        return
    changed = res.file("pppoe", PPP.PEER, peer_old, peer, 0o640)
    for path, new in secrets.items():
        changed = res.file("pppoe", path, sec_old[path], new, 0o600, secret=True) or changed
    if not was:
        res.extra_actions.append({"step": "pppoe", "cmd": ["systemctl", "enable", "--now", "--no-block", PPP.UNIT],
                                  "undo": ["systemctl", "disable", "--now", PPP.UNIT]})
        res.change("pppoe", "TuxWall logs in to the ISP over PPPoE on %s as %s (MTU %s); the WAN becomes %s." % (
            nw["port"], nw["user"], nw.get("mtu"), PPP.IFNAME))
        res.warn("Until the PPPoE login succeeds there is no internet. If the ISP refuses the login or does not "
                 "answer (wrong VLAN, cable), do not confirm: everything is rolled back automatically.")
    elif changed or m.changed("wan", "port"):
        res.extra_actions.append({"step": "pppoe", "cmd": ["systemctl", "restart", "--no-block", PPP.UNIT],
                                  "undo": ["systemctl", "restart", "--no-block", PPP.UNIT]})
        res.change("pppoe", "pppd reconnects with the new PPPoE settings (a short internet outage).")
    if not was and any(v.get("mode") == "pd" for v in (m.v6_new or {}).values()):
        res.warn("IPv6 over PPPoE is not set up by TuxWall yet: the line runs IPv4 only for now "
                 "(the LAN keeps its IPv6 settings; delegated addresses lapse until IPv6 over PPPoE arrives).")
    # CAKE: ppp0 appears only after the login - restart SQM without waiting for it; pppd's
    # ip-up hook (/etc/ppp/ip-up.d/50-tuxwall) applies it again once ppp0 is up
    res.override["sqm"] = [["systemctl", "restart", "--no-block", "tuxwall-sqm"]]


def r_failover(ctx, m, res):
    """Start / restart / stop the failover monitor, each with its undo for the confirm window.
    Added:   enable --now (undo: disable --now, then --cleanup: rules, tables, nft, sysctls)
    Changed: restart (it re-reads the record; undo: restart with the restored record)
    Removed: disable --now, then --cleanup (undo: enable --now again)
    The monitor itself also cleans up when it finds no backup in the record (it stops then)."""
    if not m.backup_changed:
        return
    res.steps.add("failover")
    unit = WANMON_UNIT
    if m.bk_new and not m.bk_old:
        res.extra_actions.append({"step": "failover", "cmd": ["systemctl", "enable", "--now", unit],
                                  "undo": ["systemctl", "disable", "--now", unit]})
        res.extra_actions.append({"step": "failover", "cmd": ["systemctl", "is-active", "--quiet", unit],
                                  "undo": [WANMON, "--cleanup"]})
        e = list(m.bk_new.values())[0]
        st = T.failover_settings(e)
        res.change("failover", "tuxwall-wanmon starts: it checks both lines every 2 s and moves new connections to %s "
                   "after %d s without internet on the main line (or %d %% packet loss over 30 s), back after "
                   "%d s of a healthy main line. "
                   "The main routing table is never edited; if the monitor stops, the main line carries everything."
                   % (e["device"], st["down_after_s"], st["loss_down_pct"], st["up_after_s"]))
        res.change("failover", "Policy routing (rules 990-1210, tables 201/202/206), the nft table inet tuxwall_wan "
                   "(connection marks) and loose rp_filter on both lines appear while a backup line is set.")
        res.warn("While on the backup line: no port forwards, WireGuard or honeypot from the internet, IPv6 to the "
                 "internet pauses (IPv4 only) and Dynamic DNS keeps the main line's address.")
    elif m.bk_old and not m.bk_new:
        res.extra_actions.append({"step": "failover", "cmd": ["systemctl", "disable", "--now", unit],
                                  "undo": ["systemctl", "enable", "--now", unit]})
        res.extra_actions.append({"step": "failover", "cmd": [WANMON, "--cleanup"],
                                  "undo": ["systemctl", "restart", unit]})
        res.change("failover", "tuxwall-wanmon stops and removes its rules, tables, the nft table inet tuxwall_wan and "
                   "the sysctls it set: the router is single-WAN again.")
    else:
        res.extra_actions.append({"step": "failover", "cmd": ["systemctl", "restart", unit],
                                  "undo": ["systemctl", "restart", unit]})
        res.change("failover", "tuxwall-wanmon restarts with the new backup settings (it starts on the main line).")


def _backup_refusals(ctx, m, res, session_ip):
    """Refuse a backup on the port the admin's session uses, and on a router whose policy
    routing is set up outside TuxWall (rules in tuxwall-wanmon's range, its tables in use)."""
    if not m.bk_new:
        return
    try:
        a = ipaddress.ip_address((session_ip or "").split("%")[0]) if session_ip else None
    except ValueError:
        a = None
    for dev, e in m.bk_new.items():
        if a is not None:
            for i, o in m.old.items():
                if o.get("device") == dev and o.get("ip") and a in o["ip"].network:
                    res.errors.append("You are connected through %s (%s, %s): it cannot become the backup line from this "
                                      "session. Connect through another network first." % (dev, o["name"], o["ip"].network))
            ip = _iface(e.get("address")) if e.get("mode") == "static" else None
            if ip is not None and a in ip.network:
                res.errors.append("Your session comes from %s, inside the backup line's network %s: connect through the LAN "
                                  "to set up the backup line." % (a, ip.network))
    if m.bk_old:
        return          # TuxWall's own rules are in place already
    r = ctx.routing()
    found = []
    for fam in ("rules4", "rules6"):
        for line in (r.get(fam) or "").splitlines():
            mm = re.match(r"^\s*(\d+):\s+(.*)$", line)
            if not mm:
                continue
            pref, spec = int(mm.group(1)), mm.group(2)
            if FO_PREFS[0] <= pref <= FO_PREFS[1] or re.search(r"\blookup (%s)\b" % "|".join(map(str, FO_TABLES)), spec):
                found.append("%s: %s" % (pref, " ".join(spec.split())))
    for t, text in sorted((r.get("tables") or {}).items()):
        if (text or "").strip():
            found.append("routes in table %s" % t)
    if found:
        res.errors.append("Policy routing on this router is set up outside TuxWall (%s): the backup line needs rule "
                          "priorities %d-%d and tables %s for itself. Remove those first." % (
                              "; ".join(found[:4]), FO_PREFS[0], FO_PREFS[1], "/".join(map(str, FO_TABLES))))


def _norm_backups(want, cur):
    """wan_backup as recorded: the editor may omit it (the recorded one stays); [] removes it."""
    raw = want.get("wan_backup", cur.get("wan_backup"))
    if raw is None:
        return None
    if not isinstance(raw, list):
        return raw          # validate() names the problem
    out = []
    for e in raw:
        if not isinstance(e, dict):
            out.append(e)
            continue
        e = {k: copy.deepcopy(v) for k, v in e.items() if k != "password"}
        for k in ("address", "gateway", "label"):
            if isinstance(e.get(k), str):
                e[k] = e[k].strip()
            if e.get(k) in ("", None):
                e.pop(k, None)
        if e.get("mode") != "static":
            e.pop("address", None)
            e.pop("gateway", None)
        _norm_mtu(e)
        f = e.get("failover")
        if isinstance(f, dict):
            f = {k: v for k, v in f.items() if v not in (None, "")}
            for k in T.FAILOVER_LIMITS:
                if isinstance(f.get(k), str) and f[k].strip().isdigit():
                    f[k] = int(f[k])
            for k, dv in T.FAILOVER_DEFAULTS.items():
                if f.get(k) == dv:
                    f.pop(k)          # a default is not recorded (it may change with a release)
            if f:
                e["failover"] = f
            else:
                e.pop("failover")
        out.append(e)
    return out


def build(body, session_ip="", ctx=None):
    ctx = ctx or Ctx()
    body = body if isinstance(body, dict) else {}
    cur = ctx.record()
    want = body.get("topology") if isinstance(body.get("topology"), dict) else {}
    new = _norm_topology(cur, want)
    res = Result()
    res.validation = T.validate(new)
    res.cur, res.new = cur, new
    _v6_guard(ctx, cur, new, res)
    v6_old, v6_new = V6.effective(cur, ctx.root), V6.effective(new, ctx.root)
    cur_by = {"lan": cur.get("lan") or {}}
    cur_by.update({o.get("id"): o for o in cur.get("opt") or [] if isinstance(o, dict)})
    for nid, e in [("lan", new.get("lan") or {})] + [(o.get("id"), o) for o in new.get("opt") or []]:
        o, n = v6_old.get(nid), v6_new.get(nid)
        if V6.explicit(e) and o and n and not V6.explicit(cur_by.get(nid)) and o["mode"] == n["mode"] and (
                n["mode"] == "off" or o["sid"] == n["sid"]):
            # the editor echoes what an older record implies: nothing to record
            e.pop("ipv6")
            e["ra"] = bool((cur_by.get(nid) or {}).get("ra"))
            continue
        if V6.explicit(e) and "subnet_id" not in e["ipv6"] and n:
            e["ipv6"]["subnet_id"] = V6.fmt_sid(n["sid"])  # sticky from now on
    if "ipv6_pd_hint" in (new.get("wan") or {}) and "ipv6_pd_hint" not in (cur.get("wan") or {}) and \
            V6.hint_of(new) == V6.DEFAULT_HINT:
        new["wan"].pop("ipv6_pd_hint")
    m = Model(cur, new)
    m.v6_old, m.v6_new = v6_old, V6.effective(new, ctx.root)
    res.model = m
    if not res.validation["ok"]:
        return res
    # the links' view: a PPPoE WAN is its port for netplan, IPv6 and Suricata (ppp0 is pppd's)
    mp = Model(_phys(cur), _phys(new))
    mp.v6_old, mp.v6_new = m.v6_old, m.v6_new
    r_netplan(ctx, mp, res)
    r_backup_networkd(ctx, m, res)
    r_pppoe(ctx, m, res, body)
    r_ipv6(ctx, mp, res)
    m.v6_lan_if = mp.v6_lan_if     # r_radvd reads what r_ipv6 found (the LAN side is the same in both views)
    r_kea(ctx, m, res)
    r_radvd(ctx, m, res)
    r_unbound(ctx, m, res)
    r_ufw(ctx, m, res, body)
    r_nat(ctx, m, res)
    r_wait_online(ctx, m, res)
    r_avahi(ctx, m, res)
    r_suricata(ctx, mp, res)
    r_sqm(ctx, m, res)
    r_failover(ctx, m, res)
    r_honeypot(ctx, m, res)
    r_vlan_notes(ctx, m, res)
    _backup_refusals(ctx, m, res, session_ip)
    if not res.errors:
        r_record(ctx, m, res, cur, body)
    _warn_session(m, res, session_ip)
    if m.wan_changed:
        res.warn("The WAN changes: WireGuard clients use the public WAN address as their Endpoint; if it changes, "
                 "update every client config. WireGuard's own NAT rule stays on the old WAN until WireGuard is restarted.")
    if any(f.get("old") and f.get("new") is None for f in res.files.values()):
        res.warn("Some files are removed; the snapshot keeps them.")
    return res


def r_vlan_notes(ctx, m, res):
    """Consequences of removing or re-tagging a VLAN network: its policy
    cells go away, and access points may still put WiFi clients on it."""
    gone = [i for i in m.removed if m.old[i].get("vlan") and m.old[i]["role"] == "opt"]
    moved = [i for i in m.kept if m.old[i].get("vlan") and str(m.old[i].get("vlan")) != str(m.nw[i].get("vlan"))]
    if not gone and not moved:
        return
    zones = len(m.old) + (0 if "wan" in m.old else 1)
    for i in gone:
        o = m.old[i]
        res.change("ufw" if "ufw" in res.steps else "record",
                   "Policy matrix: the %s (VLAN %s) row and column are removed (%d cells)." % (o["name"], o["vlan"], 2 * zones - 1))
    aps = ctx.aps()
    if aps is None or aps.get("status") in ("absent", "disabled", "unconfigured"):
        return
    if aps.get("status") not in ("ok", None) and not aps.get("vaps"):
        res.warn("Could not check the access points for SSIDs on the changed VLAN(s) (OpenWrt plugin: %s)." % (
            aps.get("error") or aps.get("status")))
        return
    for i in gone:
        o = m.old[i]
        for c in ap_carriers(aps, o["vlan"], o.get("name")):
            res.warn("%s still tags VLAN %s (%s). Once the VLAN is removed those clients get no DHCP and no "
                     "gateway; move or remove the SSID on the WiFi page first." % (_carrier_text(c), o["vlan"], o["name"]))
    for i in moved:
        o, n = m.old[i], m.nw[i]
        for c in ap_carriers(aps, o["vlan"], o.get("name")):
            res.warn("%s tags VLAN %s; %s moves to VLAN %s, so re-tag the SSID's network on the access points too."
                     % (_carrier_text(c), o["vlan"], n["name"], n.get("vlan")))


def _warn_session(m, res, ip):
    if not ip:
        return
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return
    for i, o in m.old.items():
        if not o.get("ip") or a not in o["ip"].network:
            continue
        n = m.nw.get(i)
        moved = not n or n.get("device") != o.get("device") or n.get("ip") != o.get("ip")
        cut = i in res.lockout_cells
        if moved or cut:
            res.lockout = True
            res.warn("You are connected from %s through %s (%s). This plan %s; you may lose the dashboard. "
                     "Apply keeps a 60 s confirm window and rolls back on its own if you cannot confirm." % (
                         ip, o["name"], o["device"],
                         "changes that network" if moved else "limits that network's access to the router"))
        return


def _ordered(res):
    return sorted(res.files.items(), key=lambda kv: (STEP_INDEX[kv[1]["step"]], kv[0]))


_SECRET_KEY = os.urandom(32)   # per process: a plan hash says nothing about a secret file's contents


def plan_hash(res):
    h = hashlib.sha256()
    for path, f in _ordered(res):
        txt = f["new"] or ""
        if path == T.CONF:  # its "generated" timestamp is not part of the plan
            txt = re.sub(r'"generated":\s*\{[^}]*\}', "", txt)
        if f.get("secret"):
            txt = hmac.new(_SECRET_KEY, txt.encode(), hashlib.sha256).hexdigest()
        h.update(path.encode() + b"\0" + txt.encode() + b"\0")
    for a in res.extra_actions:
        h.update(json.dumps(a["cmd"]).encode())
    return h.hexdigest()[:16]


def actions(res):
    """Ordered service actions for assign_apply (raw iptables first in ufw)."""
    out = []
    for step, _ in STEPS:
        if step not in res.steps:
            continue
        out += [{"step": step, "cmd": a["cmd"], "undo": a.get("undo")} for a in res.extra_actions if a["step"] == step]
        out += [{"step": step, "cmd": c} for c in res.override.get(step, ACTIONS[step])]
    return out


def _udiff(path, old, new):
    return "".join(difflib.unified_diff((old or "").splitlines(True), (new or "").splitlines(True),
                                        "a" + path if old is not None else "/dev/null",
                                        "b" + path if new is not None else "/dev/null", n=2))


def plan(body, session_ip="", ctx=None):
    ctx = ctx or Ctx()
    res = build(body, session_ip, ctx)
    cur = res.cur
    locked = T.apply_locked(cur)
    base = {"apply_locked": locked, "validation": res.validation,
            "lock_message": LOCK_MESSAGE if locked else ""}
    if not res.validation["ok"] or res.errors:
        base.update(ok=False, error="; ".join(res.validation["errors"] + res.errors),
                    errors=res.validation["errors"] + res.errors, changes=[], files=[], diffs={},
                    warnings=res.warnings, summary="The requested setup is not valid")
        return base
    files, diffs = [], {}
    for path, f in _ordered(res):
        d = _udiff(path, f["old"], f["new"])
        if f.get("secret"):
            d = "(%s: contents not shown - they hold the PPPoE login)\n" % path
        diffs[path] = d
        files.append({"path": path, "step": f["step"], "title": STEP_TITLE[f["step"]],
                      "action": "create" if f["old"] is None else "delete" if f["new"] is None else "modify",
                      "mode": oct(f["mode"]), "added": sum(1 for l in d.splitlines() if l[:1] == "+" and l[:3] != "+++"),
                      "removed": sum(1 for l in d.splitlines() if l[:1] == "-" and l[:3] != "---")})
    if ctx.validate and res.files:
        tmp = tempfile.mkdtemp(prefix="tuxwall-plan-")
        try:
            run_validators(ctx, res, tmp)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    groups = []
    for step, title in STEPS:
        items = [c["text"] for c in res.changes if c["step"] == step]
        if items or step in res.steps:
            groups.append({"step": step, "title": title, "items": items or ["Reloaded to pick up the changes."],
                           "files": [f["path"] for f in files if f["step"] == step],
                           "actions": [" ".join(a["cmd"]) for a in actions(res) if a["step"] == step]})
    if not files and not res.extra_actions:
        groups = []
    bad = [v for v in res.validators if v["ok"] is False]
    pol = res.policy or {}
    base.update(ok=True, changes=groups, files=files, diffs=diffs, warnings=res.warnings,
                validators=res.validators, validators_ok=not bad, lockout=res.lockout,
                summary="No changes" if not groups else "%d step(s), %d file(s)%s" % (
                    len(groups), len(files), "; %d validator(s) failed" % len(bad) if bad else ""),
                policy_edits=pol.get("edits", []), raw_replaced=pol.get("raw_replaced", False),
                matrix_after={s: {d: c["state"] for d, c in row.items()} for s, row in
                              ((pol.get("after") or {}).get("cells") or {}).items()},
                plan_hash=plan_hash(res) if groups else "", presets={k: v["label"] for k, v in PRESETS.items()})
    return base


LOCK_MESSAGE = ("Apply is switched off on this router (\"apply_locked\": \"always\" in "
                "/etc/tuxwall/interfaces.json). Remove that line as root to apply plans here.")
