"""TuxWall IPv6 prefix delegation (DHCPv6-PD), lean version (3.5.3).

systemd-networkd does the delegation itself; TuxWall only writes its own
drop-ins and keeps radvd announcing:

- WAN: /etc/systemd/network/10-netplan-<wan>.network.d/60-tuxwall-ipv6.conf
  asks the ISP for a prefix (PrefixDelegationHint ::/60 by default, /56 or
  no hint) as soon as one network is set to "Delegated + ULA".
- each LAN/OPT/VLAN set to "Delegated + ULA": the same file name next to
  its .network with DHCPPrefixDelegation=yes, a sticky SubnetId and the
  router address <prefix>::1 (Token=static:::1). networkd adds, renews and
  removes the /64 itself (PD lifetimes, prefix changes included).
- radvd keeps the fixed ULA block and adds "prefix ::/64" (all non-link-
  local /64s of the interface, re-read on every RA) with the ULA in
  autoignoreprefixes, so the ULA is never announced twice. RDNSS stays the
  LAN's ULA ::1.
- /etc/unbound/unbound.conf.d/tuxwall-ipv6-pd.conf (only this file) lets
  the delegated prefixes and the OPT/VLAN ULAs use the resolver; the
  packaged helper (tuxwall-ipv6-pd, timer + networkd-dispatcher hook)
  rewrites it when the delegation changes and records the current state in
  /var/lib/tuxwall/ipv6-pd.json for the dashboard.

A router whose IPv6 delegation is set up by hand (sync-ipv6-pd script or
timer, a non-TuxWall networkd file with DHCPPrefixDelegation=, a static
global IPv6 address, another DHCPv6 client) is "managed outside TuxWall":
nothing here writes any IPv6 file there, and the dashboard shows the state
read-only. The package upgrade never changes IPv6; only an Apply on the
Interfaces page does (plan, confirm, 60 s rollback).

root= prefixes every path (tests); live= replaces the networkctl / ip
readings: {"delegated": [{"prefix", "valid_s", "preferred_s"}],
"addrs": {dev: ["2001:db8::1/64", ...]}, "procs": ["dhcpcd", ...]}.
"""
import ipaddress
import json
import os
import re
import subprocess
import tempfile
import time

NETWORKD_DIR = "/etc/systemd/network"
DROPIN = "60-tuxwall-ipv6.conf"
UNBOUND_INC = "/etc/unbound/unbound.conf.d/tuxwall-ipv6-pd.conf"
UNBOUND_MAIN = "/etc/unbound/unbound.conf"
STATE_FILE = "/var/lib/tuxwall/ipv6-pd.json"
TAKEOVER_STATE = "/var/lib/tuxwall/ipv6-takeover/state.json"   # ipv6_takeover (the wizard)
RECORD = "/etc/tuxwall/interfaces.json"
PROFILE = "/etc/tuxwall/install-profile.json"
NETPLAN_DIR = "/etc/netplan"
TIMER = "tuxwall-ipv6-pd.timer"
MARK = "# Written by TuxWall (Interfaces > IPv6"

MODES = ("pd", "ula", "off")
MODE_LABEL = {"pd": "Delegated + ULA", "ula": "ULA only", "off": "Off"}
HINTS = (60, 56, 0)          # 0 = no hint (the ISP picks the size)
DEFAULT_HINT = 60
RA_VALID, RA_PREFERRED = 5400, 2700   # RFC 9096 for the delegated /64
STATE_MAX_AGE = 180

# a hand-made PD setup (as on routers that predate this feature)
FOREIGN_FILES = ("/usr/local/sbin/sync-ipv6-pd.sh", "/usr/local/bin/sync-ipv6-pd.sh",
                 "/etc/systemd/system/sync-ipv6-pd.service", "/etc/systemd/system/sync-ipv6-pd.timer",
                 "/lib/systemd/system/sync-ipv6-pd.timer", "/usr/lib/systemd/system/sync-ipv6-pd.timer")
FOREIGN_PROCS = ("dhcpcd", "odhcp6c", "dhcp6c", "wide-dhcpv6-cl")
_PD_KEYS = re.compile(r"^\s*(DHCPPrefixDelegation\s*=\s*(yes|true|on|1)\b|\[DHCPPrefixDelegation\]|"
                      r"PrefixDelegationHint\s*=)", re.I | re.M)
_ADDR_KEY = re.compile(r"^\s*Address\s*=\s*(\S+)", re.M)


# ---------------------------------------------------------------- helpers

def _p(root, path):
    return (root or "") + path


def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return None


def _read_json(path):
    t = _read(path)
    try:
        return json.loads(t) if t else None
    except ValueError:
        return None


def _run(cmd, timeout=10):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return None, "%s is not installed" % cmd[0]
    except Exception as exc:
        return 1, str(exc)


def _strip_comments(text):
    return "\n".join(l.split("#", 1)[0] for l in (text or "").splitlines())


def is_global6(addr):
    """A global unicast IPv6 address/prefix: not ULA, link-local, loopback,
    multicast or unspecified (2001:db8::/32 counts: the lab uses it)."""
    try:
        a = ipaddress.ip_interface(str(addr)).ip
    except ValueError:
        return False
    return (a.version == 6 and not a.is_link_local and not a.is_loopback and not a.is_multicast
            and not a.is_unspecified and a not in ipaddress.ip_network("fc00::/7"))


def dropin_path(dev):
    return "%s/10-netplan-%s.network.d/%s" % (NETWORKD_DIR, dev, DROPIN)


def parse_sid(v):
    """Subnet ID: hex ("0", "1a", "0x1a") or an int -> int 0..0xffff."""
    if isinstance(v, bool):
        raise ValueError("bad subnet ID")
    if isinstance(v, int):
        n = v
    else:
        s = str(v if v is not None else "").strip().lower()
        if s.startswith("0x"):
            s = s[2:]
        if not re.match(r"^[0-9a-f]{1,4}$", s):
            raise ValueError("subnet ID must be hex (0-ffff)")
        n = int(s, 16)
    if not 0 <= n <= 0xffff:
        raise ValueError("subnet ID must be hex (0-ffff)")
    return n


def fmt_sid(n):
    return "%x" % n


def hint_of(topo):
    h = ((topo or {}).get("wan") or {}).get("ipv6_pd_hint")
    try:
        h = int(h)
    except (TypeError, ValueError):
        return DEFAULT_HINT
    return h if h in HINTS else DEFAULT_HINT


def sid_limit(hint):
    """Number of subnet IDs a delegation of this hint holds (no hint: a /48)."""
    return 1 << (64 - (hint or 48))


# ---------------------------------------------------------------- record

def _entries(topo):
    t = topo or {}
    out = []
    if (t.get("lan") or {}).get("device"):
        out.append(("lan", "lan", t["lan"]))
    for o in t.get("opt") or []:
        if isinstance(o, dict):
            dev = o.get("device") or ("%s.%s" % (o.get("parent"), o.get("vlan")) if o.get("vlan") and o.get("parent") else "")
            out.append((o.get("id") or dev, "opt", dict(o, device=dev)))
    return out


def has_dropin(root, dev, pd_only=True):
    t = _read(_p(root, dropin_path(dev))) if dev else None
    if t is None:
        return False
    return bool(re.search(r"^\s*DHCPPrefixDelegation\s*=\s*yes", t, re.M)) if pd_only else True


def explicit(entry):
    v6 = (entry or {}).get("ipv6")
    return isinstance(v6, dict) and v6.get("mode") in MODES


def effective(topo, root=""):
    """id -> {"mode", "sid", "device", "role", "explicit", "name"} for the
    LAN and every OPT/VLAN. A record without "ipv6" (older routers) reads as
    "pd" when TuxWall's drop-in is there, else "ula" with RA on, else "off".
    Subnet IDs: the record's; otherwise LAN 0 and the lowest free ID >= 1
    per OPT in record order (sticky once recorded)."""
    out, used = {}, set()
    ents = _entries(topo)
    for nid, role, e in ents:
        mode, sid, exp = None, None, explicit(e)
        if exp:
            mode = e["ipv6"]["mode"]
            try:
                sid = parse_sid(e["ipv6"].get("subnet_id", 0 if role == "lan" else None))
            except ValueError:
                sid = None
        else:
            mode = "pd" if has_dropin(root, e.get("device")) else ("ula" if e.get("ra") else "off")
        if sid is None and role == "lan":
            sid = 0
        if sid is not None:
            used.add(sid)
        out[nid] = {"mode": mode, "sid": sid, "device": e.get("device") or "", "role": role,
                    "explicit": exp, "name": e.get("name") or ("LAN" if role == "lan" else str(nid).upper())}
    for nid, role, e in ents:
        if out[nid]["sid"] is None:
            n = 1
            while n in used:
                n += 1
            used.add(n)
            out[nid]["sid"] = n
    return out


def validate(topo):
    """(errors, warnings) of the IPv6 settings in a requested topology."""
    errors, warnings = [], []
    t = topo or {}
    w = t.get("wan") or {}
    if "ipv6_pd_hint" in w:
        try:
            h = int(w["ipv6_pd_hint"])
        except (TypeError, ValueError):
            h = -1
        if h not in HINTS:
            errors.append("WAN: the IPv6 prefix size to ask for must be /60, /56 or none.")
    hint = hint_of(t)
    seen = {}
    for nid, role, e in _entries(t):
        v6 = e.get("ipv6")
        if v6 is None:
            continue
        name = e.get("name") or ("LAN" if role == "lan" else str(nid).upper())
        if not isinstance(v6, dict) or v6.get("mode") not in MODES:
            errors.append("%s: IPv6 must be Delegated + ULA, ULA only or Off." % name)
            continue
        if v6["mode"] == "off":
            continue
        raw = v6.get("subnet_id", 0 if role == "lan" else None)
        try:
            sid = parse_sid(raw)
        except ValueError:
            errors.append("%s: IPv6 subnet ID %r is not hex (0-ffff)." % (name, raw))
            continue
        if role != "lan" and sid == 0:
            errors.append("%s: IPv6 subnet ID 0 is reserved for the LAN (it is the one that gets a /64-only "
                          "delegation)." % name)
        if v6["mode"] == "pd" and sid >= sid_limit(hint):
            errors.append("%s: IPv6 subnet ID %x does not fit a /%d delegation (0-%x); pick a smaller ID or ask "
                          "for a larger prefix." % (name, sid, hint or 48, sid_limit(hint) - 1))
        if sid in seen:
            errors.append("%s and %s use the same IPv6 subnet ID %x." % (seen[sid], name, sid))
        seen[sid] = name
    return errors, warnings


# ---------------------------------------------------------------- ULA

def _netplan_addrs(root):
    """dev -> [address strings] from every netplan file (later files win)."""
    out = {}
    try:
        names = sorted(n for n in os.listdir(_p(root, NETPLAN_DIR)) if n.endswith(".yaml"))
    except OSError:
        names = []
    for n in names:
        try:
            import yaml
            doc = yaml.safe_load(_read(_p(root, NETPLAN_DIR + "/" + n)) or "") or {}
        except Exception:
            continue
        net = doc.get("network") if isinstance(doc, dict) else None
        if not isinstance(net, dict):
            continue
        for sec in ("ethernets", "vlans", "bridges", "bonds"):
            for dev, cfg in (net.get(sec) or {}).items():
                if isinstance(cfg, dict) and isinstance(cfg.get("addresses"), list):
                    out[dev] = [str(a) for a in cfg["addresses"]]
    return out


def _ula_of(addrs):
    for a in addrs or []:
        try:
            i = ipaddress.ip_interface(str(a).split()[0])
        except ValueError:
            continue
        if i.version == 6 and i.ip in ipaddress.ip_network("fc00::/7"):
            return i
    return None


def lan_ula(root, topo, live_addrs=None):
    """The LAN's ULA (ip_interface, e.g. fd00:10::1/64): netplan, else the
    live interface, else the install profile's prefix ::1."""
    dev = ((topo or {}).get("lan") or {}).get("device") or ""
    i = _ula_of(_netplan_addrs(root).get(dev))
    if i is None and live_addrs is not None:
        i = _ula_of(live_addrs.get(dev))
    if i is None:
        pf = str((_read_json(_p(root, PROFILE)) or {}).get("ula_prefix") or "")
        try:
            n = ipaddress.ip_network(pf, strict=False)
            if n.version == 6 and n.prefixlen <= 64:
                i = ipaddress.ip_interface("%s/64" % (n.network_address + 1))
        except ValueError:
            pass
    return i


def ula_net(eff_entry, lan_if):
    """The /64 ULA of a network: the LAN keeps its own, an OPT/VLAN gets
    <the LAN's /48>:<subnet ID>::/64."""
    if lan_if is None:
        return None
    if eff_entry["role"] == "lan":
        return lan_if.network if lan_if.network.prefixlen == 64 else ipaddress.ip_network("%s/64" % lan_if.ip, strict=False)
    base = ipaddress.ip_network("%s/48" % lan_if.ip, strict=False)
    return ipaddress.ip_network((int(base.network_address) + (eff_entry["sid"] << 64), 64))


# ---------------------------------------------------------------- outside TuxWall

def helper_retired(root=""):
    """The take-over wizard disabled the sync-ipv6-pd helper (its files stay
    on disk) and nothing enabled its units again."""
    st = _read_json(_p(root, TAKEOVER_STATE))
    if not isinstance(st, dict) or st.get("status") not in ("pending", "done"):
        return False
    try:
        for d in os.listdir(_p(root, "/etc/systemd/system")):
            if d.endswith(".wants") and os.path.isdir(_p(root, "/etc/systemd/system/" + d)) and any(n.startswith("sync-ipv6-pd.")
                                            for n in os.listdir(_p(root, "/etc/systemd/system/" + d))):
                return False
    except OSError:
        pass
    return True


def foreign(root="", procs=None):
    """Reasons this router's IPv6 delegation is managed outside TuxWall
    ([] = TuxWall may manage it)."""
    reasons = []
    retired = helper_retired(root)
    for f in FOREIGN_FILES:
        if os.path.exists(_p(root, f)) and not retired:
            reasons.append("%s exists (a hand-made prefix-delegation helper)" % f)
    base = _p(root, NETWORKD_DIR)
    files = []
    try:
        for n in sorted(os.listdir(base)):
            fp = os.path.join(base, n)
            if os.path.isdir(fp) and n.endswith(".d"):
                files += [(n + "/" + m, os.path.join(fp, m)) for m in sorted(os.listdir(fp)) if m.endswith(".conf")]
            elif n.endswith(".network"):
                files.append((n, fp))
    except OSError:
        pass
    for rel, fp in files:
        if "tuxwall" in os.path.basename(rel):
            continue
        t = _strip_comments(_read(fp) or "")
        if _PD_KEYS.search(t):
            reasons.append("%s/%s sets up prefix delegation" % (NETWORKD_DIR, rel))
            continue
        for a in _ADDR_KEY.findall(t):
            if is_global6(a):
                reasons.append("%s/%s has a static global IPv6 address" % (NETWORKD_DIR, rel))
                break
    for dev, addrs in sorted(_netplan_addrs(root).items()):
        if any(is_global6(str(a).split()[0]) for a in addrs):
            reasons.append("netplan gives %s a static global IPv6 address" % dev)
    if procs is None and not root:
        procs = []
        try:
            for pid in os.listdir("/proc"):
                if pid.isdigit():
                    c = (_read("/proc/%s/comm" % pid) or "").strip()
                    if c:
                        procs.append(c)
        except OSError:
            pass
    for c in sorted(set(procs or []) & set(FOREIGN_PROCS)):
        reasons.append("%s is running (another DHCPv6 client)" % c)
    return reasons


# ---------------------------------------------------------------- render

def render_wan_dropin(hint):
    lines = [MARK + "): ask the ISP for an IPv6 prefix (DHCPv6-PD).",
             "# Managed on the Interfaces page; removed when no network uses a delegated prefix.",
             "[Network]", "IPv6AcceptRA=yes", "", "[IPv6AcceptRA]", "DHCPv6Client=always", "",
             "[DHCPv6]", "UseDelegatedPrefix=yes", "WithoutRA=solicit"]
    if hint:
        lines.append("PrefixDelegationHint=::/%d" % hint)
    return "\n".join(lines) + "\n"


def render_net_dropin(mode, sid, wan_dev, address=None):
    """pd: a /64 of the delegation (subnet ID sid, router <prefix>::1);
    address: the ULA to add (an OPT/VLAN; the LAN's ULA is in netplan)."""
    lines = [MARK + "): %s, subnet ID %x." % (MODE_LABEL[mode], sid),
             "# radvd announces the prefixes (IPv6SendRA=no). Managed on the Interfaces page.",
             "[Network]", "IPv6SendRA=no"]
    if address is not None:
        lines.append("Address=%s" % address)
    if mode == "pd":
        lines += ["DHCPPrefixDelegation=yes", "", "[DHCPPrefixDelegation]", "UplinkInterface=%s" % wan_dev,
                  "SubnetId=0x%x" % sid, "Assign=yes", "Token=static:::1", "ManageTemporaryAddress=no",
                  "Announce=no"]
    return "\n".join(lines) + "\n"


_BLOCK = re.compile(r"^interface\s+(\S+)\s*\{.*?^\};[ \t]*\n?", re.M | re.S)


def _sub_blocks(body, head_rx):
    """Spans (start, end) of 'head { ... };' sub-blocks (one nesting level)."""
    out = []
    for m in re.finditer(head_rx, body, re.M):
        i = body.find("{", m.end() - 1)
        if i < 0:
            continue
        depth, j = 0, i
        while j < len(body):
            if body[j] == "{":
                depth += 1
            elif body[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        k = body.find(";", j)
        if k < 0:
            continue
        end = k + 1
        if end < len(body) and body[end] == "\n":
            end += 1
        start = body.rfind("\n", 0, m.start()) + 1
        out.append((start, end))
    return out


def radvd_block(dev, mode, ula, rdnss):
    """A whole radvd interface block for a network TuxWall sets up."""
    s = "interface %s {\n    AdvSendAdvert on;\n    MinRtrAdvInterval 30;\n    MaxRtrAdvInterval 100;\n" % dev
    if ula is not None:
        s += "    prefix %s {\n        AdvOnLink on;\n        AdvAutonomous on;\n    };\n" % ula
    if mode == "pd":
        s += _auto_text(ula)
    if rdnss:
        s += "    RDNSS %s { };\n" % rdnss
    return s + "};\n"


def _auto_text(ula, ignore=None):
    ign = list(ignore or ([str(ula)] if ula is not None else []))
    s = ("    prefix ::/64 {\n        AdvOnLink on;\n        AdvAutonomous on;\n"
         "        AdvValidLifetime %d;\n        AdvPreferredLifetime %d;\n    };\n" % (RA_VALID, RA_PREFERRED))
    if ign:
        s += "    autoignoreprefixes {\n" + "".join("        %s;\n" % p for p in ign) + "    };\n"
    return s


def radvd_edit(text, dev, mode, ula, rdnss):
    """radvd config text with dev's block set to mode: off removes the
    block; ula/pd keep the block's own settings, make sure the ULA /64 is
    announced as its own fixed prefix and add (pd) or remove (ula) the
    'prefix ::/64' + autoignoreprefixes pair. Other blocks stay byte-identical."""
    text = text or ""
    m = next((x for x in _BLOCK.finditer(text) if x.group(1) == dev), None)
    if mode == "off":
        return text[:m.start()] + text[m.end():] if m else text
    if not m:
        return text.rstrip("\n") + ("\n\n" if text.strip() else "") + radvd_block(dev, mode, ula, rdnss)
    blk = m.group(0)
    close = blk.rstrip().rfind("};")
    head, body, tail = blk[:blk.index("{") + 1], blk[blk.index("{") + 1:close], blk[close:]
    for a, b in reversed(sorted(_sub_blocks(body, r"^\s*prefix\s+::/64\s*\{?") +
                                _sub_blocks(body, r"^\s*autoignoreprefixes\s*\{?"))):
        body = body[:a] + body[b:]
    explicit_pfx = re.findall(r"^\s*prefix\s+([0-9a-fA-F:]+/\d+)", body, re.M)
    have = set()
    for p in explicit_pfx:
        try:
            have.add(ipaddress.ip_network(p, strict=False))
        except ValueError:
            pass
    add = ""
    if ula is not None and ula not in have:
        add += "    prefix %s {\n        AdvOnLink on;\n        AdvAutonomous on;\n    };\n" % ula
        explicit_pfx.append(str(ula))
    if mode == "pd":
        add += _auto_text(ula, [p for p in explicit_pfx if p != "::/64"])
    if rdnss and not re.search(r"^\s*RDNSS\s", body, re.M | re.I):
        add += "    RDNSS %s { };\n" % rdnss
    if add:
        rd = re.search(r"^[ \t]*(RDNSS|DNSSL|route|clients|abro)\b", body, re.M | re.I)
        at = rd.start() if rd else len(body.rstrip(" \t"))
        if not rd and not body[:at].endswith("\n"):
            add = "\n" + add
        body = body[:at] + add + body[at:]
    return text[:m.start()] + head + body + tail + text[m.end():]


# ---------------------------------------------------------------- live readings

def _boottime():
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    except Exception:
        return time.monotonic()


def read_delegated(wan_dev):
    """[{"prefix", "length", "valid_s", "preferred_s"}] that networkd holds
    for the WAN (networkctl JSON); [] when none or unknown."""
    if not wan_dev:
        return []
    rc, out = _run(["networkctl", "status", "--json=short", "--no-pager", wan_dev])
    try:
        d = json.loads(out) if rc == 0 else {}
    except ValueError:
        d = {}
    res, now = [], _boottime()
    for p in ((d.get("DHCPv6Client") or {}).get("Prefixes") or []):
        try:
            a = ipaddress.IPv6Address(bytes(p["Prefix"]))
            n = ipaddress.ip_network("%s/%d" % (a, int(p["PrefixLength"])), strict=False)
        except (KeyError, TypeError, ValueError):
            continue
        res.append({"prefix": str(n), "length": n.prefixlen,
                    "valid_s": max(0, int(p.get("ValidLifetimeUSec", 0) / 1e6 - now)),
                    "preferred_s": max(0, int(p.get("PreferredLifetimeUSec", 0) / 1e6 - now))})
    return res


def read_addrs():
    out = {}
    rc, txt = _run(["ip", "-j", "-6", "addr", "show"])
    try:
        for i in json.loads(txt) if rc == 0 else []:
            out[i.get("ifname")] = ["%s/%s" % (a["local"], a["prefixlen"]) for a in i.get("addr_info") or []
                                    if a.get("local") and a.get("scope") == "global"]
    except (ValueError, KeyError, TypeError):
        pass
    return out


# ---------------------------------------------------------------- status

def status(topo, root="", live=None):
    """The IPv6 delegation as the dashboard shows it (no side effects)."""
    t = topo or {}
    live = live if live is not None else {}
    wan = (t.get("wan") or {}).get("device") or ""
    reasons = foreign(root, live.get("procs"))
    addrs = live["addrs"] if "addrs" in live else (read_addrs() if not root else {})
    eff = effective(t, root)
    deleg = live["delegated"] if "delegated" in live else (read_delegated(wan) if not root else [])
    hint = hint_of(t)
    lan_if = lan_ula(root, t, addrs)
    pds = [i for i in eff if eff[i]["mode"] == "pd"]
    managed = "outside" if reasons else ("tuxwall" if pds else "off")
    nets, notices = {}, []
    nets_d = [ipaddress.ip_network(d["prefix"]) for d in deleg if d.get("prefix")]
    for nid, e in eff.items():
        dev = e["device"]
        g = []
        for a in addrs.get(dev) or []:
            if is_global6(a):
                s = str(ipaddress.ip_interface(a).network)
                if s not in g:
                    g.append(s)
        un = ula_net(e, lan_if) if e["mode"] != "off" else None
        x = {"device": dev, "name": e["name"], "mode": "manual" if reasons else e["mode"],
             "subnet_id": fmt_sid(e["sid"]), "ula": str(un) if un else "", "prefixes": g,
             "expected": "", "state": ""}
        if reasons:
            x["state"] = "manual" if g else "none"
        elif e["mode"] == "pd":
            exp = ""
            for n in nets_d:
                if n.prefixlen <= 64 and e["sid"] < (1 << (64 - n.prefixlen)):
                    exp = str(ipaddress.ip_network((int(n.network_address) + (e["sid"] << 64), 64)))
                    break
            x["expected"] = exp
            if not nets_d:
                x["state"] = "no-prefix"
            elif not exp:
                x["state"] = "no-room"
            else:
                x["state"] = "ok" if exp in g else "waiting"
        else:
            x["state"] = e["mode"]
        nets[nid] = x
    if reasons:
        notices.append("IPv6 prefix delegation is managed outside TuxWall on this router (%s). TuxWall only "
                       "shows it." % "; ".join(reasons[:2]))
    elif pds:
        if not nets_d:
            notices.append("The ISP has not delegated an IPv6 prefix (yet): every network uses its ULA addresses "
                           "only, and IPv4 for the internet.")
        else:
            if min(n.prefixlen for n in nets_d) >= 64:
                notices.append("The ISP delegated only a /64: only the network with subnet ID 0 (the LAN) gets "
                               "global IPv6.")
            short = [nets[i]["name"] for i in pds if nets[i]["state"] == "no-room"]
            if short:
                notices.append("No room in the delegated prefix for %s: %s ULA-only." % (
                    ", ".join(short), "it stays" if len(short) == 1 else "they stay"))
    return {"ok": True, "at": int(time.time()), "managed": managed, "reasons": reasons, "wan": wan,
            "hint": hint, "requested": os.path.exists(_p(root, dropin_path(wan))) if wan else False,
            "delegated": deleg, "nets": nets, "notices": notices}


def render_unbound(topo, st, root=""):
    """Text of TuxWall's Unbound include, or None when it has nothing to
    allow. Delegated prefixes + the ULAs of OPT/VLAN networks TuxWall set up."""
    if st.get("managed") == "outside":
        return None
    eff = effective(topo, root)
    lan_if = lan_ula(root, topo)
    nets = []
    if any(e["mode"] == "pd" for e in eff.values()):
        for d in st.get("delegated") or []:
            if d.get("prefix") and d["prefix"] not in nets:
                nets.append(d["prefix"])
        # a /64 still on a delegated network stays allowed while its address lives, also in the gap
        # between two leases (WAN reconfigure, ISP renumbering) when networkd reports no delegation
        cover = [ipaddress.ip_network(n) for n in nets]
        for nid, e in eff.items():
            if e["mode"] != "pd":
                continue
            for g in ((st.get("nets") or {}).get(nid) or {}).get("prefixes") or []:
                try:
                    gn = ipaddress.ip_network(g)
                except ValueError:
                    continue
                if not any(gn.subnet_of(c) for c in cover if c.version == 6):
                    nets.append(str(gn))
                    cover.append(gn)
    for nid, e in eff.items():
        if e["role"] != "lan" and e["explicit"] and e["mode"] in ("pd", "ula"):
            u = ula_net(e, lan_if)
            if u is not None and str(u) not in nets:
                nets.append(str(u))
    if not nets:
        return None
    return ("# Written by TuxWall (tuxwall-ipv6-pd): who may use the resolver over IPv6 - the delegated\n"
            "# prefix(es) and the ULAs of the extra networks. Rewritten when the delegation changes.\n"
            "server:\n" + "".join("    access-control: %s allow\n" % n for n in nets))


# ---------------------------------------------------------------- helper (timer / hook)

def _write_atomic(path, text, mode=0o644):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tuxwall-ipv6.", dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def reload_unbound(runner=None):
    """Reload Unbound and return once it runs with the new config:
    unbound-control reload (synchronous) when remote control works, else
    systemctl reload-or-restart. -> (rc, output)."""
    runner = runner or _run
    # reload_keep_cache first (3.6.4): an access-list change does not need an empty cache, and a
    # reload right after the main line dropped (its prefix went with it) emptied the cache just as
    # the house moved to a slow backup line - names stopped resolving while ping still worked
    for verb in ("reload_keep_cache", "reload"):
        rc, out = runner(["unbound-control", verb])
        if rc == 0:
            return rc, out
    return runner(["systemctl", "reload-or-restart", "unbound"])


def _inc_nets(text):
    out = []
    for m in re.finditer(r"^\s*access-control:\s*(\S+)\s+allow\s*$", text or "", re.M):
        try:
            out.append(ipaddress.ip_network(m.group(1), strict=False))
        except ValueError:
            pass
    return out


def hold_include(rec, st, cur, want, root=""):
    """True when the include should stay as it is: the delegation is gone for now (main line
    down, a lease gap, a failover) while a network still wants a delegated prefix, and the new
    text would only take entries away. The same prefix usually comes back, and then nothing
    has to be reloaded at all; a different one replaces the file as before."""
    if cur is None or st.get("delegated"):
        return False
    try:
        if not any(e["mode"] == "pd" for e in effective(rec, root).values()):
            return False
    except Exception:
        return False
    have = _inc_nets(cur)
    for n in _inc_nets(want):
        if not any(n.version == h.version and (n == h or n.subnet_of(h)) for h in have):
            return False
    return True


def load_record(root=""):
    d = _read_json(_p(root, RECORD))
    return d if isinstance(d, dict) else {}


def read_state(root="", max_age=STATE_MAX_AGE):
    d = _read_json(_p(root, STATE_FILE))
    if isinstance(d, dict) and time.time() - int(d.get("at") or 0) <= max_age:
        return d
    return None


def sync(root="", live=None, runner=None, write_state=True):
    """One helper run: record the state; on a TuxWall-managed router keep
    the Unbound include in step (unbound-checkconf, reload; old file back
    on failure). Returns (state, message)."""
    runner = runner or _run
    rec = load_record(root)
    st = status(rec, root, live)
    msg = "no change"
    if st["managed"] != "outside":
        path = _p(root, UNBOUND_INC)
        cur = _read(path)
        want = render_unbound(rec, st, root)
        if want != cur and hold_include(rec, st, cur, want, root):
            msg = "no delegated prefix right now: resolver access list kept until one arrives"
        elif want != cur and (want is not None or cur is not None):
            if want is None:
                os.unlink(path)
            else:
                _write_atomic(path, want)
            rc, out = runner(["unbound-checkconf", _p(root, UNBOUND_MAIN)])
            if rc not in (0, None):
                if cur is None:
                    os.unlink(path)
                else:
                    _write_atomic(path, cur)
                msg = "unbound-checkconf rejected the new include; kept the previous one: %s" % (out or "").strip()[-200:]
                st["error"] = msg
            else:
                reload_unbound(runner)
                msg = "unbound include updated (%s)" % (", ".join(d["prefix"] for d in st["delegated"]) or "no delegated prefix")
    if write_state:
        try:
            _write_atomic(_p(root, STATE_FILE), json.dumps(st, indent=1) + "\n")
        except OSError:
            pass
    return st, msg
