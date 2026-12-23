#!/usr/bin/env python3
"""IPv6 prefix delegation (DHCPv6-PD, 3.5.3): render, validation, the
"managed outside TuxWall" no-op, radvd, the Unbound include, the helper,
apply/rollback in a sandbox, installer/postinst.

Every test runs on a private sandbox tree (the interface-assignment sample
boxes of tools/interface_assign_check.py) with the networkctl / ip readings
injected (live=...). Documentation prefixes only (2001:db8::/32). Nothing
touches the live configuration; radvd --configtest runs on temp files when
radvd is installed.

  python3 tools/ipv6_pd_check.py
"""
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "www", "includes"))
import interface_assign_check as C  # noqa: E402
import ipv6_pd as V  # noqa: E402

T, P, A = C.T, C.P, C.A
FAILS = []
COUNT = [0]
PFX60 = "2001:db8:0:10::/60"


def check(cond, msg):
    COUNT[0] += 1
    if not cond:
        FAILS.append(msg)
        print("FAIL", msg)


def live(prefix=PFX60, addrs=None):
    return {"delegated": [{"prefix": prefix, "length": int(prefix.split("/")[1]), "valid_s": 300, "preferred_s": 240}]
            if prefix else [], "addrs": addrs or {}, "procs": []}


def box(kind="vlan", migrated=True):
    b = C.Box(kind)
    T.SYS_NET = b.root + "/sys/class/net"
    if migrated:   # radvd reads /etc/tuxwall/radvd.conf (the API can write it)
        os.makedirs(b.root + "/etc/systemd/system/radvd.service.d", exist_ok=True)
        open(b.root + T.RADVD_DROPIN, "w").write("[Service]\n")
        shutil.copy(b.root + "/etc/radvd.conf", b.root + T.RADVD_CONF)
    return b


def plan(b, body, lv=None, validate=False):
    return P.plan(body, ctx=P.Ctx(root=b.root, validate=validate, ipv6_live=lv if lv is not None else live()))


def build(b, body, lv=None):
    return P.build(body, "", P.Ctx(root=b.root, validate=False, ipv6_live=lv if lv is not None else live()))


def pd_topo(b, lan="pd", opt="pd", lan_sid="0", opt_sid="1", hint=None):
    t = C.topo(b)
    t["lan"]["ipv6"] = {"mode": lan, "subnet_id": lan_sid}
    for o in t["opt"]:
        o["ipv6"] = {"mode": opt, "subnet_id": opt_sid}
    if hint is not None:
        t["wan"]["ipv6_pd_hint"] = hint
    return t


def write(b, path, text):
    os.makedirs(os.path.dirname(b.root + path), exist_ok=True)
    with open(b.root + path, "w") as f:
        f.write(text)


def apply_ok(b, body, lv=None):
    r = plan(b, body, lv)
    run = C.Runner()
    code, out = A.apply(dict(body, plan_hash=r.get("plan_hash")), root=b.root, runner=run,
                        schedule=lambda *a: None, ipv6_live=lv if lv is not None else live())
    return r, code, out, run


# ---------------------------------------------------------------- render

def t_render():
    w = V.render_wan_dropin(60)
    check("PrefixDelegationHint=::/60" in w and "UseDelegatedPrefix=yes" in w and "WithoutRA=solicit" in w
          and "DHCPPrefixDelegation" not in w, "wan /60: %s" % w)
    check("PrefixDelegationHint=::/56" in V.render_wan_dropin(56), "wan /56")
    check("PrefixDelegationHint" not in V.render_wan_dropin(0) and "UseDelegatedPrefix=yes" in V.render_wan_dropin(0),
          "wan without a hint")
    n = V.render_net_dropin("pd", 0x1a, "eth0", "fd00:10:0:1a::1/64")
    for want in ("DHCPPrefixDelegation=yes", "UplinkInterface=eth0", "SubnetId=0x1a", "Token=static:::1",
                 "Assign=yes", "Announce=no", "IPv6SendRA=no", "Address=fd00:10:0:1a::1/64"):
        check(want in n, "net drop-in lacks %s" % want)
    u = V.render_net_dropin("ula", 2, "eth0", "fd00:10:0:2::1/64")
    check("DHCPPrefixDelegation" not in u and "Address=fd00:10:0:2::1/64" in u, "ula drop-in: %s" % u)
    check(V.dropin_path("eth1.20") == "/etc/systemd/network/10-netplan-eth1.20.network.d/60-tuxwall-ipv6.conf",
          "drop-in path")
    for v, n_ in (("0", 0), ("1a", 26), ("0x1A", 26), (3, 3), ("ffff", 65535)):
        check(V.parse_sid(v) == n_, "parse_sid %r" % v)
    for v in ("", "g1", "10000", "-1", True, None, "1.5"):
        try:
            V.parse_sid(v)
            check(False, "parse_sid accepted %r" % v)
        except ValueError:
            pass
    check(V.sid_limit(60) == 16 and V.sid_limit(56) == 256 and V.sid_limit(0) == 65536, "sid limits")


# ---------------------------------------------------------------- plan

def t_plan_pd():
    b = box("vlan")
    t = pd_topo(b)
    r = plan(b, {"topology": t})
    check(r["ok"], "plan pd: %s" % r.get("error"))
    files = {f["path"]: f for f in r["files"]}
    wan, lan, vl = V.dropin_path("eth0"), V.dropin_path("eth1"), V.dropin_path("eth1.20")
    check(wan in files and lan in files and vl in files and V.UNBOUND_INC in files, "plan pd files %s" % list(files))
    order = [f["path"] for f in r["files"]]
    check(order.index(wan) < order.index(T.RADVD_CONF) < order.index(V.UNBOUND_INC), "apply order %s" % order)
    res = build(b, {"topology": t})
    check("SubnetId=0x0" in res.files[lan]["new"] and "\nAddress=" not in res.files[lan]["new"],
          "LAN keeps its netplan ULA, subnet 0")
    check("SubnetId=0x1" in res.files[vl]["new"] and "Address=fd00:10:0:1::1/64" in res.files[vl]["new"],
          "VLAN: subnet 1 + its ULA from the LAN's /48")
    check("PrefixDelegationHint=::/60" in res.files[wan]["new"], "default hint /60")
    rd = res.files[T.RADVD_CONF]["new"]
    blk = re.search(r"^interface eth1 \{.*?^\};", rd, re.M | re.S).group(0)
    check(blk.count("prefix fd00:10::/64") == 1 and "prefix ::/64" in blk and
          re.search(r"autoignoreprefixes \{\s*fd00:10::/64;\s*\};", blk), "LAN radvd: ULA once + ::/64 + ignore %s" % blk)
    check("RDNSS fd00:10::1" in blk, "LAN radvd: RDNSS = the LAN ULA")
    vb = re.search(r"^interface eth1\.20 \{.*?^\};", rd, re.M | re.S).group(0)
    check("prefix fd00:10:0:1::/64" in vb and "RDNSS fd00:10::1" in vb and "fd00:10:0:1::/64;" in vb,
          "VLAN radvd block %s" % vb)
    ub = res.files[V.UNBOUND_INC]["new"]
    check("access-control: %s allow" % PFX60 in ub and "access-control: fd00:10:0:1::/64 allow" in ub,
          "unbound include %s" % ub)
    rec = json.loads(res.files[T.CONF]["new"])
    check(rec["lan"]["ipv6"] == {"mode": "pd", "subnet_id": "0"} and rec["opt"][0]["ipv6"]["subnet_id"] == "1"
          and rec["opt"][0]["ra"] is True, "record %s" % rec["opt"][0])
    acts = [" ".join(a["cmd"]) for a in P.actions(res)]
    check(acts[:3] == ["networkctl reload", "systemctl enable --now tuxwall-ipv6-pd.timer",
                       "systemctl restart kea-dhcp4-server"] or ("networkctl reload" in acts and acts.index("networkctl reload") <
                                                                  acts.index("systemctl restart radvd")),
          "actions %s" % acts)
    check(any("restarts its DHCP clients" in w for w in r["warnings"]), "WAN restart warning")
    # /56 hint, sid 0x1f fits
    t = pd_topo(b, opt_sid="1f", hint=56)
    res = build(b, {"topology": t})
    check(res.validation["ok"] and "PrefixDelegationHint=::/56" in res.files[wan]["new"]
          and "SubnetId=0x1f" in res.files[vl]["new"], "hint /56 + sid 1f")
    # no hint
    res = build(b, {"topology": pd_topo(b, hint=0)})
    check("PrefixDelegationHint" not in res.files[wan]["new"], "no hint")
    # radvd --configtest on the rendered file (when radvd is installed)
    if shutil.which("radvd"):
        rr = plan(b, {"topology": pd_topo(b)}, validate=True)
        v = [x for x in rr.get("validators") or [] if x["tool"] == "radvd --configtest"]
        check(v and (v[0]["ok"] or "not present" in v[0]["output"] or "interface" in v[0]["output"]),
              "radvd --configtest %s" % v)
    b.close()


def t_validation():
    b = box("vlan")
    cases = [
        (pd_topo(b, opt_sid="10"), "does not fit a /60"),          # 0x10 >= 16
        (pd_topo(b, opt_sid="100", hint=56), "does not fit a /56"),
        (pd_topo(b, opt_sid="zz"), "is not hex"),
        (pd_topo(b, opt_sid="0"), "reserved for the LAN"),
        (pd_topo(b, lan_sid="1", opt_sid="1"), "same IPv6 subnet ID"),
        (pd_topo(b, hint=48), "must be /60, /56 or none"),
    ]
    bad = pd_topo(b)
    bad["lan"]["ipv6"] = {"mode": "global"}
    cases.append((bad, "must be Delegated + ULA"))
    for t, want in cases:
        r = plan(b, {"topology": t})
        check(not r["ok"] and any(want in e for e in r.get("errors") or []), "validation %r: %s" % (want, r.get("errors")))
    # 0x10 is fine for ULA only (a /48 holds it) and with a /56
    r = plan(b, {"topology": pd_topo(b, opt="ula", opt_sid="10")})
    check(r["ok"], "ula sid 10: %s" % r.get("error"))
    r = plan(b, {"topology": pd_topo(b, opt_sid="10", hint=56)})
    check(r["ok"], "/56 sid 10: %s" % r.get("error"))
    b.close()


def t_noop_and_legacy():
    """Upgrade: a record without "ipv6" plans no change; the echo the UI sends
    (ipv6 filled from the status) plans no change either."""
    for kind in ("2nic", "3nic", "vlan"):
        b = box(kind)
        h0 = b.digest()
        st = V.status(json.loads(b.read(T.CONF)), b.root, live())
        t = C.topo(b)
        for nid, e in [("lan", t["lan"])] + [(o["id"], o) for o in t["opt"]]:
            x = st["nets"][nid]
            e["ipv6"] = {"mode": x["mode"], "subnet_id": x["subnet_id"]}
        t["wan"]["ipv6_pd_hint"] = st["hint"]
        r = plan(b, {"topology": t})
        check(r["ok"] and r["summary"] == "No changes", "%s: UI echo plans changes %s" % (kind, r.get("changes")))
        r = plan(b, {"topology": C.topo(b)})
        check(r["ok"] and r["summary"] == "No changes", "%s: legacy echo plans changes" % kind)
        # an unrelated change touches no IPv6 file
        t2 = C.topo(b)
        t2["lan"]["address"] = "10.10.2.1/24"
        r = plan(b, {"topology": t2})
        check(r["ok"] and not [f for f in r["files"] if "systemd/network" in f["path"] or f["path"] == V.UNBOUND_INC],
              "%s: readdress touches IPv6 files" % kind)
        check(b.digest() == h0, "%s: plan wrote something" % kind)
        b.close()
    # a new network takes the ID a legacy one only implied: the legacy one keeps its files
    b = box("3nic")
    t = C.topo(b)
    t["opt"].append({"name": "Guest", "device": "eth3", "address": "10.10.30.1/24", "dhcp": False,
                     "ipv6": {"mode": "ula", "subnet_id": "1"}})
    res = build(b, {"topology": t})
    check(res.validation["ok"] and not res.errors and V.dropin_path("eth2") not in res.files
          and "Address=fd00:10:0:1::1/64" in res.files[V.dropin_path("eth3")]["new"], "legacy opt keeps its files %s"
          % list(res.files))
    b.close()
    # legacy LAN (ra on, no drop-in) reads as "ula"; with TuxWall's drop-in as "pd"
    b = box("2nic")
    rec = json.loads(b.read(T.CONF))
    check(V.effective(rec, b.root)["lan"]["mode"] == "ula", "legacy LAN = ula")
    write(b, V.dropin_path("eth1"), V.render_net_dropin("pd", 0, "eth0"))
    check(V.effective(rec, b.root)["lan"]["mode"] == "pd", "fresh-install LAN (drop-in) = pd")
    b.close()


def t_modes():
    b = box("vlan")
    r, code, out, run = apply_ok(b, {"topology": pd_topo(b)})
    check(code == 200, "apply pd %s %s" % (code, out.get("error")))
    A.confirm(out.get("id"))
    # pd -> ula on the VLAN: PD lines go, ULA drop-in stays; radvd loses ::/64 there
    res = build(b, {"topology": pd_topo(b, opt="ula")})
    vl = res.files.get(V.dropin_path("eth1.20"))
    check(vl and "DHCPPrefixDelegation" not in vl["new"] and "Address=fd00:10:0:1::1/64" in vl["new"], "vlan pd->ula drop-in")
    vb = re.search(r"^interface eth1\.20 \{.*?^\};", res.files[T.RADVD_CONF]["new"], re.M | re.S).group(0)
    check("prefix ::/64" not in vb and "autoignoreprefixes" not in vb and "prefix fd00:10:0:1::/64" in vb, "vlan radvd ula %s" % vb)
    check(V.dropin_path("eth0") not in res.files and V.dropin_path("eth1") not in res.files, "LAN/WAN untouched")
    # everything off/ula -> WAN drop-in removed, include keeps only the VLAN ULA
    res = build(b, {"topology": pd_topo(b, lan="ula", opt="off")})
    check(res.files[V.dropin_path("eth0")]["new"] is None and res.files[V.dropin_path("eth1")]["new"] is None
          and res.files[V.dropin_path("eth1.20")]["new"] is None, "all off: drop-ins removed")
    check("interface eth1.20" not in res.files[T.RADVD_CONF]["new"], "vlan off: radvd block removed")
    lb = re.search(r"^interface eth1 \{.*?^\};", res.files[T.RADVD_CONF]["new"], re.M | re.S).group(0)
    check("prefix ::/64" not in lb and lb.count("fd00:10::/64") == 1, "LAN back to ULA only %s" % lb)
    check(res.files[V.UNBOUND_INC]["new"] is None, "include removed when nothing to allow")
    # hint change only rewrites the WAN drop-in (+ pd nets: UplinkInterface unchanged -> same bytes)
    res = build(b, {"topology": pd_topo(b, hint=56)})
    check(set(p for p in res.files if "systemd/network" in p) == {V.dropin_path("eth0")}, "hint change files %s" % list(res.files))
    b.close()
    # WAN moves: the WAN drop-in follows, UplinkInterface follows
    b = box("3nic")
    apply_ok(b, {"topology": pd_topo(b, opt="ula")})
    A.confirm(A.pending()[0]["id"]) if A.pending() else None
    t = pd_topo(b, opt="ula")
    t["wan"]["device"] = "eth3"
    res = build(b, {"topology": t})
    check(res.files[V.dropin_path("eth0")]["new"] is None and "IPv6AcceptRA=yes" in res.files[V.dropin_path("eth3")]["new"]
          and "UplinkInterface=eth3" in res.files[V.dropin_path("eth1")]["new"], "WAN move: %s" % list(res.files))
    b.close()


def t_status():
    b = box("vlan")
    rec = pd_topo(b)
    write(b, T.CONF, json.dumps(rec))
    for p, txt in ((V.dropin_path("eth0"), V.render_wan_dropin(60)),):
        write(b, p, txt)
    # /60 delegated, both /64s present
    a = {"eth1": ["2001:db8:0:10::1/64", "fd00:10::1/64"], "eth1.20": ["2001:db8:0:11::1/64"]}
    st = V.status(rec, b.root, live(PFX60, a))
    check(st["managed"] == "tuxwall" and st["nets"]["lan"]["state"] == "ok" and st["nets"]["opt1"]["state"] == "ok"
          and st["nets"]["opt1"]["expected"] == "2001:db8:0:11::/64" and not st["notices"], "status /60 %s" % st)
    # /64 only: LAN gets it, the VLAN stays ULA-only + notice (not an error)
    st = V.status(rec, b.root, live("2001:db8:0:20::/64", {"eth1": ["2001:db8:0:20::1/64"]}))
    check(st["nets"]["lan"]["state"] == "ok" and st["nets"]["opt1"]["state"] == "no-room"
          and any("only a /64" in n for n in st["notices"]) and any("No room" in n for n in st["notices"]),
          "status /64 %s" % st["notices"])
    # no PD: ULA only + notice
    st = V.status(rec, b.root, live(None))
    check(st["nets"]["lan"]["state"] == "no-prefix" and any("not delegated" in n for n in st["notices"]), "status no PD")
    ub = V.render_unbound(rec, st, b.root)
    check(ub and PFX60 not in ub and "fd00:10:0:1::/64" in ub, "include without PD keeps the VLAN ULA")
    # waiting: delegated but networkd has not put the /64 on yet
    st = V.status(rec, b.root, live(PFX60, {}))
    check(st["nets"]["lan"]["state"] == "waiting", "status waiting")
    # legacy record: off
    st = V.status(C.topo(b), b.root, live(None))
    check(st["managed"] == "off" and not st["notices"], "legacy status off")
    b.close()


def t_foreign():
    """A hand-made setup like the routers that predate the feature: never a
    file, read-only state, every IPv6 change refused."""
    b = box("vlan")
    lanpfx = "2001:db8:aa:bb::"
    write(b, "/usr/local/sbin/sync-ipv6-pd.sh", "#!/bin/sh\n")
    write(b, "/etc/systemd/system/sync-ipv6-pd.timer", "[Timer]\nOnBootSec=90\n")
    write(b, "/etc/systemd/network/10-netplan-eth0.network.d/override.conf",
          "[Network]\nIPv6AcceptRA=yes\nDHCPPrefixDelegation=yes\n[DHCPv6]\nWithoutRA=solicit\n"
          "[DHCPPrefixDelegation]\nAnnounce=yes\nAssign=no\n")
    write(b, "/etc/systemd/network/10-netplan-eth1.network.d/override.conf",
          "[Network]\nAddress=%s1/64\nIPv6SendRA=no\n[Route]\nDestination=%s/64\nMetric=100\n" % (lanpfx, lanpfx))
    rs = V.foreign(b.root, [])
    check(len(rs) >= 4 and any("sync-ipv6-pd.sh" in r for r in rs) and any("static global" in r for r in rs),
          "foreign reasons %s" % rs)
    h0 = b.digest()
    lv = live("2001:db8:aa:bb::/64", {"eth1": [lanpfx + "1/64", "fd00:10::1/64"]})
    st = V.status(json.loads(b.read(T.CONF)), b.root, lv)
    check(st["managed"] == "outside" and st["nets"]["lan"]["mode"] == "manual"
          and st["nets"]["lan"]["prefixes"] == [lanpfx + "/64"] and "outside TuxWall" in st["notices"][0], "foreign status")
    # echo / unrelated change: no IPv6 file
    check(plan(b, {"topology": C.topo(b)}, lv)["summary"] == "No changes", "foreign echo")
    t = C.topo(b)
    t["opt"].append({"name": "Guest", "device": "eth2", "address": "10.10.30.1/24", "dhcp": True, "ra": False})
    r = plan(b, {"topology": t}, lv)
    check(r["ok"] and not [f for f in r["files"] if "systemd/network" in f["path"] or f["path"] == V.UNBOUND_INC]
          and "interface eth2" not in (r["diffs"].get(T.RADVD_CONF) or ""), "foreign: new net, no IPv6 files")
    # any IPv6 change is refused
    for tt, what in ((pd_topo(b), "lan pd"), (pd_topo(b, lan="ula", opt="ula", hint=60), "opt ula")):
        r = plan(b, {"topology": tt}, lv)
        check(not r["ok"] and any("managed outside TuxWall" in e for e in r.get("errors") or []), "foreign refuses %s: %s" % (what, r.get("errors")))
    t = C.topo(b)
    t["wan"]["ipv6_pd_hint"] = 56
    check(not plan(b, {"topology": t}, lv)["ok"], "foreign refuses a hint change")
    t = C.topo(b)
    t["opt"].append({"name": "G", "device": "eth2", "address": "10.10.30.1/24", "dhcp": False, "ra": True})
    check(not plan(b, {"topology": t}, lv)["ok"], "foreign refuses RA on a new net")
    # the helper only records
    run = C.Runner()
    st, msg = V.sync(b.root, lv, run)
    check(st["managed"] == "outside" and not run.calls and not os.path.exists(b.root + V.UNBOUND_INC)
          and os.path.exists(b.root + V.STATE_FILE), "foreign sync: %s %s" % (msg, run.calls))
    os.unlink(b.root + V.STATE_FILE)
    check(b.digest() == h0, "foreign: something changed under /etc")
    # another DHCPv6 client counts too
    b2 = box("2nic")
    check(any("dhcpcd" in r for r in V.foreign(b2.root, ["dhcpcd", "sshd"])) and not V.foreign(b2.root, ["sshd"]),
          "foreign: dhcpcd")
    b2.close()
    b.close()


def t_radvd_edit():
    inst = ("# Generated by the TuxWall installer\ninterface eth1\n{\n    AdvSendAdvert on;\n    prefix fd12:3456:789a::/64\n"
            "    {\n        AdvOnLink on;\n        AdvAutonomous on;\n        AdvRouterAddr on;\n    };\n"
            "    RDNSS fd12:3456:789a::1 { };\n    DNSSL home.arpa { };\n};\n\ninterface eth9 {\n    AdvSendAdvert on;\n};\n")
    ula = V.ipaddress.ip_network("fd12:3456:789a::/64")
    pd = V.radvd_edit(inst, "eth1", "pd", ula, "fd12:3456:789a::1")
    blk = re.search(r"^interface eth1\n\{.*?^\};", pd, re.M | re.S).group(0)
    check(blk.count("prefix fd12:3456:789a::/64") == 1 and blk.count("prefix ::/64") == 1 and blk.count("RDNSS") == 1
          and blk.index("prefix ::/64") < blk.index("RDNSS"), "installer block -> pd %s" % blk)
    check(pd.endswith("interface eth9 {\n    AdvSendAdvert on;\n};\n") and pd.startswith("# Generated"), "other blocks untouched")
    check(V.radvd_edit(pd, "eth1", "pd", ula, "fd12:3456:789a::1") == pd, "pd twice = same")
    back = V.radvd_edit(pd, "eth1", "ula", ula, "fd12:3456:789a::1")
    check(back == inst, "pd -> ula restores the installer block:\n%s" % back)
    check("interface eth1" not in V.radvd_edit(pd, "eth1", "off", None, ""), "off removes")
    # an old dashboard block (prefix ::/64 only) -> ula: explicit ULA, no ::/64
    old = "interface eth2 {\n    AdvSendAdvert on;\n    prefix ::/64 {\n        AdvOnLink on;\n        AdvAutonomous on;\n    };\n};\n"
    u = V.radvd_edit(old, "eth2", "ula", V.ipaddress.ip_network("fd12:3456:789a:2::/64"), "fd12:3456:789a::1")
    check("prefix ::/64" not in u and "prefix fd12:3456:789a:2::/64" in u and "RDNSS fd12:3456:789a::1" in u, "old block -> ula %s" % u)
    if shutil.which("radvd"):
        d = tempfile.mkdtemp(prefix="tw-v6-radvd-")
        try:
            for name, txt in (("pd", pd), ("u", u)):
                fp = os.path.join(d, name + ".conf")
                open(fp, "w").write(re.sub(r"^interface \S+", "interface lo", txt, count=1, flags=re.M)
                                    .replace("interface eth9", "interface lo9"))
                p = subprocess.run(["radvd", "--configtest", "-C", fp], capture_output=True, text=True)
                check(p.returncode == 0, "radvd --configtest %s: %s" % (name, p.stderr.strip()[-200:]))
        finally:
            shutil.rmtree(d, ignore_errors=True)


def t_unbound_helper():
    b = box("vlan")
    rec = pd_topo(b)
    write(b, T.CONF, json.dumps(rec))
    run = C.Runner()
    st, msg = V.sync(b.root, live(PFX60), run)
    inc = b.read(V.UNBOUND_INC)
    check("access-control: %s allow" % PFX60 in inc and run.calls == [
        "unbound-checkconf %s/etc/unbound/unbound.conf" % b.root, "unbound-control reload_keep_cache"],
          "sync writes, reload keeps the cache %s" % run.calls)
    s = json.loads(b.read(V.STATE_FILE))
    check(s["managed"] == "tuxwall" and s["delegated"][0]["prefix"] == PFX60 and V.read_state(b.root), "state file")
    run = C.Runner()
    V.sync(b.root, live(PFX60), run)
    check(not run.calls, "unchanged: no reload %s" % run.calls)
    # prefix change -> include follows
    run = C.Runner()
    V.sync(b.root, live("2001:db8:0:40::/60"), run)
    check("2001:db8:0:40::/60" in b.read(V.UNBOUND_INC) and PFX60 not in b.read(V.UNBOUND_INC)
          and "unbound-control reload_keep_cache" in run.calls, "prefix change")
    # a lease gap / the main line down / a failover (no delegation reported): the include is
    # kept as it is and nothing is reloaded (3.6.4; before, it shrank to the LAN /64 with a
    # reload that emptied the resolver cache, and grew back with a second one). The /60 it
    # keeps covers the /64 the LAN still has.
    before = b.read(V.UNBOUND_INC)
    run = C.Runner()
    st, msg = V.sync(b.root, live(None, {"eth1": ["2001:db8:0:40::1/64", "fd00:10::1/64"]}), run)
    check(b.read(V.UNBOUND_INC) == before and not run.calls and "kept" in msg,
          "delegation gone: include kept, no reload (%s, %s)" % (run.calls, msg))
    run = C.Runner()
    st, msg = V.sync(b.root, live(None), run)
    check(b.read(V.UNBOUND_INC) == before and not run.calls, "delegation and addresses gone: still kept (%s)" % run.calls)
    # the same prefix comes back: nothing to do at all
    run = C.Runner()
    V.sync(b.root, live("2001:db8:0:40::/60"), run)
    check(b.read(V.UNBOUND_INC) == before and not run.calls, "the same prefix returns: no reload (%s)" % run.calls)
    # unbound-control unavailable -> plain reload, then systemctl reload-or-restart
    run = C.Runner(fail_on="unbound-control")
    V.sync(b.root, live("2001:db8:0:60::/60"), run)
    check(run.calls[-3:] == ["unbound-control reload_keep_cache", "unbound-control reload",
                             "systemctl reload-or-restart unbound"], "reload fallback %s" % run.calls)
    check("2001:db8:0:60::/60" in b.read(V.UNBOUND_INC) and "2001:db8:0:40::/60" not in b.read(V.UNBOUND_INC),
          "a different prefix replaces the kept one")
    # checkconf fails -> previous file kept, no reload
    before = b.read(V.UNBOUND_INC)
    run = C.Runner(fail_on="unbound-checkconf")
    st, msg = V.sync(b.root, live("2001:db8:0:50::/60"), run)
    check(b.read(V.UNBOUND_INC) == before and "rejected" in msg and not any("unbound-control" in c for c in run.calls),
          "checkconf failure: %s" % msg)
    # no PD and no ULA nets -> include removed
    rec2 = C.topo(b)
    write(b, T.CONF, json.dumps(rec2))
    run = C.Runner()
    V.sync(b.root, live(None), run)
    check(not os.path.exists(b.root + V.UNBOUND_INC) and "unbound-control reload_keep_cache" in run.calls, "include removed")
    # stale state is not used
    s = json.loads(b.read(V.STATE_FILE))
    s["at"] = int(time.time()) - 3600
    write(b, V.STATE_FILE, json.dumps(s))
    check(V.read_state(b.root) is None, "stale state ignored")
    # real unbound-checkconf on the include, when installed
    if shutil.which("unbound-checkconf"):
        d = tempfile.mkdtemp(prefix="tw-v6-ub-")
        try:
            open(d + "/u.conf", "w").write('server:\n    chroot: ""\n    directory: "%s"\n    username: ""\n    pidfile: ""\n'
                                           'include: "%s/inc.conf"\n' % (d, d))
            open(d + "/inc.conf", "w").write(V.render_unbound(rec, V.status(rec, b.root, live(PFX60)), b.root))
            p = subprocess.run(["unbound-checkconf", d + "/u.conf"], capture_output=True, text=True)
            check(p.returncode == 0, "unbound-checkconf include: %s" % (p.stdout + p.stderr)[-200:])
        finally:
            shutil.rmtree(d, ignore_errors=True)
    b.close()


def t_apply_rollback():
    b = box("vlan")
    h0 = b.digest()
    body = {"topology": pd_topo(b)}
    r, code, out, run = apply_ok(b, body)
    check(code == 200 and os.path.exists(b.root + V.dropin_path("eth1")), "apply %s %s" % (code, out.get("error")))
    calls = run.calls
    check("networkctl reload" in calls and "systemctl enable --now tuxwall-ipv6-pd.timer" in calls
          and calls.index("networkctl reload") < calls.index("systemctl restart radvd")
          < calls.index("systemctl restart unbound"), "apply actions %s" % calls)
    check(not [c for c in calls if "reconfigure" in c or "netplan apply" in c], "no reconfigure / netplan apply %s" % calls)
    code, out2 = A.rollback(out["id"])
    check(code == 200 and b.digest() == h0, "rollback restores every file")
    check(not os.path.exists(b.root + V.dropin_path("eth0")) and not os.path.exists(b.root + V.UNBOUND_INC),
          "rollback removes the new drop-ins/include")
    # timeout rollback
    r, code, out, run = apply_ok(b, body)
    A.rollback(out["id"], "timeout")
    check(b.digest() == h0, "timeout rollback")
    b.close()


def t_installer_postinst():
    inst = open(os.path.join(REPO, "tuxwall-install.sh")).read()

    def bash(fn_names, call, env):
        src = ""
        for fn in fn_names:
            m = re.search(r"^%s\(\) \{.*?^\}\n" % re.escape(fn), inst, re.M | re.S)
            check(m, "installer has %s" % fn)
            src += m.group(0) if m else ""
        p = subprocess.run(["bash", "-c", src + call], capture_output=True, text=True, env=dict(os.environ, **env))
        return p.stdout
    check(bash(["ipv6_pd_wan_dropin"], "ipv6_pd_wan_dropin", {}) == V.render_wan_dropin(60), "installer WAN drop-in = render")
    check(bash(["ipv6_pd_lan_dropin"], "ipv6_pd_lan_dropin eth0", {}) == V.render_net_dropin("pd", 0, "eth0"),
          "installer LAN drop-in = render")
    out = bash(["ipv6_pd_radvd_auto"], "ULA=fd12:3456:789a; ipv6_pd_radvd_auto", {})
    check(out == V._auto_text(V.ipaddress.ip_network("fd12:3456:789a::/64")), "installer radvd ::/64 = render:\n%s" % out)
    check("IPV6_PD_DROPIN=%s" % V.DROPIN in inst, "installer drop-in name")
    check(re.search(r"\[\[ \$WAN_MODE == dhcp && \$RADVD_ACTION != keep \]\] && ! ipv6_pd_foreign && IPV6_PD=1", inst),
          "installer: PD only for TuxWall's DHCP WAN + radvd, never over a hand-made setup")
    # foreign check in bash on a sandbox
    d = tempfile.mkdtemp(prefix="tw-v6-inst-")
    try:
        fn = re.search(r"^ipv6_pd_foreign\(\) \{.*?^\}\n", inst, re.M | re.S).group(0)
        fn = fn.replace("/etc/systemd/network", d + "/net")
        for real in ("/usr/local/sbin/sync", "/usr/local/bin/sync", "/etc/systemd/system/sync"):
            fn = fn.replace(real, d + "/sync")
        os.makedirs(d + "/net/10-netplan-eth0.network.d")
        rc = lambda: subprocess.run(["bash", "-c", fn + "ipv6_pd_foreign"]).returncode
        check(rc() == 1, "installer: clean box is not foreign")
        open(d + "/net/10-netplan-eth0.network.d/60-tuxwall-ipv6.conf", "w").write(V.render_net_dropin("pd", 0, "eth0"))
        check(rc() == 1, "installer: TuxWall's own drop-in is not foreign")
        open(d + "/net/10-netplan-eth0.network.d/override.conf", "w").write("[Network]\nDHCPPrefixDelegation=yes\n")
        check(rc() == 0, "installer: a hand-made drop-in is foreign")
        os.unlink(d + "/net/10-netplan-eth0.network.d/override.conf")
        open(d + "/sync-ipv6-pd.sh", "w").write("")
        check(rc() == 0, "installer: sync-ipv6-pd.sh is foreign")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    # postinst (upgrade): never an IPv6 file, never the helper timer
    post = open(os.path.join(REPO, "pkg", "DEBIAN", "postinst")).read()
    for word in ("60-tuxwall-ipv6", "tuxwall-ipv6-pd", "DHCPPrefixDelegation", "PrefixDelegationHint", "ipv6_pd"):
        check(word not in post, "postinst mentions %s" % word)
    check("tuxwall-ipv6-pd.timer" in open(os.path.join(REPO, "pkg", "DEBIAN", "prerm")).read(), "prerm stops the timer on remove")
    # dispatcher hook: silent no-op without TuxWall drop-ins
    hook = os.path.join(REPO, "pkg/usr/lib/networkd-dispatcher/routable.d/50-tuxwall-ipv6-pd")
    check(os.access(hook, os.X_OK) and os.access(os.path.join(REPO, "pkg/usr/local/sbin/tuxwall-ipv6-pd"), os.X_OK),
          "hook + helper executable")
    h = open(hook).read()
    check("60-tuxwall-ipv6.conf" in h and "exit 0" in h and "&" in h, "hook gated on TuxWall's drop-ins, backgrounded")
    for u in ("tuxwall-ipv6-pd.service", "tuxwall-ipv6-pd.timer"):
        check(os.path.exists(os.path.join(REPO, "pkg/usr/lib/systemd/system", u)), "unit %s shipped" % u)
    svc = open(os.path.join(REPO, "pkg/usr/lib/systemd/system/tuxwall-ipv6-pd.service")).read()
    check("ProtectSystem=full" in svc and "/etc/unbound/unbound.conf.d" in svc and "/var/lib/tuxwall" in svc, "unit sandbox")
    # the API sandbox may write the drop-ins and the include
    rw = open(os.path.join(REPO, "pkg/etc/systemd/system/tuxwall.service.d/20-writable-paths.conf")).read()
    unit = open(os.path.join(REPO, "pkg/etc/systemd/system/tuxwall.service")).read()
    check("/etc/systemd/network" in rw and "/etc/unbound" in unit, "API can write the drop-ins + include")


def t_helper_cli():
    """The packaged helper: status/sync against a sandbox via the module."""
    exe = os.path.join(REPO, "pkg/usr/local/sbin/tuxwall-ipv6-pd")
    p = subprocess.run([sys.executable, exe], capture_output=True, text=True)
    check(p.returncode == 2 and "Usage" in p.stdout, "helper usage")
    src = open(exe).read()
    check('INCLUDES = "/var/www/html/includes"' in src and "dont_write_bytecode = True" in src, "helper imports the module")


def main():
    tests = [t_render, t_plan_pd, t_validation, t_noop_and_legacy, t_modes, t_status, t_foreign, t_radvd_edit,
             t_unbound_helper, t_apply_rollback, t_installer_postinst, t_helper_cli]
    for fn in tests:
        n = len(FAILS)
        fn()
        print("%-22s %s" % (fn.__name__, "ok" if len(FAILS) == n else "FAILED"))
    print("%d checks, %d failed" % (COUNT[0], len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
