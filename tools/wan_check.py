#!/usr/bin/env python3
"""www/includes/wan.py: the WAN lookups (3.6.0 step 3a).

Pure tests on fake readings (no ip command, no files outside a temp dir):
- every lookup variant behaves exactly as the code it came from - including
  the differences between them, which are pinned here on purpose (QUIRK):
  step 3b unifies them, and these checks then change deliberately;
- the multi-WAN / PPPoE API on top returns the single WAN as today; with a backup
  line (3.6.4 failover) every WAN list has it after the primary, active_line() names it
  only while the monitor's fresh, running state says "backup", wan_info() carries the
  failover block only when the monitor publishes one;
- the parsing rules for modules with their own runner (3a-2);
- lint: outside wan.py no new code in www/includes reads `ip route show
  default` or hard-codes the WAN name; the sites that still read (their own
  runner: DELEGATES) must leave the parsing to wan.py, the rest only show
  the text (DISPLAY) or keep their own rule pinned by tools/wan_rules_check.py
  (PINNED).
"""
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INC = os.path.join(ROOT, "www", "includes")
sys.path.insert(0, INC)
sys.dont_write_bytecode = True
import wan  # noqa: E402

passed = failed = 0


def check(cond, msg):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", msg)


class Fake:
    """`ip` answers by argv; records the calls."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, argv, **kw):
        self.calls.append((tuple(argv), kw.get("timeout")))
        out = self.answers.get(tuple(argv))
        if isinstance(out, Exception):
            raise out
        return subprocess.CompletedProcess(argv, 0, out or "", "")


class Topo:
    def __init__(self, wan_device="", port="", backups=()):
        self.dev, self.port, self.backups = wan_device, port, list(backups)

    def wan_backup_devices(self):
        return list(self.backups)

    def wan_device(self):
        return self.dev

    def wan_port(self):
        return self.port or self.dev


ROUTE_TXT = ("ip", "route", "show", "default")
ROUTE_JSON = ("ip", "-j", "route", "show", "default")
ROUTE6_JSON = ("ip", "-j", "-6", "route", "show", "default")
ADDR4 = ("ip", "-4", "-o", "addr", "show")


def setup(tmp, conf=None, role="", answers=None):
    p = os.path.join(tmp, "network.json")
    if conf is None:
        if os.path.exists(p):
            os.unlink(p)
    else:
        with open(p, "w") as f:
            json.dump(conf, f)
    wan.NETWORK_CONF = p
    wan._topology = Topo(role)
    fake = Fake(answers or {})
    wan.subprocess.run = fake
    wan._WAN_IPV4.update(ip="", at=0.0)
    wan.WAN_CHANGED_STAMP = os.path.join(tmp, "wan.stamp")
    if os.path.exists(wan.WAN_CHANGED_STAMP):
        os.unlink(wan.WAN_CHANGED_STAMP)
    return fake


DHCP = "default via 192.0.2.1 dev wan0 proto dhcp src 192.0.2.10 metric 100\n"
# the fixture matrix (3b): which source decides, for every caller of wan.py
MATRIX = [  # (name, network.json, role, route text, primary, configured, active, multipath)
    ("setting", {"wan_iface": "cfg0"}, "role0", DHCP, "cfg0", "cfg0", "wan0", False),
    ("role", None, "role0", DHCP, "role0", "role0", "wan0", False),
    ("route", None, "", DHCP, "wan0", "", "wan0", False),
    ("two defaults", None, "", DHCP + "default via 198.51.100.1 dev eno1 metric 200\n", "wan0", "", "wan0", False),
    ("ppp0", None, "", "default dev ppp0 scope link\n", "ppp0", "", "ppp0", False),
    ("multipath", None, "", "default proto static metric 100 \n\tnexthop via 192.0.2.1 dev wan0 weight 1 \n"
                            "\tnexthop via 198.51.100.1 dev wan1 weight 1 \n", "wan0", "", "wan0", True),
    ("multipath + role", None, "role0", "default proto static \n\tnexthop via 192.0.2.1 dev wan1 weight 1 \n"
                                        "\tnexthop via 198.51.100.1 dev wan0 weight 1 \n", "role0", "role0", "wan1", True),
    ("none", None, "", "", "", "", "", False),
]


def t_matrix(tmp):
    for name, conf, role, route, primary, configured, active, mp in MATRIX:
        f = setup(tmp, conf=conf, role=role, answers={ROUTE_TXT: route})
        check(wan.primary_wan() == primary, "primary_wan %s: %r (want %r)" % (name, wan.primary_wan(), primary))
        check(wan.configured_wan() == configured, "configured_wan %s" % name)
        check(wan.active_wan() == active and wan.active_route() == (active, mp), "active_wan / active_route %s" % name)
        check(wan.wan_interfaces() == ([primary] if primary else []) and wan.is_wan(primary) == bool(primary)
              and wan.wan_role(primary) == ("primary" if primary else None), "multi-WAN API shape %s" % name)
        check(wan.route_dev(route) == active, "route_dev %s" % name)
    f = setup(tmp, conf={"wan_iface": "cfg0"}, answers={ROUTE_TXT: DHCP})
    wan.primary_wan()
    check(f.calls == [], "a configured WAN needs no route lookup (boot: no wait for the default route)")
    f = setup(tmp, answers={ROUTE_TXT: DHCP})
    wan.primary_wan()
    check(f.calls == [(ROUTE_TXT, 5)], "without a configured WAN: `ip route show default` (5 s)")
    setup(tmp, answers={ROUTE_TXT: OSError("no ip")})
    check(wan.primary_wan() == "" and wan.active_route() == ("", False), "ip fails -> no WAN")
    for gone in ("detect_wan_iface", "wan_interface_no_config", "wan_ifname", "wan_iface_or_enp5s0",
                 "default_route_iface", "role_device", "wan_ipv4_cached", "WG_WAN_IP"):
        check(not hasattr(wan, gone), "the 3a variant %s is gone (one rule)" % gone)


def t_ipv4(tmp):
    addr = ("1: lo    inet 127.0.0.1/8 scope host lo\n"
            "3: lan0    inet 10.0.0.1/24 brd 10.0.0.255 scope global lan0\n"
            "2: wan0    inet 169.254.1.1/16 scope link wan0\n"
            "2: wan0    inet 192.0.2.10/23 metric 100 brd 192.0.2.255 scope global dynamic wan0\n")
    clock = [1000.0]
    real_time = wan.time.time
    wan.time.time = lambda: clock[0]
    try:
        f = setup(tmp, answers={ROUTE_TXT: DHCP, ADDR4: addr})
        check(wan.wan_ipv4() == "192.0.2.10", "ipv4: the global IPv4 of primary_wan (link-local skipped)")
        n = len(f.calls)
        f.answers[ADDR4] = addr.replace("192.0.2.10", "198.51.100.7")
        clock[0] += wan.WAN_IPV4_TTL - 1
        check(wan.wan_ipv4() == "192.0.2.10" and len(f.calls) == n, "ipv4: cached within WAN_IPV4_TTL")
        clock[0] += 2
        check(wan.wan_ipv4() == "198.51.100.7", "ipv4: read again after WAN_IPV4_TTL (was cached for the process lifetime)")
        f.answers[ADDR4] = addr.replace("192.0.2.10", "203.0.113.5")
        clock[0] += 1
        with open(wan.WAN_CHANGED_STAMP, "w"):
            pass
        os.utime(wan.WAN_CHANGED_STAMP, (clock[0], clock[0]))
        check(wan.wan_ipv4() == "203.0.113.5", "ipv4: read again at once after the dispatcher hook touched the stamp")
        setup(tmp, role="role0", answers={ROUTE_TXT: "", ADDR4: addr.replace("wan0", "role0")})
        check(wan.wan_ipv4() == "192.0.2.10", "ipv4: the role's device, no default route needed")
        setup(tmp, answers={ROUTE_TXT: "", ADDR4: addr})
        check(wan.wan_ipv4() == "", "ipv4: no WAN -> '' (the dead 'first global IPv4' fallback is gone)")
        setup(tmp, answers={ROUTE_TXT: DHCP, ADDR4: "3: lan0    inet 10.0.0.1/24 scope global lan0\n"})
        check(wan.wan_ipv4() == "", "ipv4: a WAN without a global IPv4 -> '' (never another interface's)")
    finally:
        wan.time.time = real_time


def t_info(tmp):
    js = json.dumps([{"dst": "default", "gateway": "192.0.2.1", "dev": "wan0", "prefsrc": "192.0.2.10"}])
    js6 = json.dumps([{"dst": "default", "gateway": "fe80::1", "dev": "wan0"}])
    addr = json.dumps([{"ifname": "wan0", "operstate": "UP", "addr_info": [
        {"family": "inet", "local": "192.0.2.10", "scope": "global"},
        {"family": "inet6", "local": "2001:db8::10", "scope": "global"},
        {"family": "inet6", "local": "fe80::10", "scope": "link"}]}])
    setup(tmp, answers={ROUTE_JSON: js, ROUTE6_JSON: js6, ("ip", "-j", "addr", "show", "dev", "wan0"): addr})
    i = wan.wan_info()
    check(i["ifname"] == "wan0" and i["gateway4"] == "192.0.2.1" and i["gateway6"] == "fe80::1"
          and i["state"] == "UP" and i["ipv4"] == "192.0.2.10", "wan_info: device, gateways, state (%r)" % i)
    setup(tmp)
    check(wan.wan_info()["ifname"] == "", "wan_info: nothing -> empty fields")


def t_parsing():
    routes = [{"dst": "default", "gateway": "192.0.2.1", "dev": "wan0"},
              {"dst": "default", "nexthops": [{"gateway": "198.51.100.1", "dev": "wan1"}, {"dev": "wan2"}, None]},
              {"dst": "default", "dev": "ppp0"}]
    check(wan.route_gateways(routes) == ["192.0.2.1", "198.51.100.1"], "route_gateways: route + multipath next-hops")
    check(wan.route_gateways(routes, nexthops=False) == ["192.0.2.1"],
          "QUIRK route_gateways: community reads without next-hops (quarantine with) (3b)")
    try:
        wan.route_gateways(["junk"])
        check(False, "route_gateways: an entry that is no object raises, like the callers' r.get()")
    except AttributeError:
        check(True, "route_gateways: an entry that is no object raises, like the callers' r.get()")
    check(wan.first_route_device([{"dst": "default"}, "x", {"dev": "wan1"}]) == "wan1",
          "first_route_device: the first entry that names a device (non-objects skipped, like ddns)")
    check(wan.first_route_device([]) == "" and wan.first_route_device(None) == "", "first_route_device: none -> ''")
    check(wan.text_route_device("default via 192.0.2.1 dev wan0 proto dhcp") == "wan0", "text_route_device")
    check(wan.text_route_device("") == "" and wan.text_route_device(None) == "", "text_route_device: none -> ''")
    check(wan.text_route_device("default dev\twan0") == "",
          "QUIRK text_route_device: ' dev ' with a space only (detect_wan_iface splits, no_config allows any space) (3b)")
    check(wan.text_route_via_dev("default via fe80::1 dev wan0 proto ra") == ("fe80::1", "wan0"), "text_route_via_dev")
    check(wan.text_route_via_dev("default dev ppp0") == (None, None), "text_route_via_dev: no gateway -> (None, None)")


def t_api(tmp):
    txt = "default via 192.0.2.1 dev wan0 proto dhcp\n"
    setup(tmp, answers={ROUTE_TXT: txt})
    check(wan.primary_wan() == "wan0" and wan.active_wan() == "wan0", "primary == active == the single WAN")
    check(wan.wan_interfaces() == ["wan0"], "wan_interfaces: a list of one")
    check(wan.is_wan("wan0") and not wan.is_wan("lan0") and not wan.is_wan(""), "is_wan")
    check(wan.wan_role("wan0") == "primary" and wan.wan_role("lan0") is None, "wan_role")
    setup(tmp, role="role0", answers={ROUTE_TXT: txt})
    check(wan.primary_wan() == "role0" and wan.active_wan() == "wan0",
          "primary follows the configuration, active follows the default route")
    setup(tmp)
    check(wan.wan_interfaces() == [] and wan.primary_wan() == "" and not wan.is_wan("wan0"), "no WAN -> empty")
    check(wan.wan_ports() == [] and wan.wan_devices_all() == [], "no WAN -> no ports")
    # 3.7.0: the WAN's physical side
    setup(tmp, answers={ROUTE_TXT: txt})
    check(wan.wan_ports() == ["wan0"] and wan.wan_devices_all() == ["wan0"], "route WAN: the port is the WAN itself")
    setup(tmp, role="role0", answers={ROUTE_TXT: txt})
    check(wan.wan_ports() == ["role0"] and wan.wan_devices_all() == ["role0"],
          "a role without a port: wan_ports == wan_interfaces (every router before 3.7.0)")
    setup(tmp, answers={ROUTE_TXT: "default dev ppp0 scope link\n"})
    wan._topology = Topo("ppp0", port="eth9")
    check(wan.wan_interfaces() == ["ppp0"] and wan.wan_ports() == ["eth9"] and wan.wan_devices_all() == ["ppp0", "eth9"],
          "PPPoE record: the WAN is ppp0, its port eth9, both excluded from 'LAN'")
    setup(tmp, conf={"wan_iface": "wan5"})
    wan._topology = Topo("ppp0", port="eth9")
    check(wan.wan_ports() == ["wan5"], "a wan_iface setting that is not the record's WAN: no port borrowed from the record")


def t_callers(tmp):
    """Every API caller of wan.py names primary_wan()'s device for each fixture; with no WAN the
    port forwards / DMZ refuse (no iptables call) and the honeypot writes no ufw rule."""
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import api_harness
    A = api_harness.load_module(name="api_server_wan_callers")
    W = A._wan
    real = (W.subprocess.run, W._topology, W.NETWORK_CONF)
    ipt, ufw = [], []
    A._ipt = lambda *args, table="filter", check=True: ipt.append((table,) + args)
    A._ipt_rule_exists = lambda table, chain, *a: False
    A._lan_iface = lambda: "lan0"
    A.PF_PERSIST = os.path.join(tmp, "portforward.json")
    A.DMZ_PERSIST = os.path.join(tmp, "dmz.json")
    real_rule_present = A._dec._honey_rule_present
    A._dec._honey_rule_present = lambda port: False
    A._ufw = lambda args: ufw.append(list(args))
    try:
        for name, conf, role, route, primary, _c, _a, _m in MATRIX:
            p = os.path.join(tmp, "network.json")
            if conf is None:
                if os.path.exists(p):
                    os.unlink(p)
            else:
                with open(p, "w") as f:
                    json.dump(conf, f)
            W.NETWORK_CONF, W._topology = p, Topo(role)
            W.subprocess.run = lambda argv, **k: subprocess.CompletedProcess(argv, 0, route if list(argv) == list(ROUTE_TXT) else "", "")
            got = {"port forwards": _try(A._pf_wan), "honeypot": A._dec._honey_wan_iface(),
                   "quarantine": (A._devm._quar_wan() or [""])[0], "dhcp/lan exclusion": W.primary_wan()}
            pf_want = primary or "ValueError"          # no WAN: port forwards refuse
            check(all(v == (pf_want if k == "port forwards" else primary) for k, v in got.items()),
                  "callers agree on %s: %r" % (name, got))
        # no WAN (fixture "none" is the last one set): refuse / skip
        del ipt[:]
        del ufw[:]
        body = {"ext_port": 8443, "int_ip": "192.0.2.50", "int_port": 443, "proto": "tcp", "note": "t"}
        r = _try(lambda: A.add_portforward(body))
        check(r == "ValueError" and not ipt and not os.path.exists(A.PF_PERSIST),
              "no WAN: a port forward is refused, no iptables rule, nothing stored (%r %r)" % (r, ipt))
        r = _try(lambda: A.enable_dmz({"ip": "192.0.2.60"}))
        check(r == "ValueError" and not ipt, "no WAN: the DMZ is refused, no iptables rule (%r)" % (r,))
        with open(A.PF_PERSIST, "w") as f:
            json.dump([dict(body, id="x1", enabled=True)], f)
        v = A.build_portforward()
        check(v.get("wan") == "" and "No WAN interface" in v.get("error", "") and v["rules"][0]["active"] is False,
              "no WAN: the port-forward list says why, nothing active (%r)" % v)
        check(A._dec._honey_ufw_allow(23) is False and A._dec._honey_ufw_deny(23) is None and not ufw,
              "no WAN: the honeypot writes and deletes no ufw rule (%r)" % ufw)
        check(A._dec._honey_wan6() is None, "no WAN: no IPv6 lookup for the honeypot")
        # owner review: the never-ban list must not shrink without a WAN, and "" must not
        # match interface-less ufw rules
        t_no_wan_lan_nets(A, W)
        t_pppoe_port(A, W)
        t_no_wan_rule_present(A, real_rule_present, W, tmp)
        # a WAN: the rules name it
        W._topology = Topo("wan9")
        os.unlink(A.PF_PERSIST)
        A.add_portforward(body)
        check(ipt and all("wan9" in rule for rule in ipt), "with a WAN: the port forward rules name it (%r)" % ipt[:2])
        check(A._dec._honey_ufw_allow(23) is True and ufw and ufw[-1][:4] == ["allow", "in", "on", "wan9"],
              "with a WAN: the honeypot rule names it")
    finally:
        W.subprocess.run, W._topology, W.NETWORK_CONF = real


def t_sqm_mismatch():
    """sqm:wan-mismatch: WAN= in sqm.conf (tuxwall-sqm.sh takes it first) vs primary_wan()."""
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import api_harness
    A = api_harness.load_module(name="api_server_sqm_mismatch")
    G = A._alg
    pin = [""]
    wan_now = [""]
    real = (A._sqm.load_sqm_conf, G._wan.primary_wan)
    A._sqm.load_sqm_conf = lambda: {"wan": pin[0], "ifb": "ifb4wan", "up_mbit": 270, "down_mbit": 2060}
    G._wan.primary_wan = lambda: wan_now[0]
    try:
        for p, w, want in (("enp5s0", "enp5s0", False), ("", "enp5s0", False), ("enp5s0", "", False),
                           ("enp5s0", "wan9", True)):
            pin[0], wan_now[0] = p, w
            d = G._sqm_wan_mismatch()
            check(bool(d) == want and (not d or ("enp5s0" in d and "wan9" in d)),
                  "sqm:wan-mismatch pin %r, WAN %r: %s" % (p, w, "raised" if d else "none"))
    finally:
        A._sqm.load_sqm_conf, G._wan.primary_wan = real
    src = open(os.path.join(ROOT, "www", "includes", "alerts_glue.py")).read()
    check('add("sqm:wan-mismatch", "info"' in src, "the incident check raises sqm:wan-mismatch (info)")


IP_O_ADDR = (
    "1: lo    inet 127.0.0.1/8 scope host lo\n"
    "2: wan0    inet 198.18.0.20/24 brd 198.18.0.255 scope global dynamic wan0\n"
    "3: lan0    inet 10.0.0.1/24 brd 10.0.0.255 scope global lan0\n"
    "3: lan0    inet6 2001:db8:1:2::1/64 scope global\n"
    "3: lan0    inet6 fe80::1/64 scope link\n"
    "4: lan0.39@lan0    inet 192.168.39.1/24 brd 192.168.39.255 scope global lan0.39\n"
    "5: opt1    inet 172.16.5.1/24 brd 172.16.5.255 scope global opt1\n"
    "6: wg0    inet 10.8.0.1/24 scope global wg0\n")


def t_pppoe_port(A, W):
    """3.7.0: with a PPPoE record (ppp0 on eth9, a modem address on eth9) the modem's network is
    not LAN (_lan_subnets, the devices' local context) and the quarantine blocks ppp0; without
    the port key eth9 counts as before."""
    import ipaddress
    addrs = IP_O_ADDR + ("7: eth9    inet 192.168.100.2/24 brd 192.168.100.255 scope global eth9\n"
                         "8: ppp0    inet 198.51.100.9 peer 203.0.113.1/32 scope global ppp0\n")
    js = json.dumps([{"ifname": "lan0", "addr_info": [{"local": "10.0.0.1", "prefixlen": 24, "scope": "global"}]},
                     {"ifname": "eth9", "addr_info": [{"local": "192.168.100.2", "prefixlen": 24, "scope": "global"}]},
                     {"ifname": "ppp0", "addr_info": [{"local": "198.51.100.9", "prefixlen": 32, "scope": "global"}]}])
    modem, lan = ipaddress.ip_network("192.168.100.0/24"), ipaddress.ip_network("10.0.0.0/24")
    real = (W.subprocess.run, W._topology, W.NETWORK_CONF, A._net_conf)

    def fake(argv, **k):
        argv = list(argv)
        if argv == ["ip", "-o", "addr", "show"]:
            return subprocess.CompletedProcess(argv, 0, addrs, "")
        if argv == ["ip", "-j", "addr"]:
            return subprocess.CompletedProcess(argv, 0, js, "")
        if argv == list(ROUTE_TXT):
            return subprocess.CompletedProcess(argv, 0, "default dev ppp0 scope link\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")
    try:
        W.subprocess.run, W.NETWORK_CONF, A._net_conf = fake, "/nonexistent/network.json", lambda: {}
        W._topology = Topo("ppp0", port="eth9")
        nets = set(A._lan_subnets())
        check(lan in nets and modem not in nets, "PPPoE: the modem network on the port is not LAN (%s)" % sorted(map(str, nets)))
        _ips, lnets = A._devm._devices_local_context()
        check("10.0.0.0/24" in lnets and "192.168.100.0/24" not in lnets and "198.51.100.9/32" not in lnets,
              "PPPoE: local context leaves out ppp0 and its port (%r)" % lnets)
        check(A._devm._quar_wan() == ["ppp0"], "PPPoE: the quarantine blocks ppp0 (the logical WAN)")
        W._topology = Topo("ppp0")
        check(modem in set(A._lan_subnets()), "no port key: eth9 counts as before (no behaviour change)")
    finally:
        W.subprocess.run, W._topology, W.NETWORK_CONF, A._net_conf = real


def t_no_wan_lan_nets(A, W):
    """_deception_lan_nets (the never-ban list): with a WAN its networks are left out; without
    one (no role, no route) every non-lo interface counts - before the fix "" skipped them all."""
    import ipaddress
    real = (A._lan_subnets, W.subprocess.run, W._topology)
    A._lan_subnets = lambda: []
    want = {ipaddress.ip_network(n) for n in ("10.0.0.0/24", "2001:db8:1:2::/64", "192.168.39.0/24",
                                              "172.16.5.0/24", "10.8.0.0/24")}
    wan_net = ipaddress.ip_network("198.18.0.0/24")

    def fake(argv, **k):
        argv = list(argv)
        if argv == ["ip", "-o", "addr", "show"]:
            return subprocess.CompletedProcess(argv, 0, IP_O_ADDR, "")
        return subprocess.CompletedProcess(argv, 0, "", "")     # no default route
    try:
        W.subprocess.run = fake
        W._topology = Topo("")
        nets = set(A._dec._deception_lan_nets())
        check(want <= nets, "no WAN: LAN, delegated v6 prefix, VLAN, OPT and wg networks stay never-ban (missing %s)"
              % sorted(map(str, want - nets)))
        check(wan_net in nets, "no WAN: even the would-be WAN's private network counts (protect more)")
        W._topology = Topo("wan0")
        nets = set(A._dec._deception_lan_nets())
        check(want <= nets and wan_net not in nets, "with a WAN: its network is left out, the others stay")
    finally:
        A._lan_subnets, W.subprocess.run, W._topology = real


UFW_DEFAULT = 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\nDEFAULT_FORWARD_POLICY="DROP"\n'
GENERIC_23 = ("### tuple ### allow tcp 23 0.0.0.0/0 any 0.0.0.0/0 in",
              "-A ufw-user-input -p tcp --dport 23 -j ACCEPT")
WAN_23 = ("### tuple ### allow tcp 23 0.0.0.0/0 any 0.0.0.0/0 in_enp5s0 comment=%s" % "tuxwall-honeypot".encode().hex(),
          "-A ufw-user-input -i enp5s0 -p tcp --dport 23 -j ACCEPT")


def _ufw_root(tmp, blocks):
    """A scratch root with real ufw files: user.rules (the tuples between the markers),
    user6.rules (empty), /etc/default/ufw; the other UFW_FILES are absent (read as "")."""
    root = os.path.join(tmp, "ufw-root")
    os.makedirs(os.path.join(root, "etc", "ufw"), exist_ok=True)
    os.makedirs(os.path.join(root, "etc", "default"), exist_ok=True)
    body = "".join("%s\n%s\n\n" % b for b in blocks)
    for name, text in (("user.rules", body), ("user6.rules", "")):
        with open(os.path.join(root, "etc", "ufw", name), "w") as f:
            f.write("*filter\n:ufw-user-input - [0:0]\n### RULES ###\n\n%s### END RULES ###\nCOMMIT\n" % text)
    with open(os.path.join(root, "etc", "default", "ufw"), "w") as f:
        f.write(UFW_DEFAULT)
    return root


def t_no_wan_rule_present(A, rule_present, W, tmp):
    """_honey_rule_present with the real fw_guard (parse_tuple, load_ruleset, _has_allow) on real
    ufw files under a scratch root - the only redirect is _fw._fw_ctx -> Ctx(root=<tmp>). The WAN
    comes through wan.py like everywhere in this file (role via _topology, no default route).
    Before the fix, no WAN ("") matched the interface-less allow 23/tcp (_has_allow: r["in"] == "")."""
    if A._fw_guard is None:
        check(False, "fw_guard not loaded in the harness")
        return
    G = A._fw_guard
    real = (A._fw._fw_ctx, W._topology, W.subprocess.run)
    W.subprocess.run = lambda argv, **k: subprocess.CompletedProcess(list(argv), 0, "", "")   # no default route
    try:
        for name, role, blocks, want in (
                ("no WAN + generic allow 23/tcp", "", [GENERIC_23], False),
                ("WAN enp5s0 + its honeypot allow 23/tcp", "enp5s0", [GENERIC_23, WAN_23], True),
                ("WAN enp5s0 + only the generic rule", "enp5s0", [GENERIC_23], False),
                ("no WAN, no rules", "", [], False)):
            root = _ufw_root(tmp, blocks)
            A._fw._fw_ctx = lambda client_ip="", raw=True, root=root: G.Ctx(root=root, raw=False)
            W._topology = Topo(role)
            rs = G.load_ruleset(A._fw._fw_ctx(raw=False))
            check(len(rs["v4"]) == len(blocks), "%s: the fixture parses (%d rules)" % (name, len(rs["v4"])))
            got = rule_present(23)
            check(got is want, "_honey_rule_present(23), %s: %r (want %r)" % (name, got, want))
        root = _ufw_root(tmp, [GENERIC_23, WAN_23])
        rules = G.load_ruleset(G.Ctx(root=root, raw=False))["v4"]
        check([(r["in"], r["dport"], r["comment"]) for r in rules] == [("", "23", ""), ("enp5s0", "23", "tuxwall-honeypot")]
              and G._has_allow(rules[:1], "", "tcp", 23),
              "the real parse: in '' / 'enp5s0', the decoded honeypot tag; _has_allow('') matches the generic rule")
    finally:
        A._fw._fw_ctx, W._topology, W.subprocess.run = real


WAN_LOOKUPS = {"primary_wan", "configured_wan", "active_wan", "active_route", "wan_ipv4", "wan_info",
               "wan_interfaces", "_honey_wan_iface", "_honey_wan_ip", "_honey_wan6", "_pf_wan"}


def t_no_import_time_wan():
    """No module-level assignment calls a WAN lookup: an import-time constant freezes the answer
    from the API's start (possibly "" before the WAN lease) - HONEY_WAN_IFACE was one (removed 3b)."""
    inc = os.path.join(ROOT, "www", "includes")
    bad = []
    for name in sorted(os.listdir(inc)):
        if not name.endswith(".py"):
            continue
        tree = ast.parse(open(os.path.join(inc, name)).read())
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                for sub in ast.walk(node.value):
                    if isinstance(sub, ast.Call):
                        f = sub.func
                        fn = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
                        if fn in WAN_LOOKUPS:
                            bad.append("%s:%d %s()" % (name, node.lineno, fn))
    check(not bad, "no import-time WAN constant in www/includes (%s)" % bad)


def _try(fn):
    try:
        return fn()
    except ValueError:
        return "ValueError"


# Sites that still READ the default routes themselves, through their own runner (the tests
# inject the readings there); the parsing rules are wan.py's - the lint checks they call it.
DELEGATES = {
    ("community.py", "_community_never_ban_ips"),      # gateways of every default route (never ban them)
    ("ddns.py", "wan_iface"),                          # ddns env ip_json
    ("fw_guard.py", "wan"),                            # fw_guard run()
    ("ipv6_takeover.py", "_gw6"),                      # takeover env.text
    ("quarantine.py", "router_context"),               # quarantine env (_json_cmd)
}
# Sites that only SHOW the route text (no WAN decision).
DISPLAY = {
    ("api_server.py", "_af_section_system"),           # agent facts
    ("ipv6_takeover.py", "_v4"),                       # the takeover probe report
}
# Keep their own rule, pinned against wan.py by tools/wan_rules_check.py (step 3a-3b).
PINNED = {
    ("devicewatch.py", "default_route_devs"),          # separate service; JSON rule (route_json_devices)
}
ALLOWED = DELEGATES | DISPLAY | PINNED
HARDCODED_OK = set()          # 3b: no interface name is guessed anywhere in www/includes


def t_lint():
    found, names, calls = set(), set(), {}
    for fn in sorted(os.listdir(INC)):
        if not fn.endswith(".py") or fn == "wan.py":
            continue
        tree = ast.parse(open(os.path.join(INC, fn)).read())
        parents = {}
        for node in ast.walk(tree):
            for c in ast.iter_child_nodes(node):
                parents[c] = node

        def owner(n):
            while n in parents:
                n = parents[n]
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    return n.name
            return "<module>"
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                calls[(fn, node.name)] = any(isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name)
                                             and x.value.id in ("_wan", "wan") for x in ast.walk(node))
            if isinstance(node, (ast.List, ast.Tuple)):
                vals = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                if "route" in vals and "default" in vals and vals.index("route") < vals.index("default"):
                    found.add((fn, owner(node)))
            if isinstance(node, ast.Constant) and node.value == "enp5s0":
                names.add((fn, owner(node)))
    for site in sorted(found - ALLOWED):
        check(False, "lint: %s %s() asks for the default route itself - use wan.py" % site)
    for site in sorted(ALLOWED - found):
        check(False, "lint: %s %s() no longer asks - remove it from ALLOWED" % site)
    check(found <= ALLOWED, "lint: no new default-route reads outside wan.py (%d known)" % len(found))
    for site in sorted(DELEGATES):
        check(calls.get(site), "lint: %s %s() reads the routes and must leave the parsing to wan.py" % site)
    for site in sorted(names - HARDCODED_OK):
        check(False, "lint: %s %s() hard-codes 'enp5s0'" % site)
    check(names <= HARDCODED_OK, "lint: 'enp5s0' only in wan.py and the two pinned fallbacks")


def t_network_json_unsupported():
    """Gap 3 (3.6.0): network.json is a hand-written override - nothing writes it, the root
    scripts do not read it, the README says so."""
    import glob
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = glob.glob(os.path.join(root, "www", "includes", "*.py")) + [os.path.join(root, "tuxwall-install.sh")] + \
        [p for p in glob.glob(os.path.join(root, "pkg", "**", "*"), recursive=True) if os.path.isfile(p)]
    writers, root_readers = [], []
    for p in code:
        try:
            txt = open(p, encoding="utf-8").read()
        except (UnicodeDecodeError, OSError):
            continue
        if re.search(r"(NETWORK_CONF|NETWORK_JSON|network\.json)[^\n]*['\"][wa]['\"]|>\s*/etc/tuxwall/network\.json", txt):
            writers.append(os.path.relpath(p, root))
        if "/www/" not in p and "network.json" in txt:
            root_readers.append(os.path.relpath(p, root))
    check(not writers, "nothing writes network.json (%s)" % writers)
    check(not root_readers, "no root script / installer / package file reads network.json (%s)" % root_readers)
    readme = open(os.path.join(root, "README.md"), encoding="utf-8").read()
    check("`/etc/tuxwall/network.json` (advanced, unsupported)" in readme, "README documents it as advanced / unsupported")


def t_failover(tmp):
    """3.6.4: the backup line in every WAN list; the monitor's state decides active_line()."""
    setup(tmp, role="eth0", answers={ROUTE_TXT: "default via 192.0.2.1 dev eth0 proto dhcp\n"})
    check(wan.backup_wans() == [] and wan.wan_interfaces() == ["eth0"] and wan.wan_devices_all() == ["eth0"]
          and wan.wan_role("eth0") == "primary" and wan.wan_role("eth3") is None,
          "single WAN: the lists are exactly the primary")
    wan._topology = Topo("eth0", backups=["eth3"])
    check(wan.backup_wans() == ["eth3"] and wan.wan_interfaces() == ["eth0", "eth3"]
          and wan.wan_ports() == ["eth0", "eth3"] and wan.wan_devices_all() == ["eth0", "eth3"],
          "backup: every WAN list has it after the primary (%r)" % wan.wan_interfaces())
    check(wan.is_wan("eth3") and wan.wan_role("eth3") == "backup" and not wan.is_wan("eth1"), "is_wan / wan_role")
    wan._topology = Topo("ppp0", port="eth0", backups=["eth3"])
    check(wan.wan_interfaces() == ["ppp0", "eth3"] and wan.wan_devices_all() == ["ppp0", "eth3", "eth0"],
          "PPPoE primary + backup: ppp0, the backup, then the PPPoE port (%r)" % wan.wan_devices_all())
    wan._topology = Topo("eth0", backups=["eth3"])
    st = os.path.join(tmp, "wanmon-state.json")
    now = 1800000000.0

    def put(d):
        with open(st, "w") as f:
            json.dump(d, f)
        os.utime(st, None)
        wan._FO["key"] = None
    put({"at": now, "running": True, "active": "backup", "backup": {"device": "eth3"}})
    check(wan.on_backup(st, now) and wan.active_line(st, now) == "eth3", "active_line: the backup while failed over")
    put({"at": now - wan.FAILOVER_STALE_S - 1, "running": True, "active": "backup", "backup": {"device": "eth3"}})
    check(not wan.on_backup(st, now) and wan.active_line(st, now) == "eth0", "a stale state means the primary")
    put({"at": now, "running": False, "active": "backup", "backup": {"device": "eth3"}})
    check(wan.active_line(st, now) == "eth0", "a stopped monitor means the primary")
    put({"at": now, "running": True, "active": "primary", "backup": {"device": "eth3"}})
    check(wan.active_line(st, now) == "eth0" and not wan.on_backup(st, now), "standby: the primary")
    os.unlink(st)
    wan._FO["key"] = None
    check(wan.failover_state(st, now) == {} and wan.active_line(st, now) == "eth0", "no state file: the primary")
    real = wan.FAILOVER_STATE
    try:
        wan.FAILOVER_STATE = st
        setup(tmp, role="eth0", answers={ROUTE_JSON: json.dumps([{"dst": "default", "gateway": "192.0.2.1", "dev": "eth0"}])})
        check("failover" not in wan.wan_info(), "wan_info: no failover block without a monitor state")
        put({"at": time.time(), "running": True, "active": "backup", "backup": {"device": "eth3"}, "test": None})
        fo = wan.wan_info().get("failover")
        check(fo == {"active": "backup", "backup": "eth3", "test": False}, "wan_info: the failover block (%r)" % fo)
    finally:
        wan.FAILOVER_STATE = real
        wan._FO["key"] = None


def main():
    real_run, real_topo, real_conf = wan.subprocess.run, wan._topology, wan.NETWORK_CONF
    with tempfile.TemporaryDirectory(prefix="tw-wan-") as tmp:
        try:
            for t in (t_matrix, t_ipv4, t_info, t_api, t_callers, t_failover):
                t(tmp)
            t_sqm_mismatch()
            t_no_import_time_wan()
            t_parsing()
        finally:
            wan.subprocess.run, wan._topology, wan.NETWORK_CONF = real_run, real_topo, real_conf
            wan._WAN_IPV4.update(ip="", at=0.0)
    t_lint()
    t_network_json_unsupported()
    print("wan_check: %d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
