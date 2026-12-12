#!/usr/bin/env python3
"""www/includes/wan.py: the WAN lookups (3.6.0 step 3a).

Pure tests on fake readings (no ip command, no files outside a temp dir):
- every lookup variant behaves exactly as the code it came from - including
  the differences between them, which are pinned here on purpose (QUIRK):
  step 3b unifies them, and these checks then change deliberately;
- the multi-WAN / PPPoE API on top returns the single WAN as today;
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
import subprocess
import sys
import tempfile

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
    def __init__(self, wan_device=""):
        self.dev = wan_device

    def wan_device(self):
        return self.dev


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
    wan.WG_WAN_IP["ip"] = ""
    return fake


def t_variants(tmp):
    txt = "default via 192.0.2.1 dev wan0 proto dhcp src 192.0.2.10 metric 100\n"
    js = json.dumps([{"dst": "default", "gateway": "192.0.2.1", "dev": "wan0", "prefsrc": "192.0.2.10"}])
    both = {ROUTE_TXT: txt, ROUTE_JSON: js}
    # detect_wan_iface: network.json -> role -> route
    setup(tmp, conf={"wan_iface": "cfg0"}, role="role0", answers=both)
    check(wan.detect_wan_iface() == "cfg0", "detect: network.json wan_iface wins")
    setup(tmp, role="role0", answers=both)
    check(wan.detect_wan_iface() == "role0", "detect: then the interfaces.json role")
    f = setup(tmp, answers=both)
    check(wan.detect_wan_iface() == "wan0" and f.calls == [(ROUTE_TXT, 5)], "detect: then `ip route show default` (5 s)")
    setup(tmp)
    check(wan.detect_wan_iface() == "", "detect: nothing -> ''")
    setup(tmp, answers={ROUTE_TXT: OSError("no ip")})
    check(wan.detect_wan_iface() == "", "detect: ip fails -> ''")
    # QUIRK: wan_interface_no_config ignores network.json
    setup(tmp, conf={"wan_iface": "cfg0"}, answers=both)
    check(wan.wan_interface_no_config() == "wan0", "QUIRK no_config: network.json is not read (3b: one rule)")
    setup(tmp, conf={"wan_iface": "cfg0"}, role="role0", answers=both)
    check(wan.wan_interface_no_config() == "role0", "no_config: the role first")
    # QUIRK: wan_iface_or_enp5s0 falls back to a hard-coded name
    setup(tmp, answers={ROUTE_JSON: "[]"})
    check(wan.wan_iface_or_enp5s0() == "enp5s0", "QUIRK or_enp5s0: no default route -> 'enp5s0' (3b: None + clear error)")
    setup(tmp, answers={ROUTE_JSON: json.dumps([{"dst": "default", "gateway": "192.0.2.1"}])})
    check(wan.wan_iface_or_enp5s0() == "enp5s0", "QUIRK or_enp5s0: a route without dev -> 'enp5s0'")
    f = setup(tmp, conf={"wan_iface": "cfg0"}, answers=both)
    check(wan.wan_iface_or_enp5s0() == "wan0" and f.calls == [(ROUTE_JSON, 5)],
          "QUIRK or_enp5s0: network.json not read; `ip -j route show default`")
    # wan_ifname: role -> json route -> ''
    setup(tmp, answers={ROUTE_JSON: "[]"})
    check(wan.wan_ifname() == "", "wan_ifname: no route -> ''")
    setup(tmp, role="role0", answers=both)
    check(wan.wan_ifname() == "role0", "wan_ifname: the role first")
    # default_route_iface: the route only, never the role / network.json
    f = setup(tmp, conf={"wan_iface": "cfg0"}, role="role0", answers=both)
    check(wan.default_route_iface() == "wan0" and f.calls == [(ROUTE_TXT, 4)],
          "default_route_iface: the route's device only (4 s)")
    check(wan.role_device() == "role0", "role_device: the interfaces.json role only")


def t_ipv4(tmp):
    txt = "default via 192.0.2.1 dev wan0 proto dhcp\n"
    # the shapes `ip -4 -o addr show` prints (field 5 is brd / metric / scope, never "global")
    addr = ("1: lo    inet 127.0.0.1/8 scope host lo\n"
            "3: lan0    inet 10.0.0.1/24 brd 10.0.0.255 scope global lan0\n"
            "2: wan0    inet 192.0.2.10/23 metric 100 brd 192.0.2.255 scope global dynamic wan0\n")
    f = setup(tmp, answers={ROUTE_TXT: txt, ADDR4: addr})
    check(wan.wan_ipv4_cached() == "192.0.2.10", "ipv4: the address of the default-route device")
    f.answers[ROUTE_TXT] = "default via 198.51.100.1 dev wan1\n"
    f.answers[ADDR4] = addr.replace("192.0.2.10", "198.51.100.7")
    check(wan.wan_ipv4_cached() == "192.0.2.10" and len(f.calls) == 2,
          "QUIRK ipv4: cached for the process lifetime, no new lookup after an address change (3b: short TTL)")
    setup(tmp, answers={ROUTE_TXT: "", ADDR4: addr})
    check(wan.wan_ipv4_cached() == "", "QUIRK ipv4: the 'first global IPv4' fallback reads field 5, which real "
          "`ip -o` output never has as 'global' -> no default route gives '' (3b)")
    setup(tmp, answers={ROUTE_TXT: "", ADDR4: "4: x0    inet 10.9.9.9/24 global\n"})
    check(wan.wan_ipv4_cached() == "10.9.9.9", "ipv4: the fallback as written (field 5 == 'global')")
    setup(tmp)
    check(wan.wan_ipv4_cached() == "", "ipv4: nothing -> ''")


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
HARDCODED_OK = {("deception.py", "_honey_wan_iface"), ("sqm.py", "_sqm_wan")}    # QUIRK "enp5s0" fallbacks (3b)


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


def main():
    real_run, real_topo, real_conf = wan.subprocess.run, wan._topology, wan.NETWORK_CONF
    with tempfile.TemporaryDirectory(prefix="tw-wan-") as tmp:
        try:
            for t in (t_variants, t_ipv4, t_info, t_api):
                t(tmp)
            t_parsing()
        finally:
            wan.subprocess.run, wan._topology, wan.NETWORK_CONF = real_run, real_topo, real_conf
            wan.WG_WAN_IP["ip"] = ""
    t_lint()
    print("wan_check: %d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
