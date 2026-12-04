#!/usr/bin/env python3
"""tuxwall-sshd-listen (SSH over IPv6 on the LAN/VPN ULA, 3.4.1), pure:

  python3 tools/sshd_listen_check.py

The plan from `sshd -T` / `ip -j addr` / interfaces.json / wg0.conf
fixtures: restricted LAN+VPN IPv4 -> their ULA (same ports), sshd on every
address or AddressFamily inet -> nothing, our drop-in alone -> removed,
an address the admin already names -> not repeated, never the WAN, never a
global/temporary address, a down wg0 from its config; then the file
handling through main() with a fake sshd (-t ok / failing): --init only
creates, maintenance keeps/rewrites/removes, a foreign file at the path is
left alone, a failing `sshd -t` restores the previous file. --no-apply:
no systemctl call. Temp files only, documentation/ULA addresses only.
Installer + postinst wiring is checked textually.
"""
import collections
import importlib.machinery
import importlib.util
import ipaddress
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "pkg", "usr", "local", "sbin", "tuxwall-sshd-listen")
sys.dont_write_bytecode = True

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


loader = importlib.machinery.SourceFileLoader("tuxwall_sshd_listen", SCRIPT)
spec = importlib.util.spec_from_loader("tuxwall_sshd_listen", loader)
L = importlib.util.module_from_spec(spec)
loader.exec_module(L)

LAN_V4, VPN_V4, WAN_V4 = "192.168.77.1", "10.77.0.1", "198.51.100.7"
LAN_ULA, VPN_ULA = "fd00:77:1::1", "fd00:77:2::1"
ROLES = {"wan": {"device": "wan0"}, "lan": {"device": "lan0", "address": LAN_V4 + "/24"},
         "opt": [{"id": "opt1", "device": "lan0.10", "address": "192.168.78.1/24"}],
         "vpn": [{"id": "wg0", "device": "wg0", "address": VPN_V4 + "/24"}]}
IP = [
    {"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "scope": "host"}, {"local": "::1", "scope": "host"}]},
    {"ifname": "wan0", "addr_info": [{"local": WAN_V4, "scope": "global", "dynamic": True},
                                     {"local": "2001:db8:ff::5", "scope": "global", "dynamic": True},
                                     {"local": "fd00:dead::5", "scope": "global"}]},
    {"ifname": "lan0", "addr_info": [{"local": LAN_V4, "scope": "global"},
                                     {"local": "2001:db8:1::1", "scope": "global"},
                                     {"local": LAN_ULA, "scope": "global"},
                                     {"local": "fd00:77:1::abcd", "scope": "global", "dynamic": True,
                                      "mngtmpaddr": True},
                                     {"local": "fe80::1", "scope": "link"}]},
    {"ifname": "lan0.10", "addr_info": [{"local": "192.168.78.1", "scope": "global"}]},
    {"ifname": "wg0", "addr_info": [{"local": VPN_V4, "scope": "global"}, {"local": VPN_ULA, "scope": "global"}]},
]
WG_CONF = "[Interface]\nPrivateKey = (test)\nAddress = %s/24, %s/64\nListenPort = 51820\n" % (VPN_V4, VPN_ULA)


def T(*entries, family="any", ports=(22,)):
    return "".join("port %d\n" % p for p in ports) + "addressfamily %s\n" % family + \
        "".join("listenaddress %s\n" % e for e in entries)


def eff(text):
    return L.sshd_effective(text)


def hp(entries):
    return [L.hostport(a, p) for a, p in entries]


def plan(text, own="", ip=IP, roles=ROLES, files=None, wan=""):
    files = files if files is not None else {"/wg/wg0.conf": WG_CONF}
    return L.plan(eff(text), L.own_entries(own), ip, roles, wan, "/wg", read=files.get,
                  family=L.address_family(text))


def t_plan():
    w, why = plan(T("%s:22" % LAN_V4, "%s:22" % VPN_V4))
    check(hp(w) == ["[%s]:22" % VPN_ULA, "[%s]:22" % LAN_ULA], "LAN + VPN IPv4 -> both ULA (%r)" % hp(w))
    check(all(ipaddress.ip_address(a) in L.ULA for a, _p in w), "only ULA addresses")
    w, why = plan(T("%s:22" % LAN_V4))
    check(hp(w) == ["[%s]:22" % LAN_ULA], "only the LAN in the listen set -> only the LAN ULA (VPN not opened)")
    w, why = plan(T("[::]:22", "0.0.0.0:22"))
    check(w == [] and "every address" in why, "default sshd (wildcards) -> nothing")
    w, why = plan(T("%s:22" % LAN_V4, "0.0.0.0:22"))
    check(w == [], "a wildcard on the same port -> nothing (binding both would clash)")
    w, why = plan(T("%s:22" % LAN_V4, "0.0.0.0:2222", "[::]:2222", ports=(22, 2222)))
    check(hp(w) == ["[%s]:22" % LAN_ULA], "wildcard on another port (2222) -> ULA on 22 only (%r)" % hp(w))
    w, why = plan(T("%s:22" % LAN_V4, family="inet"))
    check(w == [] and "inet" in why, "AddressFamily inet -> nothing")
    own = "ListenAddress [%s]:22\n" % LAN_ULA
    w, why = plan(T("[%s]:22" % LAN_ULA), own=own)
    check(w == [] and "no ListenAddress of its own" in why, "our entry alone (admin removed his) -> no drop-in")
    w, _ = plan(T("%s:22" % LAN_V4, "[%s]:22" % LAN_ULA), own=own)
    check(hp(w) == ["[%s]:22" % LAN_ULA], "maintenance: our existing entry is kept")
    w, _ = plan(T("%s:22" % LAN_V4, "[%s]:22" % LAN_ULA, "[%s]:22" % LAN_ULA), own=own)
    check(w == [], "the admin names the ULA himself (duplicate in sshd -T) -> not repeated")
    w, _ = plan(T("%s:22" % LAN_V4, "[%s]:22" % LAN_ULA))
    check(w == [], "the admin's own ULA entry -> nothing to add")
    w, _ = plan(T("%s:22" % WAN_V4))
    check(w == [], "WAN IPv4 in the listen set -> never the WAN's addresses")
    w, _ = plan(T("%s:22" % WAN_V4), roles=None, wan="wan0")
    check(w == [], "without interfaces.json: the WAN given by the caller is excluded")
    w, _ = plan(T("%s:22" % LAN_V4, "%s:22" % VPN_V4))
    check("2001:db8:1::1" not in str(hp(w)) and "fd00:77:1::abcd" not in str(hp(w)),
          "global and SLAAC/temporary addresses never added")
    w, _ = plan(T("%s:2222" % LAN_V4, "%s:22" % LAN_V4, ports=(22, 2222)))
    check(sorted(hp(w)) == sorted(["[%s]:22" % LAN_ULA, "[%s]:2222" % LAN_ULA]), "same ports as the IPv4 entry")
    ip_wg_down = [l for l in IP if l["ifname"] != "wg0"]
    w, _ = plan(T("%s:22" % LAN_V4, "%s:22" % VPN_V4), ip=ip_wg_down)
    check(hp(w) == ["[%s]:22" % VPN_ULA, "[%s]:22" % LAN_ULA], "wg0 down -> ULA from wg0.conf (FreeBind)")
    w, _ = plan(T("%s:22" % LAN_V4, "%s:22" % VPN_V4), ip=ip_wg_down, files={})
    check(hp(w) == ["[%s]:22" % LAN_ULA], "wg0 down and no config -> LAN only")
    w, why = plan(T("192.168.78.1:22"))
    check(w == [] and "no IPv6 ULA" in why, "interface without ULA (IoT VLAN) -> nothing")
    w, _ = plan(T("127.0.0.1:22"))
    check(w == [], "loopback-only sshd -> nothing")
    body = L.render([(ipaddress.ip_address(LAN_ULA), 22)])
    check(body.startswith(L.MARK) and body.endswith("ListenAddress [%s]:22\n" % LAN_ULA), "render: marker + lines")
    check(L.own_entries(body) == collections.Counter({(ipaddress.ip_address(LAN_ULA), 22): 1}), "own_entries")


def run_main(tmp, sshd_t, *args, sshd_ok=True):
    t = os.path.join(tmp, "sshd-T")
    with open(t, "w") as f:
        f.write(sshd_t)
    fake = os.path.join(tmp, "fake-sshd")
    with open(fake, "w") as f:
        f.write("#!/bin/sh\nexit %d\n" % (0 if sshd_ok else 1))
    os.chmod(fake, 0o755)
    for name, data in (("ip.json", IP), ("interfaces.json", ROLES)):
        with open(os.path.join(tmp, name), "w") as f:
            json.dump(data, f)
    os.makedirs(os.path.join(tmp, "wg"), exist_ok=True)
    with open(os.path.join(tmp, "wg", "wg0.conf"), "w") as f:
        f.write(WG_CONF)
    calls = []
    real = L._run

    def fake_run(argv, timeout=30):
        if argv[0] == "systemctl":
            calls.append(argv)
            return 0, "active\n" if argv[1:] == ["is-active", "ssh.socket"] else "", ""
        if argv[0] == "ss":
            calls.append(argv)
            return 0, "".join("LISTEN 0 4096 [%s]:22 [::]:*\n" % a for a in (LAN_ULA, VPN_ULA)), ""
        return real(argv, timeout)
    L._run = fake_run
    try:
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = L.main(["--sshd-T", t, "--ip-json", os.path.join(tmp, "ip.json"),
                         "--interfaces-json", os.path.join(tmp, "interfaces.json"),
                         "--wg-dir", os.path.join(tmp, "wg"), "--sshd", fake,
                         "--conf", os.path.join(tmp, "60-tuxwall-listen.conf")] + list(args))
    finally:
        L._run = real
    return rc, buf.getvalue(), calls


def t_main():
    tmp = tempfile.mkdtemp(prefix="sshd-listen-")
    conf = os.path.join(tmp, "60-tuxwall-listen.conf")
    restricted = T("%s:22" % LAN_V4, "%s:22" % VPN_V4)
    rc, out, calls = run_main(tmp, restricted, "--no-apply")
    check(rc == 0 and not os.path.exists(conf) and "nothing to do" in out and calls == [],
          "maintenance mode without a drop-in -> nothing created (%r)" % out)
    rc, out, calls = run_main(tmp, restricted, "--init", "--print")
    check(rc == 0 and not os.path.exists(conf) and "ListenAddress [%s]:22" % LAN_ULA in out, "--print writes nothing")
    rc, out, calls = run_main(tmp, restricted, "--init", "--no-apply")
    body = open(conf).read() if os.path.exists(conf) else ""
    check(rc == 0 and "ListenAddress [%s]:22" % LAN_ULA in body and "ListenAddress [%s]:22" % VPN_ULA in body
          and calls == [], "--init creates the drop-in; --no-apply: no systemctl (%r %r)" % (out, calls))
    check(oct(os.stat(conf).st_mode & 0o777) == "0o644", "drop-in mode 0644")
    with_own = restricted + "listenaddress [%s]:22\nlistenaddress [%s]:22\n" % (VPN_ULA, LAN_ULA)
    rc, out, calls = run_main(tmp, with_own)
    check(rc == 0 and "unchanged" in out and calls == [], "re-run: unchanged, listeners untouched (%r)" % out)
    rc, out, calls = run_main(tmp, with_own.replace("%s:22\n" % VPN_V4, "192.0.2.99:22\n"))
    check(rc == 0 and open(conf).read().count("ListenAddress") == 1
          and ["systemctl", "daemon-reload"] in calls and ["systemctl", "restart", "ssh.socket"] in calls,
          "VPN IPv4 dropped by the admin -> our VPN ULA dropped too, listeners updated (%r)" % calls)
    before = open(conf).read()
    rc, out, calls = run_main(tmp, with_own.replace("%s:22\n" % VPN_V4, "192.0.2.99:22\n").replace(
        "[%s]:22\n" % LAN_ULA, "[%s]:22\nlistenaddress [fd00:77:1::2]:22\n" % LAN_ULA), sshd_ok=False)
    check(open(conf).read() == before, "unchanged plan + failing sshd -t -> file untouched")
    # failing sshd -t on a change -> previous file restored
    rc, out, calls = run_main(tmp, restricted + "listenaddress [%s]:22\n" % LAN_ULA, sshd_ok=False)
    check(rc == 1 and open(conf).read() == before and "previous state kept" in out and calls == [],
          "sshd -t fails -> previous drop-in restored, no restart (%r)" % out)
    # admin removes his ListenAddress lines -> our file alone would restrict sshd: removed
    rc, out, calls = run_main(tmp, "port 22\naddressfamily any\nlistenaddress [%s]:22\n" % LAN_ULA)
    check(rc == 0 and not os.path.exists(conf) and "removed" in out, "only our entries left -> drop-in removed")
    # a foreign file at our path is never touched
    with open(conf, "w") as f:
        f.write("ListenAddress 192.0.2.5\n")
    rc, out, calls = run_main(tmp, restricted, "--init")
    check(rc == 0 and open(conf).read() == "ListenAddress 192.0.2.5\n" and "left alone" in out,
          "foreign file at the drop-in path -> left alone")
    os.unlink(conf)
    rc, out, calls = run_main(tmp, T("[::]:22", "0.0.0.0:22"), "--init")
    check(rc == 0 and not os.path.exists(conf) and "every address" in out, "--init on a default sshd -> nothing")


def t_wiring():
    inst = open(os.path.join(ROOT, "tuxwall-install.sh")).read()
    post = open(os.path.join(ROOT, "pkg", "DEBIAN", "postinst")).read()
    check("tuxwall-sshd-listen --init" in inst, "installer runs tuxwall-sshd-listen --init")
    check("tuxwall-sshd-listen" in post and "tuxwall-sshd-listen --init" not in post,
          "postinst maintains only (no --init on upgrades)")
    src = open(SCRIPT).read()
    check("WAN" in src and "fc00::/7" in src, "script documents WAN exclusion / ULA only")
    check(os.access(SCRIPT, os.X_OK), "script is executable in the tree")


for t in (t_plan, t_main, t_wiring):
    try:
        t()
    except Exception as exc:
        import traceback
        traceback.print_exc()
        check(False, "%s raised %r" % (t.__name__, exc))

print("sshd_listen_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
