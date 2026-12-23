#!/usr/bin/env python3
"""pkg/usr/local/lib/tuxwall/wan.sh (tw_wan_dev, tw_wan_devs) and its callers (3.6.0 step 3a-3).

Pure tests with a fake `ip` on PATH (route fixtures), no root, no system files:
- tw_wan_dev and www/includes/wan.py (primary_wan / route_dev) give the same
  device for the same `ip route show default` text: a DHCP line with gateway, two
  defaults with different metrics, PPPoE's "dev ppp0 scope link", "dev wg0", no
  default route (nothing, as before);
- the old rule (field 5) gave "link" for the PPPoE line - the bug this replaces;
- tw_wan_devs lists every default line's device;
- tuxwall-nat-ensure without a pinned WAN masquerades on the device the route
  names (also for PPPoE), and waits / fails as before without a default route;
- tune-suricata.py's default-route device comes from the library;
- every caller (postinst, tuxwall-nat-ensure, tuxwall-nginx-render, both
  tune-suricata.py copies) uses the library and no field-5 parsing is left.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB_DIR = os.path.join(ROOT, "pkg", "usr", "local", "lib", "tuxwall")
WAN_SH = os.path.join(LIB_DIR, "wan.sh")
sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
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


FIXTURES = [  # (name, `ip route show default` text, device)
    ("dhcp", "default via 192.0.2.1 dev enp5s0 proto dhcp src 192.0.2.10 metric 100\n", "enp5s0"),
    ("two defaults", "default via 192.0.2.1 dev enp5s0 proto dhcp src 192.0.2.10 metric 100\n"
                     "default via 198.51.100.1 dev eno1 proto dhcp src 198.51.100.7 metric 200\n", "enp5s0"),
    ("pppoe", "default dev ppp0 scope link\n", "ppp0"),
    ("wireguard", "default dev wg0 scope link\n", "wg0"),
    ("none", "", ""),
    ("tabs", "default\tvia 192.0.2.1\tdev\twan0  proto static\n", "wan0"),
    ("multipath", "default proto static metric 100 \n\tnexthop via 192.0.2.1 dev wan0 weight 1 \n"
                  "\tnexthop via 198.51.100.1 dev wan1 weight 1 \n", "wan0"),   # first next-hop (3b)
]


def fake_ip(d, text):
    """`ip [-4] route show default` prints text; anything else prints nothing."""
    with open(os.path.join(d, "route.txt"), "w") as f:
        f.write(text)
    os.makedirs(os.path.join(d, "fbin"), exist_ok=True)
    p = os.path.join(d, "fbin", "ip")
    with open(p, "w") as f:
        f.write('#!/bin/sh\ncase "$*" in\n  "-4 route show default"|"route show default") cat "%s/route.txt" ;;\n'
                'esac\nexit 0\n' % d)
    os.chmod(p, 0o755)
    return dict(os.environ, PATH=os.path.join(d, "fbin") + ":" + os.environ.get("PATH", ""),
                TUXWALL_LIB_DIR=LIB_DIR)


def sh(env, code):
    return subprocess.run(["sh", "-c", '. "%s"; %s' % (WAN_SH, code)], env=env, capture_output=True, text=True,
                          timeout=20).stdout


def wan_py(text):
    real = (wan.subprocess.run, wan._topology, wan.NETWORK_CONF)
    try:
        wan.subprocess.run = lambda argv, **k: subprocess.CompletedProcess(argv, 0, text, "")
        wan._topology = None
        wan.NETWORK_CONF = "/nonexistent/tuxwall-network.json"
        return wan.primary_wan()
    finally:
        wan.subprocess.run, wan._topology, wan.NETWORK_CONF = real


def t_rule(tmp):
    for name, text, want in FIXTURES:
        d = os.path.join(tmp, "rule-" + name.replace(" ", "-"))
        os.makedirs(d)
        env = fake_ip(d, text)
        got_sh = sh(env, "tw_wan_dev").strip()
        got_py = wan_py(text)
        check(got_sh == want, "tw_wan_dev %s: %r (want %r)" % (name, got_sh, want))
        check(got_py == want and wan.route_dev(text) == want, "wan.py primary_wan %s: %r (want %r)" % (name, got_py, want))
        check(got_sh == got_py, "wan.sh and wan.py agree on %s" % name)
        old = subprocess.run(["sh", "-c", "ip route show default 2>/dev/null | head -1 | awk '{print $5; exit}'"],
                             env=env, capture_output=True, text=True).stdout.strip()
        if name == "pppoe":
            check(old == "link", "the field-5 rule this replaces gave 'link' for PPPoE (%r)" % old)
        elif name in ("dhcp", "two defaults", "none"):
            check(old == want, "supported setups: the new rule gives what field 5 gave (%s)" % name)
    d = os.path.join(tmp, "devs")
    os.makedirs(d)
    env = fake_ip(d, FIXTURES[1][1])
    check(sh(env, "tw_wan_devs").split() == ["enp5s0", "eno1"], "tw_wan_devs: every default line")
    env = fake_ip(d, FIXTURES[6][1])
    check(sh(env, "tw_wan_devs").split() == ["wan0", "wan1"], "tw_wan_devs: multipath next-hops")
    env = fake_ip(d, "")
    check(sh(env, "tw_wan_devs") == "" and sh(env, "tw_wan_dev") == "", "no default route: nothing")


def t_nat_ensure(tmp):
    src = open(os.path.join(ROOT, "pkg", "usr", "local", "sbin", "tuxwall-nat-ensure")).read()
    for name, text, want in (FIXTURES[0], FIXTURES[2], FIXTURES[4]):
        d = os.path.join(tmp, "nat-" + name)
        os.makedirs(d)
        env = fake_ip(d, text)
        for ipt in ("iptables", "ip6tables"):     # both faked: the host's are never run
            with open(os.path.join(d, "fbin", ipt), "w") as f:
                # -S lists a stale clamp (ppp7), the current WAN's own clamp and an unrelated ppp7 rule
                f.write('#!/bin/sh\necho "%s $*" >> "%s/calls"\ncase " $* " in *" -C "*) exit 1 ;;\n'
                        '  *" -S FORWARD "*) echo "-P FORWARD ACCEPT"\n'
                        '    echo "-A FORWARD -o ppp7 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"\n'
                        '    echo "-A FORWARD -o %s -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"\n'
                        '    echo "-A FORWARD -o ppp7 -j ACCEPT" ;;\nesac\nexit 0\n' % (ipt, d, want or "ppp9"))
            os.chmod(os.path.join(d, "fbin", ipt), 0o755)
        script = os.path.join(d, "nat-ensure")
        with open(script, "w") as f:   # no pinned WAN, no interfaces.json: the default route decides
            f.write(src.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                                "export PATH=%s/fbin:/usr/sbin:/usr/bin:/sbin:/bin" % d)
                    .replace("/etc/tuxwall/interfaces.json", os.path.join(d, "no-interfaces.json")))
        env.pop("TUXWALL_WAN_IFACE", None)
        env["TUXWALL_NAT_WAIT"] = "0"
        p = subprocess.run(["sh", script], env=env, capture_output=True, text=True, timeout=30)
        calls = open(os.path.join(d, "calls")).read().splitlines() if os.path.exists(os.path.join(d, "calls")) else []
        if want:
            # failover (3.6.4): the read-only sweep for a stale backup masquerade comes last
            check(calls and calls[-1] == "iptables -w 10 -t nat -S POSTROUTING",
                  "nat-ensure %s: the backup sweep only lists POSTROUTING (%r)" % (name, calls[-1:]))
            calls = calls[:-1]
            check(p.returncode == 0 and calls and calls[-1] == "iptables -w 10 -t nat -A POSTROUTING -o %s -j MASQUERADE" % want,
                  "nat-ensure %s: masquerade on %s (%r)" % (name, want, calls))
            mss = [c for c in calls if "TCPMSS" in c and " -A " in c]
            dels = [c for c in calls if " -D " in c]
            check(sorted(c.split()[0] for c in dels) == ["ip6tables", "iptables"] and all(
                  "-t mangle -D FORWARD -o ppp7 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" in c
                  for c in dels), "nat-ensure %s: only the stale ppp7 clamp removed, v4 + v6 (%r)" % (name, dels))
            if want.startswith("ppp"):
                check(sorted(c.split()[0] for c in mss) == ["ip6tables", "iptables"] and all(
                      "-t mangle -A FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" % want in c
                      for c in mss), "nat-ensure %s: TCP MSS clamped on %s, v4 + v6 (%r)" % (name, want, mss))
            else:
                check(not [c for c in calls if "TCPMSS" in c and " -A " in c], "nat-ensure %s: no MSS clamp on a non-ppp WAN" % name)
        else:
            check(p.returncode == 1 and not calls and "no WAN interface" in p.stderr,
                  "nat-ensure without a default route: no rule, exit 1 as before (%r)" % p.stderr.strip())
    # a line with an MTU set (3.6.4): clamped too, its rule tagged; a tagged rule of a line
    # without an MTU any more is removed; nothing else in FORWARD is touched
    d = os.path.join(tmp, "nat-mtu")
    os.makedirs(d)
    env = fake_ip(d, FIXTURES[0][1])
    wan_dev = FIXTURES[0][2]
    rec = os.path.join(d, "interfaces.json")
    with open(rec, "w") as f:
        json.dump({"wan": {"device": wan_dev, "mode": "dhcp", "mtu": 1400},
                   "wan_backup": [{"device": "bk0", "mode": "dhcp", "mtu": 1428}, {"device": "bk1", "mode": "dhcp"},
                                  {"device": "bk2", "mode": "dhcp", "mtu": 99999}]}, f)
    tagged = "-p tcp -m tcp --tcp-flags SYN,RST SYN -m comment --comment tuxwall-line-mtu -j TCPMSS --clamp-mss-to-pmtu"
    for ipt in ("iptables", "ip6tables"):
        with open(os.path.join(d, "fbin", ipt), "w") as f:
            f.write('#!/bin/sh\necho "%s $*" >> "%s/calls"\ncase " $* " in *" -C "*) exit 1 ;;\n'
                    '  *" -S FORWARD "*) echo "-P FORWARD ACCEPT"\n'
                    '    echo "-A FORWARD -o old9 %s"\n'
                    '    echo "-A FORWARD -o bk0 %s"\n'
                    '    echo "-A FORWARD -o old9 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"\n'
                    '    echo "-A FORWARD -o old9 -j ACCEPT" ;;\nesac\nexit 0\n' % (ipt, d, tagged, tagged))
        os.chmod(os.path.join(d, "fbin", ipt), 0o755)
    script = os.path.join(d, "nat-ensure")
    with open(script, "w") as f:
        f.write(src.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin", "export PATH=%s/fbin:/usr/sbin:/usr/bin:/sbin:/bin" % d)
                .replace("/etc/tuxwall/interfaces.json", rec))
    env.pop("TUXWALL_WAN_IFACE", None)
    env["TUXWALL_NAT_WAIT"] = "0"
    p = subprocess.run(["sh", script], env=env, capture_output=True, text=True, timeout=30)
    calls = open(os.path.join(d, "calls")).read().splitlines()
    adds = sorted(c for c in calls if "TCPMSS" in c and " -A " in c)
    opts = "-p tcp --tcp-flags SYN,RST SYN -m comment --comment tuxwall-line-mtu -j TCPMSS --clamp-mss-to-pmtu"
    want = sorted("%s -w 10 -t mangle -A FORWARD -o %s %s" % (i, dv, opts) for i in ("iptables", "ip6tables") for dv in (wan_dev, "bk0"))
    check(p.returncode == 0 and adds == want, "nat-ensure, MTU set: the WAN and the backup with an MTU are clamped, tagged (%r)" % adds)
    dels = sorted(c for c in calls if " -D " in c)
    check(dels == sorted("%s -w 10 -t mangle -D FORWARD -o old9 %s" % (i, opts) for i in ("iptables", "ip6tables")),
          "nat-ensure, MTU set: only the tagged rule of a line without an MTU is removed (%r)" % dels)
    check("TCP MSS clamped to the path MTU on bk0" in p.stdout, "nat-ensure says what it clamped")

    d = os.path.join(tmp, "nat-nolib")
    os.makedirs(d)
    env = fake_ip(d, FIXTURES[0][1])
    env["TUXWALL_LIB_DIR"] = os.path.join(d, "missing")
    env["TUXWALL_WAN_IFACE"] = "eth9"
    for ipt in ("iptables", "ip6tables"):
        with open(os.path.join(d, "fbin", ipt), "w") as f:
            f.write('#!/bin/sh\ncase " $* " in *" -C "*) exit 0 ;; esac\nexit 0\n')
        os.chmod(os.path.join(d, "fbin", ipt), 0o755)
    script = os.path.join(d, "nat-ensure")
    with open(script, "w") as f:
        f.write(src.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                            "export PATH=%s/fbin:/usr/sbin:/usr/bin:/sbin:/bin" % d))
    p = subprocess.run(["sh", script], env=env, capture_output=True, text=True, timeout=30)
    check(p.returncode == 0 and "missing" in p.stderr,
          "nat-ensure with the library missing: says so, a pinned WAN still works (%r)" % p.stderr.strip())


def t_nat_backup(tmp):
    """3.6.4 failover: the backup line gets its own tagged masquerade; a tagged rule of a line
    that is no longer the backup is removed (only that rule); a single-WAN record adds none."""
    src = open(os.path.join(ROOT, "pkg", "usr", "local", "sbin", "tuxwall-nat-ensure")).read()
    for name, rec, want_add, want_del in (
            ("backup", {"wan": {"device": "eth0", "mode": "dhcp"}, "wan_backup": [{"device": "eth3", "mode": "dhcp"}]},
             ["-o eth0 -j MASQUERADE", "-o eth3 -m comment --comment tuxwall-wan-backup -j MASQUERADE"],
             ["-o eth7 -m comment --comment tuxwall-wan-backup -j MASQUERADE"]),
            ("single WAN", {"wan": {"device": "eth0", "mode": "dhcp"}}, ["-o eth0 -j MASQUERADE"],
             ["-o eth3 -m comment --comment tuxwall-wan-backup -j MASQUERADE",
              "-o eth7 -m comment --comment tuxwall-wan-backup -j MASQUERADE"]),
            ("backup removed", {"wan": {"device": "eth0", "mode": "dhcp"}}, ["-o eth0 -j MASQUERADE"], None)):
        d = os.path.join(tmp, "natbk-" + name.replace(" ", "_").replace(",", ""))
        os.makedirs(d)
        env = fake_ip(d, FIXTURES[0][1])
        conf = os.path.join(d, "interfaces.json")
        with open(conf, "w") as f:
            json.dump(rec, f)
        stale = ("-A POSTROUTING -o eth7 -m comment --comment tuxwall-wan-backup -j MASQUERADE"
                 if want_del is not None else "")
        for ipt in ("iptables", "ip6tables"):
            with open(os.path.join(d, "fbin", ipt), "w") as f:
                f.write('#!/bin/sh\necho "%s $*" >> "%s/calls"\ncase " $* " in *" -C "*) exit 1 ;;\n'
                        '  *" -S POSTROUTING "*) echo "-P POSTROUTING ACCEPT"\n'
                        '    echo "-A POSTROUTING -o eth0 -j MASQUERADE"\n'
                        '    echo "-A POSTROUTING -o eth3 -m comment --comment tuxwall-wan-backup -j MASQUERADE"\n'
                        '    echo "%s"\n'
                        '    echo "-A POSTROUTING -s 10.9.0.0/24 -o eth7 -j MASQUERADE" ;;\nesac\nexit 0\n'
                        % (ipt, d, stale))
            os.chmod(os.path.join(d, "fbin", ipt), 0o755)
        script = os.path.join(d, "nat-ensure")
        with open(script, "w") as f:
            f.write(src.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                                "export PATH=%s/fbin:/usr/sbin:/usr/bin:/sbin:/bin" % d)
                    .replace("/etc/tuxwall/interfaces.json", conf))
        env.pop("TUXWALL_WAN_IFACE", None)
        env["TUXWALL_NAT_WAIT"] = "0"
        p = subprocess.run(["sh", script], env=env, capture_output=True, text=True, timeout=30)
        calls = open(os.path.join(d, "calls")).read().splitlines() if os.path.exists(os.path.join(d, "calls")) else []
        adds = [c.split(" -A POSTROUTING ", 1)[1] for c in calls if " -t nat -A POSTROUTING " in c]
        dels = [c.split(" -D POSTROUTING ", 1)[1] for c in calls if " -t nat -D POSTROUTING " in c]
        check(p.returncode == 0 and adds == want_add, "nat-ensure %s: masquerade rules added %r (%s)" % (name, adds, p.stderr[-200:]))
        if want_del is None:      # the backup's own tagged rule (eth3) is stale once it is removed
            want_del = ["-o eth3 -m comment --comment tuxwall-wan-backup -j MASQUERADE"]
        # only tagged rules of lines that are not the backup go; the untagged ones stay
        check(dels == want_del, "nat-ensure %s: removed exactly %r (%r)" % (name, want_del, dels))
        check(not [c for c in calls if c.startswith("ip6tables") and " -t nat " in c],
              "nat-ensure %s: IPv6 NAT never touched" % name)


def t_tune_suricata(tmp):
    for path in ("scripts/tune-suricata.py", "pkg/usr/local/share/tuxwall/scripts/tune-suricata.py"):
        d = os.path.join(tmp, "ts-" + path.replace("/", "_"))
        os.makedirs(d)
        env = fake_ip(d, FIXTURES[2][1])
        code = ("import importlib.util, sys; s = importlib.util.spec_from_file_location('ts', %r); "
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); print(m._default_dev())"
                % os.path.join(ROOT, path))
        p = subprocess.run([sys.executable, "-B", "-c", code], env=env, capture_output=True, text=True, timeout=30)
        check(p.stdout.strip() == "ppp0", "%s: the default-route device from wan.sh (%r %r)" % (path, p.stdout, p.stderr[-200:]))


def t_callers():
    callers = {
        "pkg/DEBIAN/postinst": 4,
        "pkg/usr/local/sbin/tuxwall-nat-ensure": 1,
        "scripts/tuxwall-nginx-render": 1,
        "scripts/tune-suricata.py": 1,
        "pkg/usr/local/share/tuxwall/scripts/tune-suricata.py": 1,
    }
    for path, n in callers.items():
        src = open(os.path.join(ROOT, path)).read()
        uses = len(re.findall(r"\btw_wan_devs?\b", src)) - len(re.findall(r"tw_wan_devs?\(\) *\{", src))
        check("wan.sh" in src and uses >= n, "%s sources wan.sh and uses it (%d)" % (path, uses))
        check(not re.search(r"route show default[^\n]*print \$5", src), "%s: no field-5 parsing left" % path)
    check(open(os.path.join(ROOT, "scripts/tune-suricata.py")).read()
          == open(os.path.join(ROOT, "pkg/usr/local/share/tuxwall/scripts/tune-suricata.py")).read(),
          "the two tune-suricata.py copies are identical")
    text = open(WAN_SH).read()
    check(not re.search(r"\b(python3?|jq|bash)\b", re.sub(r"#.*", "", text)), "wan.sh: POSIX sh + ip + awk only")
    check(subprocess.run(["sh", "-n", WAN_SH]).returncode == 0, "wan.sh parses with sh -n")


def main():
    tmp = tempfile.mkdtemp(prefix="tw-wan-sh-")
    try:
        t_rule(tmp)
        t_nat_ensure(tmp)
        t_nat_backup(tmp)
        t_tune_suricata(tmp)
        t_callers()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("wan_sh_check: %d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
