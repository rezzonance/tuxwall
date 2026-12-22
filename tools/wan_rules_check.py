#!/usr/bin/env python3
"""The WAN-device rules of the helpers that keep their own copy (3.6.0 step 3a-3b).

The root helpers run outside the web root (the tripwire engine guards it; kea-iface,
wan-rs and nginx-listen run as root from hooks / at boot), so they do not import
www/includes/wan.py; devicewatch keeps its rule too. Each one is pinned here against
wan.py's reference rules on the same route fixtures (v4 and v6, text and JSON):

  tuxwall-tripwire wan_ifaces  == route_text_devices(v4 + v6)   (role first; lo, @ and bad names dropped)
  tuxwall-kea-iface wan_devices == set(route_text_devices(v4 + v6)) | role
  tuxwall-wan-rs has_v6_default(dev) == dev in route_text_devices(v6)
  tuxwall-nginx-listen default_route_dev == first_route_device(json v4)
  devicewatch default_route_devs == set(route_json_devices(json v4 + v6))
  wan.sh tw_wan_devs == route_text_devices(v4)
  pkg/usr/local/sbin/opencanary-render-conf wan_iface (no role) == route_dev(v4)

WAN failover (3.7.0): the backup line ("wan_backup" in interfaces.json) is a WAN for every
containment helper - the tripwire's wan_ifaces and kea-iface's wan_devices list it next to
the role even when it has no default route in the main table (standby), and a single-WAN
record adds nothing.

QUIRK pinned: the JSON readers (devicewatch, nginx-listen) do not see the devices of a
multipath default route (they sit in "nexthops"); the text readers do. Step 3b decides.
Pure: fake readings, the tripwire engine in a scratch root, no root, no system files.
"""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INC = os.path.join(ROOT, "www", "includes")
SBIN = os.path.join(ROOT, "pkg", "usr", "local", "sbin")
LIB_DIR = os.path.join(ROOT, "pkg", "usr", "local", "lib", "tuxwall")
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


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


# (name, v4 text, v4 json, v6 text, v6 json)
FIXTURES = [
    ("dhcp + ra",
     "default via 192.0.2.1 dev enp5s0 proto dhcp src 192.0.2.10 metric 100\n",
     [{"dst": "default", "gateway": "192.0.2.1", "dev": "enp5s0", "prefsrc": "192.0.2.10"}],
     "default via fe80::1 dev enp5s0 proto ra metric 1024 expires 1799sec pref medium\n",
     [{"dst": "default", "gateway": "fe80::1", "dev": "enp5s0"}]),
    ("two defaults",
     "default via 192.0.2.1 dev enp5s0 proto dhcp metric 100\ndefault via 198.51.100.1 dev eno1 proto dhcp metric 200\n",
     [{"dst": "default", "gateway": "192.0.2.1", "dev": "enp5s0"}, {"dst": "default", "gateway": "198.51.100.1", "dev": "eno1"}],
     "", []),
    ("pppoe", "default dev ppp0 scope link\n", [{"dst": "default", "dev": "ppp0", "scope": "link"}],
     "default dev ppp0 metric 1024 pref medium\n", [{"dst": "default", "dev": "ppp0"}]),
    ("v6 only on another port", "", [], "default via fe80::1 dev wan6 proto ra\n",
     [{"dst": "default", "gateway": "fe80::1", "dev": "wan6"}]),
    ("none", "", [], "", []),
    ("multipath",
     "default proto static metric 100 \n\tnexthop via 192.0.2.1 dev wan0 weight 1 \n\tnexthop via 198.51.100.1 dev wan1 weight 1 \n",
     [{"dst": "default", "protocol": "static", "metric": 100, "nexthops": [
         {"gateway": "192.0.2.1", "dev": "wan0", "weight": 1}, {"gateway": "198.51.100.1", "dev": "wan1", "weight": 1}]}],
     "", []),
]


def answer(fx, argv):
    """The fake reading for an `ip` argv (text or -j, -4 or -6)."""
    _n, t4, j4, t6, j6 = fx
    a = [x for x in argv if x not in ("ip", "netns", "exec")]
    v6 = "-6" in a
    if "-j" in a:
        return json.dumps(j6 if v6 else j4)
    return t6 if v6 else t4


def ref_text(fx):
    return wan.route_text_devices(fx[1] + fx[3])


def t_tripwire(tmp):
    for k in [k for k in os.environ if k.startswith("TUXWALL_TRIPWIRE_")]:
        del os.environ[k]
    os.environ["TUXWALL_TRIPWIRE_ROOT"] = os.path.join(tmp, "tw-root")      # sandbox: INTERFACES_CONF absent
    E = load("tw_engine_wanrules", os.path.join(SBIN, "tuxwall-tripwire"))
    assert E.STUB_FIREWALL and not E.NETNS
    real = E.subprocess.run
    try:
        for fx in FIXTURES:
            E.subprocess.run = lambda argv, **k: subprocess.CompletedProcess(argv, 0, answer(fx, argv), "")
            got = E.wan_ifaces()
            check(got == ref_text(fx), "tripwire wan_ifaces %s: %r == wan.route_text_devices %r" % (fx[0], got, ref_text(fx)))
        fx = ("odd names", "default dev lo scope link\ndefault dev veth0@if3 scope link\n", [], "", [])
        E.subprocess.run = lambda argv, **k: subprocess.CompletedProcess(argv, 0, answer(fx, argv), "")
        check(E.wan_ifaces() == ["veth0"], "tripwire: lo dropped, @peer stripped (its own filter)")
        # 3.7.0: the backup line is contained like the primary (standby: no route of its own)
        os.makedirs(os.path.dirname(E.INTERFACES_CONF), exist_ok=True)
        with open(E.INTERFACES_CONF, "w") as f:
            json.dump({"wan": {"device": "enp5s0", "mode": "dhcp"},
                       "wan_backup": [{"device": "lte0", "mode": "dhcp"}]}, f)
        E.subprocess.run = lambda argv, **k: subprocess.CompletedProcess(argv, 0, answer(FIXTURES[0], argv), "")
        check(E.wan_ifaces() == ["enp5s0", "lte0"], "tripwire wan_ifaces: role + backup line (%r)" % E.wan_ifaces())
        with open(E.INTERFACES_CONF, "w") as f:
            json.dump({"wan": {"device": "enp5s0", "mode": "dhcp"}}, f)
        check(E.wan_ifaces() == ["enp5s0"], "tripwire wan_ifaces: a single-WAN record adds nothing")
        with open(E.INTERFACES_CONF, "w") as f:
            json.dump({"wan": {"device": "enp5s0"}, "wan_backup": [{"device": "bad name;"}, "x"]}, f)
        check(E.wan_ifaces() == ["enp5s0"], "tripwire wan_ifaces: a malformed backup entry is ignored")
        os.unlink(E.INTERFACES_CONF)
    finally:
        E.subprocess.run = real
        del os.environ["TUXWALL_TRIPWIRE_ROOT"]


def t_kea_iface():
    K = load("tw_kea_iface_wanrules", os.path.join(SBIN, "tuxwall-kea-iface"))
    for fx in FIXTURES:
        env = K.Env.__new__(K.Env)

        class HE:
            @staticmethod
            def interfaces_json():
                return {}
        env.health_env = HE()
        env.run = lambda args, timeout=30, fx=fx: answer(fx, args)
        got = env.wan_devices()
        check(got == set(ref_text(fx)), "kea-iface wan_devices %s: %r" % (fx[0], sorted(got)))
    env.health_env.interfaces_json = staticmethod(lambda: {"wan": {"device": "wanX"}})
    check("wanX" in env.wan_devices(), "kea-iface: the interfaces.json role is added")
    env.health_env.interfaces_json = staticmethod(lambda: {"wan": {"device": "wanX"},
                                                           "wan_backup": [{"device": "lte0", "mode": "dhcp"}]})
    env.run = lambda args, timeout=30: ""
    check(env.wan_devices() == {"wanX", "lte0"}, "kea-iface wan_devices: role + backup line, never served (%r)"
          % sorted(env.wan_devices()))


def t_wan_rs():
    R = load("tw_wan_rs_wanrules", os.path.join(SBIN, "tuxwall-wan-rs"))
    real = R.subprocess.run
    try:
        for fx in FIXTURES:
            R.subprocess.run = lambda argv, **k: subprocess.CompletedProcess(argv, 0, answer(fx, argv), "")
            for dev in ("enp5s0", "wan6", "ppp0", "eno1"):
                check(R.has_v6_default(dev) == (dev in wan.route_text_devices(fx[3])),
                      "wan-rs has_v6_default(%s) %s" % (dev, fx[0]))
    finally:
        R.subprocess.run = real


def t_nginx_listen():
    N = load("tw_nginx_listen_wanrules", os.path.join(SBIN, "tuxwall-nginx-listen"))
    real = N.subprocess.run
    try:
        for fx in FIXTURES:
            N.subprocess.run = lambda argv, **k: subprocess.CompletedProcess(argv, 0, answer(fx, argv), "")
            got = N.default_route_dev()
            check(got == wan.first_route_device(fx[2]), "nginx-listen default_route_dev %s: %r" % (fx[0], got))
    finally:
        N.subprocess.run = real


def t_devicewatch():
    import devicewatch as D
    real = D.run_json_cmd
    try:
        for fx in FIXTURES:
            D.run_json_cmd = lambda args, timeout=10, fx=fx: json.loads(answer(fx, args))
            got = D.Sources.default_route_devs()
            check(got == set(wan.route_json_devices(fx[2] + fx[4])), "devicewatch default_route_devs %s: %r" % (fx[0], sorted(got)))
    finally:
        D.run_json_cmd = real
    mp = FIXTURES[-1]
    check(wan.route_json_devices(mp[2]) == [] and wan.route_text_devices(mp[1]) == ["wan0", "wan1"],
          "QUIRK multipath: the JSON readers see no device, the text readers both next-hops (3b)")


def t_canary_render():
    R = load("tw_canary_render_wanrules", os.path.join(ROOT, "pkg", "usr", "local", "sbin", "opencanary-render-conf"))
    real_run, real_open = R.subprocess.run if hasattr(R, "subprocess") else subprocess.run, getattr(R, "open", None)
    import builtins

    def no_roles(path, *a, **k):
        if str(path) == "/etc/tuxwall/interfaces.json":
            raise FileNotFoundError(path)
        return builtins.open(path, *a, **k)
    try:
        R.open = no_roles
        for fx in FIXTURES:
            subprocess.run = lambda argv, **k: subprocess.CompletedProcess(argv, 0, answer(fx, argv), "")
            got = R.wan_iface()
            check(got == wan.route_dev(fx[1]), "canary renderer wan_iface %s (no role): %r == wan.route_dev %r"
                  % (fx[0], got, wan.route_dev(fx[1])))
    finally:
        subprocess.run = real_run
        if real_open is None:
            del R.open
        else:
            R.open = real_open


def t_wan_sh(tmp):
    for fx in FIXTURES:
        d = os.path.join(tmp, "sh-" + fx[0].replace(" ", "-"))
        os.makedirs(os.path.join(d, "fbin"))
        with open(os.path.join(d, "route.txt"), "w") as f:
            f.write(fx[1])
        with open(os.path.join(d, "fbin", "ip"), "w") as f:
            f.write('#!/bin/sh\n[ "$*" = "-4 route show default" ] && cat "%s/route.txt"\nexit 0\n' % d)
        os.chmod(os.path.join(d, "fbin", "ip"), 0o755)
        env = dict(os.environ, PATH=os.path.join(d, "fbin") + ":" + os.environ.get("PATH", ""))
        out = subprocess.run(["sh", "-c", '. "%s/wan.sh"; tw_wan_devs' % LIB_DIR], env=env, capture_output=True,
                             text=True, timeout=20).stdout.split()
        dedup = [x for i, x in enumerate(out) if x not in out[:i]]
        check(dedup == wan.route_text_devices(fx[1]), "wan.sh tw_wan_devs %s: %r" % (fx[0], out))


def main():
    tmp = tempfile.mkdtemp(prefix="tw-wan-rules-")
    try:
        t_tripwire(tmp)
        t_kea_iface()
        t_wan_rs()
        t_nginx_listen()
        t_devicewatch()
        t_canary_render()
        t_wan_sh(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("wan_rules_check: %d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
