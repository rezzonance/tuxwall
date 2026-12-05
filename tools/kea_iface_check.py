#!/usr/bin/env python3
"""Kea and a LAN port that comes up later (pkg/usr/local/sbin/tuxwall-kea-iface
+ the networkd-dispatcher hook routable.d/50-tuxwall-kea-iface, 3.4.3), pure:

  python3 tools/kea_iface_check.py

The decision (Kea serves the interface? the WAN? Kea active? socket there
already / after Kea's own settle time? IPv4 address? debounce), the repair
order (control socket config-reload, then systemctl reload-or-restart), the
log lines, the socket signal = svc_health.check_kea's (fixtures), the control
socket path from kea-dhcp4.conf, the Kea command over a real unix socket in a
temp dir (a fake Kea), argument checks, the hook script and the packaging
(executable, postinst chmod, deb list). No command runs on the host.
Documentation addresses only.
"""
import importlib.machinery
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INC = os.path.join(ROOT, "www", "includes")
TOOL = os.path.join(ROOT, "pkg", "usr", "local", "sbin", "tuxwall-kea-iface")
HOOK = os.path.join(ROOT, "pkg", "usr", "lib", "networkd-dispatcher", "routable.d", "50-tuxwall-kea-iface")
sys.dont_write_bytecode = True
sys.path.insert(0, INC)

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


def load():
    loader = importlib.machinery.SourceFileLoader("tw_kea_iface", TOOL)
    spec = importlib.util.spec_from_loader("tw_kea_iface", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


K = load()
import svc_health as H  # noqa: E402

LAN, IOT, SPARE, WAN = "lan0", "lan0.10", "spare0", "wan0"
KEA = {"Dhcp4": {"interfaces-config": {"interfaces": [LAN, IOT + "/198.51.100.1", SPARE]},
                 "control-socket": {"socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl-socket"}}}
IFJSON = {"wan": {"device": WAN, "mode": "dhcp"},
          "lan": {"device": LAN, "address": "192.0.2.1/24", "dhcp": True},
          "opt": [{"id": "opt1", "name": "IoT", "device": IOT, "dhcp": True},
                  {"id": "opt2", "name": "OPT2", "device": SPARE, "dhcp": True}]}
PKT_ALL = ('p_raw UNCONN 0 0 *:lan0 * users:(("kea-dhcp4",pid=700,fd=17))\n'
           'p_raw UNCONN 0 0 *:lan0.10 * users:(("kea-dhcp4",pid=700,fd=19))\n'
           'p_raw UNCONN 0 0 *:spare0 * users:(("kea-dhcp4",pid=700,fd=21))\n'
           'p_raw UNCONN 0 0 *:spare0 * users:(("zeek",pid=900,fd=3))\n')
PKT_NO_SPARE = "\n".join(line for line in PKT_ALL.splitlines() if not ("spare0" in line and "kea" in line)) + "\n"
IPJ = [{"ifname": LAN, "addr_info": [{"family": "inet", "local": "192.0.2.1"}]},
       {"ifname": IOT, "addr_info": [{"family": "inet", "local": "198.51.100.1"}]},
       {"ifname": SPARE, "addr_info": [{"family": "inet", "local": "203.0.113.1"}]},
       {"ifname": WAN, "addr_info": [{"family": "inet", "local": "192.0.2.200"}]}]


class FakeHealth(H.Env):
    """svc_health's Env on fixtures; the Kea "process" can open sockets."""

    def __init__(self, world):
        self.w = world

    def run(self, args, timeout=8):
        if args[:3] == ["ss", "-H", "-0"]:
            return self.w["pkt"]
        if args[:3] == ["ss", "-H", "-lunp"]:
            return ""
        raise AssertionError("unexpected command %r" % (args,))

    def unit(self, name):
        return {"active": self.w["kea_active"], "sub": "running", "restarts": 0, "main_pid": 700,
                "active_enter": 10.0}

    def ip_addr(self):
        return self.w["ipj"]

    def link(self, iface):
        return self.w["links"].get(iface, "missing")

    def kea_conf(self):
        return self.w["kea"]

    def interfaces_json(self):
        return self.w["ifjson"]


class FakeEnv(K.Env):
    def __init__(self, **kw):
        self.w = {"pkt": kw.get("pkt", PKT_NO_SPARE), "kea_active": kw.get("kea_active", "active"),
                  "ipj": kw.get("ipj", IPJ), "kea": kw.get("kea", KEA), "ifjson": kw.get("ifjson", IFJSON),
                  "links": kw.get("links", {LAN: "up", IOT: "up", SPARE: "up", WAN: "up"})}
        super().__init__(health=H)
        self.health_env = FakeHealth(self.w)
        self.routes = kw.get("routes", "default via 192.0.2.254 dev wan0 proto dhcp\n")
        self.reload_answer = kw.get("reload_answer", {"result": 0, "text": "Configuration successful."})
        self.reload_opens = kw.get("reload_opens", True)
        self.restart_opens = kw.get("restart_opens", True)
        self.opens_after = kw.get("opens_after", None)      # Kea opens it by itself after N polls
        self.restart_rc = kw.get("restart_rc", 0)
        self.t = 1000.0
        self.stamps = {}
        self.logs, self.calls, self.slept = [], [], 0
        self.locked = 0

    def run(self, args, timeout=30):
        if args[:2] == ["ip", "-4"]:
            return self.routes
        if args[:2] == ["ip", "-6"]:
            return ""
        raise AssertionError("unexpected command %r" % (args,))

    def _open(self):
        self.w["pkt"] = PKT_ALL

    def kea_command(self, path, command):
        self.calls.append(("kea", path, command))
        if isinstance(self.reload_answer, Exception):
            raise self.reload_answer
        if self.reload_answer.get("result") == 0 and self.reload_opens:
            self._open()
        return self.reload_answer

    def systemctl(self, *args):
        self.calls.append(("systemctl",) + args)
        if self.restart_rc == 0 and self.restart_opens:
            self._open()
        return self.restart_rc

    def now(self):
        return self.t

    def sleep(self, s):
        self.slept += s
        self.t += s
        if self.opens_after is not None and self.slept >= self.opens_after:
            self._open()

    def log(self, line):
        self.logs.append(line)

    def lock(self, state_dir):
        self.locked += 1
        return None

    def last_attempt(self, state_dir, iface):
        return self.stamps.get(iface, 0.0)

    def mark_attempt(self, state_dir, iface, when):
        self.stamps[iface] = when


def t_decisions():
    e = FakeEnv()
    check(e.socket_status(LAN) == "ok" and e.socket_status(SPARE) == "fail" and e.socket_status("x9") == "none",
          "socket signal = svc_health.check_kea (Kea's packet socket; zeek's never counts)")
    check(e.targets() == [LAN, IOT, SPARE] and e.wan_devices() == {WAN}, "targets from Kea's config, WAN from both")
    check(K.handle("eth9", FakeEnv()) == "not-served", "an interface Kea does not serve: nothing")
    wan_served = dict(KEA, Dhcp4=dict(KEA["Dhcp4"], **{"interfaces-config": {"interfaces": ["*"]}}))
    e = FakeEnv(kea=wan_served, ifjson=dict(IFJSON, opt=IFJSON["opt"] + [{"id": "x", "device": WAN, "dhcp": True}]))
    check(K.handle(WAN, e) == "wan" and not e.calls, "never for the WAN (even if Kea's config names it)")
    e = FakeEnv(routes="default via 192.0.2.254 dev spare0\n")
    check(K.handle(SPARE, e) == "wan" and not e.calls, "never for the default-route interface")
    e = FakeEnv(kea_active="activating")
    check(K.handle(SPARE, e) == "kea-inactive" and not e.calls and e.locked == 0, "Kea not active: nothing")
    e = FakeEnv()
    check(K.handle(LAN, e) == "ok" and not e.calls and not e.logs, "socket present: nothing, no log line")
    e = FakeEnv(opens_after=4)
    check(K.handle(SPARE, e) == "ok" and not e.calls and e.slept == 4,
          "Kea opens it by itself within the settle time: no reload")
    e = FakeEnv(links={LAN: "up", IOT: "up", SPARE: "nocarrier"})
    check(K.handle(SPARE, e) == "no-carrier" and not e.calls, "no carrier (flapped down again): nothing")
    e = FakeEnv(ipj=[d for d in IPJ if d["ifname"] != SPARE])
    check(K.handle(SPARE, e) == "no-address" and not e.calls and "without its IPv4 address" in e.logs[-1],
          "no IPv4 address: logged, no reload (Kea could not serve it)")


def t_repair():
    e = FakeEnv()
    r = K.handle(SPARE, e)
    check(r == "reloaded" and e.calls == [("kea", "/run/kea/kea4-ctrl-socket", "config-reload")],
          "missing socket: config-reload over the control socket (%r, %r)" % (r, e.calls))
    check(e.slept == K.SETTLE and e.locked == 1, "waited Kea's settle time first, under the lock")
    check(len(e.logs) == 1 and "spare0" in e.logs[0] and "config-reload" in e.logs[0], "one log line (%r)" % e.logs)
    # debounce: the port flaps again within a minute and Kea lost the socket
    e.w["pkt"] = PKT_NO_SPARE
    e.calls.clear()
    e.t += 30
    check(K.handle(SPARE, e) == "debounced" and not e.calls and "not again yet" in e.logs[-1],
          "again within 60 s: debounced, logged")
    e.t += 61
    check(K.handle(SPARE, e) == "reloaded" and len(e.calls) == 1, "after 60 s: again")
    check(K.handle(IOT, FakeEnv(pkt=PKT_ALL.replace("lan0.10", "lanX"))) == "reloaded",
          "debounce is per interface")
    # config-reload not enough / refused / no control socket -> systemctl reload-or-restart
    e = FakeEnv(reload_opens=False)
    check(K.handle(SPARE, e) == "restarted" and e.calls[-1] == ("systemctl", "reload-or-restart", "kea-dhcp4-server")
          and "config-reload did not open a socket" in e.logs[-1], "reload without a socket -> restart (%r)" % e.logs)
    e = FakeEnv(reload_answer={"result": 1, "text": "Config reload failed"})
    check(K.handle(SPARE, e) == "restarted" and "Config reload failed" in e.logs[-1], "reload error -> restart")
    e = FakeEnv(reload_answer=OSError("No such file or directory"))
    check(K.handle(SPARE, e) == "restarted" and "control socket" in e.logs[-1], "socket unreachable -> restart")
    nocs = {"Dhcp4": {k: v for k, v in KEA["Dhcp4"].items() if k != "control-socket"}}
    e = FakeEnv(kea=nocs)
    check(K.handle(SPARE, e) == "restarted" and e.calls == [("systemctl", "reload-or-restart", "kea-dhcp4-server")]
          and "no control socket" in e.logs[-1], "no control socket configured -> restart only")
    e = FakeEnv(reload_opens=False, restart_opens=False)
    check(K.handle(SPARE, e) == "failed" and "still no DHCP socket" in e.logs[-1], "nothing helps: logged, exit 0")
    e = FakeEnv(reload_opens=False, restart_rc=5)
    check(K.handle(SPARE, e) == "failed" and "rc 5" in e.logs[-1], "systemctl failed: logged")
    e = FakeEnv()
    check(K.handle(SPARE, e, dry=True) == "would-reload" and not e.calls and not e.stamps, "--dry-run: nothing done")


def t_control_socket():
    check(K.control_socket(KEA) == "/run/kea/kea4-ctrl-socket", "control-socket path")
    check(K.control_socket({"Dhcp4": {"control-sockets": [{"socket-type": "http", "socket-port": 8000},
                                                          {"socket-type": "unix", "socket-name": "kea4.sock"}]}})
          == "/run/kea/kea4.sock", "Kea 3 control-sockets list, relative name under /run/kea")
    check(K.control_socket({}) == "" and K.control_socket({"Dhcp4": {"control-socket": "x"}}) == "",
          "none / malformed -> ''")
    d = tempfile.mkdtemp(prefix="kea-ctl-")
    path = os.path.join(d, "ctl")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    got = []

    def serve():
        c, _a = srv.accept()
        got.append(json.loads(c.recv(4096).decode()))
        msg = json.dumps({"result": 0, "text": "Configuration successful."}).encode()
        c.sendall(msg[:10])
        c.sendall(msg[10:])
        c.close()
    th = threading.Thread(target=serve, daemon=True)
    th.start()
    ans = K.Env.kea_command(None, path, "config-reload")
    th.join(5)
    srv.close()
    check(got == [{"command": "config-reload"}] and ans == {"result": 0, "text": "Configuration successful."},
          "Kea command over a unix socket (answer in pieces)")
    check(K._answer([{"result": 0}]) == {"result": 0}, "list-wrapped answer")
    try:
        K.Env.kea_command(None, os.path.join(d, "missing"), "config-reload")
        check(False, "missing socket raises OSError")
    except OSError:
        check(True, "missing socket raises OSError")


def t_cli_hook_pkg():
    for bad in ([], ["a", "b"], ["../x"], ["eth0/1"], ["-x"], ["a" * 16]):
        check(K.main(bad) == 2, "refused argument %r" % (bad,))
    src = open(TOOL).read()
    check("sys.dont_write_bytecode = True" in src and "svc_health" in src, "no bytecode; svc_health's signal")
    hook = open(HOOK).read()
    check(hook.startswith("#!/bin/sh") and 'tuxwall-kea-iface "$IFACE" >/dev/null 2>&1 &' in hook
          and "exit 0" in hook, "hook runs the helper in the background, never blocks")
    check(subprocess.run(["sh", "-n", HOOK]).returncode == 0, "hook: sh -n")
    r = subprocess.run(["sh", HOOK], env={"PATH": "/usr/bin:/bin"}, capture_output=True)
    check(r.returncode == 0, "hook without IFACE: exit 0")
    check(os.access(TOOL, os.X_OK) and os.access(HOOK, os.X_OK), "helper + hook executable in the tree")
    post = open(os.path.join(ROOT, "pkg", "DEBIAN", "postinst")).read()
    check("/usr/local/sbin/tuxwall-kea-iface" in post and "routable.d/50-tuxwall-kea-iface" in post,
          "postinst: exec-bit insurance for helper + hook")
    deb = open(os.path.join(ROOT, "tools", "deb_contents_check.py")).read()
    check('"./usr/local/sbin/tuxwall-kea-iface": "-rwxr-xr-x"' in deb
          and '"./usr/lib/networkd-dispatcher/routable.d/50-tuxwall-kea-iface": "-rwxr-xr-x"' in deb,
          "deb_contents_check lists helper + hook (0755)")


for t in (t_decisions, t_repair, t_control_socket, t_cli_hook_pkg):
    try:
        t()
    except Exception as exc:
        import traceback
        traceback.print_exc()
        check(False, "%s raised %r" % (t.__name__, exc))

print("kea_iface_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
