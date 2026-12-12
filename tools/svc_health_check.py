#!/usr/bin/env python3
"""Service health incidents (www/includes/svc_health.py + the api_server
glue), pure:

  python3 tools/svc_health_check.py

Kea DHCP sockets from `ss` fixtures (healthy, a missing interface, an
unplugged spare port, a stranger on port 67, udp socket type, Kea not
active), Unbound listen addresses from a config tree with include globs
and DNS probes through stubs (answer / timeout / wrong id) plus one real
loopback UDP responder, nginx states, the Monitor timing (boot and
service-start grace, two strikes, resolve, interval, restart loops), and
SSH on the LAN address (socket activation, wildcard, a stranger, the canary
on the WAN address, sshd's own port, the ULA info row, Monitor timing),
the incident path: steps + push-only through the reconciler (hidden from
the bell, still pushed with [RESOLVED]), the "What to do" lines in the
push text and the notify_web_down alert setting. Temp files only; no
command runs on the host and nothing leaves the loopback interface.
Documentation addresses only.
"""
import importlib.util
import json
import os
import socket
import struct
import sys
import tempfile
import threading

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INC_DIR = os.path.join(ROOT_DIR, "www", "includes")
sys.dont_write_bytecode = True
sys.path.insert(0, INC_DIR)

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


import svc_health as H  # noqa: E402

LAN, IOT, SPARE = "lan0", "lan0.10", "spare0"
LAN_IP, IOT_IP, VPN_IP = "192.0.2.1", "198.51.100.1", "203.0.113.1"

# ss output as on a healthy router (Kea raw sockets; zeek/suricata/networkd
# packet sockets on the same interfaces must not count)
SS_PKT_OK = """\
p_raw UNCONN 0      0      [35020]:wan0      * users:(("systemd-network",pid=1540,fd=35))
p_raw UNCONN 0      0            *:lan0      * users:(("zeek",pid=2487,fd=33))
p_raw UNCONN 0      0            *:lan0.10   * users:(("zeek",pid=2488,fd=33))
p_raw UNCONN 0      0            *:lan0      * users:(("kea-dhcp4",pid=700,fd=17))
p_raw UNCONN 0      0            *:lan0.10   * users:(("kea-dhcp4",pid=700,fd=19))
"""
SS_PKT_NO_IOT = "\n".join(line for line in SS_PKT_OK.splitlines() if not ("kea" in line and "lan0.10" in line))
SS_UDP_OK = """\
UNCONN 0      0      198.51.100.1:67 0.0.0.0:* users:(("kea-dhcp4",pid=700,fd=18))
UNCONN 3008   0         192.0.2.1:67 0.0.0.0:* users:(("kea-dhcp4",pid=700,fd=16))
"""
SS_UDP_STRANGER = 'UNCONN 0 0 0.0.0.0%lan0:67 0.0.0.0:* users:(("dnsmasq",pid=900,fd=4))\n'
SS_UDP_IFACE = 'UNCONN 0 0 0.0.0.0%lan0.10:67 0.0.0.0:* users:(("kea-dhcp4",pid=700,fd=4))\n'

KEA = {"Dhcp4": {"interfaces-config": {"interfaces": [LAN, IOT + "/" + IOT_IP, SPARE],
                                       "service-sockets-max-retries": 30}}}
IFJSON = {"lan": {"device": LAN, "address": LAN_IP + "/24", "dhcp": True},
          "opt": [{"id": "opt1", "name": "IoT", "device": IOT, "dhcp": True},
                  {"id": "opt2", "name": "OPT2", "device": SPARE, "dhcp": True},
                  {"id": "opt3", "name": "Lab", "device": "lab0", "dhcp": False}],
          "vpn": [{"id": "wg0", "device": "wg0", "address": VPN_IP + "/24"}]}
IP_JSON = [
    {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"}, {"family": "inet6", "local": "::1"}]},
    {"ifname": LAN, "addr_info": [{"family": "inet", "local": LAN_IP}, {"family": "inet6", "local": "2001:db8:1::1"},
                                  {"family": "inet6", "local": "fe80::1"}]},
    {"ifname": IOT, "addr_info": [{"family": "inet", "local": IOT_IP}]},
    {"ifname": SPARE, "addr_info": []},
]
UNBOUND_MAIN = """\
server:
    verbosity: 1
include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"
"""
UNBOUND_FILES = {
    "/etc/unbound/unbound.conf.d/router-dns.conf":
        "server:\n    interface: 127.0.0.1\n    interface: %s\n    interface: ::1\n"
        "    interface: \"2001:db8:1::1\"   # ULA\n    interface: %s\n    port: 53\n"
        "remote-control:\n    control-interface: 127.0.0.1\n" % (LAN_IP, IOT_IP),
    "/etc/unbound/unbound.conf.d/90-wireguard-dns.conf": "server:\n    interface: %s\n" % VPN_IP,
    "/etc/unbound/unbound.conf.d/router-dns.conf.bak-1": "server:\n    interface: 192.0.2.99\n",
}


# socket-activated sshd on the LAN address + the VPN; the canary (twistd) on
# the WAN address; something else on 2222
WAN_IP = "198.51.100.77"
SS_TCP_OK = """\
LISTEN 0 4096 %s:22 0.0.0.0:* users:(("sshd",pid=810,fd=4),("systemd",pid=1,fd=309))
LISTEN 0 4096 %s:22 0.0.0.0:* users:(("sshd",pid=810,fd=3),("systemd",pid=1,fd=308))
LISTEN 0 50 %s:22 0.0.0.0:* users:(("twistd",pid=900,fd=10))
LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=950,fd=6))
""" % (LAN_IP, VPN_IP, WAN_IP)
SS_TCP_ULA = SS_TCP_OK + 'LISTEN 0 4096 [fd00:db8:1::1]:22 [::]:* users:(("systemd",pid=1,fd=310))\n'
SS_TCP_NO_LAN = "\n".join(l for l in SS_TCP_OK.splitlines() if LAN_IP not in l) + "\n"
SS_TCP_WILD = 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=811,fd=3))\n' \
              'LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=811,fd=4))\n'
SS_TCP_STRANGER = SS_TCP_NO_LAN + 'LISTEN 0 50 %s:22 0.0.0.0:* users:(("twistd",pid=901,fd=11))\n' % LAN_IP
IP_JSON_ULA = IP_JSON[:1] + [dict(IP_JSON[1], addr_info=IP_JSON[1]["addr_info"] + [
    {"family": "inet6", "local": "fd00:db8:1::1"}])] + IP_JSON[2:]


def unit(active="active", sub="running", restarts=0, enter=10.0):
    return {"active": active, "sub": sub, "restarts": restarts, "main_pid": 700, "active_enter": enter}


class FakeEnv(H.Env):
    def __init__(self, **kw):
        self.pkt = kw.get("pkt", SS_PKT_OK)
        self.udp = kw.get("udp", SS_UDP_OK)
        self.kea = kw.get("kea", KEA)
        self.ifjson = kw.get("ifjson", IFJSON)
        self.ipj = kw.get("ip_json", IP_JSON)
        self.links = kw.get("links", {LAN: "up", IOT: "up", SPARE: "nocarrier"})
        self.units = kw.get("units", {})
        self.dns_ok = kw.get("dns_ok", lambda addr, port: True)
        self.http_ok = kw.get("http_ok", True)
        self.files = dict(UNBOUND_FILES, **{H.UNBOUND_MAIN: UNBOUND_MAIN})
        self.files.update(kw.get("files", {}))
        self.ran, self.dns_calls, self.http_calls = [], [], []
        self.sshd = kw.get("sshd", True)
        self.tcp = kw.get("tcp", SS_TCP_OK)
        self.ports = kw.get("ssh_ports", [22])

    def run(self, args, timeout=8):
        self.ran.append(args)
        if args[:3] == ["ss", "-H", "-0"]:
            return self.pkt
        if args[:3] == ["ss", "-H", "-lunp"]:
            return self.udp
        raise AssertionError("unexpected command %r" % (args,))

    def read(self, path):
        return self.files.get(path)

    def glob(self, pattern):
        import fnmatch
        return sorted(p for p in self.files if fnmatch.fnmatch(p, pattern))

    def unit(self, name):
        return self.units.get(name, unit())

    def ip_addr(self):
        return self.ipj

    def link(self, iface):
        return self.links.get(iface, "missing")

    def kea_conf(self):
        return self.kea

    def interfaces_json(self):
        return self.ifjson

    def dns(self, addr, port):
        self.dns_calls.append((addr, port))
        return self.dns_ok(addr, port)

    def http(self, addr, port):
        self.http_calls.append((addr, port))
        return self.http_ok

    def has_sshd(self):
        return self.sshd

    def tcp_listeners(self):
        return self.tcp

    def sshd_ports(self):
        return list(self.ports)


def t_parsers():
    pk = H.parse_ss_packet(SS_PKT_OK)
    check(("lan0", "kea-dhcp4", 700) in pk and ("lan0.10", "kea-dhcp4", 700) in pk
          and ("wan0", "systemd-network", 1540) in pk, "packet sockets: interface + process (%r)" % pk)
    ud = H.parse_ss_udp(SS_UDP_OK + SS_UDP_STRANGER + SS_UDP_IFACE)
    check((LAN_IP, "", "kea-dhcp4", 700) in ud and ("0.0.0.0", "lan0", "dnsmasq", 900) in ud
          and ("0.0.0.0", "lan0.10", "kea-dhcp4", 700) in ud, "udp :67: address, %%iface and process (%r)" % ud)
    check(H.parse_ss_udp("UNCONN 0 0 192.0.2.1:53 0.0.0.0:* users:((\"unbound\",pid=1,fd=3))\n") == [],
          "udp: other ports ignored")
    check(H.parse_ss_packet("") == [] and H.parse_ss_udp("garbage line\n") == [], "empty / junk input")
    roles = H.roles_from_interfaces_json(IFJSON)
    check(roles[LAN] == ("LAN", True) and roles[IOT] == ("IoT", True) and roles["lab0"] == ("Lab", False)
          and roles["wg0"][1] is False, "interfaces.json roles")
    names, stype = H.kea_targets(KEA, roles)
    check(names == [LAN, IOT, SPARE] and stype == "raw", "Kea interfaces (iface/addr form) + default raw (%r)" % names)
    star = {"Dhcp4": {"interfaces-config": {"interfaces": ["*"], "dhcp-socket-type": "udp"}}}
    names, stype = H.kea_targets(star, roles)
    check(set(names) == {LAN, IOT, SPARE} and "lab0" not in names and stype == "udp",
          "Kea \"*\" = interfaces.json DHCP roles; udp socket type (%r)" % names)
    check(H.kea_targets({}, roles) == ([], "raw"), "no Kea config -> nothing to check")
    st = H.parse_unit_show("ActiveState=activating\nSubState=auto-restart\nNRestarts=3\n"
                           "ActiveEnterTimestampMonotonic=2040447905\nMainPID=0\n")
    check(st == {"active": "activating", "sub": "auto-restart", "restarts": 3, "main_pid": 0,
                 "active_enter": 2040.447905}, "systemctl show parsed (%r)" % st)


def t_kea():
    rep = []
    env = FakeEnv()
    probs = H.check_kea(env, unit(), rep)
    rows = {r["target"]: r for r in rep}
    check(probs == [] and rows[LAN]["status"] == "ok" and rows[IOT]["status"] == "ok",
          "healthy: packet sockets on both networks (%r)" % rep)
    check(rows[SPARE]["status"] == "info" and "no carrier" in rows[SPARE]["note"],
          "unplugged spare port: info, no incident")
    rep = []
    probs = H.check_kea(FakeEnv(pkt=SS_PKT_NO_IOT), unit(), rep)
    check([p.key for p in probs] == ["health:dhcp:%s" % IOT], "missing packet socket on the VLAN -> problem")
    p = probs[0]
    check(p.title == "DHCP is not running on lan0.10 (IoT)" and p.severity == "critical"
          and "Kea is active but has no socket on lan0.10" in p.detail
          and "get no IPv4 address" in p.detail and p.unit == H.KEA_UNIT and not p.push_only,
          "DHCP incident text (%r / %r)" % (p.title, p.detail))
    check(p.steps[0] == "Restart DHCP: sudo systemctl restart kea-dhcp4-server" and 2 <= len(p.steps) <= 4,
          "DHCP steps: restart first (%r)" % p.steps)
    # zeek still holds a packet socket on lan0.10: a stranger never counts
    rep = []
    probs = H.check_kea(FakeEnv(pkt="", udp=""), unit(), rep)
    check(sorted(p.key for p in probs) == ["health:dhcp:lan0", "health:dhcp:lan0.10"], "no Kea sockets at all")
    rep = []
    noaddr = [dict(i, addr_info=[]) if i["ifname"] == IOT else i for i in IP_JSON]
    probs = H.check_kea(FakeEnv(pkt=SS_PKT_NO_IOT, ip_json=noaddr), unit(), rep)
    check(probs and "no IPv4 address" in probs[0].detail, "interface without IPv4 address named in the detail")
    rep = []
    probs = H.check_kea(FakeEnv(links={LAN: "up", IOT: "missing", SPARE: "nocarrier"}, pkt=SS_PKT_NO_IOT),
                        unit(), rep)
    check(probs == [] and any(r["target"] == IOT and r["status"] == "info" for r in rep),
          "missing interface: info (the VLAN incident covers it)")
    udp_kea = {"Dhcp4": {"interfaces-config": {"interfaces": [LAN, IOT], "dhcp-socket-type": "udp"}}}
    rep = []
    probs = H.check_kea(FakeEnv(kea=udp_kea, pkt="", udp=SS_UDP_STRANGER + SS_UDP_IFACE), unit(), rep)
    check([p.key for p in probs] == ["health:dhcp:lan0"],
          "udp type: %%iface socket counts, a stranger (dnsmasq) on :67 does not (%r)" % [p.key for p in probs])
    rep = []
    probs = H.check_kea(FakeEnv(kea=udp_kea, pkt=""), unit(), rep)
    check(probs == [], "udp type: sockets on the interface addresses")
    rep = []
    env = FakeEnv(pkt="")
    probs = H.check_kea(env, unit("activating", "auto-restart"), rep)
    check(probs == [] and env.ran == [] and rep[0]["status"] == "skip", "Kea not active: skipped, nothing run")


def t_unbound():
    listen, port = H.unbound_listen(H.unbound_conf_texts(H.UNBOUND_MAIN, FakeEnv().read, FakeEnv().glob))
    check(listen == [VPN_IP, "127.0.0.1", LAN_IP, "::1", "2001:db8:1::1", IOT_IP] and port == 53,
          "listen addresses from include-toplevel glob (no .bak, quotes/comments stripped) (%r)" % listen)
    check(H.unbound_listen([("x", "server:\n  verbosity: 1\n")]) == (["127.0.0.1", "::1"], 53),
          "no interface: line -> localhost")
    check(H.unbound_listen([("x", "server:\n interface: 192.0.2.1@5353\n port: 5300\n")])
          == (["192.0.2.1@5353"], 5300), "port: and addr@port")
    rep = []
    env = FakeEnv()
    probs = H.check_unbound(env, unit(), rep)
    check(probs == [] and sorted(a for a, _p in env.dns_calls) == sorted(["127.0.0.1", LAN_IP, "::1",
                                                                          "2001:db8:1::1", IOT_IP]),
          "every present address probed (%r)" % env.dns_calls)
    check(any(r["target"] == VPN_IP and r["status"] == "info" for r in rep) and (VPN_IP, 53) not in env.dns_calls,
          "absent VPN address (ip-freebind): info, not probed")
    rep = []
    env = FakeEnv(dns_ok=lambda a, p: a != IOT_IP)
    probs = H.check_unbound(env, unit(), rep)
    check([p.key for p in probs] == ["health:dns:%s" % IOT_IP], "timeout on one address -> one problem")
    p = probs[0]
    check(p.title == "DNS (Unbound) is not answering on %s" % IOT_IP and p.severity == "critical"
          and p.steps[0] == "Restart DNS: sudo systemctl restart unbound", "DNS incident text (%r)" % p.title)
    rep = []
    env = FakeEnv(files={"/etc/unbound/unbound.conf.d/x.conf": "server:\n interface: 0.0.0.0\n interface: lan0\n"
                                                                " interface: gone0\n"})
    H.check_unbound(env, unit(), rep)
    check(("127.0.0.1", 53) in env.dns_calls and (LAN_IP, 53) in env.dns_calls
          and ("2001:db8:1::1", 53) in env.dns_calls and ("fe80::1", 53) not in env.dns_calls
          and any(r["target"] == "gone0" and r["status"] == "info" for r in rep),
          "wildcard -> loopback; interface name -> its addresses (no link-local); absent name -> info")
    rep = []
    env = FakeEnv()
    probs = H.check_unbound(env, unit("activating", "auto-restart"), rep)
    check(probs == [] and env.dns_calls == [], "Unbound not active: skipped (the service incident covers it)")


class StubSock:
    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []

    def settimeout(self, t):
        pass

    def sendto(self, data, addr):
        self.sent.append((data, addr))

    def recvfrom(self, n):
        if not self.replies:
            raise socket.timeout()
        r = self.replies.pop(0)
        if r == "same-id":
            qid = struct.unpack(">H", self.sent[-1][0][:2])[0]
            return struct.pack(">HHHHHH", qid, 0x8105, 1, 0, 0, 0), ("x", 53)   # REFUSED still answers
        return r, ("x", 53)

    def close(self):
        pass


def t_dns_probe():
    q = H.dns_query(0x1234)
    check(q[:4] == b"\x12\x34\x01\x00" and b"\x09localhost\x00" in q and q.endswith(b"\x00\x01\x00\x01"),
          "query: localhost. A IN with RD")
    socks = []

    def factory(replies):
        def make(fam, typ):
            s = StubSock(replies.pop(0) if replies else [])
            socks.append((fam, s))
            return s
        return make
    check(H.dns_probe("192.0.2.1", sock_factory=factory([["same-id"]]), timeout=0.2) is True,
          "reply with our id (even REFUSED) -> answering")
    check(H.dns_probe("192.0.2.1", sock_factory=factory([[], []]), timeout=0.05, tries=2) is False
          and len(socks) == 3, "timeout on every try -> not answering (2 tries)")
    check(H.dns_probe("192.0.2.1", sock_factory=factory([[struct.pack(">HHHHHH", 0, 0x8000, 0, 0, 0, 0)], []]),
                      timeout=0.05) is False, "wrong id ignored")
    check(H.dns_probe("2001:db8::1", sock_factory=factory([["same-id"]]), timeout=0.2) is True
          and socks[-1][0] == socket.AF_INET6, "IPv6 address -> AF_INET6 socket")
    # one real responder on loopback
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def serve():
        data, addr = srv.recvfrom(512)
        srv.sendto(data[:2] + b"\x81\x80" + data[4:], addr)
    th = threading.Thread(target=serve, daemon=True)
    th.start()
    check(H.dns_probe("127.0.0.1", port, timeout=1.0) is True, "real loopback responder answers")
    th.join(2)
    check(H.dns_probe("127.0.0.1", port, timeout=0.2, tries=1) is False, "no responder -> False")
    srv.close()


def t_nginx():
    rep = []
    env = FakeEnv()
    check(H.check_nginx(env, unit(), rep) == [] and env.http_calls == [(LAN_IP, 80)], "nginx active + HTTP ok")
    rep = []
    probs = H.check_nginx(FakeEnv(), unit("failed", "failed"), rep)
    check(len(probs) == 1 and probs[0].push_only and probs[0].key == "health:web:nginx"
          and probs[0].title == "Web server (nginx) is down" and "nginx is failed" in probs[0].detail
          and "push only" in probs[0].detail and probs[0].steps[0].endswith("sudo systemctl restart nginx"),
          "nginx failed -> push-only problem (%r)" % (probs and probs[0].detail))
    rep = []
    probs = H.check_nginx(FakeEnv(http_ok=False), unit(), rep)
    check(len(probs) == 1 and "does not answer on %s:80" % LAN_IP in probs[0].detail, "nginx active, no answer")
    rep = []
    env = FakeEnv(ifjson={})
    H.check_nginx(env, unit(), rep)
    check(env.http_calls == [("127.0.0.1", 80)], "no LAN address known -> 127.0.0.1")
    env = FakeEnv(units={H.NGINX_UNIT: unit("failed", "failed")})
    probs, _u, _r = H.collect(env, {}, web_push=False)
    check(not any(p.key == "health:web:nginx" for p in probs) and env.http_calls == [],
          "notify_web_down off -> nginx not checked")
    probs, _u, _r = H.collect(FakeEnv(units={H.NGINX_UNIT: unit("failed", "failed")}), {}, web_push=True)
    check(any(p.key == "health:web:nginx" for p in probs), "notify_web_down on -> nginx problem")


def t_monitor():
    bad = FakeEnv(pkt=SS_PKT_NO_IOT, units={H.KEA_UNIT: unit(enter=50.0)})
    good = FakeEnv(units={H.KEA_UNIT: unit(enter=50.0)})
    m = H.Monitor()
    check(m.step(bad, now=100.0) == {} and m.strikes == {}, "within 120 s of boot: ignored")
    m = H.Monitor()
    check(m.step(bad, now=160.0) == {} and m.strikes == {}, "within 120 s of the service start: ignored")
    check(m.step(bad, now=220.0) == {} and m.strikes == {"health:dhcp:lan0.10": 1}, "first failure: one strike")
    check(m.step(bad, now=250.0) == {} and m.strikes == {"health:dhcp:lan0.10": 1},
          "not due yet (interval): nothing re-checked")
    act = m.step(bad, now=280.0)
    check(list(act) == ["health:dhcp:lan0.10"], "second consecutive failure: incident")
    check(m.step(bad, now=310.0) == act, "held between runs")
    check(m.step(good, now=340.0) == {} and m.strikes == {}, "healthy run: resolved, strikes cleared")
    m.step(bad, now=380.0)
    m.step(good, now=440.0)
    check(m.step(bad, now=500.0) == {} and m.strikes == {"health:dhcp:lan0.10": 1},
          "fail / ok / fail: never two in a row, no incident")
    # a restart: the service start time moves -> grace again
    m = H.Monitor()
    m.step(bad, now=1000.0)
    restarted = FakeEnv(pkt=SS_PKT_NO_IOT, units={H.KEA_UNIT: unit(enter=1030.0)})
    check(m.step(restarted, now=1060.0) == {} and m.strikes == {}, "after a (re)start: grace, strikes reset")
    # restart loop: NRestarts grows while the unit looks active; boot-only grace
    m = H.Monitor()
    seq = [unit(restarts=0, enter=990.0), unit(restarts=2, enter=1050.0), unit(restarts=4, enter=1110.0),
           unit(restarts=4, enter=1110.0)]
    out = []
    for i, st in enumerate(seq):
        out.append(sorted(m.step(FakeEnv(units={H.UNBOUND_UNIT: st}), now=1000.0 + 60 * i)))
    key = "health:restarts:%s" % H.UNBOUND_UNIT
    check(out == [[], [], [key], []], "restart loop: two growing runs -> incident, quiet run -> resolved (%r)" % out)
    m2 = H.Monitor()
    m2.step(FakeEnv(units={H.UNBOUND_UNIT: unit(restarts=0)}), now=60.0)
    m2.step(FakeEnv(units={H.UNBOUND_UNIT: unit(restarts=3)}), now=120.0 - 1)
    check(m2.strikes == {}, "restarts during the boot grace are ignored")
    p = H.restart_problems({H.UNBOUND_UNIT: unit(restarts=3)}, {H.UNBOUND_UNIT: 1}, [])[0]
    check(p.title == "DNS (Unbound) keeps restarting" and "2 time(s)" in p.detail and p.grace == "boot",
          "restart incident text (%r)" % p.title)
    st = m.status()
    check(set(st) >= {"report", "active", "strikes", "checked_at_monotonic", "pending"}, "status() shape")
    # 3.4.3 pending: what a run cannot tell yet (an open incident is kept, nothing opens)
    m = H.Monitor()
    m.step(bad, now=1000.0)
    check("health:dhcp:lan0.10" in m.pending and "health:restarts:*" in m.pending and m.active == {},
          "first run: failing (1 strike) + restart baseline -> pending (%r)" % sorted(m.pending))
    m.step(bad, now=1060.0)
    check(list(m.active) == ["health:dhcp:lan0.10"] and m.pending == set(), "second run: active, nothing pending")
    m.step(good, now=1120.0)
    check(m.active == {} and m.pending == set(), "healthy run: resolved for real, nothing pending")
    m = H.Monitor()
    m.step(FakeEnv(pkt=SS_PKT_NO_IOT, units={H.KEA_UNIT: unit(enter=1950.0)}), now=2000.0)
    check("health:dhcp:lan0.10" in m.pending and m.strikes == {}, "problem in its grace -> pending")
    m = H.Monitor()
    m.step(good, now=3000.0)
    check(m.pending == {"health:restarts:*"}, "healthy first run: only the restart baseline pending")

    class Broken(FakeEnv):
        def kea_conf(self):
            raise RuntimeError("unreadable")
    m.step(Broken(), now=3060.0)
    check(m.pending == {"health:dhcp:*"}, "a check that raised -> its incidents pending (%r)" % sorted(m.pending))
    sev, title, detail, extras = p.incident()
    check(sev == "critical" and extras == {"steps": p.steps, "push_only": False}, "Problem.incident() tuple")


def t_ssh():
    rep = []
    check(H.check_ssh(FakeEnv(), rep) == [] and rep[-1]["status"] == "ok" and LAN_IP in rep[-1]["target"],
          "ssh: socket-activated sshd on the LAN address -> ok (%r)" % rep[-1:])
    rep = []
    probs = H.check_ssh(FakeEnv(tcp=SS_TCP_NO_LAN), rep)
    check([p.key for p in probs] == ["health:ssh:lan"] and probs[0].severity == "warning"
          and probs[0].title == "SSH is not reachable on the LAN" and LAN_IP in probs[0].detail
          and probs[0].unit == H.SSH_SOCKET and len(probs[0].steps) == 4 and not probs[0].push_only,
          "ssh: nothing on the LAN address -> warning incident with steps")
    check(any("restart ssh.socket" in st for st in probs[0].steps), "ssh: guidance names ssh.socket")
    rep = []
    probs = H.check_ssh(FakeEnv(tcp=SS_TCP_STRANGER), rep)
    check(probs and "twistd" in probs[0].detail, "ssh: a stranger on the LAN address :22 never counts, named")
    rep = []
    probs = H.check_ssh(FakeEnv(tcp=SS_TCP_NO_LAN.replace(WAN_IP, "0.0.0.0").replace("twistd", "sshd")), rep)
    check(probs == [], "ssh: sshd on every address (fresh install) counts")
    check(H.check_ssh(FakeEnv(tcp=SS_TCP_WILD), []) == [], "ssh: classic sshd 0.0.0.0 + [::] -> ok")
    rep = []
    probs = H.check_ssh(FakeEnv(tcp=SS_TCP_NO_LAN, sshd=False), rep)
    check(probs == [] and rep[-1]["status"] == "skip", "ssh: no SSH server installed -> skipped")
    rep = []
    probs = H.check_ssh(FakeEnv(tcp=SS_TCP_OK, ssh_ports=[2222]), rep)
    check([p.key for p in probs] == ["health:ssh:lan"] and "2222" in probs[0].detail,
          "ssh: sshd's own port (sshd -T) is the one checked")
    noaddr = [dict(IP_JSON[1], addr_info=[])] + IP_JSON[2:]
    rep = []
    check(H.check_ssh(FakeEnv(tcp="", ip_json=noaddr), rep) == [] and rep[-1]["status"] == "info",
          "ssh: LAN address not on the box -> info, not checked")
    # canary only on the WAN address -> still failing (WAN :22 ignored)
    rep = []
    probs = H.check_ssh(FakeEnv(tcp='LISTEN 0 50 %s:22 0.0.0.0:* users:(("twistd",pid=900,fd=10))\n' % WAN_IP), rep)
    check([p.key for p in probs] == ["health:ssh:lan"] and "twistd" not in probs[0].detail,
          "ssh: the canary's WAN :22 listener is ignored")
    # IPv6 ULA: info only
    rep = []
    check(H.check_ssh(FakeEnv(ip_json=IP_JSON_ULA), rep) == []
          and any(r["status"] == "info" and "fd00:db8:1::1" in r["target"] and "tuxwall-sshd-listen" in r["note"]
                  for r in rep), "ssh: ULA without a listener -> info row only (%r)" % rep)
    rep = []
    H.check_ssh(FakeEnv(ip_json=IP_JSON_ULA, tcp=SS_TCP_ULA), rep)
    check(any(r["status"] == "ok" and "fd00:db8:1::1" in r["target"] for r in rep), "ssh: ULA listener -> ok row")
    check(H.parse_sshd_ports("port 22\nport 2222\naddressfamily any\nport 22\n") == [22, 2222], "sshd -T ports")
    rows = H.parse_ss_listen(SS_TCP_ULA)
    check(("fd00:db8:1::1", 22, [("systemd", 1)]) in rows and (WAN_IP, 22, [("twistd", 900)]) in rows,
          "ss -ltnp parser (v4/v6, users)")
    # through the Monitor: grace after the socket's (re)start, 2 strikes, resolve
    stopped = {H.SSH_SOCKET: unit("inactive", "dead", enter=500.0)}
    m = H.Monitor()
    a1 = m.step(FakeEnv(tcp=SS_TCP_NO_LAN, units=stopped), now=1000.0)
    a2 = m.step(FakeEnv(tcp=SS_TCP_NO_LAN, units=stopped), now=1060.0)
    check(a1 == {} and list(a2) == ["health:ssh:lan"], "ssh: incident after two failed runs (%r, %r)" % (a1, a2))
    check(H.SSH_SOCKET not in [k.split(":", 2)[-1] for k in m.strikes if k.startswith("health:restarts")],
          "ssh: not part of the restart-loop check")
    a3 = m.step(FakeEnv(units={H.SSH_SOCKET: unit(enter=1100.0)}), now=1120.0)
    check(a3 == {}, "ssh: listener back -> resolved")
    m = H.Monitor()
    m.step(FakeEnv(tcp=SS_TCP_NO_LAN, units={H.SSH_SOCKET: unit(enter=990.0)}), now=1000.0)
    check(m.strikes == {}, "ssh: within 120 s of the socket's start -> grace")
    probs, units, _r = H.collect(FakeEnv(tcp=SS_TCP_NO_LAN, units=stopped), {}, web_push=True)
    check(any(p.key == "health:ssh:lan" for p in probs) and H.SSH_SOCKET in units, "ssh: collect() carries it")
    probs, units, _r = H.collect(FakeEnv(), {}, web_push=True)
    check(not any(p.key.startswith("health:ssh") for p in probs) and H.SSH_SOCKET not in units,
          "ssh: healthy -> no problem, ssh.socket not queried")


def load_api(name):
    """A fresh api_server copy. Since the 3.6.0 split the incident code keeps
    its state in alerts_glue.py (and the other split modules), which a second
    copy would share through sys.modules - so each copy gets fresh ones, like
    the copies before the split."""
    from api_harness import SPLIT_MODULES
    for m in SPLIT_MODULES:
        sys.modules.pop(m, None)
    spec = importlib.util.spec_from_file_location(name, os.path.join(INC_DIR, "api_server.py"))
    A = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(A)
    return A


def t_api_glue():
    tmp = tempfile.mkdtemp(prefix="svc-health-")
    A = load_api("api_server_svc_health")
    A._alg.INCIDENTS_FILE = os.path.join(tmp, "incidents.json")
    A._alg.ALERT_CONFIG_FILE = os.path.join(tmp, "alerts.json")
    check(A._svch is not None, "api_server loads svc_health")
    pushed = []
    A._alg._notify_async = lambda inc, transition, force=False, priority=None, gate=None: pushed.append((transition, dict(inc)))
    steps = ["Restart it over SSH: sudo systemctl restart nginx", "Check: sudo nginx -t"]
    web = ("critical", "Web server (nginx) is down", "nginx is failed - ...", {"steps": steps, "push_only": True})
    dhcp = ("critical", "DHCP is not running on lan0 (LAN)", "Kea is active but ...", {"steps": steps[:1]})
    opened, _r = A._alg._reconcile_incidents({"health:web:nginx": web, "health:dhcp:lan0": dhcp,
                                         "disk:root": ("warning", "Root filesystem is filling up", "88%")})
    check(len(opened) == 3 and len(pushed) == 3, "opened + pushed (3)")
    stored = {i["key"]: i for i in A._alg._load_incidents()}
    check(stored["health:web:nginx"].get("push_only") is True and stored["health:web:nginx"]["steps"] == steps
          and stored["health:dhcp:lan0"]["steps"] == steps[:1] and "push_only" not in stored["health:dhcp:lan0"]
          and "steps" not in stored["disk:root"], "steps / push_only stored; plain 3-tuples unchanged")
    bell = A._alg.build_incidents()
    check([i["key"] for i in bell["incidents"]].count("health:web:nginx") == 0 and bell["active"] == 2,
          "push-only incident hidden from the bell (%r)" % [i["key"] for i in bell["incidents"]])
    pushed.clear()
    _o, resolved = A._alg._reconcile_incidents({"health:dhcp:lan0": dhcp, "disk:root": ("warning", "Root filesystem "
                                                                                  "is filling up", "88%")})
    check([r["key"] for r in resolved] == ["health:web:nginx"] and pushed and pushed[0][0] == "resolved",
          "nginx back: resolved push for the push-only incident")
    # push text: "What to do" for opened, none for the all-clear
    sent = []

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return b""

    def urlopen(req, timeout=8):
        sent.append((req.get_header("Title"), req.data.decode()))
        return Resp()
    A.urllib.request.urlopen = urlopen
    cfg = dict(A._alg._alert_config_defaults(), ntfy_url="http://127.0.0.1:9/topic")
    inc = dict(stored["health:dhcp:lan0"], steps=["One.", "Two."])
    A._alg._dispatch_alert(cfg, inc, "opened")
    check(sent and sent[-1][0] == "[CRITICAL] DHCP is not running on lan0 (LAN)"
          and "What to do:\n1. One.\n2. Two." in sent[-1][1], "push: title + What to do steps (%r)" % (sent[-1:],))
    A._alg._dispatch_alert(cfg, inc, "resolved")
    check(sent[-1][0] == "[RESOLVED] DHCP is not running on lan0 (LAN)" and "What to do" not in sent[-1][1]
          and "This problem has cleared." in sent[-1][1], "[RESOLVED] push without steps")
    # setting: default on, saved off, kept on other saves
    check(A._alg._load_alert_config()["notify_web_down"] is True, "notify_web_down defaults to on")
    A._alg.save_alert_config({"notify_web_down": False})
    check(A._alg._load_alert_config()["notify_web_down"] is False, "notify_web_down saved off")
    A._alg.save_alert_config({"min_severity": "critical"})
    check(A._alg._load_alert_config()["notify_web_down"] is False, "other saves keep notify_web_down")
    seen = {}

    class Mon:
        active = {}

        def step(self, env, web_push=True):
            seen["web"] = web_push
            return {"health:dhcp:lan0": H.Problem("health:dhcp:lan0", H.KEA_UNIT, "critical", "t", "d", ["s"])}
    A._alg._SVC_HEALTH = Mon()
    out = A._alg._svc_health_conditions()
    check(seen["web"] is False and out["health:dhcp:lan0"][3]["steps"] == ["s"],
          "conditions: setting passed to the checks, incident tuple with steps")
    Mon.active = {"health:dhcp:lan0": H.Problem("health:dhcp:lan0", H.KEA_UNIT, "critical", "t", "d", ["s"]),
                  "health:web:nginx": H.Problem("health:web:nginx", H.NGINX_UNIT, "critical", "w", "d", [],
                                                push_only=True)}
    A._alg._SVC_HEALTH.status = lambda: {"report": [], "active": []}
    check(A._alg._svc_health_problems() == [{"key": "health:dhcp:lan0", "unit": H.KEA_UNIT, "severity": "critical",
                                        "title": "t"}], "integration summary health: push-only left out")
    # routes: no new route; the alert settings stay on the admin + CSRF POST
    sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))
    import route_policy
    classified = set(route_policy.PUBLIC) | set(route_policy.VIEWER_OK) | set(route_policy.TOKEN_AUTH)
    check("POST /api/alerts/config" not in classified and "POST /api/alerts/test" not in classified,
          "alert settings (notify_web_down) stay admin-only POSTs with the CSRF check (policy default)")
    src = open(os.path.join(INC_DIR, "api_server.py")).read()
    check("/api/health" not in src, "no new API route for the health checks")


def t_restart():
    """3.4.3: an API restart / reload with open incidents (no reload noise)."""
    tmp = tempfile.mkdtemp(prefix="svc-health-restart-")
    A = load_api("api_server_svc_restart")
    A._alg.INCIDENTS_FILE = os.path.join(tmp, "incidents.json")
    A._alg.ALERT_CONFIG_FILE = os.path.join(tmp, "alerts.json")
    pushed = []
    A._alg._notify_async = lambda inc, transition, force=False, priority=None, gate=None: pushed.append(
        (transition, inc["key"]))
    env = {"e": FakeEnv(pkt=SS_PKT_NO_IOT, units={H.KEA_UNIT: unit(enter=10.0)})}
    A._svch.Env = lambda: env["e"]
    clock = {"t": 100000.0}
    real_mono = A._svch.time.monotonic
    A._svch.time.monotonic = lambda: clock["t"]
    try:
        def check_run():
            desired = A._alg._svc_health_conditions()
            return A._alg._reconcile_incidents(desired, A._alg._incident_pending())

        def restart():
            A._alg._SVC_HEALTH = None
        # before the restart: Kea has no socket on lan0.10 and on lan0 -> both open (2 pushes)
        env["e"] = FakeEnv(pkt="", units={H.KEA_UNIT: unit(enter=10.0)})
        check_run()
        clock["t"] += 61
        opened, _r = check_run()
        ids = {i["key"]: i["id"] for i in A._alg._load_incidents() if i["status"] == "active"}
        check(sorted(k for k, _t in [(o["key"], 0) for o in opened]) == ["health:dhcp:lan0", "health:dhcp:lan0.10"]
              and len(pushed) == 2, "before: two incidents opened + pushed (%r)" % pushed)
        # restart; lan0 recovered during the downtime, lan0.10 still failing
        pushed.clear()
        restart()
        env["e"] = FakeEnv(pkt=SS_PKT_NO_IOT, units={H.KEA_UNIT: unit(enter=10.0)})
        clock["t"] += 300
        opened, resolved = check_run()
        check([r["key"] for r in resolved] == ["health:dhcp:lan0"] and not opened
              and pushed == [("resolved", "health:dhcp:lan0")],
              "first run after the restart: the recovered one -> exactly one [RESOLVED]; the failing one kept (%r)"
              % pushed)
        act = {i["key"]: i["id"] for i in A._alg._load_incidents() if i["status"] == "active"}
        check(act == {"health:dhcp:lan0.10": ids["health:dhcp:lan0.10"]}, "still failing: same incident, still open")
        for _n in range(3):
            clock["t"] += 30
            check_run()
        check(pushed == [("resolved", "health:dhcp:lan0")], "still failing after the grace: no push at all (%r)"
              % pushed)
        act = {i["key"]: i["id"] for i in A._alg._load_incidents() if i["status"] == "active"}
        check(act == {"health:dhcp:lan0.10": ids["health:dhcp:lan0.10"]} and A._alg._SVC_HEALTH.active,
              "two strikes again: the SAME incident held (no re-open)")
        # a reload while it is open, then it recovers: one [RESOLVED]
        restart()
        env["e"] = FakeEnv(units={H.KEA_UNIT: unit(enter=10.0)})
        clock["t"] += 5
        _o, resolved = check_run()
        check([r["key"] for r in resolved] == ["health:dhcp:lan0.10"]
              and pushed[1:] == [("resolved", "health:dhcp:lan0.10")], "recovered: exactly one [RESOLVED]")
        # a new problem right after a restart: nothing opens before two strikes
        restart()
        pushed.clear()
        env["e"] = FakeEnv(pkt=SS_PKT_NO_IOT, units={H.KEA_UNIT: unit(enter=10.0)})
        opened, resolved = check_run()
        check(not opened and not resolved and not pushed, "after a restart: nothing new opens on the first run")
        # restart-loop incident: kept until the baseline exists
        A._alg._reconcile_incidents({"health:restarts:unbound.service": ("critical", "loop", "d")})
        pushed.clear()
        restart()
        env["e"] = FakeEnv(units={H.UNBOUND_UNIT: unit(restarts=7)})
        clock["t"] += 400
        _o, resolved = check_run()
        check(not resolved and not pushed, "restart-loop incident kept while the check has no baseline")
        clock["t"] += 61
        _o, resolved = check_run()
        check([r["key"] for r in resolved] == ["health:restarts:unbound.service"] and len(pushed) == 1,
              "no new restarts on the second run: resolved once")
        # a whole check family that raised: its incidents are kept
        A._alg._reconcile_incidents({"disk:root": ("warning", "Disk", "88 %"), "health:dns:192.0.2.1": ("critical", "x", "y")})
        pushed.clear()
        A._alg._INCIDENT_CHECK_ERRORS.add("health:*")
        _o, resolved = A._alg._reconcile_incidents({}, A._alg._incident_pending())
        check([r["key"] for r in resolved] == ["disk:root"], "check error: health incidents kept, others resolve")
        A._alg._INCIDENT_CHECK_ERRORS.clear()
        # an Off type is not held by pending
        A._alg._reconcile_incidents({"health:dns:192.0.2.1": ("critical", "x", "y")})
        with open(A._alg.ALERT_CONFIG_FILE, "w") as f:
            json.dump({"types": {"health-dns": "off"}}, f)
        A._alg._ALERT_REGISTRY["reg"] = None
        _o, resolved = A._alg._reconcile_incidents({}, {"health:dns:192.0.2.1"})
        check([r["key"] for r in resolved] == ["health:dns:192.0.2.1"], "an Off type resolves even while pending")
        src = open(os.path.join(INC_DIR, "alerts_glue.py")).read()     # out of api_server.py (3.6.0)
        check("_reconcile_incidents(desired, _incident_pending())" in src, "the incident monitor passes the pending keys")
    finally:
        A._svch.time.monotonic = real_mono


for t in (t_parsers, t_kea, t_unbound, t_dns_probe, t_nginx, t_monitor, t_ssh, t_api_glue, t_restart):
    try:
        t()
    except Exception as exc:
        import traceback
        traceback.print_exc()
        check(False, "%s raised %r" % (t.__name__, exc))

print("svc_health_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
