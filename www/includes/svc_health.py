#!/usr/bin/env python3
"""Functional health checks for the core network services (3.4.0).

systemd only says whether a daemon process exists. After a fast boot Kea
can be "active" without a DHCP socket on the LAN (the interface was not up
when it started), and Unbound can look "running" while it restarts or
does not answer on one of its addresses. These checks ask the services
themselves:

  Kea DHCP   for every interface Kea is configured for (interfaces-config,
             "*" = the DHCP roles of interfaces.json): Kea's own process
             must hold a socket on that interface. Signal: `ss -H -0 -anp`
             (packet sockets, listed by interface name) for the default
             dhcp-socket-type "raw" - that socket is what receives the
             clients' broadcasts - and `ss -H -lunp 'sport = :67'` (UDP :67
             bound to the interface's address or "%iface") for
             dhcp-socket-type "udp". Both name the owning process, so a
             stranger on port 67 never counts. An interface without carrier
             (unplugged spare port) or that does not exist is skipped (info).
  Unbound    every address from the interface: lines of the active config
             (include/include-toplevel followed) that exists on the box gets
             a real DNS query (localhost. A, the built-in local zone: no
             upstream needed); any well-formed reply with our id - even
             REFUSED - proves the daemon answers there. Addresses absent
             from the box (ip-freebind lets Unbound "listen" on a VPN
             address before wg0 is up) are info only.
  nginx      the unit is active and the LAN dashboard address answers HTTP
             on port 80 (push only: the bell is unreachable without nginx).
  restarts   NRestarts of each unit grew since the previous check (a
             restart loop that is "active" most of the time).
  SSH        (3.4.1) sshd - or systemd's ssh.socket for it - listens on
             the LAN IPv4 address (or on every address) on sshd's ports
             (`ss -H -ltnp`, owner sshd/systemd; the canary's twistd on
             the WAN address never counts). A missing listener is a
             warning incident ("SSH is not reachable on the LAN"); the
             LAN's IPv6 ULA is reported as info only. No connection is
             made (a banner probe every minute would fill auth.log).

Timing (Monitor): one run per CHECK_INTERVAL, problems found within
GRACE_SECONDS of boot or of the unit's last start are ignored, a problem
becomes an incident after STRIKES consecutive runs, and clears on the
first healthy run. 3.4.3: what a run cannot tell yet - a problem still
in its grace or under STRIKES, the restart-loop check before its first
baseline, a check that raised - is listed in Monitor.pending, so an
incident that was open before an API restart stays open (no [RESOLVED]
push + a new push ~2 min later) until a run really finds it healthy. Pure stdlib; every system access goes through an Env
so tools/svc_health_check.py runs it on fixtures.
"""

import glob
import ipaddress
import json
import os
import random
import re
import socket
import struct
import subprocess
import time

CHECK_INTERVAL = 60
GRACE_SECONDS = 120
STRIKES = 2
DNS_TIMEOUT = 1.5
DNS_TRIES = 2
HTTP_TIMEOUT = 3.0
KEA_UNIT = "kea-dhcp4-server.service"
UNBOUND_UNIT = "unbound.service"
NGINX_UNIT = "nginx.service"
SSH_SOCKET = "ssh.socket"
SSH_UNIT = "ssh.service"
SSHD_BIN = "/usr/sbin/sshd"
SSH_COMMS = ("sshd", "systemd")
SSHD_PORTS_TTL = 600
KEA_COMM = "kea-dhcp4"
UNBOUND_MAIN = "/etc/unbound/unbound.conf"
KEA_CONF = "/etc/kea/kea-dhcp4.conf"
INTERFACES_JSON = "/etc/tuxwall/interfaces.json"
UNIT_LABEL = {KEA_UNIT: "DHCP (Kea)", UNBOUND_UNIT: "DNS (Unbound)", NGINX_UNIT: "Web server (nginx)"}
UNIT_SHORT = {KEA_UNIT: "kea-dhcp4-server", UNBOUND_UNIT: "unbound", NGINX_UNIT: "nginx"}


class Problem:
    """One failed check. grace: "service" (boot or the unit's last start)
    or "boot" (boot only: a restart loop keeps resetting the start time)."""
    __slots__ = ("key", "unit", "severity", "title", "detail", "steps", "push_only", "grace")

    def __init__(self, key, unit, severity, title, detail, steps, push_only=False, grace="service"):
        self.key, self.unit, self.severity = key, unit, severity
        self.title, self.detail, self.steps = title, detail, list(steps)
        self.push_only, self.grace = bool(push_only), grace

    def incident(self):
        """(severity, title, detail, extras) for the incident reconciler."""
        return (self.severity, self.title, self.detail,
                {"steps": list(self.steps), "push_only": self.push_only})


# ── parsers (pure) ─────────────────────────────────────────────────────────
_USERS_RE = re.compile(r'\("([^"]+)",pid=(\d+)')
_NETIDS = ("udp", "tcp", "p_raw", "p_dgr", "raw", "u_str", "u_dgr")


def _ss_rows(text):
    """(local, [(comm, pid)]) per ss line; with or without the Netid column."""
    rows = []
    for line in (text or "").splitlines():
        tok = line.split()
        if tok and tok[0] in _NETIDS:
            tok = tok[1:]
        if len(tok) < 4:
            continue
        users = [(m.group(1), int(m.group(2))) for m in _USERS_RE.finditer(line)]
        rows.append((tok[3], users))
    return rows


def parse_ss_packet(text):
    """`ss -H -0 -anp` -> [(iface, comm, pid)]; local is "[proto]:iface" or "*:iface"."""
    out = []
    for local, users in _ss_rows(text):
        iface = local.rsplit(":", 1)[-1] if ":" in local else ""
        if not iface or iface == "*":
            continue
        for comm, pid in users:
            out.append((iface, comm, pid))
    return out


def parse_ss_udp(text, port=67):
    """`ss -H -lunp` -> [(addr, iface or "", comm, pid)] for the port.
    Local is "addr:port", "addr%iface:port", "[v6]:port" or "*:port"."""
    out = []
    for local, users in _ss_rows(text):
        host, _, p = local.rpartition(":")
        if p != str(port):
            continue
        host = host.strip("[]")
        iface = ""
        if "%" in host:
            host, iface = host.split("%", 1)
        for comm, pid in users:
            out.append((host, iface, comm, pid))
    return out


def addr_map(ip_json):
    """`ip -j addr` -> {"v4": {iface: [addr]}, "all": {addr: iface}}."""
    v4, every = {}, {}
    for link in ip_json if isinstance(ip_json, list) else []:
        name = link.get("ifname") or ""
        for a in link.get("addr_info") or []:
            local = a.get("local")
            if not local:
                continue
            every[local] = name
            if a.get("family") == "inet":
                v4.setdefault(name, []).append(local)
    return {"v4": v4, "all": every}


def parse_ss_listen(text):
    """`ss -H -ltnp` -> [(addr, port, [(comm, pid)])]; addr without brackets,
    "*" / "0.0.0.0" / "::" for every address, "%iface" dropped."""
    out = []
    for local, users in _ss_rows(text):
        host, _, p = local.rpartition(":")
        if not p.isdigit():
            continue
        host = host.strip("[]").split("%", 1)[0]
        out.append((host, int(p), users))
    return out


def parse_sshd_ports(text):
    ports = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].lower() == "port" and parts[1].isdigit():
            if int(parts[1]) not in ports:
                ports.append(int(parts[1]))
    return ports


def roles_from_interfaces_json(data):
    """{device: (role label, dhcp bool)} from /etc/tuxwall/interfaces.json."""
    out = {}
    data = data if isinstance(data, dict) else {}
    lan = data.get("lan") if isinstance(data.get("lan"), dict) else {}
    if lan.get("device"):
        out[lan["device"]] = ("LAN", bool(lan.get("dhcp", True)))
    for o in data.get("opt") or []:
        if isinstance(o, dict) and o.get("device"):
            out[o["device"]] = (str(o.get("name") or o.get("id") or o["device"]), bool(o.get("dhcp")))
    for v in data.get("vpn") or []:
        if isinstance(v, dict) and v.get("device"):
            out[v["device"]] = (str(v.get("name") or v["device"]), False)
    return out


def kea_targets(kea, roles):
    """(interfaces Kea serves, socket type). "eth0/192.0.2.1" counts as
    eth0; "*" means every interfaces.json role with DHCP on."""
    d4 = (kea or {}).get("Dhcp4") if isinstance(kea, dict) else None
    ic = (d4 or {}).get("interfaces-config") or {}
    names = []
    for item in ic.get("interfaces") or []:
        name = str(item).split("/", 1)[0].strip()
        if name == "*":
            names.extend(dev for dev, (_l, dhcp) in sorted(roles.items()) if dhcp)
        elif name:
            names.append(name)
    seen, out = set(), []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    stype = str(ic.get("dhcp-socket-type") or "raw").lower()
    return out, ("udp" if stype == "udp" else "raw")


def _strip_conf_value(v):
    v = v.split("#", 1)[0].strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    return v.strip()


def unbound_listen(texts):
    """[(path, text)] of the active Unbound config -> (addresses or names, port).
    No interface: line means Unbound's default, localhost only."""
    addrs, port = [], 53
    for _path, text in texts:
        for line in (text or "").splitlines():
            m = re.match(r"^\s*(interface|port)\s*:\s*(.+)$", line)
            if not m:
                continue
            val = _strip_conf_value(m.group(2))
            if m.group(1) == "port":
                try:
                    port = int(val)
                except ValueError:
                    pass
            elif val:
                addrs.append(val)
    if not addrs:
        addrs = ["127.0.0.1", "::1"]
    out = []
    for a in addrs:
        if a not in out:
            out.append(a)
    return out, port


def unbound_conf_texts(main=UNBOUND_MAIN, read=None, globber=None, depth=0):
    """The main config plus every include:/include-toplevel: (globs), in order."""
    read = read or _read_text
    globber = globber or (lambda pat: sorted(glob.glob(pat)))
    text = read(main)
    if text is None:
        return []
    out = [(main, text)]
    if depth > 4:
        return out
    for line in text.splitlines():
        m = re.match(r"^\s*include(?:-toplevel)?\s*:\s*(.+)$", line)
        if not m:
            continue
        pat = _strip_conf_value(m.group(1))
        for path in globber(pat):
            out.extend(unbound_conf_texts(path, read, globber, depth + 1))
    return out


def parse_unit_show(text):
    """`systemctl show -p ActiveState,SubState,NRestarts,ActiveEnterTimestampMonotonic,MainPID`."""
    kv = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()

    def num(k):
        try:
            return int(kv.get(k) or 0)
        except ValueError:
            return 0
    enter = num("ActiveEnterTimestampMonotonic")
    return {"active": kv.get("ActiveState") or "unknown", "sub": kv.get("SubState") or "",
            "restarts": num("NRestarts"), "main_pid": num("MainPID"),
            "active_enter": enter / 1e6 if enter else 0.0}


# ── probes ─────────────────────────────────────────────────────────────────
def dns_query(qid, name="localhost."):
    q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split(".") if p) + b"\x00"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)


def dns_reply_ok(data, qid):
    if not data or len(data) < 12:
        return False
    rid, flags = struct.unpack(">HH", data[:4])
    return rid == qid and bool(flags & 0x8000)


def dns_probe(addr, port=53, timeout=DNS_TIMEOUT, tries=DNS_TRIES, sock_factory=None):
    """True when addr:port sends back a DNS reply to our query."""
    sock_factory = sock_factory or socket.socket
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    for _ in range(max(1, tries)):
        qid = random.randint(1, 0xFFFF)
        s = sock_factory(fam, socket.SOCK_DGRAM)
        try:
            s.settimeout(timeout)
            s.sendto(dns_query(qid), (addr, port))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                data, _src = s.recvfrom(4096)
                if dns_reply_ok(data, qid):
                    return True
        except (OSError, socket.timeout):
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass
    return False


def http_probe(addr, port=80, timeout=HTTP_TIMEOUT, connect=None):
    """True when addr:port answers an HTTP request with a status line."""
    connect = connect or socket.create_connection
    host = "[%s]" % addr if ":" in addr else addr
    try:
        s = connect((addr, port), timeout=timeout)
    except OSError:
        return False
    try:
        s.settimeout(timeout)
        s.sendall(("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: tuxwall-health\r\n\r\n" % host).encode())
        return s.recv(64).startswith(b"HTTP/")
    except OSError:
        return False
    finally:
        try:
            s.close()
        except OSError:
            pass


def _read_text(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


class Env:
    """Every system access of collect(); tests replace the methods."""

    def run(self, args, timeout=8):
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=timeout).stdout
        except Exception:
            return ""

    def read(self, path):
        return _read_text(path)

    def glob(self, pattern):
        return sorted(glob.glob(pattern))

    def unit(self, unit):
        return parse_unit_show(self.run(["systemctl", "show", unit, "-p",
                                         "ActiveState,SubState,NRestarts,ActiveEnterTimestampMonotonic,MainPID"]))

    def ip_addr(self):
        try:
            return json.loads(self.run(["ip", "-j", "addr", "show"]) or "[]")
        except ValueError:
            return []

    def link(self, iface):
        """"up", "nocarrier" (link down / cable out) or "missing"."""
        base = "/sys/class/net/%s" % iface
        if not os.path.isdir(base):
            return "missing"
        try:
            with open(base + "/carrier") as f:
                return "up" if f.read().strip() == "1" else "nocarrier"
        except OSError:            # EINVAL while the interface is admin-down
            return "nocarrier"

    def kea_conf(self):
        try:
            import kea_conf
            return kea_conf.read(KEA_CONF)
        except Exception:
            return {}

    def interfaces_json(self):
        try:
            return json.loads(self.read(INTERFACES_JSON) or "{}")
        except ValueError:
            return {}

    def dns(self, addr, port):
        return dns_probe(addr, port)

    def has_sshd(self):
        return os.path.exists(SSHD_BIN)

    def tcp_listeners(self):
        return self.run(["ss", "-H", "-ltnp"])

    _ports_cache = (0.0, None)

    def sshd_ports(self):
        """sshd's ports (`sshd -T`, cached 10 min); [22] when it cannot tell."""
        at, ports = Env._ports_cache
        if ports is None or time.monotonic() - at > SSHD_PORTS_TTL:
            ports = parse_sshd_ports(self.run([SSHD_BIN, "-T"], timeout=10)) or [22]
            Env._ports_cache = (time.monotonic(), ports)
        return list(ports)

    def http(self, addr, port):
        return http_probe(addr, port)


# ── checks ─────────────────────────────────────────────────────────────────
def _row(check, target, status, note):
    return {"check": check, "target": target, "status": status, "note": note}


def check_kea(env, unit_state, report):
    if unit_state.get("active") != "active":
        report.append(_row("dhcp", "kea-dhcp4-server", "skip",
                           "unit %s (the service incident covers it)" % unit_state.get("active")))
        return []
    roles = roles_from_interfaces_json(env.interfaces_json())
    ifaces, stype = kea_targets(env.kea_conf(), roles)
    pkt = parse_ss_packet(env.run(["ss", "-H", "-0", "-anp"]))
    udp = parse_ss_udp(env.run(["ss", "-H", "-lunp", "sport = :67"]))
    v4 = addr_map(env.ip_addr())["v4"]
    pkt_ifaces = {i for i, comm, _p in pkt if comm == KEA_COMM}
    problems = []
    for iface in ifaces:
        label = roles.get(iface, ("", True))[0]
        name = "%s (%s)" % (iface, label) if label else iface
        link = env.link(iface)
        if link != "up":
            report.append(_row("dhcp", iface, "info",
                               "no carrier (nothing plugged in), not checked" if link == "nocarrier"
                               else "interface does not exist, not checked"))
            continue
        addrs = v4.get(iface) or []
        udp_hit = any(comm == KEA_COMM and (ifc == iface or (a in addrs))
                      for a, ifc, comm, _p in udp)
        ok = (iface in pkt_ifaces) if stype == "raw" else udp_hit
        signal = "packet socket" if stype == "raw" else "UDP :67"
        if ok:
            report.append(_row("dhcp", iface, "ok", "kea-dhcp4 %s on %s%s" % (
                signal, iface, " + UDP :67" if stype == "raw" and udp_hit else "")))
            continue
        why = "" if addrs else " The interface has no IPv4 address, so Kea cannot serve it."
        report.append(_row("dhcp", iface, "fail", "no kea-dhcp4 %s on %s%s" % (signal, iface,
                                                                             "" if addrs else " (no IPv4 address)")))
        problems.append(Problem(
            "health:dhcp:%s" % iface, KEA_UNIT, "critical",
            "DHCP is not running on %s" % name,
            "Kea is active but has no socket on %s - devices on that network get no IPv4 address.%s"
            % (iface, why),
            ["Restart DHCP: sudo systemctl restart kea-dhcp4-server",
             "Check that %s is up and has its address: ip addr show %s" % (iface, iface),
             "Still failing: read the log with journalctl -u kea-dhcp4-server -b"]))
    return problems


def check_unbound(env, unit_state, report):
    if unit_state.get("active") != "active":
        report.append(_row("dns", "unbound", "skip",
                           "unit %s (the service incident covers it)" % unit_state.get("active")))
        return []
    listen, port = unbound_listen(unbound_conf_texts(UNBOUND_MAIN, env.read, env.glob))
    amap = addr_map(env.ip_addr())
    present = amap["all"]
    targets = []
    for a in listen:
        try:
            ip = ipaddress.ip_address(a.split("@", 1)[0])
        except ValueError:
            # an interface name (Unbound 1.18+): its addresses on the box
            names = [addr for addr, ifc in present.items() if ifc == a and not addr.startswith("fe80:")]
            if not names:
                report.append(_row("dns", a, "info", "interface not present, not checked"))
            targets.extend((addr, port) for addr in names)
            continue
        p = int(a.split("@", 1)[1]) if "@" in a and a.split("@", 1)[1].isdigit() else port
        if ip.is_unspecified:
            targets.append(("127.0.0.1" if ip.version == 4 else "::1", p))
        elif str(ip) in present or ip.is_loopback:
            targets.append((str(ip), p))
        else:
            report.append(_row("dns", str(ip), "info", "address not on this router right now "
                               "(interface down?), not checked"))
    problems = []
    for addr, p in targets:
        if env.dns(addr, p):
            report.append(_row("dns", addr, "ok", "answered a DNS query on port %d" % p))
            continue
        report.append(_row("dns", addr, "fail", "no DNS reply on port %d" % p))
        problems.append(Problem(
            "health:dns:%s" % addr, UNBOUND_UNIT, "critical",
            "DNS (Unbound) is not answering on %s" % addr,
            "Unbound is active but a test query to %s port %d got no reply - devices that use this "
            "address for DNS cannot open websites." % (addr, p),
            ["Restart DNS: sudo systemctl restart unbound",
             "Check the configuration: sudo unbound-checkconf",
             "Still failing: read the log with journalctl -u unbound -b"]))
    return problems


def check_nginx(env, unit_state, report):
    conf = env.interfaces_json()
    lan = conf.get("lan") if isinstance(conf, dict) and isinstance(conf.get("lan"), dict) else {}
    addr = str(lan.get("address") or "").split("/", 1)[0]
    if not addr or addr not in addr_map(env.ip_addr())["all"]:
        addr = "127.0.0.1"
    state = unit_state.get("active")
    if state == "active" and env.http(addr, 80):
        report.append(_row("web", "%s:80" % addr, "ok", "nginx answered HTTP"))
        return []
    why = ("nginx is %s" % state) if state != "active" else "nginx is active but does not answer on %s:80" % addr
    report.append(_row("web", "%s:80" % addr, "fail", why))
    return [Problem(
        "health:web:nginx", NGINX_UNIT, "critical",
        "Web server (nginx) is down",
        "%s - the dashboard and the sites on this router are unreachable. Sent as a push only: "
        "the dashboard cannot show it while nginx is down." % why,
        ["Restart it over SSH: sudo systemctl restart nginx",
         "Does not start: sudo nginx -t names the broken configuration line",
         "Still failing: read the log with journalctl -u nginx -b"],
        push_only=True)]


def check_ssh(env, report):
    """sshd listening on the LAN IPv4 address (warning) + the LAN ULA (info)."""
    if not env.has_sshd():
        report.append(_row("ssh", "sshd", "skip", "no SSH server installed"))
        return []
    conf = env.interfaces_json()
    lan = conf.get("lan") if isinstance(conf, dict) and isinstance(conf.get("lan"), dict) else {}
    dev = str(lan.get("device") or "")
    addr = str(lan.get("address") or "").split("/", 1)[0]
    if not addr:
        report.append(_row("ssh", "LAN", "skip", "no LAN address in interfaces.json"))
        return []
    amap = addr_map(env.ip_addr())
    if addr not in amap["all"]:
        report.append(_row("ssh", addr, "info", "the LAN address is not on this router right now "
                           "(interface down?), not checked"))
        return []
    ports = env.sshd_ports()
    rows = parse_ss_listen(env.tcp_listeners())
    ours = [(h, p, users) for h, p, users in rows if p in ports and any(c in SSH_COMMS for c, _pid in users)]
    every = ("*", "0.0.0.0", "::", "")

    def covered(ip):
        wild = {"*", ""} | ({"::"} if ":" in ip else {"0.0.0.0", "::"})
        return [p for p in ports if any(pp == p and (h == ip or h in wild) for h, pp, _u in ours)]
    ok_ports = covered(addr)
    problems = []
    if ok_ports:
        report.append(_row("ssh", "%s:%s" % (addr, ",".join(map(str, ok_ports))), "ok", "sshd listens on the LAN"))
    else:
        strangers = sorted({c for h, p, users in rows if p in ports and (h == addr or h in every)
                            for c, _pid in users if c not in SSH_COMMS})
        why = " (port %s is held by %s)" % ("/".join(map(str, ports)), ", ".join(strangers)) if strangers else ""
        report.append(_row("ssh", "%s:%s" % (addr, "/".join(map(str, ports))), "fail",
                           "sshd is not listening on the LAN address%s" % why))
        problems.append(Problem(
            "health:ssh:lan", SSH_SOCKET, "warning",
            "SSH is not reachable on the LAN",
            "sshd is not listening on %s port %s%s - SSH logins from the LAN fail. The dashboard still "
            "works; fix SSH from the router's console (screen and keyboard)." % (addr, "/".join(map(str, ports)), why),
            ["Start SSH again: sudo systemctl restart ssh.socket (no socket activation: sudo systemctl restart ssh)",
             "Check the configuration: sudo sshd -t",
             "sshd must listen on %s: sudo sshd -T | grep -i listenaddress" % addr,
             "Still failing: read the log with journalctl -u ssh.socket -u ssh -b"]))
    ulas = []
    for a, ifc in amap["all"].items():
        try:
            if ifc == dev and ipaddress.ip_address(a) in ipaddress.ip_network("fc00::/7"):
                ulas.append(a)
        except ValueError:
            pass
    for ula in sorted(ulas):
        if covered(ula):
            report.append(_row("ssh", "[%s]" % ula, "ok", "sshd listens on the LAN IPv6 ULA"))
        else:
            report.append(_row("ssh", "[%s]" % ula, "info", "sshd does not listen on the LAN IPv6 ULA (no SSH "
                               "when DHCPv4 fails): sudo tuxwall-sshd-listen --init"))
    return problems


def restart_problems(units, previous, report):
    """Units whose NRestarts grew since the previous run (a restart loop)."""
    out = []
    for unit, st in units.items():
        before = previous.get(unit)
        now = st.get("restarts", 0)
        if before is None or now <= before:
            continue
        label = UNIT_LABEL.get(unit, unit)
        report.append(_row("restarts", unit, "fail", "systemd restarted it %d time(s) since the last check"
                           % (now - before)))
        out.append(Problem(
            "health:restarts:%s" % unit, unit, "critical" if unit != NGINX_UNIT else "warning",
            "%s keeps restarting" % label,
            "systemd restarted %s %d time(s) in the last minutes (%d since boot): it fails shortly after "
            "starting, so the service works only part of the time." % (unit, now - before, now),
            ["Look at why it stops: journalctl -u %s -b" % UNIT_SHORT.get(unit, unit),
             "Fix the cause, then: sudo systemctl restart %s" % UNIT_SHORT.get(unit, unit)],
            push_only=(unit == NGINX_UNIT), grace="boot"))
    return out


def collect(env, previous_restarts, web_push=True):
    """-> (problems, unit states, report rows)."""
    report = []
    units = {u: env.unit(u) for u in (KEA_UNIT, UNBOUND_UNIT, NGINX_UNIT)}
    problems = []
    for fn, unit in ((check_kea, KEA_UNIT), (check_unbound, UNBOUND_UNIT)):
        try:
            problems.extend(fn(env, units[unit], report))
        except Exception as exc:
            report.append(_row(fn.__name__, unit, "error", repr(exc)[:160]))
    if web_push:
        try:
            problems.extend(check_nginx(env, units[NGINX_UNIT], report))
        except Exception as exc:
            report.append(_row("web", NGINX_UNIT, "error", repr(exc)[:160]))
    restarts_units = units if web_push else {u: s for u, s in units.items() if u != NGINX_UNIT}
    problems.extend(restart_problems(restarts_units, previous_restarts, report))
    try:
        ssh = check_ssh(env, report)
        if ssh:
            # the socket's (re)start time gives the usual grace; not in the restart-loop check
            units = dict(units, **{SSH_SOCKET: env.unit(SSH_SOCKET)})
        problems.extend(ssh)
    except Exception as exc:
        report.append(_row("ssh", "sshd", "error", repr(exc)[:160]))
    return problems, units, report


# a check that raised cannot tell anything about its incidents (collect()'s error rows)
ERROR_PREFIX = {"check_kea": "health:dhcp:*", "check_unbound": "health:dns:*", "web": "health:web:*",
                "ssh": "health:ssh:*"}


class Monitor:
    """Grace period, consecutive-failure gate and interval for collect()."""

    def __init__(self, interval=CHECK_INTERVAL, grace=GRACE_SECONDS, strikes=STRIKES):
        self.interval, self.grace, self.need = interval, grace, strikes
        self.last_run = None
        self.strikes = {}
        self.active = {}
        self.restarts = {}
        self.report = []
        self.units = {}
        self.pending = set()        # keys / "prefix*" the last run could not evaluate yet

    def due(self, now):
        return self.last_run is None or now - self.last_run >= self.interval - 5

    def in_grace(self, now, problem, units):
        if now < self.grace:                      # monotonic clock = seconds since boot
            return True
        if problem.grace == "boot":
            return False
        enter = (units.get(problem.unit) or {}).get("active_enter") or 0
        return bool(enter) and now - enter < self.grace

    def update(self, now, problems, units, report=None):
        """Feed one run; -> {key: Problem} of the incidents to hold open."""
        baseline = self.last_run is not None
        self.last_run = now
        self.units = units
        self.report = list(report or [])
        self.restarts = {u: s.get("restarts", 0) for u, s in units.items()}
        current, pending = {}, set()
        for p in problems:
            if self.in_grace(now, p, units):
                self.report.append(_row("grace", p.key, "info", "within %d s of boot or a restart" % self.grace))
                pending.add(p.key)
                continue
            current[p.key] = p
        self.strikes = {k: self.strikes.get(k, 0) + 1 for k in current}
        self.active = {k: p for k, p in current.items() if self.strikes[k] >= self.need}
        pending.update(k for k in current if k not in self.active)
        if not baseline:                # NRestarts has no earlier value to compare with yet
            pending.add("health:restarts:*")
        for r in self.report:
            if r.get("status") == "error" and r.get("check") in ERROR_PREFIX:
                pending.add(ERROR_PREFIX[r["check"]])
        self.pending = pending
        return self.active

    def step(self, env, now=None, web_push=True):
        now = time.monotonic() if now is None else now
        if self.due(now):
            problems, units, report = collect(env, self.restarts, web_push=web_push)
            self.update(now, problems, units, report)
        return self.active

    def status(self):
        return {"checked_at_monotonic": self.last_run, "report": list(self.report),
                "active": sorted(self.active), "strikes": dict(self.strikes), "pending": sorted(self.pending)}
