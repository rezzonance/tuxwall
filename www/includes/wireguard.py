"""WireGuard / VPN: the wg0 server config and state, keys, peers and client
configs, the routing/forwarding and DNS glue and the WAN firewall rules for
the listen port. Moved out of api_server.py unchanged (3.6.0 split):
api_server.py serves the /api/wireguard routes.

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__). WG_STATE_FILE stays there (BLOCKLIST_DIR at import time). The
WAN lookups come from wan.py (3.6.0 step 3a): detect_wan_iface,
wan_interface_no_config, wan_ipv4_cached.
"""
import base64
import ipaddress
import json
import os
import re
import subprocess
import time

import wan as _wan          # WAN lookups (3.6.0 step 3a)

_host = None


def bind(host):
    global _host
    _host = host


# --- WireGuard / VPN ------------------------------------------------------
WG_CONF = "/etc/wireguard/wg0.conf"
WG_IFACE = "wg0"
WG_DEFAULT_ADDRESS = "10.0.0.1/24"
WG_V6_ADDRESS = "fd00:2::1/64"
WG_V6_SUBNET = "fd00:2::/64"
WG_DEFAULT_DNS = ""  # derived: the router's own primary LAN address


def _wg_default_dns():
    global WG_DEFAULT_DNS
    if WG_DEFAULT_DNS:
        return WG_DEFAULT_DNS
    conf = _host._net_conf()
    for addr in (conf.get("lan_address"), _host._topo("lan_address")):
        if not addr:
            continue
        try:
            WG_DEFAULT_DNS = str(ipaddress.ip_interface(str(addr)).ip)
            return WG_DEFAULT_DNS
        except ValueError:
            pass
    # dynamic: first private v4 on the first non-WAN interface
    wan = _wan.detect_wan_iface()
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                             capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            if parts[1] in ("lo", wan):
                continue
            ip = parts[3].split("/")[0]
            if ipaddress.ip_address(ip).is_private:
                WG_DEFAULT_DNS = ip
                return ip
    except Exception:
        pass
    return "192.168.1.1"  # last resort
WG_DEFAULT_ALLOWED_IPS = "0.0.0.0/0, ::/0"
WG_DEFAULT_KEEPALIVE = 25
WG_DEFAULT_PORT = 51820
WG_NAME_RE = re.compile(r"[^\w .-]")


def is_wg_key(value):
    """True if value looks like a WireGuard key (base64 of 32 bytes).

    `wg show ... private-key` prints "(none)" when the kernel has no key for
    the interface, so we must never treat that placeholder as a real key."""
    if not isinstance(value, str):
        return False
    value = value.strip()
    if not value or len(value) > 44:
        return False
    try:
        return len(base64.b64decode(value + "=" * (-len(value) % 4))) == 32
    except Exception:
        return False


def _wg(args, input_text=None, timeout=15):
    proc = subprocess.run(
        ["wg"] + args, input=input_text,
        capture_output=True, text=True, timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "wg failed").strip())
    return proc.stdout


def wg_genkey():
    return _wg(["genkey"]).strip()


def wg_pubkey(private_key):
    return _wg(["pubkey"], input_text=(private_key or "") + "\n").strip()


def wg_systemctl(args, timeout=60):
    proc = subprocess.run(
        ["systemctl"] + args, capture_output=True, text=True, timeout=timeout
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "systemctl failed").strip())






_WG_RAW_FWD_RE = re.compile(
    r"ip6?tables -C FORWARD -[io] %i -j ACCEPT 2>/dev/null \|\| "
    r"ip6?tables -A FORWARD -[io] %i -j ACCEPT; ")


_WG_RAW_DNS_RE = re.compile(
    r"ip6?tables -C INPUT -i %i -s \S+ -p (?:udp|tcp) --dport 53 -j ACCEPT 2>/dev/null \|\| "
    r"ip6?tables -A INPUT -i %i -s \S+ -p (?:udp|tcp) --dport 53 -j ACCEPT; ?")


def _wg_raw_forward_disabled():
    """True once an applied policy matrix took over WireGuard forwarding
    (interfaces.json policy.wg_raw_forward == false)."""
    if _host._topology is None or not _host._topology.has_file():
        return False
    try:
        pol = _host._topology.load().get("policy")
        return isinstance(pol, dict) and pol.get("wg_raw_forward") is False
    except Exception:
        return False


def ensure_wg_routing():
    """Make sure VPN clients can reach the internet.

    Enables IPv4 forwarding and installs NAT masquerade + FORWARD accept rules
    for the WireGuard interface. Idempotent, so it is safe to call on every
    peer write without duplicating rules."""
    wan = _wan.wan_interface_no_config()
    if not wan:
        return
    try:
        subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"],
                       capture_output=True, text=True, timeout=5)
        subprocess.run(["sysctl", "-w", "net.ipv6.conf.all.forwarding=1"],
                       capture_output=True, text=True, timeout=5)
        state = load_wg_state()
        subnet = wg_client_subnet(state)
        v6subnet = WG_V6_SUBNET
        adds = [
            ["iptables", "-t", "nat", "-A", "POSTROUTING", "-s", subnet,
             "-o", wan, "-j", "MASQUERADE"],
            ["iptables", "-A", "FORWARD", "-i", WG_IFACE, "-j", "ACCEPT"],
            ["iptables", "-A", "FORWARD", "-o", WG_IFACE, "-j", "ACCEPT"],
            ["iptables", "-A", "INPUT", "-i", WG_IFACE, "-s", subnet,
             "-p", "udp", "--dport", "53", "-j", "ACCEPT"],
            ["iptables", "-A", "INPUT", "-i", WG_IFACE, "-s", subnet,
             "-p", "tcp", "--dport", "53", "-j", "ACCEPT"],
            ["ip6tables", "-t", "nat", "-A", "POSTROUTING", "-s", v6subnet,
             "-o", wan, "-j", "MASQUERADE"],
            ["ip6tables", "-A", "FORWARD", "-i", WG_IFACE, "-j", "ACCEPT"],
            ["ip6tables", "-A", "FORWARD", "-o", WG_IFACE, "-j", "ACCEPT"],
            ["ip6tables", "-A", "INPUT", "-i", WG_IFACE, "-s", v6subnet,
             "-p", "udp", "--dport", "53", "-j", "ACCEPT"],
            ["ip6tables", "-A", "INPUT", "-i", WG_IFACE, "-s", v6subnet,
             "-p", "tcp", "--dport", "53", "-j", "ACCEPT"],
        ]
        if _wg_raw_forward_disabled():
            # the interface policy matrix replaced these with tagged ufw rules;
            # the DNS INPUT accepts only repeat the ufw allows added below
            adds = [a for a in adds if a[1:3] not in (["-A", "FORWARD"], ["-A", "INPUT"])]
        for add in adds:
            check = ["-C" if x == "-A" else x for x in add]
            if subprocess.run(check, capture_output=True, text=True,
                              timeout=10).returncode != 0:
                subprocess.run(add, capture_output=True, text=True, timeout=10)
        try:
            _host._ufw(["allow", "in on {} from {} to any port 53 proto udp".format(
                WG_IFACE, subnet)])
            _host._ufw(["allow", "in on {} from {} to any port 53 proto tcp".format(
                WG_IFACE, subnet)])
            _host._ufw(["allow", "in on {} from {} to any port 53 proto udp".format(
                WG_IFACE, v6subnet)])
            _host._ufw(["allow", "in on {} from {} to any port 53 proto tcp".format(
                WG_IFACE, v6subnet)])
        except Exception:
            pass
    except Exception:
        pass
    ensure_wg_dns()


def ensure_wg_dns():
    """Let WireGuard clients use the router's own DNS (unbound).

    Unbound refuses everything except the LAN by default, so we add an
    access-control allow for the VPN subnet. Unbound picks the most specific
    netblock, so the /24 allow overrides the 0.0.0.0/0 refuse."""
    try:
        state = load_wg_state()
        subnet = wg_client_subnet(state)
        path = "/etc/unbound/unbound.conf.d/90-wireguard-dns.conf"
        content = (
            "# Managed by the tuxwall WireGuard page - DO NOT EDIT\n"
            "server:\n"
            "    access-control: {} allow\n".format(subnet)
        )
        try:
            with open(path, "r") as f:
                current = f.read()
        except OSError:
            current = ""
        if current != content:
            tmp = path + ".tmp"
            with open(tmp, "w") as f:
                f.write(content)
            os.replace(tmp, path)
            _host.reload_unbound()
    except Exception:
        pass


def load_wg_state():
    try:
        with open(_host.WG_STATE_FILE, "r") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {"server": {}, "peers": []}


def save_wg_state(state):
    os.makedirs(_host.BLOCKLIST_DIR, exist_ok=True)
    tmp = _host.WG_STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, _host.WG_STATE_FILE)
    try:
        os.chmod(_host.WG_STATE_FILE, 0o600)
    except OSError:
        pass


def read_wg_conf_interface():
    address = WG_DEFAULT_ADDRESS
    listen_port = WG_DEFAULT_PORT
    private_key = ""
    try:
        with open(WG_CONF, "r") as f:
            for line in f:
                ls = line.strip()
                if ls.startswith("Address ="):
                    address = ls.split("=", 1)[1].strip()
                elif ls.startswith("ListenPort ="):
                    try:
                        listen_port = int(ls.split("=", 1)[1].strip())
                    except ValueError:
                        pass
                elif ls.startswith("PrivateKey ="):
                    private_key = ls.split("=", 1)[1].strip()
    except OSError:
        pass
    return address, listen_port, private_key


def _wg_running_private_key():
    try:
        key = _wg(["show", WG_IFACE, "private-key"]).strip()
    except Exception:
        return ""
    return key if is_wg_key(key) else ""


def _wg_server_private_key(state):
    """Server private key from the state file, then the on-disk config, then
    the live interface. Only real keys are returned; the kernel reports
    "(none)" when the interface has no key, which is never a usable key."""
    server = state.get("server") or {}
    priv = server.get("private_key") or ""
    if not is_wg_key(priv):
        priv = ""
    if not priv:
        _, _, priv = read_wg_conf_interface()
    if not is_wg_key(priv):
        priv = ""
    if not priv:
        priv = _wg_running_private_key()
    return priv


def _wg_recover_server_key(state):
    """Persist a recoverable server private key back into the state file so a
    later write never drops it from the config again."""
    server = state.get("server")
    if not isinstance(server, dict):
        server = {}
        state["server"] = server
    if not is_wg_key(server.get("private_key") or ""):
        priv = _wg_server_private_key(state)
        if is_wg_key(priv):
            server["private_key"] = priv
        else:
            server.pop("private_key", None)
        save_wg_state(state)
    return server


def write_wg_conf(state):
    server = state.get("server") or {}
    conf_addr, conf_port, conf_priv = read_wg_conf_interface()
    priv = server.get("private_key") or conf_priv or _wg_running_private_key()
    if not is_wg_key(priv):
        priv = ""
    subnet = wg_client_subnet(state)
    wan = _wan.wan_interface_no_config()
    lines = [
        "# Managed by the tuxwall WireGuard page - DO NOT EDIT",
        "[Interface]",
        "Address = {}, {}".format(
            (server.get("address") or conf_addr or WG_DEFAULT_ADDRESS).split(",")[0].strip(),
            WG_V6_ADDRESS),
        "ListenPort = {}".format(server.get("listen_port") or conf_port or WG_DEFAULT_PORT),
    ]
    if priv:
        lines.append("PrivateKey = {}".format(priv))
    if wan:
        lines.append(
            "PostUp = iptables -C FORWARD -i %i -j ACCEPT 2>/dev/null || "
            "iptables -A FORWARD -i %i -j ACCEPT; "
            "iptables -C FORWARD -o %i -j ACCEPT 2>/dev/null || "
            "iptables -A FORWARD -o %i -j ACCEPT; "
            "iptables -t nat -C POSTROUTING -s {} -o {} -j MASQUERADE 2>/dev/null || "
            "iptables -t nat -A POSTROUTING -s {} -o {} -j MASQUERADE; "
            "iptables -C INPUT -i %i -s {} -p udp --dport 53 -j ACCEPT 2>/dev/null || "
            "iptables -A INPUT -i %i -s {} -p udp --dport 53 -j ACCEPT; "
            "iptables -C INPUT -i %i -s {} -p tcp --dport 53 -j ACCEPT 2>/dev/null || "
            "iptables -A INPUT -i %i -s {} -p tcp --dport 53 -j ACCEPT; "
            "ip6tables -C FORWARD -i %i -j ACCEPT 2>/dev/null || "
            "ip6tables -A FORWARD -i %i -j ACCEPT; "
            "ip6tables -C FORWARD -o %i -j ACCEPT 2>/dev/null || "
            "ip6tables -A FORWARD -o %i -j ACCEPT; "
            "ip6tables -t nat -C POSTROUTING -s {} -o {} -j MASQUERADE 2>/dev/null || "
            "ip6tables -t nat -A POSTROUTING -s {} -o {} -j MASQUERADE; "
            "ip6tables -C INPUT -i %i -s {} -p udp --dport 53 -j ACCEPT 2>/dev/null || "
            "ip6tables -A INPUT -i %i -s {} -p udp --dport 53 -j ACCEPT; "
            "ip6tables -C INPUT -i %i -s {} -p tcp --dport 53 -j ACCEPT 2>/dev/null || "
            "ip6tables -A INPUT -i %i -s {} -p tcp --dport 53 -j ACCEPT; "
            "sysctl -w net.ipv4.ip_forward=1; "
            "sysctl -w net.ipv6.conf.all.forwarding=1".format(
                subnet, wan, subnet, wan, subnet, subnet, subnet, subnet,
                WG_V6_SUBNET, wan, WG_V6_SUBNET, wan,
                WG_V6_SUBNET, WG_V6_SUBNET, WG_V6_SUBNET, WG_V6_SUBNET))
        lines.append(
            "PostDown = iptables -D FORWARD -i %i -j ACCEPT 2>/dev/null; "
            "iptables -D FORWARD -o %i -j ACCEPT 2>/dev/null; "
            "iptables -t nat -D POSTROUTING -s {} -o {} -j MASQUERADE 2>/dev/null; "
            "iptables -D INPUT -i %i -s {} -p udp --dport 53 -j ACCEPT 2>/dev/null; "
            "iptables -D INPUT -i %i -s {} -p tcp --dport 53 -j ACCEPT 2>/dev/null; "
            "ip6tables -D FORWARD -i %i -j ACCEPT 2>/dev/null; "
            "ip6tables -D FORWARD -o %i -j ACCEPT 2>/dev/null; "
            "ip6tables -t nat -D POSTROUTING -s {} -o {} -j MASQUERADE 2>/dev/null; "
            "ip6tables -D INPUT -i %i -s {} -p udp --dport 53 -j ACCEPT 2>/dev/null; "
            "ip6tables -D INPUT -i %i -s {} -p tcp --dport 53 -j ACCEPT 2>/dev/null".format(
                subnet, wan, subnet, subnet,
                WG_V6_SUBNET, wan, WG_V6_SUBNET, WG_V6_SUBNET))
        if _wg_raw_forward_disabled():
            # ufw route rules / the policy matrix own WireGuard forwarding:
            # raw FORWARD -i/-o wg0 ACCEPTs would bypass them. PostDown keeps
            # its (harmless) deletes so older rules are cleaned up on wg down.
            lines[-2] = _WG_RAW_DNS_RE.sub("", _WG_RAW_FWD_RE.sub("", lines[-2]))
    for peer in state.get("peers", []):
        lines.append("")
        lines.append("# Peer: {}".format(peer.get("name") or "device"))
        lines.append("[Peer]")
        lines.append("PublicKey = {}".format(peer["public_key"]))
        addr = (peer.get("address") or "").split("/")[0]
        last = addr.split(".")[3] if "." in addr else ""
        v6 = wg_client_v6(last) if last else ""
        lines.append("AllowedIPs = {}/32, {}/128".format(addr, v6))
    lines.append("")
    os.makedirs(os.path.dirname(WG_CONF), exist_ok=True)
    tmp = WG_CONF + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines))
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, WG_CONF)


def apply_wg_config():
    try:
        subprocess.run(
            ["bash", "-c",
             "wg syncconf {} <(wg-quick strip {})".format(WG_IFACE, WG_IFACE)],
            capture_output=True, text=True, timeout=30,
        )
    except Exception:
        pass
    ensure_wg_routing()


def parse_wg_dump(dump):
    lines = dump.splitlines()
    if not lines:
        return {"public_key": "", "listen_port": 0, "peers": []}
    iface = lines[0].split("\t")
    peers = []
    for line in lines[1:]:
        p = line.split("\t")
        if len(p) < 8:
            continue
        peers.append({
            "public_key": p[0],
            "preshared_key": "" if p[1] in ("", "(none)") else p[1],
            "endpoint": "" if p[2] in ("", "(none)") else p[2],
            "allowed_ips": "" if p[3] in ("", "(none)") else p[3],
            "last_handshake": int(p[4]) if p[4].isdigit() else 0,
            "rx": int(p[5]) if p[5].isdigit() else 0,
            "tx": int(p[6]) if p[6].isdigit() else 0,
            "keepalive": int(p[7]) if p[7].isdigit() else 0,
        })
    return {
        "public_key": iface[1] if len(iface) > 1 and is_wg_key(iface[1]) else "",
        "listen_port": int(iface[2]) if len(iface) > 2 and iface[2].isdigit() else 0,
        "peers": peers,
    }


def next_wg_client_ip(state):
    used = set()
    for p in state.get("peers", []):
        try:
            used.add(int(p["address"].split("/")[0].split(".")[3]))
        except (ValueError, IndexError):
            pass
    base = (state.get("server") or {}).get("address", WG_DEFAULT_ADDRESS)
    prefix = ".".join(base.split("/")[0].split(".")[:3])
    for i in range(2, 254):
        if i not in used:
            return "{}.{}".format(prefix, i)
    raise RuntimeError("No free client IP addresses in the /24")


def wg_client_subnet(state):
    base = (state.get("server") or {}).get("address", WG_DEFAULT_ADDRESS)
    return ".".join(base.split("/")[0].split(".")[:3]) + ".0/24"


def wg_client_v6(last_octet):
    return WG_V6_SUBNET.split("/")[0] + "{}".format(last_octet)


def build_client_conf(client_priv, server_pub, client_ip, endpoint,
                      allowed_ips, dns, keepalive):
    last = client_ip.split("/")[0].split(".")[3] if "." in client_ip else ""
    v6 = wg_client_v6(last) if last else ""
    return (
        "[Interface]\n"
        "PrivateKey = {}\n"
        "Address = {}/24, {}/64\n"
        "DNS = {}\n"
        "\n"
        "[Peer]\n"
        "PublicKey = {}\n"
        "AllowedIPs = {}\n"
        "Endpoint = {}\n"
        "PersistentKeepalive = {}\n"
    ).format(client_priv, client_ip, v6, dns, server_pub, allowed_ips,
             endpoint, keepalive)


def _wg_server_pub():
    state = load_wg_state()
    server_priv = _wg_server_private_key(state)
    return wg_pubkey(server_priv) if server_priv else ""


def _wg_endpoint(listen_port):
    wan = _wan.wan_ipv4_cached()
    return "{}:{}".format(wan or "YOUR_WAN_IP", listen_port)


WG_UFW_TAG = "tuxwall-wireguard"     # the listen port on the WAN (fw_guard owner "wireguard")
WG_SSH_UFW_TAG = "tuxwall-vpn-ssh"   # SSH from VPN clients (an ordinary, editable rule)


def _sshd_ports():
    """Ports sshd listens on (`sshd -T`); [22] when it cannot tell, [] without sshd."""
    try:
        out = subprocess.run(["sshd", "-T"], capture_output=True, text=True, timeout=10).stdout
    except FileNotFoundError:
        return []
    except Exception:
        out = ""
    ports = sorted({int(m) for m in re.findall(r"(?m)^port (\d+)$", out or "") if 0 < int(m) < 65536})
    return ports or [22]


def wg_ufw_open_rules(listen_port, wan, client_subnet, ssh_ports=()):
    """ufw argv lists for a new WireGuard server: the listen port on the WAN
    only (never on every interface), DNS + SSH from the VPN subnets."""
    if wan:
        rules = [["allow", "in", "on", wan, "to", "any", "port", str(listen_port), "proto", "udp",
                  "comment", WG_UFW_TAG]]
    else:  # no WAN known: reachable at all beats a VPN nobody can reach
        rules = [["allow", "{}/udp".format(listen_port), "comment", WG_UFW_TAG]]
    for net in (client_subnet, WG_V6_SUBNET):
        for proto in ("udp", "tcp"):
            rules.append(["allow", "in on {} from {} to any port 53 proto {}".format(WG_IFACE, net, proto)])
    for port in ssh_ports:
        for net in (client_subnet, WG_V6_SUBNET):
            rules.append(["allow", "in", "on", WG_IFACE, "from", net, "to", "any", "port", str(port),
                          "proto", "tcp", "comment", WG_SSH_UFW_TAG])
    return rules


def setup_wireguard(body):
    if os.path.exists(WG_CONF):
        return {"ok": True, "already": True}
    address = (body.get("address") or WG_DEFAULT_ADDRESS).strip()
    # 2026-11-03 audit: this value is written into wg0.conf, which wg-quick
    # executes (PostUp/PostDown run through a root shell) - a newline or
    # metacharacter here is directive injection. Anchor to IP/CIDR syntax.
    try:
        for part in address.split(","):
            ipaddress.ip_network(part.strip(), strict=False)
    except ValueError:
        raise RuntimeError("Invalid WireGuard address (IP or CIDR only)")
    try:
        listen_port = int(body.get("listen_port") or WG_DEFAULT_PORT)
    except (TypeError, ValueError):
        raise RuntimeError("Invalid listen port")
    if not (0 < listen_port < 65536):
        raise RuntimeError("Invalid listen port")
    dns = (body.get("dns") or _wg_default_dns()).strip()
    allowed_ips = (body.get("allowed_ips") or WG_DEFAULT_ALLOWED_IPS).strip()
    try:
        keepalive = int(body.get("keepalive") or WG_DEFAULT_KEEPALIVE)
    except (TypeError, ValueError):
        keepalive = WG_DEFAULT_KEEPALIVE
    endpoint = (body.get("endpoint") or "").strip()
    if not endpoint:
        endpoint = _wan.wan_ipv4_cached()
    if not endpoint:
        raise RuntimeError("Could not detect the WAN IP - provide an endpoint")

    server_priv = wg_genkey()
    state = {
        "server": {
            "address": address,
            "listen_port": listen_port,
            "dns": dns,
            "allowed_ips": allowed_ips,
            "keepalive": keepalive,
            "endpoint": endpoint,
            "private_key": server_priv,
        },
        "peers": [],
    }
    save_wg_state(state)
    write_wg_conf(state)
    client_subnet = wg_client_subnet(state)
    for rule in wg_ufw_open_rules(listen_port, _wan.wan_interface_no_config(), client_subnet, _sshd_ports()):
        _host._ufw(rule)
    wg_systemctl(["enable", "wg-quick@{}".format(WG_IFACE)])
    wg_systemctl(["restart", "wg-quick@{}".format(WG_IFACE)])
    ensure_wg_routing()
    return {
        "ok": True,
        "already": False,
        "public_key": wg_pubkey(server_priv),
        "endpoint": _wg_endpoint(listen_port),
    }


def add_wg_peer(name=""):
    state = load_wg_state()
    _wg_recover_server_key(state)
    server = state.get("server") or {}
    if not is_wg_key(server.get("private_key") or ""):
        if not os.path.exists(WG_CONF):
            raise RuntimeError("WireGuard is not configured yet")
        raise RuntimeError("WireGuard server private key is missing - regenerate it first")
    client_priv = wg_genkey()
    client_pub = wg_pubkey(client_priv)
    client_ip = next_wg_client_ip(state)
    clean_name = WG_NAME_RE.sub("", (name or "").strip())[:40] or "device"
    state["peers"].append({
        "name": clean_name,
        "public_key": client_pub,
        "private_key": client_priv,
        "address": "{}/24".format(client_ip),
        "added_at": time.time(),
    })
    save_wg_state(state)
    write_wg_conf(state)
    apply_wg_config()
    server_pub = wg_pubkey(server["private_key"]) if server.get("private_key") else ""
    allowed_ips = server.get("allowed_ips") or WG_DEFAULT_ALLOWED_IPS
    dns = server.get("dns") or _wg_default_dns()
    keepalive = server.get("keepalive") or WG_DEFAULT_KEEPALIVE
    port = server.get("listen_port") or WG_DEFAULT_PORT
    endpoint_host = server.get("endpoint") or _wan.wan_ipv4_cached()
    if not endpoint_host or endpoint_host.startswith("YOUR_WAN_IP"):
        endpoint_host = _wan.wan_ipv4_cached()
    endpoint = "{}:{}".format(endpoint_host, port)
    conf = build_client_conf(
        client_priv, server_pub, client_ip, endpoint,
        allowed_ips, dns, keepalive,
    )
    return {
        "ok": True,
        "name": clean_name,
        "public_key": client_pub,
        "address": client_ip,
        "endpoint": endpoint,
        "config": conf,
    }


def peer_config(public_key):
    state = load_wg_state()
    peer = next((p for p in state.get("peers", [])
                 if p.get("public_key") == public_key), None)
    if not peer or not peer.get("private_key"):
        raise RuntimeError("Client config unavailable for this peer")
    server = state.get("server") or {}
    server_priv = _wg_server_private_key(state)
    if not server_priv:
        raise RuntimeError("Server private key not found")
    server_pub = wg_pubkey(server_priv)
    client_ip = peer["address"].split("/")[0]
    port = server.get("listen_port") or WG_DEFAULT_PORT
    endpoint_host = server.get("endpoint") or _wan.wan_ipv4_cached()
    if not endpoint_host or endpoint_host.startswith("YOUR_WAN_IP"):
        endpoint_host = _wan.wan_ipv4_cached()
    endpoint = "{}:{}".format(endpoint_host, port)
    conf = build_client_conf(
        peer["private_key"], server_pub, client_ip, endpoint,
        server.get("allowed_ips") or WG_DEFAULT_ALLOWED_IPS,
        server.get("dns") or _wg_default_dns(),
        server.get("keepalive") or WG_DEFAULT_KEEPALIVE,
    )
    return {"ok": True, "name": peer.get("name"), "config": conf,
            "endpoint": endpoint}


def remove_wg_peer(public_key):
    state = load_wg_state()
    before = len(state.get("peers", []))
    state["peers"] = [p for p in state.get("peers", [])
                      if p.get("public_key") != public_key]
    if len(state["peers"]) == before:
        raise RuntimeError("Peer not found")
    _wg_recover_server_key(state)
    save_wg_state(state)
    write_wg_conf(state)
    apply_wg_config()
    return {"ok": True}


def rename_wg_peer(public_key, name):
    clean = WG_NAME_RE.sub("", (name or "").strip())[:40] or "device"
    state = load_wg_state()
    for peer in state.get("peers", []):
        if peer.get("public_key") == public_key:
            peer["name"] = clean
            _wg_recover_server_key(state)
            save_wg_state(state)
            write_wg_conf(state)
            return {"ok": True, "name": clean}
    raise RuntimeError("Peer not found")


def wg_interface_start():
    wg_systemctl(["start", "wg-quick@{}".format(WG_IFACE)])


def wg_interface_stop():
    wg_systemctl(["stop", "wg-quick@{}".format(WG_IFACE)])


def build_wireguard():
    configured = os.path.exists(WG_CONF)
    state = load_wg_state()
    conf_addr, conf_port, conf_priv = read_wg_conf_interface()
    server_priv = _wg_server_private_key(state)
    if configured and not is_wg_key(conf_priv) and server_priv:
        _wg_recover_server_key(state)
        write_wg_conf(state)
        _, _, conf_priv = read_wg_conf_interface()
    server_pub = wg_pubkey(server_priv) if server_priv else ""
    up = False
    live_peers = []
    live_pub = ""
    live_port = 0
    if configured:
        try:
            dump = _wg(["show", WG_IFACE, "dump"])
            parsed = parse_wg_dump(dump)
            up = True
            live_peers = parsed["peers"]
            live_pub = parsed["public_key"]
            live_port = parsed["listen_port"]
        except Exception:
            up = False

    state_peers = {p.get("public_key"): p for p in state.get("peers", [])}
    all_keys = set(live_peers and {p["public_key"] for p in live_peers}) | set(state_peers)
    live_map = {p["public_key"]: p for p in live_peers}
    peers = []
    for idx, pk in enumerate(sorted(all_keys), 1):
        lp = live_map.get(pk, {})
        sp = state_peers.get(pk, {})
        addr = (sp.get("address") or "").split("/")[0]
        if not addr:
            addr = (lp.get("allowed_ips") or "").split("/")[0]
        peers.append({
            "public_key": pk,
            "name": sp.get("name") or "Peer {}".format(idx),
            "address": addr,
            "allowed_ips": lp.get("allowed_ips", ""),
            "endpoint": lp.get("endpoint", ""),
            "last_handshake": lp.get("last_handshake", 0),
            "rx": lp.get("rx", 0),
            "tx": lp.get("tx", 0),
            "keepalive": lp.get("keepalive", 0),
            "has_config": bool(sp.get("private_key")),
            "added_at": sp.get("added_at"),
        })
    peers.sort(key=lambda p: (p["address"] or "z"))

    server = state.get("server") or {}
    listen_port = conf_port or live_port or server.get("listen_port") or WG_DEFAULT_PORT
    return {
        "ok": True,
        "configured": configured,
        "wan_ip": _wan.wan_ipv4_cached(),
        "endpoint": _wg_endpoint(listen_port) if configured else "",
        "interface": {
            "name": WG_IFACE,
            "up": up,
            "public_key": (live_pub if is_wg_key(live_pub) else "") or server_pub,
            "listen_port": listen_port,
            "address": conf_addr,
            "dns": server.get("dns") or _wg_default_dns(),
            "allowed_ips": server.get("allowed_ips") or WG_DEFAULT_ALLOWED_IPS,
            "keepalive": server.get("keepalive") or WG_DEFAULT_KEEPALIVE,
            "rx": sum(p["rx"] for p in live_peers),
            "tx": sum(p["tx"] for p in live_peers),
            "service_active": _host.service_active("wg-quick@{}".format(WG_IFACE)),
        },
        "peers": peers,
    }
