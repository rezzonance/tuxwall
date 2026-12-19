"""PPPoE on the WAN (3.7.0): pppd's files, the login secrets, the connection presets.

The WAN record (interfaces.json, 0644) holds the logical WAN "ppp0", its Ethernet "port"
and the login NAME only - never the password. The password lives only in pppd's secrets
files (0600 root), inside a block TuxWall manages; lines outside the block are kept as
they are. The dashboard only ever learns whether a password is set.

    /etc/ppp/peers/tuxwall-wan    the connection (pppoe.so on the port, ifname ppp0, ...)
    /etc/ppp/chap-secrets         \\ the TuxWall block: "user" * "password" *
    /etc/ppp/pap-secrets          /  (ISPs use either; pppd picks by the server's request)
    ppp@tuxwall-wan.service       the ppp package's own unit: pppd call tuxwall-wan nodetach
    /etc/ppp/ip-up.d/50-tuxwall   link up (LINKNAME=tuxwall-wan): the networkd-dispatcher WAN hooks
                                  with IFACE=ppp0, then CAKE again (ppp0 is new on every connect)
    pppoe-discovery -I <port>     the wizard's test: does a PPPoE server answer on the line?
                                  (no session, so the current WAN keeps working)

Stdlib only; the renderers are pure (assign_plan writes the files with its snapshot,
confirm and automatic rollback).
"""
import os
import re

PEER = "/etc/ppp/peers/tuxwall-wan"
PEER_NAME = "tuxwall-wan"
CHAP = "/etc/ppp/chap-secrets"
PAP = "/etc/ppp/pap-secrets"
SECRETS = (CHAP, PAP)
UNIT = "ppp@%s.service" % PEER_NAME
IFNAME = "ppp0"
PIDFILE = "/run/ppp-%s.pid" % PEER_NAME     # linkname: pppd writes it while the link is up
PLUGIN_PATHS = ("/usr/lib/pppd", "/usr/lib/x86_64-linux-gnu/pppd", "/usr/lib/aarch64-linux-gnu/pppd")
PPPD = "/usr/sbin/pppd"
DISCOVERY = "/usr/sbin/pppoe-discovery"

MTU_MIN, MTU_MAX, MTU_DEFAULT = 1280, 1500, 1492   # 1500 = RFC 4638 (the port must carry 1508)
USER_MAX = PASSWORD_MAX = 128

BEGIN = "# >>> tuxwall-pppoe: managed by TuxWall (Interfaces > WAN); edits inside are replaced >>>"
END = "# <<< tuxwall-pppoe <<<"
_BLOCK_RE = re.compile(r"(?ms)^" + re.escape(BEGIN) + r"\n.*?^" + re.escape(END) + r"\n?")

# The connection wizard's presets (Interfaces > WAN): how the line reaches this box. They fill
# in the method, the CAKE framing (sqm.conf LINK=, see sqm.SQM_LINK_TYPES) and the MTU;
# everything stays editable. VLAN ids are ISP-specific: the wizard shows examples, never a
# built-in ISP list.
PRESETS = (
    {"id": "cable", "label": "Cable modem (DOCSIS)", "mode": "dhcp", "link": "docsis",
     "hint": "The modem hands out the address (DHCP)."},
    {"id": "fibre-dhcp", "label": "Fibre (ONT), DHCP / IPoE", "mode": "dhcp", "link": "ethernet",
     "hint": "Some fibre ISPs need a VLAN tag on the WAN."},
    {"id": "fibre-pppoe", "label": "Fibre (ONT), PPPoE login", "mode": "pppoe", "link": "custom",
     "overhead": 46, "mpu": 84, "mtu": 1492,
     "hint": "Enter the login from your ISP; many need a VLAN (examples: 7, 10, 35)."},
    {"id": "vdsl-pppoe", "label": "VDSL modem in bridge mode, PPPoE", "mode": "pppoe", "link": "pppoe-ptm",
     "mtu": 1492, "hint": "The modem only bridges; TuxWall logs in. Some ISPs need VLAN 7."},
    {"id": "adsl-pppoe", "label": "ADSL modem in bridge mode, PPPoE", "mode": "pppoe", "link": "pppoe-llcsnap",
     "mtu": 1492, "hint": "The modem only bridges (PPPoA lines: set the modem to bridge/PPPoE)."},
    {"id": "isp-router", "label": "ISP router does the login", "mode": "dhcp", "link": "ethernet",
     "hint": "TuxWall gets its address from the ISP router (double NAT unless it has a bridge/DMZ mode)."},
    {"id": "static", "label": "Static address from the ISP", "mode": "static", "link": "ethernet",
     "hint": "Address, prefix and gateway from your ISP."},
    {"id": "custom", "label": "Custom", "mode": None, "link": None, "hint": "Set everything yourself."},
)
PRESET_IDS = tuple(p["id"] for p in PRESETS)


def preset(pid):
    return next((dict(p) for p in PRESETS if p["id"] == pid), None)


def check_user(user):
    """'' when the login name is usable, else why not (no spaces, quotes or control characters:
    it goes into pppd's option file and secrets file)."""
    u = user if isinstance(user, str) else ""
    if not u:
        return "Enter the PPPoE user name from your ISP."
    if len(u) > USER_MAX:
        return "The PPPoE user name is longer than %d characters." % USER_MAX
    if re.search(r'[\s"\'\\#]', u) or any(ord(c) < 32 or ord(c) == 127 for c in u):
        return "The PPPoE user name may not contain spaces, quotes, backslashes or #."
    return ""


def check_password(pw):
    """'' when usable. Any printable character works (quoted and escaped in the secrets file);
    no newlines or control characters."""
    p = pw if isinstance(pw, str) else ""
    if not p:
        return "Enter the PPPoE password from your ISP."
    if len(p) > PASSWORD_MAX:
        return "The PPPoE password is longer than %d characters." % PASSWORD_MAX
    if any(ord(c) < 32 or ord(c) == 127 for c in p):
        return "The PPPoE password may not contain control characters or line breaks."
    return ""


def check_mtu(mtu):
    try:
        n = int(mtu)
    except (TypeError, ValueError):
        return "MTU must be a number."
    if isinstance(mtu, bool) or not MTU_MIN <= n <= MTU_MAX:
        return "MTU must be %d-%d (PPPoE usually 1492)." % (MTU_MIN, MTU_MAX)
    return ""


def _quote(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _unquote(word):
    if len(word) >= 2 and word[0] == word[-1] == '"':
        return re.sub(r"\\(.)", r"\1", word[1:-1])
    return word


def strip_block(text):
    """The secrets file without TuxWall's block (everything else unchanged)."""
    return _BLOCK_RE.sub("", text or "")


def render_secrets(text, user, password):
    """The secrets file with TuxWall's block holding exactly this login (other lines kept).
    user "" -> the block is removed. Raises ValueError for an unusable user/password."""
    rest = strip_block(text)
    if not user:
        return rest
    err = check_user(user) or check_password(password)
    if err:
        raise ValueError(err)
    if rest and not rest.endswith("\n"):
        rest += "\n"
    return "%s%s\n%s * %s *\n%s\n" % (rest, BEGIN, _quote(user), _quote(password), END)


def _block_words(text):
    m = _BLOCK_RE.search(text or "")
    if not m:
        return []
    for line in m.group(0).splitlines()[1:-1]:
        words = re.findall(r'"(?:[^"\\]|\\.)*"|\S+', line)
        if len(words) >= 3 and not line.lstrip().startswith("#"):
            return [_unquote(w) for w in words]
    return []


def secrets_user(text):
    """The login name in TuxWall's block, '' without one."""
    w = _block_words(text)
    return w[0] if w else ""


def secrets_password(text):
    """The password in TuxWall's block (server side only: the apply keeps it when the wizard
    sends no new one; never returned by the API)."""
    w = _block_words(text)
    return w[2] if len(w) >= 3 else ""


def render_peer(port, user, mtu=MTU_DEFAULT, ipv6=False):
    """pppd options for the TuxWall WAN: kernel-mode PPPoE on `port`, interface ppp0, the
    default route (IPv4) replaced while up, reconnect forever. DNS stays TuxWall's own
    recursive Unbound (no usepeerdns)."""
    if not re.match(r"^[A-Za-z0-9_.-]{1,15}$", port or ""):
        raise ValueError("bad PPPoE port %r" % port)
    err = check_user(user) or check_mtu(mtu)
    if err:
        raise ValueError(err)
    mtu = int(mtu)
    lines = [
        "# TuxWall WAN over PPPoE - written by Interfaces > WAN; edits are replaced.",
        "# The password is in /etc/ppp/chap-secrets and pap-secrets (0600), never here.",
        "plugin pppoe.so",
        "nic-%s" % port,
        "ifname %s" % IFNAME,
        "linkname %s" % PEER_NAME,
        "user %s" % _quote(user),
        "noauth",
        "hide-password",
        "noipdefault",
        "defaultroute",
        "replacedefaultroute",
        "persist",
        "maxfail 0",
        "holdoff 5",
        "lcp-echo-interval 10",
        "lcp-echo-failure 6",
        "mtu %d" % mtu,
        "mru %d" % mtu,
        "noccp",
        "novj",
        "+ipv6" if ipv6 else "noipv6",
    ]
    return "\n".join(lines) + "\n"


def peer_settings(text):
    """(port, user, mtu, ipv6) from a peer file TuxWall wrote; empty values when absent."""
    port = user = ""
    mtu, ipv6 = None, False
    for line in (text or "").splitlines():
        w = line.split(None, 1)
        if not w or w[0].startswith("#"):
            continue
        if w[0].startswith("nic-"):
            port = w[0][4:]
        elif w[0] == "user" and len(w) > 1:
            user = _unquote(w[1].strip())
        elif w[0] == "mtu" and len(w) > 1 and w[1].strip().isdigit():
            mtu = int(w[1])
        elif w[0] == "+ipv6":
            ipv6 = True
    return port, user, mtu, ipv6


def available(root=""):
    """pppd and its kernel-mode PPPoE plugin are installed (package `ppp`)."""
    if not os.path.exists(root + PPPD):
        return False
    for d in PLUGIN_PATHS:
        try:
            for sub in [""] + sorted(os.listdir(root + d)):
                if os.path.exists(os.path.join(root + d, sub, "pppoe.so")):
                    return True
        except OSError:
            continue
    return False
