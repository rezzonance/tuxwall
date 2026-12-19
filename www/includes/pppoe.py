"""PPPoE on the WAN (3.7.0): pppd's files, the login secrets, the connection presets.

The WAN record (interfaces.json, 0644) holds the logical WAN "ppp0", its Ethernet "port"
and the login NAME only - never the password. The password lives only in pppd's secrets
files (0600 root), inside a block TuxWall manages; lines outside the block are kept as
they are. The dashboard only ever learns whether a password is set.

    /etc/ppp/peers/tuxwall_wan    the connection (pppoe.so on the port, ifname ppp0, ...)
    /etc/ppp/chap-secrets         \\ the TuxWall block: "user" * "password" *
    /etc/ppp/pap-secrets          /  (ISPs use either; pppd picks by the server's request)
    ppp@tuxwall_wan.service       the ppp package's own unit: pppd call tuxwall_wan nodetach
    /etc/ppp/ip-up.d/50-tuxwall   link up (LINKNAME=tuxwall_wan): the networkd-dispatcher WAN hooks
                                  with IFACE=ppp0, then CAKE again (ppp0 is new on every connect)
    pppoe-discovery -I <port>     the wizard's test: does a PPPoE server answer on the line?
                                  (no session, so the current WAN keeps working)

Stdlib only; the renderers are pure (assign_plan writes the files with its snapshot,
confirm and automatic rollback).
"""
import os
import re

PEER = "/etc/ppp/peers/tuxwall_wan"
PEER_NAME = "tuxwall_wan"   # no "-": systemd's %I turns it into "/" (ppp@tuxwall-wan -> peers/tuxwall/wan)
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


# ---------------------------------------------------------------- status and the wizard's test

def _run(argv, timeout=10):
    import subprocess
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as exc:          # missing binary, timeout
        return 127, "", str(exc)


def parse_discovery(text):
    """pppoe-discovery's report -> [{"ac", "mac", "service"}] (one per answering server)."""
    out, cur = [], None
    for line in (text or "").splitlines():
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if k == "Access-Concentrator":
            cur = {"ac": v[:64], "mac": "", "service": ""}
            out.append(cur)
        elif cur is not None and k == "AC-Ethernet-Address":
            cur["mac"] = v[:17]
        elif cur is not None and k == "Service-Name" and v:
            cur["service"] = v[:64]
    return out


def discover(port, run=_run):
    """The wizard's test: send PPPoE discovery (PADI) on `port` and list the servers that answer
    (PADO). Starts no session, so the current WAN keeps working; needs no login."""
    if not re.match(r"^[A-Za-z0-9_.-]{1,15}$", port or ""):
        return {"ok": False, "error": "Choose the Ethernet port the line is plugged into."}
    rc, out, err = run([DISCOVERY, "-I", port, "-t", "3", "-a", "2"], timeout=15)
    if rc == 127 and not out:
        return {"ok": False, "error": "pppoe-discovery is missing: install the ppp package (sudo apt install ppp)."}
    found = parse_discovery(out)
    if found:
        names = ", ".join(f["ac"] or "unnamed" for f in found)
        return {"ok": True, "found": found, "message": "A PPPoE server answered on %s (%s). Enter your login "
                "and apply; if the ISP refuses it, the change is rolled back by itself." % (port, names)}
    return {"ok": True, "found": [], "message": "No PPPoE server answered on %s. Check that the modem or fibre box "
            "is in bridge mode and plugged into %s; some ISPs need a VLAN tag on the WAN." % (port, port)}


# pppd's log lines (journal of ppp@tuxwall_wan) -> what the dashboard says; the newest wins
_LOG_STATES = (
    (re.compile(r"(PAP|CHAP) authentication failed|authentication failed", re.I), "auth",
     "The ISP refused the login: check the PPPoE user name and password."),
    (re.compile(r"Timeout waiting for PADO|Unable to complete PPPoE Discovery|PADO.*timeout", re.I), "no-server",
     "No PPPoE server answers: check the cable and that the modem is in bridge mode; some ISPs need a VLAN tag."),
    (re.compile(r"LCP: timeout sending Config-Requests|No response to \d+ echo-requests", re.I), "lost",
     "The ISP's PPPoE server stopped answering; pppd keeps trying."),
    (re.compile(r"local\s+IP address\s+(\S+)", re.I), "up", "Connected."),
    (re.compile(r"Connection terminated|Modem hangup|Terminating on signal", re.I), "down", "Disconnected; pppd reconnects."),
)


def explain_log(lines):
    """(state, text) from pppd's log lines, newest last; ("", "") when nothing is known.
    A disconnect is explained by its cause (login refused, no server, server gone) when the
    log names one after the last time the link was up (lab: "CHAP authentication failed" is
    followed by "Connection terminated." - the cause, not the hang-up, is what helps)."""
    down = None
    for line in reversed([str(x) for x in lines or []]):
        for rx, state, text in _LOG_STATES:
            if not rx.search(line):
                continue
            if state == "down":
                down = down or (state, text)
            elif state == "up":
                return down or (state, text)
            else:
                return state, text
            break
    return down or ("", "")


def status(rec_wan, root="", run=_run):
    """The PPPoE part of GET /api/interfaces: what the wizard needs (never the password)."""
    st = {"available": available(root), "presets": [dict(p) for p in PRESETS], "ifname": IFNAME,
          "mtu_default": MTU_DEFAULT, "mtu_min": MTU_MIN, "mtu_max": MTU_MAX}
    w = rec_wan if isinstance(rec_wan, dict) else {}
    st["active"] = w.get("mode") == "pppoe"
    if not st["active"]:
        return st
    try:
        with open(root + CHAP) as f:
            chap = f.read()
    except OSError:
        chap = ""
    st["password_set"] = bool(secrets_password(chap))
    rc, out, _ = run(["systemctl", "is-active", UNIT], timeout=5)
    st["unit"] = (out or "").strip() or "unknown"
    rc, out, _ = run(["ip", "-j", "-4", "addr", "show", "dev", IFNAME], timeout=5)
    addr = ""
    try:
        import json
        for i in json.loads(out or "[]"):
            for a in i.get("addr_info") or []:
                addr = addr or a.get("local") or ""
    except ValueError:
        pass
    st["up"], st["ipv4"] = bool(rc == 0 and addr), addr
    rc, out, _ = run(["journalctl", "-u", UNIT, "-n", "60", "-o", "cat", "--no-pager"], timeout=8)
    state, text = explain_log((out or "").splitlines())
    if st["up"]:
        state, text = "up", "Connected (%s)." % addr
    st["state"], st["message"] = state or ("starting" if st["unit"] in ("activating", "active") else st["unit"]), text
    return st


# ---------------------------------------------------------------- console setup / installer (3.7.0)

def _atomic(path, text, mode):
    """Write `path` via a temp file created with `mode` (a 0600 secret is never readable by others,
    not even for a moment), then rename over the old file."""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, ".%s.tuxwall-%d" % (os.path.basename(path), os.getpid()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_files(port, user, password, mtu=MTU_DEFAULT, root=""):
    """The peer file and TuxWall's block in chap-/pap-secrets (other lines kept) - what Interfaces >
    Apply writes, for tuxwall-setup and tuxwall-install.sh (which bring the line up before TuxWall
    runs). Raises ValueError with the reason; returns the paths written."""
    err = check_user(user) or check_password(password) or check_mtu(mtu)
    if err:
        raise ValueError(err)
    peer = render_peer(port, user, int(mtu), ipv6=False)
    out = []
    for path in SECRETS:
        try:
            with open(root + path) as f:
                old = f.read()
        except OSError:
            old = ""
        _atomic(root + path, render_secrets(old, user, password), 0o600)
        out.append(path)
    _atomic(root + PEER, peer, 0o640)
    return out + [PEER]


def sqm_link_lines(pid):
    """sqm.conf framing lines for a connection preset (LINK=, plus OVERHEAD=/MPU= for custom);
    [] when the preset says nothing about the line."""
    p = preset(pid) if pid else None
    if not p or not p.get("link"):
        return []
    lines = ["LINK=%s" % p["link"]]
    if p["link"] == "custom":
        lines += ["OVERHEAD=%d" % p["overhead"], "MPU=%d" % p["mpu"]]
    return lines


def _cli(argv):
    """python3 pppoe.py write PORT USER [MTU]   (the password: first line of stdin, never an argument)
       python3 pppoe.py status                  (JSON: state, message, up, ipv4 - never the password)
       python3 pppoe.py sqm-link PRESET          (sqm.conf framing lines)
       python3 pppoe.py check-user USER          (exit 1 + the reason when unusable)
    TUXWALL_PPP_ROOT prefixes every path (tests)."""
    import json
    import sys
    root = os.environ.get("TUXWALL_PPP_ROOT", "")
    cmd = argv[0] if argv else ""
    try:
        if cmd == "write" and len(argv) in (3, 4):
            pw = sys.stdin.readline().rstrip("\r\n")
            write_files(argv[1], argv[2], pw, argv[3] if len(argv) == 4 else MTU_DEFAULT, root=root)
            print("PPPoE login written for %s on %s (%s)" % (argv[2], argv[1], ", ".join(SECRETS + (PEER,))))
            return 0
        if cmd == "status":
            st = status({"mode": "pppoe"}, root=root)
            print(json.dumps({k: st.get(k) for k in ("available", "unit", "up", "ipv4", "state", "message")}))
            return 0
        if cmd == "sqm-link" and len(argv) == 2:
            print("\n".join(sqm_link_lines(argv[1])))
            return 0
        if cmd == "check-user" and len(argv) == 2:
            err = check_user(argv[1])
            if err:
                print(err)
                return 1
            return 0
    except ValueError as e:
        print("pppoe: %s" % e, file=sys.stderr)
        return 1
    print(_cli.__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    import sys
    sys.exit(_cli(sys.argv[1:]))
