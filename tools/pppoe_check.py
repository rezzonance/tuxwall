#!/usr/bin/env python3
"""PPPoE (3.7.0): pppd's files, the login secrets and the wizard presets.

Pure checks of www/includes/pppoe.py - nothing touches the host's network or /etc/ppp.

    python3 tools/pppoe_check.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
import pppoe as P  # noqa: E402
import sqm  # noqa: E402

PASS = FAIL = 0


PPPOE_PY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "www", "includes", "pppoe.py")


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def t_secrets():
    other = ('# Secrets for authentication using CHAP\n# client\tserver\tsecret\tIP addresses\n'
             '"alice" * "x1" *\n')
    for pw in ("simple", 'with "quotes"', "back\\slash\\", "sp aces and # hash", "ünïcødé €", "'single'", "*", "a" * 128):
        t = P.render_secrets(other, "user@isp.example", pw)
        check(t.startswith(other), "secrets %r: lines outside the block kept in place" % pw)
        check(P.secrets_user(t) == "user@isp.example" and P.secrets_password(t) == pw,
              "secrets %r: round trip (got %r)" % (pw, P.secrets_password(t)))
        check(t.count(P.BEGIN) == 1 and t.count(P.END) == 1, "secrets %r: one block" % pw)
        t2 = P.render_secrets(t, "user2", "new")
        block2 = t2[len(other):]
        check(t2.count(P.BEGIN) == 1 and P.secrets_user(t2) == "user2" and P.secrets_password(t2) == "new"
              and t2.startswith(other) and (pw == "*" or P._quote(pw) not in block2),
              "secrets %r: a new login replaces the block (old password gone)" % pw)
        check(P.strip_block(t) == other, "secrets %r: removing the block restores the file" % pw)
    check(P.render_secrets(other, "", "") == other, "no user -> block removed, file otherwise unchanged")
    check(P.render_secrets("", "u", "p") == "%s\n\"u\" * \"p\" *\n%s\n" % (P.BEGIN, P.END), "empty file -> just the block")
    check(P.render_secrets("x", "u", "p").startswith("x\n"), "a file without a final newline gets one before the block")
    check(P.secrets_user(other) == "" and P.secrets_password(other) == "", "no block -> no TuxWall login")
    for user, pw, word in (("a b", "p", "spaces"), ('a"b', "p", "quotes"), ("a#b", "p", "#"),
                           ("a\\b", "p", "backslash"), ("x" * 129, "p", "longer"), ("u", "", "password"),
                           ("u", "a\nb", "control"), ("u", "a\x00b", "control"), ("u", "p" * 129, "longer")):
        try:
            P.render_secrets(other, user, pw)
            check(False, "refused: %r / %r" % (user, pw))
        except ValueError as e:
            check(word in str(e), "refused %r / %r: %s" % (user, pw, e))


def t_peer():
    t = P.render_peer("enp5s0", "user@isp.example", 1492, ipv6=False)
    lines = t.splitlines()
    for opt in ("plugin pppoe.so", "nic-enp5s0", "ifname ppp0", "linkname tuxwall_wan", 'user "user@isp.example"', "noauth", "persist",
                "maxfail 0", "defaultroute", "replacedefaultroute", "mtu 1492", "mru 1492", "noipv6"):
        check(opt in lines, "peer file has %r" % opt)
    check("usepeerdns" not in t, "peer file: DNS stays TuxWall's Unbound (no usepeerdns)")
    check(not [ln for ln in lines if ln.split()[:1] == ["password"]], "peer file holds no password option")
    check(P.check_user("") and "user name" in P.check_user(""), "an empty user name is refused by check_user")
    check(P.peer_settings(t) == ("enp5s0", "user@isp.example", 1492, False), "peer_settings round trip")
    t6 = P.render_peer("enp5s0.7", "u", 1500, ipv6=True)
    check("+ipv6" in t6.splitlines() and "nic-enp5s0.7" in t6 and P.peer_settings(t6) == ("enp5s0.7", "u", 1500, True),
          "peer file: VLAN port, RFC 4638 MTU, IPv6")
    for args, word in ((("bad port!", "u", 1492), "port"), (("eth0", "a b", 1492), "spaces"),
                       (("eth0", "u", 1279), "MTU"), (("eth0", "u", 1501), "MTU"), (("eth0", "u", "x"), "number"),
                       (("eth0", "u", True), "MTU")):
        try:
            P.render_peer(*args)
            check(False, "peer refused: %r" % (args,))
        except ValueError as e:
            check(word in str(e), "peer refused %r: %s" % (args, e))


def t_presets():
    check(len(set(P.PRESET_IDS)) == len(P.PRESETS), "preset ids unique")
    for p in P.PRESETS:
        check(p["link"] is None or p["link"] in sqm.SQM_LINK_TYPES, "preset %s: CAKE link is known to SQM" % p["id"])
        check(p["mode"] in (None, "dhcp", "static", "pppoe"), "preset %s: mode" % p["id"])
        if p["link"] == "custom":
            check(isinstance(p.get("overhead"), int) and isinstance(p.get("mpu"), int), "preset %s: custom numbers" % p["id"])
        if p["mode"] == "pppoe":
            check(not P.check_mtu(p.get("mtu")), "preset %s: MTU" % p["id"])
    check(P.preset("cable")["link"] == "docsis" and P.preset("nope") is None, "preset() lookup")
    check(P.preset("cable") is not P.PRESETS[0], "preset() returns a copy")


def t_constants():
    check(re.match(r"^[a-z0-9_]+$", P.PEER_NAME) is not None,
          "peer name safe as a systemd instance (no '-' or '/': %I unescapes '-' to '/'; lab finding)")
    check(P.UNIT == "ppp@tuxwall_wan.service" and P.PEER.endswith("/" + P.PEER_NAME), "unit = the ppp package's ppp@<peer>")
    check(P.IFNAME == "ppp0", "logical WAN interface ppp0")
    check(P.available("/nonexistent-root") is False, "available(): no pppd -> False")


def t_ip_up_hook():
    """/etc/ppp/ip-up.d/50-tuxwall: only TuxWall's link (LINKNAME=tuxwall_wan); runs every
    routable.d/50-tuxwall-* hook with IFACE=ppp0 (a failing one does not stop the rest), then
    restarts SQM without waiting."""
    src_path = os.path.join(ROOT, "pkg", "etc", "ppp", "ip-up.d", "50-tuxwall")
    check(os.stat(src_path).st_mode & 0o111 == 0o111, "ip-up hook is executable")
    with open(os.path.join(ROOT, "pkg", "DEBIAN", "conffiles")) as f:
        check("/etc/ppp/ip-up.d/50-tuxwall" in f.read().split(), "ip-up hook is a conffile")
    src = open(src_path).read()
    tmp = tempfile.mkdtemp(prefix="tw-ppp-hook-")
    try:
        hooks, fbin, log = os.path.join(tmp, "routable.d"), os.path.join(tmp, "fbin"), os.path.join(tmp, "log")
        os.makedirs(hooks)
        os.makedirs(fbin)
        for name, body in (("50-tuxwall-a", 'echo "a $IFACE" >> %s\nexit 3\n' % log),
                           ("50-tuxwall-b", 'echo "b $IFACE" >> %s\n' % log),
                           ("50-other", 'echo "other" >> %s\n' % log)):
            with open(os.path.join(hooks, name), "w") as f:
                f.write("#!/bin/sh\n" + body)
            os.chmod(os.path.join(hooks, name), 0o755)
        with open(os.path.join(fbin, "systemctl"), "w") as f:
            f.write('#!/bin/sh\necho "systemctl $*" >> %s\n' % log)
        os.chmod(os.path.join(fbin, "systemctl"), 0o755)
        open(os.path.join(tmp, "sqm.conf"), "w").close()
        script = os.path.join(tmp, "hook")
        with open(script, "w") as f:
            f.write(src.replace("/usr/lib/networkd-dispatcher/routable.d", hooks)
                    .replace("/etc/tuxwall/sqm.conf", os.path.join(tmp, "sqm.conf")))

        def run(env):
            if os.path.exists(log):
                os.unlink(log)
            p = subprocess.run(["sh", script, "ppp0", "/dev/ppp", "0", "198.51.100.9", "203.0.113.1"],
                               env=dict({"PATH": fbin + ":/usr/bin:/bin"}, **env), capture_output=True, text=True,
                               timeout=30)
            return p.returncode, (open(log).read().splitlines() if os.path.exists(log) else [])
        rc, lines = run({"LINKNAME": "someone-else", "PPP_IFACE": "ppp1"})
        check(rc == 0 and lines == [], "ip-up: another link is left alone (%r)" % lines)
        rc, lines = run({"LINKNAME": "tuxwall_wan", "PPP_IFACE": "ppp0"})
        check(rc == 0 and lines == ["a ppp0", "b ppp0", "systemctl restart --no-block tuxwall-sqm.service"],
              "ip-up: WAN hooks with IFACE=ppp0, then SQM (%r)" % lines)
        os.unlink(os.path.join(tmp, "sqm.conf"))
        rc, lines = run({"LINKNAME": "tuxwall_wan"})
        check(rc == 0 and lines == ["a ppp0", "b ppp0"], "ip-up: IFACE from $1 without PPP_IFACE; no sqm.conf -> no SQM (%r)" % lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


DISC_OK = """Access-Concentrator: BRAS-01
Service-Name: internet
Got a cookie: 01 02 03
AC-Ethernet-Address: 00:11:22:33:44:55
--------------------------------------------------
Access-Concentrator: BRAS-02
AC-Ethernet-Address: 00:11:22:33:44:66
"""


def t_status():
    calls = []

    def runner(answers):
        def run(argv, timeout=10):
            calls.append(list(argv))
            for key, val in answers.items():
                if list(argv[:len(key)]) == list(key):
                    return val
            return 1, "", ""
        return run
    found = P.parse_discovery(DISC_OK)
    check([f["ac"] for f in found] == ["BRAS-01", "BRAS-02"] and found[0]["mac"] == "00:11:22:33:44:55"
          and found[0]["service"] == "internet", "parse_discovery: two servers (%r)" % found)
    r = P.discover("eth0", run=runner({(P.DISCOVERY,): (0, DISC_OK, "")}))
    check(r["ok"] and len(r["found"]) == 2 and "BRAS-01" in r["message"], "discover: servers answered")
    check(calls[-1] == [P.DISCOVERY, "-I", "eth0", "-t", "3", "-a", "2"], "discover: PADI only on the port (%r)" % calls[-1])
    r = P.discover("eth0", run=runner({(P.DISCOVERY,): (1, "", "Timeout waiting for PADO packets")}))
    check(r["ok"] and r["found"] == [] and "VLAN" in r["message"], "discover: no answer -> check cable / VLAN")
    r = P.discover("eth0", run=runner({}) if False else (lambda argv, timeout=10: (127, "", "No such file")))
    check(not r["ok"] and "apt install ppp" in r["error"], "discover: no pppoe-discovery -> install hint")
    n = len(calls)
    r = P.discover("eth0; reboot", run=runner({}))
    check(not r["ok"] and len(calls) == n, "discover: a bad port name runs nothing")
    for lines, state in ((["Plugin pppoe.so loaded.", "PAP authentication failed"], "auth"),
                         (["Timeout waiting for PADO packets"], "no-server"),
                         (["PAP authentication failed", "local  IP address 198.51.100.9"], "up"),
                         (["local  IP address 198.51.100.9", "No response to 6 echo-requests"], "lost"),
                         (["nothing useful"], ""),
                         # lab VM, wrong password: the cause precedes the hang-up
                         (["Connect: ppp0 <--> ens18", "CHAP authentication failed: Access denied",
                           "CHAP authentication failed", "Connection terminated.", "Sent PADT"], "auth"),
                         (["Timeout waiting for PADO packets", "Unable to complete PPPoE Discovery phase 1",
                           "Connection terminated."], "no-server"),
                         (["PAP authentication failed", "local  IP address 198.51.100.9", "Connection terminated."], "down"),
                         (["Connection terminated.", "Modem hangup"], "down")):
        check(P.explain_log(lines)[0] == state, "explain_log %r -> %s (%r)" % (lines[-1], state, P.explain_log(lines)))
    tmp = tempfile.mkdtemp(prefix="tw-ppp-status-")
    try:
        os.makedirs(tmp + "/etc/ppp")
        with open(tmp + P.CHAP, "w") as f:
            f.write(P.render_secrets("", "u@isp", "sekret"))
        st = P.status({"device": "eth0", "mode": "dhcp"}, root=tmp, run=runner({}))
        check(st["active"] is False and "unit" not in st and len(st["presets"]) == len(P.PRESETS),
              "status, DHCP WAN: presets only, nothing run")
        js = json.dumps([{"ifname": "ppp0", "addr_info": [{"local": "198.51.100.9"}]}])
        st = P.status({"device": "ppp0", "mode": "pppoe", "port": "eth0", "user": "u@isp"}, root=tmp, run=runner({
            ("systemctl", "is-active"): (0, "active\n", ""), ("ip", "-j"): (0, js, ""),
            ("journalctl",): (0, "PAP authentication failed\nlocal  IP address 198.51.100.9\n", "")}))
        check(st["active"] and st["password_set"] and st["up"] and st["ipv4"] == "198.51.100.9" and st["state"] == "up",
              "status, connected: %r" % {k: st[k] for k in ("password_set", "up", "ipv4", "state")})
        check("sekret" not in json.dumps(st), "status never contains the password")
        st = P.status({"device": "ppp0", "mode": "pppoe"}, root=tmp, run=runner({
            ("systemctl", "is-active"): (3, "activating\n", ""), ("ip", "-j"): (1, "", "Device does not exist"),
            ("journalctl",): (0, "PAP authentication failed\n", "")}))
        check(not st["up"] and st["state"] == "auth" and "refused the login" in st["message"], "status, login refused: %r" % st)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def t_cli():
    """3.7.0 console setup / installer: pppoe.py write (password on stdin only), status, sqm-link."""
    tmp = tempfile.mkdtemp(prefix="tw-ppp-cli-")
    try:
        os.makedirs(tmp + "/etc/ppp")
        other = '# Secrets for authentication using CHAP\n"bob" * "bobpw" *\n'
        with open(tmp + P.CHAP, "w") as f:
            f.write(other)
        os.chmod(tmp + P.CHAP, 0o644)
        env = dict(os.environ, TUXWALL_PPP_ROOT=tmp)
        pw = 'cli "pw" \\ x'
        r = subprocess.run([sys.executable, PPPOE_PY, "write", "eth9", "u@isp", "1480"], input=pw + "\n",
                           env=env, capture_output=True, text=True, timeout=30)
        check(r.returncode == 0, "cli write: exit 0 (%s)" % r.stderr.strip())
        check(pw not in r.stdout + r.stderr, "cli write: the password is never printed")
        chap = open(tmp + P.CHAP).read()
        check(P.secrets_user(chap) == "u@isp" and P.secrets_password(chap) == pw and '"bob" * "bobpw" *' in chap,
              "cli write: TuxWall's block added, other secrets kept, password round-trips")
        for path, mode in ((P.CHAP, 0o600), (P.PAP, 0o600), (P.PEER, 0o640)):
            check(os.stat(tmp + path).st_mode & 0o777 == mode, "cli write: %s mode %o" % (path, mode))
        st, u, m, v6 = P.peer_settings(open(tmp + P.PEER).read())
        check((st, u, m) == ("eth9", "u@isp", 1480) and pw not in open(tmp + P.PEER).read(), "cli write: peer file")
        check(not [n for n in os.listdir(tmp + "/etc/ppp") if n.startswith(".")], "cli write: no temp files left")
        r = subprocess.run([sys.executable, PPPOE_PY, "write", "eth9", "bad user"], input="pw\n",
                           env=env, capture_output=True, text=True, timeout=30)
        check(r.returncode == 1 and "spaces" in r.stderr, "cli write: a bad user name is refused")
        r = subprocess.run([sys.executable, PPPOE_PY, "write", "eth9", "u@isp"], input="\n",
                           env=env, capture_output=True, text=True, timeout=30)
        check(r.returncode == 1 and "password" in r.stderr, "cli write: an empty password is refused")
        r = subprocess.run([sys.executable, PPPOE_PY, "write", "eth9", "u@isp", pw], input="pw\n", env=env,
                           capture_output=True, text=True, timeout=30)
        check(r.returncode == 1 and "MTU" in r.stderr, "cli write: the 4th argument is the MTU, never a password")
        r = subprocess.run([sys.executable, PPPOE_PY, "sqm-link", "fibre-pppoe"], capture_output=True, text=True, timeout=30)
        check(r.stdout.split() == ["LINK=custom", "OVERHEAD=46", "MPU=84"], "cli sqm-link fibre-pppoe (%r)" % r.stdout)
        r = subprocess.run([sys.executable, PPPOE_PY, "sqm-link", "custom"], capture_output=True, text=True, timeout=30)
        check(r.returncode == 0 and r.stdout.strip() == "", "cli sqm-link custom: nothing")
        r = subprocess.run([sys.executable, PPPOE_PY, "check-user", "a b"], capture_output=True, text=True, timeout=30)
        check(r.returncode == 1 and "spaces" in r.stdout, "cli check-user")
        check(P.sqm_link_lines("vdsl-pppoe") == ["LINK=pppoe-ptm"], "sqm_link_lines vdsl")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    t_cli()
    t_status()
    t_ip_up_hook()
    t_secrets()
    t_peer()
    t_presets()
    t_constants()
    print("pppoe_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
