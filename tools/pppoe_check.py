#!/usr/bin/env python3
"""PPPoE (3.7.0): pppd's files, the login secrets and the wizard presets.

Pure checks of www/includes/pppoe.py - nothing touches the host's network or /etc/ppp.

    python3 tools/pppoe_check.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
import pppoe as P  # noqa: E402
import sqm  # noqa: E402

PASS = FAIL = 0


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
    for opt in ("plugin pppoe.so", "nic-enp5s0", "ifname ppp0", "linkname tuxwall-wan", 'user "user@isp.example"', "noauth", "persist",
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
    check(P.UNIT == "ppp@tuxwall-wan.service" and P.PEER.endswith("/" + P.PEER_NAME), "unit = the ppp package's ppp@<peer>")
    check(P.IFNAME == "ppp0", "logical WAN interface ppp0")
    check(P.available("/nonexistent-root") is False, "available(): no pppd -> False")


def t_ip_up_hook():
    """/etc/ppp/ip-up.d/50-tuxwall: only TuxWall's link (LINKNAME=tuxwall-wan); runs every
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
        rc, lines = run({"LINKNAME": "tuxwall-wan", "PPP_IFACE": "ppp0"})
        check(rc == 0 and lines == ["a ppp0", "b ppp0", "systemctl restart --no-block tuxwall-sqm.service"],
              "ip-up: WAN hooks with IFACE=ppp0, then SQM (%r)" % lines)
        os.unlink(os.path.join(tmp, "sqm.conf"))
        rc, lines = run({"LINKNAME": "tuxwall-wan"})
        check(rc == 0 and lines == ["a ppp0", "b ppp0"], "ip-up: IFACE from $1 without PPP_IFACE; no sqm.conf -> no SQM (%r)" % lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    t_ip_up_hook()
    t_secrets()
    t_peer()
    t_presets()
    t_constants()
    print("pppoe_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
