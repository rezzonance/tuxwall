#!/usr/bin/env python3
"""SQM helper: packaged, generic, and --dry-run == what a real run does.

tuxwall-sqm.sh used to ship only through tuxwall-install.sh, so apt installs
showed "SQM script missing". Since 3.3.5 the package ships it at
/usr/local/sbin/tuxwall-sqm.sh. These tests run a copy of the shipped script
with its /etc/tuxwall paths pointed at a temp dir and tc/ip/modprobe/sleep
replaced by stubs that only record their arguments - nothing touches the
host's network.

    python3 tools/sqm_check.py
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "pkg/usr/local/sbin/tuxwall-sqm.sh")

PASS = FAIL = 0


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def expected(wan, up, down, ifb="ifb4wan", oh="overhead 18 mpu 64"):
    """The command sequence of the 3.3.4-era script (live router reference); oh = the
    framing words (3.7.0 LINK=; the default is the pre-3.7.0 DOCSIS value)."""
    return [
        "tc qdisc del dev {} root".format(wan),
        "tc qdisc del dev {} ingress".format(wan),
        "ip link del {}".format(ifb),
        "tc qdisc replace dev {} root cake bandwidth {} diffserv3 nat dual-srchost ack-filter "
        "{}".format(wan, up, oh),
        "modprobe ifb",
        "ip link add name {} type ifb".format(ifb),
        "ip link set {} up".format(ifb),
        "tc qdisc add dev {} handle ffff: ingress".format(wan),
        "tc filter add dev {} parent ffff: matchall action mirred egress redirect dev {}".format(wan, ifb),
        "tc qdisc replace dev {} root cake bandwidth {} diffserv3 nat dual-dsthost "
        "{}".format(ifb, down, oh),
    ]


LIB_DIR = os.path.join(ROOT, "pkg", "usr", "local", "lib", "tuxwall")


class Sandbox:
    def __init__(self, wan_exists=True, route=""):
        self.dir = tempfile.mkdtemp(prefix="sqm-check.")
        self.etc = os.path.join(self.dir, "etc")
        self.stub = os.path.join(self.dir, "stub")
        os.makedirs(self.etc)
        os.makedirs(self.stub)
        self.log = os.path.join(self.dir, "calls.log")
        with open(SCRIPT) as f:
            src = f.read()
        self.script = os.path.join(self.dir, "tuxwall-sqm.sh")
        with open(self.script, "w") as f:
            f.write(src.replace("/etc/tuxwall/", self.etc + "/"))
        for cmd in ("tc", "modprobe", "sleep"):
            self._stub(cmd, 'echo "{} $*" >> "$SQM_LOG"\n'.format(cmd))
        show = "exit 0" if wan_exists else "exit 1"
        with open(os.path.join(self.dir, "route.txt"), "w") as f:
            f.write(route)
        # `ip -4 route show default` (wan.sh, only without a configured WAN) is a read: answered, not logged
        self._stub("ip", 'if [ "$*" = "-4 route show default" ]; then cat "{}/route.txt"; exit 0; fi\n'
                         'if [ "$1 $2" = "link show" ]; then {}; fi\necho "ip $*" >> "$SQM_LOG"\n'.format(self.dir, show))

    def _stub(self, name, body):
        p = os.path.join(self.stub, name)
        with open(p, "w") as f:
            f.write("#!/bin/sh\n" + body)
        os.chmod(p, 0o755)

    def write(self, name, text):
        with open(os.path.join(self.etc, name), "w") as f:
            f.write(text)

    def run(self, *args):
        open(self.log, "w").close()
        env = {"PATH": self.stub + ":/usr/bin:/bin", "SQM_LOG": self.log, "TUXWALL_LIB_DIR": LIB_DIR,
               "TUXWALL_SQM_STATE": os.path.join(self.dir, "sqm.wan")}
        p = subprocess.run(["bash", self.script, *args], capture_output=True, text=True, env=env, timeout=60)
        with open(self.log) as f:
            calls = [line.rstrip("\n") for line in f]
        return p.returncode, p.stdout, calls

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def dry_commands(out):
    return [line[2:] for line in out.splitlines() if line.startswith("+ ")]


def scenario(name, files, want, route=""):
    sb = Sandbox(route=route)
    try:
        for fname, text in files.items():
            sb.write(fname, text)
        rc, out, calls = sb.run()
        check(rc == 0, name + ": real run exits 0 (got {}: {})".format(rc, out.strip()[-200:]))
        check(calls == want, name + ": real run commands\n  got  {}\n  want {}".format(calls, want))
        rc, out, calls = sb.run("--dry-run")
        check(rc == 0, name + ": --dry-run exits 0")
        check(calls == [], name + ": --dry-run runs no tc/ip/modprobe (ran {})".format(calls))
        check(dry_commands(out) == want, name + ": --dry-run prints the same commands\n  got  {}".format(
            dry_commands(out)))
        check("nothing changed" in out, name + ": --dry-run says nothing changed")
    finally:
        sb.close()


def t_prev_wan():
    """3.7.0 (lab finding): the WAN moved (PPPoE: port -> ppp0; a port swap) - the previous WAN's
    CAKE and ingress redirect into the recreated IFB are removed first, or every frame arriving
    on that port is dropped. Only the device this script shaped last (state in /run)."""
    sb = Sandbox()
    try:
        state = os.path.join(sb.dir, "sqm.wan")
        sb.write("sqm.conf", "WAN=ppp0\n")
        rc, out, calls = sb.run()
        check(rc == 0 and calls == expected("ppp0", "95mbit", "920mbit"), "no state: nothing else touched (%r)" % calls)
        check(open(state).read().strip() == "ppp0", "state records the shaped WAN")
        with open(state, "w") as f:
            f.write("eth0\n")
        rc, out, calls = sb.run("--dry-run")
        check(rc == 0 and calls == [] and dry_commands(out)[:2] == ["tc qdisc del dev eth0 root", "tc qdisc del dev eth0 ingress"],
              "dry run: shows freeing eth0, runs nothing (%r)" % dry_commands(out)[:3])
        check(open(state).read().strip() == "eth0", "dry run leaves the state alone")
        rc, out, calls = sb.run()
        check(rc == 0 and calls == ["tc qdisc del dev eth0 root", "tc qdisc del dev eth0 ingress"]
              + expected("ppp0", "95mbit", "920mbit"), "previous WAN eth0 freed before ppp0 is shaped (%r)" % calls[:3])
        check("previous WAN eth0" in out and open(state).read().strip() == "ppp0", "says so; state = ppp0")
        rc, out, calls = sb.run()
        check(calls == expected("ppp0", "95mbit", "920mbit"), "same WAN again: no extra commands")
        with open(state, "w") as f:
            f.write("eth0; reboot\n")
        rc, out, calls = sb.run()
        check(calls == expected("ppp0", "95mbit", "920mbit"), "a malformed state is ignored")
    finally:
        sb.close()


def t_conf_roundtrip():
    """sqm.py: load -> save writes back exactly the WAN= sqm.conf had (or an empty one), never a
    detected WAN; the dashboard path (sqm_apply with rates only) keeps the pin; only an explicit
    wan from the API changes it (3.6.0)."""
    sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
    import sqm
    tmp = tempfile.mkdtemp(prefix="tw-sqm-conf-")
    real = (sqm.SQM_CONF, sqm.SQM_SCRIPT, sqm.subprocess.run, sqm._detect_wan_iface)
    try:
        sqm.SQM_CONF = os.path.join(tmp, "sqm.conf")
        sqm.SQM_SCRIPT = os.path.join(tmp, "tuxwall-sqm.sh")
        with open(sqm.SQM_SCRIPT, "w") as f:
            f.write("exit 0\n")
        sqm.subprocess.run = lambda argv, **k: subprocess.CompletedProcess(argv, 0, "", "")
        sqm._detect_wan_iface = lambda: "wan9"          # a detected WAN: must never be written

        def wan_lines():
            with open(sqm.SQM_CONF) as f:
                return [ln.rstrip("\n") for ln in f if ln.startswith("WAN=")]
        for name, content, want in (
                ("the installer's pin", "WAN=enp5s0\nUP_RATE=270mbit\nDOWN_RATE=2060mbit\n", "WAN=enp5s0"),
                ("no WAN= line", "UP_RATE=40mbit\nDOWN_RATE=300mbit\n", "WAN="),
                ("an empty WAN=", "WAN=\nUP_RATE=40mbit\nDOWN_RATE=300mbit\n", "WAN="),
                ("no sqm.conf", None, "WAN=")):
            if os.path.exists(sqm.SQM_CONF):
                os.unlink(sqm.SQM_CONF)
            if content is not None:
                with open(sqm.SQM_CONF, "w") as f:
                    f.write(content)
            sqm.save_sqm_conf(sqm.load_sqm_conf())
            check(wan_lines() == [want], "sqm.conf round trip, %s: %r (want %r)" % (name, wan_lines(), want))
            sqm.sqm_apply(250, 1900)
            conf = sqm.load_sqm_conf()
            check(wan_lines() == [want] and (conf["up_mbit"], conf["down_mbit"]) == (250, 1900),
                  "dashboard apply (rates only), %s: WAN= kept, rates written" % name)
        sqm.sqm_apply(250, 1900, wan="eth1")
        check(wan_lines() == ["WAN=eth1"], "an explicit wan from the API is written")
        check(sqm.SQM_DEFAULTS["wan"] == "", "SQM_DEFAULTS names no WAN")
    finally:
        sqm.SQM_CONF, sqm.SQM_SCRIPT, sqm.subprocess.run, sqm._detect_wan_iface = real
        shutil.rmtree(tmp, ignore_errors=True)


def t_link():
    """3.7.0 LINK= (the line's framing): the script's keyword list == sqm.SQM_LINK_TYPES; each
    setting gives the right CAKE words on both qdiscs; bad values fall back to the pre-3.7.0
    default with a warning (never a broken tc call); the dashboard's save keeps the lines and
    leaves a file without them byte-identical."""
    import re
    sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
    import sqm
    with open(SCRIPT) as f:
        src = f.read()
    seg = src.split('case "${LINK:-}" in', 1)[-1].split('OH_ARGS=("$LINK")', 1)[0]
    words = re.findall(r"[a-z][a-z-]+", seg.split('"") ;;', 1)[-1]) if 'OH_ARGS=("$LINK")' in src else []
    check(sorted(words + ["custom"]) == sorted(sqm.SQM_LINK_TYPES),
          "script keyword list == sqm.SQM_LINK_TYPES (%r)" % words)
    base = "WAN=eth1\nUP_RATE=40mbit\nDOWN_RATE=300mbit\n"
    for name, extra, oh, warn in (
            ("no LINK (pre-3.7.0 file)", "", "overhead 18 mpu 64", False),
            ("LINK= empty", "LINK=\n", "overhead 18 mpu 64", False),
            ("LINK=docsis", "LINK=docsis\n", "docsis", False),
            ("LINK=pppoe-ptm", "LINK=pppoe-ptm\n", "pppoe-ptm", False),
            ("LINK=ethernet", "LINK=ethernet\n", "ethernet", False),
            ("LINK=pppoe-vcmux", "LINK=pppoe-vcmux\n", "pppoe-vcmux", False),
            ("LINK=custom", "LINK=custom\nOVERHEAD=44\nMPU=96\n", "overhead 44 mpu 96", False),
            ("LINK=custom negative", "LINK=custom\nOVERHEAD=-4\n", "overhead -4 mpu 0", False),
            ("LINK=custom no OVERHEAD", "LINK=custom\n", "overhead 18 mpu 64", True),
            ("LINK=custom too big", "LINK=custom\nOVERHEAD=300\nMPU=64\n", "overhead 18 mpu 64", True),
            ("LINK=custom bad MPU", "LINK=custom\nOVERHEAD=30\nMPU=x\n", "overhead 18 mpu 64", True),
            ("LINK unknown", "LINK=fibre\n", "overhead 18 mpu 64", True)):
        sb = Sandbox()
        try:
            sb.write("sqm.conf", base + extra)
            want = expected("eth1", "40mbit", "300mbit", oh=oh)
            rc, out, calls = sb.run()
            check(rc == 0 and calls == want, "link %s: real run uses %r\n  got  %s" % (name, oh, calls))
            check(("warning:" in out) == warn, "link %s: warning %s (%r)" % (name, "printed" if warn else "absent", out[-160:]))
            rc, out, calls = sb.run("--dry-run")
            check(rc == 0 and calls == [] and dry_commands(out) == want, "link %s: --dry-run prints the same" % name)
        finally:
            sb.close()

    tmp = tempfile.mkdtemp(prefix="tw-sqm-link-")
    real = (sqm.SQM_CONF, sqm.SQM_SCRIPT, sqm.subprocess.run, sqm._detect_wan_iface)
    try:
        sqm.SQM_CONF = os.path.join(tmp, "sqm.conf")
        sqm.SQM_SCRIPT = os.path.join(tmp, "tuxwall-sqm.sh")
        with open(sqm.SQM_SCRIPT, "w") as f:
            f.write("exit 0\n")
        sqm.subprocess.run = lambda argv, **k: subprocess.CompletedProcess(argv, 0, "", "")
        sqm._detect_wan_iface = lambda: "wan9"

        def body():
            with open(sqm.SQM_CONF) as f:
                return f.read()
        dash = ("# TuxWall SQM rates (Mbit). Managed by dashboard Bandwidth > Traffic Shaping.\n"
                "WAN=eth1\nUP_RATE=40mbit\nDOWN_RATE=300mbit\n")
        with open(sqm.SQM_CONF, "w") as f:
            f.write(dash)
        sqm.save_sqm_conf(sqm.load_sqm_conf())
        check(body() == dash, "save(load()) of a file without LINK is byte-identical")
        check("link" not in sqm.load_sqm_conf(), "no LINK -> no link key (status and stats unchanged)")
        for extra, want_lines in (("LINK=pppoe-ptm\n", ["LINK=pppoe-ptm"]),
                                  ("LINK=custom\nOVERHEAD=-4\nMPU=0\n", ["LINK=custom", "OVERHEAD=-4", "MPU=0"]),
                                  ("LINK=pppoe-ptm\nOVERHEAD=44\n", ["LINK=pppoe-ptm"]),
                                  ("LINK=fibre\n", []),
                                  ("LINK=ethernet;reboot\n", []),
                                  ("LINK=custom\nOVERHEAD=999\nMPU=-1\n", ["LINK=custom"])):
            with open(sqm.SQM_CONF, "w") as f:
                f.write(dash + extra)
            sqm.sqm_apply(250, 1900)
            got = [ln for ln in body().splitlines() if ln.split("=")[0] in ("LINK", "OVERHEAD", "MPU")]
            conf = sqm.load_sqm_conf()
            check(got == want_lines and (conf["up_mbit"], conf["down_mbit"]) == (250, 1900),
                  "dashboard apply keeps the framing %r -> %r (want %r)" % (extra, got, want_lines))
    finally:
        sqm.SQM_CONF, sqm.SQM_SCRIPT, sqm.subprocess.run, sqm._detect_wan_iface = real
        shutil.rmtree(tmp, ignore_errors=True)


def t_status_unpinned():
    """Gap 4 (3.6.0): an empty WAN= means "the WAN" for the script - the status, the speed test
    and the CAKE stats look at that device too (was: no device, always "inactive")."""
    sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
    import sqm
    tmp = tempfile.mkdtemp(prefix="tw-sqm-status-")
    real = (sqm.SQM_CONF, sqm._tc_qdisc_show, sqm._detect_wan_iface, sqm.sqm_read_cake, sqm.BandwidthMonitor,
            sqm._latency_monitor)
    tc = ("qdisc cake 8001: dev wan7 root refcnt 2 bandwidth 250Mbit\n Sent 10 bytes 1 pkt (dropped 3, overlimits 0 requeues 0)\n"
          "qdisc cake 8002: dev ifb4wan root refcnt 2 bandwidth 1900Mbit\n Sent 10 bytes 1 pkt (dropped 4, overlimits 5 requeues 0)\n")
    try:
        sqm.SQM_CONF = os.path.join(tmp, "sqm.conf")
        sqm._tc_qdisc_show = lambda: tc
        detect = ["wan7"]
        sqm._detect_wan_iface = lambda: detect[0]
        for name, line, wan, active, pinned in (
                ("pinned to the shaped WAN", "WAN=wan7\n", "wan7", True, True),
                ("empty WAN=", "WAN=\n", "wan7", True, False),
                ("no WAN= line", "", "wan7", True, False),
                ("pinned elsewhere (sqm:wan-mismatch)", "WAN=eth3\n", "eth3", False, True)):
            with open(sqm.SQM_CONF, "w") as f:
                f.write(line + "UP_RATE=250mbit\nDOWN_RATE=1900mbit\n")
            st = sqm.sqm_status()
            check((st["wan"], st["active"], st["wan_pinned"]) == (wan, active, pinned),
                  "status, %s: wan %r active %r pinned %r" % (name, st["wan"], st["active"], st["wan_pinned"]))
        with open(sqm.SQM_CONF, "w") as f:
            f.write("WAN=\nUP_RATE=250mbit\nDOWN_RATE=1900mbit\n")
        check(sqm.sqm_status()["up_drops"] == 3, "empty WAN=: the WAN's CAKE drops are read")
        detect[0] = ""
        st = sqm.sqm_status()
        check(st["wan"] == "" and st["active"] is False and st["up_drops"] is None, "no WAN at all: inactive, nothing guessed")
        detect[0] = "bad name;"
        check(sqm.sqm_wan() == "", "an invalid detected name is never used")
        sqm._detect_wan_iface = lambda: (_ for _ in ()).throw(OSError("x"))
        check(sqm.sqm_wan() == "", "a failing lookup -> no WAN")
        # the CAKE stats collector reads the same device
        sqm._detect_wan_iface = lambda: "wan7"
        read = []
        sqm.sqm_read_cake = lambda dev: read.append(dev)
        sqm.BandwidthMonitor = type("BM", (), {"_read": staticmethod(lambda: {})})
        sqm._latency_monitor = lambda: None
        sqm.SqmStats(path=os.path.join(tmp, "stats.json")).collect(now=1000.0)
        check(read == ["wan7", "ifb4wan"], "stats: empty WAN= -> the WAN's CAKE (%r)" % read)
        with open(sqm.SQM_CONF) as f:
            check("WAN=\n" in f.read(), "sqm.conf untouched: the pin stays empty")
    finally:
        (sqm.SQM_CONF, sqm._tc_qdisc_show, sqm._detect_wan_iface, sqm.sqm_read_cake, sqm.BandwidthMonitor,
         sqm._latency_monitor) = real
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    check(os.path.isfile(SCRIPT), "packaged script exists: pkg/usr/local/sbin/tuxwall-sqm.sh")
    check(os.stat(SCRIPT).st_mode & stat.S_IXUSR, "packaged script is executable")
    idx = subprocess.run(["git", "-C", ROOT, "ls-files", "-s", "pkg/usr/local/sbin/tuxwall-sqm.sh"],
                         capture_output=True, text=True).stdout
    check(idx.startswith("100755"), "git records the script as 0755 (the .deb installs it 0755)")
    check(not os.path.exists(os.path.join(ROOT, "scripts/tuxwall-sqm.sh")), "one script: scripts/ copy is gone")
    check(subprocess.run(["bash", "-n", SCRIPT]).returncode == 0, "bash -n")
    t_prev_wan()
    t_conf_roundtrip()
    t_status_unpinned()
    t_link()
    with open(os.path.join(ROOT, "tuxwall-install.sh")) as f:
        inst = f.read()
    check("scripts/tuxwall-sqm.sh" not in inst, "installer no longer uses scripts/tuxwall-sqm.sh")
    check("pkg/usr/local/sbin/tuxwall-sqm.sh" in inst, "installer falls back to the packaged copy")
    with open(os.path.join(ROOT, "pkg/etc/systemd/system/tuxwall-sqm.service")) as f:
        check("ExecStart=/usr/local/sbin/tuxwall-sqm.sh" in f.read(), "tuxwall-sqm.service runs the packaged path")
    with open(SCRIPT) as f:
        src = f.read()
    for needle in ("enp5s0", "275mbit", "2115mbit", "192.168."):
        check(needle not in src, "no box-specific value in the script: " + needle)

    # the live router's settings (sqm.conf names the WAN; interfaces.json agrees)
    scenario("dashboard sqm.conf",
             {"sqm.conf": "# TuxWall SQM rates (Mbit). Managed by dashboard System > Traffic Shaping.\n"
                          "WAN=enp5s0\nUP_RATE=275mbit\nDOWN_RATE=2115mbit\n",
              "interfaces.json": json.dumps({"wan": {"device": "enp5s0", "mode": "dhcp"}})},
             expected("enp5s0", "275mbit", "2115mbit"))
    scenario("sqm.conf wins over interfaces.json",
             {"sqm.conf": "WAN=eth1\nUP_RATE=40mbit\nDOWN_RATE=300mbit\n",
              "interfaces.json": json.dumps({"wan": {"device": "enp9s0"}})},
             expected("eth1", "40mbit", "300mbit"))
    scenario("no WAN in sqm.conf -> interfaces.json role",
             {"sqm.conf": "UP_RATE=40mbit\nDOWN_RATE=300mbit\n",
              "interfaces.json": json.dumps({"wan": {"device": "enp9s0"}})},
             expected("enp9s0", "40mbit", "300mbit"))
    # 3.6.0: the dashboard writes "WAN=" when it never knew the WAN (sqm.py SQM_DEFAULTS); that
    # empty line no longer clears the role (before 3.6.0 the script then shaped an empty interface name)
    scenario("empty WAN= in sqm.conf -> interfaces.json role (not the route)",
             {"sqm.conf": "WAN=\nUP_RATE=40mbit\nDOWN_RATE=300mbit\n",
              "interfaces.json": json.dumps({"wan": {"device": "enp9s0"}})},
             expected("enp9s0", "40mbit", "300mbit"), route="default via 192.0.2.1 dev wan7 proto dhcp\n")
    scenario("empty WAN=, no role -> the default route's device",
             {"sqm.conf": "WAN=\nUP_RATE=40mbit\nDOWN_RATE=300mbit\n"},
             expected("wan7", "40mbit", "300mbit"), route="default via 192.0.2.1 dev wan7 proto dhcp\n")
    # 3.6.0: no fixed "eth0" any more - the default route's device (wan.sh), and no WAN at all: not applied
    scenario("no config -> the default route's device (wan.sh)", {}, expected("wan7", "95mbit", "920mbit"),
             route="default via 192.0.2.1 dev wan7 proto dhcp metric 100\n")
    scenario("no config, PPPoE-style route -> ppp0", {}, expected("ppp0", "95mbit", "920mbit"),
             route="default dev ppp0 scope link\n")
    sb = Sandbox(route="")
    try:
        rc, out, calls = sb.run()
        check(rc == 1 and "no WAN interface" in out and calls == [],
              "no config and no default route: SQM not applied, nothing run (rc {} {})".format(rc, calls))
    finally:
        sb.close()

    sb = Sandbox(wan_exists=False)
    try:
        sb.write("sqm.conf", "WAN=wan9\n")
        rc, out, calls = sb.run()
        check(rc == 1 and "not found, aborting" in out, "missing WAN: real run aborts (rc {})".format(rc))
        check(calls.count("sleep 1") == 29 and not [c for c in calls if c.startswith(("tc", "ip "))],
              "missing WAN: waits, changes nothing ({} calls)".format(len(calls)))
        rc, out, calls = sb.run("--dry-run")
        check(rc == 0 and "not found" in out and dry_commands(out) == expected("wan9", "95mbit", "920mbit"),
              "missing WAN: --dry-run notes it and still prints the plan")
        check(calls == [], "missing WAN: --dry-run does not wait or change anything")
        rc, out, calls = sb.run("--bogus")
        check(rc == 2 and calls == [], "unknown option: usage, rc 2, nothing run")
    finally:
        sb.close()

    print("sqm_check: {} passed, {} failed".format(PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
