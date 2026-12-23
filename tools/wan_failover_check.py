#!/usr/bin/env python3
"""WAN failover, phase 1 (3.6.4): the monitor, the apply, containment, the dashboard side.

Pure: a fake clock, fake probes, a fake `ip`/`nft` runner that keeps a model of the rules
and tables, temp dirs for /sys, /proc/sys, /run and the record. No root, no host state:
nothing here runs ip, nft, sysctl or systemctl for real.

  monitor   tuxwall-wanmon's state machine: down after 15 s, return after 120 s, flapping
            backoff, both down stays primary, a captive / unverified backup is never used,
            the backup failing while active returns to the primary, re-assert after a
            networkd flush, restore-primary on stop, cleanup, manual test with auto return
            (and a test refused while the backup is not ready), the control file
  render    the rules / table 201 / nft / sysctl text for dhcp, static and PPPoE primaries
  apply     assign_plan + assign_apply in a sandbox: apply then remove == the original
            files byte for byte (dhcp and static backup, 2nic / 3nic / vlan); a second plan
            is a no-op; rollback runs the monitor's undo; an OPT port re-roled into the
            backup loses its LAN-side allows and its DHCP subnet
  no-op     a router without a backup: no plan step, no networkd file, no actions; the
            monitor exits / cleans up nothing; postinst never enables the unit; the unit
            ships disabled (only Interfaces > Apply enables it)
  contain   the containment lists include the backup (wan.py, quarantine render, tripwire,
            kea-iface, devicewatch, postinst mDNS/avahi helper, the Kea plan, the ufw
            forward allows + before DROP, NAT, avahi)
  refuse    a backup overlapping LAN/OPT/VLAN/VPN, on the admin session's port, on the main
            WAN, a VLAN / PPPoE / ppp backup, foreign policy routing in 1000-1299
  dashboard wan_failover.view/control/conditions (D7: wan:failover pushes, the rest dashboard
            only, the primary's outage alerts suppressed), DDNS skip while failed over (D6),
            tuxwall-diag wan (read-only summary)
"""
import copy
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INC = os.path.join(ROOT, "www", "includes")
SBIN = os.path.join(ROOT, "pkg", "usr", "local", "sbin")
sys.path.insert(0, INC)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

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


W = load("tw_wanmon_check", os.path.join(SBIN, "tuxwall-wanmon"))
import topology as T  # noqa: E402

# documentation ranges only
GW1, A1 = "198.51.100.1", "198.51.100.20"
GW2, A2 = "192.0.2.1", "192.0.2.10"


# ── fakes ───────────────────────────────────────────────────────────────────

class FakeNet:
    """The bits of `ip` / `nft` / `conntrack` the monitor uses, as a model."""

    def __init__(self, primary="eth0", primary_route=None, backup="eth3"):
        self.rules = {"-4": [(0, "from all lookup local"), (32766, "from all lookup main"), (32767, "from all lookup default")],
                      "-6": [(0, "from all lookup local"), (32766, "from all lookup main")]}
        self.tables = {"-4": {}, "-6": {}}
        self.main_default = primary_route if primary_route is not None else \
            "default via %s dev %s proto dhcp src %s metric 100" % (GW1, primary, A1)
        self.addrs = {primary: "%d: %s    inet %s/24 brd 198.51.100.255 scope global dynamic %s" % (2, primary, A1, primary),
                      backup: "%d: %s    inet %s/24 brd 192.0.2.255 scope global dynamic %s" % (4, backup, A2, backup)}
        self.tables["-4"]["202"] = ["default via %s dev %s proto dhcp src %s metric 1024" % (GW2, backup, A2)]
        self.nft = None
        self.calls = []

    def __call__(self, argv, data=None):
        self.calls.append(" ".join(argv))
        a = list(argv)
        if a[:1] == ["nft"]:
            if a[1:] == ["list", "table", "inet", "tuxwall_wan"]:
                return (0, self.nft) if self.nft else (1, "Error: No such file or directory")
            if a[1:] == ["-f", "-"]:
                m = re.search(r'comment "([^"]+)"', data or "")
                self.nft = "table inet tuxwall_wan {\n\tcomment \"%s\"\n}" % (m.group(1) if m else "")
                return 0, ""
            if a[1:] == ["delete", "table", "inet", "tuxwall_wan"]:
                self.nft = None
                return 0, ""
        if a[:1] == ["conntrack"]:
            return 0, ""
        if a[:1] == ["unbound-control"]:
            return (127, "not installed") if getattr(self, "no_unbound", False) else (0, "ok")
        if a[:1] != ["ip"]:
            return 127, "not faked"
        fam = a[1]
        rest = a[2:]
        if rest[:2] == ["rule", "show"]:
            return 0, "".join("%d:\t%s\n" % r for r in sorted(self.rules[fam]))
        if rest[:2] == ["rule", "add"] and rest[2] == "pref":
            r = (int(rest[3]), " ".join(rest[4:]))
            self.rules[fam].append(r)
            return 0, ""
        if rest[:2] == ["rule", "del"] and rest[2] == "pref":
            r = (int(rest[3]), " ".join(rest[4:]))
            if r in self.rules[fam]:
                self.rules[fam].remove(r)
                return 0, ""
            return 2, "RTNETLINK answers: No such file or directory"
        if rest[:3] == ["route", "show", "default"]:
            return 0, (self.main_default + "\n") if self.main_default else ""
        if rest[:3] == ["route", "show", "table"]:
            return 0, "".join(l + "\n" for l in self.tables[fam].get(rest[3], []))
        if rest[:3] == ["route", "flush", "table"]:
            self.tables[fam].pop(rest[3], None)
            return 0, ""
        if rest[:2] == ["route", "replace"]:
            t = rest[rest.index("table") + 1]
            words = [w for i, w in enumerate(rest[2:]) if w != "table" and rest[2:][i - 1] != "table"]
            line = " ".join(w for w in words if w not in ("proto", "static"))
            if "unreachable" in line:
                self.tables[fam][t] = ["unreachable default"]
            else:
                self.tables[fam][t] = [line.replace(" onlink", "") + " proto static" + (" onlink" if "onlink" in line else "")]
            return 0, ""
        if rest[:3] == ["-o", "addr", "show"]:
            return 0, self.addrs.get(rest[4], "")
        return 0, ""

    def ours(self, fam="-4"):
        return sorted(r for r in self.rules[fam] if 990 <= r[0] <= 1299)

    def has(self, pref, fam="-4"):
        return any(r[0] == pref for r in self.rules[fam])


class FakeProber:
    def __init__(self):
        self.up = {"eth0": True, "ppp0": True, "eth3": True}
        self.captive_verdict = "ok"
        self.captive_calls = 0
        self.pattern = {}      # dev -> answered-of-3 per cycle, repeated (a line that half works)
        self.n = {}

    def reach(self, dev, targets):
        pat = self.pattern.get(dev)
        if pat:
            k = self.n[dev] = self.n.get(dev, -1) + 1
            got = pat[k % len(pat)]
            return got, len(targets), (12.0 if got else None)
        ok = self.up.get(dev, False)
        return (len(targets) if ok else 0), len(targets), (12.0 if ok else None)

    def captive(self, dev, urls, resolvers):
        self.captive_calls += 1
        return self.captive_verdict, "fake: %s" % self.captive_verdict


class Clock:
    def __init__(self, t=1800000000.0):
        self.t = t

    def __call__(self):
        return self.t


def sandbox(tmp, rec, carriers=None):
    """A sysroot with the record, /sys/class/net/<dev>/carrier and /proc/sys/net values."""
    root = tempfile.mkdtemp(prefix="wanmon-", dir=tmp)
    os.makedirs(root + "/etc/tuxwall")
    with open(root + "/etc/tuxwall/interfaces.json", "w") as f:
        json.dump(rec, f)
    for dev, c in (carriers or {"eth0": "1", "eth1": "1", "eth3": "1"}).items():
        os.makedirs(root + "/sys/class/net/" + dev)
        with open(root + "/sys/class/net/%s/carrier" % dev, "w") as f:
            f.write(c + "\n")
        os.makedirs(root + "/proc/sys/net/ipv4/conf/" + dev, exist_ok=True)
        with open(root + "/proc/sys/net/ipv4/conf/%s/rp_filter" % dev, "w") as f:
            f.write("1\n")
    os.makedirs(root + "/proc/sys/net/ipv4/conf/all", exist_ok=True)
    with open(root + "/proc/sys/net/ipv4/conf/all/src_valid_mark", "w") as f:
        f.write("0\n")
    os.makedirs(root + W.RUN_DIR)
    os.makedirs(root + "/var/lib/tuxwall")
    return root


def rec_dhcp(**bk):
    b = {"device": "eth3", "mode": "dhcp"}
    b.update(bk)
    return {"version": 1, "wan": {"device": "eth0", "mode": "dhcp"},
            "lan": {"device": "eth1", "address": "10.10.1.1/24"}, "opt": [], "vpn": [], "wan_backup": [b]}


def monitor(tmp, rec=None, net=None, carriers=None):
    rec = rec or rec_dhcp()
    root = sandbox(tmp, rec, carriers)
    net = net or FakeNet()
    pr, clk = FakeProber(), Clock()
    m = W.Monitor(sysroot=root, runner=net, prober=pr, clock=clk)
    return m, net, pr, clk, root


def run(m, clk, seconds):
    """Cycles every CYCLE_S for `seconds`; returns the time of the first switch (or None)."""
    first = None
    start = m.active
    end = clk.t + seconds
    while clk.t < end:
        clk.t += W.CYCLE_S
        m.step()
        if first is None and m.active != start:
            first = clk.t
    return first


def history(root):
    try:
        with open(root + W.HISTORY) as f:
            return [e["event"] for e in json.load(f)]
    except (OSError, ValueError):
        return []


def state(root):
    with open(root + W.STATE) as f:
        return json.load(f)


# ── monitor ────────────────────────────────────────────────────────────────

def t_defaults():
    check(W.DEFAULTS == T.FAILOVER_DEFAULTS, "the monitor's defaults == topology.FAILOVER_DEFAULTS (D1, D10)")
    check(W.DEFAULTS["down_after_s"] == 15 and W.DEFAULTS["up_after_s"] == 120, "D1: 15 s down, 120 s back")
    check(W.DEFAULTS["targets"] == ["1.1.1.1", "8.8.8.8", "9.9.9.9"] and len(W.DEFAULTS["captive"]) == 2
          and all(u.endswith("/generate_204") for u in W.DEFAULTS["captive"]), "D10: probe targets + two generate_204 checks")
    check(W.LIMITS == T.FAILOVER_LIMITS, "the same limits as topology.FAILOVER_LIMITS")
    s = W.settings_of({"failover": {"down_after_s": 2, "up_after_s": 99999, "targets": ["8.8.4.4", "x"]}})
    check(s["down_after_s"] == 15 and s["up_after_s"] == 120 and s["targets"] == ["8.8.4.4"],
          "settings outside the limits fall back to the defaults (%r)" % s)


def t_down_and_return(tmp):
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 20)
    check(m.active == "primary" and state(root)["backup"]["state"] == "up" and pr.captive_calls == 1,
          "healthy: on the primary, backup up, sign-in page checked once")
    check(net.has(1000) and net.has(1010) and net.has(1011) and net.has(1020) and net.has(1021) and not net.has(1200),
          "standby rules: suppress, marks, oif; no failover rule (%r)" % net.ours())
    check(net.tables["-4"].get("201") == ["default via %s dev eth0 proto static" % GW1], "table 201 = the primary's default")
    check(net.nft and "tuxwall-wanmon " + W.nft_hash(m.cfg) in net.nft, "the nft table is loaded with its hash")
    with open(root + "/proc/sys/net/ipv4/conf/eth3/rp_filter") as f:
        rp = f.read().strip()
    with open(root + "/proc/sys/net/ipv4/conf/all/src_valid_mark") as f:
        svm = f.read().strip()
    check(rp == "2" and svm == "1", "sysctls: loose rp_filter, src_valid_mark")
    check("main" not in " ".join(c for c in net.calls if " route replace" in c or " route del" in c or " route add" in c)
          and not [c for c in net.calls if re.search(r"ip -4 route (replace|add|del) default(?!.*table)", c)],
          "the main table's default route is never edited")
    pr.up["eth0"] = False
    t0 = clk.t
    sw = run(m, clk, 40)
    check(sw is not None and 15 <= sw - t0 <= 15 + 2 * W.CYCLE_S, "fails over ~15 s after the primary stops answering (%s)"
          % (sw and sw - t0))
    check(m.active == "backup" and net.has(1200) and net.has(1200, "-6") and net.has(1210, "-6")
          and net.tables["-6"].get("206") == ["unreachable default"], "failed over: rule 1200 -> 202, IPv6 fast-fail (D5)")
    check(any(c.startswith("conntrack -D --mark 0x10000/0xff0000") for c in net.calls),
          "flows out of the dead primary are dropped (inbound flows keep their mark)")
    check(history(root)[-1] == "failover" and state(root)["active"] == "backup", "history + state say failover")
    pr.up["eth0"] = True
    t1 = clk.t
    sw = run(m, clk, 200)
    check(sw is not None and 120 <= sw - t1 <= 120 + 2 * W.CYCLE_S, "returns ~120 s after the primary is healthy (%s)"
          % (sw and sw - t1))
    check(not net.has(1200) and not net.ours("-6") and "206" not in net.tables["-6"] and net.has(1011),
          "returned: failover rules gone, the backup's mark rule stays so its flows drain (D3)")
    check(history(root)[-1] == "return", "history: return")


def _fo_prefs():
    import assign_plan as P
    return tuple(P.FO_PREFS)


def t_pinned_routes(tmp):
    """Lab finding (2026-12-20): networkd adds a host route through the primary's gateway for
    each DNS server of its DHCP lease; "lookup main suppress_prefixlength 0" kept those
    addresses on the dead primary. On the backup each gets a rule to table 202 before it."""
    main = ("default via %s dev eth0 proto dhcp src 198.51.100.2 metric 100\n"
            "192.0.2.53 via %s dev eth0 proto dhcp src 198.51.100.2 metric 100\n"
            "203.0.113.0/24 via %s dev eth0 proto dhcp metric 100\n"
            "198.51.100.0/24 dev eth0 proto kernel scope link src 198.51.100.2 metric 100\n"
            "%s dev eth0 proto dhcp scope link src 198.51.100.2 metric 100\n"
            "192.168.1.0/24 dev eth1 proto kernel scope link src 192.168.1.1\n"
            "10.9.0.0/24 via 192.168.1.9 dev eth1\n" % (GW1, GW1, GW1, GW1))
    got = W.pinned_routes(main, "eth0")
    check(got == ["192.0.2.53", "203.0.113.0/24"],
          "pinned = routes through the primary's gateway; not the default, connected or LAN-side ones (%r)" % got)
    check(W.pinned_routes(main, "ppp0") == [] and W.pinned_routes("", "eth0") == [], "none for another device / no routes")
    many = "".join("192.0.2.%d via %s dev eth0\n" % (i, GW1) for i in range(1, 40))
    check(len(W.pinned_routes(many, "eth0")) == W.PINNED_MAX, "capped at PINNED_MAX")
    cfg = W.config_from_record(rec_dhcp())
    a = {"primary": "198.51.100.2", "backup": "10.42.0.2"}
    check(not [r for r in W.desired_rules_v4(cfg, a, "primary", got) if r[0] == W.PREF_PINNED],
          "on the primary: no pinned rules (the main table is right)")
    want = W.desired_rules_v4(cfg, a, "backup", got)
    check((W.PREF_PINNED, "from all to 192.0.2.53 lookup 202") in want
          and (W.PREF_PINNED, "from all to 203.0.113.0/24 lookup 202") in want
          and W.PREF_PINNED < W.PREF_SUPPRESS and W.PREF_RANGE[0] <= W.PREF_PINNED and _fo_prefs() == W.PREF_RANGE,
          "on the backup: one rule per pinned destination, before the main-table rule, inside the owned range")
    m, net, pr, clk, root = monitor(tmp)
    net.tables["-4"]["main"] = main.splitlines()
    run(m, clk, 20)
    check(not net.has(W.PREF_PINNED), "monitor, standby: no pinned rule")
    pr.up["eth0"] = False
    run(m, clk, 40)
    check(m.active == "backup" and sorted(r[1] for r in net.ours() if r[0] == W.PREF_PINNED)
          == ["from all to 192.0.2.53 lookup 202", "from all to 203.0.113.0/24 lookup 202"],
          "monitor, failed over: the lease's DNS server and static route go to the backup (%r)" % net.ours()[:3])
    net.tables["-4"]["main"] = [l for l in main.splitlines() if "192.0.2.53" not in l]
    run(m, clk, 6)
    check([r[1] for r in net.ours() if r[0] == W.PREF_PINNED] == ["from all to 203.0.113.0/24 lookup 202"],
          "a route that leaves the main table loses its rule at the next cycle")
    pr.up["eth0"] = True
    run(m, clk, 200)
    check(m.active == "primary" and not net.has(W.PREF_PINNED), "returned: pinned rules gone")
    m.restore_primary(); m.active = "backup"; m.cleanup()
    check(not net.ours(), "cleanup leaves no rule in the owned range")


def t_no_conntrack(tmp):
    """Lab finding: without the conntrack tool open connections stayed on the dead primary,
    silently. The package depends on it now and the monitor says so when it is missing."""
    with open(os.path.join(ROOT, "pkg", "DEBIAN", "control")) as f:
        dep = next(l for l in f if l.startswith("Depends:"))
    check(re.search(r"[ ,]conntrack(,|$|\s)", dep) is not None, "the package depends on conntrack")
    class NoCt(FakeNet):
        def __call__(self, argv, data=None):
            if list(argv)[:1] == ["conntrack"]:
                self.calls.append(" ".join(argv))
                return 127, "[Errno 2] No such file or directory: 'conntrack'"
            return super().__call__(argv, data)
    m, net, pr, clk, root = monitor(tmp, net=NoCt())
    run(m, clk, 20)
    pr.up["eth0"] = False
    run(m, clk, 40)
    notes = state(root).get("notes") or []
    check(m.active == "backup" and any("conntrack is not installed" in n for n in notes),
          "no conntrack: still fails over, and the state carries a note (%r)" % notes)


def t_flapping(tmp):
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    delays = []
    for wait in (130, 130, 260, 500):       # all four failovers within 30 minutes
        pr.up["eth0"] = False
        run(m, clk, 30)
        pr.up["eth0"] = True
        t1 = clk.t
        sw = run(m, clk, wait)
        delays.append(sw - t1 if sw else None)
    check(None not in delays and delays[0] <= 124 and delays[1] <= 124 and 240 <= delays[2] <= 244
          and 480 <= delays[3] <= 484,
          "flapping: the return delay doubles from the 3rd failover in 30 min (%r)" % delays)
    check(state(root)["flapping"] or m.return_delay()[1], "the flapping flag is set")
    clk.t += W.FLAP_WINDOW_S + 10
    check(m.return_delay()[0] == 120 and not m.return_delay()[1], "after 30 quiet minutes: back to 120 s")


def t_both_down(tmp):
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    pr.up["eth0"] = pr.up["eth3"] = False
    run(m, clk, 60)
    check(m.active == "primary" and not net.has(1200) and "backup is not usable" in m.reason,
          "both down: stays on the primary (%r)" % m.reason)
    # backup link gone
    m, net, pr, clk, root = monitor(tmp, carriers={"eth0": "1", "eth3": "0"})
    run(m, clk, 10)
    pr.up["eth0"] = False
    run(m, clk, 60)
    check(m.active == "primary" and state(root)["backup"]["state"] == "no_link", "no cable on the backup: never used")
    # no lease (no address), no table-202 route
    net = FakeNet()
    net.addrs["eth3"] = ""
    m, net, pr, clk, root = monitor(tmp, net=net)
    pr.up["eth0"] = False
    run(m, clk, 60)
    check(m.active == "primary" and state(root)["backup"]["state"] == "no_address", "backup without a lease: never used")
    net = FakeNet()
    net.tables["-4"].pop("202")
    m, net, pr, clk, root = monitor(tmp, net=net)
    pr.up["eth0"] = False
    run(m, clk, 60)
    check(m.active == "primary" and state(root)["backup"]["state"] == "no_route", "no route in table 202: never used")
    # the backup's DHCP hands out a LAN-overlapping network
    net = FakeNet()
    net.addrs["eth3"] = "4: eth3    inet 10.10.1.77/24 scope global dynamic eth3"
    m, net, pr, clk, root = monitor(tmp, net=net)
    pr.up["eth0"] = False
    run(m, clk, 60)
    check(m.active == "primary" and state(root)["backup"]["state"] == "conflict", "a backup lease inside the LAN: never used")


def t_captive(tmp):
    for verdict, st in (("captive", "captive"), ("unknown", "unverified")):
        m, net, pr, clk, root = monitor(tmp)
        pr.captive_verdict = verdict
        run(m, clk, 10)
        pr.up["eth0"] = False
        run(m, clk, 90)
        check(m.active == "primary" and state(root)["backup"]["state"] == st,
              "sign-in page check %s: the backup is never activated (%r)" % (verdict, state(root)["backup"]["state"]))
        check(pr.captive_calls >= 3, "a failed check is retried (%d)" % pr.captive_calls)
        pr.captive_verdict = "ok"
        run(m, clk, 30)
        check(m.active == "backup", "after the sign-in (check passes) it fails over (%s)" % verdict)


def t_captive_unanswered_while_active(tmp):
    """On the backup line, a sign-in page check that gets NO answer does not undo the passed
    one (a busy hotspot times out now and then): it is retried, and only CAPTIVE_UNKNOWN_MAX
    in a row count. A page that does answer counts at once. (First live test, 2026-12-22: one
    unanswered check sent the router back to an unplugged main line.)"""
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    pr.up["eth0"] = False
    run(m, clk, 30)
    check(m.active == "backup", "failed over (setup)")
    calls = pr.captive_calls
    pr.captive_verdict = "unknown"
    for _ in range(60):                                         # until the first unanswered check
        run(m, clk, W.CYCLE_S)
        if pr.captive_calls > calls:
            break
    run(m, clk, W.CYCLE_S * 2)
    n = pr.captive_calls - calls
    check(1 <= n < W.CAPTIVE_UNKNOWN_MAX and m.active == "backup" and state(root)["backup"]["state"] == "up",
          "unanswered check(s) on the backup (%d): still on the backup, still up (%s, %s)"
          % (n, m.active, state(root)["backup"]["state"]))
    pr.captive_verdict = "ok"
    run(m, clk, W.CAPTIVE_RETRY_S + 4)
    check(m.active == "backup" and m.cap_unknown == 0, "the next answered check clears the count (%d)" % m.cap_unknown)
    pr.captive_verdict = "unknown"
    run(m, clk, W.CAPTIVE_EVERY_S + W.CAPTIVE_RETRY_S * W.CAPTIVE_UNKNOWN_MAX + W.DEFAULTS["down_after_s"] + 10)
    check(m.active == "primary" and state(root)["backup"]["state"] == "unverified",
          "%d unanswered checks in a row do count (%s, %s)" % (W.CAPTIVE_UNKNOWN_MAX, m.active, state(root)["backup"]["state"]))
    # a sign-in page that answers counts at once
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    pr.up["eth0"] = False
    run(m, clk, 30)
    pr.captive_verdict = "captive"
    run(m, clk, W.CAPTIVE_EVERY_S + 4)
    check(state(root)["backup"]["state"] == "captive", "a sign-in page that answers counts at once (%s)"
          % state(root)["backup"]["state"])


def t_loss_measure(tmp):
    """Lab finding (2026-12-22): a line losing half its packets showed 15 % loss, because a
    target counts as answered when the ping OR the TCP try after it gets through. With the
    prober's detail (pings sent/answered, TCP tries/answers) the loss is the share of pings
    lost, guarded against a line that filters ICMP."""
    def line(samples):
        ln = W.Line()
        for k, (a, det) in enumerate(samples):
            ln.add(1000.0 + 2 * k, a, 3, 10.0, det)
        return ln, 1000.0 + 2 * (len(samples) - 1)
    # half the pings lost, a third of the TCP tries after them too: (3 + 1) of (6 + 3) probes
    ln, now = line([(3, (3, 2, 1, 1)), (2, (3, 1, 2, 1))] * 8)
    check(abs(ln.loss(now, 30) - 4.0 / 9) < 0.01, "real loss: half the pings lost = 44 %% of all probes (%.2f)" % ln.loss(now, 30))
    old = 1.0 - (5.0 / 6)
    check(old < 0.2, "the figure this replaces was %.0f %% for the same samples" % (old * 100))
    # ICMP filtered from one moment on: every ping lost, every TCP try answered = no loss
    ln, now = line([(3, (3, 3, 0, 0))] * 8 + [(3, (3, 0, 3, 3))] * 8)
    check(ln.loss(now, 30) == 0.0, "pings filtered but TCP answers: not loss (%.2f)" % ln.loss(now, 30))
    # a line that never answers pings (a hotspot): the answered share decides, as before
    ln, now = line([(3, (3, 0, 3, 3))] * 10 + [(1, (3, 0, 3, 1))] * 5)
    check(abs(ln.loss(now, 30) - (10.0 / 45)) < 0.01, "no ping ever answered: the answered share (%.2f)" % ln.loss(now, 30))
    # a healthy line, and a few lost pings without enough TCP tries to compare
    ln, now = line([(3, (3, 3, 0, 0))] * 14 + [(3, (3, 2, 1, 1))])
    check(abs(ln.loss(now, 30) - (1.0 / 45)) < 0.001, "one lost ping in 45: 2 %% (%.3f)" % ln.loss(now, 30))
    # samples without detail (a fake prober, a dead link): unchanged arithmetic
    ln, now = line([(3, None), (0, None)] * 8)
    check(ln.loss(now, 30) == 0.5, "no detail: answered / asked as before")
    ln, now = line([(3, (3, 3, 0, 0))] * 8 + [(0, None)] * 7)
    check(abs(ln.loss(now, 30) - (21.0 / 45)) < 0.01, "mixed (the link dropped): answered / asked")
    # the prober: one SYN only, and the detail it reports
    src = open(os.path.join(ROOT, "pkg", "usr", "local", "sbin", "tuxwall-wanmon")).read()
    check(W.SYN_ONCE_S < 1.0 and "s.settimeout(min(self.timeout + 0.5, SYN_ONCE_S))" in src,
          "the TCP try gives up before the kernel repeats the SYN (a retried SYN would hide the loss)")
    pr = W.Prober(timeout=1.0)
    seq = {"t1": (True, 9.0, True, None), "t2": (True, 30.0, False, True), "t3": (False, None, False, False)}
    pr._one = lambda dev, target, res, k: res.__setitem__(k, seq[target])
    got = pr.reach("eth0", ["t1", "t2", "t3"])
    check(got[:2] == (2, 3) and got[3] == (3, 1, 2, 1), "reach: answered 2 of 3; 3 pings, 1 answered; 2 TCP tries, 1 answered (%r)" % (got,))
    # end to end: the monitor uses it (a prober that reports detail)
    m, net, pr2, clk, root = monitor(tmp, rec_dhcp(failover={"loss_down_pct": 40}))
    n = [0]

    def reach(dev, targets):
        if dev != "eth0":
            return 3, 3, 12.0, (3, 3, 0, 0)
        n[0] += 1
        return (3, 3, 12.0, (3, 2, 1, 1)) if n[0] % 2 else (2, 3, 12.0, (3, 1, 2, 1))
    pr2.reach = reach
    run(m, clk, 60)
    check(m.active == "backup" and re.search(r"4[0-9] % loss", m.reason or ""),
          "40 %% threshold, half the pings lost though 5 of 6 targets answer: switches (%s, %r)" % (m.active, m.reason))


def t_line_mtu(tmp):
    """An internet line's MTU is a setting (3.6.4): wan.mtu on a DHCP / fixed-address WAN and
    the backup line's mtu. Set = the port's MTU in netplan, the DHCP server's MTU ignored, the
    NAT step re-runs (MSS clamp); cleared = the files are the original again."""
    import interface_assign_check as H
    import assign_apply as A
    for v, ok in ((1280, True), (1500, True), (1400, True), (1279, False), (1501, False), ("abc", False), (True, False), (14.5, False)):
        for where in ("wan", "backup"):
            t = rec_dhcp(mtu=v) if where == "backup" else dict(rec_dhcp(), wan={"device": "eth0", "mode": "dhcp", "mtu": v})
            errs = [e for e in T.validate(t)["errors"] if "MTU" in e]
            check((not errs) == ok, "record: %s mtu %r %s (%r)" % (where, v, "accepted" if ok else "refused", errs))
    for kind in ("2nic", "3nic"):
        b = H.Box(kind)
        s0 = _snap(b)
        t = H.topo(b)
        mode = t["wan"].get("mode") or "dhcp"
        t["wan"]["mtu"] = "1400"          # typed in a form: digits
        r = b.plan({"topology": t})
        check(r.get("ok") and not r.get("errors"), "%s: WAN MTU plan ok (%r)" % (kind, r.get("errors")))
        steps = [c["step"] for c in r["changes"]]
        np = "\n".join(v for k, v in r["diffs"].items() if k.startswith("/etc/netplan/"))
        check("netplan" in steps and "nat" in steps and re.search(r"^\+\s+mtu: 1400$", np, re.M)
              and (mode == "static" or re.search(r"^\+\s+use-mtu: false$", np, re.M)),
              "%s: WAN MTU -> netplan mtu, DHCP MTU ignored, NAT re-runs (%r)" % (kind, steps))
        check(any("WAN MTU: 1400 bytes" in x for c in r["changes"] for x in c["items"]), "%s: the plan says it" % kind)
        # networkd wants use-mtu the same for DHCPv4 and DHCPv6: netplan refused the file on the
        # lab router (apply rolled back) when only dhcp4-overrides had it
        newf = {k: v for k, v in r["diffs"].items() if k.startswith("/etc/netplan/")}
        v6 = any(re.search(r"^ \s+dhcp6: true$", d, re.M) for d in newf.values())
        n_use = sum(len(re.findall(r"^\+\s+use-mtu: false$", d, re.M)) for d in newf.values())
        check(mode == "static" or n_use == (2 if v6 else 1),
              "%s: use-mtu off for DHCPv4%s (%d line(s))" % (kind, " and DHCPv6 alike" if v6 else "", n_use))
        if shutil.which("netplan"):
            rv = b.plan({"topology": t}, validate=True)
            bad = [x for x in rv.get("validators") or [] if x.get("step") == "netplan" and x.get("ok") is False]
            check(not bad, "%s: netplan itself accepts the new file (%r)" % (kind, bad))
        run = H.Runner()
        code, out = A.apply({"topology": t, "plan_hash": r["plan_hash"]}, root=b.root, runner=run, schedule=lambda *a: None)
        check(code == 200 and "systemctl restart tuxwall-nat" in run.calls and "netplan apply" in run.calls,
              "%s: WAN MTU applied (%s %r)" % (kind, code, out.get("error")))
        check("ip link set dev eth0 mtu 1400" in run.calls
              and run.calls.index("netplan apply") < run.calls.index("ip link set dev eth0 mtu 1400") < run.calls.index("systemctl restart tuxwall-nat"),
              "%s: the port's MTU is set after netplan apply, before NAT re-runs (%r)" % (kind, run.calls))
        A.confirm(out.get("id"))
        rec = json.loads(b.read(T.CONF))
        check(rec["wan"].get("mtu") == 1400, "%s: recorded as a number (%r)" % (kind, rec["wan"].get("mtu")))
        r2 = b.plan({"topology": rec})
        check(not r2["files"] and not r2.get("errors"), "%s: a second plan is a no-op (%r)" % (kind, r2["files"]))
        rec["wan"]["mtu"] = ""
        r3 = b.plan({"topology": rec})
        check(any("back to the port's default" in x for c in r3["changes"] for x in c["items"]), "%s: clearing it is a change" % kind)
        run = H.Runner()
        code, out = A.apply({"topology": rec, "plan_hash": r3["plan_hash"]}, root=b.root, runner=run, schedule=lambda *a: None)
        # networkd does not put a port's MTU back by itself (lab: it stayed until a reboot)
        check("ip link set dev eth0 mtu 1500" in run.calls, "%s: cleared = the port goes back to 1500 (%r)" % (kind, run.calls[:4]))
        n = len(run.calls)
        code_rb, _o = A.rollback(out["id"])
        check(code_rb == 200 and "ip link set dev eth0 mtu 1400" in run.calls[n:],
              "%s: rolling that back sets 1400 again (%r)" % (kind, run.calls[n:][:3]))
        r3 = b.plan({"topology": rec})
        code, out = A.apply({"topology": rec, "plan_hash": r3["plan_hash"]}, root=b.root, runner=H.Runner(), schedule=lambda *a: None)
        A.confirm(out.get("id"))
        s1 = _snap(b)
        bad = sorted(k for k in set(s0) | set(s1) if s0.get(k) != s1.get(k))
        check(code == 200 and not bad, "%s: set then cleared == the original files byte for byte (%r)" % (kind, bad))
        # the backup line: its own MTU, changed on an existing backup
        t = H.topo(b)
        t["wan_backup"] = [{"device": "eth3", "mode": "dhcp"}]
        r = b.plan({"topology": t})
        code, out = A.apply({"topology": t, "plan_hash": r["plan_hash"]}, root=b.root, runner=H.Runner(), schedule=lambda *a: None)
        A.confirm(out.get("id"))
        t = json.loads(b.read(T.CONF))
        t["wan_backup"][0]["mtu"] = 1428
        r = b.plan({"topology": t})
        np = "\n".join(v for k, v in r["diffs"].items() if k.startswith("/etc/netplan/"))
        check(r.get("ok") and re.search(r"^\+\s+mtu: 1428$", np, re.M) and re.search(r"^\+\s+use-mtu: false$", np, re.M)
              and any("Backup line eth3 MTU: 1428 bytes" in x for c in r["changes"] for x in c["items"]),
              "%s: backup MTU -> its netplan stanza (%r)" % (kind, [c["items"] for c in r["changes"]][:2]))
        run = H.Runner()
        code, out = A.apply({"topology": t, "plan_hash": r["plan_hash"]}, root=b.root, runner=run, schedule=lambda *a: None)
        check(code == 200 and "systemctl restart tuxwall-nat" in run.calls, "%s: backup MTU applied, NAT re-runs (%s)" % (kind, code))
        A.confirm(out.get("id"))
        t = json.loads(b.read(T.CONF))
        t["wan_backup"] = []
        r = b.plan({"topology": t})
        code, out = A.apply({"topology": t, "plan_hash": r["plan_hash"]}, root=b.root, runner=H.Runner(), schedule=lambda *a: None)
        A.confirm(out.get("id"))
        s1 = _snap(b)
        bad = sorted(k for k in set(s0) | set(s1) if s0.get(k) != s1.get(k))
        check(code == 200 and not bad, "%s: backup with an MTU removed == the original files (%r)" % (kind, bad))
        b.close()


def t_loss_threshold(tmp):
    """The loss the main line is given up at is a setting (loss_down_pct, default 60 as before).
    Lab finding (2026-12-22): a main line losing half its packets was never left."""
    check(W.DEFAULTS["loss_down_pct"] == 60 and W.LIMITS["loss_down_pct"] == (10, 100), "default 60 %, 10-100 %")
    check(W.settings_of({"failover": {"loss_down_pct": 5}})["loss_down_pct"] == 60
          and W.settings_of({"failover": {"loss_down_pct": 35}})["loss_down_pct"] == 35, "outside the limits -> default")
    check(W.loss_return({"loss_down_pct": 60}) == 0.2 and W.loss_return({"loss_down_pct": 100}) == 0.2
          and W.loss_return({"loss_down_pct": 30}) == 0.15 and W.loss_return({"loss_down_pct": 10}) == 0.05,
          "return threshold: 20 %, or half the switch threshold when that is lower")
    half = [3, 0]              # every other probe round unanswered: 50 % loss, never 15 s in a row
    m, net, pr, clk, root = monitor(tmp)
    pr.pattern["eth0"] = half
    run(m, clk, 120)
    check(m.active == "primary", "default 60 %%: a line with 50 %% loss stays in use (%s)" % m.reason)
    m, net, pr, clk, root = monitor(tmp, rec_dhcp(failover={"loss_down_pct": 40}))
    pr.pattern["eth0"] = half
    run(m, clk, 60)
    check(m.active == "backup" and re.search(r"50 % loss over 30 s", m.reason or ""),
          "set to 40 %%: the same line is left (%s, %r)" % (m.active, m.reason))
    # the return: 1 lost answer in 6 (17 %) is good enough after a 60 % setting, not after a 30 % one
    for pct, want in ((60, "primary"), (30, "backup")):
        m, net, pr, clk, root = monitor(tmp, rec_dhcp(failover={"loss_down_pct": pct, "up_after_s": 30}))
        run(m, clk, 10)
        pr.up["eth0"] = False
        run(m, clk, 30)
        on_backup = m.active
        pr.pattern["eth0"] = [3, 2]
        run(m, clk, 90)
        check(on_backup == "backup" and m.active == want,
              "switch at %d %%: a main line with 17 %% loss -> %s (got %s)" % (pct, want, m.active))
    # 100 = only a full outage
    m, net, pr, clk, root = monitor(tmp, rec_dhcp(failover={"loss_down_pct": 100}))
    pr.pattern["eth0"] = [3, 0, 0, 0, 0]
    run(m, clk, 120)
    check(m.active == "primary", "100 %%: 80 %% loss does not switch (%s)" % m.reason)
    # the record: validation and the plan's wording
    for v, ok in ((10, True), (100, True), (9, False), (101, False), ("40", False), (True, False)):
        t = rec_dhcp(failover={"loss_down_pct": v})
        errs = T.validate(t)["errors"]
        check((not [e for e in errs if "loss" in e]) == ok, "record: loss_down_pct %r %s (%r)" % (v, "accepted" if ok else "refused", errs))


def t_resolver_flush(tmp):
    """Every switch makes the local resolver forget the outage (unreachable servers, a trust
    anchor it could not fetch, negative answers): without it every name answered SERVFAIL on a
    working backup line (lab, boot with the main line dead). Cached answers are not flushed."""
    want = ["unbound-control flush_infra all", "unbound-control flush_bogus",
            "unbound-control flush_negative", "unbound-control flush_requestlist"]
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    check(not [c for c in net.calls if c.startswith("unbound-control")], "no switch: the resolver is left alone")
    pr.up["eth0"] = False
    run(m, clk, 30)
    got = [c for c in net.calls if c.startswith("unbound-control")]
    check(m.active == "backup" and got == want, "failover: resolver failure state flushed (%r)" % got)
    check(not any(re.search(r"unbound-control (reload|flush_zone|flush$|flush_all|stop)", c) or c.endswith("flush .")
                  for c in net.calls), "the answer cache is never flushed, the resolver never reloaded")
    del net.calls[:]
    pr.up["eth0"] = True
    run(m, clk, W.DEFAULTS["up_after_s"] + 30)
    got = [c for c in net.calls if c.startswith("unbound-control")]
    check(m.active == "primary" and got == want, "return: flushed again (%r)" % got)
    # no Unbound (or remote control off): one attempt per switch, the failover still happens
    m, net, pr, clk, root = monitor(tmp)
    net.no_unbound = True
    run(m, clk, 10)
    pr.up["eth0"] = False
    run(m, clk, 30)
    got = [c for c in net.calls if c.startswith("unbound-control")]
    check(m.active == "backup" and got == want[:1], "no unbound-control: one try, still fails over (%r)" % got)


def t_captive_async(tmp):
    """The service runs the (slow) sign-in page check in a thread: a cycle never waits for it."""
    import time as _t
    m, net, pr, clk, root = monitor(tmp)
    m.captive_async = True
    real = pr.captive

    def slow(*a):
        _t.sleep(0.6)
        return real(*a)
    pr.captive = slow
    t0 = _t.monotonic()
    run(m, clk, W.CYCLE_S)
    took = _t.monotonic() - t0
    check(took < 0.4 and m.captive["verdict"] is None, "a cycle does not wait for the sign-in page check (%.2f s)" % took)
    _t.sleep(0.8)
    run(m, clk, W.CYCLE_S)
    check(m.captive["verdict"] == "ok" and state(root)["backup"]["state"] == "up", "its result is used on the next cycle")


def t_backup_fails_while_active(tmp):
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    pr.up["eth0"] = False
    run(m, clk, 30)
    check(m.active == "backup", "failed over")
    pr.up["eth3"] = False
    run(m, clk, 40)
    with open(root + W.HISTORY) as f:
        last = json.load(f)[-1]
    check(m.active == "primary" and last["event"] == "return" and "backup line failed too" in last["reason"],
          "the backup fails too: back to the main table's route (%r)" % last)


def t_link_blip(tmp):
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    with open(root + "/sys/class/net/eth0/carrier", "w") as f:
        f.write("0\n")
    run(m, clk, 6)
    with open(root + "/sys/class/net/eth0/carrier", "w") as f:
        f.write("1\n")
    run(m, clk, 30)
    check(m.active == "primary", "a 6 s carrier blip of the primary does not fail over")


def t_pppoe_primary(tmp):
    rec = rec_dhcp()
    rec["wan"] = {"device": "ppp0", "mode": "pppoe", "port": "eth0"}
    net = FakeNet(primary="ppp0", primary_route="default dev ppp0 scope link")
    net.addrs["ppp0"] = "9: ppp0    inet 198.51.100.20 peer 198.51.100.1/32 scope global ppp0"
    m, net, pr, clk, root = monitor(tmp, rec=rec, net=net, carriers={"eth0": "1", "eth3": "1", "ppp0": "1"})
    run(m, clk, 10)
    check(net.tables["-4"].get("201") == ["default dev ppp0 proto static"], "PPPoE: table 201 = default dev ppp0")
    check(net.has(1030) and (1030, "from %s lookup 201" % A1) in net.rules["-4"], "PPPoE: from <ppp0 address> rule")
    shutil.rmtree(root + "/sys/class/net/ppp0")       # pppd gone: ppp0 vanishes
    net.main_default = ""
    t0 = clk.t
    sw = run(m, clk, 40)
    check(sw is not None and sw - t0 <= 15 + 2 * W.CYCLE_S and m.active == "backup", "PPPoE down (ppp0 gone): fails over")
    check("201" not in net.tables["-4"], "no primary route: table 201 is emptied")


def t_reassert(tmp):
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    pr.up["eth0"] = False
    run(m, clk, 30)
    net.rules["-4"] = [r for r in net.rules["-4"] if not 990 <= r[0] <= 1299]   # networkd / netplan apply flushed them
    net.rules["-6"] = [r for r in net.rules["-6"] if not 990 <= r[0] <= 1299]
    net.nft = None
    net.tables["-4"].pop("201", None)
    with open(root + "/proc/sys/net/ipv4/conf/eth3/rp_filter", "w") as f:
        f.write("1\n")
    run(m, clk, W.CYCLE_S)
    want = W.desired_rules_v4(m.cfg, {"primary": A1, "backup": A2}, "backup")
    check(net.ours() == sorted(want) and net.has(1210, "-6") and net.nft, "re-asserted within one cycle (%r)" % net.ours())
    with open(root + "/proc/sys/net/ipv4/conf/eth3/rp_filter") as f:
        check(f.read().strip() == "2", "rp_filter re-asserted")
    n = len(net.calls)
    run(m, clk, W.CYCLE_S)
    writes = [c for c in net.calls[n:] if re.search(r" (add|del|replace|flush)\b|nft -f|nft delete", c)]
    check(not writes, "a cycle with everything in place changes nothing (%r)" % writes)


def t_restore_and_cleanup(tmp):
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    pr.up["eth0"] = False
    run(m, clk, 30)
    check(m.active == "backup", "failed over")
    # systemd stop / crash: ExecStopPost=tuxwall-wanmon --restore-primary (a new process)
    m2 = W.Monitor(sysroot=root, runner=net, prober=pr, clock=clk)
    m2.restore_primary("stopped")
    check(not net.has(1200) and not net.ours("-6") and "206" not in net.tables["-6"] and net.has(1000),
          "restore-primary: the failover rules go, the primary carries everything")
    st = state(root)
    check(st["active"] == "primary" and st["running"] is False, "restore-primary: the state says primary, not running")
    import wan
    wan._FO["key"] = None
    check(wan.failover_state(root + W.STATE) == {}, "the dashboard reads a stopped monitor as primary")
    m2.cleanup()
    check(not net.ours() and not net.ours("-6") and not net.nft and not net.tables["-4"].get("201")
          and not net.tables["-4"].get("202") and not os.path.exists(root + W.RUN_DIR),
          "cleanup: rules, tables 201/202/206, the nft table and the run dir are gone")
    with open(root + "/proc/sys/net/ipv4/conf/eth3/rp_filter") as f:
        rp = f.read().strip()
    with open(root + "/proc/sys/net/ipv4/conf/all/src_valid_mark") as f:
        svm = f.read().strip()
    check(rp == "1" and svm == "0", "cleanup: the sysctls are back to their saved values")
    # record without a backup: restore-primary means cleanup
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    with open(root + "/etc/tuxwall/interfaces.json", "w") as f:
        json.dump({"wan": {"device": "eth0", "mode": "dhcp"}}, f)
    W.Monitor(sysroot=root, runner=net, prober=pr, clock=clk).restore_primary("stopped")
    check(not net.ours() and not net.nft, "restore-primary without a backup in the record: everything removed")
    check(m.step() is False, "the monitor's cycle reports 'nothing to monitor' once the backup is gone")


def t_manual_test(tmp):
    m, net, pr, clk, root = monitor(tmp)
    run(m, clk, 10)
    with open(root + W.CONTROL, "w") as f:
        json.dump({"action": "test", "minutes": 1, "by": "admin", "id": "t1"}, f)
    run(m, clk, W.CYCLE_S)
    st = state(root)
    check(m.active == "backup" and m.test and st["test"] and st["last_control"]["result"] == "started"
          and st["last_control"]["id"] == "t1" and not os.path.exists(root + W.CONTROL),
          "test: the backup carries traffic, the request is answered and removed")
    check(not any(c.startswith("conntrack -D") for c in net.calls), "a test drops no connections")
    check(history(root)[-1] == "test-start" and not m.failovers, "a test is no failover (no flapping count, no push)")
    sw = run(m, clk, 70)
    check(m.active == "primary" and history(root)[-1] == "test-end", "the test returns by itself after its minutes")
    # cancel
    with open(root + W.CONTROL, "w") as f:
        json.dump({"action": "test", "minutes": 30, "by": "admin", "id": "t2"}, f)
    run(m, clk, W.CYCLE_S)
    with open(root + W.CONTROL, "w") as f:
        json.dump({"action": "cancel", "by": "admin", "id": "t3"}, f)
    run(m, clk, W.CYCLE_S)
    check(m.active == "primary" and state(root)["last_control"]["result"] == "cancelled", "cancel returns at once")
    # refused while the backup is not ready
    pr.captive_verdict = "captive"
    m.captive["at"] = None
    run(m, clk, W.CYCLE_S)
    with open(root + W.CONTROL, "w") as f:
        json.dump({"action": "test", "minutes": 5, "by": "admin", "id": "t4"}, f)
    run(m, clk, W.CYCLE_S)
    check(m.active == "primary" and state(root)["last_control"]["result"] == "refused",
          "a test is refused while the backup shows a sign-in page")
    # the primary fails during the test: the end of the test becomes a real failover
    pr.captive_verdict = "ok"
    m.captive["at"] = None
    run(m, clk, 4)
    with open(root + W.CONTROL, "w") as f:
        json.dump({"action": "test", "minutes": 1, "by": "admin", "id": "t5"}, f)
    run(m, clk, W.CYCLE_S)
    pr.up["eth0"] = False
    run(m, clk, 70)
    check(m.active == "backup" and not m.test and history(root)[-1] == "failover",
          "primary down when the test ends: it stays on the backup as a real failover")
    with open(root + W.CONTROL, "w") as f:
        f.write("not json")
    run(m, clk, W.CYCLE_S)
    check(state(root)["last_control"]["result"] == "refused" and not os.path.exists(root + W.CONTROL),
          "a broken request is refused and removed")


# ── render ─────────────────────────────────────────────────────────────────

def t_render():
    for name, rec, main, addrs, want201 in (
            ("dhcp", rec_dhcp(), "default via %s dev eth0 proto dhcp src %s metric 100" % (GW1, A1),
             {"primary": A1, "backup": A2}, "default via %s dev eth0" % GW1),
            ("static", dict(rec_dhcp(), wan={"device": "eth0", "mode": "static", "address": A1 + "/24", "gateway": GW1}),
             "default via %s dev eth0 proto static onlink" % GW1, {"primary": A1, "backup": A2},
             "default via %s dev eth0 onlink" % GW1),
            ("pppoe", dict(rec_dhcp(), wan={"device": "ppp0", "mode": "pppoe", "port": "eth0"}),
             "default dev ppp0 scope link", {"primary": A1, "backup": A2}, "default dev ppp0")):
        cfg = W.config_from_record(rec)
        dev = cfg["primary"]["device"]
        txt = W.render(cfg, addrs, "primary", main)
        check(want201 in txt.splitlines(), "render %s: table 201 %r" % (name, want201))
        check("1020: from all oif %s lookup 201" % dev in txt and "1021: from all oif eth3 lookup 202" in txt
              and "1000: from all lookup main suppress_prefixlength 0" in txt
              and "1010: from all fwmark 0x10000/0xf0000 lookup 201" in txt
              and "1011: from all fwmark 0x20000/0xf0000 lookup 202" in txt
              and "1030: from %s lookup 201" % A1 in txt and "1031: from %s lookup 202" % A2 in txt
              and "1200:" not in txt, "render %s: standby rules" % name)
        check('iifname "%s" ct mark set' % dev in txt and 'oifname "%s" ct mark set' % dev in txt
              and 'iifname "eth3"' in txt and "type route hook output priority mangle" in txt,
              "render %s: nft marks per line" % name)
        check("net/ipv4/conf/%s/rp_filter = 2" % dev in txt and "net/ipv4/conf/all/src_valid_mark = 1" in txt,
              "render %s: sysctls" % name)
        fo = W.render(cfg, addrs, "backup", main)
        check("1200: from all lookup 202" in fo and "1210: from all lookup 206" in fo and "unreachable default" in fo,
              "render %s: failed-over rules" % name)
        check(cfg["primary"]["port"] == ("eth0"), "render %s: the primary's port" % name)
    check(W.primary_route("default via %s dev eth9 metric 5\n" % GW1, "eth0") is None,
          "table 201 never copies another device's default route")
    check(W.config_from_record({"wan": {"device": "eth0"}}) is None
          and W.config_from_record({"wan": {"device": "eth0"}, "wan_backup": []}) is None
          and W.config_from_record({"wan": {"device": "eth0"}, "wan_backup": [{"device": "eth0"}]}) is None,
          "no / an empty / a self-referencing backup: nothing to monitor")
    txt = W.nft_ruleset(W.config_from_record(rec_dhcp()))
    check(txt.startswith("table inet tuxwall_wan {\n}\ndelete table inet tuxwall_wan\n"), "nft: atomic replace")


# ── apply / rollback / no-op / re-role / refusals ───────────────────────────

def _snap(b):
    out = {}
    for base, _dirs, files in os.walk(b.root + "/etc"):
        for n in files:
            p = os.path.join(base, n)
            k = p[len(b.root):]
            if k.startswith("/etc/tuxwall/") and not k.endswith("interfaces.json") and not k.startswith("/etc/tuxwall/vlans"):
                continue
            with open(p) as f:
                t = f.read()
            if k.endswith("interfaces.json"):
                d = json.loads(t)
                d.pop("generated", None)
                t = json.dumps(d, sort_keys=True)
            out[k] = t
    return out


def t_apply(tmp):
    import interface_assign_check as H
    import assign_apply as A
    import assign_plan as P
    for kind in ("2nic", "3nic", "vlan"):
        for bk in ({"device": "eth3", "mode": "dhcp", "label": "LTE"},
                   {"device": "eth3", "mode": "static", "address": A2 + "/24", "gateway": GW2}):
            b = H.Box(kind)
            s0 = _snap(b)
            t = H.topo(b)
            t["wan_backup"] = [bk]
            r = b.plan({"topology": t})
            check(r.get("ok") and not r.get("errors"), "%s %s: plan ok (%r)" % (kind, bk["mode"], r.get("errors")))
            steps = [c["step"] for c in r["changes"]]
            check(steps == ["netplan", "ufw", "nat", "avahi", "failover", "record"],
                  "%s %s: plan steps %r" % (kind, bk["mode"], steps))
            dropin = "/etc/systemd/network/10-netplan-eth3.network.d/60-tuxwall-wan-backup.conf"
            d = r["diffs"]
            check(dropin in d and ("RouteTable=202" in d[dropin]) == (bk["mode"] == "dhcp") and "IPv6AcceptRA=no" in d[dropin],
                  "%s %s: networkd drop-in (DHCP routes to table 202, no RA)" % (kind, bk["mode"]))
            np = d.get("/etc/netplan/90-tuxwall.yaml", "")
            check("dhcp6: false" in np and "accept-ra: false" in np and "optional: true" in np
                  and (("table: 202" in np and "via: %s" % GW2 in np) if bk["mode"] == "static" else "use-dns: false" in np),
                  "%s %s: netplan stanza (IPv4 only, optional, %s)" % (kind, bk["mode"],
                                                                     "default route in table 202" if bk["mode"] == "static"
                                                                     else "no DNS from the backup"))
            check("to: default" not in np or "table: 202" in np, "%s %s: no default route in the main table" % (kind, bk["mode"]))
            run = H.Runner()
            code, out = A.apply({"topology": t, "plan_hash": r["plan_hash"]}, root=b.root, runner=run, schedule=lambda *a: None)
            check(code == 200, "%s %s: apply %s %s" % (kind, bk["mode"], code, out.get("error")))
            check(run.calls[-2:] == ["systemctl enable --now tuxwall-wanmon", "systemctl is-active --quiet tuxwall-wanmon"]
                  and "systemctl restart tuxwall-nat" in run.calls,
                  "%s %s: actions: NAT, then the monitor is enabled and must be running (%r)" % (kind, bk["mode"], run.calls[-3:]))
            A.confirm(out.get("id"))
            r2 = b.plan({"topology": json.loads(b.read(T.CONF))})
            check(not r2["files"] and not r2.get("errors"), "%s %s: a second plan is a no-op (%r)" % (kind, bk["mode"], r2["files"]))
            t3 = json.loads(b.read(T.CONF))
            t3["wan_backup"] = []
            r3 = b.plan({"topology": t3})
            run = H.Runner()
            code, out = A.apply({"topology": t3, "plan_hash": r3["plan_hash"]}, root=b.root, runner=run, schedule=lambda *a: None)
            check(code == 200 and run.calls[-2:] == ["systemctl disable --now tuxwall-wanmon", "/usr/local/sbin/tuxwall-wanmon --cleanup"],
                  "%s %s: removal stops the monitor and cleans up (%r)" % (kind, bk["mode"], run.calls[-2:]))
            A.confirm(out.get("id"))
            s1 = _snap(b)
            bad = sorted(k for k in set(s0) | set(s1) if s0.get(k) != s1.get(k))
            check(not bad, "%s %s: apply then remove == the original files byte for byte (%r)" % (kind, bk["mode"], bad))
            b.close()
    # rollback (60 s window): the monitor's undo runs, the files are the original
    b = H.Box("3nic")
    s0 = _snap(b)
    t = H.topo(b)
    t["wan_backup"] = [{"device": "eth3", "mode": "dhcp"}]
    r = b.plan({"topology": t})
    run = H.Runner()
    code, out = A.apply({"topology": t, "plan_hash": r["plan_hash"]}, root=b.root, runner=run, schedule=lambda *a: None)
    n = len(run.calls)
    code, _o = A.rollback(out["id"])
    undo = run.calls[n:]
    check(code == 200 and _snap(b) == s0, "rollback: the original files")
    check("systemctl disable --now tuxwall-wanmon" in undo and "/usr/local/sbin/tuxwall-wanmon --cleanup" in undo,
          "rollback: the monitor is disabled and its routing removed (%r)" % undo)
    b.close()
    # a failing monitor start rolls back at once
    b = H.Box("2nic")
    s0 = _snap(b)
    t = H.topo(b)
    t["wan_backup"] = [{"device": "eth3", "mode": "dhcp"}]
    r = b.plan({"topology": t})
    run = H.Runner(fail_on="is-active --quiet tuxwall-wanmon")
    code, out = A.apply({"topology": t, "plan_hash": r["plan_hash"]}, root=b.root, runner=run)
    check(code == 500 and _snap(b) == s0 and "/usr/local/sbin/tuxwall-wanmon --cleanup" in run.calls,
          "monitor not running after enable: rolled back, cleaned up (%s)" % code)
    b.close()
    # re-role an OPT port into the backup: its LAN-side allows and its DHCP subnet go
    b = H.Box("3nic")
    t = H.topo(b)
    t["opt"] = []
    t["wan_backup"] = [{"device": "eth2", "mode": "dhcp"}]
    r = b.plan({"topology": t})
    d = r["diffs"]
    ufw = d.get("/etc/ufw/user.rules", "")
    kea = d.get("/etc/kea/kea-dhcp4.conf", "")
    check(not r.get("errors") and "-A ufw-user-input -i eth2 -p udp --dport 67 -j ACCEPT" in ufw
          and "\n--A ufw-user-input -i eth2 -p udp --dport 67 -j ACCEPT" in ufw
          and "\n+-A ufw-user-forward -i eth1 -o eth2 -j ACCEPT" in ufw
          and "\n+-A ufw-user-input -i eth2" not in ufw,
          "re-role OPT -> backup: the OPT's DNS/DHCP/forward allows go, only LAN -> backup is added")
    check('-                "eth2"' in kea and '"subnet": "10.10.20.0/24"' in kea and kea.count("\n-") > 5,
          "re-role OPT -> backup: Kea stops serving it and its subnet goes")
    b.close()
    # refusals
    b = H.Box("3nic")

    def errs(bk, ip="", topo_edit=None):
        t = H.topo(b)
        t["wan_backup"] = [bk]
        if topo_edit:
            topo_edit(t)
        return " ".join(b.plan({"topology": t}, ip=ip).get("errors") or [])
    check("overlaps lan" in errs({"device": "eth3", "mode": "static", "address": "10.10.1.5/24", "gateway": "10.10.1.1"}),
          "refused: a backup inside the LAN")
    check("overlaps" in errs({"device": "eth3", "mode": "static", "address": "10.10.20.9/24", "gateway": "10.10.20.1"}),
          "refused: a backup inside an OPT network")

    def add_vpn(t):
        t["vpn"] = [{"id": "wg0", "name": "WireGuard", "device": "wg0", "address": "10.66.66.1/24"}]
    check("overlaps" in errs({"device": "eth3", "mode": "static", "address": "10.66.66.9/24", "gateway": "10.66.66.1"},
                             topo_edit=add_vpn), "refused: a backup inside the WireGuard network")
    check("cannot become the backup line from this session" in errs({"device": "eth2", "mode": "dhcp"}, ip="10.10.20.5",
                                                                    topo_edit=lambda t: t.update(opt=[])),
          "refused: the port the admin session uses")
    check("already the main WAN" in errs({"device": "eth0", "mode": "dhcp"}), "refused: the main WAN's own port")
    check(errs({"device": "eth1.30", "mode": "dhcp"}) and errs({"device": "ppp1", "mode": "dhcp"})
          and errs({"device": "eth3", "mode": "pppoe"}), "refused: VLAN, ppp and PPPoE backups (phase 1)")
    check("gateway" in errs({"device": "eth3", "mode": "static", "address": A2 + "/24", "gateway": "203.0.113.1"}),
          "refused: a static gateway outside its network")
    check(errs({"device": "eth3", "mode": "dhcp"}, topo_edit=lambda t: t.update(
        wan_backup=[{"device": "eth3", "mode": "dhcp"}, {"device": "eth2", "mode": "dhcp"}])),
          "refused: more than one backup (phase 1)")
    H.T.SYS_NET = b.root + "/sys/class/net"
    for rules, what in (("1000:\tfrom all lookup 100\n", "a rule in 1000-1299"),
                        ("5000:\tfrom 10.9.0.0/24 lookup 202\n", "a rule using table 202")):
        t = H.topo(b)
        t["wan_backup"] = [{"device": "eth3", "mode": "dhcp"}]
        ctx = P.Ctx(root=b.root, routing={"rules4": rules, "rules6": "", "tables": {}})
        e = " ".join(P.plan({"topology": t}, ctx=ctx).get("errors") or [])
        check("set up outside TuxWall" in e, "refused: foreign policy routing (%s)" % what)
    ctx = P.Ctx(root=b.root, routing={"rules4": "", "rules6": "", "tables": {201: "default via 203.0.113.1 dev eth9"}})
    check("table 201" in " ".join(P.plan({"topology": t}, ctx=ctx).get("errors") or []), "refused: routes in table 201")
    b.close()


def t_single_wan_noop(tmp):
    """A router with no backup: nothing of the failover appears (upgrade = unchanged)."""
    import interface_assign_check as H
    for kind in ("2nic", "3nic", "vlan"):
        b = H.Box(kind)
        r = b.plan({"topology": H.topo(b)})
        check(not r["files"] and not [c for c in r["changes"] if c["step"] == "failover"],
              "%s: unchanged topology -> no files, no failover step" % kind)
        t = H.topo(b)
        t["lan"]["address"] = "10.10.2.1/24"
        r = b.plan({"topology": t})
        fs = list(r["diffs"])
        check(not [f for f in fs if "systemd/network" in f] and not [c for c in r["changes"] if c["step"] == "failover"]
              and "wan_backup" not in r["diffs"].get(T.CONF, "") and "tuxwall-wan-backup" not in json.dumps(r["diffs"]),
              "%s: an unrelated change -> no networkd file, no failover step, no backup tags" % kind)
        b.close()
    # the monitor on a single-WAN record: nothing to monitor, its cleanup touches nothing
    root = sandbox(tmp, {"wan": {"device": "eth0", "mode": "dhcp"}, "lan": {"device": "eth1", "address": "10.10.1.1/24"}})
    shutil.rmtree(root + W.RUN_DIR)
    net = FakeNet()
    net.tables["-4"].pop("202")
    m = W.Monitor(sysroot=root, runner=net, prober=FakeProber(), clock=Clock())
    check(m.step() is False, "single WAN: the monitor has nothing to monitor")
    m.cleanup()
    m.restore_primary("stopped")
    writes = [c for c in net.calls if re.search(r" (add|del|replace|flush)\b|nft -f|nft delete|conntrack", c)]
    check(not writes and not os.path.exists(root + W.RUN_DIR) and not os.path.exists(root + W.HISTORY),
          "single WAN: --cleanup / --restore-primary change nothing (%r)" % writes)
    # packaging: installed disabled, never enabled by the package
    post = open(os.path.join(ROOT, "pkg", "DEBIAN", "postinst")).read()
    check(not re.search(r"systemctl[^\n]*\benable\b[^\n]*tuxwall-wanmon", post)
          and "try-restart tuxwall-wanmon.service" in post and "is-enabled --quiet tuxwall-wanmon.service" in post,
          "postinst never enables tuxwall-wanmon (only restarts it where Interfaces enabled it)")
    unit = open(os.path.join(ROOT, "pkg", "etc", "systemd", "system", "tuxwall-wanmon.service")).read()
    check("ExecStopPost=/usr/local/sbin/tuxwall-wanmon --restore-primary" in unit and "Restart=on-failure" in unit
          and "WatchdogSec=" in unit and "Type=notify" in unit, "unit: fail-safe restore on stop/crash, watchdog")
    check("CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW" in unit and "NoNewPrivileges=yes" in unit
          and "ProtectSystem=strict" in unit, "unit: only the network capabilities, read-only system")
    wl = [l for l in os.listdir(os.path.join(ROOT, "pkg", "etc", "systemd", "system")) if l.endswith(".wants")]
    check(not any(os.path.exists(os.path.join(ROOT, "pkg", "etc", "systemd", "system", w, "tuxwall-wanmon.service"))
                  for w in wl), "no .wants symlink ships the unit enabled")
    check(not [p for p in ("etc/sysctl.d", "etc/systemd/network") if os.path.exists(os.path.join(ROOT, "pkg", p))
               and any("wan" in n for n in os.listdir(os.path.join(ROOT, "pkg", p)))],
          "the package ships no sysctl.d / networkd file for the failover")
    # postinst helper and nat-ensure read nothing on a single-WAN record
    fn = re.search(r"\ntw_wan_backup_devs\(\) \{.*?\n\}\n", post, re.S).group(0)
    rec = os.path.join(tmp, "rec.json")
    for data, want in (({"wan": {"device": "eth0"}}, ""), ({"wan": {"device": "eth0"}, "wan_backup": [{"device": "eth3"}]}, "eth3"),
                       ({"wan": {"device": "eth0"}, "wan_backup": [{"device": "x;rm -rf /"}]}, "")):
        with open(rec, "w") as f:
            json.dump(data, f)
        p = subprocess.run(["bash", "-c", fn + '\ntw_wan_backup_devs "$1"', "x", rec], capture_output=True, text=True, timeout=30)
        check(p.stdout.strip() == want, "postinst tw_wan_backup_devs %r -> %r (%r)" % (data.get("wan_backup"), want, p.stdout))


def t_containment(tmp):
    import wan
    real = wan._topology

    class Topo:
        def wan_device(self):
            return "eth0"

        def wan_port(self):
            return "eth0"

        def wan_backup_devices(self):
            return ["eth3"]
    try:
        wan._topology = Topo()
        check(wan.wan_interfaces() == ["eth0", "eth3"] and "eth3" in wan.wan_devices_all(),
              "wan.wan_interfaces / wan_devices_all list the backup (quarantine, LAN subnets)")
        wans = wan.wan_interfaces()
    finally:
        wan._topology = real
    import quarantine as Q
    st = {"wan": wans, "entries": [{"device": "d1", "mode": "internet", "mac": "02:00:00:00:00:01", "ips": ["10.10.1.50"]}]}
    txt = Q.render(Q.plan(st, {"ips": ["10.10.1.1"]}, 1800000000.0))
    check('forward oifname { "eth0", "eth3" } ether saddr' in txt,
          "a quarantined device is blocked out of the backup too (%r)" % [l for l in txt.splitlines() if "oifname" in l][:1])
    src = open(os.path.join(INC, "devices_api.py")).read()
    check(re.search(r"def _quar_wan\(\):\s*\n(?:\s*\"\"\".*?\"\"\"\s*\n)?\s*return _wan\.wan_interfaces\(\)", src, re.S) is not None,
          "device quarantine blocks out of wan.wan_interfaces() (primary + backup)")
    dw = open(os.path.join(INC, "devicewatch.py")).read()
    check('conf.get("wan_backup")' in dw, "devicewatch: the backup's gateway is no LAN device")
    ag = open(os.path.join(INC, "alerts_glue.py")).read()
    check("set(_wan.wan_interfaces())" in ag, "LAN link alerts never watch the backup port")
    # plan-side containment: ufw forward allows + before DROP, NAT, avahi, Kea never serves it
    import interface_assign_check as H
    b = H.Box("3nic")
    t = H.topo(b)
    t["wan_backup"] = [{"device": "eth3", "mode": "dhcp"}]
    r = b.plan({"topology": t})
    d = r["diffs"]
    check("+-A ufw-before-forward -i eth3 -m comment --comment tuxwall-wan-backup -j DROP" in d.get("/etc/ufw/before.rules", "")
          and "+-A ufw6-before-forward -i eth3 -m comment --comment tuxwall-wan-backup -j DROP" in d.get("/etc/ufw/before6.rules", ""),
          "before(6).rules: new connections from the backup are dropped like the primary's")
    u = d.get("/etc/ufw/user.rules", "")
    check("+-A ufw-user-forward -i eth1 -o eth3 -j ACCEPT" in u and "+-A ufw-user-forward -i eth2 -o eth3 -j ACCEPT" in u
          and "-i eth3" not in u, "ufw: every route rule out on the primary is copied to the backup; nothing in from it (D2)")
    check("deny-interfaces=eth0,eth3" in d.get("/etc/avahi/avahi-daemon.conf", ""), "avahi: mDNS denied on the backup")
    check("/etc/kea/kea-dhcp4.conf" not in d, "Kea: not touched (the backup was never served)")
    nat = [c for c in r["changes"] if c["step"] == "nat"]
    check(nat and "masquerades out of the backup line" in " ".join(nat[0]["items"]), "NAT: tuxwall-nat masquerades the backup")
    b.close()
    # a stale Kea entry on the backup port is removed
    b = H.Box("3nic")
    t = H.topo(b)
    t["opt"] = []
    t["wan_backup"] = [{"device": "eth2", "mode": "dhcp"}]
    r = b.plan({"topology": t})
    check('"eth2"' in r["diffs"].get("/etc/kea/kea-dhcp4.conf", "") and
          '+                "eth2"' not in r["diffs"].get("/etc/kea/kea-dhcp4.conf", ""),
          "Kea never serves the backup port")
    b.close()
    # the monitor's own LAN check: a backup lease inside a LAN/OPT/VPN network is never used
    cfg = W.config_from_record({"wan": {"device": "eth0"}, "wan_backup": [{"device": "eth3"}],
                                "lan": {"address": "10.10.1.1/24"}, "opt": [{"address": "10.10.20.1/24"}],
                                "vpn": [{"address": "10.66.66.1/24"}]})
    check(cfg["lan_nets"] == ["10.10.1.0/24", "10.10.20.0/24", "10.66.66.0/24"], "the monitor knows every LAN-side network")


# ── dashboard side ─────────────────────────────────────────────────────────

def t_dashboard(tmp):
    import wan_failover as F
    d = tempfile.mkdtemp(prefix="wfo-", dir=tmp)
    F.set_paths(state=d + "/state.json", control=d + "/control.json", history=d + "/history.json", run=d)
    topo = {"wan": {"device": "eth0", "mode": "dhcp"}, "wan_backup": [{"device": "eth3", "mode": "dhcp", "label": "LTE"}]}
    now = 1800000000.0
    unit = ("enabled", "active")

    def put(st):
        with open(d + "/state.json", "w") as f:
            json.dump(st, f)
    base = {"at": now, "running": True, "active": "primary", "since": now - 50, "reason": "",
            "primary": {"device": "eth0", "state": "up"}, "backup": {"device": "eth3", "state": "up", "captive": "ok"},
            "test": None, "flapping": False}
    check(F.view({"wan": {"device": "eth0"}}, now=now, unit=unit) == {"configured": False, "status": "none"}, "no backup: status none")
    cases = (("standby", {}), ("failed_over", {"active": "backup", "reason": "primary line down: no answer"}),
             ("unavailable", {"backup": {"device": "eth3", "state": "no_link", "why": "no cable"}}),
             ("captive", {"backup": {"device": "eth3", "state": "captive", "why": "sign in"}}),
             ("test", {"active": "backup", "test": {"until": now + 300, "by": "admin"}}),
             ("monitor_down", {"at": now - 300}))
    for want, edit in cases:
        st = copy.deepcopy(base)
        st.update(edit)
        put(st)
        v = F.view(topo, now=now, unit=unit, admin=False)
        check(v["status"] == want and v["configured"] and v["backup"]["device"] == "eth3",
              "view: %s (%r)" % (want, v["status"]))
    os.unlink(d + "/state.json")
    check(F.view(topo, now=now, unit=("enabled", "activating"))["status"] == "starting", "view: starting")
    with open(d + "/history.json", "w") as f:
        json.dump([{"at": now, "event": "test-start", "reason": "x", "by": "alice"}], f)
    put(base)
    check("by" not in F.view(topo, now=now, unit=unit, admin=False)["history"][0]
          and F.view(topo, now=now, unit=unit, admin=True)["history"][0]["by"] == "alice",
          "view: who started a test only for admins")
    blob = json.dumps(F.view(topo, now=now, unit=unit))
    check("password" not in blob and "secret" not in blob, "view: no credentials")
    # alerts (D7)
    F._watch.update(bk_bad_since=None, mon_bad_since=None)
    st = copy.deepcopy(base)
    st.update(active="backup", reason="primary line down: no answer", return_after_s=120)
    put(st)
    c = F.conditions(now, topo=topo, unit=unit)
    check(set(c) == {"wan:failover"} and c["wan:failover"][0] == "critical", "failed over: wan:failover (critical, pushed)")
    real_state = F.state
    F.state = lambda now=None: dict(real_state(1800000000.0))
    try:
        check(F.suppress_outage(now), "failed over: the primary's own outage alerts are suppressed")
    finally:
        F.state = real_state
    st.update(test={"until": now + 60})
    put(st)
    check(F.conditions(now, topo=topo, unit=unit) == {}, "a manual test raises nothing")
    put(dict(base, backup={"device": "eth3", "state": "no_link", "why": "no cable"}))
    check(F.conditions(now, topo=topo, unit=unit) == {}, "backup unusable: no alert before 5 min")
    put(dict(base, at=now + 301, backup={"device": "eth3", "state": "no_link", "why": "no cable"}))
    c = F.conditions(now + 301, topo=topo, unit=unit)
    check(set(c) == {"wan:backup-unavailable"} and c["wan:backup-unavailable"][0] == "warning",
          "backup unusable for 5 min: wan:backup-unavailable (dashboard warning)")
    os.unlink(d + "/state.json")
    F._watch.update(bk_bad_since=None, mon_bad_since=None)
    F.conditions(now, topo=topo, unit=("enabled", "failed"))
    c = F.conditions(now + 200, topo=topo, unit=("enabled", "failed"))
    check(set(c) == {"wan:monitor"}, "monitor not running for 2 min: wan:monitor")
    check(F.conditions(now, topo={"wan": {"device": "eth0"}}, unit=unit) == {}, "single WAN: no failover alerts")
    import alert_types as AT
    idx = AT.Index(AT.compose([]))
    modes = {k: idx.get(k)["default"] for k in ("wan:failover", "wan:backup-unavailable", "wan:flapping", "wan:monitor")}
    check(modes == {"wan:failover": "push", "wan:backup-unavailable": "dashboard", "wan:flapping": "dashboard",
                    "wan:monitor": "dashboard"}, "D7: failover pushed, the rest dashboard only (%r)" % modes)
    # control: the request goes to the monitor, its answer comes back
    real_load = T.load
    T.load = lambda: topo
    try:
        put(dict(base, at=__import__("time").time()))
        code, out = F.control("test", {"minutes": 0}, {"username": "admin"})
        check(code == 400, "control: minutes outside 1-60 refused")
        code, out = F.control("frob", {}, {"username": "admin"})
        check(code == 404, "control: unknown action")
        code, out = F.control("cancel", {}, {"username": "admin"})
        check(code == 409, "control: cancel without a test refused")

        def answer(_s):
            with open(d + "/control.json") as f:
                req = json.load(f)
            put(dict(base, at=__import__("time").time(), last_control={"id": req["id"], "result": "started", "until": 1}))
        code, out = F.control("test", {"minutes": 5}, {"username": "admin"}, sleep=answer)
        check(code == 200 and out["result"] == "started", "control: test started by the monitor (%s %r)" % (code, out))
        os.unlink(d + "/control.json")
        put(dict(base, at=__import__("time").time(), backup={"device": "eth3", "state": "captive", "why": "sign in"}))
        code, out = F.control("test", {"minutes": 5}, {"username": "admin"})
        check(code == 409 and "not ready" in out["error"], "control: refused while the backup is not ready")
        put(dict(base, at=__import__("time").time() - 600))
        code, out = F.control("test", {"minutes": 5}, {"username": "admin"})
        check(code == 409 and "not running" in out["error"], "control: refused while the monitor is not running")
    finally:
        T.load = real_load
    src = open(os.path.join(INC, "api_server.py")).read()
    check('(("/api/wan/failover/test", "/api/wan/failover/cancel"), route_post_wan_failover)' in src
          and '("/api/wan/failover", route_get_wan_failover)' in src, "routes registered")
    import route_policy as RP
    check("GET /api/wan/failover" in RP.VIEWER_OK and not [k for k in RP.VIEWER_OK if k.startswith("POST /api/wan/")],
          "route policy: the view is viewer-readable, test/cancel admin only")


def t_ddns():
    import ddns
    det = ddns.Detector(ip_json=lambda a: [], http=lambda *a, **k: (_ for _ in ()).throw(AssertionError("no trace")),
                        interfaces_json="/nonexistent", on_backup=lambda: True)
    det.wan_iface = lambda: "eth0"
    det.wan_v4 = lambda w: None
    det.wan_v4_any = lambda w: "10.0.0.2"
    det.trace = lambda *a: (_ for _ in ()).throw(AssertionError("the external check ran while failed over"))
    try:
        out = det.detect(True, False, {"v4_ext": {"ip": "203.0.113.7", "at": 1, "wan_addr": "10.0.0.2"}}, 1800000000.0)
        ok = out["v4"] == "203.0.113.7" and out.get("v4_skipped") == "failover" and not out["errors"]
    except AssertionError as exc:
        ok, out = False, str(exc)
    check(ok, "D6: failed over -> no external check, the main line's last address (%r)" % (out,))
    out = det.detect(True, False, {}, 1800000000.0)
    check(out["v4"] is None and not out["errors"], "D6: failed over, nothing cached -> nothing sent, no error")


def t_diag():
    D = load("tw_diag_wanfo", os.path.join(SBIN, "tuxwall-diag"))
    check("wan" in D.SUBS and D.HANDLERS["wan"] is D.sub_wan, "tuxwall-diag wan exists")
    lines = D.wan_status_lines({"wan": {"device": "eth0", "mode": "dhcp"}}, {}, [])
    check(any("none assigned" in l for l in lines), "diag wan: single WAN")
    now = 1800000000.0
    lines = D.wan_status_lines(rec_dhcp(label="LTE"), {"at": now, "running": True, "active": "backup", "since": now - 60,
                                                        "reason": "primary line down", "primary": {"state": "down"},
                                                        "backup": {"state": "up", "captive": "ok"}},
                               [{"at": now - 60, "event": "failover", "reason": "primary line down"}], now=now)
    txt = "\n".join(lines)
    check("active line: backup" in txt and "failover: primary line down" in txt and "sign-in page check: ok" in txt,
          "diag wan: active line, health, history")
    src = open(os.path.join(SBIN, "tuxwall-diag")).read()
    body = src.split("def sub_wan(", 1)[1].split("\ndef ", 1)[0]
    check(not re.search(r"\b(add|del|replace|flush|enable|start|restart|stop|-f)\b", body.replace("--no-pager", "")),
          "diag wan is read-only (no switch command)")


def main():
    tmp = tempfile.mkdtemp(prefix="tw-wanfo-")
    try:
        t_defaults()
        t_down_and_return(tmp)
        t_pinned_routes(tmp)
        t_no_conntrack(tmp)
        t_flapping(tmp)
        t_both_down(tmp)
        t_captive(tmp)
        t_captive_unanswered_while_active(tmp)
        t_loss_threshold(tmp)
        t_loss_measure(tmp)
        t_line_mtu(tmp)
        t_resolver_flush(tmp)
        t_captive_async(tmp)
        t_backup_fails_while_active(tmp)
        t_link_blip(tmp)
        t_pppoe_primary(tmp)
        t_reassert(tmp)
        t_restore_and_cleanup(tmp)
        t_manual_test(tmp)
        t_render()
        t_apply(tmp)
        t_single_wan_noop(tmp)
        t_containment(tmp)
        t_dashboard(tmp)
        t_ddns()
        t_diag()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("wan_failover_check: %d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
