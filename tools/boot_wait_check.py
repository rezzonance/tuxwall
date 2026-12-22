#!/usr/bin/env python3
"""Boot without a WAN yet (3.6.0): the honeypot and the port forwards / DMZ wait for it.

Pure, with the API loaded in the test harness (no sockets bound, no firewall, fake
clock and sleep):
- honeypot: a boot start that finds no WAN IPv4 starts the waiting loop (status
  "waiting_for_wan", no error string); the loop retries every HONEY_WAIT_RETRY s,
  at once when the networkd-dispatcher hook touched the WAN stamp, stops when it
  listens, when it is disabled meanwhile, or when an admin started it;
- a failed watchdog rebind after a WAN address change hands over to the waiting
  loop (the rebind already stopped the old traps);
- honeypot:down: WAN IPv4 present but nothing listening -> after HONEY_DOWN_ALERT (5 min);
  no WAN IPv4 -> only after HONEY_DOWN_NO_WAN_ALERT (30 min) and never while wan:route /
  wan:link is open; the timer restarts when the cause changes; never when disabled/listening;
- port forwards / DMZ: a restore without a WAN starts the waiting loop, which
  restores once a WAN is found (and only then); with a WAN no loop runs;
- the hook routable.d/50-tuxwall-wan-changed touches the stamp (and skips lo/wg/...);
- 3.6.3: a boot before the trap service (tuxwall-trap) is up fails closed (bound sockets
  closed, the ports' ufw rules removed) and waits for the trap service.
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True
import api_harness  # noqa: E402

passed = failed = 0


def check(cond, msg):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", msg)


class Sleeper:
    """sleep(1) replacement: counts, and runs a hook after n sleeps."""

    def __init__(self, hooks=None):
        self.n, self.hooks = 0, dict(hooks or {})

    def __call__(self, secs):
        self.n += 1
        fn = self.hooks.get(self.n)
        if fn:
            fn()


def t_honeypot(A, tmp):
    D = A._dec
    W = A._wan
    W.WAN_CHANGED_STAMP = os.path.join(tmp, "wan.stamp")
    conf = {"enabled": True, "ports": [23], "auto_ban": False}
    D._honey_load_conf = lambda: dict(conf)
    attempts = []

    def fake_apply(c, touch_ufw=False):
        attempts.append(touch_ufw)
        if len(attempts) >= ok_after[0]:
            with D.HONEY_APPLY_LOCK:
                D.HONEY_STATE["listening"] = True
            return {"ok": True}
        D.HONEY_STATE["error"] = "could not resolve a non-LAN WAN IPv4 address"
        return {"ok": False, "error": D.HONEY_STATE["error"]}
    D.apply_honeypot = fake_apply
    started = []
    real_wait = D._honey_wait_for_wan
    D._honey_wait_for_wan = lambda: started.append(1)

    def reset():
        del attempts[:]
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=False, error=None, waiting_since=None, waiter=None)

    # boot start: no WAN -> the waiting loop is started; with a WAN -> not
    ok_after = [99]
    reset()
    D.start_honeypot_at_boot()
    check(started == [1] and attempts == [False], "boot without a WAN IPv4: one attempt, then the waiting loop")
    ok_after = [1]
    reset()
    del started[:]
    D.start_honeypot_at_boot()
    check(started == [] and D.HONEY_STATE["listening"], "boot with a WAN: listening at once, no waiting loop")
    conf["enabled"] = False
    reset()
    del started[:]
    D.start_honeypot_at_boot()
    check(started == [] and attempts == [], "disabled: no attempt, no loop")
    conf["enabled"] = True

    # the loop: every HONEY_WAIT_RETRY sleeps, success after the 3rd retry
    ok_after = [3]
    reset()
    D.HONEY_STATE["waiting_since"] = 1.0
    sl = Sleeper()
    D._honey_wait_loop(sleep=sl)
    check(len(attempts) == 3 and sl.n == 3 * D.HONEY_WAIT_RETRY and D.HONEY_STATE["listening"],
          "waiting loop: retries every %d s until it listens (%d attempts, %d s)" % (D.HONEY_WAIT_RETRY, len(attempts), sl.n))
    check(D.HONEY_STATE["waiting_since"] is None and D.HONEY_STATE["waiter"] is None, "waiting loop: state cleared")
    check(attempts == [False, False, False], "waiting loop: boot mode (the persisted ufw rules stay as they are)")
    # the dispatcher hook: the stamp is touched after 2 s -> retry at once
    ok_after = [1]
    reset()

    def touch():
        with open(W.WAN_CHANGED_STAMP, "w"):
            pass
        os.utime(W.WAN_CHANGED_STAMP, (W._stamp() + 10, W._stamp() + 10) if os.path.exists(W.WAN_CHANGED_STAMP)
                 else None)
    if os.path.exists(W.WAN_CHANGED_STAMP):
        os.unlink(W.WAN_CHANGED_STAMP)
    sl = Sleeper({2: touch})
    D._honey_wait_loop(sleep=sl)
    check(sl.n == 2 and len(attempts) == 1, "waiting loop: the dispatcher stamp triggers the retry at once (%d s)" % sl.n)
    # disabled meanwhile / an admin started it: the loop ends without another attempt
    ok_after = [99]
    reset()
    sl = Sleeper({5: lambda: conf.update(enabled=False)})
    D._honey_wait_loop(sleep=sl)
    check(attempts == [], "waiting loop: disabled meanwhile -> ends, no attempt")
    conf["enabled"] = True
    reset()
    sl = Sleeper({5: lambda: D.HONEY_STATE.update(listening=True)})
    D._honey_wait_loop(sleep=sl)
    check(attempts == [], "waiting loop: started meanwhile (admin) -> ends, no attempt")
    # still waiting: a notice, not an error
    ok_after = [99]
    reset()
    sl = Sleeper({2 * D.HONEY_WAIT_RETRY: lambda: conf.update(enabled=False)})
    D._honey_wait_loop(sleep=sl)
    check(D.HONEY_STATE["error"] is None, "waiting loop: 'could not resolve' is not kept as an error while waiting")
    D._honey_wait_for_wan = real_wait
    return started


def t_watchdog_rebind(A):
    """A WAN address change while listening: the watchdog rebinds; when that rebind fails (no
    IPv4 at that moment - it already stopped the old traps) the waiting loop takes over."""
    D = A._dec
    real = (D._honey_load_conf, D.apply_honeypot, D._honey_wan_ip, D._honey_wan6, D._honey_wait_for_wan,
            D.time.sleep)
    conf = {"enabled": True, "ports": [23]}
    waits, applies = [], []

    class Sock:
        def fileno(self):
            return 7

    def fake_apply(c, touch_ufw=False):
        applies.append(touch_ufw)
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE["listening"] = ok[0]
        return {"ok": ok[0]}
    try:
        D._honey_load_conf = lambda: dict(conf)
        D.apply_honeypot = fake_apply
        D._honey_wait_for_wan = lambda: waits.append(1)
        D.time.sleep = lambda s: None
        for name, v4, v6, rebind_ok, want_wait in (
                ("v6 changed, no IPv4 right now, rebind fails", None, "2001:db8::9", False, True),
                ("v4 changed, rebind fails", "203.0.113.9", None, False, True),
                ("v4 changed, rebind works", "203.0.113.9", None, True, False)):
            ok = [rebind_ok]
            del waits[:], applies[:]
            with D.HONEY_APPLY_LOCK:
                D.HONEY_STATE.update(listening=True, wan_ip="203.0.113.1", wan_ip6="2001:db8::1",
                                     sockets={23: Sock()}, ports=[23])
            D._honey_wan_ip = lambda v4=v4: v4
            D._honey_wan6 = lambda v6=v6: v6
            if rebind_ok:       # stop the endless watchdog after the rebind pass
                D.time.sleep = lambda s, n=[0]: (n.__setitem__(0, n[0] + 1),
                                                 n[0] > 1 and D.HONEY_STATE.update(listening=False))
            D._honey_watchdog()
            check(applies == [True] and bool(waits) == want_wait,
                  "watchdog %s: rebind %r, waiting loop %s" % (name, applies, "started" if waits else "not started"))
            D.time.sleep = lambda s: None
        conf["enabled"] = False
        ok = [False]
        del waits[:], applies[:]
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=True, wan_ip="203.0.113.1", sockets={23: Sock()}, ports=[23])
        D._honey_wan_ip = lambda: "203.0.113.9"
        D._honey_watchdog()
        check(not waits, "watchdog: disabled meanwhile -> no waiting loop")
    finally:
        (D._honey_load_conf, D.apply_honeypot, D._honey_wan_ip, D._honey_wan6, D._honey_wait_for_wan,
         D.time.sleep) = real
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=False, sockets={}, ports=[], wan_ip=None, wan_ip6=None)


def t_wait_for_wan(A):
    """The real _honey_wait_for_wan: one loop thread at a time, notice not error."""
    D = A._dec
    real = (D._honey_wait_loop, D.threading.Thread)
    made = []

    class T:
        def __init__(self, target=None, name=None, daemon=None):
            made.append(name)
            self.alive = False

        def start(self):
            self.alive = True

        def is_alive(self):
            return self.alive
    try:
        D.threading.Thread = T
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(waiter=None, waiting_since=None, error="could not resolve a non-LAN WAN IPv4 address")
        D._honey_wait_for_wan()
        D._honey_wait_for_wan()
        check(made == ["honeypot-wait-wan"], "one waiting thread at a time (%r)" % made)
        check(D.HONEY_STATE["waiting_since"] and D.HONEY_STATE["error"] is None, "waiting: since set, no error string")
    finally:
        D._honey_wait_loop, D.threading.Thread = real
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(waiter=None, waiting_since=None, error=None)


def t_honeypot_status(A):
    D = A._dec
    with D.HONEY_APPLY_LOCK:
        D.HONEY_STATE.update(listening=False, error=None, waiting_since=1234.0, waiter=None)
    st = D.build_honeypot()["state"]
    check(st.get("waiting_for_wan") == 1234.0 and st.get("error") is None,
          "status: waiting_for_wan (since), no error string")
    with D.HONEY_APPLY_LOCK:
        D.HONEY_STATE.update(error="no ports could be bound on 203.0.113.5")
    st = D.build_honeypot()["state"]
    check(st.get("waiting_for_wan") is None and "could be bound" in (st.get("error") or ""),
          "status: a retry failing with a WAN address shows its error, not 'waiting for WAN'")
    with D.HONEY_APPLY_LOCK:
        D.HONEY_STATE.update(error=None, waiting_since=None)


def t_honeypot_down(A):
    """honeypot:down (owner review): no WAN IPv4 -> only after HONEY_DOWN_NO_WAN_ALERT, never while
    a WAN outage alert is open; WAN IPv4 present but nothing listening -> after HONEY_DOWN_ALERT;
    the timer restarts when the cause changes."""
    D, G = A._dec, A._alg
    conf = {"enabled": True}
    wan_ip = [None]
    real = (D._honey_load_conf, D._honey_wan_ip)
    D._honey_load_conf = lambda: dict(conf)
    D._honey_wan_ip = lambda: wan_ip[0]
    try:
        check(G.HONEY_DOWN_ALERT == 300 and G.HONEY_DOWN_NO_WAN_ALERT == 1800, "5 min for a fault, 30 min without a WAN IPv4")
        G._HONEY_DOWN.update(since=None, cause=None)
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=False, error=None, waiting_since=500.0)
        t0 = 1000.0
        # no WAN IPv4, a WAN outage alert open (ISP down): never, however long
        for dt in (0, 300, 1800, 7200):
            check(G._honeypot_down(t0 + dt, wan_outage=True) is None,
                  "no WAN IPv4 + WAN outage alert open: no honeypot:down at %d s" % dt)
        # no WAN IPv4, no WAN alert (e.g. the WAN has only a private/LAN address): after 30 min
        check(G._honeypot_down(t0 + 300) is None, "no WAN IPv4, no WAN alert: nothing at 5 min")
        check(G._honeypot_down(t0 + G.HONEY_DOWN_NO_WAN_ALERT - 1) is None, "no WAN IPv4: nothing before 30 min")
        d = G._honeypot_down(t0 + G.HONEY_DOWN_NO_WAN_ALERT)
        check(d and "no IPv4 address" in d, "no WAN IPv4, no WAN alert: honeypot:down at 30 min (%r)" % d)
        # the WAN comes back with an address, the bind fails: the timer restarts - 5 min from now
        wan_ip[0] = "203.0.113.5"
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(error="no ports could be bound on 203.0.113.5")
        t1 = t0 + 7300
        check(G._honeypot_down(t1) is None, "WAN back, bind fails: not at once (the cause changed, timer restarts)")
        check(G._honeypot_down(t1 + G.HONEY_DOWN_ALERT - 1) is None, "WAN IPv4 + nothing listening: not before 5 min")
        d = G._honeypot_down(t1 + G.HONEY_DOWN_ALERT, wan_outage=True)
        check(d and "no ports could be bound" in d and "has an IPv4" in d,
              "WAN IPv4 + nothing listening: honeypot:down after 5 min, with the error, even beside a WAN alert (%r)" % d)
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(error=None)
        d = G._honeypot_down(t1 + G.HONEY_DOWN_ALERT + 60)
        check(d and "no trap port bound" in d, "fault without an error string: 'no trap port bound'")
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(last_fail="trap service unavailable: tuxwall-trap is not running (no control socket)")
        d = G._honeypot_down(t1 + G.HONEY_DOWN_ALERT + 61)
        check(d and "trap service unavailable: tuxwall-trap is not running" in d,
              "3.6.3: waiting for the trap service: honeypot:down names it (%r)" % d)
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(last_fail=None)
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=True)
        check(G._honeypot_down(t1 + 9000) is None and G._HONEY_DOWN["since"] is None, "listening: no incident, timer reset")
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=False)
        conf["enabled"] = False
        check(G._honeypot_down(t1 + 9999) is None, "disabled: no incident")
    finally:
        D._honey_load_conf, D._honey_wan_ip = real
        G._HONEY_DOWN.update(since=None, cause=None)
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=False, error=None, waiting_since=None)
    src = open(os.path.join(ROOT, "www", "includes", "alerts_glue.py")).read()
    body = src[src.index("def _incident_conditions"):]
    check('add("honeypot:down", "warning"' in body
          and body.index('add("wan:link"') < body.index("_honeypot_down(now, wan_outage=")
          and "WAN_OUTAGE_KEYS = (\"wan:route\", \"wan:link\")" in src,
          "the incident check asks after the WAN checks, with wan:route / wan:link as the outage")


def t_nat_restore(A, tmp):
    W = A._wan
    W.WAN_CHANGED_STAMP = os.path.join(tmp, "wan.stamp2")
    runs = []
    wan = [""]
    A._restore_nat_once = lambda: runs.append(wan[0]) or not wan[0]
    W.primary_wan = lambda: wan[0]
    sl = Sleeper({3 * A.NAT_RESTORE_RETRY: lambda: wan.__setitem__(0, "wan9")})
    A._restore_nat_wait(sleep=sl)
    check(runs == ["wan9"] and sl.n == 3 * A.NAT_RESTORE_RETRY,
          "port forwards / DMZ: no restore attempt while there is no WAN; restored once it is found (%r)" % runs)
    threads = []
    real_thread = A.threading.Thread
    A.threading.Thread = lambda **kw: threads.append(kw) or type("T", (), {"start": lambda self: None})()
    try:
        wan[0] = ""
        del runs[:]
        A._restore_nat_on_boot()
        check(runs == [""] and len(threads) == 1 and threads[0].get("name") == "nat-restore-wait",
              "boot restore without a WAN: one try, then the waiting loop")
        wan[0] = "wan9"
        del runs[:]
        del threads[:]
        A._restore_nat_on_boot()
        check(runs == ["wan9"] and not threads, "boot restore with a WAN: restored, no loop")
    finally:
        A.threading.Thread = real_thread


def t_hook(tmp):
    hook = os.path.join(ROOT, "pkg", "usr", "lib", "networkd-dispatcher", "routable.d", "50-tuxwall-wan-changed")
    check(os.access(hook, os.X_OK), "the dispatcher hook is executable")
    src = open(hook).read()
    stamp = os.path.join(tmp, "hook.stamp")
    copy = os.path.join(tmp, "hook")
    with open(copy, "w") as f:
        f.write(src.replace("/run/tuxwall-wan.stamp", stamp))
    for iface, want in (("enp5s0", True), ("ppp0", True), ("wg0", False), ("lo", False), ("", False)):
        if os.path.exists(stamp):
            os.unlink(stamp)
        p = subprocess.run(["sh", copy], env=dict(os.environ, IFACE=iface), capture_output=True, timeout=10)
        check(p.returncode == 0 and os.path.exists(stamp) == want, "hook IFACE=%r: stamp %s" % (iface, "touched" if want else "untouched"))
    check("touch /run/tuxwall-wan.stamp" in src
          and 'WAN_CHANGED_STAMP = "/run/tuxwall-wan.stamp"' in open(os.path.join(ROOT, "www", "includes", "wan.py")).read(),
          "the hook touches the stamp wan.py reads (/run/tuxwall-wan.stamp)")


def t_wait_causes(A, real_apply):
    """Gap 5 (3.6.0): the log and the status name what the honeypot waits for - not always the
    WAN address (a port another program holds, no valid port)."""
    D = A._dec
    saved = (D.apply_honeypot, D._honey_load_conf, D.threading.Thread, D._honey_wan_ip, D._honey_wan6, D._honey_bind)
    D._honey_load_conf = lambda: {"enabled": True, "ports": [23], "auto_ban": False}

    def logs():
        with D.HONEY_APPLY_LOCK:
            return [l.split("] ", 1)[1] for l in D.HONEY_STATE["log"]]

    class T:                              # the waiting thread is not started here; the loop runs inline
        def __init__(self, target=None, name=None, daemon=None):
            pass

        def start(self):
            pass

        def is_alive(self):
            return False
    try:
        # the real apply_honeypot records why it failed
        D._honey_wan_ip, D._honey_wan6, D._honey_bind = (lambda: "203.0.113.5"), (lambda: None), (lambda *a: None)
        r = real_apply({"enabled": True, "ports": [23]})
        check(not r["ok"] and D._honey_wait_cause(D.HONEY_STATE["last_fail"]) == "port",
              "apply: no port bound -> last_fail names the port (%r)" % D.HONEY_STATE["last_fail"])
        r = real_apply({"enabled": True, "ports": []})
        check(D._honey_wait_cause(D.HONEY_STATE["last_fail"]) == "ports", "apply: no valid port -> 'ports'")
        D._honey_wan_ip = lambda: None
        r = real_apply({"enabled": True, "ports": [23]})
        check(D._honey_wait_cause(D.HONEY_STATE["last_fail"]) == "wan", "apply: no WAN IPv4 -> 'wan'")
        check(D._honey_wait_cause("rebind failed: OSError()") == "other", "anything else -> 'other'")

        # port held: the wait is logged and shown as waiting for a port, not for the WAN
        seq = [{"ok": False, "error": "no ports could be bound on 203.0.113.5"}] * 2 + [{"ok": True}]

        def fake_apply(c, touch_ufw=False):
            r = seq.pop(0)
            if r["ok"]:
                with D.HONEY_APPLY_LOCK:
                    D.HONEY_STATE["listening"] = True
            else:
                D.HONEY_STATE["last_fail"] = r["error"]
            return r
        D.apply_honeypot = fake_apply
        D.threading.Thread = T
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=False, error=None, waiting_since=None, waiter=None, log=[],
                                 last_fail="no ports could be bound on 203.0.113.5")
        D._honey_wait_for_wan()
        st = D.build_honeypot()["state"]
        check(st.get("waiting_for") == "port" and st.get("waiting_for_wan"), "status: waiting_for 'port' (%r)" % st.get("waiting_for"))
        check(logs()[-1] == "waiting for a free honeypot port - retrying every %d s" % D.HONEY_WAIT_RETRY,
              "log: waiting for a free port (%r)" % logs()[-1:])
        D._honey_wait_loop(sleep=lambda s: None)
        check(any(l.startswith("started after waiting") and l.endswith("s for a free honeypot port") for l in logs()),
              "log: started after waiting for a free port (%r)" % logs()[-1:])
        check(not any("WAN address" in l for l in logs()), "no line blames the WAN address")
        check(D.build_honeypot()["state"].get("waiting_for") is None and D.HONEY_STATE["wait_causes"] == [],
              "not waiting any more: waiting_for None, causes cleared")

        # the cause changes while waiting: no WAN first, then the port held
        seq[:] = [{"ok": False, "error": "no ports could be bound on 203.0.113.5"}, {"ok": True}]
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=False, error=None, waiting_since=None, waiter=None, log=[],
                                 last_fail="could not resolve a non-LAN WAN IPv4 address")
        D._honey_wait_for_wan()
        check(D.build_honeypot()["state"].get("waiting_for") == "wan" and logs()[-1].startswith("waiting for the WAN address"),
              "no WAN: waiting for the WAN address")
        D._honey_wait_loop(sleep=lambda s: None)
        check("still waiting, now for a free honeypot port" in logs(), "log: the new cause is named (%r)" % logs())
        check(logs()[-1].endswith("s for the WAN address, then a free honeypot port"), "log: both causes in order (%r)" % logs()[-1:])
    finally:
        (D.apply_honeypot, D._honey_load_conf, D.threading.Thread, D._honey_wan_ip, D._honey_wan6, D._honey_bind) = saved
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=False, error=None, waiting_since=None, waiter=None, last_fail=None, wait_causes=[])
    js = open(os.path.join(ROOT, "www", "scripts", "dashboard.js")).read()
    body = js[js.index("function honeyWaitText"):js.index("function decHoneyState")]
    check(all('case "%s"' % k in body for k in ("port", "ports", "other", "trap")) and "for a WAN address" in body,
          "dashboard words the wait by st.waiting_for (WAN address as the default)")
    check(js.count("honeyWaitText(st)") == 3, "both the status tile and the card hint use it (+ the definition)")


def t_boot_no_trap_service(A, real_apply, tmp):
    """3.6.3: the dashboard starts before tuxwall-trap is up (or the service is broken). The
    start fails closed - the sockets it bound are closed, the ufw rules for the ports go, no
    exception - and ends in the waiting state, waiting for the trap service (not the WAN)."""
    import socket
    D = A._dec
    T = D._trapctl
    saved = (D.apply_honeypot, D._honey_load_conf, D.threading.Thread, D._honey_wan_ip, D._honey_wan6,
             D._honey_bind, D._honey_ufw_deny, D._honey_ufw_allow, T.TRAP_SOCK, T.TRAP_UID)
    socks, denies, allows = [], [], []

    def fake_bind(port, family, addr):         # a real listening socket, on loopback
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        socks.append(s)
        return s

    class T0:                                 # the waiting thread is not started here
        def __init__(self, target=None, name=None, daemon=None):
            pass

        def start(self):
            pass

        def is_alive(self):
            return False
    try:
        D.apply_honeypot = real_apply
        D._honey_load_conf = lambda: {"enabled": True, "ports": [23, 2323], "auto_ban": False}
        D._honey_wan_ip, D._honey_wan6, D._honey_bind = (lambda: "203.0.113.5"), (lambda: None), fake_bind
        D._honey_ufw_deny, D._honey_ufw_allow = denies.append, allows.append
        T.TRAP_SOCK, T.TRAP_UID = os.path.join(tmp, "no-trap", "control.sock"), os.getuid()
        D.threading.Thread = T0
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=False, error=None, waiting_since=None, waiter=None, log=[],
                                 last_fail=None, wait_causes=[], fw_closed=False, trap=None)
        D.start_honeypot_at_boot()
        st = D.build_honeypot()["state"]
        check(st.get("waiting_for") == "trap" and st.get("waiting_for_wan") and st.get("error") is None
              and not st.get("listening"), "boot without the trap service: waiting for it (%r)" % st.get("waiting_for"))
        check(len(socks) == 2 and all(s.fileno() == -1 for s in socks), "the bound sockets were closed (root keeps none)")
        check(denies == [23, 2323] and not allows and D.HONEY_STATE["fw_closed"],
              "fail closed: the ufw rules of the ports removed, none opened (%r %r)" % (denies, allows))
        logs = [l.split("] ", 1)[1] for l in D.HONEY_STATE["log"]]
        check(any(l.startswith("trap service unavailable: tuxwall-trap is not running") for l in logs)
              and logs[-1].startswith("waiting for the trap service (tuxwall-trap)"),
              "log names the trap service (%r)" % logs[-2:])
    finally:
        (D.apply_honeypot, D._honey_load_conf, D.threading.Thread, D._honey_wan_ip, D._honey_wan6,
         D._honey_bind, D._honey_ufw_deny, D._honey_ufw_allow, T.TRAP_SOCK, T.TRAP_UID) = saved
        for s in socks:
            s.close()
        with D.HONEY_APPLY_LOCK:
            D.HONEY_STATE.update(listening=False, error=None, waiting_since=None, waiter=None, last_fail=None,
                                 wait_causes=[], fw_closed=False, log=[])


def t_wan_ip_main_line(A):
    """The honeypot asks for the MAIN line's address: its probe socket is bound to the primary
    WAN device, so a failover (default route on the backup) cannot move the traps to the
    backup address. A bind that fails falls back to the route, as before."""
    D = A._dec
    real = (D.socket.socket, D._honey_wan_iface, D._honey_is_lan)
    seen = {}

    class Fake:
        fail_bind = False

        def __init__(self, *a):
            seen["opts"] = []

        def setsockopt(self, level, opt, val):
            seen["opts"].append((level, opt, val))
            if self.fail_bind:
                raise PermissionError(1, "not permitted")

        def connect(self, addr):
            seen["connect"] = addr

        def getsockname(self):
            return ("198.51.100.7", 40000)

        def close(self):
            seen["closed"] = True
    try:
        D.socket.socket = Fake
        D._honey_is_lan = lambda ip: False
        D._honey_wan_iface = lambda: "wan0"
        check(D._honey_wan_ip() == "198.51.100.7", "WAN address resolved through the probe socket")
        check((D.socket.SOL_SOCKET, D.socket.SO_BINDTODEVICE, b"wan0\0") in seen["opts"],
              "the probe is bound to the primary WAN device (%r)" % seen["opts"])
        check(seen.get("closed"), "the probe socket is closed")
        Fake.fail_bind = True
        check(D._honey_wan_ip() == "198.51.100.7", "a bind that fails: the route decides, as before")
        Fake.fail_bind = False
        D._honey_wan_iface = lambda: ""
        check(D._honey_wan_ip() == "198.51.100.7" and seen["opts"] == [], "no WAN device known: no bind attempted")
    finally:
        D.socket.socket, D._honey_wan_iface, D._honey_is_lan = real


def main():
    tmp = tempfile.mkdtemp(prefix="tw-boot-wait-")
    try:
        A = api_harness.load_module(name="api_server_boot_wait")
        real_apply = A._dec.apply_honeypot
        t_honeypot(A, tmp)
        t_watchdog_rebind(A)
        t_wan_ip_main_line(A)
        t_wait_for_wan(A)
        t_honeypot_status(A)
        t_honeypot_down(A)
        t_wait_causes(A, real_apply)
        t_boot_no_trap_service(A, real_apply, tmp)
        t_nat_restore(A, tmp)
        t_hook(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("boot_wait_check: %d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
