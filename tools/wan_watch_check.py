#!/usr/bin/env python3
"""WAN blips (3.4.1): www/includes/wan_watch.py, the api_server glue and the
IgnoreCarrierLoss drop-in of the installer/postinst, pure:

  python3 tools/wan_watch_check.py

Incident timing with fake readings: a single blip (one check sees the link
down) opens nothing; a long outage opens wan:route / wan:link after two
failed checks >= 25 s apart (also when the link-down check is followed by a
no-route check); fail/ok/fail never; on-demand checks seconds apart do not
count as a second strike. Carrier drops: 4 per hour nothing, a burst of 6 ->
"WAN link is unstable: N drops in the last hour" (warning, steps), held while
drops continue, resolved after an hour without one; counter resets (reboot,
re-created device, other WAN) are never drops; the state survives an API
restart. postinst wan_carrier_dropin in a sandbox (TuxWall DHCP WAN -> drop-in,
kept when present, foreign/keep configs left alone) and the installer's
copy. Temp files only; nothing runs on the host.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INC = os.path.join(ROOT, "www", "includes")
POSTINST = os.path.join(ROOT, "pkg", "DEBIAN", "postinst")
INSTALLER = os.path.join(ROOT, "tuxwall-install.sh")
sys.dont_write_bytecode = True
sys.path.insert(0, INC)

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


import wan_watch as W  # noqa: E402

T0 = 1_800_000_000.0
BOOT = "boot-a"


def fresh(tmp=None):
    path = os.path.join(tmp or tempfile.mkdtemp(prefix="wan-watch-"), "wan-link.json")
    return W.WanWatch(state_file=path), path


def t_debounce():
    w, _ = fresh()
    ok = dict(wan="wan0", has_route=True, operstate="up", carrier_down=10, boot_id=BOOT)
    check(w.step(T0, **ok) == {}, "healthy: nothing")
    # single 3 s blip: one check sees the link down (route kept by IgnoreCarrierLoss)
    check(w.step(T0 + 30, **dict(ok, operstate="down", carrier_down=11)) == {}, "blip: one failed check -> nothing")
    check(w.step(T0 + 60, **dict(ok, carrier_down=11)) == {} and w.fail == {}, "blip over -> streak cleared")
    # blip without the drop-in: route gone ~5-8 s, one check
    check(w.step(T0 + 90, **dict(ok, has_route=False, operstate=None)) == {}, "route gone for one check -> nothing")
    check(w.step(T0 + 120, **ok) == {}, "route back -> nothing")
    # long outage, no route
    out1 = w.step(T0 + 150, **dict(ok, has_route=False, operstate=None))
    out2 = w.step(T0 + 180, **dict(ok, has_route=False, operstate=None))
    check(out1 == {} and list(out2) == ["wan:route"] and out2["wan:route"][0] == "critical"
          and out2["wan:route"][1] == "WAN has no default route", "outage: incident on the 2nd failed check")
    check(w.step(T0 + 210, **dict(ok, has_route=False, operstate=None)) == out2, "held (same text, no churn)")
    check(w.step(T0 + 240, **ok) == {}, "recovered -> resolved on the first healthy check")
    # 30 s carrier loss with IgnoreCarrierLoss=10s: link down first, then no route
    a = w.step(T0 + 300, **dict(ok, operstate="down"))
    b = w.step(T0 + 330, **dict(ok, has_route=False, operstate=None))
    check(a == {} and list(b) == ["wan:route"], "link down then no route: one streak -> incident (%r)" % b)
    w.step(T0 + 360, **ok)
    a = w.step(T0 + 390, **dict(ok, operstate="lowerlayerdown"))
    b = w.step(T0 + 420, **dict(ok, operstate="lowerlayerdown"))
    check(a == {} and list(b) == ["wan:link"] and "lowerlayerdown" in b["wan:link"][2], "link down twice -> wan:link")
    w.step(T0 + 450, **ok)
    # fail / ok / fail
    w.step(T0 + 480, **dict(ok, has_route=False, operstate=None))
    w.step(T0 + 510, **ok)
    check(w.step(T0 + 540, **dict(ok, has_route=False, operstate=None)) == {}, "fail/ok/fail: never two in a row")
    w.step(T0 + 570, **ok)
    # on-demand checks seconds apart (backup refresh etc.)
    w.step(T0 + 600, **dict(ok, has_route=False, operstate=None))
    check(w.step(T0 + 605, **dict(ok, has_route=False, operstate=None)) == {}, "2nd check 5 s later: < 25 s, nothing")
    check("wan:route" in w.step(T0 + 630, **dict(ok, has_route=False, operstate=None)), "30 s span reached -> incident")
    st = w.status(T0 + 630)
    check(st["failing"]["wan"]["count"] == 3, "status() shows the streak")


def t_unstable():
    tmp = tempfile.mkdtemp(prefix="wan-watch-")
    w, path = fresh(tmp)
    base = dict(wan="wan0", has_route=True, operstate="up", boot_id=BOOT)
    check(w.step(T0, carrier_down=59, **base) == {}, "first reading = baseline, history never counted")
    check(w.state["drops"] == [], "no drops from the counter's history")
    t = T0
    for i in range(4):
        t += 300
        out = w.step(t, carrier_down=60 + i, **base)
    check(out == {} and len(w.state["drops"]) == 4, "4 drops in an hour -> nothing")
    t += 300
    out = w.step(t, carrier_down=64, **base)
    check(list(out) == ["wan:unstable"], "5th drop -> unstable")
    sev, title, detail, extras = out["wan:unstable"]
    check(sev == "warning" and title == "WAN link is unstable: 5 drops in the last hour"
          and "wan0" in detail and "hour without a drop" in detail, "unstable text (%r)" % title)
    check(len(extras["steps"]) == 4 and any("T3/T4" in s for s in extras["steps"])
          and any("cable" in s.lower() for s in extras["steps"]) and any("ISP" in s for s in extras["steps"]),
          "guidance: cable, modem log T3/T4, ISP")
    out = w.step(t + 30, carrier_down=66, **base)
    check(out["wan:unstable"][1] == "WAN link is unstable: 7 drops in the last hour",
          "two drops between checks (burst) both counted")
    last = t + 30
    # drops age out of the hour but the link is not quiet for an hour yet
    out = w.step(last + 3599, carrier_down=66, **base)
    check("wan:unstable" in out, "held until a full quiet hour")
    out = w.step(last + 3600, carrier_down=66, **base)
    check(out == {} and not w.state["unstable"], "a quiet hour -> resolved")
    # persistence: a new instance (API restart) keeps the drops + flag
    w2 = W.WanWatch(state_file=path)
    for i in range(5):
        w2.step(last + 4000 + i * 10, carrier_down=67 + i, **base)
    check(w2.state["unstable"] and len([d for d in w2.state["drops"] if d > last + 3900]) == 5,
          "after a restart: baseline kept, new drops counted")
    w3 = W.WanWatch(state_file=path)
    check("wan:unstable" in w3.step(last + 4100, carrier_down=71, **base), "unstable flag survives a restart")
    data = json.load(open(path))
    check(set(data) >= {"iface", "boot", "count", "drops", "unstable"} and data["count"] == 71, "state file shape")
    check(oct(os.stat(path).st_mode & 0o777) == "0o644", "state file 0644")


def t_resets():
    w, _ = fresh()
    base = dict(has_route=True, operstate="up")
    w.step(T0, wan="wan0", carrier_down=100, boot_id=BOOT, **base)
    w.step(T0 + 30, wan="wan0", carrier_down=3, boot_id="boot-b", **base)
    check(w.state["drops"] == [] and w.state["count"] == 3, "reboot (new boot id): baseline, no drops")
    w.step(T0 + 60, wan="wan0", carrier_down=1, boot_id="boot-b", **base)
    check(w.state["drops"] == [] and w.state["count"] == 1, "counter went down (device re-created): baseline")
    w.step(T0 + 90, wan="wan1", carrier_down=500, boot_id="boot-b", **base)
    check(w.state["drops"] == [] and w.state["iface"] == "wan1", "other WAN device: baseline")
    w.step(T0 + 120, wan="wan1", carrier_down=500 + W.MAX_STEP + 1, boot_id="boot-b", **base)
    check(w.state["drops"] == [], "implausible jump: baseline, not drops")
    w.step(T0 + 150, wan="wan1", carrier_down=None, boot_id="boot-b", **base)
    check(w.state["count"] == 500 + W.MAX_STEP + 1, "unreadable counter: nothing changes")
    w.step(T0 + 180, wan="", carrier_down=None, boot_id="boot-b", has_route=False, operstate=None)
    check(w.state["drops"] == [], "no WAN known: no counting")
    d = tempfile.mkdtemp(prefix="wan-sys-")
    os.makedirs(os.path.join(d, "wan0"))
    with open(os.path.join(d, "wan0", "carrier_down_count"), "w") as f:
        f.write("59\n")
    check(W.read_carrier_down("wan0", d) == 59 and W.read_carrier_down("nope", d) is None, "read_carrier_down")
    w4 = W.WanWatch(state_file=os.path.join(d, "missing-dir", "x.json"))
    w4.step(T0, wan="wan0", has_route=True, operstate="up", carrier_down=1, boot_id=BOOT)
    check(True, "unwritable state file never raises")


def t_api_glue():
    src = open(os.path.join(INC, "api_server.py")).read()
    glue = open(os.path.join(INC, "alerts_glue.py")).read()       # _incident_conditions, since 3.6.0
    check("import wan_watch as _ww" in src and "_wan_watch_conditions(now, wan)" in glue,
          "api_server imports wan_watch and uses it in _incident_conditions")
    spec = importlib.util.spec_from_file_location("api_server_wan_watch", os.path.join(INC, "api_server.py"))
    A = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(A)
    check(A._ww is not None, "api_server loads wan_watch")
    tmp = tempfile.mkdtemp(prefix="wan-glue-")
    A._alg._WAN_WATCH = A._ww.WanWatch(state_file=os.path.join(tmp, "w.json"))
    A._topo = lambda fn, default="": "wan0" if fn == "wan_device" else default
    A._wan.configured_wan = lambda: "wan0"       # the glue reads the configured WAN through wan.py (3.6.0 step 3b)
    A._alg._iface_operstate = lambda name: "up"
    A._ww.read_carrier_down = lambda iface, root="/sys/class/net": 5
    A._ww.read_boot_id = lambda path=None: BOOT
    check(A._alg._wan_watch_conditions(T0, "") == {}, "glue: no route, first check -> nothing")
    out = A._alg._wan_watch_conditions(T0 + 30, "")
    check(list(out) == ["wan:route"], "glue: second check -> wan:route")
    check(A._alg._wan_watch_conditions(T0 + 60, "wan0") == {}, "glue: route back -> clear")
    # 3.4.3: an API restart while the WAN is down keeps the open incident (no resolve + re-open)
    A._alg.INCIDENTS_FILE = os.path.join(tmp, "incidents.json")
    A._alg.ALERT_CONFIG_FILE = os.path.join(tmp, "alerts.json")
    pushed = []
    A._alg._notify_async = lambda inc, transition, force=False, priority=None, gate=None: pushed.append(
        (transition, inc["key"]))

    def run(t, route_dev):
        return A._alg._reconcile_incidents(A._alg._wan_watch_conditions(t, route_dev), A._alg._incident_pending())
    run(T0 + 100, "")
    run(T0 + 130, "")
    first = [i["id"] for i in A._alg._load_incidents() if i["status"] == "active" and i["key"] == "wan:route"]
    check(pushed == [("opened", "wan:route")] and len(first) == 1, "WAN down: opened once (%r)" % pushed)
    A._alg._WAN_WATCH = None                                   # the API restarts
    A._alg._WAN_WATCH = A._ww.WanWatch(state_file=os.path.join(tmp, "w.json"))
    opened, resolved = run(T0 + 400, "")
    check(not opened and not resolved and A._alg._WAN_WATCH.pending == {"wan:route", "wan:link"},
          "first check after the restart, still down: kept, pending (%r)" % sorted(A._alg._WAN_WATCH.pending))
    run(T0 + 430, "")
    now_ids = [i["id"] for i in A._alg._load_incidents() if i["status"] == "active" and i["key"] == "wan:route"]
    check(pushed == [("opened", "wan:route")] and now_ids == first, "still down: the same incident, no push at all")
    A._alg._WAN_WATCH = A._ww.WanWatch(state_file=os.path.join(tmp, "w.json"))
    _o, resolved = run(T0 + 500, "wan0")
    check([r["key"] for r in resolved] == ["wan:route"] and pushed[1:] == [("resolved", "wan:route")],
          "recovered during the restart: exactly one [RESOLVED]")
    check(A._alg._WAN_WATCH.pending == set(), "healthy: nothing pending")


SANDBOX_NP = """# Generated by the TuxWall installer on 2026-12-01 10:00:00.
# LAN = lan0 (192.168.100.1/24), WAN = %s (%s).
network:
  version: 2
"""


def run_fn(np_text, pre_existing=None):
    m = re.search(r"^WAN_CARRIER_DROPIN=.*?\n", open(POSTINST).read(), re.M)
    fn = re.search(r"^wan_carrier_dropin\(\) \{.*?^\}\n", open(POSTINST).read(), re.M | re.S)
    d = tempfile.mkdtemp(prefix="wan-dropin-")
    np = os.path.join(d, "90-tuxwall.yaml")
    if np_text is not None:
        with open(np, "w") as f:
            f.write(np_text)
    net = os.path.join(d, "network")
    if pre_existing:
        os.makedirs(os.path.dirname(os.path.join(net, pre_existing[0])), exist_ok=True)
        with open(os.path.join(net, pre_existing[0]), "w") as f:
            f.write(pre_existing[1])
    script = "set -euo pipefail\n" + (m.group(0) if m else "") + (fn.group(0) if fn else "") + \
        'wan_carrier_dropin "%s" "%s"\n' % (np, net)
    p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
    files = {}
    for root, _dirs, names in os.walk(net):
        for n in names:
            files[os.path.relpath(os.path.join(root, n), net)] = open(os.path.join(root, n)).read()
    return p.returncode, p.stdout + p.stderr, files


def t_dropin():
    rc, out, files = run_fn(SANDBOX_NP % ("wan0", "dhcp"))
    f = files.get("10-netplan-wan0.network.d/50-tuxwall-carrier.conf", "")
    check(rc == 0 and "[Network]\nIgnoreCarrierLoss=10s\n" in f and "rides out" in out,
          "TuxWall DHCP WAN -> drop-in written (%r %r)" % (out, files))
    rc, out, files = run_fn(SANDBOX_NP % ("wan0", "keep"))
    check(rc == 0 and files == {} and "left alone" in out, "WAN mode keep -> left alone")
    rc, out, files = run_fn("network:\n  version: 2\n")
    check(rc == 0 and files == {} and "not configured by TuxWall" in out, "foreign netplan -> left alone")
    rc, out, files = run_fn(None)
    check(rc == 0 and files == {}, "no netplan file -> nothing")
    pre = ("10-netplan-wan0.network.d/50-tuxwall-carrier.conf", "[Network]\nIgnoreCarrierLoss=5s\n")
    rc, out, files = run_fn(SANDBOX_NP % ("wan0", "dhcp"), pre)
    check(rc == 0 and files == {pre[0]: pre[1]} and "kept" in out, "existing drop-in (hand-placed) kept")
    post = open(POSTINST).read()
    check("networkctl reload\n" not in post.split("wan_carrier_dropin() {", 1)[1].split("\n}\n", 1)[0]
          .replace("'sudo networkctl reload'", ""), "postinst never reloads the network itself")
    check('echo "   $(wan_carrier_dropin)"' in post, "postinst calls it")
    inst = open(INSTALLER).read()
    check("write_wan_carrier_dropin" in inst and "IgnoreCarrierLoss=10s" in inst
          and inst.index("    write_netplan\n    write_wan_carrier_dropin") > 0,
          "installer writes the same drop-in right after netplan (before netplan apply)")
    lines_post = re.findall(r'"(# Written by TuxWall[^"]*|# \(cable modem[^"]*|\[Network\]|IgnoreCarrierLoss=10s)"', post)
    fn_inst = re.search(r"^write_wan_carrier_dropin\(\) \{.*?^\}\n", inst, re.M | re.S).group(0)
    lines_inst = re.findall(r'"(# Written by TuxWall[^"]*|# \(cable modem[^"]*|\[Network\]|IgnoreCarrierLoss=10s)"', fn_inst)
    check(lines_post == lines_inst and len(lines_post) == 4, "installer and postinst write identical content")


def t_rs_hook():
    from importlib.machinery import SourceFileLoader
    path = os.path.join(ROOT, "pkg", "usr", "local", "sbin", "tuxwall-wan-rs")
    loader = SourceFileLoader("tuxwall_wan_rs", path)
    spec = importlib.util.spec_from_loader("tuxwall_wan_rs", loader)
    R = importlib.util.module_from_spec(spec)
    loader.exec_module(R)
    check(R.solicitation()[:2] == bytes([133, 0]) and len(R.solicitation()) == 8, "RS: ICMPv6 type 133, 8 bytes")
    check(R.ALL_ROUTERS == "ff02::2", "RS goes to all-routers")
    check(R.DROPIN == "/etc/systemd/network/10-netplan-%s.network.d/50-tuxwall-carrier.conf",
          "RS gated on the same drop-in path the installer/postinst write")
    sent = []
    R.send_rs = lambda iface, count=3, gap=1.0: sent.append(iface)
    saved = (os.path.exists, os.path.isdir, R.time.sleep)
    try:
        _rs_cases(R, sent)
    finally:
        os.path.exists, os.path.isdir, R.time.sleep = saved
    hook = open(os.path.join(ROOT, "pkg", "usr", "lib", "networkd-dispatcher", "routable.d",
                             "50-tuxwall-wan-rs")).read()
    check("50-tuxwall-carrier.conf" in hook and "&" in hook and "tuxwall-wan-rs" in hook,
          "dispatcher hook: gated on the drop-in, runs the helper in the background")
    check(os.access(path, os.X_OK) and os.access(os.path.join(ROOT, "pkg", "usr", "lib", "networkd-dispatcher",
                                                               "routable.d", "50-tuxwall-wan-rs"), os.X_OK),
          "helper and hook executable in the tree")


def _rs_cases(R, sent):
    R.os.path.exists = lambda p: False
    check(R.main(["wan0"]) == 0 and sent == [], "no drop-in for the interface -> nothing sent")
    R.os.path.exists = lambda p: True
    R.os.path.isdir = lambda p: True
    R.has_v6_default = lambda iface: True
    check(R.main(["wan0"]) == 0 and sent == [], "IPv6 default route present -> nothing sent")
    state = {"n": 0}

    def back(iface):
        state["n"] += 1
        return state["n"] > 2
    R.has_v6_default = back
    R.time.sleep = lambda s: None
    check(R.main(["wan0"]) == 0 and sent and set(sent) == {"wan0"}, "route missing -> solicitation(s) on that WAN only")
    import contextlib
    import io
    with contextlib.redirect_stderr(io.StringIO()):
        check(R.main(["../x"]) == 2 and R.main([]) == 2, "bad arguments refused")


for t in (t_debounce, t_unstable, t_resets, t_api_glue, t_dropin, t_rs_hook):
    try:
        t()
    except Exception as exc:
        import traceback
        traceback.print_exc()
        check(False, "%s raised %r" % (t.__name__, exc))

print("wan_watch_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
