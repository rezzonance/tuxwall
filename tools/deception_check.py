#!/usr/bin/env python3
"""Deception layer checks (www/includes/api_server.py), all sandboxed:

  python3 tools/deception_check.py          pure tests + a loopback load test through tuxwall-trap (CI)

Every file path the code touches is remapped into a temp dir, subprocess.run
is replaced by a fake (cscli/ufw/ss/systemctl/ip are recorded or answered
from fixtures, anything else fails the test), the collector transport
(_report_http_post) is a stub and urllib.request.urlopen raises - nothing
here bans, opens a firewall rule or sends a report. Global addresses used
below only ever reach the stubs.

Covers: BoundedTTLMap; tarpit slot accounting (per-IP / total caps, release)
and the >= threshold with a once-per-source flag (also for connections dropped
over capacity); since 3.6.3 the events of the trap service (tuxwall-trap)
through the real trap_ctl checks: accept errors counted and logged once a
minute, LAN closes, a catch thread that cannot start, the catch rate cap;
the LAN guard
(LAN/VLAN/WG + the delegated global IPv6 prefix, loopback, ULA); the
never-ban guard on every ban/report path (honeypot catch, canary webhook,
the cscli helper, _spawn_report) incl. own/recent WAN, Cloudflare/protected,
collector-published ranges and infrastructure IPs; a spared source judged
afresh after an allowlist add/remove (through the API), a never-ban change,
an unban or the recheck age while real catches stay deduplicated (honeypot
and canary, campaign 3 C3-1); cscli return codes; the
retired SNMP/UDP evidence; reporting "enabled" (absent = on; off holds the
queue, on resumes it) and the persistent queue (no key on disk, 0600 atomic
writes, retry/backoff on network/429/5xx, refusal on 4xx, survives a
restart); the community settings view/update (strict input, audit, cached
key status, no-op re-saves), a delivery clearing a transient last error, and
the 24 h deception-ban count; report categories with port/service (multi-word
Redis commands); the canary firewall plan (IPv4 only, grace before closing,
leftovers removed), the canary WAN IPv4 picked exactly like
opencanary-render-conf on multi-address fixtures (documentation ranges
treated as public inside the test) and the cached tail read of opencanary.log.
The load test runs the real apply_honeypot on 127.0.0.2 (never the WAN): it
hands the listener to the real tuxwall-trap (started as this user on a socket
in the temp dir, stopped by its pid) and shows one client can no longer exceed
the per-IP cap, the rest are dropped and counted, and the dashboard process
holds no trap socket (tools/trap_service_check.py covers the service itself).
"""
import importlib.util
import json
import os
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT_DIR, "www", "includes", "api_server.py")
sys.dont_write_bytecode = True

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


spec = importlib.util.spec_from_file_location("api_server_deception", TARGET)
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)

TMP = tempfile.mkdtemp(prefix="deception-check-")
A._com.REPORTING_CONF_FILE = os.path.join(TMP, "etc", "reporting.json")
A.REPORT_QUEUE_FILE = os.path.join(TMP, "lib", "report-queue.json")
A.REPORT_PAUSE_FILE = os.path.join(TMP, "lib", "report-queue.pause")
A.RECENT_WAN_FILE = os.path.join(TMP, "lib", "recent-wan-ips.json")
A.HONEY_CONF_FILE = os.path.join(TMP, "lib", "honeypot.json")
A._dec.CANARY_CONF = os.path.join(TMP, "opencanaryd", "opencanary.conf")
A._dec.CANARY_LOG = os.path.join(TMP, "opencanary", "opencanary.log")
A._com.COMMUNITY_AUTO_STATE = os.path.join(TMP, "etc", "community-auto.json")
A._com.COMMUNITY_AUDIT_LOG = os.path.join(TMP, "log", "community-settings-audit.log")
A.COMMUNITY_AUTO_ADDED = os.path.join(TMP, "lib", "community-auto-added.json")
for d in ("etc", "lib", "opencanaryd", "opencanary"):
    os.makedirs(os.path.join(TMP, d), exist_ok=True)
for name in ("REPORT_QUEUE_FILE", "REPORT_PAUSE_FILE", "RECENT_WAN_FILE", "HONEY_CONF_FILE", "COMMUNITY_AUTO_ADDED"):
    assert getattr(A, name).startswith(TMP), name
for name in ("CANARY_CONF", "CANARY_LOG"):         # deception.py (3.6.0 split)
    assert getattr(A._dec, name).startswith(TMP), name
for name in ("REPORTING_CONF_FILE", "COMMUNITY_AUTO_STATE", "COMMUNITY_AUDIT_LOG"):     # community.py
    assert getattr(A._com, name).startswith(TMP), name

# ── fixtures: the router (documentation / private ranges) ───────────────────
WAN4 = "198.51.100.1"            # stands in for the WAN IPv4
WAN6 = "2001:470:ffff:9::2"      # WAN IPv6 (global, so the guard must name it)
DELEGATED = "2001:470:ffff:1::"  # delegated global /64 on the LAN
ATTACKER = "45.95.147.10"        # global sources: only ever reach the stubs
ATTACKER2 = "185.220.101.77"
ATTACKER6 = "2a0e:97c0:3e3::77"
CF = "104.16.0.1"                # Cloudflare edge (protected)
NTP = "162.159.200.1"            # stands in for an NTP server (never-ban set)
IP_ADDR = """1: lo    inet 127.0.0.1/8 scope host lo
1: lo    inet6 ::1/128 scope host
2: wan0    inet %s/24 brd 198.51.100.255 scope global wan0
2: wan0    inet6 %s/128 scope global
3: lan0    inet 192.168.1.1/24 brd 192.168.1.255 scope global lan0
3: lan0    inet6 %s1/64 scope global
3: lan0    inet6 fd00:1::1/64 scope global
3: lan0    inet6 fe80::1/64 scope link
4: lan0.10    inet 192.168.10.1/24 scope global lan0.10
5: opt0    inet 192.168.2.1/24 scope global opt0
6: wg0    inet 10.0.0.1/24 scope global wg0
6: wg0    inet6 fd00:2::1/64 scope global
""" % (WAN4, WAN6, DELEGATED)


class Proc:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class FakeRun:
    """subprocess.run replacement: records everything, answers fixtures."""

    def __init__(self):
        self.calls = []
        self.cscli_rc = 0
        self.ss = ""
        self.active = "active"
        self.ip4 = "[]"            # `ip -j -4 addr show <wan>` answer
        self.allow = {}            # allowlist name -> [values] (cscli allowlists ...)
        self.cscli_delay = 0.0     # seconds per `cscli decisions list -s <scenario>` (a slow, busy cscli)
        self.canary_rows = {}      # scenario -> [(decision id, ip)]
        self.canary_fail = set()   # scenarios whose query fails

    def __call__(self, cmd, *a, **kw):
        cmd = list(cmd)
        self.calls.append(cmd)
        exe = os.path.basename(cmd[0])
        if exe == "cscli" and cmd[1:2] == ["allowlists"]:
            if cmd[2] == "list":
                return Proc(0, json.dumps([
                    {"name": n, "items": [{"value": v, "expiration": "0001-01-01T00:00:00Z"} for v in vals]}
                    for n, vals in self.allow.items()]))
            if cmd[2] == "add":
                self.allow.setdefault(cmd[3], []).append(cmd[4])
            elif cmd[2] == "remove":
                self.allow[cmd[3]] = [v for v in self.allow.get(cmd[3], []) if v != cmd[4]]
            return Proc(0, "", "")
        if exe == "cscli" and cmd[1:3] == ["decisions", "list"] and "-s" in cmd:
            scen = cmd[cmd.index("-s") + 1]
            time.sleep(self.cscli_delay)
            if scen in self.canary_fail:
                return Proc(1, "", "level=fatal msg=\"boom\"")
            rows = ["id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id"]
            rows += ["%d,crowdsec,Ip:%s,%s,ban,,,1,8759h,false,%d" % (i, ip, scen, i) for i, ip in self.canary_rows.get(scen, [])]
            return Proc(0, "\n".join(rows) + "\n")
        if exe == "cscli":
            return Proc(self.cscli_rc, "" if not self.cscli_rc else "",
                        "" if not self.cscli_rc else "level=fatal msg=\"boom\"")
        if cmd[:4] == ["ip", "-j", "-4", "addr"]:
            return Proc(0, self.ip4)
        if cmd[:3] == ["ip", "-o", "addr"]:
            return Proc(0, IP_ADDR)
        if cmd[:2] == ["ss", "-Htlnp"]:
            return Proc(0, self.ss)
        if cmd[:2] == ["systemctl", "is-active"]:
            return Proc(0 if self.active == "active" else 3, self.active + "\n")
        if cmd[:2] == ["systemctl", "restart"] and getattr(self, "allow_restart", False):
            return Proc(0, "")          # recorded in calls only (the address-change test)
        if exe == "ufw":
            return Proc(0, "Rule updated\n")
        if cmd[:2] == ["ip", "-j"]:
            return Proc(0, "[]")
        if exe == "getent":
            return Proc(2, "")
        raise AssertionError("unexpected command in test: %s" % cmd)

    def cscli(self):
        return [c for c in self.calls if os.path.basename(c[0]) == "cscli"]

    def ufw(self):
        return [c for c in self.calls if os.path.basename(c[0]) == "ufw"]


RUN = FakeRun()
A.subprocess.run = RUN
A._dec._canary_libs_installed = lambda: False      # never the host's /opt/opencanary (tools/canary_libs_check.py)
# CrowdSec allowlists: none here (tools/allowlist_check.py covers them); a
# never-stale empty cache keeps cscli out of the guard paths counted below.
A._crowd._ALLOWLIST_CACHE.update(ts=time.time() + 10 ** 9, nets=(), ok=True)


def _no_network(*a, **kw):
    raise AssertionError("network access attempted in a test")


A.urllib.request.urlopen = _no_network
SENT = []
TRANSPORT = {"mode": "ok"}


def fake_post(url, body, headers, timeout):
    data = json.loads(body.decode())
    SENT.append({"url": url, "body": data, "headers": headers})
    m = TRANSPORT["mode"]
    if m == "ok":
        return 200, {"ok": True, "accepted": True}
    if m == "network":
        raise OSError("connection refused")
    if m == "503":
        return 503, {"ok": False, "error": "busy"}
    if m == "429":
        return 429, {"ok": False, "error": "Rate limit exceeded"}
    if m == "400":
        return 400, {"ok": False, "error": "Refusing protected infrastructure IP"}
    if m == "rotate":
        # the old key is revoked and the key file changes mid-pass
        if data.get("key") == ROTATE["old"]:
            write_reporting({"url": "https://collector.invalid/report", "key": ROTATE["new"]})
            return 403, {"ok": False, "error": "Reporter key revoked"}
        return 200, {"ok": True, "accepted": True}
    if m == "register":
        if data.get("action") == "status":
            return 200, {"ok": True, "found": True, "status": "pending", "approved": False,
                         "created": 1.0, "trusted_after": None}
        return 200, {"ok": True, "status": "pending", "approved": False, "created": 1.0,
                     "trusted_after": None}
    raise AssertionError(m)


ROTATE = {"old": "old-key-" + "a" * 24, "new": "new-key-" + "b" * 24}


A._com._report_http_post = fake_post
A._dec._honey_wan_ip = lambda: WAN4
A._dec._honey_wan6 = lambda: WAN6
A._dec._honey_wan_iface = lambda: "wan0"
A._lan_subnets = lambda: [A.ipaddress.ip_network(n) for n in
                          ("192.168.1.0/24", "192.168.10.0/24", "192.168.2.0/24", "10.0.0.0/24",
                           "127.0.0.0/8")]
A._com._community_never_ban_ips = lambda: {NTP, "192.168.1.1", WAN4}
A._ids.suricata_evidence_for_ip = lambda ip: ("", "")
A._ids.suricata_alerts_for_ip = lambda ip: []
A._ids.ufw_evidence_for_ip = lambda ip: None
A._ids.ufw_evidence_phrase = lambda ev: ""
A._sec.get_security_monitor = lambda: type("M", (), {"by_ip": {}})()
A._crowd._invalidate_crowdsec_decisions_cache = lambda soft=False: None
# interfaces.json is read from the real path by the LAN guard; harmless (read
# only) but keep the fixture authoritative
A._dec._HONEY_LAN.update(ts=0.0, nets=None)
_real_open = open


def write_reporting(data):
    with open(A._com.REPORTING_CONF_FILE, "w") as f:
        json.dump(data, f)


def reset_queue():
    A._com.REPORT_Q.update(loaded=False, items=[], stats={})
    for p in (A.REPORT_QUEUE_FILE,):
        if os.path.exists(p):
            os.unlink(p)
    SENT.clear()


def reset_honey():
    with A._dec.HONEY_APPLY_LOCK:
        A._dec.HONEY_STATE["active"].clear()
        A._dec.HONEY_STATE["per_ip"].clear()
        A._dec.HONEY_STATE["hits"].clear()
        for k in A._dec.HONEY_STATE["stats"]:
            A._dec.HONEY_STATE["stats"][k] = 0
        A._dec.HONEY_STATE["log"] = []


# the queue worker must not run on its own during the tests: process by hand
A._com._report_worker_ensure = lambda: None


# ── tests ────────────────────────────────────────────────────────────────────

def t_ttl_map():
    m = A._dec.BoundedTTLMap(3, 10)
    for i, k in enumerate("abcd"):
        m.set(k, i, now=100 + i)
    check(len(m) == 3 and m.get("a", now=104) is None and m.get("d", now=104) == 3, "LRU cap")
    check(m.get("b", now=111) is None and m.get("d", now=112) == 3, "TTL from the last write")
    m.set("d", 9, now=120)
    check(m.get("d", now=129) == 9 and m.get("d", now=131) is None, "rewrite refreshes the TTL")
    check(len(m.items(now=200)) == 0, "items() expires")
    big = A._dec.BoundedTTLMap(1000, 3600)
    for i in range(50000):
        big.set("10.%d.%d.%d" % (i >> 16, (i >> 8) & 255, i & 255), i, now=1000)
    check(len(big) == 1000 and big.evicted == 49000, "never grows with the internet")
    check(isinstance(A._dec.CANARY_RECENT, A._dec.BoundedTTLMap)
          and isinstance(A._dec.HONEY_STATE["hits"], A._dec.BoundedTTLMap), "canary + honeypot maps bounded")


def t_slots():
    reset_honey()
    sids = [A._dec._honey_admit(ATTACKER, 23) for _ in range(A._dec.HONEY_MAX_PER_IP + 5)]
    ok = [s for s in sids if s is not None]
    check(len(ok) == A._dec.HONEY_MAX_PER_IP, "per-IP cap fires (%d)" % len(ok))
    check(A._dec.HONEY_STATE["per_ip"][ATTACKER] == A._dec.HONEY_MAX_PER_IP, "per-IP counter")
    ok2 = [A._dec._honey_admit(ATTACKER, p) for p in (445, 3389, 5555)]
    check(ok2 == [None, None, None], "per-IP cap spans every port (was keyed (ip, port))")
    check(A._dec.HONEY_STATE["stats"]["dropped"] == 8, "drops counted")
    A._dec._honey_release(ok[0])
    check(A._dec._honey_admit(ATTACKER, 445) is not None, "released slot is reusable")
    reset_honey()
    n = 0
    for i in range(A._dec.HONEY_MAX_TOTAL + 20):
        if A._dec._honey_admit("45.95.%d.%d" % (i // 200, i % 200), 23) is not None:
            n += 1
    check(n == A._dec.HONEY_MAX_TOTAL and len(A._dec.HONEY_STATE["active"]) == A._dec.HONEY_MAX_TOTAL,
          "total cap holds")
    for sid in list(A._dec.HONEY_STATE["active"]):
        A._dec._honey_release(sid)
    check(not A._dec.HONEY_STATE["active"] and not A._dec.HONEY_STATE["per_ip"], "all released")
    check(A._dec._honey_release(999999) is None, "double release is harmless")


def t_threshold():
    reset_honey()
    acts = [A._dec._honey_count_hit(ATTACKER, 3)[1] for _ in range(6)]
    check(acts == [False, False, True, False, False, False], "threshold 3: acts once at 3")
    acts = [A._dec._honey_count_hit(ATTACKER2, 1)[1] for _ in range(3)]
    check(acts == [True, False, False], "threshold 1: first hit")
    reset_honey()
    for _ in range(4):
        A._dec._honey_count_hit(ATTACKER, 5)
    check(A._dec._honey_count_hit(ATTACKER, 2)[1] is True, "lowered threshold: >= fires (== never would)")
    reset_honey()
    A._dec._honey_count_hit(ATTACKER, 1)
    A._dec._honey_unaction(ATTACKER)
    check(A._dec._honey_count_hit(ATTACKER, 1)[1] is True, "failed catch start retried")
    check(A._dec.HONEY_STATE["stats"]["unique"] == 1 and A._dec.HONEY_STATE["stats"]["total"] == 2,
          "stats total/unique")


class FakeSock:
    """Stands in for the control socket of a Channel fed by hand."""

    def close(self):
        pass

    def shutdown(self, how):
        pass


def fake_channel(ports=(23,), total=None, per_ip=None):
    """A trap_ctl.Channel past its handshake (no daemon): lines go through the real checks."""
    ch = A._dec._trapctl.Channel(FakeSock())
    ch.lids = ["v4:%d" % p for p in ports]
    ch.open_lids = set(ch.lids)
    ch.ports = set(ports)
    ch.limits = {"total": total or A._dec.HONEY_MAX_TOTAL, "per_ip": per_ip or A._dec.HONEY_MAX_PER_IP,
                 "hold": A._dec.HONEY_MAX_HOLD, "tick": A._dec.HONEY_TICK, "rate": 200}
    ch.ready = True
    return ch


def feed(ch, *events):
    """Each event dict as the trap service sends it: validated, then handled."""
    for e in events:
        line = json.dumps(e).encode()
        A._dec._honey_trap_event(ch, ch.parse(line))


def t_listener():
    """3.6.3: the trap service accepts; the dashboard counts what it reports (was: the
    dashboard's own accept loop - same policy, same counters)."""
    reset_honey()
    A._dec._HONEY_CONF_CACHE.update(ts=time.time() + 3600,
                               conf={"enabled": True, "ports": [23], "auto_ban": True,
                                     "ban_threshold": 2, "max_hold": 10})
    catches = []
    real_catch = A._dec._honey_catch
    A._dec._honey_catch = lambda ip, port, auto: catches.append((ip, port, auto))
    A._dec._HONEY_CATCH_RATE.update(win=0, n=0, logged=0)
    now = time.time()
    try:
        ch = fake_channel()
        feed(ch, {"ev": "aerr", "port": 23, "err": "EMFILE"},
             {"ev": "open", "id": 1, "src": ATTACKER, "port": 23, "t": now},
             {"ev": "aerr", "port": 23, "err": "ENFILE"},
             {"ev": "open", "id": 2, "src": ATTACKER, "port": 23, "t": now},
             {"ev": "lan", "port": 23},
             {"ev": "open", "id": 3, "src": ATTACKER, "port": 23, "t": now},
             {"ev": "aerr", "port": 23, "err": "ECONNABORTED"},
             {"ev": "open", "id": 4, "src": ATTACKER2, "port": 23, "t": now})
        time.sleep(0.2)                      # catch threads
        check(A._dec.HONEY_STATE["stats"]["accept_errors"] == 3, "accept errors counted")
        check(sum("accept() failed" in l for l in A._dec.HONEY_STATE["log"]) == 1,
              "accept errors logged once a minute per port")
        check(A._dec.HONEY_STATE["stats"]["lan_guard"] == 1, "LAN close reported by the service: counted")
        check(len(A._dec.HONEY_STATE["active"]) == 4 and len(ch.slots) == 4, "four sources trapped")
        check(catches == [(ATTACKER, 23, True)], "threshold 2 -> exactly one catch")
        # an "open" for a source the dashboard sees as LAN / own: never a hit
        feed(ch, {"ev": "open", "id": 5, "src": "192.168.1.50", "port": 23, "t": now})
        check(A._dec.HONEY_STATE["stats"]["lan_guard"] == 2 and A._dec.HONEY_STATE["hits"].get("192.168.1.50") is None,
              "a LAN source the service held anyway is never counted or caught")
        feed(ch, {"ev": "close", "id": 1, "dur": 3.0, "sent": 1})
        check(len(A._dec.HONEY_STATE["active"]) == 4 and A._dec.HONEY_STATE["traps"][-1]["sent"] == 1,
              "close releases the slot and records the trap")
        A._dec._honey_trap_forget(ch)
        check(not A._dec.HONEY_STATE["active"] and not A._dec.HONEY_STATE["per_ip"], "connection end releases every slot")
        # catch thread start failure: the source is retried on its next connection
        real_thread = A.threading.Thread

        class Boom(real_thread):
            def start(self):
                raise RuntimeError("can't start new thread")
        reset_honey()
        A._dec._HONEY_CONF_CACHE["conf"]["ban_threshold"] = 1
        A.threading.Thread = Boom
        try:
            ch = fake_channel()
            feed(ch, {"ev": "open", "id": 1, "src": ATTACKER, "port": 23, "t": now})
        finally:
            A.threading.Thread = real_thread
        check(A._dec.HONEY_STATE["stats"]["thread_errors"] == 1
              and A._dec.HONEY_STATE["hits"].get(ATTACKER)["actioned"] is False,
              "catch thread-start failure: counted, retried on the next hit")
        A._dec._honey_trap_forget(ch)
        # over capacity still counts toward the threshold (never skipped)
        reset_honey()
        A._dec._HONEY_CONF_CACHE["conf"]["ban_threshold"] = 3
        catches.clear()
        ch = fake_channel()
        feed(ch, *[{"ev": "drop", "src": ATTACKER, "port": 23}] * 3)
        time.sleep(0.2)
        check(A._dec.HONEY_STATE["stats"]["dropped"] == 3, "over a cap: dropped (counted)")
        check(catches == [(ATTACKER, 23, True)], "dropped connections still reach the threshold")
        # catch rate: a flood of new sources (a compromised service?) starts at most
        # HONEY_CATCH_PER_MIN catches a minute; the rest are caught on their next hit
        reset_honey()
        A._dec._HONEY_CONF_CACHE["conf"]["ban_threshold"] = 1
        catches.clear()
        A._dec._HONEY_CATCH_RATE.update(win=0, n=0, logged=0)
        ch = fake_channel()
        n = A._dec.HONEY_CATCH_PER_MIN + 40
        feed(ch, *[{"ev": "drop", "src": "45.95.%d.%d" % (i // 200, i % 200 + 1), "port": 23} for i in range(n)])
        time.sleep(0.3)
        check(len(catches) == A._dec.HONEY_CATCH_PER_MIN, "catch rate capped (%d of %d)" % (len(catches), n))
        i = A._dec.HONEY_CATCH_PER_MIN + 5
        late = "45.95.%d.%d" % (i // 200, i % 200 + 1)
        check(A._dec.HONEY_STATE["hits"].get(late)["actioned"] is False, "a deferred source stays catchable")
    finally:
        A._dec._honey_catch = real_catch
        A._dec._HONEY_CATCH_RATE.update(win=0, n=0, logged=0)
        reset_honey()


def t_lan_guard():
    A._dec._HONEY_LAN.update(ts=0.0, nets=None)
    lan = ["192.168.1.50", "192.168.10.20", "192.168.2.9", "10.0.0.5", "127.0.0.1",
           DELEGATED + "1234", DELEGATED + "abcd:1", "fd00:1::99", "fd00:2::3", "fe80::1", "::1",
           "::ffff:192.168.1.50", "not-an-ip"]
    for ip in lan:
        check(A._dec._honey_is_lan(ip), "LAN guard: %s" % ip)
    for ip in (ATTACKER, ATTACKER6, "2001:470:ffff:2::1", WAN6, WAN4):
        check(not A._dec._honey_is_lan(ip), "not LAN: %s" % ip)
    nets = [str(n) for n in A._dec._honey_lan_nets()]
    check(DELEGATED + "/64" in nets, "delegated global /64 is a LAN network")
    check(not any(n.startswith("198.51.100.") for n in nets) and WAN6 + "/128" not in nets,
          "the WAN is never a LAN network")


def t_guard_paths():
    reset_queue()
    write_reporting({"enabled": True, "url": "https://collector.invalid/report", "key": "k" * 32})
    with A._com.COMMUNITY_BANS_LOCK:
        A._com.COMMUNITY_BANS_CACHE["data"] = {"protected": ["203.0.113.0/24", "93.184.0.0/16"]}
    A._dec._NEVER_BAN.update(ts=0.0, ips=None, refreshing=False)
    blocked = {
        "192.168.1.50": "LAN", DELEGATED + "77": "LAN", "fd00:1::5": "non-global",
        WAN4: "own", WAN6: "own", CF: "protected", "2606:4700::1": "protected",
        "93.184.215.14": "published", NTP: "infrastructure", "198.51.100.77": "non-global",
        "::ffff:" + CF: "protected",
        # 2026-12-08 (F3/F4): public v6 DNS and multicast
        "2001:4860:4860::8888": "protected (Google DNS v6)", "2620:fe::fe": "protected (Quad9 v6)",
        "2620:119:35::35": "protected (OpenDNS v6)", "8.8.8.8": "protected (Google DNS)",
        "224.0.0.1": "multicast", "ff0e::1": "multicast",
    }
    with open(A.RECENT_WAN_FILE, "w") as f:
        json.dump(["71.1.2.3"], f)
    blocked["71.1.2.3"] = "recent WAN"
    for ip, what in blocked.items():
        check(A._dec._deception_guard(ip) is not None, "guard refuses %s (%s)" % (ip, what))
    check(A._dec._deception_guard(ATTACKER) is None and A._dec._deception_guard(ATTACKER6) is None,
          "guard passes real attackers")
    RUN.calls.clear()
    reset_honey()
    for ip in blocked:
        ok, err = A._dec._deception_cscli_ban(ip, "8760h", "test")
        check(not ok and "never-ban" in err, "cscli helper refuses %s" % ip)
        A._dec._honey_catch(ip, 23, True)
        r = A._dec._spawn_report(ip, "x", "honeypot", "scan")
        check(isinstance(r, dict) and not r.get("ok"), "_spawn_report refuses %s" % ip)
    check(not RUN.cscli(), "no cscli call for any protected/own/LAN source")
    check(not A._com.REPORT_Q["items"], "nothing queued for them")
    check(A._dec.HONEY_STATE["stats"]["guarded"] == len(blocked), "honeypot guard counted")
    # canary webhook path
    A._dec.CANARY_RECENT.clear()
    for ip in [x for x in blocked if ":" not in x or x.startswith("2")]:
        res = A._dec.handle_canary_hit(canary_body(ip, 4002, 22))
        check(res.get("ok") and not res.get("banned"), "canary refuses %s (%s)" % (ip, res.get("message")))
    check(not RUN.cscli() and not A._com.REPORT_Q["items"], "canary: no ban, no report for them")
    # and the real attacker passes every path (stubs only)
    A._dec.CANARY_RECENT.clear()
    res = A._dec.handle_canary_hit(canary_body(ATTACKER, 4002, 22))
    check(res.get("banned") is True and len(RUN.cscli()) == 1, "canary bans a real attacker (stub)")
    check(RUN.cscli()[0][RUN.cscli()[0].index("--reason") + 1] == "canary/ssh-login-attempt",
          "canary decision reason")
    q = A._com.REPORT_Q["items"]
    check(len(q) == 1 and q[0]["payload"]["category"] == "ssh"
          and "SSH 22/tcp" in q[0]["payload"]["reason"], "canary report: ssh + port/service")
    res = A._dec.handle_canary_hit(canary_body(ATTACKER, 4002, 22))
    check(res.get("message") == "recently handled" and len(RUN.cscli()) == 1, "canary dedupe")
    # cscli failure: reported, but not counted as banned
    RUN.cscli_rc = 1
    A._dec.CANARY_RECENT.clear()
    res = A._dec.handle_canary_hit(canary_body(ATTACKER2, 9001, 1433))
    check(res.get("banned") is False and "rc=1" in (res.get("ban_error") or ""), "cscli rc checked")
    check(A._com.REPORT_Q["items"][-1]["payload"]["category"] == "bruteforce", "mssql login -> bruteforce")
    reset_honey()
    A._dec._honey_ban(ATTACKER2)
    check(A._dec.HONEY_STATE["stats"]["ban_failed"] == 1 and A._dec.HONEY_STATE["stats"]["banned"] == 0,
          "honeypot ban failure not counted as banned")
    RUN.cscli_rc = 0
    # SNMP / UDP evidence: never banned or reported
    before = len(RUN.cscli())
    A._dec.CANARY_RECENT.clear()
    res = A._dec.handle_canary_hit(canary_body("45.95.147.99", 13001, 161))
    check(res.get("ignored") and len(RUN.cscli()) == before, "UDP (SNMP) evidence never banned")
    check(not any(i["payload"]["ip"] == "45.95.147.99" for i in A._com.REPORT_Q["items"]),
          "UDP evidence never reported")
    # honeypot catch for a real attacker: ban (stub) + report with the service
    reset_queue()
    A._dec._honey_catch(ATTACKER6, 3389, True)
    q = A._com.REPORT_Q["items"]
    check(len(q) == 1 and q[0]["payload"]["category"] == "rdp"
          and q[0]["payload"]["reason"].startswith("honeypot: RDP probe on 3389/tcp"),
          "honeypot report: rdp + port/service")
    check(A._dec.HONEY_STATE["stats"]["banned"] == 1 and A._dec.HONEY_STATE["stats"]["reported"] == 1,
          "honeypot catch: banned + reported")
    A._dec._honey_catch(ATTACKER, 23, False)
    check(len(RUN.cscli()) == before + 1, "auto_ban off: no local ban")
    check(A._com.REPORT_Q["items"][-1]["payload"]["category"] == "scan"
          and "telnet probe on 23/tcp" in A._com.REPORT_Q["items"][-1]["payload"]["reason"],
          "auto_ban off: still reported (telnet -> scan)")
    # 2026-12-08 (F3): community-auto never bans public DNS/NTP (v4 or v6)
    # from the remote feed, even at medium+, while the admin's own banlist
    # keeps its narrower PROTECTED_NETS meaning
    check(A._ip_in_protected("2620:fe::fe", community=True) and A._ip_in_protected("8.8.4.4", community=True)
          and not A._ip_in_protected("8.8.4.4"), "public DNS: protected for community intel only")
    banned = []
    saved = (A._com.build_community_bans, A._crowd.build_crowdsec, A._crowd.ban_crowdsec_ip, A._com._community_never_ban_ips)
    try:
        A._com.build_community_bans = lambda: {"ok": True, "protected": [], "bans": [
            {"ip": ip, "severity": "medium"} for ip in ("2001:4860:4860::8888", "2620:fe::fe", "9.9.9.9",
                                                         "2620:119:53::53", ATTACKER)]}
        A._crowd.build_crowdsec = lambda: {"ok": True, "decisions": []}
        A._crowd.ban_crowdsec_ip = lambda ip, dur, soft_invalidate=False, owner=None: banned.append(ip) or {"ok": True}
        A._com._community_never_ban_ips = lambda: set()
        A._com.CommunityAutoWorker()._pass()
    finally:
        (A._com.build_community_bans, A._crowd.build_crowdsec, A._crowd.ban_crowdsec_ip, A._com._community_never_ban_ips) = saved
    check(banned == [ATTACKER], "community-auto skips public DNS v4/v6 feed entries (%s)" % banned)
    with A._com.COMMUNITY_BANS_LOCK:
        A._com.COMMUNITY_BANS_CACHE["data"] = None


def canary_body(ip, logtype, port, logdata=None):
    fields = [{"title": "src_host", "value": ip}, {"title": "logtype", "value": logtype},
              {"title": "dst_port", "value": port},
              {"title": "logdata", "value": json.dumps(logdata or {"USERNAME": "root"})}]
    return {"attachments": [{"fields": fields}]}


def hp_hit(ip, port=445, auto_ban=True, now=None):
    """One honeypot connection as the accept loop handles it (catch inline)."""
    _, act = A._dec._honey_count_hit(ip, 1, now)
    if act:
        A._dec._honey_catch(ip, port, auto_ban)
    return act


def bans_of(ip):
    return len([c for c in RUN.cscli() if c[1:3] == ["decisions", "add"] and ip in c])


def queued(ip):
    return len([i for i in A._com.REPORT_Q["items"] if i["payload"]["ip"] == ip])


def t_guard_recheck():
    """C3-1: a spared source is judged afresh after the allowlist / never-ban
    set changes and after an unban; real catches stay deduplicated."""
    reset_queue()
    reset_honey()
    write_reporting({"enabled": True, "url": "https://collector.invalid/report", "key": "k" * 32})
    A._dec._NEVER_BAN.update(ts=0.0, ips=None, refreshing=False)
    A._dec.CANARY_RECENT.clear()
    RUN.calls.clear()
    RUN.allow = {"lab": []}
    real = (A._csfw, A._crowd._allowlist_lockout_live, A._com._community_never_ban_ips)
    A._csfw = None
    A._crowd._allowlist_lockout_live = lambda net, client_ip: []
    with A._crowd._ALLOWLIST_CACHE_LOCK:
        A._crowd._ALLOWLIST_CACHE.update(ts=time.time(), nets=(), refreshing=False, ok=True)
    X, Y, Z, W = "45.95.147.20", "45.95.147.21", "45.95.147.22", "45.95.147.23"
    admin = {"username": "boss", "role": "admin"}

    def allow(ip, add=True):
        st, res = (A._crowd.allowlist_add if add else A._crowd.allowlist_remove)({"list": "lab", "value": ip}, admin)
        return st == 200 and res.get("ok")

    try:
        # honeypot: allowlisted -> spared; removed -> caught on the next hit
        check(allow(X), "allowlist add (API)")
        g0 = A._dec.HONEY_STATE["stats"]["guarded"]
        check(hp_hit(X) and bans_of(X) == 0 and not queued(X), "honeypot: allowlisted source spared")
        check("allowlist lab" in A._dec.HONEY_STATE["log"][-1], "honeypot: guard reason logged")
        check(not hp_hit(X) and not hp_hit(X) and A._dec.HONEY_STATE["stats"]["guarded"] == g0 + 1,
              "honeypot: spared source not re-judged on every hit (guard memo)")
        gen = A._dec._deception_guard_gen()
        check(allow(X, add=False) and A._dec._deception_guard_gen() > gen,
              "allowlist remove (API) bumps the guard generation")
        check(hp_hit(X) and bans_of(X) == 1 and queued(X) == 1,
              "honeypot: caught (ban + report) on the first hit after the removal")
        check(not any(hp_hit(X) for _ in range(5)) and bans_of(X) == 1,
              "honeypot: a real catch stays deduplicated (no re-ban per hit)")
        # admin unban -> the next hit counts again
        check(A._crowd.unban_crowdsec_ip(X)["ok"], "unban")
        check(hp_hit(X) and bans_of(X) == 2, "honeypot: unban -> next hit caught again")
        # caught, then allowlisted (ban lifted), then removed again -> caught again
        check(allow(X) and hp_hit(X) and bans_of(X) == 2, "allowlist add after a catch: spared")
        check(allow(X, add=False) and hp_hit(X) and bans_of(X) == 3,
              "honeypot: removed again -> caught again")

        # canary: same sequence
        check(allow(Y), "allowlist add Y")
        r = A._dec.handle_canary_hit(canary_body(Y, 17001, 6379, {"CMD": "INFO"}))
        check(r.get("guard") == "CrowdSec allowlist lab" and not r.get("banned") and bans_of(Y) == 0,
              "canary: allowlisted source spared")
        r = A._dec.handle_canary_hit(canary_body(Y, 17001, 6379, {"CMD": "INFO"}))
        check(r.get("guard") == "CrowdSec allowlist lab" and bans_of(Y) == 0,
              "canary: still spared (memo answers with the reason)")
        check(allow(Y, add=False), "allowlist remove Y")
        r = A._dec.handle_canary_hit(canary_body(Y, 17001, 6379, {"CMD": "CONFIG SET"}))
        check(r.get("banned") is True and bans_of(Y) == 1 and queued(Y) == 1,
              "canary: caught on the first hit after the removal (not 'recently handled')")
        check(A._com.REPORT_Q["items"][-1]["payload"]["category"] == "malware",
              "canary: CONFIG SET reported as malware (C3-2)")
        r = A._dec.handle_canary_hit(canary_body(Y, 17001, 6379))
        check(r.get("message") == "recently handled" and bans_of(Y) == 1, "canary: catch deduplicated")
        check(A._crowd.unban_crowdsec_ip(Y)["ok"], "unban Y")
        r = A._dec.handle_canary_hit(canary_body(Y, 4002, 22))
        check(r.get("banned") is True and bans_of(Y) == 2, "canary: unban -> next hit caught again")

        # the never-ban set changes (e.g. an old NTP/DNS address goes away)
        A._com._community_never_ban_ips = lambda: {NTP, "192.168.1.1", WAN4, Z}
        A._dec._NEVER_BAN.update(ts=0.0, ips=None, refreshing=False)
        check(hp_hit(Z) and bans_of(Z) == 0, "honeypot: never-ban source spared")
        r = A._dec.handle_canary_hit(canary_body(Z, 4002, 22))
        check(r.get("guard") and bans_of(Z) == 0, "canary: never-ban source spared")
        A._com._community_never_ban_ips = lambda: {NTP, "192.168.1.1", WAN4}
        gen = A._dec._deception_guard_gen()
        A._dec._never_ban_refresh()
        check(A._dec._deception_guard_gen() > gen, "never-ban change bumps the guard generation")
        check(hp_hit(Z) and bans_of(Z) == 1, "honeypot: caught once it left the never-ban set")
        r = A._dec.handle_canary_hit(canary_body(Z, 4002, 22))
        check(r.get("banned") is True and bans_of(Z) == 2, "canary: caught once it left the never-ban set")
        gen = A._dec._deception_guard_gen()
        A._dec._never_ban_refresh()
        check(A._dec._deception_guard_gen() == gen, "unchanged never-ban set: no bump")

        # memo expiry without a generation change (LAN/WAN/protected inputs)
        A._com._community_never_ban_ips = lambda: {NTP, "192.168.1.1", WAN4, W}
        A._dec._NEVER_BAN.update(ts=0.0, ips=None, refreshing=False)
        check(hp_hit(W) and bans_of(W) == 0, "spared W")
        check(not hp_hit(W, now=time.time() + 5), "memo fresh within the recheck window")
        A._com._community_never_ban_ips = lambda: {NTP, "192.168.1.1", WAN4}
        gen = A._dec._deception_guard_gen()
        # swapped in without a refresh: no bump, only the memo's age expires it
        A._dec._NEVER_BAN.update(ts=time.time(), ips=frozenset({NTP, "192.168.1.1", WAN4}))
        check(not hp_hit(W, now=time.time() + 10) and A._dec._deception_guard_gen() == gen,
              "same generation, fresh memo: still spared")
        check(hp_hit(W, now=time.time() + A._dec.DECEPTION_GUARD_RECHECK + 1) and bans_of(W) == 1,
              "stale memo re-judged after DECEPTION_GUARD_RECHECK")
        check(A._dec._deception_forget("bogus") == 0 and A._dec._deception_forget("45.95.147.0/24") >= 1,
              "_deception_forget: invalid ignored, network form works")
    finally:
        A._csfw, A._crowd._allowlist_lockout_live, A._com._community_never_ban_ips = real
        A._dec._NEVER_BAN.update(ts=0.0, ips=None, refreshing=False)
        with A._crowd._ALLOWLIST_CACHE_LOCK:
            A._crowd._ALLOWLIST_CACHE.update(ts=time.time() + 10 ** 9, nets=(), refreshing=False, ok=True)
        RUN.allow = {}
        A._dec.CANARY_RECENT.clear()
        reset_honey()
        reset_queue()


def t_categories():
    dc = A._dec.deception_category
    check(dc("honeypot", 3389) == "rdp" and dc("honeypot", 22) == "ssh", "honeypot rdp/ssh")
    check(dc("honeypot", 23) == "scan" and dc("honeypot", 445) == "scan"
          and dc("honeypot", 5555) == "scan", "honeypot telnet/smb/adb -> scan")
    check(dc("honeypot", 8080) == "web" and dc("honeypot", 25) == "spam", "honeypot web/mail")
    check(dc("canary", 22, 4000) == "ssh" and dc("canary", 22, 4002) == "ssh", "canary ssh")
    check(dc("canary", 1433, 9001) == "bruteforce" and dc("canary", 5900, 12001) == "bruteforce",
          "canary mssql/vnc logins")
    check(dc("canary", 6379, 17001, {"CMD": "CONFIG"}) == "malware"
          and dc("canary", 6379, 17001, {"CMD": "INFO"}) == "scan", "canary redis")
    # C3-2: OpenCanary logs multi-word commands ("CONFIG GET"); the verb decides
    for cmd in ("CONFIG GET", "CONFIG SET", "config set dir", " SLAVEOF 192.0.2.9 6379",
                "replicaof no one", "MODULE LOAD /tmp/x.so", "Eval", "FLUSHALL", "SCRIPT LOAD"):
        check(dc("canary", 6379, 17001, {"CMD": cmd}) == "malware", "redis %r -> malware" % cmd)
    for cmd in ("INFO server", "PING", "", "   ", "CONFIGX GET", "GET config", None, 7):
        check(dc("canary", 6379, 17001, {"CMD": cmd}) == "scan", "redis %r -> scan" % (cmd,))
    check(dc("canary", 6379, 17001, None) == "scan", "redis without logdata -> scan")
    check(all(dc("honeypot", p) in A._com.REPORT_CATEGORIES for p in range(1, 70000, 97)),
          "always a collector category")
    check(A._dec.deception_service(445) == "SMB" and A._dec.deception_service(4444) == "port 4444",
          "service names")
    # a specific category survives the UFW refinement; a generic one is refined
    reset_queue()
    write_reporting({"enabled": True, "key": "k" * 32})
    A._ids.ufw_evidence_for_ip = lambda ip: {"packets": 7}
    A._ids.ufw_evidence_phrase = lambda ev: "port scan of 12 ports"
    try:
        A._dec._spawn_report(ATTACKER, "honeypot: RDP probe on 3389/tcp", "honeypot", "rdp")
        A._dec._spawn_report(ATTACKER2, "canary: redis command (Redis 6379/tcp)", "canary", "other")
    finally:
        A._ids.ufw_evidence_for_ip = lambda ip: None
        A._ids.ufw_evidence_phrase = lambda ev: ""
    cats = {i["payload"]["ip"]: i["payload"] for i in A._com.REPORT_Q["items"]}
    check(cats[ATTACKER]["category"] == "rdp" and cats[ATTACKER2]["category"] == "scan",
          "specific kept, generic refined")
    check(cats[ATTACKER]["hits"] == 7 and len(cats[ATTACKER]["reason"]) <= 96, "evidence attached")


def t_reporting():
    reset_queue()
    os.path.exists(A._com.REPORTING_CONF_FILE) and os.unlink(A._com.REPORTING_CONF_FILE)
    check(A._com.load_reporting_conf()["enabled"] is True, "no file: reporting on (historical default)")
    write_reporting({"url": "https://collector.invalid/report", "key": "s3cr3tkey" * 4})
    check(A._com.load_reporting_conf()["enabled"] is True, "enabled absent: on")
    write_reporting({"enabled": False, "url": "https://collector.invalid/report", "key": "s3cr3tkey" * 4})
    r = A._com.report_ban_to_org(ATTACKER, 3, "honeypot: x", "honeypot", "scan")
    check(not r["ok"] and "off" in r["reason"] and not A._com.REPORT_Q["items"], "switched off: nothing queued")
    r = A._dec._spawn_report(ATTACKER, "x", "honeypot", "scan")
    check(not A._com.REPORT_Q["items"], "switched off: _spawn_report queues nothing")
    # turning it off HOLDS what was queued (not sent, not discarded) ...
    write_reporting({"enabled": True, "url": "https://collector.invalid/report", "key": "s3cr3tkey" * 4})
    TRANSPORT["mode"] = "ok"
    A._com.report_ban_to_org(ATTACKER, 1, "a", "canary", "ssh")
    st = A._com.set_reporting_enabled(False)
    check(st["enabled"] is False and st["queue_length"] == 1 and st["dropped_total"] == 0
          and st["held"] is True, "set_reporting_enabled(False) holds the queue")
    out = A._com._report_q_process()
    check(out["held"] and out["sent"] == 0 and out["left"] == 1 and not SENT,
          "switched off: queued reports are not sent")
    check(not A._com.report_ban_to_org(ATTACKER2, 1, "b", "honeypot", "scan")["ok"]
          and len(A._com.REPORT_Q["items"]) == 1, "switched off: new catches stay local")
    mode = stat.S_IMODE(os.stat(A._com.REPORTING_CONF_FILE).st_mode)
    check(mode == 0o600, "reporting.json written 0600 (%o)" % mode)
    check(not [f for f in os.listdir(os.path.dirname(A._com.REPORTING_CONF_FILE)) if f.startswith(".")],
          "atomic write leaves no temp file")
    # ... and switching back on resumes it
    st = A._com.set_reporting_enabled(True)
    check(st["enabled"] and st["queue_length"] == 1 and not st["held"], "switched on: queue kept")
    out = A._com._report_q_process()
    check(out["sent"] == 1 and not A._com.REPORT_Q["items"] and SENT[-1]["body"]["ip"] == ATTACKER,
          "switched on: the held report is delivered")
    check(A._com.load_reporting_conf()["key"] == "s3cr3tkey" * 4, "key preserved across settings writes")
    # held reports still age out (stale evidence is never sent late)
    reset_queue()
    A._com.report_ban_to_org(ATTACKER, 1, "a", "canary", "ssh")
    A._com.set_reporting_enabled(False)
    A._com.REPORT_Q["items"][0]["created"] = time.time() - A._com.REPORT_QUEUE_MAX_AGE - 5
    out = A._com._report_q_process()
    check(out["discarded"] == 1 and not A._com.REPORT_Q["items"]
          and A._com.reporting_status()["dropped_total"] == 1, "held reports expire after the max age")
    A._com.set_reporting_enabled(True)
    reset_queue()
    # queue: send ok
    reset_queue()
    TRANSPORT["mode"] = "ok"
    A._com.report_ban_to_org(ATTACKER, 2, "honeypot: telnet probe on 23/tcp", "honeypot", "scan",
                        [{"sig": "ET SCAN x", "count": 3, "sid": 1}])
    A._com.report_ban_to_org(ATTACKER, 9, "honeypot: telnet probe on 23/tcp", "honeypot", "scan")
    check(len(A._com.REPORT_Q["items"]) == 1 and A._com.REPORT_Q["items"][0]["payload"]["hits"] == 9,
          "same ip+source merged")
    raw = _real_open(A.REPORT_QUEUE_FILE).read()
    check("s3cr3tkey" not in raw, "the key is never written to the queue file")
    check(stat.S_IMODE(os.stat(A.REPORT_QUEUE_FILE).st_mode) == 0o600, "queue file 0600")
    out = A._com._report_q_process()
    check(out["sent"] == 1 and not A._com.REPORT_Q["items"], "sent + removed")
    b = SENT[-1]["body"]
    check(b["key"] == "s3cr3tkey" * 4 and b["ip"] == ATTACKER and b["category"] == "scan"
          and b["suricata"][0]["sid"] == 1, "payload + key at send time")
    check(SENT[-1]["headers"]["X-Tuxwall-Version"] == A.TUXWALL_VERSION
          and SENT[-1]["url"] == "https://collector.invalid/report", "headers + URL")
    st = A._com.reporting_status()
    check(st["sent_24h"] == 1 and st["last_report"] and st["queue_length"] == 0
          and st["key_present"] and "key" not in st, "status after a send (no key)")
    # transient failures retry with backoff, persist across a restart
    reset_queue()
    TRANSPORT["mode"] = "network"
    A._com.report_ban_to_org(ATTACKER2, 1, "canary: ssh login attempt (SSH 22/tcp)", "canary", "ssh")
    t0 = time.time()
    out = A._com._report_q_process(now=t0)
    it = A._com.REPORT_Q["items"][0]
    check(out["retry"] == 1 and it["attempts"] == 1 and it["next_try"] >= t0 + A._com.REPORT_RETRY_BASE,
          "network error -> retry later")
    check(A._com._report_q_process(now=t0 + 1)["sent"] == 0 and len(SENT) == 1, "not before next_try")
    A._com.REPORT_Q.update(loaded=False, items=[], stats={})   # "restart"
    check(A._com.reporting_status()["queue_length"] == 1, "queue survives a restart")
    TRANSPORT["mode"] = "503"
    A._com._report_q_process(now=t0 + 4000)
    TRANSPORT["mode"] = "429"
    A._com._report_q_process(now=t0 + 9000)
    it = A._com.REPORT_Q["items"][0]
    check(it["attempts"] == 3, "503 / 429 retried")
    check(A._com._report_backoff(1) >= 30 and A._com._report_backoff(20) <= A._com.REPORT_RETRY_MAX * 1.25,
          "backoff doubles, capped")
    check("will retry" in (A._com.reporting_status()["last_error"] or ""), "outage shown as last error")
    TRANSPORT["mode"] = "ok"
    out = A._com._report_q_process(now=t0 + 20000)
    check(out["sent"] == 1 and not A._com.REPORT_Q["items"], "delivered after the outage")
    st = A._com.reporting_status()
    check(st["last_error"] is None and st["last_error_at"] is None,
          "C3-5: the delivery clears the transient 'will retry' error")
    # refusals are final
    reset_queue()
    TRANSPORT["mode"] = "400"
    A._com.report_ban_to_org(ATTACKER, 1, "x", "canary", "ssh")
    out = A._com._report_q_process()
    check(out["refused"] == 1 and not A._com.REPORT_Q["items"]
          and "not retried" in A._com.reporting_status()["last_error"], "4xx refusal dropped")
    TRANSPORT["mode"] = "ok"
    A._com.report_ban_to_org(ATTACKER2, 1, "x", "canary", "ssh")
    A._com._report_q_process()
    check("not retried" in (A._com.reporting_status()["last_error"] or ""),
          "a later delivery does not hide a refusal (that report was lost)")
    # caps + age
    reset_queue()
    old_max = A._com.REPORT_QUEUE_MAX
    A._com.REPORT_QUEUE_MAX = 5
    try:
        for i in range(8):
            A._com.report_ban_to_org("45.95.148.%d" % i, 1, "x", "honeypot", "scan")
        check(len(A._com.REPORT_Q["items"]) == 5 and A._com.REPORT_Q["items"][0]["payload"]["ip"] == "45.95.148.3",
              "queue capped (oldest dropped)")
        A._com.REPORT_Q["items"][0]["created"] = time.time() - A._com.REPORT_QUEUE_MAX_AGE - 5
        A._com.report_ban_to_org("45.95.149.1", 1, "x", "honeypot", "scan")
        check(all(i["payload"]["ip"] != "45.95.148.3" for i in A._com.REPORT_Q["items"]), "stale evidence dropped")
    finally:
        A._com.REPORT_QUEUE_MAX = old_max
    check(A._com.report_ban_to_org("10.1.2.3", 1, "x", "honeypot")["ok"] is False, "non-global never queued")
    # maintenance pause (key rotation): nothing sent, nothing lost
    reset_queue()
    write_reporting({"url": "https://collector.invalid/report", "key": ROTATE["old"]})
    TRANSPORT["mode"] = "rotate"
    A._com.report_ban_to_org(ATTACKER, 1, "x", "canary", "ssh")
    A._com.report_ban_to_org(ATTACKER2, 1, "x", "honeypot", "scan")
    open(A.REPORT_PAUSE_FILE, "w").close()
    out = A._com._report_q_process()
    check(out["paused"] and out["sent"] == 0 and not SENT and out["left"] == 2,
          "paused: nothing sent, queue kept")
    check(A._com.reporting_status()["paused"] is True, "status shows the pause")
    old_t = time.time() - A._com.REPORT_PAUSE_MAX_AGE - 5
    os.utime(A.REPORT_PAUSE_FILE, (old_t, old_t))
    check(not A._com._report_q_paused(), "a forgotten pause file expires")
    os.unlink(A.REPORT_PAUSE_FILE)
    # key rotated mid-pass: the old key's 403 is retried with the new key
    out = A._com._report_q_process()
    check(out["refused"] == 0 and out["retry"] >= 1, "403 after a key change -> retry, not drop")
    for it in A._com.REPORT_Q["items"]:
        it["next_try"] = 0
    out = A._com._report_q_process()
    check(not A._com.REPORT_Q["items"] and SENT[-1]["body"]["key"] == ROTATE["new"],
          "every queued report delivered with the new key")
    check(A._com.reporting_status()["refused_total"] == 0, "nothing lost during the rotation")
    # registration / status: POST with the key in the body, never in a URL
    SENT.clear()
    TRANSPORT["mode"] = "register"
    st = A._com.community_reporting_status()
    r = A._com.community_reporting_register()
    check(st["registered"] and st["status"] == "pending" and st["approved"] is False
          and r["ok"] and r["status"] == "pending", "status + register parse the collector reply")
    check(len(SENT) == 2 and all(x["url"] == "https://collector.invalid/register"
                                 and "?" not in x["url"] for x in SENT)
          and SENT[0]["body"] == {"key": ROTATE["new"], "action": "status"}
          and SENT[1]["body"]["key"] == ROTATE["new"],
          "register/status POST the key in the body (no query string)")
    TRANSPORT["mode"] = "ok"
    reset_queue()


def t_community_settings():
    reset_queue()
    write_reporting({"enabled": True, "url": "https://collector.invalid/report", "key": ROTATE["new"]})
    with open(A._com.COMMUNITY_AUTO_STATE, "w") as f:
        json.dump({"enabled": False, "last_sync": 0, "added_total": 7}, f)
    A._com.COMMUNITY_REG.update(data=None, fp=None, ts=0.0, ok=False, running=False, error=None)
    SENT.clear()
    TRANSPORT["mode"] = "register"
    v = A._com.community_settings_view()
    r, a = v["reporting"], v["auto_ban"]
    check(v["ok"] and r["enabled"] is True and a["enabled"] is False and a["added_total"] == 7,
          "settings view: both switches")
    check(set(r["queue"]) >= {"pending", "sent", "failed"} and ROTATE["new"] not in json.dumps(v),
          "settings view: queue counters, never the key")
    check(r["status"] == "unknown" and r["status_checking"] is True, "first view: lookup started in the background")
    for _ in range(100):
        if not A._com.COMMUNITY_REG["running"]:
            break
        time.sleep(0.02)
    r = A._com.community_settings_view()["reporting"]
    check(r["registered"] and r["status"] == "pending" and r["approved"] is False
          and r["status_checked_at"], "cached status: pending (from the collector reply)")
    n = len(SENT)
    A._com.community_settings_view()
    check(len(SENT) == n, "cached: no second lookup within the TTL")
    check(all(x["body"] == {"key": ROTATE["new"], "action": "status"} for x in SENT),
          "status lookups only (nothing registered or reported)")
    # key rotation drops the cached status
    write_reporting({"enabled": True, "url": "https://collector.invalid/report", "key": ROTATE["old"]})
    r = A._com.community_settings_view()["reporting"]
    check(r["status"] == "unknown", "rotated key: old status forgotten")
    for _ in range(100):
        if not A._com.COMMUNITY_REG["running"]:
            break
        time.sleep(0.02)
    # no key: no lookup at all
    write_reporting({"enabled": True, "url": "https://collector.invalid/report"})
    n = len(SENT)
    r = A._com.community_settings_view()["reporting"]
    check(r["key_present"] is False and r["status"] == "unknown" and len(SENT) == n,
          "no key yet: nothing looked up")
    write_reporting({"enabled": True, "url": "https://collector.invalid/report", "key": ROTATE["new"]})
    TRANSPORT["mode"] = "ok"
    # updates: strict input, audited with the user, unchanged values not rewritten
    who = {"username": "tester", "role": "admin"}
    for bad in ({}, {"reporting_enabled": "false"}, {"auto_ban": 1}, {"enabled": True}, None):
        try:
            A._com.community_settings_update(bad, who, "192.0.2.9")
            check(False, "bad input refused: %r" % (bad,))
        except ValueError:
            check(True, "bad input refused")
    before = os.stat(A._com.COMMUNITY_AUTO_STATE).st_mtime_ns
    out = A._com.community_settings_update({"auto_ban": False}, who, "192.0.2.9")
    check(out["ok"] and out["changed"] == [] and os.stat(A._com.COMMUNITY_AUTO_STATE).st_mtime_ns == before,
          "re-saving the current auto-ban value is a no-op")
    A._com.report_ban_to_org(ATTACKER, 1, "a", "canary", "ssh")
    out = A._com.community_settings_update({"reporting_enabled": False}, who, "192.0.2.9")
    check(out["changed"] == ["reporting_enabled"] and out["reporting"]["enabled"] is False
          and out["reporting"]["queue"]["pending"] == 1 and out["reporting"]["queue"]["held"],
          "reporting off via settings: queue held")
    out = A._com.community_settings_update({"reporting_enabled": True, "auto_ban": True}, who, "192.0.2.9")
    check(out["reporting"]["enabled"] and out["auto_ban"]["enabled"]
          and sorted(out["changed"]) == ["auto_ban", "reporting_enabled"]
          and out["reporting"]["queue"]["pending"] == 1, "both switched on; queue resumes")
    check(A._com._load_community_auto()["enabled"] is True and A._com._load_community_auto()["added_total"] == 7,
          "auto-ban state kept its counters")
    lines = [json.loads(x) for x in _real_open(A._com.COMMUNITY_AUDIT_LOG).read().splitlines()]
    check(len(lines) == 3 and all(x["user"] == "tester" and x["client"] == "192.0.2.9" for x in lines)
          and lines[1]["changes"]["reporting_enabled"] == {"from": True, "to": False},
          "every settings request audited with the dashboard user")
    check(stat.S_IMODE(os.stat(A._com.COMMUNITY_AUDIT_LOG).st_mode) & 0o007 == 0, "audit log not world-readable")
    check(any("/api/community/settings".startswith(p) for p in A.ADMIN_GET_PREFIXES),
          "GET /api/community/settings is admin-only")
    # deception bans in the last 24 h (cscli raw output)
    raw = ("id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id\n"
           "1,cscli,Ip:45.95.147.10,honeypot/tuxwall,ban,,,1,8759h,false,1\n"
           "2,cscli,Ip:185.220.101.77,canary/ssh-connection,ban,,\"AS1, Inc\",1,8759h,false,2\n"
           "3,cscli,Ip:185.220.101.78,custom/local-ban,ban,,,1,89d,false,3\n"
           "4,cscli,Ip:185.220.101.79,canary/vnc-connection,captcha,,,1,4h,false,4\n")
    check(A._dec._deception_bans_count(raw) == (1, 1), "bans 24 h: honeypot + canary bans counted")
    A._dec._DECEPTION_BANS.update(ts=0.0, data=None)
    d = A._dec.deception_bans_24h()
    call = [c for c in RUN.calls if c[:3] == [A._crowd.CROWDSEC_BIN, "decisions", "list"]
            or (os.path.basename(c[0]) == "cscli" and "--since" in c)][-1]
    check(d["ok"] and "--since" in call and call[call.index("--since") + 1] == "24h"
          and "add" not in call, "bans 24 h: one read-only cscli list --since 24h")
    reset_queue()
    with open(A._com.COMMUNITY_AUTO_STATE, "w") as f:
        json.dump({"enabled": False}, f)


def t_community_pages():
    rows = [{"ip": "45.95.150.%d" % i, "severity": "medium"} for i in range(12)]
    calls = []
    state = {"gen": "g1", "flip": False}

    def fake_page(offset):
        calls.append(offset)
        gen = state["gen"]
        if state["flip"] and offset > 0:
            gen, state["flip"] = "g2", False
        page = rows[offset:offset + 5]
        nxt = offset + len(page)
        return {"ok": True, "generated": gen, "bans": list(page),
                "next_offset": nxt if nxt < len(rows) else None}

    real = A._com._fetch_community_bans_page
    A._com._fetch_community_bans_page = fake_page
    try:
        first, bans = A._com._fetch_community_bans_pages()
        check([b["ip"] for b in bans] == [r["ip"] for r in rows] and calls == [0, 5, 10],
              "community list paged with next_offset (3 pages, all rows once)")
        calls.clear()
        state["flip"] = True
        first, bans = A._com._fetch_community_bans_pages()
        check(len(bans) == 12 and calls == [0, 5, 0, 5, 10],
              "snapshot change mid-paging -> start over once")
        old = {"ok": True, "generated": "x", "bans": rows[:3]}   # pre-paging collector
        A._com._fetch_community_bans_page = lambda off: dict(old)
        first, bans = A._com._fetch_community_bans_pages()
        check(len(bans) == 3, "old collector without next_offset: one page")
    finally:
        A._com._fetch_community_bans_page = real

    # 2026-12-08 (audit F2): the pull asks for severity=medium; a cut list
    # is recorded and surfaced in the community settings view
    seen_urls = []

    class Resp:
        def __init__(self, body):
            self.body = body

        def read(self, n=-1):
            return self.body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    real_open = A.urllib.request.urlopen

    def fake_open(req, timeout=None):
        seen_urls.append(req.full_url)
        return Resp(json.dumps({"ok": True, "generated": "g", "bans": rows[:2], "next_offset": None,
                                "truncated": True, "list_cap": 2}).encode())
    A.urllib.request.urlopen = fake_open
    try:
        payload = A._com._fetch_community_bans_page(0)
    finally:
        A.urllib.request.urlopen = real_open
    check(seen_urls and "severity=medium" in seen_urls[0] and payload.get("truncated") is True,
          "community pull requests severity=medium (%s)" % (seen_urls[:1],))
    saved = (A._com.build_community_bans, A._crowd.build_crowdsec, A._crowd.ban_crowdsec_ip, A._com._community_never_ban_ips)
    with open(A._com.COMMUNITY_AUTO_STATE, "w") as f:
        json.dump({"enabled": True}, f)
    try:
        A._com.build_community_bans = lambda: {"ok": True, "bans": rows[:2], "truncated": True, "protected": []}
        A._crowd.build_crowdsec = lambda: {"ok": True, "decisions": []}
        A._crowd.ban_crowdsec_ip = lambda ip, dur, soft_invalidate=False, owner=None: {"ok": True}
        A._com._community_never_ban_ips = lambda: set()
        A._com.CommunityAutoWorker()._pass()
        st = A._com._load_community_auto()
        view = A._com.community_settings_view()["auto_ban"]
        check(st["list_truncated"] is True and st["list_size"] == 2 and view["list_truncated"] is True
              and view["list_size"] == 2, "auto pass records a cut list; settings view shows it")
        A._com.build_community_bans = lambda: {"ok": True, "bans": rows[:2], "truncated": False, "protected": []}
        A._com.CommunityAutoWorker()._pass()
        check(A._com.community_settings_view()["auto_ban"]["list_truncated"] is False, "complete list: no warning")
    finally:
        (A._com.build_community_bans, A._crowd.build_crowdsec, A._crowd.ban_crowdsec_ip, A._com._community_never_ban_ips) = saved
        with open(A._com.COMMUNITY_AUTO_STATE, "w") as f:
            json.dump({"enabled": False}, f)


class doc_global:
    """Treat the documentation ranges as public IPv4 inside the block, so
    the "global WAN IPv4" rule can be exercised with documentation fixtures
    (both api_server and opencanary-render-conf use the ipaddress module)."""
    DOC = [A.ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

    def __enter__(self):
        cls = A.ipaddress.IPv4Address
        self.g, self.p = cls.is_global, cls.is_private
        doc = self.DOC
        g, p = self.g, self.p
        cls.is_global = property(lambda s: any(s in n for n in doc) or g.fget(s))
        cls.is_private = property(lambda s: not any(s in n for n in doc) and p.fget(s))
        return self

    def __exit__(self, *exc):
        A.ipaddress.IPv4Address.is_global = self.g
        A.ipaddress.IPv4Address.is_private = self.p


def ip4_json(*addrs, ifname="wan0"):
    return json.dumps([{"ifindex": 2, "ifname": ifname, "addr_info": [
        {"family": "inet6" if ":" in a else "inet", "local": a, "prefixlen": 24, "scope": "global"}
        for a in addrs]}])


def load_render_conf():
    from importlib.machinery import SourceFileLoader
    path = os.path.join(ROOT_DIR, "pkg", "usr", "local", "sbin", "opencanary-render-conf")
    loader = SourceFileLoader("opencanary_render_conf", path)
    spec_r = importlib.util.spec_from_loader("opencanary_render_conf", loader)
    mod = importlib.util.module_from_spec(spec_r)
    loader.exec_module(mod)
    mod.WAN_IFACE = "wan0"
    return mod


def t_canary_renderer_shipped():
    """Gap 1 (3.6.0): the renderer is a package file - one copy in the repo, the one
    deploy-opencanary.sh installs; opencanary.service runs the installed path. 3.7.x:
    the deployment itself ships in the package (pkg/usr/local/share/tuxwall/scripts/
    opencanary/, was scripts/opencanary/) and finds the renderer at the same relative
    path in a checkout and on a router."""
    pkg = os.path.join(ROOT_DIR, "pkg", "usr", "local", "sbin", "opencanary-render-conf")
    check(os.access(pkg, os.X_OK), "renderer in pkg/usr/local/sbin, executable")
    oc = os.path.join(ROOT_DIR, "pkg", "usr", "local", "share", "tuxwall", "scripts", "opencanary")
    check(not os.path.exists(os.path.join(oc, "opencanary-render-conf")), "no second copy next to the deploy script")
    check(not os.path.exists(os.path.join(ROOT_DIR, "scripts", "opencanary")), "no second copy in scripts/opencanary")
    dep = open(os.path.join(oc, "deploy-opencanary.sh")).read()
    check('RENDER_SRC="$HERE/../../../../sbin/opencanary-render-conf"' in dep
          and os.path.samefile(os.path.join(oc, "../../../../sbin/opencanary-render-conf"), pkg)
          and 'install -o root -g root -m 0755 "$RENDER_SRC" /usr/local/sbin/opencanary-render-conf' in dep,
          "deploy-opencanary.sh installs the package file")
    unit = open(os.path.join(oc, "opencanary.service")).read()
    check("ExecStartPre=+/usr/local/sbin/opencanary-render-conf" in unit, "opencanary.service renders at every start")


def t_canary_wan():
    """C3-4: the firewall watchdog and opencanary-render-conf pick the same
    WAN IPv4 (several IPv4s on the WAN: static block + DHCP, an alias)."""
    R = load_render_conf()
    fixtures = [
        ("192.168.1.43", "203.0.113.43", "198.51.100.9"),     # private primary + aliases
        ("198.51.100.9", "203.0.113.43"),                      # two public
        ("203.0.113.43", "198.51.100.9", "192.0.2.77"),
        ("100.64.3.4", "10.0.0.2"),                            # CGNAT / private only
        ("2001:db8::5", "203.0.113.43"),                       # v6 entries ignored
        (),
    ]
    with doc_global():
        for fx in fixtures:
            RUN.ip4 = ip4_json(*fx)
            mine, theirs = A._dec._canary_wan_ip("wan0"), R.wan_ip()
            want = next((a for a in fx if ":" not in a and not a.startswith(("192.168.", "10.", "100.64."))), None)
            check(mine == theirs == want, "same WAN IPv4 as render-conf for %s (%r / %r)" % (fx, mine, theirs))
        for bad in ("", "not json", "{}", "[1, 2]", '[{"addr_info": [{"local": 5}]}]'):
            RUN.ip4 = bad
            check(A._dec._canary_wan_ip("wan0") is None, "malformed ip output -> None (%r)" % bad)
        check(A._dec._canary_wan_ip_pick(ip4_json("192.168.1.43", "203.0.113.43")) == "203.0.113.43",
              "pure picker")
    # reconcile with several IPv4s: the default-route source differs from the
    # canary's address; rules stay, no restart
    CAN, SRC = "203.0.113.43", "198.51.100.9"
    ss = ("LISTEN 0 50 %s:6379 0.0.0.0:* users:((\"twistd\",pid=9,fd=5))\n"
          "LISTEN 0 50 %s:22 0.0.0.0:* users:((\"twistd\",pid=9,fd=6))\n" % (CAN, CAN))
    with open(A._dec.CANARY_CONF, "w") as f:
        json.dump({"device.listen_addr": CAN, "ssh.enabled": True, "ssh.port": 22,
                   "redis.enabled": True, "redis.port": 6379}, f)
    current = {("v4", 22, "tcp"), ("v4", 6379, "tcp")}
    real = (A._dec._canary_fw_rules, A._dec._canary_can_manage, A._fw_guard, A._dec._honey_wan_ip)
    A._dec._canary_fw_rules = lambda wan: set(current)
    A._dec._canary_can_manage = lambda: True
    A._fw_guard = A._fw_guard or object()
    A._dec._honey_wan_ip = lambda: SRC
    RUN.ss, RUN.active = ss, "active"
    A._dec.CANARY_FW_STATE.update(pending=None, restart_at=0.0)
    try:
        with doc_global():
            RUN.ip4 = ip4_json("192.168.1.43", CAN, SRC)
            RUN.calls.clear()
            rs = [A._dec._canary_fw_reconcile() for _ in range(3)]
        check(all(r["ok"] and not r["removed"] and not r["pending"] and not r["added"] for r in rs),
              "multi-address WAN: canary rules kept (%r)" % (rs[-1],))
        check(not RUN.ufw() and not any(c[:2] == ["systemctl", "restart"] for c in RUN.calls),
              "multi-address WAN: no ufw change, no canary restart")
        check(rs[-1]["open_ports"] == [22, 6379], "open ports reported")
    finally:
        A._dec._canary_fw_rules, A._dec._canary_can_manage, A._fw_guard, A._dec._honey_wan_ip = real
        RUN.ip4, RUN.ss = "[]", ""

    # 3.6.0 review: a WAN IPv4 change - the canary still renders/binds the old address, which is
    # gone from the WAN: the watchdog restarts it once (ExecStartPre re-renders the config with the
    # new address), then at most every CANARY_RESTART_MIN_GAP s while it stays wrong
    OLD, NEW = "203.0.113.43", "203.0.113.77"
    with open(A._dec.CANARY_CONF, "w") as f:
        json.dump({"device.listen_addr": OLD, "ssh.enabled": True, "ssh.port": 22}, f)
    real = (A._dec._canary_fw_rules, A._dec._canary_can_manage, A._fw_guard, A._dec._honey_wan_ip, A._dec.time.time)
    A._dec._canary_fw_rules = lambda wan: {("v4", 22, "tcp")}
    A._dec._canary_can_manage = lambda: True
    A._fw_guard = A._fw_guard or object()
    A._dec._honey_wan_ip = lambda: NEW
    clock = [50000.0]
    A._dec.time.time = lambda: clock[0]
    RUN.ss = "LISTEN 0 50 %s:22 0.0.0.0:* users:((\"twistd\",pid=9,fd=6))\n" % OLD
    RUN.active = "active"
    RUN.allow_restart = True
    A._dec.CANARY_FW_STATE.update(pending=None, restart_at=0.0)
    try:
        with doc_global():
            RUN.ip4 = ip4_json(NEW)
            restarts = lambda: [c for c in RUN.calls if c[:2] == ["systemctl", "restart"]]
            RUN.calls.clear()
            r1 = A._dec._canary_fw_reconcile()
            check(r1.get("restarted") and len(restarts()) == 1,
                  "WAN IPv4 change: the canary (bound to the old address) is restarted once to rebind (%r)" % (r1,))
            clock[0] += A._dec.CANARY_RESTART_MIN_GAP - 1
            A._dec._canary_fw_reconcile()
            check(len(restarts()) == 1, "WAN IPv4 change: no second restart within CANARY_RESTART_MIN_GAP")
            clock[0] += 2
            A._dec._canary_fw_reconcile()
            check(len(restarts()) == 2, "still on the old address after CANARY_RESTART_MIN_GAP: restarted again")
            with open(A._dec.CANARY_CONF, "w") as f:          # re-rendered with the new address
                json.dump({"device.listen_addr": NEW, "ssh.enabled": True, "ssh.port": 22}, f)
            clock[0] += A._dec.CANARY_RESTART_MIN_GAP + 1
            A._dec._canary_fw_reconcile()
            check(len(restarts()) == 2, "rendered with the new address: no further restart")
    finally:
        (A._dec._canary_fw_rules, A._dec._canary_can_manage, A._fw_guard, A._dec._honey_wan_ip,
         A._dec.time.time) = real
        RUN.ip4, RUN.ss, RUN.allow_restart = "[]", "", False


def t_canary_fw():
    plan = A._dec._canary_fw_plan
    conf = {(22, "tcp"), (5900, "tcp"), (1433, "tcp"), (6379, "tcp")}
    rules = {("v4", 22, "tcp"), ("v6", 22, "tcp"), ("v4", 161, "udp"), ("v6", 161, "udp"),
             ("v4", 6379, "tcp"), ("v6", 6379, "tcp")}
    add, rem = plan(True, {22, 5900, 1433, 6379}, conf, rules)
    check(add == [("v4", 1433, "tcp"), ("v4", 5900, "tcp")], "plan: open missing IPv4 rules")
    check(sorted(rem) == sorted([("v6", 22, "tcp"), ("v4", 161, "udp"), ("v6", 161, "udp"),
                                 ("v6", 6379, "tcp")]), "plan: IPv6 + SNMP leftovers removed")
    add, rem = plan(False, set(), conf, rules)
    check(not add and len(rem) == len(rules), "plan: canary down -> everything closes")
    add, rem = plan(True, {22}, {(22, "tcp")}, {("v4", 22, "tcp")})
    check(not add and not rem, "plan: steady state")
    add, rem = plan(True, {22, 8080}, {(22, "tcp")}, set())
    check(add == [("v4", 22, "tcp")], "plan: only configured ports, never a real service")
    ss = ("LISTEN 0 50 %s:22 0.0.0.0:* users:((\"twistd\",pid=9,fd=5))\n"
          "LISTEN 0 50 %s:5900 0.0.0.0:* users:((\"twistd\",pid=9,fd=6))\n"
          "LISTEN 0 128 192.168.1.1:22 0.0.0.0:* users:((\"sshd\",pid=3,fd=3))\n"
          "LISTEN 0 128 %s:8443 0.0.0.0:* users:((\"nginx\",pid=4,fd=3))\n" % (WAN4, WAN4, WAN4))
    check(A._dec._canary_bound_tcp(WAN4, ss) == {22, 5900}, "twistd ports on the WAN IPv4 only")
    # reconcile with stubs: grace before closing, opens at once
    with open(A._dec.CANARY_CONF, "w") as f:
        json.dump({"device.listen_addr": WAN4, "ssh.enabled": True, "ssh.port": 22,
                   "vnc.enabled": True, "vnc.port": 5900, "snmp.enabled": False}, f)
    check(A._dec._canary_conf_ports() == {(22, "tcp"), (5900, "tcp")}, "config ports (SNMP off)")
    current = {("v4", 22, "tcp"), ("v6", 22, "tcp")}
    real_rules, real_manage, real_guard = A._dec._canary_fw_rules, A._dec._canary_can_manage, A._fw_guard
    A._dec._canary_fw_rules = lambda wan: set(current)
    A._dec._canary_can_manage = lambda: True
    A._fw_guard = A._fw_guard or object()
    RUN.ss, RUN.active = ss, "active"
    RUN.ip4 = ip4_json(WAN4)
    A._dec.CANARY_FW_STATE.update(pending=None, restart_at=time.time())
    dg = doc_global().__enter__()
    try:
        RUN.calls.clear()
        r1 = A._dec._canary_fw_reconcile()
        u1 = RUN.ufw()
        check(r1["ok"] and r1["added"] == [("v4", 5900, "tcp")] and not r1["removed"]
              and r1["pending"] == [("v6", 22, "tcp")], "pass 1: open 5900, v6 22 pending")
        check(u1 == [["ufw", "allow", "in", "on", "wan0", "to", "0.0.0.0/0", "port", "5900",
                      "proto", "tcp", "comment", "tuxwall-canary"]], "IPv4-only add command")
        current.add(("v4", 5900, "tcp"))
        RUN.calls.clear()
        r2 = A._dec._canary_fw_reconcile()
        check(r2["removed"] == [("v6", 22, "tcp")] and RUN.ufw() == [
            ["ufw", "delete", "allow", "in", "on", "wan0", "to", "::/0", "port", "22", "proto", "tcp"]],
            "pass 2: IPv6 leftover deleted (family-specific spec)")
        current.discard(("v6", 22, "tcp"))
        RUN.active = "inactive"
        RUN.calls.clear()
        r3 = A._dec._canary_fw_reconcile()
        check(not r3["removed"] and len(r3["pending"]) == 2 and not RUN.ufw(),
              "canary down: one grace pass (a restart never flaps the firewall)")
        RUN.active = "active"
        r4 = A._dec._canary_fw_reconcile()
        check(not r4["removed"] and not r4["pending"], "back up within the grace: nothing closed")
        RUN.active = "inactive"
        A._dec._canary_fw_reconcile()
        RUN.calls.clear()
        r5 = A._dec._canary_fw_reconcile()
        check(sorted(r5["removed"]) == [("v4", 22, "tcp"), ("v4", 5900, "tcp")],
              "still down on the next pass: rules closed")
        RUN.calls.clear()
        current.clear()
        RUN.active = "active"
        RUN.ss = ""
        r6 = A._dec._canary_fw_reconcile()
        check(not r6["added"] and not RUN.ufw(), "nothing bound: nothing opened (bind-first)")
        RUN.ss = ss
        r7 = A._dec._canary_fw_reconcile()
        check(sorted(r7["added"]) == [("v4", 22, "tcp"), ("v4", 5900, "tcp")], "reopened when back")
    finally:
        dg.__exit__()
        A._dec._canary_fw_rules, A._dec._canary_can_manage, A._fw_guard = real_rules, real_manage, real_guard
        RUN.active = "active"
        RUN.ip4 = "[]"


def t_canary_log():
    lines = []
    for i in range(5000):
        e = {"src_host": "45.95.%d.%d" % (i // 250, i % 250), "logtype": 4002,
             "local_time_adjusted": time.strftime("%Y-%m-%d %H:%M:%S"),
             "dst_port": 22, "logdata": {"USERNAME": "root", "PASSWORD": "x" * (i % 40)}}
        lines.append(json.dumps(e))
    with open(A._dec.CANARY_LOG, "w") as f:
        f.write("\n".join(lines) + "\n")
    got = A._dec._canary_tail_lines(A._dec.CANARY_LOG, 64 * 1024, 300)
    check(len(got) == 300 and got[-1] == lines[-1] and all(g in lines for g in got),
          "tail: last complete lines only")
    small = A._dec._canary_tail_lines(A._dec.CANARY_LOG, 2000, 300)
    check(small and all(g in lines for g in small), "tail: partial first line dropped")
    A._dec._canary_ban_snapshot = lambda: (3, ATTACKER, time.time())
    A._dec._CANARY_VIEW.update(ts=0.0, data=None)
    v1 = A._dec.build_canary()
    check(v1["ok"] and v1["events_24h"] == 300 and len(v1["events"]) == 25 and v1["bans_active"] == 3,
          "build_canary from the tail")
    base = A._dec._CANARY_VIEW["data"]
    with open(A._dec.CANARY_LOG, "a") as f:
        f.write(json.dumps(dict(json.loads(lines[0]), src_host="45.95.200.1")) + "\n")
    check(A._dec.build_canary()["events"] == v1["events"] and A._dec._CANARY_VIEW["data"] is base, "cached within the TTL")
    A._dec._CANARY_VIEW["ts"] = 0.0
    v2 = A._dec.build_canary()
    check(A._dec._CANARY_VIEW["data"] is not base and v2["sources_24h"] == 300, "refreshed after the TTL (tail of 300)")


def t_canary_fast():
    """3.4.1: the canary card never waits for cscli. The ban count (7
    per-scenario queries, ~6 s sequential on a busy router) is refreshed in
    the background - one refresh at a time, queries concurrent - and the
    card shows the last value (pending until the first one)."""
    import threading
    scen = list(A._dec.CANARY_BAN_SCENARIOS)
    RUN.cscli_delay = 0.4
    RUN.canary_rows = {scen[0]: [(101, "198.51.100.9"), (250, "198.51.100.10")], scen[-1]: [(180, "198.51.100.11")]}
    A._dec.CANARY_BAN_CACHE.update(ts=0.0, count=None, last_ip=None, running=False, failed_at=0.0)
    A._dec._CANARY_VIEW.update(ts=0.0, data=None)
    with open(A._dec.CANARY_CONF, "w") as f:
        json.dump({"ssh.enabled": True, "ssh.port": 22}, f)
    n0 = len([c for c in RUN.cscli() if "decisions" in c])
    t0 = time.time()
    v = A._dec.build_canary()
    dt = time.time() - t0
    check(dt < 0.3 and v["active"] is True and v["bans_pending"] and v["bans_active"] is None,
          "build_canary answers at once (%.3f s), active state from systemctl, count pending" % dt)
    for _ in range(20):
        A._dec.build_canary()
    refreshers = [t for t in threading.enumerate() if t.name == "canary-bans"]
    check(len(refreshers) <= 1, "one background refresh at a time (%d)" % len(refreshers))
    deadline = time.time() + 6
    while A._dec.CANARY_BAN_CACHE["running"] and time.time() < deadline:
        time.sleep(0.02)
    took = time.time() - t0
    check(took < 7 * 0.4 * 0.75, "the %d queries run concurrently (%.2f s)" % (len(scen), took))
    calls = len([c for c in RUN.cscli() if "decisions" in c]) - n0
    check(calls == len(scen), "exactly one query per scenario despite 21 polls (%d)" % calls)
    v = A._dec.build_canary()
    check(v["bans_active"] == 3 and v["last_ban_ip"] == "198.51.100.10" and not v["bans_pending"]
          and v["bans_checked_at"], "the count arrives on the next poll (%r, %r)" % (v["bans_active"], v["last_ban_ip"]))
    # stale: the old value is served at once, one refresh starts
    A._dec.CANARY_BAN_CACHE["ts"] = time.time() - 120
    RUN.canary_rows[scen[1]] = [(300, "198.51.100.12")]
    t0 = time.time()
    v = A._dec.build_canary()
    check(time.time() - t0 < 0.3 and v["bans_active"] == 3, "stale count served without waiting")
    deadline = time.time() + 6
    while A._dec.CANARY_BAN_CACHE["running"] and time.time() < deadline:
        time.sleep(0.02)
    check(A._dec.build_canary()["bans_active"] == 4, "refreshed in the background")
    # a failed query never lowers a good count; no retry storm
    A._dec.CANARY_BAN_CACHE["ts"] = time.time() - 120
    RUN.canary_fail = {scen[0]}
    A._dec.build_canary()
    deadline = time.time() + 6
    while A._dec.CANARY_BAN_CACHE["running"] and time.time() < deadline:
        time.sleep(0.02)
    check(A._dec.build_canary()["bans_active"] == 4 and A._dec.CANARY_BAN_CACHE["failed_at"],
          "partial failure keeps the last good count")
    check(A._dec._canary_ban_kick() is False, "no immediate retry after a failure")
    deadline = time.time() + 6
    while A._dec.CANARY_BAN_CACHE["running"] and time.time() < deadline:
        time.sleep(0.02)
    RUN.canary_fail, RUN.cscli_delay, RUN.canary_rows = set(), 0.0, {}


def t_collector_alert():
    """2026-12-08: collector:down / collector:stale only where the collector
    runs, debounced."""
    saved = (A._alg.COLLECTOR_PATHS, A._alg._collector_health)
    try:
        A._alg.COLLECTOR_PATHS = (os.path.join(TMP, "no-such-collector"),)
        A._alg._collector_health = lambda: (None, "refused")
        check(all(A._alg._collector_conditions() == [] for _ in range(6)),
              "no local collector: never a collector alert (normal installs)")
        marker = os.path.join(TMP, "tuxwall-collector.py")
        open(marker, "w").close()
        A._alg.COLLECTOR_PATHS = (marker,)
        A._alg._COLLECTOR_WATCH.update(fails=0, detail="")
        runs = [A._alg._collector_conditions() for _ in range(4)]
        check(runs[:3] == [[], [], []] and runs[3] and runs[3][0][0] == "collector:down"
              and runs[3][0][1] == "critical", "down only after 4 failed checks in a row")
        A._alg._collector_health = lambda: ({"status": "ok", "db_ok": True, "last_ingest_age_s": 120}, "")
        check(A._alg._collector_conditions() == [], "healthy again: resolves, counter reset")
        A._alg._collector_health = lambda: (None, "refused")
        check(A._alg._collector_conditions() == [], "a single failed check (restart) raises nothing")
        A._alg._collector_health = lambda: ({"status": "error", "db_ok": False}, "HTTP 503")
        for _ in range(3):
            last = A._alg._collector_conditions()
        check(last and "database" in last[0][3], "database check failure counts as down")
        A._alg._collector_health = lambda: ({"status": "degraded", "db_ok": True,
                                        "last_ingest_age_s": 7 * 3600}, "")
        r = A._alg._collector_conditions()
        check(len(r) == 1 and r[0][0] == "collector:stale" and r[0][1] == "warning",
              "no accepted report for > 6 h: collector:stale (warning)")
    finally:
        A._alg.COLLECTOR_PATHS, A._alg._collector_health = saved
        A._alg._COLLECTOR_WATCH.update(fails=0, detail="")


def t_community_removals():
    """3.5.3 (audit F5): community-auto removes exactly the decisions it
    added once their IPs leave the list; never other origins; holds when the
    list looks wrong."""
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    ips = ["45.95.160.%d" % i for i in range(1, 21)]
    world = {"list": list(ips), "decisions": [], "next": 100, "stale": False, "truncated": False}
    added, deleted = [], []

    def fake_ban(ip, dur, soft_invalidate=False, owner=None):
        added.append((ip, owner))
        world["next"] += 1
        world["decisions"].append({"ip": ip, "id": world["next"], "type": "ban", "origin": "cscli",
                                   "scenario": A._crowd.CUSTOM_LOCAL_BAN_REASON, "created": iso(time.time())})
        return {"ok": True}

    def fake_delete(dec_id):
        deleted.append(dec_id)
        world["decisions"] = [d for d in world["decisions"] if d["id"] != dec_id]
        return True, ""
    saved = (A._com.build_community_bans, A._crowd.build_crowdsec, A._crowd.ban_crowdsec_ip, A._com._community_never_ban_ips,
             A._com._cscli_delete_decision)
    A._com.build_community_bans = lambda: {"ok": True, "protected": [], "stale": world["stale"],
                                      "truncated": world["truncated"],
                                      "bans": [{"ip": ip, "severity": "medium"} for ip in world["list"]]}
    A._crowd.build_crowdsec = lambda: {"ok": True, "decisions": list(world["decisions"])}
    A._crowd.ban_crowdsec_ip, A._com._cscli_delete_decision = fake_ban, fake_delete
    A._com._community_never_ban_ips = lambda: set()
    for f in (A.COMMUNITY_AUTO_ADDED,):
        if os.path.exists(f):
            os.unlink(f)
    with open(A._com.COMMUNITY_AUTO_STATE, "w") as f:
        json.dump({"enabled": True}, f)
    W = A._com.CommunityAutoWorker()
    try:
        W._pass()
        rec = A._com._community_auto_added_load()
        check(len(added) == 20 and all(o == "community-auto" for _, o in added) and sorted(rec) == sorted(ips),
              "auto pass adds 20 and records exactly those (owner community-auto)")
        # other origins for the same addresses + an untracked manual ban
        X = ips[0]
        world["decisions"] += [
            {"ip": X, "id": 1, "type": "ban", "origin": "cscli", "scenario": "honeypot/tarpit", "created": iso(time.time())},
            {"ip": X, "id": 2, "type": "ban", "origin": "CAPI", "scenario": "ssh-bf", "created": iso(time.time())},
            {"ip": X, "id": 3, "type": "ban", "origin": "crowdsec", "scenario": "ssh-bf", "created": iso(time.time())},
            {"ip": "45.95.161.1", "id": 4, "type": "ban", "origin": "cscli",
             "scenario": A._crowd.CUSTOM_LOCAL_BAN_REASON, "created": iso(time.time())},
            {"ip": ips[1], "id": 5, "type": "ban", "origin": "cscli",       # older manual ban, same reason
             "scenario": A._crowd.CUSTOM_LOCAL_BAN_REASON, "created": iso(time.time() - 86400)},
        ]
        world["list"] = ips[2:]          # X and ips[1] delisted (10 %)
        dry = W._pass(dry_run=True)
        check(dry["would_remove_decisions"] == 2 and dry["would_remove_ips"] == 2 and dry["held"] is None
              and not deleted, "dry run: would remove 2 decisions, changes nothing (%s)" % dry)
        W._pass()
        mine = {d["id"] for d in world["decisions"] if d["ip"] in (X, ips[1]) and d["origin"] == "cscli"
                and d["scenario"] == A._crowd.CUSTOM_LOCAL_BAN_REASON and d["id"] > 100}
        check(len(deleted) == 2 and not mine and {1, 2, 3, 4, 5} <= {d["id"] for d in world["decisions"]},
              "delisted: only its own 2 decisions deleted by id; honeypot/CAPI/engine/manual untouched")
        st = A._com._load_community_auto()
        rec = A._com._community_auto_added_load()
        check(st["removed_total"] == 2 and st["last_pass_removed"] == 2 and X not in rec and len(rec) == 18
              and A._com.community_settings_view()["auto_ban"]["removed_total"] == 2,
              "status: removed 2; record forgets them")
        # a manual ban takes an IP out of the record
        A._com._community_auto_forget(ips[5])
        check(ips[5] not in A._com._community_auto_added_load(), "manual ban/unban: the IP leaves the record")
        # safety holds
        deleted.clear()
        for what, change in (("stale fetch", {"stale": True}), ("truncated list", {"truncated": True})):
            world.update(stale=False, truncated=False, list=ips[2:10])
            world.update(change)
            W._pass()
            st = A._com._load_community_auto()
            check(not deleted and st["removal_held"], "%s: removals held (%s)" % (what, st["removal_held"]))
        world.update(stale=False, truncated=False, list=ips[2:10])    # 18 -> 8: shrank > 20 %
        W._pass()
        st = A._com._load_community_auto()
        cond = [k for k in A._alg._incident_conditions() if k == "community:removal-held"]
        check(not deleted and "shrank" in (st["removal_held"] or "") and cond,
              "list shrank > 20 %%: nothing removed, held + Dashboard alert (%s)" % st["removal_held"])
        with open(A._com.COMMUNITY_AUTO_STATE) as f:
            raw = json.load(f)
        raw["shrink_since"] = time.time() - A._com.COMMUNITY_AUTO_SHRINK_HOLD - 5
        with open(A._com.COMMUNITY_AUTO_STATE, "w") as f:
            json.dump(raw, f)
        W._pass()
        st = A._com._load_community_auto()
        check(len(deleted) == 10 and st["removal_held"] is None and st["last_good_size"] == 8,
              "smaller list stable for a day: accepted, the 10 delisted tracked IPs removed (%d)" % len(deleted))
        world["list"] = ips[2:10]
        deleted.clear()
        W._pass()
        check(not deleted and A._com._load_community_auto()["removal_held"] is None, "steady list: nothing to remove")
    finally:
        (A._com.build_community_bans, A._crowd.build_crowdsec, A._crowd.ban_crowdsec_ip, A._com._community_never_ban_ips,
         A._com._cscli_delete_decision) = saved
        with open(A._com.COMMUNITY_AUTO_STATE, "w") as f:
            json.dump({"enabled": False}, f)


TRAP_BIN = os.path.join(ROOT_DIR, "pkg", "usr", "local", "sbin", "tuxwall-trap")


def start_trap_daemon(sock_path):
    """The real tuxwall-trap as this user, control from our uid only. -> Popen or None."""
    import subprocess as sp
    p = sp.Popen([sys.executable, "-I", TRAP_BIN, "run", "--socket", sock_path,
                  "--allow-uid", str(os.getuid())], stdout=sp.DEVNULL, stderr=sp.PIPE)
    deadline = time.time() + 10
    while time.time() < deadline and not os.path.exists(sock_path):
        if p.poll() is not None:
            return None
        time.sleep(0.05)
    return p if os.path.exists(sock_path) else None


def stop_trap_daemon(p):
    if p is None:
        return
    p.terminate()           # by pid: only the process this test started
    try:
        p.wait(timeout=5)
    except Exception:
        p.kill()
        p.wait(timeout=5)


def _listen_inodes(port):
    """Socket inodes LISTENing on 127.0.0.2:port (from /proc/net/tcp)."""
    want = "0200007F:%04X" % port
    out = set()
    with open("/proc/net/tcp") as f:
        for line in f.readlines()[1:]:
            parts = line.split()
            if parts[1] == want and parts[3] == "0A":
                out.add(parts[9])
    return out


def _my_socket_inodes():
    out = set()
    for fd in os.listdir("/proc/self/fd"):
        try:
            link = os.readlink("/proc/self/fd/" + fd)
        except OSError:
            continue
        if link.startswith("socket:["):
            out.add(link[8:-1])
    return out


def t_load():
    """3.6.3: the real apply_honeypot hands a listener on 127.0.0.2 (never the WAN) to the
    real tuxwall-trap (this user, sandboxed socket path); one client opens 60 connections:
    the per-IP cap holds, the rest are dropped and counted, one catch, and the dashboard
    process holds no trap socket at all."""
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.2", 0))
        port = probe.getsockname()[1]
        probe.close()
    except OSError as exc:
        print("SKIP t_load: cannot bind 127.0.0.2 (%s)" % exc)
        return
    ctl = os.path.join(TMP, "trap", "control.sock")
    os.makedirs(os.path.dirname(ctl), exist_ok=True)
    daemon = start_trap_daemon(ctl)
    check(daemon is not None, "load: tuxwall-trap started (%s)" % TRAP_BIN)
    if daemon is None:
        return
    reset_honey()
    conf = {"enabled": True, "ports": [port], "auto_ban": True, "ban_threshold": 1, "max_hold": 30}
    A._dec._HONEY_CONF_CACHE.update(ts=time.time() + 3600, conf=dict(conf))
    catches = []
    T = A._dec._trapctl
    real = (A._dec._honey_is_lan, A._dec._honey_is_self, A._dec._honey_catch, A._dec.HONEY_TICK,
            A._dec._honey_wan_ip, A._dec._honey_wan6, A._dec._honey_lan_nets, T.TRAP_SOCK, T.TRAP_UID,
            A._dec._honey_load_conf)
    A._dec._honey_is_lan = lambda ip: False          # loopback stands in for an internet source
    A._dec._honey_is_self = lambda ip: False
    A._dec._honey_catch = lambda ip, p, auto: catches.append(ip)   # no ban, no report
    A._dec.HONEY_TICK = 0.2
    A._dec._honey_wan_ip = lambda: "127.0.0.2"
    A._dec._honey_wan6 = lambda: None
    A._dec._honey_lan_nets = lambda: [A.ipaddress.ip_network("192.0.2.0/24")]   # the service's guard
    A._dec._honey_load_conf = lambda: dict(conf)
    T.TRAP_SOCK, T.TRAP_UID = ctl, os.getuid()
    A._dec._HONEY_CATCH_RATE.update(win=0, n=0, logged=0)
    clients = []
    n_ufw = len(RUN.ufw())
    try:
        r = A._dec.apply_honeypot(conf, touch_ufw=True)
        check(r.get("ok") and r.get("ports") == [port], "load: handed over and served (%r)" % (r,))
        allows = [c for c in RUN.ufw()[n_ufw:] if "allow" in c and str(port) in c]
        check(len(allows) == 1, "load: the ufw rule opened after the service took the listener")
        lis = _listen_inodes(port)
        check(len(lis) == 1 and not (lis & _my_socket_inodes()),
              "load: the dashboard process holds no trap socket (listener inode %s)" % sorted(lis))
        for _ in range(60):
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c.settimeout(2)
            c.connect(("127.0.0.2", port))
            clients.append(c)
        deadline = time.time() + 5
        while time.time() < deadline and A._dec.HONEY_STATE["stats"]["total"] < 60:
            time.sleep(0.05)
        time.sleep(0.5)
        with A._dec.HONEY_APPLY_LOCK:
            active = len(A._dec.HONEY_STATE["active"])
            per_ip = dict(A._dec.HONEY_STATE["per_ip"])
            st = dict(A._dec.HONEY_STATE["stats"])
        check(st["total"] == 60, "load: 60 connections counted (%d)" % st["total"])
        check(active == A._dec.HONEY_MAX_PER_IP and per_ip.get("127.0.0.1") == A._dec.HONEY_MAX_PER_IP,
              "load: one client held to the per-IP cap (%d)" % active)
        check(st["dropped"] == 60 - A._dec.HONEY_MAX_PER_IP, "load: the rest dropped (%d)" % st["dropped"])
        check(catches == ["127.0.0.1"], "load: one catch per source")
        check(not [x for x in threading.enumerate() if x.name == "honey-tarpit"],
              "load: no tarpit thread in the dashboard process")
        held = [c for c in clients if _peer_alive(c)]
        check(len(held) <= A._dec.HONEY_MAX_PER_IP + 1, "load: dropped clients see a close (%d held)" % len(held))
        check(not (_listen_inodes(port) & _my_socket_inodes()), "load: still no trap socket here")
    finally:
        conf["enabled"] = False
        A._dec.apply_honeypot(conf, touch_ufw=True)
        for c in clients:
            c.close()
        check(not A._dec.HONEY_STATE["active"] and not A._dec.HONEY_STATE["per_ip"],
              "load: every slot released after stop")
        check(A._dec.HONEY_STATE["trap"] is None and not _listen_inodes(port),
              "load: stopped - nothing listens on the trap port")
        stop_trap_daemon(daemon)
        (A._dec._honey_is_lan, A._dec._honey_is_self, A._dec._honey_catch, A._dec.HONEY_TICK,
         A._dec._honey_wan_ip, A._dec._honey_wan6, A._dec._honey_lan_nets, T.TRAP_SOCK, T.TRAP_UID,
         A._dec._honey_load_conf) = real
        A._dec._HONEY_CATCH_RATE.update(win=0, n=0, logged=0)
        reset_honey()


def _peer_alive(c):
    """False when the server closed our connection (EOF or reset)."""
    c.setblocking(False)
    try:
        data = c.recv(64)
        return bool(data)           # tarpit dribbles NUL bytes
    except BlockingIOError:
        return True
    except OSError:
        return False
    finally:
        c.setblocking(True)


def t_community_badge():
    # Security > Attacks badge (3.5.3): severity from the cached community
    # list, medium+ only; the request path never fetches from tuxwall.org
    warmed = []
    real_build = A._com.build_community_bans
    A._com.build_community_bans = lambda: warmed.append(1)
    try:
        with A._com.COMMUNITY_BANS_LOCK:
            A._com.COMMUNITY_BANS_CACHE.update(ts=0.0, data=None)
        A._com._COMMUNITY_WARM["at"] = 0.0
        rows = A._com.add_community_severity([{"ip": "203.0.113.9"}])
        time.sleep(0.2)
        check(rows[0]["community"] == "unknown" and warmed == [1],
              "badge: no list yet -> unknown + one background download")
        A._com.add_community_severity([{"ip": "203.0.113.9"}])
        time.sleep(0.1)
        check(warmed == [1], "badge: background download throttled")
        with A._com.COMMUNITY_BANS_LOCK:
            A._com.COMMUNITY_BANS_CACHE.update(ts=time.time(), data={"bans": [
                {"ip": "203.0.113.9", "severity": "high"}, {"ip": "203.0.113.10", "severity": "low"},
                {"ip": "2001:db8:0:0::7", "severity": "Medium"}, {"ip": "bogus", "severity": "high"}]})
        rows = A._com.add_community_severity([{"ip": "203.0.113.9"}, {"ip": "203.0.113.10"}, {"ip": "2001:db8::7"},
                                         {"ip": "198.51.100.1"}, {"ip": "::ffff:203.0.113.9"}, {"ip": None}])
        check([r["community"] for r in rows] == ["high", "none", "medium", "none", "high", "none"] and warmed == [1],
              "badge: high/medium from the list, low and unlisted -> none, v6/v4-mapped normalised (%r)"
              % [r["community"] for r in rows])
    finally:
        A._com.build_community_bans = real_build
        with A._com.COMMUNITY_BANS_LOCK:
            A._com.COMMUNITY_BANS_CACHE.update(ts=0.0, data=None)
    js = open(os.path.join(ROOT_DIR, "www", "scripts", "dashboard.js"), encoding="utf-8").read()
    check("tuxwall.org/api/public" not in js, "badge: the dashboard never calls tuxwall.org's API from the browser")


def main():
    try:
        for t in (t_ttl_map, t_slots, t_threshold, t_listener, t_lan_guard, t_guard_paths,
                  t_guard_recheck, t_categories, t_reporting, t_community_settings, t_community_pages,
                  t_collector_alert, t_community_removals, t_community_badge,
                  t_canary_fw, t_canary_renderer_shipped, t_canary_wan, t_canary_fast, t_canary_log, t_load):
            t()
        bad = [c for c in RUN.calls if os.path.basename(c[0]) == "cscli"
               and any(x in c for x in ("192.168.1.50", WAN4, WAN6, CF, NTP))]
        check(not bad, "no cscli call ever named a LAN/own/protected address")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print("deception_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
