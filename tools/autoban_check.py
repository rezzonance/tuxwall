#!/usr/bin/env python3
"""Repeat-offender auto-ban (www/includes/autoban.py, 3.6.0), in the
fail-closed api_harness sandbox:
  python3 tools/autoban_check.py
cscli and the ban state are answered in memory; the documentation ranges
stand in for public addresses (made "global" inside the test only).

Covers: what counts (TCP SYN without ACK, UDP not from 53/123/443, never
ICMP/replies/backscatter); IPv4 per address, IPv6 per /64, private and
link-local never; the two triggers with the two real patterns that
motivated it (a slow scan of 980 high ports at ~110 packets/h -> banned
after about 30 min; 616 hits on a few high ports -> banned at the 50th
hit); OFF by default: preview only, no ban, and switching on bans what the
preview showed; the ban itself (= a manual local ban: cscli decisions add,
custom/local-ban, 90d; an IPv6 /64 as --range; never a report); the
never-ban guard (LAN, own WAN, Cloudflare edges, DNS/NTP the router uses,
allowlists) and "already banned"; one ban per source, re-judged after
24 h; the 24 h alert + its alert type (Dashboard only by default); state
across a restart without counting the re-read log tail twice; bounded
memory; the settings API (admin only, validated, 0600) and the status in
GET /api/security (viewers too); the feed from the real SecurityMonitor
(IPv6 lines too, which Top Attackers itself skips); the Top Attackers
toolbar (switch replaces "Ban top 25").
"""
import ipaddress
import datetime
import json
import os
import subprocess
import sys
import tempfile
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

import api_harness  # noqa: E402

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


H = api_harness.Harness(name="api_server_autoban")
A = H.mod
AB = A._ab
S = H.scratch
LOG = []
A.print = AB.print = lambda *a, **k: LOG.append(" ".join(str(x) for x in a))

# documentation ranges behave as public addresses (like deception_check.doc_global)
DOC4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
DOC6 = [ipaddress.ip_network("2001:db8::/32")]
for cls, doc in ((ipaddress.IPv4Address, DOC4), (ipaddress.IPv6Address, DOC6)):
    g, p = cls.is_global, cls.is_private
    cls.is_global = property(lambda s, g=g, doc=doc: any(s in n for n in doc) or g.fget(s))
    cls.is_private = property(lambda s, p=p, doc=doc: not any(s in n for n in doc) and p.fget(s))

# the router's surroundings: real guard code, stubbed inputs
LAN = {"198.51.100.10"}
OWN_WAN = {"198.51.100.1"}
NEVER = frozenset({"192.0.2.53"})                 # e.g. the DNS forwarder this router uses
A._dec._honey_is_lan = lambda ip: ip in LAN
A._dec._honey_is_self = lambda ip: ip in OWN_WAN
A._is_own_or_recent_wan = lambda ip: ip in OWN_WAN
A._dec._deception_never_ban_ips = lambda: NEVER
A._dec._community_published_protected = lambda: []
ALLOW = {"203.0.113.77"}
A._crowd._allowlist_match = lambda ip, *a, **k: "tuxwall-allow" if str(ip) in ALLOW else None

CSCLI = []
BANNED = set()


def fake_run(args, **kw):
    CSCLI.append(list(args[1:]))
    return subprocess.CompletedProcess(args, 0, "", "")


AB.subprocess = types.SimpleNamespace(run=fake_run)
A._crowd.CROWDSEC_BIN = "cscli"
A._crowd.build_crowdsec_ban_state = lambda: {"ok": True, "ips": sorted(BANNED)}
A._crowd._invalidate_crowdsec_decisions_cache = lambda soft=False: None
FORGOT = []
A._com._community_auto_forget = lambda ip: FORGOT.append(ip)
REPORTS = []
A._dec._spawn_report = lambda *a, **k: REPORTS.append(a)
AB.CONF_FILE = os.path.join(S, "autoban.json")

T0 = 1_800_000_000.0


def line(src, dpt, proto="TCP", spt="40000", flags="SYN"):
    tail = (" WINDOW=1024 RES=0x00 %s URGP=0" % flags) if proto == "TCP" else " LEN=20"
    return ("2026-12-17T10:00:00.000000+00:00 gw kernel: [UFW BLOCK] IN=wan0 OUT= MAC=x SRC=%s DST=%s LEN=44 "
            "TOS=0x00 PREC=0x00 TTL=240 ID=1 PROTO=%s SPT=%s DPT=%s%s" % (src, "198.51.100.1", proto, spt, dpt, tail))


def new_ab(enabled=False, threshold=50, state=None):
    with open(AB.CONF_FILE, "w") as fh:
        json.dump({"enabled": enabled, "threshold": threshold}, fh)
    ab = AB.AutoBan(state_file=state or tempfile.mktemp(dir=S), start_worker=False)
    return ab


NOW = [T0]
REAL_TIME = AB.time
AB.time = types.SimpleNamespace(time=lambda: NOW[0])   # autoban's own clock only


def feed(ab, ts, src, dpt, proto="TCP", spt="40000", flags="SYN"):
    NOW[0] = ts                      # the windows judge against "now" = the event time
    ab.feed(ts, src, str(dpt), proto, spt, line(src, dpt, proto, spt, flags))


def drain(ab):
    while not ab.q.empty():
        ab.handle(*ab.q.get())


def acts(ab, action=None):
    return [a for a in ab.actions if action is None or a["action"] == action]



# ---- tests ---------------------------------------------------------------------
def t_countable():
    c = AB.countable
    check(c("TCP", "4000", "22", line("192.0.2.9", 22)), "TCP SYN counts")
    check(c("TCP", "4000", "60000", line("192.0.2.9", 60000)), "TCP SYN to a high port counts (slow scans)")
    check(not c("TCP", "443", "50000", line("192.0.2.9", 50000, flags="ACK SYN")), "SYN-ACK (backscatter/reply) does not count")
    check(not c("TCP", "443", "50000", line("192.0.2.9", 50000, flags="ACK PSH")), "late ACK does not count")
    check(not c("TCP", "443", "50000", line("192.0.2.9", 50000, flags="RST")), "RST does not count")
    check(c("UDP", "40123", "5060", line("192.0.2.9", 5060, "UDP", "40123")), "UDP probe of a low port counts")
    for sp in ("53", "123", "443"):
        check(not c("UDP", sp, "1900", line("192.0.2.9", 1900, "UDP", sp)), "late UDP reply from :%s does not count" % sp)
    check(not c("UDP", "7844", "41000", line("192.0.2.9", 41000, "UDP", "7844")),
          "UDP to a high NAT port (late reply, e.g. the Cloudflare tunnel) does not count")
    check(not c("UDP", "40000", "", line("192.0.2.9", "", "UDP", "40000")), "UDP without a port does not count")
    check(not c("ICMP", "", "", "PROTO=ICMP TYPE=8"), "ICMP does not count")
    k = AB.source_key
    check(k("192.0.2.9") == ("192.0.2.9", "192.0.2.9"), "IPv4: per address")
    check(k("2001:db8:1:2:aaaa::1")[0] == "2001:db8:1:2::/64", "IPv6: per /64")
    check(k("::ffff:192.0.2.9")[0] == "192.0.2.9", "IPv4-mapped IPv6 counts as the IPv4 address")
    for bad in ("10.1.2.3", "192.168.1.5", "172.16.0.1", "127.0.0.1", "fe80::1", "fd00::1", "224.0.0.1", "", "x"):
        check(k(bad) is None, "never counted: %r" % bad)


def t_slow_scan():
    """2.57.x-style slow scan: distinct high ports at ~110 packets/h."""
    ab = new_ab(enabled=True)
    step = 3600.0 / 110
    banned_at = None
    for i in range(980):
        ts = T0 + i * step
        feed(ab, ts, "203.0.113.5", 7878 + i * 59)
        drain(ab)
        if acts(ab, "banned") and banned_at is None:
            banned_at = ts - T0
    check(banned_at is not None and 20 * 60 <= banned_at <= 35 * 60,
          "slow scan banned after about 30 min (%.0f min)" % ((banned_at or 0) / 60))
    check(len(acts(ab, "banned")) == 1, "banned once, not on every packet after")
    a = acts(ab, "banned")[0]
    check("50 ports in 60 min" in a["why"], "reason names the ports trigger (%s)" % a["why"])
    check(CSCLI[-1] == ["decisions", "add", "--ip", "203.0.113.5", "--duration", "90d", "--reason", "custom/local-ban"],
          "same ban as a manual local ban: 90d custom/local-ban (%s)" % CSCLI[-1])
    check(not REPORTS, "never reported to tuxwall.org")
    check(FORGOT == ["203.0.113.5"], "like a manual ban: taken out of community-auto's removal record")


def t_many_hits():
    """616 hits on a few high ports, a few per hour: the hits trigger."""
    ab = new_ab(enabled=True)
    n0 = len(CSCLI)
    for i in range(616):
        feed(ab, T0 + i * 120, "198.51.100.66", (8443, 9200, 10443)[i % 3])
        drain(ab)
    b = acts(ab, "banned")
    check(len(b) == 1 and b[0]["why"] == "50 hits in 24 h", "616 hits on 3 ports: banned at 50 hits in 24 h")
    check(len(CSCLI) == n0 + 1, "one cscli call")
    # spread thinner than 50 / 24 h: never
    ab = new_ab(enabled=True)
    for i in range(120):
        feed(ab, T0 + i * 1800, "198.51.100.67", 8443)
        drain(ab)
    check(not acts(ab), "49 hits in any 24 h never trigger")


def t_off_by_default_preview():
    os.path.exists(AB.CONF_FILE) and os.unlink(AB.CONF_FILE)
    check(AB.load_conf() == {"enabled": False, "threshold": 50}, "default: off, threshold 50")
    ab = AB.AutoBan(state_file=tempfile.mktemp(dir=S), start_worker=False)
    n0 = len(CSCLI)
    for i in range(60):
        feed(ab, T0 + i, "192.0.2.150", 1000 + i)
    drain(ab)
    check(len(CSCLI) == n0 and not acts(ab, "banned"), "off: nothing is banned")
    w = acts(ab, "would")
    check(len(w) == 1 and w[0]["target"] == "192.0.2.150", "off: a 'would ban' preview entry")
    st = ab.status()
    check(st["enabled"] is False and st["would_24h"] == 1 and st["banned_24h"] == 0, "status: would 1, banned 0")
    check(ab.conditions(T0 + 100) == {}, "a preview opens no alert")
    code, r = ab.set_conf({"enabled": True})
    drain(ab)
    check(code == 200 and r["autoban"]["enabled"] is True, "switched on")
    check(len(CSCLI) == n0 + 1 and CSCLI[-1][3] == "192.0.2.150", "switching on bans the previewed source")


def t_guard():
    ab = new_ab(enabled=True)
    cases = {"198.51.100.10": "LAN", "198.51.100.1": "own WAN", "192.0.2.53": "DNS forwarder",
             "203.0.113.77": "allowlist"}
    n0 = len(CSCLI)
    for i, ip in enumerate(cases):
        for j in range(50):
            feed(ab, T0 + i * 100 + j, ip, 2000 + j)
    drain(ab)
    spared = {a["target"]: a["why"] for a in acts(ab, "spared")}
    check(set(spared) == set(cases) and len(CSCLI) == n0, "guard spares LAN, own WAN, DNS forwarder, allowlist")
    check(all("not banned" in w for w in spared.values()), "spared entries say why")
    # Cloudflare's edges (the tunnel): real protected ranges, made "global" like the rest
    cf = "104.16.0.5"
    for j in range(50):
        feed(ab, T0 + 1000 + j, cf, 3000 + j)
    drain(ab)
    check(any(a["target"] == cf and "protected" in a["why"] for a in acts(ab, "spared")), "Cloudflare edge never banned")
    cf6 = "2606:4700:10::6814:1"
    for j in range(50):
        feed(ab, T0 + 2000 + j, cf6, 3000 + j)
    drain(ab)
    check(any(a["target"] == "2606:4700:10::/64" and a["action"] == "spared" for a in ab.actions),
          "Cloudflare IPv6 /64 never banned")
    check(len(CSCLI) == n0, "no cscli call for any guarded source")
    # already banned (e.g. by hand): no second decision
    BANNED.add("192.0.2.200")
    for j in range(50):
        feed(ab, T0 + 3000 + j, "192.0.2.200", 4000 + j)
    drain(ab)
    check(acts(ab, "known") and len(CSCLI) == n0, "already banned: recorded, not banned again")
    BANNED.discard("192.0.2.200")


def t_ipv6():
    ab = new_ab(enabled=True)
    for j in range(50):
        feed(ab, T0 + j, "2001:db8:5:6::%x" % (j + 1), 5000 + j)    # a new address per packet, same /64
    drain(ab)
    check(CSCLI[-1][:4] == ["decisions", "add", "--range", "2001:db8:5:6::/64"], "IPv6 /64 banned as a range")


def t_rejudge_and_alert():
    ab = new_ab(enabled=True)
    for j in range(50):
        feed(ab, T0 + j, "192.0.2.240", 6000 + j)
    drain(ab)
    n = len(CSCLI)
    for j in range(200):
        feed(ab, T0 + 100 + j, "192.0.2.240", 7000 + j)
    drain(ab)
    check(len(CSCLI) == n, "no second ban within 24 h")
    c = ab.conditions(T0 + 3600)
    check(list(c) == ["autoban:192.0.2.240"] and c["autoban:192.0.2.240"][0] == "info", "alert autoban:<ip>, info")
    check("90 days" in c["autoban:192.0.2.240"][2] and "never reported" in c["autoban:192.0.2.240"][2],
          "alert text: 90 days, never reported")
    check(ab.conditions(T0 + AB.ALERT_FOR + 60) == {}, "alert resolves after 24 h")
    for j in range(50):
        feed(ab, T0 + AB.REJUDGE_AFTER + 500 + j, "192.0.2.240", 8000 + j)
    drain(ab)
    check(len(CSCLI) == n + 1, "unbanned by hand and still scanning: banned again after 24 h")
    import alert_types
    reg = {t["id"]: t for t in alert_types.CORE_TYPES}
    check(reg.get("autoban", {}).get("default") == "dashboard", "alert type 'autoban', Dashboard only by default")
    idx = alert_types.Index(alert_types.compose())
    check(idx.type_id("autoban:192.0.2.240") == "autoban" and idx.type_id("autoban:2001:db8::/64") == "autoban",
          "autoban:<target> maps to its type")
    check(alert_types.mode_for_key(idx, "autoban:192.0.2.240", {}) == "dashboard", "not pushed unless the admin picks Push")


def t_restart():
    state = tempfile.mktemp(dir=S)
    ab = new_ab(enabled=True, state=state)
    for j in range(30):
        feed(ab, T0 + j, "192.0.2.77", 9000 + j)
    ab.save(force=True)
    check(oct(os.stat(state).st_mode & 0o777) == "0o600", "state file 0600")
    ab2 = new_ab(enabled=True, state=state)
    for j in range(30):                              # the log tail re-read at start: same lines again
        feed(ab2, T0 + j, "192.0.2.77", 9000 + j)
    check(ab2._counts("192.0.2.77", T0 + 30) == (30, 30), "re-read tail not counted twice (%s)" % (ab2._counts("192.0.2.77", T0 + 30),))
    n = len(CSCLI)
    for j in range(20):
        feed(ab2, T0 + 40 + j, "192.0.2.77", 9100 + j)
    drain(ab2)
    check(len(CSCLI) == n + 1, "counts carried over the restart: banned at 50")


def t_bounded():
    saved = AB.MAX_SOURCES
    AB.MAX_SOURCES = 100
    try:
        ab = new_ab(enabled=False, threshold=10)
        for i in range(1000):
            feed(ab, T0 + i, "203.0.113.%d" % (i % 250 + 1) if i < 250 else "2001:db8:%x::1" % i, 80)
        check(len(ab.src) == 100, "at most MAX_SOURCES sources (%d)" % len(ab.src))
        for j in range(500):
            feed(ab, T0 + 2000 + j, "198.51.100.200", 1 + j)
        s = ab.src["198.51.100.200"]
        check(len(s["h"]) <= 10 and len(s["p"]) <= 10, "per source at most `threshold` hits and ports kept")
    finally:
        AB.MAX_SOURCES = saved


def t_api():
    AB.time = REAL_TIME
    AB._AB = new_ab(enabled=False)
    r = H.request("GET", "/api/security", role="viewer")
    ab = (r.json or {}).get("autoban") or {}
    check(r.status == 200 and ab.get("enabled") is False and ab.get("threshold") == 50, "GET /api/security: autoban status for viewers")
    r = H.request("POST", "/api/security/autoban", role="viewer", body={"enabled": True})
    check(r.status == 403, "viewer cannot switch it (403, got %s)" % r.status)
    for bad in ({"enabled": "yes"}, {"threshold": 5}, {"threshold": 5000}, {"threshold": "x"}):
        r = H.request("POST", "/api/security/autoban", role="admin", body=bad)
        check(r.status == 400, "rejected: %s (%s)" % (bad, r.status))
    r = H.request("POST", "/api/security/autoban", role="admin", body={"enabled": True, "threshold": 80})
    check(r.status == 200 and r.json["autoban"]["enabled"] is True and r.json["autoban"]["threshold"] == 80, "admin: on at 80")
    check(json.load(open(AB.CONF_FILE)) == {"enabled": True, "threshold": 80}, "saved")
    check(oct(os.stat(AB.CONF_FILE).st_mode & 0o777) == "0o600", "config file 0600")
    check("autoban.json" in A._bk.TUXWALL_STATE_ONLY, "the setting is part of system backups")


def t_feed_from_monitor():
    AB.time = REAL_TIME
    AB._AB = new_ab(enabled=False, threshold=10)
    log = os.path.join(S, "ufw.log")
    # log times just before now: the auto-ban counts the last 24 h (fixed dates expired a day after they were written)
    t0 = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    stamp = lambda m, sec: (t0 + datetime.timedelta(minutes=m, seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S")
    lines = [line("192.0.2.31", 100 + j).replace("2026-12-17T10:00:00", stamp(0, j)) for j in range(10)]
    lines += [line("2001:db8:9::1", 200 + j).replace("2026-12-17T10:00:00", stamp(1, j)) for j in range(10)]
    with open(log, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    A.UFW_LOG = log
    mon = A._sec.SecurityMonitor()
    mon.geo_for = lambda ip: {"iso": "??", "country": "", "city": "", "lat": None, "lon": None}
    A._sec.get_security_hits = lambda: types.SimpleNamespace(add=lambda *a, **k: None)
    mon._tick()
    w = {a["target"] for a in acts(AB._AB, "would")}
    check(w == {"192.0.2.31", "2001:db8:9::/64"}, "SecurityMonitor feeds the auto-ban, IPv6 included (%s)" % sorted(w))
    check("192.0.2.31" in mon.by_ip and not any(":" in k for k in mon.by_ip), "Top Attackers itself unchanged (IPv4 only)")


def t_ui():
    html = open(os.path.join(ROOT, "www", "index.html")).read()
    js = open(os.path.join(ROOT, "www", "scripts", "dashboard.js")).read()
    check('id="sec-ban-all"' not in html and "Ban top 25" not in html, "'Ban top 25' is gone")
    check('id="sec-autoban"' in html and 'id="sec-autoban-threshold"' in html and 'id="sec-autoban-chip"' in html,
          "switch, threshold and counter chip in Top Attackers")
    check("secBanAll" not in js and '"/api/security/autoban"' in js and "renderAutoban(d.autoban)" in js,
          "dashboard.js: no Ban-top-25 code, switch posts /api/security/autoban")
    check("isAdminUser()" in js[js.index("function renderAutoban"):js.index("async function saveAutoban")],
          "switch is admin-only in the UI")


for t in (t_countable, t_slow_scan, t_many_hits, t_off_by_default_preview, t_guard, t_ipv6, t_rejudge_and_alert,
          t_restart, t_bounded, t_api, t_feed_from_monitor, t_ui):
    try:
        t()
    except Exception as exc:
        import traceback
        traceback.print_exc()
        check(False, "%s raised %r" % (t.__name__, exc))

AB.time = REAL_TIME
H.close()
print("autoban_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
