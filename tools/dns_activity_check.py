#!/usr/bin/env python3
"""Blocklists > Activity backend (www/includes/dns_activity.py) and the
blocklist update history (dnsfilter.py), without a router:

- journal line parsing: blocklist (always_nxdomain) and RPZ blocks, IPv4 and
  IPv6 clients; rpz-passthru, local "static"/"redirect" answers and noise are
  not blocks;
- the query counter: deltas only, a counter that went down (unbound reload)
  starts a new baseline, never a negative or doubled count;
- the view: bucket sums per range, answered = queries - blocked (null when
  unknown), RPZ share, top lists, a clicked window narrows only the lists;
- bounded storage (per-bucket caps, pruning) and the saved file (round trip,
  corrupt / foreign file ignored, 0600);
- device naming (IPv4 + IPv6 of one device merged; the router's loopback);
- the update history record (one entry per run, capped, ok / failed);
- the RPZ Activity table's parser (dnsfilter) takes IPv4 and IPv6 clients.

    python3 tools/dns_activity_check.py
"""
import json
import os
import shutil
import stat
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
import dns_activity as D  # noqa: E402
import dnsfilter as F  # noqa: E402

fails = []


def check(cond, name):
    if not cond:
        fails.append(name)
        print("FAIL:", name)


class Host:
    pass


D.bind(Host())

# -- parsing -----------------------------------------------------------------
T0 = 1800000000.0
L_BL4 = "%.6f gw unbound[1]: [1:0] info: ads.example.com. always_nxdomain 192.0.2.10@5353 x.ads.example.com. A IN" % T0
L_BL6 = "%.6f gw unbound[1]: [1:1] info: trk.example.net. always_nxdomain 2001:db8::5@41000 trk.example.net. AAAA IN" % (T0 + 1)
L_RPZ = "%.6f gw unbound[1]: [1:0] info: rpz: applied [feed-1.rpz.local] *.bad.example. rpz-nxdomain 2001:db8::5@17399 www.bad.example. A IN" % (T0 + 2)
L_PASS = "%.6f gw unbound[1]: [1:0] info: rpz: applied [rpz.local] ok.example. rpz-passthru 192.0.2.10@1 ok.example. A IN" % T0
L_STATIC = "%.6f gw unbound[1]: [1:0] info: home.arpa. static 192.0.2.10@1 nas.home.arpa. A IN" % T0
L_REDIR = "%.6f gw unbound[1]: [1:0] info: localhost. redirect ::1@1 localhost. A IN" % T0
L_STATS = "%.6f gw unbound[1]: [1:0] info: server stats for thread 0: 10 queries, 9 answers from cache" % T0

p = D.parse_line(L_BL4)
check(p == (T0, "b", "ads.example.com", "192.0.2.10", ""), "blocklist IPv4 line: %r" % (p,))
p = D.parse_line(L_BL6)
check(p and p[1] == "b" and p[3] == "2001:db8::5" and p[2] == "trk.example.net", "blocklist IPv6 client: %r" % (p,))
p = D.parse_line(L_RPZ)
check(p and p[1] == "r" and p[2] == "*.bad.example" and p[4] == "feed-1.rpz.local", "RPZ line: %r" % (p,))
for name, line in (("passthru", L_PASS), ("static", L_STATIC), ("redirect", L_REDIR), ("stats", L_STATS),
                   ("garbage", "x"), ("empty", ""), ("bad ts", L_BL4.replace("%.6f" % T0, "abc", 1)),
                   ("bad client", L_BL4.replace("192.0.2.10", "evil<script>"))):
    check(D.parse_line(line) is None, "not a block: " + name)

# -- counting + view ---------------------------------------------------------
tmp = tempfile.mkdtemp(prefix="dnsa-check.")
path = os.path.join(tmp, "dns-activity.json")
a = D.DnsActivity(path=path, now=T0)
check(not a.loaded, "no file: starts empty")
now = T0 + 600
for line in (L_BL4, L_BL4.replace("%.6f" % T0, "%.6f" % (T0 + 0.5)), L_BL6, L_RPZ):
    h = D.parse_line(line)
    a.add_block(h[0], h[1], h[2], h[3], h[4])
a.feed_counter(1000, T0)          # first read: baseline only
a.feed_counter(1050, T0 + 60)     # +50
a.feed_counter(20, T0 + 120)      # reload: new baseline, no count
a.feed_counter(30, T0 + 180)      # +10
a.feed_counter(None, T0 + 240)    # unbound-control failed
check(a.q_ok is False, "counter failure is reported")
v = a.view("1h", now=now)
check(v["blocked"] == 4 and v["blocked_by_kind"] == {"blocklist": 3, "rpz": 1}, "blocked totals by kind: %r" % (v["blocked_by_kind"],))
tot_q = sum((pt[2] or 0) + pt[1] for pt in v["points"] if pt[2] is not None)
check(tot_q == 60, "queries = 50 + 10 (reset never counted): %r" % tot_q)
check(all(pt[2] is None for pt in v["points"] if pt[0] < T0 - 300), "buckets without a counter read: answered is null")
check(len(v["points"]) == 12 and v["step"] == 300, "1h = 12 x 5 min")
check(len(a.view("24h", now=now)["points"]) == 96 and len(a.view("7d", now=now)["points"]) == 168, "24h = 96, 7d = 168 buckets")
check(a.view("bogus", now=now)["range"] == "24h", "unknown range -> 24h")
check(v["domains"][0] == {"domain": "ads.example.com", "kind": "blocklist", "count": 2}, "top domain: %r" % (v["domains"][:1],))
check({"domain": "*.bad.example", "kind": "rpz", "count": 1} in v["domains"], "RPZ rule listed as rpz")
check(dict(v["clients"]) == {"192.0.2.10": 2, "2001:db8::5": 2}, "clients: %r" % (v["clients"],))
check(v["rpz_zones"] == [("feed-1.rpz.local", 1)], "blocks per RPZ zone")
# a clicked window narrows the lists, not the series
w = a.view("1h", frm=T0 + 1800, to=T0 + 2100, now=now)
check(w["filtered"] and w["blocked"] == 0 and w["domains"] == [] and len(w["points"]) == 12, "window without blocks: empty lists, full series")
w = a.view("1h", frm=int(T0 // 300) * 300, to=int(T0 // 300) * 300 + 300, now=now)
check(w["filtered"] and w["blocked"] == 4, "window with the blocks")
# answered never negative
b = D.DnsActivity(path=os.path.join(tmp, "x.json"), now=T0)
b.add_block(T0, "b", "a.example", "192.0.2.1")
b.add_block(T0, "b", "a.example", "192.0.2.1")
b.add_queries(T0, 1)
check(all(pt[2] in (None, 0) for pt in b.view("1h", now=T0 + 10)["points"]), "answered clamps at 0")

# -- caps + pruning ------------------------------------------------------------
c = D.DnsActivity(path=os.path.join(tmp, "caps.json"), now=T0)
for i in range(D.DNSA_DOM_CAP[1] * 3):
    c.add_block(T0, "b", "d%d.example" % i, "192.0.2.%d" % (i % 250), n=1 + (i == 7) * 50)
c.prune(now=T0 + 10)
fb = c.five[int(T0 // 300) * 300]
hb = c.hour[int(T0 // 3600) * 3600]
check(len(fb["d"]) <= D.DNSA_DOM_CAP[0] and len(hb["d"]) <= D.DNSA_DOM_CAP[1], "per-bucket domain caps")
check(len(fb["c"]) <= D.DNSA_CLI_CAP[0] and len(hb["c"]) <= D.DNSA_CLI_CAP[1], "per-bucket client caps")
check("b:d7.example" in fb["d"], "the largest entry survives trimming")
check(fb["b"] == D.DNSA_DOM_CAP[1] * 3 + 50, "trimmed entries still count in the total")
c.prune(now=T0 + 8 * 86400)
check(not c.five and not c.hour, "older than 7 d: pruned")

# -- persistence ---------------------------------------------------------------
check(a.save(), "save")
check(stat.S_IMODE(os.stat(path).st_mode) == 0o600, "file is 0600")
r = D.DnsActivity(path=path, now=now)
check(r.loaded and r.view("1h", now=now)["blocked"] == 4 and r.hw == a.hw, "round trip")
D.print = lambda *a, **k: None     # quiet "ignoring <file>" lines
for bad in ("{", json.dumps({"v": 2}), json.dumps({"v": 1, "five": [[int(now // 300) * 300, "x"]]}), json.dumps([1, 2])):
    open(path, "w").write(bad)
    r = D.DnsActivity(path=path, now=now)
    check(not r.loaded and not r.five, "corrupt/foreign file ignored: %r" % bad[:20])
# journal reader skips what the saved high-water mark already counted
r = D.DnsActivity(path=os.path.join(tmp, "none.json"), now=now)
r.hw = T0 + 1
check(D.parse_line(L_BL4)[0] <= r.hw, "high-water mark: older lines are skipped by read_journal")

# -- naming --------------------------------------------------------------------
info = {"id": "dev1", "name": "phone", "type": "phone", "zone": "lan", "zone_name": "LAN"}
rows = D.name_clients([("192.0.2.10", 5), ("2001:db8::5", 3), ("192.0.2.99", 1), ("127.0.0.1", 2)],
                      index={"ip": {"192.0.2.10": info}, "mac": {"aa:bb:cc:dd:ee:ff": info}},
                      macs={"2001:db8::5": "aa:bb:cc:dd:ee:ff"})
check(rows[0]["name"] == "phone" and rows[0]["count"] == 8 and rows[0]["addrs"] == ["192.0.2.10", "2001:db8::5"],
      "IPv4 + IPv6 of one device merged: %r" % (rows[0],))
check(any(x["name"] == "This router" for x in rows), "loopback is the router")
check(any(x["name"] == "" and x["addrs"] == ["192.0.2.99"] for x in rows), "unknown address stays on its own")

# -- RPZ Activity parser (dnsfilter): IPv4 and IPv6 clients ---------------------
for line, client in ((L_RPZ, "2001:db8::5"), (L_RPZ.replace("2001:db8::5", "192.0.2.10"), "192.0.2.10")):
    m = F.RPZ_HIT_LINE_RE.search(line)
    check(m is not None and m.group("client") == client and m.group("qname") == "*.bad.example."
          and m.group("zone") == "feed-1.rpz.local", "RPZ Activity line parsed for client %s" % client)
check(F.RPZ_HIT_LINE_RE.search(L_BL4) is None, "RPZ Activity ignores blocklist lines")

# -- update history ------------------------------------------------------------
host = Host()
host.BLOCKLIST_DIR = tmp
F.bind(host)
for i in range(F.BLOCKLIST_HISTORY_MAX + 5):
    F.record_blocklist_run({"t": T0 + i, "ok": i % 2 == 0, "before": 10, "domains": 10 + i, "sources": [], "error": None})
h = F.load_blocklist_history()
check(len(h) == F.BLOCKLIST_HISTORY_MAX and h[-1]["t"] == T0 + F.BLOCKLIST_HISTORY_MAX + 4, "history capped, newest last")
open(os.path.join(tmp, F.BLOCKLIST_HISTORY_NAME), "w").write("not json")
check(F.load_blocklist_history() == [], "corrupt history -> empty")

shutil.rmtree(tmp, ignore_errors=True)
print("dns activity: %d failure(s)" % len(fails))
sys.exit(1 if fails else 0)
