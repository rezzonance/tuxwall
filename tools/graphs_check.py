#!/usr/bin/env python3
"""Bandwidth > Interfaces and Security > Hits over time back ends (3.5.0),
www/includes/api_server.py, in the loopback harness (tools/api_harness.py:
fail-closed sandbox, no subprocesses, no writes outside a temp dir):

  python3 tools/graphs_check.py

vnstat: the parser on a sanitised `vnstat --json` (jsonversion 2) fixture
(tools/fixtures/vnstat-2.13.json: generic names, invalid names and rows
skipped), bit/s conversion, the still-filling newest row, every range
(1 h = the API's 10 s ring + vnstat 5-minute rows before it; 7 d = hourly
rows + the earlier days; 30 d = daily), totals, interfaces without history,
vnstat missing / failing / timing out (fixed argv, timeout, 60 s cache).
Hits history: bucketing per source, rollover of the 10 s / 1 min / 1 h
stores, bounds (future / too old / per-bucket address cap), the high-water
mark that stops the start-up re-read from counting twice, persistence
(atomic, 0600, size, restart) and corrupt / foreign files, the eve.json /
opencanary.log / nft counter parsers and the incremental tail follower
(partial lines, rotation, truncation). Endpoints: viewer-readable, 401
without a session, range parameter validated, response shapes.
"""
import datetime
import json
import os
import stat
import subprocess
import sys
import tempfile
import time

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


H = api_harness.Harness(name="api_server_graphs")
M = H.mod
FIX = os.path.join(ROOT, "tools", "fixtures", "vnstat-2.13.json")
UPD = 1796497200
NOW = UPD + 120


# ── vnstat parser ──────────────────────────────────────────────────────────
doc = json.load(open(FIX))
data = M._bwm._vnstat_parse(doc)
check(sorted(data) == ["eth0", "eth1", "eth2"], "vnstat: valid names only (%s)" % sorted(data))
check(len(data["eth0"]["five"]) == 300 and len(data["eth0"]["hour"]) == 90 and len(data["eth0"]["day"]) == 62,
      "vnstat: eth0 five/hour/day row counts")
check(data["eth0"]["updated"] == UPD and data["eth0"]["created"] == 1787031925, "vnstat: updated/created timestamps")
check(data["eth2"]["five"] == [(UPD - 600, 3000000, 300000)], "vnstat: negative / non-numeric rows skipped")
check(all(a[0] < b[0] for a, b in zip(data["eth0"]["five"], data["eth0"]["five"][1:])), "vnstat: rows sorted by time")
for bad in ([], "x", {"interfaces": "x"}):
    try:
        r = M._bwm._vnstat_parse(bad)
        check(isinstance(r, dict) and not r, "vnstat: odd document -> empty (%r)" % (bad,))
    except ValueError:
        check(not isinstance(bad, dict), "vnstat: non-object -> ValueError")

# rates
r = M._bwm._vnstat_rates([(1000, 3750000, 375000)], 300, 0, None)
check(r == [[1000, 300, 100000, 10000]], "rates: bytes per 5 min -> bit/s %s" % r)
r = M._bwm._vnstat_rates([(1000, 750000, 0)], 300, 0, 1060)
check(r == [[1000, 60, 100000, 0]], "rates: the newest row is divided by the time up to vnstat's update %s" % r)
check(M._bwm._vnstat_rates([(1000, 5, 5)], 300, 0, 1000) == [], "rates: a row starting at the update is skipped")
check(M._bwm._vnstat_rates([(1000, 5, 5), (1300, 5, 5)], 300, 1300, None) == [[1300, 300, 0, 0]], "rates: since filter")
check(M._bwm._vnstat_rates([(1000, 5, 5), (1300, 5, 5)], 300, 0, None, until=1500) == [[1000, 300, 0, 0]], "rates: until filter")

# ranges
out = M._bwm.bandwidth_history_from(data, "24h", NOW, {}, ["eth0", "eth1", "eth2", "wg0", "bad;x"])
by = {i["name"]: i for i in out["interfaces"]}
check(out["range"] == "24h" and out["step"] == 300 and out["span"] == 86400, "24h: range/step/span")
e0 = by["eth0"]["points"]
check(len(e0) == 288 and all(p[1] == 300 for p in e0) and e0[0][0] + 300 > NOW - 86400, "24h: 288 five-minute points")
check(abs(by["eth0"]["rx_bytes"] - sum(r[1] for r in data["eth0"]["five"] if r[0] + 300 > NOW - 86400)) < 288 * 40,
      "24h: rx total = vnstat bytes in the range")
check(out["missing"] == ["wg0"], "24h: interfaces without vnstat history listed, invalid names dropped (%s)" % out["missing"])
out7 = M._bwm.bandwidth_history_from(data, "7d", NOW, {}, [])
p7 = {i["name"]: i for i in out7["interfaces"]}["eth0"]["points"]
hours = [p for p in p7 if p[1] == 3600]
check(len(hours) == 90, "7d: all hourly rows (%d)" % len(hours))
early = [p for p in p7 if p[1] != 3600]
check(early and all(p[0] + p[1] <= hours[0][0] for p in early), "7d: daily rows before the first hourly row")
check(all(a[0] + a[1] <= b[0] for a, b in zip(p7, p7[1:])), "7d: no overlapping points")
check(any(p[1] < 86400 for p in early), "7d: the partial day before the hourly rows is filled from the day total")
check(p7[0][0] + p7[0][1] > NOW - 7 * 86400, "7d: starts within the range")
o30 = M._bwm.bandwidth_history_from(data, "30d", NOW, {}, [])
p30 = {i["name"]: i for i in o30["interfaces"]}["eth0"]["points"]
check(29 <= len(p30) <= 31 and all(p[1] <= 86400 for p in p30), "30d: daily points (%d)" % len(p30))
ring = {"eth0": [[NOW - 600 + 10 * k, 10, 8000000, 800000] for k in range(60)], "wg0": [[NOW - 100, 10, 80, 8]]}
o1 = M._bwm.bandwidth_history_from(data, "1h", NOW, ring, ["eth0", "wg0"])
b1 = {i["name"]: i for i in o1["interfaces"]}
pts = b1["eth0"]["points"]
check(pts[-60:] == ring["eth0"], "1h: the 10 s ring is used as is")
check(pts[0][1] == 300 and all(p[0] + p[1] <= NOW - 600 for p in pts[:-60]), "1h: 5-minute rows only before the ring")
check(pts[0][0] + pts[0][1] > NOW - 3600, "1h: nothing older than an hour")
check("wg0" in b1 and o1["missing"] == [], "1h: ring-only interfaces (not in vnstat) still shown")
o_bad = M._bwm.bandwidth_history_from(data, "1y; rm", NOW, {}, [])
check(o_bad["range"] == "24h", "range: unknown -> 24h")
check(M._bwm.bandwidth_history_from(None, "7d", NOW, {}, ["eth0"])["missing"] == ["eth0"], "no vnstat data: all missing")

# _vnstat_data: missing binary, failure, timeout, cache, argv
calls = []
real_which, real_run = M.shutil.which, M.subprocess.run


class P:
    def __init__(self, rc, out, err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def run_ok(args, **k):
    calls.append((list(args), k.get("timeout")))
    return P(0, json.dumps(doc))


def reset():
    M._bwm._VNSTAT_CACHE.update(at=0.0, data=None, error="")


try:
    M.shutil.which = lambda n: None
    reset()
    d, err = M._bwm._vnstat_data()
    check(d is None and "not installed" in err, "vnstat missing -> hint")
    M.shutil.which = lambda n: "/usr/bin/vnstat"
    M.subprocess.run = run_ok
    reset()
    d, err = M._bwm._vnstat_data()
    check(d and "eth0" in d and err == "", "vnstat ok")
    check(calls == [(["vnstat", "--json"], M._bwm.VNSTAT_TIMEOUT)], "vnstat: fixed argv + timeout %s" % calls)
    M._bwm._vnstat_data()
    check(len(calls) == 1, "vnstat: cached for VNSTAT_TTL")
    M.subprocess.run = lambda a, **k: P(1, "", "Error: database not found")
    reset()
    d, err = M._bwm._vnstat_data()
    check(d is None and "database" in err, "vnstat failing -> error text")

    def to(a, **k):
        raise subprocess.TimeoutExpired(a, 8)
    M.subprocess.run = to
    reset()
    check(M._bwm._vnstat_data() == (None, "vnstat did not answer in time"), "vnstat timeout")
    M.subprocess.run = lambda a, **k: P(0, "{not json")
    reset()
    d, err = M._bwm._vnstat_data()
    check(d is None and "unreadable" in err, "vnstat garbage output")
finally:
    M.shutil.which, M.subprocess.run = real_which, real_run
    M.subprocess.run = run_ok
    reset()


# ── hits history ───────────────────────────────────────────────────────────
TMP = H.scratch
P_HITS = os.path.join(TMP, "sec-hits.json")
M.UFW_LOG = os.path.join(TMP, "ufw.log")
M._ids.SURICATA_EVE_LOG = os.path.join(TMP, "eve.json")
M._dec.CANARY_LOG = os.path.join(TMP, "opencanary.log")
T0 = float((int(time.time()) // 3600) * 3600 - 7200)   # an hour boundary 2 h ago - relative to the
#   real clock: SecurityMonitor.record() and the 24 h minute window use time.time() (a fixed date failed a day later)


def fresh():
    if os.path.exists(P_HITS):
        os.unlink(P_HITS)
    return M._sec.SecurityHits(path=P_HITS)


h = fresh()
check(h.add("fw", T0 + 5, 1, "198.51.100.1", now=T0 + 30), "add fw")
check(h.add("fw", T0 + 6, 2, "198.51.100.2", now=T0 + 30), "add fw (n=2)")
check(h.add("ids", T0 + 15, 1, "203.0.113.9", now=T0 + 30), "add ids")
check(h.add("cs", T0 + 30, 40, now=T0 + 30, event=False), "add cs (counter delta)")
check(h.add("ids", T0 + 14, 1, now=T0 + 30) and h.hw["ids"] == T0 + 15,
      "while running, an event slightly out of order still counts (high-water mark unchanged)")
h.ten[T0 + 10][2] -= 1; h.minute[T0][2] -= 1; h.hour[T0][2] -= 1
check(h.add("cs", T0 + 29, 1, now=T0 + 30, event=False), "counter deltas are not deduplicated")
check(not h.add("nope", T0, 1, now=T0 + 30), "unknown source refused")
check(not h.add("hp", T0 + 400, 1, now=T0 + 30), "future (> 2 min) refused")
check(not h.add("hp", T0 - 31 * 86400, 1, now=T0), "older than 30 days refused")
check(not h.add("hp", T0, 0, now=T0), "n <= 0 refused")
check(h.ten[T0] == [3, 0, 0, 0] and h.ten[T0 + 10] == [0, 0, 1, 0] and h.ten[T0 + 20] == [0, 1, 0, 0] and h.ten[T0 + 30] == [0, 40, 0, 0],
      "10 s buckets per source %s" % h.ten)
check(h.minute[T0] == [3, 41, 1, 0] and h.hour[T0] == [3, 41, 1, 0], "minute + hour buckets")
s = h.series("live", now=T0 + 35, geo={"198.51.100.2": {"iso": "NL", "country": "Netherlands"}})
check(s["step"] == 10 and len(s["points"]) == 60 and s["points"][-1][0] == T0 + 30, "live: 60 x 10 s ending now")
check([p[1:] for p in s["points"] if p[0] == T0] == [[3, 0, 0, 0]], "live: bucket values")
check(s["top"][s["points"].index([T0, 3, 0, 0, 0])] == ["198.51.100.2", "NL", "Netherlands", 2],
      "live: top source of the bucket with its country from the geo cache")
check([x["id"] for x in s["sources"]] == ["fw", "cs", "ids", "hp"] and all("label" in x and "on" in x for x in s["sources"]),
      "sources listed with label / on")
m1 = h.series("1h", now=T0 + 35)
check(m1["step"] == 60 and len(m1["points"]) == 60 and m1["points"][-1] == [T0, 3, 41, 1, 0] and "top" in m1, "1h: minutes + top")
d24 = h.series("24h", now=T0 + 35)
check(d24["step"] == 900 and len(d24["points"]) == 96 and d24["points"][-1][1:] == [3, 41, 1, 0] and "top" not in d24,
      "24h: 96 x 15 min, no top")
w7 = h.series("7d", now=T0 + 35)
check(w7["step"] == 3600 and len(w7["points"]) == 168 and w7["points"][-1] == [T0, 3, 41, 1, 0], "7d: 168 hours")
check(h.series("bogus", now=T0)["range"] == "live", "unknown range -> live")
# rollover
h.add("hp", T0 + 700, 1, "198.51.100.7", now=T0 + 700)
h.prune(T0 + 700)
check(T0 not in h.ten and T0 in h.minute, "rollover: 10 s buckets older than 10 min dropped, minutes kept")
h.prune(T0 + 2 * 86400)
check(T0 not in h.minute and T0 in h.hour, "rollover: minutes older than 24 h dropped, hours kept")
h.prune(T0 + 32 * 86400)
check(not h.hour and not h.minute, "rollover: hours older than 30 d dropped")
# per-bucket address cap
h = fresh()
for k in range(M._sec.SEC_HITS_IPS_PER_BUCKET + 50):
    h.add("fw", T0 + 1 + k * 0.001, 1, "198.51.100.%d-%d" % (k % 250, k), now=T0 + 5)
check(len(h.ten_ips[T0]) == M._sec.SEC_HITS_IPS_PER_BUCKET and h.ten[T0][0] == M._sec.SEC_HITS_IPS_PER_BUCKET + 50,
      "address cap per bucket; counts still complete")

# persistence
h = fresh()
now = time.time()
for k in range(3000):
    h.add("fw", now - 29 * 86400 + k * 830, 1, now=now)
h.add("ids", now - 50, 3, now=now)
check(h.save(), "save")
st = os.stat(P_HITS)
check(stat.S_IMODE(st.st_mode) == 0o600, "saved 0600")
check(st.st_size <= 200 * 1024, "file bounded (%d bytes)" % st.st_size)
check(not [f for f in os.listdir(TMP) if f.startswith(".sec-hits.")], "no temp files left")
h2 = M._sec.SecurityHits(path=P_HITS)
check(h2.minute == {k: v for k, v in h.minute.items() if any(v)} and h2.hour == {k: v for k, v in h.hour.items() if any(v)},
      "restart: minute + hour buckets restored")
check(h2.hw == h.hw, "restart: high-water marks restored")
check(not h2.add("ids", now - 50, 1, now=now), "restart: the tail re-read is not counted again")
check(not h2.add("ids", now - 51, 1, now=now), "restart: older re-read events are not counted again")
check(h2.add("ids", now - 49, 1, now=now), "restart: events after the last save are counted (recovered from the log)")
# worst case size: every minute and hour non-zero in every source
h = fresh()
for k in range(M._sec.SEC_HITS_MINUTES):
    h.minute[int(now // 60) * 60 - 60 * k] = [99999, 99999, 9999, 999]
for k in range(M._sec.SEC_HITS_HOURS):
    h.hour[int(now // 3600) * 3600 - 3600 * k] = [999999, 999999, 99999, 9999]
h.save()
check(os.path.getsize(P_HITS) <= 200 * 1024, "worst-case file <= 200 KB (%d)" % os.path.getsize(P_HITS))
check(len(M._sec.SecurityHits(path=P_HITS).minute) == M._sec.SEC_HITS_MINUTES, "worst case loads back")
# corrupt / foreign
for content in ("{broken", "[]", json.dumps({"v": 2}), json.dumps({"v": 1, "sources": ["fw"], "minute": []}),
                json.dumps({"v": 1, "sources": list(M._sec.SEC_HITS_IDS), "minute": [[1, "x", 0, 0, 0]]}),
                json.dumps({"v": 1, "sources": list(M._sec.SEC_HITS_IDS), "minute": [[60, -1, 0, 0, 0]]})):
    with open(P_HITS, "w") as f:
        f.write(content)
    hc = M._sec.SecurityHits(path=P_HITS)
    check(not hc.minute and not hc.hour and hc.hw["fw"] == 0, "corrupt/foreign file ignored: %s" % content[:40])
with open(P_HITS, "w") as f:
    json.dump({"v": 1, "sources": list(M._sec.SEC_HITS_IDS), "hw": {"fw": now + 99999},
               "minute": [[int(now // 60) * 60 + 6000, 1, 0, 0, 0], [61, 1, 0, 0, 0]], "hour": []}, f)
hc = M._sec.SecurityHits(path=P_HITS)
check(not hc.minute and hc.hw["fw"] == 0, "future / misaligned rows and a future high-water mark dropped")

# parsers
ok = M._sec._sec_hits_eve_line(b'{"timestamp":"2026-12-05T03:15:00.123456-0500","event_type":"alert",'
                          b'"src_ip":"192.168.50.20","dest_ip":"203.0.113.9","alert":{"signature":"x"}}')
check(ok and ok[1] == "203.0.113.9" and abs(ok[0] - 1796458500.123456) < 1, "eve: alert, external party = public end %s" % (ok,))
check(M._sec._sec_hits_eve_line(b'{"event_type":"alert","src_ip":"198.51.100.4","dest_ip":"192.168.50.2",'
                           b'"timestamp":"2026-12-05T03:15:00+00:00"}')[1] == "198.51.100.4", "eve: inbound -> source")
check(M._sec._sec_hits_eve_line(b'{"event_type":"flow","timestamp":"2026-12-05T03:15:00+00:00"}') is None, "eve: non-alert skipped")
check(M._sec._sec_hits_eve_line(b'{"event_type":"alert" broken') is None, "eve: broken JSON skipped")
check(M._sec._sec_hits_eve_line(b'{"event_type":"alert","timestamp":"nope"}') is None, "eve: bad timestamp skipped")
c = M._sec._sec_hits_canary_line(b'{"src_host":"198.51.100.8","logtype":4002,"local_time_adjusted":"2026-12-05 03:15:00.5"}')
check(c and c[1] == "198.51.100.8" and c[0] == time.mktime(time.strptime("2026-12-05 03:15:00", "%Y-%m-%d %H:%M:%S")),
      "canary: event")
check(M._sec._sec_hits_canary_line(b'{"src_host":"198.51.100.8","logtype":1001,"local_time_adjusted":"2026-12-05 03:15:00"}') is None,
      "canary: bookkeeping skipped")
check(M._sec._sec_hits_canary_line(b'{"src_host":"","logtype":4002,"local_time_adjusted":"2026-12-05 03:15:00"}') is None,
      "canary: no source skipped")
nft = json.dumps({"nftables": [{"metainfo": {}},
    {"counter": {"family": "ip", "table": "crowdsec", "name": "processed", "packets": 999}},
    {"counter": {"family": "ip", "table": "crowdsec", "name": "crowdsec-blacklists-cscli", "packets": 10}},
    {"counter": {"family": "ip6", "table": "crowdsec6", "name": "crowdsec6-blacklists-CAPI", "packets": 5}},
    {"counter": {"family": "inet", "table": "other", "name": "blacklists-x", "packets": 7}}]})
check(M._sec._sec_hits_nft_packets(nft) == 15, "nft: CrowdSec blacklist counters only")
chain = json.dumps({"nftables": [{"rule": {"expr": [{"match": {}}, {"counter": {"packets": 3}}, {"drop": None}]}},
                                 {"rule": {"expr": [{"counter": {"packets": 100}}, {"accept": None}]}}]})
check(M._sec._sec_hits_nft_packets(chain) == 3, "nft: range-ban chain drop counters")
check(M._sec._sec_hits_nft_packets('{"nftables":[]}') is None and M._sec._sec_hits_nft_packets("x") is None, "nft: nothing -> None")

# tail follower
LOG = os.path.join(TMP, "follow.log")
with open(LOG, "wb") as f:
    f.write(b"old-1\nold-2\nold-3\n")
tf = M._sec._TailFollow(LOG, 9)
check(tf.read() == [b"old-3"], "tail: first read backfills, partial first line dropped")
check(tf.read() == [], "tail: nothing new")
with open(LOG, "ab") as f:
    f.write(b"new-1\nnew-")
check(tf.read() == [b"new-1"], "tail: only complete lines")
with open(LOG, "ab") as f:
    f.write(b"2\n")
check(tf.read() == [b"new-2"], "tail: the partial line completes later")
os.rename(LOG, LOG + ".1")
with open(LOG, "wb") as f:
    f.write(b"rot-1\n")
check(tf.read() == [b"rot-1"], "tail: rotation restarts at the new file")
with open(LOG, "wb") as f:
    f.write(b"t\n")
check(tf.read() == [b"t"], "tail: truncation restarts at 0")
os.unlink(LOG)
check(tf.read() is None, "tail: missing file -> None")
real_max = M._sec.SEC_HITS_TAIL_MAX
M._sec.SEC_HITS_TAIL_MAX = 12
with open(LOG, "wb") as f:
    f.write(b"")
tf = M._sec._TailFollow(LOG, 0)
tf.read()
with open(LOG, "ab") as f:
    f.write(b"aaaa\nbbbb\ncccc\ndddd\n")
check(tf.read() == [b"cccc", b"dddd"], "tail: a burst bigger than the cap skips ahead")
M._sec.SEC_HITS_TAIL_MAX = real_max

# tick: eve + canary + nft deltas
with open(M._ids.SURICATA_EVE_LOG, "w") as f:
    f.write("")
with open(M._dec.CANARY_LOG, "w") as f:
    f.write("")
h = fresh()
nft_vals = iter([100, 160])
h._read_cs = lambda: next(nft_vals)
h.tick(now=T0)
ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(T0 + 3)) + time.strftime("%z", time.localtime(T0 + 3))
with open(M._ids.SURICATA_EVE_LOG, "a") as f:
    f.write('{"timestamp":"%s","event_type":"alert","src_ip":"198.51.100.3","dest_ip":"192.168.50.2"}\n' % ts)
    f.write('{"timestamp":"%s","event_type":"dns"}\n' % ts)
with open(M._dec.CANARY_LOG, "a") as f:
    f.write('{"src_host":"198.51.100.5","logtype":2000,"local_time_adjusted":"%s"}\n'
            % time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(T0 + 4)))
h.tick(now=T0 + 9)
check(h.ten.get(T0) == [0, 60, 1, 1], "tick: eve alert, canary event, CrowdSec delta counted %s" % h.ten.get(T0))
check(h.active["ids"] and h.active["hp"] and h.active["cs"], "tick: sources marked active")

# SecurityMonitor feeds the fw source
mon = M._sec.SecurityMonitor()
hits_before = M._sec.get_security_hits
M._sec._SEC_HITS = h
mon.record(T0 + 5, "198.51.100.77", "192.0.2.1", "22", "TCP", {"iso": "NL", "country": "Netherlands", "city": "",
                                                               "lat": None, "lon": None})
check(h.minute.get(T0)[0] == 1, "SecurityMonitor.record counts a firewall hit")

# ── endpoints ──────────────────────────────────────────────────────────────
for path in ("/api/security/hits?range=24h", "/api/bandwidth/history?range=7d"):
    r = H.request("GET", path)
    check(r.status == 401, "%s: 401 without a session" % path)
    r = H.request("GET", path, role="viewer")
    check(r.status == 200 and r.json.get("ok"), "%s: viewer 200 (%s)" % (path, r.status))
r = H.request("GET", "/api/security/hits?range=7d", role="admin")
check(r.status == 200 and len(r.json["points"]) == 168 and r.json["step"] == 3600, "hits endpoint: 7d shape")
r = H.request("GET", "/api/security/hits?range=../../x", role="admin")
check(r.status == 200 and r.json["range"] == "live", "hits endpoint: unknown range -> live")


def rebased(o, delta):
    """The fixture moved in time by delta seconds: every "timestamp" shifted and its
    date/time siblings recomputed (the endpoint measures ranges from the real clock)."""
    if isinstance(o, list):
        return [rebased(x, delta) for x in o]
    if not isinstance(o, dict):
        return o
    out = {k: rebased(v, delta) for k, v in o.items()}
    if isinstance(out.get("timestamp"), (int, float)):
        out["timestamp"] = int(out["timestamp"] + delta)
        lt = time.localtime(out["timestamp"])
        if isinstance(out.get("date"), dict):
            out["date"] = dict(out["date"], year=lt.tm_year, month=lt.tm_mon, **({"day": lt.tm_mday} if "day" in out["date"] else {}))
        if isinstance(out.get("time"), dict):
            out["time"] = dict(out["time"], hour=lt.tm_hour, minute=lt.tm_min)
    return out


doc = rebased(doc, (int(time.time()) // 300) * 300 - UPD)
M._bwm._VNSTAT_CACHE.update(at=0.0, data=None, error="")
M.shutil.which = lambda n: "/usr/bin/vnstat"          # CI runners have no vnstat; run_ok answers with the fixture
r = H.request("GET", "/api/bandwidth/history?range=24h", role="admin")
check(r.status == 200 and r.json["available"] and {i["name"] for i in r.json["interfaces"]} >= {"eth0", "eth1"},
      "bandwidth history endpoint: vnstat series (%s)" % r.json.get("error"))
check(all(len(p) == 4 for i in r.json["interfaces"] for p in i["points"]), "bandwidth history: [t, dur, rx, tx] points")
r = H.request("GET", "/api/bandwidth/history?range=%3Bid", role="admin")
check(r.json["range"] == "24h", "bandwidth history: unknown range -> 24h")

# ── Security > Timeline time filter (3.5.0): ?since=&until= on /api/security + /api/security/suricata ──
now_ = time.time()
mon_ = M._sec.SecurityMonitor()
for k_ in range(300):     # one block every 60 s for the last 5 h
    mon_.events.append({"ts": now_ - 18000 + k_ * 60, "src": "203.0.113.%d" % (k_ % 200 + 1), "port": 22, "proto": "TCP"})
M._sec._SECURITY = mon_
w0, w1 = int(now_ - 3600), int(now_ - 2700)           # one 15 min bucket an hour ago
r = H.request("GET", "/api/security?since=%d&until=%d" % (w0, w1), role="viewer")
evs = r.json.get("events") or []
check(r.status == 200 and evs and all(w0 <= e["ts"] < w1 for e in evs) and len(evs) == r.json["count"] == 15
      and evs == sorted(evs, key=lambda e: -e["ts"]), "timeline window: exactly the bucket's firewall blocks, newest first (%s)" % len(evs))
check(r.json["complete"] is True and r.json["truncated"] is False, "timeline window: complete, not truncated")
r = H.request("GET", "/api/security", role="viewer")
check(r.status == 200 and len(r.json["events"]) == 50 and "series" in r.json, "no window: the snapshot as before")
mon_.events.clear()
for k_ in range(M._sec.SECURITY_MAX_EVENTS):    # a busy router: the newest 400 cover only the last ~7 min
    mon_.events.append({"ts": now_ - 400 + k_, "src": "203.0.113.9", "port": 23, "proto": "TCP"})
r = H.request("GET", "/api/security?since=%d&until=%d" % (now_ - 900, now_ + 1), role="viewer")
check(r.json["complete"] is False and r.json["oldest_kept"] > now_ - 900 and r.json["truncated"] is True
      and len(r.json["events"]) == M._sec.SECURITY_WINDOW_EVENTS, "timeline window: busy router -> partial + capped at 200, flagged")
for q_, why in (("since=%d" % w0, "since alone"), ("until=%d" % w1, "until alone"), ("since=abc&until=1", "not a number"),
                ("since=%d&until=%d" % (w1, w0), "until before since"), ("since=%d&until=%d" % (w0, w0), "empty window"),
                ("since=%d&until=%d" % (now_ - 90000, now_), "longer than 24 h"),
                ("since=%d&until=%d" % (now_ - 9 * 86400, now_ - 9 * 86400 + 60), "older than 48 h"),
                ("since=%d&until=%d" % (now_ + 3600, now_ + 7200), "in the future"),
                ("since=nan&until=inf", "nan / inf"), ("since=1e400&until=1e401", "overflow"),
                ("since=" + "1" * 30 + "&until=2", "too long")):
    for path_ in ("/api/security", "/api/security/suricata"):
        r = H.request("GET", "%s?%s" % (path_, q_), role="viewer")
        check(r.status == 400 and not r.json.get("ok"), "%s window refused: %s (%s)" % (path_, why, r.status))
r = H.request("GET", "/api/security?since=%d&until=%d" % (w0, w1))
check(r.status == 401, "timeline window: 401 without a session")
with open(M._ids.SURICATA_EVE_LOG, "w") as f:
    for k_ in range(120):
        ts_ = datetime.datetime.fromtimestamp(now_ - 7200 + k_ * 60, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000+0000")
        f.write(json.dumps({"timestamp": ts_, "event_type": "alert", "src_ip": "198.51.100.7", "dest_ip": "192.0.2.1",
                            "alert": {"signature": "ET TEST %d" % k_, "signature_id": k_, "severity": 2}}) + "\n")
r = H.request("GET", "/api/security/suricata?since=%d&until=%d" % (w0, w1), role="viewer")
al = r.json.get("alerts") or []
check(r.status == 200 and len(al) == 15 and all(w0 <= a["ts"] < w1 for a in al) and r.json["count"] == 15,
      "timeline window: exactly the bucket's IDS alerts (%s %s)" % (len(al), {k_: v_ for k_, v_ in r.json.items() if k_ != "alerts"}))
r = H.request("GET", "/api/security/suricata", role="viewer")
check(r.status == 200 and len(r.json["alerts"]) == 30 and "top" in r.json, "suricata without a window: newest 30 + top, as before")

import route_policy  # noqa: E402
check("GET /api/security/hits" in route_policy.VIEWER_OK and "GET /api/bandwidth/history" in route_policy.VIEWER_OK,
      "route_policy: both endpoints classified viewer-readable")

H.close()
print("graphs_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
