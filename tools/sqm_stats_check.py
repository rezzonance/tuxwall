#!/usr/bin/env python3
"""Bandwidth > Traffic Shaping back end (3.5.0), www/includes/api_server.py,
in the loopback harness (tools/api_harness.py: fail-closed sandbox, no writes
outside a temp dir):

  python3 tools/sqm_stats_check.py

CAKE parser: `tc -s -j qdisc` and the text output (sanitised shapes of a live
router: tools/fixtures/cake-{egress,ingress}.{json,txt}), both directions,
JSON == text, a one-tin qdisc, JSON without per-tin data (-> text), no table,
SQM off / no tc / bad device names. Collector: baselines, interval deltas,
re-created qdiscs and counter resets (never a delta), one side shaped,
shaping off (no rows), WAN throughput (and the CAKE fallback), latency join.
1 min buckets, rollover, bounds, the 1 h / 24 h views, persistence (atomic,
0600, size on a busy day, restart round trip) and corrupt / foreign /
oversized files ignored. Bufferbloat: ping parser, phase windows (progress,
throughput, time), median / p95 / loss, grades at every threshold, the speed
test's own latency as the fallback. The guided test end to end with FAKE
ping / speedtest / tc / bash binaries in a temp dir (never the real ones:
the start + lock are unchanged, shaping is restored, each run is stored in a
bounded 0600 history); the test with shaping on ({"shaped": true}: no tc
del / replace / add and no SQM script, refused while shaping is off, stored
with shaped: true). Suggested limits (line-speed runs of the last 30 days
only; no big cut from a single run, disagreeing runs or a run that could not
fill the line; raising as before; 3.5.2: only runs of the newest run's
engine, no 3.5.0 built-in runs, built-in runs never lower a download limit
above 1 Gbit/s, notes follow the newest run and are said once). Endpoints: 401
without a session, viewer-readable, range validated; the start body strictly
validated (admin + CSRF as before, one test at a time); route_policy.
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time

REAL_KILL = os.kill          # the sandbox blocks os.kill; the fake binaries' PIDs may be signalled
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


H = api_harness.Harness(name="api_server_sqm_stats")
M = H.mod
S = M._sqm          # Traffic Shaping lives in www/includes/sqm.py (3.6.0 split)
TMP = H.scratch
FIX = os.path.join(ROOT, "tools", "fixtures")
check(S.SQM_STATS_FILE == os.path.join(TMP, "sqm-stats.json") and S.SQM_TESTS_FILE == os.path.join(TMP, "sqm-tests.json"),
      "harness: state files in the scratch dir")


def fixture(name):
    with open(os.path.join(FIX, name)) as f:
        return f.read()


# ── parser ─────────────────────────────────────────────────────────────────
snaps = {}
for side, opts_want in (("egress", {"bandwidth": 271_000_000, "flowmode": "dual-srchost", "ack_filter": "enabled"}),
                        ("ingress", {"bandwidth": 2_155_000_000, "flowmode": "dual-dsthost", "ack_filter": "disabled"})):
    arr = json.loads(fixture("cake-%s.json" % side))
    j = S.sqm_cake_from_json(next(q for q in arr if q.get("kind") == "cake"))
    t = S.sqm_cake_from_text(fixture("cake-%s.txt" % side))
    snaps[side] = j
    check(j and t and j["options"] == t["options"], "%s: JSON options == text options" % side)
    o = j["options"]
    check(all(o[k] == v for k, v in opts_want.items()) and o["diffserv"] == "diffserv3" and o["nat"] and not o["wash"]
          and o["split_gso"] and o["rtt_us"] == 100000 and o["atm"] == "noatm" and o["overhead"] == 18 and o["mpu"] == 64,
          "%s: options %s" % (side, o))
    check([x["name"] for x in j["tins"]] == ["Bulk", "Best Effort", "Voice"] == [x["name"] for x in t["tins"]],
          "%s: three named tins (JSON: by diffserv mode, text: table header)" % side)
    exact = ("bytes", "pkts", "drops", "marks", "ack", "backlog", "flows")
    check(all(a[k] == b[k] for a, b in zip(j["tins"], t["tins"]) for k in exact),
          "%s: per-tin counters identical in JSON and text" % side)
    check(all(abs(a[k] - b[k]) <= max(10, a[k] * 0.01) for a, b in zip(j["tins"], t["tins"]) for k in ("av_us", "pk_us", "thresh")),
          "%s: delays / thresholds equal within the text rounding" % side)
    check(j["handle"] == t["handle"] and j["handle"].endswith(":") and j["bytes"] == t["bytes"] and j["drops"] == t["drops"],
          "%s: handle + totals" % side)
check(snaps["egress"]["tins"][1]["ack"] > 0 and snaps["ingress"]["tins"][1]["drops"] > 0,
      "fixtures: ACK-filter drops on egress, drops on ingress")

one = {"kind": "cake", "handle": "1:", "root": True, "options": {"bandwidth": 0, "diffserv": "besteffort"},
       "tins": [{"sent_bytes": 5, "sent_packets": 1, "drops": 0, "ecn_mark": 2, "ack_drops": 0, "avg_delay_us": 3,
                 "peak_delay_us": 9, "backlog_bytes": 0, "sparse_flows": 1, "bulk_flows": 0, "unresponsive_flows": 0}]}
s1 = S.sqm_cake_from_json(one)
check(s1["options"]["bandwidth"] is None and [x["name"] for x in s1["tins"]] == ["Best Effort"] and s1["tins"][0]["marks"] == 2,
      "one-tin besteffort, unlimited bandwidth")
s4 = S.sqm_cake_from_json(dict(one, options={"diffserv": "diffserv8"}, tins=one["tins"] * 8))
check([x["name"] for x in s4["tins"]] == ["Tin %d" % i for i in range(8)], "diffserv8: generic tin names")
check(S.sqm_cake_from_json(dict(one, tins=None))["tins"] is None, "JSON without per-tin data -> tins None (text fallback)")
check(S.sqm_cake_from_json({"kind": "fq_codel"}) is None and S.sqm_cake_from_json("x") is None, "not CAKE -> None")
check(S.sqm_cake_from_text("qdisc fq_codel 0: root refcnt 2 limit 10240p\n Sent 1 bytes 1 pkt (dropped 0, overlimits 0)") is None,
      "text: no CAKE -> None")
bare = S.sqm_cake_from_text("qdisc cake 8001: root refcnt 2 bandwidth unlimited besteffort triple-isolate nonat wash "
                            "ack-filter-aggressive no-split-gso rtt 20ms raw\n Sent 10 bytes 2 pkt (dropped 1, overlimits 0)")
check(bare and bare["tins"] == [] and bare["drops"] == 1 and bare["options"]["ack_filter"] == "aggressive"
      and bare["options"]["raw"] and bare["options"]["rtt_us"] == 20000 and bare["options"]["flowmode"] == "triple-isolate"
      and bare["options"]["wash"] and not bare["options"]["split_gso"], "text: header only (no table) %s" % bare)
ing_txt = fixture("cake-ingress.txt").replace("                   Bulk  Best Effort        Voice", "  x")
check([x["name"] for x in S.sqm_cake_from_text(ing_txt)["tins"]] == ["Bulk", "Best Effort", "Voice"],
      "text: unreadable header -> names by diffserv mode")
check(S._sqm_unit("16937Kbit", S._SQM_RATE_UNITS) == 16_937_000 and S._sqm_unit("2.25ms", S._SQM_TIME_UNITS) == 2250
      and S._sqm_unit("12Kb", S._SQM_SIZE_UNITS) == 12288 and S._sqm_unit("bogus", S._SQM_TIME_UNITS) == 0
      and S._sqm_unit("5parsecs", S._SQM_TIME_UNITS) == 0, "units")

# sqm_read_cake: which tc output it takes
real_tc = S._sqm_tc
calls = []


def fake_tc(outputs):
    def run(args, timeout=5):
        calls.append(" ".join(args))
        return outputs.get("json" if "-j" in args else "text")
    return run


try:
    S._sqm_tc = fake_tc({"json": fixture("cake-egress.json"), "text": "x"})
    r = S.sqm_read_cake("enp5s0")
    check(r and r["options"]["bandwidth"] == 271_000_000 and calls == ["-s -j qdisc show dev enp5s0"], "read: JSON only")
    calls.clear()
    nojs = json.loads(fixture("cake-egress.json"))
    for q in nojs:
        q.pop("tins", None)
    S._sqm_tc = fake_tc({"json": json.dumps(nojs), "text": fixture("cake-egress.txt")})
    r = S.sqm_read_cake("enp5s0")
    check(r and len(r["tins"]) == 3 and len(calls) == 2, "read: CAKE JSON without tins -> text parser")
    S._sqm_tc = fake_tc({"json": "not json", "text": fixture("cake-ingress.txt")})
    check(S.sqm_read_cake("ifb4wan")["options"]["bandwidth"] == 2_155_000_000, "read: no JSON support -> text parser")
    S._sqm_tc = fake_tc({"json": '[{"kind":"fq_codel","handle":"0:","root":true}]', "text": fixture("cake-egress.txt")})
    check(S.sqm_read_cake("eth0") is None, "read: SQM off (no CAKE root) -> None")
    S._sqm_tc = fake_tc({"json": None, "text": None})
    check(S.sqm_read_cake("eth0") is None, "read: tc fails / device gone -> None")
    calls.clear()
    check(S.sqm_read_cake("eth0; rm -rf /") is None and S.sqm_read_cake("") is None and not calls,
          "read: bad device names never reach tc")
finally:
    S._sqm_tc = real_tc
r = H.request("GET", "/api/status")      # (warm the harness; unrelated)


# ── collector: deltas, resets, states ──────────────────────────────────────
def snap(handle="800b:", n=3, scale=1, delays=(10, 400, 20), **over):
    tins = []
    for k in range(n):
        t = {"name": "T%d" % k, "bytes": 1000 * (k + 1) * scale, "pkts": 10 * (k + 1) * scale, "drops": 1 * scale,
             "marks": 2 * scale, "ack": 3 * scale, "av_us": delays[k % 3], "pk_us": delays[k % 3] * 3,
             "sp_us": 0, "backlog": 100, "flows": 2, "thresh": 1}
        t.update(over)
        tins.append(t)
    return {"handle": handle, "options": {"bandwidth": 100_000_000}, "bytes": 0, "packets": 0, "drops": 0,
            "overlimits": 0, "backlog": 0, "tins": tins}


T0 = 1796497200.0                      # an hour boundary
P = S.SQM_STATS_FILE


def fresh():
    if os.path.exists(P):
        os.unlink(P)
    return S.SqmStats(path=P)


st = fresh()
LAT = {"ts": T0, "avg_ms": 12.5, "max_ms": 30.0, "loss_pct": 0.0, "jitter_ms": 1.25}
check(st.tick(T0, {"down": snap(), "up": snap()}, (0, 0), LAT) is None and st.meta["state"] == "on",
      "tick: first reading is a baseline")
row = st.tick(T0 + 10, {"down": snap(scale=3), "up": snap(scale=2)}, (12_500_000, 1_250_000), dict(LAT, ts=T0 + 9))
check(row and row[0] == T0 and row[1] == 10 and row[2] == 10_000_000 and row[3] == 1_000_000,
      "tick: row start/duration + WAN throughput from the byte counters %s" % (row[:4],))
dn, up = row[8], row[9]
check(dn[0] == [2000, 4000, 6000] and dn[1] == [20, 40, 60] and dn[2] == 6 and dn[3] == 12 and dn[4] == 18,
      "tick: per-tin bytes / packets, drops / marks / ACK drops summed over tins %s" % (dn,))
check(dn[5] == [10, 400, 20] and dn[6] == [30, 1200, 60] and dn[7] == 300 and dn[8] == 6, "tick: delays, backlog, flows")
check(up[0] == [1000, 2000, 3000], "tick: upload side independent")
check(row[4] == 12.5 and row[5] == 30.0 and row[6] == 1.25 and row[7] == 0.0, "tick: latency sample joined")
row = st.tick(T0 + 20, {"down": snap(scale=4), "up": snap(scale=3)}, (12_500_000, 1_250_000), dict(LAT, ts=T0 - 30))
check(row[4] is None and row[2] == 0, "tick: a stale latency sample is not joined; idle WAN -> 0")
row = st.tick(T0 + 30, {"down": snap(handle="800c:", scale=1), "up": snap(scale=4)}, None, None)
check(row and row[8] is None and row[9] is not None, "tick: new handle (qdisc re-created) -> no delta for that side")
check(row[3] == int(round(sum(snap(scale=4)["tins"][k]["bytes"] - snap(scale=3)["tins"][k]["bytes"] for k in range(3)) * 8 / 10)),
      "tick: without WAN counters the throughput is what went through the shapers")
row = st.tick(T0 + 40, {"down": snap(handle="800c:", scale=0), "up": snap(scale=5)}, None, None)
check(row[8] is None, "tick: a counter going down -> new baseline, never a negative delta")
row = st.tick(T0 + 50, {"down": snap(handle="800c:", n=4, scale=1), "up": snap(scale=6)}, None, None)
check(row[8] is None, "tick: tin count changed -> new baseline")
row = st.tick(T0 + 60, {"down": None, "up": snap(scale=7)}, None, None)
check(row and row[8] is None and st.meta["state"] == "partial" and "down" not in st.meta["cake"], "tick: one side shaped -> partial")
n_live = len(st.live)
check(st.tick(T0 + 70, {"down": None, "up": None}, None, None) is None and st.meta["state"] == "off" and len(st.live) == n_live,
      "tick: shaping off -> no row")
check(st.tick(T0 + 80, {"down": snap(), "up": snap()}, None, None) is None, "tick: shaping back -> baseline first")
check(st.tick(T0 + 200, {"down": snap(scale=2), "up": snap(scale=2)}, None, None) is None, "tick: a gap > 30 s -> baseline")
lat_lost = dict(LAT, ts=T0 + 209, loss_pct=100.0, avg_ms=0.0, max_ms=0.0)
row = st.tick(T0 + 210, {"down": snap(scale=3), "up": snap(scale=3)}, None, lat_lost)
check(row[4] is None and row[7] == 100.0, "tick: a sample with 100 % loss -> no latency, loss kept")

# ── buckets / bounds / views ───────────────────────────────────────────────
st = fresh()
k = 0
st.tick(T0, {"down": snap(scale=0), "up": snap(scale=0)}, (0, 0), None)
for i in range(1, 26 * 360 + 1):
    st.tick(T0 + i * 10, {"down": snap(scale=i), "up": snap(scale=i)}, (i * 125_000, i * 12_500),
            dict(LAT, ts=T0 + i * 10, avg_ms=10.0 + (i % 6)))
check(len(st.live) == S.SQM_STATS_LIVE_N, "memory: 1 h of 10 s rows (%d)" % len(st.live))
check(len(st.mins) <= S.SQM_STATS_MIN_N + 1 and min(st.mins) >= T0 + 26 * 3600 - 60 * (S.SQM_STATS_MIN_N + 1),
      "memory: 24 h of 1 min rows (%d)" % len(st.mins))
m = st.mins[T0 + 3 * 3600]
check(m[0] == T0 + 3 * 3600 and m[1] == 60 and m[8][0] == [6 * 1000, 6 * 2000, 6 * 3000] and m[8][2] == 18,
      "minute: bytes / drops summed over its six 10 s rows %s" % (m[8][:3],))
check(m[2] == 100_000 and m[4] == round(sum(10.0 + ((360 + j) % 6) for j in range(0, 6)) / 6, 1), "minute: rates + latency averaged")
check(m[8][6] == [30, 1200, 60] and m[8][7] == 300, "minute: peak delay / backlog = maximum")
now = T0 + 26 * 3600 + 5
v = st.view("live", now=now)
check(v["range"] == "live" and v["step"] == 10 and 59 <= len(v["points"]) <= 61 and v["state"] == "on", "view live: 10 min of 10 s rows")
v = st.view("1h", now=now)
check(355 <= len(v["points"]) <= 361 and v["points"][-1][0] <= now, "view 1h: 10 s rows")
v = st.view("24h", now=now)
check(v["step"] == 300 and 287 <= len(v["points"]) <= 289 and all(p[1] == 300 for p in v["points"]), "view 24h: 5 min buckets")
b = v["points"][100]
check(b[8][0] == [30 * 1000, 30 * 2000, 30 * 3000], "view 24h: a 5 min bucket sums its 30 rows")
check(st.view("bogus", now=now)["range"] == "live", "view: unknown range -> live")
check(v["limits"]["down"] == 100_000_000 and v["tins"]["down"] == ["T0", "T1", "T2"], "view: limits from the CAKE bandwidth, tin names")
v = st.view("24h", now=now, conf={"down_mbit": 5})
check(v["limits"]["down"] == 100_000_000, "view: CAKE bandwidth wins over sqm.conf")

# ── persistence ────────────────────────────────────────────────────────────
st.save(now=now)
mode = stat.S_IMODE(os.stat(P).st_mode)
size = os.path.getsize(P)
check(mode == 0o600, "save: 0600 (%o)" % mode)
check(not [f for f in os.listdir(TMP) if f.startswith(".sqm-stats")], "save: atomic (no temp file left)")
check(size <= S.SQM_STATS_FILE_MAX, "save: %d bytes for 24 h (<= %d)" % (size, S.SQM_STATS_FILE_MAX))
real_time = M.time.time
M.time.time = lambda: now + 30
try:
    st2 = S.SqmStats(path=P)
finally:
    M.time.time = real_time
check(len(st2.mins) >= S.SQM_STATS_MIN_N - 1 and st2.meta["tins"]["down"] == ["T0", "T1", "T2"], "load: minutes + tin names back")
a, b2 = st._minute_rows()[-10], st2.mins[st._minute_rows()[-10][0]]
check(b2[8][0] == [-(-x // 1024) * 1024 for x in a[8][0]] and b2[8][2:5] == a[8][2:5] and b2[8][5:7] == a[8][5:7]
      and b2[2] == a[2] // 1000 * 1000 and b2[8][1] is None, "load: values round-trip (KiB / kbit/s units)")
v2 = st2.view("1h", now=now + 30)
check(57 <= len(v2["points"]) <= 61 and all(p[1] == 60 for p in v2["points"]), "after a restart: 1h shows the persisted minutes")
# busy day: every tin moving lots of bytes, delays in the ms -> still under the cap
busy = fresh()
busy.tick(T0, {"down": snap(scale=0), "up": snap(scale=0)}, (0, 0), None)
big = 10 ** 9
for i in range(1, 24 * 360 + 1):
    s_ = snap(scale=i * big // 1000, delays=(12345, 54321, 9999))
    busy.tick(T0 + i * 10, {"down": s_, "up": s_}, (i * 3 * 10 ** 9, i * 4 * 10 ** 8), dict(LAT, ts=T0 + i * 10, avg_ms=123.4))
busy.save(now=T0 + 24 * 3600)
check(os.path.getsize(P) <= S.SQM_STATS_FILE_MAX, "save: busy day %d bytes <= cap" % os.path.getsize(P))
S.SQM_STATS_FILE_MAX, cap = 20_000, S.SQM_STATS_FILE_MAX
busy.dirty = True
busy.save(now=T0 + 24 * 3600)
S.SQM_STATS_FILE_MAX = cap
doc = json.load(open(P))
check(os.path.getsize(P) <= 20_000 and doc["rows"] and doc["rows"][-1][0] == S.SQM_STATS_MIN_N - 1,
      "save: over the cap -> the oldest minutes go first, the newest stay")
for name, body in (("garbage", b"\x00\xffnot json"), ("foreign", b'{"v": 2, "step": 60}'), ("list", b"[1, 2]"),
                   ("bad row", json.dumps({"v": 1, "step": 60, "base": 60, "tins": {}, "rows": [[1, 2]]}).encode()),
                   ("bad dir", json.dumps({"v": 1, "step": 60, "base": 60, "tins": {},
                                           "rows": [[1, 2, 3, None, None, None, None, [[1], 0], None]]}).encode()),
                   ("bad tins", json.dumps({"v": 1, "step": 60, "base": 60, "tins": {"sideways": []}, "rows": []}).encode()),
                   ("negative", json.dumps({"v": 1, "step": 60, "base": 60, "tins": {},
                                            "rows": [[1, -5, 3, None, None, None, None, None, None]]}).encode()),
                   ("oversized", b" " * (S.SQM_STATS_READ_MAX + 10))):
    with open(P, "wb") as f:
        f.write(body)
    s3 = S.SqmStats(path=P)
    check(not s3.mins and s3.load() is False, "load: %s file ignored" % name)
old = {"v": 1, "step": 60, "base": 60, "tins": {}, "rows": [[0, 1, 1, None, None, None, None, None, None]]}
with open(P, "w") as f:
    json.dump(old, f)
check(not S.SqmStats(path=P).mins, "load: rows older than 24 h dropped")
os.unlink(P)
check(S.SqmStats(path=P).load() is False, "load: missing file is fine")
src = open(os.path.join(ROOT, "www", "includes", "api_server.py")).read()
check("start_sqm_stats()" in src.split("def main():")[1], "main starts the collector")
check("_SQM_STATS.save()" in src.split("def _self_restart")[1].split("\ndef ")[0], "reload saves the history first")
loop = open(os.path.join(ROOT, "www", "includes", "sqm.py")).read().split("def _sqm_stats_loop")[1].split("\ndef ")[0]
check("last_err > 3600" in loop and "SQM_STATS_SAVE_EVERY" in loop, "loop: errors rate-limited, saves every 2 min")

# ── bufferbloat maths ──────────────────────────────────────────────────────
for added, g in ((0, "A+"), (4.9, "A+"), (5, "A"), (29.9, "A"), (30, "B"), (59.9, "B"), (60, "C"), (199.9, "C"),
                 (200, "D"), (399.9, "D"), (400, "F"), (5000, "F"), (None, None)):
    check(S.sqm_grade(added) == g, "grade %s -> %s (got %s)" % (added, g, S.sqm_grade(added)))
check(S.sqm_parse_ping_line("[1733412345.123456] 64 bytes from 192.0.2.1: icmp_seq=1 ttl=57 time=11.2 ms")
      == (1733412345.123456, 11.2), "ping: reply line")
check(S.sqm_parse_ping_line("[1733412346.5] no answer yet for icmp_seq=2") == (1733412346.5, None), "ping: -O lost line")
check(S.sqm_parse_ping_line("[1.0] 64 bytes from x: icmp_seq=3 ttl=1 time<1 ms") == (1.0, 1.0), "ping: time<1")
check(S.sqm_parse_ping_line("PING 192.0.2.1 56(84) bytes") is None and S.sqm_parse_ping_line(None) is None, "ping: other lines")
ls = S._sqm_lat_stats([10, 11, 12, 13, 100, None])
check(ls == {"n": 5, "median": 12, "p95": 82.6, "loss": 16.7}, "latency stats: median / p95 / loss %s" % ls)
check(S._sqm_lat_stats([1, None])["median"] is None, "latency stats: < 3 replies -> no figure")
marks = {"ping": [100, 101], "download": [102, 112], "upload": [113, 123]}
w, how = S.sqm_bloat_windows(marks, None, (100, 125))
check(how == "progress" and w == {"down": (102, 112), "up": (113, 123)}, "windows: from progress events %s" % w)
rates = [(100 + i * 0.5, (8e8 if 104 <= 100 + i * 0.5 <= 112 else 1e5), (2e8 if 114 <= 100 + i * 0.5 <= 122 else 1e5))
         for i in range(51)]
w, how = S.sqm_bloat_windows({}, rates, (100, 125))
check(how == "throughput" and abs(w["down"][0] - 103.5) < 0.01 and w["down"][1] == 112 and w["up"][1] == 122,
      "windows: from WAN throughput %s" % w)
w, how = S.sqm_bloat_windows({}, [], (100, 200))
check(how == "time" and w == {"down": (115, 155), "up": (160, 200)}, "windows: fixed fractions as the last resort %s" % w)
samples = [(90 + i * 0.25, 10.0 + (i % 3) * 0.5) for i in range(20)]          # idle 90..95
samples += [(102 + i * 0.25, 40.0 + (i % 4)) for i in range(40)]              # download
samples += [(113 + i * 0.25, 90.0 + (i % 5)) for i in range(40)]              # upload
samples += [(114.1, None)]
bb = S.sqm_bufferbloat(samples, (90, 95), marks, None, (100, 125))
check(bb["idle"]["median"] == 10.5 and bb["down"]["median"] == 41.5 and bb["up"]["median"] == 92.0,
      "bufferbloat: medians idle / down / up %s" % ({k: bb[k]["median"] for k in ("idle", "down", "up")},))
check(bb["added_down"] == 31.0 and bb["added_up"] == 81.5 and bb["added_ms"] == 81.5 and bb["grade"] == "C"
      and bb["method"] == "progress" and bb["up"]["loss"] == 2.4 and bb["shaped"] is False,
      "bufferbloat: added latency of the worse direction -> grade C %s" % bb)
ook = {"ping": {"latency": 9.87}, "download": {"latency": {"iqm": 15.3, "high": 40.0}}, "upload": {"latency": {"iqm": 12.0}}}
bb = S.sqm_bufferbloat([], (0, 5), {}, [], (6, 30), ook)
check(bb["source"] == "speedtest" and bb["idle"]["median"] == 9.9 and bb["down"]["median"] == 15.3 and bb["added_ms"] == 5.4
      and bb["grade"] == "A", "bufferbloat: no ping replies -> the speed test's own latency %s" % bb)
bb = S.sqm_bufferbloat([], (0, 5), {}, [], (6, 30), {})
check(bb["grade"] is None and bb["added_ms"] is None, "bufferbloat: nothing measured -> no grade")

# ── suggestion ─────────────────────────────────────────────────────────────
NOW = time.time()                       # run times are relative to the real clock (no date bombs)
HOUR, DAY = 3600, 86400


def rec(t, d, u, grade="B", **kw):
    """t: hours ago (small numbers) or an absolute time."""
    r = {"t": int(NOW - t * HOUR) if t < 10 ** 6 else int(t), "down": d, "up": u, "idle": {"median": 10.0, "p95": 12.0},
         "dl": {"median": 50.0, "p95": 80.0}, "ul": {"median": 30.0, "p95": 40.0}, "added": 40.0, "grade": grade, "method": "progress",
         "shaped": False, "limits": {"down": 2000, "up": 270}, "server": "Example ISP - Example City"}
    r.update(kw)
    return r


CONF = {"down_mbit": 2155, "up_mbit": 271}
check(S.sqm_limit_suggestion([]) is None, "suggestion: no runs -> none")
sg = S.sqm_limit_suggestion([rec(1, 2300.0, 300.0)], CONF)
check(sg["runs"] == 1 and sg["down_mbit"] == 2139 and sg["up_mbit"] == 279 and sg["current_down"] == 2155 and sg["held"] == {}
      and sg["notes"] == [] and sg["days"] == 30, "suggestion: one run -> 93 %% of it (raising: from one run, as before) %s" % sg)
sg = S.sqm_limit_suggestion([rec(9, 100.0, 10.0), rec(8, 2300.0, 300.0), rec(7, 2100.0, 290.0), rec(6, 2500.0, 310.0)])
check(sg["runs"] == 3 and sg["measured_down"] == 2300.0 and sg["measured_up"] == 300.0 and sg["down_mbit"] == 2139
      and sg["range_down"] == [2100.0, 2500.0] and sg["times"] == [rec(t, 0, 0)["t"] for t in (8, 7, 6)], "suggestion: median of the last 3 %s" % sg)
sg = S.sqm_limit_suggestion([rec(2, 2000.0, 200.0), rec(1, 2200.0, 300.0)])
check(sg["measured_down"] == 2100.0 and sg["up_mbit"] == 232, "suggestion: two runs -> their mean (median of 2)")
sg = S.sqm_limit_suggestion([rec(1, 50000.0, 0.5)])
check(sg["down_mbit"] == 10000 and sg["up_mbit"] == 1, "suggestion: clamped to what POST /api/sqm accepts (1..10000)")
check(S.SQM_SUGGEST_FACTOR == 0.93 and 0.9 <= S.SQM_SUGGEST_FACTOR <= 0.95, "suggestion: factor in the 90-95 % band")
sh = [dict(rec(i, 400.0 + i, 40.0), shaped=True) for i in (3, 2, 1)]
sg = S.sqm_limit_suggestion([rec(5, 2300.0, 300.0), rec(4, 2100.0, 290.0)] + sh)
check(sg["runs"] == 2 and sg["times"] == [rec(5, 0, 0)["t"], rec(4, 0, 0)["t"]] and sg["measured_down"] == 2200.0,
      "suggestion: runs with shaping on are ignored %s" % sg)
check(S.sqm_limit_suggestion(sh) is None, "suggestion: only shaped runs -> none")

# 3.5.1: never a big cut from one run, a run that could not fill the line, or old runs
check(S.SQM_SUGGEST_CUT == 0.25 and S.SQM_SUGGEST_AGREE == 0.15 and S.SQM_SUGGEST_DAYS == 30, "cut rules: > 25 %% needs 2 runs within 15 %%; 30 days")
sg = S.sqm_limit_suggestion([rec(1, 436.9, 290.9)], CONF)        # the owner's first built-in run (8 streams)
check(sg["held"] == {"down": "unconfirmed"} and sg["down_mbit"] == 2155 and sg["up_mbit"] == 270 and len(sg["notes"]) == 1
      and "This test measured far less than your download limit (437 vs 2,155 Mbps) — run it again before lowering." == sg["notes"][0],
      "cut: one low run -> the download limit is kept + 'run it again' %s" % sg)
sg = S.sqm_limit_suggestion([rec(30, 2310.0, 291.0), rec(1, 436.9, 290.9)], CONF)
check(sg["held"] == {"down": "unconfirmed"} and sg["down_mbit"] == 2155
      and sg["notes"] == ["Last download tests disagree (437–2,310 Mbps) — run again before lowering."],
      "cut: two runs that disagree -> kept %s" % sg["notes"])
sg = S.sqm_limit_suggestion([rec(30, 2310.0, 291.0), rec(2, 436.9, 290.9), rec(1, 452.0, 288.0)], CONF)
check(sg["held"] == {} and sg["down_mbit"] == int(452.0 * 0.93) and sg["notes"] == [],
      "cut: two agreeing low runs (436 / 452, within 15 %%) -> the cut is suggested (%s)" % sg["down_mbit"])
sg = S.sqm_limit_suggestion([rec(2, 436.9, 290.9), rec(1, 452.0, 288.0)], CONF)
check(sg["held"] == {} and sg["down_mbit"] == int((436.9 + 452.0) / 2 * 0.93), "cut: just the two agreeing runs -> suggested (%s)" % sg["down_mbit"])
sg = S.sqm_limit_suggestion([rec(2, 436.9, 290.9), rec(1, 380.0, 288.0)], CONF)
check(sg["held"] == {}, "cut: 437 / 380 are 13 %% apart -> agree (%s)" % sg["held"])
sg = S.sqm_limit_suggestion([rec(2, 436.9, 290.9), rec(1, 360.0, 288.0)], CONF)
check(sg["held"] == {"down": "unconfirmed"}, "cut: 437 / 360 are 18 %% apart -> no agreement, kept (%s)" % sg["held"])
sg = S.sqm_limit_suggestion([rec(2, 436.9, 290.9), rec(1, 452.0, 288.0, maxed=True, maxed_dirs=["down"])], CONF)
check(sg["held"] == {"down": "maxed"} and sg["down_mbit"] == 2155 and sg["maxed"] is True and "may not have filled the line" in sg["notes"][0],
      "cut: a run with every connection busy -> no cut %s" % sg["notes"])
sg = S.sqm_limit_suggestion([rec(2, 436.9, 290.9), rec(1, 452.0, 288.0, maxed=True, maxed_dirs=["up"])], CONF)
check(sg["held"] == {} and sg["down_mbit"] < 500, "cut: upload maxed does not block a download cut (%s)" % sg["held"])
sg = S.sqm_limit_suggestion([rec(2, 436.9, 290.9), rec(1, 452.0, 288.0, maxed=True)], CONF)
check(sg["held"] == {"down": "maxed"}, "cut: maxed without directions -> both directions held")
sg = S.sqm_limit_suggestion([rec(1, 1900.0, 100.0)], CONF)
check(sg["held"] == {"up": "unconfirmed"} and sg["up_mbit"] == 271 and sg["down_mbit"] == 1767 and "upload limit (100 vs 271" in sg["notes"][0],
      "cut: a small down cut (-18 %%) is fine from one run; a big upload cut is held %s" % sg)
sg = S.sqm_limit_suggestion([rec(1, 2400.0, 300.0)], CONF)
check(sg["held"] == {} and sg["down_mbit"] == 2232 and sg["up_mbit"] == 279, "raise: one run above the limits -> suggested as before")
# 30 days
sg = S.sqm_limit_suggestion([rec(31 * 24, 436.9, 290.9), rec(1, 452.0, 288.0)], CONF)
check(sg["runs"] == 1 and sg["held"] == {"down": "unconfirmed"}, "30 days: a 31-day-old run does not count (nor agree) %s" % sg["runs"])
check(S.sqm_limit_suggestion([rec(31 * 24, 2400.0, 300.0), rec(40 * 24, 2300.0, 300.0)], CONF) is None, "30 days: only old runs -> no suggestion")
check(S.sqm_limit_suggestion([rec(29 * 24, 2400.0, 300.0)], CONF)["runs"] == 1, "30 days: a 29-day-old run counts")
check(S.sqm_limit_suggestion([rec(2, 436.9, 290.9), rec(1, 452.0, 288.0)], CONF, now=NOW + 31 * DAY) is None, "30 days: relative to now")

# the message after a run (sqm_suggest): the same rules, with the stored history
out = S.sqm_suggest(436.9, 290.9, 2155, 271, history=[])
w = " ".join(out["warnings"])
check(out["held"] == {"down": "unconfirmed"} and out["down_suggested"] is None and "lowering" not in w and "disagree" not in w
      and "slower tier" not in w and "ISP" not in w and "Consider shaping" not in w,
      "after a run: one low run -> no cut; why is said once, by the suggestion (not in the run's warnings) %s" % out)
out = S.sqm_suggest(452.0, 288.0, 2155, 271, history=[rec(1, 436.9, 290.9), dict(rec(1, 400.0, 30.0), shaped=True)])
check(out["held"] == {} and out["down_suggested"] == int((436.9 + 452.0) / 2 * 0.93) and "the last 2 tests agree" in out["warnings"][0]
      and "Suggested limit: ~%d Mbps" % out["down_suggested"] in out["warnings"][0], "after a run: agreeing with the previous run -> cut suggested %s" % out["warnings"])
out = S.sqm_suggest(452.0, 288.0, 2155, 271, history=[rec(1, 436.9, 290.9)], maxed_dirs=["down"])
check(out["held"] == {"down": "maxed"} and out["down_suggested"] is None, "after a run: maxed -> no cut")
out = S.sqm_suggest(452.0, 288.0, 2155, 271, history=[rec(31 * 24, 436.9, 290.9)])
check(out["held"] == {"down": "unconfirmed"}, "after a run: a 31-day-old run does not confirm")
out = S.sqm_suggest(2400.0, 300.0, 2155, 271, history=[])
check(out["down_suggested"] == 2232 and out["up_suggested"] == 279 and out["held"] == {}
      and out["warnings"] == ["Measured download (2400 Mbps) exceeds the configured cap (2155 Mbps) — shaping is throttling you. Raise the cap to ~2232 Mbps.",
                              "Measured upload (300 Mbps) exceeds the configured cap (271 Mbps) — raise it to ~279 Mbps."],
      "after a run: the raise path unchanged %s" % out["warnings"])
out = S.sqm_suggest(2000.0, 260.0, 2155, 271, history=[])
check(out["warnings"] == [] and out["held"] == {}, "after a run: close to the limits -> nothing to say")
out = S.sqm_suggest(436.9, None, 2155, 271, history=[])
check(out["held"] == {"down": "unconfirmed"} and out["up_suggested"] is None, "after a run: upload failed -> download rules still apply")

# 3.5.2: one engine per suggestion, no 3.5.0 built-in runs, built-in never lowers a download limit above ~1 Gbit/s,
# messages follow the newest run, each said once
def cf(t, d, u, **kw):
    """A built-in (Cloudflare) run of the 3.5.1+ engine (has "streams")."""
    return rec(t, d, u, engine="cloudflare", streams={"down": 24, "up": 16}, per_stream_mbps={"down": 44.7, "up": 18.2},
               maxed=False, **kw)


def cf_old(t, d, u):
    """A 3.5.0 built-in run: no "streams" (the old 8-connection ramp)."""
    return rec(t, d, u, engine="cloudflare")


def ook(t, d, u, **kw):
    return rec(t, d, u, engine="ookla", **kw)


check(S.SQM_CF_CEILING == 1000, "ceiling: built-in runs never lower a download limit above 1000 Mbit/s")
owner = [cf_old(14, 436.9, 290.9), cf(12, 1073.1, 290.8), ook(1, 2217.6, 293.7)]   # the owner's Dec 5/6 history
check(all(S._sqm_test_valid(t) for t in owner), "fixtures: valid test records")
sg = S.sqm_limit_suggestion(owner, CONF)
check(sg["engine"] == "ookla" and sg["runs"] == 1 and sg["measured_down"] == 2217.6 and sg["held"] == {} and sg["notes"] == []
      and sg["down_mbit"] == int(2217.6 * 0.93) and sg["up_mbit"] == int(293.7 * 0.93),
      "engines: the owner's history -> only the newest (Ookla) run counts, no mixed median, no 'far less' note %s" % sg)
check(S.sqm_line_runs(owner) == owner[1:], "old runs: a 3.5.0 built-in run (no streams) is not a line run for suggestions")
check(S.sqm_limit_suggestion([cf_old(2, 436.9, 290.9), cf_old(1, 452.0, 288.0)], CONF) is None,
      "old runs: only 3.5.0 built-in runs -> no suggestion")
check(S.sqm_limit_suggestion([rec(2, 436.9, 290.9), rec(1, 452.0, 288.0)], CONF)["held"] == {},
      "old runs: Ookla runs without an engine field (before 3.5.0) still count")
sg = S.sqm_limit_suggestion(owner[:2], CONF)
check(sg["engine"] == "cloudflare" and sg["runs"] == 1 and sg["held"] == {"down": "ceiling"} and sg["down_mbit"] == 2155
      and sg["notes"] == ["Download limit kept: the built-in test tops out around 1 Gbit/s — use Ookla to measure a faster line."],
      "ceiling: a built-in run at the ~1 Gbit/s plateau keeps a 2155 limit, one short note %s" % sg)
sg = S.sqm_limit_suggestion([cf(3, 1071.0, 290.0), cf(2, 1069.0, 291.0), cf(1, 1073.1, 290.8)], CONF)
check(sg["held"] == {"down": "ceiling"} and sg["down_mbit"] == 2155 and len(sg["notes"]) == 1,
      "ceiling: even three agreeing built-in runs never lower a limit above 1 Gbit/s")
sg = S.sqm_limit_suggestion([cf(1, 2300.0, 300.0)], {"down_mbit": 1500, "up_mbit": 271})
check(sg["held"] == {} and sg["down_mbit"] == 2139, "ceiling: a built-in run may still raise a limit above 1 Gbit/s")
sg = S.sqm_limit_suggestion([cf(2, 480.0, 40.0), cf(1, 470.0, 41.0)], {"down_mbit": 900, "up_mbit": 40})
check(sg["held"] == {} and sg["down_mbit"] == int(475.0 * 0.93), "ceiling: limits up to 1 Gbit/s follow the usual rules (agreeing runs cut)")
sg = S.sqm_limit_suggestion([cf(1, 470.0, 41.0)], {"down_mbit": 900, "up_mbit": 40})
check(sg["held"] == {"down": "unconfirmed"}, "ceiling: <= 1 Gbit/s, one low built-in run -> held as before")
sg = S.sqm_limit_suggestion([cf(1, 1073.1, 150.0)], CONF)
check(sg["held"] == {"down": "ceiling", "up": "unconfirmed"} and len(sg["notes"]) == 2 and "upload limit (150 vs 271" in sg["notes"][1],
      "ceiling: download only - upload follows the usual rules %s" % sg["notes"])
sg = S.sqm_limit_suggestion([ook(4, 1100.0, 290.0), ook(3, 1050.0, 291.0), cf(2, 1073.0, 290.0), ook(1, 1080.0, 292.0)], CONF)
check(sg["engine"] == "ookla" and sg["runs"] == 3 and sg["held"] == {} and sg["down_mbit"] == int(1080.0 * 0.93),
      "engines: Ookla runs agree on a big cut -> suggested (the built-in run in between is skipped) %s" % sg["held"])
sg = S.sqm_limit_suggestion([ook(3, 1000.0, 290.0), ook(2, 1010.0, 291.0), ook(1, 2217.6, 293.7)], CONF)
check(sg["held"] == {"down": "unconfirmed"} and sg["down_mbit"] == 2155
      and sg["notes"] == ["Last download tests disagree (1,000–2,218 Mbps) — run again before lowering."],
      "latest: two low runs + a newest run above the limit -> no cut, never 'measured far less' %s" % sg["notes"])
check(not any("far less" in n or "far below" in n for n in sg["notes"]), "latest: no 'far less than your limit' when the newest run is above it")
sg = S.sqm_limit_suggestion([ook(30 * 24 + 2, 400.0, 290.0), ook(30 * 24 + 1, 410.0, 290.0), ook(1, 420.0, 291.0)], CONF)
check(sg["runs"] == 1 and sg["held"] == {"down": "unconfirmed"}, "30 days: older Ookla runs don't confirm a cut")
for vals, want in (([436.9, 2217.6], "Last download tests disagree (437–2,218 Mbps) — run again before lowering."),
                   ([452.0], "This test measured far less than your download limit (452 vs 2,155 Mbps) — run it again before lowering.")):
    n = S.sqm_hold_note("down", "unconfirmed", vals, 2155)
    check(n == want and len(n) <= 110, "notes: short %r" % n)
check(S.sqm_hold_note("up", "maxed", [100.0], 271) == "Upload limit kept: the test may not have filled the line (100 Mbps measured).",
      "notes: maxed, short")
# after a run (sqm_suggest): the run's own engine only; never the hold note (said once, by the suggestion)
out = S.sqm_suggest(1073.1, 290.8, 2155, 271, history=owner[:1], engine="cloudflare")
check(out["held"] == {"down": "ceiling"} and out["down_suggested"] is None and out["warnings"] == [],
      "after a run: built-in at the plateau -> kept, nothing said twice %s" % out)
out = S.sqm_suggest(452.0, 288.0, 2155, 271, history=[cf(1, 436.9, 290.9)], engine="ookla")
check(out["held"] == {"down": "unconfirmed"}, "after a run: a built-in run does not confirm an Ookla cut")
out = S.sqm_suggest(452.0, 288.0, 2155, 271, history=[ook(1, 436.9, 290.9)], engine="ookla")
check(out["held"] == {} and out["down_suggested"] == int((436.9 + 452.0) / 2 * 0.93), "after a run: an earlier Ookla run confirms an Ookla cut")
out = S.sqm_suggest(452.0, 288.0, 900, 271, history=[cf(1, 436.9, 290.9), cf_old(1, 440.0, 290.0)], engine="cloudflare")
check(out["held"] == {} and out["down_suggested"] == int((436.9 + 452.0) / 2 * 0.93) and "the last 2 tests agree" in out["warnings"][0],
      "after a run: built-in <= 1 Gbit/s, agreeing built-in runs (3.5.0 run ignored) -> cut suggested %s" % out["warnings"])
out = S.sqm_suggest(2400.0, 300.0, 2155, 271, history=[cf(2, 2350.0, 300.0), ook(1, 900.0, 100.0)], engine="cloudflare")
check(out["down_suggested"] == 2232 and out["held"] == {} and len(out["warnings"]) == 2 and "Raise the cap" in out["warnings"][0],
      "after a run: the raise path unchanged for built-in runs (the Ookla run is not mixed in) %s" % out)
out = S.sqm_suggest(1073.1, 290.8, 2155, 271, history=[], engine="cloudflare")
check(not any("raise it to ~270" in w for w in out["warnings"]) and out["warnings"] == [],
      "after a run: no 'raise it' to a value below the cap (290.8 x 0.93 = 270 < 271) %s" % out["warnings"])

src = "".join(open(os.path.join(ROOT, "www", "includes", f)).read() for f in ("api_server.py", "sqm.py"))
check("slower tier" not in src and "Consider shaping" not in src, "no 'the ISP may have provisioned a slower tier' advice anywhere")

# ── test history store ─────────────────────────────────────────────────────
TP = S.SQM_TESTS_FILE
store = S.SqmTests(path=TP)
for i in range(55):
    store.add(rec(1000 + i, 2000.0 + i, 280.0))
check(len(store.list()) == 50 and store.list()[0]["t"] == rec(1005, 0, 0)["t"], "tests: bounded to the last 50")
check(stat.S_IMODE(os.stat(TP).st_mode) == 0o600 and os.path.getsize(TP) < S.SQM_TESTS_READ_MAX, "tests: 0600, small")
check(len(S.SqmTests(path=TP).list()) == 50, "tests: reload")
bad = rec(1, 2000.0, 280.0)
bad["grade"] = "Z"
try:
    store.add(bad)
    check(False, "tests: invalid record rejected")
except ValueError:
    check(True, "tests: invalid record rejected")
bad = dict(rec(1, 2000.0, 280.0), shaped="yes")
check(not S._sqm_test_valid(bad) and S._sqm_test_valid(dict(bad, shaped=True)) and S._sqm_test_valid({k: v for k, v in bad.items() if k != "shaped"}),
      "tests: shaped must be a bool (old records without it load)")
for body in (b"{", b'{"v": 1, "tests": [{"t": -1}]}', b'{"v": 9, "tests": []}'):
    with open(TP, "wb") as f:
        f.write(body)
    check(S.SqmTests(path=TP).list() == [], "tests: corrupt file ignored %r" % body[:20])
r1 = S.sqm_test_record(5000.4, 2310.55, 291.04, S.sqm_bufferbloat(samples, (90, 95), marks, None, (100, 125)),
                       {"down_mbit": 2155, "up_mbit": 271}, {"server": {"name": "Example - City"}})
check(S._sqm_test_valid(r1) and r1["t"] == 5000 and r1["down"] == 2310.6 and r1["grade"] == "C" and r1["limits"] == {"down": 2155, "up": 271}
      and r1["idle"] == {"median": 10.5, "p95": 11.0} and r1["server"] == "Example - City", "tests: record from a run %s" % r1)
res_cf = {"server": {"name": "Cloudflare EWR"}, "download": {"bandwidth": 237_500_000, "streams": 32, "maxed": True, "per_stream": 7_421_875},
          "upload": {"bandwidth": 36_000_000, "streams": 16, "maxed": False, "per_stream": 2_250_000}}
r2 = S.sqm_test_record(NOW, 1900.0, 288.0, S.sqm_bufferbloat(samples, (90, 95), marks, None, (100, 125)), CONF, res_cf, engine="cloudflare")
check(S._sqm_test_valid(r2) and r2["streams"] == {"down": 32, "up": 16} and r2["per_stream_mbps"] == {"down": 59.4, "up": 18.0}
      and r2["maxed"] is True and r2["maxed_dirs"] == ["down"], "tests: built-in run stores streams / per_stream_mbps / maxed %s"
      % {k: r2.get(k) for k in ("streams", "per_stream_mbps", "maxed", "maxed_dirs")})
r3 = S.sqm_test_record(NOW, 900.0, 88.0, None, CONF, dict(res_cf, download=dict(res_cf["download"], maxed=False)), engine="cloudflare")
check(r3["maxed"] is False and "maxed_dirs" not in r3 and S._sqm_test_valid(r3), "tests: not maxed -> maxed false, no directions")
check("streams" not in r1 and "maxed" not in r1, "tests: Ookla runs carry no stream fields")
for k_, v_ in (("maxed", "yes"), ("streams", {"down": -1}), ("streams", {"side": 4}), ("streams", [32]), ("per_stream_mbps", {"down": "x"}),
               ("maxed_dirs", ["sideways"]), ("maxed_dirs", "down")):
    check(not S._sqm_test_valid(dict(r2, **{k_: v_})), "tests: bad %s %r rejected" % (k_, v_))
store = S.SqmTests(path=TP)
store.add(r2)
check(S.SqmTests(path=TP).list()[-1]["maxed_dirs"] == ["down"], "tests: the new fields survive a reload")
os.unlink(TP)

# ── guided test end to end (FAKE binaries only) ────────────────────────────
STUB = os.path.join(TMP, "stub")
os.makedirs(STUB)
LOG = os.path.join(STUB, "calls.log")
PHASE = os.path.join(STUB, "phase")
PY = "#!" + sys.executable + "\n"
fakes = {
    "tc": PY + """import sys, os
open(%r, 'a').write('tc ' + ' '.join(sys.argv[1:]) + '\\n')
if os.environ.get('FAKE_TC_CAKE') and sys.argv[1:4] == ['-s', 'qdisc', 'show']:
    print('qdisc cake 8001: dev stubwan0 root refcnt 2 bandwidth 271Mbit diffserv3\\n Sent 1 bytes 1 pkt (dropped 0, overlimits 0 requeues 0)')
    print('qdisc cake 8002: dev ifb4wan root refcnt 2 bandwidth 2155Mbit diffserv3\\n Sent 1 bytes 1 pkt (dropped 0, overlimits 0 requeues 0)')
""" % LOG,
    "bash": PY + "import sys\nopen(%r, 'a').write('bash ' + ' '.join(sys.argv[1:]) + '\\n')\n" % LOG,
    "ping": PY + """import sys, time, os
open(%r, 'a').write('ping ' + ' '.join(sys.argv[1:]) + '\\n')
if os.environ.get('FAKE_PING_DEAD'): sys.exit(2)
t0 = time.time(); seq = 0
while time.time() - t0 < 30:
    seq += 1
    try: ph = open(%r).read().strip()
    except OSError: ph = 'idle'
    rtt = {'idle': 10.0, 'down': 45.0, 'up': 95.0}.get(ph, 10.0) + (seq %% 3) * 0.5
    if seq %% 17 == 0: print('[%%.6f] no answer yet for icmp_seq=%%d' %% (time.time(), seq), flush=True)
    else: print('[%%.6f] 64 bytes from 192.0.2.1: icmp_seq=%%d ttl=57 time=%%.1f ms' %% (time.time(), seq, rtt), flush=True)
    time.sleep(0.05)
""" % (LOG, PHASE),
    "speedtest": PY + """import sys, time, json, os
open(%r, 'a').write('speedtest ' + ' '.join(sys.argv[1:]) + '\\n')
def ph(p): open(%r, 'w').write(p)
def out(o): print(json.dumps(o), flush=True)
if os.environ.get('FAKE_ST_FAIL'): print('[error] Configuration - Could not retrieve or read configuration', flush=True); sys.exit(1)
prog = not os.environ.get('FAKE_ST_NOPROGRESS')
out({'type': 'testStart', 'timestamp': 'x'})
for i in range(3):
    prog and out({'type': 'ping', 'ping': {'latency': 10.1, 'progress': i / 3}}); time.sleep(0.1)
ph('down')
for i in range(12):
    prog and out({'type': 'download', 'download': {'bandwidth': 3e8, 'bytes': i, 'elapsed': i * 100, 'progress': i / 12}}); time.sleep(0.1)
ph('up')
for i in range(12):
    prog and out({'type': 'upload', 'upload': {'bandwidth': 3.7e7, 'bytes': i, 'elapsed': i * 100, 'progress': i / 12}}); time.sleep(0.1)
ph('idle')
out({'type': 'result', 'ping': {'latency': 10.2, 'jitter': 0.4}, 'download': {'bandwidth': 300000000, 'latency': {'iqm': 44.0}},
     'upload': {'bandwidth': 37500000, 'latency': {'iqm': 93.0}}, 'packetLoss': 0, 'server': {'name': 'Example - City'},
     'isp': 'Example ISP', 'result': {'url': 'https://example.invalid/r/1'}})
""" % (LOG, PHASE),
}
for name, body in fakes.items():
    with open(os.path.join(STUB, name), "w") as f:
        f.write(body)
    os.chmod(os.path.join(STUB, name), 0o755)
children = set()
real_popen = api_harness._real["subprocess.Popen"]


class StubPopen(real_popen):
    """Only the fake binaries in STUB may run (resolved there, never via PATH)."""

    def __init__(self, args, *a, **k):
        exe = os.path.join(STUB, os.path.basename(args[0]))
        if not os.path.isfile(exe) or os.path.basename(args[0]) != args[0]:
            raise api_harness.SideEffectBlocked("subprocess")
        super().__init__([exe] + list(args[1:]), *a, **k)
        children.add(self.pid)


def stub_kill(pid, sig):
    if pid not in children:
        raise api_harness.SideEffectBlocked("os.kill")
    return REAL_KILL(pid, sig)


saved = (subprocess.Popen, subprocess.run, os.kill, os.environ.get("PATH"), S.SQM_CONF, S.SQM_SCRIPT, S.SQM_BLOAT_IDLE,
         M._mon._LATENCY)
conf_path = os.path.join(TMP, "sqm.conf")
with open(conf_path, "w") as f:
    f.write("WAN=stubwan0\nUP_RATE=271mbit\nDOWN_RATE=2155mbit\n")


def run_test(env=None, wait=25, shaped=False, engine="ookla"):
    for k_, v_ in (env or {}).items():
        os.environ[k_] = v_
    try:
        open(LOG, "w").close()
        S.sqm_speedtest_start(shaped=shaped, engine=engine)
        t_end = time.time() + wait
        while time.time() < t_end and S.sqm_speedtest_status()["running"]:
            time.sleep(0.1)
        return S.sqm_speedtest_status(), open(LOG).read().splitlines()
    finally:
        for k_ in env or {}:
            os.environ.pop(k_, None)


try:
    subprocess.Popen = StubPopen
    subprocess.run = api_harness._real["subprocess.run"]
    os.kill = stub_kill
    subprocess._USE_POSIX_SPAWN = False                    # the sandbox blocks os.posix_spawn: fork_exec instead
    api_harness._allowed_dirs.append("/dev/null")         # stderr=DEVNULL for the fake ping
    os.environ["PATH"] = STUB
    S.SQM_CONF, S.SQM_SCRIPT, S.SQM_BLOAT_IDLE, M._mon._LATENCY = conf_path, "/stub/tuxwall-sqm.sh", 1, None
    S._SQM_TESTS = None
    check(S.sqm_speedtest_available(), "e2e: the fake speedtest is found on PATH")
    # Ookla's licence gate (3.5.0): nothing runs before an admin accepted the terms
    check(S.SQM_OOKLA_ACCEPT_FILE.startswith(TMP) and not os.path.exists(S.SQM_OOKLA_ACCEPT_FILE),
          "ookla gate: acceptance file in the sandbox, none yet")
    open(LOG, "w").close()
    try:
        S.sqm_speedtest_start(engine="ookla")
        check(False, "ookla gate: start refused before acceptance")
    except S.SqmTestRefused as exc:
        check("not been accepted" in str(exc) and "Traffic Shaping" in str(exc) and not S.sqm_speedtest_status()["running"]
              and not open(LOG).read(), "ookla gate: start refused before acceptance, nothing run (%s)" % exc)
    try:
        S.sqm_run_speedtest(dict(os.environ), timeout=5)
        check(False, "ookla gate: sqm_run_speedtest refuses too")
    except RuntimeError as exc:
        check("not been accepted" in str(exc) and not open(LOG).read(), "ookla gate: no --accept-license without acceptance")
    check(S.sqm_status()["ookla"]["accepted"] is False, "ookla gate: /api/sqm says not accepted")
    r_ = S.sqm_ookla_accept({"username": "admin1"}, True)
    acc = json.load(open(S.SQM_OOKLA_ACCEPT_FILE))
    check(r_["accepted"] is True and acc["by"] == "admin1" and acc["v"] == 1 and acc["tuxwall_version"] == M.TUXWALL_VERSION
          and acc["eula"].startswith("https://www.speedtest.net/") and isinstance(acc["ts"], int) and acc["at"],
          "ookla gate: acceptance recorded (who, when, version) %s" % {k_: acc.get(k_) for k_ in ("by", "at", "speedtest_version")})
    check(stat.S_IMODE(os.stat(S.SQM_OOKLA_ACCEPT_FILE).st_mode) == 0o600, "ookla gate: acceptance file is 0600")
    check(S.sqm_status()["ookla"]["accepted"] is True and "by" not in S.sqm_status()["ookla"],
          "ookla gate: /api/sqm says accepted (no user name in the view)")
    with open(S.SQM_OOKLA_ACCEPT_FILE, "w") as f_:
        f_.write('{"v":1,"accepted":"yes","by":"x","ts":1}')
    check(S.sqm_ookla_acceptance() is None, "ookla gate: a malformed record is no acceptance")
    S.sqm_ookla_accept({"username": "admin1"}, True)
    st_, log = run_test()
    res = st_["result"] or {}
    bb = res.get("bufferbloat") or {}
    check(not st_["error"] and st_["stage"] == "Done" and res.get("down_mbps") == 2400.0 and res.get("up_mbps") == 300.0,
          "e2e: speed test result unchanged in shape %s" % {k_: st_[k_] for k_ in ("error", "stage")})
    check(res.get("suggestion", {}).get("down_suggested") == 2232, "e2e: the old suggestion still there")
    check(bb.get("method") == "progress" and bb["idle"]["median"] and 9.5 <= bb["idle"]["median"] <= 11
          and 44 <= (bb["down"]["median"] or 0) <= 46.5 and 94 <= (bb["up"]["median"] or 0) <= 96.5,
          "e2e: idle / download / upload latency from the progress phases %s" % {k_: bb.get(k_) for k_ in ("idle", "down", "up", "method")})
    check(bb.get("grade") == "C" and 80 <= bb.get("added_ms", 0) <= 87 and bb["idle"]["n"] >= 10, "e2e: grade C (+%s ms)" % bb.get("added_ms"))
    order = [ln.split()[0] + " " + " ".join(ln.split()[1:4]) for ln in log]
    i_ping = next(i for i, ln in enumerate(log) if ln.startswith("ping "))
    i_del = next(i for i, ln in enumerate(log) if ln.startswith("tc qdisc del"))
    i_st = next(i for i, ln in enumerate(log) if ln.startswith("speedtest "))
    i_restore = max(i for i, ln in enumerate(log) if ln.startswith("bash "))
    check(i_ping < i_del < i_st < i_restore and sum(ln.startswith("tc qdisc del") for ln in log) == 3,
          "e2e: idle pings first, then shaping lifted, speed test, shaping restored %s" % order)
    check(log[i_ping].split()[1:] == ["-n", "-D", "-O", "-i", "0.25", "-W", "2", "1.1.1.1"],
          "e2e: ~4 pings/s to the latency monitor's target %s" % log[i_ping])
    check(log[i_st].split()[1:] == ["--accept-license", "--accept-gdpr", "-f", "jsonl"], "e2e: speedtest with JSON-lines progress")
    check(log[i_restore] == "bash /stub/tuxwall-sqm.sh", "e2e: restore runs the SQM script")
    tests = S.get_sqm_tests().list()
    check(len(tests) == 1 and tests[0]["grade"] == "C" and tests[0]["limits"] == {"down": 2155, "up": 271}
          and tests[0]["down"] == 2400.0, "e2e: the run is stored with the limits in force")
    check(stat.S_IMODE(os.stat(TP).st_mode) == 0o600, "e2e: sqm-tests.json is 0600")
    time.sleep(0.3)
    alive = []
    for pid in children:
        try:
            done, _ = os.waitpid(pid, os.WNOHANG)
            if not done:
                alive.append(pid)
        except ChildProcessError:
            pass
    check(not alive, "e2e: the ping process is stopped (no leftovers) %s" % alive)
    # lock unchanged: a second start while running is refused
    S._sqm_test_job["running"] = True
    try:
        S.sqm_speedtest_start()
        check(False, "e2e: start refused while running")
    except ValueError as exc:
        check("already running" in str(exc), "e2e: start refused while running (lock unchanged)")
    finally:
        S._sqm_test_job["running"] = False
    st_, log = run_test({"FAKE_ST_NOPROGRESS": "1"})
    bb = (st_["result"] or {}).get("bufferbloat") or {}
    check(not st_["error"] and bb.get("method") == "time" and bb.get("grade") is not None,
          "e2e: no progress events, no WAN counters -> time windows %s" % bb.get("method"))
    st_, log = run_test({"FAKE_PING_DEAD": "1"})
    bb = (st_["result"] or {}).get("bufferbloat") or {}
    check(not st_["error"] and bb.get("source") == "speedtest" and bb["idle"]["median"] == 10.2 and bb["down"]["median"] == 44.0
          and bb.get("grade") == "C", "e2e: ping unavailable -> the speed test's own latency %s" % bb)
    # bufferbloat with shaping on: CAKE is left exactly as it is
    try:
        open(LOG, "w").close()
        S.sqm_speedtest_start(shaped=True, engine="ookla")
        check(False, "e2e shaped: refused while shaping is off")
    except S.SqmTestRefused as exc:
        check("Shaping is off" in str(exc) and not S.sqm_speedtest_status()["running"]
              and not any(ln.startswith(("speedtest", "ping", "bash")) for ln in open(LOG).read().splitlines()),
              "e2e shaped: refused while shaping is off, nothing started (%s)" % exc)
    n_tests = len(S.get_sqm_tests().list())
    st_, log = run_test({"FAKE_TC_CAKE": "1"}, shaped=True)
    res = st_["result"] or {}
    bb = res.get("bufferbloat") or {}
    touched = [ln for ln in log if ln.startswith("bash ") or (ln.startswith("tc ") and ln.split()[1:4] != ["-s", "qdisc", "show"])]
    check(not st_["error"] and st_["stage"] == "Done" and st_["shaped"] is True and res.get("shaped") is True,
          "e2e shaped: done, status + result say shaped %s" % {k_: st_[k_] for k_ in ("error", "stage", "shaped")})
    check(not touched and any(ln.startswith("speedtest ") for ln in log),
          "e2e shaped: qdiscs untouched - no tc del / replace / add, no SQM script (%s)" % touched)
    check(bb.get("shaped") is True and bb.get("grade") == "C" and res.get("suggestion") is None,
          "e2e shaped: graded, no limit advice from a shaped run %s" % {k_: bb.get(k_) for k_ in ("grade", "shaped")})
    tests = S.get_sqm_tests().list()
    check(len(tests) == n_tests + 1 and tests[-1]["shaped"] is True and tests[-1]["grade"] == "C" and tests[-1]["limits"] == {"down": 2155, "up": 271},
          "e2e shaped: stored with shaped: true + the limits in force")
    check(S.sqm_limit_suggestion(tests)["times"] == [t["t"] for t in tests if not t["shaped"]][-3:],
          "e2e shaped: the suggestion uses the line-speed runs only")
    st_, log = run_test({"FAKE_TC_CAKE": "1", "FAKE_ST_FAIL": "1"}, shaped=True)
    check(st_["error"] and not any(ln.startswith("bash ") or ln.startswith("tc qdisc") for ln in log),
          "e2e shaped: a failed run leaves the qdiscs alone too")
    st_, log = run_test()
    check(sum(ln.startswith("tc qdisc del") for ln in log) == 3 and log[-1] == "bash /stub/tuxwall-sqm.sh" and st_["shaped"] is False
          and (st_["result"] or {}).get("suggestion"), "e2e: the default line-speed test still lifts + restores shaping")
    n_tests = len(S.get_sqm_tests().list())
    st_, log = run_test({"FAKE_ST_FAIL": "1"})
    check(st_["error"] and "Could not retrieve" in st_["error"] and log and log[-1] == "bash /stub/tuxwall-sqm.sh",
          "e2e: a failed speed test reports the error and restores shaping %s" % st_["error"])
    check(len(S.get_sqm_tests().list()) == n_tests, "e2e: a failed run is not stored")
    try:
        S.sqm_run_speedtest(dict(os.environ), timeout=0.5)
        check(False, "e2e: speed test timeout")
    except RuntimeError as exc:
        check("timed out" in str(exc), "e2e: speed test killed at the timeout")
    r_ = S.sqm_ookla_accept({"username": "admin1"}, False)
    check(r_["accepted"] is False and not os.path.exists(S.SQM_OOKLA_ACCEPT_FILE), "ookla gate: acceptance withdrawn")
    try:
        S.sqm_speedtest_start(engine="ookla")
        check(False, "ookla gate: refused again after withdrawal")
    except S.SqmTestRefused as exc:
        check("not been accepted" in str(exc), "ookla gate: refused again after withdrawal")
finally:
    subprocess.Popen, subprocess.run, os.kill = saved[0], saved[1], saved[2]
    if "/dev/null" in api_harness._allowed_dirs:
        api_harness._allowed_dirs.remove("/dev/null")
    if saved[3] is None:
        os.environ.pop("PATH", None)
    else:
        os.environ["PATH"] = saved[3]
    S.SQM_CONF, S.SQM_SCRIPT, S.SQM_BLOAT_IDLE, M._mon._LATENCY = saved[4], saved[5], saved[6], saved[7]
    for pid in children:
        try:
            REAL_KILL(pid, 9)
        except OSError:
            pass

# ── endpoints ──────────────────────────────────────────────────────────────
S._SQM_STATS = st
for path in ("/api/sqm/history?range=24h", "/api/sqm/tests"):
    r = H.request("GET", path)
    check(r.status == 401, "endpoint %s: 401 without a session" % path)
r = H.request("GET", "/api/sqm/history?range=1h", role="viewer")
check(r.status == 200 and r.json.get("ok") and r.json["range"] == "1h" and isinstance(r.json["points"], list),
      "endpoint history: viewer 200 (%s)" % r.status)
r = H.request("GET", "/api/sqm/history?range=%3Bid", role="admin")
check(r.status == 200 and r.json["range"] == "live", "endpoint history: range validated")
S._SQM_TESTS = None
r = H.request("GET", "/api/sqm/tests", role="viewer")
check(r.status == 200 and r.json["ok"] and "suggestion" in r.json and r.json["max"] == 50 and r.json["suggest_days"] == 30
      and r.json["grades"][0] == [5, "A+"] and r.json["grades"][-1] == [None, "F"], "endpoint tests: viewer 200 + grade table")
r = H.request("POST", "/api/sqm/tests", role="admin", origin=H.SAME, body={})
check(r.status in (404, 405), "endpoint tests: read-only (%s)" % r.status)
import route_policy  # noqa: E402
check("GET /api/sqm/history" in route_policy.VIEWER_OK and "GET /api/sqm/tests" in route_policy.VIEWER_OK,
      "route_policy: viewer-readable")
check("POST /api/sqm" not in route_policy.VIEWER_OK, "route_policy: applying limits stays admin")
check("POST /api/sqm/speedtest/start" not in route_policy.VIEWER_OK, "route_policy: starting a test stays admin")

# ── start API: optional {"shaped": bool}, strictly validated ───────────────
for b_ in ({}, {"shaped": False}, {"shaped": True}):
    check(S.sqm_test_options(b_, json.dumps(b_).encode()) == {"shaped": bool(b_.get("shaped")), "engine": "cloudflare"}, "options: %s" % b_)
check(S.sqm_test_options({}, b"") == {"shaped": False, "engine": "cloudflare"}, "options: no body -> line-speed test, built-in engine")
for b_, raw in (({"shaped": "true"}, None), ({"shaped": 1}, None), ({"shaped": None}, None), ({"shaped": True, "x": 1}, None),
                ({"rates": 5}, None), ({}, b"[1]"), ({}, b"not json"), ({}, b"null")):
    try:
        S.sqm_test_options(b_, raw if raw is not None else json.dumps(b_).encode())
        check(False, "options: %r / %r rejected" % (b_, raw))
    except ValueError:
        check(True, "options: %r / %r rejected" % (b_, raw))
r = H.request("POST", "/api/sqm/speedtest/start", origin=H.SAME, body={"shaped": True})
check(r.status == 401, "start: 401 without a session (%s)" % r.status)
r = H.request("POST", "/api/sqm/speedtest/start", role="viewer", origin=H.SAME, body={"shaped": True})
check(r.status == 403, "start: viewer 403 (%s)" % r.status)
r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin="https://evil.example", body={"shaped": True})
check(r.status == 403 and not S._sqm_test_job["running"], "start: cross-site Origin refused (CSRF check as before) (%s)" % r.status)
for b_ in ({"shaped": "yes"}, {"shaped": True, "engine": "x"}, b"[true]"):
    r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin=H.SAME, body=b_)
    check(r.status == 400 and not r.json["ok"] and not S._sqm_test_job["running"], "start: %r -> 400 (%s %s)" % (b_, r.status, r.json))
S._sqm_test_job["running"] = True
try:
    for b_ in (None, {}, {"shaped": True}, {"shaped": False}):
        r = H.request("POST", "/api/sqm/speedtest/start", role="admin", origin=H.SAME, body=b_)
        check(r.status == 409 and "already running" in r.json["error"], "start: %r valid, one test at a time -> 409 (%s)" % (b_, r.status))
finally:
    S._sqm_test_job["running"] = False

H.close()
print("sqm_stats_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
