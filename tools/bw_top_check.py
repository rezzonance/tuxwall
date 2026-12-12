#!/usr/bin/env python3
"""Bandwidth > Top Downloaders back end (3.5.0), www/includes/api_server.py,
in the loopback harness (tools/api_harness.py: fail-closed sandbox, no
subprocesses, no writes outside a temp dir):

  python3 tools/bw_top_check.py

Per-device history (ClientUsage): deltas from ClientTrafficMonitor ticks
(counter resets / new leases / elements removed and re-added never produce a
delta), keys (MAC, else ip:<address>), 30 s / 5 min / 1 h buckets with the
2 s peak rates, rollover and pruning, the device cap (least recently active
one makes room), devices silent for 7 days dropped, persistence (atomic,
0600, KiB units, size on a busy 64-device fixture, restart round trip) and
corrupt / foreign / oversized files ignored. The view: every range and
direction, sparkline sums == range sums, shares, ranking, current rates for
"now". Name / zone / type merge with device monitoring's inventory (user and
DHCP names win, then the lease host name, then the address); destinations
only for admins. Client targets: active leases + WireGuard peers with a
recent handshake, never the router's own addresses. Endpoint: 401 without a session, viewer-readable,
parameters validated; route_policy classification.
"""
import json
import os
import stat
import sys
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


H = api_harness.Harness(name="api_server_bw_top")
M = H.mod
TMP = H.scratch
P = os.path.join(TMP, "bw-clients.json")
check(M._bwm.BW_CLIENTS_FILE == os.path.join(TMP, "bw-clients.json"), "harness: history file in the scratch dir")
T0 = float((int(time.time()) // 3600) * 3600 - 90000)   # an hour boundary 25 h ago (NOW = T0 + 1 day = 1 h ago):
#   relative to the real clock - the /api/bandwidth/top endpoint measures ranges from time.time() (a fixed date failed after 7 days)
MAC_TV, MAC_PC, MAC_PH = "02:00:5e:10:00:01", "02:00:5e:10:00:02", "02:00:5e:10:00:03"
IP_TV, IP_PC, IP_PH, IP_VPN = "192.0.2.10", "192.0.2.11", "192.0.2.12", "198.51.100.7"
TARGETS = {IP_TV: {"hostname": "tv-livingroom", "mac": MAC_TV.upper()},
           IP_PC: {"hostname": "gaming-pc", "mac": MAC_PC},
           IP_PH: {"hostname": "", "mac": MAC_PH},
           IP_VPN: {"hostname": "laptop-vpn", "mac": "", "vpn": True}}


def fresh(targets=TARGETS, now=T0):
    if os.path.exists(P):
        os.unlink(P)
    u = M._bwm.ClientUsage(path=P)
    if targets is not None:
        u.set_targets(targets, now=now)
    return u


# ── keys + feed ────────────────────────────────────────────────────────────
check(M._bwm.ClientUsage.key_for("192.0.2.1", "AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff", "key: MAC lower-case")
check(M._bwm.ClientUsage.key_for("192.0.2.1", "") == "ip:192.0.2.1", "key: no MAC -> ip:")
check(M._bwm.ClientUsage.key_for("192.0.2.1", "00:01:02") == "ip:192.0.2.1", "key: a DUID / odd MAC -> ip:")
u = fresh(targets=None)
check(u.feed(T0, [(IP_TV, 1000, 10, 2.0)]) == 0 and not u.devs, "feed: dropped until the address map is set")
u.set_targets(TARGETS, now=T0)
check(u.feed(T0 + 1, [(IP_TV, 4000, 400, 2.0), (IP_PC, 0, 0, 2.0), (IP_PH, -5, 10, 2.0)]) == 1,
      "feed: zero / negative deltas skipped")
d = u.devs.get(MAC_TV)
check(d and d["ip"] == IP_TV and d["mac"] == MAC_TV and d["host"] == "tv-livingroom", "feed: device by MAC with host")
check(d["live"][T0] == [4000, 400, 2000, 200] and d["five"][T0] == [4000, 400, 2000, 200]
      and d["hour"][T0] == [4000, 400, 2000, 200], "feed: 30 s / 5 min / 1 h buckets + 2 s peaks %s" % d["live"])
u.feed(T0 + 3, [(IP_TV, 1000, 100, 2.0)])
check(d["five"][T0] == [5000, 500, 2000, 200], "feed: sums, the peak stays the highest 2 s rate")
u.feed(T0 + 31, [(IP_TV, 10000, 0, 0.0)])
check(d["live"][T0 + 30] == [10000, 0, 10000, 0], "feed: dt < 1 s counts as 1 s for the peak")
u.feed(T0 + 301, [(IP_VPN, 300, 30, 2.0), ("192.0.2.99", 50, 5, 2.0)])
check("ip:" + IP_VPN in u.devs and u.devs["ip:" + IP_VPN]["host"] == "laptop-vpn", "feed: VPN peer keyed by address")
check("ip:192.0.2.99" in u.devs, "feed: an address outside the map is still counted (by address)")
check(u.since == T0 + 1 and u.dirty, "feed: since + dirty")

# ── the monitor's deltas: resets / new leases / removed elements ───────────
mon = M._bwm.ClientTrafficMonitor()
got = []
mon.on_delta = lambda now, deltas: got.append((now, deltas))
mon._tick(now=100.0, current={IP_TV: {"rx": 1000, "tx": 100}})
check(got == [], "monitor: first reading is a baseline (new lease)")
mon._tick(now=102.0, current={IP_TV: {"rx": 3000, "tx": 150}, IP_PC: {"rx": 99999, "tx": 9}})
check(got == [(102.0, [(IP_TV, 2000, 50, 2.0)])], "monitor: delta of a known client only %s" % got)
got.clear()
mon._tick(now=104.0, current={IP_TV: {"rx": 10, "tx": 1}, IP_PC: {"rx": 100500, "tx": 10}})
check(got == [(104.0, [(IP_PC, 501, 1, 2.0)])], "monitor: counter reset -> new baseline, no delta %s" % got)
got.clear()
mon._tick(now=106.0, current={IP_TV: {"rx": 10, "tx": 1}})
check(got == [] and IP_PC not in mon.last, "monitor: idle tick -> no delta; a removed element forgets its baseline")
mon._tick(now=108.0, current={IP_TV: {"rx": 10, "tx": 1}, IP_PC: {"rx": 200000, "tx": 20}})
check(got == [], "monitor: re-added element starts a new baseline (no bogus delta)")
mon.on_delta = lambda now, deltas: 1 / 0
mon._tick(now=110.0, current={IP_TV: {"rx": 20, "tx": 2}, IP_PC: {"rx": 200001, "tx": 20}})
check(mon.rates[IP_TV]["rx_rate"] == 5.0, "monitor: a failing feed does not break the monitor")
check(M._bwm.get_client_traffic.__code__.co_names.count("_client_usage_feed") == 1, "monitor: wired to the history")

# ── rollover + prune + bounds ──────────────────────────────────────────────
u = fresh()
for i in range(0, 26 * 3600, 600):
    u.feed(T0 + i, [(IP_TV, 1_000_000, 10_000, 2.0)])
u.prune(now=T0 + 26 * 3600 + 60)
d = u.devs[MAC_TV]
check(len(d["live"]) == 0, "prune: 30 s buckets older than 10 min dropped")
check(min(d["five"]) >= T0 + 26 * 3600 + 60 - 300 * 289 and len(d["five"]) <= 145, "prune: 5 min buckets keep 24 h")
check(len(d["hour"]) == 26, "prune: hour buckets kept (7 d)")
u.prune(now=T0 + 26 * 3600 + 8 * 86400)
check(not u.devs and u.since is None, "prune: device silent for 7 days dropped")
u = fresh()
for i in range(M._bwm.BW_CLIENTS_MAX + 5):
    ip = "10.9.%d.%d" % (i // 200, i % 200 + 1)
    u.set_targets({ip: {"mac": "02:00:5e:20:%02x:%02x" % (i // 256, i % 256)}}, now=T0 + i)
    u.feed(T0 + i, [(ip, 100 + i, 1, 2.0)])
check(len(u.devs) == M._bwm.BW_CLIENTS_MAX, "cap: at most BW_CLIENTS_MAX devices")
check("02:00:5e:20:00:00" not in u.devs and "02:00:5e:20:00:44" in u.devs, "cap: the least recently active made room")
u.prune(now=T0 + 120 + 700)
check(len(u.devs) == M._bwm.BW_CLIENTS_MAX, "prune: devices with 5 min / hour data stay")
u = fresh()
u.feed(T0, [(IP_TV, 1, 1, 2.0)])
u.devs[MAC_TV]["five"][T0 + 999999] = [1, 1, 1, 1]
u.prune(now=T0 + 10)
check(T0 + 999999 not in u.devs[MAC_TV]["five"], "prune: future buckets dropped")

# ── view ───────────────────────────────────────────────────────────────────
u = fresh()
NOW = T0 + 86400
for i in range(0, 86400, 60):                  # the TV streams all day, the PC plays in the last hour
    t = T0 + i + 1
    u.feed(t, [(IP_TV, 3_000_000, 60_000, 2.0)])
    if i >= 86400 - 3600:
        u.feed(t, [(IP_PC, 1_000_000, 900_000, 2.0)])
    u.feed(t, [(IP_PH, 10_000, 5_000, 2.0)])
u.feed(NOW - 100, [(IP_VPN, 1, 2_000_000, 2.0)])
u.prune(now=NOW)
rates = {IP_TV: (3_100_000.0, 50_000.0), IP_PC: (2_000_000.0, 1_500_000.0), IP_VPN: (0.0, 0.0)}
idx = {"mac": {MAC_TV: {"id": "m0123456789ab", "name": "Living room TV", "name_source": "user", "type": "tv",
                        "zone": "lan", "zone_name": "LAN", "vendor": "Example TV", "dests": ["cdn.example", "video.example"]},
               MAC_PH: {"id": "m0123456789ac", "name": "Example Mobile device", "name_source": "vendor",
                        "type": "phone", "zone": "opt1", "zone_name": "IoT", "vendor": "Example Mobile", "dests": []}},
       "ip": {IP_VPN: {"id": "w0123456789ab", "name": "laptop (VPN)", "name_source": "wg", "type": "vpn-client",
                       "zone": "vpn", "zone_name": "WireGuard", "kind": "wg", "dests": ["mail.example"]}}}
for rng, npts, step in (("now", 20, 30), ("1h", 12, 300), ("24h", 24, 3600), ("7d", 24, 7 * 3600)):
    for dr in ("down", "up", "total"):
        v = u.top(rng, dr, now=NOW, rates=rates, index=idx)
        ok = v["range"] == rng and v["dir"] == dr and v["points"] == npts and v["step"] == step
        ok = ok and all(len(r["spark"]) == npts for r in v["devices"])
        if rng != "now":
            pick = {"down": lambda r: r["rx"], "up": lambda r: r["tx"], "total": lambda r: r["rx"] + r["tx"]}[dr]
            ok = ok and all(sum(r["spark"]) == pick(r) == r["value"] for r in v["devices"])
        ok = ok and abs(sum(r["share"] for r in v["devices"]) - 100) < 0.6
        ok = ok and [r["value"] for r in v["devices"]] == sorted((r["value"] for r in v["devices"]), reverse=True)
        check(ok, "view %s/%s: shape, sparkline sums, shares, ranking" % (rng, dr))
v = u.top("24h", "down", now=NOW, rates=rates, index=idx)
names = [r["name"] for r in v["devices"]]
check(names[:2] == ["Living room TV", "gaming-pc"], "24h down: the TV first, user name wins %s" % names)
tv = v["devices"][0]
start24 = int(NOW // 300) * 300 - 287 * 300
check(tv["rx"] == sum(3_000_000 for i in range(0, 86400, 60) if T0 + i + 1 >= start24) and tv["peak_rx"] == 1_500_000 and tv["dev"] == "m0123456789ab"
      and tv["zone_name"] == "LAN" and tv["type"] == "tv" and tv["online"], "24h: TV bytes, peak, inventory fields")
check("dests" not in tv, "destinations only for admins")
ph = [r for r in v["devices"] if r["key"] == MAC_PH][0]
check(ph["name"] == "Example Mobile device" and ph["zone_name"] == "IoT" and not ph["online"],
      "name: vendor-derived inventory name when the lease has no host name")
pc = [r for r in v["devices"] if r["key"] == MAC_PC][0]
check(pc["name"] == "gaming-pc" and pc["dev"] is None and pc["zone"] == "", "name: lease host name without inventory")
vp = [r for r in u.top("1h", "up", now=NOW, rates=rates, index=idx, admin=True)["devices"] if r["key"] == "ip:" + IP_VPN][0]
check(vp["name"] == "laptop (VPN)" and vp["zone"] == "vpn" and vp["dests"] == ["mail.example"],
      "VPN peer: inventory by address, destinations for admins")
v = u.top("1h", "up", now=NOW, rates=rates, index=idx)
check([r["key"] for r in v["devices"]] == [MAC_PC, MAC_TV, "ip:" + IP_VPN, MAC_PH], "1h up: ranking by upload %s" % [(r["key"], r["value"]) for r in v["devices"]])
v = u.top("now", "down", now=NOW, rates=rates, index=idx)
check(v["unit"] == "B/s" and v["devices"][0]["value"] == 3_100_000.0 and v["devices"][0]["rate_tx"] == 50_000.0
      and v["active"] == 2, "now: ranked by the current rate %s" % [(r["key"], r["value"]) for r in v["devices"]])
check(v["devices"][0]["share"] == round(100 * 3.1 / 5.1, 1), "now: share of the current total")
v = u.top("7d", "total", now=NOW, rates=rates, index=idx)
check(v["total"] == v["total_rx"] + v["total_tx"] and v["since"] == T0 + 1, "7d total: totals + history start")
v = u.top("bogus", "sideways", now=NOW)
check(v["range"] == "now" and v["dir"] == "down", "view: unknown range/dir -> now/down")
check(fresh().top("24h", "down", now=NOW)["devices"] == [], "view: empty history -> no devices")

# ── persistence ────────────────────────────────────────────────────────────
check(u.save(now=NOW), "save")
st = os.stat(P)
check(stat.S_IMODE(st.st_mode) == 0o600, "save: mode 0600")
check(not [f for f in os.listdir(TMP) if f.startswith(".bw-clients.")], "save: no temp file left (atomic replace)")
doc = json.load(open(P))
check(doc["v"] == 1 and doc["unit"] == 1024 and set(doc["devices"]) == {MAC_TV, MAC_PC, MAC_PH, "ip:" + IP_VPN},
      "save: format + devices")
check(all(len(r) == 5 for e in doc["devices"].values() for r in e["f"] + e["h"]), "save: [idx, rx KiB, tx KiB, peak rx, peak tx] rows")
real_time = M.time.time
try:
    M.time.time = lambda: NOW + 60
    u2 = M._bwm.ClientUsage(path=P)
finally:
    M.time.time = real_time
a = u.top("24h", "total", now=NOW + 60)
b = u2.top("24h", "total", now=NOW + 60)
check([r["key"] for r in a["devices"]] == [r["key"] for r in b["devices"]], "restart: same ranking")
check(all(abs(x["value"] - y["value"]) <= 1024 * 300 for x, y in zip(a["devices"], b["devices"])),
      "restart: totals within KiB rounding")
check(b["devices"][0]["peak_rx"] == a["devices"][0]["peak_rx"] and u2.since == T0 + 1, "restart: peaks + since kept")
check(u2.top("now", "down", now=NOW + 60)["devices"] == [], "restart: the 10 min memory ring starts empty")
# a tiny trickle survives as 1 KiB
t = fresh()
t.feed(NOW, [(IP_PH, 10, 0, 2.0)])
t.save(now=NOW)
check(json.load(open(P))["devices"][MAC_PH]["f"][0][1] == 1, "save: a trickle is kept as 1 KiB")

# size: a busy network (64 devices, every bucket filled for 7 days)
big = fresh(targets=None)
big.ready = True
import random  # noqa: E402
rnd = random.Random(7)
for i in range(M._bwm.BW_CLIENTS_MAX):
    key = "02:00:5e:30:00:%02x" % i
    dd = big._dev(key, NOW)
    dd.update(ip="10.0.0.%d" % (i + 1), mac=key, host="device-%02d" % i, seen=NOW)
    heavy = i < 6
    for k in range(M._bwm.BW_CLIENTS_FIVE):
        dd["five"][int(NOW // 300) * 300 - k * 300] = [rnd.randint(10**8, 10**9) if heavy else rnd.randint(10**4, 10**7),
                                                       rnd.randint(10**6, 10**7), rnd.randint(10**6, 10**7), rnd.randint(10**3, 10**5)]
    for k in range(M._bwm.BW_CLIENTS_HOURS):
        dd["hour"][int(NOW // 3600) * 3600 - k * 3600] = [rnd.randint(10**9, 10**10) if heavy else rnd.randint(10**5, 10**8),
                                                          rnd.randint(10**6, 10**8), rnd.randint(10**6, 10**7), rnd.randint(10**3, 10**5)]
big.since = NOW - 7 * 86400
check(big.save(now=NOW), "save: busy 64-device fixture")
size = os.path.getsize(P)
check(size <= 1 << 20, "save: busy fixture under the 1 MiB hard cap (%d bytes)" % size)
print("bw-clients.json size, 64 devices with every bucket filled for 7 days: %d KB" % (size // 1024))
real = fresh()
for i in range(0, 7 * 86400, 120):              # realistic: 25 devices, the busy ones busy part of the day
    for j in range(25):
        if j < 4 and (i // 3600) % 24 not in range(18, 23):
            continue
        real.set_targets({"10.1.0.%d" % (j + 1): {"mac": "02:00:5e:40:00:%02x" % j}}, now=NOW - 7 * 86400 + i)
        real.feed(NOW - 7 * 86400 + i, [("10.1.0.%d" % (j + 1), (5 * 10**8 if j < 4 else 20000 * (j + 1)), 3000 * (j + 1), 2.0)])
real.prune(now=NOW)
real.save(now=NOW)
rsize = os.path.getsize(P)
check(rsize <= 300 * 1024, "save: a realistic 25-device week stays under ~300 KB (%d bytes)" % rsize)
print("bw-clients.json size, realistic 25-device week: %d KB" % (rsize // 1024))

# corrupt / foreign / oversized files are ignored (and replaced on the next save)
for label, content in (("garbage", b"{not json"), ("list", b"[]"), ("version", b'{"v":2,"unit":1024,"f0":0,"h0":0,"devices":{}}'),
                       ("bad key", json.dumps({"v": 1, "unit": 1024, "f0": 300, "h0": 3600, "devices": {"../x": {}}}).encode()),
                       ("bad row", json.dumps({"v": 1, "unit": 1024, "f0": 300, "h0": 3600, "devices": {
                           MAC_TV: {"ip": IP_TV, "mac": MAC_TV, "host": "", "seen": 1, "f": [[1, -5, 0, 0, 0]], "h": []}}}).encode()),
                       ("bad ip", json.dumps({"v": 1, "unit": 1024, "f0": 300, "h0": 3600, "devices": {
                           MAC_TV: {"ip": "x;y", "mac": MAC_TV, "host": "", "seen": 1, "f": [], "h": []}}}).encode()),
                       ("bool", json.dumps({"v": 1, "unit": 1024, "f0": 300, "h0": 3600, "devices": {
                           MAC_TV: {"ip": IP_TV, "mac": MAC_TV, "host": "", "seen": True, "f": [], "h": []}}}).encode()),
                       ("huge", b" " * (M._bwm.BW_CLIENTS_FILE_MAX + 10)), ("binary", b"\xff\xfe\x00")):
    with open(P, "wb") as f:
        f.write(content)
    c = M._bwm.ClientUsage(path=P)
    check(c.devs == {} and c.since is None, "load: %s file ignored" % label)
os.unlink(P)
check(M._bwm.ClientUsage(path=P).devs == {}, "load: missing file -> empty")
# stale rows dropped on load
u3 = fresh()
u3.feed(T0, [(IP_TV, 5000, 5, 2.0)])
u3.save(now=T0)
try:
    M.time.time = lambda: T0 + 2 * 86400
    u4 = M._bwm.ClientUsage(path=P)
finally:
    M.time.time = real_time
check(not u4.devs[MAC_TV]["five"] and len(u4.devs[MAC_TV]["hour"]) == 1, "load: 5 min rows older than 24 h dropped")

# ── device inventory merge ─────────────────────────────────────────────────
real_state = M._devm._devices_state
try:
    M._bwm._BW_DEVIDX.update(at=0.0, idx=None)
    M._devm._devices_state = lambda: ([
        {"id": "m1", "name": "TV", "name_source": "user", "mac": MAC_TV.upper(), "type": "tv", "zone": "lan",
         "zone_name": "LAN", "vendor": "Example TV", "current_ips": [IP_TV], "ips": [IP_TV],
         "top_destinations": [{"name": "a.example", "ip": "203.0.113.1"}, {"name": "", "ip": "203.0.113.2"},
                              {"name": "c.example"}, {"name": "d.example"}]},
        {"id": "m2", "name": "Old holder", "mac": "02:00:5e:99:00:01", "ips": [IP_PC], "current_ips": []},
        {"id": "m3", "name": "PC", "mac": MAC_PC, "current_ips": [IP_PC], "ips": [IP_PC]},
        "junk"], [], 0, True)
    ix = M._bwm._bw_device_index(now=1000.0)
    check(ix["mac"][MAC_TV]["id"] == "m1" and ix["mac"][MAC_TV]["dests"] == ["a.example", "203.0.113.2", "c.example"],
          "inventory: by MAC (lower-case), top 3 destinations (name, else address)")
    check(ix["ip"][IP_PC]["id"] == "m3", "inventory: the current holder claims an address first")
    M._devm._devices_state = lambda: (_ for _ in ()).throw(RuntimeError("x"))
    check(M._bwm._bw_device_index(now=1010.0) is ix, "inventory: cached for 30 s")
    check(M._bwm._bw_device_index(now=2000.0) == {"mac": {}, "ip": {}}, "inventory: unreadable -> empty, no exception")
finally:
    M._devm._devices_state = real_state
    M._bwm._BW_DEVIDX.update(at=0.0, idx=None)

# ── client targets: active leases + fresh WireGuard peers ──────────────────
real_bl, real_arp, real_wg, real_own = M.build_leases, M.arp_online, M._devm._devices_wg_peers, M._bwm._host_ipv4_addrs
try:
    M._bwm._host_ipv4_addrs = lambda: {"192.0.2.1"}
    M.build_leases = lambda: {"ok": True, "leases": [
        {"ip": "192.0.2.1", "hostname": "router", "mac": "00:00:5e:00:53:01"},
        {"ip": IP_TV, "hostname": "tv", "mac": MAC_TV}, {"ip": IP_PC, "hostname": "pc", "mac": MAC_PC},
        {"ip": "fe80::1", "hostname": "v6", "mac": MAC_PH}]}
    M.arp_online = lambda ip: ip in (IP_TV, "192.0.2.1")
    M._devm._devices_wg_peers = lambda: [
        {"name": "laptop", "allowed_ips": [IP_VPN + "/32", "10.50.0.0/24"], "last_handshake": 10_000},
        {"name": "stale", "allowed_ips": ["198.51.100.8/32"], "last_handshake": 1},
        "junk"]
    tg = M._bwm._bw_client_targets(now=10_060)
    check(sorted(tg) == sorted([IP_TV, IP_VPN]), "targets: online leases + fresh VPN /32 peers only, never the router %s" % sorted(tg))
    check(tg[IP_VPN]["hostname"] == "laptop" and tg[IP_VPN]["mac"] == "", "targets: VPN peer named like the peer")
finally:
    M.build_leases, M.arp_online, M._devm._devices_wg_peers, M._bwm._host_ipv4_addrs = real_bl, real_arp, real_wg, real_own

# ── endpoint ───────────────────────────────────────────────────────────────
r = H.request("GET", "/api/bandwidth/top?range=24h&dir=down")
check(r.status == 401, "endpoint: 401 without a session")
M._bwm._CLIENT_USAGE = u
r = H.request("GET", "/api/bandwidth/top?range=7d&dir=total", role="viewer")
check(r.status == 200 and r.json.get("ok") and r.json["range"] == "7d" and r.json["dir"] == "total",
      "endpoint: viewer 200 (%s)" % r.status)
check(r.json["devices"] and all("dests" not in x for x in r.json["devices"]), "endpoint: viewer gets no destinations")
check(r.json["error"], "endpoint: tracking unavailable in the sandbox -> error text")
r = H.request("GET", "/api/bandwidth/top?range=24h", role="admin")
check(r.status == 200 and all("dests" in x for x in r.json["devices"]), "endpoint: admin gets destinations")
r = H.request("GET", "/api/bandwidth/top?range=%3Bid&dir=..%2F", role="admin")
check(r.status == 200 and r.json["range"] == "now" and r.json["dir"] == "down", "endpoint: parameters validated")
import route_policy  # noqa: E402
check("GET /api/bandwidth/top" in route_policy.VIEWER_OK, "route_policy: viewer-readable")
src = open(os.path.join(ROOT, "www", "includes", "api_server.py")).read()
check("start_bw_clients()" in src.split("def main():")[1], "main starts the history sync thread")
check("_CLIENT_USAGE.save()" in src.split("def _self_restart")[1].split("def ")[0], "reload saves the history first")

H.close()
print("bw_top_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
