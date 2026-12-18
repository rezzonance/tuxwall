#!/usr/bin/env python3
"""CrowdSec decisions from the Local API stream (www/includes/crowdsec.py,
_DecisionStream, 3.6.0), over the fail-closed api_harness sandbox:
  python3 tools/crowdsec_stream_check.py
A fake Local API serves /v1/decisions/stream on loopback (startup = full
list, then deltas per bouncer key, like CrowdSec), `cscli bouncers` is
answered in memory and CrowdSec's SQLite database is a scratch file.
Documentation addresses only.

Covers: first read registers the dashboard's own bouncer and stores the key
0600 (never the firewall bouncer's); full pull then deltas (one request
each, no cscli list); CAPI / lists origins left out; one row per address,
the longest-lasting decision; created times from SQLite, "first seen" when
the database can't be read; a ban or unban shows on the very next read after
the interactive (hard) invalidation, a soft one within one background
refresh; a rejected key re-registers once and pulls in full; the Local API
down -> cscli fallback with the long TTL, the stream retried after the
back-off; the periodic full re-pull; no undefined name hiding behind the
fallback.
"""
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import types
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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


def wait_for(pred, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.01)
    return pred()


H = api_harness.Harness(name="api_server_crowdsec_stream")
A = H.mod
C = A._crowd
LOG = []
A.print = C.print = lambda *a, **k: LOG.append(" ".join(str(x) for x in a))
S = H.scratch


# ---- fake Local API ---------------------------------------------------------
class Lapi:
    def __init__(self):
        self.decs = {}          # id -> decision as the stream sends it
        self.keys = set()
        self.sent = {}          # key -> ids already sent to that bouncer
        self.requests = []      # (startup, key)
        self.down = False
        self.next_id = 1000

    def add(self, value, origin="cscli", scenario="honeypot/tuxwall", hours=24, scope="Ip"):
        self.next_id += 1
        self.decs[self.next_id] = {"id": self.next_id, "uuid": "u%d" % self.next_id, "origin": origin,
                                   "scenario": scenario, "scope": scope, "type": "ban", "value": value,
                                   "duration": "%dh0m0s" % hours}
        return self.next_id

    def stream(self, key, startup):
        self.requests.append((startup, key))
        cur = set(self.decs)
        if startup:
            self.sent[key] = cur
            return {"new": [self.decs[i] for i in sorted(cur)], "deleted": []}
        old = self.sent.get(key, set())
        self.sent[key] = cur
        return {"new": [self.decs[i] for i in sorted(cur - old)],
                "deleted": [{"id": i, "value": "x", "scope": "Ip", "type": "ban"} for i in sorted(old - cur)]}


L = Lapi()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        key = self.headers.get("X-Api-Key")
        if L.down:
            self.send_response(503)
            self.end_headers()
            return
        if u.path != "/v1/decisions/stream" or key not in L.keys:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b'{"message":"access forbidden"}')
            return
        check(q.get("scopes") == [C._STREAM_SCOPES], "stream asks for the dashboard's scopes")
        body = json.dumps(L.stream(key, q.get("startup") == ["true"])).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
api_harness._allowed_ports.add(srv.server_address[1])
threading.Thread(target=srv.serve_forever, daemon=True).start()

# ---- fake cscli (bouncer registration only) + files in the scratch dir ----
CSCLI = []


def fake_run(args, **kw):
    CSCLI.append(list(args[1:]))
    if args[1:3] == ["bouncers", "add"]:
        check(args[3] == C.DASH_BOUNCER_NAME and args[3] != "cs-firewall-bouncer",
              "registers its own bouncer name")
        key = "key-%d" % len(CSCLI)
        L.keys.add(key)
        return subprocess.CompletedProcess(args, 0, key + "\n", "")
    if args[1:3] == ["bouncers", "delete"]:
        return subprocess.CompletedProcess(args, 0, "", "")
    return subprocess.CompletedProcess(args, 1, "", "unexpected cscli call")


C.subprocess = types.SimpleNamespace(run=fake_run, CompletedProcess=subprocess.CompletedProcess)
C.CROWDSEC_BIN = "cscli"
C.DASH_BOUNCER_KEY_FILE = os.path.join(S, "crowdsec-dashboard-bouncer.key")
C.LAPI_CREDENTIALS = os.path.join(S, "local_api_credentials.yaml")
C.CROWDSEC_CONFIG = os.path.join(S, "config.yaml")
DB = os.path.join(S, "crowdsec.db")
with open(C.LAPI_CREDENTIALS, "w") as fh:
    fh.write("url: http://127.0.0.1:%d/\nlogin: x\npassword: not-read\n" % srv.server_address[1])
with open(C.CROWDSEC_CONFIG, "w") as fh:
    fh.write("common:\n  log_level: info\ndb_config:\n  type: sqlite\n  db_path: %s\n" % DB)
db = sqlite3.connect(DB)
db.execute("create table decisions (id integer primary key, created_at text, until text)")
db.commit()


def db_created(i, created):
    db.execute("insert or replace into decisions values (?, ?, ?)", (i, created, "2099-01-01 00:00:00+00:00"))
    db.commit()


CSCLI_LIST = []


def fake_cscli_list():
    CSCLI_LIST.append(1)
    return {"ok": True, "source": "cscli",
            "decisions": [{"ip": "192.0.2.250", "id": 1, "scope": "Ip", "scenario": "x", "type": "ban",
                           "origin": "cscli", "created": "", "until": "", "until_ts": None,
                           "simulated": False, "expiring": False}]}


C._fetch_crowdsec_decisions_cscli = fake_cscli_list
C._read_custom_blocklist = lambda: []


def fresh_stream():
    C._DEC_STREAM = C._DecisionStream()
    for c in (C._CROWDSEC_DEC_CACHE, C._CROWDSEC_PANEL_CACHE, C._CROWDSEC_BAN_STATE_CACHE):
        assert wait_for(lambda c=c: not c.refreshing), "refresh still running"
        c.drop()


def rows():
    r = C._fetch_crowdsec_active_decisions()
    return r, {d["ip"]: d for d in r.get("decisions") or []}


# ---- tests -------------------------------------------------------------------
def t_full_then_delta():
    fresh_stream()
    a = L.add("192.0.2.1")
    db_created(a, "2026-12-01 10:20:30.123456789+00:00")
    L.add("192.0.2.2", origin="CAPI")
    L.add("192.0.2.3", origin="lists", scenario="firehol")
    long_ = L.add("192.0.2.4", hours=48, scenario="custom/local-ban")   # before the short one:
    short = L.add("192.0.2.4", hours=2)                                 # "last wins" must not pass
    db_created(short, "2026-12-02 00:00:00+00:00")
    db_created(long_, "2026-12-03 00:00:00+00:00")
    L.add("2001:db8::7")
    r, by = rows()
    check(r.get("ok") and r.get("source") == "lapi", "stream answers (source lapi)")
    check(not CSCLI_LIST, "no cscli decisions list when the stream works")
    check(set(by) == {"192.0.2.1", "192.0.2.4", "2001:db8::7"}, "CAPI and lists origins left out (%s)" % sorted(by))
    check(len(r["decisions"]) == 3, "one row per address")
    check(by["192.0.2.4"]["scenario"] == "custom/local-ban", "the longest-lasting decision is the row shown")
    check(by["192.0.2.1"]["created"] == "2026-12-01T10:20:30Z", "created time from SQLite, as ISO UTC")
    check(by["2001:db8::7"]["created"] == "", "no SQLite row and not seen in a delta: created unknown")
    check(by["192.0.2.1"]["until_ts"] and abs(by["192.0.2.1"]["until_ts"] - (time.time() + 86400)) < 60,
          "until from the remaining duration")
    check(C._CROWDSEC_DEC_CACHE.ttl == C._DEC_TTL_STREAM, "short TTL while the stream works")
    st = os.stat(C.DASH_BOUNCER_KEY_FILE)
    check(st.st_mode & 0o777 == 0o600, "bouncer key stored 0600")
    check(sum(1 for c in CSCLI if c[:2] == ["bouncers", "add"]) == 1, "registered once")
    check(L.requests[-1][0] is True, "first pull is a full (startup) pull")

    n = len(L.requests)
    new = L.add("198.51.100.5", scenario="custom/local-ban")
    t0 = time.time()
    r, by = rows()
    check(len(L.requests) == n + 1 and L.requests[-1][0] is False, "next read is one delta request")
    check("198.51.100.5" in by, "a new decision shows on the next read")
    ts = C._host._parse_iso(by["198.51.100.5"]["created"])
    check(ts is not None and abs(ts - t0) < 5, "not in SQLite but arrived in a delta: created ~ now")
    del L.decs[new]
    r, by = rows()
    check("198.51.100.5" not in by, "a deleted decision disappears on the next read")
    check(not CSCLI_LIST, "still no cscli decisions list")


def t_interactive_and_soft():
    fresh_stream()
    L.decs.clear()
    L.add("192.0.2.10")
    st = C.build_crowdsec_ban_state()
    check(st.get("ok") and "192.0.2.10" in st["ips"], "ban-state from the stream")
    i = L.add("198.51.100.20", scenario="custom/local-ban")
    C._invalidate_crowdsec_decisions_cache()          # what an interactive ban does
    t0 = time.time()
    st = C.build_crowdsec_ban_state()
    check("198.51.100.20" in st["ips"] and time.time() - t0 < 2, "interactive ban visible at once (no 30 s rebuild)")
    panel = C.build_crowdsec()
    check(any(d["ip"] == "198.51.100.20" for d in panel.get("decisions") or []), "CrowdSec page shows it at once")
    del L.decs[i]
    C._invalidate_crowdsec_decisions_cache()          # interactive unban
    check("198.51.100.20" not in C.build_crowdsec_ban_state()["ips"], "interactive unban visible at once")
    L.add("198.51.100.21")
    C._invalidate_crowdsec_decisions_cache(soft=True)  # automatic (deception) ban
    C.build_crowdsec_ban_state()
    check(wait_for(lambda: any(d["ip"] == "198.51.100.21"
                               for d in (C._CROWDSEC_DEC_CACHE.peek()[0] or {}).get("decisions", []))),
          "soft invalidation: picked up by the background refresh")
    check(not CSCLI_LIST, "no cscli decisions list on any of these paths")


def t_key_rejected():
    fresh_stream()
    rows()
    L.keys.clear()                                     # bouncer deleted by an admin
    adds = sum(1 for c in CSCLI if c[:2] == ["bouncers", "add"])
    r, by = rows()
    check(r.get("source") == "lapi", "rejected key: re-registered and served from the stream")
    check(sum(1 for c in CSCLI if c[:2] == ["bouncers", "add"]) == adds + 1, "re-registered exactly once")
    check(L.requests[-1][0] is True, "a new bouncer pulls in full")
    with open(C.DASH_BOUNCER_KEY_FILE) as fh:
        check(fh.read().strip() in L.keys, "new key stored")
    L.keys.clear()
    r, _ = rows()
    check(r.get("source") == "cscli", "second rejection within 10 min: no re-registration loop, cscli fallback")


def t_down_fallback():
    fresh_stream()
    CSCLI_LIST.clear()
    L.down = True
    r, by = rows()
    check(r.get("ok") and r.get("source") == "cscli" and CSCLI_LIST, "Local API down: cscli fallback")
    check(C._CROWDSEC_DEC_CACHE.ttl == C._CROWDSEC_DEC_TTL, "long TTL while on cscli")
    check("not defined" not in str(r.get("stream_error")), "stream error is not an undefined name")
    L.down = False
    n = len(L.requests)
    rows()
    check(len(L.requests) == n, "within the back-off the stream is not retried")
    C._DEC_STREAM.failed_at -= C._STREAM_RETRY_AFTER + 1
    r, _ = rows()
    check(r.get("source") == "lapi" and L.requests[-1][0] is True, "after the back-off: stream again, full pull")
    CSCLI_LIST.clear()


def t_periodic_full():
    fresh_stream()
    rows()
    rows()
    check(L.requests[-1][0] is False, "delta between full pulls")
    C._DEC_STREAM.last_full -= C._STREAM_FULL_EVERY + 1
    rows()
    check(L.requests[-1][0] is True, "full re-pull after %ds" % C._STREAM_FULL_EVERY)


def t_no_sqlite():
    fresh_stream()
    saved = C.CROWDSEC_CONFIG
    C.CROWDSEC_CONFIG = os.path.join(S, "missing.yaml")
    started = []
    C._DecisionStream._start_backfill = lambda self: started.append(1)
    try:
        r, by = rows()
        check(r.get("source") == "lapi" and started == [1], "no SQLite: one cscli created-time backfill started")
        L.add("198.51.100.30")
        r, by = rows()
        check(C._host._parse_iso(by["198.51.100.30"]["created"]) is not None, "no SQLite: delta decisions get first-seen")
    finally:
        C.CROWDSEC_CONFIG = saved
        del C._DecisionStream._start_backfill


def t_helpers():
    check(C._sqlite_iso("2026-12-18 01:06:14.73072902+00:00") == "2026-12-18T01:06:14Z", "sqlite time, UTC")
    check(C._sqlite_iso("2026-12-18 03:06:14+02:00") == "2026-12-18T01:06:14Z", "sqlite time, offset converted")
    check(C._sqlite_iso("") == "" and C._sqlite_iso(None) == "", "sqlite time, empty")
    check(C._lapi_url() == "http://127.0.0.1:%d" % srv.server_address[1], "Local API URL from local_api_credentials.yaml")


for t in (t_helpers, t_full_then_delta, t_interactive_and_soft, t_key_rejected, t_down_fallback,
          t_periodic_full, t_no_sqlite):
    try:
        t()
    except Exception as exc:
        import traceback
        traceback.print_exc()
        check(False, "%s raised %r" % (t.__name__, exc))

srv.shutdown()
H.close()
print("crowdsec_stream_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
