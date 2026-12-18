#!/usr/bin/env python3
"""Dynamic DNS (3.5.3): www/includes/ddns.py, its API routes, units and hook.

    python3 tools/ddns_check.py

Every provider is a LOCAL mock HTTP server on 127.0.0.1 (Cloudflare v4 API,
DuckDNS, a custom dyndns-style URL, the /cdn-cgi/trace address check): no
request leaves this machine, no real DNS record changes. Addresses are
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32); `ip -j` output is a fixture; times are relative to now.
Checks: validation / bad config, change detection (no-op when unchanged,
only the changed record is touched), the 24 h refresh, backoff + the
debounced alert, "Update now", token masking and keep-on-blank, redaction
(state, journal lines, API, incident, tuxwall-diag), IPv4/IPv6 selection
(public WAN, external check + cache, temporary/deprecated skipped, LAN
fallback, sticky), file modes, the API over the loopback harness (roles,
CSRF), units / dispatcher hook / packaging.
"""
import base64
import contextlib
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INC = os.path.join(ROOT, "www", "includes")
PKG = os.path.join(ROOT, "pkg")
sys.path[:0] = [INC, os.path.dirname(os.path.abspath(__file__))]
import ddns as D  # noqa: E402

PASS = FAIL = 0
CF_TOKEN = "cf-fixture-token-AAAA0000bbbb1111cccc2222"
DUCK_TOKEN = "00000000-fixture-duck-token-0000wxyz"
CUSTOM_PW = "custom-fixture-password-9876"
CUSTOM_KEY = "querykey-fixture-55667788"


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


# ── the mock providers ──────────────────────────────────────────────────────
class Mock:
    def __init__(self):
        self.reset()

    def reset(self):
        self.log = []
        self.zones = {"example.com": "zone0001aa", "example.org": "zone0002bb"}
        self.records = {}                  # rid -> {type, name, content, proxied, zone}
        self.seq = 0
        self.cf_fail = None                # HTTP status to answer every Cloudflare call with
        self.cf_echo_token = False         # error message echoes the Authorization header (redaction test)
        self.duck = {}                     # domain -> {"ip", "ipv6"}
        self.trace4 = "203.0.113.77"
        self.trace6 = "2001:db8:ffff::77"
        self.trace_status = 200
        self.custom_answer = (200, "good")
        self.custom_need_auth = None       # (user, password)

    def add_record(self, zone, rtype, name, content, proxied=False):
        self.seq += 1
        rid = "rec%04d" % self.seq
        self.records[rid] = {"id": rid, "type": rtype, "name": name, "content": content, "proxied": proxied,
                             "zone": self.zones[zone]}
        return rid

    def count(self, prefix=""):
        return len([x for x in self.log if x[1].startswith(prefix)])


MOCK = Mock()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, status, body, ctype="application/json"):
        data = (json.dumps(body) if not isinstance(body, str) else body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, method):
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n).decode()) if n else None
        MOCK.log.append((method, u.path, q, dict(self.headers), body))
        if u.path.startswith("/cf/"):
            return self._cf(method, u.path[3:], q, body)
        if u.path == "/duck/update":
            return self._duck(q)
        if u.path.startswith("/custom/"):
            return self._custom(u.path, q)
        if u.path == "/trace4":
            return self._reply(MOCK.trace_status, "fl=1f1\nh=1.1.1.1\nip=%s\nts=1\nvisit_scheme=https\n" % MOCK.trace4,
                               "text/plain")
        if u.path == "/trace6":
            return self._reply(MOCK.trace_status, "fl=1f1\nip=%s\nts=1\n" % MOCK.trace6, "text/plain")
        if u.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/custom/update")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        return self._reply(404, {"success": False})

    def _cf(self, method, path, q, body):
        if MOCK.cf_fail:
            return self._reply(MOCK.cf_fail, {"success": False, "errors": [{"code": 1000, "message": "fixture failure"}]})
        auth = self.headers.get("Authorization", "")
        if auth != "Bearer " + CF_TOKEN:
            msg = "Invalid access token" + ((" " + auth) if MOCK.cf_echo_token else "")
            return self._reply(403, {"success": False, "errors": [{"code": 9109, "message": msg}]})
        parts = path.strip("/").split("/")
        if parts == ["zones"] and method == "GET":
            zid = MOCK.zones.get(q.get("name"))
            return self._reply(200, {"success": True, "result": [{"id": zid, "name": q["name"]}] if zid else []})
        if len(parts) >= 3 and parts[0] == "zones" and parts[2] == "dns_records":
            zid = parts[1]
            if zid not in MOCK.zones.values():
                return self._reply(404, {"success": False, "errors": [{"code": 7003, "message": "no such zone"}]})
            if len(parts) == 3 and method == "GET":
                res = [r for r in MOCK.records.values() if r["zone"] == zid and r["type"] == q.get("type")
                       and r["name"] == q.get("name")]
                return self._reply(200, {"success": True, "result": res})
            if len(parts) == 3 and method == "POST":
                MOCK.seq += 1
                rid = "rec%04d" % MOCK.seq
                MOCK.records[rid] = dict(body, id=rid, zone=zid)
                return self._reply(200, {"success": True, "result": MOCK.records[rid]})
            if len(parts) == 4 and method == "PATCH" and parts[3] in MOCK.records:
                MOCK.records[parts[3]].update(body)
                return self._reply(200, {"success": True, "result": MOCK.records[parts[3]]})
        return self._reply(400, {"success": False, "errors": [{"code": 1, "message": "bad request"}]})

    def _duck(self, q):
        if q.get("token") != DUCK_TOKEN:
            return self._reply(200, "KO", "text/plain")
        cur = MOCK.duck.setdefault(q.get("domains"), {})
        new = {k: v for k, v in (("ip", q.get("ip")), ("ipv6", q.get("ipv6"))) if v}
        changed = any(cur.get(k) != v for k, v in new.items())
        cur.update(new)
        return self._reply(200, "OK\n%s\n%s\n%s" % (cur.get("ip", ""), cur.get("ipv6", ""),
                                                   "UPDATED" if changed else "NOCHANGE"), "text/plain")

    def _custom(self, path, q):
        if MOCK.custom_need_auth:
            want = "Basic " + base64.b64encode(("%s:%s" % MOCK.custom_need_auth).encode()).decode()
            if self.headers.get("Authorization") != want:
                return self._reply(401, "badauth", "text/plain")
        st, text = MOCK.custom_answer
        return self._reply(st, text, "text/plain")

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PATCH(self):
        self._handle("PATCH")


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


SRV = Server(("127.0.0.1", 0), Handler)
PORT = SRV.server_address[1]
BASE = "http://127.0.0.1:%d" % PORT
threading.Thread(target=SRV.serve_forever, daemon=True).start()
D.CF_API = BASE + "/cf"
D.DUCKDNS_URL = BASE + "/duck/update"
D.TRACE_V4 = BASE + "/trace4"
D.TRACE_V6 = BASE + "/trace6"


# ── `ip -j` fixtures ────────────────────────────────────────────────────────
class Net:
    """What `ip -j ... ` answers. Addresses: documentation ranges only."""

    def __init__(self):
        self.wan = "wan0"
        self.v4 = [{"local": "198.51.100.10", "prefixlen": 24, "scope": "global", "dynamic": True}]
        self.wan6 = [{"family": "inet6", "local": "2001:db8:1::10", "prefixlen": 128, "scope": "global",
                      "dynamic": True, "preferred_life_time": 3000},
                     {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"}]
        self.lan6 = {"lan0": [{"family": "inet6", "local": "2001:db8:2:1::1", "prefixlen": 64, "scope": "global"},
                              {"family": "inet6", "local": "fd00::1", "prefixlen": 64, "scope": "global"}],
                     "wg0": [{"family": "inet6", "local": "2001:db8:9::1", "prefixlen": 64, "scope": "global"}]}
        self.calls = []

    def __call__(self, args):
        self.calls.append(tuple(args))
        if args[1:] == ["route", "show", "default"]:
            return [{"dst": "default", "dev": self.wan}] if self.wan else []
        if args[0] == "-4" and args[1] == "addr":
            return [{"ifname": self.wan, "addr_info": self.v4 + [{}]}]
        if args[0] == "-6" and args[1] == "addr":
            if "dev" in args:
                return [{"ifname": self.wan, "addr_info": self.wan6 + [{}]}]
            out = [{"ifname": self.wan, "addr_info": self.wan6}]
            out += [{"ifname": k, "addr_info": v} for k, v in self.lan6.items()]
            return out
        return []


class Env:
    """Temp config/state/lock + a detector on the fixture network."""

    def __init__(self):
        self.d = tempfile.mkdtemp(prefix="tw-ddns-")
        self.cfg = os.path.join(self.d, "ddns.json")
        self.state = os.path.join(self.d, "ddns-state.json")
        self.lock = os.path.join(self.d, "ddns.lock")
        self.ifj = os.path.join(self.d, "interfaces.json")
        self.net = Net()
        self.lines = []
        MOCK.reset()

    def det(self):
        return D.Detector(ip_json=self.net, interfaces_json=self.ifj)

    def run(self, now, force=(), log=None):
        return D.run_once(self.cfg, self.state, self.lock, now=now, force_ids=force, detector=self.det(),
                          log=log or self.lines.append)

    def add(self, raw):
        return D.save_entry(raw, self.cfg)["id"]

    def st(self, eid=None):
        s = D.load_state(self.state)
        return s["entries"].get(eid) if eid else s

    def close(self):
        shutil.rmtree(self.d, ignore_errors=True)


@contextlib.contextmanager
def env():
    e = Env()
    try:
        yield e
    finally:
        e.close()


T0 = time.time()
CF = {"provider": "cloudflare", "hostname": "home", "zone": "example.com", "token": CF_TOKEN, "ipv4": True}


def everything(e):
    """Every byte the feature wrote or logged (state, journal lines) + the mock's answers."""
    out = "\n".join(e.lines)
    for p in (e.state,):
        if os.path.exists(p):
            out += open(p).read()
    return out


# ── tests ───────────────────────────────────────────────────────────────────
def t_validation():
    ok = D.clean_entry(dict(CF))
    check(ok["hostname"] == "home.example.com" and ok["zone"] == "example.com" and ok["proxied"] is False
          and ok["ipv4"] and not ok["ipv6"] and D.ID_RE.match(ok["id"]),
          "cloudflare: short name joins the zone, proxied off by default, IPv4 only by default")
    check(D.clean_entry(dict(CF, hostname="*"))["hostname"] == "*.example.com", "cloudflare: wildcard record")
    check(D.clean_entry(dict(CF, hostname="Home.Example.COM."))["hostname"] == "home.example.com", "names lower-cased")
    bad = [
        ({"provider": "noip"}, "provider"),
        (dict(CF, ipv4=False, ipv6=False), "IPv4, IPv6"),
        (dict(CF, zone="not a zone"), "Zone"),
        (dict(CF, hostname="home.example.net"), "inside the zone"),
        (dict(CF, hostname=""), "Hostname"),
        (dict(CF, token=""), "Token: required"),
        (dict(CF, token="has space in it"), "no spaces"),
        ({"provider": "duckdns", "hostname": "bad_name!", "token": DUCK_TOKEN}, "Subdomain"),
        ({"provider": "custom", "hostname": "h.example.net", "url": "ftp://x.example.net/"}, "https://"),
        ({"provider": "custom", "hostname": "h.example.net", "url": "https://u:p@x.example.net/u"}, "own fields"),
        ({"provider": "custom", "hostname": "h.example.net", "url": "http://dyn.example.net/u?ip={ipv4}",
          "username": "me", "password": "pw-12345678"}, "https:// URL"),
        ({"provider": "custom", "hostname": "h.example.net", "url": "https://dyn.example.net/u",
          "username": "me"}, "Password: required"),
        ({"provider": "custom", "hostname": "", "url": "https://dyn.example.net/u"}, "Hostname"),
        ({"provider": "custom", "hostname": "h.example.net"}, "URL: required"),
        ("not a dict", "object"),
        (dict(CF, hostname=["x"]), "expected text"),
    ]
    for raw, want in bad:
        try:
            D.clean_entry(raw)
            check(False, "refused: %r" % (raw,))
        except ValueError as exc:
            check(want in str(exc) and CF_TOKEN not in str(exc), "refused %r -> %s" % (want, exc))
    loop = D.clean_entry({"provider": "custom", "hostname": "h.example.net", "url": "http://127.0.0.1:1/u",
                          "username": "me", "password": "pw-12345678"})
    check(loop["password"] == "pw-12345678", "basic auth over http only to a loopback host")
    duck = D.clean_entry({"provider": "duckdns", "hostname": "MyHome.duckdns.org", "token": DUCK_TOKEN,
                          "ipv6": True})
    check(duck["hostname"] == "myhome" and duck["ipv4"] and duck["ipv6"], "duckdns: .duckdns.org stripped")
    with env() as e:
        e.add(CF)
        try:
            e.add(dict(CF))
            check(False, "duplicate refused")
        except ValueError as exc:
            check("already" in str(exc), "duplicate entry refused")
        try:
            D.save_entry(dict(CF, id="ffffffff"), e.cfg)
            check(False, "unknown id")
        except KeyError:
            check(True, "save with an unknown id -> KeyError (404)")
        try:
            D.delete_entry("ffffffff", e.cfg)
            check(False, "delete unknown")
        except KeyError:
            check(True, "delete an unknown id -> KeyError (404)")
        for i in range(D.MAX_ENTRIES - 1):
            e.add({"provider": "duckdns", "hostname": "h%d" % i, "token": DUCK_TOKEN})
        try:
            e.add({"provider": "duckdns", "hostname": "one-too-many", "token": DUCK_TOKEN})
            check(False, "entry cap")
        except ValueError as exc:
            check("At most" in str(exc), "at most MAX_ENTRIES entries")
    # bad files on disk: never a crash, never a provider call
    with env() as e:
        for content in ("{not json", '{"entries": "x"}', '[1, 2]', '{"entries": [{"id": "../../x", "provider": '
                        '"cloudflare"}, {"id": "0a1b2c3d"}, 5]}', ""):
            with open(e.cfg, "w") as f:
                f.write(content)
            try:
                s = e.run(T0)
                ok = s["called"] == 0
            except Exception as exc:  # noqa: BLE001
                ok = False
                print("   ", repr(exc))
            check(ok and MOCK.count() == 0, "bad config %r: no crash, no provider call" % content[:30])
        with open(e.state, "w") as f:
            f.write("{broken")
        check(D.load_state(e.state)["entries"] == {}, "broken state file -> empty state")
        with open(e.cfg, "w") as f:
            json.dump({"entries": [dict(D.clean_entry(CF), id="0a1b2c3d", provider="nosuch")]}, f)
        s = e.run(T0)
        check(s["called"] == 1 and e.st("0a1b2c3d")["status"] == "error" and MOCK.count() == 0,
              "unknown provider in the file -> an error on that entry, no request")


def t_no_entries():
    with env() as e:
        s = e.run(T0)
        check(s == {"entries": 0, "called": 0, "results": []} and MOCK.count() == 0 and not e.net.calls,
              "no config file: nothing looked up, nothing sent")
        check(not os.path.exists(e.state), "no config file: no state file written")
        eid = e.add(dict(CF, enabled=False))
        s = e.run(T0)
        check(s["entries"] == 0 and MOCK.count() == 0 and not e.net.calls, "only disabled entries: a no-op")
        v = D.view(e.cfg, e.state)
        check(v["entries"][0]["status"] == "disabled", "disabled entry shown as disabled")
        try:
            D.update_now(eid, e.cfg, e.state, e.lock, detector=e.det())
            check(False, "update_now on a disabled entry")
        except ValueError:
            check(True, "Update now on a disabled entry refused")


def t_cloudflare_flow():
    with env() as e:
        eid = e.add(dict(CF, ipv6=True))
        s = e.run(T0)
        st = e.st(eid)
        recs = sorted(MOCK.records.values(), key=lambda r: r["type"])
        check(s["called"] == 1 and st["status"] == "ok" and st["v4"] == "198.51.100.10" and st["v6"] == "2001:db8:1::10",
              "first run: both addresses published (%r)" % st.get("message"))
        check([(r["type"], r["name"], r["content"], r["proxied"]) for r in recs] ==
              [("A", "home.example.com", "198.51.100.10", False), ("AAAA", "home.example.com", "2001:db8:1::10", False)],
              "records created with proxied off")
        check(MOCK.count("/cf/zones") == 5 and [x[0] for x in MOCK.log] == ["GET", "GET", "POST", "GET", "POST"],
              "zone lookup + per record GET then POST")
        check(all(x[3].get("Authorization") == "Bearer " + CF_TOKEN for x in MOCK.log), "Bearer token sent")
        check(all(x[4] is None or x[4].get("comment") == "TuxWall Dynamic DNS" for x in MOCK.log if x[0] == "POST"),
              "created records carry a comment")
        check(st["cf"]["zone_id"] == "zone0001aa", "zone id cached in the state")
        # unchanged -> nothing at all
        n = MOCK.count()
        for dt in (300, 600, 3600, 86000):
            s = e.run(T0 + dt)
        check(MOCK.count() == n and s["called"] == 0 and s["results"][0]["action"] == "unchanged",
              "unchanged address: no provider call for a day")
        # the WAN address changes -> only the A record, zone id from the cache, PATCH
        e.net.v4 = [{"local": "198.51.100.20", "prefixlen": 24, "scope": "global"}]
        s = e.run(T0 + 86100)
        new = MOCK.log[n:]
        check([(x[0], x[1].rsplit("/", 1)[-1]) for x in new] == [("GET", "dns_records"), ("PATCH", recs[0]["id"])]
              and new[1][4] == {"content": "198.51.100.20", "proxied": False},
              "v4 change: GET + PATCH of the A record only (%r)" % [(x[0], x[1]) for x in new])
        st = e.st(eid)
        check(st["v4"] == "198.51.100.20" and st["last_change"] == T0 + 86100 and st["last_success"] == T0 + 86100,
              "state follows the change")
        check(MOCK.records[recs[0]["id"]]["content"] == "198.51.100.20", "provider record updated")
        # 24 h refresh per record: asked again, but nothing to change -> a GET only
        n = MOCK.count()
        s = e.run(T0 + D.REFRESH)
        new = MOCK.log[n:]
        check(len(new) == 1 and new[0][0] == "GET" and new[0][2].get("type") == "AAAA"
              and s["results"][0]["action"] == "confirmed", "24 h after its last update the AAAA record is re-read")
        n = MOCK.count()
        e.run(T0 + 86100 + D.REFRESH - 10)
        check(MOCK.count() == n, "no refresh before 24 h")
        s = e.run(T0 + 86100 + D.REFRESH)
        new = MOCK.log[n:]
        check(len(new) == 1 and new[0][0] == "GET" and new[0][2].get("type") == "A"
              and s["results"][0]["action"] == "confirmed",
              "24 h refresh of the A record: read, nothing written when it is right")
        check("already" in e.st(eid)["message"], "refresh message says it was already right")
        # someone changed the record by hand -> the refresh repairs it
        MOCK.records[recs[1]["id"]]["content"] = "2001:db8:dead::1"
        n = MOCK.count()
        e.run(T0 + 86100 + 2 * D.REFRESH)
        check([x[0] for x in MOCK.log[n:]] == ["GET", "GET", "PATCH"]
              and MOCK.records[recs[1]["id"]]["content"] == "2001:db8:1::10", "refresh repairs a changed record")
        # editing the entry (proxied on) resets the state: updated on the next run
        D.save_entry(dict(CF, id=eid, ipv6=True, token="", proxied=True), e.cfg)
        n = MOCK.count()
        e.run(T0 + 86100 + 2 * D.REFRESH + 60)
        check([x[0] for x in MOCK.log[n:]] == ["GET", "GET", "PATCH", "GET", "PATCH"]
              and all(r["proxied"] for r in MOCK.records.values()),
              "edited entry: state reset, zone looked up again, proxied applied")
        # clock went back (now before last success) -> treated as due, never stuck
        n = MOCK.count()
        e.run(T0 - 3600)
        check(MOCK.count() > n, "clock moved back: refreshed instead of waiting")
        # two records of one type -> a clear error, no write
        MOCK.add_record("example.com", "A", "home.example.com", "192.0.2.1")
        e.net.v4 = [{"local": "198.51.100.30", "prefixlen": 24, "scope": "global"}]
        n = MOCK.count()
        e.run(T0 + 9 * 86400)
        check("2 A records" in e.st(eid)["message"] and "PATCH" not in [x[0] for x in MOCK.log[n:]],
              "duplicate A records -> error, nothing written")


def t_cloudflare_errors():
    with env() as e:
        eid = e.add(dict(CF, token="cf-wrong-token-9999zzzz8888"))
        MOCK.cf_echo_token = True
        e.run(T0)
        st = e.st(eid)
        check(st["status"] == "error" and "refused the token" in st["message"] and "HTTP 403" in st["message"],
              "bad token -> readable error (%s)" % st["message"])
        blob = everything(e)
        check("cf-wrong-token-9999zzzz8888" not in blob and "zzzz8888" not in blob,
              "token echoed by the provider never stored or logged")
    with env() as e:
        eid = e.add(dict(CF, zone="example.net"))
        e.run(T0)
        check("zone example.net not found" in e.st(eid)["message"], "unknown zone -> readable error")
    with env() as e:
        eid = e.add(CF)
        D.CF_API = "http://127.0.0.1:1/cf"
        try:
            e.run(T0)
        finally:
            D.CF_API = BASE + "/cf"
        st = e.st(eid)
        check(st["status"] == "error" and "connection failed" in st["message"] and "127.0.0.1:1" not in st["message"],
              "unreachable API -> connection failed, no URL in the message (%s)" % st["message"])


def t_backoff_alert():
    with env() as e:
        eid = e.add(CF)
        MOCK.cf_fail = 500
        e.run(T0)
        st = e.st(eid)
        check(st["failures"] == 1 and st["next_try"] == T0 + D.BACKOFF_BASE and st["status"] == "error",
              "first failure: next try after BACKOFF_BASE")
        n = MOCK.count()
        s = e.run(T0 + 60)
        check(MOCK.count() == n and s["results"][0]["action"] == "backoff", "inside the backoff: no request")
        check(D.incident_conditions(e.cfg, e.state) == [], "one failure: no alert")
        e.run(T0 + D.BACKOFF_BASE)
        st = e.st(eid)
        check(st["failures"] == 2 and st["next_try"] == T0 + D.BACKOFF_BASE + 2 * D.BACKOFF_BASE, "doubles")
        check(D.incident_conditions(e.cfg, e.state) == [], "two failures: still no alert (debounced)")
        e.run(T0 + 3 * D.BACKOFF_BASE)
        inc = D.incident_conditions(e.cfg, e.state)
        check(len(inc) == 1 and inc[0][0] == eid and "home.example.com" in inc[0][1] and "3 failed" in inc[0][2]
              and CF_TOKEN not in inc[0][2], "three failures in a row -> alert ddns:failed:<id>")
        # hammering never happens: requests over a day of 5-minute runs stay few
        n = MOCK.count()
        for k in range(1, 289):
            e.run(T0 + 3 * D.BACKOFF_BASE + k * 300)
        tries = MOCK.count() - n
        check(tries <= 9, "a day of failing runs -> %d provider attempts (backoff up to %d s)" % (tries, D.BACKOFF_MAX))
        check(D.backoff(50) == D.BACKOFF_MAX and D.backoff(0) == 0, "backoff capped")
        # "Update now" ignores the backoff, but not twice within MANUAL_GAP
        MOCK.cf_fail = None
        now = T0 + 2 * 86400
        r = D.update_now(eid, e.cfg, e.state, e.lock, detector=e.det(), log=e.lines.append, now=now)
        check(r["action"] == "updated" and r["entry"]["status"] == "ok" and r["entry"]["failures"] == 0,
              "Update now: forced through the backoff, success resets it")
        check(D.incident_conditions(e.cfg, e.state) == [], "success resolves the alert")
        n = MOCK.count()
        r = D.update_now(eid, e.cfg, e.state, e.lock, detector=e.det(), log=e.lines.append, now=now + 5)
        check(r["action"] == "too_soon" and MOCK.count() == n, "Update now twice within MANUAL_GAP -> too_soon")
        r = D.update_now(eid, e.cfg, e.state, e.lock, detector=e.det(), log=e.lines.append, now=now + D.MANUAL_GAP + 1)
        check(r["action"] == "confirmed" and MOCK.count() > n, "Update now later: provider asked again")
        # disabling hides the alert even with failures recorded
        MOCK.cf_fail = 502
        for k in range(4):
            D.update_now(eid, e.cfg, e.state, e.lock, detector=e.det(), log=e.lines.append, now=now + 100 * (k + 1))
        check(len(D.incident_conditions(e.cfg, e.state)) == 1, "failing again -> alert")
        D.save_entry(dict(CF, id=eid, token="", enabled=False), e.cfg)
        check(D.incident_conditions(e.cfg, e.state) == [], "disabled entry -> no alert")
        # busy lock
        with D._FileLock(e.lock):
            pass
        import fcntl
        fd = os.open(e.lock, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            D.save_entry(dict(CF, id=eid, token="", enabled=True), e.cfg)
            D.update_now(eid, e.cfg, e.state, e.lock, detector=e.det(), log=e.lines.append, now=now + 9999)
            check(False, "busy")
        except D.Busy:
            check(True, "Update now while a pass holds the lock -> Busy (409)")
        finally:
            os.close(fd)


def t_duckdns():
    with env() as e:
        eid = e.add({"provider": "duckdns", "hostname": "myhome", "token": DUCK_TOKEN, "ipv4": True, "ipv6": True})
        e.run(T0)
        q = MOCK.log[-1][2]
        check(q == {"domains": "myhome", "token": DUCK_TOKEN, "verbose": "true", "ip": "198.51.100.10",
                    "ipv6": "2001:db8:1::10"}, "duckdns: domains/token/ip/ipv6 sent (%r)" % {k: v for k, v in q.items()
                                                                                              if k != "token"})
        check(e.st(eid)["status"] == "ok" and MOCK.duck["myhome"]["ipv6"] == "2001:db8:1::10", "duckdns updated")
        n = MOCK.count()
        e.run(T0 + 300)
        check(MOCK.count() == n, "duckdns: unchanged -> no request")
        r = D.update_now(eid, e.cfg, e.state, e.lock, detector=e.det(), log=e.lines.append, now=T0 + 600)
        check(r["action"] == "confirmed" and "already" in r["entry"]["message"], "duckdns NOCHANGE -> confirmed")
        D.save_entry({"id": eid, "provider": "duckdns", "hostname": "myhome", "token": "wrong-token-abcdefgh",
                      "ipv4": True}, e.cfg)
        e.run(T0 + 900)
        st = e.st(eid)
        check(st["status"] == "error" and "KO" in st["message"] and "check the subdomain and token" in st["message"],
              "duckdns KO -> readable error")
        blob = everything(e)
        check(DUCK_TOKEN not in blob and "wrong-token-abcdefgh" not in blob, "duckdns token never stored in state/log")
    with env() as e:
        e.add({"provider": "duckdns", "hostname": "v6only", "token": DUCK_TOKEN, "ipv4": False, "ipv6": True})
        e.run(T0)
        q = MOCK.log[-1][2]
        check("ip" not in q and q.get("ipv6") == "2001:db8:1::10", "duckdns IPv6-only: no ip= parameter")


def t_custom():
    with env() as e:
        MOCK.custom_need_auth = ("me", CUSTOM_PW)
        url = BASE + "/custom/update?host={hostname}&myip={ipv4}&myip6={ipv6}&key=" + CUSTOM_KEY
        eid = e.add({"provider": "custom", "hostname": "h.example.net", "url": url, "username": "me",
                     "password": CUSTOM_PW, "ipv4": True, "ipv6": True})
        e.run(T0)
        m = MOCK.log[-1]
        check(m[2] == {"host": "h.example.net", "myip": "198.51.100.10", "myip6": "2001:db8:1::10", "key": CUSTOM_KEY}
              and e.st(eid)["status"] == "ok", "custom: placeholders filled, one request, basic auth accepted")
        MOCK.custom_answer = (200, "badauth")
        r = D.update_now(eid, e.cfg, e.state, e.lock, detector=e.det(), log=e.lines.append, now=T0 + 100)
        check(r["action"] == "error" and "badauth" in r["entry"]["message"], "dyndns 'badauth' body -> error")
        MOCK.custom_answer = (500, "internal")
        r = D.update_now(eid, e.cfg, e.state, e.lock, detector=e.det(), log=e.lines.append, now=T0 + 200)
        check("HTTP 500" in r["entry"]["message"], "HTTP 500 -> error")
        MOCK.custom_answer = (200, "nochg 198.51.100.10")
        r = D.update_now(eid, e.cfg, e.state, e.lock, detector=e.det(), log=e.lines.append, now=T0 + 300)
        check(r["action"] == "confirmed", "nochg -> confirmed")
        blob = everything(e) + json.dumps(D.view(e.cfg, e.state))
        check(CUSTOM_PW not in blob and CUSTOM_KEY not in blob and "/custom/update" not in blob,
              "custom: password, URL and its key never in state/log/view")
        v = [x for x in D.view(e.cfg, e.state)["entries"] if x["id"] == eid][0]
        check(v["url_hint"] == "http://127.0.0.1:%d/••••" % PORT and v["has_url"] and v["has_password"]
              and v["username"] == "me", "custom: URL shown as scheme://host/•••• (%s)" % v["url_hint"])
        # blank URL + password keep the stored ones
        D.save_entry({"id": eid, "provider": "custom", "hostname": "h.example.net", "url": "", "username": "me",
                      "password": "", "ipv4": True, "ipv6": True}, e.cfg)
        stored = D.load_config(e.cfg)["entries"][0]
        check(stored["url"] == url and stored["password"] == CUSTOM_PW, "custom: blank URL/password keep stored values")
        D.save_entry({"id": eid, "provider": "custom", "hostname": "h.example.net", "url": "", "username": "",
                      "ipv4": True}, e.cfg)
        stored = D.load_config(e.cfg)["entries"][0]
        check("password" not in stored and "username" not in stored, "custom: clearing the user name drops basic auth")
    with env() as e:
        e.add({"provider": "custom", "hostname": "h.example.net", "url": BASE + "/custom/u?ip={ip}",
               "ipv4": True, "ipv6": True})
        e.run(T0)
        check([x[2].get("ip") for x in MOCK.log] == ["198.51.100.10", "2001:db8:1::10"],
              "{ip} with both families: one request per family")
    with env() as e:
        eid = e.add({"provider": "custom", "hostname": "h.example.net", "url": BASE + "/redirect"})
        e.run(T0)
        check(e.st(eid)["status"] == "error" and "HTTP 302" in e.st(eid)["message"] and MOCK.count() == 1,
              "redirects are not followed")


def t_detection():
    with env() as e:
        det = e.det()
        a = det.detect(True, True, {}, T0)
        check(a["v4"] == "198.51.100.10" and a["v4_source"] == "wan" and a["v6"] == "2001:db8:1::10"
              and a["v6_source"] == "wan" and MOCK.count() == 0, "public WAN v4 + WAN global v6, no external check")
        e.net.v4 = [{"local": "100.64.12.34", "prefixlen": 10, "scope": "global"}]
        a = det.detect(True, False, {}, T0)
        check(a["v4"] == "203.0.113.77" and a["v4_source"] == "external" and MOCK.count("/trace4") == 1,
              "CGNAT WAN address -> external check")
        prev = {"v4_ext": a["v4_ext"]}
        a2 = det.detect(True, False, prev, T0 + 60)
        check(a2["v4"] == "203.0.113.77" and MOCK.count("/trace4") == 1, "external result cached")
        a3 = det.detect(True, False, prev, T0 + 60, fresh=True)
        check(MOCK.count("/trace4") == 2 and a3["v4"] == "203.0.113.77", "Update now: a fresh external check")
        det.detect(True, False, prev, T0 + D.EXTERNAL_CACHE + 1)
        check(MOCK.count("/trace4") == 3, "cache expires after EXTERNAL_CACHE")
        e.net.v4 = [{"local": "192.168.0.50", "prefixlen": 24, "scope": "global"}]
        det.detect(True, False, prev, T0 + 60)
        check(MOCK.count("/trace4") == 4, "WAN address changed behind NAT -> cache not used")
        MOCK.trace_status = 503
        a = det.detect(True, False, {}, T0)
        check(a["v4"] is None and a["errors"] and "HTTP 503" in a["errors"][0], "failed external check -> no address")
        MOCK.trace_status = 200
        MOCK.trace4 = "2001:db8::bad"
        a = det.detect(True, False, {}, T0)
        check(a["v4"] is None, "external check answering the wrong family -> ignored")
        MOCK.trace4 = "203.0.113.77"
        for priv in ("10.1.2.3", "172.20.0.1", "169.254.1.1", "127.0.0.1"):
            check(not D.is_public_v4(priv), "%s is not public" % priv)
        check(D.is_public_v4("198.51.100.10") and not D.is_public_v4("x"), "public / garbage")
    with env() as e:
        det = e.det()
        e.net.wan6 = [
            {"family": "inet6", "local": "2001:db8:1::aaaa", "scope": "global", "temporary": True},
            {"family": "inet6", "local": "2001:db8:1::bbbb", "scope": "global", "deprecated": True},
            {"family": "inet6", "local": "2001:db8:1::cccc", "scope": "global", "tentative": True},
            {"family": "inet6", "local": "2001:db8:1::dddd", "scope": "global", "preferred_life_time": 0},
            {"family": "inet6", "local": "fd00:1::1", "scope": "global"},
            {"family": "inet6", "local": "2001:db8:1::20", "scope": "global", "mngtmpaddr": True},
            {"family": "inet6", "local": "2001:db8:1::10", "scope": "global"}]
        a = det.detect(False, True, {}, T0)
        check(a["v6"] == "2001:db8:1::10", "temporary/deprecated/tentative/ULA skipped; lowest stable address")
        a = det.detect(False, True, {"v6": "2001:db8:1::20"}, T0)
        check(a["v6"] == "2001:db8:1::20", "the address published last stays while valid (sticky)")
        a = det.detect(False, True, {"v6": "2001:db8:1::aaaa"}, T0)
        check(a["v6"] == "2001:db8:1::10", "sticky address that became temporary is dropped")
        e.net.wan6 = [{"family": "inet6", "local": "fe80::1", "scope": "link"}]
        a = det.detect(False, True, {}, T0)
        check(a["v6"] == "2001:db8:2:1::1" and a["v6_source"] == "lan", "no WAN global -> LAN global (wg0 skipped)")
        e.net.lan6["lan1"] = [{"family": "inet6", "local": "2001:db8:3::1", "scope": "global"}]
        a = det.detect(False, True, {}, T0)
        check(a["v6"] == "2001:db8:2:1::1", "LAN interfaces in name order")
        with open(e.ifj, "w") as f:
            json.dump({"wan": {"device": "wan0"}, "lan": {"device": "lan1"}}, f)
        a = det.detect(False, True, {}, T0)
        check(a["v6"] == "2001:db8:3::1", "the LAN of interfaces.json first")
        e.net.lan6 = {}
        a = det.detect(False, True, {}, T0)
        check(a["v6"] == "2001:db8:ffff::77" and a["v6_source"] == "external", "no global v6 anywhere -> trace6")
        e.net.wan = ""
        os.unlink(e.ifj)
        e.net.v4 = []
        a = det.detect(True, False, {}, T0)
        check(a["wan"] == "" and a["v4"] == "203.0.113.77", "no default route: external check still tried")
    with env() as e:
        e.add(dict(CF, ipv4=False, ipv6=True))
        e.net.wan6 = []
        e.net.lan6 = {}
        MOCK.trace_status = 500
        s = e.run(T0)
        st = D.load_state(e.state)
        eid = list(st["entries"])[0]
        check(s["called"] == 0 and st["entries"][eid]["status"] == "no_address"
              and st["entries"][eid]["failures"] == 0 and D.incident_conditions(e.cfg, e.state) == [],
              "no address: nothing sent, not a failure, no alert")
        check(st["detected"].get("errors"), "detection error kept for the view")


def t_masking_and_files():
    with env() as e:
        eid = e.add(CF)
        mode = stat.S_IMODE(os.stat(e.cfg).st_mode)
        check(mode == 0o600, "ddns.json written 0600 (%o)" % mode)
        check([f for f in os.listdir(e.d) if f.startswith(".")] == [], "no temp files left")
        e.run(T0)
        check(stat.S_IMODE(os.stat(e.state).st_mode) == 0o600, "state file 0600")
        v = D.view(e.cfg, e.state)
        x = v["entries"][0]
        check(x["has_token"] and x["token_hint"] == "••••" + CF_TOKEN[-4:] and "token" not in x,
              "view: has_token + ••••last4, no token field")
        check(CF_TOKEN not in json.dumps(v), "view: token nowhere")
        check(D.mask("short-tok") == "••••" and D.mask("") == "", "short secrets fully masked")
        D.save_entry(dict(CF, id=eid, token="", ipv6=True), e.cfg)
        check(D.load_config(e.cfg)["entries"][0]["token"] == CF_TOKEN, "blank token on save keeps the stored token")
        D.save_entry(dict(CF, id=eid, token="cf-new-token-0000111122223333"), e.cfg)
        check(D.load_config(e.cfg)["entries"][0]["token"] == "cf-new-token-0000111122223333", "a new token replaces it")
        try:
            D.save_entry({"id": eid, "provider": "duckdns", "hostname": "x", "token": ""}, e.cfg)
            check(False, "provider switch keeps token")
        except ValueError:
            check(True, "switching the provider never carries the old token over")
        before = open(e.cfg).read()
        try:
            D.save_entry(dict(CF, id=eid, zone="bad zone"), e.cfg)
        except ValueError:
            pass
        check(open(e.cfg).read() == before, "a refused save leaves the file unchanged")


def t_redaction():
    sec = [CF_TOKEN, "p@ss word/1"]
    cases = [
        ("got " + CF_TOKEN, CF_TOKEN),
        ("url-encoded " + urllib.parse.quote("p@ss word/1", safe=""), "p@ss"),
        ("plus-encoded " + urllib.parse.quote_plus("p@ss word/1"), "p%40ss"),
        ("see https://dyn.example.net/update?token=abcdef123456 for", "abcdef123456"),
        ("Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"),
        ("token=zzzzzzzzzz9 api_key: yyyyyyyy7", "zzzzzzzzzz9"),
    ]
    for text, leak in cases:
        out = D.redact(text, sec)
        check(leak not in out and "••••" in out, "redact: %r -> %r" % (text[:30], out))
    check(len(D.redact("x" * 1000)) <= 300 and "\n" not in D.redact("a\nb\x00c"), "redact: bounded, one line")
    e = {"token": "tok-12345678", "url": "https://h.example.net/nic/update?secret=qwertyuiop&h=x", "password": "pw-1"}
    s = D.entry_secrets(e)
    check("qwertyuiop" in s and "tok-12345678" in s and "/nic/update" in s, "entry_secrets covers token/URL parts")


def t_cli():
    with env() as e:
        D.save_entry(CF, e.cfg)
        saved = (D.CONFIG_FILE, D.STATE_FILE, D.LOCK_FILE, D.INTERFACES_JSON, D._ip_json)
        D.CONFIG_FILE, D.STATE_FILE, D.LOCK_FILE, D.INTERFACES_JSON = e.cfg, e.state, e.lock, e.ifj
        D._ip_json = e.net
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                rc = D.main(["run"])
                rc2 = D.main(["status"])
                with contextlib.redirect_stderr(io.StringIO()):
                    rc3 = D.main(["run", "--force", "../etc"])
                    rc4 = D.main(["bogus"])
        finally:
            D.CONFIG_FILE, D.STATE_FILE, D.LOCK_FILE, D.INTERFACES_JSON, D._ip_json = saved
        text = out.getvalue()
        check(rc == 0 and rc2 == 0 and rc3 == 2 and rc4 == 2, "CLI run/status rc 0, bad arguments rc 2")
        check("1 entries, 1 provider call(s)" in text and "Cloudflare home.example.com" in text
              and "mode 600" in text and CF_TOKEN not in text and "token set" in text,
              "CLI output: entry, status, file mode, no token")
    with env() as e:
        saved = (D.CONFIG_FILE, D.STATE_FILE, D.LOCK_FILE)
        D.CONFIG_FILE, D.STATE_FILE, D.LOCK_FILE = e.cfg, e.state, e.lock
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                rc = D.main(["run"])
                D.main(["status"])
        finally:
            D.CONFIG_FILE, D.STATE_FILE, D.LOCK_FILE = saved
        check(rc == 0 and "no enabled entries - nothing to do" in out.getvalue() and "not present" in out.getvalue()
              and not os.path.exists(e.state), "CLI without entries: clean no-op, nothing written")


def t_alert_registry():
    import alert_history
    import alert_types
    idx = alert_types.Index(alert_types.compose([]))
    check(idx.type_id("ddns:failed:0a1b2c3d") == "ddns-failed", "ddns:failed:<id> -> the ddns-failed type")
    t = [x for x in alert_types.compose([]) if x["id"] == "ddns-failed"][0]
    check(t["default"] == "dashboard" and t["title"] == "Dynamic DNS update failed", "default Dashboard only")
    check(alert_history.source_of("ddns:failed:0a1b2c3d")[0] == "wan", "System > Alerts source: WAN")
    src = open(os.path.join(INC, "alerts_glue.py")).read()     # out of api_server.py (3.6.0)
    body = src[src.index("def _incident_conditions():"):src.index("def _svc_health_conditions():")]
    check('add("ddns:failed:%s" % eid, "warning", title, detail)' in body, "incident monitor raises ddns:failed:<id>")


def t_diag():
    path = os.path.join(PKG, "usr/local/sbin/tuxwall-diag")
    ld = importlib.machinery.SourceFileLoader("tuxwall_diag_ddns", path)
    spec = importlib.util.spec_from_loader("tuxwall_diag_ddns", ld)
    mod = importlib.util.module_from_spec(spec)
    ld.exec_module(mod)
    check(mod.parse_args(["ddns"], ()) == ("ddns", None, 50) and "ddns" in mod.HANDLERS, "tuxwall-diag ddns accepted")
    for argv in (["ddns", "-n", "5"], ["ddns", "x"]):
        try:
            mod.parse_args(argv, ())
            check(False, "refused %r" % argv)
        except mod.Refused:
            check(True, "tuxwall-diag %s refused" % " ".join(argv))
    cfg = json.dumps({"entries": [{"id": "0a1b2c3d", "token": CF_TOKEN},
                                  {"id": "1a1b2c3d", "url": "https://h.example.net/upd/" + CUSTOM_KEY + "?k=zz12345678",
                                   "password": CUSTOM_PW}]})
    files = {mod.DDNS_JSON: cfg}
    vals = mod.collect_secrets(read=lambda p, limit=0: files.get(p), globber=lambda p: [p] if p in files else [])
    red = mod.Redactor(vals)
    out = red("A %s B https://h.example.net/upd/%s?k=zz12345678 C %s" % (CF_TOKEN, CUSTOM_KEY, CUSTOM_PW))
    check(CF_TOKEN not in out and CUSTOM_KEY not in out and "zz12345678" not in out and CUSTOM_PW not in out,
          "tuxwall-diag hides Dynamic DNS tokens, passwords and URL parts (%s)" % out)
    sys.path.insert(0, os.path.join(PKG, "usr/local/lib/tuxwall"))
    import agent_commands
    lines = agent_commands.sudoers_text().splitlines()
    check(any(line.strip().rstrip(" ,\\") == "/usr/local/sbin/tuxwall-diag ddns" for line in lines),
          "sudoers allow-list has the exact line tuxwall-diag ddns")


def t_api():
    import api_harness
    h = api_harness.Harness()
    api_harness._allowed_ports.add(PORT)
    try:
        dd = h.mod._ddns
        check(dd is not None and dd.CONFIG_FILE.startswith(h.scratch), "harness: ddns files in the scratch dir")
        net = Net()
        dd._ip_json = net
        dd.INTERFACES_JSON = os.path.join(h.scratch, "interfaces.json")
        for k in ("CF_API", "DUCKDNS_URL", "TRACE_V4", "TRACE_V6"):
            setattr(dd, k, getattr(D, k))
        MOCK.reset()
        r = h.request("GET", "/api/ddns")
        check(r.status == 401, "GET /api/ddns without a session -> 401")
        r = h.request("GET", "/api/ddns", role="viewer")
        check(r.status == 403, "viewer -> 403")
        r = h.request("GET", "/api/ddns", role="admin")
        check(r.status == 200 and r.json["entries"] == [] and r.json["providers"][0]["id"] == "cloudflare",
              "admin GET: empty list by default")
        r = h.request("POST", "/api/ddns/save", role="admin", origin=h.SAME, body={"entry": CF})
        check(r.status == 200 and r.json["entry"]["hostname"] == "home.example.com" and CF_TOKEN not in r.body.decode(),
              "save -> 200, token not echoed")
        check([e for e in r.effects if e[0] == "subprocess"], "save kicks the service (blocked by the sandbox)")
        eid = r.json["entry"]["id"]
        check(stat.S_IMODE(os.stat(dd.CONFIG_FILE).st_mode) == 0o600, "API writes ddns.json 0600")
        r = h.request("POST", "/api/ddns/save", role="admin", origin="http://evil.example", body={"entry": CF})
        check(r.status == 403, "foreign Origin -> 403")
        r = h.request("POST", "/api/ddns/save", role="viewer", origin=h.SAME, body={"entry": CF})
        check(r.status == 403, "viewer POST -> 403")
        r = h.request("POST", "/api/ddns/save", role="admin", origin=h.SAME,
                      body={"entry": dict(CF, id=eid, token="", ipv6=True)})
        check(r.status == 200 and json.load(open(dd.CONFIG_FILE))["entries"][0]["token"] == CF_TOKEN,
              "save with a blank token keeps it")
        r = h.request("POST", "/api/ddns/save", role="admin", origin=h.SAME, body={"entry": dict(CF, zone="x")})
        check(r.status == 400 and "Zone" in r.json["error"], "bad entry -> 400 with the reason")
        r = h.request("POST", "/api/ddns/update", role="admin", origin=h.SAME, body={"id": eid})
        check(r.status == 200 and r.json["action"] == "updated" and r.json["entry"]["last_ip4"] == "198.51.100.10"
              and r.json["entry"]["last_ip6"] == "2001:db8:1::10", "Update now over the API -> provider updated (%s)"
              % (r.json or r.body[:200]))
        check(len(MOCK.records) == 2, "mock provider got A + AAAA")
        r = h.request("GET", "/api/ddns", role="admin")
        body = r.body.decode()
        check(r.status == 200 and CF_TOKEN not in body and r.json["entries"][0]["token_hint"].endswith(CF_TOKEN[-4:])
              and r.json["detected"]["v4_source"] == "wan", "GET after update: state shown, token masked")
        r = h.request("POST", "/api/ddns/update", role="admin", origin=h.SAME, body={"id": "ffffffff"})
        check(r.status == 404, "update unknown id -> 404")
        import fcntl
        fd = os.open(dd.LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            r = h.request("POST", "/api/ddns/update", role="admin", origin=h.SAME, body={"id": eid})
            check(r.status == 409, "update while the timer's pass runs -> 409")
        finally:
            os.close(fd)
        r = h.request("POST", "/api/ddns/delete", role="admin", origin=h.SAME, body={"id": "ffffffff"})
        check(r.status == 404, "delete unknown -> 404")
        r = h.request("POST", "/api/ddns/delete", role="admin", origin=h.SAME, body={"id": eid})
        check(r.status == 200 and json.load(open(dd.CONFIG_FILE))["entries"] == [], "delete -> gone")
        r = h.request("GET", "/api/ddns", role="admin")
        check(r.json["entries"] == [], "list empty again")
    finally:
        api_harness._allowed_ports.discard(PORT)
        h.close()


def t_packaging():
    svc = open(os.path.join(PKG, "etc/systemd/system/tuxwall-ddns.service")).read()
    tmr = open(os.path.join(PKG, "etc/systemd/system/tuxwall-ddns.timer")).read()
    hook_p = os.path.join(PKG, "usr/lib/networkd-dispatcher/routable.d/50-tuxwall-ddns")
    hook = open(hook_p).read()
    check("ExecStart=/usr/bin/python3 -B /var/www/html/includes/ddns.py run" in svc and "Type=oneshot" in svc
          and "ProtectSystem=strict" in svc and "ReadWritePaths=-/var/lib/tuxwall" in svc
          and "CapabilityBoundingSet=\n" in svc and "AF_NETLINK" in svc, "service: oneshot, sandboxed, state dir only")
    check("OnUnitActiveSec=5min" in tmr and "WantedBy=timers.target" in tmr, "timer: every 5 min")
    check(os.stat(hook_p).st_mode & 0o111 and "systemctl start --no-block tuxwall-ddns.service" in hook
          and "[ -f /etc/tuxwall/ddns.json ] || exit 0" in hook, "dispatcher hook: non-blocking start, only with a config")
    conff = open(os.path.join(PKG, "DEBIAN/conffiles")).read().split()
    check("/etc/systemd/system/tuxwall-ddns.service" in conff and "/etc/systemd/system/tuxwall-ddns.timer" in conff,
          "units are conffiles (like the other /etc/systemd/system units)")
    d = tempfile.mkdtemp(prefix="tw-ddns-hook-")
    try:
        log = os.path.join(d, "calls")
        with open(os.path.join(d, "systemctl"), "w") as f:
            f.write('#!/bin/sh\necho "$@" >> %s\n' % log)
        os.chmod(os.path.join(d, "systemctl"), 0o755)
        env_ = {"PATH": d + ":/usr/bin:/bin"}
        for iface in ("", "lo", "wg0"):
            subprocess.run(["sh", hook_p], env=dict(env_, IFACE=iface), check=True)
        check(not os.path.exists(log), "hook: nothing for no IFACE / lo / wg0")
        rc = subprocess.run(["sh", hook_p], env=dict(env_, IFACE="eth9")).returncode
        has_cfg = os.path.exists("/etc/tuxwall/ddns.json")
        calls = open(log).read() if os.path.exists(log) else ""
        check(rc == 0 and (calls == "start --no-block tuxwall-ddns.service\n" if has_cfg else calls == ""),
              "hook: exit 0, starts the service only when ddns.json exists (%r)" % calls)
    finally:
        shutil.rmtree(d)
    ci = open(os.path.join(ROOT, ".github/workflows/ci.yml")).read()
    # 3.6.0: CI compiles / name-checks every module by glob (tools/split_layout_check.py pins that)
    check("python3 tools/ddns_check.py" in ci and ("www/includes/ddns.py" in ci or "py_compile www/includes/*.py" in ci),
          "CI runs this check and compiles ddns.py")
    readme = open(os.path.join(ROOT, "README.md")).read()
    check("Dynamic DNS" in readme, "README mentions Dynamic DNS")


def main():
    t_validation()
    t_no_entries()
    t_cloudflare_flow()
    t_cloudflare_errors()
    t_backoff_alert()
    t_duckdns()
    t_custom()
    t_detection()
    t_masking_and_files()
    t_redaction()
    t_cli()
    t_alert_registry()
    t_diag()
    t_packaging()
    t_api()            # last: the harness sandbox stays installed
    SRV.shutdown()
    print("ddns_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
