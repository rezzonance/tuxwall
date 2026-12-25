#!/usr/bin/env python3
"""Severity / trust-model / hardening check for collector/tuxwall-collector.py.

Usage:
    python3 tools/collector_severity_check.py            # scratch database
    python3 tools/collector_severity_check.py COPY.db    # also audit a copy
                                                         # of a real database

Builds throwaway databases, feeds them reports through Store.ingest() and
asserts the rules installs rely on (Automatic mode enforces medium+):

- admin approval: a pending key can never push an IP above low, whatever it
  claims (canary source, huge hit counts, many keys, age); an approved key
  with deception evidence reaches medium; pending hits/evidence never lift
  an approved report; revoking drops the weight, revoke + transfer (key
  rotation) keeps it; legacy 'active' keys migrate idempotently;
- top_bans(tier=...) returns exactly the rows severity_for() puts in that
  tier, so the public tier filters agree with the feed;
- abuse limits: per-client identity (X-Real-IP from loopback only, IPv6 per
  /64), per-IP and per-key limits, global daily new-key cap;
- retention: prune() removes old report_events / whitelist_hits but keeps
  the newest deception event per (ip, reporter), so severities don't move;
- an in-process HTTP server on an ephemeral loopback port (scratch DB,
  never the live collector): POST/GET /register, query strings never
  logged, per-IP report JSON without reporter hashes, cached + paginated
  /api/public/bans (public cap vs loopback), CDN cache headers, JSON-only
  answers (no HTML route, no text/html, JSON errors; the /bans and /ip/
  pages are rendered by the tuxwall.org PHP site), admin key scopes (full / bans / keys:
  a scoped key never reaches another scope, scoped answers carry hash-prefix
  ids only), admin approve/revoke (+ transfer) with the scope + acting user
  in the audit log.

With a database path, the tier-consistency audit runs against a copy of
real data (pass a copy, never the live file) and prints the severity
distribution. Nothing is sent anywhere.
"""
import hashlib
import http.client
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "collector", "tuxwall-collector.py")

spec = importlib.util.spec_from_file_location("collector", TARGET)
col = importlib.util.module_from_spec(spec)
spec.loader.exec_module(col)

LOW, MED, HIGH, CRIT = (col.SEVERITY_LOW, col.SEVERITY_MEDIUM,
                        col.SEVERITY_HIGH, col.SEVERITY_CRITICAL)
WEEK = col.TRUST_SECONDS
failures = []


def check(cond, msg):
    print(("  ok    " if cond else "  FAIL  ") + msg)
    if not cond:
        failures.append(msg)


def tier_audit(store, label):
    everything = {b["ip"]: b["severity"] for b in store.top_bans(limit=100000)}
    seen = {}
    for tier in (LOW, MED, HIGH, CRIT):
        for b in store.top_bans(tier=tier, limit=100000):
            seen[b["ip"]] = tier
            if b["severity"] != tier:
                failures.append("%s: %s in tier %s but severity %s"
                                % (label, b["ip"], tier, b["severity"]))
    check(seen == everything,
          "%s: tier filters partition the feed exactly (%d rows)" % (label, len(everything)))
    return everything


print("severity_for() truth table")
cases = [
    # (hits, reporters, deception, trusted) -> expected
    ((1, 1, True, 0), LOW),        # pending key claiming canary
    ((10**6, 1, True, 0), LOW),    # pending key, absurd hit count
    ((10, 25, True, 0), LOW),      # 25 pending keys (sybil burst)
    ((1, 1, True, 1), MED),        # real catch from an approved install
    ((50, 1, False, 1), MED),      # approved, volume only
    ((1, 2, False, 1), MED),       # approved + a second reporter
    ((1, 1, False, 1), LOW),       # approved, no supporting evidence
    ((500, 1, True, 1), HIGH),
    ((1, 2, True, 2), HIGH),
    ((1, 5, True, 5), CRIT),
]
for args, want in cases:
    got = col.severity_for(args[0], args[1], deception=args[2], trusted=args[3])
    check(got == want, "hits=%s reporters=%s deception=%s trusted=%s -> %s"
          % (args + (got,)))

tmp = tempfile.mkdtemp(prefix="tw-collector-check-")
store = col.Store(os.path.join(tmp, "reports.db"))
now = time.time()


def sev_of(ip, st=None, public=True):
    """Severity on the public list (None = not published), or in the admin
    view with public=False."""
    for b in (st or store).top_bans(limit=100000, public=public):
        if b["ip"] == ip:
            return b["severity"]
    return None


def age_key(key, seconds, st=None):
    st = st or store
    with st.lock:
        st._conn.execute("UPDATE reporter_keys SET created=? WHERE key=?",
                         (now - seconds, key))
        st._conn.commit()


def status_of(key, st=None):
    row = (st or store).key_status(key)
    return row and row["status"]


print("Trust model: admin approval (scratch database)")
store.ingest("new-key-aaaaaaaaaaaaaa", "203.0.113.10", 1, "ssh login", "canary", "ssh", now)
check(status_of("new-key-aaaaaaaaaaaaaa") == "pending", "unknown key auto-registers as pending")
check(sev_of("203.0.113.10") is None and sev_of("203.0.113.10", public=False) == LOW,
      "pending key + canary claim -> not published (admin view: low)")
check(all(b["ip"] != "203.0.113.10" for b in store.top_bans(min_severity=1, limit=100000)),
      "pending key's IP absent from the medium+ feed installs enforce")
for i in range(10):
    store.ingest("sybil-key-%02d-xxxxxxxx" % i, "203.0.113.20", 5000, "spray", "canary", "ssh", now)
check(sev_of("203.0.113.20") is None and sev_of("203.0.113.20", public=False) == LOW,
      "10 pending keys, 5000 hits each -> still not published")
age_key("new-key-aaaaaaaaaaaaaa", 30 * 86400)
check(sev_of("203.0.113.10") is None, "a month of history alone no longer trusts a key")
store.approve_key("new-key-aaaaaaaaaaaaaa", now)
check(status_of("new-key-aaaaaaaaaaaaaa") == "approved", "approve_key: pending -> approved")
check(sev_of("203.0.113.10") == MED, "approved key + deception -> medium (full weight at once)")
store.ingest("old-key-bbbbbbbbbbbbbbb", "203.0.113.10", 1, "ssh login", "canary", "ssh", now)
check(sev_of("203.0.113.10") == MED, "second reporter still pending -> stays medium")
store.approve_key("old-key-bbbbbbbbbbbbbbb", now)
check(sev_of("203.0.113.10") == HIGH, "two approved reporters -> high")
store.ingest("old-key-bbbbbbbbbbbbbbb", "203.0.113.30", 80, "manual", "manual", "manual", now)
check(sev_of("203.0.113.30") is None, "manual-only report never published")
# pending evidence never lifts an approved report
store.ingest("new-key-aaaaaaaaaaaaaa", "203.0.113.40", 1, "probe", "honeypot", "scan", now)
store.ingest("sybil-key-00-xxxxxxxx", "203.0.113.40", 100000, "spray", "canary", "ssh", now)
check(sev_of("203.0.113.40") == MED, "pending key's 100000 hits don't lift approved medium to high")
store.ingest("new-key-aaaaaaaaaaaaaa", "203.0.113.41", 1, "manual", "manual", "manual", now)
store.ingest("sybil-key-01-xxxxxxxx", "203.0.113.41", 1, "spray", "canary", "ssh", now)
check(sev_of("203.0.113.41") is None,
      "approved manual report + pending canary claim -> not published (deception must come from an approved key)")
store.revoke_key("old-key-bbbbbbbbbbbbbbb", now)
check(sev_of("203.0.113.10") == MED, "revoking one of two approved keys -> back to medium")
check(store.approve_key("old-key-bbbbbbbbbbbbbbb", now)["status"] == "revoked",
      "a revoked key cannot be re-approved")
check(store.ingest("old-key-bbbbbbbbbbbbbbb", "203.0.113.50", 1, "x", "canary", "ssh", now)
      == "revoked", "revoked key refused at ingest")
tier_audit(store, "scratch")

print("Publication rule: approved deception evidence only (audit 2026-12-08, F1/F6)")
pub = col.Store(os.path.join(tmp, "publish.db"))
APPROVED, PEND, ROGUE = "pub-approved-key-0000", "pub-pending-key-11111", "pub-rogue-key-2222222"
pub.register_key(APPROVED, now)
pub.approve_key(APPROVED, now)
pub.ingest(APPROVED, "198.51.100.1", 2, "canary: ssh connection (SSH 22/tcp)", "canary", "ssh", now,
           [{"sig": "ET SCAN real", "count": 2}])
pub.ingest(ROGUE, "198.51.100.9", 3, "x", "honeypot", "scan", now)
pub.approve_key(ROGUE, now)
for i in range(20):        # a pending key floods canary claims with huge hit counts
    pub.ingest(PEND, "198.51.100.%d" % (100 + i), col.MAX_HITS, "evil text", "canary", "ssh", now,
               [{"sig": "FAKE SIG", "count": 99}])
pub.ingest(PEND, "198.51.100.1", col.MAX_HITS, "defamatory text", "canary", "ssh", now,
           [{"sig": "FAKE SIG", "count": 99}])
listed = {b["ip"]: b for b in pub.top_bans(limit=100000)}
check(set(listed) == {"198.51.100.1", "198.51.100.9"},
      "a pending key lists nothing (public list = the approved keys' IPs: %s)" % sorted(listed))
check(all(pub.top_bans(limit=100000, min_severity=r) == [] or
          all(b["ip"] in listed for b in pub.top_bans(limit=100000, min_severity=r)) for r in range(4)),
      "no severity filter reveals pending-only IPs")
check(len(pub.top_bans(limit=100000, public=False)) == 22, "admin view still shows them (low) for review")
b1 = listed["198.51.100.1"]
check(b1["hits"] == 2 and b1["reporters"] == 1 and b1["severity"] == MED,
      "pending hits / reporter don't count publicly (hits %s, reporters %s)" % (b1["hits"], b1["reporters"]))
card = pub.get_ip_report("198.51.100.1")
check(card and card["last_reason"].startswith("canary: ssh") and card["hits"] == 2
      and card["reporters"] == 1 and [x["sig"] for x in card["suricata"]] == ["ET SCAN real"]
      and set(card["sources"]) == {"canary"} and len(card["events"]) == 1,
      "report card: approved reason/hits/sources/events only; pending text and Suricata sigs ignored")
check(pub.get_ip_report("198.51.100.100") is None, "pending-only IP: no report card at all")
st0 = pub.stats()
check(st0["ips"] == 2 and st0["reporters"] == 2 and st0["hits"] == 5,
      "stats count published IPs and approved reporters only: %s" % st0)
pub.revoke_key(ROGUE, now)
check(sev_of("198.51.100.9", pub) is None and pub.get_ip_report("198.51.100.9") is None
      and pub.stats()["ips"] == 1 and pub.public_stats()["reporters"] == 1,
      "revoked key's IPs disappear from the list, cards and stats")
check(sev_of("198.51.100.1", pub) == MED, "the approved path still publishes (medium)")
pub.ingest(APPROVED, "198.51.100.2", 1, "probe", "manual", "manual", now)
check(sev_of("198.51.100.2", pub) is None and pub.get_ip_report("198.51.100.2") is None,
      "approved manual-only report: not published, no card (F8)")

print("List cap: severity filtered before the limit (audit 2026-12-08, F2)")
cp = col.Store(os.path.join(tmp, "cap-list.db"))
KA, KB, KF = "cap-approved-a-000000", "cap-approved-b-111111", "cap-flood-key-2222222"
for k in (KA, KB):
    cp.register_key(k, now)
    cp.approve_key(k, now)
for i in range(40):        # high: two approved installs, 1 hit each
    for k in (KA, KB):
        cp.ingest(k, "198.18.1.%d" % (i + 1), 1, "x", "canary", "ssh", now)
for i in range(60):        # medium: one approved install, many hits
    cp.ingest(KA, "198.18.2.%d" % (i + 1), 400, "x", "honeypot", "scan", now)
for i in range(300):       # the reproduced flood: pending key, max hits, canary claims
    cp.ingest(KF, "198.18.3.%d" % (i % 250 + 1) if i < 250 else "198.18.4.%d" % (i - 249),
              col.MAX_HITS, "flood", "canary", "ssh", now)
high = cp.top_bans(min_severity=2, limit=50)
check(len(high) == 40 and all(b["severity"] == HIGH for b in high),
      "severity=high with a 50-row limit: all 40 high rows (60 mediums with more hits can't push them out)")
top = cp.top_bans(limit=50)
check([b["severity"] for b in top[:40]] == [HIGH] * 40,
      "a cut list keeps the most severe rows first")
med = cp.top_bans(min_severity=1, limit=100)
check(len(med) == 100 and not any(b["ip"].startswith(("198.18.3.", "198.18.4.")) for b in med),
      "the flood (300 pending rows at 1,000,000 hits) displaces none of the 100 real bans")
STORE_SAVED, CAP_SAVED = getattr(col, "STORE", None), col.INTERNAL_BANS_MAX
col.STORE = cp
col.INTERNAL_BANS_MAX = 70
try:
    col.PUBLIC_CACHE.clear()
    gen, rows, trunc = col.PUBLIC_CACHE.view_full(min_rank=1)
    check(trunc and len(rows) == 70 and sum(b["severity"] == HIGH for b in rows) == 40,
          "view over the cap: truncated flag set, high rows kept")
    gen, rows, trunc = col.PUBLIC_CACHE.view_full(min_rank=2)
    check(not trunc and len(rows) == 40, "high view under the cap: complete, not truncated")
    ps = cp.public_stats()
    check(ps["truncated"] is True and ps["list_cap"] == 70 and ps["ips"] == 100,
          "public_stats reports the truncation (%s of %s)" % (ps["list_cap"], ps["ips"]))
finally:
    col.STORE, col.INTERNAL_BANS_MAX = STORE_SAVED, CAP_SAVED
    col.PUBLIC_CACHE.clear()

print("Key rotation: revoke + transfer keeps the install's weight")
rot = col.Store(os.path.join(tmp, "rotate.db"))
for i in range(5):
    rot.ingest("rotate-old-key-000000", "198.51.100.%d" % (10 + i), 1 + i * 300, "x", "honeypot", "scan", now)
rot.ingest("rotate-old-key-000000", "198.51.100.30", 3, "x", "canary", "ssh", now - 400)
rot.approve_key("rotate-old-key-000000", now)
before = {b["ip"]: b["severity"] for b in rot.top_bans(limit=1000)}
rot.register_key("rotate-new-key-111111", now)
rot.approve_key("rotate-new-key-111111", now)
rot.ingest("rotate-new-key-111111", "198.51.100.30", 9, "x", "canary", "ssh", now)  # overlap
rot.revoke_key("rotate-old-key-000000", now)
moved = rot.transfer_evidence("rotate-old-key-000000", "rotate-new-key-111111")
after = {b["ip"]: b["severity"] for b in rot.top_bans(limit=1000)}
check(before == after and len(after) == 6, "severities identical after rotation (%d IPs)" % len(after))
check(moved["report_reports"] == 6 and moved["report_events"] == 6, "old key's rows moved: %s" % moved)
with rot.lock:
    rr = rot._conn.execute("SELECT hits FROM report_reports WHERE ip='198.51.100.30'").fetchall()
check(rr == [(9,)], "overlapping (ip, reporter) rows merge (max hits)")
rot2 = col.Store(os.path.join(tmp, "rotate2.db"))
rot2.ingest("plain-old-key-0000000", "198.51.100.40", 1, "x", "honeypot", "scan", now)
rot2.approve_key("plain-old-key-0000000", now)
rot2.revoke_key("plain-old-key-0000000", now)
check(sev_of("198.51.100.40", rot2) is None and rot2.stats()["ips"] == 0,
      "revoke WITHOUT transfer: the key's IPs leave the public list at once")

print("Key ids: resolve by hash prefix")
ka, kb = "ab" * 32, "ab" * 4 + "cd" * 28
for k in (ka, kb):
    rot.register_key(k, now)
check(rot.resolve_key(ka[:8]) == (None, "ambiguous"), "ambiguous prefix refused")
check(rot.resolve_key(ka[:6]) == (None, "invalid"), "prefix shorter than 8 refused")
check(rot.resolve_key("abababab" + "ab" * 4)[0] == ka, "unique prefix resolves")
check(rot.resolve_key("ffffffff") == (None, "not found"), "unknown prefix -> not found")
check(rot.resolve_key("abab'; --") == (None, "invalid"), "non-hex id refused")

print("Migration from the pre-approval schema (idempotent)")
legacy = os.path.join(tmp, "legacy.db")
c = sqlite3.connect(legacy)
c.executescript("""
CREATE TABLE reporter_keys (key TEXT PRIMARY KEY, created REAL NOT NULL,
  last_seen REAL NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active');
CREATE TABLE report_reports (ip TEXT NOT NULL, reporter TEXT NOT NULL,
  hits INTEGER NOT NULL DEFAULT 0, last_seen REAL NOT NULL, PRIMARY KEY (ip, reporter));
""")
c.executemany("INSERT INTO reporter_keys VALUES (?,?,?,?)", [
    ("legacy-trusted-key-1", now - 60 * 86400, now, "active"),
    ("legacy-young-key-222", now - 86400, now, "active"),
    ("legacy-revoked-key-3", now - 60 * 86400, now, "revoked")])
c.execute("INSERT INTO report_reports VALUES ('203.0.113.9','legacy-orphan-key-44',1,?)", (now,))
c.commit()
c.close()
mig = col.Store(legacy)
check(status_of("legacy-trusted-key-1", mig) == "approved", "week-old active key -> approved (keeps weight)")
check(status_of("legacy-young-key-222", mig) == "pending", "young active key -> pending")
check(status_of("legacy-revoked-key-3", mig) == "revoked", "revoked key stays revoked")
check(status_of("legacy-orphan-key-44", mig) == "pending", "reporter without a key row -> pending")
check(len(mig.migration_notes) == 4, "migration notes: %s" % "; ".join(mig.migration_notes))
check(all("legacy-trusted-key-1" not in n for n in mig.migration_notes),
      "notes show hash prefixes only")
mig2 = col.Store(legacy)
check(mig2.migration_notes == [] and status_of("legacy-trusted-key-1", mig2) == "approved",
      "second start: no changes (idempotent)")

print("Daily new-key cap")
cap = col.Store(os.path.join(tmp, "cap.db"))
saved = col.NEW_KEYS_PER_DAY
col.NEW_KEYS_PER_DAY = 3
try:
    res = [cap.register_key("cap-key-%02d-xxxxxxxxxx" % i, now) for i in range(4)]
    check(res == ["ok", "ok", "ok", "cap"], "4th new key in 24 h refused: %s" % res)
    check(cap.register_key("cap-key-00-xxxxxxxxxx", now) == "ok", "existing key unaffected by the cap")
    check(cap.ingest("cap-key-99-xxxxxxxxxx", "203.0.113.77", 1, "x", "canary", "ssh", now) == "cap",
          "auto-registration on /report obeys the cap")
    check(cap.ingest("cap-key-01-xxxxxxxxxx", "203.0.113.77", 1, "x", "canary", "ssh", now) == "ok",
          "known keys keep reporting while the cap is reached")
finally:
    col.NEW_KEYS_PER_DAY = saved

print("Retention: prune()")
pr = col.Store(os.path.join(tmp, "prune.db"))
old = now - (col.RETENTION_DAYS + 5) * 86400
pr.ingest("prune-key-approved-00", "203.0.113.60", 1, "x", "canary", "ssh", old)
pr.ingest("prune-key-approved-00", "203.0.113.60", 5, "x", "manual", "manual", old + 400)
pr.ingest("prune-key-approved-00", "203.0.113.60", 9, "x", "manual", "manual", now)
pr.approve_key("prune-key-approved-00", now)
pr.ingest("prune-key-approved-00", "203.0.113.61", 1, "x", "canary", "ssh", old)  # stale IP
pr.record_whitelist_hit("prune-key-approved-00", "1.1.1.1", "built-in", old)
pr.record_whitelist_hit("prune-key-approved-00", "1.1.1.1", "built-in", now)
sev_before = sev_of("203.0.113.60", pr)
out = pr.prune(now)
with pr.lock:
    ev = pr._conn.execute("SELECT ip, source FROM report_events ORDER BY id").fetchall()
    wh = pr._conn.execute("SELECT COUNT(*) FROM whitelist_hits").fetchone()[0]
check(("203.0.113.60", "canary") in ev, "newest deception event per (ip, reporter) kept")
check(("203.0.113.60", "manual") in ev and len([e for e in ev if e[1] == "manual"]) == 1,
      "old non-deception events pruned, recent kept")
check(all(e[0] != "203.0.113.61" for e in ev), "events of retention-pruned IPs removed")
check(sev_of("203.0.113.60", pr) == sev_before == MED, "still listed with the same severity")
check(wh == 1 and out["whitelist_hits"] == 1, "old whitelist_hits pruned: %s" % out)

print("Site analytics: daily salt rotation (no cross-day linking)")


def site_rows(st):
    with st.lock:
        return st._conn.execute(
            "SELECT id, day, visitor_hash FROM site_events ORDER BY id").fetchall()


def salt_keys(st):
    with st.lock:
        return sorted(r[0] for r in st._conn.execute(
            "SELECT k FROM analytics_meta WHERE k GLOB 'visitor_salt*'"))


def day_uniques(st):
    with st.lock:
        return dict(st._conn.execute(
            "SELECT day, COUNT(DISTINCT visitor_hash) FROM site_events GROUP BY day"))


an = col.Store(os.path.join(tmp, "analytics.db"))
# noon UTC of a recent day (relative: no date bombs), then the next day
t_day1 = (int(now) // 86400 - 3) * 86400 + 12 * 3600
t_day2 = t_day1 + 86400
d1, d2 = col._utc_day(t_day1), col._utc_day(t_day2)
V_IP, V_UA = "198.51.100.23", "Mozilla/5.0 (X11; Linux x86_64) TestAgent/1.0"
an.record_site_event("pageview", V_IP, V_UA, t_day1)
an.record_site_event("download_iso", V_IP, V_UA, t_day1 + 3600)
an.record_site_event("pageview", "198.51.100.24", V_UA, t_day1 + 60)
r = site_rows(an)
check(r[0][2] == r[1][2], "same visitor, same day -> same hash")
check(r[0][2] != r[2][2], "different visitor, same day -> different hash")
check(salt_keys(an) == ["visitor_salt:" + d1], "one salt, keyed by its UTC day")
an.record_site_event("pageview", V_IP, V_UA, t_day2)
r = site_rows(an)
check(r[3][2] != r[0][2], "same visitor, next day -> different hash")
check(salt_keys(an) == ["visitor_salt:" + d2], "past day's salt deleted once the next day starts")
an.record_site_event("pageview", V_IP, V_UA, t_day2 + 7200)
check(site_rows(an)[4][2] == r[3][2], "still stable within the new day")
an.record_site_event("pageview", V_IP, V_UA, t_day2 + 12 * 3600 - 1)  # 23:59:59 UTC
check(site_rows(an)[5][2] == r[3][2], "stable up to the last second of the UTC day")
an2 = col.Store(os.path.join(tmp, "analytics-idle.db"))
an2.record_site_event("pageview", V_IP, V_UA, t_day1)
check(an2.expire_analytics_salts(t_day1 + 3600) == 0 and salt_keys(an2),
      "sweep keeps the current day's salt")
check(an2.expire_analytics_salts(t_day2) == 1 and salt_keys(an2) == [],
      "sweep deletes yesterday's salt with no visit today")
an2.record_site_event("pageview", V_IP, V_UA, t_day1)
an2.prune(t_day2)
check(salt_keys(an2) == [], "prune() also drops past days' salts")
with an.lock:
    dumped = "\n".join(an._conn.iterdump())
check(V_IP not in dumped and "198.51.100.24" not in dumped and "TestAgent" not in dumped
      and "Mozilla" not in dumped, "no raw IP or user agent anywhere in the database")
sa = an.site_analytics(t_day2 + 3600)
check(sa["today"]["visitors"] == 1 and sa["last_30_days"]["visitors"] == 3
      and sa["all_time"]["visitors"] == 3 and "visitor-days" in sa["visitors_multi_day"],
      "multi-day 'visitors' = sum of daily uniques (visitor-days): %s / %s"
      % (sa["last_30_days"]["visitors"], sa["all_time"]["visitors"]))
check(sa["last_30_days"]["pageviews"] == 6 and sa["last_30_days"]["iso_downloads"] == 1,
      "30-day pageviews / ISO clicks unchanged by the per-day sum")
bk = col.backup_db(os.path.join(tmp, "analytics-bak"), keep=1,
                   src=os.path.join(tmp, "analytics.db"), now=t_day2)
bkc = sqlite3.connect(bk)
check(bkc.execute("SELECT COUNT(*) FROM analytics_meta WHERE k GLOB 'visitor_salt*'").fetchone()[0] == 0
      and bkc.execute("SELECT COUNT(*) FROM site_events").fetchone()[0] == 6,
      "backup copies carry the events but no salt")
bkc.close()

print("Site analytics: migration from the fixed salt (one-way)")
legacy_an = os.path.join(tmp, "legacy-analytics.db")
c = sqlite3.connect(legacy_an)
c.executescript("""
CREATE TABLE site_events (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
  ts REAL NOT NULL, day TEXT NOT NULL, visitor_hash TEXT NOT NULL);
CREATE TABLE analytics_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
""")
fixed = os.urandom(32)
c.execute("INSERT INTO analytics_meta VALUES ('visitor_salt', ?)", (fixed.hex(),))
for dd in range(5):  # 5 past days, visitors A and B every day, C on even days
    ts = t_day1 - dd * 86400
    for who in ("A", "B", "C") if dd % 2 == 0 else ("A", "B"):
        for rep in range(2):
            h = col.hmac.new(fixed, ("203.0.113.%s|ua" % who).encode(), hashlib.sha256).hexdigest()
            c.execute("INSERT INTO site_events (kind, ts, day, visitor_hash) VALUES"
                      " ('pageview', ?, ?, ?)", (ts + rep, col._utc_day(ts), h))
c.commit()
c.close()
mc = sqlite3.connect(legacy_an)
before_uniques = dict(mc.execute("SELECT day, COUNT(DISTINCT visitor_hash) FROM site_events GROUP BY day"))
before_cross = mc.execute("SELECT COUNT(*) FROM (SELECT visitor_hash FROM site_events"
                          " GROUP BY visitor_hash HAVING COUNT(DISTINCT day) > 1)").fetchone()[0]
before_hashes = {r[0] for r in mc.execute("SELECT visitor_hash FROM site_events")}
mc.close()
check(before_cross == 3, "fixture: the fixed salt links visitors across days (%d)" % before_cross)
ma = col.Store(legacy_an)
check(day_uniques(ma) == before_uniques, "per-day unique counts identical after migration: %s"
      % sorted(before_uniques.values()))
rows = site_rows(ma)
per_hash_days = {}
for _, day, h in rows:
    per_hash_days.setdefault(h, set()).add(day)
check(all(len(v) == 1 for v in per_hash_days.values()), "no hash appears on more than one day")
check(not ({h for _, _, h in rows} & before_hashes), "every old hash replaced")
check(salt_keys(ma) == [], "fixed salt removed (a daily one starts on the next visit)")
check(any("re-keyed 26 site_events over 5 day(s)" in n for n in ma.migration_notes),
      "migration note: %s" % [n for n in ma.migration_notes if "analytics" in n])
recomputed = col.hmac.new(fixed, b"203.0.113.A|ua", hashlib.sha256).hexdigest()
check(recomputed not in {h for _, _, h in rows}, "old salt can no longer reproduce any stored hash")
ma2 = col.Store(legacy_an)
check(site_rows(ma2) == rows and not any("analytics" in n for n in ma2.migration_notes),
      "second start: no re-keying (idempotent)")

print("Client identity for the per-IP limits")


class FakeReq:
    """Just enough of a request for Handler._rate_client()."""
    def __init__(self, peer, real=None):
        self.client_address = (peer, 40000)
        self.headers = {"X-Real-IP": real} if real else {}


rc = col.Handler._rate_client
check(rc(FakeReq("127.0.0.1", "198.51.100.7")) == "198.51.100.7",
      "proxied request -> keyed by the real client (X-Real-IP)")
check(rc(FakeReq("127.0.0.1", "198.51.100.7")) != rc(FakeReq("127.0.0.1", "198.51.100.8")),
      "two installs behind the proxy get separate buckets")
check(rc(FakeReq("127.0.0.1", "2001:db8:1:2::a")) == rc(FakeReq("127.0.0.1", "2001:db8:1:2:ffff::9")),
      "IPv6 clients share one bucket per /64")
check(rc(FakeReq("127.0.0.1", "::ffff:198.51.100.7")) == "198.51.100.7",
      "IPv4-mapped X-Real-IP normalised")
check(rc(FakeReq("203.0.113.5", "198.51.100.7")) == "203.0.113.5",
      "X-Real-IP ignored unless the peer is loopback (no spoofing)")
check(rc(FakeReq("127.0.0.1", "not-an-ip")) == "127.0.0.1",
      "garbage X-Real-IP falls back to the peer")
check(rc(FakeReq("127.0.0.1")) == "127.0.0.1",
      "local request without X-Real-IP keyed by the peer")

lim = col.RateLimiter(2)
t0 = time.time()
check(lim.allow("a", t0) and lim.allow("a", t0) and not lim.allow("a", t0),
      "limiter refuses the third request in the hour")
check(lim.allow("b", t0), "another client is unaffected")
for i in range(20005):
    lim.allow("idle-%d" % i, t0 - 7200)
lim.allow("c", t0)
check(len(lim._hits) < 100, "idle clients pruned (table bounded)")

print("JSON only (no HTML/CSS in the collector source)")
with open(TARGET, encoding="utf-8") as f:
    SRC = f.read()
for needle in ("text/html", "<html", "<!DOCTYPE", "<div", "<style", "<script", "<span",
               "<table", "PAGE_CSS", "__PAGE_", "html.escape", "import html"):
    check(needle.lower() not in SRC.lower(), "collector source has no %r" % needle)

print("HTTP endpoints (in-process server, ephemeral loopback port, scratch DB)")
http_dir = tempfile.mkdtemp(prefix="tw-collector-http-")
admin_file = os.path.join(http_dir, "admin.key")
bans_file = os.path.join(http_dir, "admin-api.key")
keys_file = os.path.join(http_dir, "admin-keys.key")
with open(admin_file, "w") as f:
    f.write("A" * 64 + "\n")
with open(bans_file, "w") as f:
    f.write("B" * 64 + "\n")
with open(keys_file, "w") as f:
    f.write("K" * 64 + "\n")
col.ADMIN_KEY_PATH, col.BANS_KEY_PATH, col.KEYS_KEY_PATH = admin_file, bans_file, keys_file
col.STORE = col.Store(os.path.join(http_dir, "reports.db"))
col.LOG = __import__("queue").Queue(maxsize=5000)
col._ingest_count = 0
col.PUBLIC_CACHE.clear()
srv = col.ThreadingHTTPServer(("127.0.0.1", 0), col.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
PORT = srv.server_address[1]
VER = {"X-Tuxwall-Version": "3.3.1"}
PROXY = {"X-Real-IP": "198.51.100.200"}


def req(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    data = None if body is None else json.dumps(body).encode("utf-8")
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    conn.request(method, path, body=data, headers=h)
    r = conn.getresponse()
    raw = r.read()
    conn.close()
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except ValueError:
        parsed = raw.decode("utf-8", "replace")
    return r.status, dict(r.getheaders()), parsed


def logs():
    out = []
    while not col.LOG.empty():
        out.append(col.LOG.get_nowait())
    return "\n".join(out)


RAW = "raw-secret-key-0123456789abcdef"
KID = hashlib.sha256(RAW.encode()).hexdigest()
logs()
st, _, d = req("POST", "/register", {"key": RAW}, dict(VER, **PROXY))
check(st == 200 and d.get("status") == "pending" and d.get("approved") is False
      and d.get("trusted_after") is None, "POST /register -> pending, not approved")
st, _, d = req("POST", "/register", {"key": RAW, "action": "status"}, PROXY)
check(st == 200 and d.get("found") and d.get("status") == "pending", "POST /register status lookup")
st, _, d = req("POST", "/register", {"key": "unknown-key-000000000000", "action": "status"}, PROXY)
check(st == 200 and d.get("found") is False, "status lookup never registers")
st, _, d = req("GET", "/register?key=" + RAW, None, PROXY)
check(st == 200 and d.get("status") == "pending", "legacy GET /register?key= still answers")
req("GET", "/nope?key=" + RAW + "&x=1", None, PROXY)
lg = logs()
check(RAW not in lg and "key=" not in lg and '"/register"' in lg,
      "collector log has paths only - raw key / query never logged")
st, _, d = req("POST", "/register", {"key": RAW}, {"X-Real-IP": "198.51.100.200"})
check(st == 426, "registration without a version header refused (426)")

st, _, d = req("POST", "/report", {"key": RAW, "ip": "45.83.64.99", "hits": 3,
                                   "source": "canary", "category": "ssh"}, dict(VER, **PROXY))
check(st == 200 and d.get("accepted"), "/report from a pending key accepted (%s %s)" % (st, d))
# 2026-12-08 (F3/F4): public IPv6 resolvers protected, multicast refused
for bad in ("2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9",
            "2620:119:35::35", "2620:119:53::53", "2606:4700:4700::1111", "2001:4860:4806::4",
            "8.8.8.8", "9.9.9.9", "224.0.0.1", "239.255.255.250", "ff02::1", "ff0e::1"):
    st, _, d = req("POST", "/report", {"key": RAW, "ip": bad, "source": "canary"}, dict(VER, **PROXY))
    check(st == 400 and not d.get("ok"), "ingest refuses %s (%s)" % (bad, d.get("error", "")[:40]))
col.PUBLIC_CACHE.clear()
st, h, d = req("GET", "/api/public/bans/45.83.64.99")
check(st == 200 and d.get("reported") is False and d.get("listed") is False and "report" not in d,
      "pending key's report: not published, the per-IP API says nothing about it")
check("canary" not in json.dumps(d).lower(), "per-IP API of a pending-only IP: no reason or sources")
for q in ("", "?severity=all", "?severity=low", "?severity=medium"):
    st, _, txt = req("GET", "/lists/community-bans.txt" + q, None, PROXY)
    check(st == 200 and "45.83.64.99" not in txt, "txt list%s excludes the pending-only IP" % (q or " (default)"))
st, _, d = req("GET", "/api/public/bans?severity=all", None, PROXY)
check(d["total_available"] == 0 and d["bans"] == [], "JSON list (severity=all) excludes it too")
st, _, d = req("GET", "/api/public/stats", None, PROXY)
check(d["ips"] == 0 and d["reporters"] == 0, "public stats: pending keys count for nothing")

# admin scopes
BK, KK = {"X-Admin-Key": "B" * 64}, {"X-Admin-Key": "K" * 64, "X-Admin-Actor": "alice"}
st, _, d = req("GET", "/api/admin/keys", None, BK)
check(st == 401, "scoped ban-admin key cannot manage reporter keys")
for method, path in (("POST", "/api/admin/keys/%s/approve" % KID[:12]),
                     ("POST", "/api/admin/keys/%s/revoke" % KID[:12]),
                     ("DELETE", "/api/admin/keys/%s" % KID[:12])):
    st, _, d = req(method, path, None, BK)
    check(st == 401, "ban-admin key refused: %s %s" % (method, path.rsplit("/", 1)[-1]))
st, _, d = req("GET", "/api/admin/bans", None, BK)
check(st == 200 and d.get("ok"), "scoped ban-admin key can list bans")
st, _, d = req("GET", "/api/admin/bans", None, KK)
check(st == 401, "keys-scoped key cannot list bans")
st, _, d = req("DELETE", "/api/admin/bans/45.83.64.99", None, KK)
check(st == 401, "keys-scoped key cannot remove bans")
st, _, d = req("GET", "/api/admin/whitelist", None, KK)
check(st == 401, "keys-scoped key cannot read the whitelist")
st, _, d = req("POST", "/api/admin/whitelist", {"range": "203.0.113.0/24"}, KK)
check(st == 401, "keys-scoped key cannot change the whitelist")

# managed whitelist with the ban page's key (scope "bans")
BKW = dict(BK, **{"X-Admin-Actor": "bob"})
AK = {"X-Admin-Key": "A" * 64}
st, _, d = req("GET", "/api/admin/whitelist", None, BK)
check(st == 200 and d.get("ok") and d["managed"] == [] and "104.16.0.0/13" in d["floor"],
      "ban-admin key reads the whitelist (floor + managed)")
st, _, d = req("GET", "/api/admin/whitelist", None, dict(BK, **PROXY))
check(st == 401, "ban-admin key: whitelist refused when proxy headers are present")
st, _, d = req("GET", "/api/admin/whitelist/hits", None, BK)
check(st == 401, "ban-admin key cannot read the whitelist hit log (reporter ids)")
logs()
st, _, d = req("POST", "/api/admin/whitelist", {"range": "203.0.113.7/24", "note": "docs net"}, BKW)
WID = d.get("id")
check(st == 200 and d.get("ok") and d.get("range") == "203.0.113.0/24" and isinstance(WID, int),
      "ban-admin key adds a range (normalized): %s" % d)
st, _, d = req("POST", "/api/admin/whitelist", {"range": "203.0.113.0/24"}, BKW)
check(st == 200 and d.get("already") is True, "adding the same range again: already")
st, _, d = req("POST", "/api/admin/whitelist", {"range": "203.0.0.0/15"}, BKW)
check(st == 400 and "too broad" in d.get("error", ""), "ban-admin key: IPv4 broader than /16 refused")
st, _, d = req("POST", "/api/admin/whitelist", {"range": "2001:db8::/31"}, BKW)
check(st == 400 and "too broad" in d.get("error", ""), "ban-admin key: IPv6 broader than /32 refused")
st, _, d = req("POST", "/api/admin/whitelist", {"range": "0.0.0.0/0"}, BKW)
check(st == 400, "ban-admin key: 0.0.0.0/0 refused")
st, _, d = req("POST", "/api/admin/whitelist", {"range": "198.18.0.0/16"}, BKW)
WID16 = d.get("id")
check(st == 200 and d.get("ok"), "ban-admin key: /16 is still allowed")
st, _, d = req("POST", "/api/admin/whitelist", {"range": "104.16.1.0/24"}, BKW)
check(st == 400 and "floor" in d.get("error", ""), "range inside the built-in floor refused")
st, _, d = req("POST", "/api/admin/whitelist", {"range": "not-a-range"}, BKW)
check(st == 400, "invalid range refused")
st, _, d = req("POST", "/api/admin/whitelist", {"range": "198.50.0.0/15"}, AK)
WIDA = d.get("id")
check(st == 200 and d.get("ok"), "full admin key may add a broader range")
st, _, d = req("GET", "/api/public/whitelist", None, PROXY)
check(st == 200 and {"203.0.113.0/24", "198.18.0.0/16", "198.50.0.0/15"} <= set(d["ranges"]),
      "managed ranges are published")
st, _, d = req("GET", "/api/admin/whitelist", None, BK)
check(st == 200 and [m["range"] for m in d["managed"]] == ["203.0.113.0/24", "198.18.0.0/16", "198.50.0.0/15"]
      and d["managed"][0]["note"] == "docs net", "managed list: ranges + note, in order")
st, _, d = req("DELETE", "/api/admin/whitelist/%d" % WID, None, KK)
check(st == 401, "keys-scoped key cannot remove a whitelist entry")
st, _, d = req("DELETE", "/api/admin/whitelist/%d" % WID, None, BKW)
check(st == 200 and d.get("removed") == WID, "ban-admin key removes an entry")
st, _, d = req("DELETE", "/api/admin/whitelist/%d" % WID, None, BKW)
check(st == 404, "removing it again: 404")
st, _, d = req("DELETE", "/api/admin/whitelist/abc", None, BKW)
check(st == 400, "invalid whitelist id refused")
for w in (WID16, WIDA):
    req("DELETE", "/api/admin/whitelist/%d" % w, None, AK)
st, _, d = req("GET", "/api/public/whitelist", None, PROXY)
check(not ({"203.0.113.0/24", "198.18.0.0/16", "198.50.0.0/15"} & set(d["ranges"])),
      "removed ranges are no longer published")
lg = logs()
check("admin whitelist add: 203.0.113.0/24 (docs net)" in lg and "scope=bans actor=bob" in lg
      and "admin whitelist remove: id %d scope=bans actor=bob" % WID in lg
      and "scope=full actor=-" in lg and "B" * 64 not in lg,
      "audit: whitelist add/remove with scope + acting user, no key")
st, _, d = req("GET", "/api/admin/keys", None, {"X-Admin-Key": "K" * 64, "X-Real-IP": "127.0.0.1"})
check(st == 401, "keys-scoped key refused when proxy headers are present")
st, _, d = req("GET", "/api/admin/keys?status=pending", None, KK)
ks = d.get("keys") or []
check(st == 200 and [k.get("id") for k in ks] == [KID[:16]]
      and all("key" not in k for k in ks) and KID not in json.dumps(d),
      "keys-scoped key lists keys by hash-prefix id only (no full hash)")
check(ks and ks[0]["events_24h"] == ks[0]["events_7d"] == ks[0]["events_total"] == 1
      and ks[0]["categories"] == {"ssh": 1} and ks[0]["reported_ips"] == 1,
      "key listing: 24h / 7d / total report counts + category mix")
with open(keys_file, "w") as f:
    f.write("B" * 64 + "\n")
st, _, d = req("GET", "/api/admin/keys", None, BK)
st2, _, _d = req("GET", "/api/admin/bans", None, BK)
check(st == 401 and st2 == 401, "keys key equal to the bans key: both refused (fail closed)")
with open(keys_file, "w") as f:
    f.write("K" * 64 + "\n")
st, _, d = req("GET", "/api/admin/keys", None, {"X-Admin-Key": "A" * 64, "X-Real-IP": "127.0.0.1"})
check(st == 401, "admin refused when proxy headers are present")
st, _, d = req("GET", "/api/admin/keys?status=pending", None, {"X-Admin-Key": "A" * 64})
check(st == 200 and [k["key"] for k in d["keys"]] == [KID] and d.get("new_keys_cap")
      and d["keys"][0]["id"] == KID[:16], "admin lists pending keys (full hash + id)")
st, _, d = req("POST", "/api/admin/keys/%s/approve" % KID[:10], None, {"X-Admin-Key": "A" * 64})
check(st == 200 and d.get("status") == "approved", "admin approves by hash prefix")
col.PUBLIC_CACHE.clear()
st, _, d = req("GET", "/api/public/bans/45.83.64.99")
check(d["report"]["severity"] == MED, "approved -> the same report now medium")
st, _, txt = req("GET", "/lists/community-bans.txt", None, PROXY)
check("45.83.64.99" in txt.split(), "approved -> on the default (medium) txt list")
st, _, d = req("GET", "/api/public/bans", None, PROXY)
check(d["severity_filter"] == "medium" and [b["ip"] for b in d["bans"]] == ["45.83.64.99"],
      "JSON list defaults to severity=medium")
st, _, d = req("POST", "/register", {"key": RAW, "action": "status"}, PROXY)
check(d.get("approved") is True and d.get("trusted_after"), "status shows approved")

# per-IP report JSON (the site's /ip/<addr> page): no reporter hash,
# labels and per-event severity included, raw text left for the site to escape
with col.STORE.lock:
    col.STORE._conn.execute("UPDATE reports SET isp=? WHERE ip='45.83.64.99'",
                            ("Evil' onmouseover='x\"<b>",))
    col.STORE._conn.commit()
col.PUBLIC_CACHE.clear()
st, h, d = req("GET", "/api/public/bans/45.83.64.99", None, PROXY)
rep_ = d.get("report") or {}
raw = json.dumps(d)
check(st == 200 and h.get("Content-Type", "").startswith("application/json")
      and KID[:8] not in raw and "reporter_key" not in raw,
      "per-IP JSON carries no reporter hash / identity")
hist = rep_.get("history") or []
check(hist and all(set(e) == {"ts", "approved", "category", "category_label", "hits", "severity"}
                   for e in hist) and hist[0]["approved"] is True
      and hist[0]["category_label"] == "SSH Attack" and hist[0]["severity"] in col.SEVERITY_ORDER,
      "per-IP JSON: report history (time, approval, category label, hits, severity)")
check(rep_.get("categories", {}).get("ssh", {}).get("label") == "SSH Attack"
      and rep_.get("last_category_label") and "events" not in rep_,
      "per-IP JSON: category labels, no raw events list")
check(rep_.get("isp") == "Evil' onmouseover='x\"<b>", "per-IP JSON returns the raw ISP text")
for path in ("/ip/45.83.64.99", "/ip/10.1.2.3", "/bans", "/bans?severity=high", "/", "/nope"):
    st, h, d = req("GET", path, None, PROXY)
    check(st == 404 and h.get("Content-Type", "").startswith("application/json")
          and d == {"ok": False, "error": "Not found"},
          "old HTML path %s -> 404 JSON" % path)
st, h, d = req("GET", "/api/public/bans/more?before=1&ip=45.83.64.99", None, PROXY)
check(st == 400 and isinstance(d, dict) and "rows" not in d,
      "the old HTML-fragment /api/public/bans/more is gone (JSON error)")
conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
conn.request("PUT", "/bans")
r = conn.getresponse()
body = r.read()
conn.close()
check(r.status == 501 and r.getheader("Content-Type", "").startswith("application/json")
      and json.loads(body).get("ok") is False, "unsupported method -> JSON error, not HTML")
conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
conn.request("HEAD", "/api/public/stats")
r = conn.getresponse()
r.read()
conn.close()
check("html" not in (r.getheader("Content-Type") or ""), "HEAD -> no HTML error page")

# lists, caching, pagination
for i in range(30):
    col.STORE.ingest(KID, "45.83.65.%d" % (i + 1), i + 1, "x", "honeypot", "scan", time.time() - i)
col.PUBLIC_CACHE.clear()
saved_max = col.PUBLIC_BANS_MAX
col.PUBLIC_BANS_MAX = 10
try:
    st, h, d = req("GET", "/api/public/bans?limit=20000", None, PROXY)
    check(st == 200 and d["total"] == 10 and d["next_offset"] == 10 and d["total_available"] == 31,
          "public caller capped (limit 20000 -> 10 rows, next_offset 10, 31 available)")
    check(h.get("Cache-Control") == "public, max-age=60", "public list is CDN-cacheable (max-age 60)")
    check(h.get("Access-Control-Allow-Origin") == "*", "CORS header on the public JSON")
    seen, off, gens = [], 0, set()
    while off is not None:
        st, h, d = req("GET", "/api/public/bans?limit=20000&offset=%d" % off, None, PROXY)
        seen += [b["ip"] for b in d["bans"]]
        gens.add(d["generated"])
        off = d["next_offset"]
    check(len(seen) == len(set(seen)) == 31 and len(gens) == 1,
          "offset pagination returns every row once from one snapshot")
    st, h, d = req("GET", "/api/public/bans?limit=20000")
    check(d["total"] == 31 and d["next_offset"] is None, "direct loopback caller gets the whole list")
finally:
    col.PUBLIC_BANS_MAX = saved_max
calls = []
orig_top = col.Store.top_bans


def counting(self, *a, **kw):
    calls.append(kw)
    return orig_top(self, *a, **kw)


col.Store.top_bans = counting
try:
    col.PUBLIC_CACHE.clear()
    for _ in range(5):
        req("GET", "/api/public/bans?limit=10", None, PROXY)
        req("GET", "/lists/community-bans.txt", None, PROXY)
    check(len(calls) == 1, "5x JSON + 5x txt within the TTL -> one DB query (%d)" % len(calls))
finally:
    col.Store.top_bans = orig_top
st, h, txt = req("GET", "/lists/community-bans.txt", None, PROXY)
check(st == 200 and len(txt.split()) == 31 and h.get("Cache-Control") == "public, max-age=60",
      "/lists/community-bans.txt served from cache with max-age 60")
check(h.get("X-Tuxwall-List-Rows") == "31" and "X-Tuxwall-List-Truncated" not in h,
      "complete list: row count header, no truncation header")
col.INTERNAL_BANS_MAX = 20
try:
    col.PUBLIC_CACHE.clear()
    st, h, txt = req("GET", "/lists/community-bans.txt", None, PROXY)
    check(len(txt.split()) == 20 and h.get("X-Tuxwall-List-Truncated") == "1",
          "list over the cap: X-Tuxwall-List-Truncated: 1")
    st, h, d = req("GET", "/api/public/bans", None, PROXY)
    check(d.get("truncated") is True and d.get("list_cap") == 20 and h.get("X-Tuxwall-List-Truncated") == "1",
          "JSON over the cap: truncated true + header")
    st, h, d = req("GET", "/api/public/stats", None, PROXY)
    check(d.get("truncated") is True, "stats: truncated true")
finally:
    col.INTERNAL_BANS_MAX = CAP_SAVED
    col.PUBLIC_CACHE.clear()

# abuse limits through HTTP
saved = (col.REGISTER_IP_RATE, col.REPORT_IP_RATE)
col.REGISTER_IP_RATE, col.REPORT_IP_RATE = col.RateLimiter(2), col.RateLimiter(3)
try:
    r6 = [req("POST", "/register", {"key": "limit-key-%02d-xxxxxxxxxx" % i}, dict(
        VER, **{"X-Real-IP": "2001:db8:aa:bb::%x" % (i + 1)}))[0] for i in range(3)]
    check(r6 == [200, 200, 429], "/register limited per client /64 (%s)" % r6)
    other = req("POST", "/register", {"key": "limit-key-99-xxxxxxxxxx"},
                dict(VER, **{"X-Real-IP": "2001:db8:aa:cc::1"}))[0]
    check(other == 200, "another /64 unaffected")
    rr = [req("POST", "/report", {"key": RAW, "ip": "45.83.64.%d" % (120 + i), "source": "canary"},
              dict(VER, **{"X-Real-IP": "198.51.100.250"}))[0] for i in range(4)]
    check(rr == [200, 200, 200, 429], "/report limited per client IP (%s)" % rr)
finally:
    col.REGISTER_IP_RATE, col.REPORT_IP_RATE = saved

# revoke with transfer through HTTP
RAW2 = "raw-secret-key-new-fedcba9876543210"
KID2 = hashlib.sha256(RAW2.encode()).hexdigest()
req("POST", "/register", {"key": RAW2}, dict(VER, **{"X-Real-IP": "198.51.100.201"}))
logs()
st, _, d = req("POST", "/api/admin/keys/%s/revoke" % KID[:12], {"transfer_to": KID2[:12]}, KK)
check(st == 409, "transfer to a pending key refused")
st, _, d = req("POST", "/api/admin/keys/%s/approve" % KID2[:12], None, KK)
check(st == 200 and d.get("status") == "approved" and d.get("id") == KID2[:16]
      and "key" not in d, "keys-scoped key approves (answer: id only)")
st, _, d = req("POST", "/api/admin/keys/%s/revoke" % KID[:12], {"transfer_to": KID2[:12]}, KK)
check(st == 200 and d["transferred"]["report_reports"] >= 31 and "key" not in d
      and d.get("id") == KID[:16] and d.get("transfer_to") == KID2[:16],
      "keys-scoped key: revoke + transfer via the admin API")
RAW3 = "raw-secret-key-third-00112233445566"
KID3 = hashlib.sha256(RAW3.encode()).hexdigest()
req("POST", "/register", {"key": RAW3}, dict(VER, **{"X-Real-IP": "198.51.100.202"}))
st, _, d = req("POST", "/api/admin/keys/%s/revoke" % KID3[:12], None, KK)
check(st == 200 and d.get("revoked") and not d.get("already_revoked") and d.get("transferred") is None,
      "keys-scoped key: plain revoke")
st, _, d = req("POST", "/api/admin/keys/%s/approve" % KID3[:12], None, KK)
check(st == 409, "revoked key cannot be re-approved")
st, _, d = req("GET", "/api/admin/keys?status=revoked", None, KK)
check(st == 200 and {k["id"] for k in d["keys"]} == {KID[:16], KID3[:16]},
      "status filter: revoked")
lg = logs()
check(lg.count("scope=keys actor=alice") == 3 and "admin approve_key: %s" % KID2[:8] in lg
      and "evidence -> %s" % KID2[:8] in lg and "K" * 64 not in lg and KID not in lg,
      "audit: scope + action + target id + acting user, no secrets / full hashes")
st, _, d = req("GET", "/api/public/bans/45.83.64.99")
check(d["report"]["severity"] == MED, "rotated install keeps medium")
st, _, d = req("POST", "/report", {"key": RAW, "ip": "45.83.64.130", "source": "canary"},
               dict(VER, **PROXY))
check(st == 403, "old key refused after revocation")
st, _, d = req("POST", "/report", {"key": RAW2, "ip": "45.83.64.130", "source": "canary"},
               dict(VER, **PROXY))
check(st == 200 and d.get("accepted"), "new key accepted")
lg = logs()
check(RAW not in lg and RAW2 not in lg, "no raw key anywhere in the collector log")
# /api/public/bans/search (2026-12-08): paged + searchable published list
col.PUBLIC_CACHE.clear()
with col.STORE.lock:
    col.STORE._conn.execute("UPDATE reports SET country='Testland', iso='TL', isp='Probe Net', asn='64500'"
                            " WHERE ip LIKE '45.83.65.%'")
    col.STORE._conn.commit()
# a pending key's IP must never show up in search either
col.STORE.ingest("search-pending-key-000", "45.83.99.1", 9, "x", "canary", "ssh", time.time())
col.PUBLIC_CACHE.clear()
st, h, d = req("GET", "/api/public/bans/search?limit=7", None, PROXY)
_, _, full = req("GET", "/api/public/bans?order=recent&limit=5000", None, PROXY)
check(st == 200 and d["total"] == len(full["bans"]) == d["total_tier"] and len(d["bans"]) == 7
      and [b["ip"] for b in d["bans"]] == [b["ip"] for b in full["bans"][:7]]
      and h.get("Cache-Control") == "public, max-age=60",
      "search: no query = the published list newest first, one page (%d rows)" % d["total"])
pages, off = [], 0
while True:
    _, _, p = req("GET", "/api/public/bans/search?limit=10&offset=%d" % off, None, PROXY)
    pages += [b["ip"] for b in p["bans"]]
    off += 10
    if off >= p["total_tier"]:
        break
check(pages == [b["ip"] for b in full["bans"]], "search: offset paging walks the whole list once")
check("45.83.99.1" not in pages, "search: pending-key IP never listed")
_, _, d = req("GET", "/api/public/bans/search?q=TESTland", None, PROXY)
want = sorted(b["ip"] for b in full["bans"] if b["ip"].startswith("45.83.65."))
check(sorted(b["ip"] for b in d["bans"]) == want and d["total"] == len(want) and d["q"] == "testland",
      "search by country (case-insensitive): %d rows" % len(want))
_, _, d = req("GET", "/api/public/bans/search?q=AS64500", None, PROXY)
check(d["total"] == len(want), "search by ASN (as64500)")
_, _, d = req("GET", "/api/public/bans/search?q=45.83.65.2", None, PROXY)
check({b["ip"] for b in d["bans"]} == {b["ip"] for b in full["bans"] if "45.83.65.2" in b["ip"]},
      "search by IP prefix")
_, _, d = req("GET", "/api/public/bans/search?q=testland&tier=high", None, PROXY)
check(d["total"] == len(want) and d["total_tier"] == 0 and d["dist"]["medium"] == len(want),
      "search: tier filter after the match; dist counts the matches per tier")
_, _, d = req("GET", "/api/public/bans/search?q=%00%01x" + "y" * 200 + "&limit=99999", None, PROXY)
check(d["ok"] and len(d["q"]) <= 80 and d["limit"] == col.SEARCH_PAGE_MAX, "search: query and limit bounded")

# /api/public/stats/extended: aggregates for the /bans cards + charts
col.PUBLIC_CACHE.clear()
st, h, e = req("GET", "/api/public/stats/extended", None, PROXY)
_, _, ps = req("GET", "/api/public/stats", None, PROXY)
hits_sorted = sorted(b["hits"] for b in full["bans"])
check(st == 200 and e["ips"] == ps["ips"] == len(full["bans"]) and e["reporters"] == ps["reporters"]
      and e["hits"] == ps["hits"] and e["median_hits"] == hits_sorted[len(hits_sorted) // 2],
      "extended stats agree with /stats and the list (ips, hits, reporters, median)")
check(h.get("Cache-Control") == "public, max-age=%d" % col.EXTENDED_STATS_SECONDS, "extended stats cached")
check(len(e["daily_new"]) == 30 and all(set(x) == {"date", "new"} for x in e["daily_new"])
      and e["daily_new"][-1]["date"] < time.strftime("%Y-%m-%d", time.gmtime(time.time())),
      "daily series: 30 complete UTC days, nothing finer than a day, today excluded")
check(e["top_countries"][0]["iso"] == "TL" and e["top_networks"][0]["asn"] == "64500"
      and e["new_24h"] == e["ips"] and e["expiring_7d"] == 0 and e["active"] == e["ips"],
      "top country / network, new in 24 h, active vs expiring (%s)" % {k: e[k] for k in ("new_24h", "ips", "expiring_7d", "active")} + str(e["top_countries"][:1]) + str(e["top_networks"][:1]))
check(sum(t["ips"] for t in e["traps"]) == e["ips"], "trap breakdown covers every published IP")
check(not any(k in json.dumps(e) for k in (KID[:16], KID2[:16], "\"reporter\"", "45.83.99.1")),
      "extended stats: no key data, no pending-only IP")
check([col.trap_label(r) for r in ("canary: ssh connection (SSH 22/tcp)", "deception service: vnc connection",
                                   "honeypot: telnet probe on 23/tcp", "trapped by honeypot", "crowdsec decision")]
      == ["Canary · SSH", "Canary · VNC", "Honeypot · Telnet", "Honeypot · port probe", "Other"],
      "trap labels from the report reasons")

# /health (2026-12-08): loopback monitoring for the router's collector alert
col.PUBLIC_CACHE.clear()
st, _, d = req("GET", "/health")
check(st == 200 and d["status"] == "ok" and d["db_ok"] is True and d["list_size"] >= 1
      and d["truncated"] is False and 0 <= d["last_ingest_age_s"] < 60,
      "/health ok: db, fresh ingest, list size (%s)" % {k: d.get(k) for k in ("status", "list_size")})
check(not any(x in json.dumps(d) for x in (KID[:16], RAW, "reporter")), "/health carries no key data")
with col.STORE.lock:
    col.STORE._conn.execute("UPDATE report_events SET ts = ts - 7 * 3600")
    col.STORE._conn.commit()
st, _, d = req("GET", "/health")
check(st == 200 and d["status"] == "degraded" and d["last_ingest_age_s"] > col.HEALTH_STALE_SECONDS,
      "/health degraded when no report was accepted for > 6 h")
real_qc = col.Store.db_health
col.Store.db_health = lambda self, now=None: {"ok": False, "last_ingest": None}
try:
    st, _, d = req("GET", "/health")
    check(st == 503 and d["status"] == "error", "/health 503 when the database check fails")
finally:
    col.Store.db_health = real_qc
srv.shutdown()

print("Daily backup (SQLite online backup API)")
bdir = os.path.join(tempfile.mkdtemp(prefix="tw-collector-bak-"), "backups")
src_db = os.path.join(http_dir, "reports.db")
made = [col.backup_db(bdir, keep=2, src=src_db, now=now + i * 86400) for i in range(3)]
left = sorted(os.listdir(bdir))
check(left == sorted(os.path.basename(m) for m in made[1:]), "keeps the newest 2 copies: %s" % left)
check(oct(os.stat(bdir).st_mode & 0o777) == "0o700" and
      all(oct(os.stat(os.path.join(bdir, n)).st_mode & 0o777) == "0o600" for n in left),
      "backup dir 0700, copies 0600")
bc = sqlite3.connect(made[-1])
n_src = sqlite3.connect(src_db).execute("SELECT COUNT(*) FROM reports").fetchone()[0]
check(bc.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
      and bc.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == n_src
      and bc.execute("PRAGMA journal_mode").fetchone()[0] == "delete",
      "copy is consistent, complete and self-contained (%d reports)" % n_src)
bc.close()

if len(sys.argv) > 1:
    print("Audit of %s" % sys.argv[1])
    real = col.Store(sys.argv[1])
    for note in real.migration_notes:
        print("  migration:", note)
    dist = {}
    for sev in tier_audit(real, "copy").values():
        dist[sev] = dist.get(sev, 0) + 1
    print("  severity distribution:", dist)

print()
if failures:
    print("%d check(s) failed" % len(failures))
    sys.exit(1)
print("all checks passed")
