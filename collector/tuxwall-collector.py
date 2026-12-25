#!/usr/bin/env python3
"""tuxwall collector - community ban reporting service for tuxwall.org.

Receives ban reports from TuxWall firewall installs, aggregates them in
SQLite, enriches them with geo/ASN data, and serves:

  POST /report                   - ingest {key, ip, hits, reason, source,
                                   category?, suricata?: [{sig, count, sid}]}
  POST /register                 - register a key {key} or look it up
                                   {key, action: "status"} (GET ?key= kept
                                   for old clients; query never logged)
  GET  /healthz                  - liveness probe
  GET  /api/public/bans          - JSON list of aggregated bans (paginated:
                                   limit<=5000 public, offset, next_offset)
  GET  /api/public/stats         - uncapped totals (ips, hits, countries, ...)
  GET  /api/public/stats/extended - /bans cards + charts (cached 5 min; whole
                                   UTC days only, no reporter data)
  GET  /api/public/bans/search   - paged, searchable published list (q, tier,
                                   offset, limit <= 200) for the /bans page
  GET  /api/admin/bans           - loopback-only admin listing (X-Admin-Key)
  DELETE /api/admin/bans/<ip>    - loopback-only admin removal (X-Admin-Key)
  GET  /api/admin/keys           - reporter keys (?status=pending|approved|revoked)
  POST /api/admin/keys/<id>/approve | /revoke {transfer_to?}
                                   (admin scopes: full | bans | keys)
  GET  /api/admin/whitelist      - protected ranges: built-in floor + managed
  POST /api/admin/whitelist {range, note?} | DELETE /api/admin/whitelist/<id>
                                   (scopes full | bans; a scoped key cannot
                                   add a range broader than /16 or /32)
  GET  /api/public/bans/<addr>   - one IP's public report card data (the
                                   tuxwall.org /ip/<addr> page renders it)
  GET  /lists/community-bans.txt - plain-text IPs (severity-filterable)

JSON (and plain text for /lists/) only: the /bans and /ip/<addr> pages are
rendered by the tuxwall.org PHP site from these endpoints. Unknown paths and
errors answer JSON {"ok": false, "error": ...}, never HTML.

Reporter identity is never stored: the per-install report key is hashed
with SHA-256 and only the hash is kept, giving the distinct-reporter count
without leaking who reported what.

Trust model (admin approval): a new key is "pending" - its reports are
stored (admin view) but never published and never count toward the
severity floors - until an admin approves it (tuxwall-collector-admin
approve <id>). Public lists, pages, cards and stats count approved keys
only (is_published, 2026-12-08).

Data (c) DB-IP.com, licensed under CC BY 4.0 (https://db-ip.com/db/lite.php)
"""
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = int(os.environ.get("TUXWALL_COLLECTOR_PORT") or "8009")

DB_PATH = os.environ.get("TUXWALL_COLLECTOR_DB") or "/var/lib/tuxwall-collector/reports.db"
DATA_DIR = "/var/lib/tuxwall"
GEO_CITY_DB = os.path.join(DATA_DIR, "dbip-city-lite.mmdb")
GEO_ASN_DB = os.path.join(DATA_DIR, "dbip-asn-lite.mmdb")

RETENTION_DAYS = 90
RATE_LIMIT_PER_HOUR = 120  # per reporter key (/report)
REPORT_IP_PER_HOUR = 600   # per client IP (/report; IPv6 per /64)
REGISTER_IP_PER_HOUR = 20  # per client IP: registration attempts (/register)
STATUS_IP_PER_HOUR = 240   # per client IP: key status lookups (/register)
NEW_KEYS_PER_DAY = 100     # global cap on new reporter keys per 24 h
DEDUPE_SECONDS = 300       # ignore a report for (ip, reporter) seen this recently
PRUNE_EVERY = 200          # run retention cleanup every N ingests
SOURCE_MAX = 24
REASON_MAX = 96
MAX_HITS = 1000000
# /api/public/bans: proxied (public) callers get at most PUBLIC_BANS_MAX rows
# per request and page with offset/next_offset; direct loopback callers (the
# PHP /bans page) may take the whole list in one go.
PUBLIC_BANS_MAX = 5000
# Ceiling of one published view (2026-12-08 audit, F2; was 20000, applied
# BEFORE the severity filter and ordered by hits, so a flood of rows outside
# the requested tier pushed real bans out - reproduced: 1,500 flood reports
# removed 122 medium bans from the feed Automatic-mode installs enforce).
# Severity is now filtered in SQL before this limit, the most severe rows
# are kept first, and a view that reaches it is flagged (JSON "truncated",
# X-Tuxwall-List-Truncated: 1, /api/public/stats "truncated").
# Sizing: 18,615 published IPs on 2026-12-08, about +315/day with one busy
# reporter and a 90-day retention -> roughly 30k at steady state. 50k leaves
# headroom while bounding the cost: ~330 B/row of JSON (about 16 MB at the
# cap, paged 5000 rows per request; installs in Automatic mode pull it every
# 10 minutes, the plain-text list is ~15 B/row), and each cached view holds
# its rows in memory (~30 MB at the cap; MemoryMax is 1G). Installs page
# through up to 10 x 5000 = 50k rows - keep the two in step.
INTERNAL_BANS_MAX = 50000
PUBLIC_CACHE_SECONDS = 60
WHITELIST_HITS_RETENTION_DAYS = 90

KEY_PENDING = "pending"
KEY_APPROVED = "approved"
KEY_REVOKED = "revoked"
KEY_STATUSES = (KEY_PENDING, KEY_APPROVED, KEY_REVOKED)

# Adding a whitelist range deletes every stored report inside it, for good.
# A scoped key (the web page) may therefore not add a range broader than
# this prefix length per IP version; only the full admin key (CLI) can.
SCOPED_WHITELIST_MIN_PREFIX = {4: 16, 6: 32}

# Admin endpoints (/api/admin/**) are NEVER proxied by nginx — they answer on
# the loopback listener only. The key gates them against local misuse and is
# compared in constant time. Key files are created by deploy-collector.sh;
# the service reads them as systemd credentials (LoadCredential=), so the
# key files themselves stay root-owned. Absent key = endpoints disabled.
#   admin.key      full admin (keys, whitelist, bans) - root:adm 0640, CLI
#   admin-api.key  scope "bans": ban listing/removal and the managed
#                  whitelist (list/add/remove; no range broader than
#                  SCOPED_WHITELIST_MIN_PREFIX, no hit log) - for the LAN
#                  Ban Management page (php-fpm pool tuxwall-admin)
#   admin-keys.key scope "keys": reporter key listing/approve/revoke only
#                  (same page and pool); answers carry hash-prefix ids,
#                  never full key hashes
_CRED_DIR = os.environ.get("CREDENTIALS_DIRECTORY") or ""


def _key_path(env_name, cred_name, default):
    if os.environ.get(env_name):
        return os.environ[env_name]
    if _CRED_DIR and os.path.exists(os.path.join(_CRED_DIR, cred_name)):
        return os.path.join(_CRED_DIR, cred_name)
    return default


ADMIN_KEY_PATH = _key_path("TUXWALL_COLLECTOR_ADMIN_KEY", "admin.key",
                           "/etc/tuxwall-collector/admin.key")
BANS_KEY_PATH = _key_path("TUXWALL_COLLECTOR_BANS_KEY", "admin-api.key",
                          "/etc/tuxwall-collector/admin-api.key")
KEYS_KEY_PATH = _key_path("TUXWALL_COLLECTOR_KEYS_KEY", "admin-keys.key",
                          "/etc/tuxwall-collector/admin-keys.key")
KEY_ID_LEN = 16        # hash-prefix id shown by the CLI and the ban page

# Protected infrastructure ranges (keep in sync with api_server.py). Reports
# naming these IPs are refused at ingest: community-auto bans every listed
# IP regardless of tier, so a single reporter could otherwise cut the whole
# community off from shared infrastructure (Cloudflare edges = tuxwall.org
# itself and every CF-fronted SaaS; Anthropic = model API). This hardcoded
# floor becomes a managed whitelist in 3.2.4 - see
# docs/whitelist-design.md.
# 2026-11-09 audit: the installs THEMSELVES depend on these - a forged
# report against any of them cuts DNS (or time sync) for every subscriber.
# Refused at ingest like the CF ranges, and enforced in community-auto.
INFRA_NETS = (
    "1.1.1.0/24", "1.0.0.0/24",           # Cloudflare DNS (1.1.1.1/1.0.0.1)
    "8.8.8.0/24", "8.8.4.0/24",           # Google DNS
    "9.9.9.0/24", "149.112.112.0/24",     # Quad9
    "208.67.222.0/24", "208.67.220.0/24", # OpenDNS
    "162.159.200.0/24",                   # Cloudflare NTP
    "216.239.32.0/19",                    # Google NTP backends
    # 2026-12-08 audit (F3): the IPv6 resolvers were missing (Cloudflare's
    # 2606:4700:4700::1111 is inside 2606:4700::/32 below)
    "2001:4860:4860::/64",                # Google DNS (::8888, ::8844)
    "2620:fe::/48",                       # Quad9 (::fe, ::9, ::10, ::11)
    "2620:119:35::/64", "2620:119:53::/64",  # OpenDNS
    "2001:4860:4806::/48",                # Google NTP (time.google.com)
)
PROTECTED_NETS = tuple(ipaddress.ip_network(n) for n in (
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "104.16.0.0/13",
    "104.24.0.0/14", "108.162.192.0/18", "131.0.72.0/22", "141.101.64.0/18",
    "162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "160.79.104.0/24",     # Anthropic api.anthropic.com (not CF-fronted)
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
) + INFRA_NETS)

# Minimum reporter version (3.2.4: version-gated reporting, CF/Anthropic
# ingest refusal, consumer-side exclusion and the managed whitelist
# shipped together). Older clients keep their local canary
# bans but their reports are refused until they upgrade - their dashboard
# reporting status shows the upgrade message, so it is not a silent drop.
MIN_REPORTER_VERSION = "3.2.4"


def _is_protected_addr(addr):
    return any(addr in net for net in PROTECTED_NETS)


def _version_tuple(value):
    parts = []
    for piece in str(value or "").split("."):
        digits = ""
        for ch in piece:
            if ch.isdigit():
                digits += ch
            else:
                break
        parts.append(int(digits or 0))
    return tuple(parts[:3]) or (0,)


def _addr_in_net(ip, net):
    try:
        return _plain_ip(ipaddress.ip_address(str(ip))) in net
    except ValueError:
        return False


def _effective_whitelist():
    """Built-in floor (code constants, not removable) + admin-managed
    ranges. Consumers also read the published form so adding protection
    never requires a client release."""
    nets = [(n, "built-in") for n in PROTECTED_NETS]
    try:
        for row in _store().list_whitelist():
            nets.append((ipaddress.ip_network(row["range"]),
                         "managed:%s" % row["range"]))
    except Exception:
        pass
    return nets


_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")


def _plain_ip(addr):
    """IPv4 written in IPv6 notation (::ffff:a.b.c.d, NAT64 64:ff9b::a.b.c.d)
    becomes plain IPv4, so the protected-range check cannot be sidestepped
    and the same host is never stored under two spellings."""
    if addr.version == 6:
        if addr.ipv4_mapped:
            return addr.ipv4_mapped
        if addr in _NAT64_NET:
            return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def _protected_match(addr):
    for net, origin in _effective_whitelist():
        if addr in net:
            return origin
    return None


def _reporter_version_ok(header_value):
    return _version_tuple(header_value) >= _version_tuple(MIN_REPORTER_VERSION)


SEVERITY_LOW = "low"
SEVERITY_MEDIUM = "medium"
SEVERITY_HIGH = "high"
SEVERITY_CRITICAL = "critical"
SEVERITY_ORDER = [SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_CRITICAL]


# Legacy (pre-approval) rule: a key was trusted after a week of history.
# Only used once, by the migration that maps the old 'active' status onto
# approved (already trusted under the old rule) / pending (not yet).
TRUST_SECONDS = 7 * 86400


def severity_for(hits, reporters, deception=False, trusted=0):
    """Severity driven by how much of the community has been hit and how hard.

    trusted = distinct APPROVED reporter keys. Reporter keys are free and
    self-registered, and `hits` and `source` are self-reported, so nothing a
    pending (unapproved) key sends is taken at face value. Callers pass the
    approved-only evidence: hits = hits reported by approved keys,
    deception = canary/honeypot evidence from an approved key.

    - critical: 5+ trusted reporters
    - high:     2+ trusted reporters, or 1 trusted reporter with 500+ hits
    - medium:   1+ trusted reporter AND supporting evidence (canary/honeypot
                evidence, 50+ hits, or a second reporter)
    - low:      everything else

    Installs in Automatic mode enforce medium and above, so an IP only
    reaches them once an approved key vouches for it. A burst of new keys
    (each claiming "canary" or a large hit count) stays at low and, since
    2026-12-08, unpublished (admin view only). Deception evidence
    from an approved key is still a single-report medium - a real canary
    catch from an approved install reaches every subscriber immediately.
    """
    if trusted >= 5:
        return SEVERITY_CRITICAL
    if trusted >= 2 or (trusted >= 1 and hits >= 500):
        return SEVERITY_HIGH
    if trusted >= 1 and (deception or hits >= 50 or reporters >= 2):
        return SEVERITY_MEDIUM
    return SEVERITY_LOW

DECEPTION_SOURCES = ("canary", "honeypot")

# The community ban list is deception-evidence only: an IP is eligible to
# be published ONLY if it has at least one canary/honeypot report event.
# Manual/engine judgment (crowdsec, cscli, blocklist, manual, other) never
# qualifies an IP for the list, no matter how many hits or reporters it
# accumulates - one bad manual ban on one install must never be able to
# break services on every install pulling the list. Those reports still
# land in the DB (admin view); they never publish, and since 2026-12-08 the
# evidence must also come from an approved key (see is_published below).
_DECEPTION_IN = ", ".join("'%s'" % s for s in DECEPTION_SOURCES)


def _severity_rank_sql(tr, th, td):
    """SQL CASE returning severity_for()'s rank (0 low .. 3 critical) from
    trusted reporters `tr`, trusted hits `th` and trusted deception `td`
    (SQL expressions). Must stay in sync with severity_for()."""
    return ("(CASE WHEN {tr} >= 5 THEN 3"
            " WHEN {tr} >= 2 OR ({tr} >= 1 AND {th} >= 500) THEN 2"
            " WHEN {tr} >= 1 AND ({td} OR {th} >= 50 OR {tr} >= 2) THEN 1"
            " ELSE 0 END)").format(tr=tr, th=th, td=td)


# Publication rule (2026-12-08 audit, F1/F6). Pending keys are free and
# auto-register on their first /report, and `source` is self-reported, so
# "has canary evidence" alone let anyone put any global IP on the public
# list (at low) within a minute. An IP is PUBLISHED only with canary/
# honeypot evidence from an APPROVED key and an approved report inside the
# retention window. Pending and revoked keys count for nothing publicly -
# not for the gate, the hit count, the reporter count, last_seen, the
# report card or the stats; their reports stay in the DB for the admin
# (/api/admin/bans, the key listing). Revoking a key drops its IPs from the
# lists at once (no 90-day tail). Every published IP is therefore medium+
# (trusted >= 1 and approved deception evidence).
_TRUSTED_CTE = ("trusted AS (SELECT rr.ip, COUNT(DISTINCT rr.reporter) AS trusted,"
                " SUM(rr.hits) AS trusted_hits, MAX(rr.last_seen) AS t_last"
                " FROM report_reports rr JOIN reporter_keys k ON k.key = rr.reporter"
                " WHERE k.status='approved' GROUP BY rr.ip)")
_TDEC_CTE = ("tdec AS (SELECT DISTINCT e.ip FROM report_events e"
             " JOIN reporter_keys k ON k.key = e.reporter"
             " WHERE k.status='approved' AND e.source IN (" + _DECEPTION_IN + "))")


def is_published(conn, ip, now=None):
    """True when `ip` is on the public list (see the rule above)."""
    cutoff = (now or time.time()) - RETENTION_DAYS * 86400
    row = conn.execute(
        "SELECT EXISTS (SELECT 1 FROM report_events e"
        " JOIN reporter_keys k ON k.key = e.reporter"
        " WHERE e.ip=? AND k.status='approved' AND e.source IN (" + _DECEPTION_IN + "))"
        " AND EXISTS (SELECT 1 FROM report_reports rr"
        " JOIN reporter_keys k ON k.key = rr.reporter"
        " WHERE rr.ip=? AND k.status='approved' AND rr.last_seen > ?)",
        (ip, ip, cutoff)).fetchone()
    return bool(row[0])


def severity_rank(sev):
    return SEVERITY_ORDER.index(sev)


CATEGORIES = ["ssh", "rdp", "bruteforce", "scan", "web", "spam", "dos",
              "malware", "manual", "blocklist", "other"]
CATEGORY_LABELS = {
    "ssh": "SSH Attack", "rdp": "RDP Attack", "bruteforce": "Brute Force",
    "scan": "Port Scan", "web": "Web App Attack", "spam": "Spam",
    "dos": "DoS / DDoS", "malware": "Malware / Botnet",
    "manual": "Manual Ban", "blocklist": "Manual Blocklist", "other": "Other",
}


def _utc_day(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")


ANALYTICS_SALT_PREFIX = "visitor_salt:"


def category_for(reason, source):
    """Best-effort AbuseIPDB-style category from the reporter's reason/source.

    Reporters may also send a structured `category` in the report payload;
    this only kicks in when they don't.
    """
    r = (reason or "").lower()
    s = (source or "").lower()
    if "rdp" in r:
        return "rdp"
    if "ssh" in r or "sshd" in r:
        return "ssh"
    if any(k in r for k in ("brute", "credential", "login", "dictionary",
                            "password", "hydra")):
        return "bruteforce"
    if any(k in r for k in ("scan", "probe", "port ", "sniff", "nmap")):
        return "scan"
    if any(k in r for k in ("http", "web", "iis", "apache", "nginx", "sql",
                            "php", "api", "cve", "exploit", "shell", "admin",
                            "xmlrpc", "wp-", "joomla")):
        return "web"
    if any(k in r for k in ("spam", "smtp", "mail", "phish", "spoof", "pxe",
                            "jabber", "sip")):
        return "spam"
    if any(k in r for k in ("dos", "ddos", "flood", "syn")):
        return "dos"
    if any(k in r for k in ("malware", "botnet", "c2 ", "c&c", "cnc", "mirai",
                            "cobalt", "ddg", "xzfl")):
        return "malware"
    if "blocklist" in r or s == "blocklist":
        return "blocklist"
    if "manual" in r or s == "manual":
        return "manual"
    return "other"


# --- Geo/ASN enrichment (both DB-IP MMDBs, reused from the LAN dashboard) ---
class GeoEnricher:
    def __init__(self):
        self._lock = threading.Lock()
        self._city = None
        self._asn = None

    def _open(self, path):
        try:
            import maxminddb  # python3-maxminddb / pip maxminddb
            return maxminddb.open_database(path)
        except Exception:
            return None

    def enrich(self, ip):
        info = {"country": "", "iso": "", "city": "", "isp": "", "asn": ""}
        with self._lock:
            if self._city is None:
                self._city = self._open(GEO_CITY_DB)
            if self._asn is None:
                self._asn = self._open(GEO_ASN_DB)
            city, asn = self._city, self._asn
        if city is not None:
            try:
                rec = city.get(ip)
                if isinstance(rec, dict):
                    c = rec.get("country") or {}
                    info["iso"] = (c.get("iso_code") or "").upper()
                    info["country"] = (c.get("names") or {}).get("en", "") or info["iso"]
                    cit = rec.get("city") or {}
                    info["city"] = (cit.get("names") or {}).get("en", "") or ""
            except Exception:
                pass
        if asn is not None:
            try:
                rec = asn.get(ip)
                if isinstance(rec, dict):
                    info["asn"] = str(rec.get("autonomous_system_number") or "")
                    info["isp"] = str(rec.get("autonomous_system_organization") or "")
            except Exception:
                pass
        if not info["iso"]:
            info["iso"] = "??"
        return info


GEO = GeoEnricher()


# --- Storage ---------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    ip TEXT PRIMARY KEY,
    hits INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    iso TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    isp TEXT NOT NULL DEFAULT '',
    asn TEXT NOT NULL DEFAULT '',
    last_reason TEXT NOT NULL DEFAULT '',
    last_source TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS report_reports (
    ip TEXT NOT NULL,
    reporter TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    last_seen REAL NOT NULL,
    PRIMARY KEY (ip, reporter)
);
CREATE INDEX IF NOT EXISTS idx_reports_last_seen ON reports(last_seen);
CREATE TABLE IF NOT EXISTS report_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    reporter TEXT NOT NULL,
    ts REAL NOT NULL,
    category TEXT NOT NULL DEFAULT 'other',
    source TEXT NOT NULL DEFAULT '',
    hits INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_report_events_ip_ts ON report_events(ip, ts);
CREATE TABLE IF NOT EXISTS suricata_evidence (
    ip TEXT NOT NULL,
    sig TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    last_ts REAL NOT NULL,
    PRIMARY KEY (ip, sig)
);
CREATE INDEX IF NOT EXISTS idx_suricata_evidence_ip ON suricata_evidence(ip);

-- Admin-managed infrastructure whitelist (3.2.4, docs/whitelist-design.md).
-- Layered over the hardcoded PROTECTED_NETS floor in code. Adding a range
-- also retroactively scrubs every feed table of matching IPs.
CREATE TABLE IF NOT EXISTS whitelist_ranges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    range TEXT NOT NULL UNIQUE,
    note TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL
);
-- Audit of refused reports naming protected IPs: poisoning attempts become
-- visible intel instead of silently vanishing.
CREATE TABLE IF NOT EXISTS whitelist_hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    reporter TEXT NOT NULL,
    ip TEXT NOT NULL,
    matched TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_whitelist_hits_ts ON whitelist_hits(ts);

-- Registered reporter keys (SHA-256 of the raw key). Unknown keys are
-- registered on /register or their first ingest as 'pending'; only
-- 'approved' keys (admin decision) count toward the trusted-reporter
-- floors. 'revoked' keys are refused at ingest and never count.
CREATE TABLE IF NOT EXISTS reporter_keys (
    key TEXT PRIMARY KEY,
    created REAL NOT NULL,
    last_seen REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    approved_at REAL NOT NULL DEFAULT 0,
    revoked_at REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_report_events_reporter ON report_events(reporter);
CREATE INDEX IF NOT EXISTS idx_report_events_ts ON report_events(ts);

-- Privacy-conscious public-site telemetry. Raw IP addresses and user agents
-- are never stored: visitor_hash is an HMAC of those values under a random
-- salt for the current UTC day (analytics_meta 'visitor_salt:YYYY-MM-DD').
-- Past days' salts are deleted, so a visitor's hashes on different days
-- can't be linked and old hashes can't be recomputed from an IP. Supports
-- per-day unique counts only (multi-day figures are visitor-days).
CREATE TABLE IF NOT EXISTS site_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    ts REAL NOT NULL,
    day TEXT NOT NULL,
    visitor_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_site_events_day_kind ON site_events(day, kind);
CREATE TABLE IF NOT EXISTS analytics_meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self._conn = None
        self._init_db()

    def _connect(self):
        # One shared connection guarded by self.lock; sqlite3 objects are not
        # thread-safe by default, and the HTTP workers run in other threads.
        conn = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        # Deleted rows (expired analytics salts) are overwritten, not left
        # in free pages.
        conn.execute("PRAGMA secure_delete=ON")
        return conn

    def _init_db(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._conn = self._connect()
        with self.lock:
            self._conn.executescript(SCHEMA)
            self.migration_notes = self._migrate(time.time())
            self._conn.commit()

    def _migrate(self, now):
        """Idempotent schema/data migrations. Returns human-readable notes
        (key hash prefixes only) for the service log."""
        notes = []
        cols = {r[1] for r in self._conn.execute("PRAGMA table_info(reporter_keys)")}
        for col in ("approved_at", "revoked_at"):
            if col not in cols:
                self._conn.execute(
                    "ALTER TABLE reporter_keys ADD COLUMN %s REAL NOT NULL DEFAULT 0" % col)
                notes.append("added reporter_keys.%s" % col)
        # Any reporter that somehow has no key row is registered as pending.
        try:
            self._conn.execute(
                "INSERT OR IGNORE INTO reporter_keys (key, created, last_seen, status)"
                " SELECT rr.reporter,"
                "  COALESCE((SELECT MIN(e.ts) FROM report_events e"
                "            WHERE e.reporter = rr.reporter), rr.last_seen),"
                "  MAX(rr.last_seen), 'pending'"
                " FROM report_reports rr GROUP BY rr.reporter")
        except sqlite3.Error:
            pass
        # Pre-approval 'active' keys: those already trusted under the old
        # 7-day rule keep their weight (approved), so the published
        # severities do not change at migration; younger ones go pending.
        for key, created in self._conn.execute(
                "SELECT key, created FROM reporter_keys WHERE status='active'").fetchall():
            if created <= now - TRUST_SECONDS:
                self._conn.execute(
                    "UPDATE reporter_keys SET status='approved', approved_at=? WHERE key=?",
                    (now, key))
                notes.append("key %s... active -> approved (trusted under the 7-day rule)" % key[:8])
            else:
                self._conn.execute(
                    "UPDATE reporter_keys SET status='pending' WHERE key=?", (key,))
                notes.append("key %s... active -> pending (needs admin approval)" % key[:8])
        # 2026-12-15: one fixed analytics salt -> a salt per UTC day. Hashes
        # made under the fixed salt are re-keyed per day with a random key
        # that is discarded at once (per-day unique counts unchanged, no
        # equality across days), then the fixed salt is deleted. One-way.
        if self._conn.execute(
                "SELECT 1 FROM analytics_meta WHERE k='visitor_salt'").fetchone():
            rows = self._conn.execute(
                "SELECT id, day, visitor_hash FROM site_events").fetchall()
            keys = {}
            updates = []
            for rid, day, old in rows:
                key = keys.get(day)
                if key is None:
                    key = keys[day] = secrets.token_bytes(32)
                updates.append((hmac.new(key, old.encode("utf-8"),
                                          hashlib.sha256).hexdigest(), rid))
            self._conn.executemany(
                "UPDATE site_events SET visitor_hash=? WHERE id=?", updates)
            keys.clear()
            self._conn.execute("DELETE FROM analytics_meta WHERE k='visitor_salt'")
            notes.append("analytics: re-keyed %d site_events over %d day(s); "
                         "fixed visitor salt removed (daily salts from now on)"
                         % (len(updates), len({r[1] for r in rows})))
        self._expire_analytics_salts_locked(_utc_day(now))
        return notes

    def ingest(self, reporter, ip, hits, reason, source, category, now,
               suricata=None):
        """Record a report. Returns "ok", "duplicate", "revoked", "cap"
        (daily new-key cap reached) or "error".

        Key lifecycle: unknown keys are auto-registered here as pending
        (subject to the global NEW_KEYS_PER_DAY cap); their reports are
        stored but not published until an admin approves the key.
        Revoked keys are refused outright.

        suricata: optional list of {sig, count, sid} — meaningful Suricata
        alerts the reporter observed from this IP. Upserted per signature;
        count keeps the max so re-reports can't inflate it.
        """
        geo = GEO.enrich(ip)
        with self.lock:
            row = self._conn.execute(
                "SELECT status FROM reporter_keys WHERE key=?", (reporter,)).fetchone()
            if row is not None and row[0] == KEY_REVOKED:
                return "revoked"
            # 2026-12-08 (F1): the free-text reason/source shown on public
            # report cards and the Suricata evidence (no per-reporter
            # column) are written by approved keys only, so a pending key
            # cannot put its text on a published IP's card. A pending key
            # still fills them for an IP nobody else reported (unpublished).
            approved = row is not None and row[0] == KEY_APPROVED
            if row is None:
                if self._new_keys_today(now) >= NEW_KEYS_PER_DAY:
                    return "cap"
                self._conn.execute(
                    "INSERT OR IGNORE INTO reporter_keys (key, created, last_seen, status)"
                    " VALUES (?,?,?,'pending')", (reporter, now, now))
            else:
                self._conn.execute(
                    "UPDATE reporter_keys SET last_seen=? WHERE key=?",
                    (now, reporter))
            cur = self._conn.execute(
                "SELECT last_seen FROM report_reports WHERE ip=? AND reporter=?",
                (ip, reporter))
            row = cur.fetchone()
            if row is not None and now - row[0] < DEDUPE_SECONDS:
                return "duplicate"
            # Delta semantics: clients send the cumulative event count seen from
            # this IP. Only the increase over what this reporter already
            # contributed is added, so re-reporting the same IP (after the dedupe
            # window) can never double-count its hits.
            cur = self._conn.execute(
                "SELECT hits FROM report_reports WHERE ip=? AND reporter=?",
                (ip, reporter))
            reported_row = cur.fetchone()
            base = reported_row[0] if reported_row is not None else 0
            delta = hits - base
            geo = GEO.enrich(ip)
            if reported_row is not None and delta <= 0:
                # Same or lower cumulative count → idempotent re-report. Refresh
                # timestamps and metadata only; no hit or event added.
                self._conn.execute(
                    "UPDATE report_reports SET last_seen=? WHERE ip=? AND reporter=?",
                    (now, ip, reporter))
                self._conn.execute(
                    "UPDATE reports SET last_seen=?, country=?, iso=?, city=?,"
                    " isp=?, asn=? WHERE ip=?",
                    (now, geo["country"], geo["iso"], geo["city"],
                     geo["isp"], geo["asn"], ip))
                if approved:
                    self._conn.execute(
                        "UPDATE reports SET last_reason=?, last_source=? WHERE ip=?",
                        (reason, source, ip))
                self._conn.commit()
                return "duplicate"
            cur = self._conn.execute(
                "SELECT hits FROM reports WHERE ip=?",
                (ip,))
            existing = cur.fetchone()
            add_hits = delta if delta > 0 else hits
            if existing is None:
                self._conn.execute(
                    "INSERT INTO reports (ip, hits, first_seen, last_seen, country, iso,"
                    " city, isp, asn, last_reason, last_source)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (ip, add_hits, now, now, geo["country"], geo["iso"], geo["city"],
                     geo["isp"], geo["asn"], reason, source))
            else:
                self._conn.execute(
                    "UPDATE reports SET hits=?, last_seen=?, country=?, iso=?, city=?,"
                    " isp=?, asn=? WHERE ip=?",
                    (existing[0] + add_hits, now, geo["country"], geo["iso"],
                     geo["city"], geo["isp"], geo["asn"], ip))
                if approved:
                    self._conn.execute(
                        "UPDATE reports SET last_reason=?, last_source=? WHERE ip=?",
                        (reason, source, ip))
            self._conn.execute(
                "INSERT INTO report_reports (ip, reporter, hits, last_seen)"
                " VALUES (?,?,?,?)"
                " ON CONFLICT(ip, reporter) DO UPDATE SET"
                " hits = excluded.hits,"
                " last_seen = excluded.last_seen",
                (ip, reporter, base + add_hits, now))
            self._conn.execute(
                "INSERT INTO report_events (ip, reporter, ts, category, source, hits)"
                " VALUES (?,?,?,?,?,?)",
                (ip, reporter, now, category, source, add_hits))
            for item in ((suricata or []) if approved else []):
                sig = str(item.get("sig") or "").strip()[:120]
                if not sig:
                    continue
                try:
                    cnt = max(1, min(MAX_HITS, int(item.get("count") or 1)))
                except (TypeError, ValueError):
                    cnt = 1
                self._conn.execute(
                    "INSERT INTO suricata_evidence (ip, sig, count, last_ts)"
                    " VALUES (?,?,?,?)"
                    " ON CONFLICT(ip, sig) DO UPDATE SET"
                    " count = MAX(count, excluded.count),"
                    " last_ts = excluded.last_ts",
                    (ip, sig, cnt, now))
            self._conn.commit()
        return "ok"

    def _expire_analytics_salts_locked(self, day):
        """Delete the salts of days before `day` (UTC). Returns the count."""
        return self._conn.execute(
            "DELETE FROM analytics_meta WHERE k GLOB 'visitor_salt:*' AND k < ?",
            (ANALYTICS_SALT_PREFIX + day,)).rowcount

    def expire_analytics_salts(self, now=None):
        with self.lock:
            n = self._expire_analytics_salts_locked(_utc_day(now or time.time()))
            self._conn.commit()
            if n:
                try:
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except Exception:
                    pass
        return n

    def _analytics_salt_locked(self, day):
        """The random salt of UTC day `day`, created on first use that day.
        Older days' salts are deleted here (and by the periodic sweep), so
        at most the current day's salt exists."""
        self._expire_analytics_salts_locked(day)
        k = ANALYTICS_SALT_PREFIX + day
        row = self._conn.execute(
            "SELECT v FROM analytics_meta WHERE k=?", (k,)).fetchone()
        if row is not None:
            return bytes.fromhex(row[0])
        salt = secrets.token_bytes(32)
        self._conn.execute(
            "INSERT INTO analytics_meta (k, v) VALUES (?, ?)", (k, salt.hex()))
        return salt

    def record_site_event(self, kind, visitor, user_agent, now=None):
        """Record a public pageview or download click without storing the
        visitor's IP address or user agent. visitor_hash is an HMAC under the
        current UTC day's random salt (never leaves the database, deleted
        when the day is over): unique per day, unlinkable across days."""
        if kind not in ("pageview", "download_iso", "download_vm"):
            raise ValueError("unsupported site event")
        with self.lock:
            # clock read under the lock: events reach the DB in time order,
            # so a request racing midnight can't recreate yesterday's salt
            now = now or time.time()
            day = _utc_day(now)
            salt = self._analytics_salt_locked(day)
            digest = hmac.new(
                salt, (str(visitor) + "|" + str(user_agent)).encode("utf-8"),
                hashlib.sha256).hexdigest()
            self._conn.execute(
                "INSERT INTO site_events (kind, ts, day, visitor_hash)"
                " VALUES (?,?,?,?)", (kind, now, day, digest))
            self._conn.commit()

    def site_analytics(self, now=None):
        """Admin traffic summary: visitors/pageviews and ISO/VM clicks for
        today, the last 30 days and all retained history (90 days).

        Visitor hashes are per day (daily salt), so "visitors" is the unique
        count for a single day; for the 30-day and all-time totals it is the
        sum of daily uniques (visitor-days), not distinct people."""
        now = now or time.time()
        today = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")
        start_dt = datetime.strptime(today, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        start_ts = start_dt.timestamp() - 29 * 86400
        start_day = datetime.fromtimestamp(start_ts, timezone.utc).strftime("%Y-%m-%d")
        with self.lock:
            def totals(where='', args=()):
                row = self._conn.execute(
                    "SELECT COALESCE(SUM(n), 0), COALESCE(SUM(u), 0),"
                    " COALESCE(SUM(iso), 0), COALESCE(SUM(vm), 0) FROM ("
                    " SELECT COUNT(*) AS n, COUNT(DISTINCT visitor_hash) AS u,"
                    " SUM(kind='download_iso') AS iso, SUM(kind='download_vm') AS vm"
                    " FROM site_events" + where + " GROUP BY day)", args).fetchone()
                return {"pageviews": row[0], "visitors": row[1],
                        "iso_downloads": row[2], "vm_downloads": row[3]}

            rows = self._conn.execute(
                "SELECT day, COUNT(*), COUNT(DISTINCT visitor_hash),"
                " COALESCE(SUM(kind='download_iso'), 0),"
                " COALESCE(SUM(kind='download_vm'), 0)"
                " FROM site_events WHERE day >= ? GROUP BY day", (start_day,)).fetchall()
            by_day = {r[0]: r[1:] for r in rows}
            days = []
            for i in range(30):
                date = datetime.fromtimestamp(start_ts + i * 86400, timezone.utc).strftime("%Y-%m-%d")
                r = by_day.get(date, (0, 0, 0, 0))
                days.append({"date": date, "pageviews": r[0], "visitors": r[1],
                             "iso_downloads": r[2], "vm_downloads": r[3]})
            return {
                "generated": datetime.now(timezone.utc).isoformat(),
                "today": totals(" WHERE day = ?", (today,)),
                "last_30_days": totals(" WHERE day >= ?", (start_day,)),
                "all_time": totals(),
                "visitors_multi_day": "visitor-days (sum of daily uniques);"
                                      " visitors are not linkable across days",
                "days": days,
            }

    def prune(self, now):
        """Retention: reports/report_reports/suricata_evidence after
        RETENTION_DAYS of silence; report_events of pruned IPs, and events
        older than RETENTION_DAYS except each (ip, reporter)'s newest
        canary/honeypot event (that one keeps a still-active IP listed with
        the same severity - re-reports refresh last_seen without adding
        events); whitelist_hits after WHITELIST_HITS_RETENTION_DAYS.
        Returns deleted row counts."""
        cutoff = now - RETENTION_DAYS * 86400
        out = {}
        with self.lock:
            out["reports"] = self._conn.execute(
                "DELETE FROM reports WHERE last_seen < ?", (cutoff,)).rowcount
            out["report_reports"] = self._conn.execute(
                "DELETE FROM report_reports WHERE last_seen < ?", (cutoff,)).rowcount
            out["suricata_evidence"] = self._conn.execute(
                "DELETE FROM suricata_evidence WHERE last_ts < ?", (cutoff,)).rowcount
            orphans = self._conn.execute(
                "DELETE FROM report_events WHERE ip NOT IN (SELECT ip FROM reports)").rowcount
            old = self._conn.execute(
                "DELETE FROM report_events WHERE ts < ? AND id NOT IN ("
                " SELECT MAX(id) FROM report_events WHERE source IN (" + _DECEPTION_IN + ")"
                " GROUP BY ip, reporter)", (cutoff,)).rowcount
            out["report_events"] = orphans + old
            out["whitelist_hits"] = self._conn.execute(
                "DELETE FROM whitelist_hits WHERE ts < ?",
                (now - WHITELIST_HITS_RETENTION_DAYS * 86400,)).rowcount
            out["site_events"] = self._conn.execute(
                "DELETE FROM site_events WHERE ts < ?", (cutoff,)).rowcount
            out["analytics_salts"] = self._expire_analytics_salts_locked(_utc_day(now))
            self._conn.commit()
            # Long-running service: checkpoint the WAL so it never grows
            # unbounded between restarts.
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except Exception:
                pass
        return out

    def db_health(self, now=None):
        """{"ok", "last_ingest"}: a cached PRAGMA quick_check (at most every
        10 minutes) plus the newest accepted report's time."""
        now = now or time.time()
        with self.lock:
            cached = getattr(self, "_qc", None)
            if cached is None or now - cached[0] > 600:
                res = self._conn.execute("PRAGMA quick_check(1)").fetchone()
                cached = (now, bool(res) and res[0] == "ok")
                self._qc = cached
            last = self._conn.execute("SELECT MAX(ts) FROM report_events").fetchone()[0]
        return {"ok": cached[1], "last_ingest": last}

    def _new_keys_today(self, now):
        """Keys registered in the last 24 h. Caller holds the lock."""
        return self._conn.execute(
            "SELECT COUNT(*) FROM reporter_keys WHERE created > ?",
            (now - 86400,)).fetchone()[0]

    def new_keys_24h(self):
        with self.lock:
            return self._new_keys_today(time.time())

    def register_key(self, key, now):
        """Insert a new pending reporter key. Returns "ok" (also when it
        already exists) or "cap" (daily new-key cap reached)."""
        with self.lock:
            if self._conn.execute("SELECT 1 FROM reporter_keys WHERE key=?",
                                  (key,)).fetchone():
                return "ok"
            if self._new_keys_today(now) >= NEW_KEYS_PER_DAY:
                return "cap"
            self._conn.execute(
                "INSERT OR IGNORE INTO reporter_keys (key, created, last_seen, status)"
                " VALUES (?,?,?,'pending')", (key, now, now))
            self._conn.commit()
        return "ok"

    def key_status(self, key):
        """Registration state for one reporter key, or None if unknown."""
        with self.lock:
            row = self._conn.execute(
                "SELECT key, created, last_seen, status, approved_at, revoked_at"
                " FROM reporter_keys WHERE key=?", (key,)).fetchone()
        if row is None:
            return None
        return {"key": row[0], "created": row[1], "last_seen": row[2],
                "status": row[3], "approved_at": row[4], "revoked_at": row[5]}

    def list_keys(self, status=None):
        """Reporter keys with derived counts (admin only): reported IPs,
        report events in the last 24 h / 7 d / retained total, and the
        category mix of the retained events."""
        now = time.time()
        q = ("SELECT key, created, last_seen, status, approved_at, revoked_at"
             " FROM reporter_keys")
        args = []
        if status:
            q += " WHERE status=?"
            args.append(status)
        with self.lock:
            rows = self._conn.execute(q + " ORDER BY created DESC", args).fetchall()
            ips = dict(self._conn.execute(
                "SELECT reporter, COUNT(*) FROM report_reports GROUP BY reporter"))
            ev = self._conn.execute(
                "SELECT reporter, category, COUNT(*), SUM(ts > ?), SUM(ts > ?)"
                " FROM report_events GROUP BY reporter, category",
                (now - 86400, now - 7 * 86400)).fetchall()
        counts = {}
        for rep, cat, total, d1, d7 in ev:
            c = counts.setdefault(rep, {"events_24h": 0, "events_7d": 0,
                                        "events_total": 0, "categories": {}})
            c["events_24h"] += d1 or 0
            c["events_7d"] += d7 or 0
            c["events_total"] += total
            c["categories"][cat] = total
        out = []
        for r in rows:
            c = counts.get(r[0]) or {"events_24h": 0, "events_7d": 0,
                                     "events_total": 0, "categories": {}}
            c["categories"] = dict(sorted(c["categories"].items(),
                                          key=lambda kv: -kv[1]))
            out.append(dict(c, key=r[0], created=r[1], last_seen=r[2],
                            status=r[3], approved_at=r[4], revoked_at=r[5],
                            reported_ips=ips.get(r[0], 0)))
        return out

    def resolve_key(self, ident):
        """Full key hash for a hash or unique hash prefix (8+ hex chars).
        Returns (key, None) or (None, "not found" | "ambiguous" | "invalid")."""
        ident = (ident or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{8,64}", ident):
            return None, "invalid"
        with self.lock:
            rows = self._conn.execute(
                "SELECT key FROM reporter_keys WHERE substr(key, 1, ?) = ? LIMIT 2",
                (len(ident), ident)).fetchall()
        if not rows:
            return None, "not found"
        if len(rows) > 1:
            return None, "ambiguous"
        return rows[0][0], None

    def approve_key(self, key, now):
        """pending -> approved. Returns the new status dict, or None if the
        key is unknown; revoked keys stay revoked (returns their state)."""
        with self.lock:
            self._conn.execute(
                "UPDATE reporter_keys SET status='approved', approved_at=?"
                " WHERE key=? AND status='pending'", (now, key))
            self._conn.commit()
        return self.key_status(key)

    def revoke_key(self, key, now=None):
        """Mark a reporter key revoked: refused at ingest and never again
        counted toward trusted-reporter floors. Returns True if found."""
        with self.lock:
            cur = self._conn.execute(
                "UPDATE reporter_keys SET status='revoked', revoked_at=? WHERE key=?"
                " AND status != 'revoked'", (now or time.time(), key))
            self._conn.commit()
        return bool(cur.rowcount)

    def transfer_evidence(self, old, new):
        """Key rotation: re-attribute every report of `old` to `new` (same
        install, new key) so revoking the old key does not drop the
        install's history out of the trusted floors. Per-IP rows merge
        (max hits / last_seen). One transaction. Returns moved row counts."""
        moved = {}
        with self.lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT INTO report_reports (ip, reporter, hits, last_seen)"
                    " SELECT ip, ?, hits, last_seen FROM report_reports WHERE reporter=?"
                    " ON CONFLICT(ip, reporter) DO UPDATE SET"
                    " hits = MAX(hits, excluded.hits),"
                    " last_seen = MAX(last_seen, excluded.last_seen)", (new, old))
                moved["report_reports"] = self._conn.execute(
                    "DELETE FROM report_reports WHERE reporter=?", (old,)).rowcount
                moved["report_events"] = self._conn.execute(
                    "UPDATE report_events SET reporter=? WHERE reporter=?",
                    (new, old)).rowcount
                moved["whitelist_hits"] = self._conn.execute(
                    "UPDATE whitelist_hits SET reporter=? WHERE reporter=?",
                    (new, old)).rowcount
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        return moved

    def remove_ip(self, ip):
        """Admin removal: purge an IP from every table. Returns deleted row
        counts per table so the caller can tell a hit from a no-op."""
        with self.lock:
            counts = {}
            for table in ("reports", "report_reports", "report_events",
                          "suricata_evidence"):
                cur = self._conn.execute(f"DELETE FROM {table} WHERE ip=?", (ip,))
                counts[table] = cur.rowcount if cur.rowcount >= 0 else 0
            self._conn.commit()
        return counts

    def top_bans(self, min_severity=0, tier=None, limit=500, before=None,
                 order="hits", public=True):
        """Aggregate ban rows, most severe then most hits first (default), or
        newest first.

        public:       True (every public list, page and card) = the
                      publication rule above: approved deception evidence
                      only, and hits / reporters / last_seen counted from
                      approved keys only. False = the admin view: every IP
                      with deception evidence from any key (pending keys'
                      reports show at low), raw totals.
        min_severity: keep rows at rank >= this (a "at least this bad"
                      filter), applied in SQL before the limit.
        tier:         keep only rows whose severity is EXACTLY this tier.
        before:       keyset cursor (last_seen, ip) - return only rows older
                      than it. Stable under inserts: browsing page 2 never
                      re-shows or skips rows when new bans arrive mid-browse.
        order:        "hits" (default: severity, then hits) or "recent"
                      (last_seen DESC, ip DESC).
        """
        # Severity inputs from APPROVED keys only (pending keys never lift an
        # IP above low): tr = approved reporters, th = their hits, td = an
        # approved key has canary/honeypot evidence for the IP. The exact-
        # tier filter is the same rule as SQL (_severity_rank_sql).
        tr = "COALESCE(t.trusted, 0)"
        th = "COALESCE(t.trusted_hits, 0)"
        td = "(d.ip IS NOT NULL)"
        sev_sql = _severity_rank_sql(tr, th, td)
        if public:
            hits_col, rep_col, last_col = th, tr, "t.t_last"
            joins = (" JOIN trusted t ON t.ip = r.ip"
                     " JOIN tdec d ON d.ip = r.ip")
        else:
            hits_col, rep_col, last_col = "r.hits", "COALESCE(c.reporters, 0)", "r.last_seen"
            # Deception-evidence gate: manual/engine-only reports never
            # reach any list, not even the admin one.
            joins = (" LEFT JOIN trusted t ON t.ip = r.ip"
                     " LEFT JOIN tdec d ON d.ip = r.ip"
                     " JOIN (SELECT DISTINCT ip FROM report_events WHERE source IN ("
                     + _DECEPTION_IN + ")) anyd ON anyd.ip = r.ip")
        where = [last_col + " > ?"]
        args = [time.time() - RETENTION_DAYS * 86400]
        if min_severity:
            # in SQL, BEFORE the limit (F2): rows outside the requested
            # range can never take the place of rows inside it
            where.append("%s >= %d" % (sev_sql, int(min_severity)))
        if tier in SEVERITY_ORDER:
            where.append("%s = %d" % (sev_sql, SEVERITY_ORDER.index(tier)))
        if before is not None:
            where.append("(" + last_col + ", r.ip) < (?, ?)")
            args += [before[0], before[1]]
        with self.lock:
            cur = self._conn.execute(
                "WITH counts AS (SELECT ip, COUNT(*) AS reporters"
                "   FROM report_reports GROUP BY ip),"
                " " + _TRUSTED_CTE + ", " + _TDEC_CTE +
                " SELECT r.ip, " + hits_col + ", r.first_seen, " + last_col + ","
                " r.country, r.iso, r.city, r.isp, r.asn, r.last_source,"
                " " + rep_col + " AS reporters,"
                " " + tr + " AS trusted, " + th + " AS trusted_hits,"
                " " + td + " AS trusted_deception"
                " FROM reports r LEFT JOIN counts c ON c.ip = r.ip" + joins +
                " WHERE " + " AND ".join(where)
                + (" ORDER BY " + last_col + " DESC, r.ip DESC LIMIT ?"
                   if order == "recent" else
                   " ORDER BY " + sev_sql + " DESC, " + hits_col + " DESC, r.ip ASC LIMIT ?"),
                tuple(args) + (limit,))
            rows = cur.fetchall()
        bans = []
        for (ip, hits, first_seen, last_seen, country, iso, city, isp, asn,
             last_source, reporters, trusted, trusted_hits,
             trusted_deception) in rows:
            sev = severity_for(trusted_hits, trusted,
                               deception=bool(trusted_deception), trusted=trusted)
            bans.append({
                "ip": ip,
                "hits": hits,
                "reporters": reporters,
                "trusted_reporters": trusted,
                "country": country,
                "iso": iso,
                "city": city,
                "isp": isp,
                "asn": asn,
                "severity": sev,
                "details_url": "/ip/" + ip,
                "first_seen": first_seen,
                "last_seen": last_seen,
            })
        return bans

    def get_ip_report(self, ip):
        """Public per-IP report card, or None when the IP is not published
        (the publication rule above: an unpublished IP's reason text,
        sources, categories and Suricata evidence are never shown - its
        reports may come from a pending/revoked key or be manual/engine
        judgment). Every figure counts approved keys only."""
        approved = ("JOIN reporter_keys k ON k.key = e.reporter"
                    " WHERE e.ip=? AND k.status='approved'")
        with self.lock:
            if not is_published(self._conn, ip):
                return None
            row = self._conn.execute(
                "SELECT ip, first_seen, country, iso, city, isp,"
                " asn, last_reason, last_source FROM reports WHERE ip=?",
                (ip,)).fetchone()
            if row is None:
                return None
            trusted, trusted_hits, last_seen = self._conn.execute(
                "SELECT COUNT(DISTINCT rr.reporter), COALESCE(SUM(rr.hits), 0),"
                " MAX(rr.last_seen) FROM report_reports rr"
                " JOIN reporter_keys k ON k.key = rr.reporter"
                " WHERE rr.ip=? AND k.status='approved'", (ip,)).fetchone()
            cats = self._conn.execute(
                "SELECT e.category, SUM(e.hits), COUNT(*) FROM report_events e "
                + approved + " GROUP BY e.category ORDER BY SUM(e.hits) DESC",
                (ip,)).fetchall()
            srcs = self._conn.execute(
                "SELECT e.source, COUNT(*) FROM report_events e "
                + approved + " GROUP BY e.source ORDER BY COUNT(*) DESC",
                (ip,)).fetchall()
            events = self._conn.execute(
                "SELECT e.ts, e.category, e.source, e.hits FROM report_events e "
                + approved + " ORDER BY e.ts DESC LIMIT 50",
                (ip,)).fetchall()
            suricata = self._conn.execute(
                "SELECT sig, count, last_ts FROM suricata_evidence"
                " WHERE ip=? ORDER BY count DESC, last_ts DESC LIMIT 10",
                (ip,)).fetchall()
        (ip, first_seen, country, iso, city, isp, asn,
         last_reason, last_source) = row
        return {
            "ip": ip,
            "hits": trusted_hits,
            "reporters": trusted,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "country": country,
            "iso": iso,
            "city": city,
            "isp": isp,
            "asn": asn,
            "last_reason": last_reason,
            "last_source": last_source,
            "listed": True,
            "trusted": trusted,
            # published => approved deception evidence
            "severity": severity_for(trusted_hits, trusted, deception=True,
                                     trusted=trusted),
            "categories": {c: {"hits": h, "reports": n} for c, h, n in cats},
            "sources": {s: n for s, n in srcs},
            "suricata": [{"sig": sg, "count": c, "last_ts": t}
                         for sg, c, t in suricata],
            "events": [{
                "ts": t, "category": c, "source": s, "hits": h, "approved": True,
            } for t, c, s, h in events],
        }

    # --- infrastructure whitelist (3.2.4) --------------------------------
    def list_whitelist(self):
        with self.lock:
            rows = self._conn.execute(
                "SELECT id, range, note, created FROM whitelist_ranges ORDER BY id"
            ).fetchall()
        return [{"id": r[0], "range": r[1], "note": r[2], "created": r[3]}
                for r in rows]

    def add_whitelist(self, range_str, note, now):
        with self.lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO whitelist_ranges (range, note, created)"
                " VALUES (?,?,?)", (range_str, note, now))
            self._conn.commit()
            if cur.rowcount != 1:
                return None
            return self._conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    def remove_whitelist(self, wid):
        with self.lock:
            cur = self._conn.execute(
                "DELETE FROM whitelist_ranges WHERE id=?", (wid,))
            self._conn.commit()
            return cur.rowcount == 1

    def record_whitelist_hit(self, reporter, ip, matched, now):
        with self.lock:
            self._conn.execute(
                "INSERT INTO whitelist_hits (ts, reporter, ip, matched)"
                " VALUES (?,?,?,?)", (now, reporter, ip, matched))
            self._conn.commit()

    def whitelist_hits(self, limit=100):
        with self.lock:
            recent = self._conn.execute(
                "SELECT ts, reporter, ip, matched FROM whitelist_hits"
                " ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
            top = self._conn.execute(
                "SELECT reporter, COUNT(*) AS n FROM whitelist_hits"
                " GROUP BY reporter ORDER BY n DESC LIMIT 10").fetchall()
            total = self._conn.execute(
                "SELECT COUNT(*) FROM whitelist_hits").fetchone()[0]
        return {"total": total,
                "recent": [{"ts": r[0], "reporter": r[1][:12], "ip": r[2],
                            "matched": r[3]} for r in recent],
                "top_reporters": [{"reporter": t[0][:12], "attempts": t[1]}
                                  for t in top]}

    def scrub_range(self, net):
        """Delete every feed row whose IP falls inside `net` (one
        transaction). Refusing future reports is not enough - anything that
        slipped in before the range was protected keeps poisoning consumers
        forever."""
        removed = {}
        with self.lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                for table in ("reports", "report_reports", "report_events",
                              "suricata_evidence"):
                    ips = [r[0] for r in self._conn.execute(
                        "SELECT DISTINCT ip FROM %s" % table).fetchall()]
                    doomed = [ip for ip in ips
                              if _addr_in_net(ip, net)]
                    for ip in doomed:
                        self._conn.execute("DELETE FROM %s WHERE ip=?" % table,
                                           (ip,))
                    if doomed:
                        removed[table] = len(doomed)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        return removed

    def _published_totals(self, cutoff):
        """(ips, hits, countries, last_seen, reporters) of the published
        list. Caller holds the lock."""
        ips, hits, countries, last_seen = self._conn.execute(
            "WITH " + _TRUSTED_CTE + ", " + _TDEC_CTE +
            " SELECT COUNT(*), COALESCE(SUM(t.trusted_hits), 0),"
            " COUNT(DISTINCT NULLIF(r.iso, '')), MAX(t.t_last)"
            " FROM reports r JOIN trusted t ON t.ip = r.ip JOIN tdec d ON d.ip = r.ip"
            " WHERE t.t_last > ?", (cutoff,)).fetchone()
        reporters = self._conn.execute(
            "WITH " + _TRUSTED_CTE + ", " + _TDEC_CTE +
            " SELECT COUNT(DISTINCT rr.reporter) FROM report_reports rr"
            " JOIN reporter_keys k ON k.key = rr.reporter AND k.status='approved'"
            " JOIN trusted t ON t.ip = rr.ip JOIN tdec d ON d.ip = rr.ip"
            " WHERE t.t_last > ?", (cutoff,)).fetchone()[0]
        return ips, hits, countries, last_seen, reporters

    def stats(self):
        """Counters of the published list (the publication rule: approved
        deception evidence only; pending/revoked keys count for nothing)."""
        with self.lock:
            ips, hits, _c, _l, reporters = self._published_totals(
                time.time() - RETENTION_DAYS * 86400)
        return {"ips": ips, "hits": hits, "reporters": reporters}

    def extended_stats(self, now=None):
        """Aggregates for the /bans cards and charts (published list only,
        approved keys only; no reporter identities or per-reporter data).
        Timing is never finer than a whole UTC day: the daily series holds
        complete days only (with one install it is that router's catch log)."""
        now = now or time.time()
        cutoff = now - RETENTION_DAYS * 86400
        today = int(now // 86400) * 86400
        start = today - 30 * 86400
        a = {"now": now, "start": start, "today": today,
             "exp": now - (RETENTION_DAYS - 7) * 86400}
        with self.lock:
            # the published set once (temp table), then plain aggregates
            self._conn.execute("DROP TABLE IF EXISTS temp.pub_stats")
            self._conn.execute(
                "CREATE TEMP TABLE pub_stats AS WITH " + _TRUSTED_CTE + ", " + _TDEC_CTE +
                " SELECT r.ip, r.first_seen, r.iso, r.country, r.asn, r.isp,"
                " r.last_reason, r.last_source, t.trusted_hits AS hits, t.t_last"
                " FROM reports r JOIN trusted t ON t.ip = r.ip JOIN tdec d ON d.ip = r.ip"
                " WHERE t.t_last > ?", (cutoff,))
            try:
                q = lambda sql, args=a: self._conn.execute(sql, args)  # noqa: E731
                (total, hits, new_24h, new_7d, expiring, countries, asns) = q(
                    "SELECT COUNT(*), COALESCE(SUM(hits), 0),"
                    " SUM(first_seen > :now - 86400), SUM(first_seen > :now - 7 * 86400),"
                    " SUM(t_last <= :exp),"
                    " COUNT(DISTINCT CASE WHEN iso NOT IN ('', '??') THEN iso END),"
                    " COUNT(DISTINCT NULLIF(asn, '')) FROM pub_stats").fetchone()
                median = q("SELECT hits FROM pub_stats ORDER BY hits LIMIT 1 OFFSET :off",
                           {"off": max(0, (total or 0) // 2)}).fetchone()
                top_c = q("SELECT iso, MAX(country), COUNT(*) AS n FROM pub_stats"
                          " WHERE iso NOT IN ('', '??') GROUP BY iso ORDER BY n DESC, iso LIMIT 10").fetchall()
                top_n = q("SELECT asn, MAX(isp), COUNT(*) AS n FROM pub_stats WHERE asn != ''"
                          " GROUP BY asn ORDER BY n DESC, asn LIMIT 6").fetchall()
                daily = dict(q("SELECT CAST(first_seen / 86400 AS INTEGER) * 86400 AS d, COUNT(*)"
                               " FROM pub_stats WHERE first_seen >= :start AND first_seen < :today"
                               " GROUP BY d").fetchall())
                traps = defaultdict(int)
                for reason, source, n in q("SELECT last_reason, last_source, COUNT(*) FROM pub_stats"
                                           " GROUP BY last_reason, last_source"):
                    traps[trap_label(reason, source)] += n
            finally:
                self._conn.execute("DROP TABLE IF EXISTS temp.pub_stats")
            reporters = self._published_totals(cutoff)[4]
        days = [{"date": datetime.fromtimestamp(d, timezone.utc).strftime("%Y-%m-%d"),
                 "new": int(daily.get(d, 0))} for d in range(start, today, 86400)]
        total = total or 0
        return {
            "ips": total, "hits": hits, "reporters": reporters,
            "new_24h": new_24h or 0, "new_7d": new_7d or 0,
            "expiring_7d": expiring or 0, "active": total - (expiring or 0),
            "countries": countries or 0, "asns": asns or 0,
            "median_hits": median[0] if median else 0,
            "top_countries": [{"iso": i, "country": c or i, "ips": n} for i, c, n in top_c],
            "top_networks": [{"asn": x, "isp": isp or "", "ips": n} for x, isp, n in top_n],
            "traps": [{"trap": k, "ips": v} for k, v in
                      sorted(traps.items(), key=lambda kv: (-kv[1], kv[0]))],
            "daily_new": days,
            "list_cap": INTERNAL_BANS_MAX, "truncated": total > INTERNAL_BANS_MAX,
            "retention_days": RETENTION_DAYS,
        }

    def public_stats(self):
        """Uncapped aggregate counts over the published (in-retention) ban
        set, for /api/public/stats. Reporter identities are never exposed,
        only the distinct count of approved installs."""
        cutoff = time.time() - RETENTION_DAYS * 86400
        with self.lock:
            ips, hits, countries, last_seen, reporters = self._published_totals(cutoff)
        return {"ips": ips, "hits": hits, "countries": countries,
                "reporters": reporters, "last_seen": last_seen,
                "retention_days": RETENTION_DAYS,
                # lists are cut at list_cap rows (least severe dropped first)
                "list_cap": INTERNAL_BANS_MAX,
                "truncated": ips > INTERNAL_BANS_MAX}


# --- Per-key rate limiting (in-memory, resets on restart) ------------------
class RateLimiter:
    def __init__(self, limit):
        self.limit = limit
        self._lock = threading.Lock()
        self._hits = defaultdict(deque)

    def allow(self, key, now):
        with self._lock:
            window = now - 3600
            if len(self._hits) > 20000:
                # Keyed by real client addresses now: drop idle entries so
                # the table cannot grow without bound.
                for k in [k for k, d in self._hits.items() if not d or d[-1] < window]:
                    del self._hits[k]
            d = self._hits[key]
            while d and d[0] < window:
                d.popleft()
            if len(d) >= self.limit:
                return False
            d.append(now)
            return True


RATE = RateLimiter(RATE_LIMIT_PER_HOUR)           # per reporter key (/report)
REPORT_IP_RATE = RateLimiter(REPORT_IP_PER_HOUR)  # per client IP (/report)
REGISTER_IP_RATE = RateLimiter(REGISTER_IP_PER_HOUR)
STATUS_IP_RATE = RateLimiter(STATUS_IP_PER_HOUR)
ANALYTICS_IP_RATE = RateLimiter(120)  # pageview/download events per client IP / hour


# --- Public response cache --------------------------------------------------
class PublicCache:
    """Short-lived cache for the public list endpoints. The full ban list
    for a (severity, tier, order) view is computed at most once per
    PUBLIC_CACHE_SECONDS and every page/format is sliced from it, so
    /api/public/bans and /lists/ cost one DB pass per minute
    instead of one per request. Serialized bodies are kept too (bounded).
    Admin changes (approve/revoke/remove/whitelist) clear it."""

    def __init__(self, ttl=PUBLIC_CACHE_SECONDS, max_bodies=64):
        self.ttl = ttl
        self.max_bodies = max_bodies
        self._lock = threading.Lock()
        self._views = {}    # (min_rank, tier, order) -> (ts, generated, bans)
        self._bodies = {}   # arbitrary key -> (ts, bytes)
        self._build_locks = defaultdict(threading.Lock)

    def view(self, min_rank=0, tier=None, order="hits", now=None):
        """-> (generated_iso, bans) for the whole published view."""
        generated, bans, _truncated = self.view_full(min_rank, tier, order, now)
        return generated, bans

    def view_full(self, min_rank=0, tier=None, order="hits", now=None):
        """-> (generated_iso, bans, truncated): truncated = the view has
        more than INTERNAL_BANS_MAX rows and was cut (least severe, fewest
        hits - or oldest for order=recent - dropped)."""
        # every published IP is medium+ (see is_published), so "all"/"low"
        # and "medium" are the same rows: one cached view for them
        min_rank = max(1, min_rank)
        key = (min_rank, tier, order)
        now = now or time.time()
        with self._lock:
            hit = self._views.get(key)
            if hit and now - hit[0] < self.ttl:
                return hit[1], hit[2], hit[3]
            build_lock = self._build_locks[key]
        with build_lock:   # one builder per view; others wait for its result
            with self._lock:
                hit = self._views.get(key)
                if hit and time.time() - hit[0] < self.ttl:
                    return hit[1], hit[2], hit[3]
            bans = _store().top_bans(min_severity=min_rank, tier=tier,
                                     limit=INTERNAL_BANS_MAX + 1, order=order)
            truncated = len(bans) > INTERNAL_BANS_MAX
            if truncated:
                del bans[INTERNAL_BANS_MAX:]
            generated = datetime.now(timezone.utc).isoformat()
            with self._lock:
                self._views[key] = (time.time(), generated, bans, truncated)
            return generated, bans, truncated

    def body(self, key, build, now=None, ttl=None):
        now = now or time.time()
        with self._lock:
            hit = self._bodies.get(key)
            if hit and now - hit[0] < (ttl or self.ttl):
                return hit[1]
        data = build()
        with self._lock:
            if len(self._bodies) >= self.max_bodies:
                for k in sorted(self._bodies, key=lambda k: self._bodies[k][0])[
                        :len(self._bodies) - self.max_bodies + 1]:
                    del self._bodies[k]
            self._bodies[key] = (time.time(), data)
        return data

    def clear(self):
        with self._lock:
            self._views.clear()
            self._bodies.clear()


PUBLIC_CACHE = PublicCache()


# --- HTTP handler ----------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "tuxwall-collector/1.0"

    def log_message(self, fmt, *args):
        # Never log query strings: old clients send GET /register?key=<raw
        # key>, and the default request line (log_request/log_error) carries
        # the full URL. Path only, and any "?..." scrubbed from the message.
        sys_log = _log()
        try:
            sys_log.put(json.dumps({
                "ts": time.time(),
                "client": self.client_address[0] if self.client_address else "",
                "path": _strip_query(getattr(self, "path", "") or ""),
                "msg": _QUERY_RE.sub("", fmt % args),
            }))
        except Exception:
            pass

    def log_request(self, code="-", size="-"):
        if isinstance(code, int) or hasattr(code, "value"):
            code = int(getattr(code, "value", code))
        self.log_message('"%s %s" %s %s', getattr(self, "command", "") or "-",
                         _strip_query(getattr(self, "path", "") or ""),
                         str(code), str(size))

    def send_error(self, code, message=None, explain=None):
        """http.server's own errors (bad request line, unsupported method,
        oversized headers) as JSON instead of its default HTML page."""
        try:
            short, _long = self.responses.get(code, ("Error", ""))
        except Exception:
            short = "Error"
        body = json.dumps({"ok": False, "error": message or short}).encode("utf-8")
        self.send_response(code, message)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD" and code >= 200 and code not in (204, 304):
            self.wfile.write(body)

    def _json(self, code, payload, cache=None):
        self._send_body(code, json.dumps(payload).encode("utf-8"),
                        "application/json; charset=utf-8", cache, cors=True)

    def _send_body(self, code, body, ctype, cache=None, cors=False, extra=None):
        """cache: None = no-store; int seconds = public, CDN-cacheable."""
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        if cors:
            self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=%d" % cache
                         if cache and code == 200 else "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _text(self, code, text, ctype="text/plain; charset=utf-8", cache=None):
        self._send_body(code, text.encode("utf-8"), ctype, cache)

    def _proxied(self):
        """True when the request came through nginx (public) - nginx always
        sets X-Real-IP / X-Forwarded-For - or from a non-loopback peer."""
        if self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For"):
            return True
        peer = self.client_address[0] if self.client_address else ""
        try:
            return not ipaddress.ip_address(peer).is_loopback
        except ValueError:
            return True

    def _read_json_body(self):
        """-> dict, or None after answering 413 for an empty/huge body."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            length = 0
        if length <= 0 or length > 65536:
            self._json(413, {"ok": False, "error": "Payload too large or empty"})
            return None
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            body = {}
        return body if isinstance(body, dict) else {}

    def _admin_log(self, msg):
        _log().put(json.dumps({
            "ts": time.time(),
            "client": self.client_address[0] if self.client_address else "",
            "path": _strip_query(self.path),
            "msg": msg,
        }))

    def _ok_json(self, **kw):
        self._json(200, {"ok": True, **kw})

    def _rate_client(self):
        """Rate-limit identity for anonymous endpoints (/register).

        Behind nginx every request arrives from 127.0.0.1, so keying on
        client_address put all installs in one shared bucket: a burst of
        new installs - or one abuser - could lock everyone out of
        registration for an hour. nginx passes the real client in
        X-Real-IP (real_ip_header CF-Connecting-IP upstream); trust it
        only when the peer is loopback, i.e. the request came through
        the local proxy. IPv6 clients are bucketed per /64, since one
        host commonly holds a whole /64. Used for the limiter only -
        never logged or stored, so reporters stay anonymous.
        """
        peer = self.client_address[0] if self.client_address else ""
        try:
            if ipaddress.ip_address(peer).is_loopback:
                real = (self.headers.get("X-Real-IP") or "").strip()
                if real:
                    addr = _plain_ip(ipaddress.ip_address(real))
                    if addr.version == 6:
                        return str(ipaddress.ip_network(str(addr) + "/64", strict=False))
                    return str(addr)
        except ValueError:
            pass
        return peer

    # --- Admin auth (loopback-only endpoints, never proxied by nginx) ------
    @staticmethod
    def _read_key(path):
        try:
            with open(path, "rb") as f:
                return f.read().strip()
        except OSError:
            return b""

    def _admin_key(self):
        return self._read_key(ADMIN_KEY_PATH)

    def _admin_scope(self):
        """Scope granted by the supplied X-Admin-Key: "full" (admin.key),
        "bans" (admin-api.key), "keys" (admin-keys.key) or None. A scoped
        key that equals another configured key is ignored (ambiguous)."""
        # Defense-in-depth: admin is loopback-only by design. nginx always
        # sets X-Real-IP / X-Forwarded-For when proxying, so any request
        # carrying them arrived via a proxy rather than from the local
        # host - refuse regardless of key, so no future nginx change can
        # ever expose the admin endpoints behind the key gate alone.
        if self._proxied():
            return None
        supplied = (self.headers.get("X-Admin-Key") or "").strip().encode("utf-8")
        if not supplied:
            return None
        keys = (("full", self._admin_key()),
                ("bans", self._read_key(BANS_KEY_PATH)),
                ("keys", self._read_key(KEYS_KEY_PATH)))
        for scope, key in keys:
            if not key:
                continue
            if scope != "full" and any(other == key for s, other in keys if s != scope):
                continue
            if hmac.compare_digest(supplied, key):
                return scope
        return None

    def _admin_authorized(self, scope="full"):
        """scope "full": the admin key only. "bans" (ban listing and
        removal) / "keys" (reporter key listing, approve, revoke): the admin
        key or that scope's own key - a scoped key never reaches another
        scope. The granted scope is kept for the audit log."""
        granted = self._admin_scope()
        self._granted_scope = granted
        return granted == "full" or (granted is not None and granted == scope)

    def _admin_actor(self):
        """Audit label: granted scope + the acting dashboard user that the
        ban page passes in X-Admin-Actor (informational, sanitized)."""
        actor = re.sub(r"[^A-Za-z0-9._@-]", "",
                       self.headers.get("X-Admin-Actor") or "")[:64]
        return "scope=%s actor=%s" % (getattr(self, "_granted_scope", None) or "-",
                                      actor or "-")

    def _key_view(self, key):
        """Key identity in admin answers: the CLI's hash-prefix id; the full
        hash only for the full admin key (CLI), never for scoped keys."""
        out = {"id": key[:KEY_ID_LEN]}
        if getattr(self, "_granted_scope", None) == "full":
            out["key"] = key
        return out

    def do_GET(self):
        path = _strip_query(self.path)
        params = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if path == "/healthz":
            self._ok_json(service="tuxwall-collector",
                          stats=_store().stats())
            return
        if path == "/health":
            # Monitoring (the router's collector alert): loopback only -
            # nginx does not proxy it. Aggregates only, no key material.
            data = _health()
            self._json(200 if data["status"] != "error" else 503, data)
            return
        if path == "/api/public/bans":
            self._public_bans(params)
            return
        if path == "/api/public/whitelist":
            # Effective protected-infrastructure list (built-in floor +
            # admin-managed). Consumers skip these ranges client-side, so
            # adding protection never requires a client release.
            self._json(200, {
                "ok": True,
                "generated": datetime.now(timezone.utc).isoformat(),
                "ranges": [str(n) for n, _ in _effective_whitelist()],
            }, cache=PUBLIC_CACHE_SECONDS)
            return
        if path == "/api/public/stats/extended":
            body = PUBLIC_CACHE.body(("stats-extended",), lambda: json.dumps(dict(
                _store().extended_stats(), ok=True,
                generated=datetime.now(timezone.utc).isoformat())).encode("utf-8"),
                ttl=EXTENDED_STATS_SECONDS)
            self._send_body(200, body, "application/json; charset=utf-8",
                            EXTENDED_STATS_SECONDS, cors=True)
            return
        if path == "/api/public/bans/search":
            self._public_bans_search(params)
            return
        if path == "/api/public/stats":
            body = PUBLIC_CACHE.body(("stats",), lambda: json.dumps(dict(
                _store().public_stats(), ok=True,
                generated=datetime.now(timezone.utc).isoformat())).encode("utf-8"))
            self._send_body(200, body, "application/json; charset=utf-8",
                            PUBLIC_CACHE_SECONDS, cors=True)
            return
        if path.startswith("/api/public/bans/"):
            # Per-IP lookup used by dashboard browsers and third-party tools.
            try:
                addr = _plain_ip(ipaddress.ip_address(path[len("/api/public/bans/"):]))
            except ValueError:
                self._json(400, {"ok": False, "error": "Invalid IP"})
                return
            data = _store().get_ip_report(str(addr))
            if data is None:
                # not published (never reported, or only by pending/revoked
                # keys or manual/engine judgment): nothing about it is shown
                self._json(200, {"ok": True, "ip": str(addr), "reported": False,
                                 "listed": False}, cache=PUBLIC_CACHE_SECONDS)
                return
            self._json(200, {"ok": True, "ip": str(addr), "reported": True,
                             "report": _public_ip_report(data)},
                       cache=PUBLIC_CACHE_SECONDS)
            return
        if path == "/lists/community-bans.txt":
            # default medium (2026-12-08): the published list is medium+ by
            # construction; "all" and "low" still answer the same rows
            sev = (params.get("severity") or ["medium"])[0] or "medium"
            rank = _severity_param(sev)
            generated, bans, truncated = PUBLIC_CACHE.view_full(min_rank=rank)
            body = PUBLIC_CACHE.body(
                ("list", rank, generated),
                lambda: ("\n".join(b["ip"] for b in bans)
                         + ("\n" if bans else "")).encode("utf-8"))
            # truncation is a header, not a comment line: IP-list parsers
            # of other firewalls may not accept comments
            self._send_body(200, body, "text/plain; charset=utf-8", PUBLIC_CACHE_SECONDS,
                            extra=_list_headers(truncated, len(bans)))
            return
        if path == "/register":
            # Legacy GET /register?key=<key> status lookup (old dashboards).
            # Kept for compatibility; the query string is never logged
            # (collector or nginx). New clients POST {key, action: status}.
            key = ((params.get("key") or [""])[0] or "").strip()
            self._register_status(key)
            return
        if path == "/api/admin/keys":
            if not self._admin_authorized("keys"):
                self._json(401, {"ok": False, "error": "Admin key required"})
                return
            status = (params.get("status") or [""])[0]
            if status and status not in KEY_STATUSES:
                self._json(400, {"ok": False, "error": "status must be one of %s"
                                 % ", ".join(KEY_STATUSES)})
                return
            keys = []
            for k in _store().list_keys(status or None):
                k.update(self._key_view(k.pop("key")))
                keys.append(k)
            self._json(200, {"ok": True, "keys": keys,
                             "new_keys_24h": _store().new_keys_24h(),
                             "new_keys_cap": NEW_KEYS_PER_DAY})
            return
        if path == "/api/admin/analytics":
            if not self._admin_authorized("bans"):
                self._json(401, {"ok": False, "error": "Admin key required"})
                return
            self._json(200, dict(_store().site_analytics(), ok=True))
            return
        if path == "/api/admin/bans":
            if not self._admin_authorized("bans"):
                self._json(401, {"ok": False, "error": "Admin key required"})
                return
            # admin view: every IP with deception evidence from any key
            # (pending keys' reports at low), for review and removal
            bans = _store().top_bans(min_severity=0, limit=INTERNAL_BANS_MAX,
                                     public=False)
            self._json(200, {
                "ok": True,
                "generated": datetime.now(timezone.utc).isoformat(),
                "total": len(bans),
                "bans": bans,
            })
            return
        if path == "/api/admin/whitelist":
            if not self._admin_authorized("bans"):
                self._json(401, {"ok": False, "error": "Admin key required"})
                return
            self._json(200, {
                "ok": True,
                "floor": [str(n) for n in PROTECTED_NETS],
                "managed": _store().list_whitelist(),
            })
            return
        if path == "/api/admin/whitelist/hits":
            if not self._admin_authorized():
                self._json(401, {"ok": False, "error": "Admin key required"})
                return
            self._json(200, dict(_store().whitelist_hits(), ok=True))
            return
        if path.startswith("/api/admin/bans/"):
            if not self._admin_authorized("bans"):
                self._json(401, {"ok": False, "error": "Admin key required"})
                return
            self._json(405, {
                "ok": False,
                "error": "Admin ban lookups use DELETE",
                "usage": "curl -X DELETE -H \"X-Admin-Key: <key>\""
                         " http://127.0.0.1:8009/api/admin/bans/<ip>",
            })
            return
        if path == "/report":
            # /report only accepts POST — return a hint instead of a bare 404
            # so a browser/GET curl doesn't look like a broken endpoint.
            self._json(405, {
                "ok": False,
                "error": "/report accepts POST only",
                "usage": "POST JSON: {\"key\":\"<install key>\", \"ip\":\"1.2.3.4\","
                         "\"hits\":12, \"reason\":\"ssh bruteforce\", \"source\":\"crowdsec\"}",
            })
            return
        self._json(404, {"ok": False, "error": "Not found"})

    # --- public list endpoints ----------------------------------------------
    def _public_bans(self, params):
        sev = (params.get("severity") or ["medium"])[0] or "medium"
        rank = _severity_param(sev)
        if sev not in SEVERITY_ORDER:
            sev = "all"
        # Optional exact-tier filter (matches the page's filter badges)
        # and newest-first ordering, used by the PHP /bans page to mirror
        # render_bans_page's row ordering. Both default to the historic
        # behaviour, so existing callers are unaffected.
        tier = (params.get("tier") or [""])[0]
        if tier not in SEVERITY_ORDER:
            tier = None
        order = "recent" if (params.get("order") or ["hits"])[0] == "recent" else "hits"
        # Public (proxied) callers page through the list: at most
        # PUBLIC_BANS_MAX rows per request, next_offset until null. Direct
        # loopback callers (the PHP /bans page) may take everything at once.
        cap = PUBLIC_BANS_MAX if self._proxied() else INTERNAL_BANS_MAX
        try:
            limit = max(1, min(cap, int((params.get("limit") or ["500"])[0])))
        except (TypeError, ValueError):
            limit = 500
        try:
            offset = max(0, min(INTERNAL_BANS_MAX, int((params.get("offset") or ["0"])[0])))
        except (TypeError, ValueError):
            offset = 0
        generated, bans, truncated = PUBLIC_CACHE.view_full(min_rank=rank, tier=tier, order=order)

        def build():
            page = bans[offset:offset + limit]
            nxt = offset + len(page)
            return json.dumps({
                "ok": True,
                "generated": generated,
                "severity_filter": sev,
                "total": len(page),
                "total_available": len(bans),
                "offset": offset,
                "limit": limit,
                "next_offset": nxt if nxt < len(bans) else None,
                # the view reached INTERNAL_BANS_MAX and was cut
                "truncated": truncated,
                "list_cap": INTERNAL_BANS_MAX,
                "protected": [str(n) for n, _ in _effective_whitelist()],
                "bans": page,
            }).encode("utf-8")

        body = PUBLIC_CACHE.body(("bans", rank, tier, order, limit, offset, generated), build)
        self._send_body(200, body, "application/json; charset=utf-8",
                        PUBLIC_CACHE_SECONDS, cors=True,
                        extra=_list_headers(truncated, len(bans)))

    def _public_bans_search(self, params):
        """Paged, searchable view of the published list for the /bans page
        (bans.php fetches one page instead of the whole list): newest first,
        `q` matched as a case-insensitive substring of IP, city, country,
        ISO code, ISP, ASN ("as13335" too) and severity - the page's own
        search semantics - and `tier` an exact severity. Same publication
        rule as the lists. -> total (query matches, all tiers), dist
        (matches per tier), total_tier (after the tier filter) and one page."""
        q = re.sub(r"[\x00-\x1f\x7f]", "", (params.get("q") or [""])[0] or "").strip()[:80].lower()
        tier = (params.get("tier") or [""])[0]
        if tier not in SEVERITY_ORDER:
            tier = ""
        try:
            limit = max(1, min(SEARCH_PAGE_MAX, int((params.get("limit") or ["50"])[0])))
        except (TypeError, ValueError):
            limit = 50
        try:
            offset = max(0, min(INTERNAL_BANS_MAX, int((params.get("offset") or ["0"])[0])))
        except (TypeError, ValueError):
            offset = 0
        generated, bans, truncated = PUBLIC_CACHE.view_full(order="recent")

        def build():
            rows = bans
            if q:
                rows = [b for b in rows if q in _search_text(b)]
            dist = {k: 0 for k in SEVERITY_ORDER}
            for b in rows:
                dist[b["severity"] if b["severity"] in dist else SEVERITY_LOW] += 1
            matched = len(rows)
            if tier:
                rows = [b for b in rows if b["severity"] == tier]
            return json.dumps({
                "ok": True, "generated": generated, "q": q, "tier": tier or "all",
                "total": matched, "dist": dist, "total_tier": len(rows),
                "offset": offset, "limit": limit, "truncated": truncated,
                "bans": rows[offset:offset + limit],
            }).encode("utf-8")

        body = PUBLIC_CACHE.body(("search", q, tier, offset, limit, generated), build)
        self._send_body(200, body, "application/json; charset=utf-8",
                        PUBLIC_CACHE_SECONDS, cors=True)

    # --- key registration -----------------------------------------------------
    def _register_status(self, key):
        """Key status lookup: only that key's own state, never registers."""
        if len(key) < 16:
            self._json(400, {"ok": False, "error": "Missing or invalid key"})
            return
        if not STATUS_IP_RATE.allow(self._rate_client(), time.time()):
            self._json(429, {"ok": False, "error": "Too many requests"})
            return
        row = _store().key_status(hashlib.sha256(key.encode("utf-8")).hexdigest())
        if row is None:
            self._json(200, {"ok": True, "found": False})
            return
        self._json(200, dict(_key_public_state(row), ok=True, found=True))

    def do_POST(self):
        path = _strip_query(self.path)
        if path == "/api/public/site-event":
            if not ANALYTICS_IP_RATE.allow(self._rate_client(), time.time()):
                self._json(429, {"ok": False, "error": "Too many requests"})
                return
            body = self._read_json_body()
            if body is None:
                return
            kind = str(body.get("kind") or "").strip()
            if kind not in ("pageview", "download_iso", "download_vm"):
                self._json(400, {"ok": False, "error": "Unsupported site event"})
                return
            _store().record_site_event(
                kind, self._rate_client(), self.headers.get("User-Agent", "")[:200])
            self._json(202, {"ok": True, "accepted": True})
            return
        if path == "/register":
            self._post_register()
            return
        if path.startswith("/api/admin/keys/"):
            self._post_admin_key(path[len("/api/admin/keys/"):])
            return
        if path == "/api/admin/whitelist":
            if not self._admin_authorized("bans"):
                self._json(401, {"ok": False, "error": "Admin key required"})
                return
            body = self._read_json_body()
            if body is None:
                return
            range_raw = str(body.get("range") or "").strip()
            try:
                net = ipaddress.ip_network(range_raw, strict=False)
            except ValueError:
                self._json(400, {"ok": False,
                                 "error": "Invalid range (use CIDR, e.g. 160.79.104.0/24)"})
                return
            if any(net.overlaps(floor) for floor in PROTECTED_NETS):
                self._json(400, {"ok": False,
                                 "error": "Range overlaps the built-in floor (already protected)"})
                return
            min_prefix = SCOPED_WHITELIST_MIN_PREFIX[net.version]
            if self._granted_scope != "full" and net.prefixlen < min_prefix:
                self._json(400, {"ok": False, "error":
                                 "Range too broad for this key (at most /%d here);"
                                 " use the full admin key on the collector host"
                                 % min_prefix})
                return
            note = str(body.get("note") or "")[:200]
            wid = _store().add_whitelist(str(net), note, time.time())
            if wid is None:
                self._json(200, {"ok": True, "already": True})
                return
            scrubbed = _store().scrub_range(net)
            PUBLIC_CACHE.clear()
            self._admin_log("admin whitelist add: %s (%s) scrubbed=%s %s"
                            % (net, note[:60], scrubbed, self._admin_actor()))
            self._json(200, {"ok": True, "id": wid, "range": str(net),
                             "scrubbed": scrubbed})
            return
        if path != "/report":
            self._json(404, {"ok": False, "error": "Not found"})
            return
        self._post_report()

    def _post_register(self):
        """Register an install key (pending until an admin approves it), or
        look one up with {"key": ..., "action": "status"}. Per-client-IP
        rate limits (IPv6 per /64) and a global daily cap on new keys keep
        key farming boring."""
        body = self._read_json_body()
        if body is None:
            return
        key = str(body.get("key") or "").strip()
        if str(body.get("action") or "") == "status":
            self._register_status(key)
            return
        if len(key) < 16:
            self._json(400, {"ok": False, "error": "Missing or invalid key"})
            return
        if not _reporter_version_ok(self.headers.get("X-Tuxwall-Version")):
            self._json(426, {"ok": False, "error":
                "Tuxwall %s+ required for community reporting - upgrade to continue sharing" % MIN_REPORTER_VERSION})
            return
        if not REGISTER_IP_RATE.allow(self._rate_client(), time.time()):
            self._json(429, {"ok": False, "error": "Too many requests"})
            return
        # Keys are stored as SHA-256 hashes - same identity transform
        # the /report ingest uses, and no raw key ever lands in the DB.
        key_id = hashlib.sha256(key.encode("utf-8")).hexdigest()
        row = _store().key_status(key_id)
        if row is not None and row["status"] == KEY_REVOKED:
            self._json(403, {"ok": False, "error": "Key revoked"})
            return
        if row is None:
            if _store().register_key(key_id, time.time()) == "cap":
                self._json(429, {"ok": False, "error":
                                 "New key registrations are paused for today - retry later"})
                return
            row = _store().key_status(key_id)
        self._json(200, dict(_key_public_state(row), ok=True))

    def _post_admin_key(self, rest):
        """POST /api/admin/keys/<id>/approve
           POST /api/admin/keys/<id>/revoke   {"transfer_to": "<id>"}?
        <id> = key hash or a unique 8+ hex prefix of it."""
        if not self._admin_authorized("keys"):
            self._json(401, {"ok": False, "error": "Admin key required"})
            return
        ident, _, action = rest.partition("/")
        if action not in ("approve", "revoke"):
            self._json(404, {"ok": False, "error": "Use /approve or /revoke"})
            return
        body = {}
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            length = 0
        if length:
            body = self._read_json_body()
            if body is None:
                return
        key, err = _store().resolve_key(ident)
        if key is None:
            self._json(404 if err == "not found" else 400,
                       {"ok": False, "error": "Key %s" % err})
            return
        now = time.time()
        if action == "approve":
            row = _store().key_status(key)
            if row["status"] == KEY_REVOKED:
                self._json(409, {"ok": False, "error": "Key is revoked (revocation is final)"})
                return
            row = _store().approve_key(key, now)
            PUBLIC_CACHE.clear()
            self._admin_log("admin approve_key: %s... %s" % (key[:8], self._admin_actor()))
            self._json(200, dict(self._key_view(key), ok=True, status=row["status"],
                                 approved_at=row["approved_at"]))
            return
        moved = None
        target_raw = str(body.get("transfer_to") or "").strip()
        if target_raw:
            target, terr = _store().resolve_key(target_raw)
            if target is None:
                self._json(404 if terr == "not found" else 400,
                           {"ok": False, "error": "transfer_to key %s" % terr})
                return
            if target == key:
                self._json(400, {"ok": False, "error": "transfer_to is the same key"})
                return
            if _store().key_status(target)["status"] != KEY_APPROVED:
                self._json(409, {"ok": False, "error":
                                 "transfer_to key must be approved first"})
                return
        found = _store().revoke_key(key, now)
        if target_raw:
            moved = _store().transfer_evidence(key, target)
        PUBLIC_CACHE.clear()
        self._admin_log("admin revoke_key: %s...%s %s" % (
            key[:8], (" evidence -> %s... %s" % (target[:8], moved)) if target_raw else "",
            self._admin_actor()))
        self._json(200, dict(self._key_view(key), ok=True, revoked=True,
                             already_revoked=not found, transferred=moved,
                             transfer_to=target[:KEY_ID_LEN] if target_raw else None))

    def _post_report(self):
        client = self._rate_client()
        now = time.time()
        if not REPORT_IP_RATE.allow(client, now):
            self._json(429, {"ok": False, "error": "Rate limit exceeded"})
            return
        body = self._read_json_body()
        if body is None:
            return

        key = str(body.get("key") or "").strip()
        if len(key) < 16:
            self._json(400, {"ok": False, "error": "Missing or invalid report key"})
            return
        if not _reporter_version_ok(self.headers.get("X-Tuxwall-Version")):
            self._json(426, {"ok": False, "error":
                "Tuxwall %s+ required for community reporting - upgrade to continue sharing" % MIN_REPORTER_VERSION})
            return

        ip_raw = str(body.get("ip") or "").strip()
        try:
            addr = _plain_ip(ipaddress.ip_address(ip_raw))
        except ValueError:
            self._json(400, {"ok": False, "error": "Invalid IP"})
            return
        if not addr.is_global or addr.is_multicast:
            # is_global is True for most multicast (224/4, ff0e::/16, even
            # ff02::1): never a real attack source
            self._json(400, {"ok": False, "error": "Refusing private/reserved/multicast IP"})
            return
        matched = _protected_match(addr)
        if matched:
            try:
                _store().record_whitelist_hit(
                    hashlib.sha256(key.encode("utf-8")).hexdigest(),
                    str(addr), matched, time.time())
            except Exception:
                pass
            self._json(400, {"ok": False, "error":
                "Refusing protected infrastructure IP (Cloudflare edge, public DNS/NTP, model API): publishing it would let one reporter cut the community off from shared infrastructure"})
            return
        ip = str(addr)

        try:
            hits = int(body.get("hits") or 1)
        except (TypeError, ValueError):
            hits = 1
        hits = max(0, min(MAX_HITS, hits))

        reason = str(body.get("reason") or "")[:REASON_MAX]
        source = str(body.get("source") or "")[:SOURCE_MAX]
        raw_cat = str(body.get("category") or "").strip().lower()
        category = raw_cat if raw_cat in CATEGORIES else category_for(reason, source)

        # Optional Suricata evidence from the reporter's IDS: top signatures
        # observed from this IP. Bounded — anything malformed is dropped.
        suricata = []
        raw_sur = body.get("suricata")
        if isinstance(raw_sur, list):
            for item in raw_sur[:5]:
                if not isinstance(item, dict):
                    continue
                sig = str(item.get("sig") or "").strip()[:120]
                if not sig:
                    continue
                try:
                    cnt = max(1, min(MAX_HITS, int(item.get("count") or 1)))
                except (TypeError, ValueError):
                    cnt = 1
                try:
                    sid = int(item.get("sid") or 0)
                except (TypeError, ValueError):
                    sid = 0
                suricata.append({"sig": sig, "count": cnt, "sid": sid})

        reporter = hashlib.sha256(key.encode("utf-8")).hexdigest()
        if not RATE.allow(reporter, now):
            self._json(429, {"ok": False, "error": "Rate limit exceeded"})
            return

        result = _store().ingest(reporter, ip, hits, reason, source, category,
                                 now, suricata)

        global _ingest_count
        _ingest_count += 1
        if _ingest_count % PRUNE_EVERY == 0:
            _store().prune(now)

        if result == "error":
            self._json(500, {"ok": False, "error": "Storage failure"})
            return
        if result == "revoked":
            self._json(403, {"ok": False, "error": "Reporter key revoked"})
            return
        if result == "cap":
            self._json(429, {"ok": False, "error":
                             "New key registrations are paused for today - retry later"})
            return
        self._ok_json(accepted=(result == "ok"), duplicate=(result == "duplicate"))

    def do_DELETE(self):
        path = _strip_query(self.path)
        if path.startswith("/api/admin/whitelist/"):
            if not self._admin_authorized("bans"):
                self._json(401, {"ok": False, "error": "Admin key required"})
                return
            try:
                wid = int(path[len("/api/admin/whitelist/"):])
            except ValueError:
                self._json(400, {"ok": False, "error": "Invalid whitelist entry id"})
                return
            if _store().remove_whitelist(wid):
                PUBLIC_CACHE.clear()
                self._admin_log("admin whitelist remove: id %d %s" % (wid, self._admin_actor()))
                self._json(200, {"ok": True, "removed": wid})
            else:
                self._json(404, {"ok": False, "error": "No such whitelist entry"})
            return
        if path.startswith("/api/admin/keys/"):
            # Legacy revoke (DELETE /api/admin/keys/<id>): same as POST
            # /api/admin/keys/<id>/revoke without an evidence transfer.
            if not self._admin_authorized("keys"):
                self._json(401, {"ok": False, "error": "Admin key required"})
                return
            key, err = _store().resolve_key(path[len("/api/admin/keys/"):])
            if key is None:
                self._json(404 if err == "not found" else 400,
                           {"ok": False, "error": "Key %s" % err})
                return
            if _store().revoke_key(key):
                PUBLIC_CACHE.clear()
                self._admin_log("admin revoke_key: %s... %s" % (key[:8], self._admin_actor()))
                self._json(200, {"ok": True, "revoked": self._key_view(key).get("key")
                                 or key[:KEY_ID_LEN]})
            else:
                self._json(404, {"ok": False, "error": "Key not found or already revoked"})
            return
        if not path.startswith("/api/admin/bans/"):
            self._json(404, {"ok": False, "error": "Not found"})
            return
        if not self._admin_authorized("bans"):
            self._json(401, {"ok": False, "error": "Admin key required"})
            return
        try:
            addr = _plain_ip(ipaddress.ip_address(path[len("/api/admin/bans/"):]))
        except ValueError:
            self._json(400, {"ok": False, "error": "Invalid IP"})
            return
        ip = str(addr)
        counts = _store().remove_ip(ip)
        if counts.get("reports", 0) == 0:
            self._json(404, {"ok": False, "error": "IP not found", "ip": ip})
            return
        PUBLIC_CACHE.clear()
        self._admin_log(
            "admin delete: removed %s (reports=%d report_reports=%d"
            " report_events=%d) %s" % (ip, counts.get("reports", 0),
                                       counts.get("report_reports", 0),
                                       counts.get("report_events", 0),
                                       self._admin_actor()))
        self._json(200, {"ok": True, "ip": ip, "removed": counts})


_QUERY_RE = re.compile(r"\?[^\s'\"]*")


HEALTH_STALE_SECONDS = 6 * 3600   # no accepted report for this long = stale


def _health(now=None):
    """/health: status ok | degraded (ingestion stale, list cut) | error
    (database unusable)."""
    now = now or time.time()
    out = {"service": "tuxwall-collector", "status": "ok", "db_ok": False,
           "last_ingest_age_s": None, "stale_after_s": HEALTH_STALE_SECONDS,
           "list_size": None, "list_cap": INTERNAL_BANS_MAX, "truncated": None}
    try:
        db = _store().db_health(now)
        out["db_ok"] = db["ok"]
        if db["last_ingest"]:
            out["last_ingest_age_s"] = int(max(0, now - db["last_ingest"]))
    except Exception:
        out["db_ok"] = False
    if not out["db_ok"]:
        out["status"] = "error"
        return out
    try:
        _gen, bans, truncated = PUBLIC_CACHE.view_full(min_rank=1)
        out["list_size"], out["truncated"] = len(bans), truncated
    except Exception:
        out["status"] = "error"
        return out
    age = out["last_ingest_age_s"]
    if age is None or age > HEALTH_STALE_SECONDS or out["truncated"]:
        out["status"] = "degraded"
    return out


SEARCH_PAGE_MAX = 200          # rows per /api/public/bans/search page
EXTENDED_STATS_SECONDS = 300   # /api/public/stats/extended cache


def _search_text(b):
    """Lower-case search haystack of one published row (the /bans page's
    row_search_text: ip, city, country, iso, isp, asn, "as<asn>", severity)."""
    asn = str(b.get("asn") or "")
    return " ".join(x for x in (b.get("ip"), b.get("city"), b.get("country"), b.get("iso"),
                                b.get("isp"), asn, ("as" + asn) if asn else "",
                                b.get("severity")) if x).lower()


_TRAP_SERVICES = {"ssh": "SSH", "vnc": "VNC", "mssql": "MSSQL", "redis": "Redis", "telnet": "Telnet",
                  "rdp": "RDP", "adb": "ADB", "http": "HTTP", "https": "HTTPS", "ftp": "FTP",
                  "smb": "SMB", "mysql": "MySQL", "postgresql": "PostgreSQL", "sip": "SIP",
                  "smtp": "SMTP", "snmp": "SNMP", "elasticsearch": "Elasticsearch",
                  "memcached": "memcached", "mongodb": "MongoDB", "imap": "IMAP", "pop3": "POP3"}
_TRAP_RE = (
    (re.compile(r"^canary: (\w+)"), "Canary"),
    (re.compile(r"^deception service: (\w+)"), "Canary"),
    (re.compile(r"^honeypot: (\w+) probe"), "Honeypot"),
)


def trap_label(reason, source=""):
    """Trap type of a catch from its (approved) report reason: "Canary ·
    SSH", "Honeypot · Telnet", "Honeypot · port probe" or "Other"."""
    r = (reason or "").strip()
    for rx, kind in _TRAP_RE:
        m = rx.match(r)
        if m:
            svc = _TRAP_SERVICES.get(m.group(1).lower())
            if svc:
                return "%s · %s" % (kind, svc)
            return "%s · other service" % kind
    if r.startswith("trapped by honeypot") or (source or "") == "honeypot":
        return "Honeypot · port probe"
    if (source or "") == "canary":
        return "Canary · other service"
    return "Other"


def _list_headers(truncated, rows):
    """Published-list headers: row count, and the truncation flag when the
    view reached INTERNAL_BANS_MAX."""
    out = {"X-Tuxwall-List-Rows": str(rows)}
    if truncated:
        out["X-Tuxwall-List-Truncated"] = "1"
    return out


def _strip_query(path):
    return (path or "").split("?", 1)[0]


def _severity_param(sev):
    """Minimum-severity rank for a ?severity= value (unknown -> 0 = all)."""
    try:
        return max(0, severity_rank(sev)) if sev and sev != "all" else 0
    except ValueError:
        return 0


def _public_ip_report(d):
    """Public JSON of one published IP (get_ip_report): everything the
    tuxwall.org /ip/<addr> page shows. Labels and per-event severities are
    computed here so the site never re-implements the rules. Events carry
    no reporter identity (approved-key events only, as in get_ip_report)."""
    d = dict(d)
    events = d.pop("events", None) or []
    d["categories"] = {
        c: dict(v, label=CATEGORY_LABELS.get(c, c.title()))
        for c, v in (d.get("categories") or {}).items()}
    d["last_category_label"] = CATEGORY_LABELS.get(
        category_for(d.get("last_reason"), d.get("last_source")), "Other")
    d["history"] = [{
        "ts": e["ts"],
        "approved": bool(e.get("approved")),
        "category": e["category"],
        "category_label": CATEGORY_LABELS.get(e["category"], e["category"].title()),
        "hits": e["hits"],
        "severity": severity_for(e["hits"], 1, trusted=1 if e.get("approved") else 0),
    } for e in events]
    return d


def _key_public_state(row):
    """What a key owner may learn about their own key (/register)."""
    approved = row["status"] == KEY_APPROVED
    return {
        "status": row["status"],
        "approved": approved,
        "created": row["created"],
        "approved_at": row.get("approved_at") or None,
        # legacy field read by older dashboards ("fully trusted after"):
        # the approval time for approved keys, null while pending
        "trusted_after": (row.get("approved_at") or row["created"]) if approved else None,
    }


def _store():
    return STORE


def _log():
    return LOG


def backup_db(dest_dir, keep=7, src=None, now=None):
    """Consistent online copy of the live DB (SQLite backup API: safe while
    the service writes) into dest_dir as reports-<UTC stamp>.db (0600,
    self-contained: rollback journal, integrity-checked), keeping the
    newest `keep`. Run by tuxwall-collector-backup.timer as the service
    user. -> path of the new copy."""
    src = src or DB_PATH
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    stamp = datetime.fromtimestamp(now or time.time(), timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    final = os.path.join(dest_dir, "reports-%s.db" % stamp)
    tmp = final + ".part"
    if os.path.exists(tmp):
        os.unlink(tmp)
    old_umask = os.umask(0o077)
    try:
        s_conn = sqlite3.connect(src, timeout=60)
        d_conn = sqlite3.connect(tmp)
        try:
            s_conn.backup(d_conn)
            d_conn.execute("PRAGMA journal_mode=DELETE")
            # no analytics salt in copies: kept for days, a copy would let
            # that day's visitor hashes be recomputed from an IP. A restored
            # copy just starts a fresh salt.
            d_conn.execute("PRAGMA secure_delete=ON")
            try:
                d_conn.execute("DELETE FROM analytics_meta WHERE k GLOB 'visitor_salt*'")
                d_conn.commit()
            except sqlite3.OperationalError:
                pass  # pre-analytics database
            res = d_conn.execute("PRAGMA integrity_check").fetchone()
        finally:
            d_conn.close()
            s_conn.close()
    finally:
        os.umask(old_umask)
    if not res or res[0] != "ok":
        os.unlink(tmp)
        raise RuntimeError("backup integrity check failed: %r" % (res,))
    os.chmod(tmp, 0o600)
    os.replace(tmp, final)
    copies = sorted(n for n in os.listdir(dest_dir)
                    if re.fullmatch(r"reports-\d{8}T\d{6}Z\.db", n))
    for name in copies[:-keep] if keep > 0 else []:
        os.unlink(os.path.join(dest_dir, name))
    return final


def main():
    global STORE, LOG, _ingest_count
    import sys
    if len(sys.argv) >= 3 and sys.argv[1] == "--backup":
        keep = int(sys.argv[sys.argv.index("--keep") + 1]) if "--keep" in sys.argv else 7
        path = backup_db(sys.argv[2], keep=keep)
        print("backup written: %s (%d bytes); keeping the newest %d"
              % (path, os.path.getsize(path), keep), flush=True)
        return
    STORE = Store(DB_PATH)
    LOG = queue.Queue(maxsize=500)
    _ingest_count = 0
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    server.socket.settimeout(5.0)
    print("tuxwall-collector listening on {}:{} db={}".format(
        LISTEN_HOST, LISTEN_PORT, DB_PATH), flush=True)
    for note in getattr(STORE, "migration_notes", []):
        print("migration: " + note, flush=True)
    if not os.access(ADMIN_KEY_PATH, os.R_OK):
        print("admin key not readable - admin endpoints disabled", flush=True)

    def logger():
        while True:
            item = LOG.get()
            if item is None:
                break
            print(item, flush=True)

    threading.Thread(target=logger, daemon=True).start()

    def sweep():
        # every 5 min: drop the previous day's analytics salt soon after
        # midnight UTC even when nobody visits; every 6 h: retention prune
        last_prune = time.time()
        while True:
            time.sleep(300)
            try:
                STORE.expire_analytics_salts()
            except Exception as exc:
                print("salt expiry failed: %r" % (exc,), flush=True)
            if time.time() - last_prune < 6 * 3600:
                continue
            last_prune = time.time()
            try:
                STORE.prune(time.time())
            except Exception as exc:
                print("prune failed: %r" % (exc,), flush=True)

    threading.Thread(target=sweep, daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()