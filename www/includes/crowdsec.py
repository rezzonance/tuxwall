"""CrowdSec: the panel and the cached decision list (_SwrCache), manual
bans/unbans, the custom banlist and its sync, the nftables bouncer
enforcement pass and the allowlists (Ban Management). Moved out of
api_server.py unchanged (3.6.0 split): api_server.py serves the routes and
starts the custom banlist sync and the bouncer pass from main().

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__). _SwrCache lives here now (api_server's integration caches use
_crowd._SwrCache); _parse_iso stays in api_server.py (used all over it).
"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime
from datetime import timezone

_host = None


def bind(host):
    global _host
    _host = host


CROWDSEC_BIN = shutil.which("cscli") or "/usr/bin/cscli"
CROWDSEC_TIMEOUT = 15


def _cscli(args, default=None):
    """Run cscli and return parsed JSON output, or `default` on any failure."""
    try:
        proc = subprocess.run(
            [CROWDSEC_BIN] + args,
            capture_output=True, text=True, timeout=CROWDSEC_TIMEOUT,
        )
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or "cscli failed").strip())
        out = proc.stdout.strip()
        if not out:
            return default
        parsed = json.loads(out)
        return parsed if isinstance(parsed, list) else default
    except Exception:
        return default


_GO_DURATION_RE = re.compile(r"(-?\d+(?:\.\d+)?)(h|ms|m|s)")


def _go_duration_seconds(text):
    """'8759h54m34.5s' (cscli decision duration) -> seconds, or None."""
    parts = _GO_DURATION_RE.findall(str(text or ""))
    if not parts:
        return None
    mult = {"h": 3600.0, "m": 60.0, "s": 1.0, "ms": 0.001}
    return sum(float(v) * mult[u] for v, u in parts)




class _SwrCache:
    """Stale-while-revalidate cache for one slow-to-build value.

    Fresh (younger than ttl): returned. Stale: returned at once while ONE
    background thread rebuilds it. Empty (first call, or after drop()): the
    caller builds synchronously, one build at a time - concurrent callers
    wait for it instead of starting their own. Only results passing ok() are
    stored, so a failed rebuild keeps the last good value. mark_stale(): the
    source changed but the old value is still fine to show - the next read
    revalidates; a build already running stores its result as stale (and a
    background one runs again). drop(): the next read must see the change
    (an interactive ban), so the value is forgotten and a build already
    running is discarded. on_update() runs after a background refresh
    stored a new value (outside the lock) - a cold build replaces nothing,
    so nothing derived from an older value can exist."""

    def __init__(self, name, ttl, build, ok=None, on_update=None):
        self.name = name
        self.ttl = ttl
        self._build = build
        self._ok = ok or (lambda v: isinstance(v, dict) and bool(v.get("ok")))
        self._on_update = on_update
        self._lock = threading.Lock()
        self._done = threading.Condition(self._lock)   # a background refresh ended
        self._cold = threading.Lock()
        self.data = None
        self.at = 0.0          # when the stored value's build started; 0 = stale
        self.gen = 0           # bumped by drop()
        self.soft_gen = 0      # bumped by mark_stale()
        self.refreshing = False
        self._again = False
        self.error = None      # why the last background build was not stored

    def _store(self, out, t0, gen, soft_gen):
        """Under the lock: keep a build's result unless a drop() overlapped it."""
        if not self._ok(out) or self.gen != gen:
            return False
        self.data = out
        self.at = t0 if self.soft_gen == soft_gen else 0.0
        return True

    def read(self):
        """(value, stale). value is the error result if a cold build failed."""
        with self._lock:
            data = self.data
            if data is not None:
                if time.time() - self.at < self.ttl:
                    return data, False
                start = not self.refreshing
                if start:
                    self.refreshing = True
        if data is not None:
            if start:
                self._spawn()
            return data, True
        with self._cold:
            with self._lock:
                if self.data is not None:     # built while we waited
                    return self.data, time.time() - self.at >= self.ttl
                gen, soft_gen = self.gen, self.soft_gen
            t0 = time.time()
            out = self._build()
            with self._lock:
                self._store(out, t0, gen, soft_gen)
            return out, False

    def get(self):
        return self.read()[0]

    def peek(self):
        with self._lock:
            return self.data, self.at

    def kick(self):
        """Start a background refresh when the value is missing or stale;
        never builds in the caller's thread (cold included). True when this
        call started one (wait() for it); False when the value is fresh or a
        refresh was already running."""
        with self._lock:
            if self.data is not None and time.time() - self.at < self.ttl:
                return False
            if self.refreshing:
                return False
            self.refreshing = True
        self._spawn()
        return True

    def wait(self, deadline, ref=None):
        """Wait for a running background refresh until the time.time()
        deadline, then (value, stale): value None when nothing was built yet
        (self.error tells why when a build failed). Staleness is judged at
        ref (default: now), e.g. when the caller started waiting."""
        with self._lock:
            while self.refreshing:
                left = deadline - time.time()
                if left <= 0:
                    break
                self._done.wait(left)
            if self.data is None:
                return None, True
            return self.data, (time.time() if ref is None else ref) - self.at >= self.ttl

    def _spawn(self):
        try:
            threading.Thread(target=self._refresh, name=self.name, daemon=True).start()
        except RuntimeError:
            with self._lock:
                self.refreshing = False
                self._done.notify_all()

    def _refresh(self):
        try:
            while True:
                with self._lock:
                    gen, soft_gen = self.gen, self.soft_gen
                    self._again = False
                t0 = time.time()
                err = None
                try:
                    out = self._build()
                except Exception as exc:
                    print("[%s] background refresh failed: %r" % (self.name, exc), flush=True)
                    out, err = None, str(exc)
                with self._lock:
                    stored = out is not None and self._store(out, t0, gen, soft_gen)
                    if stored:
                        self.error = None
                    elif err is not None or (out is not None and not self._ok(out)):
                        res = out if isinstance(out, dict) else {}
                        self.error = str(err or res.get("error") or "build failed")[:200]
                    again = self._again and self.gen == gen
                    if not again:
                        self.refreshing = False
                        self._done.notify_all()
                if stored and self._on_update:
                    self._on_update()
                if not again:
                    return
        except BaseException:
            with self._lock:
                self.refreshing = False
                self._done.notify_all()
            raise

    def mark_stale(self, kick=False):
        with self._lock:
            self.soft_gen += 1
            self.at = 0.0
            if self.refreshing:
                self._again = True
                return
            start = kick and self.data is not None
            if start:
                self.refreshing = True
        if start:
            self._spawn()

    def drop(self):
        with self._lock:
            self.gen += 1
            self.data = None
            self.at = 0.0


# The full-list fetch is far heavier than the per-call cscli probes: with
# >10k active decisions `cscli decisions list --limit 0` needs 15-20s just
# to serialize, so a 20s cache with a 15s timeout meant every dashboard
# poll re-ran a query that could never finish - the CrowdSec panel hung
# on "Command timed out after 15 seconds" until the decision count was
# brought down. Instead: the list gets its own generous timeout, a
# refresh runs in the background when the cache ages out, and callers
# are served the last good snapshot (flagged stale) instead of an error.
_CROWDSEC_DEC_TTL = 300.0  # 2026-11-03 audit: was 60s; full-list refresh is the most expensive call
_CROWDSEC_LIST_TIMEOUT = 90  # full `decisions list --limit 0` only


_CROWDSEC_PANEL_TTL = 30.0  # 2026-11-03 audit: cache cscli-heavy panel payloads


def _invalidate_crowdsec_panel_cache(soft=False):
    for cache in (_CROWDSEC_PANEL_CACHE, _CROWDSEC_BAN_STATE_CACHE):
        if soft:
            cache.mark_stale()
        else:
            cache.drop()


def _invalidate_crowdsec_decisions_cache(soft=False):
    """After a decision change. Default (interactive ban/unban/banlist edit):
    the caches are emptied, so the dashboard's next read shows the change
    (and waits for the full list). soft=True (automatic bans: deception,
    community-auto): the last snapshot keeps being served while the next
    read refreshes it in the background - these happen several times an
    hour, and emptying the cache made the next poll of any client wait
    ~15 s for the full list."""
    _invalidate_crowdsec_panel_cache(soft)
    if soft:
        _CROWDSEC_DEC_CACHE.mark_stale()
    else:
        _CROWDSEC_DEC_CACHE.drop()


def _fetch_crowdsec_decisions_cscli():
    """Active decisions from `cscli decisions list` (the pre-3.6.0 source).

    Slow on a busy router: cscli returns every alert with its decisions
    (Dec 2026: ~21k decisions, 20 MB, ~31 s). Used as the fallback when the
    Local API stream (_DecisionStream) is unavailable, and once per process
    in the background to learn the creation time of decisions that existed
    before the stream started (the stream does not carry created_at).
    """
    try:
        proc = subprocess.run(
            # --limit 0 is essential: cscli defaults to 100 alerts, and with
            # thousands of live decisions (honeypot/canary/file bans) the
            # dashboard saw only the newest 100 - every older banlist entry
            # then wrongly showed as "not active".
            [CROWDSEC_BIN, "decisions", "list", "-o", "json", "--limit", "0"],
            capture_output=True, text=True, timeout=_CROWDSEC_LIST_TIMEOUT,
        )
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or "cscli failed").strip())
        parsed = json.loads(proc.stdout.strip() or "[]")
        decisions_alerts = parsed if isinstance(parsed, list) else []
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    now = time.time()
    decisions = []
    for item in decisions_alerts:
        if isinstance(item, dict) and isinstance(item.get("decisions"), list):
            # Decisions have no created_at/until of their own: inherit the
            # alert's creation time and derive expiry from the remaining
            # duration (cscli reports time left, e.g. "8759h54m34s").
            alert_created = item.get("created_at") or item.get("start_at") or ""
            for dec in item["decisions"]:
                if not isinstance(dec, dict):
                    continue
                dec = dict(dec)
                if not dec.get("created_at") and alert_created:
                    dec["created_at"] = alert_created
                if not dec.get("until"):
                    secs = _go_duration_seconds(dec.get("duration"))
                    if secs is not None:
                        dec["until"] = _iso_utc(now + secs)
                decisions.append(dec)
        elif isinstance(item, dict):
            decisions.append(item)
    return {"ok": True, "decisions": _normalise_decisions(decisions, now), "source": "cscli"}


def _iso_utc(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalise_decisions(decisions, now):
    """Raw decisions (cscli or Local API shape) -> the dashboard's rows,
    active only, soonest expiry first."""
    active = []
    for d in decisions:
        dtype = d.get("type") or ""
        if dtype == "unban":
            continue
        until_ts = _host._parse_iso(d.get("until"))
        if until_ts is not None and until_ts <= now:
            continue
        active.append({
            "ip": d.get("value") or "",
            "id": d.get("id"),
            "scope": d.get("scope") or "",
            "scenario": (d.get("scenario") or "").replace("crowdsecurity/", ""),
            "type": dtype,
            "origin": d.get("origin") or "",
            "created": d.get("created_at") or "",
            "until": d.get("until") or "",
            "until_ts": until_ts,
            "simulated": bool(d.get("simulated")),
            "expiring": until_ts is not None and until_ts - now <= 86400,
        })

    active.sort(key=lambda e: (e["until_ts"] or 0))
    return active


# ---- Decisions from the Local API stream (3.6.0) ---------------------------
# The dashboard reads decisions the way a firewall bouncer does: its own
# bouncer key ("tuxwall-dashboard", never the firewall bouncer's - the Local
# API remembers each bouncer's last pull, a shared key would make the
# firewall miss changes), one full pull, then deltas. Measured Dec 2026 on a
# router with ~35k decisions: full pull 0.33 s / 6 MB, delta ~1 ms, against
# ~31 s / 20 MB for `cscli decisions list`. Interactive bans therefore no
# longer leave Top Attackers / the CrowdSec page waiting for a rebuild.
#
# Rows: Central API / blocklist decisions (origins CAPI, lists) are left
# out, like `cscli decisions list` without --all. One row per address: the
# decision that lasts longest, i.e. the ban the firewall bouncer enforces
# (cscli shows the decision of the newest alert instead, so its "until" can
# be the shorter one). The stream has no created_at: it is read from
# CrowdSec's SQLite database (read-only, ~35 ms for ~40k decisions); other
# database types get "first seen" for new decisions and one background
# cscli pass per process for older ones. Simulated decisions are not sent
# to bouncers, so the stream has none.
LAPI_CREDENTIALS = "/etc/crowdsec/local_api_credentials.yaml"
CROWDSEC_CONFIG = "/etc/crowdsec/config.yaml"
LAPI_DEFAULT_URL = "http://127.0.0.1:8080"
DASH_BOUNCER_NAME = "tuxwall-dashboard"
DASH_BOUNCER_KEY_FILE = "/var/lib/tuxwall/crowdsec-dashboard-bouncer.key"
_STREAM_SCOPES = "ip,range,country,as"
_STREAM_EXCLUDED_ORIGINS = ("capi", "lists")
_STREAM_FULL_EVERY = 600.0      # full re-pull: self-heals any missed delta
_STREAM_TIMEOUT = 20
_STREAM_RETRY_AFTER = 60.0      # after a failure, use cscli for this long
_STREAM_RENEW_EVERY = 600.0     # at most one bouncer re-registration per 10 min


class _StreamAuthError(Exception):
    pass


def _lapi_url():
    """The Local API URL CrowdSec's own cscli uses (local_api_credentials.yaml)."""
    try:
        with open(LAPI_CREDENTIALS, encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"\s*url\s*:\s*['\"]?([^'\"\s#]+)", line)
                if m:
                    return m.group(1).rstrip("/")
    except OSError:
        pass
    return LAPI_DEFAULT_URL


def _crowdsec_sqlite_path():
    """CrowdSec's database file when it is SQLite (config.yaml db_config), else None."""
    dbtype, path = None, None
    try:
        with open(CROWDSEC_CONFIG, encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"\s+(type|db_path)\s*:\s*['\"]?([^'\"\s#]+)", line)
                if m and m.group(1) == "type" and dbtype is None:
                    dbtype = m.group(2)
                elif m and m.group(1) == "db_path" and path is None:
                    path = m.group(2)
    except OSError:
        return None
    return path if dbtype == "sqlite" and path and os.path.isfile(path) else None


def _sqlite_iso(text):
    """'2026-12-18 01:06:14.73+00:00' (CrowdSec's SQLite, UTC) -> '2026-12-18T01:06:14Z'."""
    m = re.match(r"(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)", str(text or ""))
    if not m:
        return ""
    tail = str(text)[m.end():]
    if re.search(r"[+-]\d\d:?\d\d$", tail) and not re.search(r"[+-]00:?00$", tail):
        ts = _host._parse_iso(str(text).replace(" ", "T", 1))
        return _iso_utc(ts) if ts is not None else ""
    return "%sT%sZ" % (m.group(1), m.group(2))


def _decision_created_times(ids=None):
    """{decision id: created ISO} from CrowdSec's SQLite database (read-only),
    all active decisions or just `ids`; None when the database can't be read."""
    import sqlite3
    path = _crowdsec_sqlite_path()
    if not path:
        return None
    try:
        db = sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=5)
        try:
            if ids is None:
                now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
                rows = db.execute("select id, created_at from decisions where until > ?", (now,)).fetchall()
            else:
                rows = []
                ids = [int(i) for i in ids]
                for k in range(0, len(ids), 500):
                    chunk = ids[k:k + 500]
                    rows += db.execute("select id, created_at from decisions where id in (%s)"
                                       % ",".join("?" * len(chunk)), chunk).fetchall()
        finally:
            db.close()
    except Exception:
        return None
    return {i: _sqlite_iso(c) for i, c in rows}


def _write_private(path, text):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


class _DecisionStream:
    def __init__(self):
        self._lock = threading.Lock()
        self.decs = {}            # decision id -> raw decision + _until (ISO)
        self.created = {}         # decision id -> created_at (ISO)
        self.primed = False
        self.last_full = 0.0
        self.failed_at = 0.0
        self.error = None
        self.renewed_at = 0.0
        self.backfill_started = False
        self._key = None

    # -- bouncer key --------------------------------------------------------
    def _read_key(self):
        try:
            with open(DASH_BOUNCER_KEY_FILE, encoding="utf-8") as fh:
                return fh.read().strip() or None
        except OSError:
            return None

    def _register(self):
        """(Re-)register the dashboard bouncer and store its key (0600)."""
        now = time.time()
        if now - self.renewed_at < _STREAM_RENEW_EVERY:
            raise _StreamAuthError("bouncer key rejected; re-registration is rate-limited")
        self.renewed_at = now
        subprocess.run([CROWDSEC_BIN, "bouncers", "delete", DASH_BOUNCER_NAME],
                       capture_output=True, text=True, timeout=CROWDSEC_TIMEOUT)
        proc = subprocess.run([CROWDSEC_BIN, "bouncers", "add", DASH_BOUNCER_NAME, "-o", "raw"],
                              capture_output=True, text=True, timeout=CROWDSEC_TIMEOUT)
        key = (proc.stdout or "").strip()
        if proc.returncode != 0 or not key or len(key.split()) != 1:
            raise RuntimeError("cscli bouncers add failed: %s" % (proc.stderr or "no key").strip()[:200])
        os.makedirs(os.path.dirname(DASH_BOUNCER_KEY_FILE), exist_ok=True)
        _write_private(DASH_BOUNCER_KEY_FILE, key + "\n")
        return key

    def _pull(self, startup):
        import urllib.error
        import urllib.parse
        import urllib.request
        if self._key is None:
            self._key = self._read_key() or self._register()
        q = urllib.parse.urlencode({"startup": "true" if startup else "false", "scopes": _STREAM_SCOPES})
        for attempt in (0, 1):
            req = urllib.request.Request(_lapi_url() + "/v1/decisions/stream?" + q,
                                         headers={"X-Api-Key": self._key, "User-Agent": "tuxwall-dashboard"})
            try:
                with urllib.request.urlopen(req, timeout=_STREAM_TIMEOUT) as resp:
                    body = json.loads(resp.read() or b"{}")
                return body if isinstance(body, dict) else {}
            except urllib.error.HTTPError as exc:
                if exc.code not in (401, 403) or attempt:
                    raise
                self._key = self._register()      # bouncer deleted / key lost
                startup = True                    # a new bouncer has no pull history
                q = urllib.parse.urlencode({"startup": "true", "scopes": _STREAM_SCOPES})
        return {}

    # -- decisions ----------------------------------------------------------
    @staticmethod
    def _keep(d):
        return isinstance(d, dict) and d.get("id") is not None and \
            str(d.get("origin") or "").lower() not in _STREAM_EXCLUDED_ORIGINS

    def _row(self, d, now):
        d = dict(d)
        secs = _go_duration_seconds(d.get("duration"))
        if secs is not None:
            d["until"] = _iso_utc(now + secs)
        return d

    def fetch(self):
        """Normalised active decisions, or {"ok": False} when the Local API
        cannot be used right now (the caller falls back to cscli)."""
        now = time.time()
        with self._lock:
            if self.failed_at and now - self.failed_at < _STREAM_RETRY_AFTER:
                return {"ok": False, "error": self.error or "Local API stream unavailable"}
            full = not self.primed or now - self.last_full >= _STREAM_FULL_EVERY
            try:
                body = self._pull(full)
            except Exception as exc:
                self.failed_at, self.error = time.time(), "Local API stream: %s" % exc
                self.primed = False
                return {"ok": False, "error": self.error}
            now = time.time()
            new = [d for d in (body.get("new") or []) if self._keep(d)]
            if full:
                self.decs = {d["id"]: self._row(d, now) for d in new}
                self.last_full = now
                got = _decision_created_times()
                if got is not None:
                    self.created = got
            else:
                for d in body.get("deleted") or []:
                    if isinstance(d, dict):
                        self.decs.pop(d.get("id"), None)
                for d in new:
                    self.decs[d["id"]] = self._row(d, now)
                missing = [d["id"] for d in new if d["id"] not in self.created]
                if missing:
                    got = _decision_created_times(missing) or {}
                    for i in missing:
                        # not in SQLite (other database type): it arrived in a delta, so ~now
                        self.created[i] = got.get(i) or _iso_utc(now)
            first = not self.primed
            self.primed, self.failed_at, self.error = True, 0.0, None
            best = {}       # one row per address: the longest-lasting decision
            for i, d in self.decs.items():
                k = (str(d.get("scope") or "").lower(), d.get("value"), d.get("type"))
                cur = best.get(k)
                if cur is None or (d.get("until") or "") > (cur.get("until") or ""):
                    best[k] = d
            rows = []
            for d in best.values():
                d = dict(d)
                d["created_at"] = self.created.get(d["id"], "")
                rows.append(d)
            if len(self.created) > 4 * max(len(self.decs), 1000):
                self.created = {i: c for i, c in self.created.items() if i in self.decs}
        if first and _crowdsec_sqlite_path() is None:
            self._start_backfill()
        return {"ok": True, "decisions": _normalise_decisions(rows, now), "source": "lapi"}

    def _start_backfill(self):
        """Creation times of the decisions that existed before the stream
        started, when CrowdSec's database is not SQLite: one cscli pass."""
        with self._lock:
            if self.backfill_started:
                return
            self.backfill_started = True

        def run():
            res = _fetch_crowdsec_decisions_cscli()
            if not res.get("ok"):
                print("[crowdsec] created-time backfill failed: %s" % res.get("error"), flush=True)
                return
            # cscli shows one decision per address (not always the stream's),
            # so match by address too
            by_id = {d["id"]: d["created"] for d in res["decisions"] if d.get("id") is not None and d.get("created")}
            by_ip = {d["ip"]: d["created"] for d in res["decisions"] if d.get("created")}
            with self._lock:
                for i, d in self.decs.items():
                    c = by_id.get(i) or by_ip.get(d.get("value"))
                    if c and i not in self.created:
                        self.created[i] = c
            # the next read shows the creation times
            _CROWDSEC_DEC_CACHE.mark_stale()
            _invalidate_crowdsec_panel_cache(soft=True)

        threading.Thread(target=run, name="crowdsec-created-backfill", daemon=True).start()


_DEC_STREAM = _DecisionStream()
_DEC_TTL_STREAM = 10.0   # a delta costs ~1 ms: decisions CrowdSec makes itself show within seconds


def _fetch_crowdsec_active_decisions():
    """Active decisions: Local API stream first, `cscli decisions list` when
    the stream is unavailable (no Local API, bouncer registration refused).
    The decision cache's TTL follows the source: short for the stream, the
    long cscli one otherwise."""
    res = _DEC_STREAM.fetch()
    if res.get("ok"):
        _CROWDSEC_DEC_CACHE.ttl = _DEC_TTL_STREAM
        return res
    _CROWDSEC_DEC_CACHE.ttl = _CROWDSEC_DEC_TTL
    out = _fetch_crowdsec_decisions_cscli()
    if out.get("ok"):
        out["stream_error"] = res.get("error")
    return out


def _crowdsec_active_decisions():
    """Active decisions, cached; stale snapshots are served, never errors.

    Fresh: returned directly. Aged out but present: a background refresh
    is started and the last good snapshot is returned flagged stale - a
    slow or failing cscli must not blank the CrowdSec panel on every poll.
    Only a cold start (no snapshot yet, e.g. first call after boot, or after
    an interactive ban) does a synchronous fetch, which may take a while on
    installs with many thousands of decisions; concurrent callers share it.
    """
    data, stale = _CROWDSEC_DEC_CACHE.read()
    if stale:
        data = dict(data)
        data["stale"] = True
    return data


def _build_crowdsec_panel():
    # 2026-11-03 audit: cached - every cscli call costs a fresh LAPI login
    # (bcrypt hash) plus SQLite scans, and the dashboard polls ~every 10s.
    core = _crowdsec_active_decisions()
    if not core.get("ok"):
        return core
    active = core["decisions"]
    out = {
        "ok": True,
        "decisions": active,
        "active_count": len(active),
        "bans_count": len([d for d in active if d.get("type") == "ban"]),
        "bouncers": _cscli(["bouncers", "list", "-o", "json"], []) or [],
        "alerts": _cscli(["alerts", "list", "-o", "json"], []) or [],
        "enforcement": crowdsec_enforcement(),
    }
    return out


def _build_crowdsec_ban_state():
    core = _crowdsec_active_decisions()
    if not core.get("ok"):
        return {"ok": False, "error": core.get("error") or "CrowdSec unavailable"}
    banned = set()
    try:
        banned.update(_read_custom_blocklist())
    except Exception:
        pass
    for d in core.get("decisions", []):
        if d.get("ip") and d.get("type") != "unban":
            banned.add(d["ip"])
    ips = sorted(banned)
    return {"ok": True, "ips": ips, "count": len(ips)}


def _crowdsec_decisions_updated():
    # panel payloads are derived from the decision snapshot
    _invalidate_crowdsec_panel_cache(soft=True)


# Each payload has its own timestamp: they once shared one, so building
# either made the other's old value look fresh for another TTL.
# (Builders are looked up at call time, so tests can stub them.)
_CROWDSEC_DEC_CACHE = _SwrCache("crowdsec-decisions", _CROWDSEC_DEC_TTL,
                                lambda: _fetch_crowdsec_active_decisions(),
                                on_update=lambda: _crowdsec_decisions_updated())
_CROWDSEC_PANEL_CACHE = _SwrCache("crowdsec-panel", _CROWDSEC_PANEL_TTL,
                                  lambda: _build_crowdsec_panel())
_CROWDSEC_BAN_STATE_CACHE = _SwrCache("crowdsec-ban-state", _CROWDSEC_PANEL_TTL,
                                      lambda: _build_crowdsec_ban_state())


def build_crowdsec():
    """GET /api/crowdsec: the full CrowdSec page payload (cached)."""
    return _CROWDSEC_PANEL_CACHE.get()


def build_crowdsec_ban_state():
    """Compact Ban/Unban state for Security ▸ Top Attackers.

    One decisions query plus the local permanent blocklist file, returned as
    a small list of IPs. This replaces fetching the full ~700 KB CrowdSec
    payload and the full blocklist just to label the action buttons.
    """
    return _CROWDSEC_BAN_STATE_CACHE.get()


CROWDSEC_SUMMARY_IPS = 25


def build_crowdsec_summary():
    """GET /api/crowdsec/summary: a few KB for integrations (Home Assistant)
    that only need counts - /api/crowdsec carries every decision (MBs on a
    busy router). Served from the same cache. "recent" holds the first
    CROWDSEC_SUMMARY_IPS addresses of /api/crowdsec's decision list, in its
    order (soonest expiry first)."""
    cs, stale = _CROWDSEC_PANEL_CACHE.read()
    if not isinstance(cs, dict) or not cs.get("ok"):
        return {"ok": False, "error": (cs or {}).get("error") or "CrowdSec unavailable"}
    cached, at = _CROWDSEC_PANEL_CACHE.peek()
    decisions = cs.get("decisions") or []
    return {
        "ok": True,
        "active_count": cs.get("active_count", len(decisions)),
        "bans_count": cs.get("bans_count"),
        "recent": [d.get("ip") for d in decisions[:CROWDSEC_SUMMARY_IPS]],
        "enforcement": cs.get("enforcement") or {},
        "updated_at": int(at if cached is cs else time.time()),
        "stale": stale,
    }


BAN_DURATION_RE = re.compile(r"^\d+[mhd]$")
BAN_DURATION_SECONDS = {"m": 60, "h": 3600, "d": 86400}


def ban_crowdsec_ip(ip, duration="24h", soft_invalidate=False, owner=None):
    """Ban a single IP locally via `cscli decisions add` (timed local ban).

    Never reported to tuxwall.org - community data is deception-only
    (canary/honeypot), and manual bans carry contributor judgment (one bad
    ban must never reach every install pulling the community list). Rejects
    non-global (private/reserved) addresses and durations beyond 90 days.
    soft_invalidate: automatic callers (community-auto) keep the decision
    cache servable, see _invalidate_crowdsec_decisions_cache().
    owner: "community-auto" for the auto-import worker; any other (manual)
    ban of an IP takes it out of community-auto's removal record, so a
    later delisting never lifts a ban the admin made himself."""
    ip = (ip or "").strip()
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"ok": False, "error": "Invalid IP: %r" % ip}
    if not addr.is_global:
        return {"ok": False, "error": "Refusing to ban non-global IP %s (private/reserved)." % ip}
    duration = (duration or "").strip()
    if not BAN_DURATION_RE.match(duration):
        return {"ok": False, "error": "Duration must be like 24h, 7d, or 90d."}
    seconds = int(duration[:-1]) * BAN_DURATION_SECONDS[duration[-1]]
    if seconds > 90 * 86400:
        return {"ok": False, "error": "Duration too long (max 90d)."}
    allowed = _allowlist_match(ip)
    if allowed:
        return {"ok": False, "allowlisted": allowed,
                "error": "%s is allowlisted in %s - remove it from that allowlist (Whitelist) "
                         "before banning it." % (ip, allowed)}
    try:
        proc = subprocess.run(
            [CROWDSEC_BIN, "decisions", "add", "--ip", ip, "--duration", duration,
             "--reason", CUSTOM_LOCAL_BAN_REASON],
            capture_output=True, text=True, timeout=CROWDSEC_TIMEOUT,
        )
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    if proc.returncode != 0:
        return {"ok": False, "error": (proc.stderr or proc.stdout or "cscli failed").strip()}
    said = (proc.stdout or "") + (proc.stderr or "")
    if "allowlist" in said.lower():
        # cscli refuses allowlisted values without --bypass-allowlist
        return {"ok": False, "allowlisted": True,
                "error": "%s is in a CrowdSec allowlist - not banned (%s)" % (ip, said.strip()[-200:])}
    _invalidate_crowdsec_decisions_cache(soft=soft_invalidate)
    if owner != "community-auto":
        _host._com._community_auto_forget(ip)
    return {
        "ok": True,
        "ip": ip,
        "duration": duration,
        "message": (proc.stdout or proc.stderr or "").strip(),
    }


def unban_crowdsec_ip(ip):
    """Remove any CrowdSec decisions for an IP (undo an accidental ban)."""
    ip = (ip or "").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"ok": False, "error": "Invalid IP: %r" % ip}
    try:
        proc = subprocess.run(
            [CROWDSEC_BIN, "decisions", "delete", "-i", ip],
            capture_output=True, text=True, timeout=CROWDSEC_TIMEOUT,
        )
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    if proc.returncode != 0:
        return {"ok": False, "error": (proc.stderr or proc.stdout or "cscli failed").strip()}
    _invalidate_crowdsec_decisions_cache()
    # a deception catch of this IP is no longer "handled": its next hit counts
    _host._dec._deception_forget(ip)
    _host._com._community_auto_forget(ip)
    return {
        "ok": True,
        "ip": ip,
        "message": (proc.stdout or proc.stderr or "").strip(),
    }


# --- Custom blocklist ----------------------------------------------------
# A plain-text list of IPs/CIDRs that the dashboard keeps permanently banned
# through CrowdSec. Each entry is tagged with a stable `--reason` so the UI
# can tell these decisions apart from scenario-generated ones. The file lives
# in /etc/tuxwall (ReadWritePaths in the unit) so the UI can edit it without
# a reload; sync_custom_blocklist() keeps the decisions in step with it.
CUSTOM_BLOCKLIST_FILE = "/etc/tuxwall/custom-blocklist.txt"
CUSTOM_BLOCKLIST_REASON = "custom/custom-blocklist"
CUSTOM_BLOCKLIST_DURATION = "8760h"  # 1 year
# Timed local bans (Top Attackers popup / community rows). Same tag scheme
# so the UI can tell them from scenario decisions; live only in the
# CrowdSec decision DB (no file entry, nothing reported to tuxwall.org).
CUSTOM_LOCAL_BAN_REASON = "custom/local-ban"


def _parse_blocklist_entry(value):
    """Validate/normalize a user-supplied blocklist entry (IP or CIDR).

    Returns (parsed, error) where parsed is a dict with 'type' ('ip'|'range')
    and 'value', or (None, message) on error."""
    value = (value or "").strip()
    if not value:
        return None, "Entry is empty."
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        try:
            net = ipaddress.ip_network(value, strict=True)
        except ValueError:
            return None, "Invalid entry. Expected an IP (1.2.3.4) or a CIDR network (1.2.3.0/24)."
        if not net.is_global:
            return None, "Refusing to block non-global range %s (private/reserved)." % net
        return {"type": "range", "value": str(net)}, None
    if not addr.is_global:
        return None, "Refusing to block non-global IP %s (private/reserved)." % addr
    return {"type": "ip", "value": str(addr)}, None


def _read_custom_blocklist():
    """Return the list of active entries in the custom blocklist file."""
    if not os.path.exists(CUSTOM_BLOCKLIST_FILE):
        return []
    try:
        with open(CUSTOM_BLOCKLIST_FILE, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return []
    return [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]


def _ensure_custom_blocklist_file():
    if os.path.exists(CUSTOM_BLOCKLIST_FILE):
        return True
    try:
        os.makedirs(os.path.dirname(CUSTOM_BLOCKLIST_FILE), exist_ok=True)
        with open(CUSTOM_BLOCKLIST_FILE, "w", encoding="utf-8") as fh:
            fh.write("# Custom CrowdSec blocklist. One IP or CIDR per line.\n")
            fh.write("# Managed from the dashboard CrowdSec page; lines starting with '#' are ignored.\n")
        return True
    except OSError:
        return False


def _append_custom_blocklist_entry(entry):
    if not _ensure_custom_blocklist_file():
        return False
    try:
        with open(CUSTOM_BLOCKLIST_FILE, "a", encoding="utf-8") as fh:
            fh.write(entry + "\n")
        return True
    except OSError:
        return False


def _drop_custom_blocklist_entry(entry):
    """Rewrite the file dropping the given entry while keeping comments/order."""
    try:
        with open(CUSTOM_BLOCKLIST_FILE, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        lines = []
    out = [ln for ln in lines if ln.strip() != entry]
    if len(out) == len(lines):
        return False
    try:
        with open(CUSTOM_BLOCKLIST_FILE, "w", encoding="utf-8") as fh:
            fh.write("\n".join(out) + ("\n" if out else ""))
        return True
    except OSError:
        return False


def build_custom_blocklist():
    """Status view: the custom banlist.

    Two kinds of rows, one view:
      - "permanent": file entries (1y bans kept applied and refreshed by
        sync_custom_blocklist), shown even if their decision has lapsed
        ("not active" until the next sync re-applies it).
      - "timed": custom/local-ban decisions made from Top Attackers or the
        community tab. They live only in the CrowdSec decision DB and
        expire on their own - once expired they are gone from this view.
    Nothing here is ever reported to tuxwall.org."""
    entries = _read_custom_blocklist()
    active = {}
    timed = {}
    cs = _crowdsec_active_decisions()
    if cs.get("ok"):
        for d in cs.get("decisions", []):
            if d.get("ip") and d.get("scenario") == CUSTOM_BLOCKLIST_REASON:
                active[d["ip"]] = d
            elif d.get("ip") and d.get("scenario") == CUSTOM_LOCAL_BAN_REASON:
                timed[d["ip"]] = d
    rows = []
    for e in entries:
        d = active.get(e)
        rows.append({
            "value": e,
            "kind": "permanent",
            "duration": "1y",
            "banned": bool(d),
            "until": (d or {}).get("until") or "",
            "until_ts": (d or {}).get("until_ts"),
            "simulated": bool((d or {}).get("simulated")),
        })
    # Timed local bans that are not also permanent file entries
    for ip, d in timed.items():
        if ip in entries:
            continue
        rows.append({
            "value": ip,
            "kind": "timed",
            "duration": "timed",
            "banned": True,
            "until": d.get("until") or "",
            "until_ts": d.get("until_ts"),
            "simulated": bool(d.get("simulated")),
        })
    return {
        "ok": True,
        "file": CUSTOM_BLOCKLIST_FILE,
        "entries": rows,
        "active_count": len(active) + len(timed),
    }


def _apply_blocklist_decision(parsed):
    """Create the long-lived CrowdSec decision for a banlist entry."""
    args = [CROWDSEC_BIN, "decisions", "add"]
    if parsed["type"] == "range":
        args += ["--range", parsed["value"]]
    else:
        args += ["--ip", parsed["value"]]
    args += ["--duration", CUSTOM_BLOCKLIST_DURATION, "--reason", CUSTOM_BLOCKLIST_REASON]
    try:
        proc = subprocess.run(args, capture_output=True, text=True,
                               timeout=CROWDSEC_TIMEOUT)
    except Exception as exc:
        return {"ok": False, "warning": str(exc)}
    if proc.returncode != 0:
        return {"ok": False, "warning": (proc.stderr or proc.stdout or "cscli failed").strip()}
    _invalidate_crowdsec_decisions_cache()
    return {"ok": True}


def add_custom_blocklist_entry(value):
    """Add an entry to the list and create a matching long-lived CrowdSec ban.

    Idempotent: re-adding an entry already in the file re-applies the 1y
    ban if it is not active instead of dead-ending (the old "already on
    the blocklist" error is what left stale "not active" rows with no way
    to revive them) - via the sync, so a live ban is never duplicated."""
    parsed, err = _parse_blocklist_entry(value)
    if err:
        return {"ok": False, "error": err}
    entry = parsed["value"]
    with _CUSTOM_BLOCKLIST_SYNC_LOCK:
        return _add_custom_blocklist_entry_locked(parsed, entry)


def _add_custom_blocklist_entry_locked(parsed, entry):
    if entry in _read_custom_blocklist():
        # Already listed - make sure the ban is actually alive.
        result = sync_custom_blocklist()
        if not result.get("ok") or result.get("failed"):
            return {"ok": True, "warning": result.get("error") or "; ".join(result.get("failed") or []),
                    "message": "%s is already on the banlist; the 1y ban re-apply failed "
                               "(the background sync retries it)." % entry}
        key = _custom_blocklist_key(entry)
        if key in [_custom_blocklist_key(v) for v in result.get("protected", [])]:
            return {"ok": True, "message": "%s is already on the banlist; it is inside a protected "
                                           "CDN/infrastructure range, so it is not re-applied "
                                           "automatically." % entry}
        if key in [_custom_blocklist_key(v) for v in result.get("add", [])]:
            return {"ok": True, "message": "%s is already on the banlist - 1y ban re-applied." % entry}
        return {"ok": True, "message": "%s is already on the banlist - its 1y ban is active." % entry}
    if not _append_custom_blocklist_entry(entry):
        return {"ok": False, "error": "Could not write %s." % CUSTOM_BLOCKLIST_FILE}
    result = _apply_blocklist_decision(parsed)
    if not result.get("ok"):
        return {"ok": True, "warning": result.get("warning"),
                "message": "Added %s to the list, but the CrowdSec ban failed." % entry}
    # Deliberately NOT reported to tuxwall.org: community data is
    # deception-only (canary/honeypot). Blocklist adds are user judgment
    # and could break services on every install if one leaked into the
    # community list.
    return {"ok": True, "message": "Added %s to the banlist (1y ban)." % entry}


def remove_custom_blocklist_entry(value):
    """Drop an entry from the banlist and delete its CrowdSec decisions.

    File entries follow the rewrite path; timed local bans (not in the
    file) fall back to plain decision deletion."""
    value = (value or "").strip()
    with _CUSTOM_BLOCKLIST_SYNC_LOCK:
        result = _remove_custom_blocklist_entry_locked(value)
    # `decisions delete --ip` also lifts a listed range containing the IP;
    # re-apply whatever is still on the list right away.
    if result.get("ok"):
        _custom_blocklist_sync_async()
    return result


def _remove_custom_blocklist_entry_locked(value):
    if value not in _read_custom_blocklist():
        # Not a file entry - a timed local ban. Lift the decision instead.
        data = unban_crowdsec_ip(value)
        if data.get("ok"):
            data["message"] = "Removed the timed ban for %s." % value
        return data
    if not _drop_custom_blocklist_entry(value):
        return {"ok": False, "error": "Could not write %s." % CUSTOM_BLOCKLIST_FILE}
    _invalidate_crowdsec_decisions_cache()
    parsed, _ = _parse_blocklist_entry(value)
    args = [CROWDSEC_BIN, "decisions", "delete"]
    if parsed and parsed["type"] == "range":
        args += ["--range", value]
    else:
        args += ["--ip", value]
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=CROWDSEC_TIMEOUT)
    except Exception as exc:
        return {"ok": True, "warning": str(exc),
                "message": "Removed %s from the list, but the CrowdSec ban cleanup failed." % value}
    if proc.returncode != 0:
        return {"ok": True, "warning": (proc.stderr or proc.stdout or "").strip(),
                "message": "Removed %s from the list, but the CrowdSec ban cleanup failed." % value}
    _host._dec._deception_forget(value)
    return {"ok": True, "message": "Removed %s from the blocklist." % value}


# Idempotent apply (Nov 2026). The file used to be re-read by a CrowdSec
# file acquisition (mode: cat) on every engine start/reload, which poured
# ~320 new alerts + 1y decisions each time - duplicates for IPs that were
# already banned, minutes of crowdsec CPU per boot and an ever-growing
# store. The engine no longer reads the file; this reconciles it with the
# live custom-blocklist decisions instead: only entries without an active
# ban are added, bans getting old are re-issued, and custom-blocklist bans
# whose entry left the file are lifted. Runs at API start, every
# CUSTOM_BLOCKLIST_SYNC_INTERVAL, and after dashboard removals.
CUSTOM_BLOCKLIST_DURATION_SECONDS = 8760 * 3600
# In iptables mode the firewall bouncer caps ipset timeouts at ~24.8 days
# (2147483 s) and only re-adds an IP when it sees a NEW decision, so every
# 1y ban is re-issued once it is 20 days old (the engine re-read used to do
# this as a side effect of restarts/reloads). crowdsec-dedupe collapses the
# superseded decision. In nftables mode elements carry the full duration
# and crowdsec_fw re-times elements a longer decision did not extend, so
# the refresh is redundant there but harmless.
CUSTOM_BLOCKLIST_REFRESH_AGE = 20 * 86400
CUSTOM_BLOCKLIST_SYNC_INTERVAL = 6 * 3600
CUSTOM_BLOCKLIST_SYNC_RETRY = 600
CUSTOM_BLOCKLIST_SYNC_START_DELAY = 90
CUSTOM_BLOCKLIST_IMPORT_TIMEOUT = 120
_CUSTOM_BLOCKLIST_SYNC_LOCK = threading.RLock()
_CUSTOM_BLOCKLIST_SYNC_STATE = {"last": None, "running": False}


def _custom_blocklist_key(value):
    """Canonical form for comparing file entries with decision values."""
    text = str(value or "").strip()
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def _custom_blocklist_file_entries():
    """(entries, invalid, readable): parsed entries in file order (first
    occurrence wins), lines that are not a valid global IP/CIDR (reported,
    never applied), and whether the file could be read at all."""
    try:
        with open(CUSTOM_BLOCKLIST_FILE, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return [], [], False
    entries, invalid, seen = [], [], set()
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parsed, err = _parse_blocklist_entry(ln)
        if err:
            invalid.append(ln)
            continue
        key = _custom_blocklist_key(parsed["value"])
        if key not in seen:
            seen.add(key)
            entries.append(parsed)
    return entries, invalid, True


def _custom_blocklist_current_from(alerts):
    """`cscli decisions list -s custom/custom-blocklist -o json` payload ->
    {key: {"value", "scope", "id", "remaining"}}: the longest active
    custom-blocklist ban per value."""
    current = {}
    for alert in alerts or []:
        if not isinstance(alert, dict):
            continue
        for d in alert.get("decisions") or []:
            if not isinstance(d, dict) or d.get("scenario") != CUSTOM_BLOCKLIST_REASON \
                    or (d.get("type") or "ban") != "ban":
                continue
            duration = str(d.get("duration") or "").strip()
            remaining = _go_duration_seconds(duration)
            # a deleted/expired decision is listed with a negative duration
            if remaining is None or remaining <= 0 or duration.startswith("-"):
                continue
            key = _custom_blocklist_key(d.get("value"))
            prev = current.get(key)
            if prev is None or remaining > prev["remaining"]:
                current[key] = {"value": d.get("value") or "", "scope": d.get("scope") or "",
                                "id": d.get("id"), "remaining": remaining}
    return current


def _custom_blocklist_current():
    """Live custom-blocklist bans (see _custom_blocklist_current_from), or
    None when cscli/CrowdSec is unavailable - never an empty guess."""
    try:
        proc = subprocess.run(
            [CROWDSEC_BIN, "decisions", "list", "-s", CUSTOM_BLOCKLIST_REASON,
             "-o", "json", "--limit", "0"],
            capture_output=True, text=True, timeout=_CROWDSEC_LIST_TIMEOUT)
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    try:
        parsed = json.loads(proc.stdout.strip() or "null")
    except ValueError:
        return None
    if parsed is not None and not isinstance(parsed, list):
        return None
    return _custom_blocklist_current_from(parsed)


def _custom_blocklist_protected(parsed):
    """Entry inside (or overlapping) PROTECTED_NETS - CDN/infrastructure
    ranges the engine's cdn-whitelist always refused to ban from the file,
    so the sync does not ban them either (an existing ban is left alone)."""
    try:
        net = ipaddress.ip_network(parsed["value"], strict=False)
    except (KeyError, ValueError):
        return False
    if net.num_addresses == 1:
        return _host._ip_in_protected(net.network_address)
    return any(net.version == p.version and net.overlaps(p) for p in _host.PROTECTED_NETS)


def _custom_blocklist_plan(entries, current, refresh_age=CUSTOM_BLOCKLIST_REFRESH_AGE,
                           protected=_custom_blocklist_protected):
    """Pure diff. entries: parsed file entries; current: live bans by key.
    add = listed but not banned; refresh = banned, but the longest ban is
    older than refresh_age; remove = banned as custom-blocklist but no
    longer listed; protected = listed but never auto-(re)applied."""
    wanted = {}
    for parsed in entries:
        wanted.setdefault(_custom_blocklist_key(parsed["value"]), parsed)
    threshold = CUSTOM_BLOCKLIST_DURATION_SECONDS - refresh_age
    add, refresh, skipped = [], [], []
    for key, parsed in wanted.items():
        cur = current.get(key)
        if protected(parsed):
            skipped.append(parsed)
        elif cur is None:
            add.append(parsed)
        elif cur["remaining"] < threshold:
            refresh.append(parsed)
    remove = [current[k] for k in sorted(current) if k not in wanted]
    return {"add": add, "refresh": refresh, "remove": remove, "protected": skipped}


def _custom_blocklist_removal_guard(n_remove, n_current, readable):
    """None when removals may proceed, else the reason they are held back:
    an unreadable file, or a diff that would lift most of the list at once
    (a truncated/replaced file must never mass-unban)."""
    if not readable:
        return "blocklist file unreadable"
    if n_remove > 10 and n_remove * 2 > n_current:
        return "would lift %d of %d bans at once" % (n_remove, n_current)
    return None


def _custom_blocklist_import(parsed_list):
    """Ban many entries with ONE `cscli decisions import` (one alert, not
    one per entry). Returns an error string or None."""
    payload = [{
        "value": p["value"],
        "scope": "Range" if p["type"] == "range" else "Ip",
        "type": "ban",
        "duration": CUSTOM_BLOCKLIST_DURATION,
        "reason": CUSTOM_BLOCKLIST_REASON,
    } for p in parsed_list]
    try:
        proc = subprocess.run(
            [CROWDSEC_BIN, "decisions", "import", "-i", "-", "--format", "json"],
            input=json.dumps(payload), capture_output=True, text=True,
            timeout=CUSTOM_BLOCKLIST_IMPORT_TIMEOUT)
    except Exception as exc:
        return str(exc)
    if proc.returncode != 0:
        return (proc.stderr or proc.stdout or "cscli import failed").strip()
    return None


def _custom_blocklist_delete(cur):
    """Lift exactly one listed value's custom-blocklist bans (exact value +
    scenario: other scenarios' bans and containing ranges are untouched)."""
    try:
        proc = subprocess.run(
            [CROWDSEC_BIN, "decisions", "delete", "-v", cur["value"],
             "-s", CUSTOM_BLOCKLIST_REASON],
            capture_output=True, text=True, timeout=CROWDSEC_TIMEOUT)
    except Exception as exc:
        return str(exc)
    if proc.returncode != 0:
        return (proc.stderr or proc.stdout or "cscli delete failed").strip()
    return None


def sync_custom_blocklist(dry_run=False):
    """Make the live custom-blocklist bans match the file (idempotent).

    dry_run only reports the diff. Adds and refreshes go through one
    `cscli decisions import`; removals are per value and held back by
    _custom_blocklist_removal_guard. After a refresh, crowdsec-dedupe is
    started so the superseded decisions are collapsed right away."""
    with _CUSTOM_BLOCKLIST_SYNC_LOCK:
        current = _custom_blocklist_current()
        if current is None:
            return {"ok": False, "error": "CrowdSec unavailable (cscli decisions list failed)"}
        entries, invalid, readable = _custom_blocklist_file_entries()
        plan = _custom_blocklist_plan(entries, current)
        held = _custom_blocklist_removal_guard(len(plan["remove"]), len(current), readable) \
            if plan["remove"] else None
        out = {
            "ok": True,
            "dry_run": bool(dry_run),
            "entries": len(entries),
            "active": len(current),
            "invalid": invalid,
            "add": [p["value"] for p in plan["add"]],
            "refresh": [p["value"] for p in plan["refresh"]],
            "remove": [c["value"] for c in plan["remove"]],
            "protected": [p["value"] for p in plan["protected"]],
            "remove_held": held,
            "failed": [],
        }
        if dry_run:
            return out
        to_ban = plan["add"] + plan["refresh"]
        if to_ban:
            err = _custom_blocklist_import(to_ban)
            if err:
                out["failed"].append("import: %s" % err)
        if plan["remove"] and not held:
            for cur in plan["remove"]:
                err = _custom_blocklist_delete(cur)
                if err:
                    out["failed"].append("delete %s: %s" % (cur["value"], err))
        if to_ban or (plan["remove"] and not held):
            _invalidate_crowdsec_decisions_cache()
            _crowdsec_fw_sync_async(delay=15)   # nftables mode: Range bans live in TuxWall's table
        if plan["refresh"] and not out["failed"]:
            try:
                subprocess.run(["systemctl", "start", "--no-block", "crowdsec-dedupe.service"],
                               capture_output=True, text=True, timeout=10)
            except Exception:
                pass
        out["at"] = time.time()
        _CUSTOM_BLOCKLIST_SYNC_STATE["last"] = {k: (len(v) if isinstance(v, list) else v)
                                                for k, v in out.items()}
        return out


def _custom_blocklist_sync_logged(origin):
    try:
        res = sync_custom_blocklist()
    except Exception as exc:
        print("[custom-blocklist] %s sync failed: %r" % (origin, exc), flush=True)
        return False
    if not res.get("ok"):
        print("[custom-blocklist] %s sync skipped: %s" % (origin, res.get("error")), flush=True)
        return False
    if res["add"] or res["refresh"] or res["remove"] or res["failed"]:
        print("[custom-blocklist] %s sync: %d entries, +%d added, %d refreshed, %d removed%s%s"
              % (origin, res["entries"], len(res["add"]), len(res["refresh"]),
                 0 if res["remove_held"] else len(res["remove"]),
                 " (removals held: %s)" % res["remove_held"] if res["remove_held"] else "",
                 "; failed: %s" % "; ".join(res["failed"]) if res["failed"] else ""),
              flush=True)
    return not res["failed"]


def _custom_blocklist_sync_async():
    def _run():
        _custom_blocklist_sync_logged("post-change")
    threading.Thread(target=_run, name="custom-blocklist-sync1", daemon=True).start()


def _custom_blocklist_sync_loop():
    time.sleep(CUSTOM_BLOCKLIST_SYNC_START_DELAY)
    origin = "startup"
    while True:
        if not os.path.exists(CROWDSEC_BIN):
            time.sleep(CUSTOM_BLOCKLIST_SYNC_INTERVAL)   # no CrowdSec on this install
            continue
        ok = _custom_blocklist_sync_logged(origin)
        origin = "periodic"
        time.sleep(CUSTOM_BLOCKLIST_SYNC_INTERVAL if ok else CUSTOM_BLOCKLIST_SYNC_RETRY)


def start_custom_blocklist_sync():
    if _CUSTOM_BLOCKLIST_SYNC_STATE["running"]:
        return
    _CUSTOM_BLOCKLIST_SYNC_STATE["running"] = True
    threading.Thread(target=_custom_blocklist_sync_loop, name="custom-blocklist-sync",
                     daemon=True).start()


# --- CrowdSec bouncer enforcement (nftables mode corrections) ---------------
# The nftables bouncer skips IPs already in a set, so a later, longer ban
# never extends the kernel element, and it truncates Range decisions to one
# address. crowdsec_fw.reconcile() re-times such elements (atomic
# delete+add, never resurrecting a lifted ban), re-adds elements that lapsed
# while their ban is still active, and keeps Range bans in TuxWall's own
# `inet tuxwall_crowdsec_ranges` table. In iptables mode it only removes
# that table if one is left over. Every 15 min, and shortly after
# custom-blocklist changes.
CROWDSEC_FW_SYNC_INTERVAL = 900
CROWDSEC_FW_SYNC_START_DELAY = 120
_CROWDSEC_FW_LOCK = threading.Lock()
_CROWDSEC_FW_STATE = {"running": False, "last": None, "mem": {}}


def crowdsec_fw_reconcile(origin="periodic"):
    if _host._csfw is None:
        return None
    try:
        with _CROWDSEC_FW_LOCK:
            res = _host._csfw.reconcile(_CROWDSEC_FW_STATE["mem"])
    except Exception as exc:
        print("[crowdsec-fw] %s pass failed: %r" % (origin, exc), flush=True)
        return None
    _CROWDSEC_FW_STATE["last"] = res
    if (origin == "startup" or res.get("refreshed") or res.get("refresh_failed") or res.get("readded")
            or res.get("errors") or res.get("range_table") not in ("ok", "absent")):
        print("[crowdsec-fw] %s: mode %s, re-timed %d (failed %d), re-added %d, ranges %d (table %s)%s"
              % (origin, res.get("mode") or "?", res.get("refreshed", 0), res.get("refresh_failed", 0),
                 res.get("readded", 0), res.get("ranges", 0), res.get("range_table"),
                 "; " + "; ".join(res["errors"]) if res.get("errors") else ""), flush=True)
    return res


def _crowdsec_fw_sync_async(delay=0):
    if _host._csfw is None:
        return
    def _run():
        if delay:
            time.sleep(delay)
        crowdsec_fw_reconcile("post-change")
    threading.Thread(target=_run, name="crowdsec-fw-sync1", daemon=True).start()


def _crowdsec_fw_loop():
    time.sleep(CROWDSEC_FW_SYNC_START_DELAY)
    origin = "startup"
    while True:
        crowdsec_fw_reconcile(origin)
        origin = "periodic"
        time.sleep(CROWDSEC_FW_SYNC_INTERVAL)


def start_crowdsec_fw_sync():
    if _host._csfw is None or _CROWDSEC_FW_STATE["running"]:
        return
    _CROWDSEC_FW_STATE["running"] = True
    threading.Thread(target=_crowdsec_fw_loop, name="crowdsec-fw-sync", daemon=True).start()


def crowdsec_enforcement():
    """Compact enforcement summary for the CrowdSec page (last reconcile
    pass; no firewall reads on the request path)."""
    last = _CROWDSEC_FW_STATE.get("last") or {}
    mode = last.get("mode")
    if not mode and _host._csfw is not None:
        mode = _host._csfw.read_bouncer_config().get("mode")
    out = {"mode": mode or "", "at": last.get("at")}
    if mode == "nftables":
        fams = {}
        for fam, st in (last.get("families") or {}).items():
            fams[fam] = {"table": "%s %s" % (st.get("family"), st.get("table")),
                         "present": bool(st.get("present")),
                         "elements": sum((st.get("sets") or {}).values()),
                         "sets": len(st.get("sets") or {}),
                         "hooks": [h.get("hook") for h in st.get("hooks") or []],
                         "dropped_packets": st.get("dropped", 0)}
        out.update({"families": fams, "ranges": last.get("ranges", 0),
                    "retimed": last.get("refreshed", 0), "readded": last.get("readded", 0),
                    "missing": last.get("missing", 0), "bans": last.get("bans")})
    return out


# --- CrowdSec allowlists (Ban Management "Whitelist" section) ---------------
# 2026-11-22: CrowdSec >= 1.6.8 keeps centralized allowlists (cscli
# allowlists ...). The LAN Ban Management page lists every list and adds /
# removes entries through these helpers (admin only). Values are validated
# here (IP or CIDR, normalised), cscli always runs with an argv list.
# Adding an entry lifts the bans it covers; removing one that covers this
# router, its LAN/VPN, upstream infrastructure or the requesting browser
# needs an explicit confirmation. The deception guard, manual bans and
# community-auto honour the lists through a cached network set.
ALLOWLIST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
ALLOWLIST_EXPIRY_RE = re.compile(r"^([1-9][0-9]{0,4})([mhd])$")
ALLOWLIST_EXPIRY_MAX = 365 * 86400
ALLOWLIST_COMMENT_MAX = 200
ALLOWLIST_VALUE_MAX = 64
ALLOWLIST_BROAD_PREFIX = {4: 16, 6: 32}   # broader than this needs confirm_broad
ALLOWLIST_CACHE_TTL = 300
ALLOWLIST_RETRY = 60
ALLOWLIST_LIFT_SHOW = 50
# Lists rewritten by TuxWall itself (name -> event that rewrites them).
# Nothing regenerates a list today; a future regenerator must be listed
# here so the page warns before manual edits.
ALLOWLIST_MANAGED = {}
_ALLOWLIST_CACHE = {"ts": 0.0, "nets": None, "refreshing": False, "ok": False}
_ALLOWLIST_CACHE_LOCK = threading.Lock()
_ALLOWLIST_WRITE_LOCK = threading.Lock()
_GO_ZERO_TIME = "0001-01-01T00:00:00"


def _cscli_text(args, timeout=CROWDSEC_TIMEOUT):
    """-> (returncode, stdout, stderr); rc -1 when cscli could not run."""
    try:
        proc = subprocess.run([CROWDSEC_BIN] + list(args), capture_output=True,
                              text=True, timeout=timeout)
    except Exception as exc:
        return -1, "", str(exc)
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _cscli_err(rc, out, err):
    lines = [ln for ln in (err or out or "").strip().splitlines() if ln.strip()]
    msg = lines[-1] if lines else "cscli failed"
    m = re.search(r'msg="([^"]*)"', msg)
    return ("cscli rc=%d: %s" % (rc, m.group(1) if m else msg))[:300]


def _allowlist_ts(text):
    """cscli ISO time -> epoch seconds; None for Go's zero time / invalid."""
    s = str(text or "").strip()
    if not s or s.startswith(_GO_ZERO_TIME):
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _allowlist_net(value):
    """Normalised network for an allowlist value, or None."""
    s = str(value or "").strip()
    try:
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
        else:
            net = ipaddress.ip_network(_host._plain_ip(ipaddress.ip_address(s.split("%")[0])))
    except ValueError:
        return None
    return net


def _allowlist_value_str(net):
    """Single addresses as plain IPs (as cscli stores them), ranges as CIDR."""
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def _allowlist_parse(raw, now=None):
    """`cscli allowlists list -o json` -> normalised lists (sorted by name)."""
    now = time.time() if now is None else now
    lists = []
    for al in raw if isinstance(raw, list) else []:
        if not isinstance(al, dict) or not al.get("name"):
            continue
        name = str(al["name"])
        entries = []
        for it in al.get("items") or []:
            if not isinstance(it, dict):
                continue
            value = str(it.get("value") or "")
            net = _allowlist_net(value)
            exp = _allowlist_ts(it.get("expiration"))
            entries.append({
                "value": value,
                "cidr": str(net) if net is not None else None,
                "comment": str(it.get("description") or ""),
                "expiration": it.get("expiration") if exp is not None else None,
                "expires_ts": exp,
                "expired": exp is not None and exp <= now,
                "created": it.get("created_at") or None,
                "created_ts": _allowlist_ts(it.get("created_at")),
            })
        lists.append({
            "name": name,
            "description": str(al.get("description") or ""),
            "created": al.get("created_at") or None,
            "updated": al.get("updated_at") or None,
            "console_managed": bool(al.get("console_managed")),
            "managed_by": ALLOWLIST_MANAGED.get(name),
            "count": len(entries),
            "entries": entries,
        })
    lists.sort(key=lambda x: x["name"])
    return lists


def _allowlist_fetch():
    """-> (lists, error). One cscli call (~0.1 s)."""
    rc, out, err = _cscli_text(["allowlists", "list", "-o", "json"])
    if rc != 0:
        return None, _cscli_err(rc, out, err)
    try:
        raw = json.loads(out.strip() or "[]")
    except ValueError:
        return None, "cscli returned invalid JSON"
    if raw is None:
        raw = []
    if not isinstance(raw, list):
        return None, "unexpected cscli output"
    return _allowlist_parse(raw), None


def _allowlist_nets_from(lists):
    nets = []
    for al in lists or []:
        for e in al["entries"]:
            net = _allowlist_net(e["value"])
            if net is not None:
                nets.append((net, al["name"], e["expires_ts"]))
    return tuple(nets)


def _allowlist_store(lists):
    changed = False
    with _ALLOWLIST_CACHE_LOCK:
        if lists is not None:
            nets = _allowlist_nets_from(lists)
            changed = _ALLOWLIST_CACHE["nets"] is not None and nets != _ALLOWLIST_CACHE["nets"]
            _ALLOWLIST_CACHE.update(ts=time.time(), nets=nets, ok=True)
        else:
            # keep the last good set; retry after ALLOWLIST_RETRY
            _ALLOWLIST_CACHE.update(
                ts=time.time() - ALLOWLIST_CACHE_TTL + ALLOWLIST_RETRY,
                nets=_ALLOWLIST_CACHE["nets"] if _ALLOWLIST_CACHE["nets"] is not None else (),
                ok=_ALLOWLIST_CACHE["ok"])
        _ALLOWLIST_CACHE["refreshing"] = False
    if changed:
        _host._dec._deception_guard_changed()


def _allowlist_refresh():
    lists, err = _allowlist_fetch()
    if err:
        print("[allowlist] refresh failed: %s" % err, flush=True)
    _allowlist_store(lists)
    return lists


def _allowlist_cached_nets():
    """(network, list name, expires_ts) for every allowlist entry, cached
    ALLOWLIST_CACHE_TTL. Only the very first call loads synchronously (the
    API warms it at start); later a stale set is refreshed in the
    background, so the deception hot path never waits on cscli."""
    with _ALLOWLIST_CACHE_LOCK:
        nets, ts = _ALLOWLIST_CACHE["nets"], _ALLOWLIST_CACHE["ts"]
        stale = nets is None or time.time() - ts >= ALLOWLIST_CACHE_TTL
        start = stale and nets is not None and not _ALLOWLIST_CACHE["refreshing"]
        if start:
            _ALLOWLIST_CACHE["refreshing"] = True
    if nets is None:
        _allowlist_refresh()
        with _ALLOWLIST_CACHE_LOCK:
            return _ALLOWLIST_CACHE["nets"] or ()
    if start:
        try:
            threading.Thread(target=_allowlist_refresh, name="allowlist", daemon=True).start()
        except RuntimeError:
            with _ALLOWLIST_CACHE_LOCK:
                _ALLOWLIST_CACHE["refreshing"] = False
    return nets


def _allowlist_match(ip, nets=None, now=None):
    """Name of the first allowlist whose live (unexpired) entry covers `ip`,
    else None."""
    try:
        addr = _host._plain_ip(ipaddress.ip_address(str(ip or "").strip().split("%")[0]))
    except ValueError:
        return None
    now = time.time() if now is None else now
    for net, name, exp in (_allowlist_cached_nets() if nets is None else nets):
        if exp is not None and exp <= now:
            continue
        if addr.version == net.version and addr in net:
            return name
    return None


def _allowlist_clean_value(value):
    """-> (network, error). IP or CIDR, normalised (host bits dropped,
    IPv4-mapped / NAT64 IPv6 written as IPv4)."""
    if not isinstance(value, str):
        return None, "value must be an IP address or CIDR range"
    s = value.strip()
    if not s or len(s) > ALLOWLIST_VALUE_MAX or not re.fullmatch(r"[0-9A-Fa-f:./]+", s):
        return None, "value must be an IP address or CIDR range"
    try:
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
            if net.version == 6 and (net.subnet_of(ipaddress.ip_network("::ffff:0:0/96"))
                                     or net.subnet_of(_host._NAT64_NET)):
                return None, "write IPv4 ranges in IPv4 notation"
        else:
            net = ipaddress.ip_network(_host._plain_ip(ipaddress.ip_address(s)))
    except ValueError:
        return None, "value must be an IP address or CIDR range"
    return net, None


def _allowlist_clean_comment(text):
    if text is None:
        return "", None
    if not isinstance(text, str):
        return None, "comment must be text"
    s = text.strip()
    if len(s) > ALLOWLIST_COMMENT_MAX:
        return None, "comment is limited to %d characters" % ALLOWLIST_COMMENT_MAX
    if s and not s.isprintable():
        return None, "comment may only contain printable characters"
    return s, None


def _allowlist_clean_expiry(text):
    """'never' / '' -> (None, None); '1h', '24h', '7d', '30d', '90m' ... ->
    (Go duration cscli accepts, i.e. days as hours, None)."""
    if text is None or (isinstance(text, str) and text.strip().lower() in ("", "never", "0")):
        return None, None
    if not isinstance(text, str):
        return None, "expiration must be 'never' or a duration like 1h, 24h, 7d, 30d"
    m = ALLOWLIST_EXPIRY_RE.match(text.strip().lower())
    if not m:
        return None, "expiration must be 'never' or a duration like 1h, 24h, 7d, 30d"
    n, unit = int(m.group(1)), m.group(2)
    seconds = n * {"m": 60, "h": 3600, "d": 86400}[unit]
    if seconds > ALLOWLIST_EXPIRY_MAX:
        return None, "expiration is limited to 365 days"
    return ("%dh" % (n * 24) if unit == "d" else "%d%s" % (n, unit)), None


def _allowlist_broad_warning(net):
    """Warning text when `net` is broader than ALLOWLIST_BROAD_PREFIX."""
    limit = ALLOWLIST_BROAD_PREFIX[net.version]
    if net.prefixlen >= limit:
        return None
    return ("%s is a very broad range (%s addresses, broader than /%d). CrowdSec will never ban "
            "anything inside it and the honeypot/canary will not trap or report it."
            % (net, "{:,}".format(net.num_addresses) if net.version == 4 else "2^%d" % (128 - net.prefixlen),
               limit))


def _allowlist_lockout_reasons(net, client_ip=None, lan_nets=(), own_ips=(), infra_ips=(),
                               wan_ips=(), protected=()):
    """Why removing `net` from an allowlist could lock the owner out or
    break this router: it covers the browser's own address, a LAN/VLAN/VPN
    network (incl. the delegated IPv6 prefix), any of the router's own
    addresses, a WAN address it holds or held, infrastructure it depends on
    (DNS/NTP/gateway/resolver/APT) or a protected range (Cloudflare edge /
    model API). Pure - inputs are gathered by _allowlist_lockout_live()."""
    out = []

    def addr_of(v):
        try:
            return _host._plain_ip(ipaddress.ip_address(str(v).split("%")[0]))
        except ValueError:
            return None

    def covers(v):
        a = addr_of(v)
        return a is not None and a.version == net.version and a in net

    if client_ip and covers(client_ip) and not addr_of(client_ip).is_loopback:
        out.append("your own address %s (the browser you are using now)" % addr_of(client_ip))
    for n in lan_nets:
        if n.version == net.version and not n.is_loopback and n.overlaps(net):
            out.append("the router's LAN/VLAN/VPN network %s" % n)
    seen = set()
    for label, values in (("this router's own address", own_ips),
                          ("a WAN address this router holds or recently held", wan_ips),
                          ("infrastructure this router depends on (DNS/NTP/gateway/resolver/APT)",
                           infra_ips)):
        hits = sorted({str(addr_of(v)) for v in values if v and covers(v)} - seen)
        seen.update(hits)
        hits = [h for h in hits if not ipaddress.ip_address(h).is_loopback]
        if hits:
            out.append("%s: %s%s" % (label, ", ".join(hits[:4]),
                                      " (+%d more)" % (len(hits) - 4) if len(hits) > 4 else ""))
    for p in protected:
        if p.version == net.version and p.overlaps(net):
            out.append("protected infrastructure range %s (Cloudflare edge / model API)" % p)
            break
    return out


def _allowlist_lockout_live(net, client_ip):
    own = set()
    try:
        data = json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True,
                                         text=True, timeout=5).stdout or "[]")
        for iface in data:
            for a in iface.get("addr_info", []):
                if a.get("local"):
                    own.add(a["local"])
    except Exception:
        pass
    try:
        wan = set(_host._recent_wan_ips()) | {a for a in (_host._dec._honey_wan_ip(), _host._dec._honey_wan6()) if a}
    except Exception:
        wan = set()
    try:
        lan = [n for n in _host._dec._honey_lan_nets()]
    except Exception:
        lan = []
    return _allowlist_lockout_reasons(net, client_ip, lan, own, _host._dec._deception_never_ban_ips(),
                                      wan, _host.PROTECTED_NETS)


def _allowlist_lift_bans(net):
    """Delete every CrowdSec decision INSIDE `net` (`--range X --contained`
    never touches a broader range containing it), then let crowdsec_fw
    rebuild `inet tuxwall_crowdsec_ranges`. -> summary dict."""
    covered, broader = [], []
    if _host._csfw is not None:
        try:
            db = _host._csfw.db_path()
            if db and os.path.exists(db):
                bans = _host._csfw.active_bans(db)
                for kind in ("ip", "range"):
                    for value in bans[kind]:
                        n = _allowlist_net(value)
                        if n is None or n.version != net.version:
                            continue
                        if n.subnet_of(net):
                            covered.append(value)
                        elif kind == "range" and n.overlaps(net):
                            broader.append(value)
        except Exception as exc:
            print("[allowlist] decision scan failed: %r" % (exc,), flush=True)
    rc, out, err = _cscli_text(["decisions", "delete", "--range", str(net), "--contained"])
    res = {"lifted": sorted(covered)[:ALLOWLIST_LIFT_SHOW], "lifted_count": len(covered),
           "still_banned_by_ranges": sorted(broader)[:10]}
    if rc != 0:
        res["lift_error"] = _cscli_err(rc, out, err)
        return res
    m = re.search(r"(\d+) decision\(s\) deleted", out + err)
    if m:
        res["decisions_deleted"] = int(m.group(1))
    try:
        _invalidate_crowdsec_decisions_cache()
    except Exception:
        pass
    if any("/" in v for v in covered) or res.get("decisions_deleted"):
        _crowdsec_fw_sync_async()
    return res


def _allowlist_audit(identity, action, name, value, extra=""):
    user = (identity or {}).get("username") or "?"
    print("[allowlist] %s %s %s %s%s" % (user, action, value, name, (" " + extra) if extra else ""),
          flush=True)


def build_allowlists():
    lists, err = _allowlist_fetch()
    if err:
        return 502, {"ok": False, "error": "CrowdSec allowlists unavailable: " + err}
    _allowlist_store(lists)
    return 200, {"ok": True, "lists": lists,
                 "broad_prefix": {"v4": ALLOWLIST_BROAD_PREFIX[4], "v6": ALLOWLIST_BROAD_PREFIX[6]}}


def _allowlist_find(lists, name):
    return next((al for al in lists if al["name"] == name), None)


def allowlist_add(body, identity=None, client_ip=None):
    """POST /api/crowdsec/allowlists/add {list, value, comment, expiration,
    confirm_broad} -> (status, payload)."""
    name = body.get("list")
    if not isinstance(name, str) or not ALLOWLIST_NAME_RE.match(name):
        return 400, {"ok": False, "error": "invalid allowlist name"}
    net, err = _allowlist_clean_value(body.get("value"))
    if err:
        return 400, {"ok": False, "error": err}
    if net.prefixlen == 0:
        return 400, {"ok": False, "error": "refusing to allowlist the whole internet (%s)" % net}
    comment, err = _allowlist_clean_comment(body.get("comment"))
    if err:
        return 400, {"ok": False, "error": err}
    expiry, err = _allowlist_clean_expiry(body.get("expiration"))
    if err:
        return 400, {"ok": False, "error": err}
    warn = _allowlist_broad_warning(net)
    if warn and body.get("confirm_broad") is not True:
        return 409, {"ok": False, "needs_confirm": "broad", "warning": warn,
                     "error": "broad range - confirmation required"}
    value = _allowlist_value_str(net)
    with _ALLOWLIST_WRITE_LOCK:
        lists, ferr = _allowlist_fetch()
        if ferr:
            return 502, {"ok": False, "error": "CrowdSec allowlists unavailable: " + ferr}
        al = _allowlist_find(lists, name)
        if al is None:
            return 404, {"ok": False, "error": "no allowlist named %s" % name}
        if al["console_managed"]:
            return 409, {"ok": False, "error": "%s is managed by the CrowdSec console" % name}
        if any(e["cidr"] == str(net) for e in al["entries"]):
            return 409, {"ok": False, "error": "%s is already in %s - remove it first to change "
                                              "its comment or expiry" % (value, name)}
        args = ["allowlists", "add", name, value]
        if expiry:
            args.append("--expiration=" + expiry)
        if comment:
            args.append("--comment=" + comment)
        rc, out, cerr = _cscli_text(args)
        if rc != 0:
            return 502, {"ok": False, "error": _cscli_err(rc, out, cerr)}
        lists, ferr = _allowlist_fetch()
        _allowlist_store(lists)
        al = _allowlist_find(lists or [], name)
        if ferr or al is None or not any(e["cidr"] == str(net) for e in al["entries"]):
            return 502, {"ok": False, "error": "cscli did not add %s to %s (%s)"
                         % (value, name, ferr or (out + cerr).strip()[:200] or "not listed afterwards")}
        lift = _allowlist_lift_bans(net)
    # bans inside it were lifted: should the entry go again, the next hit counts
    _host._dec._deception_forget(net)
    _allowlist_audit(identity, "added", "to " + name, value,
                     "expires=%s lifted=%d" % (expiry or "never", lift.get("lifted_count", 0)))
    msg = "Added %s to %s" % (value, name)
    if lift.get("lifted_count"):
        msg += "; lifted %d ban(s)" % lift["lifted_count"]
    if lift.get("still_banned_by_ranges"):
        msg += "; still covered by broader range ban(s): " + ", ".join(lift["still_banned_by_ranges"])
    if lift.get("lift_error"):
        msg += "; lifting existing bans failed: " + lift["lift_error"]
    return 200, dict({"ok": True, "list": name, "value": value, "expiration": expiry or "never",
                      "message": msg, "entries": al["entries"]}, **lift)


def allowlist_remove(body, identity=None, client_ip=None):
    """POST /api/crowdsec/allowlists/remove {list, value, confirm_lockout}."""
    name = body.get("list")
    if not isinstance(name, str) or not ALLOWLIST_NAME_RE.match(name):
        return 400, {"ok": False, "error": "invalid allowlist name"}
    net, err = _allowlist_clean_value(body.get("value"))
    if err:
        return 400, {"ok": False, "error": err}
    with _ALLOWLIST_WRITE_LOCK:
        lists, ferr = _allowlist_fetch()
        if ferr:
            return 502, {"ok": False, "error": "CrowdSec allowlists unavailable: " + ferr}
        al = _allowlist_find(lists, name)
        if al is None:
            return 404, {"ok": False, "error": "no allowlist named %s" % name}
        if al["console_managed"]:
            return 409, {"ok": False, "error": "%s is managed by the CrowdSec console" % name}
        entry = next((e for e in al["entries"] if e["cidr"] == str(net)), None)
        if entry is None:
            return 404, {"ok": False, "error": "%s is not in %s" % (_allowlist_value_str(net), name)}
        reasons = _allowlist_lockout_live(net, client_ip)
        if reasons and body.get("confirm_lockout") is not True:
            return 409, {"ok": False, "needs_confirm": "lockout", "reasons": reasons,
                         "error": "lock-out risk - confirmation required",
                         "warning": ("Removing %s from %s lets CrowdSec (and the deception layer) ban "
                                     "addresses it covers:\n- %s\n\nA ban there can cut you off from "
                                     "this router or break its internet access."
                                     % (entry["value"], name, "\n- ".join(reasons)))}
        rc, out, cerr = _cscli_text(["allowlists", "remove", name, entry["value"]])
        if rc != 0:
            return 502, {"ok": False, "error": _cscli_err(rc, out, cerr)}
        lists, ferr = _allowlist_fetch()
        _allowlist_store(lists)
        al = _allowlist_find(lists or [], name)
        if ferr or al is None or any(e["cidr"] == str(net) for e in al["entries"]):
            return 502, {"ok": False, "error": "cscli did not remove %s from %s (%s)"
                         % (entry["value"], name, ferr or "still listed afterwards")}
    _allowlist_audit(identity, "removed", "from " + name, entry["value"],
                     "confirmed-lockout" if reasons else "")
    return 200, {"ok": True, "list": name, "value": entry["value"],
                 "message": "Removed %s from %s" % (entry["value"], name), "entries": al["entries"]}


def allowlist_create(body, identity=None, client_ip=None):
    """POST /api/crowdsec/allowlists/create {name, description}."""
    name = body.get("name")
    if not isinstance(name, str) or not ALLOWLIST_NAME_RE.match(name):
        return 400, {"ok": False, "error": "list name: 1-64 of a-z, 0-9, '-' and '_', starting "
                                          "with a letter or digit"}
    desc, err = _allowlist_clean_comment(body.get("description"))
    if err:
        return 400, {"ok": False, "error": err.replace("comment", "description")}
    with _ALLOWLIST_WRITE_LOCK:
        lists, ferr = _allowlist_fetch()
        if ferr:
            return 502, {"ok": False, "error": "CrowdSec allowlists unavailable: " + ferr}
        if _allowlist_find(lists, name) is not None:
            return 409, {"ok": False, "error": "an allowlist named %s already exists" % name}
        rc, out, cerr = _cscli_text(["allowlists", "create", name,
                                     "--description=" + (desc or "created on the Ban Management page")])
        if rc != 0:
            return 502, {"ok": False, "error": _cscli_err(rc, out, cerr)}
        lists, ferr = _allowlist_fetch()
        _allowlist_store(lists)
        if ferr or _allowlist_find(lists or [], name) is None:
            return 502, {"ok": False, "error": "cscli did not create %s" % name}
    _allowlist_audit(identity, "created", "", name)
    return 200, {"ok": True, "name": name, "message": "Created allowlist %s" % name}
