"""Community features (tuxwall.org): the community ban list and its severity
badges, install registration, community auto-ban (CommunityAutoWorker), the
persistent report queue and worker for deception catches, and the community
settings. Moved out of api_server.py unchanged (3.6.0 split): api_server.py
serves the routes and starts the report worker and the auto-ban worker from
main().

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__). TUXWALL_VERSION and the path constants built from BLOCKLIST_DIR
at import time stay there.
"""
import hashlib
import ipaddress
import json
import os
import re
import secrets
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import wan as _wan          # the WAN parsing rules (3.6.0 step 3a-2)

_host = None


def bind(host):
    global _host
    _host = host


# --- Community bans (tuxwall.org) ------------------------------------------
# Server-side proxy of the public community ban list for the CrowdSec page.
# Cached so browsing the tab doesn't re-download 500+ rows on every view;
# the browser talks only to the local API. Deception-evidence only by
# policy (enforced collector-side) - see the collector's top_bans().
# Paged: the collector serves at most 5000 rows per public request and
# returns next_offset until the list is complete (all pages come from one
# 60 s server-side snapshot, checked via "generated"), so the dashboard tab
# and community-auto always see the ENTIRE published list (~12500 IPs in
# 2026-11). Older collectors without paging answer with one page and
# next_offset absent - that page is the whole list. Cached 10 minutes.
COMMUNITY_BANS_URL = "https://tuxwall.org/api/public/bans"
COMMUNITY_BANS_PAGE = 5000
COMMUNITY_BANS_MAX_PAGES = 10
COMMUNITY_BANS_TTL = 600  # seconds
COMMUNITY_BANS_MAX_BYTES = 4 * 1024 * 1024  # per page
COMMUNITY_BANS_CACHE = {"ts": 0.0, "data": None}
COMMUNITY_BANS_LOCK = threading.Lock()


def _community_stats_url():
    """Aggregate counters endpoint that sits beside the public ban list."""
    base = COMMUNITY_BANS_URL.split("?", 1)[0].rstrip("/")
    return base.rsplit("/", 1)[0] + "/stats"


def _community_reporters():
    """Distinct installs feeding the published list, or None if unknown.

    Display-only aggregate: a stats outage must never take the ban list (or
    the pane) down with it, so every failure degrades to "unknown".
    """
    try:
        req = urllib.request.Request(_community_stats_url(), headers={
            "User-Agent": "tuxwall-community-bans/1.0",
        })
        with urllib.request.urlopen(req, timeout=8) as resp:
            payload = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
        count = int(payload.get("reporters"))
        return count if count >= 0 else None
    except Exception:
        return None


def _fetch_community_bans_page(offset):
    # severity=medium explicitly (2026-12-08, audit F2): the tier Automatic
    # mode enforces, filtered collector-side before its row cap; the
    # collector's own default is medium too since then
    url = "%s?%s" % (COMMUNITY_BANS_URL, urllib.parse.urlencode(
        {"severity": "medium", "limit": COMMUNITY_BANS_PAGE, "offset": offset}))
    req = urllib.request.Request(url, headers={
        "User-Agent": "tuxwall-community-bans/1.0",
    })
    with urllib.request.urlopen(req, timeout=15) as resp:
        body = resp.read(COMMUNITY_BANS_MAX_BYTES + 1)
    if len(body) > COMMUNITY_BANS_MAX_BYTES:
        raise RuntimeError("community ban list page too large")
    payload = json.loads(body.decode("utf-8", errors="replace"))
    if not isinstance(payload, dict) or not payload.get("ok"):
        raise RuntimeError("bad payload from tuxwall.org")
    if not isinstance(payload.get("bans"), list):
        payload["bans"] = []
    return payload


def _fetch_community_bans_pages():
    """-> (first page payload, every ban row). Follows next_offset; if the
    collector's snapshot changes mid-way (new "generated"), starts over
    once so rows are never skipped or doubled."""
    for _attempt in range(2):
        first = _fetch_community_bans_page(0)
        bans = list(first["bans"])
        nxt = first.get("next_offset")
        pages = 1
        consistent = True
        while isinstance(nxt, int) and nxt > 0 and pages < COMMUNITY_BANS_MAX_PAGES:
            page = _fetch_community_bans_page(nxt)
            if page.get("generated") != first.get("generated"):
                consistent = False
                break
            bans.extend(page["bans"])
            nxt = page.get("next_offset")
            pages += 1
        if consistent:
            seen, unique = set(), []
            for b in bans:
                ip = b.get("ip") if isinstance(b, dict) else None
                if ip and ip not in seen:
                    seen.add(ip)
                    unique.append(b)
            return first, unique
    raise RuntimeError("community ban list changed while paging - retry later")


def build_community_bans():
    now = time.time()
    with COMMUNITY_BANS_LOCK:
        cached = COMMUNITY_BANS_CACHE["data"]
        if cached is not None and now - COMMUNITY_BANS_CACHE["ts"] < COMMUNITY_BANS_TTL:
            out = dict(cached)
            out["cached"] = True
            out["auto"] = _load_community_auto()
            return out
    try:
        payload, bans = _fetch_community_bans_pages()
        data = {
            "ok": True,
            "generated": payload.get("generated") or "",
            "total": len(bans),
            "reporters": _community_reporters(),
            # Collector-published protected-infrastructure ranges (3.2.4):
            # consulted by CommunityAutoWorker so adding protection upstream
            # never requires a client release. Old collectors omit it -> [].
            "protected": payload.get("protected") or [],
            # the collector cut the list at its row cap (list_cap): some
            # published IPs are missing - shown as a warning in the status
            "truncated": bool(payload.get("truncated")),
            "list_cap": payload.get("list_cap"),
            "bans": bans,
        }
    except Exception as exc:
        # Serve stale cache if we have it, else surface the error
        with COMMUNITY_BANS_LOCK:
            stale = COMMUNITY_BANS_CACHE["data"]
        if stale is not None:
            out = dict(stale)
            out["cached"] = True
            out["stale"] = True
            out["auto"] = _load_community_auto()
            return out
        return {"ok": False, "error": "tuxwall.org unreachable: %s" % exc,
                "bans": []}
    with COMMUNITY_BANS_LOCK:
        COMMUNITY_BANS_CACHE["ts"] = now
        COMMUNITY_BANS_CACHE["data"] = data
    out = dict(data)
    out["cached"] = False
    out["auto"] = _load_community_auto()
    return out


# Security > Attacks community badge (3.5.3): the severity comes from the
# community list this router already downloads (whole list, as for
# community-auto), never from a per-IP lookup in the browser - those told
# tuxwall.org which addresses the owner was looking at, and a page of rows
# (50/min) tripped the site's crawler ban. medium+ only, like community-auto
# (single-reporter lows are not trusted): low / unlisted -> "none". No list
# downloaded yet -> "unknown" and one background download (at most one per
# COMMUNITY_BANS_TTL); request paths never wait for tuxwall.org.
_COMMUNITY_SEV_INDEX = {"ts": None, "map": {}}
_COMMUNITY_SEV_LOCK = threading.Lock()
_COMMUNITY_WARM = {"at": 0.0}
COMMUNITY_BADGE_SEV = ("medium", "high", "critical")


def _community_warm_async(now):
    with _COMMUNITY_SEV_LOCK:
        if now - _COMMUNITY_WARM["at"] < COMMUNITY_BANS_TTL:
            return
        _COMMUNITY_WARM["at"] = now
    threading.Thread(target=build_community_bans, name="community-warm", daemon=True).start()


def community_severity_map():
    """{ip: medium|high|critical} from the cached community list, or None
    while no list has been downloaded."""
    now = time.time()
    with COMMUNITY_BANS_LOCK:
        data, ts = COMMUNITY_BANS_CACHE["data"], COMMUNITY_BANS_CACHE["ts"]
    if data is None or now - ts >= COMMUNITY_BANS_TTL:
        _community_warm_async(now)
    if data is None:
        return None
    with _COMMUNITY_SEV_LOCK:
        if _COMMUNITY_SEV_INDEX["ts"] != ts:
            sev_map = {}
            for b in data.get("bans") or []:
                sev = str(b.get("severity") or "").lower() if isinstance(b, dict) else ""
                if sev not in COMMUNITY_BADGE_SEV:
                    continue
                try:
                    sev_map[str(_host._plain_ip(ipaddress.ip_address(str(b.get("ip")))))] = sev
                except ValueError:
                    continue
            _COMMUNITY_SEV_INDEX.update(ts=ts, map=sev_map)
        return _COMMUNITY_SEV_INDEX["map"]


def add_community_severity(rows):
    """Sets row["community"] on each {ip: ...} row (in place)."""
    sev_map = community_severity_map()
    for r in rows:
        if sev_map is None:
            r["community"] = "unknown"
            continue
        try:
            ip = str(_host._plain_ip(ipaddress.ip_address(str(r.get("ip")))))
        except ValueError:
            ip = ""
        r["community"] = sev_map.get(ip, "none")
    return rows


# --- Community sharing registration (tuxwall.org) -------------------------
# Key-only registration so an install's deception evidence becomes
# "trusted" after TRUST_SECONDS (collector-side). These endpoints send
# ONLY the locally generated key - no IPs, no logs, nothing else.
# NOTE: the register URL is derived lazily (in _reporting_register_url)
# because REPORTING_DEFAULT_URL is defined further down in this file -
# computing it at module level caused a NameError crash loop.


def _reporting_register_url():
    """tuxwall.org /register endpoint, derived from the configured
    report URL so a custom reporting host carries over."""
    conf = load_reporting_conf()
    base = (conf.get("url") or REPORTING_DEFAULT_URL).rstrip("/")
    return base.rsplit("/", 1)[0] + "/register"


def _reporting_key():
    """The local install key, created on first use if needed."""
    conf = load_reporting_conf()
    if not conf["key"]:
        conf = ensure_reporting_key()
    return conf["key"]


def _register_post(body):
    """POST to tuxwall.org /register with the key in the JSON body (never
    in a URL - URLs end up in access logs). Goes through the reporting
    path's single send function. -> (http status, parsed dict)."""
    return _report_http_post(
        _reporting_register_url(), json.dumps(body).encode("utf-8"),
        {"Content-Type": "application/json", "User-Agent": "tuxwall-report/1.0",
         "X-Tuxwall-Version": _host.TUXWALL_VERSION},
        REPORTING_TIMEOUT)


def _registration_fields(data):
    return {"status": data.get("status") or "unknown",
            "approved": bool(data.get("approved")),
            "created": data.get("created"),
            "approved_at": data.get("approved_at"),
            "trusted_after": data.get("trusted_after")}


def community_reporting_status():
    """Is this install's key registered, and approved by the tuxwall.org
    admin (pending keys' reports are not published)? Pure lookup - nothing is
    reported or registered by this call."""
    key = _reporting_key()
    out = {"ok": True, "registered": False, "status": "unknown", "approved": False}
    try:
        code, data = _register_post({"key": key, "action": "status"})
        if code != 200 or not data.get("ok"):
            raise RuntimeError("HTTP %d: %s" % (code, data.get("error") or "lookup refused"))
        if data.get("found"):
            out["registered"] = True
            out.update(_registration_fields(data))
    except Exception as exc:
        out["warning"] = "tuxwall.org unreachable: %s" % exc
    _community_reg_store(out, key)
    return out


def community_reporting_register():
    """Register this install's key with tuxwall.org (it stays pending -
    unpublished - until the tuxwall.org admin approves it). Sends ONLY the
    key and the version."""
    key = _reporting_key()
    try:
        code, data = _register_post({"key": key, "version": _host.TUXWALL_VERSION})
        if not data.get("ok"):
            return {"ok": False, "error": data.get("error") or ("registration refused (HTTP %d)" % code)}
        _community_reg_store(dict(_registration_fields(data), ok=True, registered=True), key)
        return dict(_registration_fields(data), ok=True)
    except Exception as exc:
        return {"ok": False, "error": "tuxwall.org unreachable: %s" % exc}


# --- Community auto-ban (tuxwall.org intel -> local enforcement) ---------
# Optional mode for the Community Bans tab: when enabled, a background
# worker keeps EVERY listed community IP banned locally (90d decisions,
# tagged custom/local-ban, never reported). Diff-based: each pass only
# adds IPs that don't already have an active decision, and 90d expiry
# self-cleans IPs that fall off the community list.
COMMUNITY_AUTO_STATE = "/etc/tuxwall/community-auto.json"
COMMUNITY_AUTO_INTERVAL = 600   # seconds between sync passes
COMMUNITY_AUTO_BATCH = 800      # max cscli calls per pass (keeps passes short)
COMMUNITY_AUTO_LOCK = threading.Lock()


def _load_community_auto():
    state = {"enabled": False, "last_sync": 0, "last_pass_added": 0,
             "added_total": 0, "pending": 0, "list_truncated": False, "list_size": 0,
             "last_pass_removed": 0, "removed_total": 0, "removal_held": None,
             "last_good_size": 0, "shrink_since": 0, "tracked": 0}
    try:
        with open(COMMUNITY_AUTO_STATE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            for k in state:
                if k in data:
                    state[k] = data[k]
    except (OSError, ValueError):
        pass
    return state


def _save_community_auto(state):
    tmp = COMMUNITY_AUTO_STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    os.replace(tmp, COMMUNITY_AUTO_STATE)


def set_community_auto(enabled):
    """Toggle automatic community banning. Takes effect immediately (the
    worker wakes within ~30s; enabling forces a pass on the next tick)."""
    with COMMUNITY_AUTO_LOCK:
        state = _load_community_auto()
        state["enabled"] = bool(enabled)
        if enabled and not state.get("last_sync"):
            state["last_sync"] = 0  # force an immediate first pass
        _save_community_auto(state)
    return {"ok": True, "auto": state}


def _community_never_ban_ips():
    """Addresses this router depends on, which remote community intel must
    never ban locally: its configured DNS forwarders and NTP servers (the
    canary exemption set), its own interface addresses, default gateways,
    resolv.conf nameservers and APT mirror hosts. Read live each pass."""
    ips = set(_host._dec._infra_exempt_ips())
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True,
                             text=True, timeout=5).stdout
        for iface in json.loads(out or "[]"):
            for a in iface.get("addr_info", []):
                if a.get("local"):
                    ips.add(a["local"])
    except Exception:
        pass
    for fam in ("-4", "-6"):
        try:
            out = subprocess.run(["ip", "-j", fam, "route", "show", "default"],
                                 capture_output=True, text=True, timeout=5).stdout
            for gw in _wan.route_gateways(json.loads(out or "[]"), nexthops=False):
                ips.add(gw)
        except Exception:
            pass
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                m = re.match(r"\s*nameserver\s+([0-9a-fA-F:.]+)", line)
                if m:
                    ips.add(m.group(1))
    except OSError:
        pass
    hosts = set()
    for path in ["/etc/apt/sources.list"] + sorted(
            os.path.join("/etc/apt/sources.list.d", n)
            for n in (os.listdir("/etc/apt/sources.list.d")
                      if os.path.isdir("/etc/apt/sources.list.d") else [])):
        try:
            with open(path) as f:
                for line in f:
                    for m in re.finditer(r"https?://([A-Za-z0-9.-]+)", line):
                        hosts.add(m.group(1).lower())
        except OSError:
            continue
    for host in sorted(hosts)[:20]:
        try:
            out = subprocess.run(["getent", "ahosts", host], capture_output=True,
                                 text=True, timeout=3).stdout
            for ln in out.splitlines():
                ips.add(ln.split()[0])
        except Exception:
            continue
    clean = set()
    for ip in ips:
        try:
            clean.add(str(_host._plain_ip(ipaddress.ip_address(ip.split("%")[0]))))
        except ValueError:
            continue
    return clean


# Removals reach installs (2026-12-08, audit F5). community-auto bans use the
# same reason as the admin's own timed bans (custom/local-ban, origin
# cscli), so it keeps its own record of what it added
# (COMMUNITY_AUTO_ADDED: ip -> time added, 0600) and only ever deletes those
# decisions - by decision id, never `delete --ip` (that would also drop a
# honeypot/canary, CAPI, engine or manual decision of the same address).
# An IP leaves the record when the admin bans or unbans it himself. Bans
# made before the record existed (3.5.3) are not tracked: they expire
# within their 90 days. Safety: nothing is removed when the list fetch
# failed (stale copy), came back truncated/partial or empty, or shrank by
# more than COMMUNITY_AUTO_SHRINK_MAX against the last good size - then the
# removals are held (journal + a Dashboard-only alert) until the list
# recovers, or the smaller list has been stable for COMMUNITY_AUTO_SHRINK_HOLD.
COMMUNITY_AUTO_SHRINK_MAX = 0.20
COMMUNITY_AUTO_SHRINK_HOLD = 24 * 3600
COMMUNITY_AUTO_REMOVE_BATCH = 800
COMMUNITY_AUTO_CREATED_SLACK = 600   # decision created_at vs record time (s)
_COMMUNITY_ADDED_LOCK = threading.Lock()


def _community_auto_added_load():
    try:
        with open(_host.COMMUNITY_AUTO_ADDED) as f:
            data = json.load(f)
        ips = data.get("ips") if isinstance(data, dict) else None
        return {str(k): float(v) for k, v in (ips or {}).items()
                if isinstance(v, (int, float))}
    except (OSError, ValueError, TypeError):
        return {}


def _community_auto_added_save(ips):
    _write_private_json(_host.COMMUNITY_AUTO_ADDED, {"version": 1, "ips": ips})


def _community_auto_forget(ip):
    """The admin banned/unbanned `ip` himself: community-auto no longer
    owns a decision for it."""
    try:
        key = str(_host._plain_ip(ipaddress.ip_address(str(ip).strip())))
    except ValueError:
        return
    with _COMMUNITY_ADDED_LOCK:
        ips = _community_auto_added_load()
        if ips.pop(key, None) is not None:
            _community_auto_added_save(ips)


def _cscli_delete_decision(dec_id):
    try:
        proc = subprocess.run([_host._crowd.CROWDSEC_BIN, "decisions", "delete", "--id", str(int(dec_id))],
                              capture_output=True, text=True, timeout=_host._crowd.CROWDSEC_TIMEOUT)
    except Exception as exc:
        return False, str(exc)[:200]
    return proc.returncode == 0, (proc.stderr or proc.stdout or "").strip()[-200:]


def community_auto_removal_plan(data, decisions, keep, state, record, now=None):
    """Pure: which community-auto decisions to delete this pass.
    -> {"held": reason | None, "delete": [(ip, decision id)], "drop": [ip],
        "size": list size, "accept_size": bool}.
    data: build_community_bans() answer; decisions: active CrowdSec
    decisions; keep: IPs the current list still wants banned here."""
    now = now or time.time()
    bans = data.get("bans") or []
    size = len(bans)
    out = {"held": None, "delete": [], "drop": [], "size": size, "accept_size": False}
    last = int(state.get("last_good_size") or 0)
    if not data.get("ok") or data.get("stale"):
        out["held"] = "the community list could not be fetched (serving a stale copy)"
    elif data.get("truncated") or size >= COMMUNITY_BANS_PAGE * COMMUNITY_BANS_MAX_PAGES:
        out["held"] = "the community list came back truncated"
    elif size == 0:
        out["held"] = "the community list came back empty"
    elif last and size < last * (1 - COMMUNITY_AUTO_SHRINK_MAX):
        since = float(state.get("shrink_since") or 0) or now
        if now - since < COMMUNITY_AUTO_SHRINK_HOLD:
            out["held"] = ("the community list shrank from %d to %d IPs (more than %d%% in one go)"
                           % (last, size, int(COMMUNITY_AUTO_SHRINK_MAX * 100)))
            return out
        out["accept_size"] = True     # the smaller list has been stable for a day
    else:
        out["accept_size"] = True
    if out["held"]:
        return out
    by_ip = {}
    for d in decisions or []:
        if (d.get("ip") and d.get("type") == "ban" and d.get("origin") == "cscli"
                and d.get("scenario") == _host._crowd.CUSTOM_LOCAL_BAN_REASON and d.get("id") is not None):
            by_ip.setdefault(d["ip"], []).append(d)
    for ip, added in sorted(record.items()):
        if ip in keep:
            continue
        mine = [d for d in by_ip.get(ip, [])
                if (_host._parse_iso(d.get("created")) or 0) >= added - COMMUNITY_AUTO_CREATED_SLACK]
        if mine:
            out["delete"].extend((ip, d["id"]) for d in mine)
        elif now - added > 3600:
            out["drop"].append(ip)      # already gone (expired / removed by hand)
    return out


class CommunityAutoWorker(threading.Thread):
    """Keeps local 90d bans in sync with the community ban list."""

    def __init__(self):
        super().__init__(name="community-auto", daemon=True)

    def run(self):
        while True:
            try:
                state = _load_community_auto()
                if state["enabled"] and time.time() - state["last_sync"] >= COMMUNITY_AUTO_INTERVAL:
                    self._pass()
            except Exception:
                pass
            time.sleep(30)

    def _pass(self, dry_run=False):
        """One sync pass: add missing medium+ bans, remove the ones this
        worker added whose IPs left the list. dry_run: change nothing,
        return what the pass would do."""
        data = build_community_bans()   # cached (10-min TTL) - shared with UI
        cs = _host._crowd.build_crowdsec()
        if not data.get("ok") or not cs.get("ok"):
            return  # unreachable or crowdsec down: retry next tick
        banned = set()
        for d in cs.get("decisions", []):
            if d.get("ip") and d.get("type") != "unban":
                banned.add(d["ip"])
        published = []
        for r in data.get("protected") or []:
            try:
                published.append(ipaddress.ip_network(str(r)))
            except ValueError:
                continue
        # paging stopped at COMMUNITY_BANS_MAX_PAGES while the collector
        # had more rows, or the collector itself cut the list
        truncated = bool(data.get("truncated")) or (
            len(data.get("bans") or []) >= COMMUNITY_BANS_PAGE * COMMUNITY_BANS_MAX_PAGES)
        missing = []
        keep = set()
        skipped_cf = 0
        skipped_low = 0
        skipped_infra = 0
        skipped_allowlist = 0
        try:
            never_ban = _community_never_ban_ips()
        except Exception:
            never_ban = set()
        for b in data.get("bans", []):
            if not (isinstance(b, dict) and b.get("ip")):
                continue
            try:
                b = dict(b, ip=str(_host._plain_ip(ipaddress.ip_address(str(b["ip"])))))
            except ValueError:
                continue
            # Never ban an address this router itself depends on (its DNS
            # forwarders, NTP, gateway, own IPs, APT mirrors) - the static
            # protected ranges only cover the big public providers.
            if b["ip"] in never_ban:
                skipped_infra += 1
                continue
            if _host._crowd._allowlist_match(b["ip"]):
                skipped_allowlist += 1
                continue
            # 2026-11-09 audit: the feed publishes single-reporter LOW
            # entries (the deception gate trusts self-attested evidence
            # classes). Enforce medium+ only - a forged report must clear
            # the multi-reporter trust floor to reach installs via
            # community-auto.
            if str(b.get("severity") or "low").lower() in ("low", "info"):
                skipped_low += 1
                continue
            if _host._ip_in_protected(b["ip"], community=True):
                skipped_cf += 1     # never ban protected infra from remote intel
                continue
            if published and _host._ip_in_published(b["ip"], published):
                skipped_cf += 1     # collector-published range (3.2.4)
                continue
            keep.add(b["ip"])
            if b["ip"] not in banned:
                missing.append(b["ip"])
        with _COMMUNITY_ADDED_LOCK:
            record = _community_auto_added_load()
        plan = community_auto_removal_plan(data, cs.get("decisions", []), keep,
                                           _load_community_auto(), record)
        if dry_run:
            return {"would_add": min(len(missing), COMMUNITY_AUTO_BATCH), "missing": len(missing),
                    "tracked": len(record), "held": plan["held"],
                    "would_remove_decisions": len(plan["delete"][:COMMUNITY_AUTO_REMOVE_BATCH]),
                    "would_remove_ips": len({ip for ip, _ in plan["delete"]}),
                    "would_drop_stale_records": len(plan["drop"]), "list_size": plan["size"]}
        added = 0
        newly = []
        for ip in missing[:COMMUNITY_AUTO_BATCH]:
            result = _host._crowd.ban_crowdsec_ip(ip, "90d", soft_invalidate=True, owner="community-auto")
            if result.get("ok"):
                added += 1
                newly.append(ip)
        removed, failed = set(), 0
        for ip, dec_id in plan["delete"][:COMMUNITY_AUTO_REMOVE_BATCH]:
            ok, err = _cscli_delete_decision(dec_id)
            if ok:
                removed.add(ip)
            else:
                failed += 1
                print("[community-auto] could not remove decision %s: %s" % (dec_id, err), flush=True)
        if removed:
            _host._crowd._invalidate_crowdsec_decisions_cache(soft=True)
            print("[community-auto] removed %d delisted IP(s) this worker had banned" % len(removed),
                  flush=True)
        with _COMMUNITY_ADDED_LOCK:
            record = _community_auto_added_load()
            t = time.time()
            for ip in newly:
                record[ip] = t
            for ip in list(removed) + plan["drop"]:
                record.pop(ip, None)
            _community_auto_added_save(record)
        with COMMUNITY_AUTO_LOCK:
            state = _load_community_auto()
            if plan["held"] != state.get("removal_held"):
                print("[community-auto] removals %s" % (
                    "held: " + plan["held"] if plan["held"] else "resumed"), flush=True)
            state["removal_held"] = plan["held"]
            if plan["held"] and "shrank" in plan["held"]:
                state["shrink_since"] = state.get("shrink_since") or time.time()
            elif plan["accept_size"]:
                state["shrink_since"] = 0
                state["last_good_size"] = plan["size"]
            state["last_pass_removed"] = len(removed)
            state["removed_total"] = (state.get("removed_total") or 0) + len(removed)
            state["tracked"] = len(record)
            state["last_sync"] = time.time()
            state["last_pass_added"] = added
            state["added_total"] = (state.get("added_total") or 0) + added
            state["skipped_cf"] = skipped_cf
            state["skipped_low"] = skipped_low
            state["skipped_infra"] = skipped_infra
            state["skipped_allowlist"] = skipped_allowlist
            state["pending"] = max(0, len(missing) - added)
            state["list_truncated"] = truncated
            state["list_size"] = len(data.get("bans") or [])
            _save_community_auto(state)


_COMMUNITY_AUTO = None
_COMMUNITY_AUTO_LOCK2 = threading.Lock()


def get_community_auto_worker():
    global _COMMUNITY_AUTO
    with _COMMUNITY_AUTO_LOCK2:
        if _COMMUNITY_AUTO is None:
            _COMMUNITY_AUTO = CommunityAutoWorker()
            _COMMUNITY_AUTO.start()
        return _COMMUNITY_AUTO


# --- Community ban reporting (tuxwall.org) --------------------------------
# Deception catches (honeypot + canary) are reported to the tuxwall.org
# collector, which aggregates them into the public community ban list. The
# per-install key in /etc/tuxwall/reporting.json is what lets the collector
# count *distinct* reporting installs for severity; the key is only ever sent
# over HTTPS and hashed server-side (never stored in plaintext).
#
# 2026-11-19 (deception phase 1):
#   - reporting.json "enabled" is honoured (absent = on, the historical
#     behaviour); off means nothing is queued or sent.
#   - the file holds the key: written atomically, root 0600, and only when
#     the settings change (the per-report status lives in the queue state).
#   - every report goes through a persistent retry queue
#     (/var/lib/tuxwall/report-queue.json, no key inside): network errors,
#     429 and 5xx retry with exponential backoff; refusals (4xx) are dropped.
#   - reporting_status() is the one summary for the settings UI.
REPORTING_CONF_FILE = "/etc/tuxwall/reporting.json"
REPORTING_DEFAULT_URL = "https://tuxwall.org/report"
REPORTING_TIMEOUT = 10
REPORT_QUEUE_MAX = 2000              # queued reports kept at most (oldest dropped)
REPORT_QUEUE_MAX_AGE = 7 * 86400     # stale evidence is dropped, not sent late
REPORT_RETRY_BASE = 30               # seconds; doubles per attempt
REPORT_RETRY_MAX = 3600
REPORT_BATCH = 25                    # sends per worker pass
REPORT_PAUSE_MAX_AGE = 1800
_report_status_lock = threading.Lock()


def load_reporting_conf():
    conf = {
        "enabled": True,
        "url": REPORTING_DEFAULT_URL,
        "key": "",
    }
    try:
        with open(REPORTING_CONF_FILE, "r") as f:
            data = json.load(f)
        if isinstance(data, dict):
            conf["enabled"] = bool(data.get("enabled", True))
            url = str(data.get("url") or "").strip().rstrip("/")
            if url:
                conf["url"] = url
            conf["key"] = str(data.get("key") or "")
    except (OSError, ValueError):
        pass
    return conf


def _mask_key(key):
    if len(key) > 8:
        return key[:4] + "****" + key[-4:]
    return "****" if key else ""


def _write_private_json(path, data):
    """Atomic root-only write: temp file (mkstemp = 0600) in the same
    directory, fsync, rename. The reporting key never sits in a 0644 file
    or a half-written one."""
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _save_reporting_conf(conf):
    """Persist the reporting settings (enabled/url/key) atomically, 0600."""
    data = {"enabled": bool(conf.get("enabled", True)),
            "url": str(conf.get("url") or REPORTING_DEFAULT_URL),
            "key": str(conf.get("key") or "")}
    _write_private_json(REPORTING_CONF_FILE, data)
    return data


REPORT_CATEGORIES = ["ssh", "rdp", "bruteforce", "scan", "web", "spam", "dos",
                     "malware", "manual", "blocklist", "other"]


def report_category_for(reason, source):
    """Structured AbuseIPDB-style category sent with each ban report so the
    tuxwall.org report card can aggregate abuse types, not just free text."""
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


def ensure_reporting_key():
    """Create the anonymous per-install reporting key on first use."""
    with _report_status_lock:
        conf = load_reporting_conf()
        if conf["key"]:
            return conf
        conf["key"] = secrets.token_hex(16)
        try:
            _save_reporting_conf(conf)
        except OSError as exc:
            print("[report] could not save the reporting key: %r" % (exc,), flush=True)
        return conf


def set_reporting_enabled(enabled):
    """The real off switch (dashboard: Deception / Community Bans settings).
    Off: new catches are not queued and nothing is sent; reports already
    queued are HELD (not sent, not discarded - they still age out after
    REPORT_QUEUE_MAX_AGE). On again: the held queue resumes at once."""
    with _report_status_lock:
        conf = load_reporting_conf()
        conf["enabled"] = bool(enabled)
        _save_reporting_conf(conf)
    if enabled:
        _report_q_load()
        with REPORT_Q_LOCK:
            pending = bool(REPORT_Q["items"])
        if pending:
            _report_worker_ensure()
            REPORT_Q_WAKE.set()
    return reporting_status()


# --- report queue -------------------------------------------------------------
REPORT_Q = {"loaded": False, "items": [], "stats": {}}
REPORT_Q_LOCK = threading.RLock()
REPORT_Q_WAKE = threading.Event()
_REPORT_WORKER = {"thread": None}


def _report_q_default_stats():
    return {"last_report": None, "last_error": None, "last_error_at": None,
            "sent_total": 0, "refused_total": 0, "dropped_total": 0,
            "retries_total": 0, "sent_recent": []}


def _report_q_load():
    with REPORT_Q_LOCK:
        if REPORT_Q["loaded"]:
            return
        items, stats = [], _report_q_default_stats()
        try:
            with open(_host.REPORT_QUEUE_FILE) as f:
                data = json.load(f)
            if isinstance(data, dict):
                items = [i for i in (data.get("items") or [])
                         if isinstance(i, dict) and isinstance(i.get("payload"), dict)]
                if isinstance(data.get("stats"), dict):
                    stats.update(data["stats"])
        except (OSError, ValueError):
            pass
        # the legacy last-report fields lived in reporting.json
        if stats.get("last_report") is None:
            try:
                with open(REPORTING_CONF_FILE) as f:
                    old = json.load(f)
                if isinstance(old, dict):
                    stats["last_report"] = old.get("last_report")
                    stats["last_error"] = old.get("last_error")
            except (OSError, ValueError):
                pass
        REPORT_Q.update(loaded=True, items=items[-REPORT_QUEUE_MAX:], stats=stats)


def _report_q_save():
    """Persist the queue + counters (never the key). Caller holds the lock."""
    now = time.time()
    st = REPORT_Q["stats"]
    st["sent_recent"] = [t for t in (st.get("sent_recent") or [])
                         if isinstance(t, (int, float)) and now - t < 86400][-5000:]
    try:
        _write_private_json(_host.REPORT_QUEUE_FILE, {"version": 1, "items": REPORT_Q["items"],
                                                "stats": st})
    except OSError as exc:
        print("[report] queue save failed: %r" % (exc,), flush=True)


def _report_q_prune_stale(now=None):
    """Drop queued reports older than REPORT_QUEUE_MAX_AGE (stale evidence
    is never sent late, e.g. after a long switch-off). -> count dropped."""
    now = now or time.time()
    cutoff = now - REPORT_QUEUE_MAX_AGE
    with REPORT_Q_LOCK:
        items = REPORT_Q["items"]
        keep = [i for i in items if float(i.get("created") or now) >= cutoff]
        n = len(items) - len(keep)
        if n:
            REPORT_Q["items"] = keep
            st = REPORT_Q["stats"]
            st["dropped_total"] = int(st.get("dropped_total") or 0) + n
            st["last_error"] = "%d queued report(s) older than %d days dropped" % (
                n, REPORT_QUEUE_MAX_AGE // 86400)
            st["last_error_at"] = now
            _report_q_save()
    return n


def _report_q_drop_allowlisted(now=None):
    """Drop queued reports whose IP was allowlisted after it was queued
    (the enqueue path already refuses allowlisted IPs). -> count dropped."""
    with REPORT_Q_LOCK:
        ips = {str((i.get("payload") or {}).get("ip") or "") for i in REPORT_Q["items"]}
    if not ips:
        return 0
    allowed = {ip for ip in ips if ip and _host._crowd._allowlist_match(ip)}
    if not allowed:
        return 0
    with REPORT_Q_LOCK:
        items = REPORT_Q["items"]
        keep = [i for i in items if str((i.get("payload") or {}).get("ip") or "") not in allowed]
        n = len(items) - len(keep)
        if n:
            REPORT_Q["items"] = keep
            st = REPORT_Q["stats"]
            st["dropped_total"] = int(st.get("dropped_total") or 0) + n
            _report_q_save()
    if n:
        print("[report-queue] dropped %d queued report(s): IP now in a CrowdSec allowlist" % n,
              flush=True)
    return n


def _report_payload(ip, hits=0, reason="", source="", category="", suricata=None):
    """The report body WITHOUT the key (the key is added at send time, so
    the persisted queue never holds it). None for a non-global address."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    if not addr.is_global or addr.is_multicast:
        return None
    payload = {
        "ip": str(addr),
        "hits": max(0, int(hits or 0)),
        "reason": (reason or "")[:96],
        "source": (source or "")[:24] or "tuxwall",
        "category": (category if category in REPORT_CATEGORIES
                     else report_category_for(reason, source)),
    }
    # Suricata signatures observed from this IP (top 5, sanitized) —
    # rendered on the tuxwall.org report card. Bounded so a hostile or
    # buggy caller can't inflate the ingest payload.
    if isinstance(suricata, list):
        clean = []
        for item in suricata[:5]:
            if not isinstance(item, dict):
                continue
            sig = str(item.get("sig") or "").strip()[:120]
            if not sig:
                continue
            try:
                count = max(1, min(1000000, int(item.get("count") or 1)))
            except (TypeError, ValueError):
                count = 1
            try:
                sid = int(item.get("sid") or 0)
            except (TypeError, ValueError):
                sid = 0
            clean.append({"sig": sig, "count": count, "sid": sid})
        if clean:
            payload["suricata"] = clean
    return payload


def _report_enqueue(payload, now=None):
    """Queue one report (persisted) and wake the sender. Returns a status
    dict; nothing is queued while reporting is switched off."""
    if not payload:
        return {"ok": False, "reason": "invalid or non-global ip"}
    if not load_reporting_conf()["enabled"]:
        return {"ok": False, "reason": "community reporting is switched off"}
    now = now or time.time()
    _report_q_load()
    with REPORT_Q_LOCK:
        items = REPORT_Q["items"]
        for it in items:
            p = it["payload"]
            if p.get("ip") == payload["ip"] and p.get("source") == payload["source"]:
                p["hits"] = max(int(p.get("hits") or 0), int(payload.get("hits") or 0))
                return {"ok": True, "queued": True, "merged": True, "id": it["id"]}
        item = {"id": secrets.token_hex(6), "payload": payload, "created": now,
                "attempts": 0, "next_try": now, "last_error": None}
        items.append(item)
        dropped = 0
        cutoff = now - REPORT_QUEUE_MAX_AGE
        keep = [i for i in items if float(i.get("created") or now) >= cutoff]
        dropped += len(items) - len(keep)
        if len(keep) > REPORT_QUEUE_MAX:
            dropped += len(keep) - REPORT_QUEUE_MAX
            keep = keep[-REPORT_QUEUE_MAX:]
        REPORT_Q["items"] = keep
        if dropped:
            REPORT_Q["stats"]["dropped_total"] = int(REPORT_Q["stats"].get("dropped_total") or 0) + dropped
        _report_q_save()
    _report_worker_ensure()
    REPORT_Q_WAKE.set()
    return {"ok": True, "queued": True, "id": item["id"]}


def _report_http_post(url, body, headers, timeout):
    """The only network call of the reporting path (tests replace it).
    Returns (http status, parsed JSON dict or {})."""
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(65536)
            code = resp.status
    except urllib.error.HTTPError as exc:
        code = exc.code
        try:
            raw = exc.read(65536)
        except Exception:
            raw = b""
    try:
        parsed = json.loads((raw or b"{}").decode("utf-8", "replace") or "{}")
    except ValueError:
        parsed = {}
    return code, parsed if isinstance(parsed, dict) else {}


def _report_send_one(item, conf):
    """-> ("sent" | "retry" | "refused", detail). Transient failures
    (network, timeouts, 429, 5xx) retry; a 4xx refusal (invalid, protected,
    revoked key, version) is final."""
    body = dict(item["payload"], key=conf["key"])
    try:
        code, parsed = _report_http_post(
            conf["url"], json.dumps(body).encode("utf-8"),
            {"Content-Type": "application/json", "User-Agent": "tuxwall-report/1.0",
             "X-Tuxwall-Version": _host.TUXWALL_VERSION},
            REPORTING_TIMEOUT)
    except Exception as exc:
        return "retry", ("network: %s" % (exc,))[:200]
    err = str(parsed.get("error") or "")[:160]
    if 200 <= code < 300:
        if parsed.get("ok"):
            return "sent", ("duplicate" if parsed.get("duplicate") else "accepted")
        return "refused", ("HTTP %d: %s" % (code, err or "not ok"))[:200]
    if code == 429 or code >= 500:
        return "retry", ("HTTP %d: %s" % (code, err))[:200]
    return "refused", ("HTTP %d: %s" % (code, err))[:200]


def _report_backoff(attempts):
    delay = min(REPORT_RETRY_MAX, REPORT_RETRY_BASE * (2 ** max(0, attempts - 1)))
    return delay + secrets.randbelow(max(1, int(delay // 5) + 1))


def _report_q_paused(now=None):
    try:
        age = (now or time.time()) - os.stat(_host.REPORT_PAUSE_FILE).st_mtime
    except OSError:
        return False
    return age < REPORT_PAUSE_MAX_AGE


def _report_q_process(now=None, limit=REPORT_BATCH):
    """Send every due item once (oldest first). Returns {sent, retry,
    refused, discarded, left, paused}. Never raises."""
    now = now or time.time()
    out = {"sent": 0, "retry": 0, "refused": 0, "discarded": 0, "left": 0,
           "paused": False, "held": False}
    _report_q_load()
    out["discarded"] = _report_q_prune_stale(now) + _report_q_drop_allowlisted(now)
    conf = load_reporting_conf()
    if not conf["enabled"]:
        # switched off: hold what is queued (sent when switched back on)
        out["held"] = True
        with REPORT_Q_LOCK:
            out["left"] = len(REPORT_Q["items"])
        return out
    if _report_q_paused(now):
        out["paused"] = True
        with REPORT_Q_LOCK:
            out["left"] = len(REPORT_Q["items"])
        return out
    with REPORT_Q_LOCK:
        due = [dict(i) for i in REPORT_Q["items"]
               if float(i.get("next_try") or 0) <= now][:limit]
    if due and not conf["key"]:
        conf = ensure_reporting_key()
    for item in due:
        result, detail = _report_send_one(item, conf)
        if result == "refused" and load_reporting_conf()["key"] != conf["key"]:
            # the key was rotated while this pass ran (old key revoked):
            # resend with the new key instead of dropping the report
            result, detail = "retry", "reporting key rotated - resending with the new key"
        t = time.time()
        with REPORT_Q_LOCK:
            st = REPORT_Q["stats"]
            live = next((i for i in REPORT_Q["items"] if i["id"] == item["id"]), None)
            if result == "sent":
                out["sent"] += 1
                st["last_report"] = t
                st["sent_total"] = int(st.get("sent_total") or 0) + 1
                st.setdefault("sent_recent", []).append(t)
                # a delivery resolves an earlier transient ("will retry")
                # error; refusals and drops stay visible
                if str(st.get("last_error") or "").endswith("(will retry)"):
                    st["last_error"] = st["last_error_at"] = None
                if live is not None:
                    REPORT_Q["items"].remove(live)
            elif result == "refused":
                out["refused"] += 1
                st["refused_total"] = int(st.get("refused_total") or 0) + 1
                st["last_error"] = "%s (%s, not retried)" % (detail, item["payload"].get("ip"))
                st["last_error_at"] = t
                if live is not None:
                    REPORT_Q["items"].remove(live)
            else:
                out["retry"] += 1
                st["retries_total"] = int(st.get("retries_total") or 0) + 1
                st["last_error"] = "%s (will retry)" % detail
                st["last_error_at"] = t
                if live is not None:
                    live["attempts"] = int(live.get("attempts") or 0) + 1
                    live["last_error"] = detail
                    live["next_try"] = t + _report_backoff(live["attempts"])
            _report_q_save()
    with REPORT_Q_LOCK:
        out["left"] = len(REPORT_Q["items"])
    return out


def _report_q_next_due():
    with REPORT_Q_LOCK:
        if not REPORT_Q["items"]:
            return None
        return min(float(i.get("next_try") or 0) for i in REPORT_Q["items"])


def _report_worker_loop():
    _report_q_load()
    while True:
        try:
            _report_q_process()
        except Exception as exc:
            print("[report] worker pass failed: %r" % (exc,), flush=True)
        nxt = _report_q_next_due()
        wait = 300.0 if nxt is None else max(1.0, min(300.0, nxt - time.time()))
        if nxt is not None and _report_q_paused():
            wait = 10.0
        if nxt is not None and not load_reporting_conf()["enabled"]:
            wait = 300.0      # held while switched off; switching on wakes us
        REPORT_Q_WAKE.wait(wait)
        REPORT_Q_WAKE.clear()


def _report_worker_ensure():
    with REPORT_Q_LOCK:
        t = _REPORT_WORKER["thread"]
        if t is not None and t.is_alive():
            return t
        t = threading.Thread(target=_report_worker_loop, name="report-queue", daemon=True)
        t.start()
        _REPORT_WORKER["thread"] = t
    return t


def reporting_status():
    """Local reporting state in one place (phase 3: settings + queue UI):
    switch, key present (never the key), URL, last report / error, 24 h
    count, queue length and next retry."""
    conf = load_reporting_conf()
    _report_q_load()
    now = time.time()
    with REPORT_Q_LOCK:
        st = dict(REPORT_Q["stats"])
        items = list(REPORT_Q["items"])
    nxt = min((float(i.get("next_try") or 0) for i in items), default=None)
    return {
        "enabled": conf["enabled"],
        "key_present": bool(conf["key"]),
        "url": conf["url"],
        "last_report": st.get("last_report"),
        "last_error": st.get("last_error"),
        "last_error_at": st.get("last_error_at"),
        "sent_24h": len([t for t in (st.get("sent_recent") or [])
                         if isinstance(t, (int, float)) and now - t < 86400]),
        "sent_total": int(st.get("sent_total") or 0),
        "refused_total": int(st.get("refused_total") or 0),
        "dropped_total": int(st.get("dropped_total") or 0),
        "paused": _report_q_paused(now),
        "held": bool(items) and not conf["enabled"],
        "queue_length": len(items),
        "queue_retrying": len([i for i in items if int(i.get("attempts") or 0) > 0]),
        "next_retry": nxt,
        "worker_alive": bool(_REPORT_WORKER["thread"] and _REPORT_WORKER["thread"].is_alive()),
    }


def report_ban_to_org(ip, hits=0, reason="", source="", category="",
                      suricata=None):
    """Queue a ban report for tuxwall.org (sent by the report-queue worker,
    retried on failure). Never raises; returns a status dict."""
    try:
        if not load_reporting_conf()["enabled"]:
            return {"ok": False, "reason": "community reporting is switched off"}
        return _report_enqueue(_report_payload(ip, hits, reason, source, category, suricata))
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}


# --- Community settings (Security > Deception + CrowdSec > Community Bans) ----
# One lightweight view of the two community switches, shared by both pages:
#   reporting - this install's deception catches -> tuxwall.org (reporting.json)
#   auto_ban  - the tuxwall.org list -> local CrowdSec bans (community-auto.json)
# Built from local state only: never downloads the ban list. The key's
# approval state (pending / approved / revoked) comes from a cached
# POST /register {"action": "status"} lookup refreshed in the background.
# Changes are audited with the dashboard user.
COMMUNITY_AUDIT_LOG = "/var/log/tuxwall/community-settings-audit.log"
COMMUNITY_REG_TTL = 600        # cached approval status after a good lookup (s)
COMMUNITY_REG_RETRY = 120      # ... after a failed one
COMMUNITY_REG_MIN_GAP = 20     # forced re-checks at most this often
COMMUNITY_REG = {"data": None, "fp": None, "ts": 0.0, "ok": False, "running": False,
                 "error": None}
COMMUNITY_REG_LOCK = threading.Lock()
COMMUNITY_SETTINGS_KEYS = ("reporting_enabled", "auto_ban")


def _reporting_key_fp(key):
    return hashlib.sha256((key or "").encode("utf-8")).hexdigest()[:16] if key else None


def _community_reg_store(out, key):
    """Remember a status lookup result (called by community_reporting_status)."""
    with COMMUNITY_REG_LOCK:
        if out.get("warning"):
            COMMUNITY_REG.update(ts=time.time(), ok=False, error=str(out["warning"])[:200])
        else:
            COMMUNITY_REG.update(data=dict(out), fp=_reporting_key_fp(key), ts=time.time(),
                                 ok=True, error=None)


def _community_reg_refresh():
    try:
        community_reporting_status()
    except Exception as exc:
        with COMMUNITY_REG_LOCK:
            COMMUNITY_REG.update(ts=time.time(), ok=False, error=str(exc)[:200])
    finally:
        with COMMUNITY_REG_LOCK:
            COMMUNITY_REG["running"] = False


def community_registration(force=False):
    """Cached approval state of this install's reporting key. A stale cache
    starts one background lookup and answers with what is known (checking
    = True meanwhile). No key yet: nothing is looked up (the first report
    creates and registers it)."""
    key = load_reporting_conf()["key"]
    if not key:
        return {"registered": False, "status": "unknown", "approved": False,
                "checked_at": None, "checking": False, "error": None, "key_present": False}
    fp = _reporting_key_fp(key)
    now = time.time()
    with COMMUNITY_REG_LOCK:
        if COMMUNITY_REG["fp"] not in (None, fp):        # key rotated: forget
            COMMUNITY_REG.update(data=None, fp=None, ts=0.0, ok=False, error=None)
        age = now - COMMUNITY_REG["ts"]
        ttl = COMMUNITY_REG_TTL if COMMUNITY_REG["ok"] else COMMUNITY_REG_RETRY
        stale = (COMMUNITY_REG["data"] is None and COMMUNITY_REG["ts"] == 0.0) or age >= ttl \
            or (force and age >= COMMUNITY_REG_MIN_GAP)
        start = stale and not COMMUNITY_REG["running"]
        if start:
            COMMUNITY_REG["running"] = True
        data = dict(COMMUNITY_REG["data"] or {})
        checked = COMMUNITY_REG["ts"] if COMMUNITY_REG["data"] is not None else None
        error = COMMUNITY_REG["error"]
        running = COMMUNITY_REG["running"]
    if start:
        try:
            threading.Thread(target=_community_reg_refresh, name="community-reg",
                             daemon=True).start()
        except RuntimeError:
            with COMMUNITY_REG_LOCK:
                COMMUNITY_REG["running"] = False
            running = False
    status = str(data.get("status") or "unknown")
    if status not in ("pending", "approved", "revoked"):
        status = "unknown"
    return {"registered": bool(data.get("registered")), "status": status,
            "approved": bool(data.get("approved")) and status == "approved",
            "approved_at": data.get("approved_at"), "created": data.get("created"),
            "checked_at": checked, "checking": running, "error": error, "key_present": True}


def community_settings_view(force_status=False):
    """GET /api/community/settings (admin): both switches + reporting status."""
    rs = reporting_status()
    reg = community_registration(force_status)
    auto = _load_community_auto()
    return {
        "ok": True,
        "reporting": {
            "enabled": bool(rs["enabled"]),
            "registered": reg["registered"],
            "status": reg["status"],
            "approved": reg["approved"],
            "approved_at": reg.get("approved_at"),
            "key_present": reg["key_present"],
            "status_checked_at": reg["checked_at"],
            "status_checking": reg["checking"],
            "status_error": reg["error"],
            "last_report": rs["last_report"],
            "last_error": rs["last_error"],
            "last_error_at": rs["last_error_at"],
            "reported_24h": rs["sent_24h"],
            "queue": {
                "pending": rs["queue_length"],
                "retrying": rs["queue_retrying"],
                "sent": rs["sent_total"],
                "failed": rs["refused_total"],
                "dropped": rs["dropped_total"],
                "next_retry": rs["next_retry"],
                "paused": rs["paused"],
                "held": rs["held"],
            },
        },
        "auto_ban": {
            "enabled": bool(auto.get("enabled")),
            "last_sync": auto.get("last_sync") or None,
            "added_total": int(auto.get("added_total") or 0),
            "last_pass_added": int(auto.get("last_pass_added") or 0),
            "pending": int(auto.get("pending") or 0),
            "list_size": int(auto.get("list_size") or 0),
            "list_truncated": bool(auto.get("list_truncated")),
            "removed_total": int(auto.get("removed_total") or 0),
            "last_pass_removed": int(auto.get("last_pass_removed") or 0),
            "removal_held": auto.get("removal_held") or None,
            "tracked": int(auto.get("tracked") or 0),
        },
    }


def _community_audit(who, client, changes):
    entry = {"ts": round(time.time(), 3), "user": who or "?", "client": client or "",
             "changes": changes}
    print("[community] settings by %s: %s" % (entry["user"], json.dumps(changes)), flush=True)
    try:
        os.makedirs(os.path.dirname(COMMUNITY_AUDIT_LOG), exist_ok=True)
        fd = os.open(COMMUNITY_AUDIT_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        with os.fdopen(fd, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError as exc:
        print("[community] audit write failed: %r" % (exc,), flush=True)


def community_settings_update(body, identity, client=""):
    """POST /api/community/settings {reporting_enabled?, auto_ban?} (admin).
    Strict booleans, at least one known key; every request is audited with
    the dashboard user (old -> new per key, unchanged values included).
    Raises ValueError on bad input."""
    if not isinstance(body, dict) or not body:
        raise ValueError("send reporting_enabled and/or auto_ban (true/false)")
    unknown = sorted(k for k in body if k not in COMMUNITY_SETTINGS_KEYS)
    if unknown:
        raise ValueError("unknown setting: %s" % ", ".join(unknown)[:120])
    for k in body:
        if not isinstance(body[k], bool):
            raise ValueError("%s must be true or false" % k)
    changes = {}
    if "reporting_enabled" in body:
        old = bool(load_reporting_conf()["enabled"])
        new = body["reporting_enabled"]
        if new != old:
            set_reporting_enabled(new)
        changes["reporting_enabled"] = {"from": old, "to": new}
    if "auto_ban" in body:
        old = bool(_load_community_auto().get("enabled"))
        new = body["auto_ban"]
        if new != old:
            res = set_community_auto(new)
            if not res.get("ok"):
                raise RuntimeError("community auto-ban could not be saved")
        changes["auto_ban"] = {"from": old, "to": new}
    _community_audit((identity or {}).get("username"), client, changes)
    out = community_settings_view()
    out["changed"] = sorted(k for k, v in changes.items() if v["from"] != v["to"])
    return out


# --- Community reporting policy ---------------------------------------------
# tuxwall.org receives deception evidence ONLY: canary and honeypot catches
# (a completed handshake to a service that does not exist - zero
# false-positive potential). Manual actions - local timed bans, custom
# blocklist adds, CLI decisions - are NEVER reported: they carry user
# judgment, and one bad ban (someone blocking Netflix "thinking it was an
# attacker") must never be able to break services on every install
# pulling the community list. The states/helpers below remain for the
# (removed) engine/CLI decision watcher; kept so old state files and any
# future watcher skip-list stay consistent with that policy.
BAN_REPORT_LOCK = threading.Lock()
BAN_REPORT_INTERVAL = 60
BAN_REPORT_SKIP_REASONS = ("honeypot/",          # reported at ban time
                           "custom/custom-blocklist",  # ditto (blocklist add)
                           "manual ban")         # ditto (dashboard manual ban)
BAN_REPORT_SOURCES = ("crowdsec", "cscli")  # cscli covers CLI-made bans;
                                           # "capi" excluded: those IPs came
                                           # FROM community lists (circular)


def _load_reported_ban_ids():
    try:
        with open(_host.BAN_REPORT_STATE, "r") as f:
            data = json.load(f)
        if isinstance(data, list):
            ids = [int(i) for i in data if str(i).isdigit()]
            return set(ids[-20000:])
    except (OSError, ValueError):
        pass
    return set()


def _save_reported_ban_ids(ids):
    os.makedirs(os.path.dirname(_host.BAN_REPORT_STATE), exist_ok=True)
    tmp = _host.BAN_REPORT_STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(sorted(ids)[-20000:], f)
    os.replace(tmp, _host.BAN_REPORT_STATE)


# NOTE: engine/CLI CrowdSec decisions are deliberately NOT reported.
# Manual and engine bans carry contributor judgment (only as good as the
# person banning; one bad ban pollutes every install pulling the list).
# Deception catches carry their own evidence - a completed handshake to a
# service that does not exist - so they are the only community data.
# The watcher that reported engine/CLI decisions was removed with this.
