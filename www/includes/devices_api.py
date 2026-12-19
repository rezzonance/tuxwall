"""Devices: the API side of tuxwall-devicewatch - role-filtered views of the
engine's state, the admin overlays (names, "expected" marks), the WireGuard
peer snapshot the engine reads, device quarantine and the device alerts sent
through the incident channels. Moved out of api_server.py unchanged (3.6.0
split): api_server.py serves the /api/devices routes, starts the snapshot and
monitor threads from main() and builds the integration summary from here.

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__). The paths built from BLOCKLIST_DIR at import time stay there.
"""
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
from datetime import datetime
from datetime import timezone

import wan as _wan          # WAN lookups (3.6.0 step 3a)

_host = None


def bind(host):
    global _host
    _host = host


# --- Device monitoring (3.3.7) ------------------------------------------------
# tuxwall-devicewatch.service (unprivileged, sandboxed; www/includes/
# devicewatch.py) analyses Zeek/Suricata/DNS/DHCP/neighbour data and writes
# DEVICES_STATE_DIR. The API only reads that state, applies the admin
# overlays (names, "expected" marks) and serves role-filtered views:
# viewers get the list + health + a generic reason and today's traffic
# totals; findings, indicators and destinations are admin-only. The state
# directory belongs to the service user, so every read is O_NOFOLLOW,
# regular-file-only and size-capped. Admin edits go to DEVICES_CONF_DIR
# (root-owned, read by the service on its next cycle).
DEVICES_STATE_DIR = "/var/lib/tuxwall/devices"
DEVICES_CONF_DIR = "/etc/tuxwall/devices"
# in a directory of its own: tuxwall-devicewatch.service maps the directory,
# so each atomic rewrite (a new inode) is visible to the running engine
DEVICES_FEEDS_UNIT = "tuxwall-devicewatch-feeds.service"
DEVICES_MAX_READ = 64 << 20
DEVICES_ENGINE_STALE = 300        # outputs older than this: the engine is not running
DEVICES_WG_INTERVAL = 60
DEVICE_NAME_MAX = 64
DEVICE_VIEWER_FIELDS = ("id", "kind", "name", "mac", "private_mac", "vendor", "type", "ips", "ipv6",
                        "iface", "zone", "zone_name", "vlan", "first_seen", "last_seen", "online",
                        "health", "risk", "reason", "activity")
DEVICE_LIST_EXTRA = ("name_source", "type_reason", "current_ips", "neighbour_state", "findings",
                     "worst_finding", "baseline")
_DEVICES_CACHE = {}
_DEVICES_LOCK = threading.Lock()
_DEVICES_CONF_LOCK = threading.Lock()


def _dw_read(name, base=None):
    """Parsed JSON of an engine output (cached by inode/mtime/size), or None."""
    path = os.path.join(base or DEVICES_STATE_DIR, name)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (st.st_mode & 0o170000) != 0o100000 or st.st_size > DEVICES_MAX_READ:
            return None
        key = (st.st_ino, st.st_mtime_ns, st.st_size)
        with _DEVICES_LOCK:
            hit = _DEVICES_CACHE.get(path)
            if hit and hit[0] == key:
                return hit[1]
        chunks, total = [], 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            total += len(b)
            if total > DEVICES_MAX_READ:
                return None
            chunks.append(b)
        try:
            data = json.loads(b"".join(chunks).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        with _DEVICES_LOCK:
            _DEVICES_CACHE[path] = (key, data)
        return data
    finally:
        os.close(fd)


def _dw_conf_read(name):
    try:
        with open(os.path.join(DEVICES_CONF_DIR, name), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _dw_conf_write(name, obj, mode=0o644):
    os.makedirs(DEVICES_CONF_DIR, mode=0o755, exist_ok=True)
    path = os.path.join(DEVICES_CONF_DIR, name)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=DEVICES_CONF_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=1, sort_keys=True)
            f.write("\n")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _devices_state():
    """(devices, findings, generated_at, running) with the admin overlays
    applied (names, expected marks -> risk/health recomputed at once)."""
    raw = _dw_read("devices.json")
    if not isinstance(raw, dict) or not isinstance(raw.get("devices"), list) or _host._dw is None:
        return None, [], None, False
    fraw = _dw_read("findings.json")
    findings = fraw.get("findings") if isinstance(fraw, dict) and isinstance(fraw.get("findings"), list) else []
    gen = raw.get("generated_at") or 0
    now = time.time()
    names = (_dw_conf_read("names.json").get("names") or {})
    expected = [e for e in (_dw_conf_read("expected.json").get("entries") or [])
                if isinstance(e, dict) and e.get("indicator")]
    silence = _host._dw.silence_rules(_dw_conf_read("silence.json"))
    # "Forget device" requests hide the device at once (the engine removes
    # it on its next cycle unless it came back - then it shows again)
    forget = _host._dw.forget_entries(_dw_conf_read("forget.json"), now)
    if forget:
        status = _dw_read("status.json")
        refused = {(x.get("device"), x.get("requested")) for x in ((status or {}).get("forget") or [])
                   if isinstance(x, dict) and str(x.get("result") or "").startswith("refused")} \
            if isinstance(status, dict) else set()
        forget = [e for e in forget if (e["device"], e["at"]) not in refused]
    gone = {d.get("id") for d in raw["devices"] if isinstance(d, dict) and _host._dw.forget_hides(forget, d)}
    by_dev = {}
    flist = []
    for f in findings:
        if not isinstance(f, dict) or f.get("device") in gone:
            continue
        f2 = dict(f, expected=_host._dw.is_expected(f, expected))
        f2["silenced"] = _host._dw.silence_match(f2, silence, now)
        flist.append(f2)
        by_dev.setdefault(f2.get("device"), []).append(f2)
    out = []
    for d in raw["devices"]:
        if not isinstance(d, dict) or not isinstance(d.get("id"), str) or d["id"] in gone:
            continue
        d2 = dict(d)
        user = names.get(d2["id"])
        if isinstance(user, str) and user:
            d2["name"], d2["name_source"] = user, "user"
        fl = by_dev.get(d2["id"], [])
        risk, health, reason, worst = _host._dw.score_device(d2, fl, now)
        active = sum(1 for f in fl if not _host._dw.suppressed(f))
        silenced = sum(1 for f in fl if f["silenced"] and not f["expected"])
        d2.update(risk=risk, health=health, reason=reason, worst_finding=worst["id"] if worst else None,
                  findings={"total": len(fl), "active": active, "expected": len(fl) - active - silenced,
                            "silenced": silenced})
        out.append(d2)
    rank = {"critical": 3, "warning": 2, "new": 1}
    out.sort(key=lambda x: (-rank.get(x["health"], 0), -x["risk"], str(x.get("name") or "").lower()))
    return out, flist, gen, now - gen < DEVICES_ENGINE_STALE


def _devices_unavailable():
    return {"ok": True, "available": False, "devices": [],
            "error": "Device monitoring has no data yet (tuxwall-devicewatch.service not running?)"}


def build_devices(identity):
    devices, _f, gen, running = _devices_state()
    if devices is None:
        return _devices_unavailable()
    admin = _host._is_admin(identity)
    fields = DEVICE_VIEWER_FIELDS + (DEVICE_LIST_EXTRA if admin else ())
    quar = _quar_map()
    rows = []
    for d in devices:
        row = {k: d.get(k) for k in fields}
        q = quar.get(d["id"])
        row["quarantine"] = {"mode": q["mode"], "expires": q.get("expires")} if q else None
        rows.append(row)
    return {"ok": True, "available": True, "running": running, "generated_at": gen, "admin": admin,
            "quarantine_supported": _host._qm is not None, "devices": rows}


def _devices_guidance(finding, dev_type, first_only=False):
    """"What to do" for a finding (devicewatch_guidance.py; None without the
    module): the full block, or only its first step (push alerts, HA)."""
    if _host._dg is None:
        return None
    try:
        return _host._dg.first_step(finding, dev_type) if first_only else _host._dg.guidance(finding, dev_type)
    except Exception as exc:
        print("[devices] guidance: %r" % (exc,), flush=True)
        return None


def build_device_detail(did):
    devices, findings, gen, running = _devices_state()
    if devices is None:
        return 404, dict(_devices_unavailable(), ok=False)
    dev = next((d for d in devices if d["id"] == did), None)
    if dev is None:
        return 404, {"ok": False, "error": "Unknown device"}
    fl = sorted((dict(f, critical=_host._dw.is_critical_finding(f), guidance=_devices_guidance(f, dev.get("type")))
                 for f in findings if f.get("device") == did),
                key=lambda f: (_host._dw.suppressed(f), -_host._dw.SEV_RANK.get(f.get("severity"), 0), -(f.get("last") or 0)))
    return 200, {"ok": True, "running": running, "generated_at": gen, "device": dev, "findings": fl,
                 "quarantine": _quar_detail(dev, devices)}


DEVICES_RECENT_DEFAULT = 10
DEVICES_RECENT_MAX = 50
DEVICES_FEED_LABELS = {"feodo": "Feodo Tracker", "urlhaus": "URLhaus", "threatfox": "ThreatFox",
                       "local": "Local list", "beaconing": "Behaviour: beaconing",
                       "dns_bypass": "Behaviour: DNS bypass", "internal_scan": "Behaviour: internal scanning"}


DEVICES_NEW_ROWS_DAYS = 30
_DEVICES_NEW_CACHE = {}


def _devices_new_events():
    """{device id: ts} of the engine's new_device events (events.jsonl and
    its rotated .1, at most 1 MB each; cached by inode/mtime/size)."""
    out = {}
    for path in (os.path.join(DEVICES_STATE_DIR, "events.jsonl.1"), os.path.join(DEVICES_STATE_DIR, "events.jsonl")):
        try:
            st = os.stat(path)
        except OSError:
            continue
        key = (st.st_ino, st.st_mtime_ns, st.st_size)
        with _DEVICES_LOCK:
            hit = _DEVICES_NEW_CACHE.get(path)
        if hit and hit[0] == key:
            found = hit[1]
        else:
            found = {}
            evs, _o = _device_events_read(path, max(0, st.st_size - DEVICE_ALERT_READ_MAX))
            for ev in evs:
                did = ev.get("device")
                if ev.get("type") == "new_device" and isinstance(did, str) and isinstance(ev.get("ts"), (int, float)):
                    found[did] = max(found.get(did, 0), int(ev["ts"]))
            with _DEVICES_LOCK:
                _DEVICES_NEW_CACHE[path] = (key, found)
        for did, ts in found.items():
            out[did] = max(out.get(did, 0), ts)
    return out


def _devices_new_rows(devices, now):
    """Security > Local rows for devices first seen in the last 30 days
    (new_device events) that no admin dismissed (expected.json entries of
    kind new_device)."""
    dismissed = {e.get("device"): e.get("at") or 0 for e in (_dw_conf_read("expected.json").get("entries") or [])
                 if isinstance(e, dict) and e.get("kind") == "new_device"}
    by_id = {d["id"]: d for d in devices}
    rows = []
    for did, ts in _devices_new_events().items():
        d = by_id.get(did)
        if d is None or dismissed.get(did, -1) >= ts or ts < now - DEVICES_NEW_ROWS_DAYS * 86400:
            continue
        what = [x for x in (d.get("vendor"), d.get("type") if d.get("type") not in (None, "", "unknown") else "") if x]
        rows.append({
            "id": "new:" + did, "severity": "info", "feed": "Inventory", "kind": "new_device",
            "indicator": "", "detail": " · ".join(str(x) for x in what)[:80], "action": "new",
            "device": did, "device_name": d.get("name") or d.get("mac") or did,
            "ts": ts, "iso": datetime.fromtimestamp(ts, timezone.utc).isoformat(), "count": 1,
            "guidance": _devices_guidance("new_device", d.get("type"))})
    return rows


def build_devices_findings_recent(limit_raw, show_silenced=False):
    """GET /api/devices/findings/recent?limit=N[&silenced=1] (admin:
    ADMIN_GET_PREFIXES). Newest not-expected findings from the engine's
    findings.json (silenced ones only with silenced=1, marked) plus the
    not-dismissed new devices of the last 30 days (events.jsonl), newest
    first; nothing is computed beyond the already-written state."""
    try:
        limit = int(limit_raw)
    except (TypeError, ValueError):
        limit = DEVICES_RECENT_DEFAULT
    limit = max(1, min(DEVICES_RECENT_MAX, limit))
    devices, findings, gen, running = _devices_state()
    if devices is None:
        return 200, {"ok": True, "available": False, "running": False, "findings": []}
    names = {d["id"]: (d.get("name") or d.get("mac") or d["id"]) for d in devices}
    types = {d["id"]: d.get("type") for d in devices}
    rows = []
    hidden = sum(1 for x in findings if x.get("silenced") and not x.get("expected"))
    for f in sorted((x for x in findings if not x.get("expected") and (show_silenced or not x.get("silenced"))),
                    key=lambda x: -(x.get("last") or 0))[:limit]:
        kind = f.get("kind")
        det = f.get("details") if isinstance(f.get("details"), dict) else {}
        src = f.get("source") or ""
        if kind == "new_device":
            feed = "Inventory"
        elif src == "suricata" or kind == "ids_alert":
            feed = str(f.get("title") or "Suricata")
        else:
            feed = DEVICES_FEED_LABELS.get(src) or (src or "Unknown")
        indicator = str(f.get("indicator") or "")
        if kind == "ids_alert" and det.get("peer"):
            indicator = str(det["peer"])
        if kind == "dns_blocked" or (kind == "ids_alert" and det.get("action") == "blocked"):
            action = "blocked"
        elif kind == "intel_attempt":
            action = "attempted"
        elif kind == "dns_lookup":
            action = "lookup"
        elif kind == "internal_scan":
            action = "scanned"
        elif kind == "dns_bypass":
            action = "dns"
        elif kind == "beaconing":
            action = "beacon"
        else:
            action = "contacted"
        last = int(f.get("last") or 0)
        rows.append({
            "id": f.get("id"), "severity": f.get("severity"), "feed": feed, "kind": kind,
            "indicator": indicator, "action": action,
            "device": f.get("device"), "device_name": names.get(f.get("device")) or f.get("device"),
            "ts": last, "iso": datetime.fromtimestamp(last, timezone.utc).isoformat(),
            "count": f.get("count") or 1, "silenced": f.get("silenced"),
            "critical": _host._dw.is_critical_finding(f),
            "query": str(det.get("query") or "")[:255] if det.get("query") != f.get("indicator") else "",
            "guidance": _devices_guidance(f, types.get(f.get("device")))})
    try:
        rows += _devices_new_rows(devices, time.time())
    except Exception as exc:
        print("[devices] new-device rows: %r" % (exc,), flush=True)
    rows.sort(key=lambda r: -(r.get("ts") or 0))
    return 200, {"ok": True, "available": True, "running": running, "generated_at": gen, "findings": rows[:limit],
                 "silenced_hidden": 0 if show_silenced else hidden}


def build_devices_summary():
    """Counts for Security > Local, the Overview and Home Assistant (viewer
    route: no device detail beyond the worst finding's generic reason)."""
    devices, findings, gen, running = _devices_state()
    feeds_ok = feeds_total = 0
    key_set = _devices_key_set()
    needs_key = False
    if _host._dw is not None:
        st = _host._dw.feeds.load_state(os.path.join(DEVICES_STATE_DIR, "feeds"))
        for name in _host._dw.feeds.enabled_feeds(_dw_conf_read("devicewatch.json")):
            feeds_total += 1
            feeds_ok += 1 if (st.get(name) or {}).get("status") == "ok" else 0
            needs_key = needs_key or bool(_host._dw.feeds.FEEDS[name].get("needs_key"))
    quar = _quar_map()
    exps = [e["expires"] for e in quar.values() if e.get("expires")]
    common = {"quarantined": len(quar), "quarantine_next_expiry": min(exps) if exps else None,
              "quarantine_no_expiry": sum(1 for e in quar.values() if not e.get("expires")),
              "feeds_ok": feeds_ok, "feeds_total": feeds_total, "key_set": key_set,
              "key_missing": bool(needs_key and not key_set)}
    if devices is None:
        return dict(common, ok=True, available=False, running=False, devices=0, online=0, active=0, new_24h=0,
                    new_zones={}, flagged=0, critical=0, warning=0, worst=None, findings_silenced=0, warnings=[])
    s = _host._dw.summarize(devices, findings, time.time())
    return dict(common, ok=True, available=True, running=running, generated_at=gen,
                devices=s["devices"], online=s["online"], active=s["active"], new_24h=s["new_24h"],
                new_zones=s["new_zones"], flagged=s["flagged"], critical=s["critical"], warning=s["warning"],
                findings_active=s["findings_active"], findings_silenced=s["findings_silenced"], worst=s["worst"],
                warnings=_devices_engine_status()[0])


def _devices_key_set():
    try:
        return os.path.getsize(os.path.join(DEVICES_CONF_DIR, "abuse-ch.key")) > 0
    except OSError:
        return False


def _devices_engine_status():
    """Source health from the engine's status.json: (warnings, sources).
    Warnings ({code, text, hint}) name what makes detections incomplete
    (Suricata without a LAN interface, Zeek without MACs or with bad
    checksums); nothing device-specific."""
    st = _dw_read("status.json")
    if not isinstance(st, dict):
        return [], None
    warn = [{k: str(w.get(k) or "")[:300] for k in ("code", "text", "hint")}
            for w in (st.get("warnings") or []) if isinstance(w, dict) and w.get("code")]
    src = st.get("sources") if isinstance(st.get("sources"), dict) else {}
    su, zk, jn = src.get("suricata") or {}, src.get("zeek") or {}, st.get("journal") or {}
    gen = st.get("generated_at") or 0
    sources = {
        "engine_running": bool(gen and time.time() - gen < DEVICES_ENGINE_STALE),
        "suricata": {"capture": [str(x)[:32] for x in (su.get("capture") or [])][:16],
                     "lan_capture": su.get("lan_capture"), "captured_lan": [str(x)[:32] for x in (su.get("captured_lan") or [])][:16]},
        "zeek": {"lines": int(zk.get("lines") or 0), "mac_logging": zk.get("mac_logging"),
                 "conn_ok": not ((st.get("logs") or {}).get("conn") or {}).get("error")},
        "unbound_journal": bool(jn.get("active")),
        "kea": bool((src.get("kea") or {}).get("ok")),
        "unattributed_addresses_1h": int(st.get("unattributed_addresses_1h") or 0),
    }
    return warn, sources


def build_devices_feeds():
    if _host._dw is None:
        return {"ok": False, "error": "devicewatch module unavailable", "feeds": []}
    feeds_dir = os.path.join(DEVICES_STATE_DIR, "feeds")
    key_set = _devices_key_set()
    rows = _host._dw.feeds.feed_status(feeds_dir, config=_dw_conf_read("devicewatch.json"), key_set=key_set)
    st = _host._dw.feeds.load_state(feeds_dir)
    warnings, sources = _devices_engine_status()
    return {"ok": True, "key_set": key_set, "updated_at": st.get("_updated"), "feeds": rows,
            "warnings": warnings, "sources": sources, "zeek_checksums": _zeek_checksums_state(),
            "note": "Threat-intel data: abuse.ch (CC0). Only feed downloads leave the router."}


def _devices_local_context():
    """(router addresses, networks of every non-WAN interface) - a local
    indicator there could never match (only device <-> outside traffic is
    checked), so adding one is refused with an explanation."""
    wans = _wan.wan_devices_all()          # every WAN and WAN port (PPPoE: ppp0 + its port)
    ips, nets = set(), []
    try:
        data = json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True,
                                         timeout=5).stdout or "[]")
    except Exception:
        data = []
    for ifc in data if isinstance(data, list) else []:
        name = ifc.get("ifname") or ""
        for a in ifc.get("addr_info") or []:
            loc = a.get("local")
            if not loc:
                continue
            ips.add(loc)
            if name == "lo" or name in wans or a.get("scope") in ("link", "host"):
                continue
            try:
                n = str(ipaddress.ip_network("%s/%s" % (loc, a.get("prefixlen")), strict=False))
            except ValueError:
                continue
            if n not in nets:
                nets.append(n)
    return sorted(ips), nets


def _devices_router_names(router_ips=()):
    """The router's own host names: the system hostname (+ .local and the
    DHCP domain) and every Local domain / unbound local-data name that
    points at one of its addresses (e.g. gateway.home.arpa)."""
    names = set()
    try:
        host = socket.gethostname().strip().lower().rstrip(".")
    except OSError:
        host = ""
    domain = ""
    try:
        d4 = _host._read_kea().get("Dhcp4", {})
        opts = [o for o in d4.get("option-data", []) if isinstance(o, dict)]
        for sn in d4.get("subnet4", []):
            opts += [o for o in sn.get("option-data", []) if isinstance(o, dict)]
        domain = next((str(o.get("data") or "") for o in opts if o.get("name") == "domain-name" and o.get("data")), "")
        domain = domain.split(",")[0].strip().lower().strip(".")
    except Exception:
        pass
    if host:
        short = host.split(".")[0]
        names.update((host, short, short + ".local"))
        if domain:
            names.add("%s.%s" % (short, domain))
    own = set(router_ips or ())
    try:
        recs = list(_host.load_domains()) + list(_host.discover_local_domains())
    except Exception:
        recs = []
    for r in recs:
        if isinstance(r, dict) and str(r.get("ip") or "").strip() in own and r.get("domain"):
            names.add(str(r["domain"]).strip().lower().rstrip("."))
    return sorted(n for n in names if n)


def build_devices_indicators():
    items = _dw_conf_read("local-indicators.json").get("indicators")
    return {"ok": True, "indicators": items if isinstance(items, list) else [],
            "max": _host._dw.feeds.LOCAL_MAX if _host._dw is not None else 0}


# Silence rules (A7): /etc/tuxwall/devices/silence.json next to the expected
# marks, matched by devicewatch.silence_match() in the engine (alert events)
# and here (instant health/summary/table/alert effect).
def build_devices_silence():
    """GET /api/devices/silence (admin: ADMIN_GET_PREFIXES): the rules, each
    with how many findings it hides now (and how many critical ones it
    leaves visible because include_critical is off)."""
    rules = _host._dw.silence_rules(_dw_conf_read("silence.json"))
    devices, findings, _gen, _run = _devices_state()
    names = {d["id"]: (d.get("name") or d.get("mac") or d["id"]) for d in devices or []}
    now = time.time()
    out = []
    for r in rules:
        hides = sum(1 for f in findings if f.get("silenced") == r["id"] and not f.get("expected"))
        crit = 0 if r.get("include_critical") else sum(
            1 for f in findings if not f.get("expected") and _host._dw.silence_rule_covers(r, f) and _host._dw.is_critical_finding(f))
        out.append(dict(r, hides=hides, critical_visible=crit, expired=bool(r["expires"] and r["expires"] <= now),
                        device_name=names.get(r.get("device")) if r.get("device") else None))
    return {"ok": True, "rules": out, "max": _host._dw.SILENCE_MAX, "expiry_options": list(_host._dw.SILENCE_EXPIRY)}


# Behaviour detection (Phase 2, 3.3.8): per-detector mode off|shadow|on in
# DEVICES_CONF_DIR/devicewatch.json "detectors" (default shadow). Shadow
# results (and, in mode on, results for devices still learning) are in the
# engine's shadow.json - a separate file, so they never reach health,
# Flagged, the threat table, alerts or Home Assistant. Only the admin
# "Detector tuning" card (Security > Local) shows them.
DEVICES_TUNING_ROWS = 50
DEVICES_TUNING_TOP = 5


def _devices_shadow(devices=None):
    """Shadow rows of shadow.json with the expected / silence overlays."""
    raw = _dw_read("shadow.json")
    rows = raw.get("findings") if isinstance(raw, dict) and isinstance(raw.get("findings"), list) else []
    expected = [e for e in (_dw_conf_read("expected.json").get("entries") or [])
                if isinstance(e, dict) and e.get("indicator")]
    silence = _host._dw.silence_rules(_dw_conf_read("silence.json"))
    now = time.time()
    out = []
    for f in rows:
        if not isinstance(f, dict) or not f.get("id") or f.get("kind") not in _host._dw.KIND_TEXT:
            continue
        f2 = dict(f, expected=_host._dw.is_expected(f, expected))
        f2["silenced"] = _host._dw.silence_match(f2, silence, now)
        out.append(f2)
    return out, (raw.get("generated_at") if isinstance(raw, dict) else None)


def build_devices_detectors():
    """GET /api/devices/detectors (admin: ADMIN_GET_PREFIXES): per behaviour
    detector its configured mode, the counts of its shadow rows (last 24 h
    / 7 days), the top keys and the newest rows; baseline counts."""
    if _host._dw is None:
        return {"ok": False, "error": "devicewatch module unavailable", "detectors": []}
    modes = _host._dw.detector_modes(_dw_conf_read("devicewatch.json"))
    devices, _f, _gen, running = _devices_state()
    names = {d["id"]: (d.get("name") or d.get("mac") or d["id"]) for d in devices or []}
    types = {d["id"]: d.get("type") for d in devices or []}
    shadow, sgen = _devices_shadow()
    st = _dw_read("status.json")
    st = st if isinstance(st, dict) else {}
    engine = st.get("detectors") if isinstance(st.get("detectors"), dict) else {}
    now = time.time()
    day0 = int(now // 86400)
    out = []
    for name in _host._dw.BEHAVIOUR_DETECTORS:
        rows = [f for f in shadow if f.get("detector") == name or (not f.get("detector") and f.get("kind") == name)]
        h24 = [f for f in rows if (f.get("last") or 0) >= now - 86400]
        d7 = [f for f in rows if (f.get("last") or 0) >= now - 7 * 86400]
        hits7 = 0
        for f in d7:
            days = f.get("days") if isinstance(f.get("days"), dict) else {}
            n = sum(int(v or 0) for k, v in days.items() if str(k).lstrip("-").isdigit() and int(k) > day0 - 7)
            hits7 += n or 1
        keys = {}
        for f in d7:
            k = keys.setdefault(f.get("indicator") or "", {"key": f.get("indicator") or "", "devices": set(), "hits": 0,
                                                           "last": 0})
            k["devices"].add(f.get("device"))
            k["hits"] += int(f.get("count") or 1)
            k["last"] = max(k["last"], int(f.get("last") or 0))
        top = sorted(keys.values(), key=lambda k: (-len(k["devices"]), -k["hits"], k["key"]))[:DEVICES_TUNING_TOP]
        recent = sorted(rows, key=lambda f: -(f.get("last") or 0))[:DEVICES_TUNING_ROWS]
        eng = engine.get(name) if isinstance(engine.get(name), dict) else {}
        title, desc = _host._dw.DETECTOR_INFO.get(name, (name, ""))
        out.append({
            "name": name, "title": title, "description": desc, "mode": modes[name],
            "engine_mode": eng.get("mode"), "default": _host._dw.DETECTOR_DEFAULT_MODE,
            "counts": {"h24": len(h24), "d7": len(d7), "hits_7d": hits7, "total": len(rows),
                       "learning": sum(1 for f in rows if f.get("reason") == "learning"),
                       "expected": sum(1 for f in rows if f.get("expected")),
                       "silenced": sum(1 for f in rows if f.get("silenced") and not f.get("expected"))},
            "top": [{"key": k["key"], "devices": len(k["devices"]), "hits": k["hits"], "last": k["last"]} for k in top],
            "rows": [{"id": f["id"], "device": f.get("device"), "device_name": names.get(f.get("device")) or f.get("device"),
                      "kind": f.get("kind"), "indicator": f.get("indicator"), "indicator_type": f.get("indicator_type"),
                      "severity": f.get("severity"), "title": f.get("title"), "reason": f.get("reason") or "shadow",
                      "first": int(f.get("first") or 0), "last": int(f.get("last") or 0), "count": int(f.get("count") or 1),
                      "details": f.get("details") if isinstance(f.get("details"), dict) else {},
                      "expected": bool(f.get("expected")), "silenced": f.get("silenced"),
                      "critical": _host._dw.is_critical_finding(f),
                      "guidance": _devices_guidance(f, types.get(f.get("device")))} for f in recent],
        })
    bl = st.get("baselines") if isinstance(st.get("baselines"), dict) else {}
    return {"ok": True, "available": devices is not None, "running": running, "generated_at": sgen,
            "modes": list(_host._dw.DETECTOR_MODES), "detectors": out,
            "baselines": {k: int(bl.get(k) or 0) for k in ("devices", "established", "learning")},
            "learn_days": _host._dw.LEARN_DAYS, "learn_min_hours": _host._dw.LEARN_MIN_HOURS,
            "severity_cap": _host._dw.BEHAVIOUR_SEV_CAP}


def devices_detectors_post(body, who):
    """POST /api/devices/detectors {detector, mode} (admin + same Origin):
    the mode lands in devicewatch.json; the engine applies it next cycle."""
    name = body.get("detector")
    mode = body.get("mode")
    if name not in _host._dw.BEHAVIOUR_DETECTORS:
        return 400, {"ok": False, "error": "Unknown detector"}
    if mode not in _host._dw.DETECTOR_MODES:
        return 400, {"ok": False, "error": "mode must be one of: " + ", ".join(_host._dw.DETECTOR_MODES)}
    with _DEVICES_CONF_LOCK:
        data = _dw_conf_read("devicewatch.json")
        det = data.get("detectors") if isinstance(data.get("detectors"), dict) else {}
        det = {k: v for k, v in det.items() if k in _host._dw.BEHAVIOUR_DETECTORS and v in _host._dw.DETECTOR_MODES}
        det[name] = mode
        data["detectors"] = det
        _dw_conf_write("devicewatch.json", data)
    print("[devices] detector %s -> %s by %s" % (name, mode, who), flush=True)
    return 200, build_devices_detectors()


def devices_silence_post(body, who):
    action = str(body.get("action") or "")
    now = time.time()
    with _DEVICES_CONF_LOCK:
        rules = [r for r in _host._dw.silence_rules(_dw_conf_read("silence.json"))
                 if not (r["expires"] and r["expires"] <= now)]          # expired rules are dropped on every write
        if action == "add":
            try:
                rule = _host._dw.validate_silence_rule(body.get("rule"), now)
            except ValueError as exc:
                return 400, {"ok": False, "error": str(exc)}
            if (rule.get("kind") in _host._dw.CRITICAL_KINDS) and not rule["include_critical"]:
                return 400, {"ok": False, "code": "critical",
                             "error": "This kind is always critical: tick \"including critical\" to silence it"}
            if rule.get("device") and not any(d["id"] == rule["device"] for d in (_devices_state()[0] or [])):
                return 404, {"ok": False, "error": "Unknown device"}
            same = ("scope", "kind", "indicator", "device", "suffix")
            rules = [r for r in rules if any(r.get(k) != rule.get(k) for k in same)]
            if len(rules) >= _host._dw.SILENCE_MAX:
                return 400, {"ok": False, "error": "Too many silence rules (max %d)" % _host._dw.SILENCE_MAX}
            rule.update(at=int(now), by=who)
            rules.append(rule)
        elif action == "remove":
            rid = str(body.get("id") or "")
            before = len(rules)
            rules = [r for r in rules if r["id"] != rid]
            if len(rules) == before:
                return 404, {"ok": False, "error": "No such silence rule"}
        else:
            return 400, {"ok": False, "error": "action must be add or remove"}
        _dw_conf_write("silence.json", {"version": 1, "rules": rules})
    print("[devices] silence rule %s by %s" % ("added" if action == "add" else "removed", who), flush=True)
    return 200, build_devices_silence()


# Zeek checksum switch (A3): `redef ignore_checksums = T;` in the TuxWall
# site policy, written by zeek-site-setup.sh --checksums on|off (backup,
# zeekctl check + deploy, restore on failure; mac-logging stays). The API
# runs the script in a background thread as a transient systemd unit (see
# _zeek_checksums_cmd: a Zeek under /usr is read-only in this sandbox):
# Zeek restarts (~40 s without logs).
ZEEK_SITE_SETUP = "/usr/local/share/tuxwall/scripts/zeek-site-setup.sh"
ZEEK_SITE_DIRS = ("/opt/zeek/share/zeek/site", "/usr/local/zeek/share/zeek/site", "/usr/share/zeek/site")
ZEEK_POLICY_NAME = "tuxwall-devicewatch.zeek"
ZEEK_SETUP_TIMEOUT = 300
ZEEK_SYSTEMD_RUN = "/usr/bin/systemd-run"
ZEEK_SETUP_UNIT = "tuxwall-zeek-checksums"
_ZEEK_CK_RE = re.compile(r"^\s*redef\s+ignore_checksums\s*=\s*T\s*;", re.M)
_ZEEK_CK_JOB = {"running": False}
_ZEEK_CK_LOCK = threading.Lock()


def _zeek_site_dir():
    return next((d for d in ZEEK_SITE_DIRS if os.path.isfile(os.path.join(d, "local.zeek"))), None)


def _zeek_checksums_policy(text):
    """True when a Zeek script turns checksum verification off."""
    return bool(_ZEEK_CK_RE.search(text or ""))


def _zeek_checksums_cmd(on):
    """The script runs as a transient systemd unit, outside this service's
    sandbox (ProtectSystem=full makes /usr read-only here, and a Zeek built
    from source or from distro packages keeps its site policy, spool and
    logs under /usr). systemd-run --wait --pipe passes the output and the
    exit code through; the fixed unit name makes a second run fail instead
    of racing. Without systemd-run (not a systemd box) it runs directly."""
    cmd = [ZEEK_SITE_SETUP, "--checksums", "on" if on else "off"]
    if os.path.exists(ZEEK_SYSTEMD_RUN) and os.path.isdir("/run/systemd/system"):
        return [ZEEK_SYSTEMD_RUN, "--wait", "--pipe", "--collect", "--quiet", "--unit=" + ZEEK_SETUP_UNIT,
                "--description=TuxWall: Zeek checksum switch", "-p", "RuntimeMaxSec=%d" % ZEEK_SETUP_TIMEOUT] + cmd
    return cmd


def _zeek_checksums_result(rc, output):
    """(ok, message) of a zeek-site-setup.sh run: exit 0 done or nothing to
    do, 1 `zeekctl check` failed (files restored), else an error; the
    message is the script's last "zeek: ..." line, never a path list."""
    last = ""
    for line in str(output or "").splitlines():
        line = line.strip()
        if line.startswith("zeek:"):
            last = line[:200]
    if rc == 0:
        return True, last or "zeek: done"
    if rc and not last and ZEEK_SETUP_UNIT in str(output or "") and "already" in str(output or ""):
        return False, "A Zeek change is already running"
    if rc == 1:
        return False, "Zeek rejected the change ('zeekctl check' failed) - the previous policy was restored"
    if rc is None:
        return False, "zeek-site-setup.sh did not finish in time - check 'zeekctl status'"
    return False, (last or "zeek-site-setup.sh failed (exit %s)" % rc)


def _zeek_checksums_supported():
    try:
        with open(ZEEK_SITE_SETUP, encoding="utf-8", errors="replace") as f:
            return "--checksums" in f.read(65536)
    except OSError:
        return False


def _zeek_checksums_state():
    """State for the Monitoring sources card (viewer-safe: no paths)."""
    site = _zeek_site_dir()
    st = {"installed": bool(site), "enabled": None, "elsewhere": False, "supported": _zeek_checksums_supported()}
    if site:
        def _read(n):
            try:
                with open(os.path.join(site, n), encoding="utf-8", errors="replace") as f:
                    return f.read(262144)
            except OSError:
                return ""
        st["enabled"] = _zeek_checksums_policy(_read(ZEEK_POLICY_NAME))
        st["elsewhere"] = _zeek_checksums_policy(_read("local.zeek"))
    status = _dw_read("status.json")
    z = ((status.get("sources") or {}).get("zeek") or {}) if isinstance(status, dict) else {}
    tcp, bad = int(z.get("tcp") or 0), int(z.get("bad_checksum") or 0)
    st["bad_share"] = round(bad / tcp, 3) if tcp else None
    st["tcp_1h"] = tcp
    st["warning"] = any(isinstance(w, dict) and w.get("code") == "zeek_bad_checksums"
                        for w in ((status or {}).get("warnings") or [])) if isinstance(status, dict) else False
    with _ZEEK_CK_LOCK:
        st["job"] = {k: _ZEEK_CK_JOB.get(k) for k in ("running", "want", "started", "finished", "ok", "message")}
    return st


def _zeek_checksums_run(on, who):
    rc, out = None, ""
    try:
        p = subprocess.run(_zeek_checksums_cmd(on), capture_output=True, text=True, timeout=ZEEK_SETUP_TIMEOUT + 30,
                           check=False)
        rc, out = p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        rc = None
    except Exception as exc:
        rc, out = 2, "zeek: could not run zeek-site-setup.sh (%s)" % exc.__class__.__name__
    ok, msg = _zeek_checksums_result(rc, out)
    print("[devices] zeek ignore_checksums %s by %s: %s" % ("on" if on else "off", who, msg), flush=True)
    with _ZEEK_CK_LOCK:
        _ZEEK_CK_JOB.update(running=False, finished=int(time.time()), ok=ok, message=msg)


def devices_zeek_checksums_post(body, who):
    on = body.get("enabled")
    if not isinstance(on, bool):
        return 400, {"ok": False, "error": "enabled must be true or false"}
    if not _zeek_site_dir():
        return 409, {"ok": False, "error": "Zeek is not installed"}
    if not _zeek_checksums_supported():
        return 409, {"ok": False, "error": "zeek-site-setup.sh is too old for this switch - update TuxWall"}
    with _ZEEK_CK_LOCK:
        if _ZEEK_CK_JOB.get("running"):
            return 409, {"ok": False, "error": "A Zeek change is already running"}
        _ZEEK_CK_JOB.clear()
        _ZEEK_CK_JOB.update(running=True, want=on, started=int(time.time()), finished=None, ok=None, message="")
    threading.Thread(target=_zeek_checksums_run, args=(on, who), name="zeek-checksums", daemon=True).start()
    return 202, {"ok": True, "started": True, "enabled": on}


def devices_get(path, identity):
    """GET /api/devices[/...]. Detail and indicators are admin-only
    (indicators also via ADMIN_GET_PREFIXES)."""
    if path == "/api/devices":
        return 200, build_devices(identity)
    if path == "/api/devices/summary":
        return 200, build_devices_summary()
    if path == "/api/devices/feeds":
        return 200, build_devices_feeds()
    if path == "/api/devices/indicators":
        if not _host._is_admin(identity):
            return 403, {"ok": False, "error": "Administrator role required"}
        return 200, build_devices_indicators()
    if path == "/api/devices/alerts":
        if not _host._is_admin(identity):
            return 403, {"ok": False, "error": "Administrator role required"}
        return 200, {"ok": True, "config": _device_alert_config()}
    if path == "/api/devices/silence":
        if not _host._is_admin(identity):
            return 403, {"ok": False, "error": "Administrator role required"}
        return 200, build_devices_silence()
    if path == "/api/devices/detectors":
        if not _host._is_admin(identity):
            return 403, {"ok": False, "error": "Administrator role required"}
        return 200, build_devices_detectors()
    m = re.match(r"^/api/devices/([mwi][0-9a-f]{12,16})$", path)
    if m:
        if not _host._is_admin(identity):
            return 403, {"ok": False, "error": "Administrator role required"}
        return build_device_detail(m.group(1))
    return 404, {"ok": False, "error": "Not found"}


def _devices_request_feed_update():
    """Mark a forced refresh (the feed unit honours a request newer than its
    last run) and start the oneshot unit without waiting."""
    os.makedirs(DEVICES_CONF_DIR, mode=0o755, exist_ok=True)
    marker = os.path.join(DEVICES_CONF_DIR, "feeds-update.request")
    with open(marker, "w") as f:
        f.write("%d\n" % int(time.time()))
    os.chmod(marker, 0o644)
    subprocess.run(["systemctl", "start", "--no-block", DEVICES_FEEDS_UNIT],
                   capture_output=True, text=True, timeout=15, check=False)


def devices_post(path, body, identity, client_ip=""):
    """POST /api/devices/... (admin; the CSRF/role gates ran before).
    client_ip (from the trusted proxy) feeds the quarantine self check."""
    if _host._dw is None:
        return 503, {"ok": False, "error": "devicewatch module unavailable"}
    who = (identity or {}).get("username") or "?"
    if path == "/api/devices/alerts":
        try:
            cfg = save_device_alert_config(body)
        except ValueError as exc:
            return 400, {"ok": False, "error": str(exc)}
        return 200, {"ok": True, "config": cfg}
    if path == "/api/devices/silence":
        return devices_silence_post(body, who)
    if path == "/api/devices/zeek-checksums":
        return devices_zeek_checksums_post(body, who)
    if path == "/api/devices/detectors":
        return devices_detectors_post(body, who)
    if path == "/api/devices/feeds/update":
        try:
            _devices_request_feed_update()
        except Exception as exc:
            return 500, {"ok": False, "error": "could not start the feed update: %s" % exc.__class__.__name__}
        return 200, {"ok": True, "started": True}
    if path == "/api/devices/feeds/key":
        key = str(body.get("key") or "").strip()
        if key and not _host._dw.feeds.KEY_RE.match(key):
            return 400, {"ok": False, "error": "That does not look like an abuse.ch Auth-Key"}
        with _DEVICES_CONF_LOCK:
            os.makedirs(DEVICES_CONF_DIR, mode=0o755, exist_ok=True)
            kpath = os.path.join(DEVICES_CONF_DIR, "abuse-ch.key")
            if key:
                fd = os.open(kpath + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(key + "\n")
                os.chmod(kpath + ".tmp", 0o600)
                os.replace(kpath + ".tmp", kpath)
            else:
                try:
                    os.unlink(kpath)
                except FileNotFoundError:
                    pass
        print("[devices] abuse.ch key %s by %s" % ("set" if key else "cleared", who), flush=True)
        try:
            _devices_request_feed_update()
        except Exception:
            pass
        return 200, {"ok": True, "key_set": bool(key)}
    if path == "/api/devices/indicators":
        action = str(body.get("action") or "")
        local = _devices_local_context() if action == "add" else ((), ())
        with _DEVICES_CONF_LOCK:
            data = _dw_conf_read("local-indicators.json")
            items = [x for x in (data.get("indicators") or []) if isinstance(x, dict)]
            if action == "add":
                try:
                    item = _host._dw.feeds.validate_local_indicator(body.get("indicator") or {}, router_ips=local[0],
                                                              lan_nets=local[1],
                                                              router_names=_devices_router_names(local[0]))
                except ValueError as exc:
                    return 400, {"ok": False, "error": str(exc)}
                items = [x for x in items if x.get("value") != item["value"]]
                if len(items) >= _host._dw.feeds.LOCAL_MAX:
                    return 400, {"ok": False, "error": "Too many local indicators (max %d)" % _host._dw.feeds.LOCAL_MAX}
                item.update(added=int(time.time()), added_by=who)
                items.append(item)
            elif action == "remove":
                value = str(body.get("value") or "").strip().lower()
                before = len(items)
                items = [x for x in items if str(x.get("value") or "").lower() != value]
                if len(items) == before:
                    return 404, {"ok": False, "error": "No such indicator"}
            else:
                return 400, {"ok": False, "error": "action must be add or remove"}
            _dw_conf_write("local-indicators.json", {"version": 1, "indicators": items})
        return 200, {"ok": True, "indicators": items}
    m = re.match(r"^/api/devices/([mwi][0-9a-f]{12,16})/(rename|expected|new-ack|quarantine|unquarantine|forget)$", path)
    if not m:
        return 404, {"ok": False, "error": "Not found"}
    did, action = m.group(1), m.group(2)
    devices, findings, _gen, _run = _devices_state()
    if action == "unquarantine":
        return _quar_release(did, who)
    if devices is None or not any(d["id"] == did for d in devices):
        return 404, {"ok": False, "error": "Unknown device"}
    if action == "quarantine":
        return _quar_request(next(d for d in devices if d["id"] == did), devices, body, who, client_ip)
    if action == "forget":
        return _devices_forget(next(d for d in devices if d["id"] == did), findings, who)
    if action == "rename":
        name = " ".join(str(body.get("name") or "").split())
        name = "".join(ch for ch in name if ch.isprintable())
        if len(name) > DEVICE_NAME_MAX:
            return 400, {"ok": False, "error": "Name too long (max %d characters)" % DEVICE_NAME_MAX}
        with _DEVICES_CONF_LOCK:
            data = _dw_conf_read("names.json")
            names = {k: v for k, v in (data.get("names") or {}).items()
                     if isinstance(k, str) and isinstance(v, str)}
            if name:
                names[did] = name
            else:
                names.pop(did, None)
            _dw_conf_write("names.json", {"version": 1, "names": names})
        return 200, {"ok": True, "id": did, "name": name or None}
    if action == "new-ack":
        # dismiss the "new device" row of Security > Local: an entry of kind
        # new_device in the expected-marks overlay (never matches a finding)
        with _DEVICES_CONF_LOCK:
            data = _dw_conf_read("expected.json")
            entries = [e for e in (data.get("entries") or []) if isinstance(e, dict) and e.get("indicator")
                       and not (e.get("kind") == "new_device" and e.get("device") == did)]
            entries.append({"device": did, "kind": "new_device", "indicator": "new_device",
                            "at": int(time.time()), "by": who, "note": ""})
            _dw_conf_write("expected.json", {"version": 1, "entries": entries})
        print("[devices] new device %s dismissed by %s" % (did, who), flush=True)
        return 200, {"ok": True, "id": did, "dismissed": True}
    fid = str(body.get("finding") or "")
    f = next((x for x in findings if x.get("id") == fid and x.get("device") == did), None)
    if f is None:       # a behaviour detector's shadow row (Detector tuning card)
        f = next((x for x in _devices_shadow()[0] if x.get("id") == fid and x.get("device") == did), None)
    if f is None:
        return 404, {"ok": False, "error": "Unknown finding for this device"}
    mark = bool(body.get("expected", True))
    scope = "*" if body.get("all_devices") else did
    with _DEVICES_CONF_LOCK:
        data = _dw_conf_read("expected.json")
        entries = [e for e in (data.get("entries") or []) if isinstance(e, dict) and e.get("indicator")]
        scopes = (scope,) if mark else (did, "*")
        entries = [e for e in entries if not (e.get("indicator") == f["indicator"] and e.get("kind") == f["kind"]
                                              and e.get("device") in scopes)]
        if mark:
            entries.append({"device": scope, "kind": f["kind"], "indicator": f["indicator"],
                            "at": int(time.time()), "by": who, "note": str(body.get("note") or "")[:200]})
        _dw_conf_write("expected.json", {"version": 1, "entries": entries})
    devices, _f, _g, _r = _devices_state()
    dev = next((d for d in devices or [] if d["id"] == did), {})
    return 200, {"ok": True, "id": did, "finding": fid, "expected": mark,
                 "health": dev.get("health"), "risk": dev.get("risk"), "reason": dev.get("reason")}


def _devices_forget(dev, findings, who):
    """Admin "Forget device": only offline devices without active findings
    (resolved = marked expected or silenced) and not quarantined. The
    request goes to the forget.json overlay; tuxwall-devicewatch removes the
    device, its aggregates and address history on its next cycle."""
    did = dev["id"]
    if dev.get("online"):
        return 409, {"ok": False, "error": "%s is online - only offline devices can be forgotten" % (
            dev.get("name") or did)}
    active = [f for f in findings if f.get("device") == did and not _host._dw.suppressed(f)]
    if active:
        return 409, {"ok": False, "error": "%s has %d active finding%s - resolve %s first (mark as expected or "
                     "silence)" % (dev.get("name") or did, len(active), "" if len(active) == 1 else "s",
                                   "it" if len(active) == 1 else "them")}
    if _quar_map().get(did):
        return 409, {"ok": False, "error": "%s is quarantined - release it first" % (dev.get("name") or did)}
    now = int(time.time())
    with _DEVICES_CONF_LOCK:
        entries = [e for e in _host._dw.forget_entries(_dw_conf_read("forget.json"), now) if e["device"] != did]
        entries.append({"device": did, "at": now, "by": who})
        _dw_conf_write("forget.json", {"version": 1, "entries": entries[-_host._dw.FORGET_MAX:]})
    print("[devices] forget %s (%s, %s, last seen %s) by %s" % (
        did, dev.get("name") or "?", dev.get("mac") or ",".join(dev.get("ips") or []) or "-",
        time.strftime("%Y-%m-%d %H:%M", time.localtime(dev.get("last_seen") or 0)), who), flush=True)
    return 200, {"ok": True, "id": did, "forgotten": True}


def _wg_conf_peer_allowed():
    """{public key: [AllowedIPs]} of the [Peer] sections of the WireGuard
    config (read-only; keys other than PublicKey/AllowedIPs are skipped)."""
    out, pk, allowed, in_peer = {}, None, [], False

    def flush():
        if in_peer and pk and _host._wgm.is_wg_key(pk):
            out[pk] = allowed
    try:
        with open(_host._wgm.WG_CONF, encoding="utf-8", errors="replace") as f:
            for line in f:
                ls = line.split("#", 1)[0].strip()
                if ls.startswith("["):
                    flush()
                    in_peer, pk, allowed = ls.lower() == "[peer]", None, []
                elif in_peer and "=" in ls:
                    k, v = (x.strip() for x in ls.split("=", 1))
                    if k.lower() == "publickey":
                        pk = v
                    elif k.lower() == "allowedips":
                        allowed += [x.strip() for x in v.split(",") if x.strip()]
            flush()
    except OSError:
        return {}
    return out


def _wg_peer_host_ips(address):
    """A peer's host routes from its client Address (as wg0.conf is written:
    a.b.c.d/32 plus the matching IPv6 /128)."""
    addr = str(address or "").split("/")[0].strip()
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return []
    if ip.version == 6:
        return ["%s/128" % ip.compressed]
    return ["%s/32" % addr, "%s/128" % _host._wgm.wg_client_v6(addr.split(".")[3])]


def _devices_wg_snapshot():
    """WireGuard peers for the device engine (public keys, names, allowed
    IPs, handshake time - never a private or preshared key). Written only
    when it changed; root-owned in /var/lib/tuxwall, read-only for the
    service."""
    peers = {}
    if os.path.exists(_host._wgm.WG_CONF):
        try:
            for p in _host._wgm.parse_wg_dump(_host._wgm._wg(["show", _host._wgm.WG_IFACE, "dump"]))["peers"]:
                if _host._wgm.is_wg_key(p["public_key"]):
                    peers[p["public_key"]] = {
                        "public_key": p["public_key"], "name": "",
                        "allowed_ips": [x.strip() for x in (p.get("allowed_ips") or "").split(",") if x.strip()],
                        "last_handshake": int(p.get("last_handshake") or 0)}
        except Exception:
            pass
        # wg0 down (or a peer not loaded yet): the AllowedIPs of the config,
        # never the client's interface Address (a /24 would cover every peer)
        conf = _wg_conf_peer_allowed()
        for pk, allowed in conf.items():
            peers.setdefault(pk, {"public_key": pk, "name": "", "last_handshake": 0, "allowed_ips": allowed})
        for sp in _host._wgm.load_wg_state().get("peers") or []:
            pk = sp.get("public_key")
            if not _host._wgm.is_wg_key(pk or ""):
                continue
            e = peers.setdefault(pk, {"public_key": pk, "name": "", "last_handshake": 0,
                                      "allowed_ips": _wg_peer_host_ips(sp.get("address"))})
            e["name"] = str(sp.get("name") or "")[:64]
    obj = {"schema": 1, "iface": _host._wgm.WG_IFACE, "peers": sorted(peers.values(), key=lambda p: p["public_key"])}
    try:
        with open(_host.DEVICES_WG_SNAPSHOT, encoding="utf-8") as f:
            old = json.load(f)
        if isinstance(old, dict) and old.get("peers") == obj["peers"]:
            return False
    except (OSError, ValueError):
        pass
    obj["generated_at"] = int(time.time())
    d = os.path.dirname(_host.DEVICES_WG_SNAPSHOT)
    if not os.path.isdir(d):
        os.makedirs(d, mode=0o755, exist_ok=True)
        os.chmod(d, 0o755)            # the engine (another user) reads it
    tmp = _host.DEVICES_WG_SNAPSHOT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, _host.DEVICES_WG_SNAPSHOT)
    if _host.DEVICES_WG_SNAPSHOT_LEGACY != _host.DEVICES_WG_SNAPSHOT:
        try:                          # the pre-3.3.7-fix location (a single-file bind mount)
            os.unlink(_host.DEVICES_WG_SNAPSHOT_LEGACY)
        except OSError:
            pass
    return True


def _devices_wg_loop():
    while True:
        try:
            _devices_wg_snapshot()
        except Exception as exc:
            print("[devices] WireGuard snapshot failed: %r" % (exc,), flush=True)
        time.sleep(DEVICES_WG_INTERVAL)


def start_devices_wg_snapshot():
    threading.Thread(target=_devices_wg_loop, name="devices-wg", daemon=True).start()


# --- Device quarantine (3.3.7) ----------------------------------------------
# The rule logic, persistence and boot restore live in www/includes/
# quarantine.py (tuxwall-quarantine.service loads the table at boot, before
# the network, so a quarantine survives a reboot even with the API down).
# The API takes the requests (admin + CSRF; the safety decision refuses the
# router, its upstream gateway, wide VPN peers and - unless confirm_self -
# the requesting admin's own device), and the device monitor below keeps the
# addresses in step with the inventory and the neighbour table (every 15 s
# while a device is quarantined) and expires entries.
# Separate from the Clients "Access" ban (/api/leases/ban: ufw deny + unbound
# refuse for one IPv4 address): both can be on; the device panel shows both.
DEVICES_MONITOR_INTERVAL = 60
DEVICES_QUAR_TICK = 15
DEVICES_MONITOR_START_DELAY = 5
_QUAR_LOCK = threading.Lock()
_QUAR = {"env": None, "last_error": "", "last_sync": 0}


def _quar_env():
    if _host._qm is None:
        return None
    if _QUAR["env"] is None:
        _QUAR["env"] = _host._qm.Env()
    return _QUAR["env"]


def _quar_map():
    """{device id: entry} of the persisted quarantine (expired entries
    included until the monitor drops them - they are not enforced)."""
    env = _quar_env()
    if env is None:
        return {}
    now = time.time()
    return {e["device"]: e for e in _host._qm.load_state(env)["entries"]
            if not (e.get("expires") and e["expires"] <= now)}


def _quar_wan():
    """Every WAN the quarantine's internet block covers (wan.wan_interfaces: the logical WANs,
    e.g. ppp0 for PPPoE; one today)."""
    return _wan.wan_interfaces()


def _devices_wg_peers():
    for path in (_host.DEVICES_WG_SNAPSHOT, _host.DEVICES_WG_SNAPSHOT_LEGACY):
        try:
            with open(path, encoding="utf-8") as f:
                peers = (json.load(f) or {}).get("peers")
            return peers if isinstance(peers, list) else []
        except FileNotFoundError:
            continue
        except (OSError, ValueError, AttributeError):
            return []
    return []


def _quar_detail(dev, devices=()):
    env = _quar_env()
    if env is None:
        return {"supported": False, "active": False}
    e = _quar_map().get(dev["id"])
    # an Access ban is per IPv4 address: only this device's addresses count,
    # not one it held before that another device has now
    mine = _host._qm.device_targets(dev, devices)["ips"]
    banned = sorted({b["ip"] for b in _host._dnsf.load_bans()} & set(mine))
    out = {"supported": True, "active": e is not None, "lease_banned": banned,
           "modes": list(_host._qm.MODES), "expires_options": list(_host._qm.EXPIRES),
           "actions": [{k: a.get(k) for k in ("ts", "action", "mode", "by", "code", "expires")}
                       for a in _host._qm.read_actions(env, dev["id"], 10)]}
    if e is not None:
        out.update(_host._qm.public_entry(e))
    return out


def _quar_apply_locked(env, st, ctx, force=False):
    changed, err = _host._qm.apply(env, _host._qm.plan(st, ctx, time.time()), force=force)
    _QUAR["last_error"] = err
    return changed, err


def _quar_label(name, did):
    return (name or did)[:64]


def _quar_request(dev, devices, body, who, client_ip):
    env = _quar_env()
    if env is None:
        return 503, {"ok": False, "error": "quarantine module unavailable"}
    mode = str(body.get("mode") or "")
    expires = str(body.get("expires") or "none")
    confirm_self = body.get("confirm_self") is True
    note = " ".join(str(body.get("note") or "").split())[:200]
    wan = _quar_wan()
    ctx = _host._qm.router_context(env, wan)
    targets = _host._qm.device_targets(dev, devices, _devices_wg_peers(), ctx.get("neigh"))
    refused = _host._qm.check_request(dev, targets, mode, expires, ctx, client_ip, confirm_self)
    if refused:
        _host._qm.log_action(env, {"action": "refused", "device": dev["id"], "mode": mode,
                             "code": refused[1].get("code"), "by": who})
        print("[devices] quarantine of %s refused (%s) for %s" % (dev["id"], refused[1].get("code"), who), flush=True)
        return refused
    now = time.time()
    entry = _host._qm.make_entry(dev, targets, mode, expires, now, by=who, note=note)
    if entry is None:
        return 409, {"ok": False, "code": "no_address", "error": "Nothing to match for this device"}
    with _QUAR_LOCK:
        st = _host._qm.load_state(env)
        old = {"version": 1, "wan": list(st["wan"]), "entries": list(st["entries"])}
        prev = next((e for e in st["entries"] if e["device"] == dev["id"]), None)
        st["entries"] = [e for e in st["entries"] if e["device"] != dev["id"]] + [entry]
        if len(st["entries"]) > _host._qm.MAX_ENTRIES:
            return 409, {"ok": False, "error": "Too many quarantined devices (max %d)" % _host._qm.MAX_ENTRIES}
        if wan:
            st["wan"] = wan
        _changed, err = _quar_apply_locked(env, st, ctx, force=True)
        if err:
            _quar_apply_locked(env, old, ctx, force=True)
            return 500, {"ok": False, "error": "nftables refused the quarantine: %s" % err}
        try:
            _host._qm.save_state(env, st)
        except OSError as exc:
            _quar_apply_locked(env, old, ctx, force=True)
            return 500, {"ok": False, "error": "could not save the quarantine: %s" % exc.__class__.__name__}
    _host._qm.log_action(env, {"action": "quarantine" if prev is None else "change", "device": dev["id"],
                         "mode": mode, "expires": entry.get("expires"), "by": who,
                         "self": bool(confirm_self and _host._qm.is_self(targets, client_ip, ctx))})
    print("[devices] %s quarantined (%s, expires %s) by %s" % (dev["id"], mode, expires, who), flush=True)
    _device_alert_quarantine("quarantine", entry, who)
    return 200, {"ok": True, "id": dev["id"], "quarantine": dict(_host._qm.public_entry(entry), active=True),
                 "warnings": _host._qm.warnings_for(dev, targets, mode)}


def _quar_release(did, who, reason="release"):
    env = _quar_env()
    if env is None:
        return 503, {"ok": False, "error": "quarantine module unavailable"}
    with _QUAR_LOCK:
        st = _host._qm.load_state(env)
        gone = next((e for e in st["entries"] if e["device"] == did), None)
        if gone is None:
            return 404, {"ok": False, "error": "This device is not quarantined"}
        st["entries"] = [e for e in st["entries"] if e["device"] != did]
        ctx = _host._qm.router_context(env, st["wan"])
        _changed, err = _quar_apply_locked(env, st, ctx, force=True)
        if err:
            return 500, {"ok": False, "error": "nftables refused the release: %s" % err}
        _host._qm.save_state(env, st)
    _host._qm.log_action(env, {"action": reason, "device": did, "mode": gone["mode"], "by": who})
    print("[devices] %s released (%s) by %s" % (did, reason, who), flush=True)
    _device_alert_quarantine(reason, gone, who)
    return 200, {"ok": True, "id": did, "quarantine": {"supported": True, "active": False}}


def devices_quarantine_sync(origin="periodic"):
    """Every minute: expire entries, refresh addresses from the inventory,
    make sure the table is loaded (rewritten only when it differs)."""
    env = _quar_env()
    if env is None:
        return None
    devices, _f, _g, running = _devices_state()
    expired = []
    with _QUAR_LOCK:
        st = _host._qm.load_state(env)
        wan = _quar_wan()
        ctx = _host._qm.router_context(env, wan or st["wan"])
        st2, expired, changed = _host._qm.sync(st, devices if running else [], time.time(), wan, _devices_wg_peers(),
                                         ctx.get("neigh"))
        if changed:
            try:
                _host._qm.save_state(env, st2)
            except OSError as exc:
                print("[devices] quarantine state not saved: %r" % (exc,), flush=True)
        if st2["wan"] != ctx.get("wan"):
            ctx = dict(ctx, wan=list(st2["wan"]))
        rewritten, err = _quar_apply_locked(env, st2, ctx)
    _QUAR["last_sync"] = int(time.time())
    for e in expired:
        _host._qm.log_action(env, {"action": "expire", "device": e["device"], "mode": e["mode"], "by": "auto"})
        _device_alert_quarantine("expire", e, "auto")
    if err or rewritten and origin != "startup" or expired:
        print("[devices] quarantine %s: %d active, %d expired%s%s" % (
            origin, len(st2["entries"]), len(expired), ", table rewritten" if rewritten else "",
            "; nft: " + err if err else ""), flush=True)
    return {"entries": len(st2["entries"]), "expired": len(expired), "rewritten": rewritten, "error": err}


# --- Device alerts (ntfy / webhook through the incident channels) ------------
# The engine appends new_device / finding events to events.jsonl; the device
# monitor tails it (inode + offset in DEVICE_ALERT_STATE, so a restart never
# repeats or loses events; the first run starts at the end) and sends them
# through _notify_async with the device settings as the gate (the incident
# minimum severity does not apply; "Send external notifications" and the
# channel URLs do). Dedupe: a finding once per FINDING_REALERT unless it
# escalates, a new device once. At most DEVICE_ALERT_MAX_PER_HOUR detection
# alerts per hour; the rest are counted and mentioned in the next one.
# Quarantine / release / expiry are always sent (they are admin actions).
DEVICE_ALERT_DEFAULTS = {"new_device": "lan", "findings": True, "min_severity": "medium", "quarantine": True}
DEVICE_ALERT_NEW = ("off", "lan", "all")
DEVICE_ALERT_SEVERITIES = ("medium", "high", "critical")
DEVICE_ALERT_MAX_PER_HOUR = 10
DEVICE_ALERT_READ_MAX = 2 << 20
FINDING_REALERT = 86400
_DEVICE_ALERT_LOCK = threading.Lock()


def _device_alert_config():
    raw = _host._alg._incident_read_json(_host._alg.ALERT_CONFIG_FILE, {}).get("devices")
    cfg = dict(DEVICE_ALERT_DEFAULTS)
    if isinstance(raw, dict):
        if raw.get("new_device") in DEVICE_ALERT_NEW:
            cfg["new_device"] = raw["new_device"]
        if raw.get("min_severity") in DEVICE_ALERT_SEVERITIES:
            cfg["min_severity"] = raw["min_severity"]
        for k in ("findings", "quarantine"):
            if isinstance(raw.get(k), bool):
                cfg[k] = raw[k]
    return cfg


def save_device_alert_config(body):
    cfg = _device_alert_config()
    if "new_device" in body:
        if body["new_device"] not in DEVICE_ALERT_NEW:
            raise ValueError("new_device must be off, lan or all")
        cfg["new_device"] = body["new_device"]
    if "min_severity" in body:
        if body["min_severity"] not in DEVICE_ALERT_SEVERITIES:
            raise ValueError("min_severity must be medium, high or critical")
        cfg["min_severity"] = body["min_severity"]
    for k in ("findings", "quarantine"):
        if k in body:
            cfg[k] = bool(body[k])
    with _host._alg._INCIDENT_LOCK:
        raw = _host._alg._incident_read_json(_host._alg.ALERT_CONFIG_FILE, {})
        raw = dict(raw) if isinstance(raw, dict) else {}
        if not raw:
            raw = _host._alg._load_alert_config()
        raw["devices"] = cfg
        _host._alg._incident_write_json(_host._alg.ALERT_CONFIG_FILE, raw)
    return cfg


def _device_alert_send(key, severity, title, detail, priority=None):
    _host._alg._notify_async({"id": "device-" + key, "key": "device:" + key, "severity": severity, "title": title,
                   "detail": detail, "status": "active", "first_seen": int(time.time()),
                   "last_seen": int(time.time())}, "device", force=True, priority=priority)


def _device_alert_quarantine(action, entry, who):
    try:
        if not _device_alert_config().get("quarantine"):
            return
        name = _quar_label(entry.get("name"), entry.get("device"))
        mode = "internet blocked" if entry.get("mode") == "internet" else "isolated from the network"
        if action == "quarantine" or action == "change":
            exp = entry.get("expires")
            _device_alert_send("q-" + entry["device"], "warning", "Device quarantined: %s" % name,
                               "%s by %s; %s." % (mode.capitalize(), who,
                                                  "expires %s" % time.strftime("%Y-%m-%d %H:%M", time.localtime(exp))
                                                  if exp else "no expiry"))
        elif action == "expire":
            _device_alert_send("q-" + entry["device"], "info", "Device released: %s" % name,
                               "The quarantine (%s) expired." % mode, priority="default")
        else:
            _device_alert_send("q-" + entry["device"], "info", "Device released: %s" % name,
                               "Quarantine (%s) lifted by %s." % (mode, who), priority="default")
    except Exception as exc:
        print("[devices] quarantine alert failed: %r" % (exc,), flush=True)


def _device_alert_what(f, ev=None):
    """One finding for a push alert: what happened, from which source, and
    what tells it apart from the device's other findings (the indicator,
    port, signature id) - several alerts for one device must not read alike."""
    ev = ev or {}
    title = f.get("title") or _host._dw.KIND_TEXT.get(f.get("kind") or ev.get("kind"), "Suspicious activity")
    src = _host._dw.SOURCE_TITLES.get(f.get("source") or ev.get("source"), "")
    if src and src.lower() not in title.lower():
        title += " (%s)" % src
    det = f.get("details") if isinstance(f.get("details"), dict) else {}
    bits = []
    ind = str(f.get("indicator") or "")
    if f.get("kind") == "ids_alert":
        if ind:
            bits.append(ind.replace("sid:", "signature "))
        if det.get("peer"):
            bits.append("peer %s" % det["peer"])
    elif ind:
        bits.append(ind)
    if det.get("port") and f.get("kind") != "ids_alert":
        bits.append("port %s%s" % (det["port"], "/" + det["proto"] if det.get("proto") else ""))
    if det.get("malware"):
        bits.append(str(det["malware"])[:60])
    if int(f.get("count") or 1) > 1:
        bits.append("seen %d times" % int(f["count"]))
    return title + (": " + ", ".join(bits) if bits else "")


def _device_alert_state():
    data = _host._alg._incident_read_json(_host.DEVICE_ALERT_STATE, {})
    return data if isinstance(data, dict) else {}


def _device_alert_save(st):
    tmp = _host.DEVICE_ALERT_STATE + ".tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(st, f)
        os.replace(tmp, _host.DEVICE_ALERT_STATE)
    except OSError as exc:
        print("[devices] alert state not saved: %r" % (exc,), flush=True)


def _device_events_read(path, offset):
    """Complete JSON lines from offset -> (events, new offset)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return [], offset
    try:
        if (os.fstat(fd).st_mode & 0o170000) != 0o100000:
            return [], offset
        os.lseek(fd, offset, os.SEEK_SET)
        data = os.read(fd, DEVICE_ALERT_READ_MAX)
    finally:
        os.close(fd)
    end = data.rfind(b"\n")
    if end < 0:
        return [], offset
    out = []
    for line in data[:end].split(b"\n"):
        try:
            ev = json.loads(line.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(ev, dict):
            out.append(ev)
    return out, offset + end + 1


def _device_events_new(st):
    path = os.path.join(DEVICES_STATE_DIR, "events.jsonl")
    try:
        s1 = os.stat(path)
    except OSError:
        s1 = None
    if "inode" not in st:
        st["inode"], st["offset"] = (s1.st_ino, s1.st_size) if s1 else (0, 0)
        return []
    if s1 is None:
        return []
    evs = []
    if s1.st_ino != st.get("inode"):
        try:
            if os.stat(path + ".1").st_ino == st.get("inode"):
                evs, _o = _device_events_read(path + ".1", int(st.get("offset") or 0))
        except OSError:
            pass
        st["inode"], st["offset"] = s1.st_ino, 0
    elif s1.st_size < int(st.get("offset") or 0):
        st["offset"] = 0
    more, st["offset"] = _device_events_read(path, int(st.get("offset") or 0))
    return evs + more


def devices_alert_pass():
    """Send alerts for the engine events written since the last pass."""
    if _host._dw is None:
        return 0
    with _DEVICE_ALERT_LOCK:
        st = _device_alert_state()
        before = json.dumps(st, sort_keys=True)
        events = _device_events_new(st)
        cfg = _device_alert_config()
        now = time.time()
        sent_keys = {k: v for k, v in (st.get("sent") or {}).items() if now - float(v or 0) < 30 * 86400}
        window = [t for t in (st.get("window") or []) if now - float(t) < 3600]
        held = int(st.get("held") or 0)
        sent = 0
        devices = findings = None
        if events:
            devices, findings, _g, _r = _devices_state()
        by_dev = {d["id"]: d for d in devices or []}
        by_fid = {f.get("id"): f for f in findings or []}
        mode_of = _host._alg._alert_mode_fn() if events else None
        for ev in events[-500:]:
            typ = ev.get("type")
            dev = by_dev.get(ev.get("device")) or {}
            name = _quar_label(dev.get("name"), str(ev.get("device") or "?"))
            if typ == "new_device":
                if cfg["new_device"] == "off" or (cfg["new_device"] == "lan" and dev.get("zone") != "lan"):
                    continue
                key = "n:%s" % ev.get("device")
                if key in sent_keys:
                    continue
                private = dev.get("private_mac") or ev.get("private_mac")
                vendor = dev.get("vendor") or ""
                if private:
                    vendor = "Private (randomised) MAC address" if vendor in ("", "Private MAC") \
                        else vendor + ", private MAC"
                todo = _devices_guidance("new_device", dev.get("type"), first_only=True)
                msg = ("New device on %s: %s" % (dev.get("zone_name") or dev.get("zone") or "the network", name),
                       "%s. First seen %s. Review it on the Clients page.%s" % (
                           vendor or "Unknown vendor", time.strftime("%H:%M", time.localtime(ev.get("ts") or now)),
                           "\nWhat to do: " + todo if todo else ""),
                       "info")
            elif typ == "finding":
                if not cfg["findings"]:
                    continue
                f = by_fid.get(ev.get("finding")) or {}
                sev = f.get("severity") or ev.get("severity")
                if _host._dw.SEV_RANK.get(sev, 0) < _host._dw.SEV_RANK[cfg["min_severity"]] or _host._dw.suppressed(f):
                    continue
                key = "f:%s" % ev.get("finding")
                if key in sent_keys and not ev.get("escalated") and now - float(sent_keys[key]) < FINDING_REALERT:
                    continue
                todo = _devices_guidance(f or ev, dev.get("type"), first_only=True)
                msg = ("Device flagged: %s" % name,
                       "%s. Review it on the Clients page (Health).%s" % (
                           _device_alert_what(f, ev), "\nWhat to do: " + todo if todo else ""),
                       "critical" if sev == "critical" else "warning")
            else:
                continue
            mode = mode_of("device:" + key)
            if mode == "off":                  # alert type switched off (3.4.3)
                continue
            sent_keys[key] = now
            if mode == "dashboard":            # listed in System > Alerts, no push, not rate-limited
                _host._alg._alert_log_push({"id": "device-" + key, "key": "device:" + key, "severity": msg[2],
                                 "title": msg[0], "detail": msg[1]}, "device", "dashboard_only")
                continue
            if len(window) >= DEVICE_ALERT_MAX_PER_HOUR:
                held += 1
                _host._alg._alert_log_push({"id": "device-" + key, "key": "device:" + key, "severity": msg[2],
                                 "title": msg[0], "detail": msg[1]}, "device", "rate_limited")
                continue
            title, detail, sev = msg
            if held:
                detail += " (+%d more device alert(s) held back in the last hour.)" % held
                held = 0
            _device_alert_send(key, sev, title, detail, priority="default" if sev == "info" else None)
            window.append(now)
            sent += 1
        if held and len(window) < DEVICE_ALERT_MAX_PER_HOUR:
            _device_alert_send("held", "warning", "Device alerts held back",
                               "%d device alert(s) were held back by the rate limit - see the Clients page." % held)
            window.append(now)
            held = 0
        st.update(sent=sent_keys, window=window, held=held)
        if json.dumps(st, sort_keys=True) != before:
            _device_alert_save(st)
    return sent


def _quar_active():
    env = _quar_env()
    return bool(env is not None and _host._qm.load_state(env)["entries"])


def _devices_monitor_loop():
    """Every minute: quarantine sync + device alerts. While a device is
    quarantined the sync runs every DEVICES_QUAR_TICK seconds, so a new
    address (DHCP renewal, IPv6 privacy address) is blocked within about
    that long - the neighbour table is read directly."""
    time.sleep(DEVICES_MONITOR_START_DELAY)
    origin = "startup"
    last_full = 0.0
    while True:
        now = time.monotonic()
        full = now - last_full >= DEVICES_MONITOR_INTERVAL
        try:
            if full or _quar_active():
                devices_quarantine_sync(origin)
        except Exception as exc:
            print("[devices] quarantine sync failed: %r" % (exc,), flush=True)
        if full:
            last_full = now
            try:
                devices_alert_pass()
            except Exception as exc:
                print("[devices] alert pass failed: %r" % (exc,), flush=True)
        origin = "periodic"
        time.sleep(DEVICES_QUAR_TICK)


def start_devices_monitor():
    threading.Thread(target=_devices_monitor_loop, name="devices-monitor", daemon=True).start()
