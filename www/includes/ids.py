"""Intrusion detection views: Suricata alerts and rule suppression, the Zeek
status/notices/connections view and QUIC connections, and the Suricata / ufw
evidence attached to ban reports. Moved out of api_server.py unchanged
(3.6.0 split): api_server.py serves the /api/security/suricata and zeek
routes.

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__).
"""
import ipaddress
import json
import os
import re
import threading
import time

_host = None


def bind(host):
    global _host
    _host = host


# --- Suricata IDS ----------------------------------------------------------
SURICATA_EVE_LOG = "/var/log/suricata/eve.json"
SURICATA_WINDOW = 86400
SURICATA_TAIL_BYTES = 4 * 1024 * 1024
SURICATA_SEVERITY = {"1": "HIGH", "2": "MEDIUM", "3": "LOW"}


def _suricata_tail_lines():
    """Read complete JSON lines from the tail of eve.json (bounded memory)."""
    try:
        st = os.stat(SURICATA_EVE_LOG)
    except OSError:
        return None
    if st.st_size == 0:
        return []
    start = max(0, st.st_size - SURICATA_TAIL_BYTES)
    try:
        with open(SURICATA_EVE_LOG, "r", errors="replace") as f:
            f.seek(start)
            if start:
                f.readline()
            data = f.read()
    except OSError:
        return None
    lines = []
    for raw in data.splitlines():
        raw = raw.strip()
        if raw:
            lines.append(raw)
    return lines


def build_suricata(window=None):
    """Recent Suricata signature alerts read from eve.json (IDS mode);
    window=(since, until): only that window's alerts (up to
    SECURITY_WINDOW_EVENTS instead of the newest 30).

    Suricata runs as a passive sensor: it inspects a copy of each packet via
    af-packet and never sits in the forwarding path, so there is no throughput
    impact on the router.
    """
    lines = _suricata_tail_lines()
    if lines is None:
        return {
            "ok": True, "enabled": False, "count_24h": 0, "alerts": [], "top": [],
            "hint": ("Suricata is not installed or not writing /var/log/suricata/eve.json. "
                     "Install it in passive IDS mode to add signature alerts to the AI "
                     "Threat Summary."),
        }
    now = time.time()
    alerts = []
    for raw in lines:
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(ev, dict) or ev.get("event_type") != "alert":
            continue
        alert = ev.get("alert") or {}
        sig = (alert.get("signature") or "").strip()
        if not sig:
            continue
        ts = _host._parse_iso(ev.get("timestamp")) or now
        if now - ts > SURICATA_WINDOW:
            continue
        alerts.append({
            "ts": ts,
            "sig": sig[:120],
            "sid": alert.get("signature_id"),
            "category": (alert.get("category") or "").strip(),
            "severity": SURICATA_SEVERITY.get(str(alert.get("severity")), "LOW"),
            "src": ev.get("src_ip") or "",
            "sport": ev.get("src_port") or "",
            "dst": ev.get("dest_ip") or "",
            "dport": ev.get("dest_port") or "",
            "proto": (ev.get("proto") or "").upper(),
        })
    alerts.sort(key=lambda a: a["ts"], reverse=True)
    if window:
        win = [a for a in alerts if window[0] <= a["ts"] < window[1]]
        return {"ok": True, "enabled": True, "since": window[0], "until": window[1], "count": len(win),
                "alerts": win[:_host._sec.SECURITY_WINDOW_EVENTS], "truncated": len(win) > _host._sec.SECURITY_WINDOW_EVENTS,
                # eve.json is read from its last SURICATA_TAIL_BYTES, alerts of the last SURICATA_WINDOW
                "oldest_kept": alerts[-1]["ts"] if alerts else None}

    top = {}
    for a in alerts:
        key = (a["sig"], a["sid"])
        if key not in top:
            top[key] = {
                "sig": a["sig"], "sid": a["sid"],
                "category": a["category"], "severity": a["severity"],
                "count": 0, "last_ts": a["ts"],
            }
        top[key]["count"] += 1
        if a["ts"] > top[key]["last_ts"]:
            top[key]["last_ts"] = a["ts"]
    top_list = sorted(top.values(), key=lambda t: (-t["count"], t["severity"]))

    return {
        "ok": True,
        "enabled": True,
        "count_24h": len(alerts),
        "alerts": alerts[:30],
        "top": top_list[:10],
        **_suricata_talkers(alerts),
    }


# Rule suppression (A8, 3.3.7): a TuxWall marker block in threshold.config
# (suricata_suppress.py: hand-written lines are never touched; suricata -T on
# the new file, reload-rules, restore on failure). The reload of a full ET
# ruleset takes a while, so POST starts a background job (202) and GET
# /api/security/suricata/suppress reports it. Admin only (names devices and
# addresses: ADMIN_GET_PREFIXES; POST: admin + same Origin).
_SUR_SUP_JOB = {"running": False}
_SUR_SUP_LOCK = threading.Lock()


def _suricata_sid_hits(sid, addrs=None, window=SURICATA_WINDOW):
    """Alerts of one SID in the eve.json tail of the last 24 h (optionally
    only those with one of addrs as source or destination)."""
    lines = _suricata_tail_lines() or []
    want = set(addrs or [])
    needle = '"signature_id":%d' % sid
    now = time.time()
    n = 0
    for raw in lines:
        if needle not in raw.replace(" ", ""):
            continue
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(ev, dict) or ev.get("event_type") != "alert":
            continue
        if (ev.get("alert") or {}).get("signature_id") != sid:
            continue
        ts = _host._parse_iso(ev.get("timestamp")) or now
        if now - ts > window:
            continue
        if want and ev.get("src_ip") not in want and ev.get("dest_ip") not in want:
            continue
        n += 1
    return n


def _suricata_suppress_device(body):
    """Inventory record for scope "device": by device id or by one of its
    addresses (Sensors rows) -> {id, name, addrs = current v4/v6}."""
    devices = (_host._devm._devices_state()[0] if _host._dw is not None else None) or []
    did = str(body.get("device") or "")
    ip = str(body.get("ip") or "").strip()
    dev = None
    if did:
        dev = next((d for d in devices if d.get("id") == did), None)
    elif ip:
        dev = next((d for d in devices if ip in (d.get("current_ips") or [])), None) or \
            next((d for d in devices if ip in (d.get("ips") or []) or ip in (d.get("ipv6") or [])), None)
    if dev is None:
        return None
    addrs = [a for a in (dev.get("current_ips") or []) if "/" not in str(a)]
    if ip and ip not in addrs and not did:
        addrs.append(ip)
    return {"id": dev.get("id"), "name": dev.get("name") or dev.get("mac") or dev.get("id"), "addrs": addrs}


def build_suricata_suppress():
    if _host._ssup is None:
        return 503, {"ok": False, "error": "suricata_suppress module unavailable"}
    st = _host._ssup.state()
    for e in st["entries"]:
        e["key"] = _host._ssup.entry_key(e)
        e["risky"] = _host._ssup.risky(e.get("sig"))
    with _SUR_SUP_LOCK:
        job = {k: _SUR_SUP_JOB.get(k) for k in ("running", "action", "sid", "started", "finished", "ok", "message")}
    return 200, dict(st, ok=True, job=job, max=_host._ssup.MAX_RULES, installed=os.path.exists(_host._ssup.SURICATA_YAML))


def _suricata_suppress_run(new_text, action, sid, who):
    try:
        res = _host._ssup.apply(new_text)
    except Exception as exc:
        res = {"ok": False, "message": "could not write threshold.config (%s)" % exc.__class__.__name__}
    print("[suricata] %s sid %s by %s: %s" % (action, sid, who, res.get("message")), flush=True)
    with _SUR_SUP_LOCK:
        _SUR_SUP_JOB.update(running=False, finished=int(time.time()), ok=bool(res.get("ok")),
                            message=str(res.get("message") or "")[:240])


def suricata_suppress_post(body, identity):
    """POST /api/security/suricata/suppress {action: add, sid, scope
    network|device, device|ip, sig, category, note} | {action: remove, key}."""
    if _host._ssup is None:
        return 503, {"ok": False, "error": "suricata_suppress module unavailable"}
    who = (identity or {}).get("username") or "?"
    action = str(body.get("action") or "")
    if not os.path.exists(_host._ssup.SURICATA_YAML):
        return 409, {"ok": False, "error": "Suricata is not installed"}
    with _SUR_SUP_LOCK:
        if _SUR_SUP_JOB.get("running"):
            return 409, {"ok": False, "error": "A suppression change is still being applied"}
        text = _host._ssup.read()
        try:
            _b, block, _a = _host._ssup.split(text)
            entries = _host._ssup.parse_block(block)
        except _host._ssup.BlockError as exc:
            return 409, {"ok": False, "error": str(exc) + " - fix or remove it by hand first"}
        if action == "add":
            dev = None
            if body.get("scope") == "device":
                dev = _suricata_suppress_device(body)
                if dev is None:
                    return 404, {"ok": False, "error": "Unknown device - suppress network-wide instead"}
            try:
                e = _host._ssup.validate_new(dict(body, hits_24h=0), time.time(), who, dev)
            except ValueError as exc:
                return 400, {"ok": False, "error": str(exc)}
            if any(h["sid"] == e["sid"] and not h["scoped"] for h in _host._ssup.hand_sids(text)):
                return 409, {"ok": False, "error": "SID %d is already suppressed by a hand-written line in "
                                                   "threshold.config" % e["sid"]}
            if any(x["sid"] == e["sid"] and x["scope"] == "network" for x in entries) and e["scope"] == "device":
                return 409, {"ok": False, "error": "SID %d is already suppressed network-wide" % e["sid"]}
            e["hits_24h"] = _suricata_sid_hits(e["sid"], e["addrs"] if e["scope"] == "device" else None)
            try:
                entries = _host._ssup.merge(entries, e)
            except ValueError as exc:
                return 400, {"ok": False, "error": str(exc)}
            sid = e["sid"]
        elif action == "remove":
            key = str(body.get("key") or "")
            keep = [x for x in entries if _host._ssup.entry_key(x) != key]
            if len(keep) == len(entries):
                return 404, {"ok": False, "error": "No such suppressed rule"}
            sid = key.split(":", 1)[0]
            entries = keep
        else:
            return 400, {"ok": False, "error": "action must be add or remove"}
        new_text = _host._ssup.render(text, entries)
        _SUR_SUP_JOB.clear()
        _SUR_SUP_JOB.update(running=True, action=action, sid=sid, started=int(time.time()), finished=None, ok=None,
                            message="")
    threading.Thread(target=_suricata_suppress_run, args=(new_text, action, sid, who), name="suricata-suppress",
                     daemon=True).start()
    return 202, {"ok": True, "started": True, "action": action, "sid": sid}


def _suricata_talkers(alerts):
    """Aggregate the alert window for the Overview's Router Insights panel:
    the hosts involved in the most alerts (as source or destination), the
    most-targeted destination ports, and alerts per hour."""
    hosts = {}
    ports = {}
    hourly = {}
    now = time.time()
    for a in alerts:
        sev = a.get("severity") or "LOW"
        for role, ip, peer in (("src", a.get("src"), a.get("dst")),
                               ("dst", a.get("dst"), a.get("src"))):
            if not ip or (role == "dst" and ip == a.get("src")):
                continue
            h = hosts.get(ip)
            if h is None:
                try:
                    local = ipaddress.ip_address(ip).is_private
                except ValueError:
                    local = False
                h = hosts[ip] = {"ip": ip, "local": local, "count": 0, "as_src": 0,
                                 "as_dst": 0, "high": 0, "medium": 0, "low": 0,
                                 "last_ts": a.get("ts") or 0, "_sigs": {}, "_peers": set()}
            h["count"] += 1
            h["as_" + role] += 1
            h[sev.lower() if sev.lower() in ("high", "medium", "low") else "low"] += 1
            sig = a.get("sig") or "unknown"
            h["_sigs"][sig] = h["_sigs"].get(sig, 0) + 1
            if peer and len(h["_peers"]) < 500:
                h["_peers"].add(peer)
            if (a.get("ts") or 0) > h["last_ts"]:
                h["last_ts"] = a.get("ts") or 0
        dport = a.get("dport")
        if dport:
            key = "{}/{}".format(dport, a.get("proto") or "")
            ports[key] = ports.get(key, 0) + 1
        ts = a.get("ts")   # epoch seconds (build_suricata parses eve.json timestamps)
        if isinstance(ts, (int, float)) and now - ts < 86400:
            bucket = int(ts // 3600) * 3600
            hourly[bucket] = hourly.get(bucket, 0) + 1
    talkers = sorted(hosts.values(), key=lambda h: (-h["count"], -h["high"]))[:15]
    for h in talkers:
        sigs = sorted(h.pop("_sigs").items(), key=lambda kv: -kv[1])
        h["sigs"] = [{"sig": k, "count": v} for k, v in sigs[:3]]
        h["peers"] = len(h.pop("_peers"))
    first_hour = int(now // 3600) * 3600 - 23 * 3600
    return {
        "talkers": talkers,
        "talker_hosts": len(hosts),
        "top_ports": [{"port": k, "count": v} for k, v in
                      sorted(ports.items(), key=lambda kv: -kv[1])[:10]],
        "hourly": [{"t": first_hour + i * 3600, "count": hourly.get(first_hour + i * 3600, 0)}
                   for i in range(24)],
    }


# --- Zeek (passive network analysis) ----------------------------------------
# Zeek runs as a passive sensor on the LAN interface (enp6s0): it sniffs a
# copy of every packet but never sits in the forwarding path, so router
# throughput is unaffected. Two feeds back the Security tab panels:
#   notice.log — Zeek's Notice framework events (scan detection, SSL
#                certificate anomalies, DNS weirdness, protocol violations)
#   conn.log   — per-connection records used to build an outbound activity
#                profile per LAN device for malware/C2 hunting.

ZEEK_LOG_DIR = "/opt/zeek/logs/current"
ZEEK_NOTICE_LOG = os.path.join(ZEEK_LOG_DIR, "notice.log")
ZEEK_CONN_LOG = os.path.join(ZEEK_LOG_DIR, "conn.log")
ZEEK_WINDOW = 86400
ZEEK_TAIL_BYTES = 4 * 1024 * 1024
ZEEK_DEVICE_WINDOW = 3600


def _zeek_tail_lines(path):
    """Read complete JSON lines from the tail of a Zeek log (bounded memory)."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    if st.st_size == 0:
        return []
    start = max(0, st.st_size - ZEEK_TAIL_BYTES)
    try:
        with open(path, "r", errors="replace") as f:
            f.seek(start)
            if start:
                f.readline()
            data = f.read()
    except OSError:
        return None
    return [raw.strip() for raw in data.splitlines() if raw.strip()]


def _zeek_endpoint(ev, vec_key, addr_key):
    """Extract ("addr", "port") from a Zeek JSON record, tolerating both the
    flattened layout ("id.orig_h" / "id.orig_p") and the structured one
    ("src": [{"addr": ..., "port": ...}]) used by different Zeek writers."""
    val = ev.get(vec_key)
    if isinstance(val, dict):
        return str(val.get("addr") or ""), val.get("port")
    if isinstance(val, list) and val and isinstance(val[0], dict):
        return str(val[0].get("addr") or ""), val[0].get("port")
    return str(ev.get(addr_key) or ""), ev.get("id.orig_p" if addr_key == "id.orig_h" else "id.resp_p")


def _zeek_is_lan(ip):
    """True for addresses on this router's LAN/VPN side (private ranges)."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def build_zeek():
    """Recent Zeek notices plus per-LAN-device outbound activity, read live
    from /opt/zeek/logs/current. Refreshed by the Security tab poll."""
    if not os.path.exists(ZEEK_NOTICE_LOG) and not os.path.exists(ZEEK_CONN_LOG):
        return {
            "ok": True, "enabled": False, "count_24h": 0, "notices": [],
            "devices": [],
            "hint": ("Zeek is not installed or not writing logs to "
                     "/opt/zeek/logs/current. Install Zeek (zeek.org), load "
                     "the JSON log scripts, and 'zeekctl deploy' on the LAN "
                     "interface to populate this panel."),
        }
    now = time.time()

    # --- Notices (24h) ---
    notices = []
    for raw in _zeek_tail_lines(ZEEK_NOTICE_LOG) or []:
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(ev, dict) or not ev.get("note"):
            continue
        try:
            ts = float(ev.get("ts") or 0)
        except (TypeError, ValueError):
            continue
        if not ts or now - ts > ZEEK_WINDOW:
            continue
        src, sport = _zeek_endpoint(ev, "src", "id.orig_h")
        dst, dport = _zeek_endpoint(ev, "dst", "id.resp_h")
        notices.append({
            "ts": ts,
            "note": str(ev.get("note"))[:60],
            "msg": str(ev.get("msg") or "")[:160],
            "src": src, "sport": sport or "",
            "dst": dst, "dport": dport or "",
        })
    notices.sort(key=lambda n: n["ts"], reverse=True)

    # --- Per-device outbound profile (1h window) ---
    # A device talking to many unknown external hosts, or regularly beeping
    # at the same one, is the classic malware check-in pattern.
    devices = {}
    for raw in _zeek_tail_lines(ZEEK_CONN_LOG) or []:
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        try:
            ts = float(ev.get("ts") or 0)
        except (TypeError, ValueError):
            continue
        if not ts or now - ts > ZEEK_DEVICE_WINDOW:
            continue
        orig = str(ev.get("id.orig_h") or "")
        resp = str(ev.get("id.resp_h") or "")
        if _zeek_is_lan(orig):
            dev, peer = orig, resp
        elif _zeek_is_lan(resp):
            dev, peer = resp, orig
        else:
            continue
        if not dev or not peer or _zeek_is_lan(peer):
            continue
        d = devices.setdefault(dev, {"device": dev, "conns": 0, "peers": {},
                                     "last_ts": ts})
        d["conns"] += 1
        d["peers"][peer] = d["peers"].get(peer, 0) + 1
        if ts > d["last_ts"]:
            d["last_ts"] = ts
    device_list = []
    for d in devices.values():
        top_peer, top_hits = max(d["peers"].items(), key=lambda kv: kv[1])
        device_list.append({
            "device": d["device"],
            "conns": d["conns"],
            "peer_count": len(d["peers"]),
            "top_peer": top_peer,
            "top_peer_hits": top_hits,
            "last_ts": d["last_ts"],
        })
    device_list.sort(key=lambda v: (-v["conns"], v["device"]))
    device_list = device_list[:50]

    return {
        "ok": True,
        "enabled": True,
        "count_24h": len(notices),
        "notices": notices[:100],
        "devices": device_list,
    }


# --- Zeek QUIC connections ----------------------------------------------------
# Every UDP/TLS (QUIC) flow from a LAN device to an external peer, read live
# from quic.log. Ordinary HTTP/3 carries a real SNI on port 443; an
# anonymous QUIC tunnel (proxy/VPN tooling) shows odd ports and no SNI.

ZEEK_QUIC_LOG = os.path.join(ZEEK_LOG_DIR, "quic.log")
ZEEK_QUIC_WINDOW = 3600


def build_zeek_quic():
    """Recent QUIC flows per LAN device (last hour), read from quic.log."""
    if not os.path.exists(ZEEK_QUIC_LOG):
        return {
            "ok": True, "enabled": False, "count_1h": 0, "flows": [],
            "hint": ("Zeek is not writing quic.log — no QUIC traffic seen yet "
                     "or the QUIC analyzer is disabled."),
        }
    now = time.time()
    flows = []
    for raw in _zeek_tail_lines(ZEEK_QUIC_LOG) or []:
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        try:
            ts = float(ev.get("ts") or 0)
        except (TypeError, ValueError):
            continue
        if not ts or now - ts > ZEEK_QUIC_WINDOW:
            continue
        orig = str(ev.get("id.orig_h") or "")
        resp = str(ev.get("id.resp_h") or "")
        if _zeek_is_lan(orig):
            dev, peer = orig, resp
        elif _zeek_is_lan(resp):
            dev, peer = resp, orig
        else:
            continue
        if not peer or _zeek_is_lan(peer):
            continue
        flows.append({
            "ts": ts,
            "device": dev,
            "peer": peer,
            "port": ev.get("id.resp_p") or "",
            "version": str(ev.get("version") or "")[:40],
            "sni": str(ev.get("server_name") or ""),
        })
    flows.sort(key=lambda f: f["ts"], reverse=True)
    return {
        "ok": True,
        "enabled": True,
        "count_1h": len(flows),
        "flows": flows[:100],
    }


# --- Suricata evidence for ban reports -------------------------------------
# When a ban is reported to tuxwall.org, enrich the report with what Suricata
# actually saw from that IP so the community report card carries a real abuse
# type (bruteforce, scan, ssh, ...) instead of the generic "how it was banned
# locally" category. Informational/noisy signatures are ignored: they say
# nothing about the IP's intent and would mislabel benign traffic.

# Signature/category fragments that carry no abuse signal.
_SURICATA_NOISE = (
    "et info", "et policy", "suricata ethertype", "excessive header repetition",
    "misc activity", "generic protocol command decode", "unknown protocol",
    "applayer", "detect protocol", "tcp window", "reassembly",
    "microsoft connection test", "github cdn", "dns over https",
)

# Ordered rules: first keyword hit wins for a given alert. Specific abuse
# categories come first; "scan" precedes "ssh" so "ET SCAN Potential SSH
# Scan" is a scan, not an ssh attack, while "SSH Bruteforce" is caught by
# the earlier bruteforce rule.
_SURICATA_CAT_RULES = (
    ("malware", ("malware", "botnet", "trojan", "c&c", "cnc", "backdoor",
                 "ransomware", "mirai")),
    ("dos", ("ddos", "dos", "flood")),
    ("bruteforce", ("brute", "dictionary", "credential", "hydra",
                    "password guess", "multiple failed login", "bad-auth")),
    ("rdp", ("rdp", "vnc", "remote desktop")),
    ("scan", ("scan", "probe", "sweep", "nmap")),
    ("ssh", ("ssh",)),
    ("web", ("sql injection", "xss", "lfi", "rfi", "command injection",
             "web attack", "web-server", "web_server", "file upload",
             "cve-", "exploit", "shellcode")),
    ("spam", ("spam", "smtp", "phishing")),
)


def _suricata_alert_category(sig, cat):
    text = ("%s %s" % (sig, cat)).lower()
    for frag in _SURICATA_NOISE:
        if frag in text:
            return ""
    for cat_name, keys in _SURICATA_CAT_RULES:
        for k in keys:
            if k in text:
                return cat_name
    return ""


def suricata_evidence_for_ip(ip, window=SURICATA_WINDOW):
    """Best abuse category and top signature Suricata saw from this IP.

    Returns (category, signature). ("", "") when Suricata has no meaningful
    (non-informational) alert for the IP in the window — the caller then
    keeps the category it chose itself.
    """
    alerts = suricata_alerts_for_ip(ip, window)
    if not alerts:
        return ("", "")
    return (alerts[0]["category"], alerts[0]["sig"])


def suricata_alerts_for_ip(ip, window=SURICATA_WINDOW):
    """Meaningful Suricata alerts from this IP, aggregated by signature.

    Returns a list of {"sig", "sid", "count", "category", "ts"} sorted by
    alert count (ties: most recent), capped at 5 — the payload sent to
    tuxwall.org stays small and the report card shows the loudest
    signatures. Informational/noisy signatures are skipped just as in
    suricata_evidence_for_ip().
    """
    lines = _suricata_tail_lines()
    if not lines:
        return []
    now = time.time()
    agg = {}
    for raw in lines:
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(ev, dict) or ev.get("event_type") != "alert":
            continue
        if (ev.get("src_ip") or "") != ip:
            continue
        alert = ev.get("alert") or {}
        sig = (alert.get("signature") or "").strip()
        if not sig:
            continue
        ts = _host._parse_iso(ev.get("timestamp")) or now
        if now - ts > window:
            continue
        cat = _suricata_alert_category(sig, alert.get("category") or "")
        if not cat:
            continue
        key = (sig, alert.get("signature_id"))
        entry = agg.setdefault(key, {
            "sig": sig[:120], "sid": alert.get("signature_id"),
            "count": 0, "category": cat, "ts": 0.0,
        })
        entry["count"] += 1
        if ts > entry["ts"]:
            entry["ts"] = ts
    return sorted(agg.values(),
                  key=lambda e: (-e["count"], -e["ts"]))[:5]


# --- UFW evidence for ban reports -------------------------------------------
# Suricata only sees what a signature describes — a well-formed SYN to a closed
# port matches nothing, which is most of what a home firewall actually gets.
# The UFW drop log is the record that sees those attackers, so when there is no
# Suricata evidence the ban report falls back to it: the drop pattern is
# summarised into the reason ("port scan: 14 ports probed", "telnet probe: 26
# packets to port 23") and the category maps off that text.

UFW_EVIDENCE_WINDOW = 7 * 86400
_UFW_SRC_RE = re.compile(r"SRC=(\S+)")
_UFW_DPT_RE = re.compile(r"DPT=(\d+)")
_UFW_TS_RE = re.compile(r"^(\S+)")

# Well-known ports worth naming in the evidence phrase.
_UFW_PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
}


def ufw_evidence_for_ip(ip, window=UFW_EVIDENCE_WINDOW):
    """This IP's firewall-drop record from the live UFW log.

    Returns None when the log is unreadable, else a dict with the packet
    count, per-port counts (sorted busiest first) and first/last drop
    timestamps. Reads the current log file only — rotated files fall
    outside the evidence window anyway.
    """
    ports = {}
    total = 0
    first = None
    last = None
    cutoff = time.time() - window
    try:
        with open(_host.UFW_LOG, "r", errors="replace") as f:
            for line in f:
                if ("SRC=%s " % ip) not in line:
                    continue
                m = _UFW_TS_RE.match(line)
                if m:
                    ts = _host._parse_iso(m.group(1))
                    if ts and ts >= cutoff:
                        if first is None or ts < first:
                            first = ts
                        if last is None or ts > last:
                            last = ts
                total += 1
                d = _UFW_DPT_RE.search(line)
                if d:
                    p = int(d.group(1))
                    ports[p] = ports.get(p, 0) + 1
    except OSError:
        return None
    if not total:
        return None
    return {
        "packets": total,
        "ports": sorted(ports.items(), key=lambda kv: (-kv[1], kv[0])),
        "first": first,
        "last": last,
    }


def ufw_evidence_phrase(ev):
    """Human phrase for the drop pattern: scan, service probe, or nothing."""
    if not ev:
        return ""
    ports = ev["ports"]
    if len(ports) >= 3:
        top = ", ".join(str(p) for p, _ in ports[:4])
        return "port scan: %d ports probed (top: %s)" % (len(ports), top)
    if len(ports) == 1:
        p, n = ports[0]
        name = _UFW_PORT_NAMES.get(p)
        what = "%s probe" % name if name else "probe"
        return "%s: %d packets to port %d" % (what, n, p)
    if len(ports) == 2:
        (p1, n1), (p2, n2) = ports
        return "probe: %d + %d packets to ports %d, %d" % (n1, n2, p1, p2)
    return "%d packets dropped (no TCP/UDP ports)" % ev["packets"]
