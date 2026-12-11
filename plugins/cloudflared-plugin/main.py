"""TuxWall Cloudflare Tunnel plugin (cloudflared).

The worker runs unprivileged. It reads everything the status needs itself
(systemctl show, the unit files, /proc/<pid>/cmdline flag names, the
cloudflared metrics endpoint on loopback, dpkg / apt-cache) and never
reads a token: token files are only stat()ed. Privileged actions (install,
service creation, adopt, restart, update, remove) are requests to the
root helper on /run/tuxwall-cloudflared-helper.sock, authenticated with
the helper key from this plugin's root-only config (see README).

An existing tunnel is never changed: it is shown as "Existing tunnel
(managed outside the plugin)" until the owner adopts it, and adopting it
never changes how it authenticates.
"""
import json
import os
import re
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "helper"))

import cfd_state  # noqa: E402
import tuxwall_cloudflared_helper as core  # noqa: E402

DOWN_AFTER = 120            # s: "Tunnel down" debounce
DEGRADED_AFTER = 600        # s: "Tunnel degraded" debounce
UPDATE_EVERY = 7 * 86400    # s: "update available" at most once a week
DAY = 86400
HELPER_SETUP = "sudo sh /etc/tuxwall/plugins/cloudflared/helper/setup-helper.sh"
SYSTEM = None               # tests: a core.System over a temp root
PRIVILEGED = ("install-package", "create-service", "set-token", "restart", "update", "adopt", "release",
              "uninstall")

OWNERSHIP_LABELS = {
    "external": "Existing tunnel (managed outside the plugin)",
    "adopted": "Existing tunnel (adopted by the plugin)",
    "plugin": "Managed by the plugin",
    "process": "cloudflared process (not a service)",
}
MANAGEMENT_LABELS = {"remote": "Remotely managed (Cloudflare dashboard)", "local": "Locally managed (config.yml)",
                     "quick": "Quick tunnel (temporary)", "unknown": "Unknown"}


def _int_setting(cfg, key, default, lo, hi):
    try:
        v = int(str(cfg.get(key) if cfg.get(key) not in (None, "") else default).strip())
    except ValueError:
        return default
    return max(lo, min(hi, v))


# ── helper client ────────────────────────────────────────────────────────────

def helper_call(cfg, verb, args=None, timeout=15):
    if not os.path.exists(core.SOCKET_PATH):
        return {"ok": False, "helper": "missing",
                "error": "The plugin's privileged helper is not installed. Run once on the router: " + HELPER_SETUP}
    key = str(cfg.get("helper_key") or "")
    if not key:
        return {"ok": False, "helper": "no-key",
                "error": "The helper key is not set in the plugin config. Run again: " + HELPER_SETUP}
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(core.SOCKET_PATH)
        s.sendall(json.dumps({"auth": key, "verb": verb, "args": args or {}}).encode("utf-8") + b"\n")
        s.shutdown(socket.SHUT_WR)
        buf = b""
        while len(buf) < (8 << 20):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    except OSError as exc:
        return {"ok": False, "helper": "error", "error": "The helper did not answer: %s" % exc}
    finally:
        s.close()
    try:
        out = json.loads(buf.decode("utf-8") or "{}")
    except ValueError:
        return {"ok": False, "helper": "error", "error": "The helper returned no valid answer."}
    if out.get("auth") is False:
        out["helper"] = "peer-refused" if "account" in str(out.get("error")) else "key-mismatch"
    return out if isinstance(out, dict) else {"ok": False, "error": "bad helper answer"}


def helper_info(cfg, det_privileged):
    installed = os.path.exists(core.SOCKET_PATH)
    info = {"installed": installed, "key_set": bool(cfg.get("helper_key")), "setup": HELPER_SETUP,
            "privileged_status": det_privileged, "version": "", "state": "missing"}
    if installed:
        r = helper_call(cfg, "ping", timeout=5)
        info["state"] = "ok" if r.get("ok") else (r.get("helper") or "error")
        info["version"] = r.get("version", "")
        info["outdated"] = bool(r.get("ok")) and r.get("version") != core.HELPER_VERSION
        if not r.get("ok"):
            info["error"] = r.get("error", "")
    return info


# ── status ───────────────────────────────────────────────────────────────────

def _local_ips(sysm):
    rc, out, _ = sysm.run(["ip", "-j", "addr"], timeout=5)
    ips = set()
    try:
        for link in json.loads(out) if rc == 0 else []:
            for a in link.get("addr_info") or []:
                if a.get("local"):
                    ips.add(a["local"].lower())
    except ValueError:
        pass
    return ips


def ingress_risk(service, local_ips):
    m = re.match(r"^([a-z0-9+]+)://\[?([^\]/:]+)\]?(?::(\d+))?", (service or "").strip().lower())
    if not m:
        return ""
    scheme, host, port = m.group(1), m.group(2), m.group(3)
    if scheme == "ssh" or port == "22":
        return "ssh"
    local = host in ("localhost", "127.0.0.1", "::1") or host in local_ips
    if scheme in ("http", "https") and local and port in (None, "443", "80", "8443"):
        return "dashboard"
    return ""


def _state_of(t, expected):
    st = t.get("stats") or {}
    conns = st.get("connections") if st.get("ok") else None
    locs = st.get("locations") or []
    if conns is None and t.get("journal"):
        conns = t["journal"]["connections"]
        locs = t["journal"]["locations"]
    if t["active_state"] != "active":
        enabled = t.get("unit_file_state") in ("enabled", "enabled-runtime", "static", "alias")
        state = "down" if (enabled or t["active_state"] == "failed") else "stopped"
    elif conns is None:
        state = "unknown"
    elif conns == 0:
        state = "down"
    elif conns < expected:
        state = "degraded"
    else:
        state = "connected"
    return state, conns, locs


def _reconnects(t, samples, now, conns):
    """-> (count or None, note)."""
    j = t.get("journal")
    up = now - t["started_at"] if t.get("started_at") else None
    if j:
        base = (conns or 0) if (up is not None and up <= DAY) else 0
        return max(0, j["registrations"] - base), "journal, last 24 h"
    st = t.get("stats") or {}
    if not st.get("ok"):
        return None, "no metrics endpoint"
    reg = st.get("registrations") or 0
    if up is not None and up <= DAY:
        return max(0, reg - (conns or 0)), "since start (metrics)"
    mine = [s for s in samples if s[1] == t["pid"] and now - s[0] <= DAY]
    if mine and now - mine[0][0] >= 23 * 3600:
        return max(0, reg - mine[0][2]), "last 24 h (metrics samples)"
    return max(0, reg - (conns or 0)), "since start %s ago (metrics)" % _ago(up)


def _ago(seconds):
    if seconds is None:
        return "?"
    seconds = int(seconds)
    if seconds >= DAY:
        return "%d d %d h" % (seconds // DAY, seconds % DAY // 3600)
    if seconds >= 3600:
        return "%d h %d min" % (seconds // 3600, seconds % 3600 // 60)
    return "%d min" % max(0, seconds // 60)


def tunnel_key(t):
    return t["unit"] or "pid-%d" % t["pid"]


def build_status(cfg, sysm=None, now=None, use_helper=True):
    sysm = sysm or SYSTEM or core.System()
    now = now if now is not None else time.time()
    expected = _int_setting(cfg, "expected_connections", 4, 1, 16)
    det, privileged = None, False
    if use_helper and os.path.exists(core.SOCKET_PATH) and cfg.get("helper_key"):
        r = helper_call(cfg, "status", timeout=18)
        if r.get("ok") and isinstance(r.get("status"), dict):
            det, privileged = r["status"], True
    if det is None:
        det = core.detect(sysm)
    local_ips = _local_ips(sysm)
    tunnels = []
    with cfd_state.Locked():
        state = cfd_state.load()
        units = state.setdefault("units", {})
        for t in det["tunnels"]:
            key = tunnel_key(t)
            u = units.setdefault(key, {"samples": []})
            exp = 1 if t["auth"] == "quick" else expected      # a quick tunnel keeps one connection
            st_name, conns, locs = _state_of(t, exp)
            st = t.get("stats") or {}
            if st.get("ok") and (not u["samples"] or now - u["samples"][-1][0] >= 50):
                u["samples"].append([int(now), t["pid"], st.get("registrations") or 0, conns or 0])
            u["samples"] = [s for s in u["samples"] if now - s[0] <= DAY + 3600][-400:]
            if st_name == "down":
                u.setdefault("down_since", int(now))
            else:
                u.pop("down_since", None)
            if st_name == "degraded":
                u.setdefault("degraded_since", int(now))
            else:
                u.pop("degraded_since", None)
            u["seen"] = int(now)
            rec, rec_note = _reconnects(t, u["samples"], now, conns)
            pids = [s[1] for s in u["samples"] if now - s[0] <= DAY]
            restarts = sum(1 for a, b in zip(pids, pids[1:]) if a != b)
            tunnels.append(_tunnel_view(t, st_name, conns, locs, exp, now, rec, rec_note, restarts, u,
                                        local_ips))
        for key in [k for k, v in units.items() if now - v.get("seen", 0) > 7 * DAY]:
            units.pop(key, None)
        cfd_state.save(state)
    pkg = det.get("package") or {}
    findings = build_findings(det, tunnels, local_ips)
    rank = {"connected": 0, "degraded": 1, "unknown": 2, "down": 3, "stopped": 4}
    primary = sorted(tunnels, key=lambda x: (x["ownership"] == "process", x["auth"] == "quick",
                                             rank.get(x["state"], 5)))[:1]
    p = primary[0] if primary else None
    summary = {"state": p["state"] if p else ("not-configured" if pkg.get("binary") else "not-installed"),
               "connections": p["connections"] if p else None, "expected": expected,
               "version": pkg.get("version") or pkg.get("binary_version") or "",
               "candidate": pkg.get("candidate") or "", "update_available": bool(pkg.get("update_available")),
               "uptime_s": p["uptime_s"] if p else None, "tunnels": len(tunnels)}
    has_plugin = any(t["ownership"] == "plugin" for t in tunnels)
    others = [t for t in tunnels if t["ownership"] != "plugin"]
    setup = {
        "can_install_package": pkg.get("source") == "none",
        "can_create_service": bool(pkg.get("binary")) and not others and not has_plugin,
        "can_set_token": has_plugin,
        "can_uninstall": has_plugin,
        "blocked_reason": ("An existing tunnel (managed outside the plugin) is set up on this router; the plugin "
                           "does not add a second one." if others else ""),
        "token_flag": "--token-file",
    }
    return {
        "ok": True, "generated": int(now), "summary": summary, "package": pkg, "repo": det.get("repo") or [],
        "tunnels": tunnels, "findings": findings, "setup": setup, "privileged": privileged,
        "foreign_processes": det.get("foreign_processes") or [], "untrusted_units": det.get("untrusted_units") or [],
        "verify_seconds": _int_setting(cfg, "verify_seconds", core.VERIFY_SECONDS, 15, 300),
    }


def journal_review(t, conns):
    """The tunnel's WRN/ERR lines, classified (core.classify_journal). A helper
    older than 0.1.4 sends only its last raw error lines: classify those here,
    with the running process's start as the "successful start"."""
    j = t.get("journal") or {}
    if j.get("schema") == core.JOURNAL_SCHEMA:
        return {"notices": j.get("notices") or {}, "unexplained": j.get("unexplained") or []}
    entries = [core.journal_entry(x) for x in j.get("last_errors") or [] if isinstance(x, str)]
    r = core.classify_journal(entries, started_at=t.get("started_at"),
                              connected=t.get("active_state") == "active" and bool(conns))
    return {"notices": r["notices"], "unexplained": r["unexplained"]}


def _tunnel_view(t, state, conns, locs, expected, now, rec, rec_note, restarts, u, local_ips):
    cfg = t.get("config_info") or {}
    ingress = []
    for r in cfg.get("ingress") or []:
        ingress.append(dict(r, risk=ingress_risk(r.get("service"), local_ips)))
    owner = t["ownership"]
    jr = journal_review(t, conns)
    return {
        "key": tunnel_key(t), "unit": t["unit"], "label": t["unit"] or "cloudflared (pid %d)" % t["pid"],
        "process_unit": t.get("process_unit", ""), "ownership": owner,
        "ownership_label": OWNERSHIP_LABELS.get(owner, owner),
        "auth": t["auth"], "auth_label": core.AUTH_LABELS.get(t["auth"], t["auth"]),
        "management": t["management"], "management_label": MANAGEMENT_LABELS.get(t["management"], t["management"]),
        "state": state, "active_state": t["active_state"], "sub_state": t["sub_state"],
        "enabled": t.get("unit_file_state", ""), "pid": t["pid"], "started_at": t["started_at"],
        "uptime_s": int(now - t["started_at"]) if t["active_state"] == "active" and t["started_at"] else None,
        "connections": conns, "expected": expected, "locations": locs,
        "reconnects_24h": rec, "reconnects_note": rec_note, "restarts_24h": restarts,
        "nrestarts": t.get("nrestarts", 0),
        "down_since": u.get("down_since"), "degraded_since": u.get("degraded_since"),
        "inactive_since": t.get("inactive_since") or None,
        "metrics": t.get("metrics") or {}, "version_running": (t.get("stats") or {}).get("version", ""),
        "flags": t["flags"], "restart_policy": t["restart_policy"], "token_file": t["token_file"],
        "env_files": t["env_files"], "config": t["config"], "credentials_file": t["credentials_file"],
        "config_readable": bool(t["config"]) and not cfg.get("unreadable"), "ingress": ingress,
        "quick_url": t.get("quick_url", ""),
        "fragment": t["fragment"], "dropins": [{"name": os.path.basename(d["path"]), "plugin": d["plugin"]}
                                              for d in t["dropins"]],
        "adopted_at": (t.get("adoption") or {}).get("adopted_at"),
        "journal_read": bool(t.get("journal")), "journal_errors": jr["unexplained"], "journal_notices": core.notice_list(jr["notices"]),
        "can": {
            "adopt": owner == "external" and bool(t["unit"]) and t["auth"] != "quick",
            "release": owner == "adopted",
            "restart": owner in ("plugin", "adopted"),
            "update": owner in ("plugin", "adopted"),
            "set_token": owner == "plugin",
            "uninstall": owner == "plugin",
        },
    }


def build_findings(det, tunnels, local_ips):
    out = [{"id": "outbound-only", "severity": "info", "title": "Outbound only: no open ports needed",
            "detail": "cloudflared connects out to Cloudflare (port 7844, QUIC or HTTP/2) and carries the "
                      "traffic back through that connection. Do not open or forward any port for it."}]
    for t in tunnels:
        name = t["label"]
        if t["auth"] == "token-cmdline":
            out.append({"id": "token-cmdline", "severity": "critical", "unit": t["unit"],
                        "title": "Tunnel token on the command line (%s)" % name,
                        "detail": "Every local user can read it with ps or systemctl status. Store the token in a "
                                  "root-only file (chmod 600) and start cloudflared with --token-file <file> "
                                  "instead of --token."})
        if t["auth"] == "token-unit-env":
            out.append({"id": "token-unit-env", "severity": "critical", "unit": t["unit"],
                        "title": "Tunnel token in the unit file (%s)" % name,
                        "detail": "Environment=TUNNEL_TOKEN=... sits in a world-readable unit file. Move it to a "
                                  "root-only token file and use --token-file."})
        if (t.get("metrics") or {}).get("exposed"):
            out.append({"id": "metrics-exposed", "severity": "warning", "unit": t["unit"],
                        "title": "Metrics endpoint listens on all addresses (%s)" % name,
                        "detail": "--metrics should be 127.0.0.1:<port>; on 0.0.0.0 it is reachable from the "
                                  "network unless the firewall blocks it."})
        if t["unit"] and (t["restart_policy"] or "no") == "no":
            out.append({"id": "no-restart", "severity": "info", "unit": t["unit"],
                        "title": "No automatic restart (%s)" % name,
                        "detail": "The unit has no Restart= setting: a crashed tunnel stays down. Adopt adds "
                                  "Restart=on-failure as a drop-in."})
        if t["management"] == "remote":
            out.append({"id": "remote-ingress", "severity": "info", "unit": t["unit"],
                        "title": "Published hostnames live in the Cloudflare dashboard (%s)" % name,
                        "detail": "This tunnel is remotely managed, so its public hostnames are not visible here. "
                                  "If it publishes the TuxWall dashboard or SSH, protect that hostname with a "
                                  "Cloudflare Access application (Zero Trust > Access > Applications)."})
        if t["management"] == "local" and t["config"] and not t["config_readable"]:
            out.append({"id": "config-unreadable", "severity": "info", "unit": t["unit"],
                        "title": "Ingress rules not readable (%s)" % name,
                        "detail": "%s is not readable for the plugin; its ingress rules are not checked." %
                                  t["config"]})
        for r in t["ingress"]:
            if r["risk"] and not r["access"]:
                what = "SSH" if r["risk"] == "ssh" else "the TuxWall dashboard"
                out.append({"id": "ingress-%s" % r["risk"], "severity": "warning", "unit": t["unit"],
                            "title": "%s published without Cloudflare Access: %s" % (what, r["hostname"] or "*"),
                            "detail": "%s -> %s. Anyone who finds the hostname reaches the login. Put a Cloudflare "
                                      "Access application in front of it (and set originRequest.access.required "
                                      "in config.yml)." % (r["hostname"] or "catch-all", r["service"])})
    for f in det.get("files") or []:
        if not f.get("exists") or f["kind"] == "other":
            continue
        if f.get("world_readable") and f.get("secret"):
            out.append({"id": "world-readable", "severity": "critical", "path": f["path"],
                        "title": "Readable by every local user: %s" % f["path"],
                        "detail": "Mode %s. A tunnel token or credentials file must be root-only: "
                                  "sudo chmod 600 %s" % (f["mode"], f["path"])})
        elif f.get("group_readable") and f.get("secret"):
            out.append({"id": "group-readable", "severity": "warning", "path": f["path"],
                        "title": "Group-readable secret: %s" % f["path"],
                        "detail": "Mode %s with a non-root group: sudo chmod 600 %s" % (f["mode"], f["path"])})
        if f["kind"] == "stray-backup":
            out.append({"id": "stray-backup", "severity": "warning", "path": f["path"],
                        "title": "Stray token backup: %s" % f["path"],
                        "detail": "A copy of a tunnel secret that no tunnel uses (mode %s). Delete it once you no "
                                  "longer need it: sudo shred -u %s. The plugin never deletes it." %
                                  (f["mode"], f["path"])})
        elif f["kind"] == "unreferenced":
            out.append({"id": "unreferenced", "severity": "info", "path": f["path"],
                        "title": "Unused tunnel file: %s" % f["path"],
                        "detail": "No running tunnel references it (an old credentials file or token?). Remove "
                                  "it if it belongs to a deleted tunnel."})
    for p in det.get("foreign_processes") or []:
        quick = bool(p.get("quick")) and p["uid"] != 0
        out.append({"id": "foreign-process", "severity": "warning" if quick else "info", "pid": p["pid"],
                    "title": "%s outside systemd (pid %d, uid %d%s)" % (
                        "Quick tunnel (--url) run by a non-root user" if quick else "cloudflared process",
                        p["pid"], p["uid"], ", " + p["unit"] if p.get("unit") else ""),
                    "detail": ("A cloudflared --url quick tunnel publishes a local service on a public "
                               "trycloudflare.com address, past the firewall. If you did not start it, stop it "
                               "(kill %d) and find out who did. " % p["pid"] if quick else
                               "Started by hand, cron or a container - or another program named cloudflared. ")
                              + "Its arguments, files and metrics are not read (only flag names), and it does not "
                                "block the plugin's own tunnel."})
    for u in det.get("untrusted_units") or []:
        out.append({"id": "untrusted-unit", "severity": "warning", "unit": u,
                    "title": "Unit file not root-only: %s (ignored)" % u,
                    "detail": "A cloudflared unit that a non-root user can edit is never trusted: make it "
                              "root:root 0644 (and its drop-ins)."})
    rank = {"critical": 0, "warning": 1, "info": 2}
    out.sort(key=lambda f: (rank.get(f["severity"], 3), f["id"] == "outbound-only"))
    return out


# ── alerts ───────────────────────────────────────────────────────────────────

def _last_error(t):
    """Alerts cite only unexplained journal lines; harmless notices (visitor
    cancellations, edge reconnects, start-up DNS, service stops) never."""
    errs = t.get("journal_errors") or []
    return " Last unexplained log line: %s" % errs[-1]["summary"] if errs else ""


def build_incidents(cfg, view=None, now=None):
    now = now if now is not None else time.time()
    view = view or build_status(cfg, now=now)
    alert_external = bool(cfg.get("alert_external"))
    incidents = []
    for t in view["tunnels"]:
        if t["ownership"] not in ("plugin", "adopted") and not alert_external:
            continue
        since = t.get("down_since")
        if t["state"] == "down" and t["active_state"] != "active" and t.get("inactive_since"):
            since = min(since or now, t["inactive_since"])
        if t["state"] == "down" and since and now - since >= DOWN_AFTER:
            incidents.append({
                "key": "tunnel-down:%s" % t["key"], "severity": "critical",
                "title": "Cloudflare tunnel down: %s" % t["label"],
                "detail": ("%s for %s (%s). Published hostnames are unreachable. Check System > Plugins > Cloudflare "
                           "Tunnel; the journal: journalctl -u %s" % (
                               "No edge connection" if t["active_state"] == "active" else
                               "Service %s" % (t["active_state"] or "stopped"),
                               _ago(now - since), t["ownership_label"], t["unit"] or "cloudflared")
                           + _last_error(t))[:600]})
        since = t.get("degraded_since")
        if t["state"] == "degraded" and since and now - since >= DEGRADED_AFTER:
            incidents.append({
                "key": "tunnel-degraded:%s" % t["key"], "severity": "warning",
                "title": "Cloudflare tunnel degraded: %s" % t["label"],
                "detail": ("%d of the usual %d edge connections for %s. The tunnel still works with less "
                           "redundancy." % (t["connections"] or 0, t["expected"], _ago(now - since))
                           + _last_error(t))[:600]})
    pkg = view.get("package") or {}
    with cfd_state.Locked():
        state = cfd_state.load()
        upd = state.setdefault("update", {})
        if pkg.get("update_available"):
            if not upd.get("active") and now - upd.get("raised_at", 0) >= UPDATE_EVERY:
                upd.update(active=True, raised_at=int(now))
            if upd.get("active"):
                incidents.append({
                    "key": "update-available", "severity": "info",
                    "title": "cloudflared update available: %s" % pkg.get("candidate"),
                    "detail": "Installed %s, apt offers %s. Update from the Cloudflare Tunnel page (managed or adopted "
                              "tunnels: restart + connection check, rollback on failure) or with apt." % (
                                  pkg.get("version"), pkg.get("candidate"))})
        else:
            upd["active"] = False
        cfd_state.save(state)
    return {"ok": True, "incidents": incidents}


# ── entry point ──────────────────────────────────────────────────────────────

def _job(cfg, jid):
    if not re.fullmatch(r"\d+-[0-9a-f]{8}", str(jid or "")):
        return {"ok": False, "error": "bad job id"}
    path = "%s/%s.json" % (core.JOBS_DIR, jid)
    try:
        with open(path, "r") as f:
            return {"ok": True, "job": json.load(f)}
    except (OSError, ValueError):
        return helper_call(cfg, "job", {"id": jid})


def handle(request):
    action = (request.get("action") or "status").strip()
    cfg = request.get("config") or {}
    payload = request.get("payload") if isinstance(request.get("payload"), dict) else {}
    if action in ("status", "refresh"):
        view = build_status(cfg)
        view["helper"] = helper_info(cfg, view["privileged"])
        return view
    if action == "incidents":
        return build_incidents(cfg)
    if action == "ping":
        return {"ok": True, "plugin": "cloudflared", "helper": os.path.exists(core.SOCKET_PATH)}
    if action == "adopt-preview":
        det = core.detect(SYSTEM or core.System())
        for t in det["tunnels"]:
            if t["unit"] and t["unit"] == payload.get("unit"):
                return {"ok": True, "plan": core.adopt_plan(t, _int_setting(cfg, "verify_seconds",
                                                                             core.VERIFY_SECONDS, 15, 300))}
        return {"ok": False, "error": "No cloudflared tunnel runs as that unit."}
    if action == "job":
        return _job(cfg, payload.get("id"))
    if action in PRIVILEGED:
        args = {}
        if action in ("create-service", "set-token"):
            args["token"] = payload.get("token") if isinstance(payload.get("token"), str) else ""
            tok, why = core.validate_token(args["token"])
            if not tok:
                return {"ok": False, "error": why}
        for k in ("unit", "plan_hash"):
            if isinstance(payload.get(k), str):
                args[k] = payload[k][:200]
        for k in ("remove_token", "remove_package"):
            args[k] = bool(payload.get(k))
        args["verify_seconds"] = _int_setting(cfg, "verify_seconds", core.VERIFY_SECONDS, 15, 300)
        r = helper_call(cfg, action, args, timeout=25)
        r.pop("auth", None)
        if not r.get("ok"):
            r["error"] = core.redact(r.get("error", "helper error"), [args.get("token", "")])
        return r
    return {"ok": False, "error": "unknown action: %r" % action[:40]}
