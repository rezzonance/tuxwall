"""AIDE file integrity: install/database state, the nightly and manual check
results (parsed from AIDE's report) and starting a check in the background.
Moved out of api_server.py unchanged (3.6.0 split): api_server.py serves the
/api/security/aide routes.

Names that still live in api_server.py are read as _host.<name> (bind()
hands api_server's globals in; importing api_server from here would load a
second copy of the API, it runs as __main__). This module needs none today.
"""
import os
import re
import subprocess
import threading
import time

_host = None


def bind(host):
    global _host
    _host = host


# --- AIDE file integrity ------------------------------------------------------
AIDE_BINARY = "/usr/bin/aide"
AIDE_CONF = "/etc/aide/aide.conf"
AIDE_DB = "/var/lib/aide/aide.db"
AIDE_DB_NEW = "/var/lib/aide/aide.db.new"
AIDE_LOG = "/var/log/aide/aide.log"
AIDE_NIGHTLY = "/etc/cron.daily/dailyaidecheck"
AIDE_TIMEOUT = 3600  # init took ~26 min on this host; allow an hour

AIDE_STATE = {
    "running": False,
    "op": None,          # "check" | "update"
    "started_at": None,
    "finished_at": None,
    "summary": None,
    "changes": [],
    "raw_tail": [],
    "error": None,
}
AIDE_LOCK = threading.Lock()

AIDE_SUMMARY_RES = {
    "total": re.compile(r"number of entries:\s*(\d+)", re.IGNORECASE),
    "added": re.compile(r"Added entries:\s*(\d+)"),
    "removed": re.compile(r"Removed entries:\s*(\d+)"),
    "changed": re.compile(r"Changed entries:\s*(\d+)"),
}
# Real AIDE 0.19 output: section headers ("Added entries:") followed by
# entry lines like "f++++++++++++++++++: /path" (type char + attr deltas).
AIDE_SECTION_RE = re.compile(r"^(Added|Removed|Changed) entries:\s*$")
AIDE_ENTRY_RE = re.compile(r"^[a-zA-Z][\w.+-]*:\s+(/[^\s]+)")


def _aide_parse_report(text):
    """Extract summary counts and changed paths from an AIDE report."""
    summary = {}
    for key, rex in AIDE_SUMMARY_RES.items():
        m = rex.search(text)
        summary[key] = int(m.group(1)) if m else None
    changes = []
    section = None
    for line in text.splitlines():
        line = line.rstrip()
        if not line or set(line) == {"-"}:
            continue
        m = AIDE_SECTION_RE.match(line)
        if m:
            section = m.group(1).lower()
            continue
        if not section:
            continue
        m = AIDE_ENTRY_RE.match(line)
        if m:
            changes.append({"type": section, "path": m.group(1)[:160]})
            if len(changes) >= 100:
                break
    return summary, changes[:100]


def _aide_last_nightly():
    """Best-effort parse of the most recent run in /var/log/aide/aide.log."""
    try:
        with open(AIDE_LOG, "r") as f:
            text = f.read()
    except OSError:
        return None
    chunks = text.split("Start timestamp:")
    if not text.strip():
        return None
    last = chunks[-1]
    try:
        mtime = os.path.getmtime(AIDE_LOG)
    except OSError:
        mtime = None
    summary, changes = _aide_parse_report(last)
    m = re.search(r"Start timestamp:\s*([^\n]+)", last)
    return {
        "started": (m.group(1).strip() if m else None),
        "mtime": mtime,
        "summary": summary,
        "changes": changes[:50],
    }


def _aide_run(op):
    """Run aide --check/--update in the background and update AIDE_STATE."""
    cmd = [AIDE_BINARY, "--config=" + AIDE_CONF, "--" + op]
    started = time.time()
    AIDE_STATE.update({
        "running": True, "op": op, "started_at": started,
        "finished_at": None, "summary": None, "changes": [],
        "raw_tail": [], "error": None,
    })
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=AIDE_TIMEOUT,
        )
        text = (proc.stdout or "") + (proc.stderr or "")
        summary, changes = _aide_parse_report(text)
        tail = [l for l in text.splitlines() if l.strip()][-40:]
        AIDE_STATE.update({
            "summary": summary,
            "changes": changes,
            "raw_tail": tail,
            # AIDE exit codes are a bitmask: 1=added 2=removed 4=changed.
            # Anything below 8 is a valid result (changes present), not an error.
            "error": None if 0 <= proc.returncode < 8 else
                     "aide --{} exited {}: {}".format(op, proc.returncode, (proc.stderr or "").strip()[:300]),
        })
        if op == "update" and 0 <= proc.returncode < 8:
            # promote aide.db.new to the baseline (preserve ownership/mode)
            try:
                st = os.stat(AIDE_DB)
                os.replace(AIDE_DB_NEW, AIDE_DB)
                os.chown(AIDE_DB, st.st_uid, st.st_gid)
                os.chmod(AIDE_DB, st.st_mode & 0o7777)
            except OSError as exc:
                AIDE_STATE["error"] = "baseline promotion failed: {}".format(exc)
    except subprocess.TimeoutExpired:
        AIDE_STATE["error"] = "aide --{} timed out after {}s".format(op, AIDE_TIMEOUT)
    except Exception as exc:
        AIDE_STATE["error"] = str(exc)
    finally:
        AIDE_STATE["running"] = False
        AIDE_STATE["finished_at"] = time.time()


def start_aide_run(op):
    if op not in ("check", "update"):
        return {"ok": False, "error": "Invalid operation"}
    if not os.path.exists(AIDE_BINARY):
        return {"ok": False, "error": "AIDE is not installed"}
    with AIDE_LOCK:
        if AIDE_STATE["running"]:
            return {"ok": True, "running": True, "message": "AIDE is already running"}
        threading.Thread(target=_aide_run, args=(op,), daemon=True).start()
    return {"ok": True, "running": True, "message": "AIDE {} started".format(op)}


def build_aide():
    """AIDE status: baseline db info, nightly cron, last run, live job state."""
    enabled = os.path.exists(AIDE_BINARY)
    db = None
    try:
        st = os.stat(AIDE_DB)
        db = {"mtime": st.st_mtime, "size": st.st_size}
    except OSError:
        pass
    version = None
    try:
        proc = subprocess.run([AIDE_BINARY, "--version"], capture_output=True,
                              text=True, timeout=10)
        m = re.search(r"AIDE\s+([\d.]+)", proc.stdout or proc.stderr or "")
        version = m.group(1) if m else None
    except Exception:
        pass
    state = {k: AIDE_STATE.get(k) for k in
             ("running", "op", "started_at", "finished_at", "summary",
              "changes", "error")}
    return {
        "ok": True,
        "enabled": enabled,
        "version": version,
        "db": db,
        "nightly": {
            "enabled": os.path.exists(AIDE_NIGHTLY),
            "last": _aide_last_nightly(),
        },
        "state": state,
        "hint": None if enabled else
                "AIDE is not installed (apt install aide && aideinit)",
    }
