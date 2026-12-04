#!/usr/bin/env python3
"""Known vulnerabilities in the OpenCanary venv's Python libraries (3.4.1).

The installer creates /opt/opencanary once (pip, unpinned) and nothing
updates it afterwards, while the honeypot faces the internet. Once a week
the dashboard reads the installed distributions (the *.dist-info/METADATA
files - no venv code runs), asks OSV (api.osv.dev querybatch, outbound
only) which versions have advisories, loads the advisories' details and
works out an update plan from PyPI's release list:

  update   the newest release that fixes every advisory of the package and
           is at least MIN_RELEASE_AGE_DAYS old (fresh releases are held
           back - a broken or hijacked release usually surfaces within days)
  held     the fix exists only in a release younger than that (date given)
  no-fix   no fixed version is known
  pinned   kept on purpose (zope.interface: newer releases broke
           OpenCanary's Twisted plugins)

Each advisory is marked by what it touches where that can be told from the
package and the advisory text: "enabled" (code an enabled emulator uses),
"unused" (a component no enabled emulator loads, e.g. Twisted's IMAP or
IRC servers, or pip/setuptools that only run during installs) or
"unknown". The incident severity follows the advisories (CRITICAL ->
critical, HIGH/MODERATE -> warning, else info); advisories marked "unused"
count as info only.

Pure stdlib; every network access goes through a fetch(url, data=None)
callable so tools/canary_libs_check.py runs it on fixtures. The update
itself is done by /usr/local/share/tuxwall/scripts/canary-libs-update.py
(root, outside the API sandbox, test copy first, automatic rollback).
"""

import calendar
import glob
import json
import os
import re
import time
import urllib.request

VENV = "/opt/opencanary"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/%s"
PYPI_URL = "https://pypi.org/pypi/%s/json"
FETCH_TIMEOUT = 20
MAX_ADVISORIES = 80
MIN_RELEASE_AGE_DAYS = 14
CHECK_INTERVAL = 7 * 86400
RETRY_INTERVAL = 6 * 3600
PINNED = {"zope-interface": "kept at the version OpenCanary was installed with (newer releases broke its "
                            "Twisted plugins)"}
SEVERITY_RANK = {"LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Twisted is one distribution with many protocols; only some are loaded by
# OpenCanary's emulators. Matched against the advisory summary/details.
TWISTED_COMPONENTS = (
    (("telnet",), ("telnet",)),
    (("ftp",), ("ftp",)),
    (("twisted.conch", "conch", " ssh"), ("ssh",)),
    (("twisted.web", "http/2", "http2", "h2 ", "http "), ("http", "https", "httpproxy")),
    (("imap", "pop3", "smtp", "twisted.mail", "irc", "twisted.words", "xmpp", "jabber",
      "twisted.names", "dns", "finger", "socks", "sip"), ()),
)
INSTALL_ONLY = {"pip", "setuptools", "wheel"}
# Used by every running canary whatever the emulators: the alert webhook
# (requests -> the dashboard API). certifi (CA bundle) only matters when a
# webhook uses HTTPS; TuxWall's own webhook is plain HTTP on loopback.
CORE = {"requests": "alert webhook", "urllib3": "alert webhook", "idna": "alert webhook",
        "charset-normalizer": "alert webhook"}
TLS_ONLY = {"certifi"}


def norm(name):
    """PEP 503 normalised project name."""
    return re.sub(r"[-_.]+", "-", str(name or "")).lower()


# --- versions (PEP 440 subset: release, a/b/rc, post, dev) -----------------
_VER_RE = re.compile(r"^v?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?"
                     r"(?:[-_.]?(?:post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev[-_.]?(\d*))?$", re.I)


def vkey(version):
    """Sort key for a version string; None when it is not PEP 440-like."""
    m = _VER_RE.match(str(version or "").strip())
    if not m:
        return None
    rel = [int(x) for x in m.group(1).split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    pre_l, pre_n, post, dev = m.group(2), m.group(3), m.group(4), m.group(5)
    if pre_l:
        pre = ({"a": 0, "alpha": 0, "b": 1, "beta": 1}.get(pre_l.lower(), 2), int(pre_n or 0))
    elif dev is not None and post is None:
        pre = (-1, 0)                 # 1.0.dev1 sorts before 1.0a1
    else:
        pre = (3, 0)
    return (tuple(rel), pre, -1 if post is None else int(post or 0),
            (1 << 30) if dev is None else int(dev or 0))


def is_stable(version):
    m = _VER_RE.match(str(version or "").strip())
    return bool(m) and not m.group(2) and m.group(5) is None


def vlt(a, b):
    ka, kb = vkey(a), vkey(b)
    return ka is not None and kb is not None and ka < kb


# --- installed distributions --------------------------------------------------
def installed(venv=VENV):
    """{normalised name: (display name, version)} from the venv's
    *.dist-info/METADATA (read only, nothing in the venv is executed)."""
    out = {}
    for meta in glob.glob(os.path.join(venv, "lib", "python3*", "site-packages", "*.dist-info", "METADATA")):
        name = ver = None
        try:
            with open(meta, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        break
                    if line.startswith("Name:"):
                        name = line[5:].strip()
                    elif line.startswith("Version:"):
                        ver = line[8:].strip()
        except OSError:
            continue
        if name and ver:
            out[norm(name)] = (name, ver)
    return out


def enabled_modules(conf):
    """Enabled OpenCanary modules from its config dict."""
    return sorted(k[:-len(".enabled")] for k, v in (conf or {}).items()
                  if isinstance(k, str) and k.endswith(".enabled") and v is True)


# --- network --------------------------------------------------------------------
def http_fetch(url, data=None, timeout=FETCH_TIMEOUT):
    headers = {"User-Agent": "tuxwall-canary-libs/1", "Accept": "application/json"}
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(8 << 20).decode("utf-8", "replace"))


# --- advisories -------------------------------------------------------------
def _fixed_versions(vuln, pkg):
    fixed = []
    for aff in vuln.get("affected") or []:
        p = aff.get("package") or {}
        if (p.get("ecosystem") or "").lower() != "pypi" or norm(p.get("name")) != pkg:
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    fixed.append(str(ev["fixed"]))
    return sorted(set(fixed), key=lambda v: vkey(v) or ((0,), (0, 0), -1, 0))


def _severity(vuln):
    sev = str(((vuln.get("database_specific") or {}).get("severity")) or "").upper()
    return sev if sev in SEVERITY_RANK else ""


def loopback_webhooks(conf):
    """True when every webhook in the canary's logger config is plain HTTP
    to this host (no TLS: the CA bundle is never used)."""
    urls = re.findall(r'"(?:webhook_url|url)"\s*:\s*"([^"]*)"', json.dumps((conf or {}).get("logger") or {}))
    return all(re.match(r"^http://(127\.0\.0\.1|localhost|\[::1\])[:/]", u) for u in urls)


def relevance(pkg, text, modules, loopback=False):
    """("enabled"|"unused"|"unknown", [what it touches]) - kept simple."""
    if pkg in INSTALL_ONLY:
        return "unused", ["installs only"]
    if pkg in TLS_ONLY:
        return ("unused", ["TLS only - the alert webhook is plain HTTP on loopback"]) if loopback \
            else ("unknown", ["TLS of the alert webhook"])
    low = " %s " % str(text or "").lower()
    if pkg == "twisted":
        for keys, mods in TWISTED_COMPONENTS:
            if any(k in low for k in keys):
                hit = [m for m in mods if m in modules]
                return ("enabled", hit) if hit else ("unused", [])
        return "unknown", []
    if pkg in CORE:
        return "enabled", [CORE[pkg]]
    return "unknown", []


def advisories_for(pkg, version, vulns, modules, loopback=False):
    """Advisory groups (aliases merged) affecting pkg==version."""
    groups = []
    for v in vulns:
        ids = {v.get("id")} | set(v.get("aliases") or [])
        ids.discard(None)
        grp = next((g for g in groups if g["_ids"] & ids), None)
        if grp is None:
            grp = {"_ids": set(), "ids": [], "severity": "", "summary": "", "fixed": [], "text": ""}
            groups.append(grp)
        grp["_ids"] |= ids
        if v.get("id"):
            grp["ids"].append(v["id"])
        sev = _severity(v)
        if SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(grp["severity"], 0):
            grp["severity"] = sev
        summary = str(v.get("summary") or "").strip() or str(v.get("details") or "").strip().split("\n")[0]
        if summary and (not grp["summary"] or v.get("id", "").startswith("GHSA")):
            grp["summary"] = summary[:240]
        grp["text"] += " " + summary + " " + str(v.get("details") or "")[:2000]
        grp["fixed"] = sorted(set(grp["fixed"]) | set(_fixed_versions(v, pkg)),
                              key=lambda x: vkey(x) or ((0,), (0, 0), -1, 0))
    out = []
    for g in groups:
        rel, touches = relevance(pkg, g["summary"] + " " + g["text"], modules, loopback)
        ids = sorted(g["_ids"], key=lambda i: (not i.startswith("GHSA"), not i.startswith("CVE"), i))
        need = next((f for f in g["fixed"] if vlt(version, f)), None)
        out.append({"id": ids[0] if ids else "?", "aliases": ids[1:6], "severity": g["severity"] or "UNKNOWN",
                    "summary": g["summary"], "fixed": need, "relevance": rel, "touches": touches})
    out.sort(key=lambda a: (-SEVERITY_RANK.get(a["severity"], 0), a["id"]))
    return out


def pick_release(pypi, current, needed, now=None, min_age_days=MIN_RELEASE_AGE_DAYS):
    """(version, None) for the newest stable, non-yanked release >= every
    needed fix and older than min_age_days; (None, reason) otherwise."""
    now = now if now is not None else time.time()
    releases = (pypi or {}).get("releases") or {}
    best, young = None, None
    for ver, files in releases.items():
        if not is_stable(ver) or vkey(ver) is None or not vlt(current, ver):
            continue
        if any(vlt(ver, n) for n in needed):
            continue
        files = [f for f in files or [] if isinstance(f, dict) and not f.get("yanked")]
        if not files:
            continue
        times = []
        for f in files:
            try:
                times.append(calendar.timegm(time.strptime(
                    str(f.get("upload_time_iso_8601") or f.get("upload_time"))[:19], "%Y-%m-%dT%H:%M:%S")))
            except (TypeError, ValueError):
                pass
        if not times:
            continue
        uploaded = min(times)
        if now - uploaded < min_age_days * 86400:
            if young is None or vlt(young[0], ver):
                young = (ver, uploaded)
            continue
        if best is None or vlt(best, ver):
            best = ver
    if best:
        return best, None
    if young:
        return None, "the fix (%s) was released %s - held until it is %d days old" % (
            young[0], time.strftime("%Y-%m-%d", time.gmtime(young[1])), min_age_days)
    return None, "no released version fixes it yet"


def incident_severity(vulnerable):
    rank = 0
    for p in vulnerable:
        for a in p.get("advisories") or []:
            if a.get("relevance") == "unused":
                continue
            rank = max(rank, SEVERITY_RANK.get(a.get("severity"), 1))
    return "critical" if rank >= 4 else "warning" if rank >= 2 else "info"


def check(venv=VENV, conf=None, fetch=http_fetch, now=None, cache=None):
    """One check. Returns the result dict (also on errors: ok False)."""
    now = now if now is not None else time.time()
    res = {"ok": False, "checked_at": int(now), "installed": False, "packages": 0,
           "vulnerable": [], "updatable": [], "error": ""}
    pkgs = installed(venv)
    if not pkgs:
        res.update(ok=True, error="")
        return res
    res.update(installed=True, packages=len(pkgs))
    modules = enabled_modules(conf)
    res["modules"] = modules
    names = sorted(pkgs)
    try:
        batch = fetch(OSV_BATCH_URL, {"queries": [{"package": {"name": pkgs[n][0], "ecosystem": "PyPI"},
                                                   "version": pkgs[n][1]} for n in names]})
        results = batch.get("results") or []
        if len(results) != len(names):
            raise ValueError("OSV answered %d results for %d packages" % (len(results), len(names)))
    except Exception as exc:
        res["error"] = "OSV query failed: %s" % (str(exc)[:200] or exc.__class__.__name__)
        return res
    cache = cache if isinstance(cache, dict) else {}
    fetched = 0
    for n, r in zip(names, results):
        hits = (r or {}).get("vulns") or []
        if not hits:
            continue
        details = []
        for h in hits:
            vid = str(h.get("id") or "")
            if not re.fullmatch(r"[A-Za-z0-9._:-]{3,80}", vid):
                continue
            key = "%s@%s" % (vid, h.get("modified") or "")
            v = cache.get(key)
            if v is None and fetched < MAX_ADVISORIES:
                fetched += 1
                try:
                    v = fetch(OSV_VULN_URL % vid)
                    cache[key] = {k: v.get(k) for k in ("id", "aliases", "summary", "details",
                                                       "database_specific", "affected")}
                    v = cache[key]
                except Exception:
                    v = None
            details.append(v or {"id": vid})
        name, ver = pkgs[n]
        adv = advisories_for(n, ver, details, modules, loopback_webhooks(conf))
        entry = {"name": name, "version": ver, "advisories": adv, "target": None, "status": "", "note": ""}
        needed = [a["fixed"] for a in adv if a.get("fixed")]
        if n in PINNED:
            entry.update(status="pinned", note=PINNED[n])
        elif any(not a.get("fixed") for a in adv) and not needed:
            entry.update(status="no-fix", note="no released version fixes it yet")
        else:
            try:
                target, why = pick_release(fetch(PYPI_URL % n), ver, needed, now)
            except Exception as exc:
                target, why = None, "PyPI lookup failed: %s" % (str(exc)[:120] or exc.__class__.__name__)
            if target:
                entry.update(status="update", target=target,
                             note="" if all(a.get("fixed") for a in adv) else
                             "some advisories have no fix yet")
            else:
                entry.update(status="held", note=why)
        res["vulnerable"].append(entry)
    res["vulnerable"].sort(key=lambda p: (-max([SEVERITY_RANK.get(a["severity"], 0) for a in p["advisories"]] or [0]),
                                          p["name"].lower()))
    res["updatable"] = ["%s==%s" % (p["name"], p["target"]) for p in res["vulnerable"] if p["status"] == "update"]
    res["advisories"] = sum(len(p["advisories"]) for p in res["vulnerable"])
    res["severity"] = incident_severity(res["vulnerable"]) if res["vulnerable"] else None
    res["ok"] = True
    return res


def incident(result):
    """(severity, title, detail) for the incident monitor, or None."""
    if not isinstance(result, dict) or not result.get("ok") or not result.get("vulnerable"):
        return None
    parts = []
    for p in result["vulnerable"][:6]:
        top = p["advisories"][0]["severity"] if p.get("advisories") else "?"
        rel = sorted({t for a in p.get("advisories") or [] if a.get("relevance") == "enabled"
                      for t in a.get("touches") or []})
        unused = all(a.get("relevance") == "unused" for a in p.get("advisories") or [])
        what = "affects %s" % ", ".join(rel) if rel else ("not used by the enabled emulators" if unused else
                                                          "use not determinable")
        step = ("-> %s" % p["target"]) if p.get("target") else "(%s)" % p.get("status")
        parts.append("%s %s %s: %d advisor%s, max %s, %s" % (
            p["name"], p["version"], step, len(p["advisories"]),
            "y" if len(p["advisories"]) == 1 else "ies", top, what))
    more = len(result["vulnerable"]) - 6
    detail = "; ".join(parts) + ("; +%d more" % more if more > 0 else "") + ". "
    detail += ("Update them on Security > Deception > Canary emulators (tested on a copy first, "
               "rolled back automatically if the canary does not come back)." if result.get("updatable")
               else "No update can be applied yet - see Security > Deception > Canary emulators.")
    return (result.get("severity") or "info", "Honeypot libraries have known vulnerabilities", detail[:900])


def due(state, now=None):
    """True when a scheduled check should run."""
    now = now if now is not None else time.time()
    if not isinstance(state, dict):
        return True
    last_ok = (state.get("result") or {}).get("checked_at") if (state.get("result") or {}).get("ok") else 0
    last_try = state.get("attempted_at") or 0
    return now - (last_ok or 0) >= CHECK_INTERVAL and now - last_try >= RETRY_INTERVAL
