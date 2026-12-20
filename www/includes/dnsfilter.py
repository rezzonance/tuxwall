"""DNS filtering through Unbound: the ad/tracker blocklists (download with
the SSRF guard, catalog, whitelist, update), client bans (firewall + DNS
block), and RPZ - manual entries, auto-updating feeds, hit activity and bulk
import. Moved out of api_server.py unchanged (3.6.0 split): api_server.py
serves the /api/blocklists, /api/rpz and client-ban routes.

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__). Shared helpers stay there: _ufw, reload_unbound, IPV4_RE, and
the two RPZ file paths built from BLOCKLIST_DIR at import time.
"""
import gzip
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

_host = None


def bind(host):
    global _host
    _host = host


# --- Blocklist / ad-blocking (Pi-hole style) -------------------------------
BLOCKLIST_UPDATE_LOCK = threading.Lock()

BLOCKLIST_STATE = {
    "status": "idle",
    "last_update": None,
    "last_ok": None,
    "last_error": None,
    "total_domains": 0,
    "log": [],
}

DOMAIN_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)+$")
SKIP_HOSTS = {
    "localhost", "localhost.localdomain", "broadcasthost", "local",
    "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
    "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "home.arpa",
}


# Update history (3.6.x): one record per update run, newest last, capped -
# Blocklists > Sources draws it as a timeline (time, domain change, ok/failed).
BLOCKLIST_HISTORY_NAME = "blocklist-history.json"
BLOCKLIST_HISTORY_MAX = 60
_BLOCKLIST_HISTORY_LOCK = threading.Lock()


def _blocklist_history_path():
    return os.path.join(_host.BLOCKLIST_DIR, BLOCKLIST_HISTORY_NAME)


def load_blocklist_history():
    try:
        with open(_blocklist_history_path(), "r") as f:
            doc = json.load(f)
        rows = doc if isinstance(doc, list) else []
        return [r for r in rows if isinstance(r, dict) and isinstance(r.get("t"), (int, float))][-BLOCKLIST_HISTORY_MAX:]
    except (OSError, ValueError):
        return []


def record_blocklist_run(entry):
    """Append one run to the history file (atomic replace, 0644 like blocklists.json)."""
    with _BLOCKLIST_HISTORY_LOCK:
        rows = load_blocklist_history() + [entry]
        rows = rows[-BLOCKLIST_HISTORY_MAX:]
        path = _blocklist_history_path()
        tmp = path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(rows, f, separators=(",", ":"))
            os.replace(tmp, path)
        except OSError as exc:
            print("[blocklists] history not saved: %s" % exc, flush=True)


def blocklist_log(line):
    BLOCKLIST_STATE["log"].append(
        "[{}] {}".format(time.strftime("%H:%M:%S"), line)
    )
    del BLOCKLIST_STATE["log"][:-60]


def load_blocklists():
    try:
        with open(_host.BLOCKLIST_CONFIG, "r") as f:
            data = json.load(f)
            if isinstance(data, list):
                return data
    except (OSError, ValueError):
        pass
    return None


_BLOCKLIST_SAVE_LOCK = threading.Lock()


def save_blocklists(data):
    os.makedirs(_host.BLOCKLIST_DIR, exist_ok=True)
    tmp = _host.BLOCKLIST_CONFIG + ".tmp"
    # One writer at a time: on the first start the seed and the installer's
    # first-download request both save, and the second os.replace found its
    # .tmp already moved (FileNotFoundError -> empty reply to the request).
    with _BLOCKLIST_SAVE_LOCK:
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, _host.BLOCKLIST_CONFIG)


def load_whitelist():
    try:
        with open(_host.BLOCKLIST_WHITELIST, "r") as f:
            data = json.load(f)
            if isinstance(data, list):
                return [d for d in data if isinstance(d, str)]
    except (OSError, ValueError):
        pass
    return []


def save_whitelist(domains):
    os.makedirs(_host.BLOCKLIST_DIR, exist_ok=True)
    tmp = _host.BLOCKLIST_WHITELIST + ".tmp"
    with open(tmp, "w") as f:
        json.dump(sorted(domains), f, indent=2)
    os.replace(tmp, _host.BLOCKLIST_WHITELIST)


def normalize_domain(token):
    dom = token.strip().lower().rstrip(".")
    if dom.startswith("*."):
        dom = dom[2:]
    elif dom.startswith("."):
        dom = dom[1:]
    return dom


def valid_whitelist_domain(token):
    dom = normalize_domain(token)
    if (not dom or "/" in dom or _looks_like_ip(dom)
            or dom in SKIP_HOSTS or not DOMAIN_RE.match(dom)):
        return None
    return dom


def filter_whitelist(domains, whitelist):
    if not whitelist:
        return domains
    whitelist = set(whitelist)
    suffixes = tuple("." + w for w in whitelist)
    return {
        d for d in domains
        if d not in whitelist and not d.endswith(suffixes)
    }


# --- Client bans (firewall + DNS block, Pi-hole "block client" style) ----
BAN_LOCK = threading.Lock()


def load_bans():
    try:
        with open(_host.CLIENT_BANS_FILE, "r") as f:
            data = json.load(f)
            if isinstance(data, list):
                return [b for b in data if isinstance(b, dict) and b.get("ip")]
    except (OSError, ValueError):
        pass
    return []


def save_bans(bans):
    os.makedirs(_host.BLOCKLIST_DIR, exist_ok=True)
    tmp = _host.CLIENT_BANS_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(bans, f, indent=2)
    os.replace(tmp, _host.CLIENT_BANS_FILE)


def write_client_bans_conf(bans):
    lines = [
        "# Generated by the tuxwall DHCP Clients page - DO NOT EDIT",
        "server:",
    ]
    lines.extend(
        "    access-control: {} refuse".format(b["ip"])
        for b in sorted(bans, key=lambda x: x["ip"])
    )
    os.makedirs(os.path.dirname(_host.CLIENT_BANS_CONF), exist_ok=True)
    tmp = _host.CLIENT_BANS_CONF + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, _host.CLIENT_BANS_CONF)




# --- RPZ (response policy zones) -------------------------------------------
RPZ_ZONEFILE = "/var/lib/unbound/rpz-block.rpz"
RPZ_BACKUP = RPZ_ZONEFILE + ".bak"
RPZ_INCLUDE = "/etc/unbound/unbound.conf.d/98-rpz.conf"
RPZ_ZONE_NAME = "rpz.local"
RPZ_ACTIONS = ("block", "drop", "redirect", "passthru")
RPZ_MATCHES = ("domain", "ip")

RPZ_INCLUDE_BODY = (
    "# Managed by the tuxwall Blocklists page (RPZ) - DO NOT EDIT\n"
    "server:\n"
    "    # respip module required for RPZ (default is \"validator iterator\")\n"
    "    module-config: \"respip validator iterator\"\n"
    "\n"
    "rpz:\n"
    "    name: \"" + RPZ_ZONE_NAME + "\"\n"
    "    zonefile: \"" + RPZ_ZONEFILE + "\"\n"
    "    # zonefile mtime is checked and reloaded automatically, no restart needed\n"
    "    # log which RPZ trigger fired (visible in journal / unbound-control)\n"
    "    rpz-log: yes\n"
    "    rpz-log-name: \"" + RPZ_ZONE_NAME + "\"\n"
)


def load_rpz_entries():
    try:
        with open(_host.RPZ_ENTRIES_FILE, "r") as f:
            data = json.load(f)
            if isinstance(data, list):
                return [
                    e for e in data
                    if isinstance(e, dict) and e.get("domain")
                    and e.get("action") in RPZ_ACTIONS
                ]
    except (OSError, ValueError):
        pass
    return []


def save_rpz_entries(entries):
    os.makedirs(os.path.dirname(_host.RPZ_ENTRIES_FILE), exist_ok=True)
    tmp = _host.RPZ_ENTRIES_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(entries, f, indent=2)
    os.replace(tmp, _host.RPZ_ENTRIES_FILE)


def valid_rpz_domain(token):
    dom = normalize_domain(token)
    if not dom or _looks_like_ip(dom) or not DOMAIN_RE.match(dom):
        return None
    return dom


def valid_rpz_cidr(token):
    """Normalize a CIDR (or bare IP) for answer-IP policies; None if invalid."""
    token = (token or "").strip()
    if not token or not _host.IPV4_RE.match(token.split("/")[0]):
        return None
    try:
        net = ipaddress.ip_network(token, strict=False)
    except ValueError:
        return None
    if net.version != 4:
        return None
    return str(net)


def valid_rpz_value(token):
    """Accept a domain or CIDR; returns (value, mode) or (None, None)."""
    if "/" in token or _looks_like_ip((token or "").strip()):
        cidr = valid_rpz_cidr(token)
        return (cidr, "ip") if cidr else (None, None)
    dom = valid_rpz_domain(token)
    return (dom, "domain") if dom else (None, None)


def _rpz_ip_owner(cidr):
    """Encode a CIDR as an RPZ response-IP owner label.

    Format (per RPZ spec): prefixlen.<network octets, reversed, truncated
    to the octets that carry network bits>.rpz-ip
    e.g. 192.0.2.0/24 -> 24.2.0.192.rpz-ip
    """
    net = ipaddress.ip_network(cidr)
    used = net.network_address.packed[: (net.prefixlen + 7) // 8]
    rev = ".".join(str(b) for b in used[::-1])
    return "{}.{}.rpz-ip".format(net.prefixlen, rev)


def _rpz_rdata(entry):
    action = entry.get("action")
    if action == "block":
        return "."
    if action == "drop":
        return "rpz-drop."
    if action == "passthru":
        return "rpz-passthru."
    if action == "redirect":
        target = (entry.get("target") or "").strip()
        if not _host.IPV4_RE.match(target):
            raise ValueError("redirect requires a valid IPv4 target")
        return target + "."
    raise ValueError("invalid action (expected block/drop/redirect/passthru)")


def write_rpz_zone(entries):
    serial = time.strftime("%Y%m%d%H")
    lines = [
        "$TTL 300",
        "@ IN SOA {0}. hostmaster.{0}. (".format(RPZ_ZONE_NAME),
        "        {} ; serial".format(serial),
        "        3600       ; refresh",
        "        600        ; retry",
        "        86400      ; expire",
        "        30 )       ; minimum",
        "@ IN NS localhost.",
        "",
        "; Generated by the tuxwall Blocklists page (RPZ) - DO NOT EDIT",
        "; owner names encode the target domain as <domain>.{}".format(RPZ_ZONE_NAME),
    ]
    for e in sorted(entries, key=lambda x: x["domain"]):
        rdata = _rpz_rdata(e)
        if e.get("match", "domain") == "ip":
            lines.append("{}.{}. CNAME {}".format(
                _rpz_ip_owner(e["domain"]), RPZ_ZONE_NAME, rdata))
            continue
        dom = e["domain"]
        lines.append("{}.{}. CNAME {}".format(dom, RPZ_ZONE_NAME, rdata))
        lines.append("*.{0}.{1}. CNAME {2}".format(dom, RPZ_ZONE_NAME, rdata))
    os.makedirs(os.path.dirname(RPZ_ZONEFILE), exist_ok=True)
    tmp = RPZ_ZONEFILE + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, RPZ_ZONEFILE)


def ensure_rpz_include():
    """Install the 98-rpz.conf include (server + rpz stanzas) if missing."""
    if os.path.exists(RPZ_INCLUDE):
        return False
    os.makedirs(os.path.dirname(RPZ_INCLUDE), exist_ok=True)
    tmp = RPZ_INCLUDE + ".tmp"
    with open(tmp, "w") as f:
        f.write(RPZ_INCLUDE_BODY)
    os.replace(tmp, RPZ_INCLUDE)
    return True


def apply_rpz():
    """Regenerate the RPZ zonefile from rpz.json and hot-reload unbound.

    Uses unbound-control reload (no downtime). On checkconf/reload failure
    the previous zonefile is restored and an error raised.
    """
    entries = load_rpz_entries()
    ensure_rpz_include()
    if os.path.exists(RPZ_ZONEFILE):
        shutil.copy2(RPZ_ZONEFILE, RPZ_BACKUP)
    write_rpz_zone(entries)
    try:
        _host.reload_unbound()
    except Exception:
        if os.path.exists(RPZ_BACKUP):
            shutil.copy2(RPZ_BACKUP, RPZ_ZONEFILE)
        raise


def add_rpz_entry(value, action, target="", note="", match=None):
    val, mode = valid_rpz_value(value)
    if val is None:
        return {"ok": False, "error": "Invalid domain or CIDR"}
    if mode == "ip" and match == "domain":
        return {"ok": False, "error": "Value looks like an IP/CIDR; pick 'Answer IP' match"}
    if mode == "domain" and match == "ip":
        return {"ok": False, "error": "Value looks like a domain; pick 'Domain' match"}
    if action not in RPZ_ACTIONS:
        return {"ok": False, "error": "Invalid action (expected block/drop/redirect/passthru)"}
    entry = {
        "domain": val,
        "match": mode,
        "action": action,
        "target": (target or "").strip() if action == "redirect" else "",
        "note": (note or "").strip()[:200],
        "added_at": time.time(),
    }
    try:
        _rpz_rdata(entry)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    entries = load_rpz_entries()
    if any(e["domain"] == val for e in entries):
        return {"ok": False, "error": "{} already has an RPZ policy".format(val)}
    entries.append(entry)
    try:
        save_rpz_entries(entries)
        apply_rpz()
    except Exception as exc:
        save_rpz_entries([e for e in entries if e["domain"] != val])
        try:
            apply_rpz()
        except Exception:
            pass
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "message": "RPZ policy for {} applied".format(val)}


def remove_rpz_entry(value):
    val, _ = valid_rpz_value(value)
    if val is None:
        return {"ok": False, "error": "Invalid domain or CIDR"}
    entries = load_rpz_entries()
    if not any(e["domain"] == val for e in entries):
        return {"ok": False, "error": "{} has no RPZ policy".format(val)}
    entries = [e for e in entries if e["domain"] != val]
    try:
        save_rpz_entries(entries)
        apply_rpz()
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "message": "RPZ policy for {} removed".format(val)}


def build_rpz():
    entries = load_rpz_entries()
    try:
        zone_mtime = os.path.getmtime(RPZ_ZONEFILE)
    except OSError:
        zone_mtime = None
    return {
        "ok": True,
        "entries": entries,
        "zone_name": RPZ_ZONE_NAME,
        "zonefile": RPZ_ZONEFILE,
        "include_installed": os.path.exists(RPZ_INCLUDE),
        "last_update": zone_mtime,
        "feeds": _rpz_feeds_status(load_rpz_feeds()),
        "stats": _rpz_stats(),
        "hits": _rpz_hits(100),
    }


# --- RPZ feeds (auto-updating threat feeds consumed by unbound directly) ---
RPZ_FEEDS_CONF = "/etc/unbound/unbound.conf.d/98-rpz-feeds.conf"
RPZ_FEEDS_BACKUP = RPZ_FEEDS_CONF + ".bak"


def _rpz_feed_zone_name(url):
    return "feed-{}.rpz.local".format(hashlib.sha256(url.encode()).hexdigest()[:8])


def _rpz_feed_zonefile(url):
    return os.path.join(
        os.path.dirname(RPZ_ZONEFILE),
        "rpz-feed-{}.rpz".format(hashlib.sha256(url.encode()).hexdigest()[:8]),
    )


def load_rpz_feeds():
    try:
        with open(_host.RPZ_FEEDS_FILE, "r") as f:
            data = json.load(f)
            if isinstance(data, list):
                return [
                    f for f in data
                    if isinstance(f, dict) and f.get("url")
                ]
    except (OSError, ValueError):
        pass
    return []


def save_rpz_feeds(feeds):
    os.makedirs(os.path.dirname(_host.RPZ_FEEDS_FILE), exist_ok=True)
    tmp = _host.RPZ_FEEDS_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(feeds, f, indent=2)
    os.replace(tmp, _host.RPZ_FEEDS_FILE)


def write_rpz_feeds_conf(feeds):
    enabled = [f for f in feeds if f.get("enabled", True)]
    lines = ["# Generated by the tuxwall Blocklists page (RPZ feeds) - DO NOT EDIT"]
    for f in enabled:
        url = f["url"]
        name = _rpz_feed_zone_name(url)
        zonefile = _rpz_feed_zonefile(url)
        lines.append("")
        lines.append("# {}".format(f.get("name") or url))
        lines.append("rpz:")
        lines.append('    name: "{}"'.format(name))
        lines.append('    url: "{}"'.format(url))
        lines.append('    zonefile: "{}"'.format(zonefile))
        lines.append("    # unbound re-checks the feed automatically and hot-reloads it")
        lines.append("    rpz-log: yes")
        lines.append('    rpz-log-name: "{}"'.format(name))
    lines.append("")
    os.makedirs(os.path.dirname(RPZ_FEEDS_CONF), exist_ok=True)
    tmp = RPZ_FEEDS_CONF + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines))
    os.replace(tmp, RPZ_FEEDS_CONF)


def _rpz_feed_entries(url):
    """Count CNAME policy entries in a feed's cached zonefile."""
    try:
        with open(_rpz_feed_zonefile(url), "r") as f:
            return sum(
                1 for line in f
                if " CNAME " in line and not line.startswith(("$", "@", ";"))
            )
    except OSError:
        return 0


def apply_rpz_feeds():
    """Regenerate the RPZ feeds include and hot-reload unbound."""
    feeds = load_rpz_feeds()
    if os.path.exists(RPZ_FEEDS_CONF):
        shutil.copy2(RPZ_FEEDS_CONF, RPZ_FEEDS_BACKUP)
    write_rpz_feeds_conf(feeds)
    try:
        _host.reload_unbound()
    except Exception:
        if os.path.exists(RPZ_FEEDS_BACKUP):
            shutil.copy2(RPZ_FEEDS_BACKUP, RPZ_FEEDS_CONF)
        raise


def add_rpz_feed(url, name=""):
    url = (url or "").strip()
    if not valid_blocklist_url(url):
        return {"ok": False, "error": "Invalid feed URL (https and public host required)"}
    feeds = load_rpz_feeds()
    if any(f["url"] == url for f in feeds):
        return {"ok": False, "error": "Feed already added"}
    feeds.append({
        "url": url,
        "name": (name or "").strip()[:200],
        "enabled": True,
        "added_at": time.time(),
    })
    try:
        save_rpz_feeds(feeds)
        apply_rpz_feeds()
    except Exception as exc:
        save_rpz_feeds([f for f in feeds if f["url"] != url])
        apply_rpz_feeds()
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "message": "RPZ feed added and Unbound reloaded"}


def remove_rpz_feed(url):
    url = (url or "").strip()
    feeds = load_rpz_feeds()
    if not any(f["url"] == url for f in feeds):
        return {"ok": False, "error": "Feed not found"}
    removed = [f for f in feeds if f["url"] == url]
    feeds = [f for f in feeds if f["url"] != url]
    try:
        save_rpz_feeds(feeds)
        apply_rpz_feeds()
    except Exception as exc:
        save_rpz_feeds(feeds + removed)
        apply_rpz_feeds()
        return {"ok": False, "error": str(exc)}
    try:
        os.remove(_rpz_feed_zonefile(url))
    except OSError:
        pass
    return {"ok": True, "message": "RPZ feed removed and Unbound reloaded"}


def toggle_rpz_feed(url):
    url = (url or "").strip()
    feeds = load_rpz_feeds()
    for f in feeds:
        if f["url"] == url:
            f["enabled"] = not f.get("enabled", True)
    save_rpz_feeds(feeds)
    try:
        apply_rpz_feeds()
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "message": "RPZ feed toggled and Unbound reloaded"}


def _rpz_feeds_status(feeds):
    """Annotate feeds with entry counts / zonefile mtimes (best effort)."""
    out = []
    for f in feeds:
        zonefile = _rpz_feed_zonefile(f["url"])
        try:
            mtime = os.path.getmtime(zonefile)
        except OSError:
            mtime = None
        g = dict(f)
        g["entries"] = _rpz_feed_entries(f["url"]) if mtime else 0
        g["last_updated"] = mtime
        g["last_status"] = "ok" if mtime else "pending"
        g["zone"] = _rpz_feed_zone_name(f["url"])    # matches Blocklists > Activity's rpz_zones
        out.append(g)
    return out


# --- RPZ activity: hit log + action counters -------------------------------
RPZ_HIT_LINE_RE = re.compile(r"rpz:\s+applied\s+\[(?P<zone>[^\]]+)\]\s+(?P<qname>\S+)\s+"
                             r"(?P<action>rpz-[a-z-]+)\s+(?P<client>[0-9A-Fa-f.:]+)@(?P<port>\d+)\s+"
                             r"(?P<query>\S+)")
RPZ_ACTIVITY_CACHE = {"at": 0.0, "hits": [], "lock": threading.Lock()}
RPZ_ACTIVITY_TTL = 10


def _rpz_journal_hits(limit):
    """Read recent RPZ 'applied' lines from the unbound journal."""
    try:
        proc = subprocess.run(
            ["journalctl", "-u", "unbound", "--since", "-24h", "--no-pager",
             "-o", "short-iso", "-n", "2000"],
            capture_output=True, text=True, timeout=20,
        )
        if proc.returncode != 0:
            return []
    except Exception:
        return []
    hits = []
    for line in proc.stdout.splitlines():
        if "rpz: applied" not in line:
            continue
        m = RPZ_HIT_LINE_RE.search(line)
        if not m:
            continue
        hits.append({
            "time": line.split(" ", 1)[0],
            "zone": m.group("zone"),
            "qname": m.group("qname"),
            "action": m.group("action"),
            "client": m.group("client"),
            "query": m.group("query"),
        })
    hits.reverse()
    return hits[:limit]


def _rpz_hits(limit=100):
    with RPZ_ACTIVITY_CACHE["lock"]:
        now = time.time()
        if now - RPZ_ACTIVITY_CACHE["at"] > RPZ_ACTIVITY_TTL:
            RPZ_ACTIVITY_CACHE["hits"] = _rpz_journal_hits(500)
            RPZ_ACTIVITY_CACHE["at"] = now
        return RPZ_ACTIVITY_CACHE["hits"][:limit]


def _rpz_stats():
    """Pull RPZ action counters from unbound-control stats (since restart).

    Uses stats_noreset - plain `unbound-control stats` RESETS every unbound
    statistics counter (queries, cache hits, qtypes, ...) on read. The
    dashboard's 30s blocklist/RPZ refresh polls this function, so a resetting
    read periodically zeroed the counters just before the overview's /api/dns
    read, blanking the DNS donut charts with "No data yet"."""
    stats = {}
    try:
        proc = subprocess.run(
            ["unbound-control", "stats_noreset"], capture_output=True, text=True,
            timeout=15
        )
        for line in proc.stdout.splitlines():
            if not line.startswith("num.rpz."):
                continue
            key, _, val = line.partition("=")
            try:
                stats[key] = int(val)
            except ValueError:
                pass
    except Exception:
        pass
    return stats


# --- RPZ bulk import --------------------------------------------------------
def rpz_import(text):
    """Import policies, one per line: <value> [action] [target].

    CIDR values are auto-detected (anything with a '/' or an IP) and become
    answer-IP policies. Returns a summary; invalid lines are reported.
    """
    added, skipped, errors = 0, 0, []
    pending = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        value = parts[0]
        action = parts[1] if len(parts) > 1 else "block"
        target = parts[2] if len(parts) > 2 else ""
        val, mode = valid_rpz_value(value)
        if val is None:
            errors.append("invalid value: {}".format(value))
            continue
        if action not in RPZ_ACTIONS:
            errors.append("invalid action for {}: {}".format(value, action))
            continue
        entry = {
            "domain": val,
            "match": mode,
            "action": action,
            "target": target.strip() if action == "redirect" else "",
            "note": "bulk import",
            "added_at": time.time(),
        }
        try:
            _rpz_rdata(entry)
        except ValueError as exc:
            errors.append("{}: {}".format(value, exc))
            continue
        pending.append(entry)

    entries = load_rpz_entries()
    known = {e["domain"] for e in entries}
    for entry in pending:
        if entry["domain"] in known:
            skipped += 1
            continue
        entries.append(entry)
        known.add(entry["domain"])
        added += 1

    if not added:
        return {"ok": True, "added": 0, "skipped": skipped, "errors": errors,
                "message": "Nothing imported (duplicates or invalid lines)"}
    try:
        save_rpz_entries(entries)
        apply_rpz()
    except Exception as exc:
        # revert to the pre-import state and re-apply
        save_rpz_entries(entries[:-added])
        try:
            apply_rpz()
        except Exception:
            pass
        return {"ok": False, "added": 0, "skipped": skipped,
                "errors": errors + [str(exc)], "message": "Import failed: " + str(exc)}
    return {"ok": True, "added": added, "skipped": skipped, "errors": errors,
            "message": "Imported {} policies{}".format(
                added, " ({} skipped as duplicates)".format(skipped) if skipped else "")}


def refresh_rpz_feeds():
    """Force Unbound to re-download feed zones.

    Unbound re-fetches a url: RPZ zone when its cached zonefile is absent,
    so remove the cache and hot-reload. If a feed is unreachable, Unbound
    logs an error and keeps serving DNS without that zone until its next
    successful check.
    """
    feeds = [f for f in load_rpz_feeds() if f.get("enabled", True)]
    removed = []
    for f in feeds:
        zonefile = _rpz_feed_zonefile(f["url"])
        try:
            os.remove(zonefile)
            removed.append(zonefile)
        except OSError:
            pass
    try:
        _host.reload_unbound()
    except Exception:
        # restore caches so we don't leave feeds cold on a failed reload
        for zonefile in removed:
            open(zonefile, "a").close()
        try:
            _host.reload_unbound()
        except Exception as exc:
            raise RuntimeError("Feed refresh failed: {}".format(exc))
    return {"ok": True, "message": "Forced re-download of {} feed(s)".format(len(removed))}




def ban_client(ip, hostname="", mac=""):
    with BAN_LOCK:
        bans = load_bans()
        if any(b["ip"] == ip for b in bans):
            return False
        _host._ufw(["insert", "1", "deny", "from", ip, "to", "any"])
        bans.insert(0, {
            "ip": ip,
            "hostname": hostname or "",
            "mac": mac or "",
            "added_at": time.time(),
        })
        save_bans(bans)
        write_client_bans_conf(bans)
        try:
            _host.reload_unbound()
        except Exception as exc:
            subprocess.run(
                ["ufw", "delete", "deny", "from", ip, "to", "any"],
                capture_output=True, text=True, timeout=30,
            )
            save_bans([b for b in load_bans() if b["ip"] != ip])
            write_client_bans_conf(load_bans())
            raise RuntimeError(str(exc))
        return True


def unban_client(ip):
    with BAN_LOCK:
        bans = load_bans()
        if not any(b["ip"] == ip for b in bans):
            return False
        subprocess.run(
            ["ufw", "delete", "deny", "from", ip, "to", "any"],
            capture_output=True, text=True, timeout=30,
        )
        bans = [b for b in bans if b["ip"] != ip]
        save_bans(bans)
        write_client_bans_conf(bans)
        _host.reload_unbound()
        return True


def ensure_blocklist_config():
    data = load_blocklists()
    if data is not None:
        return data
    seed = [{
        "url": _host.DEFAULT_BLOCKLIST_URL,
        "enabled": True,
        "added_at": time.time(),
        "last_status": None,
        "last_error": None,
        "last_updated": None,
        "domains": 0,
    }]
    save_blocklists(seed)
    return seed


# --- Blocklist SSRF guard (live patch 2026-09-06) ---
class _SSRFRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects that point at non-public hosts."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        loc = headers.get("Location") or newurl
        try:
            host = urllib.parse.urlsplit(
                urllib.parse.urljoin(req.full_url, loc)).hostname or ""
        except ValueError:
            raise RuntimeError("Blocked redirect: malformed Location")
        if not _blocklist_host_is_public(host):
            raise RuntimeError(
                "Blocked redirect to non-public host %r" % host)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _blocklist_host_is_public(host):
    """Resolve host and require every address to be globally reachable."""
    host = (host or "").strip().rstrip(".")
    if not host:
        return False
    try:
        infos = socket.getaddrinfo(host, None, family=socket.AF_UNSPEC,
                                   type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return False  # fail closed on unresolvable names
    addrs = {info[4][0] for info in infos}
    if not addrs:
        return False
    for raw in addrs:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return False
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            return False
    return True


def valid_blocklist_url(url):
    try:
        parts = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)


BLOCKLIST_CATALOG_SOURCES_URL = "https://tuxwall.org/blocklist/sources.txt"
BLOCKLIST_CATALOG_RPZ_URL = "https://tuxwall.org/blocklist/rpz.txt"
BLOCKLIST_CATALOG_TTL = 600  # seconds to cache the catalog in memory
BLOCKLIST_CATALOG_MAX_BYTES = 1024 * 1024

BLOCKLIST_CATALOG_CACHE = {"ts": 0.0, "data": None}


def _parse_blocklist_catalog(text):
    """Parse 'URL | Name | Description' lines from a catalog file."""
    items = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        url = parts[0] if parts else ""
        if not valid_blocklist_url(url):
            continue
        items.append({
            "url": url,
            "name": (parts[1] if len(parts) > 1 and parts[1] else url),
            "description": parts[2] if len(parts) > 2 else "",
        })
    return items


def build_blocklist_catalog():
    now = time.time()
    cached = BLOCKLIST_CATALOG_CACHE["data"]
    if cached is not None and now - BLOCKLIST_CATALOG_CACHE["ts"] < BLOCKLIST_CATALOG_TTL:
        out = dict(cached)
        out["cached"] = True
        return out
    result = {"ok": True, "sources": [], "rpz": [], "errors": []}
    for key, url in (("sources", BLOCKLIST_CATALOG_SOURCES_URL),
                     ("rpz", BLOCKLIST_CATALOG_RPZ_URL)):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "tuxwall-catalog/1.0",
            })
            with urllib.request.urlopen(req, timeout=_host.BLOCKLIST_FETCH_TIMEOUT) as resp:
                body = resp.read(BLOCKLIST_CATALOG_MAX_BYTES + 1)
                if len(body) > BLOCKLIST_CATALOG_MAX_BYTES:
                    raise RuntimeError("catalog file too large")
                result[key] = _parse_blocklist_catalog(
                    body.decode("utf-8", errors="replace"))
        except Exception as exc:
            result["errors"].append("%s: %s" % (key, exc))
    BLOCKLIST_CATALOG_CACHE["ts"] = now
    BLOCKLIST_CATALOG_CACHE["data"] = result
    out = dict(result)
    out["cached"] = False
    return out


def fetch_blocklist(url):
    try:
        parts = urllib.parse.urlsplit((url or "").strip())
    except ValueError:
        raise RuntimeError("Invalid blocklist URL")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise RuntimeError("Invalid blocklist URL (http/https only)")
    if not _blocklist_host_is_public(parts.hostname):
        raise RuntimeError(
            "Refusing to fetch from non-public host %r" % parts.hostname)
    req = urllib.request.Request(url, headers={
        "User-Agent": "tuxwall-blocklist/1.0",
        "Accept-Encoding": "gzip",
    })
    opener = urllib.request.build_opener(_SSRFRedirectHandler)
    with opener.open(req, timeout=_host.BLOCKLIST_FETCH_TIMEOUT) as resp:
        data = resp.read(_host.BLOCKLIST_MAX_BYTES + 1)
        if len(data) > _host.BLOCKLIST_MAX_BYTES:
            raise RuntimeError(
                "List exceeds {} MB limit".format(_host.BLOCKLIST_MAX_BYTES // (1024 * 1024))
            )
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
    return data.decode("utf-8", errors="replace")


def _looks_like_ip(token):
    return bool(_host.IPV4_RE.match(token)) or ":" in token


def parse_blocklist(text):
    domains = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if not line:
            continue
        tokens = line.split()
        if _looks_like_ip(tokens[0]):
            candidates = tokens[1:]
        else:
            candidates = tokens[:1]
        for cand in candidates:
            dom = cand.strip().lower().rstrip(".")
            if dom.startswith("*."):
                dom = dom[2:]
            elif dom.startswith("."):
                dom = dom[1:]
            if (not dom or "/" in dom or _looks_like_ip(dom)
                    or dom in SKIP_HOSTS or not DOMAIN_RE.match(dom)):
                continue
            domains.add(dom)
    return domains


def write_blocklist_conf(domains):
    lines = [
        "# Generated by the tuxwall blocklist page - DO NOT EDIT",
        "# last-update: {:.3f}".format(time.time()),
        "# {} domains".format(len(domains)),
        "server:",
    ]
    lines.extend(
        '    local-zone: "{}." always_nxdomain'.format(d)
        for d in sorted(domains)
    )
    os.makedirs(os.path.dirname(_host.BLOCKLIST_CONF), exist_ok=True)
    tmp = _host.BLOCKLIST_CONF + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, _host.BLOCKLIST_CONF)


def count_blocked_domains():
    try:
        with open(_host.BLOCKLIST_CONF, "r") as f:
            for _ in range(5):
                line = f.readline()
                m = re.search(r"#\s*(\d+)\s+domains", line)
                if m:
                    return int(m.group(1))
    except (OSError, ValueError):
        pass
    return BLOCKLIST_STATE["total_domains"]


def last_blocklist_update():
    if BLOCKLIST_STATE["last_update"]:
        return BLOCKLIST_STATE["last_update"]
    try:
        with open(_host.BLOCKLIST_CONF, "r") as f:
            for _ in range(3):
                line = f.readline()
                m = re.search(r"last-update:\s*([0-9.]+)", line)
                if m:
                    return float(m.group(1))
    except (OSError, ValueError):
        pass
    return None


def run_blocklist_update():
    if not BLOCKLIST_UPDATE_LOCK.acquire(blocking=False):
        return
    run = None
    try:
        sources = ensure_blocklist_config()
        enabled = [s for s in sources if s.get("enabled", True)]
        run = {"t": time.time(), "ok": False, "before": count_blocked_domains(), "domains": None,
               "sources": [], "error": None}
        BLOCKLIST_STATE["status"] = "updating"
        BLOCKLIST_STATE["last_error"] = None
        blocklist_log(
            "Starting update ({}/{} sources enabled)".format(len(enabled), len(sources))
        )

        all_domains = set()
        for src in enabled:
            url = src.get("url", "")
            blocklist_log("Fetching {}".format(url))
            try:
                domains = parse_blocklist(fetch_blocklist(url))
            except Exception as exc:
                msg = str(exc)
                src["last_status"] = "error"
                src["last_error"] = msg
                src["last_updated"] = time.time()
                blocklist_log("  FAILED: {}".format(msg))
                run["sources"].append({"url": url, "ok": False, "error": msg[:200]})
                continue
            src["last_status"] = "ok"
            src["last_error"] = None
            src["last_updated"] = time.time()
            src["domains"] = len(domains)
            all_domains |= domains
            blocklist_log("  {} domains".format(len(domains)))
            run["sources"].append({"url": url, "ok": True, "domains": len(domains)})

        save_blocklists(sources)

        if enabled and not all_domains:
            BLOCKLIST_STATE["last_error"] = "No domains fetched from any enabled source"
            BLOCKLIST_STATE["status"] = "error"
            blocklist_log("No domains fetched - keeping existing blocklist")
            run["error"] = BLOCKLIST_STATE["last_error"]
            run["domains"] = run["before"]
            return

        whitelist = load_whitelist()
        if whitelist:
            excluded = len(all_domains) - len(filter_whitelist(all_domains, whitelist))
            all_domains = filter_whitelist(all_domains, whitelist)
            blocklist_log("Skipped {} domains via whitelist".format(excluded))

        BLOCKLIST_STATE["total_domains"] = len(all_domains)
        blocklist_log("Total unique domains: {}".format(len(all_domains)))

        if os.path.exists(_host.BLOCKLIST_CONF):
            shutil.copy2(_host.BLOCKLIST_CONF, _host.BLOCKLIST_BACKUP)

        write_blocklist_conf(all_domains)

        proc = subprocess.run(
            ["unbound-checkconf"], capture_output=True, text=True, timeout=30
        )
        if proc.returncode != 0:
            raise RuntimeError(
                (proc.stderr or proc.stdout or "unbound-checkconf failed").strip()
            )

        proc = subprocess.run(
            ["unbound-control", "reload"], capture_output=True, text=True, timeout=120
        )
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or "unbound-control reload failed").strip())

        now = time.time()
        BLOCKLIST_STATE["status"] = "ok"
        BLOCKLIST_STATE["last_update"] = now
        BLOCKLIST_STATE["last_ok"] = now
        BLOCKLIST_STATE["last_error"] = None
        blocklist_log("Update complete - unbound reloaded")
        run["ok"] = True
        run["domains"] = len(all_domains)
    except Exception as exc:
        msg = str(exc)
        if os.path.exists(_host.BLOCKLIST_BACKUP):
            shutil.copy2(_host.BLOCKLIST_BACKUP, _host.BLOCKLIST_CONF)
            blocklist_log("Restored previous blocklist after failure")
        BLOCKLIST_STATE["last_error"] = msg
        BLOCKLIST_STATE["status"] = "error"
        blocklist_log("FAILED: {}".format(msg))
        if run is not None:
            run["error"] = msg[:300]
            run["domains"] = count_blocked_domains()
    finally:
        try:
            if run is not None:
                run["dur"] = round(time.time() - run["t"], 1)
                record_blocklist_run(run)
        except Exception as exc:
            print("[blocklists] history: %r" % (exc,), flush=True)
        BLOCKLIST_UPDATE_LOCK.release()


def build_blocklists():
    sources = ensure_blocklist_config()
    dns = _host.build_dns()
    stats = None
    if dns.get("ok"):
        totals = dns.get("totals") or {}
        stats = {
            "queries": int(totals.get("queries") or 0),
            "blocked": int(totals.get("nxdomain") or 0) if dns.get("extended") else None,
        }
    return {
        "ok": True,
        "sources": sources,
        "whitelist": load_whitelist(),
        "stats": stats,
        "state": {
            "status": BLOCKLIST_STATE["status"],
            "last_update": last_blocklist_update(),
            "last_ok": BLOCKLIST_STATE["last_ok"],
            "last_error": BLOCKLIST_STATE["last_error"],
            "total_domains": count_blocked_domains(),
            "log": BLOCKLIST_STATE["log"],
        },
        "history": load_blocklist_history(),
    }
