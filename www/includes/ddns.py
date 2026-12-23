#!/usr/bin/env python3
"""Dynamic DNS (3.5.3): keep hostnames pointing at this router.

Providers (several entries allowed, each IPv4, IPv6 or both):
  cloudflare  API token (Zone:Read + DNS:Edit), zone + record name; the v4
              API: zone id (cached) and the record looked up, PATCH when its
              content differs, POST when there is none; proxied off unless
              the entry says so.
  duckdns     token + subdomain; ip= / ipv6= of the update URL.
  custom      a GET URL with {ipv4} {ipv6} {ip} {hostname} placeholders,
              optional basic auth (https only, or a loopback host).

Addresses:
  IPv4  the WAN interface's address when it is public; behind another
        router or CGNAT (private / 100.64/10 WAN address) an external check:
        TRACE_V4 (Cloudflare's /cdn-cgi/trace on 1.1.1.1), reused for up
        to EXTERNAL_CACHE seconds while the WAN address stays the same.
  IPv6  the WAN's own global address (DHCPv6 IA_NA or SLAAC on the WAN),
        else the router's global address on a LAN interface (from the
        delegated prefix; the LAN of interfaces.json first). Temporary
        (privacy), deprecated, tentative and DAD-failed addresses are
        skipped; the address published last is kept while it stays valid
        (no flapping between two equally good ones). TRACE_V6 only when no
        interface holds one (an IPv6 that is not on the router itself).
  Documentation ranges count as public (no real WAN carries them).

Runs: tuxwall-ddns.timer every 5 min plus the networkd-dispatcher hook
(routable.d/50-tuxwall-ddns) when an interface becomes routable; the
dashboard's "Update now". A provider is called only when the address
differs from the last successful update (state file), the entry changed,
or REFRESH (24 h) passed since that update. A failure backs off
(BACKOFF_BASE doubling up to BACKOFF_MAX) and opens the "Dynamic DNS update
failed" alert (ddns:failed:<id>) after ALERT_AFTER failed runs in a row.
No enabled entries: nothing is looked up, nothing is sent.

Secrets: CONFIG_FILE is root:root 0600 (written so from the first byte).
The API returns tokens / passwords as has_token + "••••<last 4>" and keeps
the stored value when a field comes back blank. Messages (state file,
journal, API) go through redact(): never a token, password or URL.

    python3 ddns.py run [--force ID]    one pass (the timer, the hook)
    python3 ddns.py status              entries + state, no secrets

Pure stdlib; tools/ddns_check.py drives it against a local mock server.
"""

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import wan as _wan          # the WAN parsing rules (3.6.0 step 3a-2)

try:
    import fcntl
except ImportError:            # pragma: no cover - Linux only
    fcntl = None

sys.dont_write_bytecode = True

CONFIG_FILE = "/etc/tuxwall/ddns.json"
STATE_FILE = "/var/lib/tuxwall/ddns-state.json"
LOCK_FILE = "/var/lib/tuxwall/ddns.lock"
INTERFACES_JSON = "/etc/tuxwall/interfaces.json"

PROVIDERS = ("cloudflare", "duckdns", "custom")
PROVIDER_LABELS = {"cloudflare": "Cloudflare", "duckdns": "DuckDNS", "custom": "Custom URL"}
MAX_ENTRIES = 20
INTERVAL = 300                 # tuxwall-ddns.timer
REFRESH = 86400                # a provider is asked again after this even when nothing changed
BACKOFF_BASE = 300
BACKOFF_MAX = 4 * 3600
ALERT_AFTER = 3                # failed runs in a row before the incident
MANUAL_GAP = 30                # "Update now": at most once per this many seconds per entry
EXTERNAL_CACHE = 600           # an external IPv4/IPv6 lookup is reused this long
HTTP_TIMEOUT = 10
BODY_MAX = 65536
USER_AGENT = "TuxWall-DDNS/1.0"

CF_API = "https://api.cloudflare.com/client/v4"
DUCKDNS_URL = "https://www.duckdns.org/update"
TRACE_V4 = "https://1.1.1.1/cdn-cgi/trace"
TRACE_V6 = "https://[2606:4700:4700::1111]/cdn-cgi/trace"

MASK = "••••"
ID_RE = re.compile(r"^[a-f0-9]{8}$")
LABEL = r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?)"
FQDN_RE = re.compile(r"^(?:\*\.)?(?:" + LABEL + r"\.)+" + LABEL + r"$")
ZONE_RE = re.compile(r"^(?:" + LABEL + r"\.)+" + LABEL + r"$")
DUCK_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TOKEN_RE = re.compile(r"^[\x21-\x7e]{8,512}$")
USER_RE = re.compile(r"^[\x20-\x7e]{1,128}$")
PASS_RE = re.compile(r"^[\x20-\x7e]{1,256}$")
PLACEHOLDERS = ("{ipv4}", "{ipv6}", "{ip}", "{hostname}")
LAN_SKIP = ("lo", "wg", "tun", "tap", "veth", "docker", "virbr", "ifb", "br-")
NON_PUBLIC_V4 = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4"))
GLOBAL_V6 = ipaddress.ip_network("2000::/3")
DYNDNS_FAIL = ("badauth", "nohost", "notfqdn", "badagent", "abuse", "911", "dnserr", "numhost", "ko",
               "error", "fail", "failed", "invalid", "unauthorized")

_LOCK = threading.Lock()       # in-process (API threads); LOCK_FILE between processes


class ProviderError(Exception):
    """A failed update; the message is shown to the admin (after redact)."""


class Busy(Exception):
    """Another pass holds the lock."""


# ── small helpers ───────────────────────────────────────────────────────────
def _now():
    return time.time()


def is_public_v4(ip):
    try:
        a = ipaddress.IPv4Address(str(ip))
    except ValueError:
        return False
    return not any(a in n for n in NON_PUBLIC_V4)


def is_global_v6(ip):
    try:
        a = ipaddress.IPv6Address(str(ip).split("%")[0])
    except ValueError:
        return False
    return a in GLOBAL_V6


def mask(value):
    v = str(value or "")
    if not v:
        return ""
    return MASK + v[-4:] if len(v) >= 12 else MASK


def mask_url(url):
    """scheme://host/•••• - the path and query may carry the token."""
    try:
        u = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return MASK
    if not u.scheme or not u.hostname:
        return MASK if url else ""
    host = u.hostname if ":" not in u.hostname else "[" + u.hostname + "]"
    port = ""
    try:
        port = ":%d" % u.port if u.port else ""
    except ValueError:
        port = ""
    return "%s://%s%s/%s" % (u.scheme, host, port, MASK)


def entry_secrets(entry):
    """Every value of an entry that must never be shown or logged."""
    out = []
    for k in ("token", "password", "url"):
        v = entry.get(k)
        if isinstance(v, str) and v:
            out.append(v)
    url = entry.get("url")
    if isinstance(url, str) and url:
        try:
            u = urllib.parse.urlsplit(url)
            out.extend(v for _k, v in urllib.parse.parse_qsl(u.query, keep_blank_values=False) if v)
            if u.query:
                out.append(u.query)
            if u.path and u.path != "/":
                out.append(u.path)
            if u.password:
                out.append(u.password)
        except ValueError:
            pass
    return [s for s in out if len(s) >= 4]


_GENERIC_SECRET_RE = re.compile(r"(?i)((?:token|password|passwd|secret|api[_-]?key|key|auth)[\"']?\s*[=:]\s*[\"']?)"
                                r"([^\s&\"',;]+)")
_BEARER_RE = re.compile(r"(?i)(bearer\s+|basic\s+)[A-Za-z0-9._~+/=-]+")
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://\S+", re.I)


def redact(text, secret_values=()):
    """Mask known secrets (also URL-encoded), URLs and secret-shaped text."""
    s = str(text if text is not None else "")
    vals = set()
    for v in secret_values or ():
        if isinstance(v, str) and len(v) >= 4:
            vals.add(v)
            vals.add(urllib.parse.quote(v, safe=""))
            vals.add(urllib.parse.quote_plus(v))
    for v in sorted(vals, key=len, reverse=True):
        s = s.replace(v, MASK)
    s = _URL_RE.sub(lambda m: mask_url(m.group(0)), s)
    s = _BEARER_RE.sub(lambda m: m.group(1) + MASK, s)
    s = _GENERIC_SECRET_RE.sub(lambda m: m.group(1) + MASK, s)
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", s)
    return s[:300]


def backoff(failures):
    if failures <= 0:
        return 0
    return min(BACKOFF_MAX, BACKOFF_BASE * (2 ** min(failures - 1, 16)))


def _read_json(path, fallback):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else fallback
    except (OSError, ValueError):
        return fallback


def _write_json(path, data, mode):
    """Atomic write; the temp file has `mode` from its first byte."""
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", dir=d)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ── config ──────────────────────────────────────────────────────────────────
def load_config(path=None):
    data = _read_json(path or CONFIG_FILE, {})
    entries = data.get("entries")
    if not isinstance(entries, list):
        entries = []
    return {"version": 1, "entries": [e for e in entries if isinstance(e, dict) and ID_RE.match(str(e.get("id", "")))
                                      and isinstance(e.get("provider"), str) and isinstance(e.get("hostname"), str)]}


def save_config(cfg, path=None):
    _write_json(path or CONFIG_FILE, {"version": 1, "entries": cfg.get("entries", [])}, 0o600)


def _bool(v, default=False):
    if v is None:
        return default
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _str(raw, key, limit=600):
    v = raw.get(key)
    if v is None:
        return ""
    if not isinstance(v, (str, int, float)):
        raise ValueError("%s: expected text" % key)
    v = str(v).strip()
    if len(v) > limit:
        raise ValueError("%s is too long" % key)
    return v


def _is_loopback_host(host):
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def clean_entry(raw, old=None):
    """Validated entry from the dashboard form. Blank token / password / URL
    keep the stored one (old). Raises ValueError with a readable message."""
    if not isinstance(raw, dict):
        raise ValueError("entry: expected an object")
    old = old or {}
    provider = _str(raw, "provider", 20).lower()
    if provider not in PROVIDERS:
        raise ValueError("Choose a provider: Cloudflare, DuckDNS or Custom URL")
    if old and old.get("provider") != provider:
        old = {}                       # another provider: nothing stored carries over
    e = {"id": old.get("id") or secrets.token_hex(4), "provider": provider,
         "enabled": _bool(raw.get("enabled"), True),
         "ipv4": _bool(raw.get("ipv4"), True), "ipv6": _bool(raw.get("ipv6"), False)}
    if not (e["ipv4"] or e["ipv6"]):
        raise ValueError("Update IPv4, IPv6 or both")
    host = _str(raw, "hostname", 253).lower().rstrip(".")
    if provider == "cloudflare":
        zone = _str(raw, "zone", 253).lower().rstrip(".")
        if not ZONE_RE.match(zone):
            raise ValueError("Zone: the domain as it is named in Cloudflare, e.g. example.com")
        if host and "." not in host and host != "*":
            host = host + "." + zone
        elif host == "@" or host == "":
            raise ValueError("Hostname: the record to update, e.g. home.%s" % zone)
        if host == "*":
            host = "*." + zone
        if not FQDN_RE.match(host) or not (host == zone or host.endswith("." + zone)):
            raise ValueError("Hostname must be a name inside the zone %s (e.g. home.%s)" % (zone, zone))
        e.update(hostname=host, zone=zone, proxied=_bool(raw.get("proxied"), False))
    elif provider == "duckdns":
        if host.endswith(".duckdns.org"):
            host = host[:-len(".duckdns.org")]
        if not DUCK_RE.match(host):
            raise ValueError("Subdomain: the name before .duckdns.org (letters, digits, -)")
        e["hostname"] = host
    else:
        if host and not FQDN_RE.match(host):
            raise ValueError("Hostname: a host name such as home.example.net")
        if not host:
            raise ValueError("Hostname: the name this URL updates (shown in the list, {hostname} in the URL)")
        e["hostname"] = host
    if provider in ("cloudflare", "duckdns"):
        token = _str(raw, "token", 512)
        if token:
            if not TOKEN_RE.match(token):
                raise ValueError("Token: 8-512 characters, no spaces")
            e["token"] = token
        elif old.get("token"):
            e["token"] = old["token"]
        else:
            raise ValueError("Token: required (%s)" % ("an API token with Zone:Read and DNS:Edit"
                                                     if provider == "cloudflare" else "your DuckDNS token"))
    else:
        url = _str(raw, "url", 2048)
        if url:
            if any(c.isspace() for c in url) or len(url) > 2048:
                raise ValueError("URL: no spaces")
            try:
                u = urllib.parse.urlsplit(url)
                _p = u.port
            except ValueError:
                raise ValueError("URL: not a valid address")
            if u.scheme not in ("http", "https") or not u.hostname:
                raise ValueError("URL: must start with https:// (or http://)")
            if u.username or u.password:
                raise ValueError("URL: put the user name and password in their own fields, not in the URL")
            e["url"] = url
        elif old.get("url"):
            e["url"] = old["url"]
        else:
            raise ValueError("URL: required, e.g. https://dyn.example.net/update?host={hostname}&ip={ipv4}")
        user = _str(raw, "username", 128)
        if user and not USER_RE.match(user):
            raise ValueError("User name: printable characters only")
        if user:
            e["username"] = user
            pw = raw.get("password")
            pw = "" if pw is None else str(pw)
            if pw:
                if not PASS_RE.match(pw):
                    raise ValueError("Password: 1-256 printable characters")
                e["password"] = pw
            elif old.get("password"):
                e["password"] = old["password"]
            else:
                raise ValueError("Password: required with a user name")
            scheme_host = urllib.parse.urlsplit(e["url"])
            if scheme_host.scheme != "https" and not _is_loopback_host(scheme_host.hostname):
                raise ValueError("Basic auth needs an https:// URL (the password would travel in clear text)")
    return e


def signature(entry):
    """Changes when anything that decides the update changes (not reversible)."""
    keys = ("provider", "hostname", "zone", "proxied", "ipv4", "ipv6", "token", "url", "username", "password")
    blob = json.dumps({k: entry.get(k) for k in keys}, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


# ── state ───────────────────────────────────────────────────────────────────
def load_state(path=None):
    st = _read_json(path or STATE_FILE, {})
    if not isinstance(st.get("entries"), dict):
        st["entries"] = {}
    if not isinstance(st.get("detected"), dict):
        st["detected"] = {}
    return st


def save_state(st, path=None):
    _write_json(path or STATE_FILE, st, 0o600)


class _FileLock:
    def __init__(self, path, blocking=True):
        self.path, self.blocking, self.fd = path, blocking, None

    def __enter__(self):
        if fcntl is None:
            return self
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | (0 if self.blocking else fcntl.LOCK_NB))
        except BlockingIOError:
            os.close(self.fd)
            self.fd = None
            raise Busy("a Dynamic DNS update is running - try again in a moment")
        return self

    def __exit__(self, *exc):
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = None


# ── HTTP ────────────────────────────────────────────────────────────────────
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_request(method, url, headers=None, body=None, timeout=None):
    """-> (status, text). HTTP errors return their status and body; no
    redirects; connection problems raise ProviderError (no URL in it)."""
    data = None
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"}
    hdrs.update(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(req, timeout=timeout or HTTP_TIMEOUT) as r:
            return r.status, r.read(BODY_MAX).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            text = exc.read(BODY_MAX).decode("utf-8", "replace")
        except Exception:
            text = ""
        return exc.code, text
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, socket.timeout) or "timed out" in str(reason):
            raise ProviderError("no answer (timed out)")
        if isinstance(reason, ssl.SSLError):
            raise ProviderError("TLS error: %s" % (getattr(reason, "reason", None) or "certificate check failed"))
        raise ProviderError("connection failed: %s" % (getattr(reason, "strerror", None) or reason))
    except (socket.timeout, TimeoutError):
        raise ProviderError("no answer (timed out)")
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise ProviderError("connection failed: %s" % type(exc).__name__)


# ── address detection ───────────────────────────────────────────────────────
def _ip_json(args):
    try:
        out = subprocess.run(["ip", "-j"] + list(args), capture_output=True, text=True, timeout=5).stdout
        data = json.loads(out or "[]")
        return data if isinstance(data, list) else []
    except Exception:          # noqa: BLE001 - no address is the answer to any failure
        return []


class Detector:
    """Where the addresses come from. Tests replace ip_json / http."""

    def __init__(self, ip_json=None, http=None, interfaces_json=None, on_backup=None):
        self.ip_json = ip_json or _ip_json
        self.http = http or http_request
        self.interfaces_json = interfaces_json or INTERFACES_JSON
        # WAN failover (3.6.4, D6): while the backup line carries the traffic, the external
        # address check would see the backup's address - it is skipped then
        self.on_backup = on_backup or _wan.on_backup

    def _topology(self):
        data = _read_json(self.interfaces_json, {})
        wan = str((data.get("wan") or {}).get("device") or "") if isinstance(data.get("wan"), dict) else ""
        lan = str((data.get("lan") or {}).get("device") or "") if isinstance(data.get("lan"), dict) else ""
        return wan, lan

    def wan_iface(self):
        wan, _lan = self._topology()
        if wan:
            return wan
        for fam in ("-4", "-6"):
            dev = _wan.first_route_device(self.ip_json([fam, "route", "show", "default"]))
            if dev:
                return str(dev)
        return ""

    def _addrs(self, fam, dev=None):
        args = [fam, "addr", "show"] + (["dev", dev] if dev else [])
        out = []
        for link in self.ip_json(args):
            if not isinstance(link, dict):
                continue
            for a in link.get("addr_info") or []:
                if isinstance(a, dict) and a.get("local"):
                    out.append((str(link.get("ifname") or dev or ""), a))
        return out

    def wan_v4(self, wan):
        for _if, a in self._addrs("-4", wan):
            if a.get("scope", "global") == "global" and is_public_v4(a["local"]):
                return str(a["local"])
        return None

    def wan_v4_any(self, wan):
        for _if, a in self._addrs("-4", wan):
            if a.get("scope", "global") == "global":
                return str(a["local"])
        return None

    @staticmethod
    def _usable_v6(a):
        if a.get("family") not in (None, "inet6") or a.get("scope", "global") != "global":
            return False
        for flag in ("temporary", "deprecated", "tentative", "dadfailed"):
            if a.get(flag):
                return False
        if a.get("preferred_life_time") == 0:
            return False
        return is_global_v6(a.get("local"))

    def pick_v6(self, cands, sticky=None):
        ips = sorted({str(ipaddress.IPv6Address(str(a["local"]).split("%")[0])) for a in cands})
        if not ips:
            return None
        if sticky in ips:
            return sticky
        return ips[0]

    def wan_v6(self, wan, sticky=None):
        return self.pick_v6([a for _if, a in self._addrs("-6", wan) if self._usable_v6(a)], sticky)

    def lan_v6(self, wan, sticky=None):
        _w, lan = self._topology()
        by_if = {}
        for ifname, a in self._addrs("-6"):
            base = ifname.split("@")[0]
            if base == wan or base.startswith(LAN_SKIP) or not self._usable_v6(a):
                continue
            by_if.setdefault(base, []).append(a)
        order = sorted(by_if, key=lambda i: (i != lan, "." in i, i))
        allc = [a for i in order for a in by_if[i]]
        if sticky and sticky in {str(ipaddress.IPv6Address(str(a["local"]).split("%")[0])) for a in allc}:
            return sticky
        for i in order:
            ip = self.pick_v6(by_if[i])
            if ip:
                return ip
        return None

    def trace(self, url, want_v6):
        status, text = self.http("GET", url, timeout=8)
        if status != 200:
            raise ProviderError("address check answered HTTP %d" % status)
        for line in text.splitlines():
            if line.startswith("ip="):
                ip = line[3:].strip()
                try:
                    a = ipaddress.ip_address(ip)
                except ValueError:
                    break
                if (a.version == 6) == want_v6:
                    return str(a)
                break
        raise ProviderError("address check gave no %s address" % ("IPv6" if want_v6 else "IPv4"))

    def detect(self, need4, need6, prev, now, fresh=False):
        """-> {"v4", "v4_source", "v6", "v6_source", "wan", "errors", "v4_ext_at", "v6_ext_at"}."""
        prev = prev if isinstance(prev, dict) else {}
        wan = self.wan_iface()
        out = {"wan": wan, "v4": None, "v4_source": None, "v6": None, "v6_source": None, "errors": [], "at": now}
        if need4:
            ip = self.wan_v4(wan) if wan else None
            if ip:
                out.update(v4=ip, v4_source="wan")
            else:
                wan_any = self.wan_v4_any(wan) if wan else None
                ext = prev.get("v4_ext") if isinstance(prev.get("v4_ext"), dict) else {}
                failed_over = False
                try:
                    failed_over = bool(self.on_backup())
                except Exception:
                    failed_over = False
                if failed_over:
                    # D6: the names keep pointing at the main line: its last known address (any
                    # age), else nothing is sent; never the backup's address, never an error
                    out["v4_skipped"] = "failover"
                    if ext.get("ip"):
                        out.update(v4=ext["ip"], v4_source="external")
                        out["v4_ext"] = ext
                elif (not fresh and ext.get("ip") and ext.get("wan_addr") == wan_any
                        and 0 <= now - float(ext.get("at") or 0) < EXTERNAL_CACHE):
                    out.update(v4=ext["ip"], v4_source="external")
                    out["v4_ext"] = ext
                else:
                    try:
                        ip = self.trace(TRACE_V4, False)
                        out.update(v4=ip, v4_source="external")
                        out["v4_ext"] = {"ip": ip, "at": now, "wan_addr": wan_any}
                    except ProviderError as exc:
                        out["errors"].append("IPv4 check: %s" % exc)
        if need6:
            sticky = prev.get("v6")
            ip = self.wan_v6(wan, sticky) if wan else None
            if ip:
                out.update(v6=ip, v6_source="wan")
            else:
                ip = self.lan_v6(wan, sticky)
                if ip:
                    out.update(v6=ip, v6_source="lan")
                else:
                    ext = prev.get("v6_ext") if isinstance(prev.get("v6_ext"), dict) else {}
                    if not fresh and ext.get("ip") and 0 <= now - float(ext.get("at") or 0) < EXTERNAL_CACHE:
                        out.update(v6=ext["ip"], v6_source="external")
                        out["v6_ext"] = ext
                    else:
                        try:
                            ip = self.trace(TRACE_V6, True)
                            out.update(v6=ip, v6_source="external")
                            out["v6_ext"] = {"ip": ip, "at": now}
                        except ProviderError as exc:
                            out["errors"].append("IPv6 check: %s" % exc)
        return out


# ── providers ───────────────────────────────────────────────────────────────
def _cf_call(http, method, path, token, body=None):
    status, text = http(method, CF_API + path, headers={"Authorization": "Bearer " + token}, body=body)
    try:
        data = json.loads(text or "{}")
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    if status >= 400 or not data.get("success"):
        errs = data.get("errors") if isinstance(data.get("errors"), list) else []
        msg = "; ".join(str(e.get("message", ""))[:120] for e in errs[:2] if isinstance(e, dict)) or "no details"
        if status in (401, 403):
            raise ProviderError("Cloudflare refused the token (HTTP %d: %s) - it needs Zone:Read and DNS:Edit"
                                % (status, msg))
        raise ProviderError("Cloudflare: HTTP %d: %s" % (status, msg))
    return data.get("result")


def cloudflare_update(entry, addrs, st, http):
    token = entry["token"]
    cf = st.setdefault("cf", {})
    zid = cf.get("zone_id")
    if not zid:
        res = _cf_call(http, "GET", "/zones?" + urllib.parse.urlencode({"name": entry["zone"]}), token)
        if not isinstance(res, list) or not res or not isinstance(res[0], dict) or not res[0].get("id"):
            raise ProviderError("Cloudflare: zone %s not found for this token" % entry["zone"])
        zid = str(res[0]["id"])
        if not re.match(r"^[A-Za-z0-9]{1,64}$", zid):
            raise ProviderError("Cloudflare: unexpected zone id")
        cf["zone_id"] = zid
    done = {}
    for fam, ip in addrs.items():
        rtype = "A" if fam == "v4" else "AAAA"
        q = urllib.parse.urlencode({"type": rtype, "name": entry["hostname"]})
        try:
            recs = _cf_call(http, "GET", "/zones/%s/dns_records?%s" % (zid, q), token)
        except ProviderError as exc:
            if "HTTP 404" in str(exc) or "HTTP 400" in str(exc):
                cf.pop("zone_id", None)          # zone gone or renamed: look it up again next time
            raise
        recs = [r for r in (recs or []) if isinstance(r, dict) and r.get("type") == rtype]
        want_proxy = bool(entry.get("proxied"))
        if len(recs) > 1:
            raise ProviderError("Cloudflare: %d %s records for %s - keep one" % (len(recs), rtype, entry["hostname"]))
        if recs:
            r = recs[0]
            rid = str(r.get("id") or "")
            if not re.match(r"^[A-Za-z0-9]{1,64}$", rid):
                raise ProviderError("Cloudflare: unexpected record id")
            cf[rtype] = rid
            if r.get("content") == ip and bool(r.get("proxied")) == want_proxy:
                done[fam] = "unchanged"
                continue
            _cf_call(http, "PATCH", "/zones/%s/dns_records/%s" % (zid, rid), token,
                     body={"content": ip, "proxied": want_proxy})
            done[fam] = "updated"
        else:
            res = _cf_call(http, "POST", "/zones/%s/dns_records" % zid, token,
                           body={"type": rtype, "name": entry["hostname"], "content": ip, "ttl": 1,
                                 "proxied": want_proxy, "comment": "TuxWall Dynamic DNS"})
            if isinstance(res, dict) and re.match(r"^[A-Za-z0-9]{1,64}$", str(res.get("id") or "")):
                cf[rtype] = str(res["id"])
            done[fam] = "created"
    return done


def duckdns_update(entry, addrs, st, http):
    params = {"domains": entry["hostname"], "token": entry["token"], "verbose": "true"}
    if "v4" in addrs:
        params["ip"] = addrs["v4"]
    if "v6" in addrs:
        params["ipv6"] = addrs["v6"]
    status, text = http("GET", DUCKDNS_URL + "?" + urllib.parse.urlencode(params))
    first = (text or "").strip().splitlines()[:1]
    if status != 200 or not first or first[0].strip().upper() != "OK":
        word = (first[0].strip()[:20] if first else "") or "empty answer"
        hint = " - check the subdomain and token" if word.upper() == "KO" else ""
        raise ProviderError("DuckDNS answered %s (HTTP %d)%s" % (word, status, hint))
    lines = [x.strip().upper() for x in text.strip().splitlines()]
    result = "unchanged" if "NOCHANGE" in lines else "updated"
    return {fam: result for fam in addrs}


def _fill(template, values):
    out = template
    for k, v in values.items():
        out = out.replace("{" + k + "}", urllib.parse.quote(v or "", safe=""))
    return out


def custom_update(entry, addrs, st, http):
    url = entry["url"]
    headers = {}
    if entry.get("username"):
        cred = ("%s:%s" % (entry["username"], entry.get("password", ""))).encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(cred).decode("ascii")
    host = entry.get("hostname", "")
    calls = []
    if "{ipv4}" in url or "{ipv6}" in url:
        calls.append(({"ipv4": addrs.get("v4", ""), "ipv6": addrs.get("v6", ""),
                       "ip": addrs.get("v4") or addrs.get("v6", ""), "hostname": host}, list(addrs)))
    elif "{ip}" in url:
        for fam, ip in addrs.items():
            calls.append(({"ip": ip, "hostname": host}, [fam]))
    else:
        calls.append(({"hostname": host}, list(addrs)))
    done = {}
    for values, fams in calls:
        status, text = http("GET", _fill(url, values), headers=headers)
        word = ((text or "").strip().split() or [""])[0].lower()
        if status < 200 or status >= 300:
            raise ProviderError("the update URL answered HTTP %d%s" % (status, (": " + word[:20]) if word else ""))
        if word in DYNDNS_FAIL:
            raise ProviderError("the update URL answered \"%s\"" % word[:20])
        for fam in fams:
            done[fam] = "unchanged" if word == "nochg" else "updated"
    return done


UPDATERS = {"cloudflare": cloudflare_update, "duckdns": duckdns_update, "custom": custom_update}


# ── one pass ────────────────────────────────────────────────────────────────
def _fresh_entry_state(sig):
    return {"sig": sig, "v4": None, "v6": None, "failures": 0, "status": "pending", "message": "Waiting for the first update"}


def _describe(done, addrs):
    parts = []
    for fam in ("v4", "v6"):
        if fam in done:
            rr = "A" if fam == "v4" else "AAAA"
            how = {"updated": "set to", "created": "created with", "unchanged": "already"}.get(done[fam], "set to")
            parts.append("%s %s %s" % (rr, how, addrs[fam]))
    return ", ".join(parts)


def run_once(config_path=None, state_path=None, lock_path=None, now=None, force_ids=(), detector=None,
             http=None, log=None, blocking=True):
    """One pass over the entries. -> summary {"entries", "called", "results": [...]}.
    force_ids: "Update now" for these entries (ignores the unchanged check and
    the backoff, at most once per MANUAL_GAP)."""
    log = log or (lambda m: print("[ddns] " + m, flush=True))
    with _LOCK, _FileLock(lock_path or LOCK_FILE, blocking=blocking):
        return _run_locked(config_path, state_path, now, set(force_ids or ()), detector, http, log)


def _run_locked(config_path, state_path, now, force_ids, detector, http, log):
    now = _now() if now is None else now
    cfg = load_config(config_path)
    st = load_state(state_path)
    ids = {e["id"] for e in cfg["entries"]}
    for eid in list(st["entries"]):
        if eid not in ids:
            del st["entries"][eid]
    entries = [e for e in cfg["entries"] if e.get("enabled", True)]
    summary = {"entries": len(entries), "called": 0, "results": []}
    if not entries:
        if st["detected"] or st["entries"] or st.get("last_run"):
            st["detected"] = {}
            st["last_run"] = now
            save_state(st, state_path)
        log("no enabled entries - nothing to do")
        return summary
    http = http or http_request
    det = detector or Detector(http=http)
    need4 = any(e.get("ipv4") for e in entries)
    need6 = any(e.get("ipv6") for e in entries)
    addrs = det.detect(need4, need6, st["detected"], now, fresh=bool(force_ids))
    st["detected"] = {k: v for k, v in addrs.items() if v is not None and k != "errors"}
    if addrs["errors"]:
        st["detected"]["errors"] = [redact(x) for x in addrs["errors"]]
    for e in entries:
        eid = e["id"]
        sig = signature(e)
        es = st["entries"].get(eid)
        if not isinstance(es, dict) or es.get("sig") != sig:
            es = st["entries"][eid] = _fresh_entry_state(sig)
        forced = eid in force_ids
        want = {}
        if e.get("ipv4") and addrs.get("v4"):
            want["v4"] = addrs["v4"]
        if e.get("ipv6") and addrs.get("v6"):
            want["v6"] = addrs["v6"]
        missing = [f for f in ("v4", "v6") if e.get("ipv" + f[1]) and f not in want]
        res = {"id": eid, "hostname": e.get("hostname"), "action": "none"}
        summary["results"].append(res)
        label = "%s %s" % (PROVIDER_LABELS.get(e.get("provider"), "Unknown provider"), e.get("hostname", ""))
        if not want:
            es.update(status="no_address", message="No public %s address found - nothing sent"
                      % " / ".join("IPv4" if f == "v4" else "IPv6" for f in missing))
            res["action"] = "no_address"
            continue
        last_ok = float(es.get("last_success") or 0)
        changed_f = {f for f, ip in want.items() if es.get(f) != ip}
        due_f = set()
        for f in want:
            t = float(es.get("ok_" + f) or last_ok)
            if now - t >= REFRESH or now < t:      # daily refresh; a clock that went back never blocks it
                due_f.add(f)
        changed, due = bool(changed_f), bool(due_f)
        if forced and now - float(es.get("last_manual") or 0) < MANUAL_GAP and now >= float(es.get("last_manual") or 0):
            res["action"] = "too_soon"
            continue
        if not (changed or due or forced):
            res["action"] = "unchanged"
            if es.get("status") in ("no_address", "pending") and last_ok:
                es.update(status="ok", message="Up to date")
            continue
        if not forced and int(es.get("failures") or 0) > 0 and now < float(es.get("next_try") or 0):
            res["action"] = "backoff"
            continue
        if forced:
            es["last_manual"] = now
        es["last_attempt"] = now
        summary["called"] += 1
        # Cloudflare has a record per family: only the changed / due one is
        # touched. DuckDNS and custom URLs get every address in one request
        # (an empty {ipv6} could clear the other record).
        if forced or e.get("provider") != "cloudflare":
            send = dict(want)
        else:
            send = {f: ip for f, ip in want.items() if f in changed_f or f in due_f}
        try:
            if e.get("provider") not in UPDATERS:
                raise ProviderError("unknown provider in ddns.json")
            done = UPDATERS[e["provider"]](e, send, es, http)
        except Exception as exc:          # noqa: BLE001 - every failure is recorded the same way
            msg = str(exc) if isinstance(exc, ProviderError) else "unexpected error (%s)" % type(exc).__name__
            msg = redact(msg, entry_secrets(e))
            fails = int(es.get("failures") or 0) + 1
            if fails == 1:
                es["first_failure"] = now
            es.update(failures=fails, next_try=now + backoff(fails), status="error", message=msg)
            res["action"] = "error"
            log("%s: update failed (%d in a row, next try in %d min): %s"
                % (label, fails, backoff(fails) // 60, msg))
            continue
        for f, ip in send.items():
            if es.get(f) != ip:
                es["last_change"] = now
            es[f] = ip
            es["ok_" + f] = now
        es.update(last_success=now, failures=0, next_try=0, status="ok",
                  message=redact(_describe(done, send) + (" (no %s address)" % "/".join(
                      "IPv4" if f == "v4" else "IPv6" for f in missing) if missing else ""), entry_secrets(e)))
        es.pop("first_failure", None)
        res["action"] = "updated" if any(v != "unchanged" for v in done.values()) else "confirmed"
        log("%s: %s" % (label, es["message"]))
    st["last_run"] = now
    save_state(st, state_path)
    return summary


# ── views (API, tuxwall-diag) ───────────────────────────────────────────────
def public_entry(e, es=None):
    """An entry without secrets (+ its state)."""
    es = es if isinstance(es, dict) and es.get("sig") == signature(e) else {}
    out = {k: e.get(k) for k in ("id", "provider", "hostname", "zone", "proxied", "ipv4", "ipv6", "enabled",
                                 "username") if k in e}
    out["provider_label"] = PROVIDER_LABELS.get(e.get("provider"), e.get("provider"))
    out["has_token"] = bool(e.get("token"))
    out["token_hint"] = mask(e.get("token"))
    out["has_url"] = bool(e.get("url"))
    out["url_hint"] = mask_url(e.get("url")) if e.get("url") else ""
    out["has_password"] = bool(e.get("password"))
    if not e.get("enabled", True):
        status, msg = "disabled", "Disabled - not updated"
    else:
        status, msg = es.get("status") or "pending", es.get("message") or "Waiting for the first update"
    out.update(status=status, message=redact(msg, entry_secrets(e)), last_ip4=es.get("v4"), last_ip6=es.get("v6"),
               last_update=es.get("last_success"), last_change=es.get("last_change"),
               last_attempt=es.get("last_attempt"), failures=int(es.get("failures") or 0),
               next_try=es.get("next_try") or None)
    return out


def view(config_path=None, state_path=None):
    cfg = load_config(config_path)
    st = load_state(state_path)
    det = st.get("detected") or {}
    return {"ok": True, "entries": [public_entry(e, st["entries"].get(e["id"])) for e in cfg["entries"]],
            "detected": {k: det.get(k) for k in ("v4", "v4_source", "v6", "v6_source", "wan", "at")},
            "detect_errors": [redact(x) for x in det.get("errors") or []][:4],
            "last_run": st.get("last_run"), "providers": [{"id": p, "label": PROVIDER_LABELS[p]} for p in PROVIDERS],
            "interval": INTERVAL, "refresh": REFRESH, "max_entries": MAX_ENTRIES}


def save_entry(raw, config_path=None):
    """Create (no id) or update (id) one entry -> its public view."""
    if not isinstance(raw, dict):
        raise ValueError("entry: expected an object")
    with _LOCK:
        cfg = load_config(config_path)
        eid = str(raw.get("id") or "")
        old = None
        if eid:
            old = next((e for e in cfg["entries"] if e["id"] == eid), None)
            if old is None:
                raise KeyError("no such entry")
        elif len(cfg["entries"]) >= MAX_ENTRIES:
            raise ValueError("At most %d entries" % MAX_ENTRIES)
        e = clean_entry(raw, old)
        if old is None:
            while any(x["id"] == e["id"] for x in cfg["entries"]):
                e["id"] = secrets.token_hex(4)
        key = (e["provider"], e["hostname"], e.get("zone"))
        for x in cfg["entries"]:
            if x["id"] != e["id"] and (x.get("provider"), x.get("hostname"), x.get("zone")) == key:
                raise ValueError("%s %s is already in the list" % (PROVIDER_LABELS[e["provider"]], e["hostname"]))
        if old is None:
            cfg["entries"].append(e)
        else:
            cfg["entries"] = [e if x["id"] == e["id"] else x for x in cfg["entries"]]
        save_config(cfg, config_path)
    return public_entry(e)


def delete_entry(eid, config_path=None):
    with _LOCK:
        cfg = load_config(config_path)
        keep = [e for e in cfg["entries"] if e["id"] != str(eid or "")]
        if len(keep) == len(cfg["entries"]):
            raise KeyError("no such entry")
        cfg["entries"] = keep
        save_config(cfg, config_path)
    return True


def update_now(eid, config_path=None, state_path=None, lock_path=None, http=None, detector=None, now=None,
               log=None):
    """The dashboard's "Update now": one pass with this entry forced.
    Raises KeyError (unknown), ValueError (disabled), Busy (a pass is running)."""
    cfg = load_config(config_path)
    e = next((x for x in cfg["entries"] if x["id"] == str(eid or "")), None)
    if e is None:
        raise KeyError("no such entry")
    if not e.get("enabled", True):
        raise ValueError("The entry is disabled - enable it first")
    if not _LOCK.acquire(blocking=False):
        raise Busy("a Dynamic DNS update is running - try again in a moment")
    try:
        with _FileLock(lock_path or LOCK_FILE, blocking=False):
            summary = _run_locked(config_path, state_path, now, {e["id"]}, detector, http,
                                  log or (lambda m: print("[ddns] " + m, flush=True)))
    finally:
        _LOCK.release()
    res = next((r for r in summary["results"] if r["id"] == e["id"]), {"action": "none"})
    st = load_state(state_path)
    return {"ok": True, "action": res["action"], "entry": public_entry(e, st["entries"].get(e["id"]))}


def incident_conditions(config_path=None, state_path=None):
    """[(id, title, detail)] for enabled entries with ALERT_AFTER+ failed runs in a row."""
    cfg = load_config(config_path)
    st = load_state(state_path)
    out = []
    for e in cfg["entries"]:
        es = st["entries"].get(e["id"])
        if not e.get("enabled", True) or not isinstance(es, dict) or es.get("sig") != signature(e):
            continue
        n = int(es.get("failures") or 0)
        if n >= ALERT_AFTER:
            since = es.get("first_failure")
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(float(since))) if since else "?"
            out.append((e["id"], "Dynamic DNS update failed: %s" % e.get("hostname", ""),
                        "%s %s: %d failed attempts in a row since %s. Last error: %s. "
                        "Check the entry under DNS > Dynamic DNS." % (
                            PROVIDER_LABELS.get(e.get("provider"), ""), e.get("hostname", ""), n, when,
                            redact(es.get("message", ""), entry_secrets(e)))))
    return out


def status_lines(config_path=None, state_path=None, now=None):
    """Plain text for `tuxwall-diag ddns` (no secrets)."""
    now = _now() if now is None else now
    path = config_path or CONFIG_FILE
    lines = []
    try:
        s = os.stat(path)
        lines.append("config: %s  mode %o  uid %d" % (path, s.st_mode & 0o777, s.st_uid))
    except OSError:
        lines.append("config: %s not present (no entries)" % path)
    v = view(config_path, state_path)

    def ago(ts):
        if not ts:
            return "never"
        d = int(now - float(ts))
        return "%ds ago" % d if d < 120 else "%dmin ago" % (d // 60) if d < 7200 else "%.1fh ago" % (d / 3600.0)
    lines.append("last run: %s" % ago(v["last_run"]))
    det = v["detected"]
    lines.append("detected: IPv4 %s (%s)  IPv6 %s (%s)  WAN %s" % (
        det.get("v4") or "-", det.get("v4_source") or "-", det.get("v6") or "-", det.get("v6_source") or "-",
        det.get("wan") or "-"))
    for x in v["detect_errors"]:
        lines.append("  detection: %s" % x)
    if not v["entries"]:
        lines.append("entries: none")
    for e in v["entries"]:
        fams = "+".join(f for f, on in (("IPv4", e.get("ipv4")), ("IPv6", e.get("ipv6"))) if on)
        lines.append("- %s %s%s [%s]%s token %s" % (
            e["provider_label"], e.get("hostname"), (" (zone %s)" % e["zone"]) if e.get("zone") else "", fams,
            "" if e.get("enabled") else " DISABLED", "set" if (e["has_token"] or e["has_url"]) else "missing"))
        lines.append("    status %s: %s" % (e["status"], e["message"]))
        lines.append("    last IPs %s / %s, last update %s, failures %d%s" % (
            e.get("last_ip4") or "-", e.get("last_ip6") or "-", ago(e.get("last_update")), e["failures"],
            (", next try in %ds" % max(0, int(e["next_try"] - now))) if e.get("next_try") else ""))
    return lines


def main(argv):
    if argv[:1] == ["run"]:
        force = ()
        if len(argv) == 3 and argv[1] == "--force" and ID_RE.match(argv[2]):
            force = (argv[2],)
        elif len(argv) != 1:
            print("usage: ddns.py run [--force ID]", file=sys.stderr)
            return 2
        os.umask(0o077)
        try:
            s = run_once(force_ids=force)
        except Busy as exc:
            print("[ddns] %s" % exc, flush=True)
            return 0
        if s["entries"]:
            print("[ddns] %d entries, %d provider call(s)" % (s["entries"], s["called"]), flush=True)
        return 0
    if argv[:1] == ["status"] and len(argv) == 1:
        print("\n".join(status_lines()))
        return 0
    print("usage: ddns.py run [--force ID] | status", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
